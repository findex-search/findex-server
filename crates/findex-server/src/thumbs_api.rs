//! `GET /api/v1/entries/{device}/{volume}/{local_id}/thumbnail?size=N`: a Live Thumbnail, made by
//! the File's Agent while its Device is connected and cached here for a while (thumbnails.md:
//! 10 minutes, at most 256 MB). "No thumbnail" answers are cached too, so a thumbnail view doesn't
//! keep asking for Files that have none.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use findex_proto::v1::{
    ServerMessage, ThumbnailKind, ThumbnailRequest, ThumbnailUpload, server_message,
};
use tokio::sync::oneshot;

use crate::AppState;

/// How long a Live Thumbnail stays cached.
const TTL: Duration = Duration::from_secs(600);
/// Cache size cap in bytes.
const CAP: usize = 256 << 20;
/// How long the Agent gets to make one.
const WAIT: Duration = Duration::from_secs(20);
/// Sizes asked for are rounded up to one of these, so the cache is shared between views.
const SIZES: [u32; 4] = [64, 128, 256, 512];

/// `(device, volume, local_id, size, mtime_ns)`: a changed File gets a new key.
type Key = (i64, i64, i64, u32, Option<i64>);

/// Cached thumbnails (`None`: the Agent has none) and requests waiting for an Agent.
#[derive(Default)]
pub struct Thumbs {
    next: AtomicU64,
    pending: Mutex<HashMap<u64, (i64, oneshot::Sender<ThumbnailUpload>)>>,
    cache: Mutex<Cache>,
}

/// A cached answer: the image, or "this File has no thumbnail".
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cached {
    Image(Arc<Vec<u8>>),
    Missing,
}

impl Cached {
    fn len(&self) -> usize {
        match self {
            Self::Image(i) => i.len(),
            Self::Missing => 0,
        }
    }
}

#[derive(Default)]
struct Cache {
    items: HashMap<Key, (Instant, Cached)>,
    bytes: usize,
}

impl Cache {
    fn get(&mut self, key: &Key, now: Instant) -> Option<Cached> {
        let (at, image) = self.items.get(key)?;
        if now.duration_since(*at) < TTL {
            return Some(image.clone());
        }
        self.remove(key);
        None
    }

    fn remove(&mut self, key: &Key) {
        if let Some((_, c)) = self.items.remove(key) {
            self.bytes = self.bytes.saturating_sub(c.len());
        }
    }

    fn put(&mut self, key: Key, image: Cached, now: Instant) {
        self.remove(&key);
        let size = image.len();
        // Expired first, then the oldest, until the new one fits.
        let expired: Vec<Key> = self
            .items
            .iter()
            .filter(|(_, (at, _))| now.duration_since(*at) >= TTL)
            .map(|(k, _)| *k)
            .collect();
        for k in &expired {
            self.remove(k);
        }
        while self.bytes + size > CAP {
            let Some(oldest) = self
                .items
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.remove(&oldest);
        }
        self.bytes += size;
        self.items.insert(key, (now, image));
    }
}

impl Thumbs {
    /// Hands a Live Thumbnail from `device`'s Session to the request waiting for it.
    pub fn deliver(&self, device: i64, upload: ThumbnailUpload) {
        if upload.kind != i32::from(ThumbnailKind::Live) {
            return; // Mini Thumbnails aren't stored yet
        }
        let Ok(mut p) = self.pending.lock() else {
            return;
        };
        match p.remove(&upload.request_id) {
            Some((owner, tx)) if owner == device => {
                let _ = tx.send(upload);
            }
            Some(other) => {
                tracing::warn!(device, "thumbnail from the wrong device: dropped");
                p.insert(upload.request_id, other);
            }
            None => {}
        }
    }

    fn forget(&self, id: u64) {
        if let Ok(mut p) = self.pending.lock() {
            p.remove(&id);
        }
    }
}

fn plain(code: StatusCode, text: &str) -> Response {
    (code, text.to_owned()).into_response()
}

fn image_response(image: &[u8]) -> Response {
    let mut r = Response::new(axum::body::Body::from(image.to_vec()));
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/webp"));
    // The URL names one File version (the key has its size and mtime only server-side), so
    // browsers keep it for the cache's lifetime only.
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=600"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    r
}

/// Serves a Live Thumbnail from the cache, or asks the File's Agent for one.
pub(crate) async fn handler(
    State(state): State<Arc<AppState>>,
    Path(ids): Path<(i64, i64, i64)>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if !crate::search_api::host_allowed(&headers) {
        return plain(StatusCode::FORBIDDEN, "host not allowed");
    }
    let asked: u32 = params
        .get("size")
        .and_then(|s| s.parse().ok())
        .unwrap_or(256);
    let size = SIZES.into_iter().find(|s| *s >= asked).unwrap_or(512);
    let (s, h) = (Arc::clone(&state), headers.clone());
    let wanted =
        match tokio::task::spawn_blocking(move || crate::content_api::lookup(&s, &h, ids)).await {
            Ok(Ok(w)) => w,
            Ok(Err(r)) => return r,
            Err(_) => return plain(StatusCode::INTERNAL_SERVER_ERROR, "lookup failed"),
        };
    let (device, volume, local_id) = ids;
    let key = (device, volume, local_id, size, wanted.mtime_ns);
    let cached = state
        .thumbs
        .cache
        .lock()
        .ok()
        .and_then(|mut c| c.get(&key, Instant::now()));
    match cached {
        Some(Cached::Image(img)) => return image_response(&img),
        Some(Cached::Missing) => return plain(StatusCode::NOT_FOUND, "no thumbnail"),
        None => {}
    }
    if !crate::wake::ensure_online(&state, device).await {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "the device is offline");
    }
    let id = state.thumbs.next.fetch_add(1, Ordering::Relaxed) + 1;
    let (tx, rx) = oneshot::channel();
    if let Ok(mut p) = state.thumbs.pending.lock() {
        p.insert(id, (device, tx));
    }
    let request = ThumbnailRequest {
        request_id: id,
        volume_id: u64::try_from(volume).unwrap_or_default(),
        local_id: u64::try_from(local_id).unwrap_or_default(),
        max_size: size,
        kind: ThumbnailKind::Live.into(),
        path_hint: wanted.path,
        expected_size: Some(wanted.size),
        expected_date_modified_ns: wanted.mtime_ns,
    };
    let msg = ServerMessage {
        body: Some(server_message::Body::ThumbnailRequest(request)),
        stream: id,
    };
    if !crate::wake::send_waking(&state, device, std::slice::from_ref(&msg)).await {
        state.thumbs.forget(id);
        return plain(StatusCode::SERVICE_UNAVAILABLE, "the device is busy");
    }
    let Ok(Ok(upload)) = tokio::time::timeout(WAIT, rx).await else {
        state.thumbs.forget(id);
        return plain(
            StatusCode::GATEWAY_TIMEOUT,
            "the device didn't answer in time",
        );
    };
    if upload.retry_later {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "the device is busy; try again later",
        );
    }
    let image = (!upload.unavailable
        && upload.media_type == "image/webp"
        && !upload.image.is_empty()
        && upload.image.len() <= 512 * 1024)
        .then(|| Arc::new(upload.image));
    let cached = image.map_or(Cached::Missing, Cached::Image);
    if let Ok(mut c) = state.thumbs.cache.lock() {
        c.put(key, cached.clone(), Instant::now());
    }
    match cached {
        Cached::Image(img) => image_response(&img),
        Cached::Missing => plain(StatusCode::NOT_FOUND, "no thumbnail"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_expires_and_stays_under_its_cap() {
        let mut c = Cache::default();
        let t = Instant::now();
        let key = |n| (1, 1, n, 256, None);
        c.put(key(1), Cached::Image(Arc::new(vec![0; 10])), t);
        c.put(key(2), Cached::Missing, t);
        assert_eq!(c.get(&key(1), t).map(|i| i.len()), Some(10));
        assert_eq!(
            c.get(&key(2), t),
            Some(Cached::Missing),
            "remembers 'no thumbnail'"
        );
        assert_eq!(c.get(&key(1), t + TTL), None, "expired");
        assert_eq!(c.bytes, 0);
        let half = CAP / 2 + 1;
        c.put(key(3), Cached::Image(Arc::new(vec![0; half])), t);
        c.put(
            key(4),
            Cached::Image(Arc::new(vec![0; half])),
            t + Duration::from_secs(1),
        );
        assert!(c.bytes <= CAP);
        assert_eq!(
            c.get(&key(3), t + Duration::from_secs(1)),
            None,
            "oldest evicted"
        );
    }
}
