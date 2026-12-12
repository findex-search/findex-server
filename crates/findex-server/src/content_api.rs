//! `GET /api/v1/entries/{device}/{volume}/{local_id}/content`: a File's content, relayed from its
//! Device while that Device is connected. Images, audio, video and plain text open in the
//! browser; everything else (and `?download=1`) downloads. Single `Range`s are supported.
//! Design: <https://findex-search.github.io/transfers>.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use findex_proto::v1::{
    ServerMessage, TransferCancel, TransferErrorCode, TransferRequest, TransferWindow,
    server_message,
};
use tokio::sync::mpsc;

use crate::AppState;
use crate::transfers::Event;

/// Bytes the Agent may send ahead of what the Client has taken.
const WINDOW: u64 = 1 << 20;
/// How long the Agent gets to start answering.
const FIRST_DATA: Duration = Duration::from_secs(30);
/// Longest wait for the next chunk once data flows.
const IDLE: Duration = Duration::from_secs(60);

fn plain(code: StatusCode, text: &str) -> Response {
    (code, text.to_owned()).into_response()
}

/// Media type for `name`, and whether browsers may show it inline. Only types without scripts
/// are inline; HTML, SVG and PDF download (transfers.md, "Previews").
fn media_type(name: &str) -> (&'static str, bool) {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let inline = |t| (t, true);
    match ext.as_str() {
        "jpg" | "jpeg" | "jfif" => inline("image/jpeg"),
        "png" => inline("image/png"),
        "gif" => inline("image/gif"),
        "webp" => inline("image/webp"),
        "avif" => inline("image/avif"),
        "bmp" => inline("image/bmp"),
        "ico" => inline("image/x-icon"),
        "mp3" => inline("audio/mpeg"),
        "ogg" | "oga" | "opus" => inline("audio/ogg"),
        "wav" => inline("audio/wav"),
        "flac" => inline("audio/flac"),
        "m4a" | "aac" => inline("audio/mp4"),
        "mp4" | "m4v" => inline("video/mp4"),
        "webm" => inline("video/webm"),
        "mov" => inline("video/quicktime"),
        "mkv" => inline("video/x-matroska"),
        "txt" | "log" | "md" | "csv" | "tsv" | "json" | "xml" | "yaml" | "yml" | "toml" | "ini"
        | "cfg" | "conf" | "rs" | "py" | "js" | "ts" | "c" | "h" | "cpp" | "cs" | "java" | "go"
        | "sh" | "ps1" | "bat" | "lua" | "sql" | "kt" | "nfo" | "srt" => {
            inline("text/plain; charset=utf-8")
        }
        _ => ("application/octet-stream", false),
    }
}

/// `filename*=` value (RFC 5987): UTF-8, percent-encoded.
fn encode_filename(name: &str) -> String {
    let mut out = String::from("UTF-8''");
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// A single `bytes=a-b` / `bytes=a-` / `bytes=-n` range over `size` bytes, as (offset, length).
/// `Err` for a range that can't be satisfied, `Ok(None)` without (or with an unsupported) header.
fn range(headers: &HeaderMap, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(spec) = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("bytes="))
    else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Ok(None); // several ranges: answer with the whole File
    }
    let (a, b) = spec.split_once('-').ok_or(())?;
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().map_err(|_| ())?;
        (size.saturating_sub(n), size.saturating_sub(1))
    } else {
        let start: u64 = a.parse().map_err(|_| ())?;
        let end = if b.is_empty() {
            size.saturating_sub(1)
        } else {
            b.parse::<u64>()
                .map_err(|_| ())?
                .min(size.saturating_sub(1))
        };
        (start, end)
    };
    if size == 0 || start > end || start >= size {
        return Err(());
    }
    Ok(Some((start, end - start + 1)))
}

/// Cancels the Transfer on the Agent when the response is dropped before the end.
struct Guard {
    state: Arc<AppState>,
    device: i64,
    id: u64,
    done: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.state.transfers.close(self.id);
        if !self.done {
            self.state.live.send(
                self.device,
                message(
                    self.id,
                    server_message::Body::TransferCancel(TransferCancel {
                        transfer_id: self.id,
                    }),
                ),
            );
        }
    }
}

fn message(id: u64, body: server_message::Body) -> ServerMessage {
    ServerMessage {
        body: Some(body),
        stream: id,
    }
}

fn window(id: u64, credit: u64) -> ServerMessage {
    message(
        id,
        server_message::Body::TransferWindow(TransferWindow {
            transfer_id: id,
            credit,
        }),
    )
}

/// The Entry to send: its full path, name, size and modification time.
pub(crate) struct Wanted {
    pub(crate) path: String,
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) mtime_ns: Option<i64>,
}

/// Checks the caller may read the Entry and looks it up.
pub(crate) fn lookup(
    state: &AppState,
    headers: &HeaderMap,
    (device, volume, local_id): (i64, i64, i64),
) -> Result<Wanted, Response> {
    let user = crate::auth::authenticate(state, headers)
        .ok_or_else(|| plain(StatusCode::UNAUTHORIZED, "log in first"))?;
    let failed = |()| plain(StatusCode::INTERNAL_SERVER_ERROR, "catalog error");
    let allowed = {
        let catalog = state.read().ok_or_else(|| failed(()))?;
        catalog.is_admin(user).map_err(|_| failed(()))?
            || catalog
                .device_owner(findex_catalog::DeviceId(device))
                .map_err(|_| failed(()))?
                == Some(user)
    };
    let not_found = || plain(StatusCode::NOT_FOUND, "no such file");
    if !allowed {
        return Err(not_found());
    }
    let hit = state
        .engine
        .read()
        .map_err(|_| failed(()))?
        .get(device, volume, local_id)
        .ok_or_else(not_found)?;
    if hit.folder {
        return Err(plain(StatusCode::BAD_REQUEST, "folders can't be opened"));
    }
    Ok(Wanted {
        path: join_path(&hit.parent_path, &hit.name),
        name: hit.name,
        size: hit.size.and_then(|s| u64::try_from(s).ok()).unwrap_or(0),
        mtime_ns: hit.mtime_ns,
    })
}

/// Joins a parent path and a name with the Device's separator, without doubling one the parent
/// already ends with (an Index Root of `/` or `C:\`).
fn join_path(parent: &str, name: &str) -> String {
    if parent.ends_with(['/', '\\']) {
        return format!("{parent}{name}");
    }
    let sep = if parent.contains('\\') || parent.ends_with(':') {
        '\\'
    } else {
        '/'
    };
    format!("{parent}{sep}{name}")
}

/// Maps an Agent refusal to an HTTP status.
fn refusal(code: i32, why: &str) -> Response {
    let status = match TransferErrorCode::try_from(code) {
        Ok(TransferErrorCode::NotFound) => StatusCode::NOT_FOUND,
        Ok(TransferErrorCode::Denied) => StatusCode::FORBIDDEN,
        Ok(TransferErrorCode::Changed) => StatusCode::CONFLICT,
        Ok(TransferErrorCode::Busy) => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::BAD_GATEWAY,
    };
    plain(status, &format!("the device refused: {why}"))
}

/// Streams the File from its Device.
pub async fn handler(
    State(state): State<Arc<AppState>>,
    Path(ids): Path<(i64, i64, i64)>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if !crate::search_api::host_allowed(&headers) {
        return plain(StatusCode::FORBIDDEN, "host not allowed");
    }
    let (s, h) = (Arc::clone(&state), headers.clone());
    let wanted = match tokio::task::spawn_blocking(move || lookup(&s, &h, ids)).await {
        Ok(Ok(w)) => w,
        Ok(Err(r)) => return r,
        Err(_) => return plain(StatusCode::INTERNAL_SERVER_ERROR, "lookup failed"),
    };
    let (device, volume, local_id) = ids;
    // A phone in standby gets woken (UnifiedPush) and has a few seconds to connect.
    if !crate::wake::ensure_online(&state, device).await {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "the device is offline; files can only be opened while it is connected",
        );
    }
    let Ok(part) = range(&headers, wanted.size) else {
        let mut r = plain(StatusCode::RANGE_NOT_SATISFIABLE, "bad range");
        if let Ok(v) = HeaderValue::from_str(&format!("bytes */{}", wanted.size)) {
            r.headers_mut().insert(header::CONTENT_RANGE, v);
        }
        return r;
    };
    let (offset, length) = part.unwrap_or((0, wanted.size));
    let (id, mut rx) = state.transfers.open(device);
    let mut guard = Guard {
        state: Arc::clone(&state),
        device,
        id,
        done: false,
    };
    let request = TransferRequest {
        transfer_id: id,
        volume_id: u64::try_from(volume).unwrap_or_default(),
        local_id: u64::try_from(local_id).unwrap_or_default(),
        offset,
        length,
        expected_size: Some(wanted.size),
        expected_date_modified_ns: wanted.mtime_ns,
        path_hint: wanted.path,
    };
    let msgs = [
        message(id, server_message::Body::TransferRequest(request)),
        window(id, WINDOW),
    ];
    let sent = crate::wake::send_waking(&state, device, &msgs).await;
    if !sent {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "the device is busy");
    }
    let first = match tokio::time::timeout(FIRST_DATA, rx.recv()).await {
        Ok(Some(Event::Data(d, last))) => (d, last),
        Ok(Some(Event::Error(code, why))) => {
            guard.done = true;
            return refusal(code, &why);
        }
        Ok(None) => return plain(StatusCode::BAD_GATEWAY, "the device stopped answering"),
        Err(_) => {
            return plain(
                StatusCode::GATEWAY_TIMEOUT,
                "the device didn't answer in time (it may be syncing)",
            );
        }
    };
    let (media, inline) = media_type(&wanted.name);
    let inline = inline && !params.contains_key("download");
    let body = stream(Arc::clone(&state), device, rx, first, guard);
    let mut response = Response::new(body);
    *response.status_mut() = if part.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let h = response.headers_mut();
    let mut put = |k: header::HeaderName, v: &str| {
        if let Ok(v) = HeaderValue::from_str(v) {
            h.insert(k, v);
        }
    };
    put(header::CONTENT_TYPE, media);
    put(header::CONTENT_LENGTH, &length.to_string());
    put(header::ACCEPT_RANGES, "bytes");
    if part.is_some() {
        put(
            header::CONTENT_RANGE,
            &format!(
                "bytes {offset}-{}/{}",
                offset + length.saturating_sub(1),
                wanted.size
            ),
        );
    }
    let disposition = if inline { "inline" } else { "attachment" };
    put(
        header::CONTENT_DISPOSITION,
        &format!("{disposition}; filename*={}", encode_filename(&wanted.name)),
    );
    put(
        header::CONTENT_SECURITY_POLICY,
        "sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'",
    );
    put(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    put(header::REFERRER_POLICY, "no-referrer");
    put(header::CACHE_CONTROL, "private, no-store");
    put(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        "same-site",
    );
    response
}

/// The response body: the first chunk, then the rest as the Agent sends it, granting more window
/// as chunks are passed on. A failure mid-way ends the body with an error, so the Client sees a
/// broken download (and can resume with `Range`) instead of a short file.
fn stream(
    state: Arc<AppState>,
    device: i64,
    rx: mpsc::Receiver<Event>,
    first: (Vec<u8>, bool),
    guard: Guard,
) -> Body {
    let id = guard.id;
    let chunks = futures_util::stream::unfold(Some((rx, guard, Some(first))), move |st| {
        let state = Arc::clone(&state);
        async move {
            let (mut rx, mut guard, pending) = st?;
            let (data, last) = match pending {
                Some(f) => f,
                None => match tokio::time::timeout(IDLE, rx.recv()).await {
                    Ok(Some(Event::Data(d, last))) => (d, last),
                    Ok(Some(Event::Error(_, why))) => {
                        return Some((Err(std::io::Error::other(why)), None));
                    }
                    _ => return Some((Err(std::io::Error::other("the device stopped")), None)),
                },
            };
            if last {
                guard.done = true;
                return Some((Ok(Bytes::from(data)), None));
            }
            state.live.send(device, window(id, data.len() as u64));
            Some((Ok(Bytes::from(data)), Some((rx, guard, None))))
        }
    });
    Body::from_stream(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_range(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::RANGE, HeaderValue::from_str(v).expect("header"));
        h
    }

    #[test]
    fn ranges() {
        assert_eq!(range(&HeaderMap::new(), 10), Ok(None));
        assert_eq!(range(&with_range("bytes=0-3"), 10), Ok(Some((0, 4))));
        assert_eq!(range(&with_range("bytes=4-"), 10), Ok(Some((4, 6))));
        assert_eq!(range(&with_range("bytes=-3"), 10), Ok(Some((7, 3))));
        assert_eq!(range(&with_range("bytes=5-100"), 10), Ok(Some((5, 5))));
        assert_eq!(range(&with_range("bytes=10-"), 10), Err(()));
        assert_eq!(range(&with_range("bytes=0-1,4-5"), 10), Ok(None));
    }

    #[test]
    fn only_script_free_types_are_inline() {
        assert_eq!(media_type("a.JPG"), ("image/jpeg", true));
        assert!(media_type("notes.txt").1);
        for name in ["page.html", "logo.svg", "doc.pdf", "noext"] {
            assert!(!media_type(name).1, "{name}");
        }
    }

    #[test]
    fn paths_join_without_doubled_separators() {
        assert_eq!(join_path("/", "usr"), "/usr");
        assert_eq!(join_path("/usr/bin", "ls"), "/usr/bin/ls");
        assert_eq!(join_path(r"C:\", "a.txt"), r"C:\a.txt");
        assert_eq!(join_path("C:", "a.txt"), r"C:\a.txt");
        assert_eq!(join_path(r"C:\Users", "a.txt"), r"C:\Users\a.txt");
    }

    #[test]
    fn filenames_are_encoded() {
        assert_eq!(encode_filename("a b.txt"), "UTF-8''a%20b.txt");
        assert_eq!(encode_filename("ä\"x"), "UTF-8''%C3%A4%22x");
    }
}
