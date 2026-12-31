//! `GET /api/v1/search?q=&sort=name|size|date_modified&desc=0|1&offset=&count=`: JSON results,
//! plus `matched` and `indexed` totals (`items`, `folders`, `size` in bytes) for a status bar and
//! `partial` (the search took too long and stopped early: there may be more matches).
//!
//! Requires a login session cookie or a Bearer API Token, and returns only the caller's Devices.
//! The `Host` header is checked too, so a web page can't reach the API through DNS rebinding.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Query as QueryParams, State};
use axum::http::{HeaderMap, StatusCode, header};
use findex_engine::{Query, Sort};
use serde_json::{Value, json};

use crate::AppState;

/// A search still looking after this long answers with what it found (`partial`).
const MAX_SEARCH: std::time::Duration = std::time::Duration::from_secs(20);

fn parse(params: &HashMap<String, String>) -> Query {
    let num = |k: &str, default: usize| {
        params
            .get(k)
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    Query {
        text: params.get("q").cloned().unwrap_or_default(),
        sort: match params.get("sort").map(String::as_str) {
            Some("size") => Sort::Size,
            Some("date_modified") => Sort::DateModified,
            _ => Sort::Name,
        },
        descending: params.get("desc").is_some_and(|v| v == "1" || v == "true"),
        offset: num("offset", 0),
        count: num("count", 100),
        owner: None,
        now_ns: None,
        deadline: Some(std::time::Instant::now() + MAX_SEARCH),
    }
}

/// True when `Host` names this machine (`localhost`, `127.0.0.1`, `[::1]`, any port) or one of the
/// comma-separated names in `FINDEX_ALLOWED_HOSTS`.
pub(crate) fn host_allowed(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let name = if host.starts_with('[') {
        host.split_inclusive(']').next().unwrap_or(host)
    } else {
        host.split(':').next().unwrap_or(host)
    };
    let extra = std::env::var("FINDEX_ALLOWED_HOSTS").unwrap_or_default();
    ["localhost", "127.0.0.1", "[::1]"].contains(&name)
        || extra
            .split(',')
            .map(str::trim)
            .any(|h| !h.is_empty() && h.eq_ignore_ascii_case(name))
}

/// Runs a search on a blocking thread (the scan is CPU-bound).
pub async fn handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    QueryParams(params): QueryParams<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let status = |code: StatusCode| (code, Json(json!({})));
    if !host_allowed(&headers) {
        return Err(status(StatusCode::FORBIDDEN));
    }
    let mut query = parse(&params);
    let result = tokio::task::spawn_blocking(move || {
        // Every search runs as a User and only sees that User's Devices.
        let user =
            crate::auth::authenticate(&state, &headers).ok_or(status(StatusCode::UNAUTHORIZED))?;
        query.owner = Some(user);
        let result = state
            .engine
            .read()
            .search(&query)
            // A Query the user can fix: 400 with the reason, shown in the UI.
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
            })?;
        let online: Vec<bool> = result
            .hits
            .iter()
            .map(|h| state.live.is_online(h.device_id))
            .collect();
        Ok::<_, (StatusCode, Json<Value>)>((result, online))
    })
    .await
    .map_err(|_| status(StatusCode::INTERNAL_SERVER_ERROR))??;
    let (result, online) = result;
    let hits: Vec<Value> = result
        .hits
        .iter()
        .zip(online)
        .map(|(h, online)| {
            json!({
                "device": h.device, "parent_path": h.parent_path, "name": h.name,
                "id": [h.device_id, h.volume_id, h.local_id],
                "volume_parent_path": h.volume_parent_path,
                "folder": h.folder, "size": h.size, "date_modified_ns": h.mtime_ns,
                "availability": if online { "online" } else { "offline" },
            })
        })
        .collect();
    let counts = |c: findex_engine::Counts| json!({ "items": c.items, "folders": c.folders, "size": c.size });
    Ok(Json(json!({
        "total": result.total,
        "partial": result.partial,
        "results": hits,
        "matched": counts(result.matched),
        "indexed": counts(result.indexed),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_host(h: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        if let Ok(v) = h.parse() {
            m.insert(header::HOST, v);
        }
        m
    }

    #[test]
    fn only_local_hosts_pass_by_default() {
        for ok in ["localhost:8480", "127.0.0.1", "[::1]:8480"] {
            assert!(host_allowed(&with_host(ok)), "{ok}");
        }
        for bad in [
            "evil.example",
            "evil.example:8480",
            "127.0.0.1.evil.example",
        ] {
            assert!(!host_allowed(&with_host(bad)), "{bad}");
        }
        assert!(!host_allowed(&HeaderMap::new()));
    }
}
