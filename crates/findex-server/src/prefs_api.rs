//! `GET`/`PUT /api/v1/prefs/{key}`: a User's Bookmarks and Filters as JSON arrays, so the Web UI,
//! the desktop app and the Android app share them. Login session or API Token; a session's `PUT`
//! must come from our own page (JSON content type, same origin), like `sources/hidden`.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::AppState;

/// Preference keys clients may store.
const KEYS: &[&str] = &["bookmarks", "filters"];
/// Largest stored value.
const MAX_BYTES: usize = 64 * 1024;

fn known(key: &str) -> bool {
    KEYS.contains(&key)
}

/// The stored JSON array, or `[]` when unset.
pub async fn get(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !crate::search_api::host_allowed(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !known(&key) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let r = tokio::task::spawn_blocking(move || {
        let user = crate::auth::authenticate(&state, &headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let catalog = state
            .catalog
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        catalog
            .user_pref(user, &key)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    })
    .await;
    match r {
        Ok(Ok(v)) => (
            [(header::CONTENT_TYPE, "application/json")],
            v.unwrap_or_else(|| "[]".to_owned()),
        )
            .into_response(),
        Ok(Err(s)) => s.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Replaces the value with the body, which must be a JSON array of at most 64 KiB.
pub async fn put(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    let bearer = headers.contains_key(header::AUTHORIZATION);
    if !crate::search_api::host_allowed(&headers)
        || !json
        || (!bearer && !crate::modules_api::same_origin(&headers))
    {
        return StatusCode::FORBIDDEN;
    }
    if !known(&key) {
        return StatusCode::NOT_FOUND;
    }
    if body.len() > MAX_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE;
    }
    if !serde_json::from_slice::<serde_json::Value>(&body).is_ok_and(|v| v.is_array()) {
        return StatusCode::BAD_REQUEST;
    }
    let Ok(text) = String::from_utf8(body.to_vec()) else {
        return StatusCode::BAD_REQUEST;
    };
    tokio::task::spawn_blocking(move || {
        let Some(user) = crate::auth::authenticate(&state, &headers) else {
            return StatusCode::UNAUTHORIZED;
        };
        let Ok(catalog) = state.catalog.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR;
        };
        match catalog.set_user_pref(user, &key, &text) {
            Ok(()) => StatusCode::NO_CONTENT,
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    })
    .await
    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}
