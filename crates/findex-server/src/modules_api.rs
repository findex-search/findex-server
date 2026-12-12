//! `/api/v1/modules`: the admin API behind the Web UI's Modules page. Only Users with the admin
//! role (D9) may use it, and only from a login session: API Tokens don't work here, because
//! they also travel over plaintext Module protocols (ETP). Requests must come from the same
//! origin (scheme-less `Origin` authority equal to `Host`, port included; `Sec-Fetch-Site` same-origin
//! or absent) with a JSON content type, so another site, even on the same host, can't post here.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use findex_modules::{Module, Setting, SettingKind};
use serde_json::{Value, json};

use crate::AppState;

/// True when the request comes from this origin: `Origin`, if sent, names exactly the `Host`
/// (port included), and the browser doesn't report a cross-site or same-site request.
pub(crate) fn same_origin(headers: &HeaderMap) -> bool {
    let get = |h: header::HeaderName| headers.get(h).and_then(|v| v.to_str().ok());
    let fetch_site_ok = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_none_or(|s| s == "same-origin" || s == "none");
    let origin_ok = match (get(header::ORIGIN), get(header::HOST)) {
        (None, _) => true,
        (Some(origin), Some(host)) => origin
            .split_once("://")
            .is_some_and(|(_, authority)| authority.eq_ignore_ascii_case(host)),
        (Some(_), None) => false,
    };
    fetch_site_ok && origin_ok
}

/// The admin's User id, or the response refusing the request: 403 for a foreign `Host` or
/// origin or a non-admin, 415 for a state change without a JSON content type, 401 without a
/// login session.
async fn admin(state: &Arc<AppState>, headers: &HeaderMap, changes: bool) -> Result<i64, Response> {
    if !crate::search_api::host_allowed(headers) || !same_origin(headers) {
        return Err(StatusCode::FORBIDDEN.into_response());
    }
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if changes && !json {
        // Forces a CORS preflight for any cross-origin attempt.
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response());
    }
    let state = Arc::clone(state);
    let headers = headers.clone();
    let checked = tokio::task::spawn_blocking(move || {
        let user = crate::auth::session_user(&state, &headers)?;
        let admin = state.read()?.is_admin(user).ok()?;
        Some((user, admin))
    })
    .await
    .ok()
    .flatten();
    match checked {
        None => Err(StatusCode::UNAUTHORIZED.into_response()),
        Some((_, false)) => Err(StatusCode::FORBIDDEN.into_response()),
        Some((user, true)) => Ok(user),
    }
}

fn kind(k: &SettingKind) -> Value {
    match k {
        SettingKind::Boolean => json!({"type": "boolean"}),
        SettingKind::Integer((min, max)) => json!({"type": "integer", "min": min, "max": max}),
        SettingKind::Text(r) => {
            json!({"type": "text", "max_length": r.max_length, "required": r.required})
        }
        SettingKind::Secret(r) => {
            json!({"type": "secret", "max_length": r.max_length, "required": r.required})
        }
        SettingKind::Choice(c) => json!({
            "type": "choice",
            "choices": c.iter().map(|c| json!({"value": c.value, "label": c.label})).collect::<Vec<_>>(),
        }),
    }
}

fn setting(s: &Setting, value: Option<&Option<String>>) -> Value {
    json!({
        "key": s.key,
        "label": s.label,
        "help": s.help,
        "kind": kind(&s.kind),
        "default": s.default,
        "group": s.group,
        "enabled_when": s.enabled_when,
        // Secrets are write-only: `null` here means "set or not, not shown".
        "value": value.cloned().flatten(),
    })
}

fn describe(m: &Module) -> Value {
    let i = m.info();
    let values: BTreeMap<String, Option<String>> = m.shown_values().into_iter().collect();
    json!({
        "name": i.name,
        "version": i.version,
        "description": i.description,
        "author": i.author,
        "link": i.link,
        "enabled": m.enabled(),
        // Enabling approves `permissions`; `unapproved` lists what a new version added.
        "permissions": m.permissions(),
        "unapproved": m.unapproved(),
        "http_routes": i.http_routes,
        "tcp_listeners": i.tcp_listeners.iter()
            .map(|l| json!({"name": l.name, "default_bind": l.default_bind}))
            .collect::<Vec<_>>(),
        "settings": m.schema().iter().map(|s| setting(s, values.get(&s.key))).collect::<Vec<_>>(),
    })
}

/// `GET /api/v1/me`: the logged-in User's name and whether the Web UI should offer
/// administration. 401 without a login. The Web UI asks on every load, so this is also where a
/// login session slides: when it is due for renewal, the cookie comes back with a fresh `Max-Age`.
pub async fn me(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !crate::search_api::host_allowed(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let found = tokio::task::spawn_blocking(move || {
        let user = crate::auth::authenticate(&state, &headers)?;
        let session = crate::auth::session_user(&state, &headers) == Some(user);
        let cookie = session
            .then(|| crate::auth::renewed_cookie(&state, &headers))
            .flatten();
        let catalog = state.read()?;
        let name = catalog.user_name(user).ok()??;
        let admin = catalog.is_admin(user).ok()?;
        Some((name, admin, session, cookie))
    })
    .await
    .ok()
    .flatten();
    match found {
        // Administration needs a login session; say so instead of offering it to a token.
        Some((name, admin, session, cookie)) => {
            let body = Json(json!({"user": name, "admin": admin && session}));
            match cookie {
                Some(c) => ([(header::SET_COOKIE, c)], body).into_response(),
                None => body.into_response(),
            }
        }
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// `GET /api/v1/modules`: installed Modules with their state and Settings.
pub async fn list(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = admin(&state, &headers, false).await {
        return r;
    }
    let all: Vec<Value> = state.modules().all().iter().map(|m| describe(m)).collect();
    Json(json!({ "modules": all })).into_response()
}

fn find(state: &AppState, name: &str) -> Result<Arc<Module>, Response> {
    state
        .modules()
        .get(name)
        .cloned()
        .ok_or_else(|| StatusCode::NOT_FOUND.into_response())
}

/// `POST /api/v1/modules/{name}/enable` and `…/disable`. Routes follow at once; TCP listeners
/// after a restart.
pub async fn set_enabled(
    State(state): State<Arc<AppState>>,
    Path((name, action)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let user = match admin(&state, &headers, true).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let on = match action.as_str() {
        "enable" => true,
        "disable" => false,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let module = match find(&state, &name) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let saving = Arc::clone(&module);
    match tokio::task::spawn_blocking(move || saving.set_enabled(on)).await {
        Ok(Ok(())) => {
            tracing::info!(user, module = name, enabled = on, "module state changed");
            Json(describe(&module)).into_response()
        }
        Ok(Err(e)) => {
            tracing::error!(
                module = name,
                error = format!("{e:#}"),
                "saving module state failed"
            );
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// `PUT /api/v1/modules/{name}/settings` with a JSON object of `key: "value"` pairs. 200 with
/// the Module when saved, 422 with `{"errors": [{"key", "message"}]}` otherwise.
pub async fn update(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Authorization first, so anonymous callers learn nothing from body errors.
    let user = match admin(&state, &headers, true).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Ok(body) = serde_json::from_slice::<BTreeMap<String, Value>>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let module = match find(&state, &name) {
        Ok(m) => m,
        Err(r) => return r,
    };
    // Values are strings; accept JSON booleans and numbers too, as the form sends them.
    let mut changes = BTreeMap::new();
    for (k, v) in body {
        let v = match v {
            Value::String(s) => s,
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            _ => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({"errors": [{"key": k, "message": "expected a text, number or true/false"}]})),
                )
                    .into_response();
            }
        };
        changes.insert(k, v);
    }
    match module.update(&changes).await {
        Ok(errors) if errors.is_empty() => {
            // Keys only: values may be secrets.
            tracing::info!(user, module = name, keys = ?changes.keys().collect::<Vec<_>>(), "module settings changed");
            Json(describe(&module)).into_response()
        }
        Ok(errors) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"errors": errors.iter()
                .map(|e| json!({"key": e.key, "message": e.message}))
                .collect::<Vec<_>>()})),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(
                module = name,
                error = format!("{e:#}"),
                "module settings update failed"
            );
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
