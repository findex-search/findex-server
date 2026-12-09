//! `GET /api/v1/sources`: the caller's Devices (admins: everyone's) with owner, Availability and
//! Volumes, each with its Entry totals from the Search Engine. For the Settings page.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};

use crate::AppState;

/// Lists Sources. Requires a login session or an API Token.
pub async fn handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    if !crate::search_api::host_allowed(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    tokio::task::spawn_blocking(move || {
        let user = crate::auth::authenticate(&state, &headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let (admin, devices) = {
            let catalog = state
                .catalog
                .lock()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let admin = catalog
                .is_admin(user)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let devices = catalog
                .sources((!admin).then_some(user))
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            (admin, devices)
        };
        let counts = state
            .engine
            .read()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .volume_counts();
        let devices: Vec<Value> = devices
            .into_iter()
            .map(|d| {
                let volumes: Vec<Value> = d
                    .volumes
                    .iter()
                    .map(|v| {
                        let c = counts
                            .get(&(d.id.0, v.volume_id))
                            .copied()
                            .unwrap_or_default();
                        json!({
                            "volume_id": v.volume_id,
                            "mount_point": v.mount_point,
                            "filesystem": v.filesystem,
                            "last_seq": v.last_seq,
                            "items": c.items,
                            "folders": c.folders,
                            "size": c.size,
                        })
                    })
                    .collect();
                json!({
                    "id": d.id.0,
                    "name": d.name,
                    "owner": d.owner,
                    "availability": if state.live.is_online(d.id.0) { "online" } else { "offline" },
                    "revoked": d.revoked,
                    "created_ns": d.created_ns,
                    "last_seen_ns": d.last_seen_ns,
                    "volumes": volumes,
                })
            })
            .collect();
        Ok(Json(json!({ "admin": admin, "devices": devices })))
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
}
