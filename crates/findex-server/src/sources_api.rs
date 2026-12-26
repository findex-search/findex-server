//! `GET /api/v1/sources`: the caller's Devices (admins: everyone's) with owner, Availability and
//! Volumes, each with its Entry totals from the Search Engine. For the Settings page.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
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
            let catalog = state.read().ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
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
                            "hidden": v.hidden,
                            "volume_path": v.volume_path,
                            "index_roots": v.index_roots,
                            "properties": properties_json(&v.properties),
                            "last_synced_ns": v.last_synced_ns,
                        })
                    })
                    .collect();
                json!({
                    "id": d.id.0,
                    "name": d.name,
                    "owner": d.owner,
                    "availability": if state.live.is_online(d.id.0) { "online" } else { "offline" },
                    "state": shown_state(state.live.state(d.id.0), d.last_seen_ns),
                    "rate_bps": match state.live.state(d.id.0) {
                        crate::sync_ws::DeviceState::Sending(b) => Some(b * 8),
                        _ => None,
                    },
                    "revoked": d.revoked,
                    "created_ns": d.created_ns,
                    "last_seen_ns": d.last_seen_ns,
                    "last_synced_ns": d.volumes.iter().filter_map(|v| v.last_synced_ns).max(),
                    "volumes": volumes,
                })
            })
            .collect();
        Ok(Json(json!({ "admin": admin, "devices": devices })))
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
}

/// The Sources of `user` for Modules. Only the User's own Devices, admins included: the same
/// Devices a Module's Queries cover.
pub(crate) fn message(
    state: &AppState,
    user: i64,
) -> Result<findex_proto::v1::SourcesResponse, String> {
    use findex_proto::v1::{Availability, SourceDevice, SourceDisk, SourceVolume, SourcesResponse};
    let devices = state
        .read()
        .ok_or("catalog unavailable")?
        .sources(Some(user))
        .map_err(|e| {
            tracing::error!(error = %e, "listing sources for a module failed");
            "catalog error"
        })?;
    let counts = state
        .engine
        .read()
        .map_err(|_| "search engine unavailable")?
        .volume_counts();
    let devices = devices
        .into_iter()
        .map(|d| {
            let device = d.id.0;
            let volumes = d
                .volumes
                .into_iter()
                .map(|v| {
                    let c = counts
                        .get(&(device, v.volume_id))
                        .copied()
                        .unwrap_or_default();
                    SourceVolume {
                        volume_id: v.volume_id.to_string(),
                        mount_point: v.mount_point,
                        volume_path: v.volume_path.unwrap_or_default(),
                        index_roots: v.index_roots,
                        filesystem: v.filesystem.unwrap_or_default(),
                        capabilities: v.capabilities,
                        access_tier: v.access_tier.unwrap_or_default(),
                        hidden: v.hidden,
                        last_synced_ns: v.last_synced_ns,
                        reconciling: v.reconciling,
                        entries: c.items as u64,
                        folders: c.folders as u64,
                        size_bytes: c.size,
                        properties_reported_ns: v.announced_ns,
                        properties: v.properties,
                    }
                })
                .collect();
            SourceDevice {
                device_id: device.to_string(),
                name: d.name,
                owner: d.owner,
                platform: d.platform.unwrap_or_default(),
                agent_version: d.agent_version.unwrap_or_default(),
                availability: if state.live.is_online(device) {
                    Availability::Online
                } else {
                    Availability::Offline
                }
                .into(),
                state: shown_state(state.live.state(device), d.last_seen_ns).to_owned(),
                revoked: d.revoked,
                created_ns: d.created_ns,
                last_seen_ns: d.last_seen_ns,
                volumes,
                disks: d
                    .disks
                    .into_iter()
                    .map(|k| SourceDisk {
                        disk_id: k.disk_id,
                        volume_ids: k.volume_ids.iter().map(ToString::to_string).collect(),
                        reported_ns: k.reported_ns,
                        properties: k.properties,
                    })
                    .collect(),
            }
        })
        .collect();
    Ok(SourcesResponse {
        server_time_ns: now_ns(),
        devices,
    })
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// `POST /api/v1/sources/hidden` with `{"device_id", "volume_id", "hidden"}`: hides a Volume from
/// search (or shows it again). Allowed for the Device's owner and admins. Indexing itself is
/// decided by the Agent on that Device, not here.
pub async fn set_hidden(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> StatusCode {
    let json = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    let bearer = headers.contains_key(axum::http::header::AUTHORIZATION);
    // A cookie session must come from our own page: JSON forces a CORS preflight, Origin is checked.
    if !crate::search_api::host_allowed(&headers)
        || !json
        || (!bearer && !crate::modules_api::same_origin(&headers))
    {
        return StatusCode::FORBIDDEN;
    }
    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    let (Some(device), Some(volume), Some(hidden)) = (
        req.get("device_id").and_then(Value::as_i64),
        req.get("volume_id").and_then(Value::as_i64),
        req.get("hidden").and_then(Value::as_bool),
    ) else {
        return StatusCode::BAD_REQUEST;
    };
    tokio::task::spawn_blocking(move || {
        let Some(user) = crate::auth::authenticate(&state, &headers) else {
            return StatusCode::UNAUTHORIZED;
        };
        let Ok(catalog) = state.catalog.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR;
        };
        let device = findex_catalog::DeviceId(device);
        let allowed = catalog.is_admin(user).unwrap_or(false)
            || catalog.device_owner(device).ok().flatten() == Some(user);
        if !allowed {
            return StatusCode::FORBIDDEN;
        }
        match catalog.set_volume_hidden(device, volume, hidden) {
            Ok(true) => {}
            Ok(false) => return StatusCode::NOT_FOUND,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR,
        }
        let refreshed = state
            .engine
            .write()
            .map_err(|_| ())
            .and_then(|mut e| e.refresh_meta(&catalog).map_err(|_| ()));
        if refreshed.is_ok() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    })
    .await
    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// `DELETE /api/v1/sources/{device}/{volume}`: forgets a Volume. Its Entries, Volume Properties
/// and Change Log records leave the Catalog and the Search Engine, so stale Volumes (an old
/// Android id, a removed disk) disappear. Allowed for the Device's owner and admins. An Agent
/// that still announces the Volume brings it back on its next Session, as a fresh full sync.
pub async fn forget(
    State(state): State<Arc<AppState>>,
    Path((device, volume)): Path<(i64, i64)>,
    headers: HeaderMap,
) -> StatusCode {
    let bearer = headers.contains_key(axum::http::header::AUTHORIZATION);
    // A cookie session must come from our own page.
    if !crate::search_api::host_allowed(&headers)
        || (!bearer && !crate::modules_api::same_origin(&headers))
    {
        return StatusCode::FORBIDDEN;
    }
    tokio::task::spawn_blocking(move || {
        let Some(user) = crate::auth::authenticate(&state, &headers) else {
            return StatusCode::UNAUTHORIZED;
        };
        let Ok(mut catalog) = state.catalog.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR;
        };
        let device = findex_catalog::DeviceId(device);
        let allowed = catalog.is_admin(user).unwrap_or(false)
            || catalog.device_owner(device).ok().flatten() == Some(user);
        if !allowed {
            return StatusCode::FORBIDDEN;
        }
        match catalog.forget_volume(device, volume) {
            Ok(true) => {}
            Ok(false) => return StatusCode::NOT_FOUND,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR,
        }
        let dropped = state
            .engine
            .write()
            .map_err(|_| ())
            .and_then(|mut e| e.forget_volume(&catalog, device.0, volume).map_err(|_| ()));
        match dropped {
            Ok(entries) => {
                tracing::info!(device = device.0, volume, entries, user, "Volume forgotten");
                StatusCode::NO_CONTENT
            }
            Err(()) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    })
    .await
    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// Volume Properties as `{"key": {"type": "int", "value": 5}, …}`. The type travels with the
/// value so a client tells a whole `float` from an `int` and a `time` (Unix ns) from a count.
fn properties_json(props: &findex_catalog::Properties) -> Value {
    use findex_proto::v1::property_value::Kind;
    let map = props
        .iter()
        .filter_map(|(k, v)| {
            let (ty, value) = match v.kind.as_ref()? {
                Kind::Int(i) => ("int", json!(i)),
                Kind::Float(f) => ("float", json!(f)),
                Kind::Text(t) => ("text", json!(t)),
                Kind::Flag(b) => ("flag", json!(b)),
                Kind::TimeNs(t) => ("time", json!(t)),
            };
            Some((k.clone(), json!({ "type": ty, "value": value })))
        })
        .collect::<serde_json::Map<_, _>>();
    Value::Object(map)
}

/// Devices that check in periodically (phones) count as reachable this long after their last
/// connection: Android's 15-minute jobs can be deferred by Doze, so allow a few missed rounds.
const STANDBY: std::time::Duration = std::time::Duration::from_mins(45);

/// The live state, or `standby` for a Device that isn't connected but checked in recently.
fn shown_state(live: crate::sync_ws::DeviceState, last_seen_ns: Option<i64>) -> &'static str {
    if live != crate::sync_ws::DeviceState::Offline {
        return live.name();
    }
    let now = now_ns();
    let window = i64::try_from(STANDBY.as_nanos()).unwrap_or(i64::MAX);
    match last_seen_ns {
        Some(t) if now.saturating_sub(t) < window => "standby",
        _ => "offline",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_ws::DeviceState;

    #[test]
    fn properties_keep_their_type() {
        use findex_proto::v1::{PropertyValue, property_value::Kind};
        let mut p = findex_catalog::Properties::new();
        for (k, v) in [
            ("smart.temperature_c", Kind::Float(41.0)),
            ("partition.total_bytes", Kind::Int(1 << 40)),
            ("partition.label", Kind::Text("Data".into())),
            ("disk.trim", Kind::Flag(true)),
            ("fs.created_at", Kind::TimeNs(5)),
        ] {
            p.insert(k.into(), PropertyValue { kind: Some(v) });
        }
        let j = properties_json(&p);
        assert_eq!(
            j["smart.temperature_c"],
            json!({"type": "float", "value": 41.0})
        );
        assert_eq!(j["partition.total_bytes"]["value"], json!(1_u64 << 40));
        assert_eq!(j["disk.trim"]["type"], "flag");
        assert_eq!(j["fs.created_at"]["type"], "time");
    }

    #[test]
    fn standby_only_for_recent_check_ins() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(0));
        let minutes = |m: i64| now - m * 60 * 1_000_000_000;
        assert_eq!(
            shown_state(DeviceState::Offline, Some(minutes(20))),
            "standby"
        );
        assert_eq!(
            shown_state(DeviceState::Offline, Some(minutes(60))),
            "offline"
        );
        assert_eq!(shown_state(DeviceState::Offline, None), "offline");
        assert_eq!(shown_state(DeviceState::Syncing, None), "syncing");
    }

    #[test]
    fn modules_see_only_the_users_own_devices() -> Result<(), Box<dyn std::error::Error>> {
        use findex_proto::v1::{PropertyValue, VolumeAnnounce, property_value::Kind};
        let dir = std::env::temp_dir().join(format!("findex-srcmsg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = AppState::open(&crate::Config {
            data_dir: dir.clone(),
        })?;
        let (admin, sam) = {
            let c = state.catalog.lock().map_err(|_| "poisoned")?;
            let admin = c.ensure_user("alex")?; // first User: admin
            let sam = c.ensure_user("sam")?;
            c.register_device(admin, "pc", b"k-alex", 1)?;
            let phone = c.register_device(sam, "phone", b"k-sam", 1)?;
            c.set_agent_info(phone, "0.14.0", "android")?;
            let passed = PropertyValue {
                kind: Some(Kind::Flag(true)),
            };
            c.announce_volume(
                phone,
                &VolumeAnnounce {
                    volume_id: 5,
                    properties: [("smart.passed".to_owned(), passed)].into(),
                    ..VolumeAnnounce::default()
                },
            )?;
            (admin, sam)
        };
        let names = |user| -> Result<Vec<String>, String> {
            Ok(message(&state, user)?
                .devices
                .into_iter()
                .map(|d| d.name)
                .collect())
        };
        assert_eq!(names(admin)?, ["pc"]);
        assert_eq!(names(sam)?, ["phone"]);
        let reply = message(&state, sam)?;
        let d = &reply.devices[0];
        assert_eq!(
            (d.platform.as_str(), d.state.as_str()),
            ("android", "offline")
        );
        let v = &d.volumes[0];
        assert_eq!(v.volume_id, "5");
        assert!(v.properties.contains_key("smart.passed"));
        assert!(
            v.properties_reported_ns
                .is_some_and(|t| t <= reply.server_time_ns)
        );
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
