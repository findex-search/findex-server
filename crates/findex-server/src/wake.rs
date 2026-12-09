//! Waking a Device that isn't connected: a POST to its `UnifiedPush` endpoint (e.g. an ntfy topic),
//! then a short wait for it to connect. Phones register an endpoint; desktop Agents stay connected.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::AppState;

/// How long a request waits for a woken Device.
const WAIT: Duration = Duration::from_secs(25);
/// At most one wake-up per Device this often (a page of thumbnails mustn't send a push each).
const EVERY: Duration = Duration::from_secs(30);

/// Last wake-up per Device.
#[derive(Default)]
pub struct Wakes(std::sync::Mutex<std::collections::HashMap<i64, Instant>>);

/// True when the Device is connected now or after a wake-up; false when it can't be woken or
/// didn't connect in time.
pub async fn ensure_online(state: &Arc<AppState>, device: i64) -> bool {
    if state.live.is_online(device) {
        return true;
    }
    let s = Arc::clone(state);
    let endpoint = tokio::task::spawn_blocking(move || {
        s.catalog.lock().ok().and_then(|c| {
            c.push_endpoint(findex_catalog::DeviceId(device))
                .ok()
                .flatten()
        })
    })
    .await
    .ok()
    .flatten();
    let Some(url) = endpoint else {
        return false;
    };
    let send = state.wakes.0.lock().is_ok_and(|mut m| {
        let due = m.get(&device).is_none_or(|t| t.elapsed() >= EVERY);
        if due {
            m.insert(device, Instant::now());
        }
        due
    });
    if send {
        tracing::info!(device, "waking device through its push endpoint");
        let posted = tokio::task::spawn_blocking(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(10)))
                .build()
                .into();
            // UnifiedPush: the body is the message; the app only needs "wake".
            agent.post(&url).send("wake").map(|r| r.status().as_u16())
        })
        .await;
        match posted {
            Ok(Ok(code)) if (200..300).contains(&code) => {}
            other => {
                tracing::warn!(device, result = ?other.map(|r| r.map_err(|e| e.to_string())), "wake-up push failed");
                return false;
            }
        }
    }
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if state.live.is_online(device) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

/// Sends `msgs` to the Device; if its Session turned out to be dead, wakes it and tries once more.
pub async fn send_waking(
    state: &Arc<AppState>,
    device: i64,
    msgs: &[findex_proto::v1::ServerMessage],
) -> bool {
    let send_all = || msgs.iter().all(|m| state.live.send(device, m.clone()));
    if send_all() {
        return true;
    }
    !state.live.is_online(device) && ensure_online(state, device).await && send_all()
}
