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
            push_allowed(&url, &allowed_hosts())?;
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(10)))
                .max_redirects(0)
                .build()
                .into();
            // UnifiedPush: the body is the message; the app only needs "wake".
            agent
                .post(&url)
                .send("wake")
                .map(|r| r.status().as_u16())
                .map_err(|e| e.to_string())
        })
        .await;
        match posted {
            Ok(Ok(code)) if (200..300).contains(&code) => {}
            other => {
                tracing::warn!(device, result = ?other, "wake-up push failed");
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

/// Push hosts the admin trusts on a private network (`FINDEX_PUSH_HOSTS`, comma-separated), e.g.
/// a self-hosted ntfy reached over a VPN.
fn allowed_hosts() -> Vec<String> {
    std::env::var("FINDEX_PUSH_HOSTS")
        .unwrap_or_default()
        .split(',')
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect()
}

/// Devices choose their push endpoint, so the Server must not become their way into its own
/// network: https only, never loopback, link-local (cloud metadata) or unspecified addresses, and
/// private addresses only for hosts the admin listed.
fn push_allowed(url: &str, allowed: &[String]) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("push endpoint must use https")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err("push endpoint must not carry credentials".into());
    }
    let host = authority
        .rsplit_once(':')
        .filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit()) && !authority.ends_with(']'))
        .map_or(authority, |(h, _)| h)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err("push endpoint has no host".into());
    }
    let trusted = allowed.contains(&host);
    let addrs: Vec<std::net::IpAddr> =
        std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 443))
            .map_err(|e| format!("push host doesn't resolve: {e}"))?
            .map(|a| a.ip())
            .collect();
    for ip in addrs {
        let v4 = match ip {
            std::net::IpAddr::V4(v) => Some(v),
            std::net::IpAddr::V6(v) => v.to_ipv4_mapped(),
        };
        let never = ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || v4.is_some_and(|v| v.is_link_local() || v.is_broadcast() || v.octets()[0] == 0)
            || matches!(ip, std::net::IpAddr::V6(v) if (v.segments()[0] & 0xffc0) == 0xfe80);
        if never {
            return Err(format!(
                "push endpoint resolves to a forbidden address ({ip})"
            ));
        }
        let private = v4.is_some_and(|v| {
            v.is_private() || (v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64)
        }) || matches!(ip, std::net::IpAddr::V6(v) if (v.segments()[0] & 0xfe00) == 0xfc00);
        if private && !trusted {
            return Err(format!(
                "push endpoint {host} is on a private network; list it in FINDEX_PUSH_HOSTS to allow it"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::push_allowed;

    #[test]
    fn refuses_endpoints_inside_the_servers_network() {
        assert!(
            push_allowed("http://ntfy.example/x", &[]).is_err(),
            "plain http"
        );
        assert!(push_allowed("https://127.0.0.1/x", &[]).is_err());
        assert!(
            push_allowed("https://127.0.0.1/x", &["127.0.0.1".into()]).is_err(),
            "never loopback"
        );
        assert!(push_allowed("https://169.254.169.254/latest", &[]).is_err());
        assert!(push_allowed("https://[::1]:8443/x", &[]).is_err());
        assert!(push_allowed("https://u:p@10.0.0.5/x", &[]).is_err());
        assert!(
            push_allowed("https://10.0.0.5/x", &[]).is_err(),
            "private, not listed"
        );
        assert!(
            push_allowed("https://100.100.1.2:443/x", &["100.100.1.2".into()]).is_ok(),
            "listed"
        );
        assert!(push_allowed("https://8.8.8.8/x", &[]).is_ok());
    }
}
