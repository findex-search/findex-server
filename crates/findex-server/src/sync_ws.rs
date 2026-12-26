//! `GET /api/v1/sync`: one WebSocket per Agent Session, binary Protobuf frames
//! (`AgentMessage` in, `ServerMessage` out).

use std::sync::Arc;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use findex_proto::v1::{AgentMessage, ServerMessage, agent_message};
use findex_sync::{ServerSession, SessionError, fatal_error};
use prost::Message as _;

use crate::AppState;

/// The live Session of one Device: install nonce, session id, the signal that closes it, and
/// the queue of messages the Server sends it on its own (Transfer requests).
type Live = (
    Vec<u8>,
    u64,
    Arc<tokio::sync::Notify>,
    tokio::sync::mpsc::Sender<ServerMessage>,
);

/// One live Session per Device, keyed by Device id.
#[derive(Default)]
pub struct LiveSessions(
    std::sync::Mutex<std::collections::HashMap<i64, Live>>,
    std::sync::atomic::AtomicU64,
    std::sync::Mutex<std::collections::HashMap<i64, Activity>>,
);

/// What a connected Device is doing, for Sources ("Syncing", "Sending 53 Mbit/s").
#[derive(Debug, Default)]
struct Activity {
    /// A Reconcile is running (between `ReconcileBegin` and `ReconcileEnd`).
    reconciling: bool,
    last_batch: Option<std::time::Instant>,
    /// File bytes from this Device per second, in buckets of the last few seconds.
    sent: std::collections::VecDeque<(u64, u64)>,
}

/// A Device's state as Sources shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    Offline,
    Online,
    Syncing,
    /// Sending File content (bytes per second over the last seconds).
    Sending(u64),
}

impl DeviceState {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Online => "online",
            Self::Syncing => "syncing",
            Self::Sending(_) => "sending",
        }
    }
}

/// Window for the transfer rate, in seconds.
const RATE_WINDOW: u64 = 3;
/// Batches this recent still count as syncing.
const SYNC_RECENT: std::time::Duration = std::time::Duration::from_secs(10);

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Outcome of registering a freshly authenticated Session.
enum Claim {
    /// Registered; `Notify` fires when a newer Session of the same installation replaces it.
    Granted(u64, Arc<tokio::sync::Notify>),
    /// Another installation of this Device is connected: a clone.
    Clone,
}

impl LiveSessions {
    fn claim(
        &self,
        device: i64,
        install_nonce: &[u8],
        out: tokio::sync::mpsc::Sender<ServerMessage>,
    ) -> Claim {
        let id = self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Ok(mut map) = self.0.lock() else {
            return Claim::Clone;
        };
        if let Some((nonce, _, kick, _)) = map.get(&device) {
            if nonce.as_slice() != install_nonce {
                return Claim::Clone;
            }
            // Same installation reconnecting (e.g. after a network drop): close the old one.
            kick.notify_one();
        }
        let kick = Arc::new(tokio::sync::Notify::new());
        map.insert(device, (install_nonce.to_vec(), id, Arc::clone(&kick), out));
        Claim::Granted(id, kick)
    }

    fn release(&self, device: i64, session: u64) {
        if let Ok(mut map) = self.0.lock()
            && map.get(&device).is_some_and(|(_, id, _, _)| *id == session)
        {
            map.remove(&device);
            if let Ok(mut a) = self.2.lock() {
                a.remove(&device);
            }
        }
    }

    /// True when the Device has a live Session (its Entries can be transferred now).
    #[must_use]
    pub fn is_online(&self, device: i64) -> bool {
        self.0.lock().is_ok_and(|m| m.contains_key(&device))
    }

    /// Queues `msg` for `device`'s live Session. False when it is offline or its queue is full.
    /// A Session whose task is gone (the Device dropped off without closing) is forgotten, so the
    /// Device counts as offline (and can be woken) instead of busy.
    pub fn send(&self, device: i64, msg: ServerMessage) -> bool {
        let Ok(mut map) = self.0.lock() else {
            return false;
        };
        let result = match map.get(&device) {
            Some((_, _, _, out)) => out.try_send(msg),
            None => return false,
        };
        match result {
            Ok(()) => true,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                map.remove(&device);
                false
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => false,
        }
    }

    fn activity(&self, device: i64, f: impl FnOnce(&mut Activity)) {
        if let Ok(mut map) = self.2.lock() {
            f(map.entry(device).or_default());
        }
    }

    /// Notes an Agent message for the Device's state.
    pub(crate) fn note(&self, device: i64, body: Option<&agent_message::Body>) {
        match body {
            Some(agent_message::Body::Batch(_)) => {
                self.activity(device, |a| a.last_batch = Some(std::time::Instant::now()));
            }
            Some(agent_message::Body::ReconcileBegin(_)) => {
                self.activity(device, |a| a.reconciling = true);
            }
            Some(agent_message::Body::ReconcileEnd(_)) => {
                self.activity(device, |a| a.reconciling = false);
            }
            Some(agent_message::Body::TransferData(d)) => {
                let (sec, n) = (now_secs(), d.data.len() as u64);
                self.activity(device, |a| {
                    match a.sent.back_mut() {
                        Some((s, b)) if *s == sec => *b += n,
                        _ => a.sent.push_back((sec, n)),
                    }
                    while a.sent.front().is_some_and(|(s, _)| *s + RATE_WINDOW < sec) {
                        a.sent.pop_front();
                    }
                });
            }
            _ => {}
        }
    }

    /// Offline, online, syncing, or sending (with its rate).
    #[must_use]
    pub fn state(&self, device: i64) -> DeviceState {
        if !self.is_online(device) {
            return DeviceState::Offline;
        }
        let Ok(map) = self.2.lock() else {
            return DeviceState::Online;
        };
        let Some(a) = map.get(&device) else {
            return DeviceState::Online;
        };
        let sec = now_secs();
        let recent: u64 = a
            .sent
            .iter()
            .filter(|(s, _)| *s + RATE_WINDOW >= sec)
            .map(|(_, b)| b)
            .sum();
        if recent > 0 {
            return DeviceState::Sending(recent / RATE_WINDOW);
        }
        if a.reconciling || a.last_batch.is_some_and(|t| t.elapsed() < SYNC_RECENT) {
            return DeviceState::Syncing;
        }
        DeviceState::Online
    }

    /// Devices with a live Session.
    #[must_use]
    pub fn connected(&self) -> usize {
        self.0.lock().map_or(0, |m| m.len())
    }
}

/// Upgrades the request and runs the Session.
pub async fn handler(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> Response {
    ws.max_message_size(16 << 20)
        .on_upgrade(move |socket| async move {
            let mut claimed = None;
            if let Err(e) = run(socket, Arc::clone(&state), &mut claimed).await {
                tracing::info!(error = %e, "sync session ended");
            }
            // However the Session ended (a broken connection too), the Device is offline now.
            if let Some((device, id, _)) = claimed {
                state.live.release(device, id);
                let touched = tokio::task::spawn_blocking(move || {
                    let catalog = state.catalog.lock().ok()?;
                    catalog.touch_device(findex_catalog::DeviceId(device)).ok()
                })
                .await;
                if !matches!(touched, Ok(Some(()))) {
                    tracing::warn!(device, "couldn't record when the device was last seen");
                }
            }
        })
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

async fn send(socket: &mut WebSocket, msg: &ServerMessage) -> anyhow::Result<()> {
    socket
        .send(Message::Binary(msg.encode_to_vec().into()))
        .await?;
    Ok(())
}

/// How long a Session may stay silent before it counts as gone (Agents ping every 30–60 s; a
/// Reconcile sends a Batch at least every few thousand Entries).
const IDLE: std::time::Duration = std::time::Duration::from_secs(180);

/// A Session's claim on its Device's live slot: Device, session id, replaced-by-newer signal.
type Claimed = Option<(i64, u64, Arc<tokio::sync::Notify>)>;

/// Runs one Session. `claimed` is set once the Device is authenticated; the caller releases it.
async fn run(
    mut socket: WebSocket,
    state: Arc<AppState>,
    claimed: &mut Claimed,
) -> anyhow::Result<()> {
    let (session, challenge) = ServerSession::start(&state.server_key, env!("CARGO_PKG_VERSION"))?;
    send(&mut socket, &challenge).await?;
    let mut session = Some(session);
    let (out, mut outbox) = tokio::sync::mpsc::channel::<ServerMessage>(64);
    loop {
        // Agents send something (a ping at least) every minute; a connection silent for longer
        // is half-open (a sleeping laptop, a phone off Wi-Fi) and must stop counting as online.
        let recv = tokio::time::timeout(IDLE, socket.recv());
        let frame = match &*claimed {
            Some((_, _, kick)) => tokio::select! {
                f = recv => if let Ok(f) = f { f } else {
                    tracing::info!("no frame for {} s; dropping the session", IDLE.as_secs());
                    break Ok(());
                },
                () = kick.notified() => {
                    tracing::info!("replaced by a newer session of the same installation");
                    break Ok(());
                }
                Some(m) = outbox.recv() => {
                    send(&mut socket, &m).await?;
                    continue;
                }
            },
            None => match recv.await {
                Ok(f) => f,
                Err(_) => break Ok(()),
            },
        };
        let Some(frame) = frame else { break Ok(()) };
        let bytes = match frame? {
            Message::Binary(b) => b,
            Message::Close(_) => break Ok(()),
            // Ping/Pong are answered by axum; text frames are not part of the protocol.
            _ => continue,
        };
        let msg = AgentMessage::decode(bytes.as_ref())?;
        if let Some((device, _, _)) = &*claimed {
            state.live.note(*device, msg.body.as_ref());
        }
        // Transfer data goes straight to the response waiting for it, past the Catalog.
        if matches!(
            msg.body,
            Some(
                agent_message::Body::TransferData(_)
                    | agent_message::Body::TransferError(_)
                    | agent_message::Body::Thumbnail(_)
            )
        ) {
            match (msg.body, &*claimed) {
                (Some(agent_message::Body::Thumbnail(t)), Some((device, _, _))) => {
                    state.thumbs.deliver(*device, t);
                }
                (Some(body), Some((device, _, _))) => state.transfers.deliver(*device, body),
                _ => {}
            }
            continue;
        }
        let state_for_task = Arc::clone(&state);
        let s = session
            .take()
            .ok_or_else(|| anyhow::anyhow!("session lost"))?;
        let (s, result) =
            tokio::task::spawn_blocking(move || handle(&state_for_task, s, msg)).await?;
        let replies = match result {
            Ok(r) => r,
            Err(e) => break refuse(&mut socket, &e).await,
        };
        // First authenticated message: claim the Device's single live slot.
        if claimed.is_none()
            && let Some(device) = s.device()
        {
            match state.live.claim(device.0, s.install_nonce(), out.clone()) {
                Claim::Granted(id, kick) => *claimed = Some((device.0, id, kick)),
                Claim::Clone => {
                    tracing::warn!(
                        device = device.0,
                        "second installation connected with the same key: refused"
                    );
                    let e = SessionError::Unexpected(
                        "device already connected from another installation",
                    );
                    break refuse(&mut socket, &e).await;
                }
            }
        }
        for r in &replies {
            send(&mut socket, r).await?;
        }
        session = Some(s);
    }
}

/// Agent messages taking longer than this are logged with a breakdown.
const SLOW_MESSAGE: std::time::Duration = std::time::Duration::from_secs(2);

/// Runs one message through the Session and keeps the Search Engine current, on a blocking
/// thread (SQLite).
fn handle(
    state: &AppState,
    mut s: ServerSession,
    msg: AgentMessage,
) -> (ServerSession, Result<Vec<ServerMessage>, SessionError>) {
    let changes = match &msg.body {
        Some(findex_proto::v1::agent_message::Body::Batch(b)) => b.changes.len(),
        _ => 0,
    };
    let started = std::time::Instant::now();
    let result = match state.catalog.lock() {
        Ok(mut catalog) => {
            let locked = started.elapsed();
            let result = s.handle(&mut catalog, msg, now_ns());
            let applied = started.elapsed();
            if result.is_ok() {
                // Read the changes under the engine's read lock (searches keep running), then
                // apply them under a short write lock.
                let pending = state.engine.read().map_err(|_| ()).and_then(|e| {
                    e.pending(&catalog).map_err(|e| {
                        tracing::error!(error = %e, "search engine sync failed");
                    })
                });
                if let Ok(p) = pending
                    && let Ok(mut engine) = state.engine.write()
                {
                    engine.apply(p);
                }
            }
            let total = started.elapsed();
            if total > SLOW_MESSAGE {
                tracing::warn!(
                    changes,
                    lock_ms = locked.as_millis(),
                    apply_ms = applied.saturating_sub(locked).as_millis(),
                    engine_ms = total.saturating_sub(applied).as_millis(),
                    "slow agent message"
                );
            }
            result
        }
        Err(_) => Err(SessionError::Unexpected("catalog lock poisoned")),
    };
    (s, result)
}

async fn refuse(socket: &mut WebSocket, e: &SessionError) -> anyhow::Result<()> {
    tracing::warn!(error = %e, "refusing sync session");
    send(socket, &fatal_error(e)).await?;
    socket.send(Message::Close(None)).await?;
    Ok(())
}
