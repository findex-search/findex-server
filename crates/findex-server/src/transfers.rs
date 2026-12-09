//! Relay Transfers in flight: the Server asks a Device's live Session for a File's content and
//! hands the Agent's `TransferData` to the HTTP response that asked for it.
//! Design: <https://findex-search.github.io/transfers>.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use findex_proto::v1::agent_message;
use tokio::sync::mpsc;

/// What arrives for one Transfer.
#[derive(Debug)]
pub enum Event {
    /// The next chunk; `true` when it is the last.
    Data(Vec<u8>, bool),
    /// The Agent refused or failed: `TransferErrorCode` and its message.
    Error(i32, String),
}

/// Chunks buffered per Transfer. The Agent never has more than the window (4 chunks) in flight.
const BUFFERED: usize = 16;

/// Transfers waiting for Agent data, by `transfer_id`.
#[derive(Default)]
pub struct Transfers {
    next: AtomicU64,
    pending: Mutex<HashMap<u64, (i64, mpsc::Sender<Event>)>>,
}

impl Transfers {
    /// Registers a Transfer from `device`; its data arrives on the returned receiver.
    pub fn open(&self, device: i64) -> (u64, mpsc::Receiver<Event>) {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::channel(BUFFERED);
        if let Ok(mut p) = self.pending.lock() {
            p.insert(id, (device, tx));
        }
        (id, rx)
    }

    /// Forgets a Transfer (finished, failed or abandoned by the Client).
    pub fn close(&self, id: u64) {
        if let Ok(mut p) = self.pending.lock() {
            p.remove(&id);
        }
    }

    /// Hands a Transfer message from `device`'s Session to its waiting response. Messages for
    /// unknown Transfers, or for a Transfer another Device was asked for, are dropped.
    pub fn deliver(&self, device: i64, body: agent_message::Body) {
        let (id, event) = match body {
            agent_message::Body::TransferData(d) => (d.transfer_id, Event::Data(d.data, d.last)),
            agent_message::Body::TransferError(e) => {
                (e.transfer_id, Event::Error(e.code, e.message))
            }
            _ => return,
        };
        let Ok(mut p) = self.pending.lock() else {
            return;
        };
        let Some((owner, tx)) = p.get(&id) else {
            return;
        };
        if *owner != device {
            tracing::warn!(
                device,
                transfer = id,
                "transfer data from the wrong device: dropped"
            );
            return;
        }
        let done = !matches!(event, Event::Data(_, false));
        if tx.try_send(event).is_err() {
            // The Agent ignored the window, or the Client is gone: stop the Transfer.
            p.remove(&id);
            return;
        }
        if done {
            p.remove(&id);
        }
    }
}
