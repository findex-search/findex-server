//! Keeps the Catalog's write-ahead log small. It normally stays at a few megabytes; when something
//! reads the database for long while Agents sync, it grows until the disk is full.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::AppState;

const EVERY: Duration = Duration::from_mins(2);
/// Merging blocks syncs for a moment, so only when the log is larger than this.
const MERGE_ABOVE: u64 = 512 << 20;

/// Checks the log from time to time, for as long as the Server runs.
pub async fn run(state: Arc<AppState>, data_dir: PathBuf) {
    let wal = data_dir.join("catalog.db-wal");
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let size = tokio::fs::metadata(&wal).await.map_or(0, |m| m.len());
        if size <= MERGE_ABOVE {
            continue;
        }
        let state = Arc::clone(&state);
        let merged = tokio::task::spawn_blocking(move || {
            let catalog = state.catalog.lock().ok()?;
            Some(catalog.merge_wal())
        })
        .await;
        let megabytes = size >> 20;
        match merged {
            Ok(Some(Ok(true))) => tracing::info!(megabytes, "write-ahead log merged"),
            Ok(Some(Ok(false))) => tracing::warn!(
                megabytes,
                "the write-ahead log keeps growing: something is reading the database for a long time"
            ),
            Ok(Some(Err(e))) => tracing::error!(error = %e, "merging the write-ahead log failed"),
            _ => {}
        }
    }
}
