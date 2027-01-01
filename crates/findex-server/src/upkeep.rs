//! Keeps the Catalog file small while the Server runs: trims the Change Log, which the Search
//! Engine needs for a moment only, and merges the write-ahead log. That one normally stays at a few
//! megabytes; when something reads the database for long while Agents sync, it grows until the disk
//! is full.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::AppState;

const EVERY: Duration = Duration::from_mins(2);
/// Merging blocks syncs for a moment, so only when the log is larger than this.
const MERGE_ABOVE: u64 = 512 << 20;

/// Records deleted at once, so an Agent's Batch never waits long for the Catalog.
const TRIM: u32 = 20_000;
/// Rounds of that per visit: far more than Agents add in the meantime, yet no lasting load when a
/// long history is there.
const TRIM_ROUNDS: usize = 20;

/// Deletes the Change Log records the Search Engine has applied.
fn trim(state: &AppState) {
    let applied = state.engine.read().last_seq();
    for _ in 0..TRIM_ROUNDS {
        let Ok(catalog) = state.catalog.lock() else {
            return;
        };
        match catalog.trim_change_log(applied, TRIM) {
            Ok(n) if n < TRIM as usize => return,
            Ok(_) => {}
            Err(e) => {
                tracing::error!(error = %e, "trimming the change log failed");
                return;
            }
        }
        drop(catalog);
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Does both from time to time, for as long as the Server runs.
pub async fn run(state: Arc<AppState>, data_dir: PathBuf) {
    let wal = data_dir.join("catalog.db-wal");
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let trimmed = Arc::clone(&state);
        let _ = tokio::task::spawn_blocking(move || trim(&trimmed)).await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use findex_proto::v1::{Batch, Change, EntryRecord, RawName, VolumeAnnounce, change};

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn add(state: &AppState, seq: u64) -> TestResult<()> {
        let mut c = state.catalog.lock().map_err(|_| "poisoned")?;
        let owner = c.ensure_user("alex")?;
        let device = match c.device_by_key(b"k")? {
            Some(d) => d.id,
            None => c.register_device(owner, "pc", b"k", 1)?,
        };
        let volume = VolumeAnnounce {
            volume_id: 1,
            ..VolumeAnnounce::default()
        };
        c.announce_volume(device, &volume)?;
        let file = EntryRecord {
            local_id: seq,
            name: Some(RawName {
                bytes: b"a.txt".to_vec(),
                encoding: 1,
            }),
            kind: 1,
            ..EntryRecord::default()
        };
        let batch = Batch {
            volume_id: 1,
            seq,
            changes: vec![Change {
                kind: Some(change::Kind::Upsert(file)),
            }],
            ..Batch::default()
        };
        c.apply_batch(device, &batch)?;
        Ok(())
    }

    #[test]
    fn only_records_the_engine_has_applied_are_trimmed() -> TestResult<()> {
        let dir = std::env::temp_dir().join(format!("findex-upkeep-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = AppState::open(&crate::Config {
            data_dir: dir.clone(),
        })?;
        let logged = || -> TestResult<Vec<i64>> {
            let c = state.catalog.lock().map_err(|_| "poisoned")?;
            Ok(c.changes_since(0, 10)?.iter().map(|r| r.seq).collect())
        };
        add(&state, 1)?;
        trim(&state);
        assert_eq!(logged()?, [1], "the engine hasn't seen it");
        {
            let c = state.catalog.lock().map_err(|_| "poisoned")?;
            state.engine.write().sync(&c)?;
        }
        add(&state, 2)?;
        trim(&state);
        assert_eq!(logged()?, [2], "the second one is still needed");
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
