//! The lock around the Search Engine. Searches take from milliseconds to seconds and updates come
//! all the time, so neither may hold up the other for long: a search starts at once even while an
//! update waits for a slow one to finish, but only until that update has waited [`PATIENCE`].

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};

/// How long an update lets later searches go first. Longer than a Module's search may take, so
/// one slow search never blocks the next ones.
const PATIENCE: Duration = Duration::from_secs(10);

/// A read-write lock that favours readers for a limited time.
pub struct EngineLock<T> {
    inner: RwLock<T>,
    /// Updates that have run out of patience.
    urgent: AtomicUsize,
    patience: Duration,
}

impl<T> EngineLock<T> {
    pub(crate) fn new(value: T) -> Self {
        Self::with_patience(value, PATIENCE)
    }

    fn with_patience(value: T, patience: Duration) -> Self {
        Self {
            inner: RwLock::new(value),
            urgent: AtomicUsize::new(0),
            patience,
        }
    }

    /// For reading. Don't take it twice in one thread: the second may wait for an update that
    /// waits for the first.
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        if self.urgent.load(Ordering::Acquire) > 0 {
            self.inner.read() // queues behind the update
        } else {
            self.inner.read_recursive()
        }
    }

    /// For updates.
    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        if let Some(guard) = self.inner.try_write_for(self.patience) {
            return guard;
        }
        self.urgent.fetch_add(1, Ordering::AcqRel);
        let guard = self.inner.write();
        self.urgent.fetch_sub(1, Ordering::AcqRel);
        guard
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    #[test]
    fn a_search_starts_while_an_update_waits() {
        let lock = EngineLock::with_patience(0, Duration::from_secs(30));
        std::thread::scope(|s| {
            let slow = lock.read();
            s.spawn(|| *lock.write() += 1);
            std::thread::sleep(Duration::from_millis(100));
            let started = Instant::now();
            assert_eq!(*lock.read(), 0);
            assert!(started.elapsed() < Duration::from_secs(5));
            drop(slow);
        });
        assert_eq!(*lock.read(), 1);
    }

    #[test]
    fn overlapping_searches_never_starve_an_update() {
        let lock = EngineLock::with_patience(0, Duration::from_millis(50));
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            for i in 0..3 {
                let (lock, stop) = (&lock, &stop);
                s.spawn(move || {
                    std::thread::sleep(Duration::from_millis(i * 7));
                    while !stop.load(Ordering::Relaxed) {
                        let guard = lock.read();
                        std::thread::sleep(Duration::from_millis(20));
                        drop(guard);
                    }
                });
            }
            std::thread::sleep(Duration::from_millis(60));
            let started = Instant::now();
            *lock.write() += 1;
            stop.store(true, Ordering::Relaxed);
            assert!(started.elapsed() < Duration::from_secs(10));
        });
    }
}
