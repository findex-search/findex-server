//! Logged-in browser sessions (the `__Host-findex` cookie). Kept in memory and mirrored to a
//! file in the data directory, so a Server restart doesn't log everyone out. The file holds only
//! SHA-256 hashes of the session ids, never the ids themselves.
//!
//! Login sessions slide: one that is used again after [`RENEW_AFTER`] gets a fresh
//! [`LOGIN_SESSION_TTL`], so a Web UI opened at least once a month stays logged in.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;

use crate::auth::{hex, secret_hash, unhex};

/// How long a login session lasts after its last renewal (and the cookie's `Max-Age`).
pub const LOGIN_SESSION_TTL: Duration = Duration::from_hours(30 * 24);
/// A login session is renewed on use once it is older than this, so renewals (and file writes)
/// happen at most once a day per session.
const RENEW_AFTER: Duration = Duration::from_hours(24);

/// File name in the data directory.
pub const FILE: &str = "login-sessions";

/// Seconds since the Unix epoch.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One login session: its User and when it expires (Unix seconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LoginSession {
    user: i64,
    expires: u64,
}

/// Login sessions keyed by the SHA-256 hash of their id.
type Map = HashMap<Vec<u8>, LoginSession>;

/// Logged-in browser sessions, optionally persisted to a file.
#[derive(Default)]
pub struct LoginSessions {
    map: Mutex<Map>,
    /// Where they are persisted; `None` keeps them in memory only.
    file: Option<PathBuf>,
}

impl LoginSessions {
    /// Loads the login sessions persisted at `file` (none when it doesn't exist yet), and keeps
    /// it up to date from now on. An unreadable file only costs the logins: it is logged and
    /// replaced on the next login.
    #[must_use]
    pub fn load(file: PathBuf) -> Self {
        let map = match read(&file) {
            Ok(map) => map,
            Err(e) => {
                tracing::warn!(path = %file.display(), error = %e, "login sessions not restored");
                Map::new()
            }
        };
        tracing::info!(count = map.len(), "login sessions restored");
        Self {
            map: Mutex::new(map),
            file: Some(file),
        }
    }

    /// Starts a login session for `user` and returns its id (the cookie value).
    ///
    /// # Errors
    /// Randomness failures or a poisoned lock.
    pub fn start(&self, user: i64) -> anyhow::Result<String> {
        let id = hex(&crate::auth::random::<32>()?);
        let mut map = self
            .map
            .lock()
            .map_err(|_| anyhow::anyhow!("login sessions lock poisoned"))?;
        let now = now();
        map.retain(|_, s| s.expires > now);
        map.insert(
            secret_hash(&id),
            LoginSession {
                user,
                expires: now + LOGIN_SESSION_TTL.as_secs(),
            },
        );
        self.save(&map);
        Ok(id)
    }

    /// The User of a live login session.
    #[must_use]
    pub fn user(&self, id: &str) -> Option<i64> {
        let map = self.map.lock().ok()?;
        map.get(&secret_hash(id))
            .filter(|s| s.expires > now())
            .map(|s| s.user)
    }

    /// Renews a live login session that is older than [`RENEW_AFTER`]. True when it was renewed,
    /// so the caller sends the cookie again with a fresh `Max-Age`.
    pub fn renew(&self, id: &str) -> bool {
        let Ok(mut map) = self.map.lock() else {
            return false;
        };
        let now = now();
        let fresh = now + LOGIN_SESSION_TTL.as_secs();
        let Some(s) = map.get_mut(&secret_hash(id)) else {
            return false;
        };
        if s.expires <= now || fresh - s.expires < RENEW_AFTER.as_secs() {
            return false;
        }
        s.expires = fresh;
        self.save(&map);
        true
    }

    /// Ends a login session (logout).
    pub fn end(&self, id: &str) {
        if let Ok(mut map) = self.map.lock()
            && map.remove(&secret_hash(id)).is_some()
        {
            self.save(&map);
        }
    }

    /// Writes `map` to the file. A failure is logged: the login sessions still work until the
    /// next restart.
    fn save(&self, map: &Map) {
        let Some(file) = &self.file else {
            return;
        };
        if let Err(e) = write(file, map) {
            tracing::warn!(path = %file.display(), error = %e, "login sessions not saved");
        }
    }
}

/// Reads persisted login sessions: one `<hash hex> <user> <expires>` line each. Expired and
/// malformed lines are skipped.
fn read(file: &Path) -> anyhow::Result<Map> {
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", file.display())),
    };
    let now = now();
    Ok(text
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = unhex(parts.next()?).ok()?;
            let user = parts.next()?.parse().ok()?;
            let expires = parts.next()?.parse().ok()?;
            (hash.len() == 32 && expires > now).then_some((hash, LoginSession { user, expires }))
        })
        .collect())
}

/// Replaces the file atomically (temporary file, then rename), readable by the owner only.
fn write(file: &Path, map: &Map) -> anyhow::Result<()> {
    use std::fmt::Write as _;
    let mut text = String::new();
    for (hash, s) in map {
        let _ = writeln!(text, "{} {} {}", hex(hash), s.user, s.expires);
    }
    let tmp = file.with_extension("tmp");
    write_private(&tmp, text.as_bytes())?;
    std::fs::rename(&tmp, file).with_context(|| format!("replace {}", file.display()))
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("create {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh, empty directory for one test.
    fn temp_dir(name: &str) -> anyhow::Result<PathBuf> {
        let dir = std::env::temp_dir().join(format!(
            "findex-login-sessions-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn login_sessions_survive_a_restart() -> anyhow::Result<()> {
        let dir = temp_dir("restart")?;
        let file = dir.join(FILE);
        let id = LoginSessions::load(file.clone()).start(7)?;
        let restarted = LoginSessions::load(file.clone());
        assert_eq!(restarted.user(&id), Some(7));
        assert_eq!(restarted.user("not-a-session"), None);
        let stored = std::fs::read_to_string(&file)?;
        assert!(!stored.contains(&id), "only the hash is stored");
        restarted.end(&id);
        assert_eq!(LoginSessions::load(file).user(&id), None, "logout persists");
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn expired_and_malformed_lines_are_dropped() -> anyhow::Result<()> {
        let dir = temp_dir("expired")?;
        let file = dir.join(FILE);
        let live = hex(&[1u8; 32]);
        let expired = hex(&[2u8; 32]);
        let later = now() + 3600;
        std::fs::write(
            &file,
            format!("{live} 3 {later}\n{expired} 4 1\ngarbage\nabcd 5 {later}\n"),
        )?;
        let loaded = read(&file)?;
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            loaded.get(&vec![1u8; 32]),
            Some(&LoginSession {
                user: 3,
                expires: later
            })
        );
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn a_login_session_slides_at_most_once_a_day() -> anyhow::Result<()> {
        let sessions = LoginSessions::default();
        let id = sessions.start(1)?;
        assert!(
            !sessions.renew(&id),
            "a fresh login session needs no renewal"
        );
        if let Ok(mut map) = sessions.map.lock()
            && let Some(s) = map.get_mut(&secret_hash(&id))
        {
            s.expires = now() + 3600;
        }
        assert!(sessions.renew(&id), "an old login session is renewed");
        assert!(!sessions.renew(&id), "only once");
        assert!(!sessions.renew("unknown"));
        assert_eq!(sessions.user(&id), Some(1));
        Ok(())
    }
}
