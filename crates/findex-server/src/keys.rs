//! The Server Identity Key: created once in the data directory, then reused.

use std::path::Path;

use anyhow::Context as _;
use ed25519_dalek::SigningKey;

const FILE: &str = "server-identity.key";

/// Loads the key from `data_dir`, creating it (owner-only permissions) on first start.
///
/// # Errors
/// I/O errors, or a key file of the wrong size.
pub fn load_or_create(data_dir: &Path) -> anyhow::Result<SigningKey> {
    let path = data_dir.join(FILE);
    if path.exists() {
        let bytes = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let secret: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("{} must be exactly 32 bytes", path.display()))?;
        return Ok(SigningKey::from_bytes(&secret));
    }
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("random source: {e}"))?;
    write_private(&path, &secret)?;
    tracing::info!(path = %path.display(), "created Server Identity Key");
    Ok(SigningKey::from_bytes(&secret))
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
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
