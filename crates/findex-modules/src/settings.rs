//! Module Settings: the stored file per Module (`<file>.json` next to `<file>.wasm`), the full
//! schema (the Module's own Settings plus one `<listener>.bind` per TCP listener), and the
//! static checks the core runs before the Module's own `validate`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde_json::{Value, json};

use crate::{FieldError, Info, Setting, SettingKind, TextRules};

/// What the core stores for one Module.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Stored {
    /// Off until the owner enables it: a dropped-in file never runs unapproved.
    pub(crate) enabled: bool,
    /// Values the owner set; missing keys use the default.
    pub(crate) values: BTreeMap<String, String>,
    /// The permissions the owner approved (see [`permissions`]). A Module asking for anything
    /// not in here doesn't run.
    pub(crate) approved: Vec<String>,
}

impl Stored {
    pub(crate) fn path_for(wasm: &Path) -> PathBuf {
        wasm.with_extension("json")
    }

    /// Reads the file; a missing file means "disabled, all defaults".
    pub(crate) fn read(path: &Path) -> anyhow::Result<Self> {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Ok(Self::default());
        };
        let v: Value =
            serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        let values = v["settings"]
            .as_object()
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        let approved = v["approved"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|p| p.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            enabled: v["enabled"].as_bool().unwrap_or(false),
            values,
            approved,
        })
    }

    /// Writes the file atomically (unique temp file, flushed to disk, then renamed). Owner-only
    /// permissions on Unix, because secret Settings are stored in it.
    pub(crate) fn write(&self, path: &Path) -> anyhow::Result<()> {
        use std::io::Write as _;
        let body = json!({
            "enabled": self.enabled,
            "approved": self.approved,
            "settings": self.values,
        });
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let tmp = path.with_extension(format!("json.{}.{nanos}.tmp", std::process::id()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        file.write_all(&serde_json::to_vec_pretty(&body)?)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))
    }
}

/// The Setting holding the folders a Module may read.
pub(crate) const FOLDERS: &str = "folders";

/// What the Module asks for, one line per permission, in a stable order. The owner approves
/// exactly this list; a later version asking for anything else needs a new approval.
pub(crate) fn permissions(info: &Info) -> Vec<String> {
    let mut all: Vec<String> = info
        .http_routes
        .iter()
        .map(|r| format!("serve web requests at {r}"))
        .collect();
    all.extend(info.tcp_listeners.iter().map(|l| {
        format!(
            "accept TCP connections ({}, default {})",
            l.name, l.default_bind
        )
    }));
    if let Some(why) = &info.folders {
        all.push(format!("read the folders you pick: {why}"));
    }
    all
}

/// One printable line of at most `max` characters: no control characters (newlines, ANSI
/// escapes) that could fake or hide lines when shown to the owner.
fn plain(text: &str, max: usize) -> bool {
    text.chars().count() <= max && !text.chars().any(char::is_control)
}

/// Checks what a Module declares before anything of it is shown or approved: names, routes,
/// listeners and texts must be plain, so permission lines are unambiguous.
pub(crate) fn check_info(info: &Info) -> anyhow::Result<()> {
    let ident = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    anyhow::ensure!(
        ident(&info.name),
        "module name must be lower case, digits and -"
    );
    for r in &info.http_routes {
        let chars_ok = r.len() <= 200
            && r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~/-".contains(&b));
        anyhow::ensure!(
            chars_ok
                && r.starts_with('/')
                && !crate::RESERVED.contains(&r.as_str())
                && !r.starts_with("/api/")
                && !r.starts_with("/healthz/"),
            "module route {r:?} must be a plain path outside the core API"
        );
    }
    for l in &info.tcp_listeners {
        anyhow::ensure!(
            ident(&l.name),
            "listener name must be lower case, digits and -"
        );
        anyhow::ensure!(
            l.default_bind.parse::<std::net::SocketAddr>().is_ok(),
            "listener {} default address must be an IP address and port",
            l.name
        );
    }
    let texts = [&info.version, &info.description, &info.author, &info.link];
    anyhow::ensure!(
        texts.iter().all(|t| plain(t, 500))
            && info.folders.as_deref().is_none_or(|f| plain(f, 200)),
        "module texts must be single lines without control characters"
    );
    Ok(())
}

/// Folders a Module may never read, even if the owner picks them: the system's virtual
/// file systems, the root, and anything containing or inside the Server's data folder
/// (Catalog, keys, other Modules' secrets).
fn forbidden_folder(folder: &Path, data_dir: Option<&Path>) -> bool {
    let system = ["/", "/proc", "/sys", "/dev", "/run", "/boot", "/etc"]
        .iter()
        .any(|s| folder == Path::new(s));
    let data = data_dir.is_some_and(|d| folder.starts_with(d) || d.starts_with(folder));
    system || data
}

/// The approved folders: absolute paths, one per line, blank lines ignored.
pub(crate) fn folders(value: &str) -> Vec<&str> {
    value
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}

/// The Module's Settings plus the core-managed ones (listener addresses, folders).
pub(crate) fn schema(info: &Info) -> Vec<Setting> {
    let mut all = info.settings.clone();
    for l in &info.tcp_listeners {
        all.push(Setting {
            key: format!("{}.bind", l.name),
            label: format!("{} address", l.name.to_ascii_uppercase()),
            help: "IP address and port to listen on, such as 127.0.0.1:2121. Changes apply after a restart.".into(),
            kind: SettingKind::Text(TextRules {
                max_length: 100,
                required: true,
            }),
            default: l.default_bind.clone(),
            group: "Network".into(),
            enabled_when: None,
        });
    }
    if info.folders.is_some() {
        all.push(Setting {
            key: FOLDERS.into(),
            label: "Folders".into(),
            help: "Folders on the server this Module may read, one absolute path per line. They are mounted read-only; nothing else is visible. Changes apply to new requests.".into(),
            kind: SettingKind::Text(TextRules {
                max_length: 4000,
                required: false,
            }),
            default: String::new(),
            group: "Access".into(),
            enabled_when: None,
        });
    }
    all
}

/// Values with defaults filled in, for the Module and for listeners.
pub(crate) fn effective(
    schema: &[Setting],
    stored: &BTreeMap<String, String>,
) -> HashMap<String, String> {
    schema
        .iter()
        .map(|s| {
            let v = stored
                .get(&s.key)
                .cloned()
                .unwrap_or_else(|| s.default.clone());
            (s.key.clone(), v)
        })
        .collect()
}

fn check_one(s: &Setting, value: &str) -> Option<String> {
    let text = |r: &TextRules| {
        if r.required && value.is_empty() {
            Some("required".to_owned())
        } else if value.chars().count() > r.max_length as usize {
            Some(format!("at most {} characters", r.max_length))
        } else {
            None
        }
    };
    match &s.kind {
        SettingKind::Boolean => {
            (value != "true" && value != "false").then(|| "must be true or false".to_owned())
        }
        SettingKind::Integer((min, max)) => match value.parse::<i64>() {
            Ok(n) if (*min..=*max).contains(&n) => None,
            _ => Some(format!("a whole number from {min} to {max}")),
        },
        SettingKind::Text(r) | SettingKind::Secret(r) => text(r),
        SettingKind::Choice(choices) => (!choices.iter().any(|c| c.value == value)).then(|| {
            let names: Vec<&str> = choices.iter().map(|c| c.value.as_str()).collect();
            format!("one of: {}", names.join(", "))
        }),
    }
}

/// A problem with one picked folder: it must be absolute, exist and not be forbidden after
/// resolving symlinks.
pub(crate) fn check_folder(f: &str, data_dir: Option<&Path>) -> Option<String> {
    let p = Path::new(f);
    if !p.is_absolute() {
        return Some(format!("{f}: use an absolute path"));
    }
    let Ok(real) = p.canonicalize() else {
        return Some(format!("{f}: no such folder"));
    };
    let data = data_dir.and_then(|d| d.canonicalize().ok());
    if !real.is_dir() {
        Some(format!("{f}: no such folder"))
    } else if forbidden_folder(&real, data.as_deref()) {
        Some(format!("{f}: not allowed (system or findex data folder)"))
    } else {
        None
    }
}

/// Checks types and constraints, and refuses unknown keys. Listener addresses must parse.
pub(crate) fn check(
    schema: &[Setting],
    values: &BTreeMap<String, String>,
    data_dir: Option<&Path>,
) -> Vec<FieldError> {
    let mut errors: Vec<FieldError> = values
        .keys()
        .filter(|k| !schema.iter().any(|s| &s.key == *k))
        .map(|k| FieldError {
            key: k.clone(),
            message: "unknown setting".into(),
        })
        .collect();
    for s in schema {
        let Some(v) = values.get(&s.key) else {
            continue;
        };
        let problem = check_one(s, v)
            .or_else(|| {
                (s.key
                    .rsplit_once('.')
                    .is_some_and(|(_, last)| last == "bind")
                    && v.parse::<std::net::SocketAddr>().is_err())
                .then(|| "an IP address and port, such as 127.0.0.1:2121".to_owned())
            })
            .or_else(|| {
                (s.key == FOLDERS)
                    .then(|| {
                        folders(v)
                            .into_iter()
                            .find_map(|f| check_folder(f, data_dir))
                    })
                    .flatten()
            });
        if let Some(message) = problem {
            errors.push(FieldError {
                key: s.key.clone(),
                message,
            });
        }
    }
    errors
}

/// True for Settings whose stored value must never be shown again.
pub(crate) fn is_secret(s: &Setting) -> bool {
    matches!(s.kind, SettingKind::Secret(_))
}
