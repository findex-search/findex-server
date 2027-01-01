//! findex-server: the core server. Agent sync (`/api/v1/sync`), Catalog, search API, and the
//! Module host (Modules in `<data dir>/modules`, such as `compat-mcp` and `compat-etp`).
//!
//! Environment: `FINDEX_DATA_DIR` (default `./findex-data`), `FINDEX_HTTP_BIND` (default
//! `127.0.0.1:8480`), `FINDEX_SAFE_MODE=1` (start without Modules). Admin commands: see `admin`.

use anyhow::Context as _;

fn data_dir() -> std::path::PathBuf {
    std::env::var_os("FINDEX_DATA_DIR").map_or_else(|| "findex-data".into(), Into::into)
}

use findex_server::auth::hex;

const USAGE: &str = "usage: findex-server [key | add-user <name> [--admin] | add-token <user> <name> | enroll <user> <device> <url> | module ... | compact | healthcheck | --version]
compact: rebuilds the database without its history; only while no server runs on it.
Without a command it runs the server.";
/// What [`admin`] handles.
const COMMANDS: &[&str] = &["key", "add-user", "add-token", "enroll", "module"];

/// Enrollment codes expire after 15 minutes.
const ENROLLMENT_TTL_NS: i64 = 15 * 60 * 1_000_000_000;

fn random_secret() -> anyhow::Result<[u8; 32]> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("random source: {e}"))?;
    Ok(b)
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// Admin commands:
/// - `key`: print the Server Identity Key (public, hex) for `findex-agent pin`.
/// - `add-user <name> [--admin]`: create a User or reset its password; the password is read from
///   stdin. The first User is always admin (D9); `--admin` grants the role to another one.
/// - `add-token <user> <token-name>`: create an API Token for scripts; printed once.
/// - `enroll <user> <device-name> <server-ws-url>`: print a one-time Enrollment code (valid 15
///   minutes) for `findex-agent enroll`.
/// - `module list | enable <name> | disable <name> | set <name> <key> <value>`: manage installed
///   Modules (`.wasm` files in `<data dir>/modules`). Takes effect when the Server starts.
fn admin(args: &[String]) -> anyhow::Result<()> {
    let state = findex_server::AppState::open(&findex_server::Config {
        data_dir: data_dir(),
    })?;
    match args.first().map(String::as_str) {
        Some("key") => println!("{}", hex(&state.server_key.verifying_key().to_bytes())),
        Some("enroll") => {
            let [_, user, name, url] = args else {
                anyhow::bail!("usage: findex-server enroll <user> <device-name> <server-ws-url>");
            };
            let secret = hex(&random_secret()?);
            let catalog = state
                .catalog
                .lock()
                .map_err(|_| anyhow::anyhow!("catalog lock poisoned"))?;
            let user_id = catalog.ensure_user(user)?;
            let expires = now_ns().saturating_add(ENROLLMENT_TTL_NS);
            catalog.add_enrollment(
                user_id,
                name,
                &findex_server::auth::secret_hash(&secret),
                expires,
            )?;
            let key = hex(&state.server_key.verifying_key().to_bytes());
            // One line, QR-friendly. Valid once, for 15 minutes.
            println!("findex1|{url}|{key}|{secret}");
        }
        Some("add-user") => {
            let (name, grant) = match args {
                [_, name] => (name, false),
                [_, name, flag] if flag == "--admin" => (name, true),
                _ => anyhow::bail!(
                    "usage: findex-server add-user <name> [--admin]  (password on stdin)"
                ),
            };
            let mut password = String::new();
            std::io::stdin().read_line(&mut password)?;
            let password = password.trim_end_matches(['\r', '\n']);
            anyhow::ensure!(
                password.chars().count() >= 12,
                "use a password of at least 12 characters"
            );
            let hash = findex_server::auth::hash_password(password)?;
            let mut catalog = state
                .catalog
                .lock()
                .map_err(|_| anyhow::anyhow!("catalog lock poisoned"))?;
            let id = catalog.set_password(name, &hash)?;
            if grant {
                catalog.set_admin(id, true)?;
            }
            let role = if catalog.is_admin(id)? {
                "admin"
            } else {
                "user"
            };
            println!("password set for {name} ({role})");
        }
        Some("add-token") => {
            let [_, user, token_name] = args else {
                anyhow::bail!("usage: findex-server add-token <user> <token-name>");
            };
            let token = findex_server::auth::new_token()?;
            let catalog = state
                .catalog
                .lock()
                .map_err(|_| anyhow::anyhow!("catalog lock poisoned"))?;
            let user_id = catalog.ensure_user(user)?;
            catalog.add_api_token(
                user_id,
                token_name,
                &findex_server::auth::secret_hash(&token),
                now_ns(),
            )?;
            println!("{token}");
        }
        Some("module") => module_admin(&state, &args[1..])?,
        _ => anyhow::bail!("{USAGE}"),
    }
    Ok(())
}

fn module_admin(state: &findex_server::AppState, args: &[String]) -> anyhow::Result<()> {
    let modules = state.modules();
    let find = |name: &str| {
        modules
            .get(name)
            .with_context(|| format!("no module named {name} in the modules folder"))
    };
    match args {
        [cmd] if cmd == "list" => {
            for m in modules.all() {
                let i = m.info();
                let on = if m.enabled() { "enabled" } else { "disabled" };
                println!("{}\t{}\t{on}\t{}", i.name, i.version, i.description);
                for p in m.unapproved() {
                    println!("  needs approval (module enable): {p}");
                }
                for (key, value) in m.shown_values() {
                    println!("  {key} = {}", value.as_deref().unwrap_or("(secret)"));
                }
            }
        }
        [cmd, name] if cmd == "enable" || cmd == "disable" => {
            let module = find(name)?;
            if cmd == "enable" {
                println!("{name} may now:");
                for p in module.permissions() {
                    println!("  - {p}");
                }
            }
            module.set_enabled(cmd == "enable")?;
            println!("{name} {cmd}d; restart the server to apply");
        }
        [cmd, name, key, value] if cmd == "set" => {
            let changes = std::collections::BTreeMap::from([(key.clone(), value.clone())]);
            let errors = findex_modules::block_on(find(name)?.update(&changes))??;
            if let Some(e) = errors.first() {
                anyhow::bail!("{}: {}", e.key, e.message);
            }
            println!("{name}: {key} saved; restart the server to apply");
        }
        _ => anyhow::bail!(
            "usage: findex-server module list | enable <name> | disable <name> | set <name> <key> <value>"
        ),
    }
    Ok(())
}

/// `healthcheck`: exits 0 when the local Server answers `/healthz` (for container health
/// checks; opens no Catalog).
fn healthcheck() -> anyhow::Result<()> {
    use std::io::{Read as _, Write as _};
    let bind = std::env::var("FINDEX_HTTP_BIND").unwrap_or_else(|_| "127.0.0.1:8480".into());
    let port = bind.rsplit(':').next().unwrap_or("8480");
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let timeout = std::time::Duration::from_secs(3);
    let mut s = std::net::TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut reply = String::new();
    s.read_to_string(&mut reply)?;
    anyhow::ensure!(
        reply.starts_with("HTTP/1.1 200"),
        "unhealthy: {}",
        reply.lines().next().unwrap_or("")
    );
    Ok(())
}

/// `compact`: rebuilds the Catalog without its Change Log while no Server runs on it. The old file
/// stays as `catalog.db.old` for the owner to delete.
fn compact() -> anyhow::Result<()> {
    let path = data_dir().join("catalog.db");
    let started = std::time::Instant::now();
    println!("rebuilding {}", path.display());
    let r = findex_catalog::Catalog::rebuild(&path)?;
    for (table, rows) in &r.rows {
        println!("  {table}: {rows} rows");
    }
    println!(
        "done in {} s: {} MB before, {} MB now. The old file is {}",
        started.elapsed().as_secs(),
        r.bytes.0 >> 20,
        r.bytes.1 >> 20,
        r.old.display()
    );
    Ok(())
}

/// The answer to every request while the Server is still loading.
fn starting() -> axum::response::Response {
    use axum::response::IntoResponse as _;
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        [
            (axum::http::header::RETRY_AFTER, "10"),
            (axum::http::header::CONTENT_TYPE, "application/json"),
        ],
        r#"{"error":"The findex server is starting: loading the search index. Try again in a minute."}"#,
    )
        .into_response()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Logs go to stderr so command output (keys, results) stays machine-readable on stdout.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "healthcheck") {
        return healthcheck();
    }
    match args.first().map(String::as_str) {
        None => {}
        Some("--version" | "-V") => {
            println!("findex-server {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            return Ok(());
        }
        Some("compact") if args.len() == 1 => return compact(),
        // Checked before anything is opened: loading the index takes minutes and gigabytes.
        Some(c) if COMMANDS.contains(&c) => return admin(&args),
        Some(c) => anyhow::bail!("unknown command or option: {c}\n{USAGE}"),
    }
    let config = findex_server::Config {
        data_dir: data_dir(),
    };
    // Listen at once and answer 503 "starting" while the Catalog and the search index load
    // (minutes at tens of millions of Entries), instead of refusing connections: the web
    // proxy then shows a clear message rather than a bare 502.
    let http_bind = std::env::var("FINDEX_HTTP_BIND").unwrap_or_else(|_| "127.0.0.1:8480".into());
    let http = tokio::net::TcpListener::bind(&http_bind)
        .await
        .with_context(|| format!("bind {http_bind}"))?;
    tracing::info!(%http_bind, data_dir = %config.data_dir.display(), "listening; loading");
    let ready: std::sync::Arc<std::sync::OnceLock<axum::Router>> = std::sync::Arc::default();
    let app = {
        let ready = std::sync::Arc::clone(&ready);
        axum::Router::new().fallback(move |req: axum::extract::Request| {
            let ready = std::sync::Arc::clone(&ready);
            async move {
                use axum::response::IntoResponse as _;
                use tower::ServiceExt as _;
                match ready.get() {
                    Some(router) => router.clone().oneshot(req).await.into_response(),
                    None => starting(),
                }
            }
        })
    };
    let server = tokio::spawn(async move { axum::serve(http, app).await });
    let data = config.data_dir.clone();
    let state = tokio::task::spawn_blocking(move || findex_server::AppState::open(&config))
        .await
        .context("loading stopped")??;
    findex_server::modules::start_listeners(&state).await;
    tokio::spawn(findex_server::upkeep::run(
        std::sync::Arc::clone(&state),
        data,
    ));
    let _ = ready.set(findex_server::router(state));
    tracing::info!("ready");

    tokio::select! {
        r = server => r.context("http server task")?.context("http server stopped")?,
        r = tokio::signal::ctrl_c() => r.context("waiting for ctrl-c")?,
    }
    Ok(())
}
