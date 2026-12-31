//! findex-server: Catalog, Agent sync endpoint, search API and the Module host.

pub mod auth;
mod content_api;
pub mod keys;
pub mod login_sessions;
pub mod modules;
mod modules_api;
mod prefs_api;
mod search_api;
mod sources_api;
pub mod sync_ws;
pub mod thumbs_api;
pub mod transfers;
pub mod wake;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::Context as _;
use axum::Router;
use axum::routing::get;
use ed25519_dalek::SigningKey;
use findex_catalog::Catalog;
use findex_engine::Engine;

/// Shared Server state.
pub struct AppState {
    /// The Catalog. One connection behind a mutex; used only from blocking tasks.
    pub catalog: Mutex<Catalog>,
    /// A second connection for reads (logins, Sources, preferences, lookups). SQLite in WAL mode
    /// lets it read while a sync writes, so requests never wait for a Batch to be applied.
    reader: Mutex<Catalog>,
    /// Signs every `ServerChallenge`.
    pub server_key: SigningKey,
    /// The Search Engine, synced from the Catalog after every Session message.
    /// Read it through [`AppState::search_engine`].
    pub engine: parking_lot::RwLock<Engine>,
    /// Logged-in browser sessions, persisted in the data directory.
    pub sessions: login_sessions::LoginSessions,
    /// The live Agent Session per Device (one at a time).
    pub live: sync_ws::LiveSessions,
    /// Relay Transfers waiting for Agent data.
    pub transfers: transfers::Transfers,
    /// Live Thumbnails: cache and requests waiting for Agents.
    pub thumbs: thumbs_api::Thumbs,
    /// Recent wake-ups of Devices (`UnifiedPush`).
    pub wakes: wake::Wakes,
    /// Installed Modules (set once right after start).
    modules: OnceLock<findex_modules::Modules>,
}

/// Server configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Folder for the Catalog and the Server Identity Key (a local disk, not a network share).
    pub data_dir: PathBuf,
}

impl AppState {
    /// The read connection. Use it for anything that doesn't write, so requests don't wait
    /// behind sync Batches holding [`AppState::catalog`].
    pub fn read(&self) -> Option<std::sync::MutexGuard<'_, Catalog>> {
        self.reader.lock().ok()
    }

    /// The Search Engine for reading. An update waiting for a slow search to finish doesn't hold
    /// up the searches after it (a plain read lock would queue them behind the update).
    pub fn search_engine(&self) -> parking_lot::RwLockReadGuard<'_, Engine> {
        self.engine.read_recursive()
    }

    /// Installed Modules; empty in safe mode.
    pub fn modules(&self) -> &findex_modules::Modules {
        static NONE: findex_modules::Modules = findex_modules::Modules::empty();
        self.modules.get().unwrap_or(&NONE)
    }

    /// Opens the Catalog and the Server Identity Key in `config.data_dir`, and loads the Modules
    /// in `<data_dir>/modules` (none when `FINDEX_SAFE_MODE=1`).
    ///
    /// # Errors
    /// I/O and Catalog errors.
    pub fn open(config: &Config) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(&config.data_dir)
            .with_context(|| format!("create {}", config.data_dir.display()))?;
        let path = config.data_dir.join("catalog.db");
        let catalog = Catalog::open(&path).context("open catalog")?;
        let reader = Catalog::open(&path).context("open catalog for reading")?;
        let server_key = keys::load_or_create(&config.data_dir)?;
        let engine = Engine::load(&catalog).context("load search engine")?;
        tracing::info!(
            entries = engine.len(),
            names = engine.distinct_names(),
            "search engine loaded"
        );
        let state = Arc::new(Self {
            catalog: Mutex::new(catalog),
            reader: Mutex::new(reader),
            server_key,
            engine: parking_lot::RwLock::new(engine),
            sessions: login_sessions::LoginSessions::load(
                config.data_dir.join(login_sessions::FILE),
            ),
            live: sync_ws::LiveSessions::default(),
            transfers: transfers::Transfers::default(),
            thumbs: thumbs_api::Thumbs::default(),
            wakes: wake::Wakes::default(),
            modules: OnceLock::new(),
        });
        if std::env::var("FINDEX_SAFE_MODE").is_ok_and(|v| v == "1") {
            tracing::warn!("safe mode: no Modules loaded");
        } else {
            let core: Arc<dyn findex_modules::Core> =
                Arc::new(modules::ServerCore(Arc::downgrade(&state)));
            let loaded = findex_modules::Modules::load_dir(
                &config.data_dir.join("modules"),
                &core,
                findex_modules::Limits::default(),
            )?;
            let _ = state.modules.set(loaded);
        }
        Ok(state)
    }
}

/// HTTP routes.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/v1/sync", get(sync_ws::handler))
        .route("/api/v1/search", get(search_api::handler))
        .route("/api/v1/login", axum::routing::post(auth::login))
        .route("/api/v1/logout", axum::routing::post(auth::logout))
        .route("/api/v1/tokens", axum::routing::post(auth::issue_token))
        .route("/api/v1/me", get(modules_api::me))
        .route("/api/v1/sources", get(sources_api::handler))
        .route(
            "/api/v1/prefs/{key}",
            get(prefs_api::get).put(prefs_api::put),
        )
        .route(
            "/api/v1/entries/{device}/{volume}/{local_id}/content",
            get(content_api::handler),
        )
        .route(
            "/api/v1/entries/{device}/{volume}/{local_id}/thumbnail",
            get(thumbs_api::handler),
        )
        .route(
            "/api/v1/sources/hidden",
            axum::routing::post(sources_api::set_hidden),
        )
        .route(
            "/api/v1/sources/{device}/{volume}",
            axum::routing::delete(sources_api::forget),
        )
        .route("/api/v1/modules", get(modules_api::list))
        .route(
            "/api/v1/modules/{name}/settings",
            axum::routing::put(modules_api::update),
        )
        .route(
            "/api/v1/modules/{name}/{action}",
            axum::routing::post(modules_api::set_enabled),
        )
        .route("/healthz", get(|| async { "ok" }))
        .fallback(modules::http)
        .with_state(state)
}
