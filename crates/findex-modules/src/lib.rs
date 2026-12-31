//! Module host: loads Modules (WebAssembly components implementing `wit/module.wit`) from a
//! folder and runs them inside the core, isolated.
//!
//! Isolation: a Module reaches only the `host` functions and a WASI context without network,
//! environment or arguments (stdout/stderr discarded); its only files are the folders the owner
//! approved, read-only. Everything a Module asks for (routes, listeners, folders) is a permission
//! the owner approves when enabling it. Each instance has memory, table
//! and instance caps. Calls run asynchronously under a wall-clock timeout: running guest code
//! yields every epoch tick and waiting in WASI (`sleep`, `poll`) is a future, so the core cancels
//! both when the budget runs out instead of losing a thread. A trap or timeout discards that
//! instance; the core logs it and keeps going. Each TCP connection gets its own instance; HTTP
//! requests share a small pool of instances.

mod host;
mod settings;

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use findex_proto::v1::{QueryRequest, QueryResponse, SourcesResponse};
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};

pub use host::bindings::findex::module::types::{
    Choice, FieldError, HttpRequest, HttpResponse, Info, Listener, Setting, SettingKind, TextRules,
};
use host::bindings::{Module as World, ModulePre as WorldPre};
use settings::Stored;

/// What a Module may ask the core for. Implemented by the Server.
pub trait Core: Send + Sync + 'static {
    /// Runs a Query as `user`; results cover only that User's Devices.
    ///
    /// # Errors
    /// A message for the Module when the Query can't be run.
    fn search(&self, user: i64, request: &QueryRequest) -> Result<QueryResponse, String>;
    /// Every Source `user` may access: the same Devices `search` covers.
    ///
    /// # Errors
    /// A message for the Module when the Catalog can't be read.
    fn sources(&self, user: i64) -> Result<SourcesResponse, String>;
    /// Checks a User name and one of that User's API Tokens; the User id on success.
    fn login(&self, user: &str, token: &str) -> Option<i64>;
}

/// Resource limits for every Module instance.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Linear memory cap per instance.
    pub memory_bytes: usize,
    /// Wall-clock budget for one call into a Module (host calls such as `search` included).
    pub call_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_bytes: 64 << 20,
            call_timeout: Duration::from_secs(10),
        }
    }
}

/// How often the epoch advances; running guest code yields to the host this often.
const TICK: Duration = Duration::from_millis(10);
/// Routes no Module may claim: the core API, health checks and the Web UI root.
pub(crate) const RESERVED: &[&str] = &["/", "/api", "/healthz"];

/// Runs `fut` to completion on a private single-thread runtime in a scoped thread, for callers
/// that aren't async (start-up, admin commands). Safe to call from inside another runtime.
///
/// # Errors
/// When the runtime can't be built or the thread panicked.
pub fn block_on<F: Future + Send>(fut: F) -> anyhow::Result<F::Output>
where
    F::Output: Send,
{
    std::thread::scope(|s| {
        s.spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            Ok(rt.block_on(fut))
        })
        .join()
        .map_err(|_| anyhow::anyhow!("module runtime thread panicked"))?
    })
}
/// Idle HTTP instances kept per Module.
const POOL: usize = 4;

/// Per-instance state the host functions see.
pub(crate) struct State {
    wasi: wasmtime_wasi::WasiCtx,
    table: ResourceTable,
    limits: StoreLimits,
    module: Arc<str>,
    settings: Arc<HashMap<String, String>>,
    core: Arc<dyn Core>,
    /// How long a `search` may keep the Module waiting.
    max_search: Duration,
    /// Caller handles this instance may use, mapped to User ids.
    callers: HashMap<u64, i64>,
    next_caller: u64,
}

impl State {
    fn new_caller(&mut self, user: i64) -> u64 {
        self.next_caller += 1;
        self.callers.insert(self.next_caller, user);
        self.next_caller
    }
}

/// One loaded Module.
pub struct Module {
    info: Info,
    /// The Module's Settings plus core-managed ones (listener addresses).
    schema: Vec<Setting>,
    /// The stored state file (`<file>.json`).
    path: PathBuf,
    stored: Mutex<Stored>,
    /// Effective values (defaults filled in); new instances take a snapshot.
    values: RwLock<Arc<HashMap<String, String>>>,
    pre: WorldPre<State>,
    engine: Engine,
    core: Arc<dyn Core>,
    limits: Limits,
    pool: Mutex<Vec<Instance>>,
    /// Bumped by every Settings or state change; instances from an older generation (old
    /// values, old folder mounts) are dropped instead of reused, and TCP connections close.
    generation: std::sync::atomic::AtomicU64,
}

/// A live instance with its own memory.
struct Instance {
    store: Store<State>,
    world: World,
    generation: u64,
}

impl std::fmt::Debug for Module {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Module")
            .field("name", &self.info.name)
            .finish_non_exhaustive()
    }
}

impl Module {
    /// What the Module declared at load time.
    #[must_use]
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// All Settings, including the core-managed listener addresses.
    #[must_use]
    pub fn schema(&self) -> &[Setting] {
        &self.schema
    }

    /// The effective value of `key` (the default when unset).
    #[must_use]
    pub fn value(&self, key: &str) -> Option<String> {
        self.values.read().ok().and_then(|v| v.get(key).cloned())
    }

    /// Values to show the owner: secrets are reported only as set or not (`None`).
    #[must_use]
    pub fn shown_values(&self) -> Vec<(String, Option<String>)> {
        let stored = self
            .stored
            .lock()
            .map(|s| s.values.clone())
            .unwrap_or_default();
        self.schema
            .iter()
            .map(|s| {
                let v = if settings::is_secret(s) {
                    None
                } else {
                    Some(
                        stored
                            .get(&s.key)
                            .cloned()
                            .unwrap_or_else(|| s.default.clone()),
                    )
                };
                (s.key.clone(), v)
            })
            .collect()
    }

    /// True when the owner enabled the Module and approved everything it asks for. Disabled
    /// Modules are loaded (so the Web UI can show them) but serve no routes or listeners.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.stored.lock().is_ok_and(|s| s.enabled) && self.unapproved().is_empty()
    }

    /// The permissions the Module asks for, one line each, as shown to the owner.
    #[must_use]
    pub fn permissions(&self) -> Vec<String> {
        settings::permissions(&self.info)
    }

    /// Permissions not yet approved by the owner. Non-empty for a new Module, and for an update
    /// asking for more than the approved version: it stays disabled until enabled again.
    #[must_use]
    pub fn unapproved(&self) -> Vec<String> {
        let approved = self
            .stored
            .lock()
            .map(|s| s.approved.clone())
            .unwrap_or_default();
        self.permissions()
            .into_iter()
            .filter(|p| !approved.contains(p))
            .collect()
    }

    /// Enables or disables the Module and saves it. Enabling approves every permission it asks
    /// for ([`Module::permissions`]): show them to the owner first. Routes follow at once;
    /// listeners after a restart.
    ///
    /// # Errors
    /// When the state file can't be written.
    pub fn set_enabled(&self, on: bool) -> anyhow::Result<()> {
        let mut stored = self
            .stored
            .lock()
            .map_err(|_| anyhow::anyhow!("module state lock poisoned"))?;
        let mut next = stored.clone();
        next.enabled = on;
        if on {
            next.approved = self.permissions();
        }
        next.write(&self.path)?;
        *stored = next;
        self.bump();
        Ok(())
    }

    /// Changes Settings: checks types and constraints of the changed values, then asks the
    /// Module (`validate`). On success the values are saved and apply to every instance created
    /// afterwards (open TCP connections keep theirs). Stored keys the Module no longer declares
    /// are dropped. Returns the problems per field; empty means saved.
    ///
    /// # Errors
    /// When the Module traps or times out, or the state file can't be written.
    pub async fn update(
        &self,
        changes: &BTreeMap<String, String>,
    ) -> anyhow::Result<Vec<FieldError>> {
        let errors = settings::check(&self.schema, changes, self.data_dir());
        if !errors.is_empty() {
            return Ok(errors);
        }
        let mut next = self
            .stored
            .lock()
            .map_err(|_| anyhow::anyhow!("module state lock poisoned"))?
            .clone();
        next.values
            .retain(|k, _| self.schema.iter().any(|s| &s.key == k));
        next.values
            .extend(changes.iter().map(|(k, v)| (k.clone(), v.clone())));
        let all = settings::effective(&self.schema, &next.values);
        let mut pairs: Vec<(String, String)> = all.clone().into_iter().collect();
        pairs.sort();
        // Guest code runs without holding the state lock.
        let mut inst = self.instantiate(false).await?;
        let errors = self
            .call(inst.world.call_validate(&mut inst.store, &pairs))
            .await?;
        if !errors.is_empty() {
            return Ok(errors);
        }
        let mut stored = self
            .stored
            .lock()
            .map_err(|_| anyhow::anyhow!("module state lock poisoned"))?;
        next.enabled = stored.enabled; // may have changed meanwhile
        next.approved.clone_from(&stored.approved);
        next.write(&self.path)?;
        *stored = next;
        if let Ok(mut v) = self.values.write() {
            *v = Arc::new(all);
        }
        self.bump();
        Ok(Vec::new())
    }

    /// Awaits one call into the Module under the time budget.
    async fn call<T>(&self, fut: impl Future<Output = wasmtime::Result<T>>) -> anyhow::Result<T> {
        match tokio::time::timeout(self.limits.call_timeout, fut).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => {
                Err(anyhow::Error::from(e).context(format!("module {} trapped", self.info.name)))
            }
            Err(_) => Err(anyhow::anyhow!(
                "module {} exceeded its {:?} time budget",
                self.info.name,
                self.limits.call_timeout
            )),
        }
    }

    /// The folder no Module may read into: the Server's data folder when Modules live in
    /// `<data dir>/modules`, otherwise the Modules folder itself.
    fn data_dir(&self) -> Option<&Path> {
        let modules = self.path.parent()?;
        if modules.file_name().is_some_and(|n| n == "modules") {
            modules.parent()
        } else {
            Some(modules)
        }
    }

    /// Invalidates every live instance: pooled ones are dropped, busy ones aren't re-pooled.
    fn bump(&self) {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut p) = self.pool.lock() {
            p.clear();
        }
    }

    fn current(&self, inst: &Instance) -> bool {
        inst.generation == self.generation.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The WASI context: with `mount`, the approved folders of an enabled Module, read-only, at
    /// `/folders/<n>`; nothing else, ever. Only request and connection instances mount; `info`
    /// and `validate` run without files.
    fn wasi(&self, mount: bool) -> wasmtime_wasi::WasiCtx {
        let mut builder = wasmtime_wasi::WasiCtx::builder();
        if mount && self.info.folders.is_some() && self.enabled() {
            let value = self.value(settings::FOLDERS).unwrap_or_default();
            for (i, dir) in settings::folders(&value).into_iter().enumerate() {
                // Checked again at mount time: a symlink may have been retargeted since.
                if let Some(problem) = settings::check_folder(dir, self.data_dir()) {
                    tracing::warn!(module = self.info.name, problem, "folder not mounted");
                    continue;
                }
                if let Err(e) = builder.preopened_dir(
                    dir,
                    format!("/folders/{}", i + 1),
                    wasmtime_wasi::FsPerms::ReadOnly,
                ) {
                    // A folder removed since it was approved: the others still work.
                    tracing::warn!(module = self.info.name, folder = dir, error = %e, "folder not mounted");
                }
            }
        }
        builder.build()
    }

    async fn instantiate(&self, mount: bool) -> anyhow::Result<Instance> {
        let generation = self.generation.load(std::sync::atomic::Ordering::SeqCst);
        let state = State {
            wasi: self.wasi(mount),
            table: ResourceTable::new(),
            limits: StoreLimitsBuilder::new()
                .memory_size(self.limits.memory_bytes)
                .memories(4)
                .tables(16)
                .table_elements(100_000)
                .instances(64) // a component is several core instances
                .trap_on_grow_failure(true)
                .build(),
            module: Arc::from(self.info.name.as_str()),
            settings: self
                .values
                .read()
                .map(|v| Arc::clone(&v))
                .unwrap_or_default(),
            core: Arc::clone(&self.core),
            // Leaves the Module a fifth of its budget to write the answer.
            max_search: self.limits.call_timeout.mul_f32(0.8),
            callers: HashMap::new(),
            next_caller: 0,
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        // Yield to the executor every tick, so the call timeout can cancel busy guest code.
        store.epoch_deadline_async_yield_and_update(1);
        let world = self.call(self.pre.instantiate_async(&mut store)).await?;
        Ok(Instance {
            store,
            world,
            generation,
        })
    }

    /// Handles an HTTP request on one of the Module's routes. `user` is the authenticated User,
    /// if any. A trapped or timed-out instance is discarded.
    ///
    /// # Errors
    /// When the Module traps, times out or can't be instantiated.
    pub async fn handle_http(
        &self,
        mut req: HttpRequest,
        user: Option<i64>,
    ) -> anyhow::Result<HttpResponse> {
        let pooled = self.pool.lock().ok().and_then(|mut p| p.pop());
        let mut inst = match pooled {
            Some(i) => i,
            None => self.instantiate(true).await?,
        };
        inst.store.data_mut().callers.clear();
        req.caller = user.map(|u| inst.store.data_mut().new_caller(u));
        let reply = self
            .call(inst.world.call_handle_http(&mut inst.store, &req))
            .await?;
        inst.store.data_mut().callers.clear();
        if self.current(&inst)
            && let Ok(mut p) = self.pool.lock()
            && p.len() < POOL
        {
            p.push(inst);
        }
        Ok(reply)
    }

    /// A new TCP connection on `listener`, with its own instance. Returns the connection and
    /// the greeting to send.
    ///
    /// # Errors
    /// When the Module traps, times out or can't be instantiated.
    pub async fn tcp_open(
        self: &Arc<Self>,
        listener: &str,
    ) -> anyhow::Result<(TcpConnection, TcpOutput)> {
        let mut inst = self.instantiate(true).await?;
        let out = self
            .call(inst.world.call_tcp_open(&mut inst.store, listener))
            .await?;
        Ok((
            TcpConnection {
                module: Arc::clone(self),
                inst,
            },
            TcpOutput {
                data: out.data,
                close: out.close,
            },
        ))
    }
}

/// Bytes to send on a TCP connection, and whether to close it afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpOutput {
    /// Bytes to send.
    pub data: Vec<u8>,
    /// Close after sending.
    pub close: bool,
}

/// One TCP connection's instance.
pub struct TcpConnection {
    module: Arc<Module>,
    inst: Instance,
}

impl std::fmt::Debug for TcpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpConnection")
            .field("module", &self.module.info.name)
            .finish_non_exhaustive()
    }
}

impl TcpConnection {
    /// Passes received bytes to the Module.
    ///
    /// # Errors
    /// When the Module traps or times out; the connection must then be closed.
    pub async fn receive(&mut self, data: &[u8]) -> anyhow::Result<TcpOutput> {
        let module = Arc::clone(&self.module);
        // Settings, folders or approval changed: the connection's instance is outdated.
        anyhow::ensure!(
            module.current(&self.inst),
            "module {} changed; connection closed",
            module.info.name
        );
        let out = module
            .call(self.inst.world.call_tcp_receive(&mut self.inst.store, data))
            .await?;
        Ok(TcpOutput {
            data: out.data,
            close: out.close,
        })
    }
}

/// All loaded Modules.
#[derive(Debug, Default)]
pub struct Modules {
    modules: Vec<Arc<Module>>,
}

impl Modules {
    /// No Modules (safe mode).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            modules: Vec::new(),
        }
    }

    /// The loaded Modules.
    #[must_use]
    pub fn all(&self) -> &[Arc<Module>] {
        &self.modules
    }

    /// The enabled Module serving HTTP `path`, if any.
    #[must_use]
    pub fn for_route(&self, path: &str) -> Option<&Arc<Module>> {
        self.modules
            .iter()
            .find(|m| m.enabled() && m.info.http_routes.iter().any(|r| r == path))
    }

    /// The Module called `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Arc<Module>> {
        self.modules.iter().find(|m| m.info.name == name)
    }

    /// Loads every `*.wasm` in `dir` (a missing folder means no Modules). The state of
    /// `name.wasm` (enabled, Settings) is kept in `name.json` next to it. Loading compiles the
    /// Module and calls its `info` (sandboxed, under the time budget) even when it's disabled;
    /// a disabled Module serves nothing. A Module that fails to load, or reuses another's name or
    /// route, is logged and skipped; it never stops the core. Not async: runs on its own thread.
    ///
    /// # Errors
    /// When the runtime can't be set up.
    pub fn load_dir(dir: &Path, core: &Arc<dyn Core>, limits: Limits) -> anyhow::Result<Self> {
        block_on(Self::load_dir_async(dir, core, limits))?
    }

    async fn load_dir_async(
        dir: &Path,
        core: &Arc<dyn Core>,
        limits: Limits,
    ) -> anyhow::Result<Self> {
        let engine = new_engine()?;
        let mut modules: Vec<Arc<Module>> = Vec::new();
        let Ok(read) = std::fs::read_dir(dir) else {
            return Ok(Self::default());
        };
        let mut paths: Vec<_> = read
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "wasm"))
            .collect();
        paths.sort();
        let mut loaded = Vec::new();
        for path in paths {
            match load_one(&engine, &path, Arc::clone(core), limits).await {
                Ok(m) => loaded.push((path, m)),
                Err(e) => {
                    tracing::error!(path = %path.display(), error = format!("{e:#}"), "module failed to load");
                }
            }
        }
        // Enabled Modules first, so a dropped-in file can't displace an approved Module by
        // claiming its name or route.
        loaded.sort_by_key(|(_, m)| !m.enabled());
        for (path, m) in loaded {
            if modules.iter().any(|o| o.info.name == m.info.name) {
                tracing::error!(path = %path.display(), name = m.info.name, "duplicate module name, skipped");
            } else if modules.iter().any(|o| {
                o.info
                    .http_routes
                    .iter()
                    .any(|r| m.info.http_routes.contains(r))
            }) {
                tracing::error!(path = %path.display(), name = m.info.name, "route already used by another module, skipped");
            } else {
                tracing::info!(name = m.info.name, version = m.info.version, path = %path.display(), "module loaded");
                modules.push(Arc::new(m));
            }
        }
        Ok(Self { modules })
    }
}

fn new_engine() -> anyhow::Result<Engine> {
    let mut config = Config::new();
    config.epoch_interruption(true);
    let engine = Engine::new(&config)?;
    // Advances the epoch so call budgets expire. The thread holds only a weak handle and ends
    // with the engine.
    let weak = engine.weak();
    std::thread::Builder::new()
        .name("module-epoch".into())
        .spawn(move || {
            while let Some(engine) = weak.upgrade() {
                engine.increment_epoch();
                drop(engine);
                std::thread::sleep(TICK);
            }
        })?;
    Ok(engine)
}

async fn load_one(
    engine: &Engine,
    path: &Path,
    core: Arc<dyn Core>,
    limits: Limits,
) -> anyhow::Result<Module> {
    let component = Component::from_file(engine, path)?;
    let mut linker: Linker<State> = Linker::new(engine);
    wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
    World::add_to_linker::<State, wasmtime::component::HasSelf<State>>(&mut linker, |s| s)?;
    let pre = WorldPre::new(linker.instantiate_pre(&component)?)?;
    let stored = Stored::read(&Stored::path_for(path))?;
    let mut module = Module {
        info: Info {
            name: String::new(),
            version: String::new(),
            description: String::new(),
            author: String::new(),
            link: String::new(),
            http_routes: Vec::new(),
            tcp_listeners: Vec::new(),
            settings: Vec::new(),
            folders: None,
        },
        schema: Vec::new(),
        path: Stored::path_for(path),
        stored: Mutex::new(stored),
        values: RwLock::new(Arc::new(HashMap::new())),
        pre,
        engine: engine.clone(),
        core,
        limits,
        pool: Mutex::new(Vec::new()),
        generation: std::sync::atomic::AtomicU64::new(0),
    };
    let mut inst = module.instantiate(false).await?;
    module.info = module.call(inst.world.call_info(&mut inst.store)).await?;
    settings::check_info(&module.info)?;
    module.schema = settings::schema(&module.info);
    anyhow::ensure!(
        module
            .info
            .settings
            .iter()
            .all(|s| s.key != settings::FOLDERS
                && s.key
                    .rsplit_once('.')
                    .is_none_or(|(_, last)| last != "bind")),
        "setting keys `folders` and `*.bind` are reserved for the core"
    );
    // Approvals of permissions the Module no longer asks for lapse: asking again needs a new one.
    let asked = settings::permissions(&module.info);
    if let Ok(mut s) = module.stored.lock() {
        s.approved.retain(|p| asked.contains(p));
    }
    let stored = module
        .stored
        .lock()
        .map(|s| s.values.clone())
        .unwrap_or_default();
    let errors = settings::check(&module.schema, &stored, module.data_dir());
    if !errors.is_empty() {
        tracing::warn!(
            module = module.info.name,
            ?errors,
            "stored settings invalid, using defaults for them"
        );
    }
    let usable: BTreeMap<String, String> = stored
        .into_iter()
        .filter(|(k, _)| !errors.iter().any(|e| &e.key == k))
        .collect();
    module.values = RwLock::new(Arc::new(settings::effective(&module.schema, &usable)));
    Ok(module)
}

#[cfg(test)]
mod tests;
