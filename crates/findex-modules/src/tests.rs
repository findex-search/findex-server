//! Runs the test-only `test-misbehave` Module (built by `scripts/build-modules.sh`) to prove the
//! isolation guarantees: panics, endless loops and memory exhaustion end only the instance.

use std::time::Instant;

use super::*;

struct NoCore;

impl Core for NoCore {
    fn search(&self, _: i64, _: &QueryRequest) -> Result<QueryResponse, String> {
        Ok(QueryResponse::default())
    }
    fn sources(&self, _: i64) -> Result<SourcesResponse, String> {
        Ok(SourcesResponse::default())
    }
    fn login(&self, _: &str, _: &str) -> Option<i64> {
        None
    }
}

/// A fresh folder holding a copy of the test Module.
fn module_dir(test: &str) -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "../../target".into());
    let wasm = Path::new(&target).join("wasm32-wasip2/release/test_misbehave.wasm");
    assert!(
        wasm.exists(),
        "{} missing: run scripts/build-modules.sh first",
        wasm.display()
    );
    let dir = std::env::temp_dir().join(format!("findex-modules-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    std::fs::copy(&wasm, dir.join("misbehave.wasm")).unwrap_or_else(|e| panic!("{e}"));
    dir
}

fn load(dir: &Path) -> Modules {
    let core: Arc<dyn Core> = Arc::new(NoCore);
    let limits = Limits {
        memory_bytes: 16 << 20,
        call_timeout: Duration::from_millis(300),
    };
    // Load once directly so a load error fails the test with its message (load_dir only logs).
    let engine = new_engine().unwrap_or_else(|e| panic!("{e:#}"));
    block_on(load_one(
        &engine,
        &dir.join("misbehave.wasm"),
        Arc::clone(&core),
        limits,
    ))
    .and_then(|r| r)
    .unwrap_or_else(|e| panic!("{e:#}"));
    Modules::load_dir(dir, &core, limits).unwrap_or_else(|e| panic!("{e:#}"))
}

fn get(m: &Module, path: &str, user: Option<i64>) -> anyhow::Result<HttpResponse> {
    block_on(m.handle_http(
        HttpRequest {
            method: "GET".into(),
            path: path.into(),
            query: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
            caller: None,
        },
        user,
    ))?
}

#[test]
fn dropped_in_modules_start_disabled_and_settings_persist() -> anyhow::Result<()> {
    let dir = module_dir("settings");
    let modules = load(&dir);
    let m = modules
        .get("test-misbehave")
        .ok_or_else(|| anyhow::anyhow!("not loaded"))?;
    assert!(!m.enabled());
    assert!(
        modules.for_route("/test/ok").is_none(),
        "disabled Modules serve nothing"
    );
    m.set_enabled(true)?;
    assert!(modules.for_route("/test/ok").is_some());
    assert_eq!(get(m, "/test/ok", None)?.body, b"42");

    let set =
        |k: &str, v: &str| block_on(m.update(&BTreeMap::from([(k.to_owned(), v.to_owned())])))?;
    assert_eq!(
        set("greeting", "200")?[0].message,
        "a whole number from 0 to 100"
    );
    assert_eq!(set("greeting", "13")?[0].message, "unlucky");
    assert_eq!(set("nope", "1")?[0].message, "unknown setting");
    assert!(set("greeting", "7")?.is_empty());
    assert_eq!(
        get(m, "/test/ok", None)?.body,
        b"7",
        "applies without restart"
    );

    let reloaded = load(&dir);
    let m = reloaded
        .get("test-misbehave")
        .ok_or_else(|| anyhow::anyhow!("not loaded"))?;
    assert!(m.enabled());
    assert_eq!(m.value("greeting").as_deref(), Some("7"));
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn misbehaving_calls_end_only_their_instance() -> anyhow::Result<()> {
    let dir = module_dir("isolation");
    let modules = load(&dir);
    let m = modules
        .get("test-misbehave")
        .ok_or_else(|| anyhow::anyhow!("not loaded"))?;
    assert!(get(m, "/test/panic", None).is_err());
    let started = Instant::now();
    assert!(get(m, "/test/loop", None).is_err());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the time budget stops endless loops"
    );
    let started = Instant::now();
    assert!(get(m, "/test/sleep", None).is_err());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "waiting in WASI is cancelled at the time budget"
    );
    assert!(get(m, "/test/oom", None).is_err());
    assert_eq!(
        get(m, "/test/ok", None)?.status,
        200,
        "the Module still works afterwards"
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn a_module_cannot_forge_a_caller() -> anyhow::Result<()> {
    let dir = module_dir("caller");
    let modules = load(&dir);
    let m = modules
        .get("test-misbehave")
        .ok_or_else(|| anyhow::anyhow!("not loaded"))?;
    let r = get(m, "/test/caller", Some(5))?;
    assert_eq!(
        (r.status, r.body.as_slice()),
        (403, b"unknown caller".as_slice())
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn enabling_approves_and_folders_are_read_only() -> anyhow::Result<()> {
    let dir = module_dir("folders");
    let shared = std::env::temp_dir().join(format!("findex-modules-shared-{}", std::process::id()));
    std::fs::create_dir_all(shared.join("inner"))?;
    std::fs::create_dir_all(&shared)?;
    std::fs::write(shared.join("a.txt"), b"a")?;
    std::fs::write(shared.join("b.txt"), b"b")?;
    let modules = load(&dir);
    let m = modules
        .get("test-misbehave")
        .ok_or_else(|| anyhow::anyhow!("not loaded"))?;
    assert_eq!(m.unapproved(), m.permissions(), "nothing approved yet");
    assert!(
        m.permissions()
            .iter()
            .any(|p| p.starts_with("read the folders")),
        "{:?}",
        m.permissions()
    );
    let set = |v: &str| block_on(m.update(&BTreeMap::from([("folders".to_owned(), v.to_owned())])));
    assert_eq!(
        set("relative/path")??[0].message,
        "relative/path: use an absolute path"
    );
    for forbidden in ["/", "/proc", "/etc"] {
        assert!(
            set(forbidden)??[0]
                .message
                .ends_with("not allowed (system or findex data folder)"),
            "{forbidden}"
        );
    }
    assert!(
        !set(&dir.display().to_string())??.is_empty(),
        "the Modules folder itself"
    );
    // A symlink inside the folder pointing outside must not lead out of it.
    #[cfg(unix)]
    std::os::unix::fs::symlink(&dir, shared.join("inner/out"))?;
    assert!(set(&shared.display().to_string())??.is_empty());
    m.set_enabled(true)?;
    assert_eq!(m.unapproved(), Vec::<String>::new());
    let r = get(m, "/test/folders", None)?;
    assert_eq!(
        String::from_utf8_lossy(&r.body),
        "a.txt,b.txt,inner|write=false|escape=|link=",
        "lists the folder, can't write, can't leave it"
    );
    assert!(!shared.join("written").exists());
    std::fs::remove_dir_all(&shared)?;

    // A new version asking for more: the stored approval no longer covers it.
    let state = dir.join("misbehave.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&state)?)?;
    if let Some(a) = v["approved"].as_array_mut() {
        a.pop();
    }
    std::fs::write(&state, serde_json::to_vec(&v)?)?;
    let reloaded = load(&dir);
    let m = reloaded
        .get("test-misbehave")
        .ok_or_else(|| anyhow::anyhow!("not loaded"))?;
    assert!(!m.enabled(), "stays off until approved again");
    assert!(reloaded.for_route("/test/ok").is_none());
    assert_eq!(m.unapproved().len(), 1);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
