//! `/api/v1/prefs/{key}`: each User's own Bookmarks and Filters.

mod common;
use common::http;

use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn status(resp: &str) -> &str {
    resp.split(' ').nth(1).unwrap_or("")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prefs_are_per_user_json_arrays() -> TestResult {
    let dir = std::env::temp_dir().join(format!("findex-prefs-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = findex_server::AppState::open(&findex_server::Config {
        data_dir: dir.clone(),
    })?;
    {
        let c = state.catalog.lock().map_err(|_| "poisoned")?;
        let alex = c.ensure_user("alex")?;
        let sam = c.ensure_user("sam")?;
        c.add_api_token(alex, "a", &findex_server::auth::secret_hash("fdx_alex"), 1)?;
        c.add_api_token(sam, "s", &findex_server::auth::secret_hash("fdx_sam"), 1)?;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(
        axum::serve(listener, findex_server::router(Arc::clone(&state))).into_future(),
    );
    let alex = [("Authorization", "Bearer fdx_alex")];
    let sam = [("Authorization", "Bearer fdx_sam")];
    // (The test client always sends a JSON content type.)
    let path = "/api/v1/prefs/bookmarks";

    assert_eq!(status(&http(addr, "GET", path, &[], "").await?), "401");
    let empty = http(addr, "GET", path, &alex, "").await?;
    assert!(empty.ends_with("[]"), "{empty}");
    let saved = r#"[{"name":"Photos","query":"pic: device:nas"}]"#;
    assert_eq!(
        status(&http(addr, "PUT", path, &alex, r#"{"a":1}"#).await?),
        "400"
    );
    assert_eq!(
        status(&http(addr, "PUT", "/api/v1/prefs/other", &alex, "[]").await?),
        "404"
    );
    assert_eq!(status(&http(addr, "PUT", path, &alex, saved).await?), "204");
    assert!(http(addr, "GET", path, &alex, "").await?.ends_with(saved));
    assert!(http(addr, "GET", path, &sam, "").await?.ends_with("[]"));

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
