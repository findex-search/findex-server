//! `/api/v1/modules` is for admins only (D9), from a same-origin login session.

mod common;
use common::http;

use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn status(resp: &str) -> &str {
    resp.split(' ').nth(1).unwrap_or("")
}

/// Logs in and returns the `Cookie` header value.
async fn login(
    addr: std::net::SocketAddr,
    user: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let body = format!(r#"{{"user":"{user}","password":"correct horse battery"}}"#);
    let r = http(addr, "POST", "/api/v1/login", &[], &body).await?;
    let cookie = r
        .lines()
        .find_map(|l| l.strip_prefix("set-cookie: "))
        .and_then(|c| c.split(';').next())
        .ok_or("no cookie")?;
    Ok(cookie.to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_admins_manage_modules() -> TestResult {
    let dir = std::env::temp_dir().join(format!("findex-modapi-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = findex_server::AppState::open(&findex_server::Config {
        data_dir: dir.clone(),
    })?;
    {
        let c = state.catalog.lock().map_err(|_| "poisoned")?;
        let hash = findex_server::auth::hash_password("correct horse battery")?;
        let alex = c.set_password("alex", &hash)?; // first User: admin
        c.set_password("sam", &hash)?;
        c.add_api_token(alex, "a", &findex_server::auth::secret_hash("fdx_alex"), 1)?;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(
        axum::serve(listener, findex_server::router(Arc::clone(&state))).into_future(),
    );
    let alex = login(addr, "alex").await?;
    let sam = login(addr, "sam").await?;
    let call = |method: &'static str, path: &'static str, headers: Vec<(&'static str, String)>| async move {
        let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        http(addr, method, path, &h, "{}").await
    };
    let me = call("GET", "/api/v1/me", vec![("Cookie", alex.clone())]).await?;
    assert!(me.ends_with(r#"{"admin":true,"user":"alex"}"#), "{me}");
    let me = call("GET", "/api/v1/me", vec![("Cookie", sam.clone())]).await?;
    assert!(me.ends_with(r#"{"admin":false,"user":"sam"}"#), "{me}");
    let list = "/api/v1/modules";
    assert_eq!(status(&call("GET", list, vec![]).await?), "401");
    assert_eq!(
        status(
            &call(
                "GET",
                list,
                vec![("Authorization", "Bearer fdx_alex".into())]
            )
            .await?
        ),
        "401",
        "API Tokens can't administer: they also travel over plaintext ETP"
    );
    assert_eq!(
        status(&call("GET", list, vec![("Cookie", sam.clone())]).await?),
        "403"
    );
    let ok = call("GET", list, vec![("Cookie", alex.clone())]).await?;
    assert_eq!(status(&ok), "200");
    assert!(ok.contains(r#"{"modules":[]}"#), "{ok}");

    let enable = "/api/v1/modules/nope/enable";
    assert_eq!(
        status(&call("POST", enable, vec![("Cookie", alex.clone())]).await?),
        "404"
    );
    assert_eq!(
        status(&call("POST", enable, vec![("Cookie", sam)]).await?),
        "403",
        "non-admins learn nothing about installed Modules"
    );
    for (name, value) in [
        ("Origin", "http://localhost:3000"),
        ("Origin", "http://evil.example"),
        ("Sec-Fetch-Site", "same-site"),
    ] {
        let r = call(
            "POST",
            enable,
            vec![("Cookie", alex.clone()), (name, value.into())],
        )
        .await?;
        assert_eq!(status(&r), "403", "{name}: {value}");
    }
    server.abort();
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
