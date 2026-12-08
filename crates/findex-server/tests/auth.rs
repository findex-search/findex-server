//! HTTP authentication: tokens, password login with cookie, logout, and per-User visibility.

mod common;
use common::http;

use std::sync::Arc;

use findex_proto::v1::{
    Batch, Change, EntryKind, EntryRecord, NameEncoding, RawName, VolumeAnnounce, change,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn status(resp: &str) -> &str {
    resp.split(' ').nth(1).unwrap_or("")
}

fn file(name: &str) -> Change {
    Change {
        kind: Some(change::Kind::Upsert(EntryRecord {
            local_id: 1,
            parent_local_id: 0,
            name: Some(RawName {
                bytes: name.as_bytes().to_vec(),
                encoding: NameEncoding::Utf8.into(),
            }),
            kind: EntryKind::File.into(),
            attributes: None,
        })),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_requires_auth_and_shows_only_own_devices() -> TestResult {
    let dir = std::env::temp_dir().join(format!("findex-auth-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = findex_server::AppState::open(&findex_server::Config {
        data_dir: dir.clone(),
    })?;
    {
        let mut c = state.catalog.lock().map_err(|_| "poisoned")?;
        let alex = c.set_password(
            "alex",
            &findex_server::auth::hash_password("correct horse battery")?,
        )?;
        let sam = c.ensure_user("sam")?;
        c.add_api_token(sam, "cli", &findex_server::auth::secret_hash("fdx_sam"), 1)?;
        for (owner, key, name) in [
            (alex, b"k-alex", "alex-report.txt"),
            (sam, b"k-sam!", "sam-report.txt"),
        ] {
            let d = c.register_device(owner, "dev", key, 1)?;
            c.announce_volume(
                d,
                &VolumeAnnounce {
                    volume_id: 1,
                    ..VolumeAnnounce::default()
                },
            )?;
            c.apply_batch(
                d,
                &Batch {
                    volume_id: 1,
                    seq: 1,
                    changes: vec![file(name)],
                    ..Batch::default()
                },
            )?;
        }
        state.engine.write().map_err(|_| "poisoned")?.sync(&c)?;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(
        axum::serve(listener, findex_server::router(Arc::clone(&state))).into_future(),
    );

    assert_eq!(
        status(&http(addr, "GET", "/api/v1/search?q=report", &[], "").await?),
        "401"
    );

    let sam = http(
        addr,
        "GET",
        "/api/v1/search?q=report",
        &[("Authorization", "Bearer fdx_sam")],
        "",
    )
    .await?;
    assert!(
        sam.contains("sam-report.txt") && !sam.contains("alex-report.txt"),
        "{sam}"
    );
    let forged = http(
        addr,
        "GET",
        "/api/v1/search?q=report",
        &[("Authorization", "Bearer fdx_nope")],
        "",
    )
    .await?;
    assert_eq!(status(&forged), "401");

    let bad = http(
        addr,
        "POST",
        "/api/v1/login",
        &[],
        r#"{"user":"alex","password":"wrong"}"#,
    )
    .await?;
    assert_eq!(status(&bad), "401");
    let ghost = http(
        addr,
        "POST",
        "/api/v1/login",
        &[],
        r#"{"user":"ghost","password":"x"}"#,
    )
    .await?;
    assert_eq!(status(&ghost), "401");
    let ok = http(
        addr,
        "POST",
        "/api/v1/login",
        &[],
        r#"{"user":"alex","password":"correct horse battery"}"#,
    )
    .await?;
    assert_eq!(status(&ok), "204");
    let cookie = ok
        .lines()
        .find_map(|l| l.strip_prefix("set-cookie: "))
        .and_then(|c| c.split(';').next())
        .ok_or("no cookie")?
        .to_owned();
    assert!(cookie.starts_with("__Host-findex="));
    assert!(ok.to_ascii_lowercase().contains("httponly") && ok.contains("SameSite=Strict"));

    let alex = http(
        addr,
        "GET",
        "/api/v1/search?q=report",
        &[("Cookie", &cookie)],
        "",
    )
    .await?;
    assert!(
        alex.contains("alex-report.txt") && !alex.contains("sam-report.txt"),
        "{alex}"
    );

    // Apps trade the password for an API Token once, then search with it.
    let denied = http(
        addr,
        "POST",
        "/api/v1/tokens",
        &[],
        r#"{"user":"alex","password":"wrong","name":"tablet"}"#,
    )
    .await?;
    assert_eq!(status(&denied), "401");
    let unnamed = http(
        addr,
        "POST",
        "/api/v1/tokens",
        &[],
        r#"{"user":"alex","password":"correct horse battery","name":" "}"#,
    )
    .await?;
    assert_eq!(status(&unnamed), "400");
    let issued = http(
        addr,
        "POST",
        "/api/v1/tokens",
        &[],
        r#"{"user":"alex","password":"correct horse battery","name":"tablet"}"#,
    )
    .await?;
    assert_eq!(status(&issued), "201", "{issued}");
    // Four more fit the hourly limit (five in all), the sixth is refused.
    for expected in ["201", "201", "201", "201", "429"] {
        let again = http(
            addr,
            "POST",
            "/api/v1/tokens",
            &[],
            r#"{"user":"alex","password":"correct horse battery","name":"tablet"}"#,
        )
        .await?;
        assert_eq!(status(&again), expected);
    }
    let token = issued
        .split("\"token\":\"")
        .nth(1)
        .and_then(|t| t.split('"').next())
        .ok_or("no token")?
        .to_owned();
    assert!(token.starts_with("fdx_"));
    let by_token = http(
        addr,
        "GET",
        "/api/v1/search?q=report",
        &[("Authorization", &format!("Bearer {token}"))],
        "",
    )
    .await?;
    assert!(
        by_token.contains("alex-report.txt") && !by_token.contains("sam-report.txt"),
        "{by_token}"
    );

    http(addr, "POST", "/api/v1/logout", &[("Cookie", &cookie)], "").await?;
    let after = http(
        addr,
        "GET",
        "/api/v1/search?q=report",
        &[("Cookie", &cookie)],
        "",
    )
    .await?;
    assert_eq!(status(&after), "401");

    server.abort();
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
