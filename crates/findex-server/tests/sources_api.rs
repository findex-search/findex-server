//! Forgetting a Volume: who may, and that its Entries leave the Catalog and the search.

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
async fn owner_and_admin_forget_volumes_others_cannot() -> TestResult {
    let dir = std::env::temp_dir().join(format!("findex-forget-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = findex_server::AppState::open(&findex_server::Config {
        data_dir: dir.clone(),
    })?;
    let device = {
        let mut c = state.catalog.lock().map_err(|_| "poisoned")?;
        let mut tokens = Vec::new();
        for name in ["alex", "sam", "kim"] {
            let id = c.ensure_user(name)?;
            let token = format!("fdx_{name}");
            c.add_api_token(id, "cli", &findex_server::auth::secret_hash(&token), 1)?;
            tokens.push(id);
        }
        c.set_admin(tokens[0], true)?;
        let d = c.register_device(tokens[1], "phone", b"k-sam", 1)?;
        for volume in [1, 2] {
            c.announce_volume(
                d,
                &VolumeAnnounce {
                    volume_id: volume,
                    ..VolumeAnnounce::default()
                },
            )?;
            c.apply_batch(
                d,
                &Batch {
                    volume_id: volume,
                    seq: 1,
                    changes: vec![file(&format!("report-{volume}.txt"))],
                    ..Batch::default()
                },
            )?;
        }
        state.engine.write().map_err(|_| "poisoned")?.sync(&c)?;
        d.0
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(
        axum::serve(listener, findex_server::router(Arc::clone(&state))).into_future(),
    );
    let as_user = |name: &str| format!("Bearer fdx_{name}");
    let forget = |volume: i64, who: String| async move {
        let path = format!("/api/v1/sources/{device}/{volume}");
        http(addr, "DELETE", &path, &[("Authorization", &who)], "").await
    };

    assert_eq!(status(&forget(1, "Bearer fdx_nope".into()).await?), "401");
    assert_eq!(status(&forget(1, as_user("kim")).await?), "403");
    assert_eq!(status(&forget(1, as_user("sam")).await?), "204");
    assert_eq!(status(&forget(1, as_user("sam")).await?), "404");
    assert_eq!(status(&forget(2, as_user("alex")).await?), "204");

    let found = http(
        addr,
        "GET",
        "/api/v1/search?q=report",
        &[("Authorization", &as_user("sam"))],
        "",
    )
    .await?;
    assert!(!found.contains("report-"), "{found}");
    let sources = http(
        addr,
        "GET",
        "/api/v1/sources",
        &[("Authorization", &as_user("sam"))],
        "",
    )
    .await?;
    assert!(sources.contains("\"volumes\":[]"), "{sources}");
    {
        let c = state.catalog.lock().map_err(|_| "poisoned")?;
        assert_eq!(c.entry_count(findex_catalog::DeviceId(device))?, 0);
    }

    server.abort();
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
