//! End to end over a real WebSocket: an Agent enrolls (directly in the Catalog, as Enrollment
//! isn't built yet), verifies the Server, sends a Hello, announces a Volume and gets Batches acked.

mod common;
use common::http;

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use findex_proto::v1::{
    AgentMessage, Batch, Change, EntryKind, EntryRecord, NameEncoding, RawName, ServerMessage,
    VolumeAnnounce, agent_message, change, server_message,
};
use findex_sync::agent::{AgentIdentity, hello, verify_challenge};
use futures_util::{SinkExt as _, StreamExt as _};
use prost::Message as _;
use tokio_tungstenite::tungstenite::Message;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn recv(ws: &mut Ws) -> Result<ServerMessage, Box<dyn std::error::Error>> {
    loop {
        match ws.next().await.ok_or("socket closed")?? {
            Message::Binary(b) => return Ok(ServerMessage::decode(b.as_ref())?),
            Message::Close(_) => return Err("closed".into()),
            _ => {}
        }
    }
}

async fn send(ws: &mut Ws, body: agent_message::Body) -> TestResult {
    let m = AgentMessage {
        body: Some(body),
        stream: 0,
    };
    ws.send(Message::Binary(m.encode_to_vec().into())).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_handshake_and_batch_over_websocket() -> TestResult {
    let dir = std::env::temp_dir().join(format!("findex-server-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = findex_server::AppState::open(&findex_server::Config {
        data_dir: dir.clone(),
    })?;
    let device = SigningKey::from_bytes(&[9; 32]);
    {
        let catalog = state.catalog.lock().map_err(|_| "poisoned")?;
        let owner = catalog.ensure_user("alex")?;
        catalog.register_device(owner, "laptop", &device.verifying_key().to_bytes(), 1)?;
        catalog.add_api_token(
            owner,
            "test",
            &findex_server::auth::secret_hash("fdx_test-token"),
            1,
        )?;
    }
    let pinned = state.server_key.verifying_key();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(
        axum::serve(listener, findex_server::router(Arc::clone(&state))).into_future(),
    );

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/api/v1/sync")).await?;
    let Some(server_message::Body::Challenge(challenge)) = recv(&mut ws).await?.body else {
        return Err("expected a challenge".into());
    };
    assert!(verify_challenge(&pinned, &challenge));
    let id = AgentIdentity {
        device_key: &device,
        install_nonce: b"install",
        agent_version: "0",
        platform: "linux-x64",
    };
    send(
        &mut ws,
        agent_message::Body::Hello(hello(&id, &challenge, b"", 1)),
    )
    .await?;
    let Some(server_message::Body::HelloReply(reply)) = recv(&mut ws).await?.body else {
        return Err("expected a hello reply".into());
    };
    assert_eq!(reply.next_session_token.len(), 32);

    send(
        &mut ws,
        agent_message::Body::VolumeAnnounce(VolumeAnnounce {
            volume_id: 1,
            ..VolumeAnnounce::default()
        }),
    )
    .await?;
    let entry = Change {
        kind: Some(change::Kind::Upsert(EntryRecord {
            local_id: 1,
            parent_local_id: 0,
            name: Some(RawName {
                bytes: b"notes.txt".to_vec(),
                encoding: NameEncoding::Utf8.into(),
            }),
            kind: EntryKind::File.into(),
            attributes: None,
        })),
    };
    let batch = Batch {
        volume_id: 1,
        seq: 1,
        changes: vec![entry],
        cursor: b"c1".to_vec(),
        agent_time_ns: 0,
    };
    send(&mut ws, agent_message::Body::Batch(batch)).await?;
    let Some(server_message::Body::BatchAck(ack)) = recv(&mut ws).await?.body else {
        return Err("expected a batch ack".into());
    };
    assert_eq!((ack.volume_id, ack.seq), (1, 1));

    // The synced Entry is searchable right away.
    let body = http(
        addr,
        "GET",
        "/api/v1/search?q=NOTES",
        &[("Authorization", "Bearer fdx_test-token")],
        "",
    )
    .await?;
    assert!(
        body.contains("\"total\":1")
            && body.contains("\"name\":\"notes.txt\"")
            && body.contains("\"availability\":\"online\"")
            && body.contains("\"matched\":{\"folders\":0,\"items\":1,"),
        "{body}"
    );

    // Sources list the Device, its owner and the Volume's totals.
    let body = http(
        addr,
        "GET",
        "/api/v1/sources",
        &[("Authorization", "Bearer fdx_test-token")],
        "",
    )
    .await?;
    assert!(
        body.contains("\"availability\":\"online\"") && body.contains("\"items\":"),
        "{body}"
    );

    // Hiding the Volume removes its Entries from search; showing it brings them back.
    let hide = |on: bool| format!(r#"{{"device_id":1,"volume_id":1,"hidden":{on}}}"#);
    let auth = [
        ("Authorization", "Bearer fdx_test-token"),
        ("Content-Type", "application/json"),
    ];
    let reply = http(addr, "POST", "/api/v1/sources/hidden", &auth, &hide(true)).await?;
    assert!(reply.starts_with("HTTP/1.1 204"), "{reply}");
    let body = http(addr, "GET", "/api/v1/search?q=NOTES", &auth[..1], "").await?;
    assert!(body.contains("\"total\":0"), "{body}");
    http(addr, "POST", "/api/v1/sources/hidden", &auth, &hide(false)).await?;
    let body = http(addr, "GET", "/api/v1/search?q=NOTES", &auth[..1], "").await?;
    assert!(body.contains("\"total\":1"), "{body}");

    // Reconnecting with the old (empty) token is refused as a clone.
    let (mut ws2, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/api/v1/sync")).await?;
    let Some(server_message::Body::Challenge(c2)) = recv(&mut ws2).await?.body else {
        return Err("expected a challenge".into());
    };
    send(
        &mut ws2,
        agent_message::Body::Hello(hello(&id, &c2, b"", 2)),
    )
    .await?;
    let Some(server_message::Body::Error(err)) = recv(&mut ws2).await?.body else {
        return Err("expected an error".into());
    };
    assert!(err.fatal && err.message.contains("stale session token"));

    server.abort();
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

/// Handshake on a fresh socket; returns the socket and the first reply after the Hello.
async fn connect(
    addr: std::net::SocketAddr,
    device: &SigningKey,
    install: &[u8],
    token: &[u8],
) -> Result<(Ws, server_message::Body), Box<dyn std::error::Error>> {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/api/v1/sync")).await?;
    let Some(server_message::Body::Challenge(challenge)) = recv(&mut ws).await?.body else {
        return Err("expected a challenge".into());
    };
    let id = AgentIdentity {
        device_key: device,
        install_nonce: install,
        agent_version: "0",
        platform: "test",
    };
    send(
        &mut ws,
        agent_message::Body::Hello(hello(&id, &challenge, token, 1)),
    )
    .await?;
    let body = recv(&mut ws).await?.body.ok_or("empty reply")?;
    Ok((ws, body))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_live_session_per_device() -> TestResult {
    let dir = std::env::temp_dir().join(format!("findex-live-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = findex_server::AppState::open(&findex_server::Config {
        data_dir: dir.clone(),
    })?;
    let device = SigningKey::from_bytes(&[9; 32]);
    {
        let catalog = state.catalog.lock().map_err(|_| "poisoned")?;
        let owner = catalog.ensure_user("alex")?;
        catalog.register_device(owner, "laptop", &device.verifying_key().to_bytes(), 1)?;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(
        axum::serve(listener, findex_server::router(Arc::clone(&state))).into_future(),
    );

    let (mut first, reply) = connect(addr, &device, b"install-a", b"").await?;
    let server_message::Body::HelloReply(r1) = reply else {
        return Err("first hello refused".into());
    };
    assert_eq!(state.live.connected(), 1);

    // A copy of the Device (other installation) holding the current token is refused while the
    // original is connected.
    let (_clone, reply) = connect(addr, &device, b"install-b", &r1.next_session_token).await?;
    assert!(
        matches!(reply, server_message::Body::Error(ref e) if e.fatal && e.message.contains("another installation"))
    );

    // The same installation reconnecting takes over, and the old socket is closed.
    let (_second, reply) = connect(addr, &device, b"install-a", &r1.next_session_token).await?;
    assert!(
        matches!(reply, server_message::Body::HelloReply(_)),
        "{reply:?}"
    );
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), first.next()).await?;
    assert!(
        matches!(closed, None | Some(Ok(Message::Close(_)) | Err(_))),
        "{closed:?}"
    );
    assert_eq!(state.live.connected(), 1);

    server.abort();
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
