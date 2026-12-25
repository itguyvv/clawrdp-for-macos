//! End-to-end single-session behaviour:
//! - only genuine credential rejections count toward the lockout (plain TCP resets,
//!   protocol garbage and a correct password still work after >20 such failures);
//! - concurrent/unauthenticated connection attempts never disturb the active session;
//! - once a newer connection authenticates, it replaces the previous session (the old
//!   client is disconnected and its socket closed, the new client streams normally).

#[path = "support/client.rs"]
mod client;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use clawtank_core::access::AccessPolicy;
use clawtank_core::events::CoreEvent;
use clawtank_core::server::{self, ServerConfig, ServerHandle};
use clawtank_core::tls::TlsIdentity;
use tokio::net::TcpStream;

const USER: &str = "tester";
const PASSWORD: &str = "session-test-password";

type Events = Arc<Mutex<Vec<CoreEvent>>>;

fn start() -> (ServerHandle, Events) {
    let events: Events = Arc::default();
    let log = Arc::clone(&events);
    let config = ServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        username: USER.to_owned(),
        password: PASSWORD.to_owned(),
        identity: TlsIdentity::generate("session-test.local").unwrap(),
        policy: AccessPolicy::lan_only(),
    };
    let server = server::start(
        config,
        Arc::new(move |e| log.lock().unwrap().push(e)),
        Arc::new(|_| {}),
    )
    .unwrap();
    (server, events)
}

async fn wait_for(events: &Events, what: &str, pred: impl Fn(&CoreEvent) -> bool) {
    for _ in 0..400 {
        if events.lock().unwrap().iter().any(&pred) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "timed out waiting for {what}; events: {:?}",
        events.lock().unwrap()
    );
}

async fn wait_count(events: &Events, what: &str, n: usize, pred: impl Fn(&CoreEvent) -> bool) {
    for _ in 0..400 {
        if events.lock().unwrap().iter().filter(|e| pred(e)).count() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "timed out waiting for {n}× {what}; events: {:?}",
        events.lock().unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_authentication_failures_do_not_lock_out() {
    let (server, events) = start();
    let addr = server.local_addr();

    // 25 connections that fail before authentication: plain resets and protocol garbage.
    for i in 0..25 {
        if i % 2 == 0 {
            let socket = TcpStream::connect(addr).await.expect("tcp");
            drop(socket);
        } else {
            use tokio::io::AsyncWriteExt as _;
            let mut socket = TcpStream::connect(addr).await.expect("tcp");
            let _ = socket.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
            let _ = socket.shutdown().await;
        }
    }
    wait_count(&events, "ConnectionFailed", 25, |e| {
        matches!(e, CoreEvent::ConnectionFailed { .. })
    })
    .await;

    let snapshot = events.lock().unwrap().clone();
    assert!(
        !snapshot
            .iter()
            .any(|e| matches!(e, CoreEvent::LockedOut { .. } | CoreEvent::Rejected { .. })),
        "transport/protocol failures must not lock out: {snapshot:?}"
    );

    let (result, mut session, _) = client::connect(addr, USER, PASSWORD, 800, 600, None)
        .await
        .expect("right password works after non-authentication failures");
    client::receive_test_pattern(result, &mut session, Duration::from_secs(20))
        .await
        .expect("session streams normally");
    wait_for(&events, "ClientConnected", |e| {
        matches!(e, CoreEvent::ClientConnected(_))
    })
    .await;
    drop(session);
    drop(server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_authenticated_connection_replaces_the_active_session() {
    let (server, events) = start();
    let addr = server.local_addr();

    // Active session A: authenticated, receives the test frame, and stays connected.
    let (result, mut old_session, _) = client::connect(addr, USER, PASSWORD, 800, 600, None)
        .await
        .expect("session A");
    client::receive_test_pattern(result, &mut old_session, Duration::from_secs(20))
        .await
        .expect("A test pattern");
    wait_for(&events, "A ClientConnected", |e| {
        matches!(e, CoreEvent::ClientConnected(_))
    })
    .await;
    let connected_a = events
        .lock()
        .unwrap()
        .iter()
        .find_map(|e| match e {
            CoreEvent::ClientConnected(peer) => Some(*peer),
            _ => None,
        })
        .expect("A peer");
    assert_eq!(
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, CoreEvent::ClientConnected(_)))
            .count(),
        1
    );

    // Unauthenticated candidates: a TCP connection that never sends a byte, plus a
    // connection that fails with protocol garbage.
    let dangling = TcpStream::connect(addr).await.expect("dangling tcp");
    {
        use tokio::io::AsyncWriteExt as _;
        let mut garbage = TcpStream::connect(addr).await.expect("garbage tcp");
        let _ = garbage.write_all(b"not an RDP connection\r\n").await;
        let _ = garbage.shutdown().await;
    }
    wait_count(&events, "garbage ConnectionFailed", 1, |e| {
        matches!(e, CoreEvent::ConnectionFailed { .. })
    })
    .await;

    // A wrong password is an authentication failure, not a replacement.
    let bad = tokio::time::timeout(
        Duration::from_secs(15),
        client::connect(addr, USER, "wrong password", 800, 600, None),
    )
    .await;
    assert!(matches!(bad, Ok(Err(_))), "wrong password refused");
    wait_count(&events, "bad-password ConnectionFailed", 1, |e| {
        matches!(e, CoreEvent::ConnectionFailed { .. })
    })
    .await;

    // A is still the active session and still receives host updates.
    {
        let events = events.lock().unwrap().clone();
        let disconnects = events
            .iter()
            .filter(|e| matches!(e, CoreEvent::ClientDisconnected { .. }))
            .count();
        let connects = events
            .iter()
            .filter(|e| matches!(e, CoreEvent::ClientConnected(_)))
            .count();
        let locked = events
            .iter()
            .any(|e| matches!(e, CoreEvent::LockedOut { .. } | CoreEvent::Rejected { .. }));
        assert_eq!(disconnects, 0, "candidates must not disconnect A: {events:?}");
        assert_eq!(connects, 1, "only A connected so far: {events:?}");
        assert!(!locked, "candidates must not lock out: {events:?}");
    }
    assert!(
        server.pointer().set(&[0u8; 16], 2, 2, 0, 0),
        "pointer update accepted"
    );
    let alive = tokio::time::timeout(Duration::from_secs(5), old_session.read_pdu()).await;
    assert!(
        matches!(alive, Ok(Ok(_))),
        "A still receives updates: {alive:?}"
    );

    // Session B authenticates: it replaces A.
    let (result_b, mut session_b, _) = client::connect(addr, USER, PASSWORD, 1024, 768, None)
        .await
        .expect("session B");
    wait_for(&events, "B ClientConnected", |e| {
        matches!(e, CoreEvent::ClientConnected(_))
    })
    .await;
    client::receive_test_pattern(result_b, &mut session_b, Duration::from_secs(20))
        .await
        .expect("B test pattern");

    {
        let events = events.lock().unwrap();
        let disconnected = events
            .iter()
            .position(|e| {
                matches!(
                    e,
                    CoreEvent::ClientDisconnected { peer, error }
                        if *peer == connected_a && error.is_some()
                )
            })
            .unwrap_or_else(|| panic!("old session must be announced: {events:?}"));
        let last_connected = events
            .iter()
            .rposition(|e| matches!(e, CoreEvent::ClientConnected(_)))
            .expect("B connected");
        assert!(
            disconnected < last_connected,
            "old disconnect must precede new connect: {events:?}"
        );
        let connects = events
            .iter()
            .filter(|e| matches!(e, CoreEvent::ClientConnected(_)))
            .count();
        assert_eq!(connects, 2, "only A and B connected: {events:?}");
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, CoreEvent::ClientDisconnected { .. }))
                .count(),
            1,
            "A disconnected exactly once: {events:?}"
        );
    }

    // A's socket is closed by the server after replacement.
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if old_session.read_pdu().await.is_err() {
                break;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "replaced session A must be closed");

    drop(dangling);
    drop(session_b);
    serve_and_stop(server, &events).await;
}

/// Wait for the final disconnect after dropping the session, then stop the server.
async fn serve_and_stop(server: ServerHandle, events: &Events) {
    wait_count(events, "B ClientDisconnected", 2, |e| {
        matches!(e, CoreEvent::ClientDisconnected { .. })
    })
    .await;
    server.stop();
}
