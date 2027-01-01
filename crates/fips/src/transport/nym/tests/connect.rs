//! Dialling through the proxy: the background connect, what it counts, and that
//! its connection is there from the moment it opens.

use super::test_common::{nym_via_mock_proxy, wait_connect_finished};
use super::*;
use crate::transport::framing::build_msg1_frame;
use crate::transport::packet_channel;
use crate::transport::socks5::mock::MockSocks5Server;

/// `has_connection` reports a connection as soon as its connect has opened it,
/// with nobody having asked how that stands, and says nothing about whether it is
/// wanted. The established count has it too.
#[tokio::test]
async fn has_connection_reports_a_connection_as_soon_as_it_has_opened() {
    let (mut dest, mut dest_rx, mut t, target) = nym_via_mock_proxy().await;

    assert!(
        !t.has_connection(&target).await,
        "no connection before any connect"
    );
    t.connect_async(&target).await.unwrap();
    wait_connect_finished(&t, &target).await;
    assert!(
        t.has_connection(&target).await,
        "defect: a connection that has opened is not reported"
    );
    assert!(
        t.pool.lock().table().unasked(&target),
        "defect: the query counted as asking for the connection"
    );
    assert_eq!(
        t.stats().snapshot().connections_established,
        1,
        "defect: established before anyone has asked"
    );

    let frame = build_msg1_frame();
    t.send_existing(&target, &frame).await.unwrap();
    assert!(!t.pool.lock().table().unasked(&target));
    tokio::time::timeout(Duration::from_secs(5), dest_rx.recv())
        .await
        .expect("timeout waiting for packet")
        .expect("channel closed");

    t.stop_async().await.unwrap();
    dest.stop_async().await.unwrap();
}

/// A connection that a background connect has opened carries the first send, with
/// nobody having asked how the connect stands and no second connection opened.
#[tokio::test]
async fn send_existing_sends_on_a_connection_nobody_has_asked_about() {
    let (mut dest, mut dest_rx, mut t, target) = nym_via_mock_proxy().await;

    t.connect_async(&target).await.unwrap();
    wait_connect_finished(&t, &target).await;
    let frame = build_msg1_frame();
    t.send_existing(&target, &frame).await.unwrap();

    let received = tokio::time::timeout(Duration::from_secs(5), dest_rx.recv())
        .await
        .expect("timeout waiting for packet")
        .expect("channel closed");
    assert_eq!(received.data, frame);
    t.pool.lock().assert_in_step();
    assert_eq!(t.stats().snapshot().connections_established, 1);
    assert_eq!(
        dest.stats().snapshot().connections_accepted,
        1,
        "the send used the background connection, not a new one"
    );

    t.stop_async().await.unwrap();
    dest.stop_async().await.unwrap();
}

/// Asking how a connect stands while another thread uses the pool waits for the
/// moment that takes. The connect here has finished, so the answer that it is
/// still running would be wrong.
#[tokio::test]
async fn asking_how_a_finished_connect_stands_waits_for_the_pool() {
    let (mut dest, _dest_rx, mut t, target) = nym_via_mock_proxy().await;
    t.connect_async(&target).await.unwrap();
    wait_connect_finished(&t, &target).await;

    let (taken, held) = std::sync::mpsc::channel();
    let state = std::thread::scope(|threads| {
        threads.spawn(|| {
            let _shared = t.pool.lock();
            taken.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(50));
        });
        held.recv().unwrap();
        t.connection_state_sync(&target)
    });
    assert_eq!(
        state,
        ConnectionState::Connected,
        "defect: a pool in use hid a finished connect"
    );

    t.stop_async().await.unwrap();
    dest.stop_async().await.unwrap();
}

/// A background connect through a proxy that accepts the TCP connection
/// but never answers the SOCKS5 greeting times out, and is counted in
/// `connect_timeouts`.
#[tokio::test]
async fn background_connect_timeout_is_counted() {
    // Bound and listening, never accepted: the kernel completes the TCP
    // handshake and nothing ever replies.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (tx, _rx) = packet_channel(32);
    let config = NymConfig {
        socks5_addr: Some(silent.local_addr().unwrap().to_string()),
        startup_timeout_secs: Some(5),
        connect_timeout_ms: Some(200),
        ..Default::default()
    };
    let mut t = NymTransport::new(TransportId::new(200), None, config, tx);
    t.start_async().await.unwrap();
    let target = TransportAddr::from_string("127.0.0.1:9");

    t.connect_async(&target).await.unwrap();
    wait_connect_finished(&t, &target).await;

    let stats = t.stats().snapshot();
    assert_eq!(stats.connect_timeouts, 1, "the timeout was not counted");
    assert_eq!(stats.socks5_errors, 0);
    let result = t.send_existing(&target, &build_msg1_frame()).await;
    assert!(matches!(result, Err(TransportError::NotConnected)));
    assert_eq!(
        t.stats().snapshot().connect_timeouts,
        1,
        "taking the result counted the timeout again"
    );

    t.stop_async().await.unwrap();
}

/// A background connect the proxy answers with a SOCKS5 failure is
/// counted in `socks5_errors`.
#[tokio::test]
async fn background_connect_socks5_error_is_counted() {
    let dummy_target: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
    let mock = MockSocks5Server::with_reply_code(dummy_target, 0x01)
        .await
        .unwrap();
    let proxy_addr = mock.addr();
    let _proxy_handle = mock.spawn();
    let (tx, _rx) = packet_channel(32);
    let config = NymConfig {
        socks5_addr: Some(proxy_addr.to_string()),
        startup_timeout_secs: Some(5),
        connect_timeout_ms: Some(2000),
        ..Default::default()
    };
    let mut t = NymTransport::new(TransportId::new(200), None, config, tx);
    t.start_async().await.unwrap();
    let target = TransportAddr::from_string("127.0.0.1:9");

    t.connect_async(&target).await.unwrap();
    wait_connect_finished(&t, &target).await;

    let stats = t.stats().snapshot();
    assert_eq!(stats.socks5_errors, 1, "the SOCKS5 error was not counted");
    assert_eq!(stats.connect_timeouts, 0);

    t.stop_async().await.unwrap();
}
