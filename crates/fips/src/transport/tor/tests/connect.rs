//! Dialling through the proxy: the background connect, what it counts, and how a
//! finished one is taken into the pool.

use super::test_common::{build_msg1_frame, tor_behind_mock_proxy};
use super::*;
use crate::testutil::wait_until;
use crate::transport::packet_channel;
use crate::transport::socks5::mock::MockSocks5Server;

#[tokio::test]
async fn test_socks5_proxy_down() {
    // No SOCKS5 server running on this port
    let (tx, _rx) = packet_channel(32);
    let config = TorConfig {
        socks5_addr: Some("127.0.0.1:19999".to_string()),
        connect_timeout_ms: Some(2000),
        ..Default::default()
    };
    let mut transport = TorTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();

    let addr = TransportAddr::from_string("192.168.1.1:2121");
    let result = transport.send_async(&addr, &build_msg1_frame()).await;
    assert!(result.is_err());
}

/// A SOCKS5 server that actively refuses the CONNECT (REP=0x05) must
/// increment `connect_refused`, not `socks5_errors`. Drives the
/// synchronous connect path via `send_async`.
#[tokio::test]
async fn test_connect_refused_increments_refused_counter() {
    // The mock never proxies on the refusal path, so the target addr is
    // unused; any well-formed address suffices.
    let dummy_target: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let mock = MockSocks5Server::with_reply_code(dummy_target, 0x05)
        .await
        .unwrap();
    let proxy_addr = mock.addr();
    let _proxy_handle = mock.spawn();

    let (tx, _rx) = packet_channel(32);
    let config = TorConfig {
        socks5_addr: Some(proxy_addr.to_string()),
        connect_timeout_ms: Some(2000),
        ..Default::default()
    };
    let mut transport = TorTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();

    let addr = TransportAddr::from_string("192.168.1.1:2121");
    let result = transport.send_async(&addr, &build_msg1_frame()).await;
    assert!(result.is_err(), "refused connect should fail");

    let snap = transport.stats().snapshot();
    assert_eq!(snap.connect_refused, 1, "connect_refused should be 1");
    assert_eq!(snap.socks5_errors, 0, "socks5_errors should be 0");
}

/// A non-refusal SOCKS5 error reply (e.g. REP=0x01 general failure) must
/// still be counted as a generic `socks5_errors`, leaving `connect_refused`
/// untouched.
#[tokio::test]
async fn test_socks5_general_failure_increments_error_counter() {
    let dummy_target: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let mock = MockSocks5Server::with_reply_code(dummy_target, 0x01)
        .await
        .unwrap();
    let proxy_addr = mock.addr();
    let _proxy_handle = mock.spawn();

    let (tx, _rx) = packet_channel(32);
    let config = TorConfig {
        socks5_addr: Some(proxy_addr.to_string()),
        connect_timeout_ms: Some(2000),
        ..Default::default()
    };
    let mut transport = TorTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();

    let addr = TransportAddr::from_string("192.168.1.1:2121");
    let result = transport.send_async(&addr, &build_msg1_frame()).await;
    assert!(result.is_err(), "failed connect should fail");

    let snap = transport.stats().snapshot();
    assert_eq!(snap.socks5_errors, 1, "socks5_errors should be 1");
    assert_eq!(snap.connect_refused, 0, "connect_refused should be 0");
}

#[tokio::test]
async fn test_connect_timeout() {
    // Use a non-routable address as the SOCKS5 proxy to trigger timeout
    let (tx, _rx) = packet_channel(32);
    let config = TorConfig {
        // 192.0.2.1 is TEST-NET, should be non-routable and timeout
        socks5_addr: Some("192.0.2.1:9050".to_string()),
        connect_timeout_ms: Some(500),
        ..Default::default()
    };
    let mut transport = TorTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();

    let addr = TransportAddr::from_string("10.0.0.1:2121");
    let result = transport.send_async(&addr, &build_msg1_frame()).await;
    assert!(result.is_err());
}

/// `has_connection` reports only what the pool holds. A finished
/// background connect is not a pooled connection and is left where it
/// is; once `send_existing` has promoted it, the connection is reported.
#[tokio::test]
async fn has_connection_reports_the_pool_and_never_promotes_a_finished_connect() {
    let (mut t, mut dest, mut dest_rx, target) = tor_behind_mock_proxy().await;

    assert!(
        !t.has_connection(&target).await,
        "no connection before any connect"
    );
    t.connect_async(&target).await.unwrap();
    let mut waited = 0;
    while !t
        .connecting
        .try_lock()
        .is_ok_and(|c| c.get(&target).is_some_and(|e| e.task.is_finished()))
    {
        assert!(waited < 150, "background connect never finished");
        tokio::time::sleep(Duration::from_millis(20)).await;
        waited += 1;
    }
    assert!(
        !t.has_connection(&target).await,
        "a finished connect that is not pooled is not a connection"
    );
    assert!(
        t.connecting.lock().await.contains_key(&target),
        "the query moved the finished connect out of the connecting map"
    );
    assert!(
        t.pool.lock().await.is_empty(),
        "the query put a connection in the pool"
    );
    assert_eq!(
        t.stats().snapshot().connections_established,
        0,
        "the query promoted the finished connect"
    );

    let frame = build_msg1_frame();
    t.send_existing(&target, &frame).await.unwrap();
    assert!(
        t.has_connection(&target).await,
        "the promoted connection is pooled"
    );
    tokio::time::timeout(Duration::from_secs(5), dest_rx.recv())
        .await
        .expect("timeout waiting for packet")
        .expect("channel closed");

    t.stop_async().await.unwrap();
    dest.stop_async().await.unwrap();
}

/// A background connect that has finished is moved into the pool and
/// carries the send, with no second connection opened.
#[tokio::test]
async fn send_existing_promotes_a_finished_background_connect_and_sends_on_it() {
    let (mut t, mut dest, mut dest_rx, target) = tor_behind_mock_proxy().await;

    t.connect_async(&target).await.unwrap();
    let mut waited = 0;
    while !t
        .connecting
        .try_lock()
        .is_ok_and(|c| c.get(&target).is_some_and(|e| e.task.is_finished()))
    {
        assert!(waited < 150, "background connect never finished");
        tokio::time::sleep(Duration::from_millis(20)).await;
        waited += 1;
    }
    let frame = build_msg1_frame();
    t.send_existing(&target, &frame).await.unwrap();

    let received = tokio::time::timeout(Duration::from_secs(5), dest_rx.recv())
        .await
        .expect("timeout waiting for packet")
        .expect("channel closed");
    assert_eq!(received.data, frame);
    assert!(
        t.connecting.lock().await.is_empty(),
        "the finished connect was left in the connecting map"
    );
    assert_eq!(t.stats().snapshot().connections_established, 1);
    assert_eq!(
        dest.stats().snapshot().connections_accepted,
        1,
        "the send used the background connection, not a new one"
    );

    t.stop_async().await.unwrap();
    dest.stop_async().await.unwrap();
}

/// When the background connect fails because the SOCKS5 proxy is
/// unreachable, `send_existing` fails with `NotConnected`, drops the
/// failed connect, and `connect_async` can start a new attempt.
#[tokio::test]
async fn send_existing_after_a_failed_background_connect_drops_it_so_a_new_one_can_start() {
    // A proxy port nothing listens on: every connect through it fails.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = closed.local_addr().unwrap();
    drop(closed);
    let (tx, _rx) = packet_channel(32);
    let config = TorConfig {
        socks5_addr: Some(proxy_addr.to_string()),
        ..Default::default()
    };
    let mut t = TorTransport::new(TransportId::new(200), None, config, tx);
    t.start_async().await.unwrap();
    let target = TransportAddr::from_string("127.0.0.1:9");

    t.connect_async(&target).await.unwrap();
    let mut waited = 0;
    while !t
        .connecting
        .try_lock()
        .is_ok_and(|c| c.get(&target).is_some_and(|e| e.task.is_finished()))
    {
        assert!(waited < 150, "background connect never finished");
        tokio::time::sleep(Duration::from_millis(20)).await;
        waited += 1;
    }
    let result = t.send_existing(&target, &build_msg1_frame()).await;

    assert!(
        matches!(result, Err(TransportError::NotConnected)),
        "expected NotConnected, got {result:?}"
    );
    assert!(
        t.connecting.lock().await.get(&target).is_none(),
        "the failed connect was left in the connecting map"
    );
    assert!(t.pool.lock().await.is_empty());
    t.connect_async(&target).await.unwrap();
    assert!(
        t.connecting.lock().await.get(&target).is_some(),
        "connect_async did not start a new attempt"
    );

    t.stop_async().await.unwrap();
}

/// Wait until the background connect to `target` has finished, leaving
/// it in the connecting map.
async fn wait_background_finished(t: &TorTransport, target: &TransportAddr) {
    let finished = wait_until(
        || {
            t.connecting
                .try_lock()
                .is_ok_and(|c| c.get(target).is_some_and(|e| e.task.is_finished()))
        },
        Duration::from_secs(3),
    )
    .await;
    assert!(finished, "background connect to {target} never finished");
}

/// A background connect through a proxy that accepts the TCP connection
/// but never answers the SOCKS5 greeting times out, and is counted in
/// `connect_timeouts` as an inline one is.
#[tokio::test]
async fn background_connect_timeout_is_counted() {
    // Bound and listening, never accepted: the kernel completes the TCP
    // handshake and nothing ever replies.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (tx, _rx) = packet_channel(32);
    let config = TorConfig {
        socks5_addr: Some(silent.local_addr().unwrap().to_string()),
        connect_timeout_ms: Some(200),
        ..Default::default()
    };
    let mut t = TorTransport::new(TransportId::new(200), None, config, tx);
    t.start_async().await.unwrap();
    let target = TransportAddr::from_string("127.0.0.1:9");

    t.connect_async(&target).await.unwrap();
    wait_background_finished(&t, &target).await;

    let stats = t.stats().snapshot();
    assert_eq!(stats.connect_timeouts, 1, "the timeout was not counted");
    assert_eq!(stats.connect_refused, 0);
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
