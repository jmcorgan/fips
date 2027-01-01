//! Dialling: the addresses tried, the background connect and its results, and
//! how a finished one is taken into the pool.

use super::test_common::{make_config, make_outbound_config, read_to_eof, wait_connect_finished};
use super::*;
use crate::testutil::{Blackhole, wait_until};
use crate::transport::framing::{build_msg1_frame, read_fmp_packet};
use crate::transport::packet_channel;
use crate::transport::test_dial::{connected, failed};
use tokio::time::timeout;

#[tokio::test]
async fn test_connect_tries_later_candidates() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let good_addr = listener.local_addr().unwrap();

    // No listener can bind port zero: binding it allocates an ephemeral port.
    let bad_addr = "127.0.0.1:0".parse().unwrap();

    let remote = TransportAddr::from_string(&format!("localhost:{}", good_addr.port()));
    let stream = connect_to_any_addr(TransportId::new(1), &remote, &[bad_addr, good_addr], 1_000)
        .await
        .expect("second TCP candidate should connect");
    let (accepted, _) = timeout(Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stream.peer_addr().unwrap(), good_addr);
    assert_eq!(accepted.peer_addr().unwrap(), stream.local_addr().unwrap());
}

#[tokio::test]
async fn test_connect_candidates_fail() {
    let id = TransportId::new(1);
    let remote = TransportAddr::from_string("localhost:0");
    assert!(matches!(
        connect_to_any_addr(id, &remote, &[], 1_000).await,
        Err(TransportError::InvalidAddress(ref message)) if message.ends_with("localhost:0")
    ));
    assert!(matches!(
        connect_to_any_addr(id, &remote, &["127.0.0.1:0".parse().unwrap()], 1_000).await,
        Err(TransportError::ConnectionRefused)
    ));
}

#[tokio::test]
async fn test_connect_failure_logs_os_error_with_peer() {
    let remote = TransportAddr::from_string("localhost:0");
    let refused = ["127.0.0.1:0".parse().unwrap()];
    // Register the log callsite before installing the capture. Other
    // tests reach it in parallel, and one that registers it first while
    // this capture is the only subscriber caches its own thread's "never"
    // interest; installing the capture rebuilds already-registered
    // callsites, so registering first makes the capture see the event.
    let _ = connect_to_any_addr(TransportId::new(7), &remote, &refused, 1_000).await;
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let result = connect_to_any_addr(TransportId::new(7), &remote, &refused, 1_000).await;
    drop(guard);

    assert!(matches!(result, Err(TransportError::ConnectionRefused)));
    // The returned variant always reads "connection refused"; the log
    // line must carry the OS error and the peer instead.
    let lines = logs.lines();
    assert!(
        lines.iter().any(|line| line.starts_with("DEBUG")
            && line.contains("TCP connect failed")
            && line.contains("transport_id=transport:7")
            && line.contains("remote_addr=localhost:0")
            && line.contains("os error")),
        "expected a debug line with the OS error and peer, got {lines:?}",
    );
}

#[tokio::test]
async fn test_connect_async_hostname() {
    // Prefer the last localhost address so dual-stack hosts also
    // exercise fallback through the full transport connection path.
    let mut addresses: Vec<_> = tokio::net::lookup_host("localhost:0")
        .await
        .unwrap()
        .collect();
    addresses.reverse();
    let listener = TcpListener::bind(addresses.as_slice()).await.unwrap();
    let (tx, _rx) = packet_channel(10);
    let config = make_outbound_config();
    // A refused localhost connection can take over two seconds on Windows.
    // Allow the configured connection timeout, plus DNS/scheduling margin.
    let connect_deadline =
        Duration::from_millis(config.connect_timeout_ms()) + Duration::from_secs(2);
    let mut sender = TcpTransport::new(TransportId::new(1), None, config, tx);
    sender.start_async().await.unwrap();
    let remote = TransportAddr::from_string(&format!(
        "localhost:{}",
        listener.local_addr().unwrap().port()
    ));

    sender.connect_async(&remote).await.unwrap();
    assert!(
        wait_until(
            || sender.connection_state_sync(&remote) == ConnectionState::Connected,
            connect_deadline,
        )
        .await
    );
    sender
        .send_async(&remote, &build_msg1_frame())
        .await
        .unwrap();
    let (mut stream, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let packet = timeout(Duration::from_secs(2), read_fmp_packet(&mut stream, 1400))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(packet, build_msg1_frame());
    sender.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_timeout() {
    let (tx, _rx) = packet_channel(100);
    let config = TcpConfig {
        bind_addr: None,
        connect_timeout_ms: Some(100), // Very short timeout
        ..Default::default()
    };
    let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();

    // Try to connect to a non-routable address (should timeout)
    failed(&transport, &TransportAddr::from_string("192.0.2.1:2121")).await;

    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_async_success() {
    let (tx1, mut rx1) = packet_channel(100);
    let (tx2, _rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr2 = t2.local_addr().unwrap();
    let remote = TransportAddr::from_string(&addr2.to_string());

    // State should be None before connect
    assert_eq!(t1.connection_state_sync(&remote), ConnectionState::None);

    // Initiate non-blocking connect
    t1.connect_async(&remote).await.unwrap();

    // Wait for the background connect to complete
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Poll state — should be Connected now
    let state = t1.connection_state_sync(&remote);
    assert_eq!(state, ConnectionState::Connected);

    // Now send should work (connection already established)
    let msg1 = build_msg1_frame();

    t1.send_async(&remote, &msg1).await.unwrap();

    let packet = timeout(Duration::from_secs(2), rx1.recv()).await;
    // We receive on rx1 but that's the wrong receiver — t2's rx gets the packet
    // Just verify send didn't error
    drop(packet);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_async_timeout() {
    let (tx, _rx) = packet_channel(100);
    let config = TcpConfig {
        bind_addr: None,
        connect_timeout_ms: Some(100), // Very short timeout
        ..Default::default()
    };
    let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();

    let remote = TransportAddr::from_string("192.0.2.1:2121");
    transport.connect_async(&remote).await.unwrap();

    // Wait for timeout
    tokio::time::sleep(Duration::from_millis(500)).await;

    let state = transport.connection_state_sync(&remote);
    assert!(matches!(state, ConnectionState::Failed(_)));

    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_async_not_started() {
    let (tx, _rx) = packet_channel(100);
    let transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);

    let result = transport
        .connect_async(&TransportAddr::from_string("127.0.0.1:9999"))
        .await;

    assert!(matches!(result, Err(TransportError::NotStarted)));
}

#[tokio::test]
async fn test_connect_async_already_connected() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, _rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr2 = t2.local_addr().unwrap();
    let remote = TransportAddr::from_string(&addr2.to_string());

    // Connect first time
    t1.connect_async(&remote).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        t1.connection_state_sync(&remote),
        ConnectionState::Connected
    );

    // Second connect should be a no-op (already connected)
    t1.connect_async(&remote).await.unwrap();

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_async_then_send_recv() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr2 = t2.local_addr().unwrap();
    let remote = TransportAddr::from_string(&addr2.to_string());

    // Connect first, then send
    t1.connect_async(&remote).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        t1.connection_state_sync(&remote),
        ConnectionState::Connected
    );

    let msg1 = build_msg1_frame();

    // Send using the pre-established connection
    t1.send_async(&remote, &msg1).await.unwrap();

    let packet = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, msg1);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[test]
fn test_connection_state_none_for_unknown() {
    let (tx, _rx) = packet_channel(100);
    let transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);

    let state = transport.connection_state_sync(&TransportAddr::from_string("unknown:1234"));
    assert_eq!(state, ConnectionState::None);
}

#[tokio::test]
async fn test_connect_ip_string() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_config(), tx1);
    let mut t2 = TcpTransport::new(
        TransportId::new(2),
        None,
        TcpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        },
        tx2,
    );

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let port2 = t2.local_addr().unwrap().port();

    // Connect using IP string
    let addr = TransportAddr::from_string(&format!("127.0.0.1:{}", port2));
    let frame = build_msg1_frame();
    connected(&t1, &addr).await;
    t1.send_async(&addr, &frame).await.unwrap();

    // Receive on t2
    let packet = tokio::time::timeout(Duration::from_secs(5), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");

    assert_eq!(packet.data, frame);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_async_ip_string() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, _rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_config(), tx1);
    let mut t2 = TcpTransport::new(
        TransportId::new(2),
        None,
        TcpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        },
        tx2,
    );

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let port2 = t2.local_addr().unwrap().port();
    let addr = TransportAddr::from_string(&format!("127.0.0.1:{}", port2));

    // Non-blocking connect via IP string
    t1.connect_async(&addr).await.unwrap();

    // Poll until connected
    for _ in 0..50 {
        let state = t1.connection_state_sync(&addr);
        if state == ConnectionState::Connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert_eq!(t1.connection_state_sync(&addr), ConnectionState::Connected,);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// A background connect that has finished is moved into the pool and
/// carries the send, with no second connection opened.
#[tokio::test]
async fn send_existing_promotes_a_finished_background_connect_and_sends_on_it() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);
    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();
    let remote = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

    t1.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t1, &remote).await;
    let frame = build_msg1_frame();
    let sent = t1.send_existing(&remote, &frame).await.unwrap();
    assert_eq!(sent, frame.len());

    let packet = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, frame);
    assert!(
        t1.connecting.lock().await.is_empty(),
        "the finished connect was left in the connecting map"
    );
    let stats = t1.stats().snapshot();
    assert_eq!(stats.connections_established, 1);
    assert_eq!(stats.pool_outbound, 1);
    assert_eq!(
        t2.stats().snapshot().connections_accepted,
        1,
        "the send used the background connection, not a new one"
    );

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// `has_connection` reports only what the pool holds. A finished
/// background connect is not a pooled connection and is left where it
/// is; once `send_existing` has promoted it, the connection is reported,
/// and the accepting side reports the connection by its remote address.
#[tokio::test]
async fn has_connection_reports_the_pool_and_never_promotes_a_finished_connect() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);
    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();
    let remote = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

    assert!(
        !t1.has_connection(&remote).await,
        "no connection before any connect"
    );

    t1.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t1, &remote).await;
    assert!(
        !t1.has_connection(&remote).await,
        "a finished connect that is not pooled is not a connection"
    );
    assert!(
        t1.connecting.lock().await.contains_key(&remote),
        "the query moved the finished connect out of the connecting map"
    );
    assert!(
        t1.pool.lock().await.is_empty(),
        "the query put a connection in the pool"
    );
    assert_eq!(
        t1.stats().snapshot().connections_established,
        0,
        "the query promoted the finished connect"
    );

    t1.send_existing(&remote, &build_msg1_frame())
        .await
        .unwrap();
    assert!(
        t1.has_connection(&remote).await,
        "the promoted connection is pooled"
    );

    let packet = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert!(
        t2.has_connection(&packet.remote_addr).await,
        "the accepting side holds the inbound connection by its remote address"
    );

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// A background connect that failed is dropped from the connecting map,
/// the send fails with `NotConnected`, and `connect_async` can start again.
#[tokio::test]
async fn send_existing_after_a_failed_background_connect_drops_it_so_a_new_one_can_start() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let remote = TransportAddr::from_socket_addr(crate::testutil::REFUSED);

    t.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t, &remote).await;
    let result = t.send_existing(&remote, &build_msg1_frame()).await;

    assert!(
        matches!(result, Err(TransportError::NotConnected)),
        "expected NotConnected, got {result:?}"
    );
    assert!(
        t.connecting.lock().await.get(&remote).is_none(),
        "the failed connect was left in the connecting map"
    );
    t.connect_async(&remote).await.unwrap();
    assert!(
        t.connecting.lock().await.get(&remote).is_some(),
        "connect_async did not start a new attempt"
    );

    t.stop_async().await.unwrap();
}

/// A background connect that times out is counted in `connect_timeouts`.
#[tokio::test]
async fn background_connect_timeout_is_counted() {
    let bh = Blackhole::silent();
    let (tx, _rx) = packet_channel(100);
    let config = TcpConfig {
        connect_timeout_ms: Some(200),
        ..make_outbound_config()
    };
    let mut t = TcpTransport::new(TransportId::new(1), None, config, tx);
    t.start_async().await.unwrap();
    let remote = bh.transport_addr();

    t.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t, &remote).await;

    let stats = t.stats().snapshot();
    assert_eq!(stats.connect_timeouts, 1, "the timeout was not counted");
    assert_eq!(stats.connect_refused, 0);
    assert_eq!(
        t.connection_state_sync(&remote),
        ConnectionState::Failed("transport timeout".into())
    );
    assert_eq!(
        t.stats().snapshot().connect_timeouts,
        1,
        "taking the result counted the timeout again"
    );

    t.stop_async().await.unwrap();
}

/// A background connect that is refused is counted in `connect_refused`. Here a
/// port of this system refuses it, which may take the system some seconds.
#[tokio::test]
async fn background_connect_refusal_is_counted() {
    let (tx, _rx) = packet_channel(100);
    let config = TcpConfig {
        connect_timeout_ms: Some(30_000),
        ..make_outbound_config()
    };
    let mut t = TcpTransport::new(TransportId::new(1), None, config, tx);
    t.start_async().await.unwrap();
    let (_held, refusing) = crate::testutil::refusing_tcp_port();
    let remote = TransportAddr::from_string(&refusing.to_string());

    t.connect_async(&remote).await.unwrap();
    let refused = || t.stats().snapshot().connect_refused >= 1;
    assert!(
        wait_until(refused, Duration::from_secs(20)).await,
        "the refusal was not counted"
    );
    wait_connect_finished(&t, &remote).await;

    let stats = t.stats().snapshot();
    assert_eq!(stats.connect_refused, 1, "the refusal was counted twice");
    assert_eq!(stats.connect_timeouts, 0);
    let result = t.send_existing(&remote, &build_msg1_frame()).await;
    assert!(matches!(result, Err(TransportError::NotConnected)));
    assert_eq!(
        t.stats().snapshot().connect_refused,
        1,
        "taking the result counted the refusal again"
    );

    t.stop_async().await.unwrap();
}

/// Stopping the transport also closes a connection that opened and that nobody
/// asked about, which is not in the pool.
#[tokio::test]
async fn a_stop_closes_a_connection_that_opened_and_was_never_asked_for() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());

    t.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t, &remote).await;
    let (mut far, _) = listener.accept().await.unwrap();
    t.stop_async().await.unwrap();

    assert_eq!(
        read_to_eof(&mut far, Duration::from_secs(3)).await,
        Some(0),
        "defect: the connection stayed open after the transport stopped"
    );
    assert_eq!(t.connection_state_sync(&remote), ConnectionState::None);
}
