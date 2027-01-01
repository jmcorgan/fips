//! Sending: which connection carries a frame, and what a sender is told when
//! there is none or the frame is too large.

use super::test_common::{make_config, nym_via_mock_proxy};
use super::*;
use crate::config::TcpConfig;
use crate::transport::framing::build_msg1_frame;
use crate::transport::packet_channel;
use crate::transport::socks5::mock::MockSocks5Server;
use crate::transport::tcp::TcpTransport;
use crate::transport::test_dial::connected;

#[tokio::test]
async fn test_send_not_started() {
    let (tx, _rx) = packet_channel(32);
    let transport = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    let addr = TransportAddr::from_string("127.0.0.1:2121");
    assert!(transport.send_async(&addr, &[0u8; 10]).await.is_err());
}

#[tokio::test]
async fn test_send_async_rejects_oversized_packet() {
    let (tx, _rx) = packet_channel(32);
    let mut transport = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.start_async().await.unwrap();

    let mtu = transport.mtu() as usize;
    let addr = TransportAddr::from_string("127.0.0.1:2121");

    // One byte over the MTU is rejected for its size, although there is
    // no connection either.
    let oversized = vec![0u8; mtu + 1];
    let result = transport.send_async(&addr, &oversized).await;
    assert!(matches!(result, Err(TransportError::MtuExceeded { .. })));

    // A packet at exactly the MTU is not rejected for size. (It still
    // fails, for want of a connection, but not with MtuExceeded.)
    let at_mtu = vec![0u8; mtu];
    let result = transport.send_async(&addr, &at_mtu).await;
    assert!(!matches!(result, Err(TransportError::MtuExceeded { .. })));

    transport.stop_async().await.unwrap();
}

/// End-to-end connect path: a real TCP transport is the destination, a
/// mock SOCKS5 proxy sits in front of it, and the Nym transport dials the
/// destination through the proxy. A valid FMP frame sent via the Nym
/// transport must arrive at the destination byte-for-byte.
#[tokio::test]
async fn test_send_recv_via_socks5() {
    // Destination TCP transport with a real listener.
    let (dest_tx, mut dest_rx) = packet_channel(32);
    let dest_config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut dest = TcpTransport::new(TransportId::new(100), None, dest_config, dest_tx);
    dest.start_async().await.unwrap();
    let dest_addr = dest.local_addr().unwrap();

    // Mock SOCKS5 proxy forwarding to the destination.
    let mock = MockSocks5Server::new(dest_addr).await.unwrap();
    let proxy_addr = mock.addr();
    let _proxy_handle = mock.spawn();

    // Nym transport pointing at the mock proxy.
    let (nym_tx, _nym_rx) = packet_channel(32);
    let nym_config = NymConfig {
        socks5_addr: Some(proxy_addr.to_string()),
        startup_timeout_secs: Some(5),
        connect_timeout_ms: Some(5000),
        ..Default::default()
    };
    let mut nym = NymTransport::new(TransportId::new(200), None, nym_config, nym_tx);
    nym.start_async().await.unwrap();

    // Send a valid FMP frame through the SOCKS5 (mixnet) path.
    let frame = build_msg1_frame();
    let target = TransportAddr::from_string(&dest_addr.to_string());
    connected(&nym, &target).await;
    nym.send_async(&target, &frame).await.unwrap();

    // It must arrive at the destination, byte-for-byte.
    let received = tokio::time::timeout(Duration::from_secs(5), dest_rx.recv())
        .await
        .expect("timeout waiting for packet")
        .expect("channel closed");
    assert_eq!(received.data, frame);

    nym.stop_async().await.unwrap();
    dest.stop_async().await.unwrap();
}

/// With no pooled connection and no connect under way, `send_existing`
/// fails with `NotConnected` and opens nothing.
#[tokio::test]
async fn send_existing_without_connection_fails_fast_and_dials_nothing() {
    let (mut dest, _dest_rx, mut t, target) = nym_via_mock_proxy().await;

    let result = t.send_existing(&target, &build_msg1_frame()).await;

    assert!(
        matches!(result, Err(TransportError::NotConnected)),
        "expected NotConnected, got {result:?}"
    );
    assert!(
        t.pool.lock().table().dial(&target).is_none(),
        "a connect was started"
    );
    assert_eq!(t.stats().snapshot().connections_established, 0);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        dest.stats().snapshot().connections_accepted,
        0,
        "the destination saw a connection"
    );

    t.stop_async().await.unwrap();
    dest.stop_async().await.unwrap();
}
