//! Sending: which connection carries a frame, and what a sender is told when
//! there is none.

use super::test_common::{make_config, tor_behind_mock_proxy};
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
    let transport = TorTransport::new(TransportId::new(1), None, make_config(), tx);

    let addr = TransportAddr::from_string("127.0.0.1:2121");
    let result = transport.send_async(&addr, &[0u8; 10]).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_send_recv_via_socks5() {
    // Set up a TCP transport as the "destination" with a listener
    let (dest_tx, mut dest_rx) = packet_channel(32);
    let dest_config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut dest = TcpTransport::new(TransportId::new(100), None, dest_config, dest_tx);
    dest.start_async().await.unwrap();
    let dest_addr = dest.local_addr().unwrap();

    // Set up the mock SOCKS5 proxy pointing at the destination
    let mock = MockSocks5Server::new(dest_addr).await.unwrap();
    let proxy_addr = mock.addr();
    let _proxy_handle = mock.spawn();

    // Set up the Tor transport pointing at the mock proxy
    let (tor_tx, _tor_rx) = packet_channel(32);
    let tor_config = TorConfig {
        socks5_addr: Some(proxy_addr.to_string()),
        ..Default::default()
    };
    let mut tor = TorTransport::new(TransportId::new(200), None, tor_config, tor_tx);
    tor.start_async().await.unwrap();

    // Send a valid FMP frame (msg1) through the Tor transport
    let frame = build_msg1_frame();
    let target = TransportAddr::from_string(&dest_addr.to_string());
    connected(&tor, &target).await;
    tor.send_async(&target, &frame).await.unwrap();

    // Receive it on the destination
    let received = tokio::time::timeout(Duration::from_secs(5), dest_rx.recv())
        .await
        .expect("timeout waiting for packet")
        .expect("channel closed");

    assert_eq!(received.data, frame);

    // Clean up
    tor.stop_async().await.unwrap();
    dest.stop_async().await.unwrap();
}

/// With no pooled connection and no connect under way, `send_existing`
/// fails with `NotConnected` and opens nothing.
#[tokio::test]
async fn send_existing_without_connection_fails_fast_and_dials_nothing() {
    let (mut t, mut dest, _dest_rx, target) = tor_behind_mock_proxy().await;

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
