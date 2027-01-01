//! How a connection ends, and what that takes out of the pool.

use super::test_common::{make_config, nym_via_mock_proxy};
use super::*;
use crate::testutil::wait_until;
use crate::transport::framing::build_msg1_frame;
use crate::transport::packet_channel;
use crate::transport::test_dial::connected;

/// A connection displaced from the pool by a newer one at the same address
/// must not remove the newer one when its own receive loop ends.
///
/// Both are built by `promote_connection`, and the MTU marks which entry
/// is pooled. The last step checks the newer connection still removes its
/// own entry.
#[tokio::test]
async fn nym_displaced_connection_cannot_remove_its_successor() {
    let (tx, _rx) = packet_channel(32);
    let nym = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let remote = TransportAddr::from_string(&listen.to_string());

    let a = TcpStream::connect(listen).await.unwrap();
    let (sa, _) = listener.accept().await.unwrap();
    let b = TcpStream::connect(listen).await.unwrap();
    let (sb, _) = listener.accept().await.unwrap();

    nym.promote_connection(&remote, a, 1400);
    nym.promote_connection(&remote, b, 1300);
    {
        let pool = nym.pool.lock().await;
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.get(&remote).map(|c| c.mtu), Some(1300));
    }

    drop(sa);
    assert!(
        wait_until(
            || nym.stats().snapshot().recv_errors == 1,
            Duration::from_secs(2)
        )
        .await,
        "the displaced connection's receive loop should have read EOF"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        nym.pool.lock().await.get(&remote).map(|c| c.mtu),
        Some(1300),
        "the displaced connection's teardown removed its successor"
    );

    drop(sb);
    assert!(
        wait_until(
            || nym.stats().snapshot().recv_errors == 2,
            Duration::from_secs(2)
        )
        .await,
        "the newer connection's receive loop should have read EOF"
    );
    assert!(
        wait_until(
            || nym.pool.try_lock().map(|p| p.is_empty()).unwrap_or(false),
            Duration::from_secs(2)
        )
        .await,
        "the newer connection's teardown should remove its own entry"
    );
}

/// A connection removes its own entry when the far side closes.
#[tokio::test]
async fn nym_connect_teardown_removes_its_own_entry() {
    let (mut dest, mut dest_rx, mut nym, target) = nym_via_mock_proxy().await;

    let frame = build_msg1_frame();
    connected(&nym, &target).await;
    nym.send_async(&target, &frame).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), dest_rx.recv())
        .await
        .expect("timeout waiting for packet")
        .expect("channel closed");
    assert_eq!(received.data, frame);
    assert_eq!(nym.pool.lock().await.len(), 1);

    dest.stop_async().await.unwrap();
    assert!(
        wait_until(
            || nym.pool.try_lock().map(|p| p.is_empty()).unwrap_or(false),
            Duration::from_secs(5)
        )
        .await,
        "the receive loop should remove its own entry"
    );
    assert_eq!(
        nym.stats().snapshot().recv_errors,
        1,
        "the empty pool must be the receive loop's teardown"
    );

    nym.stop_async().await.unwrap();
}
