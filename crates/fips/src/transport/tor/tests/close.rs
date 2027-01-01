//! How a connection ends, by a close, a failed write or its receive loop, and
//! what that takes out of the pool.

use super::test_common::{build_msg1_frame, make_config};
use super::*;
use crate::config::TcpConfig;
use crate::testutil::wait_until;
use crate::transport::packet_channel;
use crate::transport::socks5::mock::MockSocks5Server;
use crate::transport::tcp::TcpTransport;

#[tokio::test]
async fn test_close_connection() {
    // Set up destination + mock proxy
    let (dest_tx, _dest_rx) = packet_channel(32);
    let dest_config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut dest = TcpTransport::new(TransportId::new(100), None, dest_config, dest_tx);
    dest.start_async().await.unwrap();
    let dest_addr = dest.local_addr().unwrap();

    let mock = MockSocks5Server::new(dest_addr).await.unwrap();
    let proxy_addr = mock.addr();
    let _proxy_handle = mock.spawn();

    let (tor_tx, _tor_rx) = packet_channel(32);
    let tor_config = TorConfig {
        socks5_addr: Some(proxy_addr.to_string()),
        ..Default::default()
    };
    let mut tor = TorTransport::new(TransportId::new(200), None, tor_config, tor_tx);
    tor.start_async().await.unwrap();

    // Send to establish a connection
    let target = TransportAddr::from_string(&dest_addr.to_string());
    tor.send_async(&target, &build_msg1_frame()).await.unwrap();

    // Verify pool has the connection
    {
        let pool = tor.pool.lock().await;
        assert_eq!(pool.len(), 1);
    }

    // Close the connection
    tor.close_connection_async(&target).await;

    // Verify pool is empty
    {
        let pool = tor.pool.lock().await;
        assert_eq!(pool.len(), 0);
    }

    tor.stop_async().await.unwrap();
    dest.stop_async().await.unwrap();
}

/// A receive-loop exit and a `close_connection_async` on the same address
/// must decrement the outbound pool counter exactly once. The recv-loop
/// teardown and `close_connection_async` both remove-then-decrement only
/// when their own `remove()` returned the entry, so whichever runs second
/// finds nothing and does not double-decrement (which would wrap the
/// counter far below zero).
#[tokio::test]
async fn test_recv_exit_and_close_decrement_pool_once() {
    let (dest_tx, _dest_rx) = packet_channel(32);
    let dest_config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut dest = TcpTransport::new(TransportId::new(100), None, dest_config, dest_tx);
    dest.start_async().await.unwrap();
    let dest_addr = dest.local_addr().unwrap();

    let mock = MockSocks5Server::new(dest_addr).await.unwrap();
    let proxy_addr = mock.addr();
    let _proxy_handle = mock.spawn();

    let (tor_tx, _tor_rx) = packet_channel(32);
    let tor_config = TorConfig {
        socks5_addr: Some(proxy_addr.to_string()),
        ..Default::default()
    };
    let mut tor = TorTransport::new(TransportId::new(200), None, tor_config, tor_tx);
    tor.start_async().await.unwrap();

    // Establish an outbound connection: pool_outbound == 1.
    let target = TransportAddr::from_string(&dest_addr.to_string());
    tor.send_async(&target, &build_msg1_frame()).await.unwrap();
    assert_eq!(tor.stats().snapshot().pool_outbound, 1);

    // Drop the destination so the recv loop hits EOF and runs its
    // teardown, removing the entry and decrementing exactly once.
    dest.stop_async().await.unwrap();

    let mut waited = 0;
    while tor.stats().snapshot().pool_outbound != 0 && waited < 100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        waited += 1;
    }
    assert_eq!(
        tor.stats().snapshot().pool_outbound,
        0,
        "recv-loop teardown should decrement the outbound counter once"
    );

    // A close on the now-absent address must not decrement again.
    tor.close_connection_async(&target).await;
    assert_eq!(
        tor.stats().snapshot().pool_outbound,
        0,
        "the second remover must not decrement (no underflow below zero)"
    );

    tor.stop_async().await.unwrap();
}

/// A connection displaced from the pool by a newer one at the same address
/// must not remove the newer one when its own receive loop ends.
///
/// Both are built by `promote_connection`, and the MTU marks which entry
/// is pooled. The last step checks the newer connection still removes its
/// own entry.
#[tokio::test]
async fn tor_displaced_connection_cannot_remove_its_successor() {
    let (tx, _rx) = packet_channel(32);
    let tor = TorTransport::new(TransportId::new(1), None, make_config(), tx);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let remote = TransportAddr::from_string(&listen.to_string());

    let a = TcpStream::connect(listen).await.unwrap();
    let (sa, _) = listener.accept().await.unwrap();
    let b = TcpStream::connect(listen).await.unwrap();
    let (sb, _) = listener.accept().await.unwrap();

    tor.promote_connection(&remote, a, 1400);
    tor.promote_connection(&remote, b, 1300);
    {
        let pool = tor.pool.lock().await;
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.get(&remote).map(|c| c.mtu), Some(1300));
    }

    drop(sa);
    assert!(
        wait_until(
            || tor.stats().snapshot().recv_errors == 1,
            Duration::from_secs(2)
        )
        .await,
        "the displaced connection's receive loop should have read EOF"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        tor.pool.lock().await.get(&remote).map(|c| c.mtu),
        Some(1300),
        "the displaced connection's teardown removed its successor"
    );

    drop(sb);
    assert!(
        wait_until(
            || tor.stats().snapshot().recv_errors == 2,
            Duration::from_secs(2)
        )
        .await,
        "the newer connection's receive loop should have read EOF"
    );
    assert!(
        wait_until(
            || tor.pool.try_lock().map(|p| p.is_empty()).unwrap_or(false),
            Duration::from_secs(2)
        )
        .await,
        "the newer connection's teardown should remove its own entry"
    );
}
