//! How a connection ends, by a close, a failed write or its receive loop, and
//! what that takes out of the pool.

use super::test_common::{dial_by_hand, join_by_hand, make_config};
use super::*;
use crate::config::TcpConfig;
use crate::testutil::{until_stopped, wait_until};
use crate::transport::packet_channel;
use crate::transport::socks5::mock::MockSocks5Server;
use crate::transport::tcp::TcpTransport;
use crate::transport::test_dial::connected;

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

    let target = TransportAddr::from_string(&dest_addr.to_string());
    connected(&tor, &target).await;

    // Verify pool has the connection
    assert_eq!(tor.pool.lock().table().total(), 1);

    // Close the connection
    tor.close_connection_async(&target).await;

    // Verify pool is empty
    assert_eq!(tor.pool.lock().table().total(), 0);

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
    connected(&tor, &target).await;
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
/// Both join as one that a dial opened does, and the MTU marks which entry
/// is pooled. The last step checks the newer connection still removes its
/// own entry.
#[tokio::test]
async fn tor_displaced_connection_cannot_remove_its_successor() {
    let (tx, _rx) = packet_channel(32);
    let mut tor = TorTransport::new(TransportId::new(1), None, make_config(), tx);
    tor.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let remote = TransportAddr::from_string(&listen.to_string());

    let a = TcpStream::connect(listen).await.unwrap();
    let (sa, _) = listener.accept().await.unwrap();
    let b = TcpStream::connect(listen).await.unwrap();
    let (sb, _) = listener.accept().await.unwrap();

    let of = tor.proxied();
    of.join_dialled(&mut tor.pool.lock(), &remote, a, 1400);
    // Let its loop start and wait for a frame, before it is displaced.
    tokio::time::sleep(Duration::from_millis(20)).await;
    of.join_dialled(&mut tor.pool.lock(), &remote, b, 1300);
    {
        let shared = tor.pool.lock();
        assert_eq!(shared.table().total(), 1);
        assert_eq!(shared.find(&remote).map(|c| c.mtu), Some(1300));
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
        tor.pool.lock().find(&remote).map(|c| c.mtu),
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
            || tor.pool.lock().table().total() == 0,
            Duration::from_secs(2)
        )
        .await,
        "the newer connection's teardown should remove its own entry"
    );
}

/// A stop ends the accept loop first and waits for it, so that a connection it
/// took in to the last is stopped with the others; then the task that watches the
/// daemon; then the dials; then the readers; and last the writers of connections
/// closed earlier. When it returns all of them have ended. The writer of a
/// connection still open is stopped but not waited for, so it is not looked for
/// here.
///
/// Waiting for one of them may hide that another is not waited for. So a second
/// round has neither the task that watches the daemon nor a connection closed
/// earlier, and what is left has to be waited for itself.
#[tokio::test]
async fn a_stop_ends_accepting_then_monitoring_then_dials_then_readers_then_closed_writers() {
    for all in [true, false] {
        a_stop_ends_its_tasks_in_order(all).await;
    }
}

async fn a_stop_ends_its_tasks_in_order(all: bool) {
    let (tx, _rx) = packet_channel(1);
    let mut t = TorTransport::new(TransportId::new(1), None, make_config(), tx);
    t.start_async().await.unwrap();
    let ended = Arc::new(std::sync::Mutex::new(Vec::new()));
    let note = |name: &'static str| {
        let ended = ended.clone();
        move || ended.lock().unwrap().push(name)
    };
    let done = || tokio::spawn(async {});
    let [closed, open, late, dialled] =
        ["192.0.2.1:9", "192.0.2.2:9", "192.0.2.3:9", "192.0.2.4:9"]
            .map(TransportAddr::from_string);
    let reader = until_stopped(note("reader"));
    join_by_hand(&t.pool, &open, None, [done(), reader]);
    dial_by_hand(&t, &dialled, note("dial"));
    if all {
        t.monitoring_task = Some(until_stopped(note("monitoring")));
        let writer = until_stopped(note("writer of the closed connection"));
        join_by_hand(&t.pool, &closed, None, [writer, done()]);
        t.close_connection_async(&closed).await;
    }
    let (accept, pool) = (note("accept loop"), t.pool.clone());
    t.accept_task = Some(until_stopped(move || {
        accept();
        let done = || tokio::spawn(async {});
        join_by_hand(&pool, &late, None, [done(), done()]);
    }));
    // Each has to run once before a stop can find it running.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(
        ended.lock().unwrap().is_empty(),
        "precondition: all of them run when the stop begins"
    );

    t.stop_async().await.unwrap();
    let mut order = vec![
        "accept loop",
        "monitoring",
        "dial",
        "reader",
        "writer of the closed connection",
    ];
    order.retain(|task| all || ["accept loop", "dial", "reader"].contains(task));
    assert_eq!(
        *ended.lock().unwrap(),
        order,
        "defect: what had ended when the stop returned, in order, with all of them: {all}"
    );
    assert_eq!(
        t.stats().snapshot().pool_outbound,
        0,
        "defect: a connection that came in as the accept loop ended was left"
    );
}

/// A connection this node dialled has no read deadline, whatever an accepted one
/// is given: it holds no place that others may want.
#[tokio::test]
async fn a_dialled_connection_that_stays_silent_is_kept_past_both_deadlines() {
    let (tx, _rx) = packet_channel(1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let mock = MockSocks5Server::new(target).await.unwrap();
    let config = TorConfig {
        socks5_addr: Some(mock.addr().to_string()),
        ..Default::default()
    };
    let _proxy = mock.spawn();
    let mut t = TorTransport::new(TransportId::new(1), None, config, tx);
    let short = Duration::from_millis(50);
    t.set_first_frame_timeout(short);
    t.set_inbound_idle_timeout(short);
    t.start_async().await.unwrap();
    let remote = TransportAddr::from_socket_addr(target);
    connected(&t, &remote).await;
    let (mut far, _) = listener.accept().await.unwrap();

    tokio::time::sleep(6 * short).await;
    assert!(
        t.has_connection(&remote).await,
        "defect: closed although it had sent nothing yet"
    );
    let frame = crate::transport::framing::build_msg1_frame();
    tokio::io::AsyncWriteExt::write_all(&mut far, &frame)
        .await
        .unwrap();
    let read = || t.stats().snapshot().packets_recv == 1;
    assert!(
        wait_until(read, Duration::from_secs(3)).await,
        "precondition: its first frame is read"
    );
    tokio::time::sleep(6 * short).await;
    assert!(
        t.has_connection(&remote).await,
        "defect: closed although it had sent nothing since its first frame"
    );
    t.stop_async().await.unwrap();
}
