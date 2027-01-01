//! How the receive loop ends, and which pool entry it takes with it.

use super::test_common::{
    blocked_on_delivery, capped_deaf_listener, conn_for, make_outbound_config, park_tcp_writer,
    read_to_eof,
};
use super::*;
use crate::testutil::wait_until;
use crate::transport::framing::build_msg1_frame;
use crate::transport::packet_channel;
use crate::transport::test_dial::connected;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

/// Break-check for the readiness barrier's error path.
///
/// Stands in for an accept loop aborted between the pool insert and the
/// `ready_tx.send()`: the sender is dropped, so `ready_rx.await` returns
/// `Err`. The receive loop must still fall through to its cleanup, or
/// the pooled entry and its inbound-counter increment are stranded with
/// no task left to undo them. A bare `return` on the error path fails
/// both assertions below.
#[tokio::test]
async fn receive_loop_cleans_up_when_readiness_signal_is_dropped() {
    let (tx, _rx) = packet_channel(10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let client = TcpStream::connect(listen).await.unwrap();
    let (server, peer_addr) = listener.accept().await.unwrap();
    let remote = TransportAddr::from_string(&peer_addr.to_string());
    let (read_half, _write_half) = server.into_split();

    let pool: ConnectionPool = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(TcpStats::new());
    let id = next_conn_id();
    pool.lock().await.insert(
        PoolKey::outbound(remote.clone()),
        TcpConnection {
            send_tx: mpsc::channel(1).0,
            path_tx: mpsc::channel(1).0,
            send_task: tokio::spawn(async {}),
            recv_task: tokio::spawn(async {}),
            mtu: 1400,
            established_at: Instant::now(),
            direction: Direction::Inbound,
            id,
        },
    );
    stats.record_pool_inbound_added();
    assert_eq!(stats.pool_inbound_count(), 1);

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    drop(ready_tx);

    tcp_receive_loop(
        read_half,
        TransportId::new(1),
        PoolKey::outbound(remote.clone()),
        id,
        tx,
        pool.clone(),
        stats.clone(),
        Direction::Inbound,
        Some(InboundDeadline {
            first_frame: Duration::from_millis(50),
            idle: Duration::from_millis(50),
        }),
        Some(ready_rx),
        Arc::default(),
    )
    .await;

    assert!(
        pool.lock().await.is_empty(),
        "an aborted accept must not strand a pool entry"
    );
    assert_eq!(
        stats.pool_inbound_count(),
        0,
        "an aborted accept must not strand an inbound-counter increment"
    );
    drop(client);
}

/// A receive loop that ends on EOF must stop its writer rather than leave
/// it writing to a peer that has gone.
///
/// The writer is parked on a peer that does not read, with a full queue.
/// The peer then half-closes, which ends the receive loop, and only
/// afterwards reads. A writer left running delivers every frame it had
/// queued; a stopped one delivers fewer, since the queue alone holds
/// more frames than the kernel buffers leave unread.
#[tokio::test]
async fn tcp_receive_teardown_stops_the_writer() {
    let (tx1, _rx1) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    t1.start_async().await.unwrap();
    let listener = capped_deaf_listener();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    let frame = vec![0xAB; 1400];

    let queued = park_tcp_writer(&t1, &remote, &frame).await;
    let (mut peer, _) = listener.accept().await.unwrap();

    peer.shutdown().await.unwrap();
    assert!(
        wait_until(
            || t1.stats().snapshot().pool_outbound == 0,
            Duration::from_secs(5)
        )
        .await,
        "the receive loop should have torn the connection down on EOF"
    );

    let read = read_to_eof(&mut peer, Duration::from_secs(10))
        .await
        .expect("the connection was never closed toward the peer");
    assert!(read > 0, "the kernel buffers held written frames");
    assert!(
        read < queued * frame.len(),
        "the writer kept writing after its receive loop tore the connection down: \
         read={read} queued_bytes={}",
        queued * frame.len()
    );

    t1.stop_async().await.unwrap();
}

/// A connection displaced from the pool by a newer one at the same address
/// must not remove the newer one when its own receive loop ends.
///
/// Both are built by `promote_connection`, and the MTU marks which entry
/// is pooled. The last step checks the newer connection still removes its
/// own entry.
#[tokio::test]
async fn tcp_displaced_connection_cannot_remove_its_successor() {
    let (tx1, _rx1) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    t1.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let remote = TransportAddr::from_string(&listen.to_string());

    let a = TcpStream::connect(listen).await.unwrap();
    let (sa, _) = listener.accept().await.unwrap();
    let b = TcpStream::connect(listen).await.unwrap();
    let (sb, _) = listener.accept().await.unwrap();

    t1.promote_connection(&remote, a, 1400);
    t1.promote_connection(&remote, b, 1300);
    {
        let pool = t1.pool.lock().await;
        assert_eq!(pool.len(), 1);
        assert_eq!(conn_for(&pool, &remote).map(|c| c.mtu), Some(1300));
    }

    drop(sa);
    assert!(
        wait_until(
            || t1.stats().snapshot().recv_errors == 1,
            Duration::from_secs(2)
        )
        .await,
        "the displaced connection's receive loop should have read EOF"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        conn_for(&*t1.pool.lock().await, &remote).map(|c| c.mtu),
        Some(1300),
        "the displaced connection's teardown removed its successor"
    );

    drop(sb);
    assert!(
        wait_until(
            || t1.stats().snapshot().recv_errors == 2,
            Duration::from_secs(2)
        )
        .await,
        "the newer connection's receive loop should have read EOF"
    );
    assert!(
        wait_until(
            || t1.pool.try_lock().map(|p| p.is_empty()).unwrap_or(false),
            Duration::from_secs(2)
        )
        .await,
        "the newer connection's teardown should remove its own entry"
    );

    t1.stop_async().await.unwrap();
}

/// A receive loop's teardown must leave alone a newer entry at its address,
/// and must not decrement the counter for it.
///
/// Calls the loop directly against a hand-built successor, so the check is
/// on the teardown alone and not on how a constructor wires it.
#[tokio::test]
async fn tcp_receive_teardown_leaves_a_newer_connection_at_the_same_address() {
    let (tx, _rx) = packet_channel(10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let client = TcpStream::connect(listen).await.unwrap();
    let (server, peer_addr) = listener.accept().await.unwrap();
    let remote = TransportAddr::from_string(&peer_addr.to_string());
    let (read_half, _write_half) = server.into_split();

    let pool: ConnectionPool = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(TcpStats::new());
    pool.lock().await.insert(
        PoolKey::outbound(remote.clone()),
        TcpConnection {
            send_tx: mpsc::channel(1).0,
            path_tx: mpsc::channel(1).0,
            send_task: tokio::spawn(async {}),
            recv_task: tokio::spawn(async {}),
            mtu: 1234,
            established_at: Instant::now(),
            direction: Direction::Outbound,
            id: next_conn_id(),
        },
    );
    stats.record_pool_outbound_added();
    assert_eq!(stats.snapshot().pool_outbound, 1);

    drop(client);
    tcp_receive_loop(
        read_half,
        TransportId::new(1),
        PoolKey::outbound(remote.clone()),
        next_conn_id(),
        tx,
        pool.clone(),
        stats.clone(),
        Direction::Outbound,
        None,
        None,
        Arc::default(),
    )
    .await;
    assert_eq!(
        stats.snapshot().recv_errors,
        1,
        "the loop should have ended on EOF"
    );

    assert_eq!(
        conn_for(&*pool.lock().await, &remote).map(|c| c.mtu),
        Some(1234),
        "the teardown removed a newer connection at its address"
    );
    assert_eq!(
        stats.snapshot().pool_outbound,
        1,
        "the teardown decremented for a connection it did not remove"
    );
}

/// A connection this end opened removes its own entry when its receive loop
/// ends.
#[tokio::test]
async fn tcp_connect_teardown_removes_its_own_entry() {
    use tokio::io::AsyncReadExt;
    let (tx1, _rx1) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    t1.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    let frame = build_msg1_frame();

    connected(&t1, &remote).await;
    t1.send_async(&remote, &frame).await.unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let mut buf = vec![0u8; frame.len()];
    timeout(Duration::from_secs(2), server.read_exact(&mut buf))
        .await
        .expect("timeout waiting for the frame")
        .unwrap();
    assert_eq!(buf, frame);
    assert_eq!(t1.stats().snapshot().pool_outbound, 1);

    drop(server);
    assert!(
        wait_until(
            || t1.stats().snapshot().pool_outbound == 0,
            Duration::from_secs(2)
        )
        .await,
        "the receive loop should release the outbound slot"
    );
    assert!(
        t1.pool.lock().await.is_empty(),
        "the receive loop should remove its own entry"
    );

    t1.stop_async().await.unwrap();
}

/// Waiting for the node to take a frame does not use up the deadline for the
/// next one, which runs from the delivery. A node that is slow for longer than
/// the deadline would otherwise close every connection it was slow about.
#[tokio::test]
async fn the_idle_deadline_runs_from_the_delivery_of_the_last_frame() {
    let idle = Duration::from_millis(300);
    let mut b = blocked_on_delivery(idle).await;
    tokio::time::sleep(3 * idle).await;
    assert_eq!(
        b.transport.stats().pool_inbound_count(),
        1,
        "defect: the connection was closed while its frame waited for the node"
    );

    // Taking the first frame is what lets the second be delivered, so the
    // deadline starts no earlier than this.
    let taken = Instant::now();
    b.drain().await;
    assert!(
        wait_until(
            || b.transport.stats().pool_inbound_count() == 0,
            Duration::from_secs(5)
        )
        .await,
        "defect: the silent connection was never closed"
    );
    let kept = taken.elapsed();
    assert!(
        kept >= idle,
        "defect: the connection was closed {kept:?} after its last delivery, and the deadline is {idle:?}"
    );
    assert_eq!(
        b.transport.stats().snapshot().recv_errors,
        0,
        "a missed deadline is not a receive error"
    );

    b.transport.stop_async().await.unwrap();
}

/// A connection the peer closed while a frame of it waits for the node keeps
/// its inbound slot until the node has taken the frame, and then gives it back.
#[tokio::test]
async fn a_peer_that_closes_while_its_frame_waits_for_the_node_keeps_its_slot_until_then() {
    let mut b = blocked_on_delivery(INBOUND_IDLE_TIMEOUT).await;
    b.peer.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        b.transport.stats().pool_inbound_count(),
        1,
        "defect: the slot was given back with a frame still waiting"
    );

    b.drain().await;
    assert!(
        wait_until(
            || b.transport.stats().pool_inbound_count() == 0,
            Duration::from_secs(3)
        )
        .await,
        "defect: the slot was not given back"
    );
    assert!(b.transport.pool.lock().await.is_empty());

    b.transport.stop_async().await.unwrap();
}
