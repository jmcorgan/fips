//! How the receive loop ends, and which pool entry it takes with it.

use super::backend::{start_connection, tcp_receive_loop};
use super::test_common::{
    blocked_on_delivery, capped_deaf_listener, hand_made, make_outbound_config, park_tcp_writer,
    read_to_eof,
};
use super::*;
use crate::testutil::wait_until;
use crate::transport::framing::build_msg1_frame;
use crate::transport::packet_channel;
use crate::transport::test_dial::connected;
use fips_core::transport::stream::table::End;
use tokio::io::AsyncWriteExt;
use tokio::time::{Instant, timeout};

/// A connection's loop may have nothing to wait for: here the peer has closed
/// before the loop starts. It still ends after its connection has joined, and
/// takes it out. One that ended before would leave behind an entry and a slot
/// that no task is left to give back.
///
/// The loop runs on another thread while this one is still joining, and is
/// given time to end too soon.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loop_that_ends_at_once_cleans_up_after_its_connection_has_joined() {
    let (tx, _rx) = packet_channel(10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    drop(TcpStream::connect(listen).await.unwrap());
    let (server, peer_addr) = listener.accept().await.unwrap();

    let stats = Arc::new(TcpStats::new());
    let pool = Arc::new(Pool::new(stats.clone()));
    let key = PoolKey::inbound(TransportAddr::from_socket_addr(peer_addr), listen);
    pool.lock().join(key.clone(), Some(peer_addr.ip()), |id| {
        let id_of = TransportId::new(1);
        let conn = start_connection(server, &key, id, 1400, id_of, &tx, &pool, &stats);
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !conn.recv_task.is_finished(),
            "defect: the loop ended before its connection had joined"
        );
        conn
    });
    assert!(
        wait_until(|| pool.lock().table().total() == 0, Duration::from_secs(3)).await,
        "defect: the connection was left in the pool with no loop"
    );
    assert_eq!(
        (stats.pool_inbound_count(), stats.snapshot().recv_errors),
        (0, 1),
        "defect: (inbound slots held, connections read to their end)"
    );
}

/// What is still queued when a receive loop ends on EOF is not written to a
/// peer that has gone.
///
/// The writer is parked on a peer that does not read, with a full queue.
/// The peer then half-closes, which ends the receive loop, and only
/// afterwards reads. A writer that still got its queue would deliver every
/// frame; it delivers fewer, since the queue alone holds more frames than
/// the kernel buffers leave unread.
///
/// A busy writer ends for two reasons: the loop aborts it, and the table,
/// which it asks for the next frame, tells it to stop. This test passes while
/// either holds. The next one needs the first.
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

/// A receive loop that ends on EOF also stops a writer that has nothing to
/// write. That one sleeps and asks the table for nothing, so only the loop can
/// end it. Left asleep it would hold a task and a socket for every connection a
/// peer closes, and the peer would never read the end of the stream.
#[tokio::test]
async fn a_receive_loop_that_ends_stops_a_writer_that_sleeps() {
    let (tx, _rx) = packet_channel(1);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_socket_addr(listener.local_addr().unwrap());
    let frame = build_msg1_frame();
    connected(&t, &remote).await;
    let (mut peer, _) = listener.accept().await.unwrap();

    // The writer counts a frame and goes to sleep in one step, and this test
    // shares its thread, so it sleeps once the count is seen.
    t.send_existing(&remote, &frame).await.unwrap();
    assert!(
        wait_until(
            || t.stats().snapshot().packets_sent == 1,
            Duration::from_secs(3)
        )
        .await,
        "precondition: the frame was written"
    );
    peer.shutdown().await.unwrap();
    assert_eq!(
        read_to_eof(&mut peer, Duration::from_secs(3)).await,
        Some(frame.len()),
        "defect: the socket stays open towards a peer that has closed"
    );

    t.stop_async().await.unwrap();
}

/// A connection displaced from the pool by a newer one at the same address
/// must not remove the newer one when its own receive loop ends.
///
/// Both join as one that a dial opened does, and the MTU marks which entry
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

    let dialler = t1.dialler();
    dialler.join(&mut t1.pool.lock(), &remote, a, 1400);
    // Let its loop start and wait for a frame, before it is displaced.
    tokio::time::sleep(Duration::from_millis(20)).await;
    dialler.join(&mut t1.pool.lock(), &remote, b, 1300);
    {
        let shared = t1.pool.lock();
        assert_eq!(shared.table().total(), 1);
        assert_eq!(shared.find(&remote).map(|c| c.mtu), Some(1300));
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
        t1.pool.lock().find(&remote).map(|c| c.mtu),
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
            || t1.pool.lock().table().total() == 0,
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

    let key = PoolKey::outbound(remote.clone());
    let stats = Arc::new(TcpStats::new());
    let pool = Arc::new(Pool::new(stats.clone()));
    let mut old = None;
    pool.lock().join(key.clone(), None, |id| {
        old = Some(id);
        hand_made(0)
    });
    let running = tokio::spawn(tcp_receive_loop(
        read_half,
        TransportId::new(1),
        key.clone(),
        old.expect("the first was given an id"),
        tx,
        pool.clone(),
        stats.clone(),
    ));
    // It waits for a frame by now, and is not stopped as its place is taken.
    tokio::time::sleep(Duration::from_millis(20)).await;
    pool.lock().join(key, None, |_| hand_made(1234));
    assert_eq!(stats.snapshot().pool_outbound, 1);

    drop(client);
    timeout(Duration::from_secs(3), running)
        .await
        .expect("the loop ends on EOF")
        .unwrap();
    assert_eq!(
        stats.snapshot().recv_errors,
        1,
        "the loop should have ended on EOF"
    );

    assert_eq!(
        pool.lock().find(&remote).map(|c| c.mtu),
        Some(1234),
        "the teardown removed a newer connection at its address"
    );
    assert_eq!(
        stats.snapshot().pool_outbound,
        1,
        "the teardown decremented for a connection it did not remove"
    );
}

/// A frame that comes once its connection has been taken out is nobody's: the
/// loop neither delivers nor counts it, and ends.
///
/// The loop is run by hand and stopped by nobody, as if the close had not
/// reached it yet.
#[tokio::test]
async fn a_frame_read_after_its_connection_has_left_is_dropped() {
    let (tx, mut rx) = packet_channel(10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(listen).await.unwrap();
    let (server, peer_addr) = listener.accept().await.unwrap();
    let (read_half, _write_half) = server.into_split();

    let key = PoolKey::outbound(TransportAddr::from_socket_addr(peer_addr));
    let stats = Arc::new(TcpStats::new());
    let pool = Arc::new(Pool::new(stats.clone()));
    let mut own = None;
    pool.lock().join(key.clone(), None, |id| {
        own = Some(id);
        hand_made(1400)
    });
    let id = own.expect("it was given an id");
    let running = tokio::spawn(tcp_receive_loop(
        read_half,
        TransportId::new(1),
        key.clone(),
        id,
        tx,
        pool.clone(),
        stats.clone(),
    ));

    // Once its first frame is here, the loop waits for the next one.
    client.write_all(&build_msg1_frame()).await.unwrap();
    timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("precondition: a frame of a pooled connection is delivered")
        .expect("precondition: the loop runs");
    let left = pool.lock().ended(id, End::Local);
    assert_eq!(left.map(|left| left.closed.entry.frames), Some(1));

    client.write_all(&build_msg1_frame()).await.unwrap();
    let next = timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("defect: the loop still runs");
    assert!(next.is_none(), "defect: the frame was delivered");
    assert_eq!(stats.snapshot().packets_recv, 1, "defect: it was counted");
    running.await.unwrap();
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
    assert_eq!(
        t1.pool.lock().table().total(),
        0,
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
    assert_eq!(b.transport.pool.lock().table().total(), 0);

    b.transport.stop_async().await.unwrap();
}
