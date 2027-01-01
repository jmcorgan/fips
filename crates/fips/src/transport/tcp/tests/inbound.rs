//! What bounds an accepted connection: the inbound cap, the bound for each
//! source, and the first-frame and idle deadlines.

use super::test_common::{field, lines_with, make_config};
use super::*;
use crate::testutil::wait_until;
use crate::transport::framing::{build_established_frame, build_msg1_frame};
use crate::transport::packet_channel;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

fn capped_config(max_inbound: usize) -> TcpConfig {
    TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1400),
        max_inbound_connections: Some(max_inbound),
        ..Default::default()
    }
}

#[test]
fn effective_max_inbound_precedence() {
    let (tx, _rx) = packet_channel(100);

    // Neither set: built-in transport default (256).
    let t = TcpTransport::new(TransportId::new(1), None, make_config(), tx.clone());
    assert_eq!(t.effective_max_inbound(), 256);

    // Node-wide max_connections drives the cap when no per-transport key.
    let mut t = TcpTransport::new(TransportId::new(1), None, make_config(), tx.clone());
    t.set_node_max_connections(512);
    assert_eq!(t.effective_max_inbound(), 512);

    // Explicit per-transport key wins over the node-wide value.
    let cfg = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        max_inbound_connections: Some(64),
        ..Default::default()
    };
    let mut t = TcpTransport::new(TransportId::new(1), None, cfg, tx);
    t.set_node_max_connections(512);
    assert_eq!(t.effective_max_inbound(), 64);
}

/// With the cap filled by a silent socket, a genuine peer is refused
/// until the deadline frees the slot, and admitted afterwards.
///
/// Break-check: without the deadline the squatter never releases, so the
/// genuine peer's frame is never delivered and the final receive times
/// out.
#[tokio::test]
async fn inbound_cap_recovers_after_first_frame_deadline() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, capped_config(1), tx);
    transport.set_first_frame_timeout(Duration::from_millis(300));
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let squatter = TcpStream::connect(listen).await.unwrap();
    assert!(
        wait_until(
            || transport.stats().pool_inbound_count() == 1,
            Duration::from_secs(2)
        )
        .await,
        "the squatter should fill the cap of one"
    );

    // While the cap is full a genuine peer is rejected outright.
    let mut early = TcpStream::connect(listen).await.unwrap();
    let _ = early.write_all(&build_msg1_frame()).await;
    assert!(
        timeout(Duration::from_millis(200), rx.recv())
            .await
            .is_err(),
        "a peer arriving while the cap is full must not be admitted"
    );
    drop(early);

    // The deadline frees the slot without the squatter disconnecting.
    assert!(
        wait_until(
            || transport.stats().pool_inbound_count() == 0,
            Duration::from_secs(2)
        )
        .await,
        "the deadline should free the slot the squatter took"
    );

    let mut genuine = TcpStream::connect(listen).await.unwrap();
    genuine.write_all(&build_msg1_frame()).await.unwrap();
    let packet = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the genuine peer's frame")
        .expect("packet channel closed");
    assert_eq!(packet.data, build_msg1_frame());

    drop(squatter);
    drop(genuine);
    transport.stop_async().await.unwrap();
}

/// The smallest frame the reader accepts as established: a 16-byte
/// header, no payload, a 16-byte tag. The node drops one naming no
/// session without closing the transport, so it is what a squatter
/// sends to get past the first-frame deadline.
fn squatter_frame() -> Vec<u8> {
    let frame = build_established_frame(0);
    assert_eq!(frame.len(), crate::proto::fmp::wire::ENCRYPTED_MIN_SIZE);
    frame
}

/// A remote that sends one well-formed frame and then goes silent must
/// lose its inbound slot at the idle deadline, without disconnecting.
///
/// The first-frame deadline is set far above the idle one, so the
/// release can only be the idle deadline's doing. Break-check: scope the
/// deadline back to the first read only and the count stays at 1.
#[tokio::test]
async fn inbound_connection_that_goes_silent_after_one_established_frame_releases_its_slot() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.set_first_frame_timeout(Duration::from_secs(5));
    transport.set_inbound_idle_timeout(Duration::from_millis(300));
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let mut squatter = TcpStream::connect(listen).await.unwrap();
    squatter.write_all(&squatter_frame()).await.unwrap();
    let packet = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the squatter's frame")
        .expect("packet channel closed");
    assert_eq!(packet.data, squatter_frame());
    assert_eq!(
        transport.stats().pool_inbound_count(),
        1,
        "the connection should hold its slot once its first frame is in"
    );

    assert!(
        wait_until(
            || transport.stats().pool_inbound_count() == 0,
            Duration::from_secs(2)
        )
        .await,
        "a connection silent after its first frame should lose its slot at the idle deadline"
    );
    assert_eq!(
        transport.pool.lock().table().total(),
        0,
        "the pool entry should go with the slot"
    );

    drop(squatter);
    transport.stop_async().await.unwrap();
}

/// With the cap filled by a one-frame squatter, a genuine peer is refused
/// until the idle deadline frees the slot, and admitted afterwards.
///
/// Break-check: without the idle deadline the squatter never releases,
/// so the genuine peer's frame is never delivered.
#[tokio::test]
async fn inbound_cap_filled_by_one_frame_squatters_admits_a_genuine_peer_after_the_idle_deadline() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, capped_config(1), tx);
    transport.set_first_frame_timeout(Duration::from_secs(5));
    transport.set_inbound_idle_timeout(Duration::from_secs(1));
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let mut squatter = TcpStream::connect(listen).await.unwrap();
    squatter.write_all(&squatter_frame()).await.unwrap();
    timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the squatter's frame")
        .expect("packet channel closed");
    assert_eq!(transport.stats().pool_inbound_count(), 1);

    // While the cap is full a genuine peer is rejected outright. The
    // 250 ms window ends well inside the squatter's 1 s idle deadline.
    let mut early = TcpStream::connect(listen).await.unwrap();
    let _ = early.write_all(&build_msg1_frame()).await;
    assert!(
        timeout(Duration::from_millis(250), rx.recv())
            .await
            .is_err(),
        "a peer arriving while the cap is full must not be admitted"
    );
    drop(early);

    assert!(
        wait_until(
            || transport.stats().pool_inbound_count() == 0,
            Duration::from_secs(3)
        )
        .await,
        "the idle deadline should free the slot the squatter took"
    );

    let mut genuine = TcpStream::connect(listen).await.unwrap();
    genuine.write_all(&build_msg1_frame()).await.unwrap();
    let packet = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the genuine peer's frame")
        .expect("packet channel closed");
    assert_eq!(packet.data, build_msg1_frame());

    drop(squatter);
    drop(genuine);
    transport.stop_async().await.unwrap();
}

/// The healthy path: a connection that delivers a frame more often than
/// the idle deadline keeps its slot across many deadlines, and every
/// frame is delivered. This is the shape of a link kept alive only by
/// heartbeats.
///
/// Break-check: a deadline that does not re-arm on each frame (a single
/// deadline from accept) drops the connection after the first second.
#[tokio::test]
async fn inbound_connection_sending_a_frame_every_interval_below_the_idle_deadline_is_kept() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.set_first_frame_timeout(Duration::from_secs(1));
    transport.set_inbound_idle_timeout(Duration::from_secs(1));
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let mut peer = TcpStream::connect(listen).await.unwrap();
    // Twelve frames 250 ms apart: 3 s, three idle deadlines, with 750 ms
    // of slack between each frame and the deadline it re-arms.
    for i in 0..12 {
        peer.write_all(&squatter_frame()).await.unwrap();
        let packet = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timeout waiting for frame {i}"))
            .expect("packet channel closed");
        assert_eq!(packet.data, squatter_frame());
        assert_eq!(
            transport.stats().pool_inbound_count(),
            1,
            "a connection delivering frames inside the idle deadline must keep its slot (frame {i})"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(transport.stats().pool_inbound_count(), 1);
    assert_eq!(transport.pool.lock().table().total(), 1);

    drop(peer);
    transport.stop_async().await.unwrap();
}

/// The idle deadline covers a complete frame, not its first bytes: a
/// frame after the first whose prefix arrives inside the deadline and
/// whose remainder arrives after it is not delivered, and the slot is
/// released.
///
/// Break-check: bound only the prefix read and the body read waits
/// forever, so the late frame is delivered.
#[tokio::test]
async fn inbound_connection_dripping_a_frame_slower_than_the_idle_deadline_is_dropped() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.set_first_frame_timeout(Duration::from_secs(5));
    transport.set_inbound_idle_timeout(Duration::from_millis(300));
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let mut peer = TcpStream::connect(listen).await.unwrap();
    peer.write_all(&squatter_frame()).await.unwrap();
    timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the first frame")
        .expect("packet channel closed");

    let frame = squatter_frame();
    // Prefix inside the idle deadline, remainder well past it.
    peer.write_all(&frame[..4]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let _ = peer.write_all(&frame[4..]).await;

    assert!(
        timeout(Duration::from_millis(500), rx.recv())
            .await
            .is_err(),
        "a frame completing after the idle deadline must not be delivered"
    );
    assert!(
        wait_until(
            || transport.stats().pool_inbound_count() == 0,
            Duration::from_secs(2)
        )
        .await,
        "the dripped connection should have released its slot"
    );

    drop(peer);
    transport.stop_async().await.unwrap();
}

/// A genuine peer that is slow to start, but finishes its first frame
/// inside the deadline, is admitted.
#[tokio::test]
async fn slow_first_frame_within_deadline_is_admitted() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.set_first_frame_timeout(Duration::from_secs(1));
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let mut peer = TcpStream::connect(listen).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    peer.write_all(&build_msg1_frame()).await.unwrap();

    let packet = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout")
        .expect("packet channel closed");
    assert_eq!(packet.data, build_msg1_frame());
    assert_eq!(transport.stats().pool_inbound_count(), 1);

    drop(peer);
    transport.stop_async().await.unwrap();
}

/// The honest-slow-peer case the wrapper actually kills: a first frame
/// that *starts* inside the deadline but completes after it. The
/// deadline covers the whole frame, not its first byte, so the drip is
/// dropped and its slot released.
#[tokio::test]
async fn byte_dripped_first_frame_past_deadline_is_dropped() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.set_first_frame_timeout(Duration::from_millis(300));
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let frame = build_msg1_frame();
    let mut peer = TcpStream::connect(listen).await.unwrap();
    // Prefix inside the deadline, remainder well past it.
    peer.write_all(&frame[..4]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let _ = peer.write_all(&frame[4..]).await;

    assert!(
        timeout(Duration::from_millis(500), rx.recv())
            .await
            .is_err(),
        "a first frame completing after the deadline must not be delivered"
    );
    assert!(
        wait_until(
            || transport.stats().pool_inbound_count() == 0,
            Duration::from_secs(2)
        )
        .await,
        "the dripped connection should have released its slot"
    );

    drop(peer);
    transport.stop_async().await.unwrap();
}

/// Invariant guard: a deadline that expires immediately still leaves no
/// orphaned pool entry or counter increment behind.
///
/// With one thread the loop cannot run before its connection has joined. The
/// next test gives it others.
#[tokio::test]
async fn zero_deadline_leaves_no_orphaned_pool_entry() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.set_first_frame_timeout(Duration::ZERO);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let client = TcpStream::connect(listen).await.unwrap();

    // Sequence the checks off `connections_accepted`, which the accept
    // loop bumps only after its insert. Reading the pool counter first
    // would otherwise observe the pre-accept zero and prove nothing.
    assert!(
        wait_until(
            || transport.stats().snapshot().connections_accepted == 1,
            Duration::from_secs(2)
        )
        .await,
        "the accept loop should have admitted the connection"
    );
    assert!(
        wait_until(
            || transport.stats().pool_inbound_count() == 0
                && transport.pool.lock().table().total() == 0,
            Duration::from_secs(2)
        )
        .await,
        "an immediately expired deadline should leave neither a pool entry nor a counter increment"
    );

    drop(client);
    transport.stop_async().await.unwrap();
}

/// The accept loop starts a connection's receive loop while it holds the lock
/// that the loop needs before anything else, and lets go of it when the
/// connection has joined. A loop started without it could end first, and its
/// clean-up would find nothing. So other threads are free here to run a loop
/// the moment it is started, and often enough that some would end too early.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_connection_is_left_by_loops_that_end_as_soon_as_they_start() {
    const PEERS: u64 = 300;
    let (tx, _rx) = packet_channel(1);
    let config = TcpConfig {
        max_inbound_per_source: Some(PEERS as usize),
        max_inbound_connections: Some(PEERS as usize),
        ..make_config()
    };
    let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx);
    transport.set_first_frame_timeout(Duration::ZERO);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();
    for _ in 0..PEERS {
        drop(TcpStream::connect(listen).await.unwrap());
    }

    let accepted = || transport.stats().snapshot().connections_accepted;
    assert!(
        wait_until(|| accepted() == PEERS, Duration::from_secs(5)).await,
        "precondition: every peer is accepted"
    );
    let left = || transport.pool.lock().table().total();
    wait_until(|| left() == 0, Duration::from_secs(2)).await;
    assert_eq!(
        left(),
        0,
        "defect: connections left with no loop to end them"
    );
    assert_eq!(transport.stats().pool_inbound_count(), 0);

    transport.stop_async().await.unwrap();
}

/// The transport's accept lines are counted per source address, and the
/// whole pool's inbound count is given beside it.
#[tokio::test]
async fn an_accepted_connection_logs_how_many_inbound_connections_its_source_holds() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();
    let (logs, guard) = crate::testutil::capture_logs_scoped();

    let first = TcpStream::connect(listen).await.unwrap();
    let second = TcpStream::connect(listen).await.unwrap();
    assert!(
        wait_until(
            || transport.stats().pool_inbound_count() == 2,
            Duration::from_secs(2)
        )
        .await
    );
    let lines = lines_with(&logs, "Accepted inbound TCP connection");
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_eq!(field(&lines[0], "open_from_source"), "1", "{}", lines[0]);
    assert_eq!(field(&lines[1], "open_from_source"), "2", "{}", lines[1]);
    assert_eq!(field(&lines[1], "open_total"), "2", "{}", lines[1]);

    // A third connection from another address of the same host is a
    // different source.
    #[cfg(target_os = "linux")]
    let third = {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let stream = socket.connect(listen).await.unwrap();
        assert!(
            wait_until(
                || transport.stats().pool_inbound_count() == 3,
                Duration::from_secs(2)
            )
            .await
        );
        let lines = lines_with(&logs, "Accepted inbound TCP connection");
        assert_eq!(lines.len(), 3, "{lines:#?}");
        assert_eq!(field(&lines[2], "open_from_source"), "1", "{}", lines[2]);
        assert_eq!(field(&lines[2], "open_total"), "3", "{}", lines[2]);
        stream
    };
    drop(guard);

    drop((first, second));
    #[cfg(target_os = "linux")]
    drop(third);
    transport.stop_async().await.unwrap();
}

fn source_capped_config(source_cap: usize) -> TcpConfig {
    TcpConfig {
        max_inbound_per_source: Some(source_cap),
        ..capped_config(16)
    }
}

/// Open a connection to `listen` that sends one msg1 frame, and wait
/// for the frame to be delivered.
async fn admitted_peer(listen: SocketAddr, rx: &mut crate::transport::PacketRx) -> TcpStream {
    let mut peer = TcpStream::connect(listen).await.unwrap();
    peer.write_all(&build_msg1_frame()).await.unwrap();
    let packet = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for an admitted peer's frame")
        .expect("packet channel closed");
    assert_eq!(packet.data, build_msg1_frame());
    peer
}

/// With a per-source bound below the global cap, the connection past
/// the bound from one address is closed and counted, while a connection
/// from another address is still admitted.
///
/// Break-check: without the per-source gate the fourth connection's
/// frame is delivered and `source_rejected` stays 0.
#[tokio::test]
async fn inbound_connections_beyond_the_per_source_bound_are_refused_and_counted_while_another_source_is_admitted()
 {
    use tokio::io::AsyncReadExt;

    const N: usize = 3;
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, source_capped_config(N), tx);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let mut held = Vec::new();
    for _ in 0..N {
        held.push(admitted_peer(listen, &mut rx).await);
    }
    assert_eq!(transport.stats().pool_inbound_count(), N as u64);

    let mut over = TcpStream::connect(listen).await.unwrap();
    let _ = over.write_all(&build_msg1_frame()).await;
    assert!(
        timeout(Duration::from_millis(250), rx.recv())
            .await
            .is_err(),
        "a connection past the per-source bound must not be admitted"
    );
    let mut buf = [0u8; 16];
    match timeout(Duration::from_secs(2), over.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("the refused connection received {n} bytes"),
        Err(_) => panic!("the refused connection was left open"),
    }
    let stats = transport.stats().clone();
    assert!(
        wait_until(
            || stats.snapshot().source_rejected == 1,
            Duration::from_secs(2)
        )
        .await,
        "the refusal should be counted as per-source"
    );
    assert_eq!(stats.snapshot().connections_rejected, 1);
    assert_eq!(stats.pool_inbound_count(), N as u64);

    // Another address of the same host is a different source.
    #[cfg(target_os = "linux")]
    {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut other = socket.connect(listen).await.unwrap();
        other.write_all(&build_msg1_frame()).await.unwrap();
        let packet = timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("a connection from another source should be admitted")
            .expect("packet channel closed");
        assert_eq!(packet.data, build_msg1_frame());
        assert_eq!(stats.snapshot().source_rejected, 1);
        held.push(other);
    }

    drop(held);
    drop(over);
    transport.stop_async().await.unwrap();
}

/// The per-source count follows the pool, so a source at its bound is
/// admitted again once one of its connections closes.
///
/// Break-check: a per-source count that is never released on close
/// refuses the new connection.
#[tokio::test]
async fn a_source_at_its_per_source_bound_is_admitted_again_after_one_of_its_connections_closes() {
    const N: usize = 3;
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, source_capped_config(N), tx);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let mut held = Vec::new();
    for _ in 0..N {
        held.push(admitted_peer(listen, &mut rx).await);
    }
    drop(held.pop());
    assert!(
        wait_until(
            || transport.stats().pool_inbound_count() == (N - 1) as u64,
            Duration::from_secs(2)
        )
        .await,
        "the closed connection should leave the pool"
    );

    held.push(admitted_peer(listen, &mut rx).await);
    assert_eq!(transport.stats().snapshot().source_rejected, 0);
    assert_eq!(transport.stats().pool_inbound_count(), N as u64);

    drop(held);
    transport.stop_async().await.unwrap();
}
