//! Connections an onion service accepts: the inbound cap, the first-frame and
//! idle deadlines, and a peer address that is used again.

use super::*;
use crate::config::DirectoryServiceConfig;
use crate::testutil::wait_until;
use crate::transport::framing::{build_established_frame, build_msg1_frame};
use crate::transport::packet_channel;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn test_directory_mode_accept_inbound() {
    let dir = TempDir::new().unwrap();
    let hostname_path = dir.path().join("hostname");
    std::fs::write(
        &hostname_path,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2.onion\n",
    )
    .unwrap();

    let (tx, _rx) = packet_channel(32);
    let config = TorConfig {
        mode: Some("directory".to_string()),
        socks5_addr: Some("127.0.0.1:19050".to_string()),
        directory_service: Some(DirectoryServiceConfig {
            hostname_file: Some(hostname_path.to_str().unwrap().to_string()),
            bind_addr: Some("127.0.0.1:0".to_string()),
        }),
        ..Default::default()
    };
    let mut transport = TorTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();
    assert!(transport.accept_connections());

    transport.stop_async().await.unwrap();
}

/// Drives `tor_accept_loop` directly: the only production path to it is
/// `start_directory_mode`, which needs a Tor-managed hostname file and a
/// running daemon, so it is not reachable from a unit test.
fn spawn_onion_accept_loop(
    listener: TcpListener,
    packet_tx: PacketTx,
    first_frame: Duration,
    idle: Duration,
) -> (ProxiedPool<Direction>, Arc<TorStats>, JoinHandle<()>) {
    let pool: ProxiedPool<Direction> = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(TorStats::new());
    let handle = tokio::spawn(tor_accept_loop(
        listener,
        TransportId::new(1),
        packet_tx,
        pool.clone(),
        1400,
        64,
        InboundDeadline { first_frame, idle },
        stats.clone(),
    ));
    (pool, stats, handle)
}

/// The deadline covers a *complete* first frame, not merely the first
/// byte: a remote that dribbles a prefix inside the deadline and the
/// remainder after it must still lose its slot, and the late frame must
/// not be delivered.
#[tokio::test]
async fn byte_dripped_first_onion_frame_past_deadline_is_dropped() {
    let (tx, mut rx) = packet_channel(32);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let (_pool, stats, accept) = spawn_onion_accept_loop(
        listener,
        tx,
        Duration::from_millis(300),
        Duration::from_secs(5),
    );

    let frame = build_msg1_frame();
    let mut peer = TcpStream::connect(listen).await.unwrap();
    // Prefix inside the deadline, remainder well past it.
    peer.write_all(&frame[..4]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let _ = peer.write_all(&frame[4..]).await;

    assert!(
        tokio::time::timeout(Duration::from_millis(500), rx.recv())
            .await
            .is_err(),
        "a first onion frame completing after the deadline must not be delivered"
    );
    assert!(
        wait_until(|| stats.pool_inbound_count() == 0, Duration::from_secs(2)).await,
        "the dripped onion connection should have released its slot"
    );

    drop(peer);
    accept.abort();
}

/// The smallest frame the reader accepts as established, which the node
/// drops without closing the transport when it names no session.
fn squatter_frame() -> Vec<u8> {
    let frame = build_established_frame(0);
    assert_eq!(frame.len(), crate::proto::fmp::wire::ENCRYPTED_MIN_SIZE);
    frame
}

/// Mirror of the TCP case: an onion-side remote that sends one frame and
/// then goes silent must lose its slot at the idle deadline. The
/// first-frame deadline is far above the idle one, so the release is the
/// idle deadline's doing. Break-check: scope the deadline in the shared
/// loop back to the first read and the count stays at 1.
#[tokio::test]
async fn onion_connection_that_goes_silent_after_one_frame_releases_its_slot() {
    let (tx, mut rx) = packet_channel(32);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let (pool, stats, accept) = spawn_onion_accept_loop(
        listener,
        tx,
        Duration::from_secs(5),
        Duration::from_millis(300),
    );

    let mut squatter = TcpStream::connect(listen).await.unwrap();
    squatter.write_all(&squatter_frame()).await.unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the squatter's frame")
        .expect("packet channel closed");
    assert_eq!(packet.data, squatter_frame());
    assert_eq!(stats.pool_inbound_count(), 1);

    assert!(
        wait_until(|| stats.pool_inbound_count() == 0, Duration::from_secs(2)).await,
        "an onion connection silent after its first frame should lose its slot at the idle deadline"
    );
    assert!(pool.lock().await.is_empty());

    drop(squatter);
    accept.abort();
}

/// The healthy path: an onion connection delivering a frame more often
/// than the idle deadline keeps its slot across many deadlines.
///
/// Break-check: a deadline that does not re-arm on each frame (a single
/// deadline from accept) drops the connection after the first second.
#[tokio::test]
async fn onion_connection_sending_a_frame_every_interval_below_the_idle_deadline_is_kept() {
    let (tx, mut rx) = packet_channel(32);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let (pool, stats, accept) =
        spawn_onion_accept_loop(listener, tx, Duration::from_secs(1), Duration::from_secs(1));

    let mut peer = TcpStream::connect(listen).await.unwrap();
    // Twelve frames 250 ms apart: 3 s, three idle deadlines, with 750 ms
    // of slack between each frame and the deadline it re-arms.
    for i in 0..12 {
        peer.write_all(&squatter_frame()).await.unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timeout waiting for frame {i}"))
            .expect("packet channel closed");
        assert_eq!(packet.data, squatter_frame());
        assert_eq!(
            stats.pool_inbound_count(),
            1,
            "an onion connection delivering frames inside the idle deadline must keep its slot (frame {i})"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(!pool.lock().await.is_empty());

    drop(peer);
    accept.abort();
}

/// The accept loop can be torn down between the pool insert and the
/// `ready_tx.send()`: the sender is dropped, so `ready_rx.await` returns
/// `Err`. The receive loop must still fall through to its cleanup, or the
/// pooled entry and its inbound-counter increment are stranded with no
/// task left to undo them. A bare `return` on the error path fails both
/// assertions below.
#[tokio::test]
async fn onion_receive_loop_cleans_up_when_readiness_signal_is_dropped() {
    let (tx, _rx) = packet_channel(10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let client = TcpStream::connect(listen).await.unwrap();
    let (server, peer_addr) = listener.accept().await.unwrap();
    let remote = TransportAddr::from_string(&peer_addr.to_string());
    let (read_half, _write_half) = server.into_split();

    let pool: ProxiedPool<Direction> = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(TorStats::new());
    let id = next_conn_id();
    pool.lock().await.insert(
        remote.clone(),
        ProxiedConnection {
            send_tx: tokio::sync::mpsc::channel(1).0,
            path_tx: tokio::sync::mpsc::channel(1).0,
            send_task: tokio::spawn(async {}),
            recv_task: tokio::spawn(async {}),
            mtu: 1400,
            established_at: Instant::now(),
            meta: Direction::Inbound,
            id,
        },
    );
    stats.record_pool_inbound_added();
    assert_eq!(stats.pool_inbound_count(), 1);

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    drop(ready_tx);

    tor_receive_loop(
        read_half,
        TransportId::new(1),
        remote.clone(),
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

/// The losing interleaving, constructed rather than raced for: the peer is
/// already gone when the receive task starts, so without the barrier the
/// task runs its cleanup against an empty pool, removes nothing, and the
/// accept loop's increment lands afterwards and is never undone.
///
/// Break-check: pass `None` for `ready_rx`, or delete the `.await` on the
/// barrier in the shared loop, and the spawned task completes immediately.
/// The first assertion to go red is the "still parked" timeout below;
/// the pool-empty and count-zero assertions red after it.
#[tokio::test]
async fn inbound_slot_is_released_when_the_peer_dies_before_the_pool_insert() {
    let (tx, _rx) = packet_channel(10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let client = TcpStream::connect(listen).await.unwrap();
    let (server, peer_addr) = listener.accept().await.unwrap();
    let remote = TransportAddr::from_string(&peer_addr.to_string());
    drop(client);
    let (read_half, _write_half) = server.into_split();

    let pool: ProxiedPool<Direction> = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(TorStats::new());
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

    let recv_pool = pool.clone();
    let recv_stats = stats.clone();
    let recv_addr = remote.clone();
    let id = next_conn_id();
    let mut handle = tokio::spawn(async move {
        tor_receive_loop(
            read_half,
            TransportId::new(1),
            recv_addr,
            id,
            tx,
            recv_pool,
            recv_stats,
            Direction::Inbound,
            Some(InboundDeadline {
                first_frame: Duration::from_secs(5),
                idle: Duration::from_secs(5),
            }),
            Some(ready_rx),
        )
        .await;
    });

    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut handle)
            .await
            .is_err(),
        "the receive loop must stay parked on the barrier until the accept tail runs"
    );

    // The accept loop's tail, in order: insert, count, release.
    pool.lock().await.insert(
        remote.clone(),
        ProxiedConnection {
            send_tx: tokio::sync::mpsc::channel(1).0,
            path_tx: tokio::sync::mpsc::channel(1).0,
            send_task: tokio::spawn(async {}),
            recv_task: tokio::spawn(async {}),
            mtu: 1400,
            established_at: Instant::now(),
            meta: Direction::Inbound,
            id,
        },
    );
    stats.record_pool_inbound_added();
    let _ = ready_tx.send(());

    handle.await.unwrap();

    assert!(
        pool.lock().await.is_empty(),
        "the receive loop must remove the entry the accept loop inserted"
    );
    assert_eq!(
        stats.pool_inbound_count(),
        0,
        "a peer that dies before the pool insert must not leak its inbound slot"
    );
}

/// A reused ephemeral forward port can land a second accept on an address
/// whose previous entry has not finished cleaning up. The accept loop must
/// release the evicted entry's slot: left alone, the old receive task
/// later removes the entry the new one just inserted and decrements once,
/// leaking a slot and orphaning a live connection.
///
/// Break-check: drop the eviction arm in `tor_accept_loop` and the final
/// count is 2 rather than 1.
#[tokio::test]
async fn colliding_pool_key_releases_the_slot_of_the_entry_it_evicts() {
    use socket2::{Domain, Socket, Type};

    let (tx, _rx) = packet_channel(10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();

    // Bind the client socket first so its address is known before the
    // accept loop ever sees it: that makes the collision deterministic
    // instead of waiting for the kernel to reuse a port.
    let sock = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    sock.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let client_addr = sock.local_addr().unwrap().as_socket().unwrap();
    let remote = TransportAddr::from_string(&client_addr.to_string());

    let pool: ProxiedPool<Direction> = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(TorStats::new());

    // The stale entry: a receive task that never finishes, so nothing
    // removes it before the colliding accept arrives.
    pool.lock().await.insert(
        remote.clone(),
        ProxiedConnection {
            send_tx: tokio::sync::mpsc::channel(1).0,
            path_tx: tokio::sync::mpsc::channel(1).0,
            send_task: tokio::spawn(async {}),
            recv_task: tokio::spawn(std::future::pending::<()>()),
            mtu: 1400,
            established_at: Instant::now(),
            meta: Direction::Inbound,
            id: next_conn_id(),
        },
    );
    stats.record_pool_inbound_added();

    let accept = tokio::spawn(tor_accept_loop(
        listener,
        TransportId::new(1),
        tx,
        pool.clone(),
        1400,
        64,
        InboundDeadline {
            first_frame: Duration::from_secs(5),
            idle: Duration::from_secs(5),
        },
        stats.clone(),
    ));

    sock.connect(&listen.into()).unwrap();

    assert!(
        wait_until(
            || stats.snapshot().connections_accepted == 1,
            Duration::from_secs(2)
        )
        .await,
        "the colliding connection should have been accepted"
    );

    assert_eq!(
        stats.pool_inbound_count(),
        1,
        "evicting a stale entry must release its slot, not stack a second one"
    );
    assert_eq!(pool.lock().await.len(), 1);

    accept.abort();
    drop(sock);
}

/// A connection admitted by the onion accept loop removes its own entry and
/// releases its inbound slot when its receive loop ends.
#[tokio::test]
async fn onion_accept_teardown_removes_its_own_entry() {
    use socket2::{Domain, Socket, Type};

    let (tx, mut rx) = packet_channel(10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();

    let sock = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    sock.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let client_addr = sock.local_addr().unwrap().as_socket().unwrap();
    let remote = TransportAddr::from_string(&client_addr.to_string());

    let (pool, stats, accept) =
        spawn_onion_accept_loop(listener, tx, Duration::from_secs(5), Duration::from_secs(5));

    sock.connect(&listen.into()).unwrap();
    let std_stream: std::net::TcpStream = sock.into();
    std_stream.set_nonblocking(true).unwrap();
    let mut client = TcpStream::from_std(std_stream).unwrap();
    client.write_all(&build_msg1_frame()).await.unwrap();

    let packet = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the frame")
        .expect("packet channel closed");
    assert_eq!(packet.remote_addr, remote);
    assert!(pool.lock().await.contains_key(&remote));
    assert_eq!(stats.pool_inbound_count(), 1);

    drop(client);
    assert!(
        wait_until(|| stats.pool_inbound_count() == 0, Duration::from_secs(2)).await,
        "the receive loop should release the inbound slot"
    );
    assert!(
        !pool.lock().await.contains_key(&remote),
        "the receive loop should remove its own entry"
    );

    accept.abort();
}

/// When the onion accept loop evicts an entry at a colliding address, it
/// must stop that entry's writer as well as its receive task.
///
/// The stale writer holds a oneshot sender and never finishes, so the
/// sender is dropped only if the task is aborted: dropping its handle
/// alone leaves it running.
#[tokio::test]
async fn evicting_a_colliding_onion_entry_stops_its_writer() {
    use socket2::{Domain, Socket, Type};

    let (tx, _rx) = packet_channel(10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();

    let sock = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    sock.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let client_addr = sock.local_addr().unwrap().as_socket().unwrap();
    let remote = TransportAddr::from_string(&client_addr.to_string());

    let pool: ProxiedPool<Direction> = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(TorStats::new());
    let (guard_tx, guard_rx) = tokio::sync::oneshot::channel::<()>();
    pool.lock().await.insert(
        remote.clone(),
        ProxiedConnection {
            send_tx: tokio::sync::mpsc::channel(1).0,
            path_tx: tokio::sync::mpsc::channel(1).0,
            send_task: tokio::spawn(async move {
                let _guard = guard_tx;
                std::future::pending::<()>().await
            }),
            recv_task: tokio::spawn(std::future::pending::<()>()),
            mtu: 1400,
            established_at: Instant::now(),
            meta: Direction::Inbound,
            id: next_conn_id(),
        },
    );
    stats.record_pool_inbound_added();

    let accept = tokio::spawn(tor_accept_loop(
        listener,
        TransportId::new(1),
        tx,
        pool.clone(),
        1400,
        64,
        InboundDeadline {
            first_frame: Duration::from_secs(5),
            idle: Duration::from_secs(5),
        },
        stats.clone(),
    ));

    sock.connect(&listen.into()).unwrap();
    assert!(
        wait_until(
            || stats.snapshot().connections_accepted == 1,
            Duration::from_secs(2)
        )
        .await,
        "the colliding connection should have been accepted"
    );

    assert!(
        matches!(
            tokio::time::timeout(Duration::from_secs(1), guard_rx).await,
            Ok(Err(_))
        ),
        "the evicted entry's writer was left running"
    );

    accept.abort();
    drop(sock);
}
