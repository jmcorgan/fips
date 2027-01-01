//! Connections an onion service accepts: the inbound cap, the first-frame and
//! idle deadlines, and a peer address that is used again.

use super::test_common::{join_by_hand, onion_service};
use super::*;
use crate::config::DirectoryServiceConfig;
use crate::testutil::{until_stopped, wait_until};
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

/// How many connections there may be is one number for the whole service. They
/// all come from the Tor daemon, whoever is behind them, so nothing may be
/// limited by where a connection comes from: here twelve from one address are
/// taken in, the thirteenth is refused, and the place of one that leaves goes to
/// the next.
#[tokio::test]
async fn an_onion_service_takes_every_connection_up_to_its_one_limit_from_one_address() {
    const CAP: u64 = 12;
    let (tx, _rx) = packet_channel(1);
    let (mut t, listen) = onion_service(Some(CAP as usize), tx, |_| {}).await;
    let counts = || {
        let s = t.stats().snapshot();
        (
            s.connections_accepted,
            s.connections_rejected,
            s.pool_inbound,
        )
    };
    let mut peers = Vec::new();
    for n in 1..=CAP {
        peers.push(TcpStream::connect(listen).await.unwrap());
        wait_until(|| counts().0 + counts().1 == n, Duration::from_secs(3)).await;
        assert_eq!(
            counts(),
            (n, 0, n),
            "defect: (accepted, refused, held) after connection {n} of the {CAP} allowed"
        );
    }

    let mut refused = TcpStream::connect(listen).await.unwrap();
    let mut byte = [0];
    let read = tokio::io::AsyncReadExt::read(&mut refused, &mut byte);
    let read = tokio::time::timeout(Duration::from_secs(3), read)
        .await
        .expect("defect: one too many is not closed");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    assert_eq!(
        counts(),
        (CAP, 1, CAP),
        "defect: (accepted, refused, held) after one too many"
    );

    drop(peers.pop());
    assert!(
        wait_until(|| counts().2 == CAP - 1, Duration::from_secs(3)).await,
        "precondition: one has left"
    );
    peers.push(TcpStream::connect(listen).await.unwrap());
    wait_until(
        || counts().0 + counts().1 == CAP + 2,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(
        counts(),
        (CAP + 1, 1, CAP),
        "defect: (accepted, refused, held) after a place was free again"
    );
    t.stop_async().await.unwrap();
}

/// Waiting for the node to take a frame does not use up the deadline for the
/// next one, which runs from the delivery. A node that is slow for longer than
/// the deadline would otherwise close every onion connection it was slow about.
#[tokio::test]
async fn the_idle_deadline_runs_from_the_delivery_of_the_last_frame() {
    let idle = Duration::from_millis(300);
    // The first frame fills the channel, and the receive loop waits to deliver
    // the second.
    let (tx, mut rx) = packet_channel(1);
    let (mut t, listen) = onion_service(None, tx, |t| t.set_inbound_idle_timeout(idle)).await;
    let mut peer = TcpStream::connect(listen).await.unwrap();
    let frames = [build_established_frame(8), build_established_frame(16)];
    for frame in &frames {
        peer.write_all(frame).await.unwrap();
    }
    let read = || t.stats().snapshot().packets_recv == 2;
    assert!(
        wait_until(read, Duration::from_secs(3)).await,
        "precondition: both frames were read"
    );

    tokio::time::sleep(3 * idle).await;
    assert_eq!(
        t.stats().pool_inbound_count(),
        1,
        "defect: the connection was closed while its frame waited for the node"
    );
    // Taking the first frame is what lets the second be delivered, so the
    // deadline starts no earlier than this.
    let taken = Instant::now();
    for frame in frames {
        let packet = tokio::time::timeout(Duration::from_secs(3), rx.recv());
        let packet = packet.await.expect("defect: a frame was not delivered");
        assert_eq!(packet.expect("the channel is open").data, frame);
    }
    assert!(
        wait_until(
            || t.stats().pool_inbound_count() == 0,
            Duration::from_secs(5)
        )
        .await,
        "defect: the silent connection was never closed"
    );
    let kept = taken.elapsed();
    assert!(
        kept >= idle,
        "defect: closed {kept:?} after its last delivery, and the deadline is {idle:?}"
    );
    assert_eq!(
        t.stats().snapshot().recv_errors,
        0,
        "a missed deadline is not a receive error"
    );
    t.stop_async().await.unwrap();
}

/// An onion connection closed at its deadline says so in the log, and then that
/// its receive loop stopped.
#[tokio::test]
async fn an_onion_connection_closed_at_its_deadline_logs_its_own_lines() {
    let (tx, _rx) = packet_channel(1);
    let short = Duration::from_millis(100);
    let (mut t, listen) = onion_service(None, tx, |t| t.set_first_frame_timeout(short)).await;
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let silent = TcpStream::connect(listen).await.unwrap();
    let remote = silent.local_addr().unwrap().to_string();
    let stopped = "Tor receive loop stopped";
    wait_until(|| logs.line(stopped).is_some(), Duration::from_secs(3)).await;
    drop(guard);

    let told = logs.records().into_iter();
    let told: Vec<_> = told.map(|(_, _, message)| message).collect();
    assert_eq!(
        told,
        [
            "Onion service accept loop starting",
            "Accepted inbound onion connection",
            "Tor receive loop starting",
            "No complete frame within the inbound deadline, dropping inbound Tor connection",
            "Tor receive loop stopped",
        ],
        "defect: the lines of a connection closed at its deadline"
    );
    let line = &logs.lines()[3];
    let field = |name| crate::testutil::log_field(line, name).unwrap_or_default();
    assert_eq!(
        (
            field("remote_addr"),
            field("deadline"),
            field("timeout_secs")
        ),
        (remote.as_str(), "\"first-frame\"", "0.1"),
        "defect: {line}"
    );
    t.stop_async().await.unwrap();
}

/// The slot of an onion connection that this node closes is free as soon as the
/// close returns, so the next peer gets it although the writer is still waiting
/// on the last one. That it waited shows in the end, when that peer reads and
/// gets every frame that was queued.
#[tokio::test]
async fn the_slot_of_a_closed_onion_connection_is_free_while_its_writer_is_stuck() {
    use tokio::io::AsyncReadExt;
    let (tx, mut rx) = packet_channel(1);
    let (mut t, listen) = onion_service(Some(1), tx, |_| {}).await;
    let mut deaf = TcpStream::connect(listen).await.unwrap();
    deaf.write_all(&build_msg1_frame()).await.unwrap();
    let remote = rx.recv().await.expect("the peer is in").remote_addr;
    let frame = [0xAB; 1400];
    let offer = async || t.send_existing(&remote, &frame).await.is_ok();
    // Stuck once a frame is still refused after a while with nothing sending.
    let mut queued = 0;
    loop {
        while offer().await {
            queued += 1;
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(crate::transport::stream::PARK_SETTLE).await;
        if !offer().await {
            break;
        }
        queued += 1;
    }

    let close = t.close_connection_async(&remote);
    tokio::time::timeout(Duration::from_millis(200), close)
        .await
        .expect("defect: the close waited on a writer that cannot finish");
    assert_eq!(
        t.stats().pool_inbound_count(),
        0,
        "defect: a closed connection still holds its slot"
    );
    let mut next = TcpStream::connect(listen).await.unwrap();
    next.write_all(&build_msg1_frame()).await.unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("defect: the next peer was refused")
        .unwrap();
    assert_eq!(
        packet.remote_addr,
        TransportAddr::from_socket_addr(next.local_addr().unwrap())
    );

    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), deaf.read_to_end(&mut rest))
        .await
        .expect("the closed connection ends once its queue is written")
        .unwrap();
    assert_eq!(
        rest.len(),
        queued * frame.len(),
        "defect: bytes written of a queue that was full at the close"
    );
    t.stop_async().await.unwrap();
}

/// A connection whose place another from the same address and port takes is read
/// no further: its receive loop is stopped, not left to find out by itself.
#[tokio::test]
async fn evicting_a_colliding_onion_entry_stops_its_receive_loop() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (tx, mut rx) = packet_channel(1);
    let (mut t, listen) = onion_service(None, tx, |_| {}).await;
    let client = tokio::net::TcpSocket::new_v4().unwrap();
    client.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let remote = TransportAddr::from_socket_addr(client.local_addr().unwrap());
    let ended = Arc::new(AtomicBool::new(false));
    let reader = until_stopped({
        let ended = ended.clone();
        move || ended.store(true, Ordering::Relaxed)
    });
    let writer = tokio::spawn(std::future::pending());
    join_by_hand(&t.pool, &t.stats, &remote, Some(listen), [writer, reader]);
    // It has to run once before it can be stopped.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!ended.load(Ordering::Relaxed), "precondition: it runs");

    let mut again = client.connect(listen).await.unwrap();
    again.write_all(&build_msg1_frame()).await.unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("precondition: the new connection is in")
        .unwrap();
    assert_eq!(packet.remote_addr, remote);
    assert!(
        wait_until(|| ended.load(Ordering::Relaxed), Duration::from_secs(1)).await,
        "defect: the receive loop of the replaced connection was left running"
    );
    assert_eq!(t.stats().pool_inbound_count(), 1);
    t.stop_async().await.unwrap();
}
