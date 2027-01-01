//! Closing a connection, a writer that fails, and the line each close logs.

use super::backend::tcp_send_loop;
use super::test_common::{
    blocked_on_delivery, capped_deaf_listener, field, hand_made, lines_with, make_config,
    make_outbound_config, park_tcp_writer, read_to_eof, wait_connect_finished,
};
use super::*;
use crate::testutil::{until_stopped, wait_until};
use crate::transport::framing::{build_msg1_frame, build_msg2_frame};
use crate::transport::packet_channel;
use crate::transport::stream::park_writer;
use crate::transport::test_dial::connected;
use fips_core::transport::stream::SEND_QUEUE_DEPTH;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

#[tokio::test]
async fn test_close_connection() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, _rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr2 = t2.local_addr().unwrap();
    let remote = TransportAddr::from_string(&addr2.to_string());

    connected(&t1, &remote).await;

    // Connection should exist
    {
        let shared = t1.pool.lock();
        assert!(shared.find(&remote).is_some());
    }

    // Close it
    t1.close_connection_async(&remote).await;

    // Connection should be gone
    {
        let shared = t1.pool.lock();
        assert!(shared.find(&remote).is_none());
    }

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connection_drop_and_reconnect() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr2 = t2.local_addr().unwrap();
    let remote = TransportAddr::from_string(&addr2.to_string());

    let msg1 = build_msg1_frame();

    connected(&t1, &remote).await;
    t1.send_async(&remote, &msg1).await.unwrap();
    let _ = timeout(Duration::from_secs(1), rx2.recv()).await;

    // Force-close the connection
    t1.close_connection_async(&remote).await;

    // A new connect opens another connection, which carries the send
    connected(&t1, &remote).await;
    t1.send_async(&remote, &msg1).await.unwrap();

    let packet = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, msg1);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// A writer whose write fails must not remove a newer connection that has
/// taken its address in the pool.
///
/// The successor is marked by its MTU, and joins while the writer waits in a
/// write to a peer that does not read. The peer then resets the connection.
///
/// It takes many frames to make the writer wait on every system: Windows takes
/// one frame of any size whole while its send buffer is empty.
#[tokio::test]
async fn tcp_writer_error_leaves_a_newer_connection_at_the_same_address() {
    let listener = capped_deaf_listener();
    let listen = listener.local_addr().unwrap();
    let client = TcpStream::connect(listen).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let (_read_half, write_half) = client.into_split();
    let remote = TransportAddr::from_string(&listen.to_string());

    let key = PoolKey::outbound(remote.clone());
    let stats = Arc::new(TcpStats::new());
    let pool = Arc::new(Pool::new(stats.clone()));
    let wake = Arc::default();
    let mut old = None;
    pool.lock().join(key.clone(), None, |id| {
        old = Some(id);
        TcpConnection {
            wake: Arc::clone(&wake),
            ..hand_made(0)
        }
    });
    let writer = tokio::spawn(tcp_send_loop(
        write_half,
        TransportId::new(1),
        key.clone(),
        old.expect("the first was given an id"),
        pool.clone(),
        wake,
        stats.clone(),
    ));
    let queued = park_writer(
        async || {
            let sent = pool.lock().send(&remote, Lane::Data, vec![0; 1400]);
            if let Ok(Some(waits)) = &sent {
                waits.notify_one();
            }
            sent.is_ok()
        },
        async || pool.lock().table().room(&remote, Lane::Data),
    )
    .await;
    assert_eq!(
        queued - stats.snapshot().packets_sent as usize,
        1 + SEND_QUEUE_DEPTH,
        "precondition: the writer has a frame in hand"
    );
    pool.lock().join(key, None, |_| hand_made(1234));

    socket2::SockRef::from(&server)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(server);
    wait_until(|| writer.is_finished(), Duration::from_secs(5)).await;
    assert!(writer.is_finished(), "the writer never hit a write error");
    assert_eq!(
        stats.snapshot().send_errors,
        1,
        "the writer's error path must have run"
    );

    assert_eq!(
        pool.lock().find(&remote).map(|c| c.mtu),
        Some(1234),
        "a failed writer removed the newer connection at its address"
    );
}

/// Two live inbound connections can share one remote address when they
/// reach a wildcard listener on different local addresses. Each gets its
/// own pool entry, and closing the older one leaves the newer one's entry
/// and its connection alone.
///
/// The pool is keyed by four-tuple, so the two no longer share a key. That
/// closes the gap this test previously recorded: the second accept used to
/// replace the first entry without stopping its tasks while counting a
/// second inbound slot, so the inbound counter ended one above the pool
/// once both connections closed. The counter gates accepts, so repeating
/// that locked the listener out until the daemon restarted.
///
/// Break-check: with `PoolKey::inbound` ignoring its local address, the
/// pool holds one entry rather than two and the inbound counter does not
/// return to zero.
///
/// Linux only: it needs `127.0.0.2` on the loopback interface and Linux
/// `SO_REUSEADDR` semantics to bind two client sockets to one port.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn closing_the_older_of_two_inbound_connections_sharing_a_remote_address_keeps_the_newer_entry()
 {
    use socket2::{Domain, Socket, Type};
    use tokio::io::AsyncReadExt;

    let (tx, mut rx) = packet_channel(100);
    let config = TcpConfig {
        bind_addr: Some("0.0.0.0:0".to_string()),
        mtu: Some(1400),
        ..Default::default()
    };
    let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();
    let port = transport.local_addr().unwrap().port();

    let client = |local: SocketAddr| {
        let sock = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        sock.set_reuse_address(true).unwrap();
        sock.bind(&local.into()).unwrap();
        sock
    };
    let into_tokio = |sock: Socket| {
        let std_stream: std::net::TcpStream = sock.into();
        std_stream.set_nonblocking(true).unwrap();
        TcpStream::from_std(std_stream).unwrap()
    };
    let sock_a = client("127.0.0.1:0".parse().unwrap());
    let source = sock_a.local_addr().unwrap().as_socket().unwrap();
    let sock_b = client(source);
    let remote = TransportAddr::from_string(&source.to_string());
    let frame = build_msg1_frame();

    // Admit A before B dials, so B's entry is the one left in the pool.
    let target_a: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    sock_a.connect(&target_a.into()).unwrap();
    let mut a = into_tokio(sock_a);
    a.write_all(&frame).await.unwrap();
    let first = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for A's frame")
        .expect("packet channel closed");
    assert_eq!(first.remote_addr, remote);
    assert_eq!(transport.stats().snapshot().connections_accepted, 1);

    let target_b: SocketAddr = format!("127.0.0.2:{port}").parse().unwrap();
    sock_b.connect(&target_b.into()).unwrap();
    let mut b = into_tokio(sock_b);
    b.write_all(&frame).await.unwrap();
    let second = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for B's frame")
        .expect("packet channel closed");
    assert_eq!(
        second.remote_addr, remote,
        "B must arrive with the same remote address as A"
    );
    assert_eq!(transport.stats().snapshot().connections_accepted, 2);
    assert!(
        wait_until(
            || transport.stats().pool_inbound_count() == 2,
            Duration::from_secs(2)
        )
        .await,
        "both connections should hold an inbound slot"
    );
    {
        let shared = transport.pool.lock();
        let table = shared.table();
        assert_eq!(
            table.total(),
            2,
            "two live connections must not share one pool entry"
        );
        let mut locals: Vec<_> = table
            .keys()
            .map(|key| key.local.expect("an inbound key carries a local address"))
            .collect();
        locals.sort();
        assert_eq!(
            locals,
            vec![
                SocketAddr::from(([127, 0, 0, 1], port)),
                SocketAddr::from(([127, 0, 0, 2], port)),
            ],
            "the two entries should be the two four-tuples"
        );
        assert!(shared.find(&remote).is_some());
    }

    drop(a);
    assert!(
        wait_until(
            || transport.stats().snapshot().recv_errors == 1,
            Duration::from_secs(2)
        )
        .await,
        "A's receive loop should have read EOF"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    transport
        .send_existing(&remote, &frame)
        .await
        .expect("closing the older connection removed the newer connection's entry");
    let mut buf = vec![0u8; frame.len()];
    timeout(Duration::from_secs(2), b.read_exact(&mut buf))
        .await
        .expect("the surviving entry is not B's live connection")
        .unwrap();
    assert_eq!(buf, frame);

    drop(b);
    assert!(
        wait_until(
            || transport.stats().snapshot().recv_errors == 2,
            Duration::from_secs(2)
        )
        .await,
        "B's receive loop should have read EOF"
    );
    assert!(
        wait_until(
            || transport.pool.lock().table().total() == 0,
            Duration::from_secs(2)
        )
        .await,
        "B's teardown should remove its own entry"
    );

    transport.stop_async().await.unwrap();
}

/// A stopped transport holds no connection and counts none, whichever end
/// opened it, and reads from none. A count left over would take a slot from the
/// next start on, and a reader could still hand the node a frame.
#[tokio::test]
async fn a_stopped_transport_holds_and_counts_no_connection() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_socket_addr(listener.local_addr().unwrap());
    connected(&t, &remote).await;
    let peer = TcpStream::connect(t.local_addr().unwrap()).await.unwrap();
    let counts = || {
        let stats = t.stats().snapshot();
        (stats.pool_inbound, stats.pool_outbound)
    };
    assert!(
        wait_until(|| counts() == (1, 1), Duration::from_secs(3)).await,
        "precondition: one accepted and one dialled connection"
    );
    let peer = TransportAddr::from_socket_addr(peer.local_addr().unwrap());
    let readers = [&remote, &peer].map(|to| {
        let shared = t.pool.lock();
        shared.find(to).unwrap().recv_task.abort_handle()
    });

    t.stop_async().await.unwrap();
    let stats = t.stats().snapshot();
    assert_eq!(
        (stats.pool_inbound, stats.pool_outbound),
        (0, 0),
        "defect: a stopped transport counts (accepted, dialled) connections"
    );
    assert!(
        readers.iter().all(|reader| reader.is_finished()),
        "defect: a reader was still running when the stop returned"
    );
    assert_eq!(t.pool.lock().table().total(), 0);
}

/// A stop ends the accept loop first and waits for it, so that a connection it
/// took in to the last is stopped with the others; then the dials; then the
/// readers; and last the writers of connections closed earlier. When it returns
/// all of them have ended. The writer of a connection still open is stopped but
/// not waited for, so it is not looked for here.
#[tokio::test]
async fn a_stop_ends_the_accept_loop_then_dials_then_readers_then_closed_writers() {
    let (tx, _rx) = packet_channel(1);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let ended = Arc::new(std::sync::Mutex::new(Vec::new()));
    let note = |name: &'static str| {
        let ended = ended.clone();
        move || ended.lock().unwrap().push(name)
    };
    let [closed, open, late, dialled] =
        ["192.0.2.1:9", "192.0.2.2:9", "192.0.2.3:9", "192.0.2.4:9"]
            .map(TransportAddr::from_string);
    {
        let mut shared = t.pool.lock();
        shared.join(PoolKey::outbound(closed.clone()), None, |_| TcpConnection {
            send_task: until_stopped(note("writer of the closed connection")),
            ..hand_made(0)
        });
        shared.join(PoolKey::outbound(open), None, |_| TcpConnection {
            recv_task: until_stopped(note("reader")),
            ..hand_made(0)
        });
        shared.dial(&dialled, |_| until_stopped(note("dial")));
    }
    let (accept, pool) = (note("accept loop"), t.pool.clone());
    t.accept_task = Some(until_stopped(move || {
        accept();
        let key = PoolKey::outbound(late);
        pool.lock().join(key, None, |_| hand_made(0));
    }));
    t.close_connection_async(&closed).await;
    // Each has to run once before a stop can find it running.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(
        ended.lock().unwrap().is_empty(),
        "precondition: all of them run when the stop begins"
    );

    t.stop_async().await.unwrap();
    assert_eq!(
        *ended.lock().unwrap(),
        [
            "accept loop",
            "dial",
            "reader",
            "writer of the closed connection"
        ],
        "defect: what had ended when the stop returned, in order"
    );
    assert_eq!(
        t.pool.lock().table().total(),
        0,
        "defect: a connection that came in as the accept loop ended was left"
    );
}

/// A deliberate close must return at once even when the writer cannot
/// finish, because the peer has stopped reading. Draining happens after
/// the close returns, never inside it.
#[tokio::test]
async fn close_does_not_wait_for_a_writer_parked_on_a_deaf_peer() {
    let (tx1, _rx1) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    t1.start_async().await.unwrap();
    let listener = capped_deaf_listener();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    let frame = vec![0xAB; 1400];

    park_tcp_writer(&t1, &remote, &frame).await;
    let (_peer, _) = listener.accept().await.unwrap();

    assert!(
        timeout(
            Duration::from_millis(200),
            t1.close_connection_async(&remote)
        )
        .await
        .is_ok(),
        "close waited on a writer that cannot finish"
    );

    t1.stop_async().await.unwrap();
}

/// No frame a deliberate close left queued may reach the peer after the
/// transport has stopped.
///
/// The writer is parked on a peer that does not read, with a full queue,
/// and the connection is closed and the transport stopped before the peer
/// reads anything. A writer left draining delivers every frame it had
/// queued once the peer reads; a stopped one delivers fewer, since the
/// queue alone holds more frames than the kernel buffers leave unread.
#[tokio::test]
async fn no_queued_frame_reaches_the_peer_after_the_transport_stops() {
    let (tx1, _rx1) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    t1.start_async().await.unwrap();
    let listener = capped_deaf_listener();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    let frame = vec![0xAB; 1400];

    let queued = park_tcp_writer(&t1, &remote, &frame).await;
    let (mut peer, _) = listener.accept().await.unwrap();

    t1.close_connection_async(&remote).await;
    t1.stop_async().await.unwrap();

    let read = read_to_eof(&mut peer, Duration::from_secs(10))
        .await
        .expect("the connection was never closed toward the peer");
    assert!(read > 0, "the kernel buffers held written frames");
    assert!(
        read < queued * frame.len(),
        "the writer kept writing after the transport stopped: \
         read={read} queued_bytes={}",
        queued * frame.len()
    );
}

/// The same for a connection still open when the transport stops: what waits
/// for a writer is given up, not written on the way out.
#[tokio::test]
async fn a_stop_gives_up_what_an_open_connection_still_has_queued() {
    let (tx1, _rx1) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    t1.start_async().await.unwrap();
    let listener = capped_deaf_listener();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    let frame = vec![0xAB; 1400];

    let queued = park_tcp_writer(&t1, &remote, &frame).await;
    let (mut peer, _) = listener.accept().await.unwrap();
    t1.stop_async().await.unwrap();

    let read = read_to_eof(&mut peer, Duration::from_secs(10))
        .await
        .expect("the connection was never closed toward the peer");
    assert!(read > 0, "the kernel buffers held written frames");
    assert!(
        read < queued * frame.len(),
        "defect: the writer of an open connection went on after the stop: \
         read={read} queued_bytes={}",
        queued * frame.len()
    );
}

/// The lines that tell how a connection ended, in no order.
const END_LINES: [&str; 7] = [
    "No complete frame within the inbound deadline, dropping inbound connection",
    "TCP receive error, removing connection",
    "TCP receive loop stopped",
    "TCP write failed; dropping connection",
    "TCP connection closed (close_connection)",
    "TCP connection closed (transport stopping)",
    "Closed TCP connection",
];

/// Which of [`END_LINES`] `logs` has for the connection to `remote`, in the
/// order they came.
fn end_lines(logs: &crate::testutil::LogCapture, remote: &TransportAddr) -> Vec<&'static str> {
    let remote = remote.to_string();
    let lines = logs.lines();
    let own = lines
        .iter()
        .filter(|l| crate::testutil::log_field(l, "remote_addr") == Some(&remote));
    own.filter_map(|l| {
        let named = |m: &&&str| l.contains(&format!(" message={m}"));
        END_LINES.iter().find(named).copied()
    })
    .collect()
}

/// Whoever reads the log of a connection's end finds first what ended it and
/// then its close line, and at a stop the transport's own line last.
#[tokio::test]
async fn each_way_a_connection_ends_logs_its_lines_in_one_order() {
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    t.set_first_frame_timeout(Duration::from_millis(100));
    t.start_async().await.unwrap();
    let listen = t.local_addr().unwrap();
    let peer = async || {
        let mut peer = TcpStream::connect(listen).await.unwrap();
        peer.write_all(&build_msg1_frame()).await.unwrap();
        let remote = TransportAddr::from_socket_addr(peer.local_addr().unwrap());
        let got = t.stats().snapshot().packets_recv + 1;
        let read = || t.stats().snapshot().packets_recv == got;
        assert!(
            wait_until(read, Duration::from_secs(3)).await,
            "precondition: the peer is in"
        );
        (peer, remote)
    };

    let (gone, remote) = peer().await;
    drop(gone);
    close_line(&logs, &remote.to_string()).await;
    assert_eq!(
        end_lines(&logs, &remote),
        [
            "TCP receive error, removing connection",
            "TCP receive loop stopped",
            "Closed TCP connection"
        ],
        "defect: closed by the peer"
    );

    let silent = TcpStream::connect(listen).await.unwrap();
    let remote = TransportAddr::from_socket_addr(silent.local_addr().unwrap());
    close_line(&logs, &remote.to_string()).await;
    assert_eq!(
        end_lines(&logs, &remote),
        [
            "No complete frame within the inbound deadline, dropping inbound connection",
            "TCP receive loop stopped",
            "Closed TCP connection"
        ],
        "defect: closed at its deadline"
    );

    let (_closed, remote) = peer().await;
    t.close_connection_async(&remote).await;
    close_line(&logs, &remote.to_string()).await;
    assert_eq!(
        end_lines(&logs, &remote),
        [
            "TCP connection closed (close_connection)",
            "Closed TCP connection"
        ],
        "defect: closed by this node"
    );

    // Two of them, so that one's lines could come between the other's.
    let (_first, first) = peer().await;
    let (_second, second) = peer().await;
    t.stop_async().await.unwrap();
    drop(guard);
    for remote in [first, second] {
        assert_eq!(
            end_lines(&logs, &remote),
            [
                "Closed TCP connection",
                "TCP connection closed (transport stopping)"
            ],
            "defect: closed by a stop"
        );
    }
}

/// Wait for the close line of the connection whose remote address is
/// `remote`, or panic listing what was captured.
async fn close_line(logs: &crate::testutil::LogCapture, remote: &str) -> String {
    let find = || {
        lines_with(logs, "Closed TCP connection")
            .into_iter()
            .find(|l| crate::testutil::log_field(l, "remote_addr") == Some(remote))
    };
    wait_until(|| find().is_some(), Duration::from_secs(3)).await;
    find().unwrap_or_else(|| panic!("no close line for {remote} in {:#?}", logs.lines()))
}

#[tokio::test]
async fn a_silent_inbound_connection_logs_its_close_at_the_first_frame_deadline() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.set_first_frame_timeout(Duration::from_millis(100));
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();
    let (logs, guard) = crate::testutil::capture_logs_scoped();

    let client = TcpStream::connect(listen).await.unwrap();
    let remote = client.local_addr().unwrap().to_string();
    let line = close_line(&logs, &remote).await;
    drop(guard);
    assert!(line.starts_with("DEBUG"), "{line}");
    assert_eq!(field(&line, "reason"), "first-frame", "{line}");
    assert_eq!(field(&line, "frames"), "0", "{line}");
    assert_eq!(field(&line, "msg2_sent"), "false", "{line}");
    assert_eq!(field(&line, "direction"), "Inbound", "{line}");
    assert_eq!(field(&line, "transport_id"), "transport:1", "{line}");
    assert_eq!(field(&line, "lifetime_s"), "0", "{line}");

    drop(client);
    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn a_connection_that_falls_silent_after_a_frame_logs_an_idle_close() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.set_inbound_idle_timeout(Duration::from_millis(100));
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();
    let (logs, guard) = crate::testutil::capture_logs_scoped();

    let mut client = TcpStream::connect(listen).await.unwrap();
    client.write_all(&build_msg1_frame()).await.unwrap();
    let remote = client.local_addr().unwrap().to_string();
    let line = close_line(&logs, &remote).await;
    drop(guard);
    assert_eq!(field(&line, "reason"), "idle", "{line}");
    assert_eq!(field(&line, "frames"), "1", "{line}");

    drop(client);
    transport.stop_async().await.unwrap();
}

/// An inbound connection that this node answered with a msg2 says so when
/// it closes, and one it never answered does not.
#[tokio::test]
async fn an_inbound_connection_answered_with_a_msg2_logs_msg2_sent_when_the_remote_closes() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();
    let (logs, guard) = crate::testutil::capture_logs_scoped();

    let mut answered = TcpStream::connect(listen).await.unwrap();
    answered.write_all(&build_msg1_frame()).await.unwrap();
    let packet = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the msg1")
        .expect("packet channel closed");
    transport
        .send_async(&packet.remote_addr, &build_msg2_frame())
        .await
        .unwrap();
    let mut reply = vec![0u8; build_msg2_frame().len()];
    timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read_exact(&mut answered, &mut reply),
    )
    .await
    .expect("timeout waiting for the msg2")
    .unwrap();
    let answered_addr = answered.local_addr().unwrap().to_string();
    drop(answered);

    let mut unanswered = TcpStream::connect(listen).await.unwrap();
    unanswered.write_all(&build_msg1_frame()).await.unwrap();
    timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the second msg1")
        .expect("packet channel closed");
    let unanswered_addr = unanswered.local_addr().unwrap().to_string();
    drop(unanswered);

    let line = close_line(&logs, &answered_addr).await;
    assert_eq!(field(&line, "reason"), "remote-closed", "{line}");
    assert_eq!(field(&line, "frames"), "1", "{line}");
    assert_eq!(field(&line, "msg2_sent"), "true", "{line}");
    let line = close_line(&logs, &unanswered_addr).await;
    drop(guard);
    assert_eq!(field(&line, "reason"), "remote-closed", "{line}");
    assert_eq!(field(&line, "frames"), "1", "{line}");
    assert_eq!(field(&line, "msg2_sent"), "false", "{line}");

    transport.stop_async().await.unwrap();
}

/// The node may answer and close in one turn, before the writer has run. The
/// writer still writes what is queued, so the peer gets the msg2 and the close
/// line has to say that one was sent.
#[tokio::test]
async fn a_msg2_still_queued_when_the_node_closes_reaches_the_peer_and_is_logged_as_sent() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();
    let (logs, guard) = crate::testutil::capture_logs_scoped();

    let mut peer = TcpStream::connect(listen).await.unwrap();
    peer.write_all(&build_msg1_frame()).await.unwrap();
    let packet = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the msg1")
        .expect("packet channel closed");
    let msg2 = build_msg2_frame();
    transport
        .send_existing(&packet.remote_addr, &msg2)
        .await
        .unwrap();
    assert_eq!(
        transport.stats().snapshot().packets_sent,
        0,
        "precondition: the writer has not run"
    );
    transport.close_connection_async(&packet.remote_addr).await;
    let line = close_line(&logs, &packet.remote_addr.to_string()).await;
    drop(guard);
    assert_eq!(field(&line, "reason"), "local", "{line}");
    assert_eq!(field(&line, "msg2_sent"), "true", "defect: {line}");
    assert_eq!(
        read_to_eof(&mut peer, Duration::from_secs(3)).await,
        Some(msg2.len()),
        "defect: the peer did not get the msg2"
    );

    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn a_connection_closed_by_the_node_logs_a_local_close() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();
    let (logs, guard) = crate::testutil::capture_logs_scoped();

    let mut client = TcpStream::connect(listen).await.unwrap();
    client.write_all(&build_msg1_frame()).await.unwrap();
    let packet = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the frame")
        .expect("packet channel closed");
    transport.close_connection_async(&packet.remote_addr).await;
    let line = close_line(&logs, &packet.remote_addr.to_string()).await;
    drop(guard);
    assert_eq!(field(&line, "reason"), "local", "{line}");
    assert_eq!(field(&line, "frames"), "1", "{line}");
    assert_eq!(field(&line, "msg2_sent"), "false", "{line}");

    drop(client);
    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn a_connection_sending_a_non_fmp_stream_logs_a_framing_close() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();
    let (logs, guard) = crate::testutil::capture_logs_scoped();

    // The first bytes of a TLS ClientHello: version nibble 1.
    let mut client = TcpStream::connect(listen).await.unwrap();
    client
        .write_all(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01])
        .await
        .unwrap();
    let remote = client.local_addr().unwrap().to_string();
    let line = close_line(&logs, &remote).await;
    drop(guard);
    assert_eq!(field(&line, "reason"), "framing", "{line}");
    assert_eq!(field(&line, "frames"), "0", "{line}");

    drop(client);
    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn a_connection_whose_node_stopped_receiving_logs_a_channel_closed_close() {
    let (tx, rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();
    drop(rx);
    let (logs, guard) = crate::testutil::capture_logs_scoped();

    let mut client = TcpStream::connect(listen).await.unwrap();
    client.write_all(&build_msg1_frame()).await.unwrap();
    let remote = client.local_addr().unwrap().to_string();
    let line = close_line(&logs, &remote).await;
    drop(guard);
    assert_eq!(field(&line, "reason"), "channel-closed", "{line}");
    assert_eq!(field(&line, "frames"), "1", "{line}");

    drop(client);
    transport.stop_async().await.unwrap();
}

/// Connections this node dialled log their close too, whether the first to learn
/// of them asked how the connect stands or sent on them.
#[tokio::test]
async fn outbound_connections_log_their_close_with_the_outbound_direction() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let (logs, guard) = crate::testutil::capture_logs_scoped();

    // Asked about.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let asked = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    connected(&t, &asked).await;
    t.send_existing(&asked, &build_msg1_frame()).await.unwrap();
    let (accepted, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    drop(accepted);
    let line = close_line(&logs, &asked.to_string()).await;
    assert_eq!(field(&line, "direction"), "Outbound", "{line}");
    assert_eq!(field(&line, "reason"), "remote-closed", "{line}");
    assert_eq!(field(&line, "frames"), "0", "{line}");

    // Sent on.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sent = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    t.connect_async(&sent).await.unwrap();
    wait_connect_finished(&t, &sent).await;
    t.send_existing(&sent, &build_msg1_frame()).await.unwrap();
    let (accepted, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    drop(accepted);
    let line = close_line(&logs, &sent.to_string()).await;
    drop(guard);
    assert_eq!(field(&line, "direction"), "Outbound", "{line}");
    assert_eq!(field(&line, "reason"), "remote-closed", "{line}");

    t.stop_async().await.unwrap();
}

/// Reset the connection of a [`Blocked`] from its far end, and send on it until
/// a write fails.
///
/// The reset that fails the write would also wake the receive loop, which would
/// then be the one to end the connection. It is held on a delivery, so the
/// writer is the one that finds out.
async fn fail_a_write(transport: &TcpTransport, peer: TcpStream, remote: &TransportAddr) {
    socket2::SockRef::from(&peer)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(peer);

    // A send before the reset has come is written and lost.
    let failed = async {
        while transport.stats().snapshot().send_errors == 0 {
            let _ = transport.send_existing(remote, &build_msg2_frame()).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(Duration::from_secs(5), failed)
        .await
        .expect("precondition: a write fails");
}

/// A connection whose write failed is read no further: its receive loop, held
/// here on a frame the node does not take, is stopped with it. Left alone it
/// would hand that frame over later, from a connection that is gone, and then
/// count the end of it as a receive error as well.
#[tokio::test]
async fn a_failed_write_stops_the_connections_receive_loop() {
    let mut b = blocked_on_delivery(INBOUND_IDLE_TIMEOUT).await;
    let reader = {
        let shared = b.transport.pool.lock();
        shared.find(&b.remote).unwrap().recv_task.abort_handle()
    };
    fail_a_write(&b.transport, b.peer, &b.remote).await;

    assert!(
        wait_until(|| reader.is_finished(), Duration::from_secs(3)).await,
        "defect: the receive loop outlived its connection"
    );
    assert_eq!(b.transport.stats().snapshot().recv_errors, 0);
    b.transport.stop_async().await.unwrap();
}

/// The same for one the node has closed. Left alone, its receive loop would also
/// hold the socket until the far end closes.
#[tokio::test]
async fn a_close_stops_the_connections_receive_loop() {
    let mut b = blocked_on_delivery(INBOUND_IDLE_TIMEOUT).await;
    let reader = {
        let shared = b.transport.pool.lock();
        shared.find(&b.remote).unwrap().recv_task.abort_handle()
    };
    b.transport.close_connection_async(&b.remote).await;

    assert!(
        wait_until(|| reader.is_finished(), Duration::from_secs(3)).await,
        "defect: the receive loop outlived the close"
    );
    b.transport.stop_async().await.unwrap();
}

/// A connection whose write fails is closed by this end: its line says `local`,
/// and the failure counts as a send error and not as a receive error.
#[tokio::test]
async fn a_failed_write_logs_a_local_close_and_counts_one_send_error() {
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let mut b = blocked_on_delivery(INBOUND_IDLE_TIMEOUT).await;
    fail_a_write(&b.transport, b.peer, &b.remote).await;

    let line = close_line(&logs, &b.remote.to_string()).await;
    drop(guard);
    assert_eq!(field(&line, "reason"), "local", "defect: {line}");
    assert_eq!(field(&line, "frames"), "2", "{line}");
    assert_eq!(
        end_lines(&logs, &b.remote),
        [
            "TCP write failed; dropping connection",
            "Closed TCP connection"
        ],
        "defect: the lines of a failed write"
    );
    let stats = b.transport.stats().snapshot();
    assert_eq!(
        (stats.send_errors, stats.recv_errors, stats.pool_inbound),
        (1, 0, 0),
        "defect: (send errors, receive errors, inbound slots held)"
    );
    assert_eq!(b.transport.pool.lock().table().total(), 0);

    b.transport.stop_async().await.unwrap();
}

/// A closed connection whose writer is still waiting on its peer holds nothing
/// back: it is no longer counted, and its address can be connected to again.
#[tokio::test]
async fn an_address_can_be_connected_again_while_the_closed_connections_writer_is_stuck() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = capped_deaf_listener();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    park_tcp_writer(&t, &remote, &[0xAB; 1400]).await;
    let (_deaf, _) = listener.accept().await.unwrap();

    t.close_connection_async(&remote).await;
    assert_eq!(
        t.stats().snapshot().pool_outbound,
        0,
        "defect: a closed connection is still counted"
    );
    assert!(!t.has_connection(&remote).await);

    connected(&t, &remote).await;
    let frame = build_msg1_frame();
    t.send_existing(&remote, &frame).await.unwrap();
    let (mut far, _) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("defect: no second connection was opened")
        .unwrap();
    let mut read = vec![0; frame.len()];
    timeout(
        Duration::from_secs(3),
        tokio::io::AsyncReadExt::read_exact(&mut far, &mut read),
    )
    .await
    .expect("defect: the new connection does not carry its own frames")
    .unwrap();
    assert_eq!(read, frame);
    assert_eq!(
        t.pool.lock().table().closing(),
        1,
        "precondition: the first writer was stuck all the while"
    );

    t.stop_async().await.unwrap();
}

/// The same for an accepted connection: its inbound slot is free as soon as the
/// close returns, so the next peer gets it although the writer is still stuck.
#[tokio::test]
async fn the_slot_of_a_closed_inbound_connection_is_free_while_its_writer_is_stuck() {
    let (tx, mut rx) = packet_channel(100);
    let config = TcpConfig {
        max_inbound_connections: Some(1),
        send_buf_size: Some(64 * 1024),
        ..make_config()
    };
    let mut t = TcpTransport::new(TransportId::new(1), None, config, tx);
    t.start_async().await.unwrap();
    let listen = t.local_addr().unwrap();
    let mut deaf = TcpStream::connect(listen).await.unwrap();
    deaf.write_all(&build_msg1_frame()).await.unwrap();
    let remote = timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("precondition: the peer is accepted")
        .unwrap()
        .remote_addr;
    let frame = [0xAB; 1400];
    crate::transport::stream::park_writer(
        async || t.send_existing(&remote, &frame).await.is_ok(),
        async || t.pool.lock().table().room(&remote, Lane::Data),
    )
    .await;

    t.close_connection_async(&remote).await;
    assert_eq!(
        t.stats().pool_inbound_count(),
        0,
        "defect: a closed connection still holds its slot"
    );
    let mut next = TcpStream::connect(listen).await.unwrap();
    next.write_all(&build_msg1_frame()).await.unwrap();
    let packet = timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("defect: the next peer was refused")
        .unwrap();
    assert_eq!(
        packet.remote_addr,
        TransportAddr::from_string(&next.local_addr().unwrap().to_string())
    );
    assert_eq!(
        t.pool.lock().table().closing(),
        1,
        "precondition: the first writer was stuck all the while"
    );

    t.stop_async().await.unwrap();
}

/// The writer of a closed connection may take 5 s over what is queued, and is
/// stopped then, so that a peer that has stopped reading holds no socket.
#[tokio::test(start_paused = true)]
async fn the_writer_of_a_closed_connection_is_stopped_after_five_seconds_and_no_sooner() {
    let (tx, _rx) = packet_channel(1);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let remote = TransportAddr::from_string("192.0.2.1:9");
    let mut writer = t.stuck_writer(&remote).await;
    let closing = || t.pool.lock().table().closing();

    t.close_connection_async(&remote).await;
    tokio::time::sleep(Duration::from_millis(4_990)).await;
    assert_eq!(
        (writer.try_recv(), closing()),
        (Err(tokio::sync::oneshot::error::TryRecvError::Empty), 1),
        "defect: stopped before its time was over"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        (writer.try_recv(), closing()),
        (Err(tokio::sync::oneshot::error::TryRecvError::Closed), 0),
        "defect: still running, or still held, after its time"
    );
    t.pool.lock().assert_in_step();

    t.stop_async().await.unwrap();
}

/// A closed connection is let go as soon as its writer has written what was
/// queued, long before the time it could have taken, and at once if nothing was
/// queued. Its peer then reads the end of the stream.
#[tokio::test]
async fn a_closed_connection_is_let_go_once_its_queue_is_written() {
    let (tx, _rx) = packet_channel(1);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_socket_addr(listener.local_addr().unwrap());
    let frame = build_msg1_frame();
    for queued in [0, 3] {
        connected(&t, &remote).await;
        let (mut far, _) = listener.accept().await.unwrap();
        for _ in 0..queued {
            t.send_existing(&remote, &frame).await.unwrap();
        }
        t.close_connection_async(&remote).await;
        assert_eq!(
            read_to_eof(&mut far, Duration::from_secs(3)).await,
            Some(queued * frame.len()),
            "defect: what the peer read before the end, with {queued} frames queued"
        );
        assert!(
            wait_until(
                || t.pool.lock().table().closing() == 0,
                Duration::from_secs(2)
            )
            .await,
            "defect: held although its writer has ended, with {queued} frames queued"
        );
        t.pool.lock().assert_in_step();
    }

    t.stop_async().await.unwrap();
}

/// A write that fails while a closed connection's queue is being written is
/// counted, and ends only that writer. The connection has had its close line,
/// and the next one to the same address goes on.
#[tokio::test]
async fn a_write_that_fails_after_the_close_is_counted_and_takes_nothing_out() {
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = capped_deaf_listener();
    let remote = TransportAddr::from_socket_addr(listener.local_addr().unwrap());
    park_tcp_writer(&t, &remote, &[0xAB; 1400]).await;
    let (deaf, _) = listener.accept().await.unwrap();
    t.close_connection_async(&remote).await;
    connected(&t, &remote).await;
    let refused = t.stats().snapshot().send_errors;

    socket2::SockRef::from(&deaf)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(deaf);
    assert!(
        wait_until(
            || t.pool.lock().table().closing() == 0,
            Duration::from_secs(3)
        )
        .await,
        "defect: held although its writer has failed"
    );
    t.pool.lock().assert_in_step();
    drop(guard);
    let stats = t.stats().snapshot();
    assert_eq!(
        (stats.send_errors - refused, stats.pool_outbound),
        (1, 1),
        "defect: (send errors of the failed write, connections left)"
    );
    assert!(t.has_connection(&remote).await);
    assert_eq!(
        end_lines(&logs, &remote),
        [
            "TCP connection closed (close_connection)",
            "Closed TCP connection",
            "TCP write failed; dropping connection"
        ],
        "defect: the lines of a write that fails after a close"
    );

    t.stop_async().await.unwrap();
}
