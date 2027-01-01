//! Dialling: the addresses tried, the background connect and its results, and
//! what becomes of one that nobody asks about.

use super::backend::connect_to_any_addr;
use super::test_common::{
    field, lines_with, make_config, make_outbound_config, read_to_eof, wait_connect_finished,
};
use super::*;
use crate::testutil::{Blackhole, wait_until};
use crate::transport::framing::{build_msg1_frame, read_fmp_packet};
use crate::transport::packet_channel;
use crate::transport::test_dial::{connected, failed};
use fips_core::transport::stream::table::ConnId;
use tokio::time::timeout;

#[tokio::test]
async fn test_connect_tries_later_candidates() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let good_addr = listener.local_addr().unwrap();

    // No listener can bind port zero: binding it allocates an ephemeral port.
    let bad_addr = "127.0.0.1:0".parse().unwrap();

    let remote = TransportAddr::from_string(&format!("localhost:{}", good_addr.port()));
    let stream = connect_to_any_addr(TransportId::new(1), &remote, &[bad_addr, good_addr], 1_000)
        .await
        .expect("second TCP candidate should connect");
    let (accepted, _) = timeout(Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stream.peer_addr().unwrap(), good_addr);
    assert_eq!(accepted.peer_addr().unwrap(), stream.local_addr().unwrap());
}

#[tokio::test]
async fn test_connect_candidates_fail() {
    let id = TransportId::new(1);
    let remote = TransportAddr::from_string("localhost:0");
    assert!(matches!(
        connect_to_any_addr(id, &remote, &[], 1_000).await,
        Err(TransportError::InvalidAddress(ref message)) if message.ends_with("localhost:0")
    ));
    assert!(matches!(
        connect_to_any_addr(id, &remote, &["127.0.0.1:0".parse().unwrap()], 1_000).await,
        Err(TransportError::ConnectionRefused)
    ));
}

#[tokio::test]
async fn test_connect_failure_logs_os_error_with_peer() {
    let remote = TransportAddr::from_string("localhost:0");
    let refused = ["127.0.0.1:0".parse().unwrap()];
    // Register the log callsite before installing the capture. Other
    // tests reach it in parallel, and one that registers it first while
    // this capture is the only subscriber caches its own thread's "never"
    // interest; installing the capture rebuilds already-registered
    // callsites, so registering first makes the capture see the event.
    let _ = connect_to_any_addr(TransportId::new(7), &remote, &refused, 1_000).await;
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let result = connect_to_any_addr(TransportId::new(7), &remote, &refused, 1_000).await;
    drop(guard);

    assert!(matches!(result, Err(TransportError::ConnectionRefused)));
    // The returned variant always reads "connection refused"; the log
    // line must carry the OS error and the peer instead.
    let lines = logs.lines();
    assert!(
        lines.iter().any(|line| line.starts_with("DEBUG")
            && line.contains("TCP connect failed")
            && line.contains("transport_id=transport:7")
            && line.contains("remote_addr=localhost:0")
            && line.contains("os error")),
        "expected a debug line with the OS error and peer, got {lines:?}",
    );
}

#[tokio::test]
async fn test_connect_async_hostname() {
    // Prefer the last localhost address so dual-stack hosts also
    // exercise fallback through the full transport connection path.
    let mut addresses: Vec<_> = tokio::net::lookup_host("localhost:0")
        .await
        .unwrap()
        .collect();
    addresses.reverse();
    let listener = TcpListener::bind(addresses.as_slice()).await.unwrap();
    let (tx, _rx) = packet_channel(10);
    let config = make_outbound_config();
    // A refused localhost connection can take over two seconds on Windows.
    // Allow the configured connection timeout, plus DNS/scheduling margin.
    let connect_deadline =
        Duration::from_millis(config.connect_timeout_ms()) + Duration::from_secs(2);
    let mut sender = TcpTransport::new(TransportId::new(1), None, config, tx);
    sender.start_async().await.unwrap();
    let remote = TransportAddr::from_string(&format!(
        "localhost:{}",
        listener.local_addr().unwrap().port()
    ));

    sender.connect_async(&remote).await.unwrap();
    assert!(
        wait_until(
            || sender.connection_state_sync(&remote) == ConnectionState::Connected,
            connect_deadline,
        )
        .await
    );
    sender
        .send_async(&remote, &build_msg1_frame())
        .await
        .unwrap();
    let (mut stream, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let packet = timeout(Duration::from_secs(2), read_fmp_packet(&mut stream, 1400))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(packet, build_msg1_frame());
    sender.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_timeout() {
    let (tx, _rx) = packet_channel(100);
    let config = TcpConfig {
        bind_addr: None,
        connect_timeout_ms: Some(100), // Very short timeout
        ..Default::default()
    };
    let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();

    // Try to connect to a non-routable address (should timeout)
    failed(&transport, &TransportAddr::from_string("192.0.2.1:2121")).await;

    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_async_success() {
    let (tx1, mut rx1) = packet_channel(100);
    let (tx2, _rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr2 = t2.local_addr().unwrap();
    let remote = TransportAddr::from_string(&addr2.to_string());

    // State should be None before connect
    assert_eq!(t1.connection_state_sync(&remote), ConnectionState::None);

    // Initiate non-blocking connect
    t1.connect_async(&remote).await.unwrap();

    // Wait for the background connect to complete
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Poll state — should be Connected now
    let state = t1.connection_state_sync(&remote);
    assert_eq!(state, ConnectionState::Connected);

    // Now send should work (connection already established)
    let msg1 = build_msg1_frame();

    t1.send_async(&remote, &msg1).await.unwrap();

    let packet = timeout(Duration::from_secs(2), rx1.recv()).await;
    // We receive on rx1 but that's the wrong receiver — t2's rx gets the packet
    // Just verify send didn't error
    drop(packet);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_async_timeout() {
    let (tx, _rx) = packet_channel(100);
    let config = TcpConfig {
        bind_addr: None,
        connect_timeout_ms: Some(100), // Very short timeout
        ..Default::default()
    };
    let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();

    let remote = TransportAddr::from_string("192.0.2.1:2121");
    transport.connect_async(&remote).await.unwrap();

    // Wait for timeout
    tokio::time::sleep(Duration::from_millis(500)).await;

    let state = transport.connection_state_sync(&remote);
    assert!(matches!(state, ConnectionState::Failed(_)));

    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_async_not_started() {
    let (tx, _rx) = packet_channel(100);
    let transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);

    let result = transport
        .connect_async(&TransportAddr::from_string("127.0.0.1:9999"))
        .await;

    assert!(matches!(result, Err(TransportError::NotStarted)));
}

#[tokio::test]
async fn test_connect_async_already_connected() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, _rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr2 = t2.local_addr().unwrap();
    let remote = TransportAddr::from_string(&addr2.to_string());

    // Connect first time
    t1.connect_async(&remote).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        t1.connection_state_sync(&remote),
        ConnectionState::Connected
    );

    // Second connect should be a no-op (already connected)
    t1.connect_async(&remote).await.unwrap();

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_async_then_send_recv() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr2 = t2.local_addr().unwrap();
    let remote = TransportAddr::from_string(&addr2.to_string());

    // Connect first, then send
    t1.connect_async(&remote).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        t1.connection_state_sync(&remote),
        ConnectionState::Connected
    );

    let msg1 = build_msg1_frame();

    // Send using the pre-established connection
    t1.send_async(&remote, &msg1).await.unwrap();

    let packet = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, msg1);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[test]
fn test_connection_state_none_for_unknown() {
    let (tx, _rx) = packet_channel(100);
    let transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);

    let state = transport.connection_state_sync(&TransportAddr::from_string("unknown:1234"));
    assert_eq!(state, ConnectionState::None);
}

#[tokio::test]
async fn test_connect_ip_string() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_config(), tx1);
    let mut t2 = TcpTransport::new(
        TransportId::new(2),
        None,
        TcpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        },
        tx2,
    );

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let port2 = t2.local_addr().unwrap().port();

    // Connect using IP string
    let addr = TransportAddr::from_string(&format!("127.0.0.1:{}", port2));
    let frame = build_msg1_frame();
    connected(&t1, &addr).await;
    t1.send_async(&addr, &frame).await.unwrap();

    // Receive on t2
    let packet = tokio::time::timeout(Duration::from_secs(5), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");

    assert_eq!(packet.data, frame);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_connect_async_ip_string() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, _rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_config(), tx1);
    let mut t2 = TcpTransport::new(
        TransportId::new(2),
        None,
        TcpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        },
        tx2,
    );

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let port2 = t2.local_addr().unwrap().port();
    let addr = TransportAddr::from_string(&format!("127.0.0.1:{}", port2));

    // Non-blocking connect via IP string
    t1.connect_async(&addr).await.unwrap();

    // Poll until connected
    for _ in 0..50 {
        let state = t1.connection_state_sync(&addr);
        if state == ConnectionState::Connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert_eq!(t1.connection_state_sync(&addr), ConnectionState::Connected,);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// A connection that a background connect has opened carries the send, with no
/// second connection opened.
#[tokio::test]
async fn send_existing_sends_on_a_connection_nobody_has_asked_about() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);
    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();
    let remote = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

    t1.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t1, &remote).await;
    let frame = build_msg1_frame();
    let sent = t1.send_existing(&remote, &frame).await.unwrap();
    assert_eq!(sent, frame.len());

    let packet = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, frame);
    assert!(
        t1.pool.lock().table().dial(&remote).is_none(),
        "the finished connect was left among the dials"
    );
    let stats = t1.stats().snapshot();
    assert_eq!(stats.connections_established, 1);
    assert_eq!(stats.pool_outbound, 1);
    assert_eq!(
        t2.stats().snapshot().connections_accepted,
        1,
        "the send used the background connection, not a new one"
    );

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// A connection is in the pool from the moment it opens, before anyone has asked
/// how the connect stands. `has_connection` reports it and changes nothing, and
/// the next send goes out on it. The accepting side reports the connection by its
/// remote address.
#[tokio::test]
async fn has_connection_reports_a_connection_as_soon_as_it_has_opened() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);
    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();
    let remote = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

    assert!(
        !t1.has_connection(&remote).await,
        "no connection before any connect"
    );

    t1.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t1, &remote).await;
    for time in ["the first time", "again"] {
        assert!(
            t1.has_connection(&remote).await,
            "defect: an open connection is not reported, {time}"
        );
        let held = {
            let shared = t1.pool.lock();
            let table = shared.table();
            (table.total(), table.dial(&remote), table.unasked(&remote))
        };
        assert_eq!(
            held,
            (1, None, true),
            "defect: (connections, dial, nobody has asked) after asking {time}"
        );
        assert_eq!(t1.stats().snapshot().connections_established, 1, "{time}");
    }

    t1.send_existing(&remote, &build_msg1_frame())
        .await
        .unwrap();
    let packet = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, build_msg1_frame());
    assert_eq!(
        t2.stats().snapshot().connections_accepted,
        1,
        "defect: the send opened a connection of its own"
    );
    assert!(
        t2.has_connection(&packet.remote_addr).await,
        "the accepting side holds the inbound connection by its remote address"
    );

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// Asking how a connect stands while another thread uses the pool waits for the
/// moment that takes. The connect here has finished, so the answer that it is
/// still running would be wrong.
#[tokio::test]
async fn asking_how_a_finished_connect_stands_waits_for_the_pool() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_socket_addr(listener.local_addr().unwrap());
    t.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t, &remote).await;

    let (taken, held) = std::sync::mpsc::channel();
    let state = std::thread::scope(|threads| {
        threads.spawn(|| {
            let _shared = t.pool.lock();
            taken.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(50));
        });
        held.recv().unwrap();
        t.connection_state_sync(&remote)
    });
    assert_eq!(
        state,
        ConnectionState::Connected,
        "defect: a pool in use hid a finished connect"
    );

    t.stop_async().await.unwrap();
}

/// A runtime of its own, for a test that leaves it.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

/// A started transport with a dial to a far end that is open but has not been
/// reported: what [`Dialler::ended`] is called with to do that.
struct Opened {
    t: TcpTransport,
    _listener: TcpListener,
    remote: TransportAddr,
    dial: ConnId,
    stream: TcpStream,
}

/// Start a dial to `remote` that never ends by itself.
fn starts_a_dial(t: &TcpTransport, remote: &TransportAddr) -> ConnId {
    let mut given = None;
    t.pool.lock().dial(remote, |id| {
        given = Some(id);
        tokio::spawn(std::future::pending())
    });
    given.expect("precondition: a dial may start")
}

async fn opened() -> Opened {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = listener.local_addr().unwrap();
    let remote = TransportAddr::from_socket_addr(to);
    Opened {
        dial: starts_a_dial(&t, &remote),
        t,
        _listener: listener,
        remote,
        stream: TcpStream::connect(to).await.unwrap(),
    }
}

/// A connection that opens on a thread that is in no runtime panics, since its
/// tasks cannot be started there. It must leave no connection behind that has none:
/// one would be counted, and found by the next to look for its address.
#[test]
fn joining_outside_any_runtime_leaves_no_connection_without_its_tasks() {
    let rt = runtime();
    let o = rt.block_on(opened());
    let mut t = o.t;
    let join = std::panic::AssertUnwindSafe(|| {
        t.dialler().ended(o.dial, &o.remote, Ok((o.stream, 1400)));
    });
    assert!(
        std::panic::catch_unwind(join).is_err(),
        "precondition: no task can be started here"
    );
    assert_eq!(
        t.pool.lock().table().total(),
        0,
        "defect: connections in the table, and none has its tasks"
    );
    rt.block_on(t.stop_async()).unwrap();
}

/// A runtime that has shut down drops a task as it is started, on the thread
/// that starts it, which holds the pool's lock. Were anything in the task to
/// take that lock when dropped, the thread would wait for itself.
#[test]
fn a_connection_whose_runtime_has_shut_down_joins_without_a_deadlock() {
    let (done, answer) = std::sync::mpsc::channel();
    // On a thread of its own, so that a deadlock fails the test.
    std::thread::spawn(move || {
        let rt = runtime();
        let handle = rt.handle().clone();
        let Opened {
            t,
            _listener,
            remote,
            dial,
            stream,
        } = rt.block_on(opened());
        rt.shutdown_timeout(Duration::from_secs(1));
        let _in = handle.enter();
        t.dialler().ended(dial, &remote, Ok((stream, 1400)));
        done.send(t.connection_state_sync(&remote)).unwrap();
    });
    assert_eq!(
        answer.recv_timeout(Duration::from_secs(10)),
        Ok(ConnectionState::Connected),
        "defect: a dropped task waited for the lock its own thread holds"
    );
}

/// The same for a dial. Its task never runs, so it cannot tell that it has
/// ended, and it is reported all the same.
#[test]
fn a_connect_whose_runtime_has_shut_down_fails_without_a_deadlock() {
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = runtime();
        let handle = rt.handle().clone();
        let Opened { t, .. } = rt.block_on(opened());
        rt.shutdown_timeout(Duration::from_secs(1));
        let _in = handle.enter();
        let remote = TransportAddr::from_string("127.0.0.1:9");
        let dialled = futures::FutureExt::now_or_never(t.connect_async(&remote));
        assert!(matches!(dialled, Some(Ok(()))), "precondition: {dialled:?}");
        done.send(t.connection_state_sync(&remote)).unwrap();
    });
    let answer = answer.recv_timeout(Duration::from_secs(10));
    assert!(
        matches!(&answer, Ok(ConnectionState::Failed(e)) if e.contains("connect task failed: ")),
        "defect: a connect whose task never ran is told as {answer:?}"
    );
}

/// A dial whose task panics is a failed connect that says so, once, and the
/// address can be dialled again.
#[tokio::test]
async fn a_dial_that_panics_is_a_failed_connect() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let remote = TransportAddr::from_string("192.0.2.1:9");
    t.pool.lock().dial(&remote, |_| {
        tokio::spawn(async { panic!("planted: the dial panics") })
    });
    match failed(&t, &remote).await {
        text if text.contains("connect task failed: ") => {}
        text => panic!("defect: the failure reads {text}"),
    }
    assert_eq!(t.connection_state_sync(&remote), ConnectionState::None);
    assert!(t.pool.lock().table().may_dial(&remote));

    t.stop_async().await.unwrap();
}

/// Nor does it stand in the way if nobody has asked: the address can be dialled
/// again at once, though nothing told the pool of its end.
#[tokio::test]
async fn a_connect_over_a_dial_that_panicked_dials_again() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_socket_addr(listener.local_addr().unwrap());
    let panics = tokio::spawn(async { panic!("planted: the dial panics") });
    while !panics.is_finished() {
        tokio::task::yield_now().await;
    }
    t.pool.lock().dial(&remote, |_| panics);

    t.connect_async(&remote).await.unwrap();
    assert!(
        timeout(DIAL, listener.accept()).await.is_ok(),
        "defect: the second connect did not dial"
    );
    t.stop_async().await.unwrap();
}

/// A connection that opens as the transport stops belongs to nobody. It is
/// closed, and is not taken for what a later dial to the same address opened.
#[tokio::test]
async fn a_connection_that_opens_after_a_stop_is_closed() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_socket_addr(listener.local_addr().unwrap());
    let stopped = starts_a_dial(&t, &remote);
    t.stop_async().await.unwrap();
    t.start_async().await.unwrap();
    starts_a_dial(&t, &remote);

    let opened = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut far, _) = listener.accept().await.unwrap();
    t.dialler().ended(stopped, &remote, Ok((opened, 1400)));
    assert_eq!(
        read_to_eof(&mut far, Duration::from_secs(3)).await,
        Some(0),
        "defect: the late connection was kept"
    );
    assert_eq!(
        t.connection_state_sync(&remote),
        ConnectionState::Connecting,
        "defect: the late connection ended the dial that runs"
    );

    t.stop_async().await.unwrap();
}

/// A send that finds only a failed background connect drops it and fails with
/// `NotConnected`, and `connect_async` can start again.
#[tokio::test]
async fn send_existing_after_a_failed_background_connect_drops_it_so_a_new_one_can_start() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let remote = TransportAddr::from_socket_addr(crate::testutil::REFUSED);

    t.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t, &remote).await;
    let result = t.send_existing(&remote, &build_msg1_frame()).await;

    assert!(
        matches!(result, Err(TransportError::NotConnected)),
        "expected NotConnected, got {result:?}"
    );
    assert!(
        t.pool.lock().table().dial(&remote).is_none(),
        "the failed connect was left among the dials"
    );
    assert!(
        !t.pool.lock().table().unasked(&remote),
        "the failure was kept although a send met it"
    );
    t.connect_async(&remote).await.unwrap();
    assert!(
        t.pool.lock().table().dial(&remote).is_some(),
        "connect_async did not start a new attempt"
    );

    t.stop_async().await.unwrap();
}

/// A background connect that times out is counted in `connect_timeouts`.
#[tokio::test]
async fn background_connect_timeout_is_counted() {
    let bh = Blackhole::silent();
    let (tx, _rx) = packet_channel(100);
    let config = TcpConfig {
        connect_timeout_ms: Some(200),
        ..make_outbound_config()
    };
    let mut t = TcpTransport::new(TransportId::new(1), None, config, tx);
    t.start_async().await.unwrap();
    let remote = bh.transport_addr();

    t.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t, &remote).await;

    let stats = t.stats().snapshot();
    assert_eq!(stats.connect_timeouts, 1, "the timeout was not counted");
    assert_eq!(stats.connect_refused, 0);
    assert_eq!(
        t.connection_state_sync(&remote),
        ConnectionState::Failed("transport timeout".into())
    );
    assert_eq!(
        t.stats().snapshot().connect_timeouts,
        1,
        "taking the result counted the timeout again"
    );

    t.stop_async().await.unwrap();
}

/// A background connect that is refused is counted in `connect_refused`. Here a
/// port of this system refuses it, which may take the system some seconds.
#[tokio::test]
async fn background_connect_refusal_is_counted() {
    let (tx, _rx) = packet_channel(100);
    let config = TcpConfig {
        connect_timeout_ms: Some(30_000),
        ..make_outbound_config()
    };
    let mut t = TcpTransport::new(TransportId::new(1), None, config, tx);
    t.start_async().await.unwrap();
    let (_held, refusing) = crate::testutil::refusing_tcp_port();
    let remote = TransportAddr::from_string(&refusing.to_string());

    t.connect_async(&remote).await.unwrap();
    let refused = || t.stats().snapshot().connect_refused >= 1;
    assert!(
        wait_until(refused, Duration::from_secs(20)).await,
        "the refusal was not counted"
    );
    wait_connect_finished(&t, &remote).await;

    let stats = t.stats().snapshot();
    assert_eq!(stats.connect_refused, 1, "the refusal was counted twice");
    assert_eq!(stats.connect_timeouts, 0);
    let result = t.send_existing(&remote, &build_msg1_frame()).await;
    assert!(matches!(result, Err(TransportError::NotConnected)));
    assert_eq!(
        t.stats().snapshot().connect_refused,
        1,
        "taking the result counted the refusal again"
    );

    t.stop_async().await.unwrap();
}

/// Stopping the transport also closes a connection that opened and that nobody
/// asked about.
#[tokio::test]
async fn a_stop_closes_a_connection_that_opened_and_was_never_asked_for() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());

    t.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t, &remote).await;
    let (mut far, _) = listener.accept().await.unwrap();
    t.stop_async().await.unwrap();

    assert_eq!(
        read_to_eof(&mut far, Duration::from_secs(3)).await,
        Some(0),
        "defect: the connection stayed open after the transport stopped"
    );
    assert_eq!(t.connection_state_sync(&remote), ConnectionState::None);
}

/// How long a connect that should dial, and what follows from it, is given to
/// happen. Each happens at once; the limit leaves a busy host room.
const DIAL: Duration = Duration::from_secs(10);

/// A connect that failed, and whose failure nobody asked for, does not stand in
/// the way of a new one. If it did, the second connect would do nothing, and the
/// caller would be told the first one's failure as if it were its own.
#[tokio::test]
async fn a_connect_over_an_old_failure_nobody_asked_for_dials_again() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let remote = TransportAddr::from_socket_addr(crate::testutil::REFUSED);
    let refused = || t.stats().snapshot().connect_refused;

    t.connect_async(&remote).await.unwrap();
    assert!(
        wait_until(|| refused() == 1, DIAL).await,
        "precondition: the first connect is refused"
    );
    wait_connect_finished(&t, &remote).await;
    t.connect_async(&remote).await.unwrap();
    assert!(
        wait_until(|| refused() == 2, DIAL).await,
        "defect: the second connect did not dial"
    );
    t.pool.lock().assert_in_step();

    t.stop_async().await.unwrap();
}

/// The same for a connection that opened, was never asked for, and has been
/// closed by the far end since. If it stood in the way, the caller would be told
/// that it is connected, over the closed connection.
#[tokio::test]
async fn a_connect_over_a_closed_connection_nobody_asked_for_dials_again() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());

    t.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t, &remote).await;
    drop(listener.accept().await.unwrap());
    let gone = async {
        while t.has_connection(&remote).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(DIAL, gone)
        .await
        .expect("precondition: the closed connection is not pooled");
    t.connect_async(&remote).await.unwrap();
    assert!(
        timeout(DIAL, listener.accept()).await.is_ok(),
        "defect: the second connect did not dial"
    );

    t.stop_async().await.unwrap();
}

/// Let `time` go by for the transport at once. The sockets do not wait with it.
async fn passes(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

/// A started transport whose connects may take `connect_timeout`, with a
/// connection that has opened and that nobody has asked about: its far end and
/// that one's address.
async fn unasked(connect_timeout: Duration) -> (TcpTransport, TcpStream, TransportAddr) {
    let (tx, _rx) = packet_channel(100);
    let config = TcpConfig {
        connect_timeout_ms: Some(connect_timeout.as_millis() as u64),
        ..make_outbound_config()
    };
    let mut t = TcpTransport::new(TransportId::new(1), None, config, tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_socket_addr(listener.local_addr().unwrap());
    t.connect_async(&remote).await.unwrap();
    wait_connect_finished(&t, &remote).await;
    let (far, _) = listener.accept().await.unwrap();
    (t, far, remote)
}

/// A connect timeout well below the time an unasked result is kept.
const SHORT: Duration = Duration::from_secs(5);

/// Whoever wanted a connection may have given up when it opens, and then nobody
/// closes it. It is closed by the next call to the transport after 30 s, whichever
/// that is and whatever address it is about, and has the usual close line.
#[tokio::test]
async fn a_connection_nobody_asks_for_is_closed_by_the_next_call_after_30_s() {
    let elsewhere = TransportAddr::from_string("192.0.2.1:9");
    for call in ["send", "has_connection", "state", "connect", "close"] {
        let (logs, guard) = crate::testutil::capture_logs_scoped();
        let (mut t, mut far, remote) = unasked(SHORT).await;
        passes(Duration::from_secs(29)).await;
        t.has_connection(&elsewhere).await;
        assert_eq!(
            t.stats().snapshot().pool_outbound,
            1,
            "defect: closed before its time, {call}"
        );
        let reader = {
            let shared = t.pool.lock();
            let conn = shared.find(&remote).expect("precondition: it is pooled");
            conn.recv_task.abort_handle()
        };

        passes(Duration::from_secs(1)).await;
        match call {
            "send" => {
                let sent = t.send_existing(&elsewhere, &build_msg1_frame()).await;
                assert!(matches!(sent, Err(TransportError::NotConnected)));
            }
            "has_connection" => assert!(
                !t.has_connection(&remote).await,
                "defect: reported, and the next send would not find it"
            ),
            "state" => assert_eq!(t.connection_state_sync(&remote), ConnectionState::None),
            "connect" => t.connect_async(&elsewhere).await.unwrap(),
            _ => t.close_connection_async(&elsewhere).await,
        }
        assert_eq!(
            t.stats().snapshot().pool_outbound,
            0,
            "defect: still open after {call}"
        );
        assert_eq!(
            read_to_eof(&mut far, Duration::from_secs(3)).await,
            Some(0),
            "defect: the far end is not told, {call}"
        );
        assert!(
            wait_until(|| reader.is_finished(), Duration::from_secs(3)).await,
            "defect: its reader waits on for the far end, {call}"
        );
        t.stop_async().await.unwrap();
        drop(guard);
        let lines = lines_with(&logs, "Closed TCP connection");
        assert_eq!(lines.len(), 1, "defect: close lines, {call}: {lines:?}");
        assert_eq!(field(&lines[0], "reason"), "local", "{}", lines[0]);
        assert_eq!(field(&lines[0], "lifetime_s"), "30", "{}", lines[0]);
    }
}

/// A connection is somebody's as soon as they have asked how the connect stands,
/// or sent on it, and then stays however long it is silent.
#[tokio::test]
async fn a_connection_asked_about_or_sent_on_in_time_is_kept() {
    for asked in [true, false] {
        let (mut t, _far, remote) = unasked(SHORT).await;
        passes(Duration::from_secs(29)).await;
        if asked {
            let state = t.connection_state_sync(&remote);
            assert_eq!(state, ConnectionState::Connected);
        } else {
            t.send_existing(&remote, &build_msg1_frame()).await.unwrap();
        }
        passes(Duration::from_secs(10_000)).await;
        assert!(
            t.has_connection(&remote).await,
            "defect: a connection in use was closed, asked: {asked}"
        );
        t.stop_async().await.unwrap();
    }
}

/// A connect that may take longer than 30 s has a caller that may be as slow to
/// ask.
#[tokio::test]
async fn an_unasked_connection_is_kept_for_a_longer_connect_timeout() {
    let (mut t, _far, remote) = unasked(Duration::from_secs(60)).await;
    passes(Duration::from_secs(59)).await;
    assert!(t.has_connection(&remote).await, "defect: closed early");
    passes(Duration::from_secs(1)).await;
    assert!(!t.has_connection(&remote).await, "defect: kept");
    t.stop_async().await.unwrap();
}

/// The reason a connect failed is there for a caller that asks later than the
/// connect could have taken, and gone after 30 s.
///
/// The test reports the refusal itself, because a system may take longer to refuse
/// than the short timeout allows: Windows takes two seconds on loopback.
#[tokio::test]
async fn a_failure_outlives_a_short_connect_timeout_and_is_forgotten_after_30_s() {
    let (tx, _rx) = packet_channel(100);
    let config = TcpConfig {
        connect_timeout_ms: Some(2_000),
        ..make_outbound_config()
    };
    let mut t = TcpTransport::new(TransportId::new(1), None, config, tx);
    t.start_async().await.unwrap();
    let remote = TransportAddr::from_string("192.0.2.1:9");
    let refused = ConnectionState::Failed(TransportError::ConnectionRefused.to_string());

    for (seconds, told) in [(29, refused), (30, ConnectionState::None)] {
        let dial = starts_a_dial(&t, &remote);
        t.dialler()
            .ended(dial, &remote, Err(TransportError::ConnectionRefused));
        passes(Duration::from_secs(seconds)).await;
        assert_eq!(
            t.connection_state_sync(&remote),
            told,
            "defect: what is told after {seconds} s"
        );
        t.pool.lock().assert_in_step();
    }
    t.stop_async().await.unwrap();
}

/// A far end that accepts and closes at once, as one does that has no place left,
/// is not taken for a connection. Whoever asks is told, once, that it closed.
#[tokio::test]
async fn a_connection_the_far_end_closed_before_anyone_asked_is_a_failed_connect() {
    let (mut t, far, remote) = unasked(SHORT).await;
    drop(far);
    assert!(
        wait_until(|| t.stats().snapshot().pool_outbound == 0, DIAL).await,
        "defect: the closed connection stayed in the pool"
    );
    assert!(!t.has_connection(&remote).await);
    assert_eq!(
        t.connection_state_sync(&remote),
        ConnectionState::Failed("connection closed before it was used: remote-closed".into()),
        "defect: what is told of it"
    );
    assert_eq!(t.connection_state_sync(&remote), ConnectionState::None);
    t.stop_async().await.unwrap();
}

/// A close reaches a connection that has opened, whether or not anyone knows of
/// it, and its address can be dialled again.
#[tokio::test]
async fn a_close_ends_a_connection_nobody_has_asked_about() {
    let (mut t, mut far, remote) = unasked(SHORT).await;
    t.close_connection_async(&remote).await;
    assert_eq!(
        read_to_eof(&mut far, Duration::from_secs(3)).await,
        Some(0),
        "defect: the close left it open"
    );
    assert_eq!(t.connection_state_sync(&remote), ConnectionState::None);
    t.connect_async(&remote).await.unwrap();
    assert_eq!(
        t.connection_state_sync(&remote),
        ConnectionState::Connecting
    );
    t.stop_async().await.unwrap();
}
