//! How a connection comes to be, on the three transports that dial in the
//! background: TCP, Tor and Nym. Only a connect opens one, never a send, and it is
//! there to use from the moment it opens.
//!
//! The first two tests call `finished_connect` itself. The others drive
//! each transport through its handle, as the node does, and see a connect only
//! by what `connection_state` answers, what `has_connection` then finds and
//! what reaches the far end. The proxied transports dial through the mock
//! SOCKS5 proxy.

use super::*;
use crate::config::{NymConfig, TcpConfig, TorConfig};
use crate::testutil::{REFUSED, wait_until};
use crate::transport::nym::NymTransport;
use crate::transport::socks5::mock::MockSocks5Server;
use crate::transport::tcp::TcpTransport;
use crate::transport::test_dial::settled;
use crate::transport::tor::TorTransport;
use crate::transport::{ConnectionState, Lane, TransportHandle, packet_channel};
use fips_core::transport::{TransportAddr, TransportId};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::{TcpListener, TcpStream};

/// Longest wait for something the transport does on its own.
const LIMIT: Duration = Duration::from_secs(5);

/// The transports whose background connects these rules are about.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Tcp,
    Tor,
    Nym,
}

/// Spend what is left of the calling task's cooperative budget, so a plain
/// poll of a finished task reads pending until the caller next yields.
async fn spend_budget() {
    for _ in 0..10_000 {
        if !tokio::task::coop::has_budget_remaining() {
            return;
        }
        tokio::task::consume_budget().await;
    }
    panic!("the test runtime must budget this task, or the case is not exercised");
}

/// Wait until `task` has ended, without taking what it returned.
async fn ended<T>(task: JoinHandle<T>) -> JoinHandle<T> {
    while !task.is_finished() {
        tokio::task::yield_now().await;
    }
    task
}

/// What a finished connect came to is read even when the calling task has spent its
/// cooperative budget. Missed there, a connect that is over would pass for one that
/// still runs.
#[tokio::test]
async fn finished_connect_returns_the_outcome_when_the_caller_budget_is_spent() {
    let mut task = ended(tokio::spawn(async { 7 })).await;
    spend_budget().await;

    let outcome = finished_connect(&mut task);
    assert!(
        matches!(outcome, Some(Ok(7))),
        "finished connect not returned: {outcome:?}"
    );
}

/// A connect task that panicked is a failed connect that says so.
#[tokio::test]
async fn finished_connect_reports_a_panicked_task_as_a_failed_connect() {
    let mut task = ended(tokio::spawn(async {
        panic!("planted: the connect task panics")
    }))
    .await;

    let text = match finished_connect::<()>(&mut task) {
        Some(Err(e)) => e.to_string(),
        other => panic!("a panicked connect was not a failure: {other:?}"),
    };
    assert!(text.contains("connect task failed: "), "{text}");
}

/// A started transport of `kind`. A proxied one dials through `proxy`; TCP
/// ignores it.
async fn started(kind: Kind, proxy: SocketAddr) -> TransportHandle {
    started_within(kind, proxy, None).await
}

/// As [`started`], with this connect timeout where one is given, and otherwise the
/// transport's own.
async fn started_within(
    kind: Kind,
    proxy: SocketAddr,
    connect_timeout_ms: Option<u64>,
) -> TransportHandle {
    let (tx, _rx) = packet_channel(64);
    let id = TransportId::new(1);
    let mut handle = match kind {
        Kind::Tcp => {
            let config = TcpConfig {
                connect_timeout_ms,
                ..Default::default()
            };
            TransportHandle::Tcp(TcpTransport::new(id, None, config, tx))
        }
        Kind::Tor => {
            let config = TorConfig {
                socks5_addr: Some(proxy.to_string()),
                connect_timeout_ms,
                ..Default::default()
            };
            TransportHandle::Tor(TorTransport::new(id, None, config, tx))
        }
        Kind::Nym => {
            let config = NymConfig {
                socks5_addr: Some(proxy.to_string()),
                connect_timeout_ms,
                startup_timeout_secs: Some(5),
                ..Default::default()
            };
            TransportHandle::Nym(NymTransport::new(id, None, config, tx))
        }
    };
    handle.start().await.unwrap();
    handle
}

/// A started transport of `kind`, the address of a far end that accepts every
/// connection, and how many it has accepted. It keeps each until the other side
/// closes it: a test that dials many times would otherwise run the process, and
/// every test beside it, out of open files.
async fn counted(kind: Kind) -> (TransportHandle, TransportAddr, Arc<AtomicUsize>) {
    let far = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = far.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = far.accept().await.expect("the far end accepts");
            accepted.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move { tokio::io::copy(&mut stream, &mut tokio::io::sink()).await });
        }
    });
    let proxy = MockSocks5Server::new(to).await.unwrap();
    let handle = started(kind, proxy.addr()).await;
    let _proxy = proxy.spawn();
    (handle, TransportAddr::from_socket_addr(to), count)
}

/// As [`counted`], for a test that needs no count.
async fn reachable(kind: Kind) -> (TransportHandle, TransportAddr) {
    let (handle, to, _) = counted(kind).await;
    (handle, to)
}

/// A started transport of `kind` and an address every connect to is refused at
/// once: by this system on TCP, and by the proxy on the other two.
async fn refused(kind: Kind) -> (TransportHandle, TransportAddr) {
    let proxy = MockSocks5Server::with_reply_code(REFUSED, 0x05)
        .await
        .unwrap();
    let handle = started(kind, proxy.addr()).await;
    let _proxy = proxy.spawn();
    (handle, TransportAddr::from_socket_addr(REFUSED))
}

/// As [`settled`], asked each time by a task that has spent its budget.
async fn settled_on_a_spent_budget(
    handle: &TransportHandle,
    to: &TransportAddr,
) -> ConnectionState {
    let asking = async {
        loop {
            spend_budget().await;
            match handle.connection_state(to) {
                ConnectionState::Connecting => tokio::time::sleep(Duration::from_millis(1)).await,
                other => return other,
            }
        }
    };
    tokio::time::timeout(LIMIT, asking)
        .await
        .expect("precondition: the connect ended")
}

/// How long a connection that must not be opened is given to reach the far
/// end. One that is opened takes a few milliseconds.
const QUIET: Duration = Duration::from_millis(200);

/// No send opens a connection: each fails at once with `NotConnected`, starts
/// no connect in the background, and the far end, which would have accepted
/// one, sees none.
async fn a_send_with_no_connection_fails_and_opens_none(kind: Kind) {
    let (mut handle, to, accepted) = counted(kind).await;
    let frame = [0; 32];
    let sends = [
        ("send", handle.send(&to, &frame).await),
        ("send_existing", handle.send_existing(&to, &frame).await),
        ("send_lane", handle.send_lane(Lane::Path, &to, &frame).await),
    ];
    for (call, sent) in sends {
        assert!(
            matches!(sent, Err(TransportError::NotConnected)),
            "defect: {kind:?}: {call} with no connection answered {sent:?}"
        );
    }
    assert_eq!(
        handle.connection_state(&to),
        ConnectionState::None,
        "defect: {kind:?}: a send started a connect"
    );
    tokio::time::sleep(QUIET).await;
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        0,
        "defect: {kind:?}: a send opened a connection"
    );
    handle.stop().await.unwrap();
}

/// A connect goes from nothing to running to connected, and is then pooled.
async fn a_connect_is_pooled_by_the_answer_that_reports_it(kind: Kind) {
    let (mut handle, to) = reachable(kind).await;
    assert_eq!(handle.connection_state(&to), ConnectionState::None);

    handle.connect(&to).await.unwrap();
    assert_eq!(settled(&handle, &to).await, ConnectionState::Connected);
    assert!(
        handle.has_connection(&to).await,
        "{kind:?}: not in the pool"
    );
    handle.stop().await.unwrap();
}

/// The same, asked by a task that has spent its budget.
async fn a_connect_asked_for_on_a_spent_budget_is_not_lost(kind: Kind) {
    let (mut handle, to) = reachable(kind).await;
    handle.connect(&to).await.unwrap();
    assert_eq!(
        settled_on_a_spent_budget(&handle, &to).await,
        ConnectionState::Connected,
        "defect: {kind:?} threw a finished connect away"
    );
    assert!(
        handle.has_connection(&to).await,
        "{kind:?}: not in the pool"
    );
    handle.stop().await.unwrap();
}

/// A failed connect is reported once, with its reason, and leaves nothing
/// behind, so the next one dials again.
async fn a_failed_connect_is_reported_once_and_can_be_tried_again(kind: Kind) {
    let (mut handle, to) = refused(kind).await;
    for _ in 0..2 {
        handle.connect(&to).await.unwrap();
        assert_eq!(
            settled(&handle, &to).await,
            ConnectionState::Failed(TransportError::ConnectionRefused.to_string()),
            "{kind:?}"
        );
        assert_eq!(
            handle.connection_state(&to),
            ConnectionState::None,
            "{kind:?}"
        );
        assert!(!handle.has_connection(&to).await, "{kind:?}");
    }
    handle.stop().await.unwrap();
}

/// A frame above the transport's `mtu` is refused for its size whether or not
/// there is a connection, and counted once. The node lowers a path's MTU on
/// that answer, which `NotConnected` would hide.
async fn a_frame_too_large_is_refused_for_its_size_without_a_connection(kind: Kind) {
    let (mut handle, to) = reachable(kind).await;
    let mtu = handle.mtu();
    let sent = handle.send(&to, &vec![0; mtu as usize + 1]).await;
    assert!(
        matches!(sent, Err(TransportError::MtuExceeded { packet_size, mtu: m })
            if packet_size == mtu as usize + 1 && m == mtu),
        "defect: {kind:?}: a frame of {mtu} + 1 bytes with no connection answered {sent:?}"
    );
    let stats = handle.transport_stats();
    assert_eq!(
        (&stats["mtu_exceeded"], &stats["send_errors"]),
        (&1.into(), &0.into()),
        "{kind:?}: (too large, send errors)"
    );
    handle.stop().await.unwrap();
}

/// A connect to an address already being connected to changes nothing. The two
/// calls come with no turn of the runtime between them, so the first dial is
/// certainly still running.
async fn a_second_connect_while_the_first_runs_opens_no_second_connection(kind: Kind) {
    let (mut handle, to, accepted) = counted(kind).await;
    handle.connect(&to).await.unwrap();
    handle.connect(&to).await.unwrap();
    assert_eq!(settled(&handle, &to).await, ConnectionState::Connected);
    tokio::time::sleep(QUIET).await;
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        1,
        "defect: {kind:?}: connections the far end accepted for two connects"
    );
    handle.stop().await.unwrap();
}

/// A close ends a connection there is, not one that is still being opened: the
/// connect goes on and its connection is pooled when it opens.
async fn a_close_leaves_a_connect_that_is_running(kind: Kind) {
    let (mut handle, to) = reachable(kind).await;
    handle.connect(&to).await.unwrap();
    handle.close_connection(&to).await;
    assert_eq!(
        settled(&handle, &to).await,
        ConnectionState::Connected,
        "defect: {kind:?}: a close ended a running connect"
    );
    assert!(handle.has_connection(&to).await, "{kind:?}");
    handle.stop().await.unwrap();
}

/// Stopping the transport ends its running connects: nothing reaches the far
/// end afterwards.
async fn a_stop_ends_a_connect_that_is_running(kind: Kind) {
    let (mut handle, to, accepted) = counted(kind).await;
    handle.connect(&to).await.unwrap();
    assert_eq!(
        handle.connection_state(&to),
        ConnectionState::Connecting,
        "precondition: the connect is running"
    );
    handle.stop().await.unwrap();
    assert_eq!(
        handle.connection_state(&to),
        ConnectionState::None,
        "{kind:?}: a stopped transport still has a connect"
    );
    tokio::time::sleep(QUIET).await;
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        0,
        "defect: {kind:?}: a connect outlived the transport"
    );
}

/// Each rule on each of the three transports.
macro_rules! on_each {
    ($($kind:ident: $variant:ident),+) => {$(
        mod $kind {
            use super::Kind;

            #[tokio::test]
            async fn a_send_with_no_connection_fails_and_opens_none() {
                super::a_send_with_no_connection_fails_and_opens_none(Kind::$variant).await;
            }

            #[tokio::test]
            async fn a_frame_too_large_is_refused_for_its_size_without_a_connection() {
                super::a_frame_too_large_is_refused_for_its_size_without_a_connection(Kind::$variant).await;
            }

            #[tokio::test]
            async fn a_second_connect_while_the_first_runs_opens_no_second_connection() {
                super::a_second_connect_while_the_first_runs_opens_no_second_connection(Kind::$variant).await;
            }

            #[tokio::test]
            async fn a_close_leaves_a_connect_that_is_running() {
                super::a_close_leaves_a_connect_that_is_running(Kind::$variant).await;
            }

            #[tokio::test]
            async fn a_stop_ends_a_connect_that_is_running() {
                super::a_stop_ends_a_connect_that_is_running(Kind::$variant).await;
            }

            #[tokio::test]
            async fn a_connect_is_pooled_by_the_answer_that_reports_it() {
                super::a_connect_is_pooled_by_the_answer_that_reports_it(Kind::$variant).await;
            }

            #[tokio::test]
            async fn a_connect_asked_for_on_a_spent_budget_is_not_lost() {
                super::a_connect_asked_for_on_a_spent_budget_is_not_lost(Kind::$variant).await;
            }

            #[tokio::test]
            async fn a_failed_connect_is_reported_once_and_can_be_tried_again() {
                super::a_failed_connect_is_reported_once_and_can_be_tried_again(Kind::$variant)
                    .await;
            }
        }
    )+};
}

on_each!(tcp: Tcp, tor: Tor, nym: Nym);

/// A started transport of `kind` with its default connect timeout, a listener for
/// the far end, and the address that leads to it.
async fn facing(kind: Kind) -> (TransportHandle, TcpListener, TransportAddr) {
    facing_within(kind, None).await
}

/// As [`facing`], with this connect timeout where one is given.
async fn facing_within(
    kind: Kind,
    connect_timeout_ms: Option<u64>,
) -> (TransportHandle, TcpListener, TransportAddr) {
    let far = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = far.local_addr().unwrap();
    let proxy = MockSocks5Server::new(to).await.unwrap();
    let handle = started_within(kind, proxy.addr(), connect_timeout_ms).await;
    let _proxy = proxy.spawn();
    (handle, far, TransportAddr::from_socket_addr(to))
}

/// As [`facing`], with a connection that has opened and that nobody has asked
/// about: its far end, and the address it was dialled at.
///
/// Whether it has opened is not asked, since that may count as asking about it. It
/// is given the time it takes and much more.
async fn unasked(kind: Kind) -> (TransportHandle, TcpStream, TransportAddr) {
    unasked_within(kind, None).await
}

/// As [`unasked`], with this connect timeout where one is given.
async fn unasked_within(
    kind: Kind,
    connect_timeout_ms: Option<u64>,
) -> (TransportHandle, TcpStream, TransportAddr) {
    let (handle, far, to) = facing_within(kind, connect_timeout_ms).await;
    handle.connect(&to).await.unwrap();
    let (stream, _) = tokio::time::timeout(LIMIT, far.accept())
        .await
        .expect("precondition: the connect dials")
        .unwrap();
    tokio::time::sleep(QUIET).await;
    (handle, stream, to)
}

/// Whether the far end reads the end of `stream` soon, with nothing before it.
async fn ends(stream: &mut TcpStream) -> bool {
    let mut byte = [0];
    let read = tokio::io::AsyncReadExt::read(stream, &mut byte);
    matches!(tokio::time::timeout(LIMIT, read).await, Ok(Ok(0)))
}

/// Let `time` go by for the transport at once. The sockets do not wait with it.
async fn passes(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

/// An address that nobody has dialled.
fn elsewhere() -> TransportAddr {
    TransportAddr::from_string("192.0.2.1:9")
}

/// A connection is there from the moment it opens: it is reported, it is counted
/// as established, and it carries a frame, with nobody having asked how the
/// connect stands.
async fn a_connection_is_there_to_use_from_the_moment_it_opens(kind: Kind) {
    let (mut handle, mut far, to) = unasked(kind).await;
    assert!(
        handle.has_connection(&to).await,
        "defect: {kind:?}: a connection that has opened is not reported"
    );
    assert_eq!(
        handle.transport_stats()["connections_established"],
        1,
        "defect: {kind:?}: a connection that has opened is not counted"
    );
    let frame = [7; 32];
    let sent = handle.send_existing(&to, &frame).await;
    assert!(matches!(sent, Ok(32)), "defect: {kind:?}: {sent:?}");
    let mut read = [0; 32];
    let whole = tokio::io::AsyncReadExt::read_exact(&mut far, &mut read);
    tokio::time::timeout(LIMIT, whole)
        .await
        .expect("defect: the frame never came")
        .unwrap();
    assert_eq!(read, frame, "{kind:?}");
    handle.stop().await.unwrap();
}

/// A frame the far end sends is read as it comes, with nobody having asked how the
/// connect stands.
async fn a_frame_is_read_from_the_moment_a_connection_opens(kind: Kind) {
    let (mut handle, mut far, _to) = unasked(kind).await;
    let frame = crate::transport::framing::build_msg1_frame();
    let sent = tokio::io::AsyncWriteExt::write_all(&mut far, &frame);
    sent.await.unwrap();
    let read = || handle.transport_stats()["packets_recv"] == 1;
    assert!(
        wait_until(read, LIMIT).await,
        "defect: {kind:?}: a frame waits until someone asks"
    );
    handle.stop().await.unwrap();
}

/// The connects of `handle` that were refused.
fn refusals(handle: &TransportHandle) -> u64 {
    let stats = handle.transport_stats();
    let of = |name: &str| stats[name].as_u64().unwrap_or(0);
    of("connect_refused") + of("socks5_errors")
}

/// A connect that failed, and whose failure nobody asked for, does not stand in
/// the way of a new one. If it did, the second connect would do nothing, and the
/// caller would be told the first one's failure as if it were its own.
async fn a_connect_over_an_old_failure_nobody_asked_for_dials_again(kind: Kind) {
    let (mut handle, to) = refused(kind).await;
    for n in 1..=2 {
        handle.connect(&to).await.unwrap();
        assert!(
            wait_until(|| refusals(&handle) == n, LIMIT).await,
            "defect: {kind:?}: connect {n} did not dial"
        );
        tokio::time::sleep(QUIET).await;
    }
    handle.stop().await.unwrap();
}

/// The same for a connection that opened, was never asked for, and has been closed
/// by the far end since. If it stood in the way, the caller would be told that it
/// is connected, over the closed connection.
async fn a_connect_over_a_closed_connection_nobody_asked_for_dials_again(kind: Kind) {
    let (mut handle, far, to) = facing(kind).await;
    for n in 1..=2 {
        handle.connect(&to).await.unwrap();
        let dialled = tokio::time::timeout(LIMIT, far.accept()).await;
        assert!(
            dialled.is_ok(),
            "defect: {kind:?}: connect {n} did not dial"
        );
        tokio::time::sleep(QUIET).await;
        drop(dialled);
        tokio::time::sleep(QUIET).await;
    }
    handle.stop().await.unwrap();
}

/// A far end that accepts and closes at once, as one does that has no place left,
/// is not taken for a connection. Whoever asks is told, once, that it closed.
async fn a_connection_the_far_end_closed_before_anyone_asked_is_a_failed_connect(kind: Kind) {
    let (mut handle, far, to) = unasked(kind).await;
    drop(far);
    tokio::time::sleep(QUIET).await;
    assert_eq!(
        handle.connection_state(&to),
        ConnectionState::Failed("connection closed before it was used: remote-closed".into()),
        "defect: {kind:?}: what is told of a connection that has closed"
    );
    assert_eq!(
        handle.connection_state(&to),
        ConnectionState::None,
        "defect: {kind:?}: it is told twice"
    );
    handle.stop().await.unwrap();
}

/// A close reaches a connection that has opened, whether or not anyone knows of it.
async fn a_close_ends_a_connection_nobody_has_asked_about(kind: Kind) {
    let (mut handle, mut far, to) = unasked(kind).await;
    handle.close_connection(&to).await;
    assert!(
        ends(&mut far).await,
        "defect: {kind:?}: the close left it open"
    );
    assert_eq!(handle.connection_state(&to), ConnectionState::None);
    handle.stop().await.unwrap();
}

/// How long a result that nobody asks about is kept, in seconds: for the connect
/// timeout, here each transport's own, or for 30 s if that is longer.
fn kept(kind: Kind) -> u64 {
    match kind {
        Kind::Tcp => 30,
        Kind::Tor => 120,
        Kind::Nym => 300,
    }
}

/// Whoever wanted a connection may have given up when it opens, and then nobody
/// closes it. It is closed by the next call to the transport after its time and
/// not a second before, whatever address the call is about, and that is logged.
async fn a_connection_nobody_asks_for_is_closed_by_the_next_call_after_its_time(kind: Kind) {
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let (mut handle, mut far, to) = unasked(kind).await;
    let name = handle.transport_type().name.to_string();
    // What it took to open is part of the time, so the last second is not whole.
    passes(Duration::from_secs(kept(kind) - 1)).await;
    handle.has_connection(&elsewhere()).await;
    assert!(
        handle.has_connection(&to).await,
        "defect: {kind:?}: closed before its time"
    );

    passes(Duration::from_secs(1)).await;
    handle.has_connection(&elsewhere()).await;
    assert!(
        ends(&mut far).await,
        "defect: {kind:?}: still open after its time"
    );
    drop(guard);
    let told = logs.records().into_iter();
    let told = told.filter(|(_, _, message)| message.ends_with("(nobody asked for it)"));
    let told: Vec<_> = told.map(|(level, _, message)| (level, message)).collect();
    let line = format!("{kind:?} connection closed (nobody asked for it)");
    assert_eq!(
        told,
        [(
            tracing::Level::DEBUG,
            line.replace("Tcp", &name.to_uppercase())
        )],
        "defect: what the log says of it"
    );
    handle.stop().await.unwrap();
}

/// A connect timeout shorter than 30 s does not shorten that time: whoever wanted
/// the connection may ask later than the connect could have taken.
async fn a_short_connect_timeout_leaves_an_unasked_connection_its_30_s(kind: Kind) {
    let (mut handle, mut far, to) = unasked_within(kind, Some(2_000)).await;
    passes(Duration::from_secs(29)).await;
    assert!(
        handle.has_connection(&to).await,
        "defect: {kind:?}: closed before 30 s"
    );
    passes(Duration::from_secs(1)).await;
    handle.has_connection(&elsewhere()).await;
    assert!(
        ends(&mut far).await,
        "defect: {kind:?}: still open after 30 s"
    );
    handle.stop().await.unwrap();
}

/// A connection is somebody's as soon as they have asked how the connect stands,
/// or sent on it, and then stays however long it is silent.
async fn a_connection_asked_about_or_sent_on_in_time_is_kept(kind: Kind) {
    for asked in [true, false] {
        let (mut handle, _far, to) = unasked(kind).await;
        passes(Duration::from_secs(kept(kind) - 1)).await;
        if asked {
            assert_eq!(handle.connection_state(&to), ConnectionState::Connected);
        } else {
            handle.send_existing(&to, &[7; 32]).await.unwrap();
        }
        passes(Duration::from_secs(10_000)).await;
        assert!(
            handle.has_connection(&to).await,
            "defect: {kind:?}: a connection in use was closed, asked: {asked}"
        );
        handle.stop().await.unwrap();
    }
}

/// Each rule about a connection that has opened, on each of the three transports.
macro_rules! once_opened {
    ($($kind:ident: $variant:ident),+) => {
        mod opened {
            $(mod $kind {
                use super::super::Kind;

                #[tokio::test]
                async fn a_connection_is_there_to_use_from_the_moment_it_opens() {
                    super::super::a_connection_is_there_to_use_from_the_moment_it_opens(Kind::$variant).await;
                }

                #[tokio::test]
                async fn a_frame_is_read_from_the_moment_a_connection_opens() {
                    super::super::a_frame_is_read_from_the_moment_a_connection_opens(Kind::$variant).await;
                }

                #[tokio::test]
                async fn a_connect_over_an_old_failure_nobody_asked_for_dials_again() {
                    super::super::a_connect_over_an_old_failure_nobody_asked_for_dials_again(Kind::$variant).await;
                }

                #[tokio::test]
                async fn a_connect_over_a_closed_connection_nobody_asked_for_dials_again() {
                    super::super::a_connect_over_a_closed_connection_nobody_asked_for_dials_again(Kind::$variant).await;
                }

                #[tokio::test]
                async fn a_connection_the_far_end_closed_before_anyone_asked_is_a_failed_connect() {
                    super::super::a_connection_the_far_end_closed_before_anyone_asked_is_a_failed_connect(Kind::$variant).await;
                }

                #[tokio::test]
                async fn a_close_ends_a_connection_nobody_has_asked_about() {
                    super::super::a_close_ends_a_connection_nobody_has_asked_about(Kind::$variant).await;
                }

                #[tokio::test]
                async fn a_connection_nobody_asks_for_is_closed_by_the_next_call_after_its_time() {
                    super::super::a_connection_nobody_asks_for_is_closed_by_the_next_call_after_its_time(Kind::$variant).await;
                }

                #[tokio::test]
                async fn a_short_connect_timeout_leaves_an_unasked_connection_its_30_s() {
                    super::super::a_short_connect_timeout_leaves_an_unasked_connection_its_30_s(Kind::$variant).await;
                }

                #[tokio::test]
                async fn a_connection_asked_about_or_sent_on_in_time_is_kept() {
                    super::super::a_connection_asked_about_or_sent_on_in_time_is_kept(Kind::$variant).await;
                }
            })+
        }
    };
}

once_opened!(tcp: Tcp, tor: Tor, nym: Nym);
