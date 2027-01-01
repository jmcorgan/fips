//! What a connection through the proxy does on Tor and on Nym alike: how many
//! frames it takes, how it ends, what that leaves behind and what is logged.
//!
//! Each rule is checked once for each transport, since each has the pool of its
//! own connections. The transports are driven through their handle, as the node
//! does, and seen by what the handle answers, what reaches the far end, the
//! counters and the log.

use super::lane_tests::{FRAME, Kind, dialling, rig, send_errors, stall};
use crate::testutil::{LogCapture, capture_logs_scoped, wait_until};
use crate::transport::framing::{build_established_frame, build_msg1_frame};
use crate::transport::test_dial::connected;
use crate::transport::{Lane, PacketRx, TransportError, TransportHandle, packet_channel};
use fips_core::transport::TransportAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot::error::TryRecvError;
use tokio::time::timeout;

/// Longest wait for something the transport or the proxy does on its own.
const LIMIT: Duration = Duration::from_secs(5);

/// A counter of the transport behind `handle`, by the name it is reported under.
fn counter(handle: &TransportHandle, name: &str) -> u64 {
    handle.transport_stats()[name]
        .as_u64()
        .unwrap_or_else(|| panic!("no counter {name}"))
}

/// A transport with one connection to a far end that reads nothing by itself.
struct Pair {
    handle: TransportHandle,
    rx: PacketRx,
    /// The address it dialled.
    to: TransportAddr,
    far: TcpStream,
}

/// A connected [`Pair`] whose transport hands its frames to a channel that holds
/// `room` of them.
async fn pair(kind: Kind, room: usize) -> Pair {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (tx, rx) = packet_channel(room);
    let handle = dialling(kind, target, tx).await;
    let to = TransportAddr::from_socket_addr(target);
    connected(&handle, &to).await;
    let (far, _) = timeout(LIMIT, listener.accept())
        .await
        .expect("precondition: the proxy reaches the far end")
        .unwrap();
    // Both loops of the connection share this thread, and have begun after this.
    tokio::time::sleep(Duration::from_millis(1)).await;
    Pair {
        handle,
        rx,
        to,
        far,
    }
}

/// Offer frames of `lane` without letting the writer run in between: how many
/// were taken before the first refusal.
async fn taken(p: &Pair, lane: Lane) -> usize {
    for n in 0..100 {
        match p.handle.send_lane(lane, &p.to, &build_msg1_frame()).await {
            Ok(_) => {}
            Err(TransportError::SendFailed(why)) => {
                assert_eq!(why, "outbound queue full: peer not draining");
                return n;
            }
            Err(other) => panic!("defect: a full queue answers {other:?}"),
        }
    }
    100
}

/// The exact point at which a sender is refused: 64 data frames wait for a
/// writer that has not run and the next one does not, and the same for 8 path
/// messages. Each refusal is one send error.
///
/// The test's runtime has one thread and a send never yields, so the writer
/// cannot run between two of them.
async fn a_connection_takes_64_data_frames_and_8_path_messages_and_refuses_the_next(kind: Kind) {
    let mut p = pair(kind, 1).await;

    let data = (taken(&p, Lane::Data).await, send_errors(&p.handle));
    let paths = (taken(&p, Lane::Path).await, send_errors(&p.handle));
    assert_eq!(
        counter(&p.handle, "packets_sent"),
        0,
        "precondition: the writer has not run"
    );
    assert_eq!(
        (data, paths),
        ((64, 1), (8, 2)),
        "defect: {kind:?}: (taken, send errors) of the data and of the path messages"
    );
    p.handle.stop().await.unwrap();
}

/// Send a transport two frames that its node does not take: the first fills the
/// packet channel, which holds one, and the receive loop waits to deliver the
/// second.
async fn blocked_on_delivery(kind: Kind) -> Pair {
    let mut p = pair(kind, 1).await;
    for n in [8, 16] {
        p.far.write_all(&build_established_frame(n)).await.unwrap();
    }
    assert!(
        wait_until(|| counter(&p.handle, "packets_recv") == 2, LIMIT).await,
        "precondition: both frames were read"
    );
    p
}

/// Reset the connection of a pair from [`blocked_on_delivery`] at its far end,
/// and send on it until a write fails.
///
/// The end of the stream would also wake the receive loop, which would then be
/// the one to end the connection. It is held on a delivery, so the writer is
/// the one that finds out.
async fn fail_a_write(handle: &TransportHandle, far: TcpStream, to: &TransportAddr) {
    socket2::SockRef::from(&far)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(far);
    // A send before the end has come is written and lost.
    let failed = async {
        while send_errors(handle) == 0 {
            let _ = handle.send_existing(to, &build_msg1_frame()).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(LIMIT, failed)
        .await
        .expect("precondition: a write fails");
}

/// A connection whose write failed is gone, its failure is one send error and no
/// receive error, and it is read no further: its receive loop, held here on a
/// frame the node has not taken, is stopped with it. Left alone it would hand
/// that frame over later, from a connection that is gone.
async fn a_failed_write_ends_the_connection_and_its_receive_loop(kind: Kind) {
    let mut p = blocked_on_delivery(kind).await;
    fail_a_write(&p.handle, p.far, &p.to).await;

    assert!(
        !p.handle.has_connection(&p.to).await,
        "defect: {kind:?}: the connection is still there"
    );
    assert_eq!(
        p.rx.recv().await.map(|packet| packet.data),
        Some(build_established_frame(8)),
        "precondition: the first frame waited in the channel"
    );
    let next = timeout(Duration::from_millis(200), p.rx.recv()).await;
    assert!(
        next.is_err(),
        "defect: {kind:?}: the receive loop outlived its connection and delivered"
    );
    assert_eq!(
        (send_errors(&p.handle), counter(&p.handle, "recv_errors")),
        (1, 0),
        "defect: {kind:?}: (send errors, receive errors)"
    );
    p.handle.stop().await.unwrap();
}

/// A connection the node has closed is read no further either: its receive loop,
/// held here on a frame the node has not taken, is stopped by the close. Left alone
/// it would hand that frame over later, and hold the socket until the far end closes.
async fn a_close_stops_the_connections_receive_loop(kind: Kind) {
    let mut p = blocked_on_delivery(kind).await;
    p.handle.close_connection(&p.to).await;

    assert_eq!(
        p.rx.recv().await.map(|packet| packet.data),
        Some(build_established_frame(8)),
        "precondition: the first frame waited in the channel"
    );
    let next = timeout(Duration::from_millis(200), p.rx.recv()).await;
    assert!(
        next.is_err(),
        "defect: {kind:?}: the receive loop outlived the close and delivered"
    );
    p.handle.stop().await.unwrap();
}

/// A closed connection whose writer is still waiting on its peer holds nothing
/// back: the close returns at once, the connection is gone, and its address can be connected to again. That it waited
/// all the while shows in the end, when the peer reads and gets every frame that
/// was queued.
async fn an_address_can_be_connected_again_while_the_closed_connections_writer_is_stuck(
    kind: Kind,
) {
    let (mut handle, listener, to) = rig(kind).await;
    let (mut deaf, queued) = stall(&handle, &listener, &to).await;

    timeout(Duration::from_millis(200), handle.close_connection(&to))
        .await
        .expect("defect: the close waited on a writer that cannot finish");
    assert!(
        !handle.has_connection(&to).await,
        "defect: {kind:?}: a closed connection is still there"
    );
    if let Kind::Tor = kind {
        assert_eq!(
            counter(&handle, "pool_outbound"),
            0,
            "defect: a closed connection is still counted"
        );
    }

    connected(&handle, &to).await;
    let frame = build_msg1_frame();
    handle.send_existing(&to, &frame).await.unwrap();
    let (mut far, _) = timeout(LIMIT, listener.accept())
        .await
        .expect("defect: no second connection was opened")
        .unwrap();
    let mut read = vec![0; frame.len()];
    timeout(LIMIT, far.read_exact(&mut read))
        .await
        .expect("defect: the new connection does not carry its own frames")
        .unwrap();
    assert_eq!(read, frame, "{kind:?}");

    let mut rest = Vec::new();
    timeout(LIMIT, deaf.read_to_end(&mut rest))
        .await
        .expect("the closed connection ends once its queue is written")
        .unwrap();
    assert_eq!(
        rest.len(),
        queued * FRAME,
        "defect: {kind:?}: bytes written of a queue that was full at the close"
    );
    handle.stop().await.unwrap();
}

/// The writer of a closed connection may take 5 s over what is queued, and is
/// stopped then, so that a peer that has stopped reading holds no socket.
async fn the_writer_of_a_closed_connection_is_stopped_after_five_seconds_and_no_sooner(kind: Kind) {
    let target = "192.0.2.1:9".parse().unwrap();
    let (tx, _rx) = packet_channel(1);
    let mut handle = dialling(kind, target, tx).await;
    let to = TransportAddr::from_socket_addr(target);
    let mut writer = match &handle {
        TransportHandle::Tor(t) => t.stuck_writer(&to).await,
        TransportHandle::Nym(t) => t.stuck_writer(&to).await,
        _ => unreachable!("the tests build only proxied handles"),
    };

    handle.close_connection(&to).await;
    tokio::time::sleep(Duration::from_millis(4_990)).await;
    assert_eq!(
        writer.try_recv(),
        Err(TryRecvError::Empty),
        "defect: {kind:?}: stopped before its time was over"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        writer.try_recv(),
        Err(TryRecvError::Closed),
        "defect: {kind:?}: still running after its time"
    );
    handle.stop().await.unwrap();
}

/// The messages of everything logged above trace level, in order.
fn told(logs: &LogCapture) -> Vec<String> {
    let above = |(level, _, message): (tracing::Level, _, _)| {
        (level <= tracing::Level::DEBUG).then_some(message)
    };
    logs.records().into_iter().filter_map(above).collect()
}

/// Check that `logs` has `lines` and nothing else above trace level, each with
/// the transport's name for `{}`.
async fn assert_told(kind: Kind, logs: &LogCapture, how: &str, lines: &[&str]) {
    let named = |line: &&str| line.replace("{}", &format!("{kind:?}"));
    let expected: Vec<_> = lines.iter().map(named).collect();
    wait_until(|| told(logs).len() >= expected.len(), LIMIT).await;
    // One line too many would come after the others.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(told(logs), expected, "defect: {kind:?}: {how}");
}

/// What the log says of the end of a connection, the whole of it: what ended it
/// first, then that its receive loop stopped if that loop ended it, and at a
/// stop the transport's own line last.
async fn each_way_a_connection_ends_logs_its_own_lines(kind: Kind) {
    let mut p = pair(kind, 1).await;
    let (logs, guard) = capture_logs_scoped();
    drop(p.far);
    let ends = [
        "{} receive error, removing connection",
        "{} receive loop stopped",
    ];
    assert_told(kind, &logs, "closed by the peer", &ends).await;
    drop(guard);
    p.handle.stop().await.unwrap();

    let mut p = pair(kind, 1).await;
    let (logs, guard) = capture_logs_scoped();
    p.handle.close_connection(&p.to).await;
    assert_told(kind, &logs, "closed by the node", &["{} connection closed"]).await;
    drop(guard);
    p.handle.stop().await.unwrap();

    let mut p = blocked_on_delivery(kind).await;
    let (logs, guard) = capture_logs_scoped();
    fail_a_write(&p.handle, p.far, &p.to).await;
    let ends = ["{} write failed; dropping connection"];
    assert_told(kind, &logs, "a write failed", &ends).await;
    drop(guard);
    p.handle.stop().await.unwrap();

    let mut p = pair(kind, 1).await;
    let (logs, guard) = capture_logs_scoped();
    p.handle.stop().await.unwrap();
    let ends = [
        "{} connection closed (transport stopping)",
        "{} transport stopped",
    ];
    assert_told(kind, &logs, "the transport stops", &ends).await;
    drop(guard);
}

/// Each rule on each of the two transports.
macro_rules! on_each {
    ($($kind:ident: $variant:ident),+) => {$(
        mod $kind {
            use super::Kind;

            #[tokio::test]
            async fn a_connection_takes_64_data_frames_and_8_path_messages_and_refuses_the_next() {
                super::a_connection_takes_64_data_frames_and_8_path_messages_and_refuses_the_next(Kind::$variant).await;
            }

            #[tokio::test]
            async fn a_failed_write_ends_the_connection_and_its_receive_loop() {
                super::a_failed_write_ends_the_connection_and_its_receive_loop(Kind::$variant).await;
            }

            #[tokio::test]
            async fn a_close_stops_the_connections_receive_loop() {
                super::a_close_stops_the_connections_receive_loop(Kind::$variant).await;
            }

            #[tokio::test]
            async fn an_address_can_be_connected_again_while_the_closed_connections_writer_is_stuck() {
                super::an_address_can_be_connected_again_while_the_closed_connections_writer_is_stuck(Kind::$variant).await;
            }

            #[tokio::test(start_paused = true)]
            async fn the_writer_of_a_closed_connection_is_stopped_after_five_seconds_and_no_sooner() {
                super::the_writer_of_a_closed_connection_is_stopped_after_five_seconds_and_no_sooner(Kind::$variant).await;
            }

            #[tokio::test]
            async fn each_way_a_connection_ends_logs_its_own_lines() {
                super::each_way_a_connection_ends_logs_its_own_lines(Kind::$variant).await;
            }
        }
    )+};
}

on_each!(tor: Tor, nym: Nym);
