//! When the two loops of a binding give their socket up, which is how the
//! binder learns that it died.
//!
//! The socket is a packet socket over a pipe, so every read and every send on
//! it fails at once. Where a read or a send has to succeed, it is over a socket of
//! the loopback network. Linux only, for that reason, and it needs no privilege.
//! The clock is Tokio's and paused, so it stands at the loop's own next wait.

use super::frame_tests::shared;
use super::*;
use crate::testutil::{LogCapture, capture_logs_scoped};
use secp256k1::{Secp256k1, SecretKey};
use tokio::time::advance;

/// A socket over one end of a pipe, which fails each time it is used.
///
/// The tests use it once before the loop does. That waits until the
/// descriptor is known to be ready, so the loop never has to, and the clock,
/// which runs on by itself while every task waits, moves only as they say.
fn dead_socket(end: std::os::fd::OwnedFd) -> Arc<AsyncPacketSocket> {
    Arc::new(PacketSocket::over(end).into_async().unwrap())
}

/// What the system calls the error a dead socket fails with. The words differ
/// between C libraries, and the log lines carry them.
fn not_a_socket() -> std::io::Error {
    std::io::Error::from_raw_os_error(libc::ENOTSOCK)
}

/// Let the tasks run as far as they get without the clock moving.
async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

/// The level, the text and the fields of every line logged, each from the
/// transport's own target.
fn logged(logs: &LogCapture) -> Vec<String> {
    for (_, target, message) in logs.records() {
        assert_eq!(
            target, "fips::transport::ethernet",
            "the target of {message}"
        );
    }
    logs.lines()
}

#[tokio::test(start_paused = true)]
async fn the_receive_loop_waits_longer_after_each_error_and_ends_at_the_fifth_in_a_row() {
    let (read, mut write) = std::io::pipe().unwrap();
    std::io::Write::write_all(&mut write, b"x").unwrap();
    let socket = dead_socket(read.into());
    let first = socket.recv_from(&mut [0; 8]).await;
    assert!(first.is_err(), "precondition: a read fails: {first:?}");

    let (logs, _guard) = capture_logs_scoped();
    let stats = Arc::new(EthernetStats::new());
    let (tx, _rx) = crate::transport::packet_channel(8);
    let id = TransportId::new(1);
    let task = tokio::spawn(ethernet_receive_loop(
        socket,
        id,
        tx,
        UNBOUND_MTU,
        true,
        shared(),
        stats.clone(),
    ));
    settle().await;
    for (error, pause) in [(1, 100), (2, 200), (3, 300), (4, 400)] {
        assert_eq!(stats.snapshot().recv_errors, error);
        advance(Duration::from_millis(pause - 10)).await;
        settle().await;
        assert_eq!(
            stats.snapshot().recv_errors,
            error,
            "read again less than {pause} ms after error {error}"
        );
        advance(Duration::from_millis(10)).await;
        settle().await;
    }
    assert_eq!(stats.snapshot().recv_errors, 5);
    assert!(task.is_finished(), "still reading after 5 errors in a row");
    assert_eq!(stats.snapshot().frames_recv, 0);
    let refused = not_a_socket();
    assert_eq!(
        logged(&logs),
        [
            "DEBUG message=Ethernet receive loop starting transport_id=transport:1".to_string(),
            format!(
                "WARN message=Ethernet receive error transport_id=transport:1 \
                 error=receive failed: {refused}"
            ),
            "WARN message=Ethernet receive loop giving up on this socket; handing back \
             to the interface binder transport_id=transport:1 errors=5"
                .to_string(),
            "DEBUG message=Ethernet receive loop stopped transport_id=transport:1".to_string(),
        ]
    );
}

/// A read fails on a datagram socket after a send to a port that nobody has, and
/// the frame that then comes from that port is read next.
#[tokio::test(start_paused = true)]
async fn a_frame_between_two_errors_ends_the_streak_so_the_receive_loop_goes_on() {
    let ours = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    ours.set_nonblocking(true).unwrap();
    // An address of the loopback network that no other test takes a port of.
    let theirs = std::net::UdpSocket::bind("127.21.33.1:0").unwrap();
    let (at, from) = (ours.local_addr().unwrap(), theirs.local_addr().unwrap());
    ours.connect(from).unwrap();
    drop(theirs);
    let fail_then_read = || {
        ours.send(b"x").expect("nothing is wrong yet");
        let theirs = std::net::UdpSocket::bind(from).unwrap();
        theirs.send_to(&[0xff], at).unwrap();
    };

    let stats = Arc::new(EthernetStats::new());
    let (tx, _rx) = crate::transport::packet_channel(8);
    let id = TransportId::new(1);
    fail_then_read();
    let task = tokio::spawn(ethernet_receive_loop(
        dead_socket(ours.try_clone().unwrap().into()),
        id,
        tx,
        UNBOUND_MTU,
        true,
        shared(),
        stats.clone(),
    ));
    // The loop has to wait for its socket here, so this asks until it has read.
    // The clock stands still meanwhile, since this task never waits.
    let counted = async |errors, frames| {
        for _ in 0..100_000 {
            let now = stats.snapshot();
            if (now.recv_errors, now.frames_recv) == (errors, frames) {
                return;
            }
            tokio::task::yield_now().await;
        }
        let now = stats.snapshot();
        panic!(
            "{} errors and {} frames, not {errors} and {frames}",
            now.recv_errors, now.frames_recv
        );
    };
    // Twice as many errors as end the loop when nothing comes between them.
    for round in 1..=10 {
        counted(round, round - 1).await;
        // The wait after the first error of a streak, each time.
        advance(Duration::from_millis(100)).await;
        counted(round, round).await;
        assert!(!task.is_finished(), "gave up after {round} single errors");
        fail_then_read();
    }
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn the_beacon_sender_ends_at_the_third_failure_after_the_first_beacon_which_is_not_counted() {
    let (_read, write) = std::io::pipe().unwrap();
    let socket = dead_socket(write.into());
    let first = socket.send_to(b"x", &ETHERNET_BROADCAST).await;
    assert!(first.is_err(), "precondition: a send fails: {first:?}");

    let key = SecretKey::from_slice(&[0x42; 32]).unwrap();
    let key = key.public_key(&Secp256k1::new()).x_only_public_key().0;
    let beacon = Beacon::new(key);
    let (logs, _guard) = capture_logs_scoped();
    let stats = Arc::new(EthernetStats::new());
    let task = tokio::spawn(beacon_sender_loop(
        socket,
        beacon,
        10,
        stats.clone(),
        TransportId::new(1),
    ));
    settle().await;
    for failed in [0, 1, 2] {
        advance(Duration::from_secs(9)).await;
        settle().await;
        assert_eq!(stats.snapshot().send_errors, failed);
        assert!(!task.is_finished(), "gave up after {failed} counted");
        advance(Duration::from_secs(1)).await;
        settle().await;
    }
    assert_eq!(stats.snapshot().send_errors, 3);
    assert!(
        task.is_finished(),
        "still sending after 3 failures in a row"
    );
    assert_eq!(stats.snapshot().beacons_sent, 0);
    let refused = not_a_socket();
    assert_eq!(
        logged(&logs),
        [
            "DEBUG message=Beacon sender starting transport_id=transport:1 interval_secs=10"
                .to_string(),
            format!(
                "WARN message=Failed to send initial beacon transport_id=transport:1 \
                 error=send failed: {refused}"
            ),
            format!(
                "WARN message=Failed to send beacon transport_id=transport:1 \
                 error=send failed: {refused}"
            ),
            "INFO message=Beacon socket looks dead; handing back to the interface binder \
             transport_id=transport:1 consecutive_errors=3"
                .to_string(),
            "DEBUG message=Beacon sender stopped transport_id=transport:1".to_string(),
        ]
    );
}

/// A send on a stream ignores the address it is given, so a beacon goes out here as
/// on a working packet socket.
#[tokio::test(start_paused = true)]
async fn each_beacon_that_goes_out_is_counted_and_all_but_the_first_are_traced() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ours = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    ours.set_nonblocking(true).unwrap();
    let (_theirs, _) = listener.accept().unwrap();
    let socket = Arc::new(PacketSocket::over(ours.into()).into_async().unwrap());
    let first = socket.send_to(b"x", &ETHERNET_BROADCAST).await;
    assert!(first.is_ok(), "precondition: a send succeeds: {first:?}");

    let key = SecretKey::from_slice(&[0x42; 32]).unwrap();
    let key = key.public_key(&Secp256k1::new()).x_only_public_key().0;
    let (logs, _guard) = capture_logs_scoped();
    let stats = Arc::new(EthernetStats::new());
    let task = tokio::spawn(beacon_sender_loop(
        socket,
        Beacon::new(key),
        10,
        stats.clone(),
        TransportId::new(1),
    ));
    settle().await;
    for sent in [1, 2, 3] {
        assert_eq!(stats.snapshot().beacons_sent, sent);
        if sent < 3 {
            advance(Duration::from_secs(10)).await;
            settle().await;
        }
    }
    assert_eq!(stats.snapshot().send_errors, 0);
    task.abort();
    assert_eq!(
        logged(&logs),
        [
            "DEBUG message=Beacon sender starting transport_id=transport:1 interval_secs=10",
            "TRACE message=Beacon sent transport_id=transport:1",
            "TRACE message=Beacon sent transport_id=transport:1",
        ]
    );
}
