//! `send_frame`, the macOS reader thread's channel send: it delivers, and it
//! stops for a receiver that is gone or a shutdown request, whether or not the
//! channel is full.

use super::{SendOutcome, fd_is_readable, send_frame};
use std::sync::mpsc;
use std::time::Duration;

/// A pipe, as the shutdown signal, returned as (read fd, write fd).
///
/// Leaked deliberately: these live for the length of one test and closing
/// them mid-poll is exactly the confusion the test is meant to avoid.
fn shutdown_pipe() -> (std::os::unix::io::RawFd, std::os::unix::io::RawFd) {
    let mut fds = [0i32; 2];
    let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(ret, 0, "pipe() failed");
    (fds[0], fds[1])
}

fn signal(write_fd: std::os::unix::io::RawFd) {
    let byte = [1u8];
    let ret = unsafe { libc::write(write_fd, byte.as_ptr() as *const libc::c_void, 1) };
    assert_eq!(ret, 1, "write() to shutdown pipe failed");
}

#[test]
fn fd_is_readable_is_false_for_an_unwritten_pipe_and_true_after_a_write() {
    let (read_fd, write_fd) = shutdown_pipe();
    assert!(!fd_is_readable(read_fd));
    signal(write_fd);
    assert!(fd_is_readable(read_fd));
}

#[test]
fn send_frame_delivers_when_the_channel_has_room() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let (read_fd, _write_fd) = shutdown_pipe();

    assert!(matches!(
        send_frame(&tx, vec![1u8, 2, 3], read_fd),
        SendOutcome::Sent
    ));
    assert_eq!(rx.try_recv().unwrap(), vec![1u8, 2, 3]);
}

#[test]
fn send_frame_returns_stop_when_the_receiver_is_gone() {
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let (read_fd, _write_fd) = shutdown_pipe();
    drop(rx);

    assert!(matches!(
        send_frame(&tx, vec![0u8], read_fd),
        SendOutcome::Stop
    ));
}

#[test]
fn send_frame_returns_stop_when_the_receiver_is_dropped_while_the_channel_is_full() {
    // The mechanism `Drop` relies on: closing the channel releases a
    // sender that is waiting for room.
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let (read_fd, _write_fd) = shutdown_pipe();
    tx.try_send(vec![0u8]).unwrap();

    let (done_tx, done_rx) = mpsc::channel();
    let sender = std::thread::spawn(move || {
        let outcome = send_frame(&tx, vec![1u8], read_fd);
        done_tx.send(matches!(outcome, SendOutcome::Stop)).unwrap();
    });
    // The send is parked on a full channel; only the drop frees it.
    assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_err());
    drop(rx);

    let stopped = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("send_frame did not return after the receiver was dropped");
    sender.join().unwrap();
    assert!(stopped);
}

#[test]
fn send_frame_returns_stop_when_shutdown_is_requested_and_the_channel_is_full() {
    // The defect: `blocking_send` on a full channel nobody is draining
    // parks forever, so the reader thread never sees shutdown and the
    // `join()` in `Drop` never returns. See the ignored test below for
    // the same fixture against `blocking_send`.
    let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let (read_fd, write_fd) = shutdown_pipe();
    tx.try_send(vec![0u8]).unwrap();
    signal(write_fd);

    let (done_tx, done_rx) = mpsc::channel();
    let sender = std::thread::spawn(move || {
        let outcome = send_frame(&tx, vec![1u8], read_fd);
        done_tx.send(matches!(outcome, SendOutcome::Stop)).unwrap();
    });

    let stopped = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("send_frame parked past a shutdown request");
    sender.join().unwrap();
    assert!(stopped);
}

#[test]
#[ignore = "demonstrates the defect: blocking_send never returns, so this hangs"]
fn blocking_send_parks_past_a_shutdown_request_when_the_channel_is_full() {
    // Run with `--ignored` to watch the old send site hang. Kept as the
    // observed red-before for the test above, which cannot itself fail
    // against the old code because `send_frame` did not exist then.
    let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let (_read_fd, write_fd) = shutdown_pipe();
    tx.try_send(vec![0u8]).unwrap();
    signal(write_fd);

    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.blocking_send(vec![1u8]);
        done_tx.send(()).unwrap();
    });

    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("defect: blocking_send returned, so the send site was already cancellable");
}
