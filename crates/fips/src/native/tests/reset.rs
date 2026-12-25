//! What a flow's socket hands its reader when the other end closes with data
//! unread.
//!
//! Linux reports that close as one `ECONNRESET`, ahead of the datagrams the
//! closing end had already sent. The other kernels hand those over first.

use super::*;

/// How long a read may wait for what the other end has already sent.
const DEADLINE: Duration = Duration::from_secs(5);

/// Send one datagram on `fd`, an empty one included, which `write` would skip.
fn send(fd: &OwnedFd, data: &[u8]) {
    // SAFETY: the descriptor is open, and the pointer and length describe `data`.
    let sent = unsafe { libc::send(fd.as_raw_fd(), data.as_ptr().cast(), data.len(), 0) };
    assert_eq!(
        sent,
        data.len() as isize,
        "{}",
        std::io::Error::last_os_error()
    );
}

/// A measurement of the kernel, which `recv_queued` rests on: one repeat is
/// enough because the reset is reported once, and cannot wait because what
/// follows it is a datagram or a zero-byte read.
#[cfg(target_os = "linux")]
#[test]
fn linux_reports_a_close_with_data_unread_as_one_reset_then_the_queue_then_end_of_file() {
    let (ours, theirs) = pair().unwrap();
    send(&ours, b"unread");
    for data in [b"one".as_slice(), b"", b"three"] {
        send(&theirs, data);
    }
    drop(theirs);

    // A child another test forked can hold a copy of `theirs` for a moment
    // after the drop, and the close happens only when that goes too.
    let start = std::time::Instant::now();
    while !peer_hung_up(ours.as_raw_fd()) {
        assert!(start.elapsed() < DEADLINE, "the close never happened");
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut buf = [0u8; 64];
    let mut read = || {
        // SAFETY: the descriptor is open and the pointer and length describe
        // `buf`.
        let n = unsafe {
            libc::recv(
                ours.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        usize::try_from(n).map_err(|_| io::Error::last_os_error().raw_os_error().unwrap())
    };
    let seen: Vec<_> = (0..6).map(|_| read()).collect();
    assert_eq!(
        seen,
        [Err(libc::ECONNRESET), Ok(3), Ok(0), Ok(5), Ok(0), Ok(0)]
    );
}

#[tokio::test]
async fn what_the_other_end_sent_before_closing_with_data_unread_is_read_and_then_its_close() {
    let (ours, theirs) = pair().unwrap();
    send(&ours, b"unread");
    for data in [b"one".as_slice(), b"", b"three"] {
        send(&theirs, data);
    }
    drop(theirs);

    // The last read is of a socket whose close has been reported already. Only
    // Linux is known to go on reporting it.
    let expected = [
        Received::Datagram(3),
        Received::Datagram(0),
        Received::Datagram(5),
        Received::Eof,
        Received::Eof,
    ];
    let reads = if cfg!(target_os = "linux") { 5 } else { 4 };

    let sock = Seqpacket::new(ours).unwrap();
    let mut buf = [0u8; 64];
    let mut seen = Vec::new();
    for _ in 0..reads {
        let received = tokio::time::timeout(DEADLINE, sock.recv(&mut buf)).await;
        seen.push(received.expect("the read never ended").unwrap());
    }
    assert_eq!(seen, expected[..reads]);
}
