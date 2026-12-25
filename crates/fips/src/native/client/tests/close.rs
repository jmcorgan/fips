//! What a stream's `recv` hands the program when the daemon closes its half.

use super::tests::{recv_bounded, stream};
use std::io::Write;

#[test]
fn what_the_daemon_delivered_before_closing_with_data_unread_is_received_and_then_the_close() {
    let (flow, mut daemon) = stream(1362);
    flow.send(b"unread").unwrap();
    daemon.write_all(b"one").unwrap();
    daemon.write_all(b"three").unwrap();
    drop(daemon);

    // The last read is of a socket whose close has been reported already. Only
    // Linux is known to go on reporting it.
    let expected = [Ok(3), Ok(5), Err(libc::EPIPE), Err(libc::EPIPE)];
    let reads = if cfg!(target_os = "linux") { 4 } else { 3 };

    let mut buf = [0u8; 64];
    let mut seen = Vec::new();
    for _ in 0..reads {
        let received = recv_bounded(&flow, &mut buf);
        seen.push(received.map_err(|error| error.raw_os_error().unwrap()));
    }
    assert_eq!(seen, expected[..reads]);
}
