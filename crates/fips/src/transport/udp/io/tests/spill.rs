//! A datagram's length within its buffer, and whether it was cut to fit,
//! decided from the byte count alone, as Darwin's `recvmsg_x` needs.

use super::{spill_iovecs, split_received};
use std::net::UdpSocket;
use std::os::unix::io::AsRawFd;
use std::time::Duration;

#[test]
fn a_count_past_the_buffer_is_cut_to_the_buffer_and_reported_as_truncated() {
    assert_eq!(split_received(101, 100), (100, true));
}

#[test]
fn a_count_equal_to_the_buffer_is_a_whole_datagram_that_fills_it() {
    assert_eq!(split_received(100, 100), (100, false));
}

#[test]
fn a_count_short_of_the_buffer_is_a_whole_datagram() {
    assert_eq!(split_received(40, 100), (40, false));
    assert_eq!(split_received(0, 100), (0, false));
}

/// A connected loopback pair: a blocking receiver with a timeout, and a
/// sender aimed at it.
fn pair() -> (UdpSocket, UdpSocket) {
    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind the receiver");
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind the sender");
    sender
        .connect(receiver.local_addr().unwrap())
        .expect("aim the sender");
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set the receive timeout");
    (receiver, sender)
}

/// Receive one datagram into `buf` and a spill byte with plain `recvmsg`,
/// ignoring `msg_flags` as the Darwin batch receive must, and split the
/// byte count.
fn receive_with_spill(receiver: &UdpSocket, buf: &mut [u8]) -> (usize, bool) {
    let mut spill = [0u8; 1];
    let buf_len = buf.len();
    let mut iovs = spill_iovecs(buf, &mut spill);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iovs.as_mut_ptr();
    msg.msg_iovlen = iovs.len() as _;
    let received = unsafe { libc::recvmsg(receiver.as_raw_fd(), &mut msg, 0) };
    assert!(
        received >= 0,
        "receive failed: {}",
        std::io::Error::last_os_error()
    );
    split_received(received as usize, buf_len)
}

#[test]
fn a_datagram_longer_than_its_buffer_reaches_the_spill_byte_and_is_reported_as_truncated() {
    let (receiver, sender) = pair();
    sender.send(&[0x5A; 200]).unwrap();
    let mut buf = [0u8; 100];
    assert_eq!(receive_with_spill(&receiver, &mut buf), (100, true));
    assert_eq!(buf, [0x5A; 100], "the part that fits is kept");
}

#[test]
fn a_datagram_one_byte_longer_than_its_buffer_is_reported_as_truncated() {
    let (receiver, sender) = pair();
    sender.send(&[0x5A; 101]).unwrap();
    let mut buf = [0u8; 100];
    assert_eq!(receive_with_spill(&receiver, &mut buf), (100, true));
}

#[test]
fn a_datagram_that_fills_its_buffer_exactly_leaves_the_spill_byte_and_is_whole() {
    let (receiver, sender) = pair();
    sender.send(&[0x5A; 100]).unwrap();
    let mut buf = [0u8; 100];
    assert_eq!(receive_with_spill(&receiver, &mut buf), (100, false));
}

/// Darwin's two batch receives, through the real `recvmsg_x`: a datagram
/// longer than its buffer is reported as truncated, and one that fills the
/// buffer exactly is not. This is where `msg_flags` lacks `MSG_TRUNC`.
#[cfg(target_os = "macos")]
mod darwin {
    use super::pair;
    use std::os::unix::io::AsRawFd;

    #[test]
    fn recvmsg_x_drain_reports_only_the_datagram_longer_than_its_buffer_as_truncated() {
        let (receiver, sender) = pair();
        sender.send(&[0x5A; 200]).unwrap();
        sender.send(&[0xA5; 100]).unwrap();
        let mut backing: Vec<Vec<u8>> = (0..2).map(|_| vec![0u8; 100]).collect();
        let mut lens = [0usize; 2];
        let mut truncated = [false; 2];
        let mut count = 0;
        while count < 2 {
            count += crate::transport::udp::io::recvmsg_x_drain(
                receiver.as_raw_fd(),
                &mut backing[count..],
                &mut lens[count..],
                &mut truncated[count..],
            )
            .expect("recvmsg_x");
        }
        assert_eq!(count, 2);
        assert_eq!((lens, truncated), ([100, 100], [true, false]));
    }

    #[test]
    fn recv_batch_reports_only_the_datagram_longer_than_its_buffer_as_truncated() {
        let (receiver, sender) = pair();
        sender.send(&[0x5A; 200]).unwrap();
        sender.send(&[0xA5; 100]).unwrap();
        let mut first = [0u8; 100];
        let mut second = [0u8; 100];
        let mut bufs: [&mut [u8]; 2] = [&mut first, &mut second];
        let mut addrs = [None; 2];
        let mut lens = [0usize; 2];
        let mut truncated = [false; 2];
        let mut count = 0;
        while count < 2 {
            let (received, _) = crate::transport::udp::io::macos::recv_batch(
                receiver.as_raw_fd(),
                &mut bufs[count..],
                &mut addrs[count..],
                &mut lens[count..],
                &mut truncated[count..],
            )
            .expect("recvmsg_x");
            count += received;
        }
        assert_eq!(count, 2);
        assert_eq!((lens, truncated), ([100, 100], [true, false]));
        assert_eq!(addrs[0], Some(sender.local_addr().unwrap()));
    }
}
