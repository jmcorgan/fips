//! The single-datagram receive reports a datagram cut short to fit its
//! buffer, so the receive loop on targets without batching can drop it.

use super::UdpRawSocket;

/// A bound receiver and a sender aimed at it, on IPv4 loopback.
fn pair() -> (UdpRawSocket, std::net::UdpSocket) {
    let receiver = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65536, 65536)
        .expect("bind the receiver");
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind the sender");
    sender
        .connect(receiver.local_addr())
        .expect("aim the sender");
    (receiver, sender)
}

/// Read one datagram, waiting for it to arrive on the non-blocking socket.
fn read_one(receiver: &UdpRawSocket, buf: &mut [u8]) -> (usize, bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match receiver.recv_from(buf) {
            Ok((len, _, _, truncated)) => return (len, truncated),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(std::time::Instant::now() < deadline, "nothing arrived");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => panic!("receive failed: {e}"),
        }
    }
}

#[test]
fn recv_from_reports_a_datagram_longer_than_its_buffer_as_truncated() {
    let (receiver, sender) = pair();
    sender.send(&[0x5A; 200]).unwrap();
    let mut buf = [0u8; 100];
    assert_eq!(read_one(&receiver, &mut buf), (100, true));
}

#[test]
fn recv_from_reports_a_datagram_that_fills_its_buffer_exactly_as_whole() {
    let (receiver, sender) = pair();
    sender.send(&[0x5A; 100]).unwrap();
    let mut buf = [0u8; 100];
    assert_eq!(read_one(&receiver, &mut buf), (100, false));
}
