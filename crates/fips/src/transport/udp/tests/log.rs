//! The log lines of a send, a receive and a lookup. Operators search the log for
//! them, so their words, their level, their fields and their target are fixed here.
//! Where a line carries an error of the operating system, the test takes the text
//! from the system it runs on.

use super::tests::make_config;
use super::*;
use crate::testutil::{LogCapture, capture_logs, capture_logs_scoped, wait_until};
use crate::transport::{PacketRx, packet_channel};
use tokio::sync::Notify;

/// The target of what the transport itself logs.
const UDP: &str = "fips::transport::udp";
/// The target of what a lookup logs.
const DNS: &str = "fips::transport::udp::dns";
/// A name only the resolver of a test knows.
const NAME: &str = "peer.invalid:2121";

/// A started instance and the channel it hands datagrams to.
async fn started() -> (UdpTransport, PacketRx) {
    let (tx, rx) = packet_channel(8);
    let mut udp = UdpTransport::new(TransportId::new(4), None, make_config(0), tx);
    udp.start_async().await.unwrap();
    (udp, rx)
}

/// A started instance whose lookups answer `answer` once the gate is released.
async fn gated(
    answer: impl Fn() -> Result<SocketAddr, TransportError> + Send + Sync + 'static,
) -> (UdpTransport, PacketRx, Arc<Notify>) {
    let (udp, rx) = started().await;
    let (gate, answer) = (Arc::new(Notify::new()), Arc::new(answer));
    let opened = gate.clone();
    udp.hook_resolver(Arc::new(move |_| {
        let (gate, answer) = (opened.clone(), answer.clone());
        Box::pin(async move {
            gate.notified().await;
            answer()
        })
    }));
    (udp, rx, gate)
}

/// Wait for a line with this message, and check that it was logged once, as `line`
/// and from `target`.
async fn assert_line(logs: &LogCapture, target: &str, message: &str, line: String) {
    wait_until(|| logs.line(message).is_some(), Duration::from_secs(5)).await;
    assert_eq!(logs.lines_with(message), [line]);
    assert_eq!(logs.targets(message), [target]);
}

#[tokio::test]
async fn a_packet_sent_and_one_received_are_traced_with_their_peer_and_size() {
    let (logs, _guard) = capture_logs_scoped();
    let (mut udp, mut rx) = started().await;
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let remote = peer.local_addr().unwrap();

    udp.send_async(&TransportAddr::from_socket_addr(remote), b"out")
        .await
        .unwrap();
    let line = format!(
        "TRACE message=UDP packet sent transport_id=transport:4 remote_addr={remote} bytes=3"
    );
    assert_line(&logs, UDP, "UDP packet sent", line).await;

    peer.send_to(b"inward", udp.local_addr().unwrap()).unwrap();
    rx.recv().await.unwrap();
    let line = format!(
        "TRACE message=UDP packet received transport_id=transport:4 remote_addr={remote} bytes=6"
    );
    assert_line(&logs, UDP, "UDP packet received", line).await;
    udp.stop_async().await.unwrap();
}

#[tokio::test]
async fn a_punch_packet_dropped_is_traced() {
    let (logs, _guard) = capture_logs_scoped();
    let (mut udp, _rx) = started().await;
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.send_to(b"NPTC-probe", udp.local_addr().unwrap())
        .unwrap();
    let message = "Dropping stray punch probe/ack on UDP transport";
    let line = format!(
        "TRACE message={message} transport_id=transport:4 remote_addr={} bytes=10",
        peer.local_addr().unwrap()
    );
    assert_line(&logs, UDP, message, line).await;
    udp.stop_async().await.unwrap();
}

#[test]
fn a_datagram_cut_short_is_logged_and_counted_and_a_whole_one_is_not() {
    let stats = UdpStats::new();
    let from: SocketAddr = "192.0.2.1:2121".parse().unwrap();
    let cut = |cut| drop_truncated(cut, &stats, TransportId::new(4), &from, 1380);

    let (dropped, logs) = capture_logs(|| cut(false));
    assert!(!dropped);
    assert_eq!(logs.lines(), [""; 0]);
    assert_eq!(stats.snapshot().recv_truncated, 0);

    let (dropped, logs) = capture_logs(|| cut(true));
    assert!(dropped);
    let message = "Dropping a UDP datagram larger than the receive buffer";
    assert_eq!(
        logs.lines(),
        [format!(
            "DEBUG message={message} transport_id=transport:4 \
             remote_addr=192.0.2.1:2121 bytes=1380"
        )]
    );
    assert_eq!(logs.targets(message), [UDP]);
    assert_eq!(stats.snapshot().recv_truncated, 1);
}

/// Receiving a datagram from a TCP listener fails, and a pending connection makes
/// the loop try. What the system says about it is read from the same listener by
/// the call the loop makes.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_failed_receive_is_a_warning_with_the_error() {
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::OwnedFd;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let adopt = |listener: TcpListener| {
        UdpRawSocket::adopt(UdpSocket::from(OwnedFd::from(listener)), 65_536, 65_536).unwrap()
    };
    let same = adopt(listener.try_clone().unwrap());
    let mut buf = [0u8; 16];
    let why = same
        .recv_batch(&mut [&mut buf[..]], &mut [None], &mut [0], &mut [false])
        .expect_err("precondition: a listener gives no datagram");

    let (logs, _guard) = capture_logs_scoped();
    let (tx, _rx) = packet_channel(1);
    let task = tokio::spawn(udp_receive_loop(
        adopt(listener).into_async().unwrap(),
        TransportId::new(4),
        tx,
        1280,
        Arc::new(UdpStats::new()),
        None,
    ));
    let message = "UDP receive error";
    assert!(wait_until(|| logs.line(message).is_some(), Duration::from_secs(5)).await);
    task.abort();
    assert_eq!(
        logs.line(message).unwrap(),
        format!("WARN message={message} transport_id=transport:4 error=receive failed: {why}")
    );
    assert_eq!(logs.targets(message)[0], UDP);
}

#[tokio::test]
async fn a_send_held_for_a_lookup_is_logged_when_it_is_held_and_when_it_goes() {
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let remote = peer.local_addr().unwrap();
    let (logs, _guard) = capture_logs_scoped();
    let (mut udp, _rx, gate) = gated(move || Ok(remote)).await;

    udp.send_async(&TransportAddr::from_string(NAME), b"held")
        .await
        .unwrap();
    let message = "UDP send held until its DNS lookup completes";
    let line = format!("DEBUG message={message} transport_id=transport:4 addr={NAME}");
    assert_line(&logs, UDP, message, line).await;

    gate.notify_one();
    let message = "UDP packet sent after DNS lookup";
    let line = format!("TRACE message={message} addr={NAME} remote_addr={remote} bytes=4");
    assert_line(&logs, DNS, message, line).await;
    udp.stop_async().await.unwrap();
}

/// The lookup answers an address this socket's family does not reach.
#[tokio::test]
async fn a_held_send_that_fails_is_logged_with_the_systems_error() {
    let unreachable: SocketAddr = "[::1]:9".parse().unwrap();
    let why = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .send_to(b"held", unreachable)
        .expect_err("precondition: an IPv4 socket does not send to IPv6");
    let (logs, _guard) = capture_logs_scoped();
    let (mut udp, _rx, gate) = gated(move || Ok(unreachable)).await;

    udp.send_async(&TransportAddr::from_string(NAME), b"held")
        .await
        .unwrap();
    gate.notify_one();
    let message = "UDP send after DNS lookup failed";
    let line = format!(
        "DEBUG message={message} addr={NAME} remote_addr={unreachable} error=send failed: {why}"
    );
    assert_line(&logs, DNS, message, line).await;
    assert_eq!(udp.stats().snapshot().send_errors, 1);
    udp.stop_async().await.unwrap();
}

#[tokio::test]
async fn a_failed_lookup_is_one_warning_with_the_number_of_sends_it_lost() {
    let (logs, _guard) = capture_logs_scoped();
    let (mut udp, _rx, gate) =
        gated(|| Err(TransportError::InvalidAddress("no such name".into()))).await;
    for data in [b"one", b"two"] {
        udp.send_async(&TransportAddr::from_string(NAME), data)
            .await
            .unwrap();
    }
    gate.notify_one();
    let message = "DNS lookup failed; dropped the datagrams waiting on it";
    let line = format!(
        "WARN message={message} addr={NAME} dropped=2 \
         error=invalid transport address: no such name"
    );
    assert_line(&logs, DNS, message, line).await;
    udp.stop_async().await.unwrap();
}
