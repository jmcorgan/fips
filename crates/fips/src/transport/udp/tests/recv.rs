//! What the receive loop counts, what it hands on and when it ends. The loop that
//! reads one datagram at a time is compiled only where there is no batched read, and
//! has to keep the same rules, so each test here runs wherever what it asks for can
//! happen: one on every Unix, the others everywhere.

use super::tests::make_config;
use super::*;
use crate::testutil::{capture_logs_scoped, wait_until};
use crate::transport::{PacketRx, packet_channel};

/// A started instance and the channel it hands datagrams to.
async fn started() -> (UdpTransport, PacketRx) {
    let (tx, rx) = packet_channel(8);
    let mut udp = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);
    udp.start_async().await.unwrap();
    (udp, rx)
}

/// Send each datagram to the instance. Nothing is awaited, so on this test's one
/// thread the receive loop finds them all waiting.
fn send(udp: &UdpTransport, datagrams: &[&[u8]]) {
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for data in datagrams {
        sender.send_to(data, udp.local_addr().unwrap()).unwrap();
    }
}

/// The next datagram handed on.
async fn next(rx: &mut PacketRx) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("no datagram was handed on")
        .expect("the channel is open")
        .data
}

/// The instance's counts of datagrams and bytes received.
fn received(udp: &UdpTransport) -> (u64, u64) {
    let stats = udp.stats().snapshot();
    (stats.packets_recv, stats.bytes_recv)
}

#[tokio::test]
async fn a_punch_packet_is_counted_as_received_and_not_handed_on() {
    let (mut udp, mut rx) = started().await;
    send(&udp, &[b"NPTC-probe", b"NPTA-ack", b"frame"]);
    assert_eq!(next(&mut rx).await, b"frame");
    assert_eq!(received(&udp), (3, 10 + 8 + 5));
    udp.stop_async().await.unwrap();
}

#[tokio::test]
async fn an_empty_datagram_is_counted_and_handed_on() {
    let (mut udp, mut rx) = started().await;
    send(&udp, &[b"", b"frame"]);
    assert_eq!(next(&mut rx).await, b"");
    assert_eq!(next(&mut rx).await, b"frame");
    assert_eq!(received(&udp), (2, 5));
    udp.stop_async().await.unwrap();
}

/// Not on Windows, where the read of such a datagram is an error.
#[cfg(unix)]
#[tokio::test]
async fn a_datagram_one_byte_over_the_buffer_counts_as_cut_short_alone_and_the_next_arrives() {
    let (mut udp, mut rx) = started().await;
    let full = recv_buffer_len(udp.mtu());
    send(&udp, &[&vec![0x5A; full + 1], &vec![0xA5; full]]);
    assert!(next(&mut rx).await == vec![0xA5; full], "not the whole one");
    assert_eq!(received(&udp), (1, full as u64));
    assert_eq!(udp.stats().snapshot().recv_truncated, 1);
    udp.stop_async().await.unwrap();
}

#[tokio::test]
async fn the_loop_ends_at_the_first_datagram_nobody_takes() {
    let (logs, _guard) = capture_logs_scoped();
    let (mut udp, rx) = started().await;
    drop(rx);
    send(&udp, &[b"first", b"second"]);
    assert!(
        wait_until(
            || udp.recv_task_finished() == Some(true),
            Duration::from_secs(5)
        )
        .await,
        "the receive loop goes on with nobody to take what it reads"
    );
    assert_eq!(received(&udp), (1, 5), "it took another datagram first");
    let message = "Packet channel closed, stopping receive loop";
    assert_eq!(
        logs.lines_with(message),
        [format!("DEBUG message={message} transport_id=transport:1")]
    );
    assert_eq!(logs.targets(message), ["fips::transport::udp"]);
    udp.stop_async().await.unwrap();
}
