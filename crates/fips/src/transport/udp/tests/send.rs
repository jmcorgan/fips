//! What a send is refused for, in which order, and what each refusal counts.

use super::tests::make_config;
use super::*;
use crate::transport::{PacketRx, packet_channel};
use std::sync::atomic::AtomicUsize;

/// A started instance that takes packets of up to 100 bytes, and what keeps its
/// channel open.
async fn started() -> (UdpTransport, PacketRx) {
    let (tx, rx) = packet_channel(8);
    let config = UdpConfig {
        mtu: Some(100),
        ..make_config(0)
    };
    let mut udp = UdpTransport::new(TransportId::new(1), None, config, tx);
    udp.start_async().await.unwrap();
    (udp, rx)
}

/// The instance's counts of packets sent, sends failed and packets refused for
/// their size.
fn counts(udp: &UdpTransport) -> (u64, u64, u64) {
    let stats = udp.stats().snapshot();
    (stats.packets_sent, stats.send_errors, stats.mtu_exceeded)
}

#[tokio::test]
async fn a_packet_one_byte_over_the_mtu_is_refused_with_both_sizes_and_counted_as_that() {
    let (mut udp, _rx) = started().await;
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let to = TransportAddr::from_socket_addr(receiver.local_addr().unwrap());

    let over = udp.send_async(&to, &[7; 101]).await;
    assert!(
        matches!(
            over,
            Err(TransportError::MtuExceeded {
                packet_size: 101,
                mtu: 100
            })
        ),
        "{over:?}"
    );
    assert_eq!(counts(&udp), (0, 0, 1));

    assert_eq!(udp.send_async(&to, &[7; 100]).await.unwrap(), 100);
    let mut buf = [0; 200];
    assert_eq!(receiver.recv(&mut buf).unwrap(), 100);
    assert_eq!(counts(&udp), (1, 0, 1));
    udp.stop_async().await.unwrap();
}

/// A packet that fits nowhere starts no lookup, and is refused for its size even
/// while there is no socket to send it by.
#[tokio::test]
async fn the_size_is_asked_before_the_name_and_before_the_socket() {
    let (mut udp, _rx) = started().await;
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    udp.hook_resolver(Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }));
    let name = TransportAddr::from_string("peer.invalid:2121");
    let numeric = TransportAddr::from_string("127.0.0.1:9");

    let got = udp.send_async(&name, &[7; 101]).await;
    assert!(
        matches!(got, Err(TransportError::MtuExceeded { .. })),
        "{got:?}"
    );
    // The slot is emptied as the binder does while the interface is away.
    drop(udp.binding.clear());
    for to in [&name, &numeric] {
        let got = udp.send_async(to, &[7; 101]).await;
        assert!(
            matches!(got, Err(TransportError::MtuExceeded { .. })),
            "{to}: {got:?}"
        );
    }
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0, "a lookup was started");
    assert_eq!(counts(&udp), (0, 0, 3));
    udp.stop_async().await.unwrap();
}

#[tokio::test]
async fn a_send_to_the_other_family_names_both_ends_and_counts_as_a_failed_send() {
    let (mut udp, _rx) = started().await;
    let local = udp.local_addr().unwrap();
    let got = udp
        .send_async(&TransportAddr::from_string("[::1]:9"), b"x")
        .await;
    match got {
        Err(TransportError::InvalidAddress(why)) => assert_eq!(
            why,
            format!("[::1]:9 is IPv6 but this transport is bound to {local} (IPv4)")
        ),
        other => panic!("expected the refusal of the address, got {other:?}"),
    }
    assert_eq!(counts(&udp), (0, 1, 0));
    udp.stop_async().await.unwrap();
}
