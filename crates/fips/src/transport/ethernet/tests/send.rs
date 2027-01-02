//! What a send answers before it reaches the wire, and in which order it asks.
//!
//! Linux only: the bound transport holds a packet socket over a pipe, which
//! needs no privilege, and no case here gets as far as writing to it.

use super::*;
use crate::transport::packet_channel;

/// A started transport, holding a socket if it is `bound`.
fn up(bound: bool) -> EthernetTransport {
    let (tx, _rx) = packet_channel(8);
    let config = EthernetConfig {
        interface: "fips-send-x0".to_string(),
        ..Default::default()
    };
    let mut eth = EthernetTransport::new(TransportId::new(1), None, config, tx);
    eth.state = TransportState::Up;
    if bound {
        let (_read, write) = std::io::pipe().unwrap();
        let socket = PacketSocket::over(write.into()).into_async().unwrap();
        *eth.binding.socket.write().unwrap() = Some(Arc::new(socket));
    }
    eth
}

/// Every counter as `show_transports` prints it.
fn counters(eth: &EthernetTransport) -> serde_json::Value {
    serde_json::to_value(eth.stats().snapshot()).unwrap()
}

/// An address that is no MAC, which a send refuses too, later.
fn no_mac() -> TransportAddr {
    TransportAddr::from_bytes(&[1, 2, 3])
}

#[tokio::test]
async fn a_frame_over_the_mtu_is_refused_for_its_size_before_its_address_and_counted_nowhere() {
    let eth = up(true);
    let before = counters(&eth);
    let mtu = eth.mtu();
    let size = usize::from(mtu) + 1;
    let refused = eth.send_async(&no_mac(), &vec![0; size]).await;
    assert!(
        matches!(refused, Err(TransportError::MtuExceeded { packet_size, mtu: most })
            if packet_size == size && most == mtu),
        "{refused:?}"
    );

    let fits = eth.send_async(&no_mac(), &vec![0; size - 1]).await;
    assert!(
        matches!(fits, Err(TransportError::InvalidAddress(_))),
        "a frame of exactly the MTU is not too large: {fits:?}"
    );
    assert_eq!(counters(&eth), before, "a refused send moves no counter");
}

#[tokio::test]
async fn a_frame_over_the_mtu_on_an_unbound_transport_is_refused_for_the_interface() {
    let eth = up(false);
    let before = counters(&eth);
    let size = usize::from(eth.mtu()) + 1;
    let refused = eth.send_async(&no_mac(), &vec![0; size]).await;
    assert!(
        matches!(&refused, Err(TransportError::InterfaceUnavailable { interface })
            if interface == "fips-send-x0"),
        "{refused:?}"
    );
    assert_eq!(counters(&eth), before);
}

#[tokio::test]
async fn a_send_to_an_address_that_is_no_hosts_mac_is_refused_and_told_why() {
    let eth = up(true);
    let before = counters(&eth);
    let cases: [(&[u8], &str); 5] = [
        (&[1, 2, 3], "expected 6-byte MAC, got 3 bytes"),
        (b"192.168.1.1:2121", "expected 6-byte MAC, got 16 bytes"),
        (&[0; 6], "destination MAC is all zeros"),
        (
            &[0xff; 6],
            "destination MAC ff:ff:ff:ff:ff:ff is a group address",
        ),
        (
            &[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
            "destination MAC 01:00:5e:00:00:01 is a group address",
        ),
    ];
    for (addr, want) in cases {
        let refused = eth.send_async(&TransportAddr::from_bytes(addr), b"x").await;
        let Err(TransportError::InvalidAddress(why)) = refused else {
            panic!("{addr:?}: {refused:?}");
        };
        assert_eq!(why, want);
    }
    assert_eq!(counters(&eth), before);
}
