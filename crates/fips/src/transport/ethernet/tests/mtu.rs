//! The transport-wide MTU of an Ethernet binding: the interface MTU less the
//! frame header, or a smaller configured one, and never below the least link
//! MTU (FRC-1301).

use super::*;

/// The MTU a 1500-byte interface leaves for a packet.
const ORDINARY: u16 = 1500 - HEADER_LEN;

/// The least interface MTU a binding is made on.
const LEAST: u16 = 256 + HEADER_LEN;

/// The MTU of a binding on an interface of MTU `if_mtu`, if it may be made.
fn bound(if_mtu: u16, configured: Option<u16>) -> Option<u16> {
    effective_mtu("fn0", if_mtu, configured).ok()
}

#[test]
fn a_binding_takes_the_interface_mtu_less_the_frame_header_or_a_smaller_configured_mtu() {
    assert_eq!(bound(1500, None), Some(ORDINARY));
    assert_eq!(bound(65535, None), Some(65535 - HEADER_LEN));
    assert_eq!(bound(1500, Some(1400)), Some(1400));
    assert_eq!(bound(1500, Some(9000)), Some(ORDINARY));
}

#[test]
fn an_interface_whose_mtu_leaves_256_bytes_binds_and_a_smaller_one_is_refused() {
    for configured in [None, Some(256), Some(1400)] {
        assert_eq!(bound(LEAST, configured), Some(256), "{configured:?}");
        for if_mtu in [LEAST - 1, 200, HEADER_LEN, 0] {
            assert_eq!(bound(if_mtu, configured), None, "{if_mtu}, {configured:?}");
        }
    }
}

/// Not `InterfaceUnavailable`: the interface is there, and only its MTU has
/// to change, so the error has to say so.
#[test]
fn the_refusal_names_the_interface_its_mtu_and_the_least_one_that_works() {
    let refused = effective_mtu("fn0", 200, None);
    let Err(TransportError::StartFailed(why)) = &refused else {
        panic!("want a start failure, got {refused:?}");
    };
    for part in ["fn0", "200", &LEAST.to_string()] {
        assert!(why.contains(part), "{part} is missing from {why:?}");
    }
}

#[test]
fn a_transport_that_has_never_bound_reports_what_a_1500_byte_interface_leaves() {
    let config = EthernetConfig {
        interface: "fips-absent-x0".to_string(),
        ..Default::default()
    };
    let (tx, _rx) = super::super::packet_channel(8);
    let eth = EthernetTransport::new(TransportId::new(1), None, config, tx);
    assert_eq!(eth.mtu(), ORDINARY);
}
