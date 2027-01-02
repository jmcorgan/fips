//! The MTU an Ethernet transport reports before it is bound, and what it says of
//! an interface whose own MTU is too small. The rule itself is tested in
//! `fips-core`.

use super::*;

/// Not `InterfaceUnavailable`: the interface is there, and only its MTU has
/// to change, so the error has to say so.
#[test]
fn the_refusal_names_the_interface_its_mtu_and_the_least_one_that_works() {
    let least = 256 + HEADER_LEN;
    let refused = effective_mtu("fn0", 200, None);
    let Err(TransportError::StartFailed(why)) = &refused else {
        panic!("want a start failure, got {refused:?}");
    };
    assert_eq!(
        *why,
        format!(
            "interface fn0 has an MTU of 200, below the {least} bytes a FIPS link over it needs"
        )
    );
}

#[test]
fn a_transport_that_has_never_bound_reports_what_a_1500_byte_interface_leaves() {
    let config = EthernetConfig {
        interface: "fips-absent-x0".to_string(),
        ..Default::default()
    };
    let (tx, _rx) = super::super::packet_channel(8);
    let eth = EthernetTransport::new(TransportId::new(1), None, config, tx);
    assert_eq!(usize::from(eth.mtu()), 1500 - HEADER_LEN);
}
