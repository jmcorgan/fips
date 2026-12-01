//! Which configured peers use Nostr traversal: `PeerAddress::is_nat` and
//! `PeerConfig::uses_nostr`, the test the node builds its offer peer set by.

use super::*;

/// A peer with no addresses and `via_nostr` as given.
fn peer(via_nostr: bool) -> PeerConfig {
    PeerConfig {
        npub: "npub1example".to_string(),
        via_nostr,
        ..PeerConfig::default()
    }
}

#[test]
fn a_udp_address_of_nat_in_any_case_or_instance_is_nat() {
    assert!(PeerAddress::new("udp", "nat").is_nat());
    assert!(PeerAddress::new("udp", "NAT").is_nat());
    assert!(PeerAddress::new("udp/aware", "nat").is_nat());
}

#[test]
fn a_dialled_address_or_another_transport_is_not_nat() {
    assert!(!PeerAddress::new("udp", "192.0.2.1:2121").is_nat());
    assert!(!PeerAddress::new("tcp", "nat").is_nat());
}

#[test]
fn a_via_nostr_peer_uses_nostr_without_any_address() {
    assert!(peer(true).uses_nostr());
}

#[test]
fn a_peer_with_a_nat_address_uses_nostr_without_via_nostr() {
    let p = peer(false)
        .with_address(PeerAddress::new("udp", "192.0.2.1:2121"))
        .with_address(PeerAddress::new("udp", "nat"));
    assert!(p.uses_nostr());
}

#[test]
fn a_peer_with_only_dialled_addresses_and_no_via_nostr_does_not_use_nostr() {
    let p = PeerConfig::new("npub1example", "udp", "192.0.2.1:2121")
        .with_address(PeerAddress::new("tcp", "192.0.2.1:443"));
    assert!(!p.uses_nostr());
}
