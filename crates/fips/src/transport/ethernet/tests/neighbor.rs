//! The beacon's bytes, and the buffer of neighbours heard: one entry for each
//! MAC, oldest sighting first, and never more than its cap.

use super::*;
use secp256k1::{Secp256k1, SecretKey};

fn test_pubkey() -> XOnlyPublicKey {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[0x42; 32]).unwrap();
    let (xonly, _) = sk.public_key(&secp).x_only_public_key();
    xonly
}

#[test]
fn test_build_parse_beacon() {
    let pubkey = test_pubkey();
    let beacon = build_beacon(&pubkey);

    assert_eq!(beacon.len(), BEACON_SIZE);
    assert_eq!(beacon[0], FRAME_TYPE_BEACON);
    assert_eq!(beacon[1], BEACON_VERSION);

    let parsed = parse_beacon(&beacon).unwrap();
    assert_eq!(parsed, pubkey);
}

#[test]
fn test_parse_beacon_too_short() {
    assert!(parse_beacon(&[0x01, 0x01]).is_none());
    assert!(parse_beacon(&[]).is_none());
}

#[test]
fn test_parse_beacon_wrong_type() {
    let mut beacon = build_beacon(&test_pubkey());
    beacon[0] = 0x00; // data frame, not beacon
    assert!(parse_beacon(&beacon).is_none());
}

#[test]
fn test_parse_beacon_wrong_version() {
    let mut beacon = build_beacon(&test_pubkey());
    beacon[1] = 0xFF;
    assert!(parse_beacon(&beacon).is_none());
}

#[test]
fn test_frame_type_prefix() {
    assert_eq!(FRAME_TYPE_DATA, 0x00);
    assert_eq!(FRAME_TYPE_BEACON, 0x01);
}

#[test]
fn test_neighbor_buffer() {
    let buffer = NeighborBuffer::new(TransportId::new(1));
    let pubkey = test_pubkey();
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

    buffer.add_peer(mac, pubkey);

    let peers = buffer.take();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].addr.as_bytes(), &mac);
    assert_eq!(peers[0].pubkey_hint, Some(pubkey));

    // Second take should be empty
    let peers = buffer.take();
    assert!(peers.is_empty());
}

#[test]
fn a_discovered_peer_whose_mac_bytes_are_valid_utf8_still_displays_as_a_mac() {
    // "2|\u{46c}Zd": six bytes that decode as UTF-8, seen on a veth MAC.
    let mac = [0x32, 0x7c, 0xd1, 0xac, 0x5a, 0x64];
    assert!(core::str::from_utf8(&mac).is_ok());
    let buffer = NeighborBuffer::new(TransportId::new(1));
    assert!(buffer.add_peer(mac, test_pubkey()));
    let peers = buffer.take();
    assert_eq!(peers[0].addr.to_string(), "32:7c:d1:ac:5a:64");
}

#[test]
fn test_neighbor_buffer_dedup() {
    let buffer = NeighborBuffer::new(TransportId::new(1));
    let pubkey = test_pubkey();
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

    buffer.add_peer(mac, pubkey);
    buffer.add_peer(mac, pubkey); // same MAC again

    let peers = buffer.take();
    assert_eq!(peers.len(), 1);
}

/// Distinct MAC number `n`, for filling the buffer.
fn nth_mac(n: usize) -> [u8; 6] {
    let bytes = (n as u64).to_be_bytes();
    [0x02, bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]
}

#[test]
fn discovery_buffer_stops_buffering_past_the_cap() {
    // The defect: an unauthenticated flood of source MACs grew the buffer
    // without bound. Fails against the uncapped Vec, which returns all of
    // them.
    let buffer = NeighborBuffer::new(TransportId::new(1));
    let pubkey = test_pubkey();
    for n in 0..MAX_BUFFERED_PEERS + 50 {
        buffer.add_peer(nth_mac(n), pubkey);
    }

    let peers = buffer.take();
    assert_eq!(peers.len(), MAX_BUFFERED_PEERS);
    // Drop-new keeps the earliest sightings.
    assert_eq!(peers[0].addr.as_bytes(), &nth_mac(0));
}

#[test]
fn discovery_buffer_counts_dropped_beacons() {
    let buffer = NeighborBuffer::new(TransportId::new(1));
    let pubkey = test_pubkey();
    for n in 0..MAX_BUFFERED_PEERS {
        assert!(buffer.add_peer(nth_mac(n), pubkey));
    }
    for n in MAX_BUFFERED_PEERS..MAX_BUFFERED_PEERS + 7 {
        assert!(!buffer.add_peer(nth_mac(n), pubkey));
    }

    assert_eq!(buffer.dropped(), 7);
}

#[test]
fn discovery_buffer_repeat_beacon_from_a_full_buffer_still_refreshes() {
    let buffer = NeighborBuffer::new(TransportId::new(1));
    let pubkey = test_pubkey();
    for n in 0..MAX_BUFFERED_PEERS + 50 {
        buffer.add_peer(nth_mac(n), pubkey);
    }
    // A neighbor already buffered must not be refused by a full buffer.
    assert!(buffer.add_peer(nth_mac(0), pubkey));

    let peers = buffer.take();
    assert_eq!(peers.len(), MAX_BUFFERED_PEERS);
    assert_eq!(peers[peers.len() - 1].addr.as_bytes(), &nth_mac(0));
}

#[test]
fn discovery_buffer_drain_preserves_last_seen_order() {
    // A regression pin on the map rewrite rather than a test of the
    // defect: retain-then-push already produced this order.
    let buffer = NeighborBuffer::new(TransportId::new(1));
    let pubkey = test_pubkey();
    let a = [0xaa; 6];
    let b = [0xbb; 6];
    let c = [0xcc; 6];

    buffer.add_peer(a, pubkey);
    buffer.add_peer(b, pubkey);
    buffer.add_peer(c, pubkey);
    buffer.add_peer(a, pubkey);

    let macs: Vec<_> = buffer
        .take()
        .iter()
        .map(|p| p.addr.as_bytes().to_vec())
        .collect();
    assert_eq!(macs, vec![b.to_vec(), c.to_vec(), a.to_vec()]);
}

#[test]
fn next_decade_steps_by_powers_of_ten() {
    assert_eq!(next_decade(0), 1);
    assert_eq!(next_decade(1), 10);
    assert_eq!(next_decade(9), 10);
    assert_eq!(next_decade(10), 100);
    assert_eq!(next_decade(u64::MAX), u64::MAX);
}
