//! Direct tests for the anti-poisoning FPR cap in handle_filter_announce.
//!
//! These tests construct a minimal Node with a single synthetic peer,
//! then call handle_filter_announce directly with crafted FilterAnnounce
//! payloads. Focused on the ingress check semantics; broader
//! filter-exchange behavior is covered by the multi-node tests in
//! bloom.rs. An announce of a size class or hash count other than v1's is
//! counted as `non_v1`, and a malformed one as `decode_error`.

use super::*;
use crate::peer::ActivePeer;
use crate::proto::bloom::FilterAnnounce;
use crate::proto::bloom::{BloomFilter, DEFAULT_FILTER_SIZE_BITS, DEFAULT_HASH_COUNT};

/// Inject a synthetic active peer into the node with a known NodeAddr.
/// Returns the peer's NodeAddr.
fn inject_peer(node: &mut Node) -> NodeAddr {
    let peer_identity = make_peer_identity();
    let peer_addr = *peer_identity.node_addr();
    let peer = ActivePeer::new(peer_identity, LinkId::new(1), 0);
    node.peers.raw().insert(peer_addr, peer);
    peer_addr
}

/// Encode a FilterAnnounce to the payload format handle_filter_announce
/// expects (msg_type byte stripped).
fn encode_payload(announce: &FilterAnnounce) -> Vec<u8> {
    let mut full = announce.encode().unwrap();
    full.remove(0); // strip msg_type byte
    full
}

#[tokio::test]
async fn test_m1_rejects_all_ones_filter_announce() {
    let mut node = make_node();
    let peer_addr = inject_peer(&mut node);

    // Craft an all-ones FilterAnnounce (the observed-in-the-wild attack).
    let all_ones = BloomFilter::from_bytes(
        vec![0xFFu8; DEFAULT_FILTER_SIZE_BITS / 8],
        DEFAULT_HASH_COUNT,
    )
    .unwrap();
    let announce = FilterAnnounce::new(all_ones, 1);
    let payload = encode_payload(&announce);

    let before_fill_exceeded = node.metrics().bloom.fill_exceeded.get();
    let before_accepted = node.metrics().bloom.accepted.get();

    node.handle_filter_announce(&peer_addr, &payload).await;

    // The rejection path bumps the counter once, through the typed
    // record_reject dispatch. The legacy direct bump has been removed,
    // so the rejection-path event yields a +1 delta.
    assert_eq!(
        node.metrics().bloom.fill_exceeded.get(),
        before_fill_exceeded + 1,
        "fill_exceeded counter must increment on all-ones rejection"
    );
    assert_eq!(
        node.metrics().bloom.accepted.get(),
        before_accepted,
        "accepted counter must NOT increment on rejection"
    );

    // Peer state unchanged: no filter stored, sequence not advanced.
    let peer = node.get_peer(&peer_addr).expect("peer still present");
    assert!(
        peer.inbound_filter().is_none(),
        "peer must NOT have a stored filter after rejection"
    );
    assert_eq!(
        peer.filter_sequence(),
        0,
        "peer filter_sequence must NOT advance on rejection"
    );
}

#[tokio::test]
async fn test_m1_accepts_sub_cap_filter() {
    let mut node = make_node();
    let peer_addr = inject_peer(&mut node);

    // A legitimate filter with 50 entries — fill ~0.03, FPR ~2e-8,
    // far below the 0.05 cap. Represents normal mesh traffic.
    let mut filter = BloomFilter::new();
    for i in 0..50u8 {
        let mut bytes = [0u8; 16];
        bytes[0] = i;
        filter.insert(&NodeAddr::from_bytes(bytes));
    }
    let announce = FilterAnnounce::new(filter, 1);
    let payload = encode_payload(&announce);

    let before_fill_exceeded = node.metrics().bloom.fill_exceeded.get();
    let before_accepted = node.metrics().bloom.accepted.get();

    node.handle_filter_announce(&peer_addr, &payload).await;

    assert_eq!(
        node.metrics().bloom.fill_exceeded.get(),
        before_fill_exceeded,
        "fill_exceeded must NOT increment on legitimate sub-cap filter"
    );
    assert_eq!(
        node.metrics().bloom.accepted.get(),
        before_accepted + 1,
        "accepted must increment on legitimate filter"
    );

    // Peer state updated: filter stored, sequence advanced.
    let peer = node.get_peer(&peer_addr).expect("peer still present");
    assert!(
        peer.inbound_filter().is_some(),
        "peer must have a stored filter after acceptance"
    );
    assert_eq!(
        peer.filter_sequence(),
        1,
        "peer filter_sequence must advance to announce's sequence"
    );
}

#[tokio::test]
async fn test_m1_sequence_not_advanced_allows_recovery() {
    // Confirms the "keep prior filter, don't advance seq" rejection
    // semantics: a compliant announce after a rejected one still
    // succeeds at seq=1, because the rejected announce (also seq=1)
    // did not advance the peer's recorded sequence.
    let mut node = make_node();
    let peer_addr = inject_peer(&mut node);

    // First announce: all-ones, rejected.
    let bad = BloomFilter::from_bytes(
        vec![0xFFu8; DEFAULT_FILTER_SIZE_BITS / 8],
        DEFAULT_HASH_COUNT,
    )
    .unwrap();
    let bad_announce = FilterAnnounce::new(bad, 1);
    node.handle_filter_announce(&peer_addr, &encode_payload(&bad_announce))
        .await;
    assert_eq!(
        node.get_peer(&peer_addr).unwrap().filter_sequence(),
        0,
        "rejected announce must not advance sequence"
    );

    // Second announce: legitimate, seq=1 (would be stale if rejection
    // had advanced the recorded sequence). Must be accepted.
    let mut good = BloomFilter::new();
    for i in 0..10u8 {
        let mut bytes = [0u8; 16];
        bytes[0] = i;
        good.insert(&NodeAddr::from_bytes(bytes));
    }
    let good_announce = FilterAnnounce::new(good, 1);
    node.handle_filter_announce(&peer_addr, &encode_payload(&good_announce))
        .await;

    let peer = node.get_peer(&peer_addr).unwrap();
    assert!(
        peer.inbound_filter().is_some(),
        "compliant announce at same seq must be accepted after rejection"
    );
    assert_eq!(peer.filter_sequence(), 1);
    // The typed record_reject dispatch increments the counter once; the
    // legacy direct bump has been removed.
    assert_eq!(node.metrics().bloom.fill_exceeded.get(), 1);
    assert_eq!(node.metrics().bloom.accepted.get(), 1);
}

/// Send `announce` to a fresh node's synthetic peer and assert it was
/// rejected as non-v1: nothing accepted, nothing stored, sequence not
/// advanced.
async fn assert_rejected_as_non_v1(announce: &FilterAnnounce) {
    let mut node = make_node();
    let peer_addr = inject_peer(&mut node);

    let before_accepted = node.metrics().bloom.accepted.get();
    let before_non_v1 = node.metrics().bloom.non_v1.get();

    node.handle_filter_announce(&peer_addr, &encode_payload(announce))
        .await;

    assert_eq!(
        node.metrics().bloom.accepted.get(),
        before_accepted,
        "accepted must not increment for a hash_count other than {DEFAULT_HASH_COUNT}"
    );
    assert_eq!(
        node.metrics().bloom.non_v1.get(),
        before_non_v1 + 1,
        "non_v1 must count the rejection"
    );
    let peer = node.get_peer(&peer_addr).expect("peer still present");
    assert!(
        peer.inbound_filter().is_none(),
        "no filter may be stored for a non-v1 hash_count"
    );
    assert_eq!(
        peer.filter_sequence(),
        0,
        "filter_sequence must not advance for a non-v1 hash_count"
    );
}

#[tokio::test]
async fn test_m1_rejects_a_nearly_full_filter_announced_with_hash_count_255() {
    // 8,136 of 8,192 bits set. At k=255 its FPR is about 0.174, under the
    // default 0.20 cap; at k=5 the same bits would be about 0.966.
    let mut bytes = vec![0xFFu8; 1017];
    bytes.extend_from_slice(&[0x00u8; 7]);
    let filter = BloomFilter::from_bytes(bytes, 255).unwrap();
    assert_eq!(filter.count_ones(), 8136);

    let cap = make_node().config().node.bloom.max_inbound_fpr;
    assert!(
        filter.fpr() < cap,
        "setup: the k=255 FPR ({}) must pass the cap ({cap}) so only the hash_count can reject it",
        filter.fpr()
    );

    let announce = FilterAnnounce::new(filter, 1);
    assert!(
        announce.is_valid(),
        "setup: the announce is self-consistent"
    );
    assert_rejected_as_non_v1(&announce).await;
}

#[tokio::test]
async fn test_m1_rejects_a_sparse_filter_announced_with_hash_count_other_than_five() {
    let mut filter = BloomFilter::with_params(DEFAULT_FILTER_SIZE_BITS, 7).unwrap();
    for i in 0..50u8 {
        let mut bytes = [0u8; 16];
        bytes[0] = i;
        filter.insert(&NodeAddr::from_bytes(bytes));
    }
    let announce = FilterAnnounce::new(filter, 1);
    assert!(
        announce.is_valid(),
        "setup: the announce is self-consistent"
    );
    assert_rejected_as_non_v1(&announce).await;
}

/// A FilterAnnounce payload (msg_type stripped) declaring `size_class`,
/// with an empty filter of exactly the length that class names. A class
/// past the largest defined one (3) names no length, so it gets the v1
/// class's 1 KiB: decode refuses the class before it reads the filter.
fn payload_of_size_class(size_class: u8) -> Vec<u8> {
    let mut payload = 1u64.to_le_bytes().to_vec();
    payload.push(DEFAULT_HASH_COUNT);
    payload.push(size_class);
    let filter_len = if size_class <= 3 {
        512usize << size_class
    } else {
        1024
    };
    payload.extend(std::iter::repeat_n(0u8, filter_len));
    payload
}

#[tokio::test]
async fn a_filter_announce_of_a_size_class_other_than_v1_counts_as_non_v1_not_decode_error() {
    for size_class in [0u8, 2, 3, 4, 255] {
        let mut node = make_node();
        let peer_addr = inject_peer(&mut node);
        let bloom = &node.metrics().bloom;
        let before = (bloom.non_v1.get(), bloom.decode_error.get());

        node.handle_filter_announce(&peer_addr, &payload_of_size_class(size_class))
            .await;

        let bloom = &node.metrics().bloom;
        assert_eq!(
            (bloom.non_v1.get(), bloom.decode_error.get()),
            (before.0 + 1, before.1),
            "size class {size_class}: non_v1 counts it and decode_error does not"
        );
        assert_eq!(
            bloom.accepted.get(),
            0,
            "size class {size_class}: not accepted"
        );
        let peer = node.get_peer(&peer_addr).expect("peer still present");
        assert!(
            peer.inbound_filter().is_none(),
            "size class {size_class}: nothing stored"
        );
    }
}

#[tokio::test]
async fn a_truncated_v1_filter_announce_still_counts_as_decode_error() {
    let mut node = make_node();
    let peer_addr = inject_peer(&mut node);
    let mut payload = payload_of_size_class(1);
    payload.pop();

    node.handle_filter_announce(&peer_addr, &payload).await;

    let bloom = &node.metrics().bloom;
    assert_eq!((bloom.decode_error.get(), bloom.non_v1.get()), (1, 0));
}
