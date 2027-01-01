//! Tests for `../adopted.rs`: a datagram of an unknown version counts against
//! the peer a transport was adopted for only from the traversed address and
//! before any link to that peer; a transport that nothing is on is given up
//! after the limit; and a removed record leaves nothing behind.

use super::*;
use fips_core::identity::PeerIdentity;

fn peer() -> PeerIdentity {
    PeerIdentity::from_pubkey(crate::Identity::generate().pubkey())
}

fn endpoint(text: &str) -> SocketAddr {
    text.parse().expect("precondition: a socket address")
}

/// The record of one adopted bootstrap transport (id 7) that reached `peer`
/// at 198.51.100.7:4000.
fn adopted_for(peer: &PeerIdentity) -> Adopted {
    let mut adopted = Adopted::default();
    adopted.insert(
        TransportId::new(7),
        peer.npub(),
        *peer.node_addr(),
        endpoint("198.51.100.7:4000"),
    );
    adopted
}

#[test]
fn mismatch_evidence_names_the_traversed_peer_only_for_its_own_address_before_a_link() {
    let peer = peer();
    let adopted = adopted_for(&peer);
    let t7 = TransportId::new(7);
    let unlinked = |_: &NodeAddr| false;
    let npub = peer.npub();

    assert_eq!(
        adopted.evidence(
            &TransportId::new(8),
            Some(endpoint("198.51.100.7:4000")),
            unlinked
        ),
        MismatchEvidence::NotBootstrap
    );
    assert_eq!(
        adopted.evidence(&t7, Some(endpoint("203.0.113.99:5000")), unlinked),
        MismatchEvidence::ForeignSource
    );
    assert_eq!(
        adopted.evidence(&t7, None, unlinked),
        MismatchEvidence::ForeignSource
    );
    assert_eq!(
        adopted.evidence(&t7, Some(endpoint("198.51.100.7:4001")), unlinked),
        MismatchEvidence::ForeignSource
    );
    assert_eq!(
        adopted.evidence(&t7, Some(endpoint("198.51.100.7:4000")), unlinked),
        MismatchEvidence::Traversed(&npub)
    );
    // A dual-stack socket reports an IPv4 source in its mapped form.
    assert_eq!(
        adopted.evidence(&t7, Some(endpoint("[::ffff:198.51.100.7]:4000")), unlinked),
        MismatchEvidence::Traversed(&npub)
    );
    let linked = |addr: &NodeAddr| addr == peer.node_addr();
    assert_eq!(
        adopted.evidence(&t7, Some(endpoint("198.51.100.7:4000")), linked),
        MismatchEvidence::AfterLink
    );
}

#[test]
fn a_noted_link_keeps_refusing_after_the_link_drops() {
    let (peer, other) = (peer(), peer());
    let mut adopted = adopted_for(&peer);
    let t7 = TransportId::new(7);

    // A link to some other node latches nothing.
    adopted.note_linked(|addr| addr == other.node_addr());
    assert!(matches!(
        adopted.evidence(&t7, Some(endpoint("198.51.100.7:4000")), |_| false),
        MismatchEvidence::Traversed(_)
    ));

    adopted.note_linked(|addr| addr == peer.node_addr());
    assert_eq!(
        adopted.evidence(&t7, Some(endpoint("198.51.100.7:4000")), |_| false),
        MismatchEvidence::AfterLink,
        "the link has gone, but it was seen"
    );
}

/// An adopted transport is given up once nothing has been on it for the
/// limit. One that is used again in that time starts over.
#[test]
fn an_adopted_transport_is_unused_only_after_the_limit_without_a_break() {
    let mut adopted = adopted_for(&peer());
    let id = TransportId::new(7);

    assert!(adopted.unused(1_000, 30_000, |_| true).is_empty());
    assert!(adopted.unused(2_000, 30_000, |_| false).is_empty());
    assert!(adopted.unused(31_999, 30_000, |_| false).is_empty());
    assert!(adopted.unused(32_000, 30_000, |_| true).is_empty());
    assert!(adopted.unused(33_000, 30_000, |_| false).is_empty());
    assert!(adopted.unused(62_999, 30_000, |_| false).is_empty());
    assert_eq!(adopted.unused(63_000, 30_000, |_| false), [id]);
}

#[test]
fn a_removed_transport_is_no_longer_adopted_and_names_no_peer() {
    let peer = peer();
    let mut adopted = adopted_for(&peer);
    let t7 = TransportId::new(7);
    assert!(
        adopted.contains(&t7) && !adopted.contains(&TransportId::new(8)),
        "defect: the transports recorded are not the one adopted"
    );

    adopted.remove(&t7);
    assert!(
        !adopted.contains(&t7),
        "defect: a removed transport still counts as adopted"
    );
    assert_eq!(
        adopted.evidence(&t7, Some(endpoint("198.51.100.7:4000")), |_| false),
        MismatchEvidence::NotBootstrap,
        "defect: a removed transport still names its peer"
    );
}
