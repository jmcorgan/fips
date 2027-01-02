//! Tests of the peer table: the numbers it gives out, and the indices it lends
//! a peer's machines and takes back.

use super::*;
use crate::config::MmpConfig;
use crate::identity::OsEntropy;
use crate::peer::{peer_now, test_caps, test_link_params};
use fips_core::noise::{HandshakeState, NoiseSession};
use fips_core::proto::rekey::{IndexLease, Input, NodeKeys, Record};
use fips_core::transport::LinkStats;
use fips_core::utils::index::SessionIndex;

/// What a test lends the machines of a peer of `me`, whose keys are `local`.
fn lent<'a>(me: &Identity, local: &'a NodeKeys) -> Lent<'a> {
    Lent {
        local,
        me: *me.node_addr(),
        params: test_link_params(),
        record: Record::new(),
        workers: false,
        path: test_caps(),
    }
}

/// `me`'s session of an answered link handshake with `peer`.
fn session(me: &Identity, peer: &Identity) -> NoiseSession {
    let mut dialer = HandshakeState::<OsEntropy>::new_initiator(peer.keypair(), me.pubkey_full());
    dialer.set_local_epoch([1; 8]);
    let mut answerer = HandshakeState::<OsEntropy>::new_responder(me.keypair());
    answerer.set_local_epoch([2; 8]);
    let msg1 = dialer.write_message_1().expect("a msg1");
    answerer.read_message_1(&msg1).expect("the msg1 reads");
    answerer.write_message_2().expect("a msg2");
    answerer.into_session().expect("the handshake is complete")
}

/// `table`'s peer of the link session `keyed` gives, for the peer `named`.
fn built(
    table: &mut PeerTable,
    named: &Identity,
    keyed: NoiseSession,
    lease: IndexLease,
    lent: Lent<'_>,
) -> Option<ActivePeer> {
    let peer = table.with_session(
        PeerIdentity::from_pubkey_full(named.pubkey_full()),
        LinkId::new(1),
        1000,
        keyed,
        lease,
        SessionIndex::new(7),
        (TransportId::new(1), TransportAddr::from_string("b")),
        LinkStats::new(),
        false,
        &MmpConfig::default(),
        Some([1; 8]),
        None,
        lent,
    );
    peer.map(|(peer, _)| peer)
}

#[test]
fn links_are_numbered_from_one_and_no_number_is_given_twice() {
    let mut table = PeerTable::new();
    let drawn: Vec<u64> = (0..3).map(|_| table.next_link_id().as_u64()).collect();
    assert_eq!(drawn, [1, 2, 3]);
}

/// A handshake that authenticated another key than the peer's builds no peer,
/// and the index it was to have is free again. One that authenticated the
/// peer's keeps it.
#[test]
fn a_session_of_another_key_builds_no_peer_and_gives_its_index_back() {
    let (me, peer, other) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let local = NodeKeys::new(me.keypair(), [2; 8]);
    let mut table = PeerTable::new();
    for (by, out) in [(&other, 0), (&peer, 1)] {
        let lease = table.lease().expect("an index is free");
        assert_eq!(table.indices().count(), 1, "precondition: one index is out");
        let made = built(
            &mut table,
            &peer,
            session(&me, by),
            lease,
            lent(&me, &local),
        );
        assert_eq!(made.is_some(), out == 1, "defect: whose session is bonded");
        assert_eq!(
            table.indices().count(),
            out,
            "defect: the indices out after"
        );
    }
}

/// A move or a step of a peer the table does not hold changes nothing: the move
/// hands the lease back to the caller, whose it still is, and the step draws no
/// index.
#[test]
fn a_move_or_a_step_of_a_peer_not_held_takes_and_draws_no_index() {
    let (me, peer) = (Identity::generate(), Identity::generate());
    let local = NodeKeys::new(me.keypair(), [2; 8]);
    let mut table = PeerTable::new();
    let lease = table.lease().expect("an index is free");
    let index = lease.index();
    let moved = table.adopt_dial(
        peer.node_addr(),
        session(&me, &peer),
        lease,
        SessionIndex::new(7),
        (TransportId::new(1), TransportAddr::from_string("b")),
        LinkId::new(1),
        true,
        lent(&me, &local),
    );
    let Err(back) = moved else {
        panic!("defect: a peer that is not held was moved");
    };
    assert_eq!(back.index(), index, "defect: another lease came back");
    table.free_lease(back);
    let out = table.step_link(
        peer.node_addr(),
        peer_now(),
        Input::Poll,
        &local,
        false,
        &mut Vec::new(),
    );
    assert!(out.is_none(), "defect: a peer that is not held was stepped");
    assert_eq!(table.indices().count(), 0, "defect: an index is out");
}
