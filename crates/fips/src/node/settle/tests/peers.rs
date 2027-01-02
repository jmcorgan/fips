//! Tests of the peer table: the numbers it gives out, the indices it lends a
//! peer's machines and takes back, and what goes with a handshake that ends.

use super::*;
use crate::config::MmpConfig;
use crate::identity::OsEntropy;
use crate::peer::{LinkOutput, peer_now, test_caps, test_link_params};
use fips_core::noise::{HandshakeState, NoiseSession};
use fips_core::proto::rekey::{IndexLease, Input, NodeKeys, Record};
use fips_core::transport::LinkStats;
use fips_core::utils::index::SessionIndex;

/// The peer table of a node that is `me`, with no peers.
fn table(me: &Identity) -> PeerTable {
    let config = crate::Config::new();
    PeerTable::new(
        Core::new(*me.node_addr(), leg_params(&config.node)),
        crate::node::handlers::rekey::link_records(&config.node.limits),
        crate::node::build_msg1_rate_limiter(&config),
    )
}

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
    let mut table = table(&Identity::generate());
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
    let mut table = table(&me);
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

/// A peer held on one link is moved onto a dial's by the session that dial
/// opened with it, and is heard from then on, when the dial was this node's own.
/// A session of another key moves it nowhere, and its index comes back among the
/// outputs.
#[test]
fn a_held_peer_moves_to_the_dials_link_on_its_own_session_only() {
    let (me, peer, other) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let local = NodeKeys::new(me.keypair(), [2; 8]);
    for (by, built_on) in [(&other, false), (&peer, true)] {
        let mut table = table(&me);
        let lease = table.lease().expect("an index is free");
        let held = built(
            &mut table,
            &peer,
            session(&me, &peer),
            lease,
            lent(&me, &local),
        );
        table.install(*peer.node_addr(), held.expect("the peer's session"));
        let lease = table.lease().expect("an index is free");
        let moved = table.adopt_dial(
            peer.node_addr(),
            session(&me, by),
            lease,
            SessionIndex::new(8),
            (TransportId::new(1), TransportAddr::from_string("b")),
            LinkId::new(2),
            true,
            lent(&me, &local),
        );
        let Ok(moved) = moved else {
            panic!("defect: a held peer was not found");
        };
        let link = LinkId::new(if built_on { 2 } else { 1 });
        assert_eq!(
            (moved.built, moved.link),
            (built_on, link),
            "defect: where the peer is held after the move"
        );
        assert_eq!(
            table.values().map(ActivePeer::link_id).collect::<Vec<_>>(),
            [link]
        );
        assert_eq!(
            moved.first_heard, built_on,
            "defect: whether the move made the peering heard"
        );
        for output in moved.out {
            if let LinkOutput::Release(lease) = output {
                table.free_lease(lease);
            }
        }
        assert_eq!(table.indices().count(), 1, "defect: one index is out after");
        if !built_on {
            continue;
        }
        let again = table.adopt_dial(
            peer.node_addr(),
            session(&me, &peer),
            IndexLease::for_test(9),
            SessionIndex::new(9),
            (TransportId::new(1), TransportAddr::from_string("b")),
            LinkId::new(3),
            true,
            lent(&me, &local),
        );
        assert!(
            again.is_ok_and(|moved| moved.built && !moved.first_heard),
            "defect: a peering heard before the move is called heard by it"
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
    let mut table = table(&me);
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

/// The entry of a handshake holds one index lease: the one it held goes back
/// when another is put in, and one for a link with no entry goes straight back.
#[test]
fn an_index_lease_put_in_a_handshakes_entry_replaces_the_one_it_held() {
    let mut table = table(&Identity::generate());
    let link = table.next_link_id();
    table.add_handshake(link, Handshake::new_inbound(LegStamp::at(1000)));
    let mut ours = Vec::new();
    for _ in 0..2 {
        let lease = table.lease().unwrap();
        ours.push(SessionIndex::new(lease.index()));
        assert!(table.lease_handshake(&link, lease), "defect: no entry");
    }
    let held = |table: &PeerTable, index| table.indices().is_allocated(index);
    assert_eq!(
        (held(&table, ours[0]), held(&table, ours[1])),
        (false, true),
        "defect: whether the first and the second index are out"
    );
    let entry = table.handshakes().get(&link).unwrap();
    assert_eq!(
        entry.our_index(),
        Some(ours[1]),
        "defect: the entry's index"
    );

    let lease = table.lease().unwrap();
    let none = table.next_link_id();
    assert!(
        !table.lease_handshake(&none, lease),
        "defect: a link with no entry took a lease"
    );
    assert_eq!(
        table.indices().count(),
        1,
        "defect: the indices that are out"
    );
}

/// A handshake that ends takes its entry and its link with it, by either way of
/// dropping the link, and names the transport it was on.
#[test]
fn a_dropped_handshake_takes_its_entry_and_its_link() {
    for unsent in [false, true] {
        let mut table = table(&Identity::generate());
        let (link, on) = (table.next_link_id(), TransportId::new(7));
        let at = TransportAddr::from_string("10.0.0.1:1");
        let pair = (on, at.clone());
        let opened = Link::connectionless(link, on, at, LinkDirection::Outbound, Duration::ZERO);
        table.open_link(opened);
        let mut entry = Handshake::new_inbound(LegStamp::at(1000));
        entry.set_conn_transport_id(on);
        table.add_handshake(link, entry);

        let was = table.drop_handshake(link, unsent.then_some(&pair));

        assert_eq!(was, Some(on), "defect: the transport named");
        let left = (table.handshakes().len(), table.links().len());
        assert_eq!(left, (0, 0), "defect: the entries and the links left");
        assert!(
            table.links().index().is_empty(),
            "defect: the link is still found at its pair"
        );
        assert_eq!(
            table.drop_handshake(link, None),
            None,
            "defect: a handshake that is gone names a transport"
        );
    }
}

/// The dials still connecting are kept in the order they asked. One is taken
/// out by its place once its connect is over, and one that is given up by its
/// link.
#[test]
fn a_connecting_dial_is_taken_by_its_place_and_forgotten_by_its_link() {
    let mut table = table(&Identity::generate());
    let peer = PeerIdentity::from_pubkey_full(Identity::generate().pubkey_full());
    let links: Vec<LinkId> = (0..4).map(|_| table.next_link_id()).collect();
    for link in &links {
        table.connect_out(PendingConnect {
            link_id: *link,
            transport_id: TransportId::new(1),
            remote_addr: TransportAddr::from_string("10.0.0.1:1"),
            peer_identity: peer,
            origin: Default::default(),
        });
    }
    let left = |table: &PeerTable| -> Vec<LinkId> {
        table.connects().iter().map(|dial| dial.link_id).collect()
    };
    assert_eq!(left(&table), links, "defect: the dials that asked");

    assert_eq!(
        table.take_connect(1).link_id,
        links[1],
        "defect: the dial taken"
    );
    table.forget_connect(links[0]);
    table.forget_connect(links[1]);
    assert_eq!(left(&table), links[2..], "defect: the dials left");
}
