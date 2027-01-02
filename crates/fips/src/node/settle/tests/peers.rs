//! Tests of the peer table: the numbers it gives out, the indices it lends a
//! peer's machines and takes back, what goes with a handshake that ends, and what
//! a held peer's record is told.

use super::*;
use crate::config::MmpConfig;
use crate::identity::OsEntropy;
use crate::node::diag::{HsLine, REPEAT_SHOWN};
use crate::peer::{LinkOutput, peer_now, test_caps, test_link_params};
use fips_core::noise::{HandshakeState, NoiseSession};
use fips_core::proto::path::PathRef;
use fips_core::proto::rekey::{IndexLease, Input, NodeKeys, Record, Role, Slot};
use fips_core::time::deadline;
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
    let out = table.step_link(peer.node_addr(), peer_now(), Input::Poll, &local, false);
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

/// The peer table of a node that holds `count` peers, and their addresses.
fn holding(count: usize) -> (PeerTable, Vec<NodeAddr>) {
    let me = Identity::generate();
    let local = NodeKeys::new(me.keypair(), [2; 8]);
    let mut table = table(&me);
    let peers = (0..count).map(|_| {
        let peer = Identity::generate();
        let lease = table.lease().expect("an index is free");
        let keyed = session(&me, &peer);
        let held = built(&mut table, &peer, keyed, lease, lent(&me, &local));
        table.install(*peer.node_addr(), held.expect("the peer's session"));
        *peer.node_addr()
    });
    let peers = peers.collect();
    (table, peers)
}

/// A tree announce held back by the rate limit is owed, until one goes out.
/// Each peer's is its own, and every peer but one named can be owed one at once.
#[test]
fn a_tree_announce_held_back_is_owed_until_one_is_sent() {
    let (mut table, peers) = holding(3);
    let (first, rest) = (&peers[0], &peers[1..]);
    let owed = |table: &PeerTable| -> Vec<bool> {
        let held = peers.iter().map(|peer| table.get(peer).expect("held"));
        held.map(ActivePeer::has_pending_tree_announce).collect()
    };
    assert_eq!(table.may_announce_tree(first, 1000), Some(true));
    assert_eq!(
        owed(&table),
        [false; 3],
        "defect: an announce let go is owed"
    );
    table.announced_tree(first, 1000);

    assert_eq!(table.may_announce_tree(first, 1499), Some(false));
    assert_eq!(
        owed(&table),
        [true, false, false],
        "defect: who is owed the announce held back"
    );
    assert_eq!(table.may_announce_tree(first, 1500), Some(true));
    table.announced_tree(first, 1500);
    assert_eq!(owed(&table), [false; 3], "defect: a sent announce is owed");

    table.owe_tree_all(Some(first));
    assert_eq!(
        owed(&table),
        [false, true, true],
        "defect: all but the first"
    );
    for peer in rest {
        table.announced_tree(peer, 1500);
    }
    table.owe_tree(&rest[0]);
    assert_eq!(
        owed(&table),
        [false, true, false],
        "defect: one that failed"
    );
    table.owe_tree_all(None);
    assert_eq!(owed(&table), [true; 3], "defect: every peer");

    let gone = *Identity::generate().node_addr();
    assert_eq!(
        table.may_announce_tree(&gone, 1500),
        None,
        "defect: a peer that is not held may be told"
    );
}

/// A counter used for a frame that never left is taken out of the loss of the
/// session it is of, and of no later one.
#[test]
fn an_unsent_counter_is_counted_only_for_the_session_it_was_taken_from() {
    let (mut table, peers) = holding(2);
    let peer = &peers[0];
    let held = table.get_mut(peer).expect("held");
    let sealed = held.seal(peer_now()).expect("the session is open");
    let unsent = |table: &PeerTable| -> Vec<u64> {
        let held = peers.iter().map(|peer| table.get(peer).expect("held"));
        held.map(|peer| peer.mmp().expect("measured").metrics.unsent_total())
            .collect()
    };
    let hash = |session: &NoiseSession| session.handshake_hash().to_vec();
    let of = table.frame_unsent(peer, sealed.tag, sealed.counter);
    let of = of.map(hash).expect("defect: the peer's session is current");
    let held = table.get(peer).and_then(|peer| peer.noise_session());
    assert_eq!(held.map(hash), Some(of), "defect: another session named");
    assert_eq!(
        unsent(&table),
        [1, 0],
        "defect: whose loss it is taken out of"
    );

    let other = table.get(&peers[1]).expect("held");
    let other = other.epoch_tag(Slot::Current).expect("a session");
    assert!(
        table.frame_unsent(peer, other, sealed.counter).is_none(),
        "defect: a session that is not the current one is named"
    );
    assert_eq!(
        unsent(&table),
        [1, 0],
        "defect: a counter of another session"
    );
}

/// The replays and the handshake lines of a peer are counted by link session: a
/// cutover starts both again, and the next line is told what the session before
/// it withheld.
#[test]
fn a_cutover_starts_the_counts_of_a_peers_session_again() {
    let (mut table, peers) = holding(1);
    let peer = &peers[0];
    let index = SessionIndex::new(5);
    assert_eq!(table.frame_failed(peer, index, true), Some(1));
    assert_eq!(
        table.frame_failed(peer, index, false),
        Some(0),
        "defect: a frame that is no replay is counted as one"
    );
    assert_eq!(table.frame_failed(peer, index, true), Some(2));
    let kind = HsLine::Resend;
    for n in 1..=REPEAT_SHOWN + 2 {
        assert_eq!(table.count_line(peer, kind), Some((n, None)));
    }

    assert_eq!(
        table.cut_over(peer, Role::Responder),
        Some(false),
        "defect: a session the peer was not answered off the link for"
    );

    assert_eq!(
        table.frame_failed(peer, index, true),
        Some(1),
        "defect: the replays of the session before are counted"
    );
    let (count, carried) = table.count_line(peer, kind).expect("held");
    assert_eq!(count, 1, "defect: the lines of the session before");
    assert_eq!(
        carried.map(|withheld| withheld.of(kind)),
        Some(2),
        "defect: what the session before withheld"
    );
    assert_eq!(table.count_line(peer, kind), Some((2, None)));
}

/// The path tick has work while a machine waits for a connection or one is left
/// to close, and until the earliest wake any machine asked for is due. What is
/// taken is not there twice, and a removed peer's machine waits for nothing.
#[test]
fn the_path_tick_has_work_until_the_lists_are_taken_and_the_wake_is_past() {
    let (mut table, peers) = holding(2);
    let at = |n: u32| PathRef {
        transport: TransportId::new(1),
        addr: TransportAddr::from_string(&format!("loopback:{n}")),
    };
    assert!(!table.paths().armed(), "precondition: nothing to do");

    for (n, peer) in (1..).zip([peers[0], peers[1], peers[0]]) {
        table.wait_for(peer, at(n));
    }
    assert!(
        table.paths().armed(),
        "defect: a connection waited for is not seen to"
    );
    table.forget_waiting(&peers[1]);
    assert_eq!(
        table.take_waiting(),
        [(peers[0], at(1)), (peers[0], at(3))],
        "defect: the connections waited for, in the order asked"
    );
    assert!(table.take_waiting().is_empty(), "defect: taken twice");

    table.close_later(at(4), peers[1], LinkId::new(1), true);
    assert!(
        table.paths().armed(),
        "defect: a connection to close is not seen to"
    );
    let closing = table.take_closing();
    let closing: Vec<_> = closing.iter().map(|job| (&job.addr, job.removed)).collect();
    assert_eq!(
        closing,
        [(&at(4).addr, true)],
        "defect: the connections to close"
    );
    assert!(
        !table.paths().armed(),
        "defect: there is work once all is done"
    );

    let now = peer_now();
    let later = |ms| deadline(now, Duration::from_millis(ms));
    for ms in [Some(20), Some(10), Some(30), None] {
        table.wake_paths(ms.map(later));
    }
    assert!(table.paths().armed(), "defect: a wake is not waited for");
    assert!(
        table.paths_due(later(9)).is_none(),
        "defect: a wake is due early"
    );
    assert_eq!(
        table.paths_due(later(10)),
        Some(Vec::new()),
        "defect: the earliest wake is not due, or a machine with no work is stepped"
    );
    table.rewake_paths();
    assert!(
        !table.paths().armed(),
        "defect: a wake no machine asks for is kept"
    );
}

/// What the node's sources list for a peer goes once the peer is not held, with
/// no input for a machine that is gone too. A held peer's lists stay.
#[test]
fn the_pairs_listed_for_a_peer_go_once_it_is_not_held() {
    let (mut table, peers) = holding(2);
    let (on, at) = (
        TransportId::new(1),
        TransportAddr::from_string("10.0.0.1:1"),
    );
    for peer in &peers {
        let offered = table.list_pair(*peer, Feed::Beacon, on, at.clone(), 1000);
        assert_eq!(offered.len(), 1, "precondition: the pair is offered");
    }
    let listed = |table: &PeerTable| -> Vec<usize> {
        let lists = table.paths().listings();
        let of = |peer| lists.listed(peer, Feed::Beacon).len();
        peers.iter().map(of).collect()
    };
    assert!(table.expire_pairs(1000).is_empty(), "precondition");
    assert_eq!(listed(&table), [1, 1], "defect: a held peer's list went");

    table
        .take(&peers[1])
        .expect("precondition: the peer is held");
    assert!(
        table.expire_pairs(1000).is_empty(),
        "defect: an input for a peer that is not held"
    );
    assert_eq!(listed(&table), [1, 0], "defect: whose lists are left");
}
