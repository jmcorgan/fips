//! Per-peer state across a change of the peer's link or session: what a new
//! or replaced peer is sent at once, and what a cleared session releases.
//!
//! - A peer promoted for an identity announced to just now, by a fresh dial
//!   or by a restart's msg1, is sent a TreeAnnounce at once: no stamp of the
//!   peer it replaces is carried over to rate-limit it.
//! - Every completed rekey, whichever end began it, sends the peer this
//!   node's TreeAnnounce and filter again, within the send limits: the peer
//!   may have dropped the link and forgotten both without this node
//!   noticing. Each goes once, and once more when the new session's receiver
//!   reports cannot confirm it. A peer that forgot nothing ignores the
//!   announce and keeps the filter it had, and no other peer is sent
//!   anything.
//! - A restart's msg1 releases the path MTU clamp entry of the session it
//!   clears, so the new peer is seeded from its link.
//! - Over BLE, the initiator's link is marked verified when it promotes the
//!   peer on its msg2, before any frame of the responder's arrives.

use super::super::rekey_parity::{
    age_link, cutover, deliver, linked_pair, pump, rekey_config, rekey_to_pending, reveal_restart,
    stale_session, trigger_age,
};
use super::super::roam_redial::{Multipath, Pair, tick};
use super::super::spanning_tree::{
    TestNode, cleanup_nodes, converge_nodes, drain_all_packets, initiate_handshake,
    make_test_node_with_config, restarted_node,
};
use super::super::*;
use super::{loopback_node, with_path};
use fips_core::proto::rekey::Role;

/// Milliseconds on the clock the TreeAnnounce rate-limit stamp is kept in.
fn stamp_ms() -> u64 {
    crate::time::mono_ms()
}

/// Two loopback nodes, node 0 having dialed node 1, delivered until idle.
async fn peered() -> Vec<TestNode> {
    let mut nodes = vec![loopback_node(false).await, loopback_node(false).await];
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    let a1 = *nodes[1].node.node_addr();
    let a0 = *nodes[0].node.node_addr();
    assert!(
        nodes[0].node.get_peer(&a1).is_some() && nodes[1].node.get_peer(&a0).is_some(),
        "precondition: the two nodes are peered"
    );
    nodes
}

/// Record at `nodes[at]` a TreeAnnounce sent to `peer` just now, and return
/// a reading of the stamp's clock strictly later than the stamp.
async fn announced_just_now(nodes: &mut [TestNode], at: usize, peer: &NodeAddr) -> u64 {
    let stamp = stamp_ms();
    let p = nodes[at]
        .node
        .get_peer_mut(peer)
        .expect("precondition: the node holds the peer");
    p.record_tree_announce_sent(stamp);
    assert!(
        !p.can_send_tree_announce(stamp),
        "precondition: the peer is inside its TreeAnnounce interval"
    );
    while stamp_ms() <= stamp {
        tokio::task::yield_now().await;
    }
    stamp_ms()
}

/// Whether `nodes[at]`'s peer `peer` was sent a TreeAnnounce at or after
/// `since` and holds none pending, with the values seen.
fn sent_at_once(nodes: &[TestNode], at: usize, peer: &NodeAddr, since: u64) -> Result<(), String> {
    let p = nodes[at]
        .node
        .get_peer(peer)
        .expect("precondition: the node holds the new peer");
    let (stamp, pending) = (
        p.last_tree_announce_sent_ms(),
        p.has_pending_tree_announce(),
    );
    if stamp.is_some_and(|s| s >= since) && !pending {
        Ok(())
    } else {
        Err(format!(
            "last TreeAnnounce stamp {stamp:?} against {since} after the old peer's, pending {pending}"
        ))
    }
}

/// A fresh dial, after the previous peer of that identity was removed at
/// both ends, promotes on its msg2 and sends the new peer a TreeAnnounce at
/// once, although the previous peer was sent one just now.
#[tokio::test]
async fn a_peer_promoted_for_an_identity_announced_to_just_now_is_sent_a_tree_announce_at_once() {
    let mut nodes = peered().await;
    let a0 = *nodes[0].node.node_addr();
    let a1 = *nodes[1].node.node_addr();
    let since = announced_just_now(&mut nodes, 0, &a1).await;
    nodes[0].node.remove_active_peer(&a1);
    nodes[1].node.remove_active_peer(&a0);
    assert!(
        nodes[0].node.get_peer(&a1).is_none() && nodes[1].node.get_peer(&a0).is_none(),
        "precondition: both ends removed the previous peering"
    );
    initiate_handshake(&mut nodes, 0, 1).await;
    assert_eq!(
        deliver(&mut nodes[1]).await,
        1,
        "precondition: only node 0's msg1 is queued at node 1"
    );
    let msg2 = nodes[0]
        .packet_rx
        .try_recv()
        .expect("precondition: node 1's msg2 is queued at node 0");
    nodes[0].node.handle_msg2(msg2).await;
    let result = sent_at_once(&nodes, 0, &a1, since);
    cleanup_nodes(&mut nodes).await;
    assert!(result.is_ok(), "defect: {result:?}");
}

/// Node 1 restarts and dials node 0, which last heard node 1 long enough
/// ago that the msg1 is accepted as a restart, held as a leg, and the leg's
/// first frame ([`prove_leg`]) replaces node 1's peering at node 0. The
/// restarted node takes the old one's place in `nodes`.
async fn restart_dial(nodes: &mut [TestNode]) {
    let a1 = *nodes[1].node.node_addr();
    let before = nodes[0]
        .node
        .get_peer(&a1)
        .expect("precondition: node 0 holds node 1")
        .link_id();
    nodes[0]
        .node
        .get_peer_mut(&a1)
        .expect("precondition: node 0 holds node 1")
        .touch(Node::now_ms().saturating_sub(60_000));
    nodes[0]
        .node
        .get_peer_mut(&a1)
        .expect("precondition: node 0 holds node 1")
        .test_backdate_heard(std::time::Duration::from_secs(60));
    let restarted = restarted_node(&nodes[1], with_path(Config::new(), false));
    let mut old = std::mem::replace(&mut nodes[1], restarted);
    cleanup_nodes(std::slice::from_mut(&mut old)).await;
    initiate_handshake(nodes, 1, 0).await;
    let msg1 = nodes[0]
        .packet_rx
        .try_recv()
        .expect("precondition: the restarted node's msg1 is queued at node 0");
    nodes[0].node.handle_msg1(msg1).await;
    assert!(
        nodes[0]
            .node
            .get_peer(&a1)
            .is_some_and(|p| p.link_id() == before),
        "precondition: node 0 holds the restart as a leg beside node 1's peering"
    );
    // The leg's first frame, as node 0 takes it once authenticated, with
    // nothing of the frame's own content, so the site is the replacement
    // alone.
    assert!(
        prove_leg(&mut nodes[0].node, &a1).await,
        "precondition: node 0 holds a leg for the restart"
    );
    assert!(
        nodes[0]
            .node
            .get_peer(&a1)
            .is_some_and(|p| p.link_id() != before),
        "precondition: node 0 replaced node 1's peering at the restart's first frame"
    );
}

/// A restart, at its leg's first frame, replaces a peer that was sent a
/// TreeAnnounce just now, and the new peer is sent one at once.
#[tokio::test]
async fn a_peer_replaced_by_a_restart_after_an_announce_just_now_is_sent_a_tree_announce_at_once() {
    let mut nodes = peered().await;
    let a1 = *nodes[1].node.node_addr();
    let since = announced_just_now(&mut nodes, 0, &a1).await;
    restart_dial(&mut nodes).await;
    let result = sent_at_once(&nodes, 0, &a1, since);
    cleanup_nodes(&mut nodes).await;
    assert!(result.is_ok(), "defect: {result:?}");
}

/// Lift the limits on how often each node sends its TreeAnnounce and its
/// filter, on every peer it holds now, so each tick sends what is pending.
fn lift_limits(nodes: &mut [TestNode]) {
    for tn in nodes.iter_mut() {
        tn.node.bloom_state.set_update_debounce_ms(0);
        for peer in tn.node.peers.values_mut() {
            peer.set_tree_announce_min_interval_ms(0);
        }
    }
}

/// Three ticks of the tree and filter senders on every node, delivered.
///
/// No receiver report runs here, so nothing confirms an announce, and one
/// left unconfirmed for 30 s is sent again whatever a rekey does. The tests
/// that end here take well under a second, so that resend never hides a
/// missing one.
async fn announce_ticks(nodes: &mut [TestNode]) {
    for _ in 0..3 {
        for tn in nodes.iter_mut() {
            tn.node.check_tree_state().await;
            tn.node.check_bloom_state().await;
        }
        pump(nodes).await;
    }
}

/// What a node holds of what its peer has told it.
#[derive(Debug, PartialEq, Eq)]
struct Held {
    /// The peer's filter.
    filter: bool,
    /// The peer's tree declaration.
    declaration: bool,
    /// Whether the peer's filter is part of what the node tells its other
    /// peers, which takes both, and is what lets them look the peer up.
    passed_on: bool,
}

/// A node that holds, and passes on, everything its peer has told it.
const HOLDS_ALL: Held = Held {
    filter: true,
    declaration: true,
    passed_on: true,
};

impl Held {
    /// What `nodes[at]` holds of `peer`.
    fn of(nodes: &[TestNode], at: usize, peer: &NodeAddr) -> Self {
        let node = &nodes[at].node;
        Self {
            filter: node
                .get_peer(peer)
                .is_some_and(|p| p.inbound_filter().is_some()),
            declaration: node.tree_state().peer_declaration(peer).is_some(),
            passed_on: node.peer_inbound_filters().contains_key(peer),
        }
    }
}

/// A pair with rekey on, multipath set as `on` and the send limits lifted,
/// and which of the two is A, the node that will drop its side of the link:
/// the smaller when `smaller`. The smaller node is the root and the larger
/// its child, and each holds what the other announced.
async fn pair_for_a_drop(smaller: bool, on: bool) -> (Vec<TestNode>, usize, usize) {
    let mut nodes = linked_pair(
        with_path(rekey_config(60), on),
        with_path(rekey_config(60), on),
    )
    .await;
    let zero_smaller = nodes[0].node.node_addr() < nodes[1].node.node_addr();
    let (a, b) = if zero_smaller == smaller {
        (0, 1)
    } else {
        (1, 0)
    };
    lift_limits(&mut nodes);
    announce_ticks(&mut nodes).await;
    let b_addr = *nodes[b].node.node_addr();
    assert_eq!(
        Held::of(&nodes, a, &b_addr),
        HOLDS_ALL,
        "precondition: A holds what B announced on the first peering"
    );
    (nodes, a, b)
}

/// The name of A's place in the pair, for a message.
fn place(smaller: bool) -> &'static str {
    if smaller { "smaller" } else { "larger" }
}

/// A drops its side of an aged link and redials B; B answers as a rekey.
/// Returns what A holds of B three ticks later.
async fn redial(redialer_smaller: bool, on: bool) -> Held {
    let (mut nodes, a, b) = pair_for_a_drop(redialer_smaller, on).await;
    let a_addr = *nodes[a].node.node_addr();
    let b_addr = *nodes[b].node.node_addr();

    nodes[b]
        .node
        .get_peer_mut(&a_addr)
        .expect("precondition: B holds A")
        .test_backdate_session_established(trigger_age());
    nodes[a].node.remove_active_peer(&b_addr);
    initiate_handshake(&mut nodes, a, b).await;
    assert_eq!(
        deliver(&mut nodes[b]).await,
        1,
        "precondition: only A's msg1 is queued at B"
    );
    let pending = {
        let peer = nodes[b]
            .node
            .get_peer(&a_addr)
            .expect("precondition: B holds A");
        assert_eq!(
            peer.pending_role(),
            Some(Role::Responder),
            "precondition: B answers the redial as a rekey"
        );
        peer.pending_our_index()
            .expect("precondition: B's pending has an index")
    };

    pump(&mut nodes).await;
    assert_eq!(
        nodes[b]
            .node
            .get_peer(&a_addr)
            .expect("precondition: B holds A")
            .our_index(),
        Some(pending),
        "precondition: B cut over to the redial's session"
    );
    assert!(
        nodes[a].node.get_peer(&b_addr).is_some(),
        "precondition: A holds B again"
    );

    announce_ticks(&mut nodes).await;
    let held = Held::of(&nodes, a, &b_addr);
    cleanup_nodes(&mut nodes).await;
    held
}

#[tokio::test]
async fn redial_from_the_smaller_node_answered_as_a_rekey_resends_the_filter() {
    let held = redial(true, false).await;
    assert!(
        held.filter,
        "defect: A (the smaller node) does not hold B's filter after B answered its redial as a rekey: {held:?}"
    );
}

#[tokio::test]
async fn redial_from_the_larger_node_answered_as_a_rekey_resends_the_filter() {
    let held = redial(false, false).await;
    assert!(
        held.filter,
        "defect: A (the larger node) does not hold B's filter after B answered its redial as a rekey: {held:?}"
    );
}

/// The redialing node is the root and its declaration has not changed, so
/// nothing in it makes B answer with B's own.
#[tokio::test]
async fn redial_from_the_smaller_node_answered_as_a_rekey_resends_the_tree_announce() {
    let held = redial(true, false).await;
    assert!(
        held.declaration,
        "defect: A (the smaller node) does not hold B's tree declaration after B answered its redial as a rekey: {held:?}"
    );
}

/// The redialing node lost its only parent and came back as a root of its
/// own, larger than B's, which B answers in any case.
#[tokio::test]
async fn redial_from_the_larger_node_answered_as_a_rekey_resends_the_tree_announce() {
    let held = redial(false, false).await;
    assert!(
        held.declaration,
        "defect: A (the larger node) does not hold B's tree declaration after B answered its redial as a rekey: {held:?}"
    );
}

/// With multipath on, the redial from the same address is answered as a
/// rekey too.
#[tokio::test]
async fn redial_from_the_smaller_node_answered_as_a_rekey_resends_both_with_multipath_on() {
    let held = redial(true, true).await;
    assert_eq!(
        held,
        HOLDS_ALL,
        "defect: A (the {} node) does not hold what B announces after B answered its redial as a rekey",
        place(true)
    );
}

#[tokio::test]
async fn redial_from_the_larger_node_answered_as_a_rekey_resends_both_with_multipath_on() {
    let held = redial(false, true).await;
    assert_eq!(
        held,
        HOLDS_ALL,
        "defect: A (the {} node) does not hold what B announces after B answered its redial as a rekey",
        place(false)
    );
}

/// `nodes[a]` drops its side of its aged link to `nodes[b]`, telling it
/// nothing, and forgets what it announced.
async fn drop_side(nodes: &mut [TestNode], a: usize, b: usize) {
    let b_addr = *nodes[b].node.node_addr();
    age_link(nodes, a, b, trigger_age());
    nodes[a].node.remove_active_peer(&b_addr);
    announce_ticks(nodes).await;
    assert_eq!(
        Held::of(nodes, a, &b_addr),
        Held {
            filter: false,
            declaration: false,
            passed_on: false
        },
        "precondition: A forgot what B announced"
    );
}

/// After [`drop_side`], and with no dial from A, B's timed rekey comes due:
/// A takes its msg1 as a new peer's. Ends three ticks after B's cutover.
async fn rekey_at_the_dropper(nodes: &mut [TestNode], a: usize, b: usize) {
    let a_addr = *nodes[a].node.node_addr();
    let b_addr = *nodes[b].node.node_addr();
    let at_b = |nodes: &[TestNode]| {
        let p = nodes[b]
            .node
            .get_peer(&a_addr)
            .expect("precondition: B holds A");
        (
            p.link_id(),
            p.our_index(),
            p.pending_new_session().is_some(),
        )
    };

    let before = at_b(nodes);
    nodes[b].node.poll_link_rekeys().await;
    assert!(
        nodes[b]
            .node
            .get_peer(&a_addr)
            .is_some_and(|p| p.rekey_in_progress()),
        "precondition: B starts its rekey"
    );
    assert_eq!(
        deliver(&mut nodes[a]).await,
        1,
        "precondition: only B's rekey msg1 is queued at A"
    );
    assert!(
        nodes[a].node.get_peer(&b_addr).is_some(),
        "precondition: A takes B's rekey msg1 as a new peer's"
    );
    // A's msg2 and first frames reach B, and B's tick cuts over if the
    // frames had not.
    pump(nodes).await;
    nodes[b].node.poll_link_rekeys().await;
    pump(nodes).await;
    let after = at_b(nodes);
    assert!(
        after.0 == before.0 && after.1 != before.1 && !after.2,
        "precondition: B keeps its link and moves to the rekey's session: {before:?} then {after:?}"
    );
    announce_ticks(nodes).await;
}

/// A pair's A drops its side, and B's rekey reaches it. Returns what A holds
/// of B at the end.
async fn own_rekey_at_a_peer_that_dropped_us(dropper_smaller: bool, on: bool) -> Held {
    let (mut nodes, a, b) = pair_for_a_drop(dropper_smaller, on).await;
    let b_addr = *nodes[b].node.node_addr();
    drop_side(&mut nodes, a, b).await;
    rekey_at_the_dropper(&mut nodes, a, b).await;
    let held = Held::of(&nodes, a, &b_addr);
    cleanup_nodes(&mut nodes).await;
    held
}

/// Both nodes keep the declaration they had, so neither end's announce
/// draws the other's.
#[tokio::test]
async fn our_rekey_at_a_smaller_peer_that_dropped_us_resends_the_tree_announce() {
    let held = own_rekey_at_a_peer_that_dropped_us(true, false).await;
    assert!(
        held.declaration,
        "defect: A (the {} node) does not hold B's tree declaration after B's rekey: {held:?}",
        place(true)
    );
}

#[tokio::test]
async fn our_rekey_at_a_smaller_peer_that_dropped_us_resends_the_filter() {
    let held = own_rekey_at_a_peer_that_dropped_us(true, false).await;
    assert!(
        held.filter,
        "defect: A (the {} node) does not hold B's filter after B's rekey: {held:?}",
        place(true)
    );
}

/// The peer came back as a root of its own, which B answers with its
/// TreeAnnounce in any case; the filter is sent for the rekey alone.
#[tokio::test]
async fn our_rekey_at_a_larger_peer_that_dropped_us_resends_the_tree_announce_and_the_filter() {
    let held = own_rekey_at_a_peer_that_dropped_us(false, false).await;
    assert_eq!(
        held,
        HOLDS_ALL,
        "defect: A (the {} node) does not hold what B announces after B's rekey",
        place(false)
    );
}

#[tokio::test]
async fn our_rekey_at_a_smaller_peer_that_dropped_us_resends_both_with_multipath_on() {
    let held = own_rekey_at_a_peer_that_dropped_us(true, true).await;
    assert_eq!(
        held,
        HOLDS_ALL,
        "defect: A (the {} node) does not hold what B announces after B's rekey",
        place(true)
    );
}

#[tokio::test]
async fn our_rekey_at_a_larger_peer_that_dropped_us_resends_both_with_multipath_on() {
    let held = own_rekey_at_a_peer_that_dropped_us(false, true).await;
    assert_eq!(
        held,
        HOLDS_ALL,
        "defect: A (the {} node) does not hold what B announces after B's rekey",
        place(false)
    );
}

/// What a node has sent and taken in of tree announces and filters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    tree_sent: u64,
    /// Announces the node held already, and so ignored.
    tree_ignored: u64,
    tree_accepted: u64,
    filters_sent: u64,
    filters_accepted: u64,
}

impl Counts {
    fn of(tn: &TestNode) -> Self {
        let m = tn.node.metrics();
        Self {
            tree_sent: m.tree.sent.get(),
            tree_ignored: m.tree.stale.get(),
            tree_accepted: m.tree.accepted.get(),
            filters_sent: m.bloom.sent.get(),
            filters_accepted: m.bloom.accepted.get(),
        }
    }

    /// What was counted since `before`.
    fn since(self, before: Self) -> Self {
        Self {
            tree_sent: self.tree_sent - before.tree_sent,
            tree_ignored: self.tree_ignored - before.tree_ignored,
            tree_accepted: self.tree_accepted - before.tree_accepted,
            filters_sent: self.filters_sent - before.filters_sent,
            filters_accepted: self.filters_accepted - before.filters_accepted,
        }
    }
}

/// Everything `tn` holds that an announce could change: its own place in
/// the tree, and each peer's declaration, coordinate and filter.
fn routing_state(tn: &TestNode) -> Vec<String> {
    let tree = tn.node.tree_state();
    let mut state = vec![format!(
        "own {:?} at {:?}",
        tree.my_declaration(),
        tree.my_coords()
    )];
    let mut peers: Vec<String> = tn
        .node
        .peers
        .iter()
        .map(|(addr, p)| {
            format!(
                "{addr:?}: {:?} {:?} filter {:?}",
                tree.peer_declaration(addr),
                tree.peer_coords(addr),
                p.inbound_filter().map(BloomFilter::as_bytes)
            )
        })
        .collect();
    peers.sort();
    state.extend(peers);
    state
}

/// Three nodes in a line, 0 to 1 to 2, with rekey on, multipath set as
/// `on`, the send limits lifted and nothing left to announce. Node 0 is the
/// smaller of nodes 0 and 1 when `zero_smaller`.
async fn quiet_line(zero_smaller: bool, on: bool) -> Vec<TestNode> {
    let mut nodes = Vec::new();
    for _ in 0..3 {
        let config = with_path(rekey_config(60), on);
        nodes.push(make_test_node_with_config(config, 1280).await);
    }
    if (nodes[0].node.node_addr() < nodes[1].node.node_addr()) != zero_smaller {
        nodes.swap(0, 1);
    }
    let mut nodes = converge_nodes(nodes, &[(0, 1), (1, 2)]).await;
    lift_limits(&mut nodes);
    for _ in 0..3 {
        announce_ticks(&mut nodes).await;
    }
    let before: Vec<Counts> = nodes.iter().map(Counts::of).collect();
    announce_ticks(&mut nodes).await;
    let quiet: Vec<Counts> = nodes
        .iter()
        .zip(&before)
        .map(|(tn, b)| Counts::of(tn).since(*b))
        .collect();
    assert_eq!(
        quiet,
        [Counts::default(); 3],
        "precondition: with no rekey the line sends no announce"
    );
    nodes
}

/// A leaf whose only peer dropped it and then took its rekey as a new peer's
/// is again in the filter that peer sends to the node beyond, which is what
/// lets a lookup from there reach the leaf.
async fn a_leafs_rekey_at_its_only_peer_that_dropped_it(on: bool) {
    let mut nodes = quiet_line(false, on).await;
    let leaf = *nodes[0].node.node_addr();
    let middle = *nodes[1].node.node_addr();
    let seen_beyond = |nodes: &[TestNode]| {
        nodes[2]
            .node
            .get_peer(&middle)
            .and_then(|p| p.inbound_filter())
            .is_some_and(|f| f.contains(&leaf))
    };
    assert!(
        seen_beyond(&nodes),
        "precondition: the middle node's filter holds the leaf"
    );
    drop_side(&mut nodes, 1, 0).await;
    assert!(
        !seen_beyond(&nodes),
        "precondition: the middle node's filter no longer holds the leaf it dropped"
    );
    rekey_at_the_dropper(&mut nodes, 1, 0).await;
    let seen = seen_beyond(&nodes);
    cleanup_nodes(&mut nodes).await;
    assert!(
        seen,
        "defect: the leaf is missing from the filter its only peer sends on after the leaf's rekey"
    );
}

#[tokio::test]
async fn our_rekey_at_our_only_peer_that_dropped_us_puts_us_back_in_its_filter() {
    a_leafs_rekey_at_its_only_peer_that_dropped_it(false).await;
}

#[tokio::test]
async fn our_rekey_at_our_only_peer_that_dropped_us_puts_us_back_in_its_filter_with_multipath_on() {
    a_leafs_rekey_at_its_only_peer_that_dropped_it(true).await;
}

/// Both ends of a link that lost nothing rekey it: each sends the other its
/// TreeAnnounce and its filter once, the third node is sent nothing, and
/// no node's view of the tree or of a filter changes. No receiver report runs
/// here, so nothing is resent.
async fn an_ordinary_rekey(initiator_smaller: bool, on: bool) {
    let mut nodes = quiet_line(initiator_smaller, on).await;
    let one = *nodes[1].node.node_addr();
    let counts: Vec<Counts> = nodes.iter().map(Counts::of).collect();
    let state: Vec<_> = nodes.iter().map(routing_state).collect();

    age_link(&mut nodes, 0, 1, trigger_age());
    let index = rekey_to_pending(&mut nodes, 0, 1).await;
    cutover(&mut nodes[0], &one).await;
    pump(&mut nodes).await;
    let zero = *nodes[0].node.node_addr();
    assert_eq!(
        nodes[1].node.get_peer(&zero).and_then(|p| p.our_index()),
        Some(index),
        "precondition: the responder cut over"
    );
    for _ in 0..2 {
        announce_ticks(&mut nodes).await;
    }

    let sent: Vec<Counts> = nodes
        .iter()
        .zip(&counts)
        .map(|(tn, before)| Counts::of(tn).since(*before))
        .collect();
    let after: Vec<_> = nodes.iter().map(routing_state).collect();
    cleanup_nodes(&mut nodes).await;
    let once = Counts {
        tree_sent: 1,
        tree_ignored: 1,
        tree_accepted: 0,
        filters_sent: 1,
        filters_accepted: 1,
    };
    assert_eq!(
        sent,
        [once, once, Counts::default()],
        "defect: a rekey of the link between nodes 0 and 1 does not send each end's TreeAnnounce and filter once over it and nowhere else"
    );
    assert_eq!(
        after, state,
        "defect: the announces a rekey sends changed what a node holds"
    );
}

#[tokio::test]
async fn a_rekey_by_the_smaller_node_sends_each_end_one_announce_and_one_filter() {
    an_ordinary_rekey(true, false).await;
}

#[tokio::test]
async fn a_rekey_by_the_larger_node_sends_each_end_one_announce_and_one_filter() {
    an_ordinary_rekey(false, false).await;
}

#[tokio::test]
async fn a_rekey_by_the_smaller_node_sends_each_end_one_announce_and_one_filter_with_multipath_on()
{
    an_ordinary_rekey(true, true).await;
}

#[tokio::test]
async fn a_rekey_by_the_larger_node_sends_each_end_one_announce_and_one_filter_with_multipath_on() {
    an_ordinary_rekey(false, true).await;
}

/// One second of `pair`: both clocks move on by a second, and each node runs
/// its receive loop's timers once, as a daemon does. Node 1 runs them
/// `apart_ms` after node 0, or in the same instant when that is 0, before
/// what node 0 sent has reached it.
async fn second(pair: &mut Pair, apart_ms: u64) {
    let forward = |ms: u64| {
        crate::time::advance(std::time::Duration::from_millis(ms));
        crate::time::step_wall(ms as i64);
    };
    forward(1000 - apart_ms);
    tick(&mut pair.nodes[0].node).await;
    if apart_ms > 0 {
        pair.pump().await;
        forward(apart_ms);
    }
    tick(&mut pair.nodes[1].node).await;
    pair.pump().await;
}

/// Two nodes running every timer of their receive loops at the stock
/// settings, receiver reports and send limits included, on a frozen clock
/// the test moves with [`second`], through three timed rekeys. Returns what
/// each end counted after each, up to the next or, for the last, for 40 s,
/// which is past the wait after which an announce no report has confirmed is
/// sent again.
async fn timed_rekeys(mp: Multipath, dialer_smaller: bool, apart_ms: u64) -> Vec<[Counts; 2]> {
    let mut pair = Pair::new(mp, dialer_smaller).await;
    let peer = pair.b_addr();
    let session = |pair: &Pair| {
        pair.nodes[0]
            .node
            .get_peer(&peer)
            .and_then(|p| p.our_index())
    };
    let counts = |pair: &Pair| [0, 1].map(|at| Counts::of(&pair.nodes[at]));
    let past = |now: [Counts; 2], was: [Counts; 2]| [0, 1].map(|at| now[at].since(was[at]));
    for _ in 0..60 {
        second(&mut pair, apart_ms).await;
    }
    let quiet = counts(&pair);
    let mut held = session(&pair);
    // What each end had counted just before each rekey: an end may announce
    // in the same second in which it moves to the new session.
    let mut before: Vec<[Counts; 2]> = Vec::new();
    let mut left = 40;
    for _ in 0..600 {
        let was = counts(&pair);
        second(&mut pair, apart_ms).await;
        let now = session(&pair);
        if now != held {
            held = now;
            before.push(was);
        }
        if before.len() == 3 {
            left -= 1;
            if left == 0 {
                break;
            }
        }
    }
    let end = counts(&pair);
    cleanup_nodes(&mut pair.nodes).await;
    assert_eq!(
        (before.len(), left),
        (3, 0),
        "precondition: the link rekeyed three times"
    );
    assert_eq!(
        past(before[0], quiet),
        [Counts::default(); 2],
        "precondition: with no rekey neither end announces"
    );
    let ends = before[1..].iter().chain([&end]);
    before.iter().zip(ends).map(|(b, e)| past(*e, *b)).collect()
}

/// Two nodes whose timers run in the same instant: each end sends the other
/// its TreeAnnounce and its filter once per rekey. The first receiver report
/// each gets on the new session was made in the same instant as its
/// announces and does not cover them, so the next report has it to measure
/// from and confirms both, and neither is resent.
async fn timed_together(mp: Multipath) {
    for dialer_smaller in [true, false] {
        let sent = timed_rekeys(mp, dialer_smaller, 0).await;
        let once = Counts {
            tree_sent: 1,
            tree_ignored: 1,
            tree_accepted: 0,
            filters_sent: 1,
            filters_accepted: 1,
        };
        assert_eq!(
            sent,
            [[once, once]; 3],
            "defect: a timed rekey did not make each end send one TreeAnnounce and one filter (dialer smaller: {dialer_smaller})"
        );
    }
}

/// Two nodes whose timers run apart, as two daemons' do. The end that moves
/// to the new session first announces on it before it has a receiver report
/// of it. The first report then covers the announces already and has none
/// before it to be measured from, so it cannot confirm them, and each is
/// sent once more. So each end sends each message once or twice per rekey,
/// and the peer ignores every TreeAnnounce and takes every filter.
async fn timed_apart(mp: Multipath) {
    for dialer_smaller in [true, false] {
        for apart_ms in [240, 500, 740] {
            let sent = timed_rekeys(mp, dialer_smaller, apart_ms).await;
            let held = sent.iter().all(|[a, b]| {
                [(a, b), (b, a)].into_iter().all(|(from, to)| {
                    (1..=2).contains(&from.tree_sent)
                        && (1..=2).contains(&from.filters_sent)
                        && to.tree_ignored == from.tree_sent
                        && to.tree_accepted == 0
                        && to.filters_accepted == from.filters_sent
                })
            });
            assert!(
                held,
                "defect: a timed rekey did not make each end send its TreeAnnounce and its filter once or twice (dialer smaller: {dialer_smaller}, timers {apart_ms} ms apart): {sent:?}"
            );
            assert!(
                sent.iter().flatten().any(|c| c.tree_sent == 2),
                "precondition: with the timers {apart_ms} ms apart an announce was resent: {sent:?}"
            );
        }
    }
}

#[tokio::test]
async fn timed_rekeys_send_one_announce_and_one_filter_each() {
    timed_together(Multipath::Off).await;
}

#[tokio::test]
async fn timed_rekeys_send_one_announce_and_one_filter_each_with_multipath_on() {
    timed_together(Multipath::On).await;
}

#[tokio::test]
async fn timed_rekeys_with_timers_apart_send_each_message_at_most_twice() {
    timed_apart(Multipath::Off).await;
}

#[tokio::test]
async fn timed_rekeys_with_timers_apart_send_each_message_at_most_twice_with_multipath_on() {
    timed_apart(Multipath::On).await;
}

/// A rekey completed while the send limits hold both messages back sends
/// neither, keeps both pending, and sends each once when the limits pass.
#[tokio::test]
async fn announces_after_a_rekey_wait_for_the_send_limits() {
    const HOUR_MS: u64 = 3_600_000;
    let mut nodes = quiet_line(true, false).await;
    let one = *nodes[1].node.node_addr();
    age_link(&mut nodes, 0, 1, trigger_age());
    rekey_to_pending(&mut nodes, 0, 1).await;
    {
        let now = stamp_ms();
        let node = &mut nodes[0].node;
        node.bloom_state.set_update_debounce_ms(HOUR_MS);
        node.bloom_state.record_update_sent(one, now);
        let peer = node
            .get_peer_mut(&one)
            .expect("precondition: node 0 holds node 1");
        peer.set_tree_announce_min_interval_ms(HOUR_MS);
        peer.set_last_tree_announce_sent_ms(Some(now));
    }
    let before = Counts::of(&nodes[0]);
    cutover(&mut nodes[0], &one).await;
    let ticks = |n: Counts| (n.tree_sent, n.filters_sent);
    for _ in 0..3 {
        nodes[0].node.check_tree_state().await;
        nodes[0].node.check_bloom_state().await;
    }
    let held = ticks(Counts::of(&nodes[0]).since(before));
    let pending = (
        nodes[0]
            .node
            .get_peer(&one)
            .is_some_and(|p| p.has_pending_tree_announce()),
        nodes[0].node.bloom_state.needs_update(&one),
    );
    lift_limits(&mut nodes);
    for _ in 0..3 {
        nodes[0].node.check_tree_state().await;
        nodes[0].node.check_bloom_state().await;
    }
    let sent = ticks(Counts::of(&nodes[0]).since(before));
    cleanup_nodes(&mut nodes).await;
    assert_eq!(
        held,
        (0, 0),
        "defect: a rekey sent a TreeAnnounce or a filter inside its send limit"
    );
    assert_eq!(
        (pending, sent),
        ((true, true), (1, 1)),
        "defect: the TreeAnnounce and the filter a rekey owes are not pending behind the limits and sent once after them"
    );
}

/// A rekey that reveals the peer's restart announces to it at the cutover,
/// as part of the reset. The cutover's own announces are the same ones, not
/// a second pair.
#[tokio::test]
async fn a_rekey_that_reveals_a_restart_sends_one_announce_and_one_filter() {
    let mut nodes = linked_pair(
        with_path(rekey_config(60), false),
        with_path(rekey_config(60), false),
    )
    .await;
    lift_limits(&mut nodes);
    announce_ticks(&mut nodes).await;
    let mut r = reveal_restart(nodes).await;
    let before = Counts::of(&r.nodes[0]);
    cutover(&mut r.nodes[0], &r.b_addr).await;
    // The restarted node's own frames stay undelivered, since a TreeAnnounce
    // among them can draw another in answer.
    for _ in 0..3 {
        r.nodes[0].node.check_tree_state().await;
        r.nodes[0].node.check_bloom_state().await;
    }
    let sent = Counts::of(&r.nodes[0]).since(before);
    cleanup_nodes(&mut r.nodes).await;
    assert_eq!(
        (sent.tree_sent, sent.filters_sent),
        (1, 1),
        "defect: a rekey that revealed a restart does not send the peer one TreeAnnounce and one filter"
    );
}

/// A restart, at its leg's first frame, clears the end-to-end session the
/// old peering held and releases the clamp entry that session tightened, so the new peer's path
/// MTU is seeded from its link again, as a first promotion over that link
/// seeds it.
#[tokio::test]
async fn a_restart_msg1_releases_the_clamp_entry_of_the_session_it_clears() {
    let mut nodes = peered().await;
    let a1 = *nodes[1].node.node_addr();
    let fips = fips_core::identity::Ipv6Address::from_node_addr(&a1);
    let seed = nodes[0].node.path_mtu_lookup_get(&fips);
    let tighter = seed
        .expect("precondition: the promotion seeded the peer's path MTU from its link")
        .checked_sub(100)
        .expect("precondition: the seed leaves room for a tighter clamp");
    stale_session(&mut nodes[0].node, a1);
    nodes[0].node.path_mtu_lookup_insert(fips, tighter);
    assert_eq!(
        nodes[0].node.path_mtu_lookup_get(&fips),
        Some(tighter),
        "precondition: the session's tightened clamp entry is held"
    );
    restart_dial(&mut nodes).await;
    assert!(
        nodes[0].node.get_session(&a1).is_none(),
        "precondition: the restart cleared the session"
    );
    let after = nodes[0].node.path_mtu_lookup_get(&fips);
    cleanup_nodes(&mut nodes).await;
    assert_eq!(
        after, seed,
        "defect: the clamp entry the cleared session tightened outlived it"
    );
}

/// The next packet queued at `tn`, waiting up to 2 s for the BLE mock's
/// background tasks to deliver it.
#[cfg(ble_available)]
async fn next_packet(tn: &mut TestNode) -> ReceivedPacket {
    tokio::time::timeout(Duration::from_secs(2), tn.packet_rx.recv())
        .await
        .expect("precondition: a packet arrived within 2 s")
        .expect("precondition: the receive channel is open")
}

/// Whether `tn`'s BLE link at `addr` is marked verified; `None` when none
/// is pooled there.
#[cfg(ble_available)]
async fn verified(tn: &TestNode, addr: &TransportAddr) -> Option<bool> {
    match tn.node.runtime.transports.get(&tn.transport_id) {
        Some(crate::transport::TransportHandle::Ble(t)) => t.is_verified(addr).await,
        _ => panic!("precondition: the node's first transport is BLE"),
    }
}

/// Over BLE, a dialer that promotes the peer on its msg2 marks its own link
/// verified then, before it has handled any frame of the responder's: the
/// msg2 answers its own fresh ephemeral key, which a replayed capture
/// cannot.
#[cfg(ble_available)]
#[tokio::test]
async fn the_ble_initiators_link_is_verified_before_any_responder_frame() {
    use super::super::ble::{base_config, larger_second, link_genuinely, make_test_node_ble_from};
    use super::super::crossed_dial::{hand, phase};
    use crate::proto::fmp::wire::{PHASE_MSG1, PHASE_MSG2};

    let mut nodes = vec![
        make_test_node_ble_from(1, base_config(), with_path(Config::new(), false)).await,
        make_test_node_ble_from(2, base_config(), with_path(Config::new(), false)).await,
    ];
    larger_second(&mut nodes);
    let _bank = link_genuinely(&nodes).await;
    let a1 = *nodes[1].node.node_addr();
    let link = nodes[1].addr.clone();
    initiate_handshake(&mut nodes, 0, 1).await;
    let msg1 = next_packet(&mut nodes[1]).await;
    assert_eq!(
        phase(&msg1),
        Some(PHASE_MSG1),
        "precondition: node 0's msg1 reaches node 1 first"
    );
    hand(&mut nodes[1].node, msg1).await;
    let msg2 = next_packet(&mut nodes[0]).await;
    assert_eq!(
        phase(&msg2),
        Some(PHASE_MSG2),
        "precondition: node 1's msg2 reaches node 0 first"
    );
    assert_eq!(
        verified(&nodes[0], &link).await,
        Some(false),
        "precondition: node 0's link is pooled and not yet verified"
    );
    hand(&mut nodes[0].node, msg2).await;
    assert!(
        nodes[0].node.get_peer(&a1).is_some(),
        "precondition: node 0 promoted node 1 on its msg2"
    );
    let marked = verified(&nodes[0], &link).await;
    cleanup_nodes(&mut nodes).await;
    assert_eq!(
        marked,
        Some(true),
        "defect: the initiator's link is not verified after it promoted the peer on the msg2"
    );
}
