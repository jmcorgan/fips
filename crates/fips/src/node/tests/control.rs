//! Control API (`connect` / `disconnect`) behaviour tests.
//!
//! These drive `Node::api_connect` and `Node::api_disconnect` directly —
//! the same entry points the control socket's mutating commands dispatch to
//! (`crates/fips/src/control/commands.rs`) — so the assertions are about node state, not
//! socket framing.

use super::*;
use heartbeat::set_heartbeat_interval;
use spanning_tree::{
    TestNode, add_loopback_alias, cleanup_nodes, drain_all_packets, make_test_node,
    process_available_packets, run_tree_test, run_tree_test_with_configs,
};

/// Count the in-flight handshake legs a node is running toward `peer`.
fn outbound_leg_count(node: &Node, peer: &NodeAddr) -> usize {
    node.handshakes
        .values()
        .filter(|machine| {
            machine.leg().is_some()
                && machine
                    .conn_expected_identity()
                    .map(|id| id.node_addr() == peer)
                    .unwrap_or(false)
        })
        .count()
}

/// The loopback address string the control API would be handed for a node.
fn loopback_address(node: &TestNode) -> String {
    node.addr.to_string()
}

/// `connect` for a peer the node does not know dials it and the handshake
/// completes: the baseline the other tests are contrasted against.
#[tokio::test]
async fn test_api_connect_dials_an_unknown_peer() {
    let mut nodes = vec![make_test_node().await, make_test_node().await];

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_npub = nodes[1].node.npub();
    let node1_address = loopback_address(&nodes[1]);

    let data = nodes[0]
        .node
        .api_connect(&node1_npub, &node1_address, "loopback")
        .await
        .expect("api_connect should dial an unknown peer");
    assert_eq!(
        data["refreshed"], false,
        "a first dial is not an alternate-path refresh"
    );

    let total = drain_all_packets(&mut nodes, false).await;
    assert!(total > 0, "the dial should have produced packets");

    assert!(
        nodes[0].node.get_peer(&node1_addr).is_some(),
        "node 0 should have node 1 as a peer after api_connect"
    );
    assert!(
        nodes[1].node.get_peer(&node0_addr).is_some(),
        "node 1 should have node 0 as a peer after api_connect"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A second `connect` while the first handshake is still in flight must not
/// start a second leg — the `is_connecting_to_peer` guard.
#[tokio::test]
async fn test_api_connect_duplicate_while_connecting_starts_one_leg() {
    let mut nodes = vec![make_test_node().await, make_test_node().await];

    let node1_addr = *nodes[1].node.node_addr();
    let node1_npub = nodes[1].node.npub();
    let node1_address = loopback_address(&nodes[1]);

    nodes[0]
        .node
        .api_connect(&node1_npub, &node1_address, "loopback")
        .await
        .expect("first api_connect should succeed");
    assert_eq!(
        outbound_leg_count(&nodes[0].node, &node1_addr),
        1,
        "the first connect should start exactly one handshake leg"
    );

    // Deliberately do not pump packets: the peer is still mid-handshake.
    nodes[0]
        .node
        .api_connect(&node1_npub, &node1_address, "loopback")
        .await
        .expect("second api_connect should succeed");

    assert_eq!(
        outbound_leg_count(&nodes[0].node, &node1_addr),
        1,
        "a duplicate connect must not start a second handshake leg"
    );

    cleanup_nodes(&mut nodes).await;
}

/// `connect` naming the path an active peer is already on, while that path is
/// fresh, is a successful no-op — and says so.
///
/// This is the regression guard for the alternate-path fix: a caller that
/// re-announces the same peer at the same address every discovery cycle must
/// not churn a healthy link.
#[tokio::test]
async fn test_api_connect_on_current_fresh_path_is_a_no_op() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;

    let node1_addr = *nodes[1].node.node_addr();
    let node1_npub = nodes[1].node.npub();
    let node1_address = loopback_address(&nodes[1]);

    let link_before = nodes[0]
        .node
        .get_peer(&node1_addr)
        .expect("node 0 should have node 1")
        .link_id();
    let legs_before = outbound_leg_count(&nodes[0].node, &node1_addr);

    let data = nodes[0]
        .node
        .api_connect(&node1_npub, &node1_address, "loopback")
        .await
        .expect("api_connect on the current path should succeed");

    assert_eq!(
        data["refreshed"], false,
        "re-announcing the current fresh path is a no-op"
    );
    assert_eq!(
        data["detail"], "peer live, not dialled",
        "the response says the live peer was not dialled"
    );
    assert_eq!(
        outbound_leg_count(&nodes[0].node, &node1_addr),
        legs_before,
        "no new handshake leg for the path the peer is already on"
    );
    let peer = nodes[0]
        .node
        .get_peer(&node1_addr)
        .expect("the live peer must survive a no-op connect");
    assert_eq!(peer.link_id(), link_before, "the live link must not change");

    cleanup_nodes(&mut nodes).await;
}

/// `connect` naming a *different* address for a peer the node holds but has
/// not heard from for longer than the heartbeat interval dials that address,
/// and the dial leaves the link where it was at both ends. This is the
/// failover path; a live peer is not dialled at all.
///
/// Both sessions are past the 30 s rekey floor, and the alternate address
/// reaches the peer from the dialer's usual source, so the peer answers the
/// msg1 as a rekey of the link it already has. What each end is left holding
/// depends on which is the smaller address and which end set the link up:
///
/// - dialer smaller, or dialer larger on a link it set up itself: it moves to
///   the session of the dial, its session index changes, and its first frame
///   promotes the peer's pending session;
/// - dialer larger on a link the peer set up: it keeps its own session, and
///   the peer is left holding a responder pending the dialer will never
///   adopt.
///
/// In no case does the link, its transport or its remote address change at
/// either end. The last case is recorded here as what the code does, not as
/// what it should do. Only the dialer's view of the peer is quiet; the peer
/// still hears the dialer.
#[tokio::test]
async fn test_api_connect_to_a_second_address_of_a_quiet_peer_dials_it_and_leaves_the_link_on_its_path()
 {
    for dialer_smaller in [true, false] {
        for dialer_set_up in [true, false] {
            alternate_path_for_quiet_peer(dialer_smaller, dialer_set_up).await;
        }
    }
}

/// Make `tn` see `peer` as quiet: last heard one second past the heartbeat
/// interval, so its link is no longer live.
pub(super) fn quieten(tn: &mut TestNode, peer: &NodeAddr) {
    let quiet_ms = (tn.node.config().node.heartbeat_interval_secs + 1) * 1000;
    tn.node
        .get_peer_mut(peer)
        .expect("the node holds the peer")
        .touch(Node::now_ms().saturating_sub(quiet_ms));
}

/// Where one end's link to the other sits, and which session it is on.
#[derive(Debug, Clone, PartialEq)]
struct LinkView {
    link_id: LinkId,
    transport_id: Option<TransportId>,
    current_addr: Option<TransportAddr>,
    our_index: Option<SessionIndex>,
}

/// Read `tn`'s view of its link to `peer`.
fn link_view(tn: &TestNode, peer: &NodeAddr) -> LinkView {
    let p = tn
        .node
        .get_peer(peer)
        .expect("the node still holds the peer");
    LinkView {
        link_id: p.link_id(),
        transport_id: p.transport_id(),
        current_addr: p.current_addr().cloned(),
        our_index: p.our_index(),
    }
}

/// One orientation of
/// [`test_api_connect_to_a_second_address_of_a_quiet_peer_dials_it_and_leaves_the_link_on_its_path`].
async fn alternate_path_for_quiet_peer(dialer_smaller: bool, dialer_set_up: bool) {
    use super::rekey_parity::{age_link, deliver, failures, heartbeat};
    use super::spanning_tree::initiate_handshake;
    use fips_core::proto::rekey::Role;

    let mut nodes = vec![make_test_node().await, make_test_node().await];
    let zero_smaller = nodes[0].node.node_addr() < nodes[1].node.node_addr();
    let (d, p) = if zero_smaller == dialer_smaller {
        (0, 1)
    } else {
        (1, 0)
    };
    let dialer_addr = *nodes[d].node.node_addr();
    let peer_addr = *nodes[p].node.node_addr();
    let (from, to) = if dialer_set_up { (d, p) } else { (p, d) };
    initiate_handshake(&mut nodes, from, to).await;
    drain_all_packets(&mut nodes, false).await;
    assert!(
        nodes[d].node.get_peer(&peer_addr).is_some()
            && nodes[p].node.get_peer(&dialer_addr).is_some(),
        "precondition: the two nodes are peered"
    );
    let swaps = dialer_smaller || dialer_set_up;
    let peer_npub = nodes[p].node.npub();
    let transport_id = nodes[d].transport_id;
    age_link(&mut nodes, d, p, Duration::from_secs(31));
    quieten(&mut nodes[d], &peer_addr);

    // A second address that reaches the peer, standing in for a second path
    // coming up.
    let alternate = add_loopback_alias(&nodes[p].addr, nodes[p].transport_id);
    assert_ne!(alternate, nodes[p].addr);

    let dialer_before = link_view(&nodes[d], &peer_addr);
    let peer_before = link_view(&nodes[p], &dialer_addr);
    assert_eq!(
        dialer_before.current_addr.as_ref(),
        Some(&nodes[p].addr),
        "precondition: the dialer reaches the peer on its primary address"
    );

    let data = nodes[d]
        .node
        .api_connect(&peer_npub, &alternate.to_string(), "loopback")
        .await
        .expect("api_connect on an alternate path should succeed");

    assert_eq!(
        data["refreshed"], true,
        "a new path for an active peer must start a refresh"
    );
    assert!(
        nodes[d]
            .node
            .is_connecting_to_peer_on_path(&peer_addr, transport_id, &alternate),
        "an outbound leg should exist on the alternate path"
    );

    // Deliver the msg1 to the peer only: it answers as a rekey of the link it
    // already has, because the alternate address reaches it from the
    // dialer's usual source.
    assert_eq!(
        deliver(&mut nodes[p]).await,
        1,
        "only the dialer's msg1 is queued at the peer (dialer smaller: {dialer_smaller})"
    );
    let peer_pending = {
        let peer = nodes[p].node.get_peer(&dialer_addr).unwrap();
        assert_eq!(
            peer.pending_role(),
            Some(Role::Responder),
            "the peer holds a responder pending after the msg1 (dialer smaller: {dialer_smaller})"
        );
        peer.pending_our_index()
            .expect("the peer's responder pending has an index")
    };

    // Let the alternate handshake run to completion.
    for _ in 0..20 {
        if process_available_packets(&mut nodes).await == 0 {
            break;
        }
    }

    // The link stays on its path at both ends. A dialer that moves to the
    // dial's session holds the dial's link, the link it dialed, at the
    // msg2's pair, which is the peer's primary address.
    let dialer_after = link_view(&nodes[d], &peer_addr);
    let peer_after = link_view(&nodes[p], &dialer_addr);
    assert_eq!(
        (
            dialer_after.link_id == dialer_before.link_id,
            dialer_after.transport_id,
            dialer_after.current_addr.as_ref()
        ),
        (!swaps, dialer_before.transport_id, Some(&nodes[p].addr)),
        "the dialer's link must stay on the peer's primary address, on the dial's link where it moves (dialer smaller: {dialer_smaller})"
    );
    assert_eq!(
        (
            peer_after.link_id,
            peer_after.transport_id,
            peer_after.current_addr.as_ref()
        ),
        (
            peer_before.link_id,
            peer_before.transport_id,
            peer_before.current_addr.as_ref()
        ),
        "the peer's link must stay where it was (dialer smaller: {dialer_smaller})"
    );

    // The msg2 consumed the dialer's leg.
    assert_eq!(
        outbound_leg_count(&nodes[d].node, &peer_addr),
        0,
        "the dialer holds no leg toward the peer once the dial resolves (dialer smaller: {dialer_smaller})"
    );

    // Session: the smaller dialer, and a larger one that set the link up,
    // moved to the dial's; a larger one on the peer's link kept its own.
    if swaps {
        assert_ne!(
            dialer_after.our_index, dialer_before.our_index,
            "the dialer moves to the alternate-path session (dialer smaller: {dialer_smaller})"
        );
    } else {
        assert_eq!(
            dialer_after.our_index, dialer_before.our_index,
            "the larger dialer on the peer's link keeps its own session"
        );
    }
    // Each end's next frame must authenticate at the other.
    for (from, to, from_addr, to_addr) in [
        (d, p, dialer_addr, peer_addr),
        (p, d, peer_addr, dialer_addr),
    ] {
        let recv_before = nodes[to]
            .node
            .get_peer(&from_addr)
            .expect("the receiver still holds the sender as a peer")
            .link_stats()
            .packets_recv;
        heartbeat(&mut nodes[from], &to_addr).await;
        deliver(&mut nodes[to]).await;
        assert_eq!(
            failures(&nodes[to], &from_addr),
            0,
            "decrypt failures at node {to} after node {from}'s heartbeat (dialer smaller: {dialer_smaller})"
        );
        assert_eq!(
            nodes[to]
                .node
                .get_peer(&from_addr)
                .unwrap()
                .link_stats()
                .packets_recv,
            recv_before + 1,
            "node {from}'s heartbeat must authenticate at node {to} (dialer smaller: {dialer_smaller})"
        );
    }

    let peer = nodes[p].node.get_peer(&dialer_addr).unwrap();
    if swaps {
        assert!(
            peer.pending_role().is_none(),
            "the swapped dialer's first frame promotes the peer's pending (dialer smaller: {dialer_smaller})"
        );
        assert_eq!(
            peer.our_index(),
            Some(peer_pending),
            "the peer is on the former pending session"
        );
    } else {
        // The larger dialer never adopts the session the peer answered with,
        // so the peer keeps holding it; this pending also refuses the
        // dialer's own rekeys until it is retired.
        assert_eq!(
            peer.pending_role(),
            Some(Role::Responder),
            "the peer still holds the unadopted responder pending"
        );
        assert!(
            peer.rekey_answer().is_some(),
            "the peer still holds its answer to the dialer's msg1"
        );
        assert_eq!(
            peer.our_index(),
            peer_before.our_index,
            "the peer stays on its original session"
        );
    }

    cleanup_nodes(&mut nodes).await;
}

/// One case of the pin across our later dial to a peering the peer dialled:
/// the dialer holds the peer on the link the peer's dial made (Inbound at
/// the dialer), pins it, and later dials the peer on a second address. The
/// peer answers that dial as a rekey of the link it holds, or, when it
/// dropped the peering first, promotes it afresh. Where the dialer moves to
/// the dial's session its pin ends; where it stays on its own the pin is
/// kept.
async fn pin_across_our_later_dial_to_a_peering_the_peer_dialled(
    dialer_smaller: bool,
    peer_dropped_first: bool,
) {
    use super::rekey_parity::age_link;
    use super::spanning_tree::initiate_handshake;
    use fips_core::proto::path::{Input, Pin};

    let mut nodes = vec![make_test_node().await, make_test_node().await];
    let zero_smaller = nodes[0].node.node_addr() < nodes[1].node.node_addr();
    let (d, p) = if zero_smaller == dialer_smaller {
        (0, 1)
    } else {
        (1, 0)
    };
    let dialer_addr = *nodes[d].node.node_addr();
    let peer_addr = *nodes[p].node.node_addr();
    let case =
        format!("dialer smaller: {dialer_smaller}, peer dropped first: {peer_dropped_first}");

    // The peer dials first.
    initiate_handshake(&mut nodes, p, d).await;
    drain_all_packets(&mut nodes, false).await;
    let held = nodes[d]
        .node
        .get_peer(&peer_addr)
        .map(|x| x.link_id())
        .and_then(|l| nodes[d].node.links.get(&l))
        .map(|l| l.direction());
    assert_eq!(
        held,
        Some(LinkDirection::Inbound),
        "precondition: the dialer holds the peer on the link the peer's dial made ({case})"
    );
    assert!(
        nodes[p].node.get_peer(&dialer_addr).is_some(),
        "precondition: the peer holds the dialer ({case})"
    );
    age_link(&mut nodes, d, p, Duration::from_secs(31));
    quieten(&mut nodes[d], &peer_addr);
    let alternate = add_loopback_alias(&nodes[p].addr, nodes[p].transport_id);

    // The dialer pins its link on its active path.
    let (transport, addr) = {
        let a = nodes[d]
            .node
            .get_peer(&peer_addr)
            .and_then(|x| x.active_path())
            .expect("precondition: an active path");
        (a.transport_id(), a.addr().clone())
    };
    nodes[d]
        .node
        .step_path(
            &peer_addr,
            Input::Pin {
                transport,
                addr: Some(addr.clone()),
            },
        )
        .await;
    let pin = Pin {
        transport,
        addr: Some(addr),
    };
    let held_pin = |tn: &TestNode| {
        tn.node
            .get_peer(&peer_addr)
            .and_then(|x| x.bundle())
            .and_then(|b| b.pin().cloned())
    };
    assert_eq!(
        held_pin(&nodes[d]),
        Some(pin.clone()),
        "precondition: the dialer pinned its link ({case})"
    );

    let dialer_before = link_view(&nodes[d], &peer_addr);
    let peer_link_before = link_view(&nodes[p], &dialer_addr).link_id;
    if peer_dropped_first {
        nodes[p].node.remove_active_peer(&dialer_addr);
        assert!(
            nodes[p].node.get_peer(&dialer_addr).is_none(),
            "precondition: the peer dropped the peering ({case})"
        );
    }

    // The dialer's later dial to the peer it holds, run to completion.
    let peer_npub = nodes[p].node.npub();
    let data = nodes[d]
        .node
        .api_connect(&peer_npub, &alternate.to_string(), "loopback")
        .await
        .expect("precondition: the later dial starts");
    assert_eq!(
        data["refreshed"], true,
        "precondition: the connect dialled a held peer ({case})"
    );
    for _ in 0..20 {
        if process_available_packets(&mut nodes).await == 0 {
            break;
        }
    }

    let peer_now = nodes[p].node.get_peer(&dialer_addr).map(|x| x.link_id());
    if peer_dropped_first {
        assert!(
            peer_now.is_some() && peer_now != Some(peer_link_before),
            "precondition: the peer promoted the dial as a new peering ({case})"
        );
    } else {
        assert_eq!(
            peer_now,
            Some(peer_link_before),
            "precondition: the peer kept its peering and answered the dial as a rekey ({case})"
        );
    }
    assert_eq!(
        outbound_leg_count(&nodes[d].node, &peer_addr),
        0,
        "precondition: the dial was answered and its leg resolved ({case})"
    );
    let dialer_after = link_view(&nodes[d], &peer_addr);
    let moved = dialer_after.our_index != dialer_before.our_index;
    assert_eq!(
        moved, dialer_smaller,
        "precondition: the dialer moved to the dial's session only when smaller ({case})"
    );
    let held = nodes[d]
        .node
        .links
        .get(&dialer_after.link_id)
        .map(|l| l.direction());
    assert_eq!(
        (dialer_after.link_id == dialer_before.link_id, held),
        (
            !moved,
            Some(if moved {
                LinkDirection::Outbound
            } else {
                LinkDirection::Inbound
            })
        ),
        "precondition: the dialer holds the dial's link where it moved, and its own link otherwise ({case})"
    );
    assert_eq!(
        held_pin(&nodes[d]),
        if moved { None } else { Some(pin) },
        "the dialer's pin ends when its own later dial to a held peer is answered and the \
         peering is moved at the dialer, and is kept otherwise ({case})"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The smaller dialer holds a peering the peer dialled, pins it, and dials
/// the peer again; the peer answers as a rekey and the dialer moves to the
/// dial's session, so the pin ends.
#[tokio::test]
async fn a_pin_ends_when_our_later_dial_from_the_smaller_address_moves_a_peering_the_peer_dialled_and_answered_as_a_rekey()
 {
    pin_across_our_later_dial_to_a_peering_the_peer_dialled(true, false).await;
}

/// As above, but the peer dropped the peering first and promotes the dial
/// afresh; the dialer moves and the pin ends.
#[tokio::test]
async fn a_pin_ends_when_our_later_dial_from_the_smaller_address_is_promoted_afresh_by_a_peer_that_dropped_the_peering_it_dialled()
 {
    pin_across_our_later_dial_to_a_peering_the_peer_dialled(true, true).await;
}

/// The larger dialer's later dial is answered as a rekey but leaves it on
/// its own session, so the pin is kept.
#[tokio::test]
async fn a_pin_is_kept_when_our_later_dial_from_the_larger_address_leaves_us_on_a_peering_the_peer_dialled_and_answered_as_a_rekey()
 {
    pin_across_our_later_dial_to_a_peering_the_peer_dialled(false, false).await;
}

/// The larger dialer's later dial is promoted afresh by a peer that dropped
/// the peering, but leaves the dialer on its own session, so the pin is
/// kept.
#[tokio::test]
async fn a_pin_is_kept_when_our_later_dial_from_the_larger_address_leaves_us_on_a_peering_the_peer_dialled_and_dropped()
 {
    pin_across_our_later_dial_to_a_peering_the_peer_dialled(false, true).await;
}

/// With multipath off, `connect` naming a different address for a peer whose
/// link is live does not dial it, says so, sends nothing and leaves both ends
/// exactly as they were.
///
/// Between two nodes on this code, a dial to a live peer did not move its
/// link; it either re-keyed the link or left the peer holding a responder
/// pending the dialer would not adopt. So a live link is kept, the same rule
/// discovery applies.
#[tokio::test]
async fn test_api_connect_to_a_live_peer_on_another_address_dials_nothing_and_changes_neither_end()
{
    for dialer_smaller in [true, false] {
        connect_to_live_peer_on_another_address(super::paths::disabled(), dialer_smaller, 0).await;
    }
}

/// With multipath on, the same `connect` gives the same reply and leaves both
/// ends' links and sessions as they were, and the address it holds starts
/// capability probing on the link's path, to learn whether the peer implements
/// multipath. The first probe goes at once, and at this instant it is the one
/// frame that reaches the peer; more follow on the capability schedule.
/// Mutation: drop the candidate, so no probe goes.
#[tokio::test]
async fn test_api_connect_to_a_live_peer_on_another_address_sends_one_capability_probe_with_multipath_on()
 {
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    for dialer_smaller in [true, false] {
        connect_to_live_peer_on_another_address(super::paths::enabled(), dialer_smaller, 1).await;
    }
    let received = logs.lines_with("Path message received");
    drop(guard);
    assert_eq!(received.len(), 2, "one per orientation: {received:?}");
    for line in &received {
        assert!(line.contains("msg_type=82"), "a probe, 0x52: {line}");
    }
}

/// One orientation of the two tests above, between two nodes built from
/// `config`, with `frames` the number that reach the peer.
async fn connect_to_live_peer_on_another_address(
    config: Config,
    dialer_smaller: bool,
    frames: usize,
) {
    use super::rekey_parity::{age_link, deliver};

    let mut nodes = run_tree_test_with_configs(vec![config.clone(), config], &[(0, 1)]).await;
    let zero_smaller = nodes[0].node.node_addr() < nodes[1].node.node_addr();
    let (d, p) = if zero_smaller == dialer_smaller {
        (0, 1)
    } else {
        (1, 0)
    };
    let dialer_addr = *nodes[d].node.node_addr();
    let peer_addr = *nodes[p].node.node_addr();
    let peer_npub = nodes[p].node.npub();
    age_link(&mut nodes, d, p, Duration::from_secs(31));
    let alternate = add_loopback_alias(&nodes[p].addr, nodes[p].transport_id);

    let dialer_before = link_view(&nodes[d], &peer_addr);
    let peer_before = link_view(&nodes[p], &dialer_addr);

    let data = nodes[d]
        .node
        .api_connect(&peer_npub, &alternate.to_string(), "loopback")
        .await
        .expect("api_connect to a live peer is not an error");

    assert_eq!(
        data["refreshed"], false,
        "a live peer is not dialled (dialer smaller: {dialer_smaller})"
    );
    assert_eq!(
        data["detail"], "peer live, not dialled",
        "the response says why nothing was dialled (dialer smaller: {dialer_smaller})"
    );
    assert_eq!(
        outbound_leg_count(&nodes[d].node, &peer_addr),
        0,
        "no handshake leg toward a live peer (dialer smaller: {dialer_smaller})"
    );
    assert_eq!(
        deliver(&mut nodes[p]).await,
        frames,
        "what reaches the peer (dialer smaller: {dialer_smaller})"
    );
    assert_eq!(
        link_view(&nodes[d], &peer_addr),
        dialer_before,
        "the dialer's link and session are unchanged (dialer smaller: {dialer_smaller})"
    );
    assert_eq!(
        link_view(&nodes[p], &dialer_addr),
        peer_before,
        "the peer's link and session are unchanged (dialer smaller: {dialer_smaller})"
    );
    assert!(
        nodes[p]
            .node
            .get_peer(&dialer_addr)
            .unwrap()
            .pending_role()
            .is_none(),
        "the peer holds no pending session (dialer smaller: {dialer_smaller})"
    );

    cleanup_nodes(&mut nodes).await;
}

/// An unparseable npub is rejected and changes nothing.
#[tokio::test]
async fn test_api_connect_rejects_invalid_npub() {
    let mut node = make_node();

    let err = node
        .api_connect("notanpub", "loopback:0", "loopback")
        .await
        .expect_err("an invalid npub must be rejected");
    assert!(
        err.contains("notanpub"),
        "the error should name the bad npub, got: {err}"
    );
    assert_eq!(node.peer_count(), 0);
    assert!(node.handshakes.is_empty());
}

/// `connect` naming a transport the node does not have fails cleanly rather
/// than half-registering a peer. This is also the pre-start case: a node with
/// no transports yet cannot dial anything.
#[tokio::test]
async fn test_api_connect_without_a_matching_transport_fails_cleanly() {
    let mut node = make_node();
    let peer = make_node();
    let peer_npub = peer.npub();
    let peer_addr = *peer.node_addr();

    let err = node
        .api_connect(&peer_npub, "127.0.0.1:1", "tor")
        .await
        .expect_err("no tor transport is configured");
    assert!(
        err.contains("no operational transport"),
        "unexpected error: {err}"
    );

    assert_eq!(node.peer_count(), 0, "no peer may be registered");
    assert!(
        node.handshakes.is_empty(),
        "no handshake leg may be left behind"
    );
    assert_eq!(outbound_leg_count(&node, &peer_addr), 0);
}

/// `disconnect` on a connectionless transport removes the peer and the
/// transport close degrades to the no-op trait default — no error, no panic.
///
/// Disconnecting again reports `peer not found`, which is also the
/// double-close path: the first call already closed the connection.
#[tokio::test]
async fn test_api_disconnect_on_a_connectionless_transport() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;

    let node1_addr = *nodes[1].node.node_addr();
    let node1_npub = nodes[1].node.npub();

    nodes[0]
        .node
        .api_disconnect(&node1_npub)
        .await
        .expect("api_disconnect should succeed");
    assert!(
        nodes[0].node.get_peer(&node1_addr).is_none(),
        "the peer must be gone"
    );

    let err = nodes[0]
        .node
        .api_disconnect(&node1_npub)
        .await
        .expect_err("a second disconnect has no peer to remove");
    assert!(err.contains("peer not found"), "unexpected error: {err}");

    cleanup_nodes(&mut nodes).await;
}

/// `disconnect` for a peer the node does not hold is rejected without any
/// partial teardown.
#[tokio::test]
async fn test_api_disconnect_unknown_peer_changes_nothing() {
    let mut node = make_node();
    let stranger = make_node();

    let peers_before = node.peer_count();
    let machines_before = node.handshakes.len();
    let links_before = node.links.len();

    let err = node
        .api_disconnect(&stranger.npub())
        .await
        .expect_err("an unknown peer cannot be disconnected");
    assert!(err.contains("peer not found"), "unexpected error: {err}");

    assert_eq!(node.peer_count(), peers_before);
    assert_eq!(node.handshakes.len(), machines_before);
    assert_eq!(node.links.len(), links_before);
}

/// The `show_links` row whose `link_id` is `link_id`.
fn link_row(links: &serde_json::Value, link_id: LinkId) -> &serde_json::Value {
    links["links"]
        .as_array()
        .expect("show_links returns a links array")
        .iter()
        .find(|row| row["link_id"] == link_id.as_u64())
        .expect("show_links lists the link bound to the peer")
}

/// Check one node's `show_links` row for the link it shares with `peer_idx`
/// against the counters the data plane kept on that peer, and return the row.
fn assert_link_row_matches_peer(
    nodes: &[TestNode],
    node_idx: usize,
    peer_idx: usize,
) -> serde_json::Value {
    let peer_addr = *nodes[peer_idx].node.node_addr();
    let peer = nodes[node_idx]
        .node
        .get_peer(&peer_addr)
        .expect("the tree test establishes the peer");
    let link_id = peer.link_id();
    let expected = peer.link_stats().clone();

    // Without traffic every counter is zero on both copies and the comparison
    // below would pass whether or not show_links reads the right one.
    assert!(expected.packets_sent > 0, "node {node_idx} sent no frames");
    assert!(
        expected.packets_recv > 0,
        "node {node_idx} received no frames"
    );
    assert!(expected.bytes_sent > 0, "node {node_idx} sent no bytes");
    assert!(expected.bytes_recv > 0, "node {node_idx} received no bytes");
    assert!(
        expected.last_recv_ms > 0,
        "node {node_idx} stamped no receive time"
    );

    let links = crate::control::queries::show_links(&nodes[node_idx].node);
    let row = link_row(&links, link_id).clone();
    let stats = &row["stats"];
    assert_eq!(
        stats["packets_sent"], expected.packets_sent,
        "node {node_idx}"
    );
    assert_eq!(
        stats["packets_recv"], expected.packets_recv,
        "node {node_idx}"
    );
    assert_eq!(stats["bytes_sent"], expected.bytes_sent, "node {node_idx}");
    assert_eq!(stats["bytes_recv"], expected.bytes_recv, "node {node_idx}");
    assert_eq!(
        stats["last_recv_ms"], expected.last_recv_ms,
        "node {node_idx}"
    );
    row
}

/// `show_links` reports the traffic a link has carried, not zero: for a link
/// bound to an authenticated peer its counters are the ones the data plane
/// keeps on that peer, on both ends of the link, and the tick-published
/// snapshot render agrees with the on-loop render.
#[tokio::test]
async fn show_links_reports_the_traffic_counters_of_the_peer_bound_to_each_link() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;

    let row0 = assert_link_row_matches_peer(&nodes, 0, 1);

    // The off-loop render comes from the snapshot published on the tick.
    nodes[0].node.record_stats_history();
    let handle = nodes[0].node.control_read_handle();
    let on_loop = crate::control::queries::show_links(&nodes[0].node);
    let off_loop = crate::control::queries::show_links_from_handle(&handle);
    assert_eq!(
        off_loop, on_loop,
        "the snapshot render of show_links must match the on-loop render"
    );
    let link_id = nodes[0]
        .node
        .get_peer(nodes[1].node.node_addr())
        .expect("node 0 still has node 1")
        .link_id();
    let off_row = link_row(&off_loop, link_id);
    assert!(
        off_row["stats"]["packets_recv"].as_u64().unwrap_or(0) > 0,
        "the snapshot render must carry the link's receive count, got {off_row}"
    );

    let row1 = assert_link_row_matches_peer(&nodes, 1, 0);

    // A check that does not come from the same node's peer copy: every frame
    // node 1 counted as received from node 0 was counted as sent by node 0.
    // Loopback is lossless, but a frame sent before node 1 promoted node 0 is
    // counted by the sender only, so the bound is not an equality.
    let sent0 = row0["stats"]["packets_sent"]
        .as_u64()
        .expect("packets_sent is a number");
    let recv1 = row1["stats"]["packets_recv"]
        .as_u64()
        .expect("packets_recv is a number");
    assert!(recv1 > 0, "node 1's link row shows no frames received");
    assert!(
        recv1 <= sent0,
        "node 1's link row counts {recv1} frames received, more than the {sent0} node 0 sent"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Insert an authenticated peer last heard from at `last_seen_ms` and return
/// its address.
fn insert_peer_last_seen_at(node: &mut Node, link: u64, last_seen_ms: u64) -> NodeAddr {
    let identity = PeerIdentity::from_pubkey_full(Identity::generate().pubkey_full());
    let addr = *identity.node_addr();
    node.peers.raw().insert(
        addr,
        ActivePeer::new(identity, LinkId::new(link), last_seen_ms),
    );
    addr
}

/// The `connectivity` string a `show_peers` response gives the peer at `addr`.
fn connectivity_of(peers: &serde_json::Value, addr: &NodeAddr) -> String {
    let addr_hex = hex::encode(addr.as_bytes());
    peers["peers"]
        .as_array()
        .expect("show_peers returns a peers array")
        .iter()
        .find(|row| row["node_addr"] == addr_hex.as_str())
        .and_then(|row| row["connectivity"].as_str())
        .expect("show_peers lists the peer with a connectivity string")
        .to_string()
}

/// Render `show_peers` on the loop, then publish a tick and render it again
/// from the snapshot the control socket serves.
fn show_peers_both_renders(node: &mut Node) -> [(&'static str, serde_json::Value); 2] {
    let on_loop = crate::control::queries::show_peers(node);
    node.record_stats_history();
    let off_loop = crate::control::queries::show_peers_from_handle(&node.control_read_handle());
    [("on-loop", on_loop), ("snapshot", off_loop)]
}

/// `show_peers` reports a peer silent for longer than the heartbeat interval
/// as `stale`, and a peer heard from just now as `connected`, on both the
/// on-loop render and the tick-published snapshot render.
#[test]
fn show_peers_reports_a_peer_idle_past_the_heartbeat_interval_as_stale() {
    let mut node = make_node();
    let interval_ms = node.config().node.heartbeat_interval_secs * 1000;
    assert_eq!(interval_ms, 10_000, "the default heartbeat interval");
    let now = Node::now_ms();
    let fresh = insert_peer_last_seen_at(&mut node, 1, now);
    let idle = insert_peer_last_seen_at(&mut node, 2, now - interval_ms - 5_000);

    for (render, peers) in show_peers_both_renders(&mut node) {
        assert_eq!(
            connectivity_of(&peers, &idle),
            "stale",
            "{render} render, peer silent for 15 s"
        );
        assert_eq!(
            connectivity_of(&peers, &fresh),
            "connected",
            "{render} render, peer heard from just now"
        );
    }
}

/// The `stale` threshold is the configured heartbeat interval rather than a
/// fixed ten seconds: with a 30 s interval a peer silent for 15 s still reads
/// `connected`, and one silent for 35 s reads `stale`.
#[test]
fn show_peers_stale_threshold_follows_the_configured_heartbeat_interval() {
    let mut node = make_node();
    set_heartbeat_interval(&mut node, 30);
    let now = Node::now_ms();
    let quiet = insert_peer_last_seen_at(&mut node, 1, now - 15_000);
    let idle = insert_peer_last_seen_at(&mut node, 2, now - 35_000);

    for (render, peers) in show_peers_both_renders(&mut node) {
        assert_eq!(
            connectivity_of(&peers, &idle),
            "stale",
            "{render} render, peer silent for 35 s"
        );
        assert_eq!(
            connectivity_of(&peers, &quiet),
            "connected",
            "{render} render, peer silent for 15 s"
        );
    }
}

/// The derived connectivity changes at the heartbeat interval exactly: a peer
/// silent for the whole interval still reads `connected`, and one millisecond
/// more reads `stale`. A zero interval is floored at one second, the floor the
/// discovery re-dial gate applies.
#[test]
fn peer_connectivity_turns_stale_one_millisecond_past_the_heartbeat_interval() {
    let mut node = make_node();
    let seen = 1_000_000;
    let addr = insert_peer_last_seen_at(&mut node, 1, seen);
    let at = |node: &Node, now_ms: u64| {
        let peer = node.get_peer(&addr).expect("the peer was inserted");
        node.peer_connectivity(peer, now_ms)
    };

    assert_eq!(at(&node, seen + 10_000), ConnectivityState::Connected);
    assert_eq!(at(&node, seen + 10_001), ConnectivityState::Stale);

    set_heartbeat_interval(&mut node, 0);
    assert_eq!(at(&node, seen + 1_000), ConnectivityState::Connected);
    assert_eq!(at(&node, seen + 1_001), ConnectivityState::Stale);
}

/// `show_transports` served off the rx loop reports the transport counters
/// as they are now, not as the last tick published them: a counter that
/// moves after the publish shows up without another tick, in the same
/// fields and shape the on-loop render gives.
#[tokio::test]
async fn show_transports_off_loop_reports_counters_that_moved_since_the_last_tick() {
    use crate::config::{TcpConfig, UdpConfig};
    use crate::control::queries::{show_transports, show_transports_from_handle};
    use crate::transport::tcp::TcpTransport;
    use crate::transport::udp::UdpTransport;

    let mut node = make_node();
    let (tx, _rx) = packet_channel(16);
    let udp_cfg = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut udp = UdpTransport::new(TransportId::new(1), None, udp_cfg, tx.clone());
    udp.start_async().await.unwrap();
    let udp_stats = udp.stats().clone();
    let tcp_cfg = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut tcp = TcpTransport::new(TransportId::new(2), None, tcp_cfg, tx);
    tcp.start_async().await.unwrap();
    let tcp_stats = tcp.stats().clone();
    node.transports
        .insert(TransportId::new(1), TransportHandle::Udp(udp));
    node.transports
        .insert(TransportId::new(2), TransportHandle::Tcp(tcp));

    // One tick publishes the transport rows.
    node.record_stats_history();
    let handle = node.control_read_handle();
    let published = std::sync::Arc::clone(&*handle.entities());
    let row = |v: &serde_json::Value, id: u32| {
        v["transports"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["transport_id"] == id)
            .unwrap_or_else(|| panic!("no row for transport {id}: {v}"))
            .clone()
    };
    let before = show_transports_from_handle(&handle);
    assert_eq!(row(&before, 1)["stats"]["packets_recv"], 0);
    assert_eq!(row(&before, 2)["stats"]["connect_timeouts"], 0);

    // The counters move; no tick runs.
    for _ in 0..3 {
        udp_stats.record_recv(100);
    }
    tcp_stats.record_connect_timeout();
    tcp_stats.record_connect_refused();

    let after = show_transports_from_handle(&handle);
    assert!(
        std::sync::Arc::ptr_eq(&published, &handle.entities()),
        "precondition: nothing republished the snapshot"
    );
    let udp_row = row(&after, 1);
    let tcp_row = row(&after, 2);
    assert_eq!(
        udp_row["stats"]["packets_recv"], 3,
        "off-loop show_transports did not see the UDP counter move"
    );
    assert_eq!(udp_row["stats"]["bytes_recv"], 300);
    assert_eq!(
        tcp_row["stats"]["connect_timeouts"], 1,
        "off-loop show_transports did not see the TCP counter move"
    );
    assert_eq!(tcp_row["stats"]["connect_refused"], 1);

    // Same fields and shape as before: each block is its stats snapshot
    // serialized whole, and the whole render matches the on-loop one.
    assert_eq!(
        udp_row["stats"],
        serde_json::to_value(udp_stats.snapshot()).unwrap()
    );
    assert_eq!(
        tcp_row["stats"],
        serde_json::to_value(tcp_stats.snapshot()).unwrap()
    );
    assert_eq!(after, show_transports(&node));
    let keys = |v: &serde_json::Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(keys(&udp_row), keys(&row(&before, 1)));
    assert_eq!(keys(&tcp_row["stats"]), keys(&row(&before, 2)["stats"]));

    for (_, t) in node.transports.iter_mut() {
        t.stop().await.ok();
    }
}

/// Render `show_sessions` on the loop, then publish a tick and render it
/// again from the snapshot the control socket serves.
fn show_sessions_both_renders(node: &mut Node) -> [(&'static str, serde_json::Value); 2] {
    let on_loop = crate::control::queries::show_sessions(node);
    node.record_stats_history();
    let off_loop = crate::control::queries::show_sessions_from_handle(&node.control_read_handle());
    [("on-loop", on_loop), ("snapshot", off_loop)]
}

/// The `show_sessions` row of the session with `addr`.
fn session_row<'a>(sessions: &'a serde_json::Value, addr: &NodeAddr) -> &'a serde_json::Value {
    let addr_hex = hex::encode(addr.as_bytes());
    sessions["sessions"]
        .as_array()
        .expect("show_sessions returns a sessions array")
        .iter()
        .find(|row| row["remote_addr"] == addr_hex.as_str())
        .unwrap_or_else(|| panic!("show_sessions lists no session with {addr_hex}: {sessions}"))
}

/// A session whose peer no handshake has proven is reported with no `npub`
/// and with `identity: "unproven"`, on both renderings: one a setup claiming
/// an address opened, which used to report this node's own key, and one this
/// node opened, which used to report the key it dialed even though nothing
/// had answered for it. An established session reports its peer's key and
/// `identity: "proven"`.
#[test]
fn unproved_inbound_session_is_shown_without_npub_and_with_a_status() {
    use crate::node::session::{SessionEntry, session_at};

    let mut node = make_node();
    let keypair = node.identity().keypair();

    let claimed = *Identity::generate().node_addr();
    node.sessions.insert(
        claimed,
        SessionEntry::answering_for_test(claimed, keypair, session_at(1000)),
    );

    let dialed = Identity::generate();
    let dialed_addr = *dialed.node_addr();
    node.register_identity(dialed_addr, dialed.pubkey_full());
    node.sessions.insert(
        dialed_addr,
        SessionEntry::opened_for_test(&dialed.pubkey_full(), keypair, session_at(1000)),
    );

    let proven = Identity::generate();
    let proven_addr = *proven.node_addr();
    let session = super::session::make_noise_session(node.identity(), &proven);
    node.sessions.insert(
        proven_addr,
        SessionEntry::keyed(proven_addr, session, session_at(1000), true),
    );

    for (render, sessions) in show_sessions_both_renders(&mut node) {
        for (what, addr) in [("inbound", claimed), ("outbound", dialed_addr)] {
            let row = session_row(&sessions, &addr);
            assert_eq!(
                row.get("npub"),
                None,
                "{render} render, unproved {what} session must carry no npub"
            );
            assert_eq!(
                row["identity"], "unproven",
                "{render} render, unproved {what} session status"
            );
        }
        let row = session_row(&sessions, &proven_addr);
        assert_eq!(
            row["npub"],
            proven.npub().as_str(),
            "{render} render, established session reports its peer's key"
        );
        assert_eq!(
            row["identity"], "proven",
            "{render} render, established session status"
        );
    }
}

/// What `connect` does with another address of a live peer B at A, given
/// A's and B's configurations, and with B first made capable at A when
/// `capable`. Returns the response, whether A started a handshake leg
/// toward B, whether A's link to B changed, and the sources A then holds
/// the address from as a candidate, with the path A holds there, if any.
async fn connect_live_alternate(
    a: Config,
    b: Config,
    capable: bool,
) -> (
    serde_json::Value,
    bool,
    bool,
    Option<fips_core::proto::path::Sources>,
    Option<fips_core::proto::path::PathState>,
) {
    use super::paths::{capable_at, sources_at, state_at};
    use super::rekey_parity::{linked_pair, pump};

    let mut nodes = linked_pair(a, b).await;
    let b_addr = *nodes[1].node.node_addr();
    let t1 = nodes[0].transport_id;
    if capable {
        let q = add_loopback_alias(&nodes[1].addr, nodes[1].transport_id);
        nodes[0].node.offer_path(&b_addr, t1, q).await;
        pump(&mut nodes).await;
    }
    assert_eq!(
        capable_at(&nodes[0], &b_addr),
        capable,
        "precondition: B's capability at A"
    );
    let alternate = add_loopback_alias(&nodes[1].addr, nodes[1].transport_id);
    let before = link_view(&nodes[0], &b_addr);
    let b_npub = nodes[1].node.npub();
    let data = nodes[0]
        .node
        .api_connect(&b_npub, &alternate.to_string(), "loopback")
        .await
        .expect("api_connect to a live peer is not an error");
    let dialled = outbound_leg_count(&nodes[0].node, &b_addr) > 0;
    let moved = link_view(&nodes[0], &b_addr) != before;
    let sources = sources_at(&nodes[0], &b_addr, t1, &alternate);
    let state = state_at(&nodes[0], &b_addr, t1, &alternate);
    cleanup_nodes(&mut nodes).await;
    (data, dialled, moved, sources, state)
}

/// With multipath enabled, `connect` naming a new address of a live peer
/// that has shown it implements multipath holds the address as a path
/// candidate from the operator's request, dials nothing, leaves the link
/// where it is, and says so; the pair is admitted as a path at once.
/// Mutation: reply as a node without multipath does for a capable peer.
#[tokio::test]
async fn test_api_connect_to_a_live_capable_peer_holds_a_new_address_as_a_path_candidate() {
    use super::paths::enabled;
    let (data, dialled, moved, sources, state) =
        connect_live_alternate(enabled(), enabled(), true).await;
    assert_eq!(data["refreshed"], false);
    assert_eq!(
        data["detail"], "peer live, address held as a path candidate",
        "the response says the address is held as a path candidate"
    );
    assert!(!dialled, "no handshake leg toward a live peer");
    assert!(!moved, "the link is unchanged");
    assert!(
        sources.is_some_and(|s| s.has(fips_core::proto::path::Source::Request)),
        "the address is a candidate from the request: {sources:?}"
    );
    assert_eq!(
        state,
        Some(fips_core::proto::path::PathState::Probing),
        "the address is admitted as a path and probed"
    );
}

/// Plant on `node` an outbound leg to `peer` at (`transport`, `addr`), started
/// by a dial of `origin` at `dial_ms` and still unanswered, with its
/// handshake timeout due 30 s later. Returns the leg's link.
fn plant_lost_dial(
    node: &mut Node,
    peer: PeerIdentity,
    transport: TransportId,
    addr: &TransportAddr,
    origin: crate::peer::handshake::DialOrigin,
    dial_ms: u64,
) -> LinkId {
    use crate::peer::handshake::Handshake;
    use crate::proto::fmp::LegStamp;

    let link_id = node.allocate_link_id();
    let mut conn = outbound_leg(link_id, peer, dial_ms);
    let our_lease = fips_core::proto::rekey::allocate(&mut node.index_allocator).unwrap();
    let _ = conn
        .start_handshake(
            node.identity().keypair(),
            node.startup_epoch(),
            LegStamp::at(dial_ms),
        )
        .unwrap();
    let mut machine = Handshake::new_outbound(link_id, peer, LegStamp::at(dial_ms));
    machine.set_dial_origin(origin);
    let index = our_lease.index();
    let _ = machine.set_conn_our_index(our_lease);
    machine.set_conn_transport_id(transport);
    machine.set_conn_source_addr(addr.clone());
    machine.set_leg(conn.take_leg().unwrap());
    node.handshakes.raw().insert(link_id, machine);
    node.links.open(
        &mut node.core,
        crate::transport::Link::connectionless(
            link_id,
            transport,
            addr.clone(),
            fips_core::transport::LinkDirection::Outbound,
            std::time::Duration::from_millis(100),
        ),
    );
    node.plant_dial_at((transport, index), link_id, None);
    link_id
}

/// Link A and B with multipath enabled and B capable at A, let a dial of
/// `origin` from A to B at another address time out, and return the
/// candidate sources A then holds for that address.
async fn lost_dial_sources(
    origin: crate::peer::handshake::DialOrigin,
) -> Option<fips_core::proto::path::Sources> {
    use super::paths::{capable_at, enabled, sources_at};
    use super::rekey_parity::{linked_pair, pump};

    let mut nodes = linked_pair(enabled(), enabled()).await;
    let b_addr = *nodes[1].node.node_addr();
    let t1 = nodes[0].transport_id;
    let q = add_loopback_alias(&nodes[1].addr, nodes[1].transport_id);
    nodes[0].node.offer_path(&b_addr, t1, q).await;
    pump(&mut nodes).await;
    assert!(capable_at(&nodes[0], &b_addr), "precondition: B is capable");
    assert!(
        nodes[0].node.active_peer_link_is_live(&b_addr),
        "precondition: B is live at A"
    );

    // A's dial to B at another address, still unanswered: the leg that
    // lost the race.
    let lost = add_loopback_alias(&nodes[1].addr, nodes[1].transport_id);
    let b_identity = PeerIdentity::from_npub(&nodes[1].node.npub()).unwrap();
    let dial_ms = 1000u64;
    let link_id = plant_lost_dial(&mut nodes[0].node, b_identity, t1, &lost, origin, dial_ms);
    assert!(
        sources_at(&nodes[0], &b_addr, t1, &lost).is_none(),
        "precondition: the address is no candidate yet"
    );

    nodes[0].node.drive_peer_timers(dial_ms + 100_000).await;

    assert!(
        !nodes[0].node.handshakes.contains_key(&link_id),
        "the timed-out leg is reaped"
    );
    let sources = sources_at(&nodes[0], &b_addr, t1, &lost);
    cleanup_nodes(&mut nodes).await;
    sources
}

/// With multipath enabled, a dial to a peer that times out after the peer
/// came up on another link — it raced a sibling dial and lost — leaves its
/// address held as a path candidate, as a connect request for the live
/// peer would, instead of dropping it with the dial.
/// Mutation: drop the address with the timed-out dial.
#[tokio::test]
async fn a_dial_that_times_out_after_its_peer_came_up_elsewhere_leaves_a_path_candidate() {
    let sources = lost_dial_sources(crate::peer::handshake::DialOrigin::Addressed).await;
    assert!(
        sources.is_some_and(|s| s.has(fips_core::proto::path::Source::Request)),
        "the lost dial's address is held as a candidate: {sources:?}"
    );
}

/// The address of a lost dial an mDNS advert started is held as a local
/// discovery candidate, not as a connect request.
/// Mutation: hold every lost dial's address as a connect request.
#[tokio::test]
async fn a_lost_mdns_advert_dial_leaves_its_address_as_a_discovery_candidate() {
    let sources = lost_dial_sources(crate::peer::handshake::DialOrigin::MdnsAdvert).await;
    assert!(
        sources.is_some_and(|s| s.has(fips_core::proto::path::Source::Discovery)),
        "the lost mDNS dial's address is held as a discovery candidate: {sources:?}"
    );
}

/// A lost dial a transport neighbour's key claim started leaves no
/// candidate: the neighbour is offered again while it stays.
/// Mutation: hold a neighbour-claim dial's address too.
#[tokio::test]
async fn a_lost_neighbour_claim_dial_leaves_no_path_candidate() {
    let sources = lost_dial_sources(crate::peer::handshake::DialOrigin::NeighbourClaim).await;
    assert!(
        sources.is_none(),
        "the lost neighbour-claim dial's address is not held: {sources:?}"
    );
}

/// With multipath enabled, `connect` naming a new address of a live peer
/// not known to implement multipath keeps the reply a node without
/// multipath gives; the address is held as a candidate, which opens
/// capability probing, and nothing is dialled.
#[tokio::test]
async fn test_api_connect_to_a_live_peer_not_known_capable_keeps_masters_reply() {
    use super::paths::{disabled, enabled};
    let (data, dialled, moved, sources, state) =
        connect_live_alternate(enabled(), disabled(), false).await;
    assert_eq!(data["refreshed"], false);
    assert_eq!(data["detail"], "peer live, not dialled");
    assert!(!dialled && !moved);
    assert!(
        sources.is_some_and(|s| s.has(fips_core::proto::path::Source::Request)),
        "the address is held as a candidate: {sources:?}"
    );
    assert_eq!(state, None, "no path for a peer not known to be capable");
}

/// With multipath disabled, `connect` to a live peer gives the reply it
/// always gave, and holds nothing.
#[tokio::test]
async fn test_api_connect_with_multipath_off_keeps_masters_reply() {
    use super::paths::disabled;
    let (data, dialled, moved, sources, state) =
        connect_live_alternate(disabled(), disabled(), false).await;
    assert_eq!(data["refreshed"], false);
    assert_eq!(data["detail"], "peer live, not dialled");
    assert!(!dialled && !moved);
    assert_eq!(sources, None);
    assert_eq!(state, None);
}

/// The next line a `subscribe` stream sends, within two seconds.
async fn next_event<R>(lines: &mut R) -> serde_json::Value
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut line = String::new();
    let read = tokio::io::AsyncBufReadExt::read_line(lines, &mut line);
    tokio::time::timeout(std::time::Duration::from_secs(2), read)
        .await
        .expect("no event arrived")
        .unwrap();
    serde_json::from_str(&line).unwrap()
}

/// A `subscribe` stream over `handle` for `params`, counting its renders.
struct Counted {
    lines: tokio::io::BufReader<tokio::io::DuplexStream>,
    renders: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<crate::control::subscribe::End>,
}

impl Counted {
    fn start(
        handle: &crate::control::read_handle::ControlReadHandle,
        params: serde_json::Value,
    ) -> Self {
        use crate::control::subscribe::{Subscription, render, stream};
        use std::sync::atomic::Ordering;

        let subscription = Subscription::parse(Some(&params)).unwrap();
        let wake = subscription.wake(handle.published());
        let (client, mut server) = tokio::io::duplex(1024 * 1024);
        let rendered = handle.clone();
        let renders = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = renders.clone();
        let task = tokio::spawn(async move {
            stream(
                &mut server,
                &subscription,
                move |topic| {
                    counted.fetch_add(1, Ordering::SeqCst);
                    render(&rendered, topic)
                },
                wake,
                std::future::pending(),
            )
            .await
        });
        Self {
            lines: tokio::io::BufReader::new(client),
            renders,
            task,
        }
    }

    fn renders(&self) -> usize {
        self.renders.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The next event, within two seconds.
    async fn next(&mut self) -> serde_json::Value {
        next_event(&mut self.lines).await
    }

    /// Whether no event arrives within `ms`.
    async fn quiet_for(&mut self, ms: u64) -> bool {
        let mut line = String::new();
        let read = tokio::io::AsyncBufReadExt::read_line(&mut self.lines, &mut line);
        tokio::time::timeout(std::time::Duration::from_millis(ms), read)
            .await
            .is_err()
    }
}

/// A peer the node gains reaches a `subscribe` stream of `peers` when the
/// tick publishes it, and the update's `data` is what `show_peers` answers.
/// Until the node publishes, the stream renders nothing.
#[tokio::test]
async fn a_subscribed_peers_stream_sends_the_peer_the_node_gains_when_it_publishes() {
    let mut node = make_node();
    let handle = node.control_read_handle();
    let mut stream = Counted::start(
        &handle,
        serde_json::json!({ "topics": ["peers"], "interval_ms": 250 }),
    );

    let first = stream.next().await;
    assert_eq!(first["topic"], "peers");
    assert_eq!(first["data"]["peers"], serde_json::json!([]));

    // A peer the node has not published yet is not rendered, however long
    // the stream waits: it renders on a publish, not on a timer.
    let addr = insert_peer_last_seen_at(&mut node, 1, Node::now_ms());
    assert!(stream.quiet_for(800).await);
    assert_eq!(stream.renders(), 1);

    node.record_stats_history();
    let update = stream.next().await;
    assert_eq!(stream.renders(), 2);
    assert_eq!(update["seq"], 2);
    assert_eq!(update["topic"], "peers");
    assert_eq!(
        update["data"],
        crate::control::queries::show_peers_from_handle(&handle)
    );
    assert_eq!(connectivity_of(&update["data"], &addr), "connected");
    stream.task.abort();
}

/// On a node whose visible state holds still, ticks that publish wake no
/// stream of any topic: nothing renders. A real change still arrives at the
/// next publish.
#[tokio::test]
async fn an_idle_node_publishing_ticks_renders_no_stream_until_something_changes() {
    let mut node = make_node();
    insert_peer_last_seen_at(&mut node, 1, Node::now_ms());
    node.record_stats_history();
    node.record_stats_history();
    let handle = node.control_read_handle();
    let topics: Vec<&str> = crate::control::subscribe::TOPICS
        .iter()
        .map(|topic| topic.name)
        .collect();
    let mut stream = Counted::start(
        &handle,
        serde_json::json!({ "topics": topics, "interval_ms": 250 }),
    );
    for _ in &topics {
        assert_eq!(stream.next().await["event"], "update");
    }
    assert_eq!(stream.renders(), topics.len());

    // Ticks with a peer heard from again: only volatile fields move.
    for _ in 0..5 {
        node.peers
            .raw()
            .values_mut()
            .for_each(|peer| peer.touch(Node::now_ms()));
        node.record_stats_history();
        assert!(stream.quiet_for(100).await);
    }
    assert_eq!(stream.renders(), topics.len());

    // A peer joins: the streams wake at that publish and send it.
    insert_peer_last_seen_at(&mut node, 2, Node::now_ms());
    node.record_stats_history();
    let mut sent = Vec::new();
    while !sent.contains(&"peers".to_string()) {
        let event = stream.next().await;
        sent.push(event["topic"].as_str().unwrap().to_string());
    }
    assert!(stream.renders() > topics.len());
    stream.task.abort();
}

/// A stream that selected a counter wakes on every publish and sends the
/// counter's changes; a stream of the same topic without the selection
/// sends nothing for them.
#[tokio::test]
async fn a_selected_counter_is_sent_when_it_changes_and_an_unselected_one_is_not() {
    let mut node = make_node();
    // The first publish replaces the empty cells the node starts with.
    node.record_stats_history();
    let handle = node.control_read_handle();
    let mut selected = Counted::start(
        &handle,
        serde_json::json!({ "topics": [{ "topic": "metrics", "fields": ["forwarding"] }] }),
    );
    let mut plain = Counted::start(&handle, serde_json::json!({ "topics": ["metrics"] }));
    let first = selected.next().await;
    assert_eq!(first["data"]["forwarding"]["received_packets"], 0);
    plain.next().await;

    node.metrics().forwarding.received_packets.inc();
    node.record_stats_history();
    let update = selected.next().await;
    assert_eq!(update["data"]["forwarding"]["received_packets"], 1);
    assert!(plain.quiet_for(300).await);
    assert_eq!(plain.renders(), 1);
    selected.task.abort();
    plain.task.abort();
}
