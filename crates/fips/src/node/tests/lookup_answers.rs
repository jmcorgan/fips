//! What an answer to one of this node's own lookups changes beyond the
//! route: the coordinate warmup of a session already open to the target, and
//! the key cache, which only such an answer reads.
//!
//! Loopback nodes only, whose delivery is synchronous: a test moves packets
//! one hop per pass and waits for none on a clock.

use super::discovery::{
    drain_tun, forged_response, insert_filter_peer, install_tun_channel, lookup_request_payload,
    signed_response_body,
};
use super::host_link::install_initiating;
use super::session::{build_ipv6_packet, session_with_its_route_lost};
use super::spanning_tree::{
    TestNode, cleanup_nodes, process_available_packets, run_tree_test, verify_tree_convergence,
};
use super::*;
use crate::proto::probe::LookupOutcomeKind;
use crate::proto::stp::TreeCoordinate;
use crate::testutil::{capture_logs_scoped, log_field};

/// The line the node logs when an answer re-arms a session's warmup.
const REARMED: &str = "Reset coords warmup after discovery for existing session";

/// Pass packets until a pass moves none.
async fn settle(nodes: &mut [TestNode]) {
    for _ in 0..50 {
        if process_available_packets(nodes).await == 0 {
            return;
        }
    }
    panic!("the packets did not run out in 50 passes");
}

/// The frames `node`'s session to `dest` still sends with coordinates.
fn warmup(node: &Node, dest: &NodeAddr) -> u8 {
    node.get_session(dest)
        .expect("a session to the target")
        .coords_warmup_remaining()
}

/// Spend `node`'s warmup on its session to `dest`, as frames sent with
/// coordinates do.
fn spend_warmup(node: &mut Node, dest: &NodeAddr) {
    assert!(
        node.config().node.session.coords_warmup_packets > 1,
        "precondition: a re-armed warmup differs from a spent one, and from one frame less"
    );
    node.get_session_mut(dest)
        .expect("precondition: a session to the target")
        .set_coords_warmup_remaining(0);
}

/// The answer to a lookup says the route to its target may have changed, so
/// the transit nodes on it may not hold the target's coordinates. The next
/// frames of a session already open to the target carry them again.
#[tokio::test]
async fn an_answer_to_a_lookup_rearms_the_coords_warmup_of_the_session_open_to_its_target() {
    let (mut nodes, target) = session_with_its_route_lost(false).await;
    settle(&mut nodes).await;
    spend_warmup(&mut nodes[0].node, &target);
    let full = nodes[0].node.config().node.session.coords_warmup_packets;
    let accepted = nodes[0].node.metrics().lookup.resp_accepted.get();
    let (logs, guard) = capture_logs_scoped();

    let outcome = nodes[0].node.maybe_initiate_lookup(&target).await;
    assert_eq!(outcome.kind(), LookupOutcomeKind::Sent, "precondition");
    assert_eq!(
        warmup(&nodes[0].node, &target),
        0,
        "precondition: asking alone re-arms nothing"
    );
    settle(&mut nodes).await;
    drop(guard);

    assert_eq!(
        nodes[0].node.metrics().lookup.resp_accepted.get(),
        accepted + 1,
        "precondition: the target's answer was accepted"
    );
    assert_eq!(
        warmup(&nodes[0].node, &target),
        full,
        "defect: the answer must re-arm the session's coordinate warmup"
    );
    let lines = logs.lines_with(REARMED);
    assert_eq!(lines.len(), 1, "logged once: {lines:?}");
    assert_eq!(
        log_field(&lines[0], "warmup_packets"),
        Some(full.to_string().as_str())
    );
    cleanup_nodes(&mut nodes).await;
}

/// The route is cached and the warmup re-armed before the packets held for
/// the lookup go out, so the first of them carries the coordinates.
#[tokio::test]
async fn the_warmup_is_rearmed_before_the_packet_held_for_the_lookup_is_sent() {
    let (mut nodes, target) = session_with_its_route_lost(false).await;
    settle(&mut nodes).await;
    let origin = *nodes[0].node.node_addr();
    let host = install_tun_channel(&mut nodes[0].node);
    let (_outbound, at_target) = nodes[2].node.enable_app_owned_tun();
    spend_warmup(&mut nodes[0].node, &target);
    let full = nodes[0].node.config().node.session.coords_warmup_packets;
    let ipv6 = fips_core::identity::Ipv6Address::from_node_addr;
    let packet = build_ipv6_packet(&ipv6(&origin), &ipv6(&target), b"held for the lookup");

    nodes[0].node.handle_tun_outbound(packet.clone()).await;
    assert_eq!(
        nodes[0].node.pending_tun_total_packets(),
        1,
        "precondition: the packet is held behind the lookup its failed send started"
    );
    settle(&mut nodes).await;

    assert_eq!(
        drain_tun(&at_target),
        vec![packet],
        "the held packet reaches the target"
    );
    assert!(drain_tun(&host).is_empty(), "and is not answered here");
    assert_eq!(
        warmup(&nodes[0].node, &target),
        full - 1,
        "defect: the held packet must go out after the warmup is re-armed, and spend one frame of it"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A session whose handshake is still running sends no data frame, and sets
/// its own warmup when it establishes, so an answer leaves it alone.
#[tokio::test]
async fn an_answer_leaves_the_warmup_of_a_session_still_opening_alone() {
    let mut node = make_node();
    let target = Identity::generate();
    let addr = *target.node_addr();
    node.register_identity(addr, target.pubkey_full());
    let peer = insert_filter_peer(&mut node, &[addr], true);
    install_initiating(&mut node, &target);
    assert_eq!(warmup(&node, &addr), 0, "precondition: no warmup set yet");
    assert_eq!(
        node.maybe_initiate_lookup(&addr).await.kind(),
        LookupOutcomeKind::Sent,
        "precondition"
    );
    let id = node.lookup.pending_lookups[&addr].ids[0];
    let coords = TreeCoordinate::from_addrs(vec![addr, make_node_addr(0xF0)]).unwrap();
    let (logs, guard) = capture_logs_scoped();

    node.handle_lookup_response(&peer, &signed_response_body(&target, id, &coords))
        .await;
    drop(guard);

    assert_eq!(
        node.metrics().lookup.resp_accepted.get(),
        1,
        "precondition: the answer was accepted"
    );
    assert_eq!(
        warmup(&node, &addr),
        0,
        "defect: an answer must not set the warmup of a session that is not established"
    );
    assert!(logs.lines_with(REARMED).is_empty());
}

/// When `node`'s cached key for `addr` was last used, in Unix milliseconds.
fn last_used(node: &Node, addr: &NodeAddr) -> u64 {
    node.identity_cache_iter()
        .find(|(held, _, _)| *held == addr)
        .map(|(_, _, used)| used)
        .expect("the key is cached")
}

/// Reading a key marks it as used, which decides which key a full cache
/// drops. The node that asked reads the target's key to check the answer; a
/// node that only relays the answer checks nothing and must not read it.
#[tokio::test]
async fn an_answer_marks_the_targets_key_as_used_at_the_node_that_asked_and_not_at_the_relay() {
    let mut nodes = run_tree_test(3, &[(0, 1), (1, 2)], false).await;
    verify_tree_convergence(&nodes);
    settle(&mut nodes).await;
    let target = *nodes[2].node.node_addr();
    let key = nodes[2].node.identity().pubkey_full();
    for tn in &mut nodes[..2] {
        tn.node.register_identity(target, key);
    }
    let before = [0, 1].map(|i: usize| last_used(&nodes[i].node, &target));
    let relayed = nodes[1].node.metrics().lookup.resp_forwarded.get();
    crate::time::step_wall(60_000);

    let outcome = nodes[0].node.maybe_initiate_lookup(&target).await;
    assert_eq!(outcome.kind(), LookupOutcomeKind::Sent, "precondition");
    settle(&mut nodes).await;

    assert_eq!(
        nodes[1].node.metrics().lookup.resp_forwarded.get(),
        relayed + 1,
        "precondition: the middle node relayed the answer"
    );
    assert_eq!(
        nodes[0].node.metrics().lookup.resp_accepted.get(),
        1,
        "precondition: the asking node accepted it"
    );
    assert_eq!(
        last_used(&nodes[1].node, &target),
        before[1],
        "defect: relaying an answer must not mark the target's key as used"
    );
    assert!(
        last_used(&nodes[0].node, &target) >= before[0] + 60_000,
        "checking the answer marks the key as used"
    );
    cleanup_nodes(&mut nodes).await;
}

/// Every way a response can fail to be the answer to a question of this
/// node's is decided before the target's key is read, so a peer cannot keep
/// a key in the cache, or push another out, with responses nobody asked for.
#[tokio::test]
async fn a_response_that_answers_no_question_of_ours_does_not_touch_the_key_cache() {
    let mut node = make_node();
    let target = Identity::generate();
    let addr = *target.node_addr();
    node.register_identity(addr, target.pubkey_full());
    let used = last_used(&node, &addr);
    let peer = insert_filter_peer(&mut node, &[addr], true);
    let upstream = make_node_addr(0xAA);
    let coords = TreeCoordinate::from_addrs(vec![addr, make_node_addr(0xF0)]).unwrap();
    let body = signed_response_body(&target, 0x5150, &coords);
    crate::time::step_wall(60_000);
    let counts = |node: &Node| {
        let lookup = &node.metrics().lookup;
        (
            lookup.resp_received.get(),
            lookup.resp_forwarded.get(),
            lookup.resp_unsolicited.get(),
        )
    };

    // Nothing was asked, by this node or through it.
    node.handle_lookup_response(&peer, &body).await;
    assert_eq!(counts(&node), (1, 0, 1), "precondition: unsolicited");
    assert_eq!(last_used(&node, &addr), used, "defect: unsolicited");

    // This node passed the request on to `peer`, so only `peer` may answer.
    node.handle_lookup_request(&upstream, &lookup_request_payload(0x5150, &addr))
        .await;
    node.handle_lookup_response(&make_node_addr(0xBB), &body)
        .await;
    assert_eq!(counts(&node), (2, 0, 1), "precondition: not eligible");
    assert_eq!(last_used(&node, &addr), used, "defect: not eligible");
    node.handle_lookup_response(&peer, &body).await;
    assert_eq!(counts(&node), (3, 1, 1), "precondition: relayed");
    assert_eq!(last_used(&node, &addr), used, "defect: relayed");
    node.handle_lookup_response(&peer, &body).await;
    assert_eq!(counts(&node), (4, 1, 1), "precondition: already relayed");
    assert_eq!(last_used(&node, &addr), used, "defect: already relayed");

    assert_eq!(
        node.maybe_initiate_lookup(&addr).await.kind(),
        LookupOutcomeKind::Sent,
        "precondition"
    );
    assert_eq!(last_used(&node, &addr), used, "asking reads no key");
    let id = node.lookup.pending_lookups[&addr].ids[0];

    // The target is being looked up, but this is no answer to that request.
    node.handle_lookup_response(&peer, &signed_response_body(&target, id ^ 1, &coords))
        .await;
    assert_eq!(counts(&node), (5, 1, 2), "precondition: a wrong id");
    assert_eq!(last_used(&node, &addr), used, "defect: a wrong id");

    // The answer to this node's own question reads the key.
    node.handle_lookup_response(&peer, &signed_response_body(&target, id, &coords))
        .await;
    assert_eq!(node.metrics().lookup.resp_accepted.get(), 1);
    assert!(
        last_used(&node, &addr) >= used + 60_000,
        "checking the answer marks the key as used"
    );
}

/// A response with the id of this node's own request is checked against the
/// target's key, and reading the key for that marks it as used whether or
/// not the proof holds. A proof that fails changes nothing else.
#[tokio::test]
async fn a_forged_answer_to_our_own_lookup_marks_the_targets_key_as_used_and_is_not_accepted() {
    let mut node = make_node();
    let target = Identity::generate();
    let addr = *target.node_addr();
    node.register_identity(addr, target.pubkey_full());
    let used = last_used(&node, &addr);
    let peer = insert_filter_peer(&mut node, &[addr], true);
    assert_eq!(
        node.maybe_initiate_lookup(&addr).await.kind(),
        LookupOutcomeKind::Sent,
        "precondition"
    );
    let id = node.lookup.pending_lookups[&addr].ids[0];
    crate::time::step_wall(60_000);

    let forged = forged_response(&Identity::generate(), id, &addr);
    node.handle_lookup_response(&peer, &forged[1..]).await;

    let lookup = &node.metrics().lookup;
    assert_eq!(
        (lookup.resp_proof_failed.get(), lookup.resp_accepted.get()),
        (1, 0),
        "precondition: the proof was checked and failed"
    );
    assert!(
        last_used(&node, &addr) >= used + 60_000,
        "defect: a check that fails must mark the key as used too"
    );
    assert!(
        node.lookup.pending_lookups.contains_key(&addr)
            && !node.coord_cache().contains(&addr, Node::route_now()),
        "defect: a forged answer must leave the lookup open and cache nothing"
    );
}
