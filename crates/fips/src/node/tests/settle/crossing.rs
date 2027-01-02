//! Crossed dials and a dialer's second dial: which session and which link
//! each end is left on.
//!
//! - Crossed TCP dials between two real TCP nodes on 127.0.0.1: one working
//!   session on one connection; the smaller node held on the link it
//!   dialed, and its redial after a drop, with a control that redials after
//!   a single dial and a run that rewrites the record and redials.
//! - Crossed loopback dials won on another transport or from another
//!   address: the smaller node holds the peer at the pair the winning msg2
//!   came from, and the result is coherent by the audit.
//! - A dialer's second msg1 reaching the responder more than 1 s after its
//!   first: in order, on another transport, with the dialer left on its
//!   second dial's link, and with the second msg2 reaching the dialer first,
//!   which splits the pair until link-dead drops both ends and the dialer
//!   redials (accepted behaviour, for both address orders, by the heartbeat
//!   check and by the audit), with the control that a working pair run past
//!   the link-dead timeout the same way keeps its session.
//! - A move holds the link it dialed: at the address dialed, with the msg2's
//!   pair a path of it; and a second dial answered after a crossing ends
//!   the pin.
//! - A TCP crossing whose one msg1 reaches the other node inside its connect
//!   window: no move runs, and both ends keep the handshake that completed
//!   first.
//! - A larger node's dial on a quiet peer's aged link, which the peer set
//!   up: the peer is left holding a responder pending the larger node
//!   cannot adopt. While it is held the larger node's rekeys are refused
//!   and the peer starts none, and the pair keeps its one session, which
//!   carries traffic, so no split forms for link-dead to end. The pending's
//!   hold retires it, and a rekey of either end then completes.
//! - Two msg1s of one node read before either answer: a rekey's beside the
//!   node's own dial's, in both read orders, and two dials' of a node that
//!   dropped the peer, with the answers read in reverse. The peer answers
//!   the first and refuses the second, so both ends are left on the one
//!   session the node can have read an answer for.
//! - A crossed msg1 read past the heard floor on the same transport, and a
//!   larger node's dial on the aged link after the smaller node's rekey:
//!   each splits the pair until link-dead drops both ends, and a redial
//!   then leaves one session (accepted behaviour), with a control inside
//!   the heard floor.
//! - Two dials to one address with no peer held, the first reaped: the
//!   connection the second runs on stays open, on loopback by its record of
//!   closes and on the BLE mock by its pool.
//! - The close rule where a second path of another link holds the pair, with
//!   multipath on: the link a crossing retires, and a path released while its
//!   link lives, each leave the connection open.
//! - The close rule on a roamed link: a larger node's dial at the pair its
//!   peer's one path roamed to, torn down when the peer's own dial wins,
//!   leaves the connection the peer runs on open.
//! - What a move closes of the link it left: on TCP, crossed dials leave the
//!   smaller node holding its dial's connection alone, and the larger reads
//!   the msg2 queued on the closed connection before it ends; on loopback, a
//!   dial still in flight at the left link's pair keeps that connection open.
//!
//! Each test is run once per address order, so each order has its own
//! verdict, and once per setting of `node.path.enabled`: a test's plain name
//! runs multipath off, and its `_with_multipath_on` sibling runs it on, as two
//! tests and not one loop, since a pin that fails in a loop's first pass would
//! never reach the second. Setup checks are marked `precondition:`; the
//! assertion of the behaviour is marked `defect:`. A test of a split's end
//! runs the pair past the link-dead timeout on the test clock, a second at a
//! time with everything sent delivered between steps, and redials from the
//! end it names (`super::outlast`).

use super::super::control::quieten;
use super::super::crossed_dial::{Dial, cross_dials_from, hand, phase};
use super::super::rekey_parity::{
    age_link, cutover, deliver, heartbeat, rekey_config, rekey_to_pending, trigger_age,
};
use super::super::spanning_tree::{
    LOOPBACK_REGISTRY, TestNode, cleanup_nodes, dial_at, drain_all_packets, initiate_handshake,
    make_test_node_with_config, process_available_packets,
};
use super::super::*;
use super::audit::{Breach, assert_coherent, audit};
use super::{
    AGED, alias, assert_split, crossed_tcp, heartbeat_reaches, indices, loopback_node, one_session,
    outlast, pool, pump, received, resolve_connect, ride_out, settled, with_path,
};
use super::{tcp_dial, tcp_pair};
use crate::proto::fmp::wire::{CommonPrefix, PHASE_ESTABLISHED, PHASE_MSG1, PHASE_MSG2};
use crate::proto::link::LinkMessageType;
use crate::transport::TransportHandle;
use crate::transport::loopback::LoopbackTransport;
use fips_core::proto::rekey::Role;
use fips_core::transport::TransportId;

// ---------------------------------------------------------------------------
// Copied private helpers
// ---------------------------------------------------------------------------

/// The transport `tn` holds its peer `peer` on and the peer's current
/// address there. A copy of `crossed_dial::pair`, which is private.
fn pair(tn: &TestNode, peer: &NodeAddr) -> (Option<TransportId>, Option<TransportAddr>) {
    let peer = tn
        .node
        .get_peer(peer)
        .expect("precondition: the node holds the peer");
    (peer.transport_id(), peer.current_addr().cloned())
}

/// Where one end's link to the other sits, and which session it is on. A
/// copy of `control::LinkView`, which is private.
#[derive(Debug, Clone, PartialEq)]
struct LinkView {
    link_id: LinkId,
    transport_id: Option<TransportId>,
    current_addr: Option<TransportAddr>,
    our_index: Option<SessionIndex>,
}

/// Read `tn`'s view of its link to `peer`. A copy of `control::link_view`,
/// which is private.
fn link_view(tn: &TestNode, peer: &NodeAddr) -> LinkView {
    let p = tn
        .node
        .get_peer(peer)
        .expect("precondition: the node still holds the peer");
    LinkView {
        link_id: p.link_id(),
        transport_id: p.transport_id(),
        current_addr: p.current_addr().cloned(),
        our_index: p.our_index(),
    }
}

// ---------------------------------------------------------------------------
// Crossed TCP dials
// ---------------------------------------------------------------------------

/// Crossed TCP dials must leave one open connection at each end and a
/// session on which a heartbeat authenticates both ways.
async fn working_session(on: bool, zero_smaller: bool) {
    let (mut nodes, s, l) = crossed_tcp(on, zero_smaller).await;
    let mut bad = Vec::new();
    if let Err(e) = heartbeat_reaches(&mut nodes, s, l).await {
        bad.push(format!("smaller to larger heartbeat: {e}"));
    }
    if let Err(e) = heartbeat_reaches(&mut nodes, l, s).await {
        bad.push(format!("larger to smaller heartbeat: {e}"));
    }
    let (si, so) = pool(&nodes[s]);
    let (li, lo) = pool(&nodes[l]);
    if si + so == 0 || li + lo == 0 {
        bad.push(format!(
            "a node holds no connection: smaller {:?} larger {:?}",
            (si, so),
            (li, lo)
        ));
    }
    assert!(
        bad.is_empty(),
        "defect: crossed TCP dials lost the peering: {bad:#?}"
    );
    assert_coherent(&mut nodes, "the end of crossed TCP dials").await;
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn crossed_tcp_dials_leave_a_working_session_on_one_connection_smaller_first() {
    working_session(false, true).await;
}

/// [`crossed_tcp_dials_leave_a_working_session_on_one_connection_smaller_first`] with multipath on.
#[tokio::test]
async fn crossed_tcp_dials_leave_a_working_session_on_one_connection_smaller_first_with_multipath_on()
 {
    working_session(true, true).await;
}

#[tokio::test]
async fn crossed_tcp_dials_leave_a_working_session_on_one_connection_larger_first() {
    working_session(false, false).await;
}

/// [`crossed_tcp_dials_leave_a_working_session_on_one_connection_larger_first`] with multipath on.
#[tokio::test]
async fn crossed_tcp_dials_leave_a_working_session_on_one_connection_larger_first_with_multipath_on()
 {
    working_session(true, false).await;
}

/// After crossed TCP dials the smaller node's link record for the peer is
/// the link it dialed (direction `Outbound`) at the pair it holds the peer
/// at, and `addr_to_link` names that link there.
async fn smaller_on_its_dialed_link(on: bool, zero_smaller: bool) {
    let (mut nodes, s, l) = crossed_tcp(on, zero_smaller).await;
    let l_addr = *nodes[l].node.node_addr();
    let mut bad = Vec::new();
    {
        let p = nodes[s]
            .node
            .get_peer(&l_addr)
            .expect("precondition: the smaller node holds the larger");
        let tid = p
            .transport_id()
            .expect("precondition: the peer has a transport");
        let at = p
            .current_addr()
            .cloned()
            .expect("precondition: the peer has a current address");
        let link = nodes[s]
            .node
            .peers
            .links()
            .get(&p.link_id())
            .map(|k| (k.direction(), k.transport_id(), k.remote_addr().clone()));
        let want = Some((LinkDirection::Outbound, tid, at.clone()));
        if link != want {
            bad.push(format!(
                "the smaller node's link record is {link:?}, expected {want:?}"
            ));
        }
        let mapped = nodes[s].node.peers.links().index().get(&(tid, at)).copied();
        if mapped != Some(p.link_id()) {
            bad.push(format!(
                "addr_to_link at the peer's pair is {mapped:?}, the peer's link {:?}",
                p.link_id()
            ));
        }
    }
    cleanup_nodes(&mut nodes).await;
    assert!(bad.is_empty(), "defect: {bad:#?}");
}

#[tokio::test]
async fn crossed_tcp_dials_leave_the_smaller_node_on_the_link_it_dialed_smaller_first() {
    smaller_on_its_dialed_link(false, true).await;
}

/// [`crossed_tcp_dials_leave_the_smaller_node_on_the_link_it_dialed_smaller_first`] with multipath on.
#[tokio::test]
async fn crossed_tcp_dials_leave_the_smaller_node_on_the_link_it_dialed_smaller_first_with_multipath_on()
 {
    smaller_on_its_dialed_link(true, true).await;
}

#[tokio::test]
async fn crossed_tcp_dials_leave_the_smaller_node_on_the_link_it_dialed_larger_first() {
    smaller_on_its_dialed_link(false, false).await;
}

/// [`crossed_tcp_dials_leave_the_smaller_node_on_the_link_it_dialed_larger_first`] with multipath on.
#[tokio::test]
async fn crossed_tcp_dials_leave_the_smaller_node_on_the_link_it_dialed_larger_first_with_multipath_on()
 {
    smaller_on_its_dialed_link(true, false).await;
}

/// Close the smaller node's connection to the larger and report whether a
/// send from the smaller node redials it and reaches the larger within
/// about 3 s.
async fn redial_after_drop(nodes: &mut [TestNode], s: usize, l: usize) -> Result<(), String> {
    let l_addr = *nodes[l].node.node_addr();
    let (tid, at) = {
        let p = nodes[s]
            .node
            .get_peer(&l_addr)
            .expect("precondition: the smaller node holds the larger");
        (
            p.transport_id()
                .expect("precondition: the peer has a transport"),
            p.current_addr()
                .cloned()
                .expect("precondition: the peer has a current address"),
        )
    };
    nodes[s]
        .node
        .runtime
        .transports
        .get(&tid)
        .expect("precondition: the peer's transport is held")
        .close_connection(&at)
        .await;
    // Let the larger node's receive task see the close.
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        if pool(&nodes[l]) == (0, 0) {
            break;
        }
    }
    assert_eq!(
        pool(&nodes[s]),
        (0, 0),
        "precondition: the smaller node holds no connection after the close"
    );
    let before = received(nodes, l, s).map(|r| r.0).unwrap_or(0);
    for _ in 0..150 {
        let _ = nodes[s]
            .node
            .send_encrypted_link_message(&l_addr, &[LinkMessageType::Heartbeat.to_byte()])
            .await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(nodes).await;
        if received(nodes, l, s).is_some_and(|r| r.0 > before) {
            return Ok(());
        }
    }
    Err(format!(
        "no frame from the smaller node reached the larger; pools smaller {:?} larger {:?}",
        pool(&nodes[s]),
        pool(&nodes[l])
    ))
}

/// After crossed TCP dials, when the one surviving connection drops, a send
/// from the smaller node (which holds the peer at the address it dialed)
/// redials it, as it does after a single dial.
async fn crossed_then_redial(on: bool, zero_smaller: bool) {
    let (mut nodes, s, l) = crossed_tcp(on, zero_smaller).await;
    heartbeat_reaches(&mut nodes, s, l)
        .await
        .expect("precondition: frames authenticate smaller to larger");
    heartbeat_reaches(&mut nodes, l, s)
        .await
        .expect("precondition: frames authenticate larger to smaller");
    let redial = redial_after_drop(&mut nodes, s, l).await;
    cleanup_nodes(&mut nodes).await;
    assert!(redial.is_ok(), "defect: {redial:?}");
}

#[tokio::test]
async fn after_crossed_tcp_dials_a_send_from_the_smaller_node_redials_a_dropped_connection_smaller_first()
 {
    crossed_then_redial(false, true).await;
}

/// [`after_crossed_tcp_dials_a_send_from_the_smaller_node_redials_a_dropped_connection_smaller_first`] with multipath on.
#[tokio::test]
async fn after_crossed_tcp_dials_a_send_from_the_smaller_node_redials_a_dropped_connection_smaller_first_with_multipath_on()
 {
    crossed_then_redial(true, true).await;
}

#[tokio::test]
async fn after_crossed_tcp_dials_a_send_from_the_smaller_node_redials_a_dropped_connection_larger_first()
 {
    crossed_then_redial(false, false).await;
}

/// [`after_crossed_tcp_dials_a_send_from_the_smaller_node_redials_a_dropped_connection_larger_first`] with multipath on.
#[tokio::test]
async fn after_crossed_tcp_dials_a_send_from_the_smaller_node_redials_a_dropped_connection_larger_first_with_multipath_on()
 {
    crossed_then_redial(true, false).await;
}

/// The run above with the smaller node's link record rewritten, by the
/// test, to the link it dialed (direction `Outbound` at the peer's pair):
/// it redials, so the stale record is what stops the redial, and the redial
/// pins can pass once the record is right.
async fn rewritten_then_redial(on: bool, zero_smaller: bool) {
    let (mut nodes, s, l) = crossed_tcp(on, zero_smaller).await;
    heartbeat_reaches(&mut nodes, s, l)
        .await
        .expect("precondition: frames authenticate smaller to larger");
    let l_addr = *nodes[l].node.node_addr();
    let (link_id, tid, at) = {
        let p = nodes[s]
            .node
            .get_peer(&l_addr)
            .expect("precondition: the smaller node holds the larger");
        (
            p.link_id(),
            p.transport_id()
                .expect("precondition: the peer has a transport"),
            p.current_addr()
                .cloned()
                .expect("precondition: the peer has a current address"),
        )
    };
    let link = Link::connectionless(
        link_id,
        tid,
        at.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    nodes[s].node.peers.raw_links().raw().insert(link_id, link);
    nodes[s]
        .node
        .peers
        .raw_links()
        .raw_index()
        .insert((tid, at), link_id);
    let redial = redial_after_drop(&mut nodes, s, l).await;
    cleanup_nodes(&mut nodes).await;
    assert!(redial.is_ok(), "defect: {redial:?}");
}

#[tokio::test]
async fn with_its_link_record_rewritten_to_outbound_the_smaller_node_redials_smaller_first() {
    rewritten_then_redial(false, true).await;
}

/// [`with_its_link_record_rewritten_to_outbound_the_smaller_node_redials_smaller_first`] with multipath on.
#[tokio::test]
async fn with_its_link_record_rewritten_to_outbound_the_smaller_node_redials_smaller_first_with_multipath_on()
 {
    rewritten_then_redial(true, true).await;
}

#[tokio::test]
async fn with_its_link_record_rewritten_to_outbound_the_smaller_node_redials_larger_first() {
    rewritten_then_redial(false, false).await;
}

/// [`with_its_link_record_rewritten_to_outbound_the_smaller_node_redials_larger_first`] with multipath on.
#[tokio::test]
async fn with_its_link_record_rewritten_to_outbound_the_smaller_node_redials_larger_first_with_multipath_on()
 {
    rewritten_then_redial(true, false).await;
}

/// The control for the redial pins: after a single TCP dial, a send from
/// the dialer redials a dropped connection.
async fn single_then_redial(on: bool, dialer_smaller: bool) {
    let mut nodes = tcp_pair(on, dialer_smaller).await;
    let (d, r) = (0, 1);
    tcp_dial(&mut nodes, d, r).await;
    resolve_connect(&mut nodes[d]).await;
    pump(&mut nodes).await;
    heartbeat_reaches(&mut nodes, d, r)
        .await
        .expect("precondition: frames authenticate dialer to responder");
    let redial = redial_after_drop(&mut nodes, d, r).await;
    cleanup_nodes(&mut nodes).await;
    assert!(redial.is_ok(), "defect: {redial:?}");
}

#[tokio::test]
async fn after_one_tcp_dial_a_send_from_the_dialer_redials_a_dropped_connection_smaller_dialer() {
    single_then_redial(false, true).await;
}

/// [`after_one_tcp_dial_a_send_from_the_dialer_redials_a_dropped_connection_smaller_dialer`] with multipath on.
#[tokio::test]
async fn after_one_tcp_dial_a_send_from_the_dialer_redials_a_dropped_connection_smaller_dialer_with_multipath_on()
 {
    single_then_redial(true, true).await;
}

#[tokio::test]
async fn after_one_tcp_dial_a_send_from_the_dialer_redials_a_dropped_connection_larger_dialer() {
    single_then_redial(false, false).await;
}

/// [`after_one_tcp_dial_a_send_from_the_dialer_redials_a_dropped_connection_larger_dialer`] with multipath on.
#[tokio::test]
async fn after_one_tcp_dial_a_send_from_the_dialer_redials_a_dropped_connection_larger_dialer_with_multipath_on()
 {
    single_then_redial(true, false).await;
}

// ---------------------------------------------------------------------------
// Crossed loopback dials won on another pair
// ---------------------------------------------------------------------------

/// Point the loopback address `at` at `to`'s own receive channel, so what
/// is sent there reaches `to` rather than a test's tap.
fn route(at: &TransportAddr, to: &TestNode) {
    let mut registry = LOOPBACK_REGISTRY
        .lock()
        .expect("precondition: the loopback registry lock");
    let tx = registry
        .get(&to.addr)
        .expect("precondition: the node's own address is registered")
        .clone();
    registry.insert(at.clone(), tx);
}

/// Cross the dials as `dial` says, hand the smaller node the winning msg2,
/// and check it holds the peer at the msg2's transport and source address;
/// then deliver everything and check the audit finds the pair coherent.
async fn coherent_pair(on: bool, dial: Dial) {
    let crossed = cross_dials_from(dial, with_path(Config::new(), on)).await;
    let (s, l, to) = (crossed.s, crossed.l, crossed.to.clone());
    let dialled = to.1.clone();
    let mut nodes = crossed.nodes;
    let mut tap = crossed.tap;
    let l_addr = *nodes[l].node.node_addr();
    hand(&mut nodes[s].node, crossed.msg2).await;
    assert_eq!(
        nodes[s]
            .node
            .get_peer(&l_addr)
            .expect("precondition: the smaller node keeps the larger")
            .our_index(),
        Some(crossed.outbound),
        "precondition: the smaller node swapped to its outbound session"
    );
    assert_eq!(
        pair(&nodes[s], &l_addr),
        (Some(to.0), Some(to.1.clone())),
        "defect: the smaller node holds the larger at the winning msg2's transport and source"
    );
    for packet in crossed.rest {
        hand(&mut nodes[s].node, packet).await;
    }
    while let Ok(packet) = tap.try_recv() {
        hand(&mut nodes[l].node, packet).await;
    }
    route(&dialled, &nodes[l]);
    pump(&mut nodes).await;
    assert_coherent(&mut nodes, "the end of a crossed dial won on another pair").await;
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_crossed_dial_won_on_another_transport_leaves_a_coherent_pair() {
    coherent_pair(false, Dial::OtherTransport).await;
}

/// [`a_crossed_dial_won_on_another_transport_leaves_a_coherent_pair`] with multipath on.
#[tokio::test]
async fn a_crossed_dial_won_on_another_transport_leaves_a_coherent_pair_with_multipath_on() {
    coherent_pair(true, Dial::OtherTransport).await;
}

#[tokio::test]
async fn a_crossed_dial_won_from_another_address_leaves_a_coherent_pair() {
    coherent_pair(false, Dial::OtherAddress).await;
}

/// [`a_crossed_dial_won_from_another_address_leaves_a_coherent_pair`] with multipath on.
#[tokio::test]
async fn a_crossed_dial_won_from_another_address_leaves_a_coherent_pair_with_multipath_on() {
    coherent_pair(true, Dial::OtherAddress).await;
}

// ---------------------------------------------------------------------------
// A dialer's second msg1, more than 1 s after its first
// ---------------------------------------------------------------------------

/// Two loopback nodes, with the indices of the dialer and the responder,
/// the dialer's address the larger when `dialer_larger`.
async fn ordered_pair(on: bool, dialer_larger: bool) -> (Vec<TestNode>, usize, usize) {
    let nodes = vec![loopback_node(on).await, loopback_node(on).await];
    let zero_larger = nodes[0].node.node_addr() > nodes[1].node.node_addr();
    if zero_larger == dialer_larger {
        (nodes, 0, 1)
    } else {
        (nodes, 1, 0)
    }
}

/// How the dialer's second dial reaches the responder.
#[derive(Clone, Copy, Debug)]
pub(super) enum Second {
    /// On the same transport and address, msg2s delivered in order.
    InOrder,
    /// On the same transport and address, the second dial's msg2 reaching
    /// the dialer before the first's.
    Reordered,
    /// On a second transport, msg2s in order.
    OtherTransport,
}

/// The state after a dialer's two msg1s, ready to be checked.
pub(super) struct LateDial {
    pub(super) nodes: Vec<TestNode>,
    /// The dialer's index.
    pub(super) d: usize,
    /// The responder's index.
    pub(super) r: usize,
    /// Frames the dialer had received from the responder before the second
    /// msg1 was handled.
    before: u64,
    /// The link the dialer held the responder on after its first msg2, when
    /// that msg2 was read first.
    first: Option<LinkId>,
    /// The transport and address the second dial was made to.
    dialed: (TransportId, TransportAddr),
}

/// The dialer sends two msg1s; the first reaches the responder stamped
/// 1.5 s before the second, and nothing the dialer sends on the first
/// peering is read by the responder before the second msg1. Then everything
/// is delivered.
pub(super) async fn second_msg1_late(on: bool, dialer_larger: bool, second: Second) -> LateDial {
    use crate::node::handlers::handshake::UNHEARD_PEERING_MIN_AGE_MS;

    let (mut nodes, d, r) = ordered_pair(on, dialer_larger).await;
    let d_addr = *nodes[d].node.node_addr();
    let r_addr = *nodes[r].node.node_addr();
    initiate_handshake(&mut nodes, d, r).await;
    let mut dialed = (nodes[d].transport_id, nodes[r].addr.clone());
    if let Second::OtherTransport = second {
        let t2 = TransportId::new(2);
        let d2 = alias(&nodes[d].addr, t2);
        let r2 = alias(&nodes[r].addr, t2);
        for (n, a) in [(d, d2), (r, r2.clone())] {
            let lo = crate::transport::loopback::LoopbackTransport::new(
                t2,
                a,
                LOOPBACK_REGISTRY.clone(),
            );
            nodes[n]
                .node
                .runtime
                .transports
                .insert(t2, TransportHandle::Loopback(lo));
        }
        let (t1, r1) = (nodes[d].transport_id, nodes[r].addr.clone());
        dialed = (t2, r2.clone());
        nodes[d].transport_id = t2;
        nodes[r].addr = r2;
        initiate_handshake(&mut nodes, d, r).await;
        nodes[d].transport_id = t1;
        nodes[r].addr = r1;
    } else {
        initiate_handshake(&mut nodes, d, r).await;
    }
    let mut first = nodes[r]
        .packet_rx
        .try_recv()
        .expect("precondition: the first msg1 is queued at the responder");
    let mut second_msg1 = nodes[r]
        .packet_rx
        .try_recv()
        .expect("precondition: the second msg1 is queued at the responder");
    if let Second::OtherTransport = second {
        assert_ne!(
            first.transport_id, second_msg1.transport_id,
            "precondition: the two msg1s came on different transports"
        );
    }

    // The second msg1 arrives 1.5 s after the first.
    first.timestamp_ms = Node::now_ms();
    nodes[r].node.handle_msg1(first).await;
    let first_link = nodes[r]
        .node
        .get_peer(&d_addr)
        .map(|p| p.link_id())
        .expect("precondition: the first msg1 promoted the dialer");

    let before;
    let mut held = None;
    match second {
        Second::InOrder | Second::OtherTransport => {
            process_available_packets(std::slice::from_mut(&mut nodes[d])).await;
            held = nodes[d].node.get_peer(&r_addr).map(|p| p.link_id());
            before = nodes[d]
                .node
                .get_peer(&r_addr)
                .map(|p| p.link_stats().packets_recv)
                .expect("precondition: the dialer promoted the responder on the first msg2");
            crate::time::advance(Duration::from_millis(UNHEARD_PEERING_MIN_AGE_MS + 500));
            second_msg1.timestamp_ms = Node::now_ms();
            nodes[r].node.handle_msg1(second_msg1).await;
        }
        Second::Reordered => {
            crate::time::advance(Duration::from_millis(UNHEARD_PEERING_MIN_AGE_MS + 500));
            second_msg1.timestamp_ms = Node::now_ms();
            nodes[r].node.handle_msg1(second_msg1).await;
            // Everything the responder sent is at the dialer: msg2(first),
            // frames, msg2(second), frames. Hand the second msg2 first.
            let queued: Vec<ReceivedPacket> =
                std::iter::from_fn(|| nodes[d].packet_rx.try_recv().ok()).collect();
            let msg2s: Vec<usize> = queued
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    CommonPrefix::parse(&p.data).is_some_and(|c| c.phase == PHASE_MSG2)
                })
                .map(|(i, _)| i)
                .collect();
            assert_eq!(msg2s.len(), 2, "precondition: two msg2s at the dialer");
            let mut queued: Vec<Option<ReceivedPacket>> = queued.into_iter().map(Some).collect();
            let second_msg2 = queued[msg2s[1]]
                .take()
                .expect("precondition: the second msg2 is held");
            let first_msg2 = queued[msg2s[0]]
                .take()
                .expect("precondition: the first msg2 is held");
            hand(&mut nodes[d].node, second_msg2).await;
            hand(&mut nodes[d].node, first_msg2).await;
            for p in queued.into_iter().flatten() {
                assert_eq!(
                    phase(&p),
                    Some(PHASE_ESTABLISHED),
                    "precondition: only frames follow the msg2s"
                );
                hand(&mut nodes[d].node, p).await;
            }
            before = 0;
        }
    }
    assert!(
        nodes[r]
            .node
            .get_peer(&d_addr)
            .is_some_and(|p| p.link_id() != first_link),
        "precondition: the second msg1 replaced the unheard peering"
    );
    drain_all_packets(&mut nodes, false).await;
    LateDial {
        nodes,
        d,
        r,
        before,
        first: held,
        dialed,
    }
}

/// Whether both ends hold one session on which the responder has heard the
/// dialer, the dialer has received frames since its first msg2, and a
/// heartbeat sent now authenticates each way.
async fn working_peering(late: &mut LateDial) -> Result<(), String> {
    let (d, r) = (late.d, late.r);
    let nodes = &mut late.nodes;
    let d_addr = *nodes[d].node.node_addr();
    let r_addr = *nodes[r].node.node_addr();
    let idx_r = nodes[r]
        .node
        .get_peer(&d_addr)
        .map(|p| (p.our_index(), p.their_index()));
    let idx_d = nodes[d]
        .node
        .get_peer(&r_addr)
        .map(|p| (p.our_index(), p.their_index()));
    let heard_r = nodes[r]
        .node
        .get_peer(&d_addr)
        .is_some_and(|p| p.is_heard() && p.link_stats().packets_recv > 0);
    let frames_d = nodes[d]
        .node
        .get_peer(&r_addr)
        .is_some_and(|p| p.link_stats().packets_recv > late.before);
    let same = matches!(
        (idx_r, idx_d),
        (Some((ro, rt)), Some((dl, dt))) if ro.is_some() && ro == dt && rt == dl
    );
    let fresh = [
        heartbeat_reaches(nodes, d, r).await,
        heartbeat_reaches(nodes, r, d).await,
    ];
    if heard_r && frames_d && same && fresh.iter().all(Result::is_ok) {
        Ok(())
    } else {
        Err(format!(
            "same session {same}, responder heard {heard_r}, dialer frames {frames_d}; responder (ours, theirs) {idx_r:?}, dialer (ours, theirs) {idx_d:?}; fresh heartbeats dialer to responder, back: {fresh:?}"
        ))
    }
}

/// The dialer's second msg1 leaves a working peering, checked by heartbeat
/// and then by the audit, which finds no breach:
/// the held link keeps its index entry, since the retired link no longer
/// takes it, and the dialer holds the peer on the link of its second dial,
/// whichever transport that dial took.
async fn late_dial_works(on: bool, dialer_larger: bool, second: Second) {
    let mut late = second_msg1_late(on, dialer_larger, second).await;
    let works = working_peering(&mut late).await;
    assert!(works.is_ok(), "defect: {works:?}");
    let found = audit(&mut late.nodes).await;
    assert!(
        found.is_empty(),
        "defect: the audit finds a breach after a late second dial: {found:#?}"
    );
    assert_coherent(&mut late.nodes, "the end of a late second dial").await;
    cleanup_nodes(&mut late.nodes).await;
}

#[tokio::test]
async fn a_second_msg1_more_than_1s_later_leaves_a_working_peering_larger_dialer() {
    late_dial_works(false, true, Second::InOrder).await;
}

/// [`a_second_msg1_more_than_1s_later_leaves_a_working_peering_larger_dialer`] with multipath on.
#[tokio::test]
async fn a_second_msg1_more_than_1s_later_leaves_a_working_peering_larger_dialer_with_multipath_on()
{
    late_dial_works(true, true, Second::InOrder).await;
}

#[tokio::test]
async fn a_second_msg1_more_than_1s_later_leaves_a_working_peering_smaller_dialer() {
    late_dial_works(false, false, Second::InOrder).await;
}

/// [`a_second_msg1_more_than_1s_later_leaves_a_working_peering_smaller_dialer`] with multipath on.
#[tokio::test]
async fn a_second_msg1_more_than_1s_later_leaves_a_working_peering_smaller_dialer_with_multipath_on()
 {
    late_dial_works(true, false, Second::InOrder).await;
}

#[tokio::test]
async fn a_second_msg1_more_than_1s_later_on_another_transport_leaves_a_working_peering_larger_dialer()
 {
    late_dial_works(false, true, Second::OtherTransport).await;
}

/// [`a_second_msg1_more_than_1s_later_on_another_transport_leaves_a_working_peering_larger_dialer`] with multipath on.
#[tokio::test]
async fn a_second_msg1_more_than_1s_later_on_another_transport_leaves_a_working_peering_larger_dialer_with_multipath_on()
 {
    late_dial_works(true, true, Second::OtherTransport).await;
}

#[tokio::test]
async fn a_second_msg1_more_than_1s_later_on_another_transport_leaves_a_working_peering_smaller_dialer()
 {
    late_dial_works(false, false, Second::OtherTransport).await;
}

/// [`a_second_msg1_more_than_1s_later_on_another_transport_leaves_a_working_peering_smaller_dialer`] with multipath on.
#[tokio::test]
async fn a_second_msg1_more_than_1s_later_on_another_transport_leaves_a_working_peering_smaller_dialer_with_multipath_on()
 {
    late_dial_works(true, false, Second::OtherTransport).await;
}

/// After its second dial is answered, the dialer holds the responder on
/// that dial's link: the link it dialed, `Outbound`, set up at the address
/// it dialed, on the second transport where the dial took it; and the link
/// it held the peer on before is gone (FRC-1201).
async fn own_dial_holds(on: bool, dialer_larger: bool, second: Second) {
    let mut late = second_msg1_late(on, dialer_larger, second).await;
    let (d, r) = (late.d, late.r);
    let first = late
        .first
        .expect("precondition: the dialer held the responder after its first msg2");
    let dialed = late.dialed.clone();
    let r_addr = *late.nodes[r].node.node_addr();
    let node = &late.nodes[d].node;
    let held = node
        .get_peer(&r_addr)
        .map(|p| p.link_id())
        .expect("precondition: the dialer holds the responder");
    let record = node
        .peers
        .links()
        .get(&held)
        .map(|k| (k.direction(), k.transport_id(), k.remote_addr().clone()));
    let left = node.peers.links().contains_key(&first);
    cleanup_nodes(&mut late.nodes).await;
    assert_ne!(
        held, first,
        "defect: the dialer still holds the responder on the link it held before its second dial"
    );
    assert_eq!(
        record,
        Some((LinkDirection::Outbound, dialed.0, dialed.1)),
        "defect: the dialer's link record is not the second dial's"
    );
    assert!(!left, "defect: the link the dialer left is still open");
}

#[tokio::test]
async fn a_second_own_dial_leaves_the_dialer_on_the_link_it_dialed_larger_dialer() {
    own_dial_holds(false, true, Second::InOrder).await;
}

/// [`a_second_own_dial_leaves_the_dialer_on_the_link_it_dialed_larger_dialer`] with multipath on.
#[tokio::test]
async fn a_second_own_dial_leaves_the_dialer_on_the_link_it_dialed_larger_dialer_with_multipath_on()
{
    own_dial_holds(true, true, Second::InOrder).await;
}

#[tokio::test]
async fn a_second_own_dial_leaves_the_dialer_on_the_link_it_dialed_smaller_dialer() {
    own_dial_holds(false, false, Second::InOrder).await;
}

/// [`a_second_own_dial_leaves_the_dialer_on_the_link_it_dialed_smaller_dialer`] with multipath on.
#[tokio::test]
async fn a_second_own_dial_leaves_the_dialer_on_the_link_it_dialed_smaller_dialer_with_multipath_on()
 {
    own_dial_holds(true, false, Second::InOrder).await;
}

#[tokio::test]
async fn a_second_own_dial_on_another_transport_leaves_the_dialer_on_the_link_it_dialed_larger_dialer()
 {
    own_dial_holds(false, true, Second::OtherTransport).await;
}

/// [`a_second_own_dial_on_another_transport_leaves_the_dialer_on_the_link_it_dialed_larger_dialer`] with multipath on.
#[tokio::test]
async fn a_second_own_dial_on_another_transport_leaves_the_dialer_on_the_link_it_dialed_larger_dialer_with_multipath_on()
 {
    own_dial_holds(true, true, Second::OtherTransport).await;
}

#[tokio::test]
async fn a_second_own_dial_on_another_transport_leaves_the_dialer_on_the_link_it_dialed_smaller_dialer()
 {
    own_dial_holds(false, false, Second::OtherTransport).await;
}

/// [`a_second_own_dial_on_another_transport_leaves_the_dialer_on_the_link_it_dialed_smaller_dialer`] with multipath on.
#[tokio::test]
async fn a_second_own_dial_on_another_transport_leaves_the_dialer_on_the_link_it_dialed_smaller_dialer_with_multipath_on()
 {
    own_dial_holds(true, false, Second::OtherTransport).await;
}

/// The reordered case, a split accepted as behaviour, which link-dead and a
/// redial end. The responder holds the peering of the second msg1, which
/// replaced the first; the dialer, reading the second dial's msg2 before the
/// first's, is left on a session the responder does not hold. No frame
/// either sends authenticates at the other, and link-dead drops both ends
/// within the timeout and one step. Then the dialer dials the responder
/// again, as a node does once it has dropped a peer, and the two ends hold
/// one session that carries a heartbeat each way.
async fn reordered_works(on: bool, dialer_larger: bool) {
    let mut late = second_msg1_late(on, dialer_larger, Second::Reordered).await;
    let (d, r) = (late.d, late.r);
    assert_split(&late.nodes, d, r, "the second msg2 read first");
    outlast(&mut late.nodes, d, r, "the second msg2 read first").await;
    let works = settled(&mut late.nodes, d, r).await;
    cleanup_nodes(&mut late.nodes).await;
    assert!(
        works.is_ok(),
        "defect: after link-dead and the dialer's redial: {works:?}"
    );
}

#[tokio::test]
async fn a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_a_working_peering_after_link_dead_and_a_redial_larger_dialer()
 {
    reordered_works(false, true).await;
}

/// [`a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_a_working_peering_after_link_dead_and_a_redial_larger_dialer`] with multipath on.
#[tokio::test]
async fn a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_a_working_peering_after_link_dead_and_a_redial_larger_dialer_with_multipath_on()
 {
    reordered_works(true, true).await;
}

#[tokio::test]
async fn a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_a_working_peering_after_link_dead_and_a_redial_smaller_dialer()
 {
    reordered_works(false, false).await;
}

/// [`a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_a_working_peering_after_link_dead_and_a_redial_smaller_dialer`] with multipath on.
#[tokio::test]
async fn a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_a_working_peering_after_link_dead_and_a_redial_smaller_dialer_with_multipath_on()
 {
    reordered_works(true, false).await;
}

/// The breaches of `OneSession`'s first clause the audit finds: the two
/// ends on different sessions, or one end holding a peer that does not
/// hold it. Other breaches are not the split and are left out.
async fn splits_found(nodes: &mut [TestNode]) -> Vec<Breach> {
    audit(nodes)
        .await
        .into_iter()
        .filter(|b| matches!(b, Breach::Split { .. } | Breach::OneSided { .. }))
        .collect()
}

/// The reordered case checked by the audit: it finds the split before
/// link-dead, and none once link-dead has dropped both ends and the dialer
/// has dialed the responder again.
async fn reordered_one_session(on: bool, dialer_larger: bool) {
    let mut late = second_msg1_late(on, dialer_larger, Second::Reordered).await;
    let (d, r) = (late.d, late.r);
    let before = splits_found(&mut late.nodes).await;
    assert!(
        !before.is_empty(),
        "defect: the pair is not split by the audit (the second msg2 read first)"
    );
    outlast(&mut late.nodes, d, r, "the second msg2 read first").await;
    let after = splits_found(&mut late.nodes).await;
    cleanup_nodes(&mut late.nodes).await;
    assert!(
        after.is_empty(),
        "defect: after link-dead and the dialer's redial: {after:#?}"
    );
}

#[tokio::test]
async fn a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_one_session_by_the_audit_after_link_dead_and_a_redial_larger_dialer()
 {
    reordered_one_session(false, true).await;
}

/// [`a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_one_session_by_the_audit_after_link_dead_and_a_redial_larger_dialer`] with multipath on.
#[tokio::test]
async fn a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_one_session_by_the_audit_after_link_dead_and_a_redial_larger_dialer_with_multipath_on()
 {
    reordered_one_session(true, true).await;
}

#[tokio::test]
async fn a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_one_session_by_the_audit_after_link_dead_and_a_redial_smaller_dialer()
 {
    reordered_one_session(false, false).await;
}

/// [`a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_one_session_by_the_audit_after_link_dead_and_a_redial_smaller_dialer`] with multipath on.
#[tokio::test]
async fn a_second_msg1_more_than_1s_later_with_its_msg2_first_leaves_one_session_by_the_audit_after_link_dead_and_a_redial_smaller_dialer_with_multipath_on()
 {
    reordered_one_session(true, false).await;
}

/// The in-order late dial, a working pair, run past the link-dead timeout
/// the way the converted tests run a split pair: neither end is dropped,
/// and the two still hold one session that carries a heartbeat each way.
/// The control that the ride drops only an end that hears nothing.
async fn working_rides_out(on: bool) {
    let mut late = second_msg1_late(on, true, Second::InOrder).await;
    let (d, r) = (late.d, late.r);
    assert!(
        one_session(&late.nodes, d, r),
        "precondition: the in-order late dial leaves one session"
    );
    let dropped = ride_out(&mut late.nodes, d, r).await;
    let works = settled(&mut late.nodes, d, r).await;
    cleanup_nodes(&mut late.nodes).await;
    assert!(
        dropped.a.is_none() && dropped.b.is_none() && works.is_ok(),
        "defect: a working pair run past the link-dead timeout lost its session: dropped {dropped:?}, then {works:?}"
    );
}

#[tokio::test]
async fn a_working_pair_run_past_the_link_dead_timeout_on_the_test_clock_keeps_its_session() {
    working_rides_out(false).await;
}

/// [`a_working_pair_run_past_the_link_dead_timeout_on_the_test_clock_keeps_its_session`] with multipath on.
#[tokio::test]
async fn a_working_pair_run_past_the_link_dead_timeout_on_the_test_clock_keeps_its_session_with_multipath_on()
 {
    working_rides_out(true).await;
}

// ---------------------------------------------------------------------------
// A larger node's dial on a quiet peer's aged link
// ---------------------------------------------------------------------------

/// The state after a larger node, holding a peer through a link the peer
/// set up and aged past the rekey floor, dials the quiet peer again from
/// its usual source: the peer answered the msg1 as a rekey and holds a
/// responder pending, which the larger node, keeping its own session by
/// the tie-break, will not adopt.
struct AgedDial {
    nodes: Vec<TestNode>,
    /// The larger node, which dials again.
    d: usize,
    /// The smaller node, which set the link up.
    p: usize,
}

/// Drive the aged-link dial to the point both ends are quiet.
async fn aged_link_dial(on: bool) -> AgedDial {
    let mut nodes = vec![
        make_test_node_with_config(with_path(rekey_config(60), on), 1280).await,
        make_test_node_with_config(with_path(rekey_config(60), on), 1280).await,
    ];
    let zero_smaller = nodes[0].node.node_addr() < nodes[1].node.node_addr();
    let (d, p) = if zero_smaller { (1, 0) } else { (0, 1) };
    let dialer_addr = *nodes[d].node.node_addr();
    let peer_addr = *nodes[p].node.node_addr();
    initiate_handshake(&mut nodes, p, d).await;
    drain_all_packets(&mut nodes, false).await;
    assert!(
        nodes[d].node.get_peer(&peer_addr).is_some()
            && nodes[p].node.get_peer(&dialer_addr).is_some(),
        "precondition: the two nodes are peered"
    );
    let peer_npub = nodes[p].node.npub();
    // Age both ends past the rekey trigger and the 30 s link floor.
    age_link(&mut nodes, d, p, trigger_age());
    quieten(&mut nodes[d], &peer_addr);
    let tid = nodes[p].transport_id;
    let alternate = alias(&nodes[p].addr, tid);
    let dialer_before = link_view(&nodes[d], &peer_addr);
    let peer_before = link_view(&nodes[p], &dialer_addr);

    let data = nodes[d]
        .node
        .api_connect(&peer_npub, &alternate.to_string(), "loopback")
        .await
        .expect("precondition: api_connect on an alternate path succeeds");
    assert_eq!(data["refreshed"], true, "precondition: the dial starts");
    assert_eq!(
        deliver(&mut nodes[p]).await,
        1,
        "precondition: only the dialer's msg1 is queued at the peer"
    );
    assert_eq!(
        nodes[p]
            .node
            .get_peer(&dialer_addr)
            .expect("precondition: the peer holds the dialer")
            .pending_role(),
        Some(Role::Responder),
        "precondition: the peer answered the dial as a rekey"
    );
    for _ in 0..20 {
        if process_available_packets(&mut nodes).await == 0 {
            break;
        }
    }
    assert_eq!(
        link_view(&nodes[d], &peer_addr).our_index,
        dialer_before.our_index,
        "precondition: the larger dialer on the peer's link kept its own session"
    );
    assert_eq!(
        nodes[p]
            .node
            .get_peer(&dialer_addr)
            .expect("precondition: the peer holds the dialer")
            .pending_role(),
        Some(Role::Responder),
        "precondition: the peer still holds the unadopted responder pending"
    );
    assert_eq!(
        link_view(&nodes[p], &dialer_addr),
        peer_before,
        "precondition: the peer stays on its original link and session"
    );
    AgedDial { nodes, d, p }
}

/// The larger node starts its own rekey inside the stray pending's hold,
/// and its msg1 is delivered to the peer and any answer back. Returns the
/// stray pending's index at the peer, read before the rekey.
async fn rekey_after_dial(a: &mut AgedDial) -> SessionIndex {
    let (d, p) = (a.d, a.p);
    let dialer_addr = *a.nodes[d].node.node_addr();
    let peer_addr = *a.nodes[p].node.node_addr();
    let stray = a.nodes[p]
        .node
        .get_peer(&dialer_addr)
        .and_then(|peer| peer.pending_our_index())
        .expect("precondition: the peer holds the stray pending's index");
    a.nodes[d].node.poll_link_rekeys().await;
    assert!(
        a.nodes[d]
            .node
            .get_peer(&peer_addr)
            .expect("precondition: the dialer holds the peer")
            .rekey_in_progress(),
        "precondition: the dialer started its own rekey"
    );
    deliver(&mut a.nodes[p]).await;
    deliver(&mut a.nodes[d]).await;
    stray
}

/// The peer's responder pendings for the larger node that the audit finds
/// the larger node cannot adopt.
fn stray_of(breaches: &[Breach], p: usize) -> Vec<&Breach> {
    breaches
        .iter()
        .filter(
            |b| matches!(b, Breach::Unadoptable { node, role: Role::Responder, .. } if *node == p),
        )
        .collect()
}

/// After its dial on the peer's aged link, the peer holds a responder
/// pending the larger node cannot adopt (shown first, as a precondition).
/// The larger node's own rekey, started inside the pending's hold, is
/// refused: the peer keeps the pending it armed, whose msg2 the larger node
/// may have read for all the peer can tell, and the larger node has no
/// answer. No traffic is lost: a heartbeat passes each way on the session
/// the pair holds.
async fn refused_while_held(on: bool) {
    crate::time::freeze();
    let mut a = aged_link_dial(on).await;
    let (d, p) = (a.d, a.p);
    let dialer_addr = *a.nodes[d].node.node_addr();
    let peer_addr = *a.nodes[p].node.node_addr();
    let breaches = audit(&mut a.nodes).await;
    assert_eq!(
        stray_of(&breaches, p).len(),
        1,
        "precondition: the peer holds a stray responder pending: {breaches:#?}"
    );
    let refused = a.nodes[p].node.stats().handshake.rekey_pending;
    let stray = rekey_after_dial(&mut a).await;
    let refused = a.nodes[p].node.stats().handshake.rekey_pending - refused;
    let answered = a.nodes[d]
        .node
        .get_peer(&peer_addr)
        .and_then(|peer| peer.pending_role());
    let now = a.nodes[p]
        .node
        .get_peer(&dialer_addr)
        .and_then(|peer| peer.pending_our_index());
    let bound = a.nodes[p]
        .node
        .peers
        .by_index()
        .contains_key(&stray.as_u32());
    let allocated = a.nodes[p].node.peers.indices().is_allocated(stray);
    let works = settled(&mut a.nodes, d, p).await;
    cleanup_nodes(&mut a.nodes).await;
    assert!(
        refused == 1 && answered.is_none() && now == Some(stray) && bound && allocated,
        "defect: the peer did not refuse the larger node's rekey and keep the pending it held: refused {refused}, the larger node's pending {answered:?}, the peer's pending {now:?} (stray {stray:?}), stray index bound {bound}, allocated {allocated}"
    );
    assert!(
        works.is_ok(),
        "defect: the pair lost traffic while the peer held the stray pending: {works:?}"
    );
}

#[tokio::test]
async fn a_larger_dialers_rekey_after_its_dial_on_the_peers_aged_link_is_refused_while_the_pending_is_held_and_traffic_passes()
 {
    refused_while_held(false).await;
}

/// [`a_larger_dialers_rekey_after_its_dial_on_the_peers_aged_link_is_refused_while_the_pending_is_held_and_traffic_passes`]
/// with multipath on.
#[tokio::test]
async fn a_larger_dialers_rekey_after_its_dial_on_the_peers_aged_link_is_refused_while_the_pending_is_held_and_traffic_passes_with_multipath_on()
 {
    refused_while_held(true).await;
}

/// The 120 s hold of a responder pending at stock settings, in seconds.
const HOLD_SECS: u64 = 120;

/// How long after the hold a rekey of either end has to complete, in
/// seconds: the pair is long past its rekey trigger, so the first one
/// starts at once.
const REKEY_SECS: u64 = 5;

/// Run every node's receive-loop timers on the frozen test clock, a second
/// at a time for `seconds`, with everything sent delivered between passes.
async fn run_on(nodes: &mut [TestNode], seconds: u64) {
    for _ in 0..seconds {
        crate::time::advance(Duration::from_secs(1));
        for tn in nodes.iter_mut() {
            super::super::roam_redial::tick(&mut tn.node).await;
        }
        super::quiet(nodes).await;
    }
}

/// The refused rekey of [`refused_while_held`], carried on past the hold on
/// the test clock, a second at a time with everything sent delivered. The
/// pair is on one session at every second. The session changes at both ends
/// once the hold has ended, by a rekey of either end, and not before; no
/// pending the other end cannot adopt is left, and a heartbeat passes each
/// way.
async fn rekeyed_after_hold(on: bool) {
    crate::time::freeze();
    let mut a = aged_link_dial(on).await;
    let (d, p) = (a.d, a.p);
    let before = indices(&a.nodes, d, p);
    rekey_after_dial(&mut a).await;
    let mut split = None;
    let mut changed = None;
    for second in 1..=HOLD_SECS + REKEY_SECS {
        run_on(&mut a.nodes, 1).await;
        if split.is_none() && !one_session(&a.nodes, d, p) {
            split = Some(second);
        }
        let now = indices(&a.nodes, d, p);
        if changed.is_none() && now.0 != before.0 && now.1 != before.1 {
            changed = Some(second);
        }
    }
    let works = settled(&mut a.nodes, d, p).await;
    let breaches = audit(&mut a.nodes).await;
    cleanup_nodes(&mut a.nodes).await;
    let unadoptable: Vec<&Breach> = breaches
        .iter()
        .filter(|b| matches!(b, Breach::Unadoptable { .. }))
        .collect();
    assert_eq!(
        split, None,
        "defect: the pair was off one session at +{split:?} s"
    );
    assert!(
        changed.is_some_and(|s| s >= HOLD_SECS) && works.is_ok() && unadoptable.is_empty(),
        "defect: the pair did not move to one new session once the {HOLD_SECS} s hold ended, and not before: new session at +{changed:?} s, then {works:?}, {unadoptable:#?}"
    );
}

#[tokio::test]
async fn after_a_larger_dialers_dial_on_the_peers_aged_link_a_rekey_completes_on_one_session_once_the_pendings_hold_ends()
 {
    rekeyed_after_hold(false).await;
}

/// [`after_a_larger_dialers_dial_on_the_peers_aged_link_a_rekey_completes_on_one_session_once_the_pendings_hold_ends`]
/// with multipath on.
#[tokio::test]
async fn after_a_larger_dialers_dial_on_the_peers_aged_link_a_rekey_completes_on_one_session_once_the_pendings_hold_ends_with_multipath_on()
 {
    rekeyed_after_hold(true).await;
}

/// The control of [`refused_while_held`]: with no rekey started, the stray
/// pending is retired by its 120 s hold. The clock runs to 125 s past the
/// dial and the peer polls its rekeys; then no pending is left that the
/// larger node cannot adopt.
async fn retired_by_hold(on: bool) {
    let mut a = aged_link_dial(on).await;
    let p = a.p;
    let breaches = audit(&mut a.nodes).await;
    assert_eq!(
        stray_of(&breaches, p).len(),
        1,
        "precondition: the peer holds a stray responder pending: {breaches:#?}"
    );
    crate::time::advance(Duration::from_secs(125));
    a.nodes[p].node.poll_link_rekeys().await;
    let breaches = audit(&mut a.nodes).await;
    cleanup_nodes(&mut a.nodes).await;
    let left = stray_of(&breaches, p);
    assert!(left.is_empty(), "defect: {left:#?}");
}

#[tokio::test]
async fn a_larger_dialers_dial_on_the_peers_aged_link_leaves_a_pending_its_hold_retires() {
    retired_by_hold(false).await;
}

/// [`a_larger_dialers_dial_on_the_peers_aged_link_leaves_a_pending_its_hold_retires`] with
/// multipath on.
#[tokio::test]
async fn a_larger_dialers_dial_on_the_peers_aged_link_leaves_a_pending_its_hold_retires_with_multipath_on()
 {
    retired_by_hold(true).await;
}

// ---------------------------------------------------------------------------
// Two msg1s of one node read before either answer
// ---------------------------------------------------------------------------

/// Which of a node's two msg1s the peer reads first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ahead {
    /// Its dial's.
    Dial,
    /// Its rekey's.
    Rekey,
}

/// Whether a heartbeat `nodes[d]` sends now reaches `nodes[p]`, and one
/// back, with no frame lost first, and the two are then on one session. The
/// first heartbeat may be the frame `nodes[p]` adopts its pending on.
async fn works_at_once(nodes: &mut [TestNode], d: usize, p: usize) -> Result<(), String> {
    let there = heartbeat_reaches(nodes, d, p).await;
    let back = heartbeat_reaches(nodes, p, d).await;
    let then = settled(nodes, d, p).await;
    if there.is_ok() && back.is_ok() && then.is_ok() {
        Ok(())
    } else {
        Err(format!(
            "heartbeats {d} to {p}, back: {there:?}, {back:?}; then {then:?}"
        ))
    }
}

/// Two nodes with multipath set as `on`, peered and both aged past the rekey
/// trigger, on the frozen test clock. Returns the indices of the node whose
/// msg1s the test sends, the larger by address when `larger`, and of its
/// peer, which dialed the link when `peer_dials`.
async fn aged_pair(on: bool, larger: bool, peer_dials: bool) -> (Vec<TestNode>, usize, usize) {
    crate::time::freeze();
    let mut nodes = vec![
        make_test_node_with_config(with_path(rekey_config(60), on), 1280).await,
        make_test_node_with_config(with_path(rekey_config(60), on), 1280).await,
    ];
    let zero_smaller = nodes[0].node.node_addr() < nodes[1].node.node_addr();
    let (d, p) = if zero_smaller == larger {
        (1, 0)
    } else {
        (0, 1)
    };
    let (from, to) = if peer_dials { (p, d) } else { (d, p) };
    initiate_handshake(&mut nodes, from, to).await;
    drain_all_packets(&mut nodes, false).await;
    age_link(&mut nodes, d, p, trigger_age());
    (nodes, d, p)
}

/// A node starts its rekey and dials the peer again from its usual source,
/// and the peer reads both msg1s, in the order `ahead` gives, before the
/// node reads an answer. The peer arms a responder pending at the first.
/// Were it to take the second in that pending's place, the node could have
/// cut over on the first answer to a session the peer had retired. Asserts,
/// marked `defect:`, that the pair ends on one session, with a heartbeat
/// each way.
async fn rekey_beside_dial(on: bool, larger: bool, ahead: Ahead) {
    let (mut nodes, d, p) = aged_pair(on, larger, true).await;
    let peer_addr = *nodes[p].node.node_addr();
    let peer_npub = nodes[p].node.npub();
    quieten(&mut nodes[d], &peer_addr);
    let alternate = alias(&nodes[p].addr, nodes[p].transport_id);
    if ahead == Ahead::Rekey {
        nodes[d].node.poll_link_rekeys().await;
    }
    nodes[d]
        .node
        .api_connect(&peer_npub, &alternate.to_string(), "loopback")
        .await
        .expect("precondition: the dial beside the rekey starts");
    if ahead == Ahead::Dial {
        nodes[d].node.poll_link_rekeys().await;
    }
    assert!(
        nodes[d]
            .node
            .get_peer(&peer_addr)
            .is_some_and(|peer| peer.rekey_in_progress()),
        "precondition: the node started its rekey"
    );
    assert_eq!(
        deliver(&mut nodes[p]).await,
        2,
        "precondition: the peer reads both msg1s before either answer is read"
    );
    deliver(&mut nodes[d]).await;
    nodes[d].node.poll_link_rekeys().await;
    super::quiet(&mut nodes).await;
    let works = works_at_once(&mut nodes, d, p).await;
    cleanup_nodes(&mut nodes).await;
    assert!(
        works.is_ok(),
        "defect: a rekey msg1 and a dial msg1 of one node, the {ahead:?}'s read first, left the pair split: {works:?}"
    );
}

#[tokio::test]
async fn a_smaller_nodes_rekey_msg1_read_behind_its_dial_msg1_leaves_one_session() {
    rekey_beside_dial(false, false, Ahead::Dial).await;
}

/// [`a_smaller_nodes_rekey_msg1_read_behind_its_dial_msg1_leaves_one_session`]
/// with multipath on.
#[tokio::test]
async fn a_smaller_nodes_rekey_msg1_read_behind_its_dial_msg1_leaves_one_session_with_multipath_on()
{
    rekey_beside_dial(true, false, Ahead::Dial).await;
}

#[tokio::test]
async fn a_larger_nodes_rekey_msg1_read_ahead_of_its_dial_msg1_leaves_one_session() {
    rekey_beside_dial(false, true, Ahead::Rekey).await;
}

/// [`a_larger_nodes_rekey_msg1_read_ahead_of_its_dial_msg1_leaves_one_session`]
/// with multipath on.
#[tokio::test]
async fn a_larger_nodes_rekey_msg1_read_ahead_of_its_dial_msg1_leaves_one_session_with_multipath_on()
 {
    rekey_beside_dial(true, true, Ahead::Rekey).await;
}

#[tokio::test]
async fn a_smaller_nodes_rekey_msg1_read_ahead_of_its_dial_msg1_leaves_one_session() {
    rekey_beside_dial(false, false, Ahead::Rekey).await;
}

/// [`a_smaller_nodes_rekey_msg1_read_ahead_of_its_dial_msg1_leaves_one_session`]
/// with multipath on.
#[tokio::test]
async fn a_smaller_nodes_rekey_msg1_read_ahead_of_its_dial_msg1_leaves_one_session_with_multipath_on()
 {
    rekey_beside_dial(true, false, Ahead::Rekey).await;
}

#[tokio::test]
async fn a_larger_nodes_rekey_msg1_read_behind_its_dial_msg1_leaves_one_session() {
    rekey_beside_dial(false, true, Ahead::Dial).await;
}

/// [`a_larger_nodes_rekey_msg1_read_behind_its_dial_msg1_leaves_one_session`]
/// with multipath on.
#[tokio::test]
async fn a_larger_nodes_rekey_msg1_read_behind_its_dial_msg1_leaves_one_session_with_multipath_on()
{
    rekey_beside_dial(true, true, Ahead::Dial).await;
}

/// A node that dropped the peer dials it at two addresses of its one
/// socket, the peer still holding the node on the aged link. The peer
/// reads both msg1s before the node reads an answer, and the node reads
/// what answers come in reverse. The peer arms a responder pending at the
/// first msg1. Were it to answer the second in that pending's place, the
/// node, promoting on the second answer and then reading the first, could
/// end on the session the peer had retired. Asserts, marked `defect:`,
/// that the pair ends on one session, with a heartbeat each way.
async fn two_dials_reversed(on: bool, larger: bool) {
    let (mut nodes, d, p) = aged_pair(on, larger, false).await;
    let peer_addr = *nodes[p].node.node_addr();
    let id = PeerIdentity::from_pubkey_full(nodes[p].node.identity().pubkey_full());
    let tid = nodes[p].transport_id;
    let first = nodes[p].addr.clone();
    let second = alias(&first, tid);
    nodes[d].node.remove_active_peer(&peer_addr);
    for at in [first, second] {
        nodes[d]
            .node
            .initiate_connection(tid, at, id)
            .await
            .expect("precondition: both dials start");
    }
    assert_eq!(
        deliver(&mut nodes[p]).await,
        2,
        "precondition: the peer reads both msg1s before either answer is read"
    );
    let answers: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[d].packet_rx.try_recv().ok()).collect();
    assert!(
        !answers.is_empty(),
        "precondition: the peer answered a dial"
    );
    for packet in answers.into_iter().rev() {
        hand(&mut nodes[d].node, packet).await;
    }
    super::quiet(&mut nodes).await;
    let works = works_at_once(&mut nodes, d, p).await;
    cleanup_nodes(&mut nodes).await;
    assert!(
        works.is_ok(),
        "defect: two dials of a node that dropped the peer, their answers read in reverse, left the pair split: {works:?}"
    );
}

#[tokio::test]
async fn two_dials_of_a_node_that_dropped_the_peer_with_the_answers_read_in_reverse_leave_one_session_smaller_dialer()
 {
    two_dials_reversed(false, false).await;
}

/// [`two_dials_of_a_node_that_dropped_the_peer_with_the_answers_read_in_reverse_leave_one_session_smaller_dialer`]
/// with multipath on.
#[tokio::test]
async fn two_dials_of_a_node_that_dropped_the_peer_with_the_answers_read_in_reverse_leave_one_session_smaller_dialer_with_multipath_on()
 {
    two_dials_reversed(true, false).await;
}

#[tokio::test]
async fn two_dials_of_a_node_that_dropped_the_peer_with_the_answers_read_in_reverse_leave_one_session_larger_dialer()
 {
    two_dials_reversed(false, true).await;
}

/// [`two_dials_of_a_node_that_dropped_the_peer_with_the_answers_read_in_reverse_leave_one_session_larger_dialer`]
/// with multipath on.
#[tokio::test]
async fn two_dials_of_a_node_that_dropped_the_peer_with_the_answers_read_in_reverse_leave_one_session_larger_dialer_with_multipath_on()
 {
    two_dials_reversed(true, true).await;
}

// ---------------------------------------------------------------------------
// A crossed msg1 read past the heard floor
// ---------------------------------------------------------------------------

/// Longer than the 15 s heard floor, below which a heard peering is not
/// replaced.
const SILENCE: Duration = Duration::from_secs(16);

/// Give `tn` a loopback transport `id` whose own address is `addr`. A copy
/// of `crossed_dial::add_transport`, which is private.
fn loopback(tn: &mut TestNode, id: TransportId, addr: TransportAddr) {
    let lo = LoopbackTransport::with_mtu(id, addr, 1280, LOOPBACK_REGISTRY.clone());
    tn.node
        .runtime
        .transports
        .insert(id, TransportHandle::Loopback(lo));
}

/// Crossed dials whose larger node's msg1 reaches the smaller node late.
/// The larger node reads the smaller node's msg1 and answers it; the
/// smaller node installs from that answer to its own dial, and only then,
/// having last heard the larger node `quiet` ago, reads the larger node's
/// msg1. With `other` the larger node dials from a second transport to a
/// second address of the smaller node's. Whether the two ends are left on
/// one working session.
async fn late_cross(on: bool, other: bool, quiet: Duration) -> Result<(), String> {
    let (mut nodes, s, l) = late_cross_pair(on, other, quiet).await;
    let out = settled(&mut nodes, s, l).await;
    cleanup_nodes(&mut nodes).await;
    out
}

/// The pair [`late_cross`] checks, once everything sent is delivered, with
/// the indices of the smaller and the larger node.
async fn late_cross_pair(on: bool, other: bool, quiet: Duration) -> (Vec<TestNode>, usize, usize) {
    let mut nodes = vec![loopback_node(on).await, loopback_node(on).await];
    let (s, l) = if nodes[0].node.node_addr() < nodes[1].node.node_addr() {
        (0, 1)
    } else {
        (1, 0)
    };
    let s_addr = *nodes[s].node.node_addr();
    let l_addr = *nodes[l].node.node_addr();
    let t1 = nodes[s].transport_id;
    let s1 = nodes[s].addr.clone();
    let l1 = nodes[l].addr.clone();
    let s_id = PeerIdentity::from_pubkey_full(nodes[s].node.identity().pubkey_full());
    let l_id = PeerIdentity::from_pubkey_full(nodes[l].node.identity().pubkey_full());
    let (l_tid, l_to) = if other {
        let t2 = TransportId::new(2);
        let s2 = alias(&s1, t2);
        let l2 = alias(&l1, t2);
        loopback(&mut nodes[s], t2, s2.clone());
        loopback(&mut nodes[l], t2, l2);
        (t2, s2)
    } else {
        (t1, s1)
    };
    nodes[s]
        .node
        .initiate_connection(t1, l1, l_id)
        .await
        .expect("precondition: the smaller node's dial starts");
    nodes[l]
        .node
        .initiate_connection(l_tid, l_to, s_id)
        .await
        .expect("precondition: the larger node's dial starts");
    deliver(&mut nodes[l]).await;
    assert!(
        nodes[l].node.get_peer(&s_addr).is_some(),
        "precondition: the larger node promoted on the smaller node's msg1"
    );
    // The smaller node reads the answer to its own dial and what follows
    // it; the larger node's msg1 is held back.
    let queued: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[s].packet_rx.try_recv().ok()).collect();
    let mut late = Vec::new();
    for packet in queued {
        if phase(&packet) == Some(PHASE_MSG1) {
            late.push(packet);
        } else {
            hand(&mut nodes[s].node, packet).await;
        }
    }
    assert_eq!(
        late.len(),
        1,
        "precondition: the larger node's one msg1 is held back"
    );
    nodes[s]
        .node
        .get_peer_mut(&l_addr)
        .expect("precondition: the smaller node installed from its own dial's msg2")
        .test_backdate_heard(quiet);
    for packet in late {
        hand(&mut nodes[s].node, packet).await;
    }
    pump(&mut nodes).await;
    (nodes, s, l)
}

/// A crossed msg1 the larger node sent from another transport, read by the
/// smaller node after it installed from its own dial and heard nothing for
/// longer than the heard floor, leaves one working session.
#[tokio::test]
async fn a_crossed_msg1_from_another_transport_read_past_the_heard_floor_leaves_one_session() {
    let out = late_cross(false, true, SILENCE).await;
    assert!(out.is_ok(), "defect: {out:?}");
}

/// [`a_crossed_msg1_from_another_transport_read_past_the_heard_floor_leaves_one_session`] with multipath on.
#[tokio::test]
async fn a_crossed_msg1_from_another_transport_read_past_the_heard_floor_leaves_one_session_with_multipath_on()
 {
    let out = late_cross(true, true, SILENCE).await;
    assert!(out.is_ok(), "defect: {out:?}");
}

/// As above, with the larger node's dial on the transport the smaller
/// node's dial used: a split accepted as behaviour, which link-dead and a
/// redial end. The smaller node replaces the session of its own
/// dial with the one the larger node's late msg1 offers, while the larger
/// node keeps the session of the smaller node's dial; no frame either sends
/// authenticates at the other, and link-dead drops both ends at the same
/// step. Then the smaller node dials the larger again, and the two ends
/// hold one session that carries a heartbeat each way.
async fn late_cross_outlasted(on: bool) {
    let what = "a crossed msg1 on the same transport read past the heard floor";
    let (mut nodes, s, l) = late_cross_pair(on, false, SILENCE).await;
    let floor = nodes[s].node.gate_params().interval;
    assert!(
        SILENCE > floor,
        "precondition: the late msg1 met a peering heard {SILENCE:?} ago, past the heard floor of {floor:?}"
    );
    assert_split(&nodes, s, l, what);
    outlast(&mut nodes, s, l, what).await;
    let out = settled(&mut nodes, s, l).await;
    cleanup_nodes(&mut nodes).await;
    assert!(
        out.is_ok(),
        "defect: after link-dead and the smaller node's redial: {out:?}"
    );
}

#[tokio::test]
async fn a_crossed_msg1_on_the_same_transport_read_past_the_heard_floor_leaves_one_session_after_link_dead_and_a_redial()
 {
    late_cross_outlasted(false).await;
}

/// [`a_crossed_msg1_on_the_same_transport_read_past_the_heard_floor_leaves_one_session_after_link_dead_and_a_redial`] with multipath on.
#[tokio::test]
async fn a_crossed_msg1_on_the_same_transport_read_past_the_heard_floor_leaves_one_session_after_link_dead_and_a_redial_with_multipath_on()
 {
    late_cross_outlasted(true).await;
}

/// The same late crossed msg1, read with the larger node heard just now,
/// inside the heard floor, leaves one working session with no link-dead
/// and no redial: the split the two tests above outlast comes from the
/// heard floor.
#[tokio::test]
async fn a_crossed_msg1_from_another_transport_read_inside_the_heard_floor_leaves_one_session() {
    let out = late_cross(false, true, Duration::ZERO).await;
    assert!(out.is_ok(), "defect: {out:?}");
}

/// [`a_crossed_msg1_from_another_transport_read_inside_the_heard_floor_leaves_one_session`] with multipath on.
#[tokio::test]
async fn a_crossed_msg1_from_another_transport_read_inside_the_heard_floor_leaves_one_session_with_multipath_on()
 {
    let out = late_cross(true, true, Duration::ZERO).await;
    assert!(out.is_ok(), "defect: {out:?}");
}

// ---------------------------------------------------------------------------
// A larger node's dial on an aged link after the smaller node's own rekey
// ---------------------------------------------------------------------------

/// The smaller node set the link up and, once the link is aged, rekeys it;
/// both ends cut over, so the smaller node's session is younger than the
/// rekey machine's session floor. What the larger node sends after the
/// cutover is lost, and the smaller node last heard it `quiet` ago. Then
/// the larger node dials the smaller node's second address. Whether the
/// two ends are left on one working session.
async fn aged_rekey(on: bool, quiet: Duration) -> Result<(), String> {
    let (mut nodes, d, p) = aged_rekey_pair(on, quiet).await;
    let out = settled(&mut nodes, d, p).await;
    cleanup_nodes(&mut nodes).await;
    out
}

/// The pair [`aged_rekey`] checks, once everything sent is delivered, with
/// the indices of the larger node, which dials, and the smaller.
async fn aged_rekey_pair(on: bool, quiet: Duration) -> (Vec<TestNode>, usize, usize) {
    let mut nodes = vec![
        make_test_node_with_config(with_path(rekey_config(60), on), 1280).await,
        make_test_node_with_config(with_path(rekey_config(60), on), 1280).await,
    ];
    let zero_smaller = nodes[0].node.node_addr() < nodes[1].node.node_addr();
    let (d, p) = if zero_smaller { (1, 0) } else { (0, 1) };
    let d_addr = *nodes[d].node.node_addr();
    let p_addr = *nodes[p].node.node_addr();
    initiate_handshake(&mut nodes, p, d).await;
    drain_all_packets(&mut nodes, false).await;
    assert!(
        nodes[d].node.get_peer(&p_addr).is_some() && nodes[p].node.get_peer(&d_addr).is_some(),
        "precondition: the two nodes are peered"
    );
    age_link(&mut nodes, d, p, trigger_age());

    // The smaller node's own rekey, completed at both ends.
    rekey_to_pending(&mut nodes, p, d).await;
    cutover(&mut nodes[p], &d_addr).await;
    heartbeat(&mut nodes[p], &d_addr).await;
    deliver(&mut nodes[d]).await;
    {
        let at_p = nodes[p]
            .node
            .get_peer(&d_addr)
            .expect("precondition: the smaller node holds the larger");
        let at_d = nodes[d]
            .node
            .get_peer(&p_addr)
            .expect("precondition: the larger node holds the smaller");
        assert!(
            at_d.pending_new_session().is_none()
                && at_d.our_index() == at_p.their_index()
                && at_p.our_index() == at_d.their_index(),
            "precondition: both ends cut over to the rekeyed session"
        );
    }
    let rekeyed = link_view(&nodes[p], &d_addr).our_index;
    let _lost = std::iter::from_fn(|| nodes[p].packet_rx.try_recv().ok()).count();
    nodes[p]
        .node
        .get_peer_mut(&d_addr)
        .expect("precondition: the smaller node holds the larger")
        .test_backdate_heard(quiet);

    // The larger node dials the smaller node's second address.
    quieten(&mut nodes[d], &p_addr);
    let tid = nodes[p].transport_id;
    let alternate = alias(&nodes[p].addr, tid);
    let p_npub = nodes[p].node.npub();
    let data = nodes[d]
        .node
        .api_connect(&p_npub, &alternate.to_string(), "loopback")
        .await
        .expect("precondition: api_connect on an alternate path succeeds");
    assert_eq!(data["refreshed"], true, "precondition: the dial starts");
    deliver(&mut nodes[p]).await;
    if quiet >= SILENCE {
        assert_ne!(
            link_view(&nodes[p], &d_addr).our_index,
            rekeyed,
            "precondition: the smaller node took the dial as a replacement of its young session"
        );
    }
    deliver(&mut nodes[d]).await;
    drain_all_packets(&mut nodes, false).await;
    (nodes, d, p)
}

/// A larger node's dial on the aged link the smaller node set up, made
/// after the smaller node's own rekey and longer than the heard floor
/// after the smaller node last heard it: a split accepted as behaviour,
/// which link-dead and a redial end. The smaller node takes the dial
/// as a replacement of its young session while the larger node keeps the
/// rekeyed one; no frame either sends authenticates at the other, and
/// link-dead drops both ends within the timeout and one step. Then the
/// larger node dials the smaller node's own address again, and the two ends
/// hold one session that carries a heartbeat each way.
async fn aged_rekey_outlasted(on: bool) {
    let what = "a larger node's dial on the aged link after the smaller node's rekey";
    let (mut nodes, d, p) = aged_rekey_pair(on, SILENCE).await;
    assert_split(&nodes, d, p, what);
    outlast(&mut nodes, d, p, what).await;
    let out = settled(&mut nodes, d, p).await;
    cleanup_nodes(&mut nodes).await;
    assert!(
        out.is_ok(),
        "defect: after link-dead and the larger node's redial: {out:?}"
    );
}

#[tokio::test]
async fn a_larger_dialers_dial_on_the_aged_link_after_the_smaller_nodes_rekey_leaves_one_session_after_link_dead_and_a_redial()
 {
    aged_rekey_outlasted(false).await;
}

/// [`a_larger_dialers_dial_on_the_aged_link_after_the_smaller_nodes_rekey_leaves_one_session_after_link_dead_and_a_redial`] with multipath on.
#[tokio::test]
async fn a_larger_dialers_dial_on_the_aged_link_after_the_smaller_nodes_rekey_leaves_one_session_after_link_dead_and_a_redial_with_multipath_on()
 {
    aged_rekey_outlasted(true).await;
}

/// The same dial with the larger node heard just now leaves one working
/// session with no link-dead and no redial: the split the two tests above
/// outlast comes from the heard floor.
#[tokio::test]
async fn a_larger_dialers_dial_on_the_aged_link_after_the_smaller_nodes_rekey_inside_the_heard_floor_leaves_one_session()
 {
    let out = aged_rekey(false, Duration::ZERO).await;
    assert!(out.is_ok(), "defect: {out:?}");
}

/// [`a_larger_dialers_dial_on_the_aged_link_after_the_smaller_nodes_rekey_inside_the_heard_floor_leaves_one_session`] with multipath on.
#[tokio::test]
async fn a_larger_dialers_dial_on_the_aged_link_after_the_smaller_nodes_rekey_inside_the_heard_floor_leaves_one_session_with_multipath_on()
 {
    let out = aged_rekey(true, Duration::ZERO).await;
    assert!(out.is_ok(), "defect: {out:?}");
}

// ---------------------------------------------------------------------------
// A dial reaped while another dial at its pair is in flight
// ---------------------------------------------------------------------------

/// Two dials from node 0 to node 1's one address, neither answered, so no
/// peer is held: the first dial's link is returned, with the second's link
/// still at the same pair.
async fn two_dials(nodes: &mut [TestNode]) -> LinkId {
    initiate_handshake(nodes, 0, 1).await;
    let first: Vec<LinkId> = nodes[0].node.peers.links().keys().copied().collect();
    assert_eq!(first.len(), 1, "precondition: the first dial has one link");
    initiate_handshake(nodes, 0, 1).await;
    assert_eq!(
        nodes[0].node.peers.links().len(),
        2,
        "precondition: two dials in flight at one pair"
    );
    assert!(
        nodes[0].node.peers.is_empty(),
        "precondition: no peer is held, so no peer's path keeps the connection"
    );
    first[0]
}

/// Reap the dial whose link is `first` at node 0, as its handshake timeout
/// does.
async fn reap(nodes: &mut [TestNode], first: LinkId) {
    nodes[0].node.cleanup_stale_connection(first, 0).await;
    assert!(
        !nodes[0].node.peers.links().contains_key(&first),
        "precondition: the first dial is reaped"
    );
}

/// On loopback, which records each close: reaping one of two dials at one
/// pair does not close the connection the other dial is running on.
async fn reaped_dial(on: bool) {
    let mut nodes = vec![loopback_node(on).await, loopback_node(on).await];
    let t1 = nodes[0].transport_id;
    let b1 = nodes[1].addr.clone();
    let first = two_dials(&mut nodes).await;
    reap(&mut nodes, first).await;
    let closed = match nodes[0].node.runtime.transports.get(&t1) {
        Some(TransportHandle::Loopback(t)) => t.closed(),
        _ => panic!("precondition: node 0's transport is loopback"),
    };
    cleanup_nodes(&mut nodes).await;
    assert!(
        !closed.contains(&b1),
        "defect: reaping a dial closed the connection another dial in flight uses: {closed:?}"
    );
}

/// [`reaped_dial`] with multipath off.
#[tokio::test]
async fn a_reaped_dial_leaves_a_connection_another_dial_in_flight_uses() {
    reaped_dial(false).await;
}

/// [`reaped_dial`] with multipath on.
#[tokio::test]
async fn a_reaped_dial_leaves_a_connection_another_dial_in_flight_uses_with_multipath_on() {
    reaped_dial(true).await;
}

/// On the BLE mock, whose pool holds one channel per address and closes it
/// when asked: reaping one of two dials on a channel leaves the channel
/// pooled for the other. Read with the pool's lock awaited, so a lock held
/// by the transport's own tasks cannot pass for a closed channel.
#[cfg(ble_available)]
async fn ble_reaped(on: bool) {
    use super::super::ble::{base_config, larger_second, link_genuinely, make_test_node_ble_from};
    let config = with_path(Config::new(), on);
    let mut nodes = vec![
        make_test_node_ble_from(1, base_config(), config.clone()).await,
        make_test_node_ble_from(2, base_config(), config).await,
    ];
    larger_second(&mut nodes);
    let _bank = link_genuinely(&nodes).await;
    let tid = nodes[0].transport_id;
    let b = nodes[1].addr.clone();
    let pooled = async |nodes: &[TestNode]| match nodes[0].node.runtime.transports.get(&tid) {
        Some(TransportHandle::Ble(t)) => t.is_verified(&b).await.is_some(),
        _ => panic!("precondition: node 0's transport is BLE"),
    };
    assert!(pooled(&nodes).await, "precondition: the BLE channel is up");
    let first = two_dials(&mut nodes).await;
    reap(&mut nodes, first).await;
    let kept = pooled(&nodes).await;
    cleanup_nodes(&mut nodes).await;
    assert!(
        kept,
        "defect: reaping a dial closed the BLE channel another dial in flight uses"
    );
}

/// [`ble_reaped`] with multipath off.
#[cfg(ble_available)]
#[tokio::test]
async fn a_reaped_ble_dial_leaves_the_channel_another_dial_in_flight_uses() {
    ble_reaped(false).await;
}

/// [`ble_reaped`] with multipath on.
#[cfg(ble_available)]
#[tokio::test]
async fn a_reaped_ble_dial_leaves_the_channel_another_dial_in_flight_uses_with_multipath_on() {
    ble_reaped(true).await;
}

// ---------------------------------------------------------------------------
// The move holds the dialed link
// ---------------------------------------------------------------------------

/// Two loopback nodes peered by node 0's dial, delivered until idle.
async fn dialed_pair(on: bool) -> Vec<TestNode> {
    let mut nodes = vec![loopback_node(on).await, loopback_node(on).await];
    initiate_handshake(&mut nodes, 0, 1).await;
    pump(&mut nodes).await;
    let b = *nodes[1].node.node_addr();
    assert!(
        nodes[0].node.get_peer(&b).is_some(),
        "precondition: node 0 holds node 1"
    );
    nodes
}

/// Node 0's later dial to node 1 at `dialed`, which node 1 answers as on
/// an aged link, its msg2 reaching node 0 from `answered`.
async fn answered_from(nodes: &mut [TestNode], dialed: TransportAddr, answered: &TransportAddr) {
    dial_at(nodes, 0, 1, dialed).await;
    let a = *nodes[0].node.node_addr();
    let held = nodes[1]
        .node
        .get_peer_mut(&a)
        .expect("precondition: node 1 holds node 0");
    held.test_backdate_heard(Duration::from_secs(60));
    held.test_backdate_session_established(AGED);
    let msg1 = nodes[1]
        .packet_rx
        .try_recv()
        .expect("precondition: the dial's msg1 is queued at node 1");
    nodes[1].node.handle_msg1(msg1).await;
    let mut msg2 = nodes[0]
        .packet_rx
        .try_recv()
        .expect("precondition: node 1's msg2 is queued at node 0");
    msg2.remote_addr = answered.clone();
    nodes[0].node.handle_msg2(msg2).await;
}

/// A dial answered from another address than the one dialed: the dialer
/// holds the dial's link, `Outbound` and set up at the address it dialed,
/// which tells a msg1 on the link from a redial (FRC-1201), and the peer at
/// the msg2's pair, a path of the link's bundle. The index
/// names the link at both, and the pair of the link it left at neither.
async fn adopted_address(on: bool) {
    let mut nodes = dialed_pair(on).await;
    let b = *nodes[1].node.node_addr();
    let t1 = nodes[0].transport_id;
    let home = nodes[1].addr.clone();
    let dialed = alias(&home, t1);
    let answered = alias(&home, t1);
    let left = nodes[0]
        .node
        .get_peer(&b)
        .map(|p| p.link_id())
        .expect("precondition: node 0 holds node 1");
    answered_from(&mut nodes, dialed.clone(), &answered).await;
    let node = &nodes[0].node;
    let peer = node
        .get_peer(&b)
        .expect("precondition: the move keeps the peer");
    let held = peer.link_id();
    let record = node
        .peers
        .links()
        .get(&held)
        .map(|k| (k.direction(), k.transport_id(), k.remote_addr().clone()));
    let at = (peer.transport_id(), peer.current_addr().cloned());
    let named = |addr: &TransportAddr| node.peers.links().index().get(&(t1, addr.clone())).copied();
    let index = (named(&dialed), named(&answered), named(&home));
    cleanup_nodes(&mut nodes).await;
    assert_ne!(
        held, left,
        "defect: node 0 holds node 1 on the link it left, not the dial's"
    );
    assert_eq!(
        record,
        Some((LinkDirection::Outbound, t1, dialed)),
        "defect: the moved link's record is not the dial's, at the address dialed"
    );
    assert_eq!(
        at,
        (Some(t1), Some(answered)),
        "defect: the peer is not held at the msg2's pair"
    );
    assert_eq!(
        index,
        (Some(held), Some(held), None),
        "defect: the index does not name the dial's link at the address dialed and at the msg2's pair alone"
    );
}

#[tokio::test]
async fn a_moved_links_address_is_the_one_dialed_and_the_msg2s_pair_is_its_path() {
    adopted_address(false).await;
}

/// [`a_moved_links_address_is_the_one_dialed_and_the_msg2s_pair_is_its_path`] with multipath on.
#[tokio::test]
async fn a_moved_links_address_is_the_one_dialed_and_the_msg2s_pair_is_its_path_with_multipath_on()
{
    adopted_address(true).await;
}

/// Two dials from the smaller node, both made before it holds the peer: a
/// crossing moves it onto the first, and then the second is answered. The
/// held link is then the first dial's, a link it dialed, so the second is
/// this node's own dial to a peer it holds on a link it dialed, and its
/// move ends the pin, as the peer's answer to it is the replacement or the
/// rekey that ends one (FRC-1201).
async fn second_ends_pin(on: bool) {
    use fips_core::proto::path::{Input, Pin};

    let (mut nodes, s, l) = ordered_pair(on, false).await;
    let s_addr = *nodes[s].node.node_addr();
    let l_addr = *nodes[l].node.node_addr();
    initiate_handshake(&mut nodes, s, l).await;
    initiate_handshake(&mut nodes, s, l).await;
    let mut dials: Vec<(LinkId, u32)> = nodes[s]
        .node
        .pending_outbound()
        .iter()
        .map(|((_, index), id)| (*id, *index))
        .collect();
    dials.sort_by_key(|(id, _)| id.as_u64());
    assert_eq!(dials.len(), 2, "precondition: two dials in flight");
    initiate_handshake(&mut nodes, l, s).await;
    let crossing = nodes[s]
        .packet_rx
        .try_recv()
        .expect("precondition: the larger node's msg1 is queued");
    nodes[s].node.handle_msg1(crossing).await;
    assert!(
        nodes[s].node.get_peer(&l_addr).is_some(),
        "precondition: the smaller node holds the larger on its msg1"
    );

    // The smaller node pins its active path.
    let (transport, addr) = nodes[s]
        .node
        .get_peer(&l_addr)
        .and_then(|p| p.active_path())
        .map(|a| (a.transport_id(), a.addr().clone()))
        .expect("precondition: an active path");
    nodes[s]
        .node
        .step_path(
            &l_addr,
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
    let pinned = |tn: &TestNode| {
        tn.node
            .get_peer(&l_addr)
            .and_then(|p| p.bundle())
            .and_then(|b| b.pin().cloned())
    };
    assert_eq!(
        pinned(&nodes[s]),
        Some(pin.clone()),
        "precondition: the smaller node pinned its path"
    );

    // The larger node answers both dials, the second as on an aged link;
    // the smaller node's answer to the larger's dial is not delivered.
    let msg1s: Vec<ReceivedPacket> = std::iter::from_fn(|| nodes[l].packet_rx.try_recv().ok())
        .filter(|p| phase(p) == Some(PHASE_MSG1))
        .collect();
    assert_eq!(
        msg1s.len(),
        2,
        "precondition: both msg1s reach the larger node"
    );
    let mut msg1s = msg1s.into_iter();
    let first = msg1s.next().expect("precondition: the first msg1");
    nodes[l].node.handle_msg1(first).await;
    let held = nodes[l]
        .node
        .get_peer_mut(&s_addr)
        .expect("precondition: the larger node holds the smaller");
    held.test_backdate_heard(Duration::from_secs(60));
    held.test_backdate_session_established(AGED);
    let second = msg1s.next().expect("precondition: the second msg1");
    nodes[l].node.handle_msg1(second).await;
    let msg2s: Vec<ReceivedPacket> = std::iter::from_fn(|| nodes[s].packet_rx.try_recv().ok())
        .filter(|p| phase(p) == Some(PHASE_MSG2))
        .collect();
    assert_eq!(msg2s.len(), 2, "precondition: both dials are answered");

    let mut msg2s = msg2s.into_iter();
    let index = |tn: &TestNode| tn.node.get_peer(&l_addr).and_then(|p| p.our_index());
    hand(
        &mut nodes[s].node,
        msg2s.next().expect("precondition: the first msg2"),
    )
    .await;
    assert_eq!(
        index(&nodes[s]),
        Some(SessionIndex::new(dials[0].1)),
        "precondition: the crossing moved the smaller node onto its first dial"
    );
    assert_eq!(
        pinned(&nodes[s]),
        Some(pin),
        "precondition: a crossing won on the tie-break keeps the pin"
    );
    hand(
        &mut nodes[s].node,
        msg2s.next().expect("precondition: the second msg2"),
    )
    .await;
    let moved = index(&nodes[s]);
    let after = pinned(&nodes[s]);
    cleanup_nodes(&mut nodes).await;
    assert_eq!(
        moved,
        Some(SessionIndex::new(dials[1].1)),
        "precondition: the second dial's answer moved the smaller node onto it"
    );
    assert_eq!(
        after, None,
        "defect: the second dial answered after a crossing kept the pin"
    );
}

#[tokio::test]
async fn a_second_dial_answered_after_a_crossing_ends_the_pin() {
    second_ends_pin(false).await;
}

/// [`a_second_dial_answered_after_a_crossing_ends_the_pin`] with multipath on.
#[tokio::test]
async fn a_second_dial_answered_after_a_crossing_ends_the_pin_with_multipath_on() {
    second_ends_pin(true).await;
}

/// Deliver what `tn` has received, polling nothing, until `done` holds of
/// it, for up to 2 s.
async fn until_at(tn: &mut TestNode, done: impl Fn(&TestNode) -> bool) {
    for _ in 0..200 {
        process_available_packets(std::slice::from_mut(tn)).await;
        if done(tn) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("precondition: the node reached the state within 2 s");
}

/// Crossed TCP dials where the larger node's handshake completes before the
/// smaller node's msg1 reaches it: the smaller node's connect is still in
/// flight when the larger node's msg1 arrives, so the smaller node installs
/// the peer as responder and the larger as initiator. The smaller node's
/// msg1 then reaches the larger node on its own connection, off the link
/// the larger node holds, and is answered into a redial (FRC-1201), while
/// the smaller node moves onto its own dial at
/// its msg2 by the tie-break. The smaller node's first frame on that
/// session installs the candidate in place of the larger node's peering,
/// so both ends end on the smaller node's dial, as for any crossed dials.
/// The link the smaller node moved off
/// is retired by the close rule, closing its connection.
async fn connect_window(on: bool) {
    let mut nodes = tcp_pair(on, false).await;
    let (s, l) = (1, 0);
    let s_addr = *nodes[s].node.node_addr();
    let l_addr = *nodes[l].node.node_addr();
    tcp_dial(&mut nodes, l, s).await;
    resolve_connect(&mut nodes[l]).await;
    tcp_dial(&mut nodes, s, l).await;
    let dial = nodes[s]
        .node
        .peers
        .connects()
        .first()
        .map(|c| c.link_id)
        .expect("precondition: the smaller node's connect is in flight");
    until_at(&mut nodes[s], |tn| tn.node.get_peer(&l_addr).is_some()).await;
    until_at(&mut nodes[l], |tn| tn.node.get_peer(&s_addr).is_some()).await;
    let held_l = nodes[l].node.get_peer(&s_addr).map(|p| p.link_id());
    resolve_connect(&mut nodes[s]).await;
    pump(&mut nodes).await;
    let moved = nodes[s].node.get_peer(&l_addr).map(|p| p.link_id());
    assert_eq!(
        moved,
        Some(dial),
        "defect: the smaller node did not move onto its own dial"
    );
    let first = settled(&mut nodes, s, l).await;
    let session = match first {
        Ok(()) => Ok(()),
        Err(_) => settled(&mut nodes, s, l).await,
    };
    let direction = |tn: &TestNode, peer: &NodeAddr| {
        tn.node
            .get_peer(peer)
            .and_then(|p| tn.node.peers.links().get(&p.link_id()))
            .map(|k| k.direction())
    };
    let directions = (direction(&nodes[s], &l_addr), direction(&nodes[l], &s_addr));
    let swapped = nodes[l].node.get_peer(&s_addr).map(|p| p.link_id()) != held_l
        && nodes[l].node.peers.redials().of(&s_addr).is_none();
    for _ in 0..100 {
        if pool(&nodes[s]).0 == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let pools = pool(&nodes[s]);
    let after = settled(&mut nodes, s, l).await;
    let found = audit(&mut nodes).await;
    cleanup_nodes(&mut nodes).await;
    assert!(
        session.is_ok() && swapped,
        "defect: the two ends are not on one session after the smaller node's first frame (swapped {swapped}): {session:?}"
    );
    assert_eq!(
        directions,
        (Some(LinkDirection::Outbound), Some(LinkDirection::Inbound)),
        "defect: the ends do not hold the smaller node's dial"
    );
    assert_eq!(
        pools,
        (0, 1),
        "defect: the connection the smaller node moved off is left open, or its own is closed"
    );
    assert!(
        after.is_ok() && found.is_empty(),
        "defect: the session or the maps after the swap: {after:?} {found:?}"
    );
}

#[tokio::test]
async fn a_tcp_crossing_with_one_msg1_inside_the_others_connect_window_settles_both_ends_on_the_smaller_nodes_dial_at_its_first_frame()
 {
    connect_window(false).await;
}

/// [`a_tcp_crossing_with_one_msg1_inside_the_others_connect_window_settles_both_ends_on_the_smaller_nodes_dial_at_its_first_frame`] with multipath on.
#[tokio::test]
async fn a_tcp_crossing_with_one_msg1_inside_the_others_connect_window_settles_both_ends_on_the_smaller_nodes_dial_at_its_first_frame_with_multipath_on()
 {
    connect_window(true).await;
}

// ---------------------------------------------------------------------------
// The close rule on a link of two paths
// ---------------------------------------------------------------------------

/// The closes `tn` asked of its loopback transport `id`, in order.
fn closes(tn: &TestNode, id: TransportId) -> Vec<TransportAddr> {
    match tn.node.runtime.transports.get(&id) {
        Some(TransportHandle::Loopback(t)) => t.closed(),
        _ => panic!("precondition: transport {id} is a loopback transport"),
    }
}

/// Link `nodes[0]` to a third loopback node, pushed onto `nodes`, by its
/// own dial, and give that node's link at `nodes[0]` a second path at
/// (`tid`, `at`), proven by the third node's frames: a link of two paths,
/// the second at a pair another node answers at. The offer finds the third
/// node not yet known capable, so node 0 asks it first, and probes `at` on
/// its answer. Loopback delivers what is sent to `at` to the node that owns
/// it, `nodes[1]`, so the test hands the probe from there to the third node
/// and its answer to node 0 as though it came from `at`, as a host behind
/// one shared address would see them.
async fn second_path(nodes: &mut Vec<TestNode>, tid: TransportId, at: &TransportAddr) {
    use super::super::paths::deliver_from;

    nodes.push(loopback_node(true).await);
    let c = nodes.len() - 1;
    initiate_handshake(nodes, 0, c).await;
    pump(nodes).await;
    let c_addr = *nodes[c].node.node_addr();
    nodes[0].node.offer_path(&c_addr, tid, at.clone()).await;
    deliver(&mut nodes[c]).await;
    deliver(&mut nodes[0]).await;
    let mut probes = 0;
    while let Ok(probe) = nodes[1].packet_rx.try_recv() {
        probes += 1;
        nodes[c].node.handle_encrypted_frame(probe).await;
    }
    deliver_from(&mut nodes[0], at).await;
    let peer = nodes[0]
        .node
        .get_peer(&c_addr)
        .expect("precondition: node 0 holds the third node");
    assert!(probes > 0, "precondition: node 0 probed {at}");
    assert!(
        !peer.past_feed(),
        "precondition: no test mutator touched the third node's bundle"
    );
    assert!(
        matches!(
            peer.path_match(tid, at),
            fips_core::proto::path::Match::Proven { .. }
        ),
        "precondition: the third node's link holds a proven second path at {at}"
    );
}

/// A crossing that moves node 0 off the link it held node 1 on retires that
/// link, and the close rule decides the connection at the link's setup pair.
/// Node 0's dial is answered from a third address of node 1's, so the moved
/// link holds no path at the pair it left; a second path of a third node's
/// link holds it, so the connection stays open.
#[tokio::test]
async fn a_crossing_retires_a_link_at_a_pair_another_links_second_path_holds_with_multipath_on() {
    let mut nodes = dialed_pair(true).await;
    let b = *nodes[1].node.node_addr();
    let t1 = nodes[0].transport_id;
    let home = nodes[1].addr.clone();
    second_path(&mut nodes, t1, &home).await;
    let left = nodes[0]
        .node
        .get_peer(&b)
        .map(|p| p.link_id())
        .expect("precondition: node 0 holds node 1");
    let dialed = alias(&home, t1);
    let answered = alias(&home, t1);
    answered_from(&mut nodes, dialed, &answered).await;
    let node = &nodes[0].node;
    let held = node
        .get_peer(&b)
        .map(|p| p.link_id())
        .expect("precondition: the move keeps the peer");
    let retired = !node.peers.links().contains_key(&left);
    let at_home = node.get_peer(&b).map(|p| p.path_match(t1, &home));
    let closed = closes(&nodes[0], t1);
    cleanup_nodes(&mut nodes).await;
    assert_ne!(
        held, left,
        "precondition: node 0 moved onto the dial's link"
    );
    assert!(retired, "precondition: the link node 0 left is retired");
    assert_eq!(
        at_home,
        Some(fips_core::proto::path::Match::None),
        "precondition: the moved link holds no path at the pair it left"
    );
    assert!(
        !closed.contains(&home),
        "defect: retiring the link closed the connection another link's second path holds: {closed:?}"
    );
}

/// A capable link of two paths, p on t1 and q on t2, with the peer active on
/// q: p is killed, left unanswered and discarded past its grace, so the
/// bundle releases it
/// while the link lives, and the close rule decides p's connection. A second
/// path of a third node's link holds p's pair, so the connection stays open,
/// where with nothing else on it it closes
/// (`paths::a_capable_links_original_connection_closes_when_its_path_is_discarded`).
#[tokio::test]
async fn a_released_path_at_a_pair_another_links_path_holds_stays_open_with_multipath_on() {
    use super::super::paths::{beat, loopback_mut, state_at, t2, two_transports};
    use fips_core::proto::path::{Input, PathRef};

    let (mut nodes, b, a2, _b2) = two_transports(1280).await;
    let t1 = TransportId::new(1);
    let p = nodes[1].addr.clone();
    second_path(&mut nodes, t1, &p).await;
    loopback_mut(&mut nodes[0], t1).typed(crate::transport::TransportType::TCP);
    let on_q = PathRef {
        transport: t2(),
        addr: a2,
    };
    beat(&mut nodes, Some(&on_q)).await;
    nodes[0]
        .node
        .get_peer_mut(&b)
        .expect("precondition: node 0 holds node 1")
        .kill_path(t1, &p);
    nodes[0].node.step_path(&b, Input::Poll).await;
    // Nothing node 0 sends towards node 1 now is answered, so p stays dead
    // through its grace, as a path whose pair has gone does.
    while nodes[1].packet_rx.try_recv().is_ok() {}
    crate::time::advance(Duration::from_secs(601));
    nodes[0].node.step_path(&b, Input::Poll).await;
    let released = state_at(&nodes[0], &b, t1, &p).is_none();
    let kept = nodes[0].node.get_peer(&b).is_some();
    let closed = closes(&nodes[0], t1);
    cleanup_nodes(&mut nodes).await;
    assert!(released, "precondition: p is discarded");
    assert!(kept, "precondition: the link lives on q");
    assert!(
        !closed.contains(&p),
        "defect: releasing p closed the connection another link's path holds: {closed:?}"
    );
}

// ---------------------------------------------------------------------------
// The close rule on a roamed link
// ---------------------------------------------------------------------------

/// Two loopback nodes, the smaller dialing the larger, so the larger holds
/// the smaller on an inbound link; the larger's transport is then typed TCP,
/// to stand in for one whose connections a close takes. A frame of the
/// smaller node's reaches the larger from a second address of the
/// smaller's: the link's one path roams there, a roam at multipath off and
/// a path `Moved` on. The larger then dials the smaller at that address, and
/// the smaller answers as on an aged link. The larger, whose peer's own dial
/// wins the tie-break, keeps its session and tears its dial down, and the
/// close rule finds the roamed path at the dial's pair, so the connection
/// the peer now runs on stays open.
async fn roamed_through(on: bool) {
    let (mut nodes, s, l) = ordered_pair(on, false).await;
    let s_addr = *nodes[s].node.node_addr();
    let l_addr = *nodes[l].node.node_addr();
    initiate_handshake(&mut nodes, s, l).await;
    pump(&mut nodes).await;
    let link = nodes[l]
        .node
        .get_peer(&s_addr)
        .map(|p| p.link_id())
        .expect("precondition: the larger node holds the smaller");
    assert_eq!(
        nodes[l]
            .node
            .peers
            .links()
            .get(&link)
            .map(|k| k.direction()),
        Some(LinkDirection::Inbound),
        "precondition: the larger node holds the smaller on the link the smaller dialed"
    );
    let session = nodes[l].node.get_peer(&s_addr).and_then(|p| p.our_index());
    let tid = nodes[l].transport_id;
    match nodes[l].node.runtime.transports.get_mut(&tid) {
        Some(TransportHandle::Loopback(t)) => t.typed(crate::transport::TransportType::TCP),
        _ => panic!("precondition: the larger node's transport is loopback"),
    }

    let roamed = alias(&nodes[s].addr, tid);
    heartbeat(&mut nodes[s], &l_addr).await;
    super::super::paths::deliver_from(&mut nodes[l], &roamed).await;
    let active = nodes[l]
        .node
        .get_peer(&s_addr)
        .and_then(|p| p.active_path())
        .map(|p| (p.transport_id(), p.addr().clone()));
    assert_eq!(
        active,
        Some((tid, roamed.clone())),
        "precondition: the frame roamed the link's one path"
    );

    dial_at(&mut nodes, l, s, roamed.clone()).await;
    let held = nodes[s]
        .node
        .get_peer_mut(&l_addr)
        .expect("precondition: the smaller node holds the larger");
    held.test_backdate_heard(Duration::from_secs(60));
    held.test_backdate_session_established(AGED);
    assert_eq!(
        deliver(&mut nodes[s]).await,
        1,
        "precondition: the larger node's msg1 reaches the smaller"
    );
    assert_eq!(
        deliver(&mut nodes[l]).await,
        1,
        "precondition: the smaller node's msg2 reaches the larger"
    );
    let kept = nodes[l].node.get_peer(&s_addr).and_then(|p| p.our_index());
    let dials = nodes[l].node.pending_outbound().len();
    let closed = closes(&nodes[l], tid);
    cleanup_nodes(&mut nodes).await;
    assert_eq!(
        (kept, dials),
        (session, 0),
        "precondition: the larger node kept its session and its dial is answered"
    );
    assert!(
        !closed.contains(&roamed),
        "defect: tearing the dial down closed the connection the roamed peer's path runs on: {closed:?}"
    );
}

#[tokio::test]
async fn a_tcp_peer_that_roamed_keeps_its_connection_through_a_crossing() {
    roamed_through(false).await;
}

/// [`a_tcp_peer_that_roamed_keeps_its_connection_through_a_crossing`] with multipath on.
#[tokio::test]
async fn a_tcp_peer_that_roamed_keeps_its_connection_through_a_crossing_with_multipath_on() {
    roamed_through(true).await;
}

// ---------------------------------------------------------------------------
// What a move closes of the link it left
// ---------------------------------------------------------------------------

/// Packets reaching `tn` over TCP, taken as they arrive until `enough` holds
/// of those taken. The limit counts polls 10 ms apart, so a loaded host only
/// makes the wait longer, and it fails as a precondition.
async fn arrived(
    tn: &mut TestNode,
    enough: impl Fn(&[ReceivedPacket]) -> bool,
) -> Vec<ReceivedPacket> {
    let mut got = Vec::new();
    for _ in 0..1000 {
        while let Ok(packet) = tn.packet_rx.try_recv() {
            got.push(packet);
        }
        if enough(&got) {
            return got;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let phases: Vec<Option<u8>> = got.iter().map(phase).collect();
    panic!("precondition: the packets reached the node within 1000 polls: {phases:?}");
}

/// Whether `packets` hold one of handshake phase `want`.
fn holds(packets: &[ReceivedPacket], want: u8) -> bool {
    packets.iter().any(|p| phase(p) == Some(want))
}

/// The first packet of handshake phase `want` in `packets`, taken out.
fn take_phase(packets: &mut Vec<ReceivedPacket>, want: u8) -> ReceivedPacket {
    let at = packets
        .iter()
        .position(|p| phase(p) == Some(want))
        .expect("precondition: a packet of the phase arrived");
    packets.remove(at)
}

/// Crossed TCP dials, each node's msg1 sent before either is read. The
/// larger node reads the smaller's and answers it. The smaller reads the
/// larger's msg1, promoting the larger on an inbound link and queueing its
/// msg2 on that link's connection, and at once the msg2 answering its own
/// dial, which moves it onto that dial's link and retires the inbound one.
/// No dial is on the inbound link's connection, so the move closes it: the
/// smaller node holds its dial's connection alone. The close lets the
/// connection's writer finish what was queued (FRC-1301), so the larger node
/// reads the msg2 its dial was answered with, and then the connection ends.
async fn left_closed(on: bool, zero_smaller: bool) {
    let mut nodes = tcp_pair(on, zero_smaller).await;
    let (s, l) = if zero_smaller { (0, 1) } else { (1, 0) };
    let s_addr = *nodes[s].node.node_addr();
    let l_addr = *nodes[l].node.node_addr();
    tcp_dial(&mut nodes, 0, 1).await;
    tcp_dial(&mut nodes, 1, 0).await;
    resolve_connect(&mut nodes[0]).await;
    resolve_connect(&mut nodes[1]).await;
    let s_dial: Vec<u32> = nodes[s]
        .node
        .pending_outbound()
        .keys()
        .map(|k| k.1)
        .collect();
    assert_eq!(
        s_dial.len(),
        1,
        "precondition: the smaller node's dial is pending"
    );
    assert_eq!(
        nodes[l].node.pending_outbound().len(),
        1,
        "precondition: the larger node's dial is pending"
    );

    let mut at_l = arrived(&mut nodes[l], |got| holds(got, PHASE_MSG1)).await;
    let msg1 = take_phase(&mut at_l, PHASE_MSG1);
    hand(&mut nodes[l].node, msg1).await;
    assert!(
        nodes[l].node.get_peer(&s_addr).is_some(),
        "precondition: the larger node holds the smaller on its msg1"
    );

    let mut at_s = arrived(&mut nodes[s], |got| {
        holds(got, PHASE_MSG1) && holds(got, PHASE_MSG2)
    })
    .await;
    let msg1 = take_phase(&mut at_s, PHASE_MSG1);
    let msg2 = take_phase(&mut at_s, PHASE_MSG2);
    hand(&mut nodes[s].node, msg1).await;
    assert!(
        nodes[s].node.get_peer(&l_addr).is_some(),
        "precondition: the smaller node holds the larger on its msg1"
    );
    hand(&mut nodes[s].node, msg2).await;
    assert_eq!(
        nodes[s].node.get_peer(&l_addr).and_then(|p| p.our_index()),
        Some(SessionIndex::new(s_dial[0])),
        "precondition: the smaller node moved onto its own dial's session"
    );
    for packet in at_s {
        hand(&mut nodes[s].node, packet).await;
    }
    for _ in 0..100 {
        if pool(&nodes[s]) == (0, 1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let s_pool = pool(&nodes[s]);

    let mut answered = false;
    for _ in 0..500 {
        process_available_packets(std::slice::from_mut(&mut nodes[l])).await;
        if nodes[l].node.pending_outbound().is_empty() {
            answered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for _ in 0..500 {
        if pool(&nodes[l]).1 == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let l_pool = pool(&nodes[l]);
    cleanup_nodes(&mut nodes).await;
    assert_eq!(
        s_pool,
        (0, 1),
        "defect: the smaller node holds a connection besides its dial's, or lost that one"
    );
    assert!(
        answered,
        "defect: the larger node never read the msg2 queued on the connection the move closed"
    );
    assert_eq!(
        l_pool.1, 0,
        "defect: the connection the move closed is still open at the larger node: {l_pool:?}"
    );
}

#[tokio::test]
async fn a_move_closes_the_left_links_connection_with_no_dial_on_it_smaller_first() {
    left_closed(false, true).await;
}

/// [`a_move_closes_the_left_links_connection_with_no_dial_on_it_smaller_first`] with multipath on.
#[tokio::test]
async fn a_move_closes_the_left_links_connection_with_no_dial_on_it_smaller_first_with_multipath_on()
 {
    left_closed(true, true).await;
}

#[tokio::test]
async fn a_move_closes_the_left_links_connection_with_no_dial_on_it_larger_first() {
    left_closed(false, false).await;
}

/// [`a_move_closes_the_left_links_connection_with_no_dial_on_it_larger_first`] with multipath on.
#[tokio::test]
async fn a_move_closes_the_left_links_connection_with_no_dial_on_it_larger_first_with_multipath_on()
{
    left_closed(true, false).await;
}

/// Node 0, holding node 1 on the link it dialed, dials node 1 again at a
/// second address and once more at the held link's own pair, and neither
/// msg1 is read yet. Node 1 answers the first as on an aged link, its msg2
/// reaching node 0 from a third address, and node 0 moves onto that dial and
/// retires the link it left. The second dial is still in flight on the left
/// link's pair, so the close rule leaves that connection open.
async fn flying_dial(on: bool) {
    let mut nodes = dialed_pair(on).await;
    let b = *nodes[1].node.node_addr();
    let a = *nodes[0].node.node_addr();
    let t1 = nodes[0].transport_id;
    let home = nodes[1].addr.clone();
    let dialed = alias(&home, t1);
    let answered = alias(&home, t1);
    let left = nodes[0]
        .node
        .get_peer(&b)
        .map(|p| p.link_id())
        .expect("precondition: node 0 holds node 1");
    dial_at(&mut nodes, 0, 1, dialed).await;
    let msg1 = nodes[1]
        .packet_rx
        .try_recv()
        .expect("precondition: the first dial's msg1 is queued at node 1");
    let before: Vec<LinkId> = nodes[0].node.peers.links().keys().copied().collect();
    initiate_handshake(&mut nodes, 0, 1).await;
    let second = nodes[0]
        .node
        .peers
        .links()
        .keys()
        .copied()
        .find(|id| !before.contains(id))
        .expect("precondition: the second dial has a link");
    while nodes[1].packet_rx.try_recv().is_ok() {}
    let held = nodes[1]
        .node
        .get_peer_mut(&a)
        .expect("precondition: node 1 holds node 0");
    held.test_backdate_heard(Duration::from_secs(60));
    held.test_backdate_session_established(AGED);
    nodes[1].node.handle_msg1(msg1).await;
    let mut msg2 = nodes[0]
        .packet_rx
        .try_recv()
        .expect("precondition: node 1's msg2 is queued at node 0");
    msg2.remote_addr = answered;
    nodes[0].node.handle_msg2(msg2).await;
    let node = &nodes[0].node;
    let moved = node.get_peer(&b).map(|p| p.link_id());
    let retired = !node.peers.links().contains_key(&left);
    let flying = node
        .peers
        .links()
        .get(&second)
        .map(|k| k.remote_addr().clone());
    let closed = closes(&nodes[0], t1);
    cleanup_nodes(&mut nodes).await;
    assert!(
        moved.is_some_and(|id| id != left) && retired,
        "precondition: node 0 moved off the link it held and retired it"
    );
    assert_eq!(
        flying,
        Some(home.clone()),
        "precondition: the second dial is in flight at the left link's pair"
    );
    assert!(
        !closed.contains(&home),
        "defect: the move closed the connection a dial in flight uses: {closed:?}"
    );
}

#[tokio::test]
async fn a_move_leaves_a_connection_a_dial_in_flight_uses() {
    flying_dial(false).await;
}

/// [`a_move_leaves_a_connection_a_dial_in_flight_uses`] with multipath on.
#[tokio::test]
async fn a_move_leaves_a_connection_a_dial_in_flight_uses_with_multipath_on() {
    flying_dial(true).await;
}
