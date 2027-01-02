//! The written order of what a node does to a peer's connections as the peer
//! comes, moves and goes: what it sends, opens and closes, which pair it marks
//! as the peer's, which dials it counts as failed, and what it logs of all
//! that.
//!
//! Most of this order is seen from outside. A close before a send loses the
//! packet, a mark taken off before the next is put on leaves a peer with no
//! proven link, and an operator reads the lines in the order they come. But
//! ordinary code holds it and no type does, so a change that swaps two of
//! these compiles, and the tests of what a change leaves behind pass.
//!
//! Each test puts one or two loopback nodes into a named state, writes down
//! everything one of them does while it takes one step (`node::order`'s
//! [`Act`]s, with the log lines of the same time in between), and compares it
//! with a list written here. The lists are what the node does. A list that has
//! to change means the behaviour changed.
//!
//! In a list, `t1 L` is the address named L on the transport `t1`, a packet is
//! given with its phase and length, and a line with its level, target and
//! message. The fields of a line are left out. The handshake counters that
//! moved come last, since where a counter moves among the lines is not
//! recorded. Some lists, those of a peer that goes above all, also have what
//! the node changes only in what it holds, which nothing outside it sees:
//! `bind`, `unbind`, `revoke` and `free` of a session index, each index given
//! the number of its first place in the list; `file` of the closed link's
//! replay record; and `drop link` and `drop entry`, of a handshake. S is the
//! node with the smaller node address, which wins a crossing of dials, and L
//! the one with the larger; TAP is an address the test reads.
//!
//! Not every step can be reached here: a release on a transport that keeps
//! marks (Bluetooth) is in `table/paths.rs`, and no state was found in which
//! the restart gates refuse a restart that this node's own dial revealed.

use super::super::crossed_dial::{Dial, cross_dials_from};
use super::super::paths::{
    active_of, disabled, hand, loopback, loopback_mut, second_transport, state_at, t2, take_packets,
};
use super::super::redial_loop::{Hop, Looping, Talk};
use super::super::roam_redial::{Multipath, Pair, Tapped, arm_from_tap};
use super::super::spanning_tree::{
    TestNode, cleanup_nodes, drain_all_packets, loopback_tap, node_as, ordered_ids, restarted_node,
};
use super::super::*;
use super::with_path;
use crate::config::PeerConfig;
use crate::node::order::{Act, Inner, did, watch, watched};
use crate::node::reject::{HandshakeReject, RejectReason};
use crate::node::stats::HandshakeStatsSnapshot;
use crate::peer::LinkOutput;
use crate::proto::fmp::wire::{PHASE_ESTABLISHED, PHASE_MSG1, PHASE_MSG2};
use crate::testutil::on_lines;
use crate::transport::{TransportHandle, TransportType};
use crate::utils::index::IndexAllocator;
use fips_core::proto::path::PathState;
use fips_core::proto::path::wire::{PathClose, PathCloseReason};
use fips_core::proto::rekey::{Slot, Teardown};
use fips_core::transport::TransportId;

// ------------------------------------------------------------- the recorder

/// The addresses a test gives names to.
type Names = Vec<(TransportAddr, &'static str)>;

/// What `node`'s handshakes have been counted as so far.
fn counters(node: &Node) -> HandshakeStatsSnapshot {
    node.stats().handshake.snapshot()
}

/// Everything one node does while this is held.
struct Tape {
    was: HandshakeStatsSnapshot,
    lines: tracing::subscriber::DefaultGuard,
    /// Whether the list has the changes of what the node holds.
    inner: bool,
}

impl Tape {
    /// Write down what the thread's nodes do from now on. Only `node` may be
    /// given anything to do until [`Tape::holds`].
    fn on(node: &Node) -> Tape {
        let lines = on_lines(|level, target, message| {
            did(|| Act::Line {
                level,
                target,
                message,
            })
        });
        watch();
        Tape {
            was: counters(node),
            lines,
            inner: false,
        }
    }

    /// [`Tape::on`], with what `node` changes in what it holds.
    fn within(node: &Node) -> Tape {
        Tape {
            inner: true,
            ..Tape::on(node)
        }
    }

    /// Stop, and hold what `node` did in `what` to the list `want`.
    #[track_caller]
    fn holds(self, node: &Node, names: &Names, what: &str, want: &[&str]) {
        drop(self.lines);
        let acts = watched();
        let mut seen = Vec::new();
        let mut got: Vec<String> = acts
            .iter()
            .filter(|act| self.inner || !matches!(act, Act::Inner(_)))
            .map(|act| match act {
                Act::Inner(inner) => within(inner, &mut seen),
                act => shown(act, names),
            })
            .collect();
        got.extend(moved(&self.was, &counters(node)));
        let at = (0..got.len().max(want.len()))
            .find(|&i| got.get(i).map(String::as_str) != want.get(i).copied());
        if let Some(at) = at {
            let got_at = got.get(at).map_or("nothing", String::as_str);
            let want_at = want.get(at).copied().unwrap_or("nothing");
            panic!(
                "defect: {what}: entry {at} is \"{got_at}\", and the written order has \"{want_at}\"\n  got: {got:#?}"
            );
        }
    }
}

/// `inner` as the lists write it, with a session index by its place in `seen`,
/// those of the list so far.
fn within(inner: &Inner, seen: &mut Vec<u32>) -> String {
    let mut nth = |index: &u32| {
        let at = seen.iter().position(|old| old == index);
        at.unwrap_or_else(|| {
            seen.push(*index);
            seen.len() - 1
        }) + 1
    };
    match inner {
        Inner::Bound(index) => format!("bind {}", nth(index)),
        Inner::Unbound(index) => format!("unbind {}", nth(index)),
        Inner::Revoked(index) => format!("revoke {}", nth(index)),
        Inner::Freed(index) => format!("free {}", nth(index)),
        Inner::Filed => "file".to_string(),
        Inner::Link => "drop link".to_string(),
        Inner::Entry => "drop entry".to_string(),
    }
}

/// `act` as the lists write it, with the addresses in `names` by their names.
fn shown(act: &Act, names: &Names) -> String {
    let at = |on: &TransportId, to: &TransportAddr| {
        let name = names.iter().find(|(addr, _)| addr == to);
        let name = name.map_or_else(|| to.to_string(), |(_, name)| name.to_string());
        format!("t{} {name}", on.as_u32())
    };
    match act {
        Act::Send {
            on,
            to,
            phase,
            len,
            went,
        } => {
            let what = match *phase {
                Some(PHASE_MSG1) => "msg1",
                Some(PHASE_MSG2) => "msg2",
                Some(PHASE_ESTABLISHED) => "frame",
                _ => "unparseable",
            };
            let refused = if *went { "" } else { " refused" };
            format!("send {} {what} {len}{refused}", at(on, to))
        }
        Act::Connect { on, to } => format!("connect {}", at(on, to)),
        Act::Close { on, to } => format!("close {}", at(on, to)),
        Act::Mark { on, to } => format!("mark {}", at(on, to)),
        Act::Unmark { on, to, gone } => {
            format!("unmark {}{}", at(on, to), if *gone { " gone" } else { "" })
        }
        Act::DialFailed { ended: true } => "dial failed, round over".to_string(),
        Act::DialFailed { ended: false } => "dial failed, round open".to_string(),
        Act::Inner(inner) => within(inner, &mut Vec::new()),
        Act::Line {
            level,
            target,
            message,
        } => {
            let target = target.strip_prefix("fips::node::").unwrap_or(target);
            let level = level.to_string().to_lowercase();
            format!("{level} {target}: {message}")
        }
    }
}

/// Each counter that moved from `was` to `now`, and by how much.
fn moved(was: &HandshakeStatsSnapshot, now: &HandshakeStatsSnapshot) -> Vec<String> {
    let read = |snapshot| match serde_json::to_value(snapshot) {
        Ok(serde_json::Value::Object(fields)) => fields,
        other => panic!("precondition: the counters are an object: {other:?}"),
    };
    let was: serde_json::Map<_, _> = read(was);
    let count = |value: Option<&serde_json::Value>| value.and_then(|v| v.as_u64()).unwrap_or(0);
    read(now)
        .iter()
        .map(|(name, now)| (name, count(Some(now)) - count(was.get(name))))
        .filter(|(_, by)| *by != 0)
        .map(|(name, by)| format!("count {name} {by}"))
        .collect()
}

#[test]
fn a_list_that_differs_in_one_entry_fails_and_names_it() {
    fn run(node: &mut Node, want: &[&str]) {
        let to = TransportAddr::from_string("somewhere");
        let (names, tape) = (vec![(to.clone(), "A")], Tape::on(node));
        did(|| Act::Close {
            on: TransportId::new(1),
            to,
        });
        tracing::info!(target: "fips::node::here", field = 7, "A line");
        node.stats_mut()
            .record_reject(RejectReason::Handshake(HandshakeReject::BadState));
        tape.holds(node, &names, "a planted order", want);
    }
    let mut node = make_node();
    let written = ["close t1 A", "info here: A line", "count bad_state 1"];
    run(&mut node, &written);
    let wrong: [&[&str]; 4] = [
        &[written[1], written[0], written[2]],
        &written[..2],
        &[written[0], written[1], written[2], written[2]],
        &["close t2 A", written[1], written[2]],
    ];
    for want in wrong {
        let run = std::panic::AssertUnwindSafe(|| run(&mut node, want));
        let why = std::panic::catch_unwind(run).expect_err("defect: a wrong list passes");
        let why = why.downcast_ref::<String>().expect("a message");
        assert!(
            why.starts_with("defect: a planted order: entry "),
            "defect: the failure does not name the entry: {why}"
        );
    }
}

// -------------------------------------------------------------- the drivers

/// S (0) and L (1), each with the multipath setting `on`, not linked, and the
/// clock stopped.
async fn two(on: bool) -> Vec<TestNode> {
    two_with(with_path(Config::new(), on), with_path(Config::new(), on)).await
}

/// [`two`] from the configurations of S and L.
async fn two_with(s: Config, l: Config) -> Vec<TestNode> {
    crate::time::freeze();
    let (small, large) = ordered_ids(true, Identity::generate);
    vec![node_as(small, s, 1280).await, node_as(large, l, 1280).await]
}

/// S and L with multipath off, L a configured peer of S, and S published as
/// running, so that a dial of S's that fails is owed a retry.
async fn two_configured() -> Vec<TestNode> {
    let mut nodes = two(false).await;
    let (npub, at) = (nodes[1].node.npub(), nodes[1].addr.to_string());
    nodes[0].node.replace_context(|context| {
        let mut config = (*context.config).clone();
        config.peers.push(PeerConfig::new(npub, "loopback", at));
        context.config = std::sync::Arc::new(config);
    });
    nodes[0].node.supervisor.force(NodeState::Running);
    nodes
}

/// S and L linked by S's dial, and quiet.
async fn linked(on: bool) -> Vec<TestNode> {
    linked_by(0, on).await
}

/// S and L linked by the dial of `nodes[by]`, and quiet.
async fn linked_by(by: usize, on: bool) -> Vec<TestNode> {
    let mut nodes = two(on).await;
    dial(&mut nodes, by, 1 - by).await;
    drain_all_packets(&mut nodes, false).await;
    let held = (0..2).all(|i| nodes[i].node.peer_count() == 1);
    assert!(held, "precondition: S and L hold each other");
    nodes
}

/// The names of the two nodes' own addresses.
fn names(nodes: &[TestNode]) -> Names {
    vec![(nodes[0].addr.clone(), "S"), (nodes[1].addr.clone(), "L")]
}

/// The identity of `tn`'s node, as another node dials it.
fn identity(tn: &TestNode) -> PeerIdentity {
    PeerIdentity::from_pubkey_full(tn.node.identity().pubkey_full())
}

/// `nodes[from]` dials `nodes[to]` at its own address.
async fn dial(nodes: &mut [TestNode], from: usize, to: usize) {
    let (id, at) = (identity(&nodes[to]), nodes[to].addr.clone());
    let tid = nodes[from].transport_id;
    let dialled = nodes[from].node.initiate_connection(tid, at, id).await;
    dialled.expect("precondition: the dial starts");
}

/// Hand `tn` every packet that has reached it, as its receive loop does.
async fn give(tn: &mut TestNode) {
    let packets = take_packets(tn);
    assert!(
        !packets.is_empty(),
        "precondition: a packet reached the node"
    );
    for packet in packets {
        hand(tn, packet).await;
    }
}

/// Hand S and L what had reached each of them before either handled any of it.
async fn give_both(nodes: &mut [TestNode]) {
    let queued: Vec<_> = nodes.iter_mut().map(take_packets).collect();
    for (tn, packets) in nodes.iter_mut().zip(queued) {
        for packet in packets {
            hand(tn, packet).await;
        }
    }
}

/// Hold that `node` has no link, handshake entry or pending connect left.
#[track_caller]
fn nothing_left(node: &Node) {
    let left = (
        node.link_count(),
        node.peers.handshakes().len(),
        node.peering.pending_connects.len(),
    );
    assert_eq!(
        left,
        (0, 0, 0),
        "defect: the links, entries and pending connects left"
    );
}

/// Move both clocks on by `secs` with nobody's timers run.
fn pass(secs: u64) {
    crate::time::advance(Duration::from_secs(secs));
    crate::time::step_wall(secs as i64 * 1000);
}

/// Have `tn` refuse the peer `who` from now on.
async fn deny(tn: &mut TestNode, who: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let (allow, deny) = (
        dir.path().join("peers.allow"),
        dir.path().join("peers.deny"),
    );
    std::fs::write(&deny, format!("{who}\n")).unwrap();
    tn.node.runtime.acl = crate::node::acl::PeerAclReloader::with_paths(allow, deny);
    tn.node.reload_peer_acl().await;
    dir
}

/// Have `tn` draw no session index from now on.
fn no_index(tn: &mut TestNode) {
    let mut none = IndexAllocator::with_max_attempts(0);
    for peer in tn.node.peers.values() {
        for ((_, index), _) in peer.link_bindings() {
            let kept = none.reserve(SessionIndex::new(index));
            kept.expect("precondition: each bound index once");
        }
    }
    *tn.node.peers.raw_indices() = none;
}

/// Replace `nodes[at]` by a node of the same identity and address that was
/// just started.
fn restart(nodes: &mut [TestNode], at: usize, on: bool) {
    let fresh = restarted_node(&nodes[at], with_path(Config::new(), on));
    nodes[at] = fresh;
}

/// The multipath setting `on`, at both ends of a [`Pair`].
fn both(on: bool) -> Multipath {
    if on { Multipath::On } else { Multipath::Off }
}

/// A (0) and B (1) linked for a minute, with a redial of A pending at B from
/// the address TAP.
async fn redialled(on: bool) -> (Pair, Tapped, Names) {
    let mut pair = Pair::new(both(on), true).await;
    pair.run(60).await;
    let tap = arm_from_tap(&mut pair, 0xD1A1).await;
    let mut names = names(&pair.nodes);
    names.push((tap.at.clone(), "TAP"));
    (pair, tap, names)
}

// ---------------------------------------------------- a dial and its answer

/// A msg1 from a peer that is not held is answered, and the peer installed.
#[tokio::test]
async fn a_msg1_that_promotes_is_answered_first() {
    let mut nodes = two(false).await;
    dial(&mut nodes, 0, 1).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[1].node));
    give(&mut nodes[1]).await;
    tape.holds(
        &nodes[1].node,
        &names,
        "a msg1 that promotes",
        &[
            "send t1 S msg2 69",
            "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
            "debug handlers::handshake: Connection promoted to active peer",
            "send t1 S frame 168",
            "trace tree: Sent TreeAnnounce",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// The msg2 that answers this node's dial installs the peer, whose pair is
/// marked before it is announced to.
#[tokio::test]
async fn a_msg2_that_promotes_marks_the_pair_before_the_announce() {
    let mut nodes = two(false).await;
    dial(&mut nodes, 0, 1).await;
    give(&mut nodes[1]).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    let msg2 = take_packets(&mut nodes[0]).remove(0);
    hand(&mut nodes[0], msg2).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a msg2 that promotes",
        &[
            "debug handlers::handshake: Outbound handshake completed",
            "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
            "debug handlers::handshake: Connection promoted to active peer",
            "mark t1 L",
            "info handlers::handshake: Peer promoted to active",
            "send t1 L frame 168",
            "trace tree: Sent TreeAnnounce",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// S and L dial each other, each answers the other's msg1, and `at` then
/// reads the msg2 that answers its own dial.
async fn crossed(at: usize, want: &[&str]) {
    let mut nodes = two(false).await;
    dial(&mut nodes, 0, 1).await;
    dial(&mut nodes, 1, 0).await;
    give_both(&mut nodes).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[at].node));
    let msg2 = take_packets(&mut nodes[at]).remove(0);
    hand(&mut nodes[at], msg2).await;
    tape.holds(&nodes[at].node, &names, "a crossing's msg2", want);
    cleanup_nodes(&mut nodes).await;
}

/// Crossed dials: L reads the msg2 of its own dial, which loses.
#[tokio::test]
async fn a_lost_crossing_keeps_the_session() {
    crossed(1, &[
        "debug handlers::handshake: Outbound handshake completed",
        "debug settle::exec::cross: Cross-connection: keeping inbound session and original their_index (peer outbound wins)",
        "debug tree: TreeAnnounce rate-limited, marking pending",
    ]).await;
}

/// Crossed dials: S reads the msg2 of its own dial, which wins, on the pair
/// its link is on already.
#[tokio::test]
async fn a_won_crossing_moves_the_session() {
    crossed(0, &[
        "debug handlers::handshake: Outbound handshake completed",
        "debug handlers::path: Path state changed",
        "debug handlers::path: Path state changed",
        "debug settle::exec::cross: Cross-connection: swapped to outbound session (our outbound wins)",
        "debug tree: TreeAnnounce rate-limited, marking pending",
    ]).await;
}

/// Crossed dials won on another transport: the new pair is marked before the
/// mark is taken off the old one.
async fn crossed_elsewhere(on: bool, want: &[&str]) {
    crate::time::freeze();
    let crossed = cross_dials_from(Dial::OtherTransport, with_path(Config::new(), on)).await;
    let (mut nodes, s, l) = (crossed.nodes, crossed.s, crossed.l);
    let names = vec![
        (nodes[s].addr.clone(), "S"),
        (nodes[l].addr.clone(), "L"),
        (crossed.to.1.clone(), "L2"),
    ];
    let tape = Tape::on(&nodes[s].node);
    hand(&mut nodes[s], crossed.msg2).await;
    tape.holds(&nodes[s].node, &names, "a crossing won elsewhere", want);
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_crossing_won_on_another_pair_marks_it_before_the_old_mark_goes() {
    crossed_elsewhere(false, &[
        "debug handlers::handshake: Outbound handshake completed",
        "debug handlers::path: Path state changed",
        "debug handlers::path: Path state changed",
        "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
        "mark t2 L2",
        "unmark t1 L",
        "debug settle::exec::cross: Cross-connection: swapped to outbound session (our outbound wins)",
        "close t1 L",
        "debug tree: TreeAnnounce rate-limited, marking pending",
    ]).await;
}

#[tokio::test]
async fn a_crossing_won_on_another_pair_marks_it_before_the_old_mark_goes_with_multipath_on() {
    crossed_elsewhere(true, &[
        "debug handlers::handshake: Outbound handshake completed",
        "debug handlers::path: Path state changed",
        "debug handlers::path: Path state changed",
        "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
        "mark t2 L2",
        "unmark t1 L",
        "debug settle::exec::cross: Cross-connection: swapped to outbound session (our outbound wins)",
        "close t1 L",
        "debug tree: TreeAnnounce rate-limited, marking pending",
    ]).await;
}

/// This node's dial finds its peer restarted: the held peer goes and the dial
/// is installed in its place.
async fn restart_on_own_dial(on: bool, want: &[&str]) {
    let mut nodes = linked(on).await;
    pass(20);
    restart(&mut nodes, 1, on);
    dial(&mut nodes, 0, 1).await;
    give(&mut nodes[1]).await;
    let (names, tape) = (names(&nodes), Tape::within(&nodes[0].node));
    let msg2 = take_packets(&mut nodes[0]).remove(0);
    hand(&mut nodes[0], msg2).await;
    tape.holds(&nodes[0].node, &names, "a restart on our own dial", want);
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_restart_our_own_dial_reveals_replaces_the_peer() {
    restart_on_own_dial(false, &[
        "debug handlers::handshake: Outbound handshake completed",
        "info handlers::handshake: Peer restart detected on our dial (epoch mismatch), replacing the stale peer",
        "debug handlers::mmp: MMP link teardown",
        "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
        "file",
        "unbind 1",
        "free 1",
        "drop link",
        "debug settle::exec::remove: Peer removed and state cleaned up",
        "unmark t1 L gone",
        "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
        "bind 2",
        "debug handlers::handshake: Connection promoted to active peer",
        "mark t1 L",
        "info handlers::handshake: Peer promoted to active",
        "send t1 L frame 168",
        "trace tree: Sent TreeAnnounce",
        "drop entry",
    ]).await;
}

#[tokio::test]
async fn a_restart_our_own_dial_reveals_replaces_the_peer_with_multipath_on() {
    restart_on_own_dial(true, &[
        "debug handlers::handshake: Outbound handshake completed",
        "info handlers::handshake: Peer restart detected on our dial (epoch mismatch), replacing the stale peer",
        "debug handlers::mmp: MMP link teardown",
        "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
        "file",
        "unbind 1",
        "free 1",
        "drop link",
        "debug settle::exec::remove: Peer removed and state cleaned up",
        "unmark t1 L gone",
        "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
        "bind 2",
        "debug handlers::handshake: Connection promoted to active peer",
        "mark t1 L",
        "info handlers::handshake: Peer promoted to active",
        "send t1 L frame 168",
        "trace tree: Sent TreeAnnounce",
        "drop entry",
    ]).await;
}

/// L's dial finds S restarted while it holds the msg1 of S's own dial as a
/// leg, which wins the tie-break: the dial goes and the leg takes the peer
/// over.
#[tokio::test]
async fn a_restart_leg_that_beats_our_own_dial_takes_the_peer_over() {
    let mut nodes = linked(false).await;
    pass(20);
    restart(&mut nodes, 0, false);
    dial(&mut nodes, 1, 0).await;
    dial(&mut nodes, 0, 1).await;
    for tn in nodes.iter_mut().rev() {
        let msg1 = take_packets(tn).remove(0);
        hand(tn, msg1).await;
    }
    let (names, tape) = (names(&nodes), Tape::within(&nodes[1].node));
    let msg2 = take_packets(&mut nodes[1]).remove(0);
    hand(&mut nodes[1], msg2).await;
    let want = [
        "debug handlers::handshake: Outbound handshake completed",
        "free 1",
        "drop entry",
        "drop link",
        "debug handlers::redial: Peer restart proven, replacing the peering by its leg",
        "debug handlers::path: Path state changed",
        "debug handlers::mmp: MMP link teardown",
        "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
        "file",
        "unbind 2",
        "free 2",
        "drop link",
        "info tree: Tree state updated after parent loss",
        "debug settle::exec::remove: Peer removed and state cleaned up",
        "unmark t1 S gone",
        "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
        "bind 3",
        "debug handlers::handshake: Connection promoted to active peer",
        "send t1 S frame 168",
        "trace tree: Sent TreeAnnounce",
        "drop entry",
        "debug handlers::path: Path state changed",
        "count restarts_proven 1",
    ];
    tape.holds(&nodes[1].node, &names, "a dial a restart leg beats", &want);
    cleanup_nodes(&mut nodes).await;
}

// ------------------------------------------------ dials that come to nothing

/// A dial over a transport that refuses the connect at once says nothing and
/// leaves nothing.
#[tokio::test]
async fn a_connect_refused_at_once_leaves_nothing_and_says_nothing() {
    let mut nodes = two_configured().await;
    let (tx, _rx) = packet_channel(8);
    let tid = TransportId::new(9);
    let tcp = crate::transport::tcp::TcpTransport::new(tid, None, Default::default(), tx);
    let transports = &mut nodes[0].node.runtime.transports;
    transports.insert(tid, TransportHandle::Tcp(tcp));
    let at = TransportAddr::from_string("10.0.0.1:1");
    let (names, id) = (vec![(at.clone(), "FAR")], identity(&nodes[1]));
    let tape = Tape::on(&nodes[0].node);
    let dialled = nodes[0].node.initiate_connection(tid, at, id).await;
    assert!(
        dialled.is_ok(),
        "defect: the caller is told of a refused connect: {dialled:?}"
    );
    let want = ["connect t9 FAR"];
    tape.holds(&nodes[0].node, &names, "a connect refused at once", &want);
    nothing_left(&nodes[0].node);
    cleanup_nodes(&mut nodes).await;
}

/// S and L with S's transport one that has to connect first, and a dial of
/// S's waiting for its connect.
async fn connecting() -> Vec<TestNode> {
    let mut nodes = two_configured().await;
    let tid = nodes[0].transport_id;
    loopback_mut(&mut nodes[0], tid).typed(TransportType::TCP);
    dial(&mut nodes, 0, 1).await;
    nodes
}

/// A dial over a transport that has to connect first asks for the connect and
/// sends nothing yet.
#[tokio::test]
async fn a_dial_that_connects_first_sends_nothing_before_it_has() {
    let mut nodes = two_configured().await;
    let tid = nodes[0].transport_id;
    loopback_mut(&mut nodes[0], tid).typed(TransportType::TCP);
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    dial(&mut nodes, 0, 1).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a dial that connects",
        &[
            "connect t1 L",
            "debug lifecycle: Transport connect initiated (non-blocking)",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// Its msg1 goes out once the connect has opened.
#[tokio::test]
async fn an_opened_connect_sends_the_msg1() {
    let mut nodes = connecting().await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    nodes[0].node.poll_pending_connects().await;
    tape.holds(
        &nodes[0].node,
        &names,
        "an opened connect",
        &[
            "debug lifecycle: Transport connected, starting handshake",
            "debug lifecycle: Connection initiated",
            "send t1 L msg1 114",
            "debug lifecycle: Sent Noise handshake message 1 (wire format)",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// Two connects found open by one poll are finished the later dial first, and
/// its msg1 goes out first.
#[tokio::test]
async fn connects_that_opened_together_are_finished_last_first() {
    let mut nodes = connecting().await;
    second_transport(&mut nodes[0], t2(), 1280);
    loopback_mut(&mut nodes[0], t2()).typed(TransportType::TCP);
    let l2 = second_transport(&mut nodes[1], t2(), 1280);
    let (id, at) = (identity(&nodes[1]), l2.clone());
    let dialled = nodes[0].node.initiate_connection(t2(), at, id).await;
    dialled.expect("precondition: the second dial starts");
    let mut names = names(&nodes);
    names.push((l2, "L2"));
    let tape = Tape::on(&nodes[0].node);
    nodes[0].node.poll_pending_connects().await;
    tape.holds(
        &nodes[0].node,
        &names,
        "two opened connects",
        &[
            "debug lifecycle: Transport connected, starting handshake",
            "debug lifecycle: Connection initiated",
            "send t2 L2 msg1 114",
            "debug lifecycle: Sent Noise handshake message 1 (wire format)",
            "debug lifecycle: Transport connected, starting handshake",
            "debug lifecycle: Connection initiated",
            "send t1 L msg1 114",
            "debug lifecycle: Sent Noise handshake message 1 (wire format)",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// A connect that fails is said and then counted.
#[tokio::test]
async fn a_failed_connect_is_logged_and_then_counted() {
    let mut nodes = connecting().await;
    let tid = nodes[0].transport_id;
    nodes[0].node.runtime.transports.remove(&tid);
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    nodes[0].node.poll_pending_connects().await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a failed connect",
        &[
            "warn lifecycle: Transport connect failed",
            "dial failed, round over",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// A connect that opens with no session index left to dial with.
#[tokio::test]
async fn an_opened_connect_with_no_index_left_ends_the_dial() {
    let mut nodes = connecting().await;
    no_index(&mut nodes[0]);
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    nodes[0].node.poll_pending_connects().await;
    let want = [
        "debug lifecycle: Transport connected, starting handshake",
        "warn lifecycle: Failed to start handshake after transport connect",
    ];
    tape.holds(&nodes[0].node, &names, "no index after a connect", &want);
    nothing_left(&nodes[0].node);
    cleanup_nodes(&mut nodes).await;
}

/// A dial with no session index left is refused to its caller, with no line.
#[tokio::test]
async fn a_dial_with_no_index_left_is_refused_and_says_nothing() {
    let mut nodes = two_configured().await;
    no_index(&mut nodes[0]);
    let (tid, at, id) = (
        nodes[0].transport_id,
        nodes[1].addr.clone(),
        identity(&nodes[1]),
    );
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    let dialled = nodes[0].node.initiate_connection(tid, at, id).await;
    assert!(
        matches!(dialled, Err(NodeError::IndexAllocationFailed(_))),
        "defect: the caller is told: {dialled:?}"
    );
    tape.holds(&nodes[0].node, &names, "a dial with no index", &[]);
    nothing_left(&nodes[0].node);
    cleanup_nodes(&mut nodes).await;
}

/// A dial of a peer barred after a redial loop.
#[tokio::test]
async fn a_dial_of_a_barred_peer_is_refused() {
    let mut nodes = two_configured().await;
    let (tid, at, id) = (
        nodes[0].transport_id,
        nodes[1].addr.clone(),
        identity(&nodes[1]),
    );
    nodes[0].node.bar_for_test(*id.node_addr());
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    let dialled = nodes[0].node.initiate_connection(tid, at, id).await;
    assert!(
        matches!(dialled, Err(NodeError::AccessDenied(_))),
        "defect: the caller is told: {dialled:?}"
    );
    tape.holds(
        &nodes[0].node,
        &names,
        "a barred dial",
        &[
            "debug handlers::handshake: Refused a peer barred after a redial loop",
            "count barred 1",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// A dial whose msg1 the transport refuses starts a connect to the address,
/// and the sweep of stale dials counts it, says so and then closes.
#[tokio::test]
async fn a_dial_that_could_not_send_is_swept_counted_before_it_is_closed() {
    let mut nodes = two_configured().await;
    let tid = nodes[0].transport_id;
    loopback(&nodes[0], tid).set_unconnected(true);
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    dial(&mut nodes, 0, 1).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a msg1 refused",
        &[
            "debug lifecycle: Connection initiated",
            "send t1 L msg1 114 refused",
            "connect t1 L",
            "warn lifecycle: Failed to send handshake message",
        ],
    );
    let tape = Tape::on(&nodes[0].node);
    nodes[0].node.check_timeouts().await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a failed dial swept",
        &[
            "dial failed, round over",
            "debug handlers::timeout: Failed handshake connection cleaned up",
            "close t1 L",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// A dial that is not answered is sent again, and ended at its deadline.
#[tokio::test]
async fn an_unanswered_dial_is_counted_before_it_is_closed() {
    let mut nodes = two_configured().await;
    dial(&mut nodes, 0, 1).await;
    pass(1);
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    nodes[0].node.drive_peer_timers(Node::interval_ms()).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a msg1 sent again",
        &[
            "send t1 L msg1 114",
            "debug handlers::timeout: Resent handshake msg1",
        ],
    );
    pass(30);
    let tape = Tape::on(&nodes[0].node);
    nodes[0].node.drive_peer_timers(Node::interval_ms()).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a dial reaped",
        &[
            "dial failed, round over",
            "debug handlers::timeout: Handshake connection timed out",
            "close t1 L",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// A msg2 from a peer the access list refuses closes the dial's connection
/// before the dial is counted.
#[tokio::test]
async fn a_msg2_the_access_list_refuses_closes_and_then_counts() {
    let mut nodes = two_configured().await;
    dial(&mut nodes, 0, 1).await;
    give(&mut nodes[1]).await;
    let who = nodes[1].node.npub();
    let _dir = deny(&mut nodes[0], &who).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    let msg2 = take_packets(&mut nodes[0]).remove(0);
    hand(&mut nodes[0], msg2).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a msg2 refused",
        &[
            "warn acl: Rejected peer by ACL",
            "close t1 L",
            "dial failed, round over",
            "count bad_state 1",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// A msg2 from a peer barred while the dial was open.
#[tokio::test]
async fn a_msg2_from_a_barred_peer_closes_its_dial() {
    let mut nodes = two_configured().await;
    dial(&mut nodes, 0, 1).await;
    give(&mut nodes[1]).await;
    let l = *nodes[1].node.node_addr();
    nodes[0].node.bar_for_test(l);
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    let msg2 = take_packets(&mut nodes[0]).remove(0);
    hand(&mut nodes[0], msg2).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a barred msg2",
        &[
            "debug handlers::handshake: Outbound handshake completed",
            "debug handlers::handshake: Refused a peer barred after a redial loop",
            "close t1 L",
            "count barred 1",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// S and L, S with room for one peer.
async fn two_with_room_for_one() -> Vec<TestNode> {
    let mut small = disabled();
    small.node.limits.max_peers = 1;
    two_with(small, disabled()).await
}

/// Have S hold a third node, which takes the one place it has.
async fn fill(nodes: &mut Vec<TestNode>) {
    nodes.push(node_as(Identity::generate(), disabled(), 1280).await);
    dial(nodes, 2, 0).await;
    give(&mut nodes[0]).await;
    assert_eq!(nodes[0].node.peer_count(), 1, "precondition: S is full");
}

/// A msg2 read once the peer table has filled up.
#[tokio::test]
async fn a_msg2_past_the_cap_is_logged_and_then_closed() {
    let mut nodes = two_with_room_for_one().await;
    dial(&mut nodes, 0, 1).await;
    give(&mut nodes[1]).await;
    let msg2 = take_packets(&mut nodes[0]).remove(0);
    fill(&mut nodes).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    hand(&mut nodes[0], msg2).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a msg2 at the cap",
        &[
            "debug handlers::handshake: Outbound handshake completed",
            "warn handlers::handshake: Failed to promote connection",
            "close t1 L",
            "count bad_state 1",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

// ---------------------------------------------- answers that come to nothing

/// A msg1 from a peer the access list refuses.
#[tokio::test]
async fn a_msg1_the_access_list_refuses_closes_the_connection() {
    let mut nodes = two(false).await;
    let who = nodes[0].node.npub();
    let _dir = deny(&mut nodes[1], &who).await;
    dial(&mut nodes, 0, 1).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[1].node));
    give(&mut nodes[1]).await;
    tape.holds(
        &nodes[1].node,
        &names,
        "a msg1 refused",
        &[
            "warn acl: Rejected peer by ACL",
            "close t1 S",
            "count bad_state 1",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// A msg1 past the peer cap.
#[tokio::test]
async fn a_msg1_past_the_cap_is_refused() {
    let mut nodes = two_with_room_for_one().await;
    fill(&mut nodes).await;
    dial(&mut nodes, 1, 0).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    give(&mut nodes[0]).await;
    tape.holds(&nodes[0].node, &names, "a msg1 at the cap", &[
        "debug handlers::handshake: Silent-dropping Msg1 at max_peers cap (early gate; no Msg2 sent)",
        "count max_peers 1",
    ]);
    cleanup_nodes(&mut nodes).await;
}

/// A msg1 with no session index left to answer it with.
#[tokio::test]
async fn a_msg1_with_no_index_left_is_refused() {
    let mut nodes = two(false).await;
    no_index(&mut nodes[1]);
    dial(&mut nodes, 0, 1).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[1].node));
    give(&mut nodes[1]).await;
    tape.holds(
        &nodes[1].node,
        &names,
        "an answer with no index",
        &[
            "warn handlers::handshake: Failed to allocate session index for inbound",
            "close t1 S",
            "count bad_state 1",
        ],
    );
    nothing_left(&nodes[1].node);
    cleanup_nodes(&mut nodes).await;
}

/// A msg2 the transport will not take ends the answer.
#[tokio::test]
async fn an_answer_that_cannot_be_sent_ends() {
    let mut nodes = two(false).await;
    dial(&mut nodes, 0, 1).await;
    let tid = nodes[1].transport_id;
    loopback(&nodes[1], tid).set_unconnected(true);
    let (names, tape) = (names(&nodes), Tape::on(&nodes[1].node));
    give(&mut nodes[1]).await;
    tape.holds(
        &nodes[1].node,
        &names,
        "a msg2 not sent",
        &[
            "send t1 S msg2 69 refused",
            "warn handlers::handshake: Failed to send msg2",
            "count bad_state 1",
        ],
    );
    nothing_left(&nodes[1].node);
    cleanup_nodes(&mut nodes).await;
}

/// `nodes[from]`'s dial of `nodes[to]`, answered by a msg2 that an interface
/// between two binds could not send. The answer waits for the msg1 to be sent
/// again, which is returned.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn answer_held(nodes: &mut [TestNode], from: usize, to: usize) -> ReceivedPacket {
    dial(nodes, from, to).await;
    let (tid, tn) = (nodes[to].transport_id, &mut nodes[to]);
    let msg1 = take_packets(tn).remove(0);
    let absent = super::clock::absent_ethernet(tid).await;
    let lo = tn.node.runtime.transports.insert(tid, absent);
    hand(tn, msg1.clone()).await;
    let lo = lo.expect("precondition: the node has its transport");
    let absent = tn.node.runtime.transports.insert(tid, lo);
    absent.expect("just put there").stop().await.ok();
    assert_eq!(
        (tn.node.link_count(), tn.node.peers.handshakes().len()),
        (1, 1),
        "precondition: the answer waits"
    );
    msg1
}

/// An answer that could not be sent at first installs the peer when it is
/// sent for the repeated msg1.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn an_answer_sent_late_promotes() {
    let mut nodes = two(false).await;
    let msg1 = answer_held(&mut nodes, 0, 1).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[1].node));
    hand(&mut nodes[1], msg1).await;
    tape.holds(
        &nodes[1].node,
        &names,
        "an answer sent late",
        &[
            "send t1 S msg2 69",
            "debug handlers::handshake: Resent msg2 for duplicate msg1",
            "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
            "debug handlers::handshake: Connection promoted to active peer",
            "send t1 S frame 168",
            "trace tree: Sent TreeAnnounce",
            "debug handlers::handshake: Promoted a pending inbound link after resending its msg2",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// The same once the peer table has filled up: the answer goes out and is
/// then given up.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn an_answer_sent_late_past_the_cap_is_logged_and_then_closed() {
    let mut nodes = two_with_room_for_one().await;
    let msg1 = answer_held(&mut nodes, 1, 0).await;
    fill(&mut nodes).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    hand(&mut nodes[0], msg1).await;
    let want = [
        "send t1 L msg2 69",
        "debug handlers::handshake: Resent msg2 for duplicate msg1",
        "warn handlers::handshake: Failed to promote inbound connection",
        "close t1 L",
        "count bad_state 1",
    ];
    tape.holds(
        &nodes[0].node,
        &names,
        "an answer sent late at the cap",
        &want,
    );
    cleanup_nodes(&mut nodes).await;
}

/// The same when no msg1 comes again: the answer ends at its deadline.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn an_answer_nobody_asks_for_again_is_logged_and_then_closed() {
    let mut nodes = two(false).await;
    answer_held(&mut nodes, 0, 1).await;
    pass(31);
    let (names, tape) = (names(&nodes), Tape::on(&nodes[1].node));
    nodes[1].node.check_timeouts().await;
    tape.holds(
        &nodes[1].node,
        &names,
        "an answer reaped",
        &[
            "debug handlers::timeout: Stale handshake connection timed out",
            "close t1 S",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

// ------------------------------------------------------------ how peers go

/// The operator disconnects the peer: it is told first, and its connection
/// closed last.
async fn operator_disconnect(on: bool, want: &[&str]) {
    let mut nodes = linked(on).await;
    let (names, npub) = (names(&nodes), nodes[1].node.npub());
    let tape = Tape::within(&nodes[0].node);
    let gone = nodes[0].node.api_disconnect(&npub).await;
    assert!(gone.is_ok(), "precondition: the disconnect is taken");
    tape.holds(&nodes[0].node, &names, "an operator disconnect", want);
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn an_operator_disconnect_notifies_first_and_closes_last() {
    operator_disconnect(
        false,
        &[
            "send t1 L frame 38",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
            "close t1 L",
            "info lifecycle: API disconnect completed",
        ],
    )
    .await;
}

#[tokio::test]
async fn an_operator_disconnect_notifies_first_and_closes_last_with_multipath_on() {
    operator_disconnect(
        true,
        &[
            "send t1 L frame 38",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
            "close t1 L",
            "info lifecycle: API disconnect completed",
        ],
    )
    .await;
}

/// The same with two paths: the notice goes on the active one.
#[tokio::test]
async fn an_operator_disconnect_of_a_peer_with_two_paths() {
    let (mut nodes, names) = two_paths().await;
    let npub = nodes[1].node.npub();
    let tape = Tape::within(&nodes[0].node);
    let gone = nodes[0].node.api_disconnect(&npub).await;
    assert!(gone.is_ok(), "precondition: the disconnect is taken");
    let want = [
        "send t1 L frame 38",
        "debug handlers::mmp: MMP link teardown",
        "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
        "file",
        "unbind 1",
        "free 1",
        "drop link",
        "debug settle::exec::remove: Peer removed and state cleaned up",
        "close t1 L",
        "info lifecycle: API disconnect completed",
    ];
    tape.holds(&nodes[0].node, &names, "a disconnect of two paths", &want);
    let tape = Tape::on(&nodes[0].node);
    nodes[0].node.drain_closes().await;
    tape.holds(
        &nodes[0].node,
        &names,
        "the closes left over",
        &[
            "close t2 L2",
            "debug handlers::path: Closed a released path's connection",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// The same with a redial of the peer pending, which goes with it.
#[tokio::test]
async fn an_operator_disconnect_drops_the_pending_redial_before_it_closes() {
    let (mut pair, _tap, names) = redialled(false).await;
    let npub = pair.nodes[0].node.npub();
    let tape = Tape::within(&pair.nodes[1].node);
    let gone = pair.nodes[1].node.api_disconnect(&npub).await;
    assert!(gone.is_ok(), "precondition: the disconnect is taken");
    let want = [
        "send t1 S frame 38",
        "debug handlers::mmp: MMP link teardown",
        "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
        "file",
        "unbind 1",
        "free 1",
        "drop link",
        "info tree: Tree state updated after parent loss",
        "debug settle::exec::remove: Peer removed and state cleaned up",
        "free 2",
        "debug lifecycle: Dropping the pending redial of a disconnected peer",
        "drop entry",
        "drop link",
        "close t1 TAP",
        "close t1 S",
        "info lifecycle: API disconnect completed",
    ];
    tape.holds(
        &pair.nodes[1].node,
        &names,
        "a disconnect with a redial",
        &want,
    );
    cleanup_nodes(&mut pair.nodes).await;
}

/// The peer says it is leaving.
async fn disconnect_received(on: bool, want: &[&str]) {
    let mut nodes = linked(on).await;
    let npub = nodes[0].node.npub();
    let gone = nodes[1].node.api_disconnect(&npub).await;
    assert!(gone.is_ok(), "precondition: the disconnect is taken");
    let (names, tape) = (names(&nodes), Tape::within(&nodes[0].node));
    give(&mut nodes[0]).await;
    tape.holds(&nodes[0].node, &names, "a disconnect received", want);
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_disconnect_received_removes_the_peer_and_then_its_mark() {
    disconnect_received(
        false,
        &[
            "info dataplane::dispatch: Peer sent disconnect notification",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
            "unmark t1 L gone",
        ],
    )
    .await;
}

#[tokio::test]
async fn a_disconnect_received_removes_the_peer_and_then_its_mark_with_multipath_on() {
    disconnect_received(
        true,
        &[
            "info dataplane::dispatch: Peer sent disconnect notification",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
            "unmark t1 L gone",
        ],
    )
    .await;
}

/// The peer has been silent for the link-dead timeout.
async fn link_dead(on: bool, want: &[&str]) {
    let mut nodes = linked(on).await;
    pass(40);
    let (names, tape) = (names(&nodes), Tape::within(&nodes[0].node));
    nodes[0].node.check_link_heartbeats().await;
    tape.holds(&nodes[0].node, &names, "a dead link", want);
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_dead_link_removes_the_peer_and_then_its_mark() {
    link_dead(
        false,
        &[
            "debug handlers::mmp: Removing peer: link dead timeout",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
            "unmark t1 L gone",
        ],
    )
    .await;
}

#[tokio::test]
async fn a_dead_link_removes_the_peer_and_then_its_mark_with_multipath_on() {
    link_dead(
        true,
        &[
            "debug handlers::mmp: Removing peer: link dead timeout",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
            "unmark t1 L gone",
        ],
    )
    .await;
}

/// The interface the peer's only path is on goes away.
async fn orphaned(on: bool, want: &[&str]) {
    let mut nodes = linked(on).await;
    let tid = nodes[0].transport_id;
    let (names, tape) = (names(&nodes), Tape::within(&nodes[0].node));
    nodes[0].node.path_presence(tid, false).await;
    tape.holds(&nodes[0].node, &names, "an interface gone", want);
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn an_interface_that_goes_takes_the_peer_with_it() {
    orphaned(
        false,
        &[
            "debug handlers::path: Path state changed",
            "debug handlers::path: Removing peer: its interface went away",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
        ],
    )
    .await;
}

#[tokio::test]
async fn an_interface_that_goes_takes_the_peer_with_it_with_multipath_on() {
    orphaned(
        true,
        &[
            "debug handlers::path: Path state changed",
            "debug handlers::path: Removing peer: its interface went away",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
        ],
    )
    .await;
}

/// The link's rekey machine ends the link, its counters spent.
async fn ended(on: bool, want: &[&str]) {
    let mut nodes = linked(on).await;
    let l = *nodes[1].node.node_addr();
    let (names, tape) = (names(&nodes), Tape::within(&nodes[0].node));
    let out = vec![LinkOutput::Teardown(Teardown::CounterExhausted)];
    nodes[0].node.run_link_step(&l, out).await;
    tape.holds(&nodes[0].node, &names, "a link its machine ended", want);
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_link_its_rekey_machine_ends_is_only_removed() {
    ended(
        false,
        &[
            "warn handlers::rekey: Link rekey machine ended the link",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
        ],
    )
    .await;
}

#[tokio::test]
async fn a_link_its_rekey_machine_ends_is_only_removed_with_multipath_on() {
    ended(
        true,
        &[
            "warn handlers::rekey: Link rekey machine ended the link",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
        ],
    )
    .await;
}

/// The same with the decrypt workers holding the peer's session: they are to
/// give it up before its index goes back.
#[cfg(unix)]
#[tokio::test]
async fn a_peer_that_goes_is_taken_from_the_workers_before_its_index_is_free() {
    let mut nodes = two(false).await;
    let pool = crate::node::decrypt_worker::DecryptWorkerPool::spawn(1);
    nodes[0].node.runtime.pools.set_decrypt(Some(pool));
    dial(&mut nodes, 0, 1).await;
    give(&mut nodes[1]).await;
    let msg2 = take_packets(&mut nodes[0]).remove(0);
    hand(&mut nodes[0], msg2).await;
    let l = *nodes[1].node.node_addr();
    let (names, tape) = (names(&nodes), Tape::within(&nodes[0].node));
    let out = vec![LinkOutput::Teardown(Teardown::CounterExhausted)];
    nodes[0].node.run_link_step(&l, out).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a link a worker reads",
        &[
            "warn handlers::rekey: Link rekey machine ended the link",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "revoke 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

// -------------------------------------------------- redials and restart legs

/// A same-epoch msg1 from another address is answered into a pending redial.
async fn redial_armed(on: bool, want: &[&str]) {
    let mut pair = Pair::new(both(on), true).await;
    pair.run(60).await;
    let mut names = names(&pair.nodes);
    let tape = Tape::on(&pair.nodes[1].node);
    let tap = arm_from_tap(&mut pair, 0xD1A1).await;
    names.push((tap.at.clone(), "TAP"));
    tape.holds(&pair.nodes[1].node, &names, "a redial armed", want);
    cleanup_nodes(&mut pair.nodes).await;
}

#[tokio::test]
async fn a_redial_is_answered_and_changes_nothing_else() {
    redial_armed(false, &[
        "debug handlers::redial: Same-epoch msg1 off the established link, answered into a pending redial",
        "send t1 TAP msg2 69",
        "count redials 1",
    ]).await;
}

#[tokio::test]
async fn a_redial_is_answered_and_changes_nothing_else_with_multipath_on() {
    redial_armed(true, &[
        "debug handlers::redial: Same-epoch msg1 off the established link, answered into a pending redial",
        "send t1 TAP msg2 69",
        "count redials 1",
    ]).await;
}

/// The redial's first frame proves it, and the peer is replaced by it.
async fn redial_proven(on: bool, want: &[&str]) {
    let (mut pair, mut tap, names) = redialled(on).await;
    tap.dialer.answered(&tap.msg2);
    let first = tap.frame(pair.nodes[1].transport_id);
    let tape = Tape::within(&pair.nodes[1].node);
    pair.nodes[1].node.process_packet(first).await;
    tape.holds(&pair.nodes[1].node, &names, "a redial proven", want);
    cleanup_nodes(&mut pair.nodes).await;
}

#[tokio::test]
async fn a_proven_redial_replaces_the_peer_without_touching_the_tree() {
    redial_proven(
        false,
        &[
            "debug handlers::redial: Redial proven by the peer's frame, replacing the peering",
            "debug handlers::path: Path state changed",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
            "unmark t1 S gone",
            "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
            "bind 2",
            "debug handlers::handshake: Connection promoted to active peer",
            "send t1 TAP frame 200",
            "trace tree: Sent TreeAnnounce",
            "drop entry",
            "debug handlers::path: Path state changed",
            "trace dataplane::dispatch: Received heartbeat",
            "count redials_proven 1",
        ],
    )
    .await;
}

#[tokio::test]
async fn a_proven_redial_replaces_the_peer_without_touching_the_tree_with_multipath_on() {
    redial_proven(
        true,
        &[
            "debug handlers::redial: Redial proven by the peer's frame, replacing the peering",
            "debug handlers::path: Path state changed",
            "debug handlers::mmp: MMP link teardown",
            "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
            "file",
            "unbind 1",
            "free 1",
            "drop link",
            "debug settle::exec::remove: Peer removed and state cleaned up",
            "unmark t1 S gone",
            "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
            "bind 2",
            "debug handlers::handshake: Connection promoted to active peer",
            "send t1 TAP frame 200",
            "trace tree: Sent TreeAnnounce",
            "drop entry",
            "debug handlers::path: Path state changed",
            "trace dataplane::dispatch: Received heartbeat",
            "count redials_proven 1",
        ],
    )
    .await;
}

/// A redial nothing came on ends at its deadline, its connection closed.
#[tokio::test]
async fn a_redial_that_expires_is_logged_and_then_closed() {
    let (mut pair, _tap, names) = redialled(false).await;
    pass(31);
    let tape = Tape::on(&pair.nodes[1].node);
    pair.nodes[1].node.check_timeouts().await;
    tape.holds(
        &pair.nodes[1].node,
        &names,
        "a redial expired",
        &[
            "debug handlers::timeout: Pending redial expired with no frame",
            "debug handlers::timeout: Stale handshake connection timed out",
            "close t1 TAP",
        ],
    );
    cleanup_nodes(&mut pair.nodes).await;
}

/// A second redial from another address takes the first one's place.
#[tokio::test]
async fn a_second_redial_closes_the_first_ones_connection() {
    let (mut pair, _tap, mut names) = redialled(false).await;
    pair.run(5).await;
    let tape = Tape::on(&pair.nodes[1].node);
    let second = arm_from_tap(&mut pair, 0xD1A2).await;
    names.push((second.at.clone(), "TAP2"));
    tape.holds(&pair.nodes[1].node, &names, "a second redial", &[
        "debug handlers::redial: A later redial replaces a pending redial its frame never proved",
        "close t1 TAP",
        "debug handlers::redial: Same-epoch msg1 off the established link, answered into a pending redial",
        "send t1 TAP2 msg2 69",
        "count redials 1",
    ]);
    cleanup_nodes(&mut pair.nodes).await;
}

/// A redial with no session index left to answer it with.
#[tokio::test]
async fn a_redial_with_no_index_left_is_refused() {
    let mut pair = Pair::new(Multipath::Off, true).await;
    pair.run(60).await;
    no_index(&mut pair.nodes[1]);
    let (at, _rx) = loopback_tap(pair.nodes[1].transport_id);
    let mut names = names(&pair.nodes);
    names.push((at.clone(), "TAP"));
    let (_dialer, msg1) =
        super::super::dialer::Dialer::new(&pair.nodes[0].node, &pair.nodes[1].node, 0xD1A1);
    let tid = pair.nodes[1].transport_id;
    let packet = ReceivedPacket::with_timestamp(tid, at, msg1, Node::now_ms());
    let tape = Tape::on(&pair.nodes[1].node);
    pair.nodes[1].node.process_packet(packet).await;
    let want = [
        "warn handlers::redial: Failed to allocate session index for a redial",
        "close t1 TAP",
        "count bad_state 1",
    ];
    tape.holds(&pair.nodes[1].node, &names, "a redial with no index", &want);
    cleanup_nodes(&mut pair.nodes).await;
}

/// A redial whose first frame comes from the pair the peer is held at is
/// taken onto the held link: the peer stays, and the redial's own connection
/// is closed.
async fn redial_adopted(on: bool, want: &[&str]) {
    let mut looping = Looping::new(false, both(on)).await;
    let t1 = looping.pair.nodes[1].transport_id;
    assert!(looping.redial(t2()).await, "precondition: a redial swapped");
    let held = looping.at.clone().expect("precondition: A is held").1;
    looping.talk(20, Talk::Heartbeats).await;
    let (msg1, at, mut rx, mut dialer) = looping.fresh(t1);
    let names = vec![(held.clone(), "HELD"), (at.clone(), "TAP")];
    let now = Node::now_ms();
    let packet = ReceivedPacket::with_timestamp(t1, at, msg1, now);
    looping.pair.nodes[1].node.process_packet(packet).await;
    let msg2 = rx.try_recv().expect("precondition: the redial is answered");
    dialer.answered(&msg2.data);
    let proof = ReceivedPacket::with_timestamp(t2(), held, dialer.frame(), now);
    let tape = Tape::on(&looping.pair.nodes[1].node);
    looping.pair.nodes[1].node.process_packet(proof).await;
    let node = &looping.pair.nodes[1].node;
    tape.holds(node, &names, "a redial adopted", want);
    cleanup_nodes(&mut looping.pair.nodes).await;
}

#[tokio::test]
async fn a_redial_adopted_onto_the_held_link_closes_only_its_own_connection() {
    redial_adopted(false, &[
        "debug handlers::path: Path state changed",
        "debug handlers::path: Path state changed",
        "send t2 HELD frame 200",
        "trace tree: Sent TreeAnnounce",
        "debug handlers::redial: Redial proven on the held link; moved the held link onto the redial's session",
        "close t1 TAP",
        "trace dataplane::dispatch: Received heartbeat",
        "count redials_adopted 1",
    ]).await;
}

#[tokio::test]
async fn a_redial_adopted_onto_the_held_link_closes_only_its_own_connection_with_multipath_on() {
    redial_adopted(true, &[
        "debug handlers::path: Path state changed",
        "debug handlers::path: Path state changed",
        "send t2 HELD frame 200",
        "trace tree: Sent TreeAnnounce",
        "debug handlers::redial: Redial proven on the held link; moved the held link onto the redial's session",
        "close t1 TAP",
        "trace dataplane::dispatch: Received heartbeat",
        "count redials_adopted 1",
    ]).await;
}

/// The sixth redial of a peer that goes back and forth between two transports
/// is refused as a loop: the peer is told on both links, removed and barred,
/// and this node's own dial to it, still connecting, goes too.
async fn redial_loop(on: bool, want: &[&str]) {
    let mut looping = Looping::new(false, both(on)).await;
    let t1 = looping.pair.nodes[1].transport_id;
    looping
        .rounds(5, 20, Talk::Heartbeats, Hop::Alternate)
        .await;
    let held = looping.at.clone().expect("precondition: A is held").1;
    let to = if looping.held_tid == t1 { t2() } else { t1 };
    // B dials A too, over a transport that has to connect first.
    let t3 = TransportId::new(3);
    second_transport(&mut looping.pair.nodes[1], t3, 1280);
    loopback_mut(&mut looping.pair.nodes[1], t3).typed(TransportType::TCP);
    let a = (
        looping.pair.nodes[0].addr.clone(),
        identity(&looping.pair.nodes[0]),
    );
    let dialled = looping.pair.nodes[1]
        .node
        .initiate_connection(t3, a.0.clone(), a.1);
    dialled.await.expect("precondition: B dials A");
    let (msg1, at, mut rx, mut dialer) = looping.fresh(to);
    let names = vec![(held, "HELD"), (at.clone(), "TAP"), (a.0, "A")];
    let now = Node::now_ms();
    let packet = ReceivedPacket::with_timestamp(to, at.clone(), msg1, now);
    looping.pair.nodes[1].node.process_packet(packet).await;
    let msg2 = rx.try_recv().expect("precondition: the redial is answered");
    dialer.answered(&msg2.data);
    let proof = ReceivedPacket::with_timestamp(to, at, dialer.frame(), now);
    let tape = Tape::within(&looping.pair.nodes[1].node);
    looping.pair.nodes[1].node.process_packet(proof).await;
    let node = &looping.pair.nodes[1].node;
    tape.holds(node, &names, "a redial loop", want);
    nothing_left(node);
    cleanup_nodes(&mut looping.pair.nodes).await;
}

#[tokio::test]
async fn a_redial_loop_notifies_on_both_links_before_either_closes() {
    redial_loop(false, &[
        "warn handlers::redial: Redial loop detected: disconnected the peer and refusing its connections",
        "send t1 TAP frame 38",
        "send t2 HELD frame 38",
        "debug handlers::mmp: MMP link teardown",
        "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
        "file",
        "unbind 1",
        "free 1",
        "drop link",
        "info tree: Tree state updated after parent loss",
        "debug settle::exec::remove: Peer removed and state cleaned up",
        "free 2",
        "debug lifecycle: Dropping the pending redial of a disconnected peer",
        "drop entry",
        "drop link",
        "close t1 TAP",
        "debug lifecycle: Dropping this node's own dial to a disconnected peer",
        "drop entry",
        "drop link",
        "close t2 HELD",
        "debug dataplane::encrypted: Unknown session index, dropping",
        "count alternating_loops 1",
        "count redial_loops 1",
    ]).await;
}

#[tokio::test]
async fn a_redial_loop_notifies_on_both_links_before_either_closes_with_multipath_on() {
    redial_loop(true, &[
        "warn handlers::redial: Redial loop detected: disconnected the peer and refusing its connections",
        "send t1 TAP frame 38",
        "send t2 HELD frame 38",
        "debug handlers::mmp: MMP link teardown",
        "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
        "file",
        "unbind 1",
        "free 1",
        "drop link",
        "info tree: Tree state updated after parent loss",
        "debug settle::exec::remove: Peer removed and state cleaned up",
        "free 2",
        "debug lifecycle: Dropping the pending redial of a disconnected peer",
        "drop entry",
        "drop link",
        "close t1 TAP",
        "debug lifecycle: Dropping this node's own dial to a disconnected peer",
        "drop entry",
        "drop link",
        "close t2 HELD",
        "debug dataplane::encrypted: Unknown session index, dropping",
        "count alternating_loops 1",
        "count redial_loops 1",
    ]).await;
}

/// Nodes linked by L's dial both dial again on a second transport, and each
/// answers the other's dial as a redial. S reads the msg2 of its own dial and
/// moves onto it, as does L, which dialled the link it holds. S then gives the
/// redial it holds up at L's first frame on it, since its own dial wins.
#[tokio::test]
async fn a_redial_our_own_dial_beats_is_closed_at_its_first_frame() {
    let mut nodes = linked_by(1, false).await;
    pass(20);
    super::heartbeat_reaches(&mut nodes, 0, 1).await.unwrap();
    super::heartbeat_reaches(&mut nodes, 1, 0).await.unwrap();
    let s2 = second_transport(&mut nodes[0], t2(), 1280);
    let l2 = second_transport(&mut nodes[1], t2(), 1280);
    let (s_id, l_id) = (identity(&nodes[0]), identity(&nodes[1]));
    let dialled = nodes[0].node.initiate_connection(t2(), l2.clone(), l_id);
    dialled.await.expect("precondition: S dials");
    let dialled = nodes[1].node.initiate_connection(t2(), s2.clone(), s_id);
    dialled.await.expect("precondition: L dials");
    give_both(&mut nodes).await;
    let mut names = names(&nodes);
    names.extend([(s2, "S2"), (l2, "L2")]);
    let (s, l) = (*nodes[0].node.node_addr(), *nodes[1].node.node_addr());
    let redial = nodes[0].node.peers.redials().of(&l);
    let redial = redial.expect("precondition: S holds L's dial as a redial");

    let tape = Tape::on(&nodes[0].node);
    give(&mut nodes[0]).await;
    tape.holds(&nodes[0].node, &names, "a second dial answered", &[
        "debug handlers::handshake: Outbound handshake completed",
        "debug handlers::path: Path state changed",
        "debug handlers::path: Path state changed",
        "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
        "mark t2 L2",
        "unmark t1 L",
        "debug settle::exec::cross: Cross-connection: swapped to outbound session (our outbound wins)",
        "close t1 L",
        "send t2 L2 frame 168",
        "trace tree: Sent TreeAnnounce",
    ]);

    // L moves onto its own dial, as it has not yet heard S on S's, and sends.
    let msg2 = take_packets(&mut nodes[1]).remove(0);
    hand(&mut nodes[1], msg2).await;
    super::super::rekey_parity::heartbeat(&mut nodes[1], &s).await;
    let on_redial = |packet: &ReceivedPacket| {
        let header = crate::proto::fmp::wire::EncryptedHeader::parse(&packet.data);
        header.is_some_and(|h| h.receiver_idx == redial.index)
    };
    let first = take_packets(&mut nodes[0]).into_iter().find(on_redial);
    let first = first.expect("precondition: L sends on the redial");
    let tape = Tape::on(&nodes[0].node);
    hand(&mut nodes[0], first).await;
    tape.holds(&nodes[0].node, &names, "a redial given up", &[
        "debug handlers::redial: Redial crossed this node's own dial, which wins the tie-break; dropping the redial",
        "debug dataplane::encrypted: Unknown session index, dropping",
    ]);
    cleanup_nodes(&mut nodes).await;
}

/// A restarted peer's msg1 is answered into a leg, and the peer held so far
/// stays until the leg's first frame, which replaces it.
async fn restart_held(on: bool, held: &[&str], proven: &[&str]) {
    let mut nodes = linked(on).await;
    pass(20);
    restart(&mut nodes, 0, on);
    dial(&mut nodes, 0, 1).await;
    let (names, tape) = (names(&nodes), Tape::on(&nodes[1].node));
    give(&mut nodes[1]).await;
    tape.holds(&nodes[1].node, &names, "a restart held as a leg", held);
    give(&mut nodes[0]).await;
    let first = take_packets(&mut nodes[1]).remove(0);
    let tape = Tape::within(&nodes[1].node);
    hand(&mut nodes[1], first).await;
    tape.holds(&nodes[1].node, &names, "a restart leg proven", proven);
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_restart_is_held_as_a_leg_until_its_first_frame() {
    restart_held(false, &[
        "debug handlers::redial: Peer restart (epoch mismatch) answered into a pending leg beside the live peering",
        "send t1 S msg2 69",
        "count restarts_held 1",
    ], &[
        "debug handlers::redial: Peer restart proven, replacing the peering by its leg",
        "debug handlers::path: Path state changed",
        "debug handlers::mmp: MMP link teardown",
        "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
        "file",
        "unbind 1",
        "free 1",
        "drop link",
        "info tree: Tree state updated after parent loss",
        "debug settle::exec::remove: Peer removed and state cleaned up",
        "unmark t1 S gone",
        "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
        "bind 2",
        "debug handlers::handshake: Connection promoted to active peer",
        "send t1 S frame 168",
        "trace tree: Sent TreeAnnounce",
        "drop entry",
        "debug handlers::path: Path state changed",
        "debug tree: Processed TreeAnnounce",
        "info tree: Parent switched, invalidated downstream coord cache entries, announcing to all peers",
        "debug tree: TreeAnnounce rate-limited, marking pending",
        "count restarts_proven 1",
    ]).await;
}

#[tokio::test]
async fn a_restart_is_held_as_a_leg_until_its_first_frame_with_multipath_on() {
    restart_held(true, &[
        "debug handlers::redial: Peer restart (epoch mismatch) answered into a pending leg beside the live peering",
        "send t1 S msg2 69",
        "count restarts_held 1",
    ], &[
        "debug handlers::redial: Peer restart proven, replacing the peering by its leg",
        "debug handlers::path: Path state changed",
        "debug handlers::mmp: MMP link teardown",
        "debug fips::node: Released path_mtu_lookup entry for an invalidated path",
        "file",
        "unbind 1",
        "free 1",
        "drop link",
        "info tree: Tree state updated after parent loss",
        "debug settle::exec::remove: Peer removed and state cleaned up",
        "unmark t1 S gone",
        "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
        "bind 2",
        "debug handlers::handshake: Connection promoted to active peer",
        "send t1 S frame 168",
        "trace tree: Sent TreeAnnounce",
        "drop entry",
        "debug handlers::path: Path state changed",
        "debug tree: Processed TreeAnnounce",
        "info tree: Parent switched, invalidated downstream coord cache entries, announcing to all peers",
        "debug tree: TreeAnnounce rate-limited, marking pending",
        "count restarts_proven 1",
    ]).await;
}

// --------------------------------------------------------- rekeys and paths

/// A rekey of S's, from its first message to S's move onto the new session.
async fn rekey(on: bool, steps: [&[&str]; 4]) {
    let mut nodes = linked(on).await;
    pass(130);
    let l = *nodes[1].node.node_addr();
    let names = names(&nodes);
    let tape = Tape::on(&nodes[0].node);
    start_link_rekey(&mut nodes[0].node, &l).await;
    tape.holds(&nodes[0].node, &names, "a rekey started", steps[0]);
    let tape = Tape::on(&nodes[1].node);
    give(&mut nodes[1]).await;
    tape.holds(&nodes[1].node, &names, "a rekey answered", steps[1]);
    let tape = Tape::on(&nodes[0].node);
    give(&mut nodes[0]).await;
    tape.holds(&nodes[0].node, &names, "a rekey's msg2 read", steps[2]);
    pass(3);
    let tape = Tape::on(&nodes[0].node);
    nodes[0].node.poll_link_rekeys().await;
    tape.holds(&nodes[0].node, &names, "a rekey's cutover", steps[3]);
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_rekey_cuts_over_before_it_prompts() {
    let steps: [&[&str]; 4] = [
        &[
            "send t1 L msg1 114",
            "debug handlers::rekey: Rekey initiated, sent msg1 on existing link",
        ],
        &[
            "send t1 S msg2 69",
            "debug handlers::handshake: Sent rekey msg2 response",
        ],
        &["debug handlers::handshake: Rekey completed (initiator), pending K-bit cutover"],
        &[
            "debug handlers::rekey: Rekey cutover complete (initiator), K-bit flipped",
            "send t1 L frame 37",
        ],
    ];
    rekey(false, steps).await;
}

#[tokio::test]
async fn a_rekey_cuts_over_before_it_prompts_with_multipath_on() {
    let steps: [&[&str]; 4] = [
        &[
            "send t1 L msg1 114",
            "debug handlers::rekey: Rekey initiated, sent msg1 on existing link",
        ],
        &[
            "send t1 S msg2 69",
            "debug handlers::handshake: Sent rekey msg2 response",
        ],
        &["debug handlers::handshake: Rekey completed (initiator), pending K-bit cutover"],
        &[
            "debug handlers::rekey: Rekey cutover complete (initiator), K-bit flipped",
            "send t1 L frame 37",
        ],
    ];
    rekey(true, steps).await;
}

/// A rekey prompt the transport refuses.
#[tokio::test]
async fn a_refused_rekey_prompt_is_logged() {
    let mut nodes = linked(false).await;
    let (l, tid) = (*nodes[1].node.node_addr(), nodes[0].transport_id);
    loopback(&nodes[0], tid).set_unconnected(true);
    let held = nodes[0].node.get_peer(&l).unwrap();
    let tag = held.epoch_tag(Slot::Current).expect("a current epoch");
    let (names, tape) = (names(&nodes), Tape::on(&nodes[0].node));
    let out = vec![LinkOutput::Prompt { tag }];
    nodes[0].node.run_link_step(&l, out).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a prompt refused",
        &[
            "send t1 L frame 37 refused",
            "connect t1 L",
            "debug handlers::rekey: Failed to send link rekey prompt",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// S and L linked over two transports, S holding both paths live with the one
/// it dialled active, and the names of their addresses.
async fn two_paths() -> (Vec<TestNode>, Names) {
    let mut nodes = linked(true).await;
    let s2 = second_transport(&mut nodes[0], t2(), 1280);
    let l2 = second_transport(&mut nodes[1], t2(), 1280);
    let l = *nodes[1].node.node_addr();
    nodes[0].node.offer_path(&l, t2(), l2.clone()).await;
    super::super::rekey_parity::pump(&mut nodes).await;
    assert_eq!(
        (
            state_at(&nodes[0], &l, t2(), &l2),
            active_of(&nodes[0], &l).0
        ),
        (Some(PathState::Live), nodes[0].transport_id),
        "precondition: both paths are live at S, and the first is active"
    );
    let mut names = names(&nodes);
    names.extend([(s2, "S2"), (l2, "L2")]);
    (nodes, names)
}

/// The peer closes the active path, and the link moves to the other.
#[tokio::test]
async fn a_path_the_peer_closes_moves_the_link() {
    let (mut nodes, names) = two_paths().await;
    let (s, l) = (*nodes[0].node.node_addr(), *nodes[1].node.node_addr());
    let paths = nodes[0]
        .node
        .get_peer(&l)
        .unwrap()
        .bundle()
        .unwrap()
        .paths();
    let active = paths.find(nodes[0].transport_id, &nodes[1].addr).unwrap();
    let close = PathClose {
        path_id: paths.get(active).unwrap().path_id(),
        reason: PathCloseReason::Operator,
    };
    let close = close.encode();
    let sent = nodes[1].node.send_encrypted_link_message(&s, &close);
    sent.await.expect("precondition: L's close goes out");
    let tape = Tape::on(&nodes[0].node);
    give(&mut nodes[0]).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "the active path closed",
        &[
            "debug handlers::path: Path message received",
            "debug handlers::path: Path state changed",
            "debug handlers::lookup: seed_path_mtu_for_link_peer: wrote link MTU",
            "info settle::exec::paths: Path switched",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// The transport of the path that is not active goes: the path is released,
/// and its connection closed in the same step.
#[tokio::test]
async fn a_released_path_has_its_connection_closed_in_the_same_step() {
    let (mut nodes, names) = two_paths().await;
    let tape = Tape::on(&nodes[0].node);
    nodes[0].node.path_removed(t2()).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a path released",
        &[
            "send t1 L frame 43",
            "debug handlers::path: Path message sent",
            "debug handlers::path: Path state changed",
            "close t2 L2",
            "debug handlers::path: Closed a released path's connection",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// A new pair the peer may be reached at is connected to where its transport
/// connects, and probed once the connection is up.
#[tokio::test]
async fn an_offered_path_is_connected_to_before_it_is_probed() {
    let (mut nodes, mut names) = two_paths().await;
    let t3 = TransportId::new(3);
    let l3 = second_transport(&mut nodes[1], t3, 1280);
    second_transport(&mut nodes[0], t3, 1280);
    loopback_mut(&mut nodes[0], t3).typed(TransportType::TCP);
    let l = *nodes[1].node.node_addr();
    names.push((l3.clone(), "L3"));
    let tape = Tape::on(&nodes[0].node);
    nodes[0].node.offer_path(&l, t3, l3).await;
    tape.holds(
        &nodes[0].node,
        &names,
        "a path offered",
        &["debug handlers::path: Path state changed", "connect t3 L3"],
    );
    let tape = Tape::on(&nodes[0].node);
    nodes[0].node.path_tick().await;
    tape.holds(
        &nodes[0].node,
        &names,
        "its connect opened",
        &[
            "send t3 L3 frame 1280",
            "debug handlers::path: Path message sent",
        ],
    );
    cleanup_nodes(&mut nodes).await;
}
