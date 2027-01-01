//! Characterization tests for the three under-tested MMP tick handlers.
//!
//! These lock in the *current* observable behavior of the MMP fan-out and
//! first-RTT paths so any refactor of them has an equality oracle. The
//! `check_link_heartbeats` handler already has a good oracle
//! (`heartbeat.rs` + `tcp.rs`) and is not re-covered here; this file
//! targets the three paths with no direct handler tests:
//!
//!   * `check_mmp_reports`         — link-layer mode/flag fan-out gating
//!   * `check_session_mmp_reports` — session mode + PathMtu gating + backoff dedup
//!   * `handle_receiver_report`    — the first-RTT tree re-evaluation branch
//!
//! Assertions capture what the code does today, surprising or not.
//!
//! Report-generation is probed through the reused `proto/mmp/` primitives
//! (`should_send_report` / `should_send_notification`): after a handler tick,
//! a *consumed* interval reads as "not due" (the report was built) while an
//! *ungated* interval still reads as "due" (the report was suppressed by the
//! mode/flag gate). This survives the later refactor because those primitives
//! stay in `proto/mmp/` unchanged.
//!
//! Two `#[cfg(test)]` production seams are used, both on `ActivePeer`:
//!   * `test_init_mmp(mode)`          — attach link MMP with a chosen mode to a
//!     bare (sessionless) peer, so mode gating is exercisable.
//!   * `test_backdate_session_start`  — age `session_elapsed_ms()` so a crafted
//!     ReceiverReport yields a positive RTT sample (first-RTT trigger).
//!
//! Neither changes any decision logic or threshold.

use super::*;
use crate::config::SessionMmpConfig;
use crate::node::probes::{ProbeAsk, ProbeEffect};
use crate::node::session::SessionEntry;
use crate::noise::HandshakeState;
use crate::peer::ActivePeer;
use crate::proto::mmp::{MmpMode, ReceiverReport};
use crate::proto::stp::{CoordEntry, ParentDeclaration, TreeCoordinate};

// ===========================================================================
// Helpers
// ===========================================================================

/// Insert a bare (sessionless) peer carrying link-layer MMP state in `mode`.
/// Returns the peer's NodeAddr.
fn insert_link_peer(node: &mut Node, mode: MmpMode) -> NodeAddr {
    let identity = make_peer_identity();
    let addr = *identity.node_addr();
    let mut peer = ActivePeer::new(identity, LinkId::new(1), 0);
    peer.test_init_mmp(mode);
    node.peers.raw().insert(addr, peer);
    addr
}

/// Link frames the node has sent to a keyed peer: above the highest counter
/// any crafted report here claims.
const LINK_FRAMES_SENT: u64 = 32;

/// A keyed peer whose address `wanted` accepts, carrying link MMP in mode
/// Full but no RTT yet, its session aged so a crafted ReceiverReport yields a
/// positive first RTT sample. A session's timestamp base exists only with its
/// keys, so the peer holds a session with the node. Returns the peer and its
/// NodeAddr.
fn aged_keyed_peer(node: &Node, wanted: impl Fn(&NodeAddr) -> bool) -> (ActivePeer, NodeAddr) {
    let remote = loop {
        let id = crate::Identity::generate();
        if wanted(id.node_addr()) {
            break id;
        }
    };
    let identity = fips_core::identity::PeerIdentity::from_pubkey_full(remote.pubkey_full());
    let addr = *identity.node_addr();
    let mut session = make_noise_session(node.identity(), &remote);
    // The node has sent on the link, so a crafted report's counters describe
    // frames it used: a report claiming a counter not yet sent is refused.
    for _ in 0..LINK_FRAMES_SENT {
        session
            .take_send_counter()
            .expect("a fresh session has counters");
    }
    let mut peer = ActivePeer::with_test_session(
        identity,
        LinkId::new(1),
        0,
        session,
        fips_core::utils::index::SessionIndex::new(1),
        fips_core::utils::index::SessionIndex::new(2),
        fips_core::transport::TransportId::new(1),
        fips_core::transport::TransportAddr::from_string("127.0.0.1:1"),
        fips_core::transport::LinkStats::new(),
        true,
        &crate::config::MmpConfig {
            mode: MmpMode::Full,
            ..crate::config::MmpConfig::default()
        },
        None,
    );
    // Age the session so a crafted ReceiverReport yields a positive RTT.
    peer.test_backdate_session_start(std::time::Duration::from_secs(10));
    (peer, addr)
}

/// Arm both sender and receiver link-MMP intervals so a report would be built.
fn arm_link_mmp(node: &mut Node, addr: &NodeAddr) {
    let mmp = node.get_peer_mut(addr).unwrap().mmp_mut().unwrap();
    mmp.sender.record_sent(1, 100, 500);
    mmp.receiver
        .record_recv(1, 100, 500, false, crate::time::mono_ms());
}

/// Complete an in-memory Noise IK handshake, returning the initiator session.
fn make_noise_session(
    our_identity: &crate::Identity,
    remote_identity: &crate::Identity,
) -> fips_core::noise::NoiseSession {
    let mut initiator =
        HandshakeState::new_initiator(our_identity.keypair(), remote_identity.pubkey_full());
    let mut responder = HandshakeState::new_responder(remote_identity.keypair());

    let mut init_epoch = [0u8; 8];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut init_epoch);
    initiator.set_local_epoch(init_epoch);
    let mut resp_epoch = [0u8; 8];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut resp_epoch);
    responder.set_local_epoch(resp_epoch);

    let msg1 = initiator.write_message_1().unwrap();
    responder.read_message_1(&msg1).unwrap();
    let msg2 = responder.write_message_2().unwrap();
    initiator.read_message_2(&msg2).unwrap();

    initiator.into_session().unwrap()
}

/// Insert an Established session carrying session-layer MMP state in `mode`.
/// Returns the destination NodeAddr.
fn insert_session(node: &mut Node, mode: MmpMode) -> NodeAddr {
    let remote = crate::Identity::generate();
    let remote_addr = *remote.node_addr();
    let session = make_noise_session(node.identity(), &remote);
    let mut entry = SessionEntry::keyed(
        remote_addr,
        session,
        crate::node::session::session_at(1000),
        true,
    );
    let cfg = SessionMmpConfig {
        mode,
        ..SessionMmpConfig::default()
    };
    entry.init_mmp(&cfg);
    node.sessions.insert(remote_addr, entry);
    remote_addr
}

/// Arm both sender and receiver session-MMP intervals.
fn arm_session_mmp(node: &mut Node, addr: &NodeAddr) {
    let mmp = node.sessions.get_mut(addr).unwrap().mmp_mut().unwrap();
    mmp.sender.record_sent(1, 100, 500);
    mmp.receiver
        .record_recv(1, 100, 500, false, crate::time::mono_ms());
}

// ===========================================================================
// check_mmp_reports — link-layer mode fan-out
// ===========================================================================

/// Full mode: both a SenderReport and a ReceiverReport are generated (both
/// intervals consumed).
#[tokio::test]
async fn mmp_full_mode_builds_sender_and_receiver_reports() {
    let mut node = make_node();
    let addr = insert_link_peer(&mut node, MmpMode::Full);
    arm_link_mmp(&mut node, &addr);

    node.check_mmp_reports().await;

    let mmp = node.get_peer(&addr).unwrap().mmp().unwrap();
    let now = crate::time::mono_ms();
    assert!(
        !mmp.sender.should_send_report(now),
        "Full mode consumes the sender interval (SenderReport built)"
    );
    assert!(
        !mmp.receiver.should_send_report(now),
        "Full mode consumes the receiver interval (ReceiverReport built)"
    );
}

/// Lightweight mode: only a ReceiverReport is generated; the sender interval
/// is left intact (no SenderReport in Lightweight).
#[tokio::test]
async fn mmp_lightweight_mode_builds_receiver_report_only() {
    let mut node = make_node();
    let addr = insert_link_peer(&mut node, MmpMode::Lightweight);
    arm_link_mmp(&mut node, &addr);

    node.check_mmp_reports().await;

    let mmp = node.get_peer(&addr).unwrap().mmp().unwrap();
    let now = crate::time::mono_ms();
    assert!(
        mmp.sender.should_send_report(now),
        "Lightweight mode suppresses the SenderReport (sender interval intact)"
    );
    assert!(
        !mmp.receiver.should_send_report(now),
        "Lightweight mode still builds the ReceiverReport (receiver interval consumed)"
    );
}

/// Minimal mode: neither report is generated; both intervals stay intact.
#[tokio::test]
async fn mmp_minimal_mode_builds_nothing() {
    let mut node = make_node();
    let addr = insert_link_peer(&mut node, MmpMode::Minimal);
    arm_link_mmp(&mut node, &addr);

    node.check_mmp_reports().await;

    let mmp = node.get_peer(&addr).unwrap().mmp().unwrap();
    let now = crate::time::mono_ms();
    assert!(
        mmp.sender.should_send_report(now),
        "Minimal mode suppresses the SenderReport"
    );
    assert!(
        mmp.receiver.should_send_report(now),
        "Minimal mode suppresses the ReceiverReport"
    );
}

/// Periodic operator logging fires once per interval: a fresh peer is due for
/// a log, and after one tick the log is marked (not due again within the
/// interval).
#[tokio::test]
async fn mmp_should_log_marks_logged_once_per_interval() {
    let mut node = make_node();
    let addr = insert_link_peer(&mut node, MmpMode::Full);

    assert!(
        node.get_peer(&addr)
            .unwrap()
            .mmp()
            .unwrap()
            .should_log(crate::time::mono_ms()),
        "a freshly created peer is due for its first operator log"
    );

    node.check_mmp_reports().await;

    assert!(
        !node
            .get_peer(&addr)
            .unwrap()
            .mmp()
            .unwrap()
            .should_log(crate::time::mono_ms()),
        "after one tick the log is marked and not due again within the interval"
    );
}

// ===========================================================================
// check_session_mmp_reports — session mode + PathMtu gating + backoff dedup
// ===========================================================================

/// Full mode session: both SenderReport and ReceiverReport are generated
/// (both intervals consumed) even though the send has no route and fails.
#[tokio::test]
async fn session_full_mode_builds_sender_and_receiver_reports() {
    let mut node = make_node();
    let addr = insert_session(&mut node, MmpMode::Full);
    arm_session_mmp(&mut node, &addr);

    node.check_session_mmp_reports().await;

    let mmp = node.get_session(&addr).unwrap().mmp().unwrap();
    let now = crate::time::mono_ms();
    assert!(
        !mmp.sender.should_send_report(now),
        "Full session consumes the sender interval"
    );
    assert!(
        !mmp.receiver.should_send_report(now),
        "Full session consumes the receiver interval"
    );
}

/// PathMtu notifications gate on all modes: in Minimal mode neither report is
/// built, yet a PathMtuNotification is still generated when an MTU has been
/// observed.
#[tokio::test]
async fn session_minimal_mode_still_sends_path_mtu() {
    let mut node = make_node();
    let addr = insert_session(&mut node, MmpMode::Minimal);
    arm_session_mmp(&mut node, &addr);
    // Observe an MTU so a notification becomes due (all modes).
    node.sessions
        .get_mut(&addr)
        .unwrap()
        .mmp_mut()
        .unwrap()
        .path_mtu
        .observe_incoming_mtu(1200);

    let now_before = crate::time::mono_ms();
    assert!(
        node.get_session(&addr)
            .unwrap()
            .mmp()
            .unwrap()
            .path_mtu
            .should_send_notification(now_before),
        "precondition: a PathMtuNotification is due after observing an MTU"
    );

    node.check_session_mmp_reports().await;

    let mmp = node.get_session(&addr).unwrap().mmp().unwrap();
    let now = crate::time::mono_ms();
    assert!(
        mmp.sender.should_send_report(now),
        "Minimal mode suppresses the session SenderReport"
    );
    assert!(
        mmp.receiver.should_send_report(now),
        "Minimal mode suppresses the session ReceiverReport"
    );
    assert!(
        !mmp.path_mtu.should_send_notification(now),
        "PathMtuNotification is generated in Minimal mode (gate is mode-independent)"
    );
}

/// Backoff dedup, all-fail side: a Full-mode session generates two reports
/// (SR + RR) to one destination; with no route both sends fail. The
/// per-destination dedup collapses the two failures into exactly ONE
/// `record_send_failure` (consecutive count advances by 1, not 2).
#[tokio::test]
async fn session_backoff_all_reports_fail_records_single_failure() {
    let mut node = make_node();
    let addr = insert_session(&mut node, MmpMode::Full);
    arm_session_mmp(&mut node, &addr);

    assert_eq!(
        node.get_session(&addr)
            .unwrap()
            .mmp()
            .unwrap()
            .sender
            .consecutive_send_failures(),
        0,
        "precondition: no prior send failures"
    );

    node.check_session_mmp_reports().await;

    assert_eq!(
        node.get_session(&addr)
            .unwrap()
            .mmp()
            .unwrap()
            .sender
            .consecutive_send_failures(),
        1,
        "two failed reports to one dest dedup to a single record_send_failure"
    );
}

/// The count goes up once a tick, after its sends, so each of a tick's two
/// failed reports has the same line, the one about further lines included.
#[tokio::test]
async fn failed_reports_log_twice_a_tick_for_three_ticks_then_that_they_stop_and_then_nothing() {
    let mut node = make_node();
    let addr = insert_session(&mut node, MmpMode::Full);
    let failed = "Failed to send session MMP report";
    let stops = "Suppressing further session MMP send failure logs";
    let mut seen = Vec::new();
    for _ in 0..6 {
        crate::time::advance(Duration::from_secs(1_000));
        arm_session_mmp(&mut node, &addr);
        let (log, _guard) = crate::testutil::capture_logs_scoped();
        node.check_session_mmp_reports().await;
        seen.push([failed, stops].map(|line| log.lines_with(line).len()));
    }
    assert_eq!(seen, [[2, 0], [2, 0], [2, 0], [0, 2], [0, 0], [0, 0]]);
}

/// Whether a tick's one good report says so, by how many ticks failed before.
#[tokio::test]
async fn reports_that_go_out_again_log_so_only_after_more_than_three_failed_ticks() {
    let mut nodes = super::session::make_warmup_pair(0).await;
    let dest = *nodes[1].node.node_addr();
    for (failures, lines) in [(3, 0), (4, 1)] {
        crate::time::advance(Duration::from_secs(1_000));
        let node = &mut nodes[0].node;
        arm_session_mmp(node, &dest);
        let mmp = node.sessions.get_mut(&dest).unwrap().mmp_mut().unwrap();
        (0..failures).for_each(|_| {
            mmp.sender.record_send_failure();
        });
        let (log, _guard) = crate::testutil::capture_logs_scoped();
        node.check_session_mmp_reports().await;
        let resumed = log.lines_with("Resumed session MMP reporting");
        assert_eq!(
            resumed.len(),
            lines,
            "defect: after {failures} failed ticks"
        );
        for line in resumed {
            let count = crate::testutil::log_field(&line, "consecutive_failures");
            assert_eq!(count, Some("4"), "defect: {line}");
        }
    }
    super::spanning_tree::cleanup_nodes(&mut nodes).await;
}

/// The far end is off the wire for the first report and back for the rest.
#[tokio::test]
async fn one_report_that_goes_out_makes_the_tick_a_good_one_for_its_destination() {
    use super::spanning_tree::{cleanup_nodes, plug, unplug};
    let mut nodes = super::session::make_warmup_pair(0).await;
    let dest = *nodes[1].node.node_addr();
    let far = nodes[1].addr.clone();
    crate::time::advance(Duration::from_secs(1_000));
    arm_session_mmp(&mut nodes[0].node, &dest);
    let mmp = |nodes: &mut [super::spanning_tree::TestNode], fail: bool| {
        let entry = nodes[0].node.sessions.get_mut(&dest).expect("the session");
        let sender = &mut entry.mmp_mut().expect("it keeps measurements").sender;
        if fail {
            sender.record_send_failure();
        }
        (
            sender.cumulative_packets_sent(),
            sender.consecutive_send_failures(),
        )
    };
    let (sent, _) = mmp(&mut nodes, true);

    let failed = "Failed to send session MMP report";
    let inbox = std::sync::Mutex::new(Some(unplug(&far)));
    let (log, guard) = crate::testutil::capture_logs_acting(failed, move || {
        if let Some(inbox) = inbox.lock().unwrap().take() {
            plug(&far, inbox);
        }
    });
    nodes[0].node.check_session_mmp_reports().await;
    drop(guard);

    let (after, failures) = mmp(&mut nodes, false);
    assert_eq!(log.lines_with(failed).len(), 1, "precondition: one failed");
    assert!(after > sent, "precondition: another went out");
    assert_eq!(failures, 0, "defect: the tick counts as a failed one");
    cleanup_nodes(&mut nodes).await;
}

/// A report that is sent is itself counted as a packet, so a metrics line
/// logged after one would show it.
#[tokio::test]
async fn every_metrics_line_of_a_tick_comes_before_its_first_report_and_counts_none_of_them() {
    let mut nodes = super::session::make_warmup_pair(0).await;
    let dest = *nodes[1].node.node_addr();
    let node = &mut nodes[0].node;
    let other = insert_session(node, MmpMode::Full);
    crate::time::advance(Duration::from_secs(1_000));
    let mut before = Vec::new();
    for addr in [dest, other] {
        arm_session_mmp(node, &addr);
        let mmp = node.get_session(&addr).unwrap().mmp().unwrap();
        before.push(mmp.sender.cumulative_packets_sent().to_string());
    }
    let (log, _guard) = crate::testutil::capture_logs_scoped();
    node.check_session_mmp_reports().await;

    let after = node.get_session(&dest).unwrap().mmp().unwrap();
    assert_ne!(
        after.sender.cumulative_packets_sent().to_string(),
        before[0],
        "precondition: a report went out"
    );
    let metrics = log.lines_with("MMP session metrics");
    let mut shown: Vec<String> = metrics
        .iter()
        .map(|line| {
            crate::testutil::log_field(line, "tx_pkts")
                .unwrap()
                .to_string()
        })
        .collect();
    shown.sort();
    before.sort();
    assert_eq!(shown, before, "defect: what a metrics line counts");
    let messages: Vec<String> = log.records().into_iter().map(|(_, _, m)| m).collect();
    let last = messages.iter().rposition(|m| m == "MMP session metrics");
    let failed = "Failed to send session MMP report";
    let first = messages.iter().position(|m| m == failed);
    assert!(
        first.is_some() && last < first,
        "defect: a report before the last metrics line: {messages:?}"
    );
    super::spanning_tree::cleanup_nodes(&mut nodes).await;
}

// ===========================================================================
// handle_receiver_report — first-RTT tree re-evaluation branch
// ===========================================================================

/// Build a peer (NodeAddr strictly smaller than the node's own) that carries
/// link MMP but no RTT yet, and register it in the tree as a self-root with
/// that smaller address. This makes it a mandatory parent-switch target once
/// it becomes eligible. Returns the peer's NodeAddr.
fn setup_smaller_root_peer(node: &mut Node) -> NodeAddr {
    let my_addr = *node.node_addr();
    let (peer, addr) = aged_keyed_peer(node, |a| *a < my_addr);
    node.peers.raw().insert(addr, peer);

    // Register the peer as a self-root in the tree at its (smaller) address.
    node.tree_state_mut().update_peer(
        ParentDeclaration::self_root(addr, 1, 0),
        TreeCoordinate::root(addr),
    );
    addr
}

/// Craft a ReceiverReport whose timestamp echo yields a valid first RTT
/// sample. `highest`/`pkts`/`bytes` advance the cumulative counters so a
/// second report is not dropped as stale/duplicate.
fn craft_rr_payload(highest: u64, pkts: u64, bytes: u64) -> Vec<u8> {
    let rr = ReceiverReport {
        highest_counter: highest,
        cumulative_packets_recv: pkts,
        cumulative_bytes_recv: bytes,
        timestamp_echo: 1000,
        dwell_time: 0,
        max_burst_loss: 0,
        mean_burst_loss: 0,
        jitter: 0,
        ecn_ce_count: 0,
        owd_trend: 0,
        burst_loss_count: 0,
        cumulative_reorder_count: 0,
        interval_packets_recv: pkts as u32,
        interval_bytes_recv: bytes as u32,
    };
    // handle_receiver_report receives the body with the msg_type byte stripped.
    rr.encode()[1..].to_vec()
}

/// A first RTT sample flips the peer eligible for parent selection AND fires
/// the shell-resident tree branch: the node (initially self-root) adopts the
/// smaller-addressed peer as its new root.
#[tokio::test]
async fn first_rtt_flips_peer_eligible_and_triggers_tree_reeval() {
    let mut node = make_node();
    let addr = setup_smaller_root_peer(&mut node);

    assert!(
        node.tree_state().is_root(),
        "precondition: node starts as its own root"
    );
    assert!(
        !node.get_peer(&addr).unwrap().has_srtt(),
        "precondition: peer has no RTT measurement yet"
    );
    let switches_before = node.metrics().tree.parent_switches.get();

    node.handle_receiver_report(&addr, &craft_rr_payload(10, 5, 500))
        .await;

    assert!(
        node.get_peer(&addr).unwrap().has_srtt(),
        "first RTT sample makes the peer eligible for parent selection"
    );
    assert!(
        !node.tree_state().is_root(),
        "the first-RTT tree branch fired: node adopted a parent"
    );
    assert_eq!(
        node.tree_state().root(),
        &addr,
        "node switched its root to the smaller-addressed peer"
    );
    assert!(
        node.metrics().tree.parent_switches.get() > switches_before,
        "the parent-switch was recorded in the tree metrics"
    );
}

/// Regression guard: a *second* ReceiverReport (RTT already initialized, so
/// `first_rtt` is false) does NOT re-enter the tree branch — no further parent
/// switch is recorded.
#[tokio::test]
async fn non_first_receiver_report_does_not_retrigger_tree() {
    let mut node = make_node();
    let addr = setup_smaller_root_peer(&mut node);

    // First report: fires the branch (established by the test above).
    node.handle_receiver_report(&addr, &craft_rr_payload(10, 5, 500))
        .await;
    let switches_after_first = node.metrics().tree.parent_switches.get();
    assert!(node.get_peer(&addr).unwrap().has_srtt());

    // Second report with advanced counters: first_rtt is now false.
    node.handle_receiver_report(&addr, &craft_rr_payload(20, 10, 1000))
        .await;

    assert_eq!(
        node.metrics().tree.parent_switches.get(),
        switches_after_first,
        "a non-first ReceiverReport does not re-enter the first-RTT tree branch"
    );
}

/// Insert a peer whose NodeAddr is strictly larger than the node's own, with
/// link MMP but no RTT yet, aged so a crafted ReceiverReport yields a first
/// RTT sample. The caller registers the peer's tree position.
fn insert_larger_unmeasured_peer(node: &mut Node) -> NodeAddr {
    let my_addr = *node.node_addr();
    let (peer, addr) = aged_keyed_peer(node, |a| *a > my_addr);
    node.peers.raw().insert(addr, peer);
    addr
}

/// Sum of the tree-announce fan-out counters. Every attempt to send an
/// announce to a peer moves exactly one of them.
fn tree_announce_attempts(node: &Node) -> u64 {
    let tree = &node.metrics().tree;
    tree.sent.get() + tree.send_failed.get() + tree.rate_limited.get()
}

/// A root node whose only peer has a larger address has nothing to change on
/// the first RTT sample: it stays root, records no switch, and sends no
/// TreeAnnounce. The periodic tick rebroadcasts; the first-RTT path does not.
#[tokio::test]
async fn first_rtt_on_a_root_with_only_larger_peers_sends_no_tree_announce() {
    let mut node = make_node();
    let addr = insert_larger_unmeasured_peer(&mut node);
    node.tree_state_mut().update_peer(
        ParentDeclaration::self_root(addr, 1, 0),
        TreeCoordinate::root(addr),
    );

    assert!(
        node.tree_state().is_root(),
        "precondition: node starts as its own root"
    );
    let switches_before = node.metrics().tree.parent_switches.get();
    let attempts_before = tree_announce_attempts(&node);

    node.handle_receiver_report(&addr, &craft_rr_payload(10, 5, 500))
        .await;

    assert!(
        node.get_peer(&addr).unwrap().has_srtt(),
        "precondition: this report was the peer's first RTT sample"
    );
    assert!(node.tree_state().is_root(), "node remains its own root");
    assert_eq!(
        node.metrics().tree.parent_switches.get(),
        switches_before,
        "no parent switch is recorded"
    );
    assert_eq!(
        tree_announce_attempts(&node),
        attempts_before,
        "the first-RTT path does not rebroadcast an unchanged declaration"
    );
}

/// A node holding a parent whose tree has since re-rooted at a larger address
/// than its own promotes itself to root on the first RTT sample.
#[tokio::test]
async fn first_rtt_self_promotes_when_no_visible_root_is_smaller() {
    let mut node = make_node();
    let addr = insert_larger_unmeasured_peer(&mut node);

    // The peer first sits under a root smaller than us, and we take it as
    // parent, so our root is that smaller node.
    let far_root = NodeAddr::from_bytes([0u8; 16]);
    assert!(
        far_root < *node.node_addr(),
        "precondition: the far root is smaller than the node"
    );
    node.tree_state_mut().update_peer(
        ParentDeclaration::new(addr, far_root, 1, 0),
        TreeCoordinate::new(vec![
            CoordEntry::new(addr, 1, 0),
            CoordEntry::new(far_root, 1, 0),
        ])
        .unwrap(),
    );
    let seq = node.tree_state().my_declaration().sequence() + 1;
    node.tree_state_mut()
        .set_parent(addr, seq, 0, crate::time::mono_ms());
    node.tree_state_mut().recompute_coords();
    assert_eq!(
        node.tree_state().root(),
        &far_root,
        "precondition: the node sits under the far root"
    );

    // The peer then re-roots at itself, larger than us: no visible root is
    // smaller than the node any more.
    node.tree_state_mut().update_peer(
        ParentDeclaration::self_root(addr, 2, 0),
        TreeCoordinate::root(addr),
    );
    assert!(
        !node.tree_state().is_root() && node.tree_state().should_be_root(),
        "precondition: not root, but should be"
    );
    let switches_before = node.metrics().tree.parent_switches.get();

    node.handle_receiver_report(&addr, &craft_rr_payload(10, 5, 500))
        .await;

    assert!(
        node.get_peer(&addr).unwrap().has_srtt(),
        "precondition: this report was the peer's first RTT sample"
    );
    assert!(
        node.tree_state().is_root(),
        "the first-RTT path promoted the node to root"
    );
    assert_eq!(
        node.metrics().tree.parent_switches.get(),
        switches_before + 1,
        "the self-promotion is recorded as one parent switch"
    );
}

// ===========================================================================
// The name in the metrics lines
// ===========================================================================

/// Call the node with `npub` `host` in the host map.
fn host_named(node: &mut Node, npub: &str) {
    let mut hosts = crate::hosts::HostMap::new();
    hosts.insert("host", npub).unwrap();
    node.names =
        crate::node::names::Names::new(hosts, std::path::PathBuf::from("/nonexistent/hosts"));
}

/// Give `addr` the display name `given`, and call the same node `host` in the
/// host map: the two names a line can carry.
fn name_twice(node: &mut Node, addr: NodeAddr, npub: &str) {
    host_named(node, npub);
    node.names.set_alias(addr, "given".to_string());
    assert_eq!(
        node.peer_display_name(&addr),
        "host",
        "precondition: the host map wins elsewhere"
    );
}

/// The one captured line whose message is `message`.
fn only_line(log: &crate::testutil::LogCapture, message: &str) -> String {
    let mut lines = log.lines_with(message);
    assert_eq!(lines.len(), 1, "precondition: one {message:?} line");
    lines.remove(0)
}

#[tokio::test]
async fn a_links_metrics_and_teardown_lines_carry_its_display_name_and_not_its_hostname() {
    let mut node = make_node();
    let addr = insert_link_peer(&mut node, MmpMode::Full);
    let npub = node.get_peer(&addr).unwrap().npub();
    name_twice(&mut node, addr, &npub);

    let (log, _guard) = crate::testutil::capture_logs_scoped();
    node.check_mmp_reports().await;
    let line = only_line(&log, "MMP link metrics");
    assert!(line.contains(" peer=given "), "defect: {line}");

    node.remove_active_peer(&addr).expect("the peer is held");
    let line = only_line(&log, "MMP link teardown");
    assert!(line.contains(" peer=given "), "defect: {line}");
}

#[tokio::test]
async fn a_sessions_metrics_line_carries_its_display_name_and_not_its_hostname() {
    let mut node = make_node();
    let addr = insert_session(&mut node, MmpMode::Full);
    let key = node.get_session(&addr).unwrap().peer_key().unwrap();
    name_twice(&mut node, addr, &PeerIdentity::from_pubkey(key).npub());

    let (log, _guard) = crate::testutil::capture_logs_scoped();
    node.check_session_mmp_reports().await;
    let line = only_line(&log, "MMP session metrics");
    assert!(line.contains(" session=given "), "defect: {line}");
}

/// The host map is asked for a session's name in the other lines about it, but
/// not in this one, which an operator matches by npub.
#[tokio::test]
async fn a_sessions_metrics_line_without_a_display_name_carries_the_npub_and_not_the_hostname() {
    let mut node = make_node();
    let addr = insert_session(&mut node, MmpMode::Full);
    let key = node.get_session(&addr).unwrap().peer_key().unwrap();
    let peer = PeerIdentity::from_pubkey(key);
    host_named(&mut node, &peer.npub());
    assert_eq!(node.peer_display_name(&addr), "host", "precondition");

    let (log, _guard) = crate::testutil::capture_logs_scoped();
    node.check_session_mmp_reports().await;
    let line = only_line(&log, "MMP session metrics");
    let name = crate::testutil::log_field(&line, "session");
    assert_eq!(name, Some(peer.short_npub().as_str()), "defect: {line}");
}

/// Which name a session's teardown line has depends on whether the session is
/// still in the table when the name is read, since the key it proved is what
/// gives the npub. A log is searched for either form, so neither moves.
#[tokio::test]
async fn a_teardown_line_names_a_closed_session_by_its_address_and_an_idle_one_by_its_npub() {
    let mut node = make_node();
    let line = |node: &mut Node, close: &dyn Fn(&mut Node, &NodeAddr)| {
        let addr = insert_session(node, MmpMode::Full);
        let names = (node.peer_display_name(&addr), addr.short_hex());
        assert_ne!(names.0, names.1, "precondition: the npub is the name");
        let (log, _guard) = crate::testutil::capture_logs_scoped();
        close(node, &addr);
        assert!(node.get_session(&addr).is_none(), "precondition: it closed");
        (names, only_line(&log, "MMP session teardown"))
    };

    let ((_, address), closed) = line(&mut node, &|node, addr| {
        assert!(node.close_session(addr));
    });
    assert_eq!(
        crate::testutil::log_field(&closed, "session"),
        Some(address.as_str()),
        "defect: the name of a session its machine closed"
    );

    let ((npub, _), idle) = line(&mut node, &|node, _| {
        let later = crate::node::session::session_after(Node::session_now(), 1_000_000);
        node.purge_idle_sessions(later);
    });
    assert_eq!(
        crate::testutil::log_field(&idle, "session"),
        Some(npub.as_str()),
        "defect: the name of an idle session"
    );
}

/// The probe and the removal read the name while they still have it, unlike a
/// session's machine. All three give up the session before the path MTU that
/// describes it, so the two lines keep their order.
#[tokio::test]
async fn a_session_a_probe_or_its_peers_removal_ends_is_named_by_its_npub_before_its_path_mtu_goes()
{
    let mut node = make_node();
    for by in ["its machine", "a probe", "its peer's removal"] {
        let addr = insert_session(&mut node, MmpMode::Full);
        let npub = node.peer_display_name(&addr);
        assert_ne!(npub, addr.short_hex(), "precondition: it is the npub");
        let key = node.get_session(&addr).unwrap().peer_key().unwrap();
        let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&addr);
        node.path_mtu_lookup_insert(fips_addr, 1200);

        let (log, _guard) = crate::testutil::capture_logs_scoped();
        let name = match by {
            "its machine" => {
                assert!(node.close_session(&addr));
                addr.short_hex()
            }
            "a probe" => {
                let (id, target, ask) = (1, addr, ProbeAsk::CloseSession);
                node.carry_probe(ProbeEffect { id, target, ask }).await;
                npub
            }
            _ => {
                let peer = ActivePeer::new(PeerIdentity::from_pubkey(key), LinkId::new(1), 0);
                node.peers.raw().insert(addr, peer);
                node.remove_active_peer(&addr).expect("the peer is held");
                npub
            }
        };
        assert!(node.get_session(&addr).is_none(), "precondition: {by}");
        let line = only_line(&log, "MMP session teardown");
        assert_eq!(
            crate::testutil::log_field(&line, "session"),
            Some(name.as_str()),
            "defect: the name of a session ended by {by}"
        );
        let messages: Vec<String> = log.records().into_iter().map(|(_, _, m)| m).collect();
        let at = |line: &str| messages.iter().position(|message| message == line);
        let released = at("Released path_mtu_lookup entry for an invalidated path");
        assert!(released.is_some(), "precondition: {by}");
        assert!(
            at("MMP session teardown") < released,
            "defect: the order of the lines of a session ended by {by}"
        );
    }
}
