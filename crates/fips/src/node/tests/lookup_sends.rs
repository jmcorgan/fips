//! What a lookup's sends do and do not decide: a copy that cannot be sent
//! does not stop the others or change what is counted, a retry goes out
//! after everything the retry before it caused and before a tick gives up on
//! any lookup, a first attempt nobody was asked for is not left pending and a
//! retry is, and the lines about a full lookup table come once: the failure
//! table's on the next tick, the forward limiter's with the request. Also
//! the settings a request goes out with, and that a refused lookup allocates
//! nothing.
//!
//! Loopback nodes only, whose delivery is synchronous, on a stopped clock:
//! every instant is one the test steps to.

use super::discovery::{claim_in_filter, insert_filter_peer, lookup_request_payload};
use super::paths::{exchange, loopback, t2, two_transports};
use super::spanning_tree::{
    LOOPBACK_REGISTRY, TestNode, cleanup_nodes, process_available_packets, run_tree_test,
    run_tree_test_with_configs, verify_tree_convergence,
};
use super::*;
use crate::proto::lookup::{MAX_BACKOFF_ENTRIES, MAX_FORWARD_ENTRIES};
use crate::proto::probe::LookupOutcomeKind;
use crate::testutil::{LogCapture, capture_logs_scoped, log_field};
use tracing::Level;

const STARTED: &str = "Discovery lookup initiated";
const UNSENT: &str = "Failed to send LookupRequest to peer";
const RETRIED: &str = "Discovery retry sent";
const GAVE_UP: &str = "Discovery lookup timed out, destination unreachable";

/// Step the stopped clock by `ms`.
fn advance(ms: u64) {
    crate::time::advance(Duration::from_millis(ms));
}

/// Run the tick's lookup step at the clock's instant.
async fn tick(node: &mut Node) {
    node.check_pending_lookups(Node::route_now()).await;
}

// ============================================================================
// A copy that cannot be sent, among several
// ============================================================================

/// A node with four neighbours, three of which claim `target`, and the link
/// to the one it asks second gone without either end having noticed.
struct Fan {
    /// Node 0 is in the middle; 1, 2 and 3 claim the target; 4 does not.
    nodes: Vec<TestNode>,
    target: NodeAddr,
    /// The claiming neighbours, in the order node 0 asks them.
    asked: [usize; 3],
}

impl Fan {
    async fn new() -> Self {
        let mut nodes = run_tree_test(5, &[(0, 1), (0, 2), (0, 3), (0, 4)], false).await;
        verify_tree_convergence(&nodes);
        while process_available_packets(&mut nodes).await > 0 {}
        crate::time::freeze();
        let target = *Identity::generate().node_addr();
        for i in 1..=3 {
            let claims = *nodes[i].node.node_addr();
            claim_in_filter(&mut nodes[0].node, &claims, &target);
        }
        // The order the peer table gives, which a send does not change.
        let asked: Vec<usize> = nodes[0]
            .node
            .peers
            .keys()
            .map(|peer| {
                (1..5)
                    .find(|i| nodes[*i].node.node_addr() == peer)
                    .expect("a neighbour")
            })
            .filter(|i| *i != 4)
            .collect();
        let asked = asked.try_into().expect("three claiming neighbours");
        let mut fan = Self {
            nodes,
            target,
            asked,
        };
        fan.unplug(fan.asked[1]);
        fan
    }

    /// Take neighbour `i` off the wire: a send to it fails.
    fn unplug(&mut self, i: usize) {
        let gone = LOOPBACK_REGISTRY
            .lock()
            .unwrap()
            .remove(&self.nodes[i].addr);
        assert!(
            gone.is_some(),
            "precondition: the neighbour was on the wire"
        );
    }

    /// How many requests for the target each asked neighbour has taken, in
    /// the order they are asked.
    fn taken(&self) -> [usize; 3] {
        self.asked.map(|i| {
            self.nodes[i]
                .node
                .lookups
                .recent()
                .requests
                .values()
                .filter(|r| r.target == self.target)
                .count()
        })
    }

    /// The name node 0 logs for the neighbour it asks second.
    fn gone(&self) -> String {
        let addr = *self.nodes[self.asked[1]].node.node_addr();
        self.nodes[0].node.peer_display_name(&addr)
    }
}

/// The value of field `name` in the one line of `logs` whose message is
/// `message`.
fn only(logs: &LogCapture, message: &str, name: &str) -> String {
    let lines = logs.lines_with(message);
    assert_eq!(lines.len(), 1, "defect: one {message:?} line: {lines:?}");
    log_field(&lines[0], name).unwrap_or("none").to_string()
}

#[tokio::test]
async fn a_lookup_whose_second_copy_cannot_be_sent_still_asks_the_third_peer_and_counts_all_three()
{
    let mut fan = Fan::new().await;
    let target = fan.target;
    let initiated = fan.nodes[0].node.metrics().lookup.req_initiated.get();
    let (logs, guard) = capture_logs_scoped();

    let outcome = fan.nodes[0].node.maybe_initiate_lookup(&target).await;
    drop(guard);

    assert_eq!(only(&logs, STARTED, "peer_count"), "3");
    assert_eq!(only(&logs, UNSENT, "peer"), fan.gone());
    assert_eq!(outcome.kind(), LookupOutcomeKind::Sent);
    assert_eq!(
        outcome.fanout(),
        Some(3),
        "defect: the fan-out counts the peers asked, sent or not"
    );
    assert_eq!(
        fan.nodes[0].node.metrics().lookup.req_initiated.get(),
        initiated + 1,
        "one request, however many copies"
    );
    let pending = &fan.nodes[0].node.lookups.in_flight()[&target];
    assert_eq!((pending.attempt, pending.ids.len()), (1, 1));
    process_available_packets(&mut fan.nodes).await;
    assert_eq!(
        fan.taken(),
        [1, 0, 1],
        "defect: the peers around the failed copy must both be asked"
    );
    cleanup_nodes(&mut fan.nodes).await;
}

/// What the neighbour takes off the wire has the hop limit the node is
/// configured with, and asks for links as large as the IPv6 adapter's MTU.
#[tokio::test]
async fn a_request_goes_out_with_the_configured_hop_limit_and_for_links_of_the_adapters_mtu() {
    use crate::proto::fmp::wire::{EncryptedHeader, strip_inner_header};
    use crate::proto::lookup::LookupRequest;

    let mut config = Config::new();
    config.node.lookup.ttl = 7;
    config.tun.mtu = Some(1270);
    assert_ne!(Config::new().node.lookup.ttl, 7, "precondition");
    assert_ne!(Config::new().tun.mtu(), 1270, "precondition");
    let mut nodes = run_tree_test_with_configs(vec![config, Config::new()], &[(0, 1)]).await;
    while process_available_packets(&mut nodes).await > 0 {}
    let [asking, asked] = [0, 1].map(|i: usize| *nodes[i].node.node_addr());
    let target = *Identity::generate().node_addr();
    claim_in_filter(&mut nodes[0].node, &asked, &target);

    let outcome = nodes[0].node.maybe_initiate_lookup(&target).await;
    assert_eq!(outcome.fanout(), Some(1), "precondition");

    let packet = nodes[1].packet_rx.try_recv().expect("one packet");
    let header = EncryptedHeader::parse(&packet.data).expect("a frame of the link");
    let link = nodes[1].node.get_peer(&asking).unwrap();
    let plaintext = link
        .noise_session()
        .unwrap()
        .open_unmarked(
            &packet.data[header.ciphertext_offset()..],
            header.counter,
            &header.header_bytes,
        )
        .expect("the link's session opens it");
    let (_, message) = strip_inner_header(&plaintext).unwrap();
    let request = LookupRequest::decode(&message[1..]).expect("a request");
    assert_eq!((request.target, request.origin), (target, asking));
    assert_eq!(
        (request.ttl, request.min_mtu),
        (7, 1270),
        "defect: the settings"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_retry_whose_second_copy_cannot_be_sent_still_asks_the_third_peer() {
    let mut fan = Fan::new().await;
    let target = fan.target;
    fan.nodes[0].node.maybe_initiate_lookup(&target).await;
    process_available_packets(&mut fan.nodes).await;
    assert_eq!(fan.taken(), [1, 0, 1], "precondition: the first attempt");
    let initiated = fan.nodes[0].node.metrics().lookup.req_initiated.get();
    let first = fan.nodes[0].node.config().node.lookup.attempt_timeouts_secs[0];
    advance(first * 1000);
    let (logs, guard) = capture_logs_scoped();

    tick(&mut fan.nodes[0].node).await;
    drop(guard);

    assert_eq!(only(&logs, STARTED, "peer_count"), "3");
    assert_eq!(only(&logs, UNSENT, "peer"), fan.gone());
    assert_eq!(only(&logs, RETRIED, "attempt"), "2");
    assert_eq!(
        fan.nodes[0].node.metrics().lookup.req_initiated.get(),
        initiated + 1
    );
    process_available_packets(&mut fan.nodes).await;
    assert_eq!(
        fan.taken(),
        [2, 0, 2],
        "defect: the peers around the failed copy must both be asked again"
    );
    cleanup_nodes(&mut fan.nodes).await;
}

/// The same at a node passing on another's request. The peer whose copy was
/// not sent still counts as asked, so an answer from it would be relayed.
#[tokio::test]
async fn a_forward_whose_second_copy_cannot_be_sent_still_asks_the_third_peer_and_counts_once() {
    let mut fan = Fan::new().await;
    let target = fan.target;
    let middle = *fan.nodes[0].node.node_addr();
    claim_in_filter(&mut fan.nodes[4].node, &middle, &target);
    let forwarded = fan.nodes[0].node.metrics().lookup.req_forwarded.get();
    let outcome = fan.nodes[4].node.maybe_initiate_lookup(&target).await;
    assert_eq!(
        outcome.fanout(),
        Some(1),
        "precondition: node 4 asks node 0"
    );
    let (logs, guard) = capture_logs_scoped();

    process_available_packets(&mut fan.nodes).await;
    drop(guard);

    assert_eq!(only(&logs, "Forwarding LookupRequest", "peer_count"), "3");
    assert_eq!(
        only(&logs, "Failed to forward LookupRequest to peer", "peer"),
        fan.gone()
    );
    assert_eq!(
        fan.nodes[0].node.metrics().lookup.req_forwarded.get(),
        forwarded + 1,
        "one request forwarded, however many copies"
    );
    let id = fan.nodes[4].node.lookups.in_flight()[&target].ids[0];
    let sent_to = &fan.nodes[0].node.lookups.recent().requests[&id].forwarded_to;
    let asked = fan.asked.map(|i| *fan.nodes[i].node.node_addr());
    assert_eq!(sent_to[..], asked, "all three may answer");
    process_available_packets(&mut fan.nodes).await;
    assert_eq!(
        fan.taken(),
        [1, 0, 1],
        "defect: the peers around the failed copy must both be asked"
    );
    cleanup_nodes(&mut fan.nodes).await;
}

// ============================================================================
// Two retries in one tick
// ============================================================================

/// Two lookups are due again in one tick, both through a peer with two
/// paths, and the path in use has just become unreachable. The first retry's
/// send finds that out and moves the link to its other path before the
/// second retry is planned, so the first is lost and the second arrives.
/// Planning both before sending either would log both as started before the
/// first failed; acting on the failed send only after both had gone would
/// lose both.
#[tokio::test]
async fn a_retry_goes_out_after_what_the_failed_send_of_the_retry_before_it_caused() {
    let (mut nodes, peer, _, _) = two_transports(1280).await;
    exchange(&mut nodes).await;
    // Only now: the pair's tree announces are paced on the clock, and on a
    // stopped one the pair may not have settled which of them is the parent.
    crate::time::freeze();
    assert!(
        nodes[0].node.is_tree_peer(&peer),
        "precondition: a tree peer, which is what a lookup asks"
    );
    let mut targets = [0; 2].map(|_| *Identity::generate().node_addr());
    // Retries go out in the order of their targets' addresses.
    targets.sort();
    claim_both(&mut nodes[0].node, &peer, &targets);
    for target in &targets {
        let outcome = nodes[0].node.maybe_initiate_lookup(target).await;
        assert_eq!(outcome.fanout(), Some(1), "precondition: the peer is asked");
    }
    exchange(&mut nodes).await;
    let taken = |nodes: &[TestNode]| {
        targets.map(|target| {
            let recent = &nodes[1].node.lookups.recent().requests;
            recent.values().filter(|r| r.target == target).count()
        })
    };
    assert_eq!(taken(&nodes), [1, 1], "precondition: the first attempts");
    let t1 = nodes[0].transport_id;
    loopback(&nodes[0], t1).set_unreachable(true);
    let first = nodes[0].node.config().node.lookup.attempt_timeouts_secs[0];
    advance(first * 1000);
    let (logs, guard) = capture_logs_scoped();

    tick(&mut nodes[0].node).await;
    drop(guard);

    let steps: Vec<String> = logs
        .records()
        .into_iter()
        .map(|(_, _, message)| message)
        .filter(|m| [STARTED, "Path switched", UNSENT, RETRIED].contains(&m.as_str()))
        .collect();
    assert_eq!(
        steps,
        [STARTED, "Path switched", UNSENT, RETRIED, STARTED, RETRIED],
        "defect: each retry must finish, and what its send caused with it, before the next starts"
    );
    let named: Vec<String> = logs
        .lines_with(STARTED)
        .iter()
        .map(|line| log_field(line, "target").unwrap_or_default().to_string())
        .collect();
    assert_eq!(
        named,
        targets.map(|t| nodes[0].node.peer_display_name(&t)),
        "in the order of the targets"
    );
    let on_t2 = exchange(&mut nodes).await;
    assert!(on_t2 > 0, "the second retry left on the standby path");
    assert_eq!(
        taken(&nodes),
        [1, 2],
        "defect: only the retry whose send found the path gone may be lost"
    );
    assert_eq!(super::paths::active_of(&nodes[0], &peer).0, t2());
    cleanup_nodes(&mut nodes).await;
}

/// Make `peer`'s filter as `node` holds it claim both `targets`.
fn claim_both(node: &mut Node, peer: &NodeAddr, targets: &[NodeAddr; 2]) {
    let mut bloom = crate::proto::bloom::BloomFilter::new();
    for target in targets {
        bloom.insert(target);
    }
    node.get_peer_mut(peer)
        .expect("the peer is held")
        .update_filter(bloom, 1_000, 0);
}

/// A tick sends the retries that are due before it gives up on the lookups
/// that have had their last attempt, whatever the order of their targets.
#[tokio::test]
async fn a_tick_sends_its_retries_before_it_gives_up_on_other_lookups() {
    crate::time::freeze();
    let mut node = make_node();
    let mut targets = [0; 2].map(|_| *Identity::generate().node_addr());
    // The one given up on comes first in the order lookups are gone through.
    targets.sort();
    let [ending, starting] = targets;
    insert_filter_peer(&mut node, &targets, true);
    let ladder = node.config().node.lookup.attempt_timeouts_secs.clone();
    let (last, retries) = ladder.split_last().expect("a ladder");
    let first = retries.first().expect("precondition: a retry");
    assert!(first <= last, "precondition: both can end in one tick");
    node.maybe_initiate_lookup(&ending).await;
    for secs in retries {
        advance(secs * 1000);
        tick(&mut node).await;
    }
    advance((last - first) * 1000);
    node.maybe_initiate_lookup(&starting).await;
    advance(first * 1000);
    let (logs, guard) = capture_logs_scoped();

    tick(&mut node).await;
    drop(guard);

    let steps: Vec<String> = logs
        .records()
        .into_iter()
        .map(|(_, _, message)| message)
        .collect();
    assert_eq!(
        steps,
        // The peer is on no wire, so the copy itself cannot be sent.
        [STARTED, UNSENT, RETRIED, GAVE_UP],
        "defect: the retry must go out before the other lookup is given up"
    );
    assert_eq!(
        only(&logs, RETRIED, "target_node"),
        node.peer_display_name(&starting)
    );
    assert_eq!(
        only(&logs, GAVE_UP, "target_node"),
        node.peer_display_name(&ending)
    );
}

// ============================================================================
// A lookup nobody was asked for
// ============================================================================

/// A peer outside the tree lets a lookup past the filter check, but only
/// tree peers are asked. With nobody asked there is nothing to wait for, so
/// the target must not stay pending: the next lookup, once a tree peer can
/// be asked, goes out at once.
#[tokio::test]
async fn a_lookup_that_asked_nobody_does_not_hold_back_the_next_one() {
    crate::time::freeze();
    let mut node = make_node();
    let target = *Identity::generate().node_addr();
    insert_filter_peer(&mut node, &[target], false);

    let outcome = node.maybe_initiate_lookup(&target).await;
    assert_eq!(
        outcome.kind(),
        LookupOutcomeKind::ZeroFanout,
        "precondition"
    );
    assert_eq!(outcome.fanout(), Some(0));
    assert!(
        node.lookups.in_flight().is_empty(),
        "defect: a lookup that asked nobody must not stay pending"
    );

    insert_filter_peer(&mut node, &[target], true);
    let outcome = node.maybe_initiate_lookup(&target).await;
    assert_eq!(outcome.kind(), LookupOutcomeKind::Sent);
    assert_eq!(outcome.fanout(), Some(1));
}

/// With back-off configured, asking nobody counts as a failed lookup.
#[tokio::test]
async fn a_lookup_that_asked_nobody_starts_the_targets_back_off() {
    crate::time::freeze();
    let mut node = backoff_node(30);
    let target = *Identity::generate().node_addr();
    insert_filter_peer(&mut node, &[target], false);

    let outcome = node.maybe_initiate_lookup(&target).await;
    assert_eq!(
        outcome.kind(),
        LookupOutcomeKind::ZeroFanout,
        "precondition"
    );
    assert_eq!(
        node.maybe_initiate_lookup(&target).await.kind(),
        LookupOutcomeKind::Suppressed,
        "defect: a lookup that asked nobody must count as a failure"
    );
    advance(30_000);
    assert_eq!(
        node.maybe_initiate_lookup(&target).await.kind(),
        LookupOutcomeKind::ZeroFanout,
        "until its window ends"
    );
}

/// A packet with no route asks for a lookup each time one is sent, and nearly
/// all are refused: one is pending, or no peer claims the target.
#[tokio::test]
async fn a_refused_lookup_allocates_nothing() {
    let mut node = make_node();
    let [pending, unclaimed] = [0; 2].map(|_| *Identity::generate().node_addr());
    insert_filter_peer(&mut node, &[pending], true);
    let outcome = node.maybe_initiate_lookup(&pending).await;
    assert_eq!(outcome.kind(), LookupOutcomeKind::Sent, "precondition");

    for (target, refusal) in [
        (pending, LookupOutcomeKind::Deduplicated),
        (unclaimed, LookupOutcomeKind::BloomMiss),
    ] {
        let before = crate::testutil::allocations();
        for _ in 0..10 {
            let outcome = node.maybe_initiate_lookup(&target).await;
            assert_eq!(outcome.kind(), refusal);
        }
        assert_eq!(
            crate::testutil::allocations() - before,
            0,
            "defect: a lookup refused as {refusal:?} allocates"
        );
    }
}

/// A retry that finds nobody to ask is an attempt like any other: the lookup
/// stays pending on it and has not failed. Only a first attempt that asks
/// nobody ends its lookup.
#[tokio::test]
async fn a_retry_that_asks_nobody_leaves_the_lookup_pending_and_is_not_logged_as_sent() {
    crate::time::freeze();
    let mut node = backoff_node(30);
    let target = *Identity::generate().node_addr();
    let peer = insert_filter_peer(&mut node, &[target], true);
    let outcome = node.maybe_initiate_lookup(&target).await;
    assert_eq!(outcome.fanout(), Some(1), "precondition");
    node.peers.raw().remove(&peer).expect("the only peer");
    let first = node.config().node.lookup.attempt_timeouts_secs[0];
    advance(first * 1000);
    let (logs, guard) = capture_logs_scoped();

    tick(&mut node).await;
    drop(guard);

    assert_eq!(only(&logs, STARTED, "peer_count"), "0", "precondition");
    assert_eq!(
        logs.lines_with(RETRIED),
        Vec::<String>::new(),
        "defect: a retry nobody was asked for must not be logged as sent"
    );
    assert_eq!(node.metrics().lookup.req_initiated.get(), 2);
    let pending = node.lookups.in_flight().get(&target);
    assert_eq!(
        pending.map(|p| (p.attempt, p.ids.len())),
        Some((2, 2)),
        "defect: a retry nobody was asked for must stay pending"
    );
    assert_eq!(
        node.lookups.backoff().entry_count(),
        0,
        "defect: a retry nobody was asked for is not yet a failed lookup"
    );
}

// ============================================================================
// The lines about a full table
// ============================================================================

/// A node that holds a failed target back for `secs`, however often it fails.
fn backoff_node(secs: u64) -> Node {
    let mut config = Config::new();
    config.node.lookup.backoff_base_secs = secs;
    config.node.lookup.backoff_max_secs = secs;
    make_node_with(config)
}

/// A target address of its own for each `i`, claimed by no filter but one
/// built from it.
fn numbered(i: usize) -> NodeAddr {
    let mut bytes = [0x5A; 16];
    bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
    NodeAddr::from_bytes(bytes)
}

const TARGET: &str = "fips::node::handlers::lookup";
const FAILURES_FULL: &str =
    "Lookup failure table at its bound; evicting the entries nearest expiry";
const FAILURES_OVER: &str =
    "Lookup failure table below its bound again; entries evicted while it was full";
const FORWARDS_FULL: &str =
    "Lookup forward limiter at its bound; the peer holding the most entries loses its oldest";
const FORWARDS_OVER: &str =
    "Lookup forward limiter below its bound again; entries evicted while it was full";

/// How many of the captured lines have each of `messages`, all from the
/// module and at the level an operator filters on.
fn bound_lines(logs: &LogCapture, messages: [&str; 2]) -> [usize; 2] {
    let records = logs.records();
    [(messages[0], Level::WARN), (messages[1], Level::INFO)].map(|(message, level)| {
        let of: Vec<_> = records.iter().filter(|(_, _, m)| m == message).collect();
        for (at, target, _) in &of {
            assert_eq!((*at, *target), (level, TARGET), "{message:?}");
        }
        of.len()
    })
}

/// The failure table fills by lookups nobody can answer. Its line comes on
/// the tick that finds an entry evicted, after that tick's own timeouts,
/// whose failures count too; it is not repeated while the table stays full,
/// and its end is logged once, a minute after the table has room.
#[tokio::test]
async fn a_full_lookup_failure_table_is_logged_on_the_tick_that_overfills_it_and_once_more_a_minute_after_it_drains()
 {
    crate::time::freeze();
    let mut node = backoff_node(300);
    let lines = [FAILURES_FULL, FAILURES_OVER];
    let asked = *Identity::generate().node_addr();
    insert_filter_peer(&mut node, &[asked], true);
    for i in 0..MAX_BACKOFF_ENTRIES {
        let kind = node.maybe_initiate_lookup(&numbered(i)).await.kind();
        assert_eq!(kind, LookupOutcomeKind::BloomMiss, "precondition");
    }
    assert_eq!(node.lookups.backoff().entry_count(), MAX_BACKOFF_ENTRIES);
    let outcome = node.maybe_initiate_lookup(&asked).await;
    assert_eq!(outcome.kind(), LookupOutcomeKind::Sent, "precondition");

    // The lookup that was sent runs out of attempts and fails the 4097th
    // target, on the last of these ticks and in that tick itself.
    let ladder = node.config().node.lookup.attempt_timeouts_secs.clone();
    let (last, retries) = ladder.split_last().expect("a ladder");
    for secs in retries {
        advance(secs * 1000);
        let (logs, guard) = capture_logs_scoped();
        tick(&mut node).await;
        drop(guard);
        assert_eq!(
            bound_lines(&logs, lines),
            [0, 0],
            "defect: a table exactly full has evicted nothing"
        );
    }
    advance(last * 1000);
    let (logs, guard) = capture_logs_scoped();
    tick(&mut node).await;
    drop(guard);
    assert_eq!(
        bound_lines(&logs, lines),
        [1, 0],
        "defect: the tick whose timeout evicts an entry must say so"
    );
    let order: Vec<String> = logs
        .records()
        .into_iter()
        .map(|(_, _, message)| message)
        .collect();
    assert_eq!(
        order,
        [GAVE_UP, FAILURES_FULL],
        "after the timeout that caused it"
    );
    assert_eq!(
        only(&logs, FAILURES_FULL, "bound"),
        MAX_BACKOFF_ENTRIES.to_string()
    );

    // Two more while it is full: counted, not logged, when they happen or on
    // the tick after.
    let (logs, guard) = capture_logs_scoped();
    for i in 0..2 {
        node.maybe_initiate_lookup(&numbered(MAX_BACKOFF_ENTRIES + i))
            .await;
    }
    advance(1_000);
    tick(&mut node).await;
    assert_eq!(
        bound_lines(&logs, lines),
        [0, 0],
        "defect: a table that stays full must not be logged again"
    );

    // Every window and its grace end, and the table empties on this tick.
    // Its minute below the bound starts here.
    advance(600_000);
    tick(&mut node).await;
    assert_eq!(node.lookups.backoff().entry_count(), 0, "precondition");
    advance(59_999);
    tick(&mut node).await;
    assert_eq!(
        bound_lines(&logs, lines),
        [0, 0],
        "defect: the end must wait for a whole minute below the bound"
    );
    advance(1);
    tick(&mut node).await;
    assert_eq!(bound_lines(&logs, lines), [0, 1], "defect: the end");
    assert_eq!(only(&logs, FAILURES_OVER, "evicted"), "3");
    advance(600_000);
    tick(&mut node).await;
    drop(guard);
    assert_eq!(bound_lines(&logs, lines), [0, 1], "defect: the end, once");
}

/// Lookups started between two ticks can overfill the table too. The tick
/// logs that, not the lookup that evicts the entry.
#[tokio::test]
async fn a_lookup_failure_table_overfilled_between_ticks_is_logged_on_the_next_tick_and_once() {
    crate::time::freeze();
    let mut node = backoff_node(300);
    let lines = [FAILURES_FULL, FAILURES_OVER];
    for i in 0..MAX_BACKOFF_ENTRIES {
        node.maybe_initiate_lookup(&numbered(i)).await;
    }
    assert_eq!(node.lookups.backoff().entry_count(), MAX_BACKOFF_ENTRIES);
    let (logs, guard) = capture_logs_scoped();

    let over = numbered(MAX_BACKOFF_ENTRIES);
    let kind = node.maybe_initiate_lookup(&over).await.kind();
    assert_eq!(kind, LookupOutcomeKind::BloomMiss, "precondition");
    assert_eq!(
        node.lookups.backoff().failure_count(&over),
        1,
        "precondition: the lookup was counted as failed, in a full table"
    );
    assert_eq!(
        bound_lines(&logs, lines),
        [0, 0],
        "defect: the lookup that evicts an entry must not log it"
    );

    tick(&mut node).await;
    assert_eq!(
        bound_lines(&logs, lines),
        [1, 0],
        "defect: the next tick must log the eviction"
    );
    advance(1_000);
    tick(&mut node).await;
    drop(guard);
    assert_eq!(bound_lines(&logs, lines), [1, 0], "defect: once");
}

/// The forward limiter fills by requests passed on for others. Its line
/// comes with the request that overfills it, before that request goes out,
/// and is not repeated. Its end is logged by the tick alone, so it comes
/// though no further request does.
#[tokio::test]
async fn a_full_lookup_forward_limiter_is_logged_with_the_request_that_overfills_it_and_its_end_by_the_tick()
 {
    crate::time::freeze();
    let mut node = make_node();
    let lines = [FORWARDS_FULL, FORWARDS_OVER];
    let targets: Vec<NodeAddr> = (0..MAX_FORWARD_ENTRIES + 3).map(numbered).collect();
    insert_filter_peer(&mut node, &targets, true);
    let from = make_node_addr(0xAA);
    let requests: Vec<Vec<u8>> = targets
        .iter()
        .enumerate()
        .map(|(i, target)| lookup_request_payload(i as u64 + 1, target))
        .collect();
    let (full, over) = requests.split_at(MAX_FORWARD_ENTRIES);
    for request in full {
        node.handle_lookup_request(&from, request).await;
    }
    assert_eq!(
        node.metrics().lookup.req_forwarded.get(),
        MAX_FORWARD_ENTRIES as u64,
        "precondition: every request was passed on"
    );
    assert_eq!(
        node.lookups.forward_limiter().entry_count(),
        MAX_FORWARD_ENTRIES,
        "precondition: the limiter is exactly full"
    );
    let (logs, guard) = capture_logs_scoped();
    tick(&mut node).await;
    assert_eq!(
        bound_lines(&logs, lines),
        [0, 0],
        "defect: a limiter exactly full has evicted nothing"
    );

    node.handle_lookup_request(&from, &over[0]).await;
    assert_eq!(
        bound_lines(&logs, lines),
        [1, 0],
        "defect: the request that evicts an entry must say so at once"
    );
    assert_eq!(
        only(&logs, FORWARDS_FULL, "bound"),
        MAX_FORWARD_ENTRIES.to_string()
    );
    let order: Vec<String> = logs
        .records()
        .into_iter()
        .map(|(_, _, message)| message)
        .collect();
    assert_eq!(
        order,
        [
            "Lookup dedup cache full, evicting the oldest entry to make room",
            FORWARDS_FULL,
            "Forwarding LookupRequest",
            "Failed to forward LookupRequest to peer"
        ],
        "after the request is recorded, in a table of the same size, and before it goes out"
    );
    for request in &over[1..] {
        node.handle_lookup_request(&from, request).await;
    }
    tick(&mut node).await;
    assert_eq!(
        bound_lines(&logs, lines),
        [1, 0],
        "defect: a limiter that stays full must not be logged again"
    );

    // No request comes any more: the tick's own sweep empties the limiter,
    // and its minute below the bound starts there.
    advance(10_000);
    tick(&mut node).await;
    assert_eq!(
        node.lookups.forward_limiter().entry_count(),
        0,
        "defect: the tick must sweep the limiter"
    );
    advance(59_999);
    tick(&mut node).await;
    assert_eq!(
        bound_lines(&logs, lines),
        [1, 0],
        "defect: the end must wait for a whole minute below the bound"
    );
    advance(1);
    tick(&mut node).await;
    assert_eq!(bound_lines(&logs, lines), [1, 1], "defect: the end");
    assert_eq!(only(&logs, FORWARDS_OVER, "evicted"), "3");
    advance(600_000);
    tick(&mut node).await;
    drop(guard);
    assert_eq!(bound_lines(&logs, lines), [1, 1], "defect: the end, once");
}
