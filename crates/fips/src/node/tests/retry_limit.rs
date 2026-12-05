//! The retry limit for a configured peer that never answers.
//!
//! `node.retry.max_retries` bounds the redials of a configured peer whose
//! `auto_reconnect` is false: once its failed attempts pass the limit the node
//! drops it from the retry schedule and dials it no more. A peer that keeps the
//! default (`auto_reconnect: true`) is redialed without limit, as before.
//!
//! The limit follows the peer's current configuration: a runtime peer-list
//! update that changes `auto_reconnect` while a retry is pending moves that
//! retry onto the new rule.
//!
//! With `max_retries` 0 a failed dial schedules no retry for any peer, but a
//! peer with `auto_reconnect: true` that is removed as link-dead is still
//! redialed: the limit does not reach reconnection after a link-dead removal.
//!
//! Each test drives the node's own path: the start-up dial of the configured
//! peers, then the retry-dial tick, as the receive loop runs it. The node has
//! no transport, so every dial fails at once and feeds the handshake-timeout
//! reflex, as each failed dial of an unreachable peer does.

use super::*;
use crate::config::PeerConfig;
use crate::node::peering::retry::PeeringInstant;
use std::time::Duration;

/// The retry limit the tests configure.
const MAX_RETRIES: u32 = 3;

/// How many retry-dial ticks a test runs: far more than [`MAX_RETRIES`].
const TICKS: u32 = 12;

/// A node, not started but published as running so its retry-dial tick acts,
/// with one configured peer at an address it has no transport for, and a
/// backoff short enough that every tick of [`redials`] finds the retry due.
fn node_with_unreachable_peer(auto_reconnect: bool) -> (Node, NodeAddr) {
    node_with_retry_limit(auto_reconnect, MAX_RETRIES)
}

/// [`node_with_unreachable_peer`] with `node.retry.max_retries` set to
/// `max_retries`.
fn node_with_retry_limit(auto_reconnect: bool, max_retries: u32) -> (Node, NodeAddr) {
    let npub = Identity::generate().npub();
    let addr = *PeerIdentity::from_npub(&npub).unwrap().node_addr();
    let mut config = Config::new();
    config.node.retry.max_retries = max_retries;
    config.node.retry.base_interval_secs = 1;
    config.node.retry.max_backoff_secs = 4;
    let mut peer = PeerConfig::new(npub, "udp", "10.0.0.2:2121");
    peer.auto_reconnect = auto_reconnect;
    config.peers.push(peer);
    let mut node = Node::new(config).unwrap();
    node.supervisor.state = NodeState::Running;
    (node, addr)
}

/// The retry count of `peer`'s scheduled retry, or `None` once the node has
/// dropped it from the schedule.
fn scheduled(node: &Node, peer: &NodeAddr) -> Option<u32> {
    node.peering
        .reconciler
        .retry_pending
        .get(peer)
        .map(|state| state.retry_count)
}

/// Runs the start-up dial, then [`retry_ticks`], and returns how many of the
/// ticks redialed `peer`.
async fn redials(node: &mut Node, peer: &NodeAddr) -> u32 {
    start_up_dial(node, peer).await;
    retry_ticks(node, peer).await
}

/// Runs the start-up dial of the configured peers and checks that its failure
/// scheduled the first retry of `peer`.
async fn start_up_dial(node: &mut Node, peer: &NodeAddr) {
    node.initiate_peer_connections().await;
    assert_eq!(
        scheduled(node, peer),
        Some(1),
        "the failed start-up dial schedules the first retry"
    );
}

/// Replaces the node's peer list with its one configured peer, changed only in
/// `auto_reconnect`, as a runtime peer-list update does.
async fn set_auto_reconnect(node: &mut Node, auto_reconnect: bool) {
    let mut peer = node.config().peers()[0].clone();
    assert_ne!(
        peer.auto_reconnect, auto_reconnect,
        "the update must change it"
    );
    peer.auto_reconnect = auto_reconnect;
    let outcome = node.update_peers(vec![peer]).await.unwrap();
    assert_eq!(outcome.updated, 1, "the update changes the one peer");
}

/// Runs [`TICKS`] retry-dial ticks 5 s apart, each after the longest backoff
/// has passed, and returns how many of the ticks redialed `peer`. A tick
/// redialed it when its scheduled retry changed: the failed dial either
/// rescheduled it with a higher count or, past the limit, dropped it.
async fn retry_ticks(node: &mut Node, peer: &NodeAddr) -> u32 {
    let start = Node::peering_now();
    let mut redials = 0;
    for tick in 1..=u64::from(TICKS) {
        let before = scheduled(node, peer);
        node.process_pending_retries(after(start, tick * 5_000))
            .await;
        if scheduled(node, peer) != before {
            redials += 1;
        }
    }
    redials
}

/// A configured peer with `auto_reconnect: false` whose dials keep failing is
/// redialed `max_retries` times after its start-up dial, then dropped from the
/// retry schedule and not dialed again.
#[tokio::test]
async fn a_peer_without_auto_reconnect_is_redialed_at_most_max_retries_times_then_dropped() {
    let (mut node, peer) = node_with_unreachable_peer(false);

    let redials = redials(&mut node, &peer).await;

    assert_eq!(
        (redials, scheduled(&node, &peer)),
        (MAX_RETRIES, None),
        "a peer with auto_reconnect false must be redialed max_retries ({MAX_RETRIES}) times \
         and then dropped; (redials over {TICKS} ticks, retry count still scheduled)"
    );
}

/// A configured peer that keeps `auto_reconnect: true` is redialed on every
/// tick for as long as its dials fail, past `max_retries`.
#[tokio::test]
async fn a_peer_with_auto_reconnect_is_redialed_past_max_retries() {
    let (mut node, peer) = node_with_unreachable_peer(true);

    let redials = redials(&mut node, &peer).await;

    assert_eq!(
        (redials, scheduled(&node, &peer)),
        (TICKS, Some(TICKS + 1)),
        "a peer with auto_reconnect true is redialed on every tick and stays scheduled; \
         (redials over {TICKS} ticks, retry count still scheduled)"
    );
}

/// A peer that starts with `auto_reconnect: false` and is switched to true by a
/// runtime peer-list update while its retry is pending is redialed on every
/// tick from then on, past `max_retries`, and stays scheduled.
#[tokio::test]
async fn a_peer_switched_to_auto_reconnect_while_pending_is_redialed_past_max_retries() {
    let (mut node, peer) = node_with_unreachable_peer(false);
    start_up_dial(&mut node, &peer).await;

    set_auto_reconnect(&mut node, true).await;
    let redials = retry_ticks(&mut node, &peer).await;

    assert_eq!(
        redials, TICKS,
        "a peer switched to auto_reconnect true is redialed on every tick"
    );
    assert!(
        scheduled(&node, &peer).is_some_and(|count| count > MAX_RETRIES),
        "a peer switched to auto_reconnect true stays scheduled past max_retries ({MAX_RETRIES}); \
         retry count still scheduled: {:?}",
        scheduled(&node, &peer)
    );
}

/// A peer that starts with `auto_reconnect: true` and is switched to false by a
/// runtime peer-list update while its retry is pending is held to
/// `max_retries` from then on: it is dropped from the retry schedule once its
/// failed retries, counting the update's own redial, pass the limit.
#[tokio::test]
async fn a_peer_switched_off_auto_reconnect_while_pending_is_dropped_after_max_retries() {
    let (mut node, peer) = node_with_unreachable_peer(true);
    start_up_dial(&mut node, &peer).await;

    set_auto_reconnect(&mut node, false).await;
    let after_update = scheduled(&node, &peer).expect("the update keeps the pending retry");
    let redials = retry_ticks(&mut node, &peer).await;

    assert_eq!(
        (after_update - 1 + redials, scheduled(&node, &peer)),
        (MAX_RETRIES, None),
        "a peer switched to auto_reconnect false must be redialed max_retries ({MAX_RETRIES}) \
         times after its start-up dial and then dropped; (retries, retry count still scheduled)"
    );
}

/// When `peer`'s scheduled retry is next due, or `None` when none is scheduled.
fn due_at(node: &Node, peer: &NodeAddr) -> Option<Option<PeeringInstant>> {
    node.peering
        .reconciler
        .retry_pending
        .get(peer)
        .map(|state| state.retry_after)
}

/// The peering-clock instant `ms` milliseconds after `start`.
fn after(start: PeeringInstant, ms: u64) -> PeeringInstant {
    crate::time::deadline(start, Duration::from_millis(ms))
}

/// Runs [`TICKS`] retry-dial ticks, each one handshake timeout and a second
/// after the last, and returns how many of them redialed `peer`. With
/// `max_retries` 0 a failed dial leaves the retry count alone, so a tick
/// redialed the peer when it moved the retry's due time on past the
/// handshake window.
async fn ticks_a_handshake_timeout_apart(node: &mut Node, peer: &NodeAddr) -> u32 {
    let spacing_ms = node.config().node.rate_limit.handshake_timeout_secs * 1000 + 1_000;
    let start = Node::peering_now();
    let mut redials = 0;
    for tick in 1..=u64::from(TICKS) {
        let before = due_at(node, peer);
        node.process_pending_retries(after(start, tick * spacing_ms))
            .await;
        if due_at(node, peer) != before {
            redials += 1;
        }
    }
    redials
}

/// With `max_retries` 0 a failed start-up dial schedules no retry, whatever
/// the peer's `auto_reconnect`, and the peer is not dialed again.
#[tokio::test]
async fn with_max_retries_zero_a_failed_start_up_dial_is_not_retried_for_either_auto_reconnect() {
    for auto_reconnect in [false, true] {
        let (mut node, peer) = node_with_retry_limit(auto_reconnect, 0);

        node.initiate_peer_connections().await;
        let redials = ticks_a_handshake_timeout_apart(&mut node, &peer).await;

        assert_eq!(
            (scheduled(&node, &peer), redials),
            (None, 0),
            "with max_retries 0 a failed start-up dial of a peer with auto_reconnect \
             {auto_reconnect} schedules no retry; (retry count scheduled, redials over {TICKS} ticks)"
        );
    }
}

/// With `max_retries` 0 a peer with `auto_reconnect: true` that is removed as
/// link-dead is still redialed: the limit does not apply to reconnection
/// after a link-dead removal, and the peer stays scheduled while it fails.
#[tokio::test]
async fn with_max_retries_zero_a_link_dead_auto_reconnect_peer_is_still_redialed() {
    let (mut node, peer) = node_with_retry_limit(true, 0);
    node.initiate_peer_connections().await;
    assert_eq!(
        scheduled(&node, &peer),
        None,
        "the start-up dial schedules nothing"
    );

    node.note_link_dead(peer, Node::peering_now());
    let redials = ticks_a_handshake_timeout_apart(&mut node, &peer).await;

    assert_eq!(
        (redials, scheduled(&node, &peer).is_some()),
        (TICKS, true),
        "with max_retries 0 a link-dead peer with auto_reconnect true is redialed on every \
         tick a handshake timeout apart and stays scheduled; (redials over {TICKS} ticks, scheduled)"
    );
}
