//! Retries of a configured peer are counted per dial round, not per address.
//!
//! A dial round dials up to four of a peer's addresses together, so a peer
//! with several addresses that never answers has several handshake legs in
//! flight, and each one times out on its own. The round counts as one failed
//! attempt however many legs it had: `node.retry.max_retries` bounds the
//! rounds of a peer with `auto_reconnect: false`, and the backoff of every
//! peer advances once per round.
//!
//! Each test runs a node with a real UDP transport on loopback and a
//! configured peer whose addresses never answer: bound UDP sockets that stay
//! silent, or addresses whose msg1 send fails. It drives the node's own path:
//! the start-up dial, the reap of every leg, by the settlement core at its
//! handshake timeout or by the stale-connection sweep once it failed, then
//! the retry-dial tick, as the receive loop runs them.

use super::*;
use crate::config::{ConnectPolicy, PeerAddress, PeerConfig, UdpConfig};
use crate::transport::TransportHandle;
use crate::transport::udp::UdpTransport;
use fips_core::transport::TransportId;
use std::net::UdpSocket;
use std::time::Duration;

/// The retry limit the tests configure.
const MAX_RETRIES: u32 = 3;

/// How many timeout-and-retry cycles a test runs at most: far more than
/// [`MAX_RETRIES`].
const CYCLES: usize = 12;

/// A node with a running loopback UDP transport, published as running, with
/// one configured peer. The peer has `silent` UDP addresses, each a bound
/// socket that never answers, and `unroutable` TCP addresses, which this node
/// has no transport for, so each of those fails at once within the round.
///
/// Returns the sockets too: they must outlive the test so the dials reach a
/// bound port.
async fn node_with_silent_peer(
    silent: usize,
    unroutable: usize,
    auto_reconnect: bool,
) -> (Node, NodeAddr, Vec<UdpSocket>) {
    let sockets: Vec<UdpSocket> = (0..silent)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let udp = sockets
        .iter()
        .map(|socket| socket.local_addr().unwrap().to_string())
        .map(|addr| PeerAddress::with_priority("udp", &addr, 1));
    let tcp = (0..unroutable)
        .map(|i| PeerAddress::with_priority("tcp", format!("192.0.2.{}:2121", i + 1), 2));

    let (node, addr) = node_with_peer(udp.chain(tcp).collect(), auto_reconnect).await;
    (node, addr, sockets)
}

/// A node with a running loopback UDP transport, published as running, with
/// one configured peer at `addresses`.
async fn node_with_peer(addresses: Vec<PeerAddress>, auto_reconnect: bool) -> (Node, NodeAddr) {
    let npub = Identity::generate().npub();
    let addr = *PeerIdentity::from_npub(&npub).unwrap().node_addr();
    let mut config = Config::new();
    config.node.retry.max_retries = MAX_RETRIES;
    config.node.retry.base_interval_secs = 1;
    config.node.retry.max_backoff_secs = 4;
    config.peers.push(PeerConfig {
        npub,
        alias: None,
        addresses,
        connect_policy: ConnectPolicy::AutoConnect,
        auto_reconnect,
        via_nostr: false,
    });

    let mut node = Node::new(config).unwrap();
    let (tx, rx) = packet_channel(1024);
    node.supervisor.packet_tx = Some(tx.clone());
    node.packet_rx = Some(rx);
    let mut transport = UdpTransport::new(
        TransportId::new(1),
        Some("main".to_string()),
        UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        },
        tx,
    );
    transport.start_async().await.unwrap();
    node.runtime
        .transports
        .insert(TransportId::new(1), TransportHandle::Udp(transport));
    node.supervisor.state = NodeState::Running;
    (node, addr)
}

/// The outbound handshake legs in flight toward `peer`.
fn legs_toward(node: &Node, peer: &NodeAddr) -> usize {
    node.connections()
        .filter(|(_, entry)| {
            entry.conn_is_outbound()
                && entry
                    .conn_expected_identity()
                    .is_some_and(|id| id.node_addr() == peer)
        })
        .count()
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

/// What one dial round of the peer did.
#[derive(Debug, PartialEq)]
struct Round {
    /// Handshake legs the round put in flight toward the peer.
    legs: usize,
    /// The peer's retry count once every leg of the round had timed out, or
    /// `None` if the node dropped it from the retry schedule.
    count_after: Option<u32>,
}

/// Runs the start-up dial, then up to `cycles` cycles of: reap every timed-out
/// leg, then run the retry-dial tick once the backoff has passed. Stops after
/// a reap leaves the peer unscheduled, or when a retry tick dials nothing.
/// Returns one [`Round`] per round that dialed the peer.
async fn dial_rounds(node: &mut Node, peer: &NodeAddr, cycles: usize) -> Vec<Round> {
    let timeout_ms = node.config().node.rate_limit.handshake_timeout_secs * 1000;
    node.initiate_peer_connections().await;
    let mut legs = legs_toward(node, peer);
    let mut rounds = Vec::new();
    // The legs' timers run on the interval clock and the retry schedule on
    // the peering clock; both advance by `elapsed` from here.
    let interval_start = Node::interval_ms();
    let peering_start = Node::peering_now();
    let mut elapsed = 0;
    for _ in 0..cycles {
        if legs == 0 {
            break;
        }
        // Past every leg's handshake timeout: the timer drive and the stale
        // sweep reap them all, one at a time, each reporting its failure.
        elapsed += timeout_ms + 60_000;
        node.drive_peer_timers(interval_start + elapsed).await;
        node.check_timeouts().await;
        assert_eq!(
            legs_toward(node, peer),
            0,
            "every leg of the round is reaped"
        );
        let count_after = scheduled(node, peer);
        rounds.push(Round { legs, count_after });
        if count_after.is_none() {
            break;
        }
        // Past the longest backoff: the retry tick redials the peer.
        elapsed += 10_000;
        let now = crate::time::deadline(peering_start, Duration::from_millis(elapsed));
        node.process_pending_retries(now).await;
        legs = legs_toward(node, peer);
    }
    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
    rounds
}

/// The rounds a peer with `auto_reconnect: false` and `legs` answering-never
/// legs per round must make: the start-up dial and `max_retries` retries,
/// each counted once, the last one dropping the peer.
fn bounded_rounds(legs: usize) -> Vec<Round> {
    (1..=MAX_RETRIES + 1)
        .map(|count| Round {
            legs,
            count_after: (count <= MAX_RETRIES).then_some(count),
        })
        .collect()
}

/// A peer with `auto_reconnect: false` and two addresses that never answer is
/// dialed at start-up and retried `max_retries` times, each round dialing both
/// addresses and counting once, then dropped.
#[tokio::test]
async fn a_two_address_peer_without_auto_reconnect_gets_max_retries_rounds_then_is_dropped() {
    let (mut node, peer, _sockets) = node_with_silent_peer(2, 0, false).await;

    let rounds = dial_rounds(&mut node, &peer, CYCLES).await;

    assert_eq!(
        rounds,
        bounded_rounds(2),
        "start-up dial plus max_retries ({MAX_RETRIES}) retry rounds of two legs each, \
         one count per round, then dropped"
    );
}

/// The same for three addresses: the number of legs a round has does not
/// change how many rounds the peer gets.
#[tokio::test]
async fn a_three_address_peer_without_auto_reconnect_gets_max_retries_rounds_then_is_dropped() {
    let (mut node, peer, _sockets) = node_with_silent_peer(3, 0, false).await;

    let rounds = dial_rounds(&mut node, &peer, CYCLES).await;

    assert_eq!(
        rounds,
        bounded_rounds(3),
        "start-up dial plus max_retries ({MAX_RETRIES}) retry rounds of three legs each, \
         one count per round, then dropped"
    );
}

/// Addresses that fail at once within a round (no transport for them) add
/// nothing to the count: the round still counts once, when its last leg times
/// out.
#[tokio::test]
async fn addresses_that_fail_at_once_within_a_round_do_not_add_to_its_count() {
    let (mut node, peer, _sockets) = node_with_silent_peer(2, 2, false).await;

    let rounds = dial_rounds(&mut node, &peer, CYCLES).await;

    assert_eq!(
        rounds,
        bounded_rounds(2),
        "the two TCP addresses fail at once in every round; the two UDP legs time out; \
         one count per round, then dropped after max_retries ({MAX_RETRIES})"
    );
}

/// A peer that keeps `auto_reconnect: true` is retried past `max_retries`, and
/// its retry count, which sets its backoff, rises once per round rather than
/// once per address.
#[tokio::test]
async fn a_multi_address_peer_with_auto_reconnect_backs_off_once_per_round() {
    let (mut node, peer, _sockets) = node_with_silent_peer(2, 0, true).await;

    let rounds = dial_rounds(&mut node, &peer, CYCLES).await;

    let expected: Vec<Round> = (1..=CYCLES as u32)
        .map(|count| Round {
            legs: 2,
            count_after: Some(count),
        })
        .collect();
    assert_eq!(
        rounds, expected,
        "every cycle redials both addresses and the count rises by one per round"
    );
}

/// Legs the stale-connection sweep reaps as failed, rather than the
/// settlement core as timed out, count once per round too: each reports with
/// its link while its handshake entry is still registered, so neither the
/// other leg nor its own holds the round open past the last of them.
///
/// The peer's two addresses are the limited broadcast address, which a
/// socket bound to loopback cannot send to, so each leg's msg1 send fails at
/// once and marks the leg failed; the sweep's next pass reaps both.
#[tokio::test]
async fn failed_legs_reaped_by_the_stale_sweep_count_once_per_round() {
    let addresses = (2121..=2122)
        .map(|port| PeerAddress::with_priority("udp", format!("255.255.255.255:{port}"), 1))
        .collect();
    let (mut node, peer) = node_with_peer(addresses, false).await;
    node.initiate_peer_connections().await;
    let failed = node
        .handshakes
        .values()
        .filter(|entry| {
            entry.is_failed()
                && entry
                    .conn_expected_identity()
                    .is_some_and(|id| id.node_addr() == &peer)
        })
        .count();
    assert_eq!(
        (legs_toward(&node, &peer), failed, scheduled(&node, &peer)),
        (2, 2, None),
        "the start-up dial puts a leg on each address, each leg's msg1 send \
         fails, and nothing is counted yet; (legs, failed legs, retry count)"
    );

    node.check_timeouts().await;

    assert_eq!(
        (legs_toward(&node, &peer), scheduled(&node, &peer)),
        (0, Some(1)),
        "the sweep reaps both failed legs and counts the round once; \
         (legs left, retry count scheduled)"
    );
    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}
