//! An open-discovery advert's host name is dialed only at an address the
//! advert endpoint rule admits.
//!
//! An advert from a node this node is not configured to dial can name a UDP
//! or TCP host name, and ingest checks only the name's form. Each test here
//! puts such a candidate in the retry schedule through the reconciler's
//! overlay layer, as the open-discovery sweep does, and lets the retry slot
//! dial it. The name resolves to loopback, where the test's peer listens, so
//! a dial that was not refused is seen arriving. The controls dial the same
//! name for a configured peer and from the control API, which are dialed as
//! given. The same check holds where a failed NAT traversal falls back to
//! dialing an advert's addresses directly.

use super::udp_dns::{
    capped, empty, hooked_node, hooked_node_with, is_msg1, peer, recv, resolver, stop_all,
};
use super::*;
use crate::config::{Config, ConnectPolicy, PeerAddress, PeerConfig, TcpConfig};
use crate::node::peering::reconcile::{DiscoveryPools, Gate, OverlayRow};
use crate::nostr::{BootstrapEvent, NostrRendezvous};
use crate::transport::tcp::TcpTransport;
use crate::transport::{TransportHandle, packet_channel};
use fips_core::transport::TransportId;
use std::net::SocketAddr;
use std::sync::Arc;

/// How long a refused dial is given to show up anyway.
const QUIET: Duration = Duration::from_millis(300);

/// Put `npub`, advertising `addr` over `transport`, in the retry schedule
/// as an open-discovery candidate, through the overlay layer.
fn enqueue_open(node: &mut Node, npub: &str, transport: &str, addr: &str) {
    let mut policy = node.build_peering_policy(Vec::new());
    policy.open_discovery_enabled = true;
    let observed = node.observe_peering();
    let budget = node.build_peering_budget();
    let now_ms = Node::now_ms();
    let pools = DiscoveryPools {
        overlay: vec![OverlayRow {
            npub: npub.to_string(),
            addresses: vec![PeerAddress {
                seen_at_ms: Some(now_ms),
                ..PeerAddress::with_priority(transport, addr, 120)
            }],
            created_at_secs: now_ms / 1000,
        }],
        ..DiscoveryPools::default()
    };
    let gate = Gate::from_state(node.supervisor.state());
    let (_, tally) = node.peering.reconciler.reconcile_overlay(
        &policy,
        &observed,
        &budget,
        &pools,
        Node::peering_now(),
        now_ms,
        gate,
    );
    assert_eq!(
        tally.enqueued, 1,
        "the overlay layer should enqueue the candidate"
    );
}

/// Whether any outbound handshake leg expects `target`.
fn dialing(node: &Node, target: &NodeAddr) -> bool {
    node.handshakes.iter().any(|(_, m)| {
        m.conn_expected_identity()
            .is_some_and(|id| id.node_addr() == target)
    })
}

#[tokio::test]
async fn an_open_discovery_udp_host_name_that_resolves_to_loopback_is_not_dialed() {
    let (sock, peer_addr, peer_id) = peer();
    let (mut node, _) = hooked_node(resolver(None, Ok(peer_addr))).await;
    let named = format!("peer.invalid:{}", peer_addr.port());

    enqueue_open(&mut node, &peer_id.npub(), "udp", &named);
    capped(node.process_pending_retries(Node::peering_now())).await;
    tokio::time::sleep(QUIET).await;

    assert!(
        empty(&sock),
        "an open-discovery advert's name resolving to loopback was dialed"
    );
    assert!(!dialing(&node, peer_id.node_addr()));
    stop_all(&mut node).await;
}

#[tokio::test]
async fn an_open_discovery_udp_host_name_that_resolves_to_a_routable_address_is_dialed_at_that_address()
 {
    let peer_id = Identity::generate();
    // 198.18.0.0/15 is a range the endpoint rule accepts; nothing answers
    // there, and the dial is read from the node's own link table.
    let routable: SocketAddr = "198.18.0.1:2121".parse().unwrap();
    let (mut node, _) = hooked_node(resolver(None, Ok(routable))).await;

    enqueue_open(&mut node, &peer_id.npub(), "udp", "peer.invalid:2121");
    capped(node.process_pending_retries(Node::peering_now())).await;

    let dialed: Vec<String> = node
        .handshakes
        .iter()
        .filter(|(_, m)| {
            m.conn_expected_identity()
                .is_some_and(|id| id.node_addr() == peer_id.node_addr())
        })
        .filter_map(|(link, _)| node.links.get(link))
        .map(|link| link.remote_addr().to_string())
        .collect();
    assert_eq!(
        dialed,
        ["198.18.0.1:2121"],
        "the name should be dialed at the address it resolved to"
    );
    stop_all(&mut node).await;
}

/// Report a failed NAT traversal toward `peer_config` to `node`, as the
/// rendezvous engine does, and let the node handle it.
async fn traversal_failed(node: &mut Node, peer_config: PeerConfig) {
    let bootstrap = Arc::new(NostrRendezvous::new_for_test());
    bootstrap.push_event_for_test(BootstrapEvent::Failed {
        peer_config,
        reason: "punch timed out".to_string(),
    });
    node.runtime
        .features
        .nostr_mut()
        .set_engine(bootstrap.clone());
    capped(node.poll_nostr_rendezvous()).await;
    bootstrap.settled_for_test().await;
}

#[tokio::test]
async fn a_failed_traversal_toward_an_unconfigured_node_does_not_fall_back_to_a_udp_host_name_that_resolves_to_loopback()
 {
    let (sock, peer_addr, peer_id) = peer();
    let (mut node, _) = hooked_node(resolver(None, Ok(peer_addr))).await;
    let named = format!("peer.invalid:{}", peer_addr.port());

    traversal_failed(
        &mut node,
        PeerConfig::new(peer_id.npub(), "udp", named.as_str()),
    )
    .await;
    tokio::time::sleep(QUIET).await;

    assert!(
        empty(&sock),
        "the fallback dialed an unconfigured node's name resolving to loopback"
    );
    assert!(!dialing(&node, peer_id.node_addr()));
    stop_all(&mut node).await;
}

#[tokio::test]
async fn a_failed_traversal_toward_a_configured_peer_falls_back_to_its_udp_host_name_as_before() {
    let (sock, peer_addr, peer_id) = peer();
    let named = format!("peer.invalid:{}", peer_addr.port());
    let peer_config = PeerConfig {
        npub: peer_id.npub(),
        alias: None,
        addresses: vec![PeerAddress::new("udp", &named)],
        connect_policy: ConnectPolicy::AutoConnect,
        auto_reconnect: true,
        via_nostr: false,
    };
    // Only being configured decides how the fallback dials; `via_nostr`
    // would also need the rendezvous configured, which the test does not use.
    let mut config = Config::new();
    config.peers.push(peer_config.clone());
    let (mut node, local) = hooked_node_with(config, resolver(None, Ok(peer_addr))).await;

    traversal_failed(&mut node, peer_config).await;
    let (bytes, from) = recv(&sock).await;
    assert_eq!(from, local);
    assert!(
        is_msg1(&bytes),
        "a configured peer's name should be dialed by the fallback"
    );
    stop_all(&mut node).await;
}

#[tokio::test]
async fn a_configured_peer_whose_udp_host_name_resolves_to_loopback_is_dialed_as_before() {
    let (sock, peer_addr, peer_id) = peer();
    let named = format!("peer.invalid:{}", peer_addr.port());
    let mut config = Config::new();
    config.peers.push(PeerConfig {
        npub: peer_id.npub(),
        alias: None,
        addresses: vec![PeerAddress::new("udp", &named)],
        connect_policy: ConnectPolicy::AutoConnect,
        auto_reconnect: true,
        via_nostr: false,
    });
    let (mut node, local) = hooked_node_with(config, resolver(None, Ok(peer_addr))).await;

    capped(node.initiate_peer_connections()).await;
    let (bytes, from) = recv(&sock).await;
    assert_eq!(from, local);
    assert!(is_msg1(&bytes), "a configured peer's name should be dialed");
    stop_all(&mut node).await;
}

#[tokio::test]
async fn a_control_api_connect_to_a_udp_host_name_that_resolves_to_loopback_is_dialed_as_before() {
    let (sock, peer_addr, peer_id) = peer();
    let (mut node, _) = hooked_node(resolver(None, Ok(peer_addr))).await;
    let named = format!("peer.invalid:{}", peer_addr.port());
    // An open-discovery entry for the same node must not change how the
    // operator's own address is dialed.
    enqueue_open(&mut node, &peer_id.npub(), "udp", "other.invalid:2121");

    capped(node.api_connect(&peer_id.npub(), &named, "udp"))
        .await
        .expect("api_connect should dial");
    let (bytes, _) = recv(&sock).await;
    assert!(
        is_msg1(&bytes),
        "the control API's address should be dialed"
    );
    stop_all(&mut node).await;
}

/// A running node whose only transport is a started TCP transport on
/// loopback.
async fn tcp_node() -> Node {
    let mut node = make_node();
    let (tx, rx) = packet_channel(256);
    let cfg = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1400),
        ..Default::default()
    };
    let mut tcp = TcpTransport::new(TransportId::new(1), None, cfg, tx);
    tcp.start_async().await.unwrap();
    node.runtime
        .transports
        .insert(TransportId::new(1), TransportHandle::Tcp(tcp));
    node.runtime.inlets.stage_packets(None, rx);
    node.supervisor.force(NodeState::Running);
    node
}

#[tokio::test]
async fn an_open_discovery_tcp_host_name_that_resolves_to_loopback_is_not_connected() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer_id = Identity::generate();
    let mut node = tcp_node().await;

    // `localhost` stands for any name that resolves to loopback: ingest
    // refuses this one by its spelling, but the dial is what is tested.
    enqueue_open(
        &mut node,
        &peer_id.npub(),
        "tcp",
        &format!("localhost:{port}"),
    );
    capped(node.process_pending_retries(Node::peering_now())).await;

    let accepted = tokio::time::timeout(QUIET, listener.accept()).await;
    assert!(
        accepted.is_err(),
        "an open-discovery advert's name resolving to loopback was connected"
    );
    stop_all(&mut node).await;
}

#[tokio::test]
async fn an_open_discovery_tcp_address_the_endpoint_rule_accepts_is_connected_at_that_address() {
    let peer_id = Identity::generate();
    let mut node = tcp_node().await;

    // 198.18.0.0/15 is a range the endpoint rule accepts. The connect runs
    // in the transport's own task, so the dial is read from the node's
    // pending connects whether or not anything answers there.
    enqueue_open(&mut node, &peer_id.npub(), "tcp", "198.18.0.1:2121");
    capped(node.process_pending_retries(Node::peering_now())).await;

    let connecting: Vec<String> = node
        .peering
        .pending_connects
        .iter()
        .filter(|pending| {
            pending
                .peer_identity
                .is_some_and(|id| id.node_addr() == peer_id.node_addr())
        })
        .map(|pending| pending.remote_addr.to_string())
        .collect();
    assert_eq!(
        connecting,
        ["198.18.0.1:2121"],
        "an address the endpoint rule accepts should be connected"
    );
    stop_all(&mut node).await;
}

#[tokio::test]
async fn a_control_api_connect_to_a_tcp_host_name_that_resolves_to_loopback_is_connected_as_before()
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer_id = Identity::generate();
    let mut node = tcp_node().await;

    capped(node.api_connect(&peer_id.npub(), &format!("localhost:{port}"), "tcp"))
        .await
        .expect("api_connect should dial");
    let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
    assert!(
        matches!(accepted, Ok(Ok(_))),
        "the control API's TCP address should be connected"
    );
    stop_all(&mut node).await;
}
