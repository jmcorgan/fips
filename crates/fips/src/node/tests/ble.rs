//! BLE transport integration tests.
//!
//! Tests that the BLE transport works end-to-end at the node level:
//! handshake, spanning tree convergence, mixed-transport routing.
//! All tests use MockBleIo (in-memory channels, no hardware needed).

use super::settle::audit::assert_coherent;
use super::*;
use crate::config::BleConfig;
use crate::proto::fmp::wire::{PHASE_ESTABLISHED, PHASE_MSG1, PHASE_MSG2, PHASE_MSG3};
use crate::transport::ble::BleTransport;
use crate::transport::ble::addr::BleAddr;
use crate::transport::ble::io::{MockBleIo, MockBleStream};
use crate::transport::{Transport, TransportHandle, packet_channel};
use crossed_dial::{hand, phase};
use fips_core::transport::TransportId;
use spanning_tree::{
    TestNode, cleanup_nodes, dial_at, drain_all_packets, initiate_handshake,
    process_available_packets, verify_tree_convergence,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

/// Generate a deterministic BLE address for test node `n`.
pub(super) fn ble_addr(n: u8) -> BleAddr {
    BleAddr {
        adapter: "hci0".to_string(),
        device: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, n],
    }
}

/// A pre-connected stream bank for MockBleIo connect handlers.
///
/// When a connect handler fires, it looks up the target address in this
/// bank and returns the pre-created stream. The peer end should be
/// injected into the target node's acceptor separately.
pub(super) type StreamBank = Arc<StdMutex<HashMap<String, MockBleStream>>>;

/// Create a test node with a BLE transport backed by MockBleIo.
///
/// Returns the TestNode and its MockBleIo (via Arc inside the transport)
/// for test injection of connections and scan results.
async fn make_test_node_ble(node_num: u8) -> TestNode {
    make_test_node_ble_with(node_num, test_ble_config()).await
}

/// The BLE configuration test nodes run with.
fn test_ble_config() -> BleConfig {
    BleConfig {
        adapter: Some("hci0".to_string()),
        mtu: Some(2048),
        accept_connections: Some(true),
        scan: Some(false),      // no auto-scan in tests
        advertise: Some(false), // no advertising in tests
        auto_connect: Some(false),
        ..Default::default()
    }
}

/// Create a test node with a BLE transport built from `config`.
async fn make_test_node_ble_with(node_num: u8, config: BleConfig) -> TestNode {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let addr = ble_addr(node_num);

    let io = MockBleIo::new("hci0", addr.clone());
    let (packet_tx, packet_rx) = packet_channel(256);
    let mut transport = BleTransport::new(transport_id, None, config, io, packet_tx);
    transport.start_async().await.unwrap();

    let ta = addr.to_transport_addr();

    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Ble(transport));

    TestNode {
        node,
        transport_id,
        packet_rx: spanning_tree::bridge_to_unbounded(packet_rx),
        addr: ta,
    }
}

/// The BLE configuration every node-level test node starts from.
pub(super) fn base_config() -> BleConfig {
    test_ble_config()
}

/// [`make_test_node_ble_with`] on a node built from `node_config`.
pub(super) async fn make_test_node_ble_from(
    node_num: u8,
    config: BleConfig,
    node_config: Config,
) -> TestNode {
    let mut node = make_node_with(node_config);
    let transport_id = TransportId::new(1);
    let addr = ble_addr(node_num);
    let io = MockBleIo::new("hci0", addr.clone());
    let (packet_tx, packet_rx) = packet_channel(256);
    let mut transport = BleTransport::new(transport_id, None, config, io, packet_tx);
    transport.start_async().await.unwrap();
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Ble(transport));
    TestNode {
        node,
        transport_id,
        packet_rx: spanning_tree::bridge_to_unbounded(packet_rx),
        addr: addr.to_transport_addr(),
    }
}

/// Order two nodes so that node 1 holds the larger node address.
pub(super) fn larger_second(nodes: &mut [TestNode]) {
    if nodes[0].node.node_addr() > nodes[1].node.node_addr() {
        nodes.swap(0, 1);
    }
}

/// Extract the BleAddr from a TestNode's TransportAddr.
fn node_ble_addr(node: &TestNode) -> BleAddr {
    BleAddr::parse(node.addr.as_str().unwrap()).unwrap()
}

/// Wire a unidirectional BLE connection from node `i` to node `j`.
///
/// Creates a MockBleStream pair, deposits one end in a stream bank for
/// node i's connect handler, and injects the other end into node j's
/// accept loop. Must be called after `make_test_node_ble()` and before
/// `initiate_handshake()`.
async fn wire_ble_connection(nodes: &[TestNode], i: usize, j: usize, bank: &StreamBank) {
    let addr_i = node_ble_addr(&nodes[i]);
    let addr_j = node_ble_addr(&nodes[j]);

    let (stream_i, stream_j) = MockBleStream::pair(addr_j.clone(), addr_i.clone(), 2048);

    // Store stream_i in the bank keyed by node j's address string.
    // When node i connects to node j, the handler returns this stream.
    let key = nodes[j].addr.to_string();
    bank.lock().unwrap().insert(key, stream_i);

    // Inject stream_j into node j's accept loop so it sees the inbound.
    let transport_j = nodes[j]
        .node
        .runtime
        .transports
        .get(&nodes[j].transport_id)
        .unwrap();
    match transport_j {
        TransportHandle::Ble(t) => {
            t.io().inject_inbound(stream_j).await;
        }
        _ => panic!("expected BLE transport"),
    }
}

/// Install a connect handler on node `i` that draws from the stream bank.
fn install_connect_handler(nodes: &[TestNode], i: usize, bank: &StreamBank) {
    let bank = Arc::clone(bank);
    let transport_i = nodes[i]
        .node
        .runtime
        .transports
        .get(&nodes[i].transport_id)
        .unwrap();
    match transport_i {
        TransportHandle::Ble(t) => {
            t.io().set_connect_handler(move |addr, _psm| {
                let key = addr.to_transport_addr().to_string();
                let mut map = bank.lock().unwrap();
                match map.remove(&key) {
                    Some(stream) => Ok(stream),
                    None => Err(crate::transport::TransportError::ConnectionRefused),
                }
            });
        }
        _ => panic!("expected BLE transport"),
    }
}

/// Establish a BLE connection from node `i` to node `j` via connect_async.
///
/// Must be called after `wire_ble_connection` and `install_connect_handler`.
/// BLE send_async fails fast if no connection exists, so connections must
/// be pre-established before initiating handshakes.
async fn establish_ble_connection(nodes: &[TestNode], i: usize, j: usize) {
    let transport = nodes[i]
        .node
        .runtime
        .transports
        .get(&nodes[i].transport_id)
        .unwrap();
    transport.connect(&nodes[j].addr).await.unwrap();
    // Let the background connect task complete
    tokio::task::yield_now().await;
}

/// Two BLE nodes complete a Noise handshake and establish bidirectional peering.
#[tokio::test]
async fn test_ble_two_node_handshake() {
    let mut nodes = vec![make_test_node_ble(1).await, make_test_node_ble(2).await];

    // Wire connection: node 0 → node 1
    let bank: StreamBank = Arc::new(StdMutex::new(HashMap::new()));
    wire_ble_connection(&nodes, 0, 1, &bank).await;
    install_connect_handler(&nodes, 0, &bank);
    establish_ble_connection(&nodes, 0, 1).await;

    // Initiate handshake
    initiate_handshake(&mut nodes, 0, 1).await;

    // Drain all packets (handshake + TreeAnnounce exchange)
    let total = drain_all_packets(&mut nodes, false).await;
    assert!(total > 0, "should have processed packets");

    // Verify bidirectional peering
    let addr_0 = *nodes[0].node.node_addr();
    let addr_1 = *nodes[1].node.node_addr();
    assert!(
        nodes[0].node.get_peer(&addr_1).is_some(),
        "node 0 should have node 1 as peer"
    );
    assert!(
        nodes[1].node.get_peer(&addr_0).is_some(),
        "node 1 should have node 0 as peer"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Three BLE nodes in a chain converge to a consistent spanning tree.
#[tokio::test]
async fn test_ble_three_node_chain() {
    let mut nodes = vec![
        make_test_node_ble(1).await,
        make_test_node_ble(2).await,
        make_test_node_ble(3).await,
    ];

    let bank: StreamBank = Arc::new(StdMutex::new(HashMap::new()));

    // Wire: 0 -- 1 -- 2
    wire_ble_connection(&nodes, 0, 1, &bank).await;
    wire_ble_connection(&nodes, 1, 2, &bank).await;
    install_connect_handler(&nodes, 0, &bank);
    install_connect_handler(&nodes, 1, &bank);
    establish_ble_connection(&nodes, 0, 1).await;
    establish_ble_connection(&nodes, 1, 2).await;

    initiate_handshake(&mut nodes, 0, 1).await;
    initiate_handshake(&mut nodes, 1, 2).await;

    let total = drain_all_packets(&mut nodes, false).await;
    assert!(total > 0, "should have processed packets");

    // Verify spanning tree convergence
    verify_tree_convergence(&nodes);

    // Verify correct root
    let expected_root = nodes.iter().map(|tn| *tn.node.node_addr()).min().unwrap();
    for tn in &nodes {
        assert_eq!(*tn.node.tree_state().root(), expected_root);
    }

    // Verify peer counts
    assert_eq!(nodes[0].node.peer_count(), 1);
    assert_eq!(nodes[1].node.peer_count(), 2);
    assert_eq!(nodes[2].node.peer_count(), 1);

    // Verify bloom filter reachability: node 0 → node 2
    let addr_2 = *nodes[2].node.node_addr();
    let reaches = nodes[0].node.peers().any(|p| p.may_reach(&addr_2));
    assert!(reaches, "node 0 should see node 2 as reachable");

    cleanup_nodes(&mut nodes).await;
}

/// Mixed transport: UDP and BLE nodes coexist in independent components.
#[tokio::test]
async fn test_ble_mixed_transport() {
    use spanning_tree::{make_test_node, verify_tree_convergence_components};

    let udp_0 = make_test_node().await;
    let udp_1 = make_test_node().await;
    let ble_0 = make_test_node_ble(1).await;
    let ble_1 = make_test_node_ble(2).await;

    let mut nodes = vec![udp_0, udp_1, ble_0, ble_1];

    // Wire BLE pair
    let bank: StreamBank = Arc::new(StdMutex::new(HashMap::new()));
    wire_ble_connection(&nodes, 2, 3, &bank).await;
    install_connect_handler(&nodes, 2, &bank);
    establish_ble_connection(&nodes, 2, 3).await;

    // Handshake within each component
    initiate_handshake(&mut nodes, 0, 1).await; // UDP pair
    initiate_handshake(&mut nodes, 2, 3).await; // BLE pair

    let total = drain_all_packets(&mut nodes, false).await;
    assert!(total > 0);

    // Verify each component converges independently
    verify_tree_convergence_components(&nodes, &[vec![0, 1], vec![2, 3]]);

    // BLE component has its own root
    let ble_root = std::cmp::min(*nodes[2].node.node_addr(), *nodes[3].node.node_addr());
    assert_eq!(*nodes[2].node.tree_state().root(), ble_root);
    assert_eq!(*nodes[3].node.tree_state().root(), ble_root);

    cleanup_nodes(&mut nodes).await;
}

/// BLE scan+probe loop discovers peers via adapter scan events.
#[tokio::test(start_paused = true)]
async fn test_ble_discovery() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let addr = ble_addr(1);

    // Enable scanning so the scan+probe loop runs
    let config = BleConfig {
        adapter: Some("hci0".to_string()),
        mtu: Some(2048),
        accept_connections: Some(true),
        scan: Some(true),
        advertise: Some(false),
        auto_connect: Some(false),
        ..Default::default()
    };

    let io = MockBleIo::new("hci0", addr.clone());
    // Probe connect must succeed for peers to reach the discovery buffer
    let local = addr.clone();
    io.set_connect_handler(move |target, _psm| {
        let (stream, _peer) = MockBleStream::pair(local.clone(), target.clone(), 2048);
        Ok(stream)
    });
    let (packet_tx, packet_rx) = packet_channel(256);
    let mut transport = BleTransport::new(transport_id, None, config, io, packet_tx);
    transport.start_async().await.unwrap();

    // Inject scan results via the I/O mock
    transport.io().inject_scan_result(ble_addr(2)).await;
    transport.io().inject_scan_result(ble_addr(3)).await;

    // Let scan_probe_loop pick up results and schedule jitter
    tokio::task::yield_now().await;
    // Advance past max jitter so probes fire
    tokio::time::advance(std::time::Duration::from_secs(6)).await;
    tokio::task::yield_now().await;

    // Peers appear as bare addresses in discovery buffer after probe
    let peers = transport.discover().unwrap();
    assert_eq!(peers.len(), 2);

    let ta = addr.to_transport_addr();
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Ble(transport));

    let mut nodes = vec![TestNode {
        node,
        transport_id,
        packet_rx: spanning_tree::bridge_to_unbounded(packet_rx),
        addr: ta,
    }];
    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Two BLE nodes that dial each other at once
// ============================================================================

/// How long a retired channel lingers in the race tests, as the transport's
/// connect timeout. Short, because these tests run on real time.
const RACE_LINGER_MS: u64 = 300;

/// How long the race tests wait for a condition they expect to reach. Long,
/// so a slow machine passes; a passing run returns as soon as it holds.
const RACE_DEADLINE: Duration = Duration::from_secs(10);

/// The BLE transport of a test node.
fn ble_transport(node: &TestNode) -> &BleTransport<MockBleIo> {
    match node
        .node
        .runtime
        .transports
        .get(&node.transport_id)
        .unwrap()
    {
        TransportHandle::Ble(t) => t,
        _ => panic!("expected BLE transport"),
    }
}

/// Two BLE test nodes whose transports each hold two channels at the
/// other's address: L1, which node 0 dialled, and L2, which node 1 dialled.
/// That is what both nodes dialling each other at once leaves behind.
async fn two_racing_ble_nodes() -> Vec<TestNode> {
    let config = BleConfig {
        connect_timeout_ms: Some(RACE_LINGER_MS),
        ..test_ble_config()
    };
    let nodes = vec![
        make_test_node_ble_with(1, config.clone()).await,
        make_test_node_ble_with(2, config).await,
    ];
    let (addr0, addr1) = (ble_addr(1), ble_addr(2));
    // `pair(a, b)` gives the end at `a` (whose remote is `b`) first.
    let (l1_at_0, l1_at_1) = MockBleStream::pair(addr0.clone(), addr1.clone(), 2048);
    let (l2_at_1, l2_at_0) = MockBleStream::pair(addr1, addr0, 2048);
    for (i, dial) in [(0, l1_at_0), (1, l2_at_1)] {
        let dial = StdMutex::new(Some(dial));
        ble_transport(&nodes[i])
            .io()
            .set_connect_handler(move |_addr, _psm| {
                dial.lock()
                    .unwrap()
                    .take()
                    .ok_or(crate::transport::TransportError::ConnectionRefused)
            });
    }
    ble_transport(&nodes[0])
        .connect_async(&nodes[1].addr)
        .await
        .unwrap();
    ble_transport(&nodes[1])
        .connect_async(&nodes[0].addr)
        .await
        .unwrap();
    ble_transport(&nodes[0]).io().inject_inbound(l2_at_0).await;
    ble_transport(&nodes[1]).io().inject_inbound(l1_at_1).await;

    let end = tokio::time::Instant::now() + RACE_DEADLINE;
    while tokio::time::Instant::now() < end {
        let (held0, _) = ble_transport(&nodes[0]).channels_at(&nodes[1].addr).await;
        let (held1, _) = ble_transport(&nodes[1]).channels_at(&nodes[0].addr).await;
        if held0.len() == 2 && held1.len() == 2 {
            return nodes;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("each node should hold both channels before the handshake");
}

/// Process packets until each node holds one channel to the other and
/// retires nothing, or until the deadline passes. The caller asserts what
/// was reached, so a deadline that passes reports the state it stopped in.
async fn wait_for_one_channel_each(nodes: &mut [TestNode]) {
    let end = tokio::time::Instant::now() + RACE_DEADLINE;
    while tokio::time::Instant::now() < end {
        process_available_packets(nodes).await;
        let mut settled = true;
        for i in 0..2 {
            let peer_addr = nodes[1 - i].addr.clone();
            let (held, retiring) = ble_transport(&nodes[i]).channels_at(&peer_addr).await;
            settled &= held.len() == 1 && retiring.is_empty();
        }
        if settled {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Assert that the two nodes are peers on one session, that each holds one
/// channel to the other and nothing retiring, that it is the channel the
/// smaller node dialled, and that an encrypted frame crosses each way.
async fn assert_one_working_link(nodes: &mut [TestNode], when: &str) {
    let addr = [*nodes[0].node.node_addr(), *nodes[1].node.node_addr()];
    let (on0, on1) = (
        nodes[0]
            .node
            .get_peer(&addr[1])
            .map(|p| (p.our_index(), p.their_index())),
        nodes[1]
            .node
            .get_peer(&addr[0])
            .map(|p| (p.our_index(), p.their_index())),
    );
    let (Some((our0, their0)), Some((our1, their1))) = (on0, on1) else {
        panic!("{when}: both nodes must hold the other as a peer: {on0:?} {on1:?}");
    };
    assert!(our0.is_some() && their0.is_some(), "{when}: indices set");
    assert_eq!(
        their0, our1,
        "{when}: node 0 sends on an index node 1 receives on"
    );
    assert_eq!(
        their1, our0,
        "{when}: node 1 sends on an index node 0 receives on"
    );

    for i in 0..2 {
        let peer_addr = nodes[1 - i].addr.clone();
        let (held, retiring) = ble_transport(&nodes[i]).channels_at(&peer_addr).await;
        let smaller = addr[i] < addr[1 - i];
        assert_eq!(
            held.len(),
            1,
            "{when}: node {i} holds one channel to its peer: {held:?}"
        );
        assert!(
            retiring.is_empty(),
            "{when}: node {i} retires nothing: {retiring:?}"
        );
        assert_eq!(
            held[0].1, smaller,
            "{when}: node {i} keeps the channel the smaller node dialled"
        );
    }

    for i in 0..2 {
        let peer = addr[1 - i];
        let before = nodes[1 - i]
            .node
            .get_peer(&addr[i])
            .unwrap()
            .link_stats()
            .packets_recv;
        nodes[i]
            .node
            .send_encrypted_link_message(&peer, &[0x51])
            .await
            .unwrap_or_else(|e| panic!("{when}: node {i} sends to its peer: {e}"));
        let mut arrived = false;
        let end = tokio::time::Instant::now() + RACE_DEADLINE;
        while tokio::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(5)).await;
            process_available_packets(nodes).await;
            let after = nodes[1 - i]
                .node
                .get_peer(&addr[i])
                .unwrap()
                .link_stats()
                .packets_recv;
            if after > before {
                arrived = true;
                break;
            }
        }
        assert!(arrived, "{when}: node {i}'s frame is decrypted by its peer");
    }
}

/// Let retired channels linger out, then run both handshake reapers at a
/// time past the handshake timeout, as a long-running node would: the
/// inbound-leg reaper (`check_timeouts`) and the outbound one (the machine's
/// handshake timer). Then give any close they made time to reach the other
/// end before the caller asserts the link survived.
///
/// In the races these tests build, no handshake leg is left once the peer
/// is promoted, so both reapers find nothing to reap. The phase is there so
/// that a change which leaves a leg behind at the peer's address, where a
/// reap would close the peer's own link, would fail the assertion that
/// follows.
async fn age_past_linger_and_handshake_timeout(nodes: &mut [TestNode]) {
    wait_for_one_channel_each(nodes).await;
    drain_all_packets(nodes, false).await;
    let later = Node::interval_ms() + 120_000;
    for tn in nodes.iter_mut() {
        let timeout_ms = tn.node.config().node.rate_limit.handshake_timeout_secs * 1000;
        assert!(timeout_ms < 120_000, "the reapers run past the timeout");
        tn.node.check_timeouts_at(later).await;
        tn.node.drive_peer_timers(later).await;
    }
    tokio::time::sleep(Duration::from_millis(RACE_LINGER_MS * 2)).await;
    drain_all_packets(nodes, false).await;
}

/// Two BLE nodes whose channels raced at one address, and whose handshakes
/// both start before either answers, end on one link that carries traffic,
/// and keep it past the handshake timeout.
#[tokio::test]
async fn two_ble_nodes_that_dial_each_other_keep_one_link() {
    let mut nodes = two_racing_ble_nodes().await;

    initiate_handshake(&mut nodes, 0, 1).await;
    initiate_handshake(&mut nodes, 1, 0).await;
    drain_all_packets(&mut nodes, false).await;
    wait_for_one_channel_each(&mut nodes).await;
    assert_one_working_link(&mut nodes, "after the handshakes").await;

    age_past_linger_and_handshake_timeout(&mut nodes).await;
    assert_one_working_link(&mut nodes, "past the handshake timeout").await;

    cleanup_nodes(&mut nodes).await;
}

/// As above, but node 1 answers node 0's msg1 before it sends its own, so
/// node 0 sees an active peer when node 1's msg1 arrives and answers it,
/// and node 1 then meets a msg2 for a peer it has already promoted. That
/// cross-connection path closes the transport connection of its own
/// handshake leg, which on BLE is the address both channels share.
#[tokio::test]
async fn two_ble_nodes_keep_one_link_when_one_answers_before_dialling() {
    let mut nodes = two_racing_ble_nodes().await;

    initiate_handshake(&mut nodes, 0, 1).await;
    let mut answered = 0;
    let end = tokio::time::Instant::now() + RACE_DEADLINE;
    while tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(5)).await;
        answered += process_available_packets(&mut nodes[1..2]).await;
        if answered > 0 {
            break;
        }
    }
    assert_eq!(answered, 1, "node 1 handles node 0's msg1 first");
    initiate_handshake(&mut nodes, 1, 0).await;
    drain_all_packets(&mut nodes, false).await;
    wait_for_one_channel_each(&mut nodes).await;
    assert_one_working_link(&mut nodes, "after the handshakes").await;

    age_past_linger_and_handshake_timeout(&mut nodes).await;
    assert_one_working_link(&mut nodes, "past the handshake timeout").await;

    cleanup_nodes(&mut nodes).await;
}

/// A BLE peer address configured in lower case resolves to the canonical
/// upper-case form, which is the key the transport files the node's own
/// dial under. Resolving it unchanged left the dial's connection invisible
/// to the node under the address it asked for, so the connect read as failed.
#[tokio::test]
async fn a_lower_case_ble_peer_address_resolves_to_the_canonical_form() {
    let node = make_test_node_ble(1).await;
    let (_, resolved) = node
        .node
        .resolve_ble_addr("hci0/aa:bb:cc:dd:ee:02")
        .expect("a lower-case address with an operational adapter resolves");
    assert_eq!(resolved, ble_addr(2).to_transport_addr());
    cleanup_nodes(&mut [node]).await;
}

/// A stale outbound handshake leg whose connection is also an active peer's
/// must not take that peer's link down when it is reaped.
///
/// BLE pools one L2CAP link per peer address, so a handshake leg that crossed
/// an established peer's — both nodes dialling at once — sits on the very
/// connection that peer runs on. Reaping the leg by address closed it, and
/// the peer with it.
#[tokio::test]
async fn reaping_a_handshake_leg_keeps_the_peer_link_it_shares() {
    let mut nodes = vec![make_test_node_ble(1).await, make_test_node_ble(2).await];
    let bank: StreamBank = Arc::new(StdMutex::new(HashMap::new()));
    wire_ble_connection(&nodes, 0, 1, &bank).await;
    install_connect_handler(&nodes, 0, &bank);
    establish_ble_connection(&nodes, 0, 1).await;
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;

    let peer_1 = *nodes[1].node.node_addr();
    let transport_id = nodes[0].transport_id;
    let peer_addr = nodes[1].addr.clone();
    assert!(nodes[0].node.get_peer(&peer_1).is_some(), "peered");
    let connected = |nodes: &[TestNode]| {
        nodes[0]
            .node
            .runtime
            .transports
            .get(&transport_id)
            .unwrap()
            .connection_state(&peer_addr)
            == crate::transport::ConnectionState::Connected
    };
    assert!(connected(&nodes), "the peer's BLE link is up");

    // A second, outbound handshake leg to the same peer, on the same address,
    // as a crossed dial leaves behind.
    let peer_identity = PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
    let node = &mut nodes[0].node;
    let leg = node.allocate_link_id();
    let our_index_lease = fips_core::proto::rekey::allocate(&mut node.index_allocator).unwrap();
    node.seed_handshake_machine(
        HandshakeSeed::outbound(leg, peer_identity, 1000)
            .with_our_index(our_index_lease)
            .with_transport_id(transport_id)
            .with_source_addr(peer_addr.clone()),
    )
    .unwrap();
    node.links.raw().insert(
        leg,
        Link::connectionless(
            leg,
            transport_id,
            peer_addr.clone(),
            LinkDirection::Outbound,
            std::time::Duration::from_millis(100),
        ),
    );

    node.cleanup_stale_connection(leg, 2000).await;

    assert!(!nodes[0].node.links.contains_key(&leg), "the leg is reaped");
    assert!(
        connected(&nodes),
        "the peer's link survives the leg it shared a connection with"
    );
    assert!(nodes[0].node.get_peer(&peer_1).is_some(), "still peered");

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Links carrying a session versus unverified links
// ============================================================================

/// The BLE transport of a test node.
fn ble_of(node: &TestNode) -> &BleTransport<MockBleIo> {
    ble_transport(node)
}

/// Whether the node's address `addr` is verified; `None` when nothing is
/// pooled there.
async fn verified_at(node: &TestNode, addr: &fips_core::transport::TransportAddr) -> Option<bool> {
    ble_of(node).is_verified(addr).await
}

/// Whether the node pools a link at `addr`. False while the pool lock is
/// held, so only a wait for presence may use it.
pub(super) fn pooled_at(node: &TestNode, addr: &fips_core::transport::TransportAddr) -> bool {
    ble_of(node).connection_state_sync(addr) == crate::transport::ConnectionState::Connected
}

/// Let background tasks run until node `node` pools no link at `addr`, for at
/// most about a second. The pool lock is awaited, so a held lock cannot pass
/// for an absent link.
async fn until_unpooled(node: &TestNode, addr: &fips_core::transport::TransportAddr) -> bool {
    for _ in 0..200 {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        if verified_at(node, addr).await.is_none() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    false
}

/// Let background tasks run until `cond` holds, for at most about a second.
pub(super) async fn until(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..200 {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        if cond() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    false
}

/// Open an inbound link to node `i` from `from`, as any device in radio
/// range can. The remote end is returned and must be kept alive, or the link
/// closes.
async fn inject_link(nodes: &[TestNode], i: usize, from: &BleAddr) -> MockBleStream {
    let (remote, injected) = MockBleStream::pair(from.clone(), node_ble_addr(&nodes[i]), 2048);
    ble_of(&nodes[i]).io().inject_inbound(injected).await;
    remote
}

/// Node 0's genuine link to node 1, dialled by node 0. Node 1 keys its end by
/// its own address (see [`wire_ble_connection`]).
pub(super) async fn link_genuinely(nodes: &[TestNode]) -> StreamBank {
    let bank: StreamBank = Arc::new(StdMutex::new(HashMap::new()));
    wire_ble_connection(nodes, 0, 1, &bank).await;
    install_connect_handler(nodes, 0, &bank);
    establish_ble_connection(nodes, 0, 1).await;
    bank
}

/// A link that is pooled but carries no session leaves another device's
/// genuine link alone, and only the link the handshake runs on is verified.
#[tokio::test]
async fn only_the_link_a_handshake_completes_on_is_verified() {
    let mut nodes = vec![make_test_node_ble(1).await, make_test_node_ble(2).await];

    let stranger_ta = ble_addr(9).to_transport_addr();
    let _stranger = inject_link(&nodes, 1, &ble_addr(9)).await;
    assert!(
        until(|| pooled_at(&nodes[1], &stranger_ta)).await,
        "node 1 holds the stranger's link"
    );

    let _bank = link_genuinely(&nodes).await;
    let genuine_ta = nodes[1].addr.clone();
    until(|| pooled_at(&nodes[1], &genuine_ta)).await;

    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;

    let addr_0 = *nodes[0].node.node_addr();
    let addr_1 = *nodes[1].node.node_addr();
    assert!(
        nodes[1].node.get_peer(&addr_0).is_some(),
        "node 1 peers with node 0"
    );
    assert!(
        nodes[0].node.get_peer(&addr_1).is_some(),
        "node 0 peers with node 1"
    );
    assert_eq!(
        verified_at(&nodes[1], &stranger_ta).await,
        Some(false),
        "the stranger's link stays pooled and unverified"
    );
    assert_eq!(
        verified_at(&nodes[1], &genuine_ta).await,
        Some(true),
        "the responder's link is verified by the initiator's frames"
    );
    let dialled = nodes[1].addr.clone();
    assert_eq!(
        verified_at(&nodes[0], &dialled).await,
        Some(true),
        "the initiator's link is verified"
    );
    cleanup_nodes(&mut nodes).await;
}

/// Two links between one pair, both handshakes started on the first before
/// either is processed: the pair peers, the link carrying the session is
/// verified at both ends, and the spare stays pooled and unverified.
#[tokio::test]
async fn crossed_handshakes_on_one_of_two_links_keep_the_pair_peered() {
    let mut nodes = vec![make_test_node_ble(1).await, make_test_node_ble(2).await];
    let (a0, a1, a0x, a1x) = two_links(&nodes).await;

    // Both msg1s go out on L1 before either is processed.
    initiate_handshake(&mut nodes, 0, 1).await;
    initiate_handshake(&mut nodes, 1, 0).await;
    drain_all_packets(&mut nodes, false).await;

    let n0 = *nodes[0].node.node_addr();
    let n1 = *nodes[1].node.node_addr();
    assert!(
        nodes[0].node.get_peer(&n1).is_some(),
        "node 0 peers with node 1"
    );
    assert!(
        nodes[1].node.get_peer(&n0).is_some(),
        "node 1 peers with node 0"
    );
    for (i, a) in [(0, &a1), (0, &a1x), (1, &a0), (1, &a0x)] {
        assert!(
            pooled_at(&nodes[i], &a.to_transport_addr()),
            "node {i} still holds {a} after the handshakes"
        );
    }
    assert_eq!(
        verified_at(&nodes[0], &a1.to_transport_addr()).await,
        Some(true)
    );
    assert_eq!(
        verified_at(&nodes[1], &a0.to_transport_addr()).await,
        Some(true)
    );
    assert_eq!(
        verified_at(&nodes[0], &a1x.to_transport_addr()).await,
        Some(false)
    );
    assert_eq!(
        verified_at(&nodes[1], &a0x.to_transport_addr()).await,
        Some(false)
    );
    assert_coherent(&mut nodes, "the end of the test").await;
    cleanup_nodes(&mut nodes).await;
}

/// Two nodes peered over one link node 0 dialled, with the link verified at
/// node 1 by node 0's frames.
pub(super) async fn peered_pair() -> Vec<TestNode> {
    peered_pair_with(test_ble_config()).await
}

/// [`peered_pair`] with both nodes' BLE transports built from `config`.
async fn peered_pair_with(config: BleConfig) -> Vec<TestNode> {
    let mut nodes = vec![
        make_test_node_ble_with(1, config.clone()).await,
        make_test_node_ble_with(2, config).await,
    ];
    let _bank = link_genuinely(&nodes).await;
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    let n0 = *nodes[0].node.node_addr();
    assert!(
        nodes[1].node.get_peer(&n0).is_some(),
        "node 1 peers with node 0"
    );
    let link = nodes[1].addr.clone();
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        Some(true),
        "verified once node 0's frames arrive"
    );
    nodes
}

/// Hand node 1 an authenticated Heartbeat from node 0 arriving on `link`, as
/// the decrypt worker's bounce does once it has checked the frame.
async fn worker_heartbeat(
    nodes: &mut [TestNode],
    slot: crate::node::dataplane::LinkSlot,
    link: &fips_core::transport::TransportAddr,
    counter: u64,
) {
    let tid = nodes[1].transport_id;
    heartbeat_on(nodes, slot, tid, link, counter).await;
}

/// [`worker_heartbeat`] arriving on node 1's transport `tid`.
async fn heartbeat_on(
    nodes: &mut [TestNode],
    slot: crate::node::dataplane::LinkSlot,
    tid: TransportId,
    link: &fips_core::transport::TransportAddr,
    counter: u64,
) {
    let n0 = *nodes[0].node.node_addr();
    // A 4-byte inner timestamp, then the Heartbeat message type.
    let plaintext = [0u8, 0, 0, 0, 0x51];
    nodes[1]
        .node
        .process_authentic_fmp_plaintext(
            &n0,
            slot,
            tid,
            link,
            Node::now_ms(),
            64,
            counter,
            false,
            &plaintext,
        )
        .await;
}

/// A link's protection ends when its peer leaves: after an FMP Disconnect
/// the link stays pooled but no longer verified.
#[tokio::test]
async fn a_verified_link_stops_being_protected_when_its_peer_disconnects() {
    let mut nodes = peered_pair().await;
    let n0 = *nodes[0].node.node_addr();
    let link = nodes[1].addr.clone();
    let bye = crate::proto::fmp::wire::Disconnect::new(
        crate::proto::fmp::wire::DisconnectReason::Shutdown,
    )
    .encode();
    let tid = nodes[1].transport_id;
    nodes[1]
        .node
        .dispatch_link_message(&n0, &bye, false, (tid, &link), bye.len())
        .await;
    assert!(
        nodes[1].node.get_peer(&n0).is_none(),
        "node 1 dropped the peer"
    );
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        Some(false),
        "the link is still pooled but no longer verified"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The same when the peer is reaped for silence.
#[tokio::test]
async fn a_verified_link_stops_being_protected_when_its_peer_is_reaped() {
    let mut nodes = peered_pair().await;
    let n0 = *nodes[0].node.node_addr();
    let link = nodes[1].addr.clone();
    nodes[1].node.replace_context(|ctx| {
        let mut cfg = (*ctx.config).clone();
        cfg.node.link_dead_timeout_secs = 0;
        ctx.config = std::sync::Arc::new(cfg);
    });
    nodes[1].node.check_link_heartbeats().await;
    assert!(
        nodes[1].node.get_peer(&n0).is_none(),
        "node 1 reaped the peer"
    );
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        Some(false),
        "the link is still pooled but no longer verified"
    );
    cleanup_nodes(&mut nodes).await;
}

/// Node 1's view of two links from node 0, both dialled by node 0: L1 at
/// node 1's address (seen from node 0's) and L2 at an alias (seen from
/// node 0's alias). Returns `(a0, a1, a0x, a1x)`.
pub(super) async fn two_links(nodes: &[TestNode]) -> (BleAddr, BleAddr, BleAddr, BleAddr) {
    let a0 = node_ble_addr(&nodes[0]);
    let a1 = node_ble_addr(&nodes[1]);
    let a0x = ble_addr(100);
    let a1x = ble_addr(101);
    let (l1_0, l1_1) = MockBleStream::pair(a0.clone(), a1.clone(), 2048);
    let (l2_0, l2_1) = MockBleStream::pair(a0x.clone(), a1x.clone(), 2048);
    let bank: StreamBank = Arc::new(StdMutex::new(HashMap::new()));
    bank.lock()
        .unwrap()
        .insert(a1.to_transport_addr().to_string(), l1_0);
    bank.lock()
        .unwrap()
        .insert(a1x.to_transport_addr().to_string(), l2_0);
    install_connect_handler(nodes, 0, &bank);
    ble_of(&nodes[1]).io().inject_inbound(l1_1).await;
    ble_of(&nodes[0])
        .connect_async(&a1.to_transport_addr())
        .await
        .unwrap();
    until(|| pooled_at(&nodes[1], &a0.to_transport_addr())).await;
    ble_of(&nodes[1]).io().inject_inbound(l2_1).await;
    ble_of(&nodes[0])
        .connect_async(&a1x.to_transport_addr())
        .await
        .unwrap();
    until(|| {
        pooled_at(&nodes[0], &a1.to_transport_addr())
            && pooled_at(&nodes[0], &a1x.to_transport_addr())
            && pooled_at(&nodes[1], &a0.to_transport_addr())
            && pooled_at(&nodes[1], &a0x.to_transport_addr())
    })
    .await;
    for (i, a) in [(0, &a1), (0, &a1x), (1, &a0), (1, &a0x)] {
        assert!(
            pooled_at(&nodes[i], &a.to_transport_addr()),
            "node {i} holds both links before any handshake ({a})"
        );
    }
    (a0, a1, a0x, a1x)
}

/// A peer that moves its traffic to another link takes its verification with
/// it: the link it left is no longer the node's.
#[tokio::test]
async fn a_peer_roaming_onto_a_second_link_moves_the_verification_with_it() {
    let mut nodes = vec![make_test_node_ble(1).await, make_test_node_ble(2).await];
    let (a0, _a1, a0x, a1x) = two_links(&nodes).await;
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    let n0 = *nodes[0].node.node_addr();
    let n1 = *nodes[1].node.node_addr();
    assert_eq!(
        verified_at(&nodes[1], &a0.to_transport_addr()).await,
        Some(true)
    );

    // Node 0 moves its traffic to L2, as after a reconnect at a new address.
    let tid0 = nodes[0].transport_id;
    nodes[0]
        .node
        .get_peer_mut(&n1)
        .unwrap()
        .set_current_addr(tid0, a1x.to_transport_addr());
    nodes[0].node.send_tree_announce_to_peer(&n1).await.unwrap();
    drain_all_packets(&mut nodes, false).await;

    assert_eq!(
        nodes[1]
            .node
            .get_peer(&n0)
            .and_then(|p| p.current_addr().cloned()),
        Some(a0x.to_transport_addr()),
        "node 1 follows node 0 onto L2"
    );
    assert_eq!(
        verified_at(&nodes[1], &a0x.to_transport_addr()).await,
        Some(true),
        "the link the peer roamed onto is verified"
    );
    assert_eq!(
        verified_at(&nodes[1], &a0.to_transport_addr()).await,
        Some(false),
        "the link it left is not"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The next packet `tn` receives. Under a paused clock the timeout fires
/// as soon as every task is idle, so a packet that never comes fails the
/// test at once instead of hanging it, and no wall-clock time passes.
async fn next_packet(tn: &mut TestNode) -> ReceivedPacket {
    tokio::time::timeout(std::time::Duration::from_secs(5), tn.packet_rx.recv())
        .await
        .expect("a packet arrives")
        .expect("the receive channel stays open")
}

/// Order two nodes so that node 0 holds the smaller node address, the one
/// whose outbound handshake wins a crossed dial.
fn smaller_first(nodes: &mut [TestNode]) {
    if nodes[0].node.node_addr() > nodes[1].node.node_addr() {
        nodes.swap(0, 1);
    }
}

/// Take packets from `tn` until one of handshake phase `want` arrives,
/// keeping any established frame that comes first in `held`, unhanded: one
/// would mark the link it arrived on as the sender's.
async fn next_phase(tn: &mut TestNode, want: u8, held: &mut Vec<ReceivedPacket>) -> ReceivedPacket {
    loop {
        let packet = next_packet(tn).await;
        match phase(&packet) {
            Some(p) if p == want => return packet,
            Some(PHASE_ESTABLISHED) => held.push(packet),
            other => panic!("precondition: an unexpected packet ({other:?}) before phase {want}"),
        }
    }
}

/// Crossed dials on two links between one pair: node 0, the smaller, dials
/// over L2 and node 1 over L1. Node 1's msg3 over L1 completes node 0's
/// inbound half first, so node 0 settles the crossing on node 1's msg2,
/// which comes over L2: it keeps its outbound handshake, holds node 1 on
/// L2, the link it dialed, keeps L2 pooled, moves node 1's verification
/// there, and closes L1, which no link at node 0 uses once the move has
/// left it. Node 1 settles it on node 0's msg3, which comes over L2 too,
/// and moves node 0's session and verification there. Returns the nodes
/// and node 0's addresses of L1 and L2 at node 1, `a0` and `a0x`, with
/// node 0's half asserted.
async fn crossed_on_two_links() -> (Vec<TestNode>, TransportAddr, TransportAddr) {
    let mut nodes = vec![make_test_node_ble(1).await, make_test_node_ble(2).await];
    smaller_first(&mut nodes);
    let (a0, a1, a0x, a1x) = two_links(&nodes).await;
    let (a0, a1, a0x, a1x) = (
        a0.to_transport_addr(),
        a1.to_transport_addr(),
        a0x.to_transport_addr(),
        a1x.to_transport_addr(),
    );
    let t = nodes[0].transport_id;
    let n0 = *nodes[0].node.node_addr();
    let n1 = *nodes[1].node.node_addr();
    let mut held = Vec::new();

    // Node 0's msg1 goes out on L2, node 1's on L1.
    dial_at(&mut nodes, 0, 1, a1x.clone()).await;
    initiate_handshake(&mut nodes, 1, 0).await;
    let outbound = {
        let keys: Vec<_> = nodes[0].node.pending_outbound.keys().copied().collect();
        assert_eq!(keys.len(), 1, "precondition: node 0 has one dial pending");
        SessionIndex::new(keys[0].1)
    };

    let msg1 = next_packet(&mut nodes[1]).await;
    assert_eq!(
        (phase(&msg1), msg1.transport_id, &msg1.remote_addr),
        (Some(PHASE_MSG1), t, &a0x),
        "precondition: node 0's msg1 reaches node 1 over L2"
    );
    hand(&mut nodes[1].node, msg1).await;

    // Node 1's msg1 comes over L1 and its msg2 over L2, each link read by
    // its own task, so their order is not assumed.
    let (mut msg1, mut msg2) = (None, None);
    while msg1.is_none() || msg2.is_none() {
        let packet = next_packet(&mut nodes[0]).await;
        match phase(&packet) {
            Some(PHASE_MSG1) if msg1.is_none() => msg1 = Some(packet),
            Some(PHASE_MSG2) if msg2.is_none() => msg2 = Some(packet),
            other => panic!("precondition: an unexpected packet at node 0 ({other:?})"),
        }
    }
    let (msg1, msg2) = (msg1.unwrap(), msg2.unwrap());
    assert_eq!(
        (msg1.transport_id, &msg1.remote_addr),
        (t, &a1),
        "precondition: node 1's msg1 reaches node 0 over L1"
    );
    assert_eq!(
        (msg2.transport_id, &msg2.remote_addr),
        (t, &a1x),
        "precondition: node 1's msg2 reaches node 0 over L2"
    );

    // Node 0 answers node 1's msg1 over L1; node 1 completes its own dial on
    // that msg2 and installs node 0 on L1.
    hand(&mut nodes[0].node, msg1).await;
    let answer = next_phase(&mut nodes[1], PHASE_MSG2, &mut held).await;
    assert_eq!(
        (answer.transport_id, &answer.remote_addr),
        (t, &a0),
        "precondition: node 0's msg2 reaches node 1 over L1"
    );
    hand(&mut nodes[1].node, answer).await;
    let pair = |tn: &TestNode, peer: &NodeAddr| {
        let peer = tn.node.get_peer(peer).expect("the node holds its peer");
        (peer.transport_id(), peer.current_addr().cloned())
    };
    assert_eq!(
        pair(&nodes[1], &n0),
        (Some(t), Some(a0.clone())),
        "precondition: node 1 installed node 0 on L1"
    );

    // Node 1's msg3 over L1 completes node 0's inbound half first.
    let msg3 = next_phase(&mut nodes[0], PHASE_MSG3, &mut held).await;
    assert_eq!(
        (msg3.transport_id, &msg3.remote_addr),
        (t, &a1),
        "precondition: node 1's msg3 reaches node 0 over L1"
    );
    hand(&mut nodes[0].node, msg3).await;
    assert_eq!(
        pair(&nodes[0], &n1),
        (Some(t), Some(a1.clone())),
        "precondition: node 0 installed node 1 on its msg3, holding it on L1"
    );

    hand(&mut nodes[0].node, msg2).await;
    assert_eq!(
        nodes[0].node.get_peer(&n1).and_then(|p| p.our_index()),
        Some(outbound),
        "precondition: node 0 swapped to its outbound session"
    );
    assert!(
        verified_at(&nodes[0], &a1x).await.is_some(),
        "node 0 keeps L2, the link its winning handshake ran on, pooled"
    );
    assert_eq!(
        pair(&nodes[0], &n1),
        (Some(t), Some(a1x.clone())),
        "node 0 holds node 1 on L2, where the msg2 came from"
    );
    assert_eq!(
        verified_at(&nodes[0], &a1x).await,
        Some(true),
        "node 0 verifies L2 as node 1's link"
    );
    assert_eq!(
        verified_at(&nodes[0], &a1).await,
        None,
        "node 0 closed L1, the link it left for the one it dialed"
    );

    // Node 0's msg3 over L2 completes node 1's inbound half second.
    let msg3 = next_phase(&mut nodes[1], PHASE_MSG3, &mut held).await;
    assert_eq!(
        (msg3.transport_id, &msg3.remote_addr),
        (t, &a0x),
        "precondition: node 0's msg3 reaches node 1 over L2"
    );
    hand(&mut nodes[1].node, msg3).await;
    drop(held);
    (nodes, a0, a0x)
}

/// [`crossed_on_two_links`]: node 1 keeps L2 pooled, holds node 0 on L2,
/// where the msg3 came from, verifies L2 as node 0's link, and no longer
/// pools L1, the link it left, which node 0's move closed and its own move
/// closes too.
#[tokio::test(start_paused = true)]
async fn a_crossed_dial_won_on_a_second_link_moves_the_peer_and_its_verification_onto_that_link() {
    let (mut nodes, a0, a0x) = crossed_on_two_links().await;
    let t = nodes[1].transport_id;
    let n0 = *nodes[0].node.node_addr();
    let pair = |tn: &TestNode, peer: &NodeAddr| {
        let peer = tn.node.get_peer(peer).expect("the node holds its peer");
        (peer.transport_id(), peer.current_addr().cloned())
    };
    assert!(
        verified_at(&nodes[1], &a0x).await.is_some(),
        "node 1 keeps L2, the link the winning handshake ran on, pooled"
    );
    assert_eq!(
        pair(&nodes[1], &n0),
        (Some(t), Some(a0x.clone())),
        "node 1 holds node 0 on L2, where the msg3 came from"
    );
    assert_eq!(
        verified_at(&nodes[1], &a0x).await,
        Some(true),
        "node 1 verifies L2 as node 0's link"
    );
    assert_eq!(
        verified_at(&nodes[1], &a0).await,
        None,
        "node 1 no longer pools L1, the link it left"
    );
    assert_coherent(&mut nodes, "the end of the test").await;
    cleanup_nodes(&mut nodes).await;
}

/// [`crossed_on_two_links`]: node 1, which settled the crossing at node 0's
/// msg3, holds node 0 on a link that is still pooled: L2, node 0's dial, and
/// not L1, the link node 1 dialed, which node 0's move closed.
#[tokio::test(start_paused = true)]
async fn a_crossed_dial_won_on_a_second_link_leaves_the_larger_node_on_a_pooled_link() {
    let (mut nodes, _a0, _a0x) = crossed_on_two_links().await;
    let n0 = *nodes[0].node.node_addr();
    let record = nodes[1]
        .node
        .get_peer(&n0)
        .and_then(|p| nodes[1].node.links.get(&p.link_id()))
        .map(|k| k.remote_addr().clone())
        .expect("precondition: node 1 holds node 0 on a link it has");
    let pooled = verified_at(&nodes[1], &record).await.is_some();
    cleanup_nodes(&mut nodes).await;
    assert!(
        pooled,
        "defect: node 1 holds node 0 on its link at {record:?}, which node 0's move closed"
    );
}

/// [`crossed_on_two_links`] up to node 0's msg2: node 0, the smaller, dials
/// over L2 and node 1 over L1; node 1 completes its own dial on node 0's
/// msg2 over L1, and its msg3 over L1 completes node 0's inbound half, so
/// node 0 holds node 1 on L1. Returns the nodes, node 1's msg2 answering
/// node 0's dial, which came over L2 and is not handed, node 0's dial's
/// index, and node 1's addresses of L1 and L2 at node 0.
async fn crossed_to_msg2() -> (
    Vec<TestNode>,
    ReceivedPacket,
    SessionIndex,
    TransportAddr,
    TransportAddr,
) {
    let mut nodes = vec![make_test_node_ble(1).await, make_test_node_ble(2).await];
    smaller_first(&mut nodes);
    let (_a0, a1, _a0x, a1x) = two_links(&nodes).await;
    let (a1, a1x) = (a1.to_transport_addr(), a1x.to_transport_addr());
    let t = nodes[0].transport_id;
    let n1 = *nodes[1].node.node_addr();
    let mut held = Vec::new();
    dial_at(&mut nodes, 0, 1, a1x.clone()).await;
    initiate_handshake(&mut nodes, 1, 0).await;
    let outbound = {
        let keys: Vec<_> = nodes[0].node.pending_outbound.keys().copied().collect();
        assert_eq!(keys.len(), 1, "precondition: node 0 has one dial pending");
        SessionIndex::new(keys[0].1)
    };
    let msg1 = next_packet(&mut nodes[1]).await;
    assert_eq!(
        phase(&msg1),
        Some(PHASE_MSG1),
        "precondition: node 0's msg1 reaches node 1"
    );
    hand(&mut nodes[1].node, msg1).await;
    let (mut msg1, mut msg2) = (None, None);
    while msg1.is_none() || msg2.is_none() {
        let packet = next_packet(&mut nodes[0]).await;
        match phase(&packet) {
            Some(PHASE_MSG1) if msg1.is_none() => msg1 = Some(packet),
            Some(PHASE_MSG2) if msg2.is_none() => msg2 = Some(packet),
            other => panic!("precondition: an unexpected packet at node 0 ({other:?})"),
        }
    }
    let (msg1, msg2) = (msg1.unwrap(), msg2.unwrap());
    assert_eq!(
        (msg2.transport_id, &msg2.remote_addr),
        (t, &a1x),
        "precondition: node 1's msg2 reaches node 0 over L2"
    );
    hand(&mut nodes[0].node, msg1).await;
    let answer = next_phase(&mut nodes[1], PHASE_MSG2, &mut held).await;
    hand(&mut nodes[1].node, answer).await;
    let msg3 = next_phase(&mut nodes[0], PHASE_MSG3, &mut held).await;
    hand(&mut nodes[0].node, msg3).await;
    let at = nodes[0]
        .node
        .get_peer(&n1)
        .and_then(|p| p.current_addr().cloned());
    assert_eq!(
        at,
        Some(a1.clone()),
        "precondition: node 0 installed node 1 on its msg3, holding it on L1"
    );
    drop(held);
    (nodes, msg2, outbound, a1, a1x)
}

/// Crossed dials on two links as [`crossed_to_msg2`] sets them up, but node
/// 1's answer to node 0's dial comes over L1, node 1's own dial connection,
/// as a host that answers from the connection it dialled on sends it. Node 0
/// moves node 1 onto its dial at L1 and keeps L1 open, since the peering now
/// uses it; L2, the connection node 0 dialled, is then used by no link and
/// no handshake, and node 0 must close it. On this line it does not: a known
/// defect until the close rule reaches the move.
#[tokio::test(start_paused = true)]
#[ignore = "known defect on next: a move at the msg2 onto a dial answered over the peer's own dial connection leaves the connection it dialled open"]
async fn a_crossed_dial_answered_over_the_peers_dial_connection_closes_the_connection_it_dialled() {
    let (mut nodes, mut msg2, outbound, a1, a1x) = crossed_to_msg2().await;
    let t = nodes[0].transport_id;
    let n1 = *nodes[1].node.node_addr();
    msg2.remote_addr = a1.clone();
    hand(&mut nodes[0].node, msg2).await;
    let (ours, at) = nodes[0]
        .node
        .get_peer(&n1)
        .map(|p| (p.our_index(), (p.transport_id(), p.current_addr().cloned())))
        .expect("precondition: node 0 holds node 1");
    assert_eq!(
        ours,
        Some(outbound),
        "precondition: node 0 swapped to its outbound session"
    );
    assert_eq!(
        at,
        (Some(t), Some(a1.clone())),
        "precondition: node 0 holds node 1 on its dial at L1, where the msg2 came from"
    );
    let l1 = verified_at(&nodes[0], &a1).await;
    let l2 = verified_at(&nodes[0], &a1x).await;
    cleanup_nodes(&mut nodes).await;
    assert!(
        l1.is_some(),
        "precondition: node 0 keeps L1, the connection its peering moved onto, pooled"
    );
    assert_eq!(
        l2, None,
        "defect: node 0 left L2, the connection it dialled, open with no link using it"
    );
}

/// The decrypt worker's path moves the verification the same way, and marks
/// a link again when a frame arrives at an unchanged address.
#[tokio::test]
async fn an_authenticated_frame_from_the_decrypt_worker_moves_the_verification_to_its_link() {
    let mut nodes = vec![make_test_node_ble(1).await, make_test_node_ble(2).await];
    // A second link, admitted before anything verifies.
    let l2 = ble_addr(77).to_transport_addr();
    let _second = inject_link(&nodes, 1, &ble_addr(77)).await;
    assert!(until(|| pooled_at(&nodes[1], &l2)).await, "L2 is pooled");

    let _bank = link_genuinely(&nodes).await;
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    let n0 = *nodes[0].node.node_addr();
    let l1 = nodes[1].addr.clone();
    assert_eq!(
        nodes[1]
            .node
            .get_peer(&n0)
            .and_then(|p| p.current_addr().cloned()),
        Some(l1.clone())
    );
    assert_eq!(verified_at(&nodes[1], &l1).await, Some(true));
    assert_eq!(verified_at(&nodes[1], &l2).await, Some(false));

    use crate::node::dataplane::LinkSlot;
    worker_heartbeat(&mut nodes, LinkSlot::Current, &l2, 1_000_000).await;
    assert_eq!(
        nodes[1]
            .node
            .get_peer(&n0)
            .and_then(|p| p.current_addr().cloned()),
        Some(l2.clone()),
        "node 1 follows node 0 onto L2"
    );
    assert_eq!(verified_at(&nodes[1], &l2).await, Some(true));
    assert_eq!(verified_at(&nodes[1], &l1).await, Some(false));

    // Withdrawn while the peer stays on L2, as when the link drops and comes
    // back at the same address: the next frame there marks it again.
    let handle = nodes[1]
        .node
        .runtime
        .transports
        .get(&nodes[1].transport_id)
        .unwrap();
    handle.clear_verified(&l2, &n0, true).await;
    assert_eq!(verified_at(&nodes[1], &l2).await, Some(false));
    worker_heartbeat(&mut nodes, LinkSlot::Current, &l2, 1_000_001).await;
    assert_eq!(
        verified_at(&nodes[1], &l2).await,
        Some(true),
        "a frame at an unchanged address marks the link again"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A restart over the same link withdraws the verification; the responder's
/// promotion does not set it again, the initiator's first frame does.
#[tokio::test]
async fn a_restart_over_the_same_ble_link_is_verified_by_the_initiators_first_frame() {
    use crate::proto::fmp::wire::{
        CommonPrefix, PHASE_ESTABLISHED, PHASE_MSG1, PHASE_MSG2, PHASE_MSG3,
    };

    let mut nodes = peered_pair().await;
    let n0 = *nodes[0].node.node_addr();
    let n1 = *nodes[1].node.node_addr();
    let link = nodes[1].addr.clone();
    let before = nodes[1].node.get_peer(&n0).unwrap().link_id();
    {
        let peer = nodes[1].node.get_peer_mut(&n0).unwrap();
        // An epoch other than the one node 0's handshake carries, and quiet
        // long enough to pass the liveness gate, so the handshake reads as a
        // restart.
        peer.set_remote_epoch(Some([0xAA; 8]));
        peer.touch(Node::now_ms().saturating_sub(60_000));
        peer.test_backdate_heard(Duration::from_secs(60));
    }
    // Node 0 starts over as a restarted node would: no peer, a new handshake.
    nodes[0].node.remove_active_peer(&n1);
    initiate_handshake(&mut nodes, 0, 1).await;

    // Run the handshake up to and including node 1's msg3, and no further,
    // so no frame from node 0 reaches node 1 after its promotion.
    let mut msg3_seen = false;
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        process_available_packets(&mut nodes[..1]).await;
        while let Ok(packet) = nodes[1].packet_rx.try_recv() {
            let phase = CommonPrefix::parse(&packet.data).map(|p| p.phase);
            let node = &mut nodes[1].node;
            match phase {
                Some(PHASE_MSG1) => node.handle_msg1(packet).await,
                Some(PHASE_MSG2) => node.handle_msg2(packet).await,
                Some(PHASE_MSG3) => {
                    node.handle_msg3(packet).await;
                    msg3_seen = true;
                    break;
                }
                Some(PHASE_ESTABLISHED) => node.handle_encrypted_frame(packet).await,
                _ => {}
            }
        }
        if msg3_seen {
            break;
        }
    }
    assert!(msg3_seen, "node 1 received node 0's msg3");
    let after = nodes[1].node.get_peer(&n0).map(|p| p.link_id());
    assert!(
        after.is_some_and(|l| l != before),
        "node 1 re-peered with node 0 (a restart, not a decline)"
    );
    assert!(pooled_at(&nodes[1], &link), "the link is still pooled");
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        Some(false),
        "the teardown withdrew the flag and the responder's promotion did not set it"
    );

    use crate::node::dataplane::LinkSlot;
    worker_heartbeat(&mut nodes, LinkSlot::Current, &link, 1_000_000).await;
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        Some(true),
        "the initiator's first frame verifies the link"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A Disconnect the node cannot decode keeps the peer, and so must keep the
/// peer's link verified.
#[tokio::test]
async fn a_malformed_disconnect_keeps_its_link_verified() {
    let mut nodes = peered_pair().await;
    let n0 = *nodes[0].node.node_addr();
    let link = nodes[1].addr.clone();
    // The message type alone: no reason byte.
    let bad = [0x50u8];
    assert!(
        crate::proto::fmp::Disconnect::decode(&bad[1..]).is_err(),
        "the payload really is malformed"
    );
    let tid = nodes[1].transport_id;
    nodes[1]
        .node
        .dispatch_link_message(&n0, &bad, false, (tid, &link), bad.len())
        .await;
    assert!(
        nodes[1].node.get_peer(&n0).is_some(),
        "node 1 keeps the peer"
    );
    assert_eq!(verified_at(&nodes[1], &link).await, Some(true));
    cleanup_nodes(&mut nodes).await;
}

/// A frame the decrypt worker bounces after its peer was removed must not
/// verify the link: no later removal would withdraw it.
#[tokio::test]
async fn a_frame_processed_after_its_peer_left_does_not_verify_the_link() {
    let mut nodes = peered_pair().await;
    let n0 = *nodes[0].node.node_addr();
    let link = nodes[1].addr.clone();
    let bye = crate::proto::fmp::wire::Disconnect::new(
        crate::proto::fmp::wire::DisconnectReason::Shutdown,
    )
    .encode();
    let tid = nodes[1].transport_id;
    nodes[1]
        .node
        .dispatch_link_message(&n0, &bye, false, (tid, &link), bye.len())
        .await;
    assert!(nodes[1].node.get_peer(&n0).is_none());
    assert_eq!(verified_at(&nodes[1], &link).await, Some(false));

    use crate::node::dataplane::LinkSlot;
    worker_heartbeat(&mut nodes, LinkSlot::Previous, &link, 1_000_000).await;
    assert!(nodes[1].node.get_peer(&n0).is_none(), "still no peer");
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        Some(false),
        "a late frame for a removed peer verifies nothing"
    );
    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Links carrying a session survive a flood of newcomers
// ============================================================================

/// Node 1's BLE pool refusals plus evictions: each newcomer offered to a full
/// pool raises exactly one of them, whichever rule the pool follows.
fn pool_outcomes(node: &TestNode) -> u64 {
    let snap = ble_of(node).stats().snapshot();
    snap.connections_rejected + snap.pool_evictions
}

/// The BLE configuration of a pool that holds at most three addresses.
fn small_config() -> BleConfig {
    BleConfig {
        max_connections: Some(3),
        ..test_ble_config()
    }
}

/// Two nodes pooling at most three addresses each, peered over one link
/// that node 0 dialled.
async fn small_pair() -> Vec<TestNode> {
    let nodes = peered_pair_with(small_config()).await;
    let link = nodes[1].addr.clone();
    assert!(pooled_at(&nodes[1], &link), "node 1 holds node 0's link");
    nodes
}

/// Advance past the grace, then offer node 1 three newcomers from new
/// addresses. The remote ends are returned.
async fn flood_pool(nodes: &[TestNode]) -> Vec<MockBleStream> {
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    let mut remotes = Vec::new();
    for k in 0..3u8 {
        let before = pool_outcomes(&nodes[1]);
        let from = ble_addr(50 + k);
        remotes.push(inject_link(nodes, 1, &from).await);
        if k < 2 {
            assert!(
                until(|| pooled_at(&nodes[1], &from.to_transport_addr())).await,
                "newcomer {k} is admitted while the pool has room"
            );
        } else {
            assert!(
                until(|| pool_outcomes(&nodes[1]) == before + 1).await,
                "the third newcomer meets a full pool"
            );
        }
    }
    remotes
}

/// An established peer's link survives newcomers that fill the pool.
#[tokio::test]
async fn an_active_peers_link_survives_a_flood_of_unverified_newcomers() {
    let mut nodes = small_pair().await;
    let link = nodes[1].addr.clone();
    let _remotes = flood_pool(&nodes).await;
    let n0 = *nodes[0].node.node_addr();
    assert!(
        pooled_at(&nodes[1], &link),
        "node 0's link survives the flood"
    );
    assert!(
        nodes[1].node.get_peer(&n0).is_some(),
        "node 1 still peers with node 0"
    );
    assert_eq!(verified_at(&nodes[1], &link).await, Some(true));
    cleanup_nodes(&mut nodes).await;
}

/// A link that drops and comes back at the same address while the session
/// continues, with no new handshake, is verified by the first authenticated
/// frame on it and survives a flood like any other link carrying a session.
#[tokio::test]
async fn an_active_peers_link_reestablished_at_the_same_address_is_verified_and_survives_a_flood() {
    let mut nodes = small_pair().await;
    let link = nodes[1].addr.clone();
    let dialled = nodes[1].addr.clone();
    let n0 = *nodes[0].node.node_addr();
    let n1 = *nodes[1].node.node_addr();

    // Node 0 ends the link; node 1's receive loop drops its entry.
    ble_of(&nodes[0]).close_connection_async(&dialled).await;
    assert!(
        until_unpooled(&nodes[1], &link).await,
        "node 1 notices the link ended"
    );

    // A new link at the same two addresses. Node 0's next send finds no
    // entry and re-dials; the session carries on over it.
    let bank: StreamBank = Arc::new(StdMutex::new(HashMap::new()));
    wire_ble_connection(&nodes, 0, 1, &bank).await;
    install_connect_handler(&nodes, 0, &bank);
    let _ = nodes[0].node.send_tree_announce_to_peer(&n1).await;
    assert!(
        until(|| pooled_at(&nodes[0], &dialled) && pooled_at(&nodes[1], &link)).await,
        "the link is re-established at the same address"
    );
    nodes[0]
        .node
        .send_tree_announce_to_peer(&n1)
        .await
        .expect("a frame over the re-established link");
    drain_all_packets(&mut nodes, false).await;
    assert!(
        nodes[1].node.get_peer(&n0).is_some(),
        "node 1 still peers with node 0"
    );

    let _remotes = flood_pool(&nodes).await;
    assert!(
        pooled_at(&nodes[1], &link),
        "the re-established link survives the flood"
    );
    assert!(
        nodes[1].node.get_peer(&n0).is_some(),
        "node 1 still peers with node 0"
    );
    assert_eq!(verified_at(&nodes[1], &link).await, Some(true));
    cleanup_nodes(&mut nodes).await;
}

/// Node 1's BLE pool evictions so far.
fn pool_evictions(node: &TestNode) -> u64 {
    ble_of(node).stats().snapshot().pool_evictions
}

/// A peer that moves its frames from link to link among its own links gives
/// each link it leaves no new protection: once the first link's grace has
/// passed, a newcomer to the full pool evicts one of the links it left.
#[tokio::test]
async fn a_peer_rotating_its_frames_across_its_links_keeps_only_the_current_one_protected() {
    let mut nodes = vec![
        make_test_node_ble_with(1, small_config()).await,
        make_test_node_ble_with(2, small_config()).await,
    ];
    // Two more links, admitted before anything verifies, then node 0's own
    // link: the pool is full.
    let mut others = Vec::new();
    let mut remotes = Vec::new();
    for n in [77, 78] {
        let at = ble_addr(n).to_transport_addr();
        remotes.push(inject_link(&nodes, 1, &ble_addr(n)).await);
        assert!(until(|| pooled_at(&nodes[1], &at)).await, "{at} is pooled");
        others.push(at);
    }
    let _bank = link_genuinely(&nodes).await;
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    let n0 = *nodes[0].node.node_addr();
    let l1 = nodes[1].addr.clone();
    assert_eq!(verified_at(&nodes[1], &l1).await, Some(true));

    // Past every link's grace, node 0's frames move to L2, then to L3.
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    use crate::node::dataplane::LinkSlot;
    for (k, link) in others.iter().enumerate() {
        worker_heartbeat(&mut nodes, LinkSlot::Current, link, 1_000_000 + k as u64).await;
        assert_eq!(verified_at(&nodes[1], link).await, Some(true));
    }
    let (l2, l3) = (&others[0], &others[1]);
    assert_eq!(verified_at(&nodes[1], &l1).await, Some(false));
    assert_eq!(verified_at(&nodes[1], l2).await, Some(false));

    let before = pool_outcomes(&nodes[1]);
    let evictions = pool_evictions(&nodes[1]);
    let from = ble_addr(50).to_transport_addr();
    let _newcomer = inject_link(&nodes, 1, &ble_addr(50)).await;
    assert!(
        until(|| pool_outcomes(&nodes[1]) == before + 1).await,
        "the newcomer meets a full pool"
    );
    assert_eq!(
        pool_evictions(&nodes[1]),
        evictions + 1,
        "the newcomer evicts a link node 0 left rather than being refused"
    );
    assert!(
        verified_at(&nodes[1], &from).await.is_some(),
        "the newcomer is pooled"
    );
    assert!(
        verified_at(&nodes[1], &l1).await.is_none() || verified_at(&nodes[1], l2).await.is_none(),
        "the evicted link is one node 0 left"
    );
    assert_eq!(
        verified_at(&nodes[1], l3).await,
        Some(true),
        "the current link stays"
    );
    assert_eq!(
        nodes[1]
            .node
            .get_peer(&n0)
            .and_then(|p| p.current_addr().cloned()),
        Some(l3.clone())
    );
    cleanup_nodes(&mut nodes).await;
}

/// Advance past the grace, then offer node 1 newcomers from new addresses
/// until one meets a full pool. The remote ends are returned.
async fn fill_aged(nodes: &[TestNode]) -> Vec<MockBleStream> {
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    fill_pool(nodes).await
}

/// Offer node 1 newcomers from new addresses until one meets a full pool.
/// The remote ends are returned.
async fn fill_pool(nodes: &[TestNode]) -> Vec<MockBleStream> {
    let mut remotes = Vec::new();
    for k in 0..3u8 {
        let before = pool_outcomes(&nodes[1]);
        let from = ble_addr(50 + k);
        remotes.push(inject_link(nodes, 1, &from).await);
        let decided = until(|| {
            pooled_at(&nodes[1], &from.to_transport_addr()) || pool_outcomes(&nodes[1]) > before
        })
        .await;
        assert!(decided, "newcomer {k} is admitted or meets a full pool");
        if pool_outcomes(&nodes[1]) > before {
            return remotes;
        }
    }
    panic!("no newcomer met a full pool");
}

/// After node 0's frames have moved off node 1's link to it: that link is no
/// longer verified, and a newcomer to node 1's full pool evicts it.
async fn left_unprotected(nodes: &[TestNode], moved_to: &TransportAddr) {
    let n0 = *nodes[0].node.node_addr();
    let link = nodes[1].addr.clone();
    assert_eq!(
        nodes[1]
            .node
            .get_peer(&n0)
            .and_then(|p| p.current_addr().cloned()),
        Some(moved_to.clone()),
        "node 1 follows node 0's frames"
    );
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        Some(false),
        "the link node 0 left is no longer verified"
    );
    let _remotes = fill_aged(nodes).await;
    assert_eq!(pool_evictions(&nodes[1]), 1, "the newcomer evicts");
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        None,
        "the link node 0 left is the one evicted"
    );
}

/// A peer whose frame arrives from a link the pool no longer holds, as when
/// that link closed after the frame was read, has still left its old link:
/// the old link is cleared even though no link is verified in its place.
#[tokio::test]
async fn a_frame_from_an_unpooled_link_still_clears_the_link_its_peer_left() {
    let mut nodes = small_pair().await;
    let n1 = *nodes[1].node.node_addr();
    assert_eq!(verified_at(&nodes[1], &nodes[1].addr).await, Some(true));

    nodes[0]
        .node
        .send_tree_announce_to_peer(&n1)
        .await
        .expect("a frame to node 1");
    assert!(
        until(|| !nodes[1].packet_rx.is_empty()).await,
        "node 1 reads the frame"
    );
    let mut frame = nodes[1].packet_rx.try_recv().unwrap();
    let gone = ble_addr(90).to_transport_addr();
    assert_eq!(
        verified_at(&nodes[1], &gone).await,
        None,
        "nothing is pooled there"
    );
    frame.remote_addr = gone.clone();
    nodes[1].node.handle_encrypted_frame(frame).await;

    left_unprotected(&nodes, &gone).await;
    cleanup_nodes(&mut nodes).await;
}

/// A peer removed from a link long past its grace gives the link a new grace,
/// so a session restarting over it is not evicted before its first frame.
#[tokio::test]
async fn a_link_whose_peer_disconnected_gets_its_grace_again() {
    let mut nodes = small_pair().await;
    let n0 = *nodes[0].node.node_addr();
    let link = nodes[1].addr.clone();
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    let bye = crate::proto::fmp::wire::Disconnect::new(
        crate::proto::fmp::wire::DisconnectReason::Shutdown,
    )
    .encode();
    let tid = nodes[1].transport_id;
    nodes[1]
        .node
        .dispatch_link_message(&n0, &bye, false, (tid, &link), bye.len())
        .await;
    assert!(
        nodes[1].node.get_peer(&n0).is_none(),
        "node 1 dropped the peer"
    );
    assert_eq!(verified_at(&nodes[1], &link).await, Some(false));

    let _remotes = fill_pool(&nodes).await;
    assert_eq!(pool_evictions(&nodes[1]), 0, "nothing is evicted");
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        Some(false),
        "the link its peer left is inside its new grace"
    );
    cleanup_nodes(&mut nodes).await;
}

/// Give node 1 a second started BLE transport, as a second adapter does, and
/// return its id.
async fn add_second_ble(nodes: &mut [TestNode]) -> TransportId {
    let second = TransportId::new(2);
    let io = MockBleIo::new("hci1", ble_addr(77));
    let (tx, _rx) = packet_channel(256);
    let mut transport = BleTransport::new(second, None, test_ble_config(), io, tx);
    transport.start_async().await.unwrap();
    nodes[1]
        .node
        .runtime
        .transports
        .insert(second, TransportHandle::Ble(transport));
    second
}

/// An authentic frame of the peer's session arriving on a second BLE
/// transport does not move the peer, so it must not withdraw the
/// verification of the link the peer is still bound to: that link would be
/// left evictable by a flood of newcomers.
#[tokio::test]
async fn a_frame_on_a_second_ble_transport_keeps_the_bound_link_verified() {
    let mut nodes = peered_pair().await;
    let n0 = *nodes[0].node.node_addr();
    let n1 = *nodes[1].node.node_addr();
    let link = nodes[1].addr.clone();
    let second = add_second_ble(&mut nodes).await;

    nodes[0]
        .node
        .send_tree_announce_to_peer(&n1)
        .await
        .expect("a frame to node 1");
    assert!(
        until(|| !nodes[1].packet_rx.is_empty()).await,
        "node 1 reads it"
    );
    let mut frame = nodes[1].packet_rx.try_recv().unwrap();
    frame.transport_id = second;
    frame.remote_addr = ble_addr(91).to_transport_addr();
    nodes[1].node.handle_encrypted_frame(frame).await;

    let peer = nodes[1].node.get_peer(&n0).unwrap();
    assert_eq!(
        peer.transport_id(),
        Some(nodes[1].transport_id),
        "the peer is not moved"
    );
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        Some(true),
        "the link node 0 is still bound to stays verified"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The decrypt worker's path keeps the bound link verified the same way when
/// the frame it checked arrived on a second BLE transport.
#[tokio::test]
async fn a_decrypt_worker_frame_on_a_second_ble_transport_keeps_the_bound_link_verified() {
    let mut nodes = peered_pair().await;
    let n0 = *nodes[0].node.node_addr();
    let link = nodes[1].addr.clone();
    let second = add_second_ble(&mut nodes).await;

    let elsewhere = ble_addr(91).to_transport_addr();
    heartbeat_on(
        &mut nodes,
        crate::node::dataplane::LinkSlot::Current,
        second,
        &elsewhere,
        1_000_000,
    )
    .await;

    let peer = nodes[1].node.get_peer(&n0).unwrap();
    assert_eq!(
        peer.transport_id(),
        Some(nodes[1].transport_id),
        "the peer is not moved"
    );
    assert_eq!(
        verified_at(&nodes[1], &link).await,
        Some(true),
        "the link node 0 is still bound to stays verified"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The node tells the path machine that a BLE transport's paths are BLE
/// ones, which hold one path per binding (FRC-1203), and that every other
/// transport's medium is unknown.
#[tokio::test]
async fn a_ble_transport_holds_its_paths_as_ble() {
    use crate::node::handlers::path::NodeFacts;
    use crate::transport::loopback::{LoopbackTransport, new_registry};
    use fips_core::proto::path::{Facts, Kind, Medium};

    let mut tn = make_test_node_ble(1).await;
    let ble = tn.transport_id;
    let loopback = TransportId::new(2);
    let lo = LoopbackTransport::new(
        loopback,
        fips_core::transport::TransportAddr::from_string("loopback:ble-facts"),
        new_registry(),
    );
    tn.node
        .runtime
        .transports
        .insert(loopback, TransportHandle::Loopback(lo));
    let facts = NodeFacts {
        transports: &tn.node.runtime.transports,
        denied: false,
    };
    let peer = fips_core::transport::TransportAddr::from_string("loopback:peer");
    assert_eq!(facts.medium(ble, &peer), Medium::Ble);
    assert_eq!(facts.kind(ble), Some(Kind::Local));
    assert_eq!(facts.medium(loopback, &peer), Medium::Unknown);
    cleanup_nodes(std::slice::from_mut(&mut tn)).await;
}

/// A dialer that promotes the peer on its msg2 marks its own link verified
/// then, before it has handled any frame of the responder's: the msg2 answers
/// its own fresh ephemeral key, which a replayed capture cannot.
#[tokio::test]
async fn the_ble_initiators_link_is_verified_before_any_responder_frame() {
    let mut nodes = vec![make_test_node_ble(1).await, make_test_node_ble(2).await];
    let _bank = link_genuinely(&nodes).await;
    let dialled = nodes[1].addr.clone();
    let a1 = *nodes[1].node.node_addr();
    initiate_handshake(&mut nodes, 0, 1).await;
    let mut held = Vec::new();
    let msg1 = next_phase(&mut nodes[1], PHASE_MSG1, &mut held).await;
    hand(&mut nodes[1].node, msg1).await;
    let msg2 = next_phase(&mut nodes[0], PHASE_MSG2, &mut held).await;
    assert_eq!(
        verified_at(&nodes[0], &dialled).await,
        Some(false),
        "precondition: node 0's link is pooled and not yet verified"
    );
    hand(&mut nodes[0].node, msg2).await;
    assert!(
        nodes[0].node.get_peer(&a1).is_some(),
        "precondition: node 0 promoted node 1 on its msg2"
    );
    let marked = verified_at(&nodes[0], &dialled).await;
    cleanup_nodes(&mut nodes).await;
    assert_eq!(
        marked,
        Some(true),
        "defect: the initiator's link is not verified after it promoted the peer on the msg2"
    );
}
