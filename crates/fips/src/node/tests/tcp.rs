//! TCP transport integration tests.
//!
//! Tests that the TCP transport works end-to-end at the node level:
//! handshake, spanning tree convergence, mixed-transport routing,
//! MMP link-dead detection, reconnection after link death, a TCP
//! path joining a multipath link made on loopback, and that path's
//! connection opened again after it is lost.
//! All tests use 127.0.0.1:0 (ephemeral ports) and need no privileges.

use super::heartbeat::set_link_dead_timeout;
use super::*;
use crate::config::{Config, TcpConfig};
use crate::transport::tcp::TcpTransport;
use crate::transport::{ConnectionState, TransportHandle, packet_channel};
use fips_core::transport::{TransportAddr, TransportId};
use spanning_tree::{
    TestNode, cleanup_nodes, drain_all_packets, initiate_handshake, process_available_packets,
    verify_tree_convergence,
};
use std::time::Duration;

/// Create a test node with a live TCP transport on loopback.
///
/// Parallel to `make_test_node()` in spanning_tree.rs but uses
/// TcpTransport instead of UDP. Binds to 127.0.0.1:0 for an
/// ephemeral port.
pub(super) async fn make_test_node_tcp() -> TestNode {
    make_test_node_tcp_with(Config::new()).await
}

/// Like `make_test_node_tcp` but builds the node from an explicit `Config`,
/// so immutable fields (e.g. heartbeat/link-dead timeouts) are set before the
/// `NodeContext` is built rather than poked afterward.
async fn make_test_node_tcp_with(config: Config) -> TestNode {
    make_test_node_tcp_idle(config, None).await
}

/// Like `make_test_node_tcp_with`, and also sets the transport's inbound
/// idle deadline when `idle` is given, as `create_transports` does for a
/// node built from config.
async fn make_test_node_tcp_idle(config: Config, idle: Option<Duration>) -> TestNode {
    let mut node = make_node_with(config);
    let transport_id = TransportId::new(1);

    let config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1400),
        ..Default::default()
    };

    let (packet_tx, packet_rx) = packet_channel(256);
    let mut transport = TcpTransport::new(transport_id, None, config, packet_tx);
    if let Some(d) = idle {
        transport.set_inbound_idle_timeout(d);
    }
    transport.start_async().await.unwrap();

    let local_addr = transport
        .local_addr()
        .expect("TCP transport should have local addr after start");
    let addr = TransportAddr::from_string(&local_addr.to_string());

    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Tcp(transport));

    TestNode {
        node,
        transport_id,
        packet_rx: spanning_tree::bridge_to_unbounded(packet_rx),
        addr,
    }
}

/// Two TCP nodes complete a Noise handshake and establish bidirectional peering.
#[tokio::test]
async fn test_tcp_two_node_handshake() {
    let mut nodes = vec![make_test_node_tcp().await, make_test_node_tcp().await];

    // Initiate handshake from node 0 to node 1
    initiate_handshake(&mut nodes, 0, 1).await;

    // Drain all packets (handshake msg1/msg2 + TreeAnnounce exchange)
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

/// Three TCP nodes in a chain converge to a consistent spanning tree.
///
/// Chain: 0 -- 1 -- 2. Verifies tree convergence, peer counts, and
/// bloom filter reachability across multiple hops.
#[tokio::test]
async fn test_tcp_three_node_chain() {
    let mut nodes = vec![
        make_test_node_tcp().await,
        make_test_node_tcp().await,
        make_test_node_tcp().await,
    ];

    // Chain: 0 -- 1 -- 2
    initiate_handshake(&mut nodes, 0, 1).await;
    initiate_handshake(&mut nodes, 1, 2).await;

    let total = drain_all_packets(&mut nodes, false).await;
    assert!(total > 0, "should have processed packets");

    // Verify spanning tree convergence
    verify_tree_convergence(&nodes);

    // Verify correct root (smallest NodeAddr)
    let expected_root = nodes.iter().map(|tn| *tn.node.node_addr()).min().unwrap();
    for tn in &nodes {
        assert_eq!(*tn.node.tree_state().root(), expected_root);
    }

    // Verify peer counts
    assert_eq!(nodes[0].node.peer_count(), 1, "endpoint should have 1 peer");
    assert_eq!(
        nodes[1].node.peer_count(),
        2,
        "middle node should have 2 peers"
    );
    assert_eq!(nodes[2].node.peer_count(), 1, "endpoint should have 1 peer");

    // Verify bloom filter reachability: node 0 can reach node 2 via node 1
    let addr_2 = *nodes[2].node.node_addr();
    let reaches = nodes[0].node.peers().any(|p| p.may_reach(&addr_2));
    assert!(
        reaches,
        "node 0 should see node 2 as reachable through bloom filters"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Mixed transport: UDP and TCP nodes coexist in the same test.
///
/// Two UDP nodes and two TCP nodes each form independent components.
/// Validates that `process_available_packets()` handles heterogeneous
/// transport types correctly.
#[tokio::test]
async fn test_tcp_mixed_transport_coexistence() {
    use spanning_tree::{make_test_node, verify_tree_convergence_components};

    // Create 2 UDP nodes and 2 TCP nodes
    let udp_0 = make_test_node().await;
    let udp_1 = make_test_node().await;
    let tcp_0 = make_test_node_tcp().await;
    let tcp_1 = make_test_node_tcp().await;

    let mut nodes = vec![udp_0, udp_1, tcp_0, tcp_1];

    // Handshake within each component
    initiate_handshake(&mut nodes, 0, 1).await; // UDP pair
    initiate_handshake(&mut nodes, 2, 3).await; // TCP pair

    let total = drain_all_packets(&mut nodes, false).await;
    assert!(total > 0);

    // Verify each component converges independently
    verify_tree_convergence_components(&nodes, &[vec![0, 1], vec![2, 3]]);

    // TCP component has its own root
    let tcp_root = std::cmp::min(*nodes[2].node.node_addr(), *nodes[3].node.node_addr());
    assert_eq!(*nodes[2].node.tree_state().root(), tcp_root);
    assert_eq!(*nodes[3].node.tree_state().root(), tcp_root);

    cleanup_nodes(&mut nodes).await;
}

/// A TCP link whose only traffic is heartbeats outlives two inbound idle
/// deadlines when the deadline is the longest silence the node tolerates on a
/// link, derived from its own liveness timers.
///
/// This is the healthy-path check for the idle deadline: it uses the real
/// derivation (`link_silence_ms`), not a hand-picked value, and short timers
/// so two deadlines fit in a test. A node never sets the deadline under 64 s
/// (`inbound_idle_timeout`), which two of would take over two minutes, so the
/// test gives the transports the unfloored value. Two, not one: a deadline
/// that each frame does not refresh, but one frame does, still lets the
/// connection outlive the first deadline, and only the second catches it.
/// Break-check: give the listening node's transport an idle deadline below
/// the heartbeat interval and its inbound connection is dropped, so the
/// inbound count falls to 0.
///
/// The nodes' monotonic clock is frozen for the heartbeat phase and moved on
/// 250 ms each iteration, so the heartbeat cadence and the link-dead check
/// count iterations rather than wall time, while the TCP idle deadline under
/// test stays a real-time one. On the wall clock alone, a stall of the test
/// process of about 2 s let both nodes see 3 s of silence and remove each
/// other, after which nothing kept the connection alive and it closed at its
/// idle deadline: the test then measured the host, not the deadline. A stall
/// longer than the idle deadline itself still fails it, as it would close a
/// real link.
#[tokio::test]
async fn tcp_link_kept_alive_only_by_heartbeats_survives_two_idle_deadlines() {
    use crate::node::handlers::rekey::link_silence_ms;

    let mut config = Config::new();
    config.node.heartbeat_interval_secs = 1;
    config.node.link_dead_timeout_secs = 3;
    config.node.rate_limit.handshake_max_resends = 1;
    let idle = Duration::from_millis(link_silence_ms(&config.node));
    // 1 s of msg1 ladder (one resend), three 1 s ticks, 3 s link-dead.
    assert_eq!(idle, Duration::from_millis(7000));
    let mut nodes = vec![
        make_test_node_tcp_idle(config.clone(), Some(idle)).await,
        make_test_node_tcp_idle(config, Some(idle)).await,
    ];
    // The nodes are built at the 30 s link-dead floor; run them with the
    // 3 s the deadline was derived from.
    for tn in nodes.iter_mut() {
        set_link_dead_timeout(&mut tn.node, 3);
    }

    // Node 0 dials node 1, so node 1 holds the inbound connection.
    initiate_handshake(&mut nodes, 0, 1).await;
    assert!(drain_all_packets(&mut nodes, false).await > 0);

    let addr_0 = *nodes[0].node.node_addr();
    let addr_1 = *nodes[1].node.node_addr();
    let inbound =
        |nodes: &[TestNode]| match nodes[1].node.runtime.transports.get(&nodes[1].transport_id) {
            Some(TransportHandle::Tcp(t)) => t.stats().pool_inbound_count(),
            _ => panic!("node 1 should have its TCP transport"),
        };
    assert_eq!(
        inbound(&nodes),
        1,
        "node 1 should hold one inbound connection"
    );

    // Heartbeats only, for two idle deadlines and a little more of real
    // time, with the node clock stepped a tick per iteration.
    crate::time::freeze();
    let tick = Duration::from_millis(250);
    let start = tokio::time::Instant::now();
    let mut processed = 0;
    let mut after_first = 0;
    while start.elapsed() < idle * 2 + Duration::from_millis(500) {
        nodes[0].node.check_link_heartbeats().await;
        nodes[1].node.check_link_heartbeats().await;
        let frames = process_available_packets(&mut nodes).await;
        processed += frames;
        if start.elapsed() > idle {
            after_first += frames;
        }
        assert_eq!(
            inbound(&nodes),
            1,
            "the inbound connection was dropped after {:?} of heartbeat-only traffic",
            start.elapsed()
        );
        tokio::time::sleep(tick).await;
        crate::time::advance(tick);
    }

    // Sibling control: heartbeats were actually exchanged, through the
    // second deadline as well as the first, so the kept connection is not
    // an artefact of nothing having run. One heartbeat a second each way
    // gives about 30 frames, 15 of them after the first deadline; the
    // floors are half that.
    assert!(
        processed >= 14,
        "expected about a heartbeat a second each way, processed {processed}"
    );
    assert!(
        after_first >= 7,
        "expected heartbeats past the first idle deadline, processed {after_first} there"
    );
    assert!(
        nodes[0].node.get_peer(&addr_1).is_some(),
        "node 0 lost node 1"
    );
    assert!(
        nodes[1].node.get_peer(&addr_0).is_some(),
        "node 1 lost node 0"
    );

    cleanup_nodes(&mut nodes).await;
}

/// TCP reconnection after link death: a fresh dial re-establishes the link.
///
/// After both peers detect a dead link and remove each other, a fresh dial
/// opens a new connection and sends the handshake on it.
/// Verifies that bidirectional peering is restored. Each end's
/// `check_link_heartbeats()` removes the peer once the link-dead timeout
/// passes, so this covers the detection of the dead link as well as the
/// reconnection.
///
/// The link-dead timeout passes on the node's monotonic clock, which the
/// check reads, by `crate::time::advance` rather than a real wait. What the
/// real wait also gave the far end, time for its receive loop to read the
/// close and drop its pooled connection, is waited for in real time and
/// asserted before the re-handshake, so the new connection never meets the
/// old one's pool entry.
#[tokio::test]
async fn test_tcp_reconnection_after_link_death() {
    // Short timeouts; the link-dead one is set on the built nodes, which
    // would otherwise run at the 30 s floor.
    let mut config = Config::new();
    config.node.heartbeat_interval_secs = 1;
    let mut nodes = vec![
        make_test_node_tcp_with(config.clone()).await,
        make_test_node_tcp_with(config).await,
    ];
    for tn in nodes.iter_mut() {
        set_link_dead_timeout(&mut tn.node, 3);
    }

    // Establish initial peering
    initiate_handshake(&mut nodes, 0, 1).await;
    let total = drain_all_packets(&mut nodes, false).await;
    assert!(total > 0);

    let addr_0 = *nodes[0].node.node_addr();
    let addr_1 = *nodes[1].node.node_addr();
    assert!(nodes[0].node.get_peer(&addr_1).is_some());
    assert!(
        nodes[1].node.get_peer(&addr_0).is_some(),
        "precondition: node 1 holds node 0 before the close"
    );
    let inbound =
        |nodes: &[TestNode]| match nodes[1].node.runtime.transports.get(&nodes[1].transport_id) {
            Some(TransportHandle::Tcp(t)) => t.stats().pool_inbound_count(),
            _ => panic!("node 1 should have its TCP transport"),
        };
    assert_eq!(
        inbound(&nodes),
        1,
        "precondition: node 1 holds the inbound connection before the close"
    );

    // Force-close the TCP connection on node 0's side
    let node1_listen_addr = nodes[1].addr.clone();
    let transport = nodes[0]
        .node
        .runtime
        .transports
        .get(&nodes[0].transport_id)
        .unwrap();
    transport.close_connection(&node1_listen_addr).await;

    // Node 1's receive loop reads the close and removes its inbound
    // connection, which takes real time, not node time.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while inbound(&nodes) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        inbound(&nodes),
        0,
        "node 1 should have dropped the closed connection before the re-handshake"
    );

    // Past the 3 s link-dead timeout on the node's clock
    crate::time::advance(Duration::from_secs(4));

    // Trigger dead peer removal on both sides
    nodes[0].node.check_link_heartbeats().await;
    nodes[1].node.check_link_heartbeats().await;

    // Both should have removed the peer
    assert!(
        nodes[0].node.get_peer(&addr_1).is_none(),
        "node 0 should have removed node 1"
    );
    assert!(
        nodes[1].node.get_peer(&addr_0).is_none(),
        "node 1 should have removed node 0"
    );

    // Dial again: this opens a new TCP connection, then sends the handshake
    initiate_handshake(&mut nodes, 0, 1).await;

    // Drain to complete handshake + tree announce
    let total2 = drain_all_packets(&mut nodes, false).await;
    assert!(total2 > 0, "should have processed reconnection packets");

    // Verify re-established peering
    assert!(
        nodes[0].node.get_peer(&addr_1).is_some(),
        "node 0 should have re-established peer node 1"
    );
    assert!(
        nodes[1].node.get_peer(&addr_0).is_some(),
        "node 1 should have re-established peer node 0"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Connection-oriented outbound connect succeeds on loopback and reaches the
/// handshake.
///
/// `initiate_connection` opens a real non-blocking TCP connect to a live
/// listener (node 1's `TcpTransport`) and queues a `PendingConnect`;
/// `poll_pending_connects` promotes the resolved connection to `Connected` and
/// runs `start_handshake`. The observable is `pending_outbound`: `start_handshake`
/// → `prepare_outbound_msg1` tracks the dispatched msg1 there (keyed by the
/// allocated session index), which is empty until the connect resolves.
#[tokio::test]
async fn test_tcp_oriented_connect_success_reaches_handshake() {
    let mut nodes = vec![make_test_node_tcp().await, make_test_node_tcp().await];

    // Target: node 1's live TCP listener + its verified identity.
    let target_addr = nodes[1].addr.clone();
    let target_identity = PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
    let transport_id = nodes[0].transport_id;

    // Kick off the non-blocking oriented connect.
    nodes[0]
        .node
        .initiate_connection(transport_id, target_addr, Some(target_identity))
        .await
        .expect("initiate_connection should queue a pending connect");

    // One pending connect queued, no msg1 dispatched yet.
    assert_eq!(nodes[0].node.peering.pending_connects.len(), 1);
    assert!(nodes[0].node.pending_outbound.is_empty());

    // Drive the tick-side poll until the background connect resolves.
    for _ in 0..100 {
        nodes[0].node.poll_pending_connects().await;
        if nodes[0].node.peering.pending_connects.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert!(
        nodes[0].node.peering.pending_connects.is_empty(),
        "connect should have resolved"
    );
    // Reaching start_handshake -> prepare_outbound_msg1 tracks the outbound msg1
    // in pending_outbound: proof the connect-success path dispatched the handshake.
    assert_eq!(
        nodes[0].node.pending_outbound.len(),
        1,
        "connect-success path should have reached start_handshake and dispatched msg1"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Connection-oriented outbound connect that fails tears down the link.
///
/// The dial targets an address where every connect fails at once (`REFUSED`),
/// which no other test's listener can have. `initiate_connection` is
/// non-blocking, so it still queues a `PendingConnect` and a `Connecting` link.
/// `poll_pending_connects` observes the background task's `Failed` result and
/// routes through the failure arm (`remove_link` + `note_handshake_timeout`).
/// The observable is the removed link and the absent `pending_outbound` entry —
/// the failure path never reaches `start_handshake`.
#[tokio::test]
async fn test_tcp_oriented_connect_failure_tears_down_link() {
    let mut nodes = vec![make_test_node_tcp().await];

    let target_addr = TransportAddr::from_socket_addr(crate::testutil::REFUSED);
    let target_identity = make_peer_identity();
    let transport_id = nodes[0].transport_id;

    nodes[0]
        .node
        .initiate_connection(transport_id, target_addr, Some(target_identity))
        .await
        .expect("initiate_connection is non-blocking; it queues a pending connect");

    // One pending connect + the in-flight dial's link.
    assert_eq!(nodes[0].node.peering.pending_connects.len(), 1);
    assert_eq!(nodes[0].node.links.len(), 1);

    for _ in 0..100 {
        nodes[0].node.poll_pending_connects().await;
        if nodes[0].node.peering.pending_connects.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert!(
        nodes[0].node.peering.pending_connects.is_empty(),
        "failed connect should have been drained"
    );
    // Failure path removes the link and never reaches start_handshake.
    assert!(
        nodes[0].node.links.is_empty(),
        "connect-failure path should have torn down the link"
    );
    assert!(
        nodes[0].node.pending_outbound.is_empty(),
        "connect-failure path must not dispatch msg1"
    );

    cleanup_nodes(&mut nodes).await;
}

/// `api_disconnect` closes the pooled TCP connection, not just the peer.
///
/// Regression test: node-side teardown used to leave the socket, its pool
/// entry and its inbound-slot accounting alive after the node had forgotten
/// the peer they belonged to.
#[tokio::test]
async fn test_api_disconnect_closes_the_tcp_connection() {
    let mut nodes = vec![make_test_node_tcp().await, make_test_node_tcp().await];

    initiate_handshake(&mut nodes, 0, 1).await;
    let total = drain_all_packets(&mut nodes, false).await;
    assert!(total > 0, "should have processed packets");

    let addr_1 = *nodes[1].node.node_addr();
    let node1_npub = nodes[1].node.npub();

    let peer = nodes[0]
        .node
        .get_peer(&addr_1)
        .expect("node 0 should have node 1 as peer");
    let peer_transport_id = peer.transport_id().expect("peer should have a transport");
    let peer_addr = peer
        .current_addr()
        .expect("peer should have a current address")
        .clone();

    assert_eq!(
        nodes[0]
            .node
            .runtime
            .transports
            .get(&peer_transport_id)
            .unwrap()
            .connection_state(&peer_addr),
        ConnectionState::Connected,
        "the TCP connection should be pooled while the peer is up"
    );

    nodes[0]
        .node
        .api_disconnect(&node1_npub)
        .await
        .expect("api_disconnect should succeed");

    assert!(
        nodes[0].node.get_peer(&addr_1).is_none(),
        "node 0 should have removed node 1"
    );
    assert_eq!(
        nodes[0]
            .node
            .runtime
            .transports
            .get(&peer_transport_id)
            .unwrap()
            .connection_state(&peer_addr),
        ConnectionState::None,
        "the pooled TCP connection must not outlive the peer"
    );

    cleanup_nodes(&mut nodes).await;
}

/// The Disconnect `api_disconnect` sends must reach the peer before the TCP
/// connection closes, so the peer forgets this node at once.
///
/// The send only queues the Disconnect for the connection's writer, and the
/// close follows in the same call. Nothing else removes the peer on node 1
/// within the wait: its TCP EOF removes only the pool entry, and link-dead
/// detection takes far longer.
#[tokio::test]
async fn api_disconnect_delivers_the_disconnect_before_closing() {
    let mut nodes = vec![make_test_node_tcp().await, make_test_node_tcp().await];

    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;

    let addr_0 = *nodes[0].node.node_addr();
    let node1_npub = nodes[1].node.npub();
    assert!(
        nodes[1].node.get_peer(&addr_0).is_some(),
        "node 1 should have node 0 as peer"
    );

    nodes[0]
        .node
        .api_disconnect(&node1_npub)
        .await
        .expect("api_disconnect should succeed");

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while nodes[1].node.get_peer(&addr_0).is_some() && std::time::Instant::now() < deadline {
        spanning_tree::process_available_packets(&mut nodes).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        nodes[1].node.get_peer(&addr_0).is_none(),
        "node 1 never received the Disconnect sent before the close"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Wait for the next handshake packet of `phase` at `tn`, holding back any
/// other packet that arrives first in `held`.
///
/// Returns `None` if no such packet arrives within `wait`, so a caller can
/// assert on what the node did without it rather than on the timeout.
async fn next_of_phase(
    tn: &mut TestNode,
    held: &mut Vec<ReceivedPacket>,
    phase: u8,
    wait: Duration,
) -> Option<ReceivedPacket> {
    use crate::proto::fmp::wire::CommonPrefix;

    let is_phase =
        |p: &ReceivedPacket| CommonPrefix::parse(&p.data).map(|c| c.phase) == Some(phase);
    if let Some(pos) = held.iter().position(is_phase) {
        return Some(held.remove(pos));
    }
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let packet = tokio::time::timeout_at(deadline, tn.packet_rx.recv())
            .await
            .ok()??;
        if is_phase(&packet) {
            return Some(packet);
        }
        held.push(packet);
    }
}

/// Hand a held packet to the node handler its phase selects.
async fn dispatch_packet(tn: &mut TestNode, packet: ReceivedPacket) {
    use crate::proto::fmp::wire::{
        CommonPrefix, PHASE_ESTABLISHED, PHASE_MSG1, PHASE_MSG2, PHASE_MSG3,
    };

    match CommonPrefix::parse(&packet.data).map(|c| c.phase) {
        Some(PHASE_MSG1) => tn.node.handle_msg1(packet).await,
        Some(PHASE_MSG2) => tn.node.handle_msg2(packet).await,
        Some(PHASE_MSG3) => tn.node.handle_msg3(packet).await,
        Some(PHASE_ESTABLISHED) => tn.node.handle_encrypted_frame(packet).await,
        _ => {}
    }
}

/// A crossed TCP handshake converges on one pair of keys when the winning
/// side queues its msg3 and closes that connection in the same call.
///
/// Both nodes dial at once. The smaller node completes its inbound handshake
/// first, then its outbound msg2 arrives: `handle_msg2` sends msg3 on the
/// outbound connection, swaps to the outbound session and closes that same
/// connection as the losing one. The send only queues msg3 for the
/// connection's writer, so the close must let the writer finish it; if the
/// close discards it, the larger node never swaps and the two ends keep
/// different sessions while each reports a connected peer.
#[tokio::test]
async fn crossed_tcp_handshake_converges_when_the_losing_connection_closes_after_msg3() {
    use crate::proto::fmp::wire::{PHASE_MSG1, PHASE_MSG2, PHASE_MSG3};
    use crate::proto::link::LinkMessageType;

    const WAIT: Duration = Duration::from_secs(2);

    let mut nodes = vec![make_test_node_tcp().await, make_test_node_tcp().await];
    let (a, b) = if nodes[0].node.node_addr() < nodes[1].node.node_addr() {
        (0, 1)
    } else {
        (1, 0)
    };
    let addr_a = *nodes[a].node.node_addr();
    let addr_b = *nodes[b].node.node_addr();
    let mut held: [Vec<ReceivedPacket>; 2] = Default::default();

    // Both dial: B's connection reaches A's listener, A's reaches B's.
    initiate_handshake(&mut nodes, b, a).await;
    initiate_handshake(&mut nodes, a, b).await;

    // A answers B's msg1 on B's connection.
    let p = next_of_phase(&mut nodes[a], &mut held[a], PHASE_MSG1, WAIT)
        .await
        .expect("A should receive B's msg1");
    nodes[a].node.handle_msg1(p).await;

    // B completes its outbound handshake: sends msg3 and promotes A.
    let p = next_of_phase(&mut nodes[b], &mut held[b], PHASE_MSG2, WAIT)
        .await
        .expect("B should receive A's msg2");
    nodes[b].node.handle_msg2(p).await;
    assert_eq!(nodes[b].node.peer_count(), 1, "B should promote A");

    // B answers A's msg1 on A's connection.
    let p = next_of_phase(&mut nodes[b], &mut held[b], PHASE_MSG1, WAIT)
        .await
        .expect("B should receive A's msg1");
    nodes[b].node.handle_msg1(p).await;

    // A completes its inbound handshake with B's msg3 and promotes B.
    let p = next_of_phase(&mut nodes[a], &mut held[a], PHASE_MSG3, WAIT)
        .await
        .expect("A should receive B's msg3");
    nodes[a].node.handle_msg3(p).await;
    assert_eq!(nodes[a].node.peer_count(), 1, "A should promote B");

    // A's outbound msg2 arrives second: in one call A queues msg3 on its
    // outbound connection, swaps to the outbound session, and closes that
    // connection as the loser.
    let p = next_of_phase(&mut nodes[a], &mut held[a], PHASE_MSG2, WAIT)
        .await
        .expect("A should receive B's msg2");
    nodes[a].node.handle_msg2(p).await;

    // B processes A's msg3 if it was written before the close.
    if let Some(p) = next_of_phase(&mut nodes[b], &mut held[b], PHASE_MSG3, WAIT).await {
        nodes[b].node.handle_msg3(p).await;
    }

    // Settle whatever else was sent during the handshake.
    for (tn, held) in nodes.iter_mut().zip(held.iter_mut()) {
        for packet in held.drain(..) {
            dispatch_packet(tn, packet).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    spanning_tree::process_available_packets(&mut nodes).await;

    assert_eq!(nodes[a].node.peer_count(), 1, "A should hold one peer");
    assert_eq!(nodes[b].node.peer_count(), 1, "B should hold one peer");
    let peer_b_on_a = nodes[a].node.get_peer(&addr_b).expect("A should have B");
    let peer_a_on_b = nodes[b].node.get_peer(&addr_a).expect("B should have A");
    assert!(
        peer_b_on_a.our_index().is_some() && peer_b_on_a.their_index().is_some(),
        "both indices must be set, or the equalities below pass on None == None"
    );
    assert_eq!(
        peer_b_on_a.their_index(),
        peer_a_on_b.our_index(),
        "A sends to B on an index B does not receive on: the ends diverged"
    );
    assert_eq!(
        peer_a_on_b.their_index(),
        peer_b_on_a.our_index(),
        "B sends to A on an index A does not receive on: the ends diverged"
    );

    // A frame encrypted by each end must decrypt at the other.
    let recv_before = [
        peer_b_on_a.link_stats().packets_recv,
        peer_a_on_b.link_stats().packets_recv,
    ];
    let heartbeat = [LinkMessageType::Heartbeat as u8];
    nodes[a]
        .node
        .send_encrypted_link_message(&addr_b, &heartbeat)
        .await
        .expect("A should send to B");
    nodes[b]
        .node
        .send_encrypted_link_message(&addr_a, &heartbeat)
        .await
        .expect("B should send to A");
    tokio::time::sleep(Duration::from_millis(50)).await;
    spanning_tree::process_available_packets(&mut nodes).await;

    let recv_b_on_a = nodes[a]
        .node
        .get_peer(&addr_b)
        .expect("A should still have B")
        .link_stats()
        .packets_recv;
    let recv_a_on_b = nodes[b]
        .node
        .get_peer(&addr_a)
        .expect("B should still have A")
        .link_stats()
        .packets_recv;
    assert!(
        recv_b_on_a > recv_before[0],
        "A decrypted no frame from B after the handshake"
    );
    assert!(
        recv_a_on_b > recv_before[1],
        "B decrypted no frame from A after the handshake"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A link rekey's leg on the connection an established peer runs on, whose
/// msg3 never comes, expires without closing that connection: the leg
/// shares it with the peer, and closing it would take the peer's link down
/// with the leg.
#[tokio::test]
async fn leg_expiry_emits_no_close() {
    use crate::proto::fmp::wire::PHASE_MSG1;

    let mut cfg = Config::new();
    cfg.node.rekey.after_secs = 60;
    cfg.node.rekey.after_messages = u64::MAX;
    let mut nodes = vec![
        make_test_node_tcp_with(cfg.clone()).await,
        make_test_node_tcp_with(cfg).await,
    ];
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    let addr0 = *nodes[0].node.node_addr();
    let addr1 = *nodes[1].node.node_addr();
    let conn = nodes[1]
        .node
        .get_peer(&addr0)
        .expect("precondition: node 1 holds node 0")
        .current_addr()
        .cloned()
        .expect("precondition: node 1 reaches node 0 over a connection");

    nodes[0]
        .node
        .get_peer_mut(&addr1)
        .unwrap()
        .test_backdate_session_established(Duration::from_secs(
            60 + crate::node::REKEY_JITTER_SECS as u64 + 1,
        ));
    nodes[0].node.poll_link_rekeys().await;
    let mut held = Vec::new();
    let msg1 = next_of_phase(&mut nodes[1], &mut held, PHASE_MSG1, Duration::from_secs(2))
        .await
        .expect("precondition: node 0's rekey msg1 reaches node 1");
    assert_eq!(
        msg1.remote_addr, conn,
        "precondition: the rekey msg1 arrives on the peer's connection"
    );
    nodes[1].node.handle_msg1(msg1).await;
    assert_eq!(
        nodes[1].node.pending_inbound.len(),
        1,
        "precondition: node 1 answered on a leg"
    );

    let timeout_ms = nodes[1]
        .node
        .config()
        .node
        .rate_limit
        .handshake_timeout_secs
        * 1000;
    nodes[1]
        .node
        .check_timeouts_at(Node::interval_ms() + timeout_ms + 1_000)
        .await;
    assert!(
        nodes[1].node.pending_inbound.is_empty(),
        "precondition: the leg expired"
    );
    let tid = nodes[1].transport_id;
    assert_eq!(
        nodes[1]
            .node
            .runtime
            .transports
            .get(&tid)
            .unwrap()
            .connection_state(&conn),
        ConnectionState::Connected,
        "the leg's expiry leaves the peer's connection open"
    );
    assert!(nodes[1].node.get_peer(&addr0).is_some(), "the peer is kept");
    super::link_index_audit::audit(&nodes[1].node, "a leg's expiry");

    cleanup_nodes(&mut nodes).await;
}

/// How long a TCP hop of the path tests may take in real time before the
/// test fails: the connect and each frame cross the loopback interface,
/// which `crate::time::advance` does not move.
const HOP: Duration = Duration::from_secs(5);

/// Give `tn`, a loopback test node, a started TCP transport `t2()` listening
/// on an ephemeral port of 127.0.0.1, whose paths are of the Internet kind
/// as the loopback link's are, so a path on it may join that link. What it
/// receives is forwarded into the channel `tn`'s loopback address delivers
/// to, stamped with `t2()` as the transport stamps it, so the test takes
/// TCP and loopback frames from one queue. Returns its listen address.
async fn second_tcp(tn: &mut TestNode) -> TransportAddr {
    use super::paths::t2;
    let config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1400),
        kind: Some(crate::config::PathKind::Internet),
        ..Default::default()
    };
    let (packet_tx, mut packet_rx) = packet_channel(256);
    let mut transport = TcpTransport::new(t2(), None, config, packet_tx);
    transport.start_async().await.unwrap();
    let listen = TransportAddr::from_string(&transport.local_addr().unwrap().to_string());
    let (_, into_node) = spanning_tree::LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .get(&tn.addr)
        .expect("the node's loopback address is registered")
        .clone();
    tokio::spawn(async move {
        while let Some(packet) = packet_rx.recv().await {
            if into_node.send(packet).is_err() {
                break;
            }
        }
    });
    tn.node
        .runtime
        .transports
        .insert(t2(), TransportHandle::Tcp(transport));
    listen
}

/// The path `tn` holds to `peer` on `transport`, with its address and
/// state, if it holds one there.
fn path_on(
    tn: &TestNode,
    peer: &NodeAddr,
    transport: TransportId,
) -> Option<(TransportAddr, fips_core::proto::path::PathState)> {
    let bundle = tn.node.get_peer(peer)?.bundle()?;
    bundle
        .paths()
        .paths()
        .iter()
        .find(|p| p.transport_id() == transport)
        .map(|p| (p.addr().clone(), p.state()))
}

/// Run both nodes for `ms` of path time, in steps of a fifth of a second,
/// with real time between them for the frames that cross TCP.
async fn run_paths(nodes: &mut [TestNode], ms: u64) {
    for _ in 0..ms / 200 {
        crate::time::advance(Duration::from_millis(200));
        for _ in 0..3 {
            for tn in nodes.iter_mut() {
                tn.node.path_tick().await;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
            process_available_packets(nodes).await;
        }
    }
}

/// A link running on another transport opens the connection of its TCP
/// backup path again after losing it, whichever end lost it, and the path is
/// Live again at both ends: at the end that dialled at the peer's listener,
/// and at the other, which dials nothing, at the new connection's source
/// port, still under the identifier it had.
#[tokio::test]
async fn a_tcp_backup_path_whose_connection_drops_is_opened_again_and_live_at_both_ends() {
    use super::paths::{active_of, enabled, exchange, t2};
    use fips_core::proto::path::PathState;

    crate::time::freeze();
    let mut nodes = super::rekey_parity::linked_pair(enabled(), enabled()).await;
    let (a, b) = (*nodes[0].node.node_addr(), *nodes[1].node.node_addr());
    let a_tcp = second_tcp(&mut nodes[0]).await;
    let b_tcp = second_tcp(&mut nodes[1]).await;
    nodes[0].node.offer_path(&b, t2(), b_tcp.clone()).await;
    exchange(&mut nodes).await;
    // B's identifier for its path to A over TCP, with its address and state.
    let far = |nodes: &[TestNode]| {
        let paths = nodes[1].node.get_peer(&a)?.bundle()?.paths();
        paths
            .paths()
            .iter()
            .find(|p| p.transport_id() == t2())
            .map(|p| (p.path_id(), p.addr().clone(), p.state()))
    };
    let near = |nodes: &[TestNode]| path_on(&nodes[0], &b, t2());
    let live = Some((b_tcp.clone(), PathState::Live));
    run_paths(&mut nodes, 40_000).await;
    assert_eq!(near(&nodes), live, "precondition: A's backup is Live");
    let (id, mut port, state) = far(&nodes).expect("precondition: B's path");
    assert_eq!(state, PathState::Live, "precondition: B's too");
    assert_ne!(port, a_tcp, "precondition: B's is at a source port");

    for end in [1, 0] {
        // The connection goes at one end, as at a reset or a lost NAT
        // mapping, while B's listener stays up.
        let at = if end == 1 { &port } else { &b_tcp };
        let tcp = nodes[end].node.runtime.transports.get(&t2()).unwrap();
        assert!(tcp.has_connection(at).await, "precondition: end {end}");
        tcp.close_connection(at).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        run_paths(&mut nodes, 5_000).await;

        assert_eq!(
            near(&nodes),
            live,
            "defect: A's backup is not opened again after end {end} lost its connection"
        );
        let (again, now, state) = far(&nodes).expect("B still holds its path");
        assert_eq!((again, state), (id, PathState::Live), "end {end}");
        assert_ne!(now, port, "B's path moved to the new connection");
        let tcp = nodes[1].node.runtime.transports.get(&t2()).unwrap();
        assert_eq!(
            tcp.connection_state(&port),
            ConnectionState::None,
            "B dials no source port"
        );
        assert_eq!(active_of(&nodes[0], &b).0, nodes[0].transport_id);
        port = now;
        // Past the time a connection has to last for its loss to be the
        // first of a run.
        run_paths(&mut nodes, 31_000).await;
        assert_eq!(near(&nodes), live, "and it lasts");
    }
    cleanup_nodes(&mut nodes).await;
}

/// A path candidate on TCP, a connection-oriented transport, is connected
/// before it is probed, its probe goes over that connection as its first
/// frame, and the peer takes the probe on its inbound connection with no
/// handshake on it, by the session index alone, and answers on the pair it
/// arrived on (FRC-1203); when the path is discarded, its connection is
/// closed, which FRC-1203 allows since the peer does not send on it. Each
/// hop crosses a real socket, so each is awaited with a bound in real time
/// around a polling loop that yields, never a sleep.
#[tokio::test]
async fn a_tcp_candidate_is_connected_probed_and_its_connection_closed_with_its_path() {
    use super::paths::{enabled, exchange, hand, phase, state_at, t2, take_packets};
    use crate::proto::fmp::wire::PHASE_ESTABLISHED;
    use fips_core::proto::path::PathState;

    let mut nodes = super::rekey_parity::linked_pair(enabled(), enabled()).await;
    let (a, b) = (*nodes[0].node.node_addr(), *nodes[1].node.node_addr());
    second_tcp(&mut nodes[0]).await;
    let b_tcp = second_tcp(&mut nodes[1]).await;
    let state = |nodes: &[TestNode]| {
        nodes[0]
            .node
            .runtime
            .transports
            .get(&t2())
            .unwrap()
            .connection_state(&b_tcp)
    };

    // The capability exchange on the loopback path makes B capable at A and
    // admits the candidate, which asks for its connection and is not probed.
    nodes[0].node.offer_path(&b, t2(), b_tcp.clone()).await;
    exchange(&mut nodes).await;
    let outstanding = {
        let paths = nodes[0]
            .node
            .get_peer(&b)
            .unwrap()
            .bundle()
            .unwrap()
            .paths();
        let q = paths
            .get(paths.find(t2(), &b_tcp).expect("q admitted"))
            .unwrap();
        q.live().outstanding()
    };
    assert_eq!(outstanding, 0, "no probe on q before its connection");
    assert!(
        matches!(
            state(&nodes),
            ConnectionState::Connecting | ConnectionState::Connected
        ),
        "A asked for q's connection: {:?}",
        state(&nodes)
    );

    // The path tick that finds the connection open probes q over it. The
    // loop reads only the probe count: `connection_state` would move a
    // finished connect into the pool itself, ahead of the node's tick.
    let probes = |nodes: &[TestNode]| {
        let paths = nodes[0]
            .node
            .get_peer(&b)
            .unwrap()
            .bundle()
            .unwrap()
            .paths();
        paths
            .get(paths.find(t2(), &b_tcp).unwrap())
            .unwrap()
            .live()
            .outstanding()
    };
    let opened = tokio::time::timeout(HOP, async {
        loop {
            nodes[0].node.path_tick().await;
            if probes(&nodes) > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(opened.is_ok(), "q probed within {HOP:?}");
    assert_eq!(
        state(&nodes),
        ConnectionState::Connected,
        "q's connection open"
    );
    assert_eq!(probes(&nodes), 1, "q probed once its connection opened");

    // B's first frame on TCP is that probe, with no handshake before it: B
    // takes it by its index alone and holds a path at its source.
    let first = tokio::time::timeout(HOP, async {
        loop {
            let mut queued = take_packets(&mut nodes[1]);
            if let Some(i) = queued.iter().position(|p| p.transport_id == t2()) {
                let packet = queued.remove(i);
                for other in queued {
                    hand(&mut nodes[1], other).await;
                }
                return packet;
            }
            for other in queued {
                hand(&mut nodes[1], other).await;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("A's probe reached B over TCP");
    assert_eq!(phase(&first), Some(PHASE_ESTABLISHED), "no handshake on it");
    let source = first.remote_addr.clone();
    hand(&mut nodes[1], first).await;
    assert_eq!(
        path_on(&nodes[1], &a, t2()).map(|(addr, _)| addr),
        Some(source),
        "B holds a path at the probe's source"
    );

    // B's answer, on that pair, makes q Live at A.
    let live = tokio::time::timeout(HOP, async {
        loop {
            for packet in take_packets(&mut nodes[0]) {
                hand(&mut nodes[0], packet).await;
            }
            if state_at(&nodes[0], &b, t2(), &b_tcp) == Some(PathState::Live) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        live.is_ok(),
        "q Live at A within {HOP:?}: {:?}",
        state_at(&nodes[0], &b, t2(), &b_tcp)
    );

    // q's interface goes: q is discarded and, B's active path being p, its
    // connection is closed.
    assert_eq!(state(&nodes), ConnectionState::Connected, "precondition");
    assert_eq!(
        nodes[0].node.path_presence(t2(), false).await,
        0,
        "A keeps B"
    );
    assert_eq!(state_at(&nodes[0], &b, t2(), &b_tcp), None, "q discarded");
    assert_ne!(
        state(&nodes),
        ConnectionState::Connected,
        "q's connection closed with it"
    );
    cleanup_nodes(&mut nodes).await;
}

/// Deny `peer` in `node`'s peer ACL, read from files in a directory of its
/// own, which the caller keeps until the node is done with them.
async fn deny(node: &mut Node, peer: &Node) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    node.isolate_peer_acl_for_test(
        dir.path().join("peers.allow"),
        dir.path().join("peers.deny"),
    );
    std::fs::write(dir.path().join("peers.deny"), format!("{}\n", peer.npub())).unwrap();
    node.reload_peer_acl().await;
    dir
}

/// What `node`'s TCP transport holds of the connection to or from `addr`,
/// and how many inbound connections its pool holds.
fn pooled(node: &TestNode, addr: &TransportAddr) -> (ConnectionState, u64) {
    let handle = node
        .node
        .runtime
        .transports
        .get(&node.transport_id)
        .unwrap();
    let inbound = match handle {
        TransportHandle::Tcp(t) => t.stats().pool_inbound_count(),
        _ => unreachable!("a TCP test node"),
    };
    (handle.connection_state(addr), inbound)
}

/// Run the nodes' packets for `span`, so a close the node owes has time to
/// land.
async fn settle_for(nodes: &mut [TestNode], span: Duration) {
    let until = tokio::time::Instant::now() + span;
    while tokio::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(nodes).await;
    }
}

/// A node at a peer cap of one dials two nodes over TCP and both answer:
/// the first answer read installs its peer, and the second, refused at the
/// cap at the dialer's msg2, closes the dial's connection, since no other
/// link uses it.
#[tokio::test]
async fn a_dial_refused_at_the_peer_cap_closes_its_tcp_connection() {
    let mut config = Config::new();
    config.node.limits.max_peers = 1;
    let mut nodes = vec![
        make_test_node_tcp_with(config).await,
        make_test_node_tcp().await,
        make_test_node_tcp().await,
    ];
    initiate_handshake(&mut nodes, 0, 1).await;
    initiate_handshake(&mut nodes, 0, 2).await;
    let dialled = [1, 2].map(|j| pooled(&nodes[0], &nodes[j].addr.clone()).0);
    // Each responder answers, and the dialer reads both answers.
    for _ in 0..200 {
        if nodes[0].node.connection_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(&mut nodes).await;
    }
    let settled = nodes[0].node.connection_count() == 0;
    settle_for(&mut nodes, Duration::from_millis(500)).await;
    let held = nodes[0].node.peer_count();
    let refused = [1, 2]
        .into_iter()
        .find(|&j| nodes[0].node.get_peer(nodes[j].node.node_addr()).is_none());
    let after = refused.map(|j| pooled(&nodes[0], &nodes[j].addr.clone()).0);
    cleanup_nodes(&mut nodes).await;

    assert_eq!(
        dialled,
        [ConnectionState::Connected, ConnectionState::Connected],
        "precondition: both dials hold a connection"
    );
    assert!(settled, "precondition: the dialer read both answers");
    assert_eq!(held, 1, "precondition: the cap holds one peer");
    assert!(refused.is_some(), "precondition: one dial was refused");
    assert_eq!(
        after,
        Some(ConnectionState::None),
        "defect: the dial refused at the peer cap left its connection open"
    );
}

/// A responder whose ACL denies the initiator learns its identity at the
/// msg3 and refuses it there. It closes the inbound TCP connection the
/// handshake ran on, as nothing else uses it, so a second later the
/// responder's pool no longer holds it.
#[tokio::test]
async fn an_acl_refusal_at_msg3_closes_its_inbound_tcp_connection() {
    let mut nodes = vec![make_test_node_tcp().await, make_test_node_tcp().await];
    let (a, b) = nodes.split_at_mut(1);
    let _acl = deny(&mut b[0].node, &a[0].node).await;
    let bad = nodes[1].node.stats().handshake.bad_state;
    initiate_handshake(&mut nodes, 0, 1).await;
    // The responder parks the dial's leg at its msg2, with the dial's
    // connection pooled inbound, then reads the msg3 and refuses it.
    let mut seen = 0;
    for _ in 0..200 {
        seen = seen.max(pooled(&nodes[1], &nodes[0].addr.clone()).1);
        if seen > 0
            && nodes[1].node.connection_count() == 0
            && nodes[1].node.stats().handshake.bad_state > bad
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(&mut nodes).await;
    }
    let refused = nodes[1].node.stats().handshake.bad_state > bad;
    let held = nodes[1].node.peer_count();
    settle_for(&mut nodes, Duration::from_secs(1)).await;
    let after = pooled(&nodes[1], &nodes[0].addr.clone()).1;
    cleanup_nodes(&mut nodes).await;

    assert_eq!(
        seen, 1,
        "precondition: the dial's connection is pooled inbound"
    );
    assert!(refused, "precondition: the responder refused the msg3");
    assert_eq!(held, 0, "precondition: the responder holds no peer");
    assert_eq!(
        after, 0,
        "defect: the responder's pool still holds the refused initiator's connection"
    );
}

/// Run `nodes` until `done` holds, for up to two seconds; whether it held.
async fn run_until(nodes: &mut [TestNode], done: impl Fn(&[TestNode]) -> bool) -> bool {
    for _ in 0..200 {
        if done(nodes) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(nodes).await;
    }
    done(nodes)
}

/// Node `held` dials node `first` over TCP and both install the peering.
async fn hold_first(nodes: &mut [TestNode], held: usize, first: usize) -> bool {
    initiate_handshake(nodes, held, first).await;
    run_until(nodes, |n| {
        n[held].node.peer_count() == 1 && n[first].node.peer_count() == 1
    })
    .await
}

/// A responder at a peer cap of one, holding a peer it dialed, learns a
/// further initiator's identity at its msg3 and refuses it at the cap. It
/// closes the inbound TCP connection the handshake ran on, as nothing else
/// uses it.
#[tokio::test]
async fn a_msg3_refused_at_the_peer_cap_closes_its_inbound_tcp_connection() {
    let mut config = Config::new();
    config.node.limits.max_peers = 1;
    let mut nodes = vec![
        make_test_node_tcp().await,
        make_test_node_tcp_with(config).await,
        make_test_node_tcp().await,
    ];
    let first = hold_first(&mut nodes, 1, 2).await;
    let capped = nodes[1].node.stats().handshake.max_peers;
    initiate_handshake(&mut nodes, 0, 1).await;
    let addr = nodes[0].addr.clone();
    let mut seen = 0;
    for _ in 0..200 {
        seen = seen.max(pooled(&nodes[1], &addr).1);
        if seen > 0 && nodes[1].node.stats().handshake.max_peers > capped {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(&mut nodes).await;
    }
    let refused = nodes[1].node.stats().handshake.max_peers > capped;
    let held = nodes[1].node.get_peer(nodes[0].node.node_addr()).is_some();
    settle_for(&mut nodes, Duration::from_secs(1)).await;
    let after = pooled(&nodes[1], &addr).1;
    cleanup_nodes(&mut nodes).await;

    assert!(
        first,
        "precondition: the responder holds the peer it dialed"
    );
    assert_eq!(
        seen, 1,
        "precondition: the dial's connection is pooled inbound"
    );
    assert!(
        refused,
        "precondition: the responder refused the msg3 at the cap"
    );
    assert!(
        !held,
        "precondition: the responder does not hold the initiator"
    );
    assert_eq!(
        after, 0,
        "defect: the responder's pool still holds the connection of the msg3 it refused at the cap"
    );
}

/// A leaf holding a peer it dialed is dialed by a second node over TCP; it
/// learns the second's identity at the msg3 and refuses it, holding one
/// peer at most. It closes the inbound TCP connection the handshake ran on,
/// as nothing else uses it.
#[tokio::test]
async fn a_msg3_a_leaf_refuses_for_a_second_peer_closes_its_inbound_tcp_connection() {
    let mut config = Config::new();
    config.node.leaf_only = true;
    let mut nodes = vec![
        make_test_node_tcp().await,
        make_test_node_tcp_with(config).await,
        make_test_node_tcp().await,
    ];
    let first = hold_first(&mut nodes, 1, 2).await;
    initiate_handshake(&mut nodes, 0, 1).await;
    let addr = nodes[0].addr.clone();
    let mut seen = 0;
    for _ in 0..200 {
        seen = seen.max(pooled(&nodes[1], &addr).1);
        if seen > 0 && nodes[1].node.connection_count() == 0 && nodes[0].node.peer_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(&mut nodes).await;
    }
    let held = nodes[1].node.get_peer(nodes[0].node.node_addr()).is_some();
    let holds = nodes[1].node.peer_count();
    settle_for(&mut nodes, Duration::from_secs(1)).await;
    let after = pooled(&nodes[1], &addr).1;
    cleanup_nodes(&mut nodes).await;

    assert!(first, "precondition: the leaf holds the peer it dialed");
    assert_eq!(
        seen, 1,
        "precondition: the dial's connection is pooled inbound"
    );
    assert!(!held, "precondition: the leaf refused the second peer");
    assert_eq!(holds, 1, "precondition: the leaf holds one peer");
    assert_eq!(
        after, 0,
        "defect: the leaf's pool still holds the connection of the msg3 it refused"
    );
}

/// A leaf holding a peer it dialed dials a second node over TCP; it
/// refuses the second at that dial's msg2, holding one peer at most. It
/// closes the dial's connection, as nothing else uses it.
#[tokio::test]
async fn a_leafs_second_dial_refused_at_its_msg2_closes_its_tcp_connection() {
    let mut config = Config::new();
    config.node.leaf_only = true;
    let mut nodes = vec![
        make_test_node_tcp_with(config).await,
        make_test_node_tcp().await,
        make_test_node_tcp().await,
    ];
    let first = hold_first(&mut nodes, 0, 1).await;
    initiate_handshake(&mut nodes, 0, 2).await;
    let addr = nodes[2].addr.clone();
    let dialled = pooled(&nodes[0], &addr).0;
    let settled = run_until(&mut nodes, |n| n[0].node.connection_count() == 0).await;
    settle_for(&mut nodes, Duration::from_millis(500)).await;
    let held = nodes[0].node.peer_count();
    let second = nodes[0].node.get_peer(nodes[2].node.node_addr()).is_some();
    let after = pooled(&nodes[0], &addr).0;
    cleanup_nodes(&mut nodes).await;

    assert!(first, "precondition: the leaf holds the peer it dialed");
    assert_eq!(
        dialled,
        ConnectionState::Connected,
        "precondition: the second dial holds a connection"
    );
    assert!(settled, "precondition: the leaf read the second answer");
    assert_eq!(held, 1, "precondition: the leaf holds one peer");
    assert!(!second, "precondition: the second dial was refused");
    assert_eq!(
        after,
        ConnectionState::None,
        "defect: the leaf's second dial, refused at its msg2, left its connection open"
    );
}

/// A responder whose pending-handshake cap is one answers a first
/// initiator's msg1 and waits for its msg3, which does not come, since the
/// initiator is not run. A second initiator's msg1 is then refused at the
/// cap, because the first answer is still pending.
#[tokio::test]
async fn an_answer_waiting_for_its_msg3_holds_the_pending_cap_so_a_further_msg1_is_refused() {
    let mut config = Config::new();
    config.node.limits.max_pending_inbound = 1;
    let mut nodes = vec![
        make_test_node_tcp().await,
        make_test_node_tcp_with(config).await,
        make_test_node_tcp().await,
    ];
    initiate_handshake(&mut nodes, 0, 1).await;
    let answered = run_until(&mut nodes[1..2], |n| n[0].node.connection_count() == 1).await;
    settle_for(&mut nodes[1..2], Duration::from_millis(200)).await;
    let waiting = nodes[1].node.connection_count() == 1 && nodes[1].node.peer_count() == 0;
    let bad = nodes[1].node.stats().handshake.bad_state;
    initiate_handshake(&mut nodes, 2, 1).await;
    let decided = run_until(&mut nodes[1..2], |n| {
        n[0].node.connection_count() == 2 || n[0].node.stats().handshake.bad_state > bad
    })
    .await;
    let legs = nodes[1].node.connection_count();
    let refused = nodes[1].node.stats().handshake.bad_state > bad;
    cleanup_nodes(&mut nodes).await;

    assert!(
        answered,
        "precondition: the responder answered the first msg1"
    );
    assert!(
        waiting,
        "precondition: the first answer is still waiting for its msg3"
    );
    assert!(decided, "precondition: the responder read the second msg1");
    assert!(
        refused && legs == 1,
        "defect: a msg1 past the pending cap was answered while an answer waits for its msg3: {legs} legs"
    );
}

/// A responder that can draw no session index refuses a fresh inbound msg1
/// at the msg1, before it knows who sent it. It closes the inbound TCP
/// connection the msg1 came on, as nothing else uses it, so a second later
/// the responder's pool no longer holds it. Only the responder runs after
/// the dial, so the initiator neither resends nor closes.
#[tokio::test]
async fn a_msg1_refused_for_want_of_a_session_index_closes_its_inbound_tcp_connection() {
    let mut nodes = vec![make_test_node_tcp().await, make_test_node_tcp().await];
    nodes[1].node.index_allocator = crate::utils::index::IndexAllocator::with_max_attempts(0);
    let bad = nodes[1].node.stats().handshake.bad_state;
    initiate_handshake(&mut nodes, 0, 1).await;
    let mut seen = 0;
    for _ in 0..200 {
        seen = pooled(&nodes[1], &nodes[0].addr.clone()).1;
        if seen > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for _ in 0..200 {
        if nodes[1].node.stats().handshake.bad_state > bad {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(&mut nodes[1..]).await;
    }
    let refused = nodes[1].node.stats().handshake.bad_state > bad;
    let held = nodes[1].node.peer_count() + nodes[1].node.connection_count();
    settle_for(&mut nodes[1..], Duration::from_secs(1)).await;
    let after = pooled(&nodes[1], &nodes[0].addr.clone()).1;
    cleanup_nodes(&mut nodes).await;

    assert_eq!(
        seen, 1,
        "precondition: the dial's connection is pooled inbound"
    );
    assert!(refused, "precondition: the responder refused the msg1");
    assert_eq!(
        held, 0,
        "precondition: the responder holds no peer and no leg"
    );
    assert_eq!(
        after, 0,
        "defect: the responder's pool still holds the refused msg1's connection"
    );
}
