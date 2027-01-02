//! End-to-end session establishment tests.

use super::*;
use crate::node::session::effect::WarmupFor;
use crate::node::session::{session_after, session_at};
use crate::node::tests::spanning_tree::{
    TestNode, cleanup_nodes, delay_loopback_delivery, drain_all_packets, generate_random_edges,
    initiate_handshake, lock_large_network_test, make_test_node_with_config, plug,
    populate_all_coord_caches, process_available_packets, run_tree_test,
    run_tree_test_with_configs, run_tree_test_with_mtus, unplug, verify_tree_convergence,
};
use crate::proto::fsp::{SessionAck, SessionMessageType, SessionMsg3};
use crate::proto::link::SessionDatagram;
use crate::testutil::{capture_logs_acting, capture_logs_scoped};
use fips_core::proto::rekey::EpochTag;

/// A stand-in for the authenticated FMP link peer a datagram arrived over.
///
/// Tests that call `handle_session_payload` directly have no link underneath
/// them. The setup limiter keys on this address, so a test wanting to drain a
/// bucket has to drive `handle_session_datagram` instead.
fn stub_link_peer() -> NodeAddr {
    make_node_addr(0xFE)
}

// ============================================================================
// Unit tests: SessionEntry data structure
// ============================================================================

#[test]
fn test_session_entry_new_initiating() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();

    let entry = crate::node::session::SessionEntry::opened_for_test(
        &identity_b.pubkey_full(),
        identity_a.keypair(),
        session_at(1000),
    );

    assert!(entry.is_initiating());
    assert!(!entry.is_established());
    assert!(!entry.is_awaiting_msg3());
    assert_eq!(entry.created_at(), session_at(1000));
    assert_eq!(entry.last_activity(), session_at(1000));
}

#[test]
fn test_session_entry_rekey_jitter_in_range() {
    use crate::node::REKEY_JITTER_SECS;

    // Every newly constructed SessionEntry's jitter must lie in the
    // symmetric range [-REKEY_JITTER_SECS, +REKEY_JITTER_SECS].
    for _ in 0..100 {
        let identity_a = Identity::generate();
        let identity_b = Identity::generate();
        let entry = crate::node::session::SessionEntry::opened_for_test(
            &identity_b.pubkey_full(),
            identity_a.keypair(),
            session_at(1000),
        );
        let j = entry.rekey_jitter_secs();
        assert!(
            (-REKEY_JITTER_SECS..=REKEY_JITTER_SECS).contains(&j),
            "jitter {} outside [-{}, +{}]",
            j,
            REKEY_JITTER_SECS,
            REKEY_JITTER_SECS
        );
    }
}

#[test]
fn test_session_entry_rekey_jitter_mean_near_zero() {
    // Sanity check that the distribution is roughly symmetric and not
    // stuck at one extreme. With N=200 draws from a uniform ~30-second
    // range, the empirical mean should be well under 5 in absolute value.
    let mut sum: i64 = 0;
    let n: i64 = 200;
    for _ in 0..n {
        let identity_a = Identity::generate();
        let identity_b = Identity::generate();
        let entry = crate::node::session::SessionEntry::opened_for_test(
            &identity_b.pubkey_full(),
            identity_a.keypair(),
            session_at(1000),
        );
        sum += entry.rekey_jitter_secs();
    }
    let mean = sum / n;
    assert!(
        mean.abs() < 5,
        "empirical mean {} not within 5 of 0 over {} samples",
        mean,
        n
    );
}

#[test]
fn test_session_entry_touch() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();

    let mut entry = crate::node::session::SessionEntry::opened_for_test(
        &identity_b.pubkey_full(),
        identity_a.keypair(),
        session_at(1000),
    );

    entry.touch(session_at(2000));
    assert_eq!(entry.last_activity(), session_at(2000));
    assert_eq!(entry.created_at(), session_at(1000));
}

/// A clock step back past the session's start must not wrap the inner
/// header's timestamp to near 2^32, which the peer reads as an RTT sample of
/// about 49 days.
#[test]
fn session_timestamp_is_zero_when_now_precedes_the_session_start() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();
    let session = make_noise_session(&identity_a, &identity_b);
    let entry = crate::node::session::SessionEntry::keyed(
        *identity_b.node_addr(),
        session,
        session_at(10_000),
        true,
    );

    assert_eq!(entry.session_timestamp(session_at(11_500)), 1_500);
    assert_eq!(entry.session_timestamp(session_at(9_000)), 0);
}

#[test]
fn test_session_table_operations() {
    let mut node = make_node();
    let identity_b = Identity::generate();

    let dest_addr = *identity_b.node_addr();
    let entry = crate::node::session::SessionEntry::opened_for_test(
        &identity_b.pubkey_full(),
        node.identity().keypair(),
        session_at(1000),
    );

    node.sessions.insert(dest_addr, entry);
    assert_eq!(node.session_count(), 1);
    assert!(node.get_session(&dest_addr).is_some());
    assert!(node.get_session(&make_node_addr(0xFF)).is_none());

    let removed = node.remove_session(&dest_addr);
    assert!(removed.is_some());
    assert_eq!(node.session_count(), 0);
}

// ============================================================================
// Integration tests: 2-node direct session establishment
// ============================================================================

#[tokio::test]
async fn test_session_direct_peer_handshake() {
    // Two directly connected nodes: A initiates a session with B
    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    // Node 0 initiates session with Node 1
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .expect("initiate_session failed");

    // Node 0 should have a session in Initiating state
    assert_eq!(nodes[0].node.session_count(), 1);
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_initiating()
    );

    // Process packets: SessionSetup arrives at Node 1
    tokio::time::sleep(Duration::from_millis(20)).await;
    let count = process_available_packets(&mut nodes).await;
    assert!(count > 0, "Expected SessionSetup packet to arrive");

    // Node 1 should now have a session in AwaitingMsg3 state (XK: identity not yet known)
    assert_eq!(nodes[1].node.session_count(), 1);
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .unwrap()
            .is_awaiting_msg3()
    );

    // Process packets: SessionAck arrives at Node 0, Node 0 sends SessionMsg3
    tokio::time::sleep(Duration::from_millis(20)).await;
    let count = process_available_packets(&mut nodes).await;
    assert!(count > 0, "Expected SessionAck packet to arrive");

    // Node 0 should now be Established (transitions after sending msg3)
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_established()
    );

    // Process packets: SessionMsg3 arrives at Node 1
    tokio::time::sleep(Duration::from_millis(20)).await;
    let count = process_available_packets(&mut nodes).await;
    assert!(count > 0, "Expected SessionMsg3 packet to arrive");

    // Node 1 should now be Established (transitions after processing msg3)
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .unwrap()
            .is_established()
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_session_direct_peer_data_transfer() {
    // Two nodes: establish session, then send data
    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    // Establish session (XK: 3 messages — Setup, Ack, Msg3)
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await; // Setup → Node 1
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await; // Ack → Node 0, Node 0 sends Msg3
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await; // Msg3 → Node 1

    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_established()
    );
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .unwrap()
            .is_established()
    );

    // Send data from Node 0 to Node 1
    let test_data = b"Hello, FIPS session!";
    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, test_data)
        .await
        .expect("send_session_data failed");

    // Process packets: encrypted data arrives at Node 1
    tokio::time::sleep(Duration::from_millis(20)).await;
    let count = process_available_packets(&mut nodes).await;
    assert!(count > 0, "Expected encrypted data to arrive");

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Integration tests: 3-node forwarded session
// ============================================================================

#[tokio::test]
async fn test_session_3node_forwarded_handshake() {
    // A—B—C: Node A initiates session with Node C through transit node B
    let edges = vec![(0, 1), (1, 2)];
    let mut nodes = run_tree_test(3, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node2_addr = *nodes[2].node.node_addr();
    let node2_pubkey = nodes[2].node.identity().pubkey_full();

    // Node 0 initiates session with Node 2
    nodes[0]
        .node
        .initiate_session(node2_addr, node2_pubkey)
        .await
        .expect("initiate_session failed");

    // Process: SessionSetup: 0→1 (forwarded by transit B)
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    // Process: SessionSetup: 1→2 (arrives at destination C)
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    // Node 2 should have an AwaitingMsg3 session (XK: identity not yet known)
    assert!(
        nodes[2].node.get_session(&node0_addr).is_some(),
        "Node 2 should have a session entry for Node 0"
    );
    assert!(
        nodes[2]
            .node
            .get_session(&node0_addr)
            .unwrap()
            .is_awaiting_msg3()
    );

    // Process: SessionAck: 2→1 (forwarded by transit B)
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    // Process: SessionAck: 1→0 (arrives at initiator A, sends SessionMsg3)
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    // Node 0 should now be Established (transitions after sending msg3)
    assert!(
        nodes[0]
            .node
            .get_session(&node2_addr)
            .unwrap()
            .is_established()
    );

    // Process: SessionMsg3: 0→1 (forwarded by transit B)
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    // Process: SessionMsg3: 1→2 (arrives at responder C)
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    // Node 2 should now be Established (transitions after processing msg3)
    assert!(
        nodes[2]
            .node
            .get_session(&node0_addr)
            .unwrap()
            .is_established()
    );

    // Transit node B should NOT have a session
    assert_eq!(
        nodes[1].node.session_count(),
        0,
        "Transit node should have no sessions"
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_session_3node_forwarded_data() {
    // A—B—C: Establish session, send data end-to-end
    let edges = vec![(0, 1), (1, 2)];
    let mut nodes = run_tree_test(3, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node2_addr = *nodes[2].node.node_addr();
    let node2_pubkey = nodes[2].node.identity().pubkey_full();

    // Establish session (needs more hops)
    nodes[0]
        .node
        .initiate_session(node2_addr, node2_pubkey)
        .await
        .unwrap();

    // Drain packets until handshake completes (multi-hop needs several rounds)
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }

    assert!(
        nodes[0]
            .node
            .get_session(&node2_addr)
            .map(|s| s.is_established())
            .unwrap_or(false),
        "Session should be established after handshake rounds"
    );

    // Send data
    let test_data = b"End-to-end through transit node B";
    nodes[0]
        .node
        .send_session_data(&node2_addr, 0, 0, test_data)
        .await
        .expect("send_session_data failed");

    // Drain data packet through transit node
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }

    // Node 2 should be Established (transitioned during XK handshake msg3)
    assert!(
        nodes[2]
            .node
            .get_session(&node0_addr)
            .unwrap()
            .is_established()
    );

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Edge cases
// ============================================================================

#[tokio::test]
async fn test_session_initiate_idempotent() {
    // Calling initiate_session twice should be idempotent
    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    // First call
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .unwrap();
    assert_eq!(nodes[0].node.session_count(), 1);

    // Second call should be a no-op
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .unwrap();
    assert_eq!(nodes[0].node.session_count(), 1);

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_session_send_data_no_session_fails() {
    let mut node = make_node();
    let fake_addr = make_node_addr(0xAA);

    let result = node.send_session_data(&fake_addr, 0, 0, b"test").await;
    assert!(result.is_err(), "Should fail with no session");
}

#[tokio::test]
async fn test_session_ack_for_unknown_session() {
    // Receiving a SessionAck when we have no Initiating session should be dropped
    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    // Fabricate a SessionAck and deliver directly
    let src_coords = nodes[1].node.tree_state().my_coords().clone();
    let dest_coords = nodes[0].node.tree_state().my_coords().clone();
    let ack = SessionAck::new(src_coords, dest_coords).with_handshake(vec![0u8; 57]);
    let datagram = SessionDatagram::new(node1_addr, node0_addr, ack.encode());

    // Send through link layer
    let encoded = datagram.encode();
    nodes[1]
        .node
        .send_encrypted_link_message(&node0_addr, &encoded)
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    // Node 0 should have no sessions (ack was for unknown session)
    assert_eq!(nodes[0].node.session_count(), 0);

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Large-scale test: 100-node session establishment + bidirectional data
// ============================================================================

/// Drain packets until quiescent (2 consecutive idle rounds).
async fn drain_to_quiescence(nodes: &mut [TestNode]) {
    let mut idle_rounds = 0;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let count = process_available_packets(nodes).await;
        if count == 0 {
            idle_rounds += 1;
            if idle_rounds >= 2 {
                break;
            }
        } else {
            idle_rounds = 0;
        }
    }
}

#[tokio::test]
async fn test_session_100_nodes() {
    let _guard = lock_large_network_test().await;

    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};
    use std::sync::mpsc;
    use std::time::Instant;

    // Same random topology as other 100-node tests
    const NUM_NODES: usize = 100;
    const TARGET_EDGES: usize = 250;
    const SEED: u64 = 42;

    let start = Instant::now();

    let edges = generate_random_edges(NUM_NODES, TARGET_EDGES, SEED);
    let mut nodes = run_tree_test(NUM_NODES, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let setup_time = start.elapsed();

    // Collect identities: (node_addr, pubkey) for all nodes
    let all_info: Vec<(NodeAddr, secp256k1::PublicKey)> = nodes
        .iter()
        .map(|tn| (*tn.node.node_addr(), tn.node.identity().pubkey_full()))
        .collect();

    // Each node picks one random target for its outbound session.
    // Use deterministic RNG so failures are reproducible.
    let mut rng = StdRng::seed_from_u64(SEED + 1);
    let mut session_pairs: Vec<(usize, usize)> = Vec::with_capacity(NUM_NODES);
    for src in 0..NUM_NODES {
        let mut dst = rng.random_range(0..NUM_NODES);
        while dst == src {
            dst = rng.random_range(0..NUM_NODES);
        }
        session_pairs.push((src, dst));
    }

    // === Phase 1: Establish all sessions ===

    let session_start = Instant::now();

    for &(src, dst) in &session_pairs {
        let (dest_addr, dest_pubkey) = all_info[dst];

        nodes[src]
            .node
            .initiate_session(dest_addr, dest_pubkey)
            .await
            .expect("initiate_session failed");

        drain_to_quiescence(&mut nodes).await;
    }

    drain_to_quiescence(&mut nodes).await;
    let session_time = session_start.elapsed();

    // Verify all initiator sessions reached Established before data phase
    let mut handshake_failures: Vec<(usize, usize)> = Vec::new();
    for &(src, dst) in &session_pairs {
        let dest_addr = all_info[dst].0;
        let ok = nodes[src]
            .node
            .get_session(&dest_addr)
            .map(|e| e.is_established())
            .unwrap_or(false);
        if !ok {
            handshake_failures.push((src, dst));
        }
    }
    assert!(
        handshake_failures.is_empty(),
        "Handshake failed for {} pairs (first: {:?})",
        handshake_failures.len(),
        handshake_failures.first()
    );

    // === Phase 2: Inject TUN receivers and snapshot link stats ===

    // Install a tun_tx on every node so delivered datagrams can be counted.
    let mut tun_receivers: Vec<mpsc::Receiver<Vec<u8>>> = Vec::with_capacity(NUM_NODES);
    for tn in nodes.iter_mut() {
        let (tx, rx) = mpsc::channel();
        tn.node.install_tun(tx);
        tun_receivers.push(rx);
    }

    // Snapshot per-peer link stats before data phase
    let link_pkts_sent_before: Vec<Vec<(NodeAddr, u64)>> = nodes
        .iter()
        .map(|tn| {
            tn.node
                .peers()
                .map(|p| (*p.node_addr(), p.link_stats().packets_sent))
                .collect()
        })
        .collect();

    // === Phase 3: Bidirectional data transfer ===
    //
    // For each session pair:
    //   1. Initiator sends one datagram to responder
    //   2. Responder sends one datagram back to initiator
    //
    // Batched per pair with draining between each.

    let data_start = Instant::now();
    let mut send_forward_ok = 0usize;
    let mut send_forward_err = 0usize;
    let mut send_reverse_ok = 0usize;
    let mut send_reverse_err = 0usize;

    for (pair_idx, &(src, dst)) in session_pairs.iter().enumerate() {
        let dest_addr = all_info[dst].0;
        let src_addr = all_info[src].0;

        // Build IPv6 packets with pair index as payload
        let src_fips = fips_core::identity::Ipv6Address::from_node_addr(&src_addr);
        let dst_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest_addr);

        // Forward: initiator → responder
        let fwd_payload = format!("fwd-{}", pair_idx).into_bytes();
        let fwd_ipv6 = build_ipv6_packet(&src_fips, &dst_fips, &fwd_payload);
        match nodes[src]
            .node
            .send_ipv6_packet(&dest_addr, &fwd_ipv6)
            .await
        {
            Ok(()) => send_forward_ok += 1,
            Err(_) => send_forward_err += 1,
        }

        drain_to_quiescence(&mut nodes).await;

        // Reverse: responder → initiator
        // (Responder should already be Established after XK msg3)
        let rev_payload = format!("rev-{}", pair_idx).into_bytes();
        let rev_ipv6 = build_ipv6_packet(&dst_fips, &src_fips, &rev_payload);
        match nodes[dst].node.send_ipv6_packet(&src_addr, &rev_ipv6).await {
            Ok(()) => send_reverse_ok += 1,
            Err(_) => send_reverse_err += 1,
        }

        drain_to_quiescence(&mut nodes).await;
    }

    let data_time = data_start.elapsed();

    // === Phase 4: Collect delivered datagrams from TUN receivers ===

    let mut delivered_per_node: Vec<Vec<Vec<u8>>> = Vec::with_capacity(NUM_NODES);
    for rx in tun_receivers.iter_mut() {
        let mut packets = Vec::new();
        while let Ok(pkt) = rx.try_recv() {
            packets.push(pkt);
        }
        delivered_per_node.push(packets);
    }

    let total_delivered: usize = delivered_per_node.iter().map(|v| v.len()).sum();

    // Verify each pair's forward and reverse datagrams arrived
    let mut fwd_delivered = 0usize;
    let mut rev_delivered = 0usize;
    let mut fwd_missing: Vec<(usize, usize)> = Vec::new();
    let mut rev_missing: Vec<(usize, usize)> = Vec::new();

    for (pair_idx, &(src, dst)) in session_pairs.iter().enumerate() {
        let fwd_payload = format!("fwd-{}", pair_idx).into_bytes();
        let rev_payload = format!("rev-{}", pair_idx).into_bytes();

        // After decompression, TUN receives full IPv6 packets.
        // Check that delivered packet's upper-layer payload matches.
        let fwd_found = delivered_per_node[dst]
            .iter()
            .any(|pkt| pkt.len() >= 40 && pkt[40..] == fwd_payload);
        if fwd_found {
            fwd_delivered += 1;
        } else if fwd_missing.len() < 20 {
            fwd_missing.push((src, dst));
        }

        let rev_found = delivered_per_node[src]
            .iter()
            .any(|pkt| pkt.len() >= 40 && pkt[40..] == rev_payload);
        if rev_found {
            rev_delivered += 1;
        } else if rev_missing.len() < 20 {
            rev_missing.push((src, dst));
        }
    }

    // === Phase 5: Final session state ===

    let mut total_established = 0usize;
    let mut total_responding = 0usize;
    let mut total_initiating = 0usize;
    let mut fully_established_nodes = 0usize;

    for tn in &nodes {
        let mut all_est = true;
        for (_, entry) in tn.node.sessions.iter() {
            if entry.is_established() {
                total_established += 1;
            } else if entry.is_awaiting_msg3() {
                total_responding += 1;
                all_est = false;
            } else {
                total_initiating += 1;
                all_est = false;
            }
        }
        if tn.node.session_count() > 0 && all_est {
            fully_established_nodes += 1;
        }
    }

    let session_counts: Vec<usize> = nodes.iter().map(|tn| tn.node.session_count()).collect();
    let total_sessions: usize = session_counts.iter().sum();
    let min_sessions = *session_counts.iter().min().unwrap();
    let max_sessions = *session_counts.iter().max().unwrap();

    // === Phase 6: Link and routing statistics ===

    // Link stats delta: packets sent during data phase
    let mut data_link_pkts_sent: u64 = 0;
    let mut total_link_pkts_sent: u64 = 0;
    let mut total_link_pkts_recv: u64 = 0;
    let mut total_link_bytes_sent: u64 = 0;
    let mut total_link_bytes_recv: u64 = 0;

    for (i, tn) in nodes.iter().enumerate() {
        for peer in tn.node.peers() {
            let stats = peer.link_stats();
            // Delta for this peer since before data phase
            let before = link_pkts_sent_before[i]
                .iter()
                .find(|(addr, _)| addr == peer.node_addr())
                .map(|(_, pkts)| *pkts)
                .unwrap_or(0);
            data_link_pkts_sent += stats.packets_sent.saturating_sub(before);

            // Totals (cumulative since node creation)
            total_link_pkts_sent += stats.packets_sent;
            total_link_pkts_recv += stats.packets_recv;
            total_link_bytes_sent += stats.bytes_sent;
            total_link_bytes_recv += stats.bytes_recv;
        }
    }

    // Estimate average hop count from link packet overhead.
    // Each data datagram traverses N link hops, each producing 1 link send.
    // We sent 200 datagrams total (100 forward + 100 reverse).
    let total_data_datagrams = (send_forward_ok + send_reverse_ok) as u64;
    let avg_hops = if total_data_datagrams > 0 {
        data_link_pkts_sent as f64 / total_data_datagrams as f64
    } else {
        0.0
    };

    // Coord cache stats
    let coord_cache_sizes: Vec<usize> =
        nodes.iter().map(|tn| tn.node.coord_cache().len()).collect();
    let total_coord_entries: usize = coord_cache_sizes.iter().sum();
    let min_coord = *coord_cache_sizes.iter().min().unwrap();
    let max_coord = *coord_cache_sizes.iter().max().unwrap();

    // === Report ===

    eprintln!("\n  === Session 100-Node Test ===");
    eprintln!(
        "  Topology: {} nodes, {} edges (seed {})",
        NUM_NODES,
        edges.len(),
        SEED
    );
    eprintln!(
        "  Session pairs: {} (1 outbound per node, random target)",
        session_pairs.len()
    );

    eprintln!("\n  --- Handshake ---");
    eprintln!(
        "  Initiator established: {}/{}",
        session_pairs.len(),
        session_pairs.len()
    );

    eprintln!("\n  --- Data Transfer ---");
    eprintln!(
        "  Forward (initiator->responder): {} sent, {} errors",
        send_forward_ok, send_forward_err
    );
    eprintln!(
        "  Reverse (responder->initiator): {} sent, {} errors",
        send_reverse_ok, send_reverse_err
    );
    eprintln!(
        "  TUN delivery: {} total ({} expected)",
        total_delivered,
        send_forward_ok + send_reverse_ok
    );
    eprintln!(
        "  Forward delivered: {}/{} | Reverse delivered: {}/{}",
        fwd_delivered, send_forward_ok, rev_delivered, send_reverse_ok
    );

    eprintln!("\n  --- Final Session State ---");
    eprintln!(
        "  Entries: {} total ({} established, {} responding, {} initiating)",
        total_sessions, total_established, total_responding, total_initiating
    );
    eprintln!(
        "  Per node: min={} max={} avg={:.1}",
        min_sessions,
        max_sessions,
        total_sessions as f64 / NUM_NODES as f64
    );
    eprintln!(
        "  All-established nodes: {}/{}",
        fully_established_nodes, NUM_NODES
    );

    eprintln!("\n  --- Routing ---");
    eprintln!(
        "  Data-phase link hops: {} ({:.1} avg hops/datagram over {} datagrams)",
        data_link_pkts_sent, avg_hops, total_data_datagrams
    );
    eprintln!(
        "  Lifetime link totals: {} pkts sent, {} pkts recv, {:.1} KB sent, {:.1} KB recv",
        total_link_pkts_sent,
        total_link_pkts_recv,
        total_link_bytes_sent as f64 / 1024.0,
        total_link_bytes_recv as f64 / 1024.0
    );
    eprintln!(
        "  Coord cache: total={} min={} max={} avg={:.1}",
        total_coord_entries,
        min_coord,
        max_coord,
        total_coord_entries as f64 / NUM_NODES as f64
    );

    eprintln!("\n  --- Timing ---");
    eprintln!(
        "  Setup: {:.1}s | Handshake: {:.1}s | Data: {:.1}s | Total: {:.1}s",
        setup_time.as_secs_f64(),
        session_time.as_secs_f64(),
        data_time.as_secs_f64(),
        start.elapsed().as_secs_f64()
    );

    if !fwd_missing.is_empty() {
        eprintln!(
            "\n  First {} undelivered forward datagrams:",
            fwd_missing.len()
        );
        for &(src, dst) in &fwd_missing {
            eprintln!("    node {} -> node {}", src, dst);
        }
    }
    if !rev_missing.is_empty() {
        eprintln!(
            "\n  First {} undelivered reverse datagrams:",
            rev_missing.len()
        );
        for &(src, dst) in &rev_missing {
            eprintln!("    node {} <- node {}", src, dst);
        }
    }

    // === Assertions ===

    assert_eq!(send_forward_err, 0, "All forward sends should succeed");
    assert_eq!(
        send_reverse_err, 0,
        "All reverse sends should succeed (responder Established after XK msg3)"
    );
    assert_eq!(
        fwd_delivered, send_forward_ok,
        "All forward datagrams should be delivered to responder TUN"
    );
    assert_eq!(
        rev_delivered, send_reverse_ok,
        "All reverse datagrams should be delivered to initiator TUN"
    );
    assert_eq!(
        total_established, total_sessions,
        "All {} session entries should be Established, \
         but {} responding, {} initiating",
        total_sessions, total_responding, total_initiating
    );

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Data plane integration tests: TUN → session → link → TUN
// ============================================================================

/// Build a minimal valid IPv6 packet with given source and destination addresses.
pub(super) fn build_ipv6_packet(
    src: &fips_core::identity::Ipv6Address,
    dst: &fips_core::identity::Ipv6Address,
    payload: &[u8],
) -> Vec<u8> {
    let payload_len = payload.len() as u16;
    let mut packet = vec![0u8; 40 + payload.len()];
    // Version (6) + traffic class high nibble
    packet[0] = 0x60;
    // Payload length (u16 BE)
    packet[4] = (payload_len >> 8) as u8;
    packet[5] = (payload_len & 0xff) as u8;
    // Next header: 59 = No Next Header
    packet[6] = 59;
    // Hop limit
    packet[7] = 64;
    // Source address (bytes 8-23)
    packet[8..24].copy_from_slice(src.as_bytes());
    // Destination address (bytes 24-39)
    packet[24..40].copy_from_slice(dst.as_bytes());
    // Payload
    packet[40..].copy_from_slice(payload);
    packet
}

#[test]
fn test_identity_cache_populated_on_promote() {
    use crate::proto::fmp::PromotionResult;

    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let link_id = LinkId::new(1);

    let peer_identity = seed_completed_connection(&mut node, link_id, transport_id, 1000);

    // Promote
    let result = node
        .install_handshake(link_id, peer_identity, 2000)
        .unwrap();
    assert!(matches!(result, PromotionResult::Promoted(_)));

    // Identity cache should contain the peer
    let peer_addr = *peer_identity.node_addr();
    let prefix = peer_addr.prefix();
    let cached = node.lookup_by_fips_prefix(&prefix);
    assert!(
        cached.is_some(),
        "Identity cache should contain promoted peer"
    );
    let (cached_addr, cached_pk) = cached.unwrap();
    assert_eq!(cached_addr, peer_addr);
    assert_eq!(cached_pk, peer_identity.pubkey_full());
}

#[tokio::test]
async fn test_tun_outbound_established_session() {
    // Two directly connected nodes, session established.
    // Inject IPv6 packet via handle_tun_outbound on Node 0,
    // verify plaintext arrives at Node 1's tun_tx.
    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    let src_fips = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst_fips = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);

    // Establish session (XK: 3 messages — Setup, Ack, Msg3)
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await; // Setup → Node 1
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await; // Ack → Node 0, Node 0 sends Msg3
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await; // Msg3 → Node 1

    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_established()
    );

    // Install TUN receiver on Node 1
    let (tun_tx, tun_rx) = std::sync::mpsc::channel();
    nodes[1].node.install_tun(tun_tx);

    // Build and inject an IPv6 packet
    let test_payload = b"data-plane-test-12345";
    let ipv6_packet = build_ipv6_packet(&src_fips, &dst_fips, test_payload);

    nodes[0].node.handle_tun_outbound(ipv6_packet.clone()).await;

    // Process packets: encrypted data → Node 1
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    // Verify plaintext arrived at Node 1's TUN
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert_eq!(delivered.len(), 1, "Exactly one packet should be delivered");
    assert_eq!(
        delivered[0], ipv6_packet,
        "Delivered packet should match original"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A—B—C with an established A→C session, then the route to C lost the way
/// a link change loses it: A's coordinates for C are flushed while both ends
/// keep the session. With `evict_identity`, A's identity entry for C goes
/// too, as a bounded cache can drop it on a long-lived session; a lookup's
/// answer is verified against it, so the relookup has to restore it from the
/// session. Returns the nodes and C's address.
pub(super) async fn session_with_its_route_lost(evict_identity: bool) -> (Vec<TestNode>, NodeAddr) {
    let edges = vec![(0, 1), (1, 2)];
    let mut nodes = run_tree_test(3, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node2_addr = *nodes[2].node.node_addr();
    let node2_pubkey = nodes[2].node.identity().pubkey_full();
    nodes[0]
        .node
        .initiate_session(node2_addr, node2_pubkey)
        .await
        .unwrap();
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    assert!(
        nodes[0]
            .node
            .get_session(&node2_addr)
            .is_some_and(|s| s.is_established()),
        "session established before the route is lost"
    );

    nodes[0].node.coord_cache.remove(&node2_addr);
    if evict_identity {
        let prefix = node2_addr.prefix();
        nodes[0].node.identity_cache.remove(&prefix);
        assert!(!nodes[0].node.has_cached_identity(&node2_addr));
    }
    assert!(
        nodes[0].node.find_next_hop(&node2_addr).is_none(),
        "no route to C without its coordinates"
    );
    (nodes, node2_addr)
}

/// A TUN packet on a session that lost its route starts a lookup instead of
/// failing until the session idles out, and the session carries the next
/// packet once the route is back.
#[tokio::test]
async fn a_tun_send_on_a_session_that_lost_its_route_looks_the_route_up_again() {
    // The TUN path maps the packet's address to C through the identity
    // cache before it reaches the session, so the entry stays.
    let (mut nodes, node2_addr) = session_with_its_route_lost(false).await;
    let node0_addr = *nodes[0].node.node_addr();
    let (_tun_outbound, tun_rx) = nodes[2].node.enable_app_owned_tun();
    let src = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst = fips_core::identity::Ipv6Address::from_node_addr(&node2_addr);

    // This packet finds no route; it is held behind the lookup it starts.
    nodes[0]
        .node
        .handle_tun_outbound(build_ipv6_packet(&src, &dst, b"lost"))
        .await;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    assert!(
        nodes[0].node.find_next_hop(&node2_addr).is_some(),
        "the lookup restored a route to C"
    );

    let packet = build_ipv6_packet(&src, &dst, b"after the route returned");
    nodes[0].node.handle_tun_outbound(packet.clone()).await;
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert!(
        delivered.contains(&packet),
        "the packet after the lookup reaches C on the existing session"
    );

    cleanup_nodes(&mut nodes).await;
}

/// The native datagram API's send on a session that lost its route starts a
/// lookup the same way, and restores C's evicted identity from the session so
/// the lookup's answer can be verified.
#[tokio::test]
async fn a_native_send_on_a_session_that_lost_its_route_looks_the_route_up_again() {
    let (mut nodes, node2_addr) = session_with_its_route_lost(true).await;
    let key = crate::native::registry::FlowKey {
        peer: node2_addr,
        remote: 7000,
        local: 7001,
    };
    let node2_xonly = nodes[2].node.identity().pubkey();

    nodes[0]
        .node
        .handle_native_outbound(key, node2_xonly, b"lost".to_vec())
        .await;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    assert!(
        nodes[0].node.find_next_hop(&node2_addr).is_some(),
        "the lookup restored a route to C"
    );
    assert!(
        nodes[0]
            .node
            .get_session(&node2_addr)
            .is_some_and(|s| s.is_established()),
        "the existing session is still the one in place"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A completed rekey cutover must not break the data plane: an encrypted
/// datagram sent after the K-bit cutover decodes on the new session, and the
/// peer is not spuriously torn down.
///
/// This is the wire-continuity half of the rekey property the Docker `rekey`
/// suites exercised. The rekey timing and choreography decision itself lives in
/// the sans-IO cores and is covered exhaustively there
/// (`proto/fsp/tests/core.rs`, `proto/fmp/tests/core.rs`); this drives a real
/// IK rekey handshake over the loopback transport so the AEAD continuity across
/// the cutover is asserted end to end.
///
/// Deterministic, no wall-clock wait: `rekey.after_messages = 1` makes the
/// first sent datagram cross the initiator's trigger, and both sessions are
/// backdated past the responder's 30s rekey-acceptance gate.
#[tokio::test]
async fn rekey_cutover_preserves_data_plane() {
    // node 0 rekeys on the message counter; time never triggers it.
    let mut cfg0 = crate::config::Config::new();
    cfg0.node.rekey.after_messages = 1;
    cfg0.node.rekey.after_secs = u64::MAX;
    let cfg1 = crate::config::Config::new();

    let mut nodes = vec![
        make_test_node_with_config(cfg0, 1280).await,
        make_test_node_with_config(cfg1, 1280).await,
    ];

    // FMP peering + FSP session between the two loopback nodes.
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    assert!(nodes[0].node.get_peer(&node1_addr).is_some());
    assert!(nodes[1].node.get_peer(&node0_addr).is_some());
    populate_all_coord_caches(&mut nodes);

    let node1_pubkey = nodes[1].node.identity().pubkey_full();
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .unwrap();
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(&mut nodes).await;
    }
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_established(),
        "session established"
    );

    // node 1's TUN receiver observes decoded plaintext.
    let (tun_tx, tun_rx) = std::sync::mpsc::channel();
    nodes[1].node.install_tun(tun_tx);
    let src_fips = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst_fips = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);

    // Baseline: data decodes on the original session, and this send bumps the
    // counter across the rekey trigger.
    let pre = build_ipv6_packet(&src_fips, &dst_fips, b"pre-rekey-payload");
    nodes[0].node.handle_tun_outbound(pre.clone()).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    process_available_packets(&mut nodes).await;
    let pre_delivered: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert_eq!(
        pre_delivered,
        vec![pre.clone()],
        "baseline datagram must decode before the rekey"
    );

    let idx_before = nodes[0].node.get_peer(&node1_addr).unwrap().our_index();

    // Age both sessions past the responder's 30s rekey-acceptance gate so the
    // rekey msg1 is treated as a rekey rather than a fresh connection.
    nodes[0]
        .node
        .get_peer_mut(&node1_addr)
        .unwrap()
        .test_backdate_session_established(Duration::from_secs(31));
    nodes[1]
        .node
        .get_peer_mut(&node0_addr)
        .unwrap()
        .test_backdate_session_established(Duration::from_secs(31));

    // Drive the real rekey handshake (msg1/msg2/msg3 over loopback) to cutover.
    for _ in 0..6 {
        nodes[0].node.poll_link_rekeys().await;
        nodes[1].node.poll_link_rekeys().await;
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            process_available_packets(&mut nodes).await;
        }
    }

    // The cutover actually happened: node 0's live session index changed and no
    // rekey is left dangling. Guards against a vacuous pass where the rekey
    // never fired.
    let idx_after = nodes[0].node.get_peer(&node1_addr).unwrap().our_index();
    assert_ne!(
        idx_after, idx_before,
        "rekey must cut the live session over to a new index"
    );
    assert!(
        !nodes[0]
            .node
            .get_peer(&node1_addr)
            .unwrap()
            .rekey_in_progress(),
        "rekey must have completed, not left in progress"
    );

    // Continuity: a datagram sent after the cutover decodes on the NEW session.
    let post = build_ipv6_packet(&src_fips, &dst_fips, b"post-rekey-payload");
    nodes[0].node.handle_tun_outbound(post.clone()).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    process_available_packets(&mut nodes).await;
    let post_delivered: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert_eq!(
        post_delivered,
        vec![post.clone()],
        "datagram sent after the cutover must decode on the new session"
    );

    // No spurious teardown across the rekey.
    assert!(
        nodes[0].node.get_peer(&node1_addr).is_some(),
        "peer must survive the rekey"
    );
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_established(),
        "session must remain established after the rekey"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A two-node pair with an FSP session over an FMP link whose link sessions
/// have been aged, with a TUN receiver on each node. Built by
/// [`aged_link_pair`].
pub(super) struct AgedLinkPair {
    pub(super) nodes: Vec<TestNode>,
    pub(super) node0_addr: NodeAddr,
    pub(super) node1_addr: NodeAddr,
    pub(super) fips0: fips_core::identity::Ipv6Address,
    pub(super) fips1: fips_core::identity::Ipv6Address,
    pub(super) tun0_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    pub(super) tun1_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    /// The framed link-setup msg1 node 0 sent node 1, as node 1 received it.
    pub(super) setup_msg1: Vec<u8>,
}

/// Build a two-node pair from `cfg0` and `cfg1`, peer node 0 to node 1 over
/// FMP, keeping a copy of node 0's link-setup msg1, open an FSP session from
/// node 0, show that both directions decode, then backdate both link
/// sessions by `age`.
pub(super) async fn aged_link_pair(
    cfg0: crate::config::Config,
    cfg1: crate::config::Config,
    age: Duration,
) -> AgedLinkPair {
    let mut nodes = vec![
        make_test_node_with_config(cfg0, 1280).await,
        make_test_node_with_config(cfg1, 1280).await,
    ];

    // FMP peering + FSP session between the two loopback nodes.
    initiate_handshake(&mut nodes, 0, 1).await;
    let msg1 = nodes[1]
        .packet_rx
        .try_recv()
        .expect("node 0's link-setup msg1 must be queued at node 1");
    let setup_msg1 = msg1.data.clone();
    nodes[1].node.handle_msg1(msg1).await;
    drain_all_packets(&mut nodes, false).await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    assert!(nodes[0].node.get_peer(&node1_addr).is_some());
    assert!(nodes[1].node.get_peer(&node0_addr).is_some());
    populate_all_coord_caches(&mut nodes);

    let node1_pubkey = nodes[1].node.identity().pubkey_full();
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .unwrap();
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(&mut nodes).await;
    }
    for (i, remote) in [(0, node1_addr), (1, node0_addr)] {
        assert!(
            nodes[i]
                .node
                .get_session(&remote)
                .is_some_and(|s| s.is_established()),
            "node {i} session established"
        );
    }

    // Each node's TUN receiver observes the plaintext the other one sent.
    let (tun0_tx, tun0_rx) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tun0_tx);
    let (tun1_tx, tun1_rx) = std::sync::mpsc::channel();
    nodes[1].node.install_tun(tun1_tx);
    let fips0 = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let fips1 = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);

    // Baseline: both directions decode before the caller's scenario, so a
    // later failure is the scenario's and not the harness's.
    let pre_fwd = build_ipv6_packet(&fips0, &fips1, b"pre-rekey 0 to 1");
    let pre_rev = build_ipv6_packet(&fips1, &fips0, b"pre-rekey 1 to 0");
    nodes[0].node.handle_tun_outbound(pre_fwd.clone()).await;
    nodes[1].node.handle_tun_outbound(pre_rev.clone()).await;
    pump_until_quiet(&mut nodes).await;
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun1_rx.try_recv().ok()).collect();
    assert_eq!(got, vec![pre_fwd], "baseline node 0 to node 1 must decode");
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun0_rx.try_recv().ok()).collect();
    assert_eq!(got, vec![pre_rev], "baseline node 1 to node 0 must decode");

    // Age both link sessions.
    nodes[0]
        .node
        .get_peer_mut(&node1_addr)
        .unwrap()
        .test_backdate_session_established(age);
    nodes[1]
        .node
        .get_peer_mut(&node0_addr)
        .unwrap()
        .test_backdate_session_established(age);

    AgedLinkPair {
        nodes,
        node0_addr,
        node1_addr,
        fips0,
        fips1,
        tun0_rx,
        tun1_rx,
        setup_msg1,
    }
}

/// A two-node pair caught mid FMP rekey, with node 1's msg2 held back from
/// node 0. Built by [`rekey_pair_with_held_msg2`] or [`held_msg2_pair`].
pub(super) struct HeldMsg2Pair {
    pub(super) nodes: Vec<TestNode>,
    pub(super) node0_addr: NodeAddr,
    pub(super) node1_addr: NodeAddr,
    pub(super) fips0: fips_core::identity::Ipv6Address,
    pub(super) fips1: fips_core::identity::Ipv6Address,
    pub(super) tun0_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    pub(super) tun1_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    pub(super) node0_idx_before: Option<fips_core::utils::index::SessionIndex>,
    pub(super) node1_idx_before: Option<fips_core::utils::index::SessionIndex>,
    pub(super) rekey_idx: fips_core::utils::index::SessionIndex,
    pub(super) held_msg2: crate::transport::ReceivedPacket,
}

/// Build a two-node pair with an FSP session, age both link sessions past
/// both rekey gates, start node 0's FMP rekey, deliver its msg1 to node 1
/// only, and pull node 1's real msg2 out of node 0's queue.
///
/// node 0 rekeys on time and node 1 only ever responds, so node 1 holds the
/// new session it committed at msg1 and node 0 is mid-cycle when this
/// returns. Both directions are shown to decode before the rekey, so a later
/// delivery failure is the rekey's and not the harness's.
pub(super) async fn rekey_pair_with_held_msg2() -> HeldMsg2Pair {
    held_pair(None).await
}

/// [`rekey_pair_with_held_msg2`] with `node.path.enabled` set to `multipath`
/// on both nodes.
pub(super) async fn held_msg2_pair(multipath: bool) -> HeldMsg2Pair {
    held_pair(Some(multipath)).await
}

/// [`rekey_pair_with_held_msg2`], with `node.path.enabled` set on both nodes
/// when `multipath` names a setting and left at its default when not.
async fn held_pair(multipath: Option<bool>) -> HeldMsg2Pair {
    use crate::proto::fmp::wire::{CommonPrefix, PHASE_MSG2};
    use crate::transport::ReceivedPacket;

    const REKEY_AFTER_SECS: u64 = 60;

    // node 0 rekeys on time; node 1 only ever responds.
    let mut cfg0 = crate::config::Config::new();
    cfg0.node.rekey.after_secs = REKEY_AFTER_SECS;
    cfg0.node.rekey.after_messages = u64::MAX;
    let mut cfg1 = crate::config::Config::new();
    cfg1.node.rekey.after_secs = u64::MAX;
    cfg1.node.rekey.after_messages = u64::MAX;
    if let Some(enabled) = multipath {
        cfg0.node.path.enabled = enabled;
        cfg1.node.path.enabled = enabled;
    }

    // Age both sessions past both rekey gates: node 0's jittered time trigger,
    // and node 1's 30 s floor below which a msg1 is a duplicate, not a rekey.
    let age = Duration::from_secs(REKEY_AFTER_SECS + crate::node::REKEY_JITTER_SECS as u64 + 1);
    let AgedLinkPair {
        mut nodes,
        node0_addr,
        node1_addr,
        fips0,
        fips1,
        tun0_rx,
        tun1_rx,
        ..
    } = aged_link_pair(cfg0, cfg1, age).await;
    let node0_idx_before = nodes[0].node.get_peer(&node1_addr).unwrap().our_index();
    let node1_idx_before = nodes[1].node.get_peer(&node0_addr).unwrap().our_index();

    // node 0 starts the rekey; its msg1 lands in node 1's queue.
    nodes[0].node.poll_link_rekeys().await;
    let rekey_idx = nodes[0]
        .node
        .get_peer(&node1_addr)
        .unwrap()
        .rekey_our_index()
        .expect("node 0 must have started a rekey");

    // Deliver the msg1 to node 1 only. node 1 answers as the rekey responder
    // and commits its new session at once.
    assert_eq!(
        process_available_packets(&mut nodes[1..]).await,
        1,
        "node 1 must have exactly node 0's rekey msg1 queued"
    );
    assert!(
        nodes[1]
            .node
            .get_peer(&node0_addr)
            .unwrap()
            .pending_new_session()
            .is_some(),
        "node 1 must answer the msg1 as a rekey and hold its new session"
    );

    // Hold node 1's real msg2 back.
    let mut held: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok()).collect();
    assert_eq!(held.len(), 1, "node 0 must have only node 1's msg2 queued");
    let held_msg2 = held.remove(0);
    assert_eq!(
        CommonPrefix::parse(&held_msg2.data).map(|p| p.phase),
        Some(PHASE_MSG2),
        "the held packet must be node 1's msg2"
    );

    HeldMsg2Pair {
        nodes,
        node0_addr,
        node1_addr,
        fips0,
        fips1,
        tun0_rx,
        tun1_rx,
        node0_idx_before,
        node1_idx_before,
        rekey_idx,
        held_msg2,
    }
}

/// Deliver queued packets between the nodes until a round moves none, for at
/// most 50 rounds of 10 ms.
pub(super) async fn pump_until_quiet(nodes: &mut [TestNode]) {
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        if process_available_packets(nodes).await == 0 {
            break;
        }
    }
}

/// Drive node 0's rekey msg1 resend ladder on the thread's monotonic clock:
/// at the default settings, resends at +1, +3, +7 and +15 s from the first
/// copy. Each resend is delivered to node 1, and every msg2 node 1 sends
/// back is lost. Returns the number of msg2s lost. The attempt ends at
/// +30 s, which the caller runs.
async fn walk_ladder_losing_msg2s(nodes: &mut [TestNode]) -> usize {
    use crate::proto::fmp::wire::{CommonPrefix, PHASE_MSG2};

    let mut lost = 0;
    let mut at = 0;
    for offset_s in [1u64, 3, 7, 15] {
        crate::time::advance(Duration::from_secs(offset_s - at));
        at = offset_s;
        nodes[0].node.poll_link_rekeys().await;
        process_available_packets(&mut nodes[1..]).await;
        while let Ok(packet) = nodes[0].packet_rx.try_recv() {
            assert_eq!(
                CommonPrefix::parse(&packet.data).map(|p| p.phase),
                Some(PHASE_MSG2),
                "only node 1's msg2s may be queued at node 0 during the ladder"
            );
            lost += 1;
        }
        pump_until_quiet(nodes).await;
    }
    lost
}

/// A forged rekey msg2 that carries the initiator's live rekey index must not
/// split the link.
///
/// An on-path observer sees the rekey msg1 go out, reads the initiator's
/// cleartext rekey index from it, and delivers a msg2 of the right size under
/// that index ahead of the responder's real reply. Under IK the forgery cannot
/// authenticate: only the responder's static key produces a msg2 the initiator
/// can read. The IK responder committed its new session as pending when it
/// answered msg1 and promotes it on the initiator's first new-epoch frame, so
/// the initiator must complete the cycle on the real msg2 for either direction
/// to survive.
///
/// Deterministic, no wall-clock wait: both sessions are backdated past node 0's
/// time trigger and node 1's rekey-acceptance floor, node 1 never initiates,
/// and every handshake message is delivered by hand.
#[tokio::test]
async fn forged_rekey_msg2_does_not_split_the_link() {
    use crate::proto::fmp::wire::build_msg2;
    use crate::transport::ReceivedPacket;
    use fips_core::noise::HANDSHAKE_MSG2_SIZE;
    use fips_core::utils::index::SessionIndex;

    let HeldMsg2Pair {
        mut nodes,
        node0_addr,
        node1_addr,
        fips0,
        fips1,
        tun0_rx,
        tun1_rx,
        node0_idx_before,
        node1_idx_before,
        rekey_idx,
        held_msg2: real_msg2,
    } = rekey_pair_with_held_msg2().await;

    // The forgery: a well-formed header naming node 0's live rekey index, a
    // valid curve point as the ephemeral so the read gets as far as mixing it
    // into the handshake, and an epoch ciphertext that cannot authenticate.
    // The source is node 1's address, as a spoofed UDP source would be.
    let mut forged_noise = Identity::generate().pubkey_full().serialize().to_vec();
    forged_noise.resize(HANDSHAKE_MSG2_SIZE, 0xA5);
    let forged = ReceivedPacket::new(
        nodes[0].transport_id,
        nodes[1].addr.clone(),
        build_msg2(SessionIndex::new(0x5EED_F00D), rekey_idx, &forged_noise),
    );
    nodes[0].node.handle_msg2(forged).await;

    // Release the real msg2, then run one rekey tick on each node.
    nodes[0].node.handle_msg2(real_msg2).await;
    nodes[0].node.poll_link_rekeys().await;
    nodes[1].node.poll_link_rekeys().await;
    pump_until_quiet(&mut nodes).await;

    let post_fwd = build_ipv6_packet(&fips0, &fips1, b"post-rekey 0 to 1");
    let post_rev = build_ipv6_packet(&fips1, &fips0, b"post-rekey 1 to 0");
    nodes[0].node.handle_tun_outbound(post_fwd.clone()).await;
    nodes[1].node.handle_tun_outbound(post_rev.clone()).await;
    pump_until_quiet(&mut nodes).await;

    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun1_rx.try_recv().ok()).collect();
    assert_eq!(
        got,
        vec![post_fwd],
        "node 0 to node 1 must decode after the forged msg2"
    );

    // node 1 promotes its pending session when node 0's first frame on the new
    // epoch authenticates against it. This is one of the two assertions that
    // tell the outcomes apart (see below), and it also rules out a pass in
    // which no rekey happened at all.
    assert_ne!(
        nodes[1].node.get_peer(&node0_addr).unwrap().our_index(),
        node1_idx_before,
        "node 1 must have promoted its pending session on node 0's first new-epoch frame"
    );

    // node 1 to node 0 must still decode, but it no longer tells the outcomes
    // apart: if node 0 lost the cycle to the forgery, node 1 never promotes and
    // both nodes stay on their original sessions, so this passes either way.
    // The promotion assertion above and node 0's cutover assertion below are
    // the ones that catch a lost cycle; keep both.
    let handshake = &nodes[0].node.stats().handshake;
    let (bad_state, unknown) = (handshake.bad_state, handshake.unknown_connection);
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun0_rx.try_recv().ok()).collect();
    assert_eq!(
        got,
        vec![post_rev],
        "node 1 to node 0 must decode after the forged msg2 \
         (node 0 handshake rejects: bad_state={bad_state}, unknown_connection={unknown})"
    );

    let peer = nodes[0].node.get_peer(&node1_addr).unwrap();
    assert_ne!(
        peer.our_index(),
        node0_idx_before,
        "node 0 must have completed the rekey on the real msg2 and cut over"
    );
    assert!(
        !peer.rekey_in_progress(),
        "node 0 must not be left mid-rekey"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A rekey msg2 lost in transit, with no attacker present, must not split the
/// link.
///
/// node 1 answers node 0's rekey msg1 and holds its new session as pending.
/// node 1's msg2 never arrives, so node 0 never shows it holds the new keys,
/// and node 1's own rekey tick must not cut over to them. node 0 walks its
/// whole msg1 resend ladder, each resend's msg2 lost too, and re-fires after
/// the abandon; node 1 answers each resend with the msg2 it already sent and
/// refuses the re-fired msg1 while it holds the pending. Data must flow both
/// ways on the original sessions throughout. The assertion that tells the
/// outcomes apart is node 1 to node 0: a node 1 that cut over would seal to
/// the rekey index node 0 abandoned.
///
/// What this does not model: the tick loop and the link-dead reap are not
/// driven, only the rekey tick and the resend function, each called by hand.
/// The resend ladder runs on a synthetic millisecond clock, while node 1's
/// pending install time is a real `Instant`, so node 1 is still inside its
/// hold when the ladder ends. The retirement of the pending and the rekey that
/// completes after it are covered by
/// `a_responder_retires_an_unadopted_rekey_and_the_next_rekey_completes`.
#[tokio::test]
async fn dropped_rekey_msg2_does_not_split_the_link() {
    let HeldMsg2Pair {
        mut nodes,
        node0_addr,
        node1_addr,
        fips0,
        fips1,
        tun0_rx,
        tun1_rx,
        node1_idx_before,
        held_msg2,
        ..
    } = rekey_pair_with_held_msg2().await;

    // The msg2 is lost. The helper already asserted it was a msg2 frame, so
    // this drop is of the real reply.
    drop(held_msg2);

    // node 1 answered the rekey, so its tick must not commit to the new keys:
    // node 0 has not shown it holds them.
    nodes[1].node.poll_link_rekeys().await;
    let node1_peer = nodes[1].node.get_peer(&node0_addr).unwrap();
    assert_eq!(
        node1_peer.our_index(),
        node1_idx_before,
        "node 1 must not cut over to a session node 0 has not adopted"
    );
    let first_pending = node1_peer
        .pending_our_index()
        .expect("node 1 must still hold the session it answered with");
    let node1_rejects_before = nodes[1].node.stats().handshake.rekey_pending;

    assert_eq!(
        walk_ladder_losing_msg2s(&mut nodes).await,
        4,
        "node 1 must answer each of node 0's four resends"
    );
    let first_attempt = nodes[0]
        .node
        .get_peer(&node1_addr)
        .unwrap()
        .rekey_our_index();

    // node 0 abandons the cycle at its deadline, 30 s after its first msg1,
    // and starts no other in the same poll.
    crate::time::advance(Duration::from_secs(15));
    nodes[0].node.poll_link_rekeys().await;
    assert!(
        !nodes[0]
            .node
            .get_peer(&node1_addr)
            .unwrap()
            .rekey_in_progress(),
        "node 0 must have abandoned the cycle at its deadline"
    );

    // Never dampened (it never received a msg1 from node 1), node 0 starts
    // a new one once the back-off of one tick plus up to 15 s has passed.
    crate::time::advance(Duration::from_secs(16));
    nodes[0].node.poll_link_rekeys().await;
    let second_attempt = nodes[0]
        .node
        .get_peer(&node1_addr)
        .unwrap()
        .rekey_our_index();
    assert!(
        first_attempt.is_some() && second_attempt.is_some() && second_attempt != first_attempt,
        "node 0 must have started another attempt after the back-off"
    );
    pump_until_quiet(&mut nodes).await;
    nodes[0].node.poll_link_rekeys().await;
    nodes[1].node.poll_link_rekeys().await;
    pump_until_quiet(&mut nodes).await;
    assert_eq!(
        nodes[1].node.stats().handshake.rekey_pending - node1_rejects_before,
        1,
        "node 1 must refuse node 0's re-fired msg1 while it holds the pending"
    );
    assert_eq!(
        nodes[1]
            .node
            .get_peer(&node0_addr)
            .unwrap()
            .pending_our_index(),
        Some(first_pending),
        "node 1 must still hold the pending it answered node 0's first msg1 with"
    );

    let post_fwd = build_ipv6_packet(&fips0, &fips1, b"post-loss 0 to 1");
    let post_rev = build_ipv6_packet(&fips1, &fips0, b"post-loss 1 to 0");
    nodes[0].node.handle_tun_outbound(post_fwd.clone()).await;
    nodes[1].node.handle_tun_outbound(post_rev.clone()).await;
    pump_until_quiet(&mut nodes).await;

    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun1_rx.try_recv().ok()).collect();
    assert_eq!(
        got,
        vec![post_fwd],
        "node 0 to node 1 must decode after the lost msg2"
    );

    // The discriminating assertion. node 1 still seals on its original session,
    // to node 0's original index, which stays registered because node 0 never
    // cut over. It decodes only because node 1 held back: had node 1 cut over
    // on its own tick, it would seal to the rekey index node 0 abandoned.
    let handshake = &nodes[0].node.stats().handshake;
    let (bad_state, unknown) = (handshake.bad_state, handshake.unknown_connection);
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun0_rx.try_recv().ok()).collect();
    assert_eq!(
        got,
        vec![post_rev],
        "node 1 to node 0 must decode after the lost msg2 \
         (node 0 handshake rejects: bad_state={bad_state}, unknown_connection={unknown})"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A rekey responder whose msg2 was lost must not cut over on its own tick,
/// and must not answer the initiator's resent msg1 with the msg2 it stored at
/// startup.
///
/// A responder that cut over on its own tick reset its session age, so the
/// resent msg1 fell under the 30 s floor below which a msg1 is taken as a
/// duplicate of the startup one, and the responder resent its startup msg2,
/// addressed to the startup index the initiator no longer dispatches. Every
/// resend in the ladder met the same answer, and the rekey stalled until a
/// fresh handshake replaced the link.
///
/// Today the responder refuses the resent msg1 while it holds the pending and
/// sends no msg2 at all. A responder that instead resends the msg2 it answered
/// the rekey with is also correct, so the assertion admits a msg2 addressed to
/// the rekey index and refuses only one addressed anywhere else.
#[tokio::test]
async fn a_lost_rekey_msg2_is_not_followed_by_a_cutover_or_the_startup_msg2() {
    use crate::proto::fmp::wire::{CommonPrefix, Msg2Header, PHASE_MSG2};

    let HeldMsg2Pair {
        mut nodes,
        node0_addr,
        node1_idx_before,
        rekey_idx,
        held_msg2,
        ..
    } = rekey_pair_with_held_msg2().await;
    let startup_msg2 = nodes[1]
        .node
        .get_peer(&node0_addr)
        .unwrap()
        .handshake_msg2()
        .map(|m| m.to_vec());

    // The msg2 is lost, and node 1's rekey tick runs before node 0 resends.
    drop(held_msg2);
    nodes[1].node.poll_link_rekeys().await;
    let node1_idx_after_tick = nodes[1].node.get_peer(&node0_addr).unwrap().our_index();

    // node 0's first msg1 resend, delivered to node 1 only.
    crate::time::advance(Duration::from_secs(1));
    nodes[0].node.poll_link_rekeys().await;
    assert_eq!(
        process_available_packets(&mut nodes[1..]).await,
        1,
        "node 1 must have exactly node 0's resent rekey msg1 queued"
    );

    let msg2s: Vec<Vec<u8>> = std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok())
        .filter(|p| CommonPrefix::parse(&p.data).map(|c| c.phase) == Some(PHASE_MSG2))
        .map(|p| p.data)
        .collect();
    for msg2 in &msg2s {
        let receiver = Msg2Header::parse(msg2).map(|h| h.receiver_idx);
        assert_eq!(
            receiver,
            Some(rekey_idx),
            "node 1 answered the resent rekey msg1 with a msg2 not addressed to the rekey \
             (it is the stored startup msg2: {})",
            startup_msg2.as_deref() == Some(msg2.as_slice())
        );
    }
    assert_eq!(
        node1_idx_after_tick, node1_idx_before,
        "node 1 must not cut over on its own tick to a session node 0 never adopted"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A rekey responder whose msg2 was lost holds the pending session it
/// answered with until the hold passes, then retires it: the pending slot and
/// its role are emptied, its index is unregistered and freed, and the current
/// session is untouched. The initiator, which gave its attempt up at its
/// deadline, sends its next attempt only once the hold has passed (an
/// earlier one would be refused); that attempt is answered and the rekey
/// completes, with node 1 promoted by node 0's first new-epoch frame and
/// data flowing both ways.
#[tokio::test]
async fn a_responder_retires_an_unadopted_rekey_and_the_next_rekey_completes() {
    use crate::node::handlers::rekey::link_params;

    let HeldMsg2Pair {
        mut nodes,
        node0_addr,
        node1_addr,
        fips0,
        fips1,
        tun0_rx,
        tun1_rx,
        node0_idx_before,
        node1_idx_before,
        held_msg2,
        ..
    } = rekey_pair_with_held_msg2().await;

    // 1. The msg2 is lost; node 1 holds the pending it answered with.
    drop(held_msg2);
    nodes[1].node.poll_link_rekeys().await;
    let node1_peer = nodes[1].node.get_peer(&node0_addr).unwrap();
    assert_eq!(
        node1_peer.our_index(),
        node1_idx_before,
        "node 1 must not cut over to a session node 0 has not adopted"
    );
    let pending_idx = node1_peer
        .pending_our_index()
        .expect("node 1 must still hold the session it answered with");

    // 2. node 0 walks its ladder to the abandon, losing node 1's answer to
    // every resend, and gives the attempt up at its deadline.
    walk_ladder_losing_msg2s(&mut nodes).await;
    crate::time::advance(Duration::from_secs(15));
    nodes[0].node.poll_link_rekeys().await;
    pump_until_quiet(&mut nodes).await;
    assert!(
        !nodes[0]
            .node
            .get_peer(&node1_addr)
            .unwrap()
            .rekey_in_progress(),
        "node 0 must have abandoned its rekey at its deadline"
    );
    assert!(
        nodes[1]
            .node
            .get_peer(&node0_addr)
            .unwrap()
            .pending_new_session()
            .is_some(),
        "node 1 must still hold its pending"
    );

    // 3. The hold passes.
    let hold = link_params(&nodes[1].node.config().node).config().hold;
    nodes[1]
        .node
        .get_peer_mut(&node0_addr)
        .unwrap()
        .backdate_pending(hold + Duration::from_secs(1));

    // 4. node 1's tick retires the pending.
    nodes[1].node.poll_link_rekeys().await;
    let node1_peer = nodes[1].node.get_peer(&node0_addr).unwrap();
    assert!(
        node1_peer.pending_new_session().is_none(),
        "node 1 must have retired the unadopted pending session"
    );
    assert_eq!(node1_peer.pending_role(), None);
    assert_eq!(
        node1_peer.our_index(),
        node1_idx_before,
        "retirement must leave node 1's current session alone"
    );
    assert!(
        !nodes[1]
            .node
            .peers
            .by_index()
            .contains_key(&pending_idx.as_u32()),
        "the retired pending index must be unregistered"
    );
    assert!(
        !nodes[1].node.peers.indices().is_allocated(pending_idx),
        "the retired pending index must be freed"
    );

    // 5. node 0's next attempt, after the back-off, carries a fresh msg1
    // that node 1 answers; node 0 reads the msg2.
    let pending0 = |nodes: &[TestNode]| {
        nodes[0]
            .node
            .get_peer(&node1_addr)
            .unwrap()
            .pending_new_session()
            .is_some()
    };
    let mut completed = false;
    for _ in 0..60 {
        crate::time::advance(Duration::from_secs(1));
        nodes[0].node.poll_link_rekeys().await;
        pump_until_quiet(&mut nodes).await;
        if pending0(&nodes) {
            completed = true;
            break;
        }
    }
    assert!(
        completed,
        "node 0 must complete its next rekey, after the abandon, on node 1's answer"
    );

    // 6. node 0 cuts over; node 1 holds until node 0's first new-epoch frame.
    nodes[0].node.poll_link_rekeys().await;
    nodes[1].node.poll_link_rekeys().await;
    pump_until_quiet(&mut nodes).await;

    let post_fwd = build_ipv6_packet(&fips0, &fips1, b"post-retire 0 to 1");
    let post_rev = build_ipv6_packet(&fips1, &fips0, b"post-retire 1 to 0");
    nodes[0].node.handle_tun_outbound(post_fwd.clone()).await;
    pump_until_quiet(&mut nodes).await;
    nodes[1].node.handle_tun_outbound(post_rev.clone()).await;
    pump_until_quiet(&mut nodes).await;

    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun1_rx.try_recv().ok()).collect();
    assert_eq!(
        got,
        vec![post_fwd],
        "node 0 to node 1 must decode after the retry"
    );
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun0_rx.try_recv().ok()).collect();
    assert_eq!(
        got,
        vec![post_rev],
        "node 1 to node 0 must decode after the retry"
    );
    assert_ne!(
        nodes[0].node.get_peer(&node1_addr).unwrap().our_index(),
        node0_idx_before,
        "node 0 must have cut over on the retried rekey"
    );
    assert_ne!(
        nodes[1].node.get_peer(&node0_addr).unwrap().our_index(),
        node1_idx_before,
        "node 1 must have promoted on node 0's first new-epoch frame"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A rekey responder whose msg2 was lost answers the initiator's resend of the
/// same msg1 with the msg2 it already sent, so the cycle completes one resend
/// interval after the loss rather than after the responder hold.
///
/// node 1 must not allocate or arm a second pending for the resend: the msg2
/// it repeats is bound to the pending it already holds, and node 0 reads that
/// msg2 to complete the handshake it started. The rekey then finishes as an
/// unbroken one would, with node 1 promoting on node 0's first new-epoch frame.
#[tokio::test]
async fn a_resent_rekey_msg1_draws_the_held_msg2_and_the_rekey_completes() {
    let HeldMsg2Pair {
        mut nodes,
        node0_addr,
        node1_addr,
        fips0,
        fips1,
        tun0_rx,
        tun1_rx,
        node0_idx_before,
        node1_idx_before,
        held_msg2,
        ..
    } = rekey_pair_with_held_msg2().await;

    // The msg2 is lost.
    let lost_msg2 = held_msg2.data.clone();
    drop(held_msg2);
    let pending_idx = nodes[1]
        .node
        .get_peer(&node0_addr)
        .unwrap()
        .pending_our_index()
        .expect("node 1 must hold the session it answered with");
    let node1_rejects_before = nodes[1].node.stats().handshake.bad_state;

    // node 0's first resend, at +1 s, reaches node 1 only.
    crate::time::advance(Duration::from_secs(1));
    nodes[0].node.poll_link_rekeys().await;
    assert_eq!(
        process_available_packets(&mut nodes[1..]).await,
        1,
        "node 1 must have exactly node 0's resent msg1 queued"
    );
    assert_eq!(
        nodes[1].node.stats().handshake.bad_state,
        node1_rejects_before,
        "node 1 must answer the resent msg1, not refuse it"
    );
    assert_eq!(
        nodes[1]
            .node
            .get_peer(&node0_addr)
            .unwrap()
            .pending_our_index(),
        Some(pending_idx),
        "node 1 must keep the pending it holds, not arm another"
    );

    // node 1's answer is the msg2 that was lost, byte for byte.
    let answered: Vec<_> = std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok()).collect();
    assert_eq!(answered.len(), 1, "node 0 must have one answer queued");
    assert_eq!(
        answered[0].data, lost_msg2,
        "node 1 must resend the msg2 it sent for this msg1"
    );
    nodes[0]
        .node
        .handle_msg2(answered.into_iter().next().unwrap())
        .await;
    assert!(
        nodes[0]
            .node
            .get_peer(&node1_addr)
            .unwrap()
            .pending_new_session()
            .is_some(),
        "node 0 must complete its rekey on the resent msg2"
    );

    // node 0 cuts over; node 1 promotes on node 0's first new-epoch frame.
    nodes[0].node.poll_link_rekeys().await;
    nodes[1].node.poll_link_rekeys().await;
    pump_until_quiet(&mut nodes).await;
    let post_fwd = build_ipv6_packet(&fips0, &fips1, b"post-resend 0 to 1");
    let post_rev = build_ipv6_packet(&fips1, &fips0, b"post-resend 1 to 0");
    nodes[0].node.handle_tun_outbound(post_fwd.clone()).await;
    pump_until_quiet(&mut nodes).await;
    nodes[1].node.handle_tun_outbound(post_rev.clone()).await;
    pump_until_quiet(&mut nodes).await;

    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun1_rx.try_recv().ok()).collect();
    assert_eq!(got, vec![post_fwd], "node 0 to node 1 must decode");
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun0_rx.try_recv().ok()).collect();
    assert_eq!(got, vec![post_rev], "node 1 to node 0 must decode");
    assert_ne!(
        nodes[0].node.get_peer(&node1_addr).unwrap().our_index(),
        node0_idx_before,
        "node 0 must have cut over"
    );
    let node1_peer = nodes[1].node.get_peer(&node0_addr).unwrap();
    assert_eq!(
        node1_peer.our_index(),
        Some(pending_idx),
        "node 1 must have promoted the pending it answered with"
    );
    assert_ne!(node1_peer.our_index(), node1_idx_before);

    cleanup_nodes(&mut nodes).await;
}

/// A copy of the msg1 that armed a responder's pending, arriving from an
/// address that is not the peer's current one but that maps to the peer's
/// link, draws the held msg2 only on the peer's established link. Nothing
/// goes back to the address the copy came from. A copy from an address that
/// does not map to the link is refused outright, while the link works.
///
/// A captured msg1 still authenticates as the peer when replayed, so the
/// responder cannot tell a replay from a resend; answering the datagram's
/// source would hand anyone who sends one a reflector.
#[tokio::test]
async fn a_held_rekey_msg2_is_resent_only_on_the_peers_established_link() {
    use crate::node::tests::spanning_tree::make_test_node;

    let HeldMsg2Pair {
        mut nodes,
        node0_addr,
        held_msg2,
        ..
    } = rekey_pair_with_held_msg2().await;
    let lost_msg2 = held_msg2.data.clone();
    drop(held_msg2);
    let mut third = vec![make_test_node().await];

    // Capture node 0's resend and deliver it to node 1 under the third node's
    // address, as a spoofed source would.
    crate::time::advance(Duration::from_secs(1));
    nodes[0].node.poll_link_rekeys().await;
    let mut msg1 = nodes[1]
        .packet_rx
        .try_recv()
        .expect("node 0's resent msg1 must be queued at node 1");
    msg1.remote_addr = third[0].addr.clone();
    let link = nodes[1].node.get_peer(&node0_addr).unwrap().link_id();
    let key = (nodes[1].transport_id, third[0].addr.clone());
    nodes[1]
        .node
        .peers
        .raw_links()
        .raw_index()
        .insert(key, link);
    nodes[1].node.handle_msg1(msg1).await;

    assert!(
        third[0].packet_rx.try_recv().is_err(),
        "nothing may be sent to the source of the copy"
    );
    let answered: Vec<_> = std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok()).collect();
    assert_eq!(
        answered.iter().map(|p| &p.data).collect::<Vec<_>>(),
        vec![&lost_msg2],
        "the held msg2 must go to node 0 on its established link"
    );
    assert!(
        nodes[1]
            .node
            .get_peer(&node0_addr)
            .unwrap()
            .pending_new_session()
            .is_some(),
        "node 1 must still hold its pending"
    );

    cleanup_nodes(&mut nodes).await;
    cleanup_nodes(&mut third).await;
}

/// A ReceiverReport about `highest` frames, as the link-layer message a peer
/// sends: the type byte followed by the body.
/// A ReceiverReport, encoded as a link message, claiming `highest` frames
/// received with nothing lost.
fn receiver_report_message(highest: u64) -> Vec<u8> {
    receiver_report(highest).encode()
}

/// A ReceiverReport claiming `highest` frames received with nothing lost.
fn receiver_report(highest: u64) -> crate::proto::mmp::ReceiverReport {
    crate::proto::mmp::ReceiverReport {
        highest_counter: highest,
        cumulative_packets_recv: highest,
        cumulative_bytes_recv: highest * 100,
        timestamp_echo: 0,
        dwell_time: 0,
        max_burst_loss: 0,
        mean_burst_loss: 0,
        jitter: 0,
        ecn_ce_count: 0,
        owd_trend: 0,
        burst_loss_count: 0,
        cumulative_reorder_count: 0,
        interval_packets_recv: highest as u32,
        interval_bytes_recv: (highest * 100) as u32,
    }
}

/// A link rekey initiator that has cut over keeps its new session's MMP state
/// free of frames the responder sealed on the old session.
///
/// node 0 cuts over and resets its MMP receiver and metrics. node 1 has not
/// yet seen a frame on the new epoch, so it still sends on the old session,
/// and node 0 decrypts those frames against its previous session during the
/// drain. Their payload is still delivered, but they describe the old
/// session: a data frame's counter must not become the new session's highest
/// counter, which would make every new-session frame count as a reorder, and
/// a ReceiverReport about node 0's old-session traffic must not become the
/// baseline later reports are judged against, which would reject every
/// new-session report as regressed. Once node 1 promotes, its frames and
/// reports on the new session are counted and accepted.
#[tokio::test]
async fn frames_on_the_previous_link_session_do_not_feed_the_new_sessions_mmp() {
    let HeldMsg2Pair {
        mut nodes,
        node0_addr,
        node1_addr,
        fips0,
        fips1,
        tun0_rx,
        tun1_rx,
        node0_idx_before,
        node1_idx_before,
        held_msg2,
        ..
    } = rekey_pair_with_held_msg2().await;

    // node 0 completes its rekey and cuts over on its own tick; nothing is
    // delivered to node 1, which stays on the old session.
    nodes[0].node.handle_msg2(held_msg2).await;
    nodes[0].node.poll_link_rekeys().await;
    let peer = nodes[0].node.get_peer(&node1_addr).unwrap();
    assert_ne!(peer.our_index(), node0_idx_before, "node 0 must cut over");
    let mmp = peer.mmp().expect("node 0 must run link MMP");
    assert_eq!(mmp.receiver.highest_counter(), 0, "the cutover resets MMP");
    assert_eq!(mmp.metrics.rr_counters(), None, "the cutover resets MMP");
    let reports_before = mmp.metrics.reports_seen();

    // node 1, still on the old session, sends data and then a report about
    // node 0's old-session traffic. Only node 0's queue is delivered.
    let old_rev = build_ipv6_packet(&fips1, &fips0, b"old session 1 to 0");
    nodes[1].node.handle_tun_outbound(old_rev.clone()).await;
    nodes[1]
        .node
        .send_encrypted_link_message(&node0_addr, &receiver_report_message(1_000))
        .await
        .unwrap();
    assert_eq!(
        nodes[1].node.get_peer(&node0_addr).unwrap().our_index(),
        node1_idx_before,
        "node 1 must still be on the old session"
    );
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(&mut nodes[..1]).await;
    }

    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun0_rx.try_recv().ok()).collect();
    assert_eq!(
        got,
        vec![old_rev],
        "an old-session frame's payload must still be delivered"
    );
    let mmp = nodes[0].node.get_peer(&node1_addr).unwrap().mmp().unwrap();
    assert_eq!(
        mmp.metrics.reports_seen(),
        reports_before,
        "an old-session ReceiverReport must not reach the new session's metrics"
    );
    assert_eq!(mmp.metrics.rr_counters(), None);
    assert_eq!(
        mmp.receiver.highest_counter(),
        0,
        "an old-session frame's counter must not become the new session's highest"
    );

    // node 0's first new-epoch frame promotes node 1; node 1's frames and
    // reports on the new session then feed node 0's MMP.
    let new_fwd = build_ipv6_packet(&fips0, &fips1, b"new session 0 to 1");
    nodes[0].node.handle_tun_outbound(new_fwd.clone()).await;
    pump_until_quiet(&mut nodes).await;
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun1_rx.try_recv().ok()).collect();
    assert_eq!(got, vec![new_fwd]);
    assert_ne!(
        nodes[1].node.get_peer(&node0_addr).unwrap().our_index(),
        node1_idx_before,
        "node 1 must promote on node 0's first new-epoch frame"
    );
    let new_rev = build_ipv6_packet(&fips1, &fips0, b"new session 1 to 0");
    nodes[1].node.handle_tun_outbound(new_rev.clone()).await;
    // A report about the new session's frames, which number at least one.
    let highest = super::paths::link_sent(&nodes[0].node, &node1_addr) - 1;
    nodes[1]
        .node
        .send_encrypted_link_message(&node0_addr, &receiver_report_message(highest))
        .await
        .unwrap();
    pump_until_quiet(&mut nodes).await;
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun0_rx.try_recv().ok()).collect();
    assert_eq!(got, vec![new_rev]);
    let mmp = nodes[0].node.get_peer(&node1_addr).unwrap().mmp().unwrap();
    assert!(
        mmp.receiver.highest_counter() > 0,
        "new-session frames must be counted"
    );
    assert_eq!(
        mmp.metrics.rr_counters().map(|(highest, _, _)| highest),
        Some(highest),
        "a new-session ReceiverReport must be accepted"
    );

    cleanup_nodes(&mut nodes).await;
}

/// The decrypt-worker path tells the sessions apart too. A frame the worker
/// decrypted under the previous session's index, bounced back after the
/// cutover, does not feed the new session's MMP; the same frame under the
/// current session's index does.
#[cfg(unix)]
#[tokio::test]
async fn a_worker_decrypted_frame_on_the_previous_link_session_does_not_feed_mmp() {
    use crate::node::decrypt_worker::DecryptFallback;

    let HeldMsg2Pair {
        mut nodes,
        node1_addr,
        node0_idx_before,
        held_msg2,
        ..
    } = rekey_pair_with_held_msg2().await;
    nodes[0].node.handle_msg2(held_msg2).await;
    nodes[0].node.poll_link_rekeys().await;
    let peer = nodes[0].node.get_peer(&node1_addr).unwrap();
    let previous_idx = peer.previous_our_index().expect("node 0 must be draining");
    assert_eq!(Some(previous_idx), node0_idx_before);
    let current_idx = peer.our_index().expect("node 0 must have cut over");

    // A bounced worker plaintext: the 4-byte session timestamp, then a
    // ReceiverReport claiming `highest`.
    let (transport_id, remote_addr) = (nodes[0].transport_id, nodes[1].addr.clone());
    let bounce = |receiver_idx: u32, counter: u64, highest: u64| {
        let mut data = 0u32.to_le_bytes().to_vec();
        data.extend(receiver_report_message(highest));
        DecryptFallback {
            source_node_addr: node1_addr,
            transport_id,
            remote_addr: remote_addr.clone(),
            timestamp_ms: Node::now_ms(),
            packet_len: data.len() + 32,
            receiver_idx,
            fmp_counter: counter,
            fmp_flags: 0,
            fmp_plaintext_len: data.len(),
            packet_data: data,
            fmp_plaintext_offset: 0,
        }
    };

    let previous = bounce(previous_idx.as_u32(), 900, 1_000);
    nodes[0].node.process_decrypt_fallback(previous).await;
    let mmp = nodes[0].node.get_peer(&node1_addr).unwrap().mmp().unwrap();
    assert_eq!(
        mmp.receiver.highest_counter(),
        0,
        "a previous-session frame's counter must not be counted"
    );
    assert_eq!(
        mmp.metrics.rr_counters(),
        None,
        "a previous-session ReceiverReport must not be processed"
    );

    // A report about the new session's frames, which number at least one.
    let highest = super::paths::link_sent(&nodes[0].node, &node1_addr) - 1;
    let current = bounce(current_idx.as_u32(), 1, highest);
    nodes[0].node.process_decrypt_fallback(current).await;
    let mmp = nodes[0].node.get_peer(&node1_addr).unwrap().mmp().unwrap();
    assert_eq!(mmp.receiver.highest_counter(), 1);
    assert_eq!(mmp.metrics.rr_counters().map(|(h, _, _)| h), Some(highest));

    cleanup_nodes(&mut nodes).await;
}

/// Where a captured link rekey msg1 is replayed from, once the cycle it
/// started has completed and the new link session is past the 30 s rekey
/// floor.
#[derive(Clone, Copy, Debug)]
enum ReplaySource {
    /// No replay: the control the other two are measured against.
    Nothing,
    /// An address the node has no link with.
    ThirdAddress,
    /// The peer's own link address.
    PeerAddress,
}

/// The rekey that is attempted after the replay.
#[derive(Clone, Copy, Debug)]
enum ReplayProbe {
    /// node 0, the peer, starts its next rekey.
    PeerRekey,
    /// node 1's own trigger, past its time threshold and its dampening.
    OwnTrigger,
}

/// What a replayed link msg1 left behind.
#[derive(Debug, PartialEq, Eq)]
struct ReplayOutcome {
    /// node 1 holds a pending responder session after the replay.
    armed_pending: bool,
    /// Rekey msg2s node 1 sent to the replay's source address.
    msg2_to_source: usize,
    /// The probed rekey went ahead: node 0 completed on node 1's answer, or
    /// node 1 started one of its own.
    probe_proceeded: bool,
}

/// The outcome when a replay changes nothing.
const REPLAY_HARMLESS: ReplayOutcome = ReplayOutcome {
    armed_pending: false,
    msg2_to_source: 0,
    probe_proceeded: true,
};

/// Deliver `packets` to `node` as the network would have.
async fn dispatch_link_packets(
    node: &mut TestNode,
    packets: Vec<crate::transport::ReceivedPacket>,
) {
    use crate::proto::fmp::wire::{CommonPrefix, PHASE_ESTABLISHED, PHASE_MSG1, PHASE_MSG2};

    for packet in packets {
        match CommonPrefix::parse(&packet.data).map(|p| p.phase) {
            Some(PHASE_MSG1) => node.node.handle_msg1(packet).await,
            Some(PHASE_MSG2) => node.node.handle_msg2(packet).await,
            Some(PHASE_ESTABLISHED) => node.node.handle_encrypted_frame(packet).await,
            _ => {}
        }
    }
}

/// Run `cycles` genuine FMP rekeys from node 0 to completion while keeping a
/// copy of the first one's msg1, age node 1's new link session past the 30 s
/// rekey floor, replay the copy to node 1 from `source`, then attempt the
/// rekey `probe` names.
///
/// Both nodes rekey on time, so node 1 has a trigger of its own to probe; its
/// tick is never run before the probe, so it never initiates earlier. A third
/// node with no link to either stands in for the third address, so a msg2 sent
/// there is observable.
async fn replay_link_msg1_after_its_cycle(
    source: ReplaySource,
    probe: ReplayProbe,
    cycles: usize,
) -> ReplayOutcome {
    replay_link_msg1(source, probe, cycles, true).await
}

/// [`replay_link_msg1_after_its_cycle`], with the replay sent either past the
/// rekey floors (`past_floor`) or straight after the last cutover, inside the
/// 10 s in which a same-epoch msg1 is still taken as a duplicate of the link
/// setup.
async fn replay_link_msg1(
    source: ReplaySource,
    probe: ReplayProbe,
    cycles: usize,
    past_floor: bool,
) -> ReplayOutcome {
    use crate::proto::fmp::wire::{CommonPrefix, PHASE_MSG1, PHASE_MSG2};
    use crate::transport::ReceivedPacket;

    const REKEY_AFTER_SECS: u64 = 60;
    let trigger_age =
        Duration::from_secs(REKEY_AFTER_SECS + crate::node::REKEY_JITTER_SECS as u64 + 1);
    let config = || {
        let mut config = crate::config::Config::new();
        config.node.rekey.after_secs = REKEY_AFTER_SECS;
        config.node.rekey.after_messages = u64::MAX;
        config
    };
    let AgedLinkPair {
        mut nodes,
        node0_addr,
        node1_addr,
        fips0,
        fips1,
        tun1_rx,
        ..
    } = aged_link_pair(config(), config(), trigger_age).await;
    nodes.push(make_test_node_with_config(crate::config::Config::new(), 1280).await);

    // The genuine cycles, with a copy of the first one's msg1 kept on the way.
    let mut captured = None;
    for cycle in 0..cycles {
        if cycle > 0 {
            nodes[0]
                .node
                .get_peer_mut(&node1_addr)
                .unwrap()
                .test_backdate_session_established(trigger_age);
            nodes[1]
                .node
                .get_peer_mut(&node0_addr)
                .unwrap()
                .test_backdate_session_established(Duration::from_secs(31));
        }
        let node1_idx_before = nodes[1].node.get_peer(&node0_addr).unwrap().our_index();
        nodes[0].node.poll_link_rekeys().await;
        let msg1 = nodes[1]
            .packet_rx
            .try_recv()
            .expect("node 0's rekey msg1 must be queued at node 1");
        assert_eq!(
            CommonPrefix::parse(&msg1.data).map(|p| p.phase),
            Some(PHASE_MSG1),
            "the captured packet must be node 0's rekey msg1"
        );
        captured.get_or_insert_with(|| msg1.data.clone());
        nodes[1].node.handle_msg1(msg1).await;
        pump_until_quiet(&mut nodes).await;
        nodes[0].node.poll_link_rekeys().await;
        let first = build_ipv6_packet(&fips0, &fips1, b"first frame on the new link epoch");
        nodes[0].node.handle_tun_outbound(first.clone()).await;
        pump_until_quiet(&mut nodes).await;
        let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun1_rx.try_recv().ok()).collect();
        assert_eq!(
            got,
            vec![first],
            "node 0's first new-epoch frame must decode"
        );
        let peer1 = nodes[1].node.get_peer(&node0_addr).unwrap();
        assert!(
            peer1.pending_new_session().is_none() && peer1.our_index() != node1_idx_before,
            "node 1 must have promoted the genuine cycle's session"
        );
    }
    let captured = captured.expect("at least one cycle must run");

    // Past the floor below which a same-epoch msg1 is a duplicate.
    if past_floor {
        nodes[1]
            .node
            .get_peer_mut(&node0_addr)
            .unwrap()
            .test_backdate_session_established(Duration::from_secs(31));
    }

    let from = match source {
        ReplaySource::Nothing => None,
        ReplaySource::ThirdAddress => Some(2),
        ReplaySource::PeerAddress => Some(0),
    };
    let mut msg2_to_source = 0;
    if let Some(from) = from {
        let replay = ReceivedPacket::new(nodes[1].transport_id, nodes[from].addr.clone(), captured);
        nodes[1].node.handle_msg1(replay).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        let reached: Vec<ReceivedPacket> =
            std::iter::from_fn(|| nodes[from].packet_rx.try_recv().ok()).collect();
        msg2_to_source = reached
            .iter()
            .filter(|p| CommonPrefix::parse(&p.data).map(|p| p.phase) == Some(PHASE_MSG2))
            .count();
        dispatch_link_packets(&mut nodes[from], reached).await;
        pump_until_quiet(&mut nodes).await;
    }
    let armed_pending = nodes[1]
        .node
        .get_peer(&node0_addr)
        .unwrap()
        .pending_new_session()
        .is_some();

    let probe_proceeded = match probe {
        ReplayProbe::PeerRekey => {
            nodes[0]
                .node
                .get_peer_mut(&node1_addr)
                .unwrap()
                .test_backdate_session_established(trigger_age);
            nodes[0].node.poll_link_rekeys().await;
            assert!(
                nodes[0]
                    .node
                    .get_peer(&node1_addr)
                    .unwrap()
                    .rekey_in_progress(),
                "node 0 must start its next rekey"
            );
            pump_until_quiet(&mut nodes).await;
            nodes[0]
                .node
                .get_peer(&node1_addr)
                .unwrap()
                .pending_new_session()
                .is_some()
        }
        ReplayProbe::OwnTrigger => {
            let peer = nodes[1].node.get_peer_mut(&node0_addr).unwrap();
            peer.test_backdate_session_established(trigger_age);
            peer.backdate_dampener(Duration::from_secs(31));
            nodes[1].node.poll_link_rekeys().await;
            nodes[1]
                .node
                .get_peer(&node0_addr)
                .unwrap()
                .rekey_in_progress()
        }
    };

    cleanup_nodes(&mut nodes).await;
    ReplayOutcome {
        armed_pending,
        msg2_to_source,
        probe_proceeded,
    }
}

/// The control for the peer's next rekey: with nothing replayed, the
/// procedure that measures the replays sees node 1 answer node 0's next rekey.
#[tokio::test]
async fn a_peers_next_link_rekey_is_answered_when_nothing_is_replayed() {
    let outcome =
        replay_link_msg1_after_its_cycle(ReplaySource::Nothing, ReplayProbe::PeerRekey, 1).await;
    assert_eq!(outcome, REPLAY_HARMLESS);
}

/// The control for the node's own trigger: with nothing replayed, node 1
/// starts its own rekey once past its threshold and its dampening.
#[tokio::test]
async fn a_nodes_own_link_rekey_trigger_fires_when_nothing_is_replayed() {
    let outcome =
        replay_link_msg1_after_its_cycle(ReplaySource::Nothing, ReplayProbe::OwnTrigger, 1).await;
    assert_eq!(outcome, REPLAY_HARMLESS);
}

/// A link msg1 from a completed cycle, replayed from an address the node has
/// no link with, must not hold a pending that refuses the peer's next rekey.
#[tokio::test]
async fn a_link_msg1_replayed_from_a_third_address_does_not_block_the_peers_next_rekey() {
    let outcome =
        replay_link_msg1_after_its_cycle(ReplaySource::ThirdAddress, ReplayProbe::PeerRekey, 1)
            .await;
    assert_eq!(outcome, REPLAY_HARMLESS);
}

/// A link msg1 from a completed cycle, replayed from an address the node has
/// no link with, must not hold a pending that suppresses the node's own rekey.
#[tokio::test]
async fn a_link_msg1_replayed_from_a_third_address_does_not_suppress_the_nodes_own_rekey() {
    let outcome =
        replay_link_msg1_after_its_cycle(ReplaySource::ThirdAddress, ReplayProbe::OwnTrigger, 1)
            .await;
    assert_eq!(outcome, REPLAY_HARMLESS);
}

/// A link msg1 from a completed cycle, replayed from the peer's own address,
/// must not hold a pending that refuses the peer's next rekey.
#[tokio::test]
async fn a_link_msg1_replayed_from_the_peers_address_does_not_block_the_peers_next_rekey() {
    let outcome =
        replay_link_msg1_after_its_cycle(ReplaySource::PeerAddress, ReplayProbe::PeerRekey, 1)
            .await;
    assert_eq!(outcome, REPLAY_HARMLESS);
}

/// A link msg1 from a completed cycle, replayed from the peer's own address,
/// must not hold a pending that suppresses the node's own rekey.
#[tokio::test]
async fn a_link_msg1_replayed_from_the_peers_address_does_not_suppress_the_nodes_own_rekey() {
    let outcome =
        replay_link_msg1_after_its_cycle(ReplaySource::PeerAddress, ReplayProbe::OwnTrigger, 1)
            .await;
    assert_eq!(outcome, REPLAY_HARMLESS);
}

/// A link msg1 from an earlier cycle than the last one, replayed from the
/// peer's own address, is refused as well: the node keeps the msg1s of its
/// ended cycles, not only the latest. From the peer's address the replay is
/// on the link, so it reaches that record; from an address off the link it
/// is refused before the record is read.
#[tokio::test]
async fn a_link_msg1_replayed_from_an_earlier_cycle_does_not_block_the_peers_next_rekey() {
    let outcome =
        replay_link_msg1_after_its_cycle(ReplaySource::PeerAddress, ReplayProbe::PeerRekey, 3)
            .await;
    assert_eq!(outcome, REPLAY_HARMLESS);
}

/// A link msg1 replayed from an address the node has no link with, inside the
/// 10 s after a cutover, is taken as a duplicate of the link setup. The stored
/// setup msg2 it draws goes to the peer's established link, never to the
/// address the copy came from, and nothing else changes.
#[tokio::test]
async fn a_link_msg1_replayed_inside_the_rekey_floor_draws_nothing_to_its_source() {
    let outcome = replay_link_msg1(
        ReplaySource::ThirdAddress,
        ReplayProbe::OwnTrigger,
        1,
        false,
    )
    .await;
    assert_eq!(outcome, REPLAY_HARMLESS);
}

/// A fresh rekey msg1 that arrives from an address other than the peer's
/// current one, but that maps to the peer's link, is answered on the peer's
/// established link, not at the address it came from, and the rekey
/// completes there. From an address that does not map to the link the msg1
/// is refused while the link works.
#[tokio::test]
async fn a_rekey_msg2_answers_on_the_peers_established_link_when_the_msg1_source_maps_to_it() {
    use crate::node::tests::spanning_tree::make_test_node;
    use crate::proto::fmp::wire::{CommonPrefix, PHASE_MSG2};

    const REKEY_AFTER_SECS: u64 = 60;
    let trigger_age =
        Duration::from_secs(REKEY_AFTER_SECS + crate::node::REKEY_JITTER_SECS as u64 + 1);
    let mut cfg0 = crate::config::Config::new();
    cfg0.node.rekey.after_secs = REKEY_AFTER_SECS;
    cfg0.node.rekey.after_messages = u64::MAX;
    let mut cfg1 = crate::config::Config::new();
    cfg1.node.rekey.after_secs = u64::MAX;
    cfg1.node.rekey.after_messages = u64::MAX;
    let AgedLinkPair {
        mut nodes,
        node0_addr,
        node1_addr,
        ..
    } = aged_link_pair(cfg0, cfg1, trigger_age).await;
    let mut third = vec![make_test_node().await];

    nodes[0].node.poll_link_rekeys().await;
    let mut msg1 = nodes[1]
        .packet_rx
        .try_recv()
        .expect("node 0's rekey msg1 must be queued at node 1");
    msg1.remote_addr = third[0].addr.clone();
    let link = nodes[1].node.get_peer(&node0_addr).unwrap().link_id();
    let key = (nodes[1].transport_id, third[0].addr.clone());
    nodes[1]
        .node
        .peers
        .raw_links()
        .raw_index()
        .insert(key, link);
    nodes[1].node.handle_msg1(msg1).await;

    assert!(
        third[0].packet_rx.try_recv().is_err(),
        "nothing may be sent to the address the msg1 came from"
    );
    let answered: Vec<_> = std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok()).collect();
    assert_eq!(
        answered
            .iter()
            .map(|p| CommonPrefix::parse(&p.data).map(|p| p.phase))
            .collect::<Vec<_>>(),
        vec![Some(PHASE_MSG2)],
        "the msg2 must go to node 0 on its established link"
    );
    assert!(
        nodes[1]
            .node
            .get_peer(&node0_addr)
            .unwrap()
            .pending_new_session()
            .is_some(),
        "node 1 must hold the session it answered with"
    );
    nodes[0]
        .node
        .handle_msg2(answered.into_iter().next().unwrap())
        .await;
    assert!(
        nodes[0]
            .node
            .get_peer(&node1_addr)
            .unwrap()
            .pending_new_session()
            .is_some(),
        "node 0 must complete its rekey on the answer"
    );

    cleanup_nodes(&mut nodes).await;
    cleanup_nodes(&mut third).await;
}

/// A rekey msg1 that arrives on a transport other than the peer's link, from
/// an address that maps to the link, is answered on the link, and the
/// pending session's index is registered. The index is keyed by session
/// alone, so the peer's frames on the new session find it whichever
/// transport they arrive on. Such a msg1 rekeys the link only when it maps to
/// the link, or when the link's transport holds no connection to the link's
/// address any more. The link here is connectionless, so it is the mapping that
/// decides.
#[tokio::test]
async fn a_rekey_answered_on_the_established_link_registers_its_index() {
    use fips_core::transport::TransportId;

    const REKEY_AFTER_SECS: u64 = 60;
    let trigger_age =
        Duration::from_secs(REKEY_AFTER_SECS + crate::node::REKEY_JITTER_SECS as u64 + 1);
    let mut cfg0 = crate::config::Config::new();
    cfg0.node.rekey.after_secs = REKEY_AFTER_SECS;
    cfg0.node.rekey.after_messages = u64::MAX;
    let mut cfg1 = crate::config::Config::new();
    cfg1.node.rekey.after_secs = u64::MAX;
    cfg1.node.rekey.after_messages = u64::MAX;
    let AgedLinkPair {
        mut nodes,
        node0_addr,
        node1_addr,
        fips0,
        fips1,
        tun1_rx,
        ..
    } = aged_link_pair(cfg0, cfg1, trigger_age).await;
    let link_transport = nodes[1].transport_id;
    let other_transport = TransportId::new(link_transport.as_u32() + 1);

    nodes[0].node.poll_link_rekeys().await;
    let mut msg1 = nodes[1]
        .packet_rx
        .try_recv()
        .expect("node 0's rekey msg1 must be queued at node 1");
    msg1.transport_id = other_transport;
    let link = nodes[1].node.get_peer(&node0_addr).unwrap().link_id();
    let key = (other_transport, nodes[0].addr.clone());
    nodes[1]
        .node
        .peers
        .raw_links()
        .raw_index()
        .insert(key, link);
    nodes[1].node.handle_msg1(msg1).await;
    let pending_idx = nodes[1]
        .node
        .get_peer(&node0_addr)
        .unwrap()
        .pending_our_index()
        .expect("node 1 must answer the msg1 and hold its new session");
    assert!(
        nodes[1]
            .node
            .peers
            .by_index()
            .contains_key(&pending_idx.as_u32()),
        "the pending index must be registered"
    );

    // node 0 completes and cuts over; its first new-epoch frame, on the link,
    // must find node 1's pending and promote it.
    pump_until_quiet(&mut nodes).await;
    nodes[0].node.poll_link_rekeys().await;
    let first = build_ipv6_packet(&fips0, &fips1, b"first frame on the new link epoch");
    nodes[0].node.handle_tun_outbound(first.clone()).await;
    pump_until_quiet(&mut nodes).await;
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun1_rx.try_recv().ok()).collect();
    assert_eq!(
        got,
        vec![first],
        "node 0's first new-epoch frame must decode"
    );
    assert_eq!(
        nodes[1].node.get_peer(&node0_addr).unwrap().our_index(),
        Some(pending_idx),
        "node 1 must promote the pending on node 0's first new-epoch frame"
    );
    assert!(
        nodes[0]
            .node
            .get_peer(&node1_addr)
            .unwrap()
            .pending_new_session()
            .is_none()
    );

    cleanup_nodes(&mut nodes).await;
}

/// A link msg1 this node answered is recognised after the peering is torn
/// down and formed again with the peer's startup epoch unchanged: the node
/// keeps each closed link's replay record under the peer's identity and
/// epoch and hands it to the next link with that peer at that epoch, so a
/// copy of the msg1 replayed against the new link draws no pending, and a
/// copy of the earlier link's setup msg1 replayed while the new link is
/// young counts as answered before and draws no msg2, whichever node dials
/// the new link. Run twice: with the pending the msg1 armed still held when
/// the link closes and node 0 dialling again, and with it adopted before
/// the close and node 1 dialling.
#[tokio::test]
async fn record_survives_re_peering_in_the_same_peer_epoch() {
    use crate::proto::fmp::wire::{CommonPrefix, PHASE_MSG2};
    use crate::transport::ReceivedPacket;

    const REKEY_AFTER_SECS: u64 = 60;
    let trigger_age =
        Duration::from_secs(REKEY_AFTER_SECS + crate::node::REKEY_JITTER_SECS as u64 + 1);
    for (held_at_close, redialer) in [(true, 0), (false, 1)] {
        let mut cfg0 = crate::config::Config::new();
        cfg0.node.rekey.after_secs = REKEY_AFTER_SECS;
        cfg0.node.rekey.after_messages = u64::MAX;
        let mut cfg1 = crate::config::Config::new();
        cfg1.node.rekey.after_secs = u64::MAX;
        cfg1.node.rekey.after_messages = u64::MAX;
        let AgedLinkPair {
            mut nodes,
            node0_addr,
            node1_addr,
            setup_msg1,
            ..
        } = aged_link_pair(cfg0, cfg1, trigger_age).await;

        // node 1 answers node 0's rekey; a copy of the msg1 is kept.
        nodes[0].node.poll_link_rekeys().await;
        let msg1 = nodes[1]
            .packet_rx
            .try_recv()
            .expect("node 0's rekey msg1 must be queued at node 1");
        let captured = msg1.data.clone();
        nodes[1].node.handle_msg1(msg1).await;
        assert!(
            nodes[1]
                .node
                .get_peer(&node0_addr)
                .unwrap()
                .pending_new_session()
                .is_some(),
            "setup: node 1 must answer the genuine msg1"
        );
        if !held_at_close {
            // node 0 completes and cuts over; its next frame has node 1
            // adopt, which ends the cycle the msg1 armed.
            pump_until_quiet(&mut nodes).await;
            nodes[0].node.poll_link_rekeys().await;
            nodes[0]
                .node
                .send_encrypted_link_message(
                    &node1_addr,
                    &[crate::proto::link::LinkMessageType::Heartbeat.to_byte()],
                )
                .await
                .expect("heartbeat send");
            pump_until_quiet(&mut nodes).await;
            assert!(
                nodes[1]
                    .node
                    .get_peer(&node0_addr)
                    .unwrap()
                    .pending_new_session()
                    .is_none(),
                "setup: node 1 must adopt the new session before the close"
            );
        }

        // The peering is torn down and formed again; neither node restarts,
        // so node 0's epoch, which the captured msg1 carries, is unchanged.
        nodes[0].node.remove_active_peer(&node1_addr);
        nodes[1].node.remove_active_peer(&node0_addr);
        pump_until_quiet(&mut nodes).await;
        initiate_handshake(&mut nodes, redialer, 1 - redialer).await;
        drain_all_packets(&mut nodes, false).await;
        assert!(
            nodes[1].node.get_peer(&node0_addr).is_some(),
            "setup: the peering must be formed again"
        );
        while nodes[0].packet_rx.try_recv().is_ok() {}

        // The earlier link's setup msg1, replayed while the new link is
        // young, is a msg1 answered before, not this link's setup msg1.
        let answered = nodes[1].node.stats().handshake.answered_before;
        let replay = ReceivedPacket::new(nodes[1].transport_id, nodes[0].addr.clone(), setup_msg1);
        nodes[1].node.handle_msg1(replay).await;
        let msg2s = std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok())
            .filter(|p| CommonPrefix::parse(&p.data).is_some_and(|c| c.phase == PHASE_MSG2))
            .count();
        assert_eq!(
            (msg2s, nodes[1].node.stats().handshake.answered_before),
            (0, answered + 1),
            "a copy of the earlier link's setup msg1 must draw no msg2 and count as answered \
             before (node {redialer} dialled the new link)"
        );

        nodes[1]
            .node
            .get_peer_mut(&node0_addr)
            .unwrap()
            .test_backdate_session_established(Duration::from_secs(31));

        let replay = ReceivedPacket::new(nodes[1].transport_id, nodes[0].addr.clone(), captured);
        nodes[1].node.handle_msg1(replay).await;
        assert!(
            nodes[1]
                .node
                .get_peer(&node0_addr)
                .unwrap()
                .pending_new_session()
                .is_none(),
            "a copy of a msg1 answered before the peering was re-formed must not arm a pending \
             (pending held at the close: {held_at_close}, node {redialer} dialled again)"
        );

        cleanup_nodes(&mut nodes).await;
    }
}

/// The responder hold is the drain ceiling at stock settings, and a raised
/// link-dead timeout or heartbeat interval raises it past that ceiling, taking
/// the larger of the two rather than their sum, as a raised handshake timeout
/// does through the time a peer takes to retry.
#[test]
fn the_responder_hold_is_the_drain_ceiling_at_stock_settings_and_outlasts_a_raised_link_dead_timeout()
 {
    use crate::node::handlers::rekey::link_params;
    use fips_core::proto::rekey::Config;

    let hold = |node: &crate::config::NodeConfig| link_params(node).config().hold;
    let stock = crate::config::NodeConfig::default();
    assert_eq!(hold(&stock), Duration::from_secs(120));
    assert_eq!(hold(&stock), Config::fmp().retention);

    // 31 s of msg1 ladder (1+2+4+8+16), three 1 s ticks, and 200 s of
    // link-dead timeout: 234 s.
    let raised = crate::config::NodeConfig {
        link_dead_timeout_secs: 200,
        ..Default::default()
    };
    assert_eq!(hold(&raised), Duration::from_secs(234));

    // The heartbeat term raised instead, link-dead at its default: the floor
    // takes the larger of the two, so 234 s again, not 264 s.
    let raised = crate::config::NodeConfig {
        heartbeat_interval_secs: 200,
        ..Default::default()
    };
    assert_eq!(hold(&raised), Duration::from_secs(234));

    // A raised handshake timeout lengthens a peer's retry after a lost
    // answer past the ceiling: 31 s of msg1 ladder, the 100 s timeout and
    // 30 s of dampening, 161 s.
    let mut raised = crate::config::NodeConfig::default();
    raised.rate_limit.handshake_timeout_secs = 100;
    assert_eq!(hold(&raised), Duration::from_secs(161));
}

#[tokio::test]
async fn test_tun_outbound_triggers_session_initiation() {
    // Two connected nodes, no session yet.
    // Inject a TUN packet — should trigger session initiation,
    // queue the packet, and deliver after handshake completes.
    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    let src_fips = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst_fips = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);

    // No session yet
    assert_eq!(nodes[0].node.session_count(), 0);

    // Install TUN receiver on Node 1
    let (tun_tx, tun_rx) = std::sync::mpsc::channel();
    nodes[1].node.install_tun(tun_tx);

    // Build and inject an IPv6 packet (identity cache populated at peer promotion)
    let test_payload = b"trigger-session-test";
    let ipv6_packet = build_ipv6_packet(&src_fips, &dst_fips, test_payload);

    nodes[0].node.handle_tun_outbound(ipv6_packet.clone()).await;

    // Session should now be initiating
    assert_eq!(nodes[0].node.session_count(), 1);
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_initiating()
    );

    // Drain packets until session established and queued packet delivered
    drain_to_quiescence(&mut nodes).await;

    // Session should be established on Node 0
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_established()
    );

    // Verify the queued packet was delivered to Node 1
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert_eq!(
        delivered.len(),
        1,
        "Queued packet should be delivered after handshake"
    );
    assert_eq!(delivered[0], ipv6_packet);

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_tun_outbound_unknown_destination() {
    // Inject a packet for an unknown destination — should get ICMPv6 back
    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);

    // Install TUN receiver on Node 0 (for ICMPv6 response)
    let (tun_tx, tun_rx) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tun_tx);

    let src_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[0].node.node_addr());

    // Build a packet to an unknown IPv6 address (not in identity cache)
    let unknown_addr = NodeAddr::from_bytes([0xAA; 16]);
    let unknown_fips = fips_core::identity::Ipv6Address::from_node_addr(&unknown_addr);
    let ipv6_packet = build_ipv6_packet(&src_fips, &unknown_fips, b"unknown");

    nodes[0].node.handle_tun_outbound(ipv6_packet).await;

    // Should receive ICMPv6 Destination Unreachable back on TUN
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert_eq!(
        delivered.len(),
        1,
        "Should receive ICMPv6 Destination Unreachable"
    );
    // Verify it's an ICMPv6 Destination Unreachable (type 1, code 0)
    // ICMPv6 header starts at byte 40, type at byte 40, code at byte 41
    assert!(delivered[0].len() >= 48, "ICMPv6 response too short");
    assert_eq!(delivered[0][6], 58, "Next header should be ICMPv6 (58)");
    assert_eq!(
        delivered[0][40], 1,
        "ICMPv6 type should be Destination Unreachable (1)"
    );
    assert_eq!(delivered[0][41], 0, "ICMPv6 code should be No Route (0)");

    cleanup_nodes(&mut nodes).await;
}

/// Pins what `Node::enable_app_owned_tun` documents for an embedder: a packet
/// pushed to an off-mesh destination is not filtered out, but answered with
/// ICMPv6 Destination Unreachable on `app_inbound_rx`, sourced from the node's
/// own mesh address, and a multicast destination gets no answer.
///
/// It calls `handle_tun_outbound` directly, so it pins the handler and not the
/// `run_rx_loop` hop that carries `app_outbound_tx` to it.
#[tokio::test]
async fn an_app_owned_tun_answers_an_off_mesh_unicast_destination_with_destination_unreachable_on_app_inbound_rx()
 {
    let mut node = make_node();
    let (_app_outbound_tx, app_inbound_rx) = node.enable_app_owned_tun();
    let our_fips = fips_core::identity::Ipv6Address::from_node_addr(node.node_addr());

    let mut packet = vec![0u8; 48];
    packet[0] = 0x60;
    packet[5] = 8; // payload length
    packet[6] = 59; // No Next Header
    packet[7] = 64;
    packet[8..24].copy_from_slice(our_fips.as_bytes());
    let off_mesh: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    packet[24..40].copy_from_slice(&off_mesh.octets());
    assert_ne!(packet[24], fips_core::identity::IPV6_ADDRESS_PREFIX);

    node.handle_tun_outbound(packet).await;

    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| app_inbound_rx.try_recv().ok()).collect();
    assert_eq!(
        delivered.len(),
        1,
        "an off-mesh destination must be answered on app_inbound_rx, not dropped"
    );
    let reply = &delivered[0];
    assert!(reply.len() >= 48, "ICMPv6 reply too short");
    assert_eq!(reply[6], 58, "next header must be ICMPv6");
    assert_eq!(reply[40], 1, "ICMPv6 type must be Destination Unreachable");
    assert_eq!(reply[41], 0, "ICMPv6 code must be No Route");
    assert_eq!(
        &reply[8..24],
        our_fips.as_bytes(),
        "the reply must come from the node's own mesh address"
    );

    let mut multicast = vec![0u8; 40];
    multicast[0] = 0x60;
    multicast[6] = 59;
    multicast[7] = 64;
    multicast[8..24].copy_from_slice(our_fips.as_bytes());
    let all_nodes: std::net::Ipv6Addr = "ff02::1".parse().unwrap();
    multicast[24..40].copy_from_slice(&all_nodes.octets());

    node.handle_tun_outbound(multicast).await;

    assert!(
        app_inbound_rx.try_recv().is_err(),
        "a multicast destination must get no ICMPv6 answer"
    );
}

#[tokio::test]
async fn test_tun_outbound_3node_forwarded() {
    // A—B—C: TUN packet from A destined for C, forwarded through B
    let edges = vec![(0, 1), (1, 2)];
    let mut nodes = run_tree_test(3, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node2_addr = *nodes[2].node.node_addr();

    let src_fips = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst_fips = fips_core::identity::Ipv6Address::from_node_addr(&node2_addr);

    // Register Node 2's identity in Node 0's cache
    // (In production, this would come from the discovery protocol or DNS priming)
    let node2_pubkey = nodes[2].node.identity().pubkey_full();
    nodes[0].node.register_identity(node2_addr, node2_pubkey);

    // Install TUN receiver on Node 2
    let (tun_tx, tun_rx) = std::sync::mpsc::channel();
    nodes[2].node.install_tun(tun_tx);

    // Build and inject an IPv6 packet (triggers session initiation to Node 2)
    let test_payload = b"forwarded-data-plane";
    let ipv6_packet = build_ipv6_packet(&src_fips, &dst_fips, test_payload);

    nodes[0].node.handle_tun_outbound(ipv6_packet.clone()).await;

    // Drain packets: handshake + queued data delivery
    drain_to_quiescence(&mut nodes).await;

    // Session should be established
    assert!(
        nodes[0]
            .node
            .get_session(&node2_addr)
            .unwrap()
            .is_established()
    );

    // Verify packet delivered to Node 2
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert_eq!(delivered.len(), 1, "Packet should be delivered to Node 2");
    assert_eq!(delivered[0], ipv6_packet);

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_tun_outbound_pending_queue_flush() {
    // Send multiple packets before session exists — all should be delivered
    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    let src_fips = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst_fips = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);

    // Install TUN receiver on Node 1
    let (tun_tx, tun_rx) = std::sync::mpsc::channel();
    nodes[1].node.install_tun(tun_tx);

    // Send 5 packets before any session exists
    let mut packets = Vec::new();
    for i in 0..5u8 {
        let payload = format!("queued-pkt-{}", i).into_bytes();
        let ipv6_packet = build_ipv6_packet(&src_fips, &dst_fips, &payload);
        packets.push(ipv6_packet.clone());
        nodes[0].node.handle_tun_outbound(ipv6_packet).await;
    }

    // First packet triggers session initiation, rest are queued
    assert_eq!(nodes[0].node.session_count(), 1);
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_initiating()
    );

    // The setup reaches node 1 and its ack node 0: node 0 sends its msg3
    // and, behind it at once, every packet it queued, before anything else
    // arrives from node 1.
    assert_eq!(process_available_packets(&mut nodes[1..]).await, 1);
    assert_eq!(process_available_packets(&mut nodes[..1]).await, 1);
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_established()
    );
    assert_eq!(
        nodes[1].packet_rx.len(),
        6,
        "the msg3 and the five queued packets must leave together"
    );
    drain_to_quiescence(&mut nodes).await;

    // All 5 packets should have been delivered
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert_eq!(
        delivered.len(),
        5,
        "All 5 queued packets should be delivered"
    );
    for (i, pkt) in delivered.iter().enumerate() {
        assert_eq!(*pkt, packets[i], "Packet {} should match", i);
    }

    cleanup_nodes(&mut nodes).await;
}

/// A three-node line A - B - C, converged, with C's identity registered on A
/// but no coordinates for C cached there, and TUN channels on A and C.
async fn line_of_three_without_cached_coords() -> (
    Vec<TestNode>,
    std::sync::mpsc::Receiver<Vec<u8>>,
    std::sync::mpsc::Receiver<Vec<u8>>,
) {
    let mut nodes = run_tree_test(3, &[(0, 1), (1, 2)], false).await;
    verify_tree_convergence(&nodes);
    let c = *nodes[2].node.node_addr();
    let c_pubkey = nodes[2].node.identity().pubkey_full();
    nodes[0].node.register_identity(c, c_pubkey);
    assert!(
        nodes[0].node.coord_cache().get_entry(&c).is_none(),
        "precondition: A has no coordinates for C"
    );
    let (a_tx, a_rx) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(a_tx);
    let (c_tx, c_rx) = std::sync::mpsc::channel();
    nodes[2].node.install_tun(c_tx);
    (nodes, a_rx, c_rx)
}

#[tokio::test]
async fn inside_the_hold_a_bloom_miss_packet_is_held_and_a_retransmit_after_the_target_enters_a_filter_establishes_the_session_and_flushes_both_packets()
 {
    let (mut nodes, a_rx, c_rx) = line_of_three_without_cached_coords().await;
    let a = *nodes[0].node.node_addr();
    let b = *nodes[1].node.node_addr();
    let c = *nodes[2].node.node_addr();
    let src = fips_core::identity::Ipv6Address::from_node_addr(&a);
    let dst = fips_core::identity::Ipv6Address::from_node_addr(&c);

    // B's filter on A, kept so it can arrive again later; meanwhile A sees an
    // empty one, as before B's filter reached it.
    let (b_filter, b_seq) = {
        let peer = nodes[0].node.peers.get(&b).unwrap();
        (
            peer.inbound_filter().unwrap().clone(),
            peer.filter_sequence(),
        )
    };
    assert!(b_filter.contains(&c), "precondition: B's filter reaches C");
    nodes[0].node.peers.get_mut(&b).unwrap().update_filter(
        crate::proto::bloom::BloomFilter::new(),
        b_seq + 1,
        Node::now_ms(),
    );
    assert!(
        nodes[0].node.routing_hold_active(crate::time::mono_now()),
        "precondition: A is inside the routing hold"
    );

    let lookup = &nodes[0].node.metrics().lookup;
    let (misses, initiated) = (lookup.req_bloom_miss.get(), lookup.req_initiated.get());
    let syn = build_ipv6_packet(&src, &dst, b"syn");
    nodes[0].node.handle_tun_outbound(syn.clone()).await;
    assert_eq!(
        nodes[0].node.metrics().lookup.req_bloom_miss.get(),
        misses + 1
    );
    assert_eq!(nodes[0].node.pending_tun_total_packets(), 1, "held");
    assert!(a_rx.try_recv().is_err(), "not answered inside the hold");

    // B's filter arrives, and the retransmit starts a lookup.
    nodes[0]
        .node
        .peers
        .get_mut(&b)
        .unwrap()
        .update_filter(b_filter, b_seq + 2, Node::now_ms());
    let retransmit = build_ipv6_packet(&src, &dst, b"syn-retransmit");
    nodes[0].node.handle_tun_outbound(retransmit.clone()).await;
    assert_eq!(
        nodes[0].node.metrics().lookup.req_initiated.get(),
        initiated + 1
    );
    assert_eq!(nodes[0].node.pending_tun_total_packets(), 2, "both held");
    assert!(a_rx.try_recv().is_err());

    // The hold ends with the lookup still in flight: nothing is released.
    nodes[0]
        .node
        .backdate_hold_for_test(std::time::Duration::from_secs(60));
    nodes[0].node.check_timeouts().await;
    assert_eq!(nodes[0].node.pending_tun_total_packets(), 2);
    assert!(a_rx.try_recv().is_err());
    assert!(nodes[0].node.lookups.in_flight().contains_key(&c));

    drain_to_quiescence(&mut nodes).await;
    assert!(
        nodes[0]
            .node
            .get_session(&c)
            .is_some_and(|s| s.is_established()),
        "the lookup's answer must start a session that establishes"
    );
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| c_rx.try_recv().ok()).collect();
    assert_eq!(delivered, vec![syn, retransmit], "both packets, in order");
    assert!(a_rx.try_recv().is_err(), "A never answered");

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn outside_the_hold_a_packet_to_a_destination_a_tree_peer_filter_reaches_is_held_without_an_answer_and_flushed_once_the_session_establishes()
 {
    let (mut nodes, a_rx, c_rx) = line_of_three_without_cached_coords().await;
    let a = *nodes[0].node.node_addr();
    let c = *nodes[2].node.node_addr();
    nodes[0]
        .node
        .backdate_hold_for_test(std::time::Duration::from_secs(60));
    assert!(
        !nodes[0].node.routing_hold_active(crate::time::mono_now()),
        "precondition: A is outside the routing hold"
    );
    let initiated = nodes[0].node.metrics().lookup.req_initiated.get();

    let packet = build_ipv6_packet(
        &fips_core::identity::Ipv6Address::from_node_addr(&a),
        &fips_core::identity::Ipv6Address::from_node_addr(&c),
        b"first",
    );
    nodes[0].node.handle_tun_outbound(packet.clone()).await;
    assert_eq!(
        nodes[0].node.metrics().lookup.req_initiated.get(),
        initiated + 1,
        "precondition: a lookup was sent"
    );
    assert_eq!(nodes[0].node.pending_tun_total_packets(), 1, "held");
    assert!(a_rx.try_recv().is_err(), "a pending lookup is not answered");

    drain_to_quiescence(&mut nodes).await;
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| c_rx.try_recv().ok()).collect();
    assert_eq!(delivered, vec![packet]);
    assert!(a_rx.try_recv().is_err());

    cleanup_nodes(&mut nodes).await;
}

/// On the line of three, hold a packet from A to C inside the routing hold
/// as a bloom miss, then move its stamp back `by`, as if it was held that long
/// ago. Returns the backdated stamp.
async fn hold_a_bloom_miss_for_c_and_backdate_it(
    nodes: &mut [TestNode],
    by: std::time::Duration,
) -> std::time::Instant {
    let a = *nodes[0].node.node_addr();
    let b = *nodes[1].node.node_addr();
    let c = *nodes[2].node.node_addr();
    let b_seq = nodes[0].node.peers.get(&b).unwrap().filter_sequence();
    nodes[0].node.peers.get_mut(&b).unwrap().update_filter(
        crate::proto::bloom::BloomFilter::new(),
        b_seq + 1,
        Node::now_ms(),
    );
    assert!(
        nodes[0].node.routing_hold_active(crate::time::mono_now()),
        "precondition: A is inside the routing hold"
    );
    let misses = nodes[0].node.metrics().lookup.req_bloom_miss.get();
    let packet = build_ipv6_packet(
        &fips_core::identity::Ipv6Address::from_node_addr(&a),
        &fips_core::identity::Ipv6Address::from_node_addr(&c),
        b"syn",
    );
    nodes[0].node.handle_tun_outbound(packet).await;
    assert_eq!(
        nodes[0].node.metrics().lookup.req_bloom_miss.get(),
        misses + 1,
        "precondition: held as a bloom miss"
    );
    assert_eq!(nodes[0].node.pending_tun_total_packets(), 1);
    assert!(nodes[0].node.get_session(&c).is_none());
    nodes[0].node.backdate_held_for_test(&c, by);
    nodes[0].node.held_since(&c).unwrap()
}

#[tokio::test]
async fn a_destination_held_inside_the_hold_whose_session_starts_on_a_retransmit_is_aged_from_the_session_start()
 {
    let (mut nodes, a_rx, _c_rx) = line_of_three_without_cached_coords().await;
    let a = *nodes[0].node.node_addr();
    let c = *nodes[2].node.node_addr();
    let backdate = std::time::Duration::from_secs(30);
    let second = std::time::Duration::from_secs(1);
    let first = hold_a_bloom_miss_for_c_and_backdate_it(&mut nodes, backdate).await;

    // C's coordinates arrive, as a hint or cache warming leaves them, so the
    // retransmit starts a session itself rather than a lookup.
    populate_all_coord_caches(&mut nodes);
    let initiated = nodes[0].node.metrics().lookup.req_initiated.get();
    let retransmit = build_ipv6_packet(
        &fips_core::identity::Ipv6Address::from_node_addr(&a),
        &fips_core::identity::Ipv6Address::from_node_addr(&c),
        b"syn-retransmit",
    );
    nodes[0].node.handle_tun_outbound(retransmit).await;
    assert!(
        nodes[0]
            .node
            .get_session(&c)
            .is_some_and(|s| s.is_initiating()),
        "precondition: the retransmit started a session"
    );
    assert_eq!(
        nodes[0].node.metrics().lookup.req_initiated.get(),
        initiated,
        "precondition: no lookup was sent, so only the session start can restamp"
    );

    let stamp = nodes[0].node.held_since(&c).unwrap();
    assert!(
        stamp >= first + backdate - second,
        "the session start must restamp the destination"
    );
    let max_age = nodes[0].node.pending_tun_max_age();
    nodes[0]
        .node
        .release_stranded_tun_packets(stamp + max_age - second);
    assert_eq!(
        nodes[0].node.pending_tun_total_packets(),
        2,
        "both packets kept while the handshake may still complete"
    );
    assert!(a_rx.try_recv().is_err());

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_destination_held_inside_the_hold_whose_session_starts_after_its_lookup_answers_is_aged_from_the_session_start()
 {
    let (mut nodes, a_rx, _c_rx) = line_of_three_without_cached_coords().await;
    let c = *nodes[2].node.node_addr();
    let backdate = std::time::Duration::from_secs(30);
    let second = std::time::Duration::from_secs(1);
    let first = hold_a_bloom_miss_for_c_and_backdate_it(&mut nodes, backdate).await;

    // The lookup's answer caches C's coordinates and retries the session.
    populate_all_coord_caches(&mut nodes);
    nodes[0].node.retry_session_after_discovery(c).await;
    assert!(
        nodes[0]
            .node
            .get_session(&c)
            .is_some_and(|s| s.is_initiating()),
        "precondition: the retry started a session"
    );

    let stamp = nodes[0].node.held_since(&c).unwrap();
    assert!(
        stamp >= first + backdate - second,
        "the session start must restamp the destination"
    );
    let max_age = nodes[0].node.pending_tun_max_age();
    nodes[0]
        .node
        .release_stranded_tun_packets(stamp + max_age - second);
    assert_eq!(
        nodes[0].node.pending_tun_total_packets(),
        1,
        "the held packet is kept while the handshake may still complete"
    );
    assert!(a_rx.try_recv().is_err());

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn with_the_held_table_full_a_destination_with_an_initiating_session_gets_no_answer_and_its_retransmit_flushes_after_establishment()
 {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    let node0 = *nodes[0].node.node_addr();
    let node1 = *nodes[1].node.node_addr();
    let (tx0, rx0) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tx0);
    let (tx1, rx1) = std::sync::mpsc::channel();
    nodes[1].node.install_tun(tx1);

    let cap = nodes[0].node.config().node.session.pending_max_destinations;
    for i in 0..cap as u32 {
        let mut bytes = [0xEEu8; 16];
        bytes[..4].copy_from_slice(&i.to_be_bytes());
        nodes[0].node.test_hold(
            NodeAddr::from_bytes(bytes),
            crate::ipv6tun::link::any_key(),
            vec![0x60; 40],
        );
    }
    assert_eq!(nodes[0].node.pending_tun_destinations(), cap);

    let src = fips_core::identity::Ipv6Address::from_node_addr(&node0);
    let dst = fips_core::identity::Ipv6Address::from_node_addr(&node1);
    nodes[0]
        .node
        .handle_tun_outbound(build_ipv6_packet(&src, &dst, b"first"))
        .await;
    assert!(
        nodes[0]
            .node
            .get_session(&node1)
            .is_some_and(|s| s.is_initiating()),
        "precondition: a session started"
    );
    assert!(rx0.try_recv().is_err(), "a refused packet is not answered");

    drain_to_quiescence(&mut nodes).await;
    assert!(
        nodes[0]
            .node
            .get_session(&node1)
            .is_some_and(|s| s.is_established())
    );

    let retransmit = build_ipv6_packet(&src, &dst, b"retransmit");
    nodes[0].node.handle_tun_outbound(retransmit.clone()).await;
    drain_to_quiescence(&mut nodes).await;
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| rx1.try_recv().ok()).collect();
    assert_eq!(delivered, vec![retransmit]);
    assert!(rx0.try_recv().is_err());

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Unit tests: Session idle timeout
// ============================================================================

/// Helper: complete a Noise IK handshake and return the initiator's NoiseSession.
pub(super) fn make_noise_session(
    our_identity: &Identity,
    remote_identity: &Identity,
) -> fips_core::noise::NoiseSession {
    use crate::noise::HandshakeState;

    let mut initiator =
        HandshakeState::new_initiator(our_identity.keypair(), remote_identity.pubkey_full());
    let mut responder = HandshakeState::new_responder(remote_identity.keypair());

    // Set epochs for both sides (required for handshake message encryption)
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

#[test]
fn test_purge_idle_sessions_removes_expired() {
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();

    let session = make_noise_session(node.identity(), &remote);
    let entry =
        crate::node::session::SessionEntry::keyed(remote_addr, session, session_at(1000), true);

    node.sessions.insert(remote_addr, entry);
    assert_eq!(node.session_count(), 1);
    assert!(node.get_session(&remote_addr).unwrap().is_established());

    // Purge at t=92s — should exceed default 90s idle timeout
    let now_ms = 1000 + 92_000;
    node.purge_idle_sessions(session_at(now_ms));

    assert_eq!(node.session_count(), 0, "Idle session should be purged");
}

#[test]
fn test_purge_idle_sessions_keeps_active() {
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();

    let session = make_noise_session(node.identity(), &remote);
    let mut entry =
        crate::node::session::SessionEntry::keyed(remote_addr, session, session_at(1000), true);

    // Touch at t=80s — recent activity
    entry.touch(session_at(81_000));

    node.sessions.insert(remote_addr, entry);

    // Purge at t=92s — only 11s since last activity, well within 90s timeout
    let now_ms = 92_000;
    node.purge_idle_sessions(session_at(now_ms));

    assert_eq!(
        node.session_count(),
        1,
        "Active session should survive purge"
    );
}

#[test]
fn test_purge_idle_sessions_ignores_initiating() {
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();

    let entry = crate::node::session::SessionEntry::opened_for_test(
        &remote.pubkey_full(),
        node.identity().keypair(),
        session_at(1000),
    );

    node.sessions.insert(remote_addr, entry);

    // Purge well past the idle timeout — Initiating sessions should not be touched
    let now_ms = 1000 + 200_000;
    node.purge_idle_sessions(session_at(now_ms));

    assert_eq!(
        node.session_count(),
        1,
        "Initiating session should not be purged by idle timeout"
    );
}

#[test]
fn test_purge_idle_sessions_cleans_pending_packets() {
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();

    let session = make_noise_session(node.identity(), &remote);
    let entry =
        crate::node::session::SessionEntry::keyed(remote_addr, session, session_at(1000), true);

    node.sessions.insert(remote_addr, entry);

    // Insert some pending packets for this destination
    node.test_hold(
        remote_addr,
        crate::ipv6tun::link::PeerKey::from_xonly(&remote.pubkey()),
        vec![1, 2, 3],
    );
    assert!(node.tun_hold.holds(&remote_addr));

    // Purge after idle timeout
    let now_ms = 1000 + 92_000;
    node.purge_idle_sessions(session_at(now_ms));

    assert_eq!(node.session_count(), 0);
    assert!(
        !node.tun_hold.holds(&remote_addr),
        "Pending packets should be cleaned up with idle session"
    );
}

#[test]
fn test_purge_idle_sessions_disabled_when_zero() {
    let mut config = Config::new();
    config.node.session.idle_timeout_secs = 0;
    let mut node = make_node_with(config);

    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();

    let session = make_noise_session(node.identity(), &remote);
    let entry =
        crate::node::session::SessionEntry::keyed(remote_addr, session, session_at(1000), true);

    node.sessions.insert(remote_addr, entry);

    // Even way past any timeout, sessions should survive when disabled
    let now_ms = 1000 + 1_000_000;
    node.purge_idle_sessions(session_at(now_ms));

    assert_eq!(
        node.session_count(),
        1,
        "Sessions should not be purged when idle timeout is disabled"
    );
}

#[test]
fn test_purge_idle_sessions_mmp_activity_does_not_prevent_purge() {
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();

    let session = make_noise_session(node.identity(), &remote);
    let entry =
        crate::node::session::SessionEntry::keyed(remote_addr, session, session_at(1000), true);

    // Do NOT call entry.touch() — simulates a session where only MMP
    // reports have flowed (MMP no longer calls touch). last_activity
    // remains at creation time (1000ms).
    node.sessions.insert(remote_addr, entry);

    // Purge at t=92s — 91s since creation, exceeds 90s idle timeout.
    // Even though MMP reports would have been flowing, they no longer
    // reset the idle timer.
    let now_ms = 92_000;
    node.purge_idle_sessions(session_at(now_ms));

    assert_eq!(
        node.session_count(),
        0,
        "Session with MMP-only activity should be purged"
    );
}

// ============================================================================
// Unit tests: COORDS_PRESENT warmup counter
// ============================================================================

#[test]
fn test_coords_warmup_counter_default_zero_on_new() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();

    let entry = crate::node::session::SessionEntry::opened_for_test(
        &identity_b.pubkey_full(),
        identity_a.keypair(),
        session_at(1000),
    );

    assert_eq!(
        entry.coords_warmup_remaining(),
        0,
        "Counter should be 0 for non-Established sessions"
    );
}

#[test]
fn test_coords_warmup_counter_set_and_get() {
    let node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();

    let session = make_noise_session(node.identity(), &remote);
    let mut entry =
        crate::node::session::SessionEntry::keyed(remote_addr, session, session_at(1000), true);

    assert_eq!(entry.coords_warmup_remaining(), 0);

    entry.set_coords_warmup_remaining(5);
    assert_eq!(entry.coords_warmup_remaining(), 5);

    entry.set_coords_warmup_remaining(0);
    assert_eq!(entry.coords_warmup_remaining(), 0);
}

#[test]
fn test_coords_warmup_counter_decrement() {
    let node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();

    let session = make_noise_session(node.identity(), &remote);
    let mut entry =
        crate::node::session::SessionEntry::keyed(remote_addr, session, session_at(1000), true);

    entry.set_coords_warmup_remaining(3);

    // Simulate the decrement pattern used in send_session_data
    for expected in (0..3).rev() {
        assert!(entry.coords_warmup_remaining() > 0);
        entry.set_coords_warmup_remaining(entry.coords_warmup_remaining() - 1);
        assert_eq!(entry.coords_warmup_remaining(), expected);
    }

    assert_eq!(
        entry.coords_warmup_remaining(),
        0,
        "Counter should reach 0 after N decrements"
    );
}

#[test]
fn test_coords_warmup_config_default() {
    let config = crate::config::Config::new();
    assert_eq!(
        config.node.session.coords_warmup_packets, 5,
        "Default coords_warmup_packets should be 5"
    );
}

// ============================================================================
// Unit tests: Identity cache
// ============================================================================

#[test]
fn test_identity_cache_lru_eviction() {
    let mut config = crate::Config::new();
    config.node.cache.identity_size = 2;
    let mut node = make_node_with(config);

    let id1 = Identity::generate();
    let id2 = Identity::generate();
    let id3 = Identity::generate();

    // Insert first two with explicit timestamps to ensure deterministic ordering
    let prefix1 = id1.node_addr().prefix();
    for (id, used) in [(&id1, 1000), (&id2, 2000)] {
        let news = node
            .identity_cache
            .register(*id.node_addr(), id.pubkey_full(), used, 2);
        assert_eq!(news, None, "no adapter is told");
    }

    assert_eq!(node.identity_cache_len(), 2);

    // Adding a third should evict the oldest (id1, timestamp 1000)
    node.register_identity(*id3.node_addr(), id3.pubkey_full());
    assert_eq!(node.identity_cache_len(), 2);

    assert!(
        node.lookup_by_fips_prefix(&prefix1).is_none(),
        "Oldest entry should have been evicted"
    );

    let prefix3 = id3.node_addr().prefix();
    assert!(
        node.lookup_by_fips_prefix(&prefix3).is_some(),
        "Newest entry should be present"
    );
}

#[test]
fn test_identity_cache_lookup() {
    let mut node = make_node();

    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();

    node.register_identity(remote_addr, remote.pubkey_full());

    let prefix = remote_addr.prefix();

    let result = node.lookup_by_fips_prefix(&prefix);
    assert!(result.is_some(), "Registered identity should be available");

    let (addr, pk) = result.unwrap();
    assert_eq!(addr, remote_addr);
    assert_eq!(pk, remote.pubkey_full());
}

// ============================================================================
// Session-layer handshake resend tests
// ============================================================================

/// A session this node opened whose setup nobody answered is removed at
/// its attempt's deadline, the handshake timeout from its first setup, when
/// no candidate of the peer's is held beside it.
#[tokio::test]
async fn test_session_handshake_timeout() {
    let mut node = make_node();

    let identity_b = Identity::generate();
    let dest_addr = *identity_b.node_addr();

    // The session opens at 1 s, its first setup sent then.
    let entry = crate::node::session::SessionEntry::opened_for_test(
        &identity_b.pubkey_full(),
        node.identity().keypair(),
        session_at(1000),
    );
    node.sessions.insert(dest_addr, entry);

    let timeout_secs = node.config().node.rate_limit.handshake_timeout_secs;
    let deadline = 1000 + timeout_secs * 1000;
    node.poll_session_rekeys(session_at(deadline - 1)).await;
    assert!(
        node.sessions.contains_key(&dest_addr),
        "the session survives until its attempt's deadline"
    );
    node.poll_session_rekeys(session_at(deadline)).await;
    assert!(
        !node.sessions.contains_key(&dest_addr),
        "an unanswered first attempt with no candidate beside it ends the session at its deadline"
    );
}

/// A session one setup opened is removed when that setup's candidate
/// expires, 40 s after it arrived, with no msg3 and no attempt of this
/// node's: a forged setup holds a half-open session that long and no longer.
#[tokio::test]
async fn test_session_awaiting_msg3_timeout() {
    let mut node = make_node();
    let identity_a = Identity::generate();
    let src_addr = *identity_a.node_addr();

    let entry = crate::node::session::SessionEntry::answering_for_test(
        src_addr,
        node.identity().keypair(),
        session_at(1000),
    );
    node.sessions.insert(src_addr, entry);

    node.poll_session_rekeys(session_at(1000 + 40_000 - 1))
        .await;
    assert!(
        node.sessions.contains_key(&src_addr),
        "the candidate lives 40 s from its setup"
    );
    node.poll_session_rekeys(session_at(1000 + 40_000)).await;
    assert!(
        !node.sessions.contains_key(&src_addr),
        "the session ends with its last candidate"
    );
}

#[tokio::test]
async fn test_tun_outbound_path_mtu_generates_ptb() {
    // When a session's PathMtuState reports a lower MTU than the local
    // transport (simulating a bottleneck learned via MtuExceeded signals),
    // handle_tun_outbound should generate ICMPv6 Packet Too Big for
    // oversized packets instead of forwarding them.
    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    let src_fips = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst_fips = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);

    // Establish session (XK: 3 messages — Setup, Ack, Msg3)
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_established()
    );

    // Simulate receipt of MtuExceeded by reducing PathMtuState to a value
    // lower than the local transport MTU.
    let local_transport_mtu = nodes[0].node.transport_mtu();
    let reduced_mtu = local_transport_mtu - 200;
    {
        let entry = nodes[0].node.get_session_mut(&node1_addr).unwrap();
        let mmp = entry.mmp_mut().unwrap();
        mmp.path_mtu
            .apply_notification(reduced_mtu, crate::time::mono_ms());
        assert_eq!(mmp.path_mtu.current_mtu(), reduced_mtu);
    }

    // Install TUN receiver on source node to capture ICMPv6 PTB
    let (tun_tx, tun_rx) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tun_tx);

    // Build an IPv6 packet that fits local MTU but exceeds path MTU
    let reduced_ipv6_mtu = crate::ipv6tun::icmp::effective_ipv6_mtu(reduced_mtu) as usize;
    let local_ipv6_mtu = nodes[0].node.effective_ipv6_mtu() as usize;
    let oversized_payload = vec![0u8; reduced_ipv6_mtu - 39]; // 40-byte hdr + payload > reduced MTU
    let mut ipv6_packet = build_ipv6_packet(&src_fips, &dst_fips, &oversized_payload);
    // A Hop-by-Hop header keeps the packet from being fragmented for a path
    // under 1280, so it is answered with Packet Too Big. It is an 8-byte one
    // in front of UDP, so the ICMPv6 builder finds an upper layer and
    // answers.
    ipv6_packet[6] = 0;
    ipv6_packet[40] = 17;
    ipv6_packet[41] = 0;
    assert!(
        ipv6_packet.len() > reduced_ipv6_mtu,
        "packet must exceed path MTU"
    );
    assert!(
        ipv6_packet.len() <= local_ipv6_mtu,
        "packet must fit local MTU"
    );

    nodes[0].node.handle_tun_outbound(ipv6_packet).await;

    // Verify ICMPv6 Packet Too Big was generated
    let ptb_messages: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert_eq!(
        ptb_messages.len(),
        1,
        "Should generate exactly one ICMPv6 PTB"
    );

    let ptb = &ptb_messages[0];
    assert_eq!(ptb[0] >> 4, 6, "Should be IPv6");
    assert_eq!(ptb[6], 58, "Next header should be ICMPv6 (58)");
    assert_eq!(ptb[40], 2, "ICMPv6 type should be Packet Too Big (2)");
    assert_eq!(ptb[41], 0, "ICMPv6 code should be 0");

    // Verify PTB source is the *remote peer* (original packet's destination),
    // NOT the local node. Linux ignores PTBs whose source matches a local
    // address, causing a PMTUD blackhole.
    let ptb_src = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&ptb[8..24]).unwrap());
    let ptb_dst = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&ptb[24..40]).unwrap());
    assert_eq!(
        ptb_src,
        dst_fips.to_ipv6(),
        "PTB source must be remote peer (original dst), not local node"
    );
    assert_eq!(
        ptb_dst,
        src_fips.to_ipv6(),
        "PTB destination must be local node (original src)"
    );

    // Verify reported MTU (32-bit field at ICMPv6 header bytes 4-7)
    let reported_mtu = u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]);
    assert_eq!(
        reported_mtu, reduced_ipv6_mtu as u32,
        "Reported MTU should match path IPv6 MTU"
    );

    // Verify a packet that fits within path MTU passes through (no PTB)
    let (tun_tx2, tun_rx2) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tun_tx2);
    let fitting_payload = vec![0u8; reduced_ipv6_mtu - 41]; // fits within path MTU
    let fitting_packet = build_ipv6_packet(&src_fips, &dst_fips, &fitting_payload);
    assert!(fitting_packet.len() <= reduced_ipv6_mtu);

    nodes[0].node.handle_tun_outbound(fitting_packet).await;

    // No PTB should be generated for a fitting packet
    let ptb_messages2: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx2.try_recv().ok()).collect();
    assert_eq!(
        ptb_messages2.len(),
        0,
        "Should not generate PTB for fitting packet"
    );

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Integration test: Multi-hop PMTUD with heterogeneous MTUs
// ============================================================================

#[tokio::test]
async fn test_multihop_pmtud_heterogeneous_mtu() {
    // Three-node chain: A(1400)—B(800)—C(800)
    //
    // Node B has a smaller transport MTU than A. When A sends an IPv6
    // packet that fits A's local MTU (1294) but whose wire size after
    // FIPS encapsulation exceeds B's transport MTU (800), B's forwarding
    // path fails with MtuExceeded and sends an MtuExceeded signal back
    // to A. A updates PathMtuState, and the next oversized packet that
    // cannot be fragmented generates ICMPv6 Packet Too Big on TUN.
    //
    // This exercises the full PMTUD loop:
    //   1. Oversized packet forwarded A→B
    //   2. B→C forward fails (B's transport MTU 800 exceeded)
    //   3. B sends MtuExceeded signal back to A
    //   4. A receives signal, updates PathMtuState for C
    //   5. Next oversized packet that cannot be fragmented → ICMPv6 PTB on TUN
    let mtus = [1400, 800, 800];
    let edges = vec![(0, 1), (1, 2)];
    let mut nodes = run_tree_test_with_mtus(&mtus, &edges).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node2_addr = *nodes[2].node.node_addr();

    let src_fips = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst_fips = fips_core::identity::Ipv6Address::from_node_addr(&node2_addr);

    // Register Node 2's identity in Node 0's cache
    let node2_pubkey = nodes[2].node.identity().pubkey_full();
    nodes[0].node.register_identity(node2_addr, node2_pubkey);

    // Establish session A→C via B (triggers routing through tree)
    nodes[0]
        .node
        .initiate_session(node2_addr, node2_pubkey)
        .await
        .unwrap();
    drain_to_quiescence(&mut nodes).await;
    assert!(
        nodes[0]
            .node
            .get_session(&node2_addr)
            .unwrap()
            .is_established(),
        "Session A→C should be established"
    );

    // Exhaust coord warmup by sending small packets first.
    // Without piggybacked coords, the wire packet is ~106 + IPv6 bytes,
    // which fits B's receive buffer (mtu+100=900) for reasonable sizes.
    // With coords (~66 extra), the wire could exceed B's recv buffer.
    for _ in 0..5 {
        let small = build_ipv6_packet(&src_fips, &dst_fips, &[0u8; 10]);
        nodes[0]
            .node
            .send_ipv6_packet(&node2_addr, &small)
            .await
            .unwrap();
    }
    drain_to_quiescence(&mut nodes).await;

    // Build an IPv6 packet that fits A's local MTU (1294) but whose wire
    // size (~750 + 106 = ~856 bytes) exceeds B's transport MTU (800).
    // effective_ipv6_mtu(1400) = 1294, effective_ipv6_mtu(800) = 694
    let oversized_payload = vec![0xABu8; 750 - 40]; // 710 bytes payload → 750-byte IPv6 packet
    let ipv6_packet = build_ipv6_packet(&src_fips, &dst_fips, &oversized_payload);
    assert_eq!(ipv6_packet.len(), 750);
    let local_effective_mtu = crate::ipv6tun::icmp::effective_ipv6_mtu(1400) as usize;
    assert!(
        ipv6_packet.len() <= local_effective_mtu,
        "packet ({}) must fit A's local MTU ({})",
        ipv6_packet.len(),
        local_effective_mtu
    );

    // Send the oversized packet — B should fail to forward and send
    // MtuExceeded signal back.
    nodes[0]
        .node
        .send_ipv6_packet(&node2_addr, &ipv6_packet)
        .await
        .unwrap();
    drain_to_quiescence(&mut nodes).await;

    // Verify PathMtuState was updated on A
    let path_mtu = {
        let entry = nodes[0].node.get_session(&node2_addr).unwrap();
        let mmp = entry.mmp().expect("session should have MMP state");
        mmp.path_mtu.current_mtu()
    };
    assert!(
        path_mtu < 1400,
        "PathMtuState should have decreased from MtuExceeded signal, got {}",
        path_mtu
    );

    // Verify path_mtu_lookup (consulted by the TUN reader/writer at TCP MSS
    // clamp time) also reflects the tightened bottleneck. The reactive
    // MtuExceeded handler writes here so subsequent SYN clamps see the
    // forward-path budget rather than the discovery reverse-path value.
    let lookup_mtu = nodes[0]
        .node
        .path_mtu_lookup_get(&dst_fips)
        .expect("path_mtu_lookup should have entry for C after MtuExceeded");
    assert!(
        lookup_mtu < 1400,
        "path_mtu_lookup should have tightened from MtuExceeded signal, got {}",
        lookup_mtu
    );

    // Now send ANOTHER oversized packet — this time handle_tun_outbound
    // should check PathMtuState and generate ICMPv6 PTB on TUN instead
    // of forwarding. A Hop-by-Hop header keeps it from being fragmented for
    // the path, which is under 1280. It is an 8-byte one in front of UDP, so
    // the ICMPv6 builder finds an upper layer and answers.
    let (tun_tx2, tun_rx2) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tun_tx2);

    let mut unfragmentable = ipv6_packet.clone();
    unfragmentable[6] = 0;
    unfragmentable[40] = 17;
    unfragmentable[41] = 0;
    nodes[0].node.handle_tun_outbound(unfragmentable).await;

    let ptb_messages: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx2.try_recv().ok()).collect();
    assert_eq!(
        ptb_messages.len(),
        1,
        "Should generate ICMPv6 PTB for oversized packet after PathMtuState update"
    );

    let ptb = &ptb_messages[0];
    assert_eq!(ptb[0] >> 4, 6, "Should be IPv6");
    assert_eq!(ptb[6], 58, "Next header should be ICMPv6 (58)");
    assert_eq!(ptb[40], 2, "ICMPv6 type should be Packet Too Big (2)");
    assert_eq!(ptb[41], 0, "ICMPv6 code should be 0");

    // Verify PTB source is the *remote peer* (original packet's destination),
    // NOT the local node. Linux ignores PTBs whose source matches a local
    // address, causing a PMTUD blackhole.
    let ptb_src = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&ptb[8..24]).unwrap());
    let ptb_dst = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&ptb[24..40]).unwrap());
    assert_eq!(
        ptb_src,
        dst_fips.to_ipv6(),
        "PTB source must be remote peer (original dst), not local node"
    );
    assert_eq!(
        ptb_dst,
        src_fips.to_ipv6(),
        "PTB destination must be local node (original src)"
    );

    // Verify reported MTU is the path MTU (not local MTU)
    let reported_mtu = u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]);
    let expected_ipv6_mtu = crate::ipv6tun::icmp::effective_ipv6_mtu(path_mtu) as u32;
    assert_eq!(
        reported_mtu, expected_ipv6_mtu,
        "ICMPv6 PTB MTU should match path IPv6 MTU (transport MTU {} - overhead)",
        path_mtu
    );

    // Verify a fitting packet still passes through without PTB
    let (tun_tx3, tun_rx3) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tun_tx3);

    let fitting_payload = vec![0xCDu8; 600 - 40]; // 600-byte IPv6 packet, well within 694
    let fitting_packet = build_ipv6_packet(&src_fips, &dst_fips, &fitting_payload);
    assert!(fitting_packet.len() <= expected_ipv6_mtu as usize);

    nodes[0].node.handle_tun_outbound(fitting_packet).await;

    let ptb_messages3: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx3.try_recv().ok()).collect();
    assert_eq!(
        ptb_messages3.len(),
        0,
        "Should not generate PTB for packet fitting within path MTU"
    );

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Reactive MtuExceeded → path_mtu_lookup focused unit tests
//
// These exercise the receive-side write path that mirrors the bottleneck
// MTU into `path_mtu_lookup` (consulted by the TUN reader/writer at
// SYN-clamp time). Discovery's reverse-path response and the FMP-promotion
// seed populate the same lookup; the reactive channel keeps it
// authoritative under forward-path-asymmetry conditions.
// ============================================================================

/// Build an MtuExceeded inner payload (35 bytes: flags + dest + reporter + mtu LE).
///
/// `handle_mtu_exceeded` receives the payload after the dispatcher strips
/// the FSP prefix and msg_type byte, so the test wire is just the body.
fn build_mtu_exceeded_inner(dest: &NodeAddr, reporter: &NodeAddr, mtu: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(35);
    buf.push(0x00); // flags (reserved)
    buf.extend_from_slice(dest.as_bytes());
    buf.extend_from_slice(reporter.as_bytes());
    buf.extend_from_slice(&mtu.to_le_bytes());
    buf
}

/// Install the half-open entry an inbound SessionSetup creates: keyed on an
/// address the sender merely claimed, awaiting msg3, not initiated by us.
///
/// This is the shape an attacker manufactures with one forged handshake
/// opening, so a routing signal naming `claimed` must not be admitted by it.
fn install_halfopen(node: &mut Node, claimed: NodeAddr) {
    let entry = crate::node::session::SessionEntry::answering_for_test(
        claimed,
        node.identity().keypair(),
        session_at(1000),
    );
    node.sessions.insert(claimed, entry);
}

/// Record that this node put a frame of `wire_len` bytes on the wire toward
/// `dest`, which is what corroborates a reactive `MtuExceeded` reporting a
/// smaller bottleneck. Honest path-MTU discovery produces this by sending;
/// a handler test that installs a session without sending has to state it.
fn note_sent_wire_len(node: &mut Node, dest: &NodeAddr, wire_len: usize) {
    node.sessions
        .get_mut(dest)
        .expect("session must exist to corroborate a report")
        .record_sent_wire_len(wire_len);
}

/// Install the entry `initiate_session` creates: an address this node chose
/// itself, with the handshake still in flight and MMP not yet initialized.
fn install_initiating(node: &mut Node, remote: &Identity) {
    let remote_addr = *remote.node_addr();
    let entry = crate::node::session::SessionEntry::opened_for_test(
        &remote.pubkey_full(),
        node.identity().keypair(),
        session_at(1000),
    );
    node.sessions.insert(remote_addr, entry);
}

#[tokio::test]
async fn test_handle_mtu_exceeded_writes_path_mtu_lookup_when_empty() {
    use crate::node::tests::spanning_tree::make_test_node;

    let mut tn = make_test_node().await;

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut tn.node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    assert!(
        tn.node.path_mtu_lookup_get(&dest_fips).is_none(),
        "lookup should start empty for this destination"
    );

    note_sent_wire_len(&mut tn.node, &dest, 1400);
    let inner = build_mtu_exceeded_inner(&dest, &reporter, 1280);
    tn.node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        tn.node.path_mtu_lookup_get(&dest_fips),
        Some(1280),
        "MtuExceeded should populate path_mtu_lookup with the bottleneck MTU"
    );
}

#[tokio::test]
async fn test_handle_mtu_exceeded_tightens_existing_path_mtu_lookup() {
    use crate::node::tests::spanning_tree::make_test_node;

    let mut tn = make_test_node().await;

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut tn.node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    // Pre-seed with a generous value (e.g., from a discovery reverse-path
    // response that didn't reflect the forward-path bottleneck).
    tn.node.path_mtu_lookup_insert(dest_fips, 1500);

    note_sent_wire_len(&mut tn.node, &dest, 1400);
    let inner = build_mtu_exceeded_inner(&dest, &reporter, 1280);
    tn.node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        tn.node.path_mtu_lookup_get(&dest_fips),
        Some(1280),
        "MtuExceeded with smaller bottleneck must tighten the lookup"
    );
}

#[tokio::test]
async fn test_handle_mtu_exceeded_keeps_tighter_existing_path_mtu_lookup() {
    use crate::node::tests::spanning_tree::make_test_node;

    let mut tn = make_test_node().await;

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut tn.node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    // Pre-seed with a tighter value than the incoming signal (e.g., from
    // a prior reactive event on a narrower hop). The clamp must never
    // loosen — keep the existing value.
    tn.node.path_mtu_lookup_insert(dest_fips, 1280);

    // A frame larger than the report, so the report is corroborated and
    // reaches the lookup write this test is about.
    note_sent_wire_len(&mut tn.node, &dest, 1600);
    let inner = build_mtu_exceeded_inner(&dest, &reporter, 1500);
    tn.node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        tn.node.path_mtu_lookup_get(&dest_fips),
        Some(1280),
        "MtuExceeded with looser bottleneck must not loosen a tighter existing value"
    );
}

#[tokio::test]
async fn test_handle_mtu_exceeded_below_floor_leaves_path_mtu_lookup_untouched() {
    use crate::node::tests::spanning_tree::make_test_node;

    // MtuExceeded is an unencrypted signal that any admitted member can send
    // for any destination this node has bound. A bottleneck this small cannot
    // describe a real path; storing it would drive the SYN-time MSS clamp to a
    // single-digit or zero segment size. The session is installed so the
    // admission gate lets the signal through and the floor is what refuses it;
    // without one this would pass whether or not the floor exists.
    let mut tn = make_test_node().await;

    let remote = Identity::generate();
    install_initiating(&mut tn.node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    let inner = build_mtu_exceeded_inner(&dest, &reporter, 100);
    tn.node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        tn.node.path_mtu_lookup_get(&dest_fips),
        None,
        "a sub-floor MtuExceeded must leave no path_mtu_lookup entry behind"
    );
}

#[tokio::test]
async fn test_sub_floor_mtu_exceeded_is_counted_separately_from_all_mtu_exceeded() {
    use crate::node::tests::spanning_tree::make_test_node;

    // `mtu_exceeded` counts every MtuExceeded regardless of value, so the
    // sub-floor subset is not separable from it. The signal is unencrypted,
    // unauthenticated and unmetered, so that subset climbing on its own is
    // the forged-signal signature and needs its own counter.
    let mut tn = make_test_node().await;

    // Bound the destination so the admission gate admits the signal and the
    // floor is what classifies it.
    let remote = Identity::generate();
    install_initiating(&mut tn.node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);

    assert_eq!(
        tn.node.metrics().errors.mtu_exceeded_below_floor.get(),
        0,
        "counter starts at zero on a fresh node"
    );

    let inner = build_mtu_exceeded_inner(
        &dest,
        &reporter,
        crate::proto::mmp::MIN_ACTIONABLE_PATH_MTU - 1,
    );
    tn.node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        tn.node.metrics().errors.mtu_exceeded_below_floor.get(),
        1,
        "a sub-floor MtuExceeded must bump the below-floor counter"
    );

    // The counter must discriminate: an actionable bottleneck is stored and
    // must bump only the all-signals counter.
    let inner = build_mtu_exceeded_inner(&dest, &reporter, 1280);
    tn.node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        tn.node.metrics().errors.mtu_exceeded_below_floor.get(),
        1,
        "an actionable MtuExceeded must not bump the below-floor counter"
    );
    assert_eq!(
        tn.node.metrics().errors.mtu_exceeded.get(),
        2,
        "the all-signals counter must count both, sub-floor and actionable"
    );
}

#[tokio::test]
async fn test_handle_mtu_exceeded_at_the_floor_still_writes_path_mtu_lookup() {
    use crate::node::tests::spanning_tree::make_test_node;

    // The guard must reject only what is below the floor. Without this the
    // floor could be widened arbitrarily and the test above would not notice.
    let mut tn = make_test_node().await;

    let remote = Identity::generate();
    install_initiating(&mut tn.node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);
    let floor = crate::proto::mmp::MIN_REACTIVE_PATH_MTU;

    note_sent_wire_len(&mut tn.node, &dest, 1400);
    let inner = build_mtu_exceeded_inner(&dest, &reporter, floor);
    tn.node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        tn.node.path_mtu_lookup_get(&dest_fips),
        Some(floor),
        "a bottleneck exactly at the floor is actionable and must be stored"
    );
}

#[tokio::test]
async fn test_forged_mtu_exceeded_of_zero_does_not_blackhole_the_session() {
    // The security property itself. MtuExceeded arrives unencrypted with no
    // sender check, so anyone who can reach this node can inject one. Applied
    // unfiltered, a reported MTU of zero drives the session's path MTU to
    // zero, and from then on the TUN send gate answers every packet with an
    // ICMPv6 Packet Too Big instead of sending it: a total blackhole for that
    // destination that survives until the daemon restarts.
    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    let src_fips = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst_fips = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);

    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .unwrap();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .is_established()
    );

    // Forge the signal: an MtuExceeded claiming the path to node 1 carries
    // nothing at all, reported by a node that is not on the path.
    let reporter = NodeAddr::from_bytes([0xEE; 16]);
    let inner = build_mtu_exceeded_inner(&node1_addr, &reporter, 0);
    nodes[0].node.handle_mtu_exceeded(&reporter, &inner).await;

    let (tun_tx, tun_rx) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tun_tx);

    let payload = vec![0u8; 560];
    let ipv6_packet = build_ipv6_packet(&src_fips, &dst_fips, &payload);
    assert_eq!(ipv6_packet.len(), 600);
    assert!(
        ipv6_packet.len() <= nodes[0].node.effective_ipv6_mtu() as usize,
        "the packet must fit the local MTU, so any PTB comes from the forged signal"
    );

    nodes[0].node.handle_tun_outbound(ipv6_packet).await;

    let tun_messages: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert!(
        tun_messages.is_empty(),
        "a forged MtuExceeded of zero must not turn ordinary packets into \
         ICMPv6 Packet Too Big; got {} message(s)",
        tun_messages.len()
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_path_broken_releases_path_mtu_lookup_entry() {
    use crate::node::tests::spanning_tree::make_test_node;
    use crate::proto::routing::PathBroken;

    // A PathBroken report declares the path to a destination gone. The stored
    // path MTU described that path, so it must not be carried onto whatever
    // path replaces it — otherwise a value learned once (or injected once)
    // outlives every route change until the daemon restarts.
    let mut tn = make_test_node().await;

    // The signal is only acted on for a destination this node has itself
    // bound, so the release is reachable only behind an installed session.
    // Without one the admission gate refuses the signal and this test would
    // observe the entry surviving for the wrong reason.
    let remote = Identity::generate();
    install_initiating(&mut tn.node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    tn.node.path_mtu_lookup_insert(dest_fips, 700);
    assert_eq!(tn.node.path_mtu_lookup_get(&dest_fips), Some(700));

    // Build the body the dispatcher would hand the handler: encode() prepends
    // a 4-byte FSP prefix and a msg_type byte, both already consumed there.
    let encoded = PathBroken::new(dest, reporter).encode();
    let inner = &encoded[5..];
    assert!(
        PathBroken::decode(inner).is_ok(),
        "the test body must decode, or the handler returns early and the \
         assertion below observes nothing"
    );

    tn.node
        .handle_path_broken(&reporter, &reporter, inner)
        .await;

    assert_eq!(
        tn.node.path_mtu_lookup_get(&dest_fips),
        None,
        "PathBroken must release the stored path MTU for the dead path"
    );
}

#[tokio::test]
async fn test_path_broken_resets_the_session_source_path_mtu() {
    use crate::node::tests::spanning_tree::make_test_node;
    use crate::proto::routing::PathBroken;

    // The other half of the same release. The map the SYN clamp reads is not
    // the only store describing the dead path: the session's own source-side
    // estimate gates every outbound packet, and the increase ladder is the
    // only thing that would ever raise it again — three matching higher
    // notifications spanning two notification intervals, which arrive only
    // while the peer is still receiving our datagrams.
    let mut tn = make_test_node().await;

    // An Established session, not an Initiating one: an Initiating entry
    // carries no MMP state at all, which would make the assertion vacuous.
    let remote = Identity::generate();
    install_established_session_with_mmp(&mut tn.node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);

    tn.node
        .get_session_mut(&dest)
        .expect("the session was just installed")
        .mmp_mut()
        .expect("install_established_session_with_mmp initialises MMP state")
        .path_mtu
        .apply_notification(800, 1_000);
    assert_eq!(
        tn.node
            .get_session(&dest)
            .and_then(|e| e.mmp())
            .map(|m| m.path_mtu.current_mtu()),
        Some(800),
        "precondition: the source-side estimate is tightened before the path dies"
    );

    // Same construction as the sibling test: encode() prepends a 4-byte FSP
    // prefix and a msg_type byte, both already consumed by the dispatcher.
    let encoded = PathBroken::new(dest, reporter).encode();
    let inner = &encoded[5..];
    assert!(
        PathBroken::decode(inner).is_ok(),
        "the test body must decode, or the handler returns early and the \
         assertion below observes nothing"
    );

    tn.node
        .handle_path_broken(&reporter, &reporter, inner)
        .await;

    assert_eq!(
        tn.node
            .get_session(&dest)
            .and_then(|e| e.mmp())
            .map(|m| m.path_mtu.current_mtu()),
        Some(u16::MAX),
        "PathBroken must return the source-side estimate to the no-measurement \
         state, so the next send re-seeds it from the outbound transport"
    );
}

/// A node with one UDP transport at `mtu`, and `path_mtu_lookup` seeded from
/// that transport's link MTU for a remote address. The remote is deliberately
/// *not* registered in `node.peers`: a test that wants the expiry pass to
/// reseed it must add the `ActivePeer` itself, so that the two tests below
/// can tell "restored by the reseed" apart from "never a candidate". The
/// remote's identity comes back too, for the `ActivePeer` such a test adds.
async fn node_with_link_seed(
    mtu: u16,
) -> (
    Node,
    Identity,
    fips_core::identity::NodeAddr,
    fips_core::identity::Ipv6Address,
    TransportId,
    TransportAddr,
) {
    use crate::transport::udp::UdpTransport;
    use crate::transport::{TransportHandle, packet_channel};

    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let (transport_packet_tx, _transport_packet_rx) = packet_channel(64);
    let transport_id = TransportId::new(1);
    let mut udp = UdpTransport::new(
        transport_id,
        Some("udp1".to_string()),
        crate::config::UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            mtu: Some(mtu),
            ..Default::default()
        },
        transport_packet_tx,
    );
    udp.start_async().await.unwrap();
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(udp));

    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();
    let remote_fips = fips_core::identity::Ipv6Address::from_node_addr(&remote_addr);
    let transport_addr = TransportAddr::from_string("127.0.0.1:2121");

    node.seed_path_mtu_for_link_peer(
        &remote_addr,
        crate::ipv6tun::link::PeerKey::from_xonly(&remote.pubkey()),
        transport_id,
        &transport_addr,
    );

    (
        node,
        remote,
        remote_addr,
        remote_fips,
        transport_id,
        transport_addr,
    )
}

#[tokio::test]
async fn test_expired_path_mtu_keeps_the_link_peer_seed() {
    use crate::peer::ActivePeer;

    // The same regression the release helper's reseed half exists to
    // prevent, reproduced on the expiry path. A tighter discovery value
    // overwrites a direct peer's link MTU under keep-tighter, so expiring it
    // with a bare removal would silently drop that peer to the conservative
    // ceiling until its link re-handshakes.
    let (mut node, remote, remote_addr, remote_fips, transport_id, transport_addr) =
        node_with_link_seed(1452).await;

    let peer_identity = PeerIdentity::from_pubkey_full(remote.pubkey_full());
    let mut peer = ActivePeer::new(peer_identity, LinkId::new(7), 0);
    peer.set_current_addr(transport_id, transport_addr);
    node.peers.raw().insert(remote_addr, peer);

    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1452),
        "precondition: the direct-link seed is in place"
    );

    let t0 = 5_000_000u64;
    node.path_mtu_lookup_learn(remote_fips, 800, crate::time::at::<HostClock>(t0));
    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(800),
        "precondition: a tighter remote-learned value is sitting on the seed"
    );

    let ttl_ms = node.config().node.cache.coord_ttl_secs * 1000;
    node.purge_expired_path_mtu(crate::time::at::<HostClock>(t0 + ttl_ms + 1));

    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1452),
        "expiring a remote value must restore the local link seed, not leave the \
         destination with no entry at all"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_local_path_mtu_seed_never_expires() {
    // Discriminating half of the test above, which on its own cannot tell
    // "the seed was restored by the reseed sweep" from "the seed was never a
    // candidate for expiry". Here the remote is not in `node.peers`, so there
    // is no reseed to mask the difference: a seed that carried a deadline
    // would be removed and stay removed.
    let (mut node, _remote, _remote_addr, remote_fips, _tid, _taddr) =
        node_with_link_seed(1452).await;
    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1452),
        "precondition: the direct-link seed is in place"
    );
    assert_eq!(
        node.path_mtu_lookup_entry(&remote_fips)
            .and_then(|e| e.learned),
        None,
        "precondition: a locally derived seed carries no deadline"
    );

    let ttl_ms = node.config().node.cache.coord_ttl_secs * 1000;
    node.purge_expired_path_mtu(crate::time::at::<HostClock>(10 * ttl_ms));

    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1452),
        "a locally derived link MTU describes a link this node can still see, \
         so no amount of elapsed time may expire it"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_mirrored_notification_path_mtu_survives_a_purge() {
    // The proactive mirror exists because a peer repeating an identical value
    // on a stable path never rewrites the entry: the handler returns early
    // when the session-side MTU is unchanged. An entry from that carrier must
    // therefore carry no deadline, or expiring it would permanently reopen
    // the gap the mirror closed, for every long-lived multi-hop destination.
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();
    let remote_fips = fips_core::identity::Ipv6Address::from_node_addr(&remote_addr);

    install_established_session_with_mmp(&mut node, &remote);

    let body = build_path_mtu_notification_body(1280);
    node.handle_session_path_mtu_notification(&remote_addr, &body);
    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1280),
        "precondition: the mirror wrote the notified value"
    );

    let ttl_ms = node.config().node.cache.coord_ttl_secs * 1000;
    node.purge_expired_path_mtu(crate::time::at::<HostClock>(10 * ttl_ms));

    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1280),
        "a value learned inside a session is released by the session, not by a \
         timer, and must survive any number of expiry passes"
    );
}

// ============================================================================
// Routing-signal admission: the named destination must be an address this
// node bound itself, either by initiating toward it or by completing the
// handshake that binds an address to a peer's static key. These signals carry
// no end-to-end authentication, so without that gate any mesh member can name
// any address and have the effects applied.
// ============================================================================

#[tokio::test]
async fn test_mtu_exceeded_naming_a_dest_with_no_session_does_not_touch_path_mtu_lookup() {
    let mut node = make_node();

    let dest = NodeAddr::from_bytes([0xCC; 16]);
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    assert!(
        node.path_mtu_lookup_get(&dest_fips).is_none(),
        "lookup should start empty for this destination"
    );

    let inner = build_mtu_exceeded_inner(&dest, &reporter, 1280);
    node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        None,
        "a signal naming an address with no session must not write the clamp"
    );
    assert_eq!(node.sessions.stats().unknown_session, 1);

    let errors = &node.metrics().errors;
    assert_eq!(
        errors.unbound.mtu.get(),
        1,
        "the refusal must be counted against the MtuExceeded counter"
    );
    assert_eq!(
        errors.unbound.coords.get(),
        0,
        "an MtuExceeded refusal must not bump the CoordsRequired counter"
    );
    assert_eq!(
        errors.unbound.broken.get(),
        0,
        "an MtuExceeded refusal must not bump the PathBroken counter"
    );
    assert_eq!(
        errors.unbound.forged.get(),
        0,
        "an absent session is an unbound refusal, not a forged pairing"
    );
    assert_eq!(
        errors.mtu_exceeded.get(),
        1,
        "the arrival counter is the denominator and counts refused arrivals too"
    );
}

#[tokio::test]
async fn test_mtu_exceeded_naming_a_dest_whose_entry_is_an_unauthenticated_responder_handshake_is_dropped()
 {
    let mut node = make_node();

    let dest = NodeAddr::from_bytes([0xCC; 16]);
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    // One forged SessionSetup naming `dest` would leave exactly this entry.
    install_halfopen(&mut node, dest);

    let inner = build_mtu_exceeded_inner(&dest, &reporter, 1280);
    node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        None,
        "a half-open entry keyed on a claimed address must not admit the signal"
    );
    assert_eq!(node.sessions.stats().unknown_session, 1);

    let errors = &node.metrics().errors;
    assert_eq!(
        errors.unbound.mtu.get(),
        1,
        "a half-open entry is an unbound refusal for MtuExceeded"
    );
    assert_eq!(
        errors.unbound.forged.get(),
        0,
        "a half-open entry is a plausible pairing, not a forged one"
    );
}

#[tokio::test]
async fn test_mtu_exceeded_for_a_session_we_initiated_seeds_path_mtu_lookup_before_establishment() {
    let mut node = make_node();

    let remote = Identity::generate();
    install_initiating(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    note_sent_wire_len(&mut node, &dest, 1400);
    let inner = build_mtu_exceeded_inner(&dest, &reporter, 1280);
    node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        Some(1280),
        "an address we chose ourselves must still seed the clamp during handshake"
    );
    assert_eq!(
        node.metrics().errors.unbound.mtu.get(),
        0,
        "an admitted signal must not be counted as refused"
    );
}

#[tokio::test]
async fn test_mtu_exceeded_from_a_third_party_forwarder_still_tightens_an_active_session() {
    let mut node = make_node();

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut node, &remote);
    let dest = *remote.node_addr();
    // A real transit reporter is neither us nor the destination.
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    note_sent_wire_len(&mut node, &dest, 1400);
    let inner = build_mtu_exceeded_inner(&dest, &reporter, 1280);
    node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        Some(1280),
        "an on-path forwarder's report must still tighten the clamp"
    );
    assert_eq!(
        node.sessions
            .get(&dest)
            .and_then(|e| e.mmp())
            .map(|m| m.path_mtu.current_mtu()),
        Some(1280),
        "the session-side path MTU must also decrease"
    );
}

#[tokio::test]
async fn test_path_broken_naming_a_dest_with_no_session_does_not_flush_cached_coords() {
    use crate::proto::routing::PathBroken;

    let mut node = make_node();

    let dest = NodeAddr::from_bytes([0xCC; 16]);
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let coords = node.tree_state().my_coords().clone();
    let _ = node
        .coord_cache_mut()
        .insert(dest, coords, crate::time::at::<HostClock>(1000));

    let encoded = PathBroken::new(dest, reporter).encode();
    node.handle_path_broken(&reporter, &reporter, &encoded[5..])
        .await;

    assert!(
        node.coord_cache()
            .get(&dest, crate::time::at::<HostClock>(1000))
            .is_some(),
        "a signal naming an address with no session must not flush its coords"
    );
    assert_eq!(node.sessions.stats().unknown_session, 1);

    let errors = &node.metrics().errors;
    assert_eq!(
        errors.unbound.broken.get(),
        1,
        "the refusal must be counted against the PathBroken counter"
    );
    assert_eq!(
        errors.unbound.mtu.get(),
        0,
        "a PathBroken refusal must not bump the MtuExceeded counter"
    );
    assert_eq!(
        errors.unbound.coords.get(),
        0,
        "a PathBroken refusal must not bump the CoordsRequired counter"
    );
    assert_eq!(
        errors.unbound.forged.get(),
        0,
        "an absent session is an unbound refusal, not a forged pairing"
    );
}

/// A session one setup opened has proven no key: it knows only the address
/// the setup claimed, where an entry once held this node's own key as a
/// placeholder for the peer's, which the identity-cache fill that runs
/// before the signal's lookup would have filed under the claimed address
/// had the signal been admitted. With no cached identity for the address
/// beforehand, none may follow.
#[tokio::test]
async fn test_path_broken_naming_a_dest_whose_entry_is_an_unauthenticated_responder_handshake_does_not_flush_cached_coords_or_cache_its_placeholder_key()
 {
    use crate::proto::routing::PathBroken;

    let mut node = make_node();

    let dest = NodeAddr::from_bytes([0xCC; 16]);
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let coords = node.tree_state().my_coords().clone();
    let _ = node
        .coord_cache_mut()
        .insert(dest, coords, crate::time::at::<HostClock>(1000));

    // One forged SessionSetup naming `dest` would leave exactly this entry.
    install_halfopen(&mut node, dest);
    assert!(!node.has_cached_identity(&dest), "precondition");

    let encoded = PathBroken::new(dest, reporter).encode();
    node.handle_path_broken(&reporter, &reporter, &encoded[5..])
        .await;

    assert!(
        node.coord_cache()
            .get(&dest, crate::time::at::<HostClock>(1000))
            .is_some(),
        "a half-open entry keyed on a claimed address must not admit the signal"
    );
    assert!(
        !node.has_cached_identity(&dest),
        "the placeholder key of a half-open entry must not be cached for the address it claims"
    );
    assert_eq!(node.sessions.stats().unknown_session, 1);

    let errors = &node.metrics().errors;
    assert_eq!(
        errors.unbound.broken.get(),
        1,
        "a half-open entry is an unbound refusal for PathBroken"
    );
    assert_eq!(
        errors.unbound.forged.get(),
        0,
        "a half-open entry is a plausible pairing, not a forged one"
    );
}

#[tokio::test]
async fn test_path_broken_for_a_session_we_initiated_still_flushes_cached_coords() {
    use crate::proto::routing::PathBroken;

    let mut node = make_node();

    let remote = Identity::generate();
    install_initiating(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let coords = node.tree_state().my_coords().clone();
    let _ = node
        .coord_cache_mut()
        .insert(dest, coords, crate::time::at::<HostClock>(1000));

    let encoded = PathBroken::new(dest, reporter).encode();
    node.handle_path_broken(&reporter, &reporter, &encoded[5..])
        .await;

    assert!(
        node.coord_cache()
            .get(&dest, crate::time::at::<HostClock>(1000))
            .is_none(),
        "handshake-time recovery must still flush coords for an address we chose"
    );
}

#[tokio::test]
async fn test_coords_required_naming_a_dest_with_no_session_is_counted_as_an_unknown_session_reject()
 {
    use crate::proto::routing::CoordsRequired;

    let mut node = make_node();

    let dest = NodeAddr::from_bytes([0xCC; 16]);
    let reporter = NodeAddr::from_bytes([0xBB; 16]);

    let encoded = CoordsRequired::new(dest, reporter).encode();
    node.handle_coords_required(&reporter, &encoded[5..]).await;
    assert_eq!(node.sessions.stats().unknown_session, 1);

    // A second identical signal is refused the same way. This does not pin
    // the gate's position relative to the response rate limiter: should_send
    // returning false would not short-circuit the handler, so this counter
    // reaches 2 either way. The ordering is pinned by
    // test_coords_required_for_an_unbound_dest_never_reaches_the_response_rate_limiter.
    node.handle_coords_required(&reporter, &encoded[5..]).await;
    assert_eq!(node.sessions.stats().unknown_session, 2);

    let errors = &node.metrics().errors;
    assert_eq!(
        errors.unbound.coords.get(),
        2,
        "both refusals must be counted against the CoordsRequired counter"
    );
    assert_eq!(
        errors.unbound.broken.get(),
        0,
        "a CoordsRequired refusal must not bump the PathBroken counter"
    );
    assert_eq!(
        errors.unbound.mtu.get(),
        0,
        "a CoordsRequired refusal must not bump the MtuExceeded counter"
    );
    assert_eq!(
        errors.unbound.forged.get(),
        0,
        "an absent session is an unbound refusal, not a forged pairing"
    );
    assert_eq!(
        errors.coords_required.get(),
        2,
        "the arrival counter is the denominator and counts refused arrivals too"
    );
}

#[tokio::test]
async fn test_coords_required_for_an_unbound_dest_never_reaches_the_response_rate_limiter() {
    use crate::proto::routing::CoordsRequired;

    let mut node = make_node();

    let dest = NodeAddr::from_bytes([0xCC; 16]);
    let reporter = NodeAddr::from_bytes([0xBB; 16]);

    assert_eq!(
        node.sessions.replies(),
        0,
        "precondition: the response rate limiter holds nothing before the signal"
    );

    let encoded = CoordsRequired::new(dest, reporter).encode();
    node.handle_coords_required(&reporter, &encoded[5..]).await;

    assert_eq!(node.sessions.stats().unknown_session, 1);
    assert_eq!(
        node.sessions.replies(),
        0,
        "an inadmissible signal must be refused before should_send can insert \
         the attacker-chosen address into last_sent"
    );
}

#[tokio::test]
async fn test_coords_required_for_a_bound_dest_does_reach_the_response_rate_limiter() {
    use crate::proto::routing::CoordsRequired;

    let mut node = make_node();

    let remote = Identity::generate();
    install_initiating(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);

    let encoded = CoordsRequired::new(dest, reporter).encode();
    node.handle_coords_required(&reporter, &encoded[5..]).await;

    assert_eq!(node.sessions.stats().unknown_session, 0);
    assert_eq!(
        node.sessions.replies(),
        1,
        "an admitted signal must still consult the response rate limiter"
    );
}

#[tokio::test]
async fn test_mtu_exceeded_whose_claimed_source_is_the_destination_it_names_is_dropped() {
    let mut node = make_node();

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut node, &remote);
    let dest = *remote.node_addr();
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    // The emitter of a routing signal is by construction a transit node for
    // the datagram it is reporting on, so it is never that datagram's own
    // destination. A signal claiming otherwise is malformed.
    let inner = build_mtu_exceeded_inner(&dest, &dest, 1280);
    node.handle_mtu_exceeded(&dest, &inner).await;

    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        None,
        "a signal whose claimed source is the destination it names must be dropped"
    );
    assert_eq!(node.sessions.stats().unknown_session, 1);

    let errors = &node.metrics().errors;
    assert_eq!(
        errors.unbound.mtu.get(),
        1,
        "the refusal must still be counted against the MtuExceeded counter"
    );
    assert_eq!(
        errors.unbound.forged.get(),
        1,
        "a src equal to the dest it names is a structurally impossible pairing"
    );
}

#[tokio::test]
async fn test_coords_required_naming_this_node_as_the_destination_counts_a_forged_pairing() {
    use crate::proto::routing::CoordsRequired;

    let mut node = make_node();

    // A datagram addressed to this node is delivered locally before any
    // forwarding, so no honest transit router ever emits a signal naming
    // us as the destination. This clause can only be reached by fabrication.
    let dest = *node.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);

    let encoded = CoordsRequired::new(dest, reporter).encode();
    node.handle_coords_required(&reporter, &encoded[5..]).await;

    assert_eq!(node.sessions.stats().unknown_session, 1);
    let errors = &node.metrics().errors;
    assert_eq!(
        errors.unbound.coords.get(),
        1,
        "the refusal must be counted against the CoordsRequired counter"
    );
    assert_eq!(
        errors.unbound.forged.get(),
        1,
        "a signal naming this node as the destination is a forged pairing"
    );
    assert_eq!(
        errors.unbound.broken.get(),
        0,
        "a CoordsRequired refusal must not bump the PathBroken counter"
    );
    assert_eq!(
        errors.unbound.mtu.get(),
        0,
        "a CoordsRequired refusal must not bump the MtuExceeded counter"
    );
}

// ============================================================================
// Proactive PathMtuNotification → path_mtu_lookup focused unit tests
//
// These exercise the receive-side write path that mirrors the proactive
// end-to-end echo into `path_mtu_lookup`. Without this mirror, new TCP
// flows opened on a path the proactive notification has tightened keep
// getting clamped by the staler discovery-time value until a reactive
// MtuExceeded fires for those flows — long-lived stable paths can sit
// in the gap indefinitely.
// ============================================================================

/// Build a PathMtuNotification body (2 bytes: path_mtu LE).
fn build_path_mtu_notification_body(mtu: u16) -> Vec<u8> {
    mtu.to_le_bytes().to_vec()
}

/// Insert an Established session with MMP initialized so the proactive
/// PathMtuNotification handler can apply notifications.
fn install_established_session_with_mmp(node: &mut Node, remote: &Identity) {
    let session = make_noise_session(node.identity(), remote);
    let remote_addr = *remote.node_addr();
    let mut entry =
        crate::node::session::SessionEntry::keyed(remote_addr, session, session_at(1000), true);
    entry.init_mmp(&node.config().node.session_mmp);
    node.sessions.insert(remote_addr, entry);
}

#[test]
fn test_handle_path_mtu_notification_writes_path_mtu_lookup_when_empty() {
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();
    let remote_fips = fips_core::identity::Ipv6Address::from_node_addr(&remote_addr);

    install_established_session_with_mmp(&mut node, &remote);

    assert!(
        node.path_mtu_lookup_get(&remote_fips).is_none(),
        "lookup should start empty for this destination"
    );

    let body = build_path_mtu_notification_body(1280);
    node.handle_session_path_mtu_notification(&remote_addr, &body);

    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1280),
        "PathMtuNotification should populate path_mtu_lookup with the reported MTU"
    );
}

#[test]
fn test_handle_path_mtu_notification_tightens_existing_path_mtu_lookup() {
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();
    let remote_fips = fips_core::identity::Ipv6Address::from_node_addr(&remote_addr);

    install_established_session_with_mmp(&mut node, &remote);

    // Pre-seed with a generous value (e.g., from the discovery seed at link
    // promotion time, before the destination's proactive echo arrived).
    node.path_mtu_lookup_insert(remote_fips, 1500);

    let body = build_path_mtu_notification_body(1280);
    node.handle_session_path_mtu_notification(&remote_addr, &body);

    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1280),
        "PathMtuNotification with smaller MTU must tighten the lookup"
    );
}

#[test]
fn test_handle_path_mtu_notification_keeps_tighter_existing_path_mtu_lookup() {
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();
    let remote_fips = fips_core::identity::Ipv6Address::from_node_addr(&remote_addr);

    install_established_session_with_mmp(&mut node, &remote);

    // Pre-seed with a tighter value than what the proactive notification
    // reports (e.g., from a prior reactive MtuExceeded on a narrower hop).
    // The mirror must never loosen the clamp.
    node.path_mtu_lookup_insert(remote_fips, 1200);

    let body = build_path_mtu_notification_body(1400);
    node.handle_session_path_mtu_notification(&remote_addr, &body);

    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1200),
        "PathMtuNotification with looser MTU must not loosen a tighter existing value"
    );
}

#[test]
fn test_handle_path_mtu_notification_no_session_no_op() {
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();
    let remote_fips = fips_core::identity::Ipv6Address::from_node_addr(&remote_addr);

    // No session installed. The handler should drop the notification entirely.
    let body = build_path_mtu_notification_body(1280);
    node.handle_session_path_mtu_notification(&remote_addr, &body);

    assert!(
        node.path_mtu_lookup_get(&remote_fips).is_none(),
        "PathMtuNotification with no session must not touch path_mtu_lookup"
    );
}

#[test]
fn test_sub_floor_path_mtu_notification_is_ignored_and_counted() {
    // The state machine returns the same `false` for a sub-floor refusal as
    // for an ordinary no-change, so without a counter at the caller the
    // refusal is indistinguishable from the common case. This arrives on the
    // decrypted path, so a rising count means an authenticated peer is
    // sending unusable values.
    let mut node = make_node();
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();
    let remote_fips = fips_core::identity::Ipv6Address::from_node_addr(&remote_addr);

    install_established_session_with_mmp(&mut node, &remote);

    assert_eq!(
        node.metrics().errors.path_mtu_notif_below_floor.get(),
        0,
        "counter starts at zero on a fresh node"
    );

    let body = build_path_mtu_notification_body(crate::proto::mmp::MIN_ACTIONABLE_PATH_MTU - 1);
    node.handle_session_path_mtu_notification(&remote_addr, &body);

    assert_eq!(
        node.metrics().errors.path_mtu_notif_below_floor.get(),
        1,
        "a sub-floor PathMtuNotification must bump the below-floor counter"
    );
    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        None,
        "a sub-floor PathMtuNotification must leave no path_mtu_lookup entry"
    );

    // The counter must discriminate: an actionable value is applied and must
    // not bump it.
    let body = build_path_mtu_notification_body(1280);
    node.handle_session_path_mtu_notification(&remote_addr, &body);

    assert_eq!(
        node.metrics().errors.path_mtu_notif_below_floor.get(),
        1,
        "an actionable PathMtuNotification must not bump the below-floor counter"
    );
    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1280),
        "the actionable value must still be applied after a refused one"
    );
}

#[tokio::test]
async fn test_idle_session_purge_keeps_link_peer_path_mtu_seed() {
    use crate::peer::ActivePeer;
    use crate::transport::udp::UdpTransport;
    use crate::transport::{TransportHandle, packet_channel};

    // Releasing on idle expiry must not throw away what local configuration
    // knows. Idle expiry removes an end-to-end session; the FMP link to a
    // directly connected peer stays up, and its link MTU is seeded only on
    // link promotion. A blanket removal here would drop that peer to the
    // conservative ceiling for every later flow until the link re-handshakes.
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let (transport_packet_tx, _transport_packet_rx) = packet_channel(64);
    let transport_id = TransportId::new(1);
    let mut udp = UdpTransport::new(
        transport_id,
        Some("udp1".to_string()),
        crate::config::UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            mtu: Some(1452),
            ..Default::default()
        },
        transport_packet_tx,
    );
    udp.start_async().await.unwrap();
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(udp));

    // A directly connected peer, seeded from its link MTU the way FMP
    // promotion seeds it, with an end-to-end session on top.
    let remote = Identity::generate();
    let remote_addr = *remote.node_addr();
    let remote_fips = fips_core::identity::Ipv6Address::from_node_addr(&remote_addr);
    let transport_addr = TransportAddr::from_string("127.0.0.1:2121");

    let peer_identity = PeerIdentity::from_pubkey_full(remote.pubkey_full());
    let mut peer = ActivePeer::new(peer_identity, LinkId::new(7), 0);
    peer.set_current_addr(transport_id, transport_addr.clone());
    node.peers.raw().insert(remote_addr, peer);

    node.seed_path_mtu_for_link_peer(
        &remote_addr,
        crate::ipv6tun::link::PeerKey::from_xonly(&remote.pubkey()),
        transport_id,
        &transport_addr,
    );
    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1452),
        "precondition: the direct-link seed is in place"
    );

    let session = make_noise_session(node.identity(), &remote);
    let entry =
        crate::node::session::SessionEntry::keyed(remote_addr, session, session_at(1000), true);
    node.sessions.insert(remote_addr, entry);

    node.purge_idle_sessions(session_at(1000 + 92_000));
    assert_eq!(node.session_count(), 0, "precondition: the session expired");

    assert_eq!(
        node.path_mtu_lookup_get(&remote_fips),
        Some(1452),
        "idle expiry must leave the locally derived link MTU in place"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

// ============================================================================
// Session identity binding: XK msg3 source address / static key
// ============================================================================

/// Helper: open a session on `node` for a setup `initiator_identity` writes
/// under the claimed address `claimed`, at `now`, and return the session with
/// its candidate held, plus the msg3 the initiator writes on the ack.
///
/// The msg3 is cryptographically valid for the candidate and carries
/// `initiator_identity`'s static key, which is exactly the shape of the
/// defect when `claimed` is not that key's address: a peer that completes a
/// real handshake while the datagram claims somebody else's source address.
fn drive_xk_to_msg3(
    node: &Node,
    claimed: NodeAddr,
    initiator_identity: &Identity,
    now: crate::node::session::SessionInstant,
) -> (crate::node::session::SessionEntry, Vec<u8>) {
    use crate::noise::HandshakeState;

    let mut initiator = HandshakeState::new_xk_initiator(
        initiator_identity.keypair(),
        node.identity().pubkey_full(),
    );
    let mut init_epoch = [0u8; 8];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut init_epoch);
    initiator.set_local_epoch(init_epoch);

    let msg1 = initiator.write_xk_message_1().unwrap();
    let carrier = stub_link_peer();
    let (entry, out) = crate::node::session::SessionEntry::answering(
        claimed,
        &msg1,
        carrier,
        crate::proto::stp::TreeCoordinate::root(carrier),
        node.session_params(),
        &node.session_node_keys(),
        *node.node_addr(),
        now,
    );
    let msg2 = out
        .into_iter()
        .find_map(|o| match o {
            fips_core::proto::rekey::Output::Send { msg, .. } => Some(msg),
            _ => None,
        })
        .expect("the setup is held and acknowledged");
    initiator.read_xk_message_2(&msg2).unwrap();
    let msg3 = initiator.write_xk_message_3().unwrap();

    (entry, msg3)
}

/// Helper: generate an identity whose full public key has odd parity.
fn generate_odd_parity_identity() -> Identity {
    loop {
        let id = Identity::generate();
        if id.pubkey_full().serialize()[0] == 0x03 {
            return id;
        }
    }
}

#[tokio::test]
async fn test_session_msg3_rejects_spoofed_source_address() {
    let mut node = make_node();
    let attacker = Identity::generate();
    let victim = Identity::generate();
    let victim_addr = *victim.node_addr();

    // Half-open session recorded under the victim's address, as the setup
    // handler opens it from the claimed source. Its only candidate goes with
    // the msg3, and the session with it.
    let (entry, msg3) = drive_xk_to_msg3(&node, victim_addr, &attacker, Node::session_now());
    node.sessions.insert(victim_addr, entry);

    node.handle_session_payload(
        &victim_addr,
        &stub_link_peer(),
        &SessionMsg3::new(msg3).encode(),
        1280,
        false,
    )
    .await;

    assert_eq!(
        node.session_count(),
        0,
        "session must not be installed under an address the peer's key does not derive"
    );
    assert_eq!(
        node.identity_cache_len(),
        0,
        "identity cache must not be poisoned with the spoofed address"
    );
    assert_eq!(node.sessions.stats().addr_mismatch, 1);
}

#[tokio::test]
async fn test_session_msg3_accepts_matching_source_address() {
    let mut node = make_node();
    let peer = Identity::generate();
    let peer_addr = *peer.node_addr();

    let (entry, msg3) = drive_xk_to_msg3(&node, peer_addr, &peer, Node::session_now());
    assert_eq!(
        (entry.identity(), entry.peer_key()),
        (fips_core::proto::rekey::Identity::Claimed(peer_addr), None),
        "before its msg3 the session knows only the address the setup claimed"
    );
    node.sessions.insert(peer_addr, entry);

    node.handle_session_payload(
        &peer_addr,
        &stub_link_peer(),
        &SessionMsg3::new(msg3).encode(),
        1280,
        false,
    )
    .await;

    assert!(
        node.sessions
            .get(&peer_addr)
            .is_some_and(|e| e.is_established()),
        "an honest initiator using its own address must still establish"
    );
    assert_eq!(
        node.get_session(&peer_addr).and_then(|e| e.peer_key()),
        Some(peer.pubkey()),
        "the completion bonds the key its msg3 authenticated"
    );
    assert_eq!(node.identity_cache_len(), 1);
    assert_eq!(node.sessions.stats().addr_mismatch, 0);
}

#[tokio::test]
async fn test_rekey_msg3_rejects_different_static_key() {
    let mut node = make_node();
    let legit = Identity::generate();
    let attacker = Identity::generate();
    let peer_addr = *legit.node_addr();

    let session = make_noise_session(node.identity(), &legit);
    let entry =
        crate::node::session::SessionEntry::keyed(peer_addr, session, session_at(1000), true);

    // A rekey setup held beside the session, but written by a different
    // identity.
    node.sessions.insert(peer_addr, entry);
    let msg3 = hold_rekey_setup(&mut node, &peer_addr, &attacker);

    node.handle_session_payload(
        &peer_addr,
        &stub_link_peer(),
        &SessionMsg3::new(msg3).encode(),
        1280,
        false,
    )
    .await;

    let entry = node
        .sessions
        .get(&peer_addr)
        .expect("existing session must survive a spoofed rekey");
    assert!(entry.is_established());
    assert!(
        entry.pending_new_session().is_none() && !entry.is_draining(),
        "a rekey from a different static key must not become the session's keys"
    );
    assert_eq!(
        entry.candidate_count(),
        0,
        "the candidate it completed goes"
    );
    assert_eq!(node.sessions.stats().rekey_key_mismatch, 1);
}

#[tokio::test]
async fn test_rekey_msg3_accepts_established_peer_key() {
    let mut node = make_node();
    let legit = Identity::generate();
    let peer_addr = *legit.node_addr();

    let session = make_noise_session(node.identity(), &legit);
    let entry =
        crate::node::session::SessionEntry::keyed(peer_addr, session, session_at(1000), true);

    node.sessions.insert(peer_addr, entry);
    let msg3 = hold_rekey_setup(&mut node, &peer_addr, &legit);

    node.handle_session_payload(
        &peer_addr,
        &stub_link_peer(),
        &SessionMsg3::new(msg3).encode(),
        1280,
        false,
    )
    .await;

    let entry = node.sessions.get(&peer_addr).expect("session present");
    assert!(
        entry.is_draining(),
        "the responder must cut over to the peer's rekey at its msg3"
    );
    assert_eq!(node.sessions.stats().rekey_key_mismatch, 0);
}

#[tokio::test]
async fn test_rekey_msg3_accepts_odd_parity_peer_stored_as_even() {
    let mut node = make_node();
    let legit = generate_odd_parity_identity();
    let peer_addr = *legit.node_addr();

    // The stored key is the even-parity synthesis an npub-sourced peer
    // identity produces; the peer's real key has odd parity. This must
    // still be accepted, or every peer-initiated rekey against roughly
    // half of all peers would be rejected.
    let stored_pubkey =
        fips_core::identity::PeerIdentity::from_pubkey(legit.pubkey()).pubkey_full();
    assert_ne!(
        stored_pubkey,
        legit.pubkey_full(),
        "test fixture must actually differ in parity"
    );

    let session = make_noise_session(node.identity(), &legit);
    let entry =
        crate::node::session::SessionEntry::keyed(peer_addr, session, session_at(1000), true);

    node.sessions.insert(peer_addr, entry);
    let msg3 = hold_rekey_setup(&mut node, &peer_addr, &legit);

    node.handle_session_payload(
        &peer_addr,
        &stub_link_peer(),
        &SessionMsg3::new(msg3).encode(),
        1280,
        false,
    )
    .await;

    let entry = node.sessions.get(&peer_addr).expect("session present");
    assert!(
        entry.is_draining(),
        "a parity-normalized stored key must not reject a legitimate rekey"
    );
    assert_eq!(node.sessions.stats().rekey_key_mismatch, 0);
}

/// Install an established entry with a handshake armed beside it by a
/// stranger's setup, the shape a forged setup leaves behind.
///
/// Returns the node, the peer's address and the cryptographically valid msg3
/// the stranger would send to finish the handshake it armed.
fn install_a_stranger_armed_handshake(
    peer: &Identity,
    stranger: &Identity,
) -> (Node, fips_core::identity::NodeAddr, Vec<u8>) {
    let (mut node, peer_addr) = make_node_with_established_peer(peer);
    let msg3 = arm_stranger_handshake(&mut node, &peer_addr, stranger);
    (node, peer_addr, msg3)
}

/// Hold a rekey setup from a stranger beside a session that is already
/// established, as the setup handler does, and return the msg3 that
/// completes it.
fn arm_stranger_handshake(
    node: &mut Node,
    peer_addr: &fips_core::identity::NodeAddr,
    stranger: &Identity,
) -> Vec<u8> {
    hold_rekey_setup(node, peer_addr, stranger)
}

/// Hold a rekey setup written by `initiator`, under the startup epoch the
/// test fixtures record for a peer, beside `node`'s established session
/// with `peer_addr`, through its rekey machine as the setup handler does,
/// and return the msg3 that completes it.
fn hold_rekey_setup(
    node: &mut Node,
    peer_addr: &fips_core::identity::NodeAddr,
    initiator: &Identity,
) -> Vec<u8> {
    use crate::noise::HandshakeState;
    use fips_core::proto::rekey::{MsgKind, Output};

    let mut hs =
        HandshakeState::new_xk_initiator(initiator.keypair(), node.identity().pubkey_full());
    hs.set_local_epoch(crate::node::session::TEST_PEER_EPOCH);
    let msg1 = hs.write_xk_message_1().expect("msg1 builds");
    let local = node.session_node_keys();
    let route = node.tree_state().my_coords().clone();
    let out = node
        .sessions
        .get_mut(peer_addr)
        .expect("an established session")
        .step_setup(&msg1, *peer_addr, route, Node::session_now(), &local);
    let ack = out
        .into_iter()
        .find_map(|o| match o {
            Output::Send {
                msg,
                kind: MsgKind::Ack,
                ..
            } => Some(msg),
            _ => None,
        })
        .expect("the setup is held and acknowledged");
    hs.read_xk_message_2(&ack).expect("the ack reads");
    hs.write_xk_message_3().expect("msg3 builds")
}

#[tokio::test]
async fn test_forged_msg3_against_a_peer_armed_handshake_leaves_the_session_keys_intact() {
    let peer = Identity::generate();
    let stranger = Identity::generate();
    let (mut node, peer_addr, valid_msg3) = install_a_stranger_armed_handshake(&peer, &stranger);

    // Garbage of the right length: `read_xk_message_3` fails on the AEAD.
    let forged = SessionMsg3::new(vec![0u8; fips_core::noise::XK_HANDSHAKE_MSG3_SIZE]).encode();
    node.handle_session_payload(&peer_addr, &stub_link_peer(), &forged, 1280, false)
        .await;

    let entry = node.sessions.get(&peer_addr).expect("session present");
    assert!(
        entry.is_established() && !entry.is_draining(),
        "an unauthenticated msg3 must leave the running session's keys as \
         they were"
    );
    assert_eq!(
        entry.candidate_count(),
        1,
        "an unreadable msg3 must not discard the candidate it failed against"
    );

    // The candidate's handshake is as it was: the msg3 that genuinely
    // finishes it still reads, and the bond to the peer's key, not the read,
    // refuses it.
    node.handle_session_payload(
        &peer_addr,
        &stub_link_peer(),
        &SessionMsg3::new(valid_msg3).encode(),
        1280,
        false,
    )
    .await;
    assert_eq!(
        node.sessions.stats().rekey_key_mismatch,
        1,
        "the kept handshake must still read the msg3 that finishes it"
    );
    let entry = node.sessions.get(&peer_addr).expect("session present");
    assert!(
        !entry.is_draining(),
        "a stranger's msg3 must not cut the session over"
    );
    assert_eq!(entry.candidate_count(), 0);
}

#[tokio::test]
async fn test_rekey_msg3_from_a_different_static_key_leaves_the_session_keys_intact() {
    let peer = Identity::generate();
    let stranger = Identity::generate();
    let (mut node, peer_addr, valid_msg3) = install_a_stranger_armed_handshake(&peer, &stranger);

    // Cryptographically valid for the handshake the stranger armed, so
    // `read_xk_message_3` succeeds and the key-mismatch branch decides.
    node.handle_session_payload(
        &peer_addr,
        &stub_link_peer(),
        &SessionMsg3::new(valid_msg3).encode(),
        1280,
        false,
    )
    .await;

    let entry = node.sessions.get(&peer_addr).expect("session present");
    assert!(
        entry.is_established() && !entry.is_draining(),
        "a msg3 whose static key is not this session's peer must not cut the \
         session over"
    );
    assert_eq!(
        node.sessions.stats().rekey_key_mismatch,
        1,
        "the key mismatch must still be counted, so this test also pins that \
         the refusal itself did not move"
    );
}

// ============================================================================
// Integration tests: a setup message naming an established peer
// ============================================================================

/// Build a two-node routable mesh with default configs and every node's
/// coordinate cache populated.
async fn make_routable_pair() -> Vec<TestNode> {
    let configs = (0..2).map(|_| Config::new()).collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    nodes
}

/// A test node on a real UDP socket of the given MTU: the worker path
/// needs one.
#[cfg(unix)]
pub(super) async fn make_test_node_udp(mtu: u16) -> TestNode {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let config = crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(mtu),
        ..Default::default()
    };
    let (packet_tx, packet_rx) = packet_channel(256);
    let mut transport =
        crate::transport::udp::UdpTransport::new(transport_id, None, config, packet_tx);
    transport.start_async().await.unwrap();
    let addr = TransportAddr::from_string(&transport.local_addr().unwrap().to_string());
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(transport));
    TestNode {
        node,
        transport_id,
        packet_rx: crate::node::tests::spanning_tree::bridge_to_unbounded(packet_rx),
        addr,
    }
}

/// How long the session tests' setup waits for both sides to be established.
///
/// Sized for a loaded host, the same figure the bootstrap tests give peering.
/// Measured on the wall clock, because one caller pauses tokio time and a
/// paused clock would run out a tokio bound at once.
const SESSION_SETUP_BOUND: Duration = Duration::from_secs(10);

/// Establish an FSP session from nodes[0] to nodes[1] and assert both sides
/// reached Established.
pub(super) async fn establish_pair_session(nodes: &mut [TestNode]) {
    establish_pair_session_within(nodes, SESSION_SETUP_BOUND).await;
}

/// Establish an FSP session from nodes[0] to nodes[1], waiting up to `bound`
/// of wall time, and assert both sides reached Established.
///
/// The three 20 ms drain passes come first, unconditionally: on loopback they
/// carry the three-message handshake one hop per pass, so a setup that
/// completes in them returns exactly as it always has. Only a setup still
/// short of Established after them keeps draining, until the bound.
async fn establish_pair_session_within(nodes: &mut [TestNode], bound: Duration) {
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();
    let deadline = std::time::Instant::now() + bound;

    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .expect("initiate_session failed");

    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(nodes).await;
    }

    let established = |nodes: &[TestNode]| {
        nodes[0]
            .node
            .get_session(&node1_addr)
            .is_some_and(|e| e.is_established())
            && nodes[1]
                .node
                .get_session(&node0_addr)
                .is_some_and(|e| e.is_established())
    };
    while !established(nodes) && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(nodes).await;
    }

    assert!(
        established(nodes),
        "the pair's session must be established before the test body: after {:?} \
         initiator {}, responder {}",
        bound,
        setup_state(&nodes[0].node, &node1_addr),
        setup_state(&nodes[1].node, &node0_addr),
    );
}

/// Name the state of `node`'s session entry for `peer`, for a setup failure.
fn setup_state(node: &Node, peer: &NodeAddr) -> &'static str {
    match node.get_session(peer) {
        None => "absent",
        Some(e) if e.is_established() => "established",
        Some(e) if e.is_initiating() => "initiating",
        Some(e) if e.is_awaiting_msg3() => "awaiting msg3",
        Some(_) => "no state",
    }
}

#[tokio::test]
async fn a_session_setup_whose_packets_arrive_late_is_still_established_before_the_test_body() {
    let mut nodes = make_routable_pair().await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    // Each of the handshake's three hops now takes 100 ms, longer than the
    // whole of a fixed 60 ms setup window.
    for node in &nodes {
        delay_loopback_delivery(node, Some(Duration::from_millis(100)));
    }
    establish_pair_session(&mut nodes).await;

    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .is_some_and(|e| e.is_established()),
        "the initiator must be established once the setup returns"
    );
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .is_some_and(|e| e.is_established()),
        "the responder must be established once the setup returns"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
#[should_panic(expected = "must be established before the test body")]
async fn a_session_setup_that_never_completes_fails_at_the_bound() {
    let mut nodes = make_routable_pair().await;

    // The responder never hears the setup, so the wait has to give up at its
    // bound rather than hide a handshake that cannot finish.
    delay_loopback_delivery(&nodes[1], None);
    establish_pair_session_within(&mut nodes, Duration::from_millis(300)).await;
}

/// Forge a SessionSetup carrying an unrelated ephemeral but claiming
/// `nodes[0]`'s coordinates, as an attacker able to reach `nodes[1]` would.
fn forge_setup_from_stranger(nodes: &[TestNode]) -> Vec<u8> {
    use crate::noise::HandshakeState;
    use crate::proto::fsp::SessionSetup;

    let attacker = Identity::generate();
    let mut handshake = HandshakeState::new_xk_initiator(
        attacker.keypair(),
        nodes[1].node.identity().pubkey_full(),
    );
    handshake.set_local_epoch([0xA5; 8]);
    let msg1 = handshake
        .write_xk_message_1()
        .expect("attacker msg1 must build");

    SessionSetup::new(
        nodes[0].node.tree_state().my_coords().clone(),
        nodes[1].node.tree_state().my_coords().clone(),
    )
    .with_handshake(msg1)
    .encode()
}

#[tokio::test]
async fn test_forged_setup_naming_established_peer_leaves_session_carrying_traffic() {
    let mut nodes = make_routable_pair().await;
    establish_pair_session(&mut nodes).await;

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let recv_before = nodes[1]
        .node
        .get_session(&node0_addr)
        .unwrap()
        .traffic_counters()
        .1;

    let forged = forge_setup_from_stranger(&nodes);
    nodes[1]
        .node
        .handle_session_payload(&node0_addr, &node0_addr, &forged, 1280, false)
        .await;

    let entry = nodes[1]
        .node
        .get_session(&node0_addr)
        .expect("the established entry must survive an unauthenticated setup");
    assert!(
        entry.is_established(),
        "an unauthenticated setup must not replace the established session"
    );
    assert_eq!(
        entry.candidate_count(),
        1,
        "the forged setup must have been held as a candidate, not dropped \
         for an unrelated reason"
    );
    assert_eq!(
        nodes[1].node.sessions.stats().rekey_armed,
        1,
        "answering an unauthenticated setup must be counted, since the DEBUG \
         line at that site is invisible at the default level"
    );

    // The session must still decrypt the real peer's next frame.
    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, b"after the forgery")
        .await
        .expect("send_session_data failed");
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    let recv_after = nodes[1]
        .node
        .get_session(&node0_addr)
        .unwrap()
        .traffic_counters()
        .1;
    assert!(
        recv_after > recv_before,
        "the real peer's frame must still decrypt: received {} packets before, {} after",
        recv_before,
        recv_after
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_genuine_peer_restart_reestablishes_session() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    nodes[0].node.remove_session(&node1_addr);
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .expect("re-initiate_session failed");

    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }

    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .expect("responder entry present")
            .is_draining(),
        "the restarted peer's msg3 must have cut node 1 over to its keys"
    );

    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, b"after the restart")
        .await
        .expect("send_session_data failed");
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    let entry = nodes[1].node.get_session(&node0_addr).unwrap();
    assert!(
        entry.traffic_counters().1 > 0,
        "node 1 must have decrypted the restarted peer's frame"
    );

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Integration tests: the per-link-peer session-setup limiter
// ============================================================================

/// Build a two-node routable mesh with the setup limiter sized for a test.
async fn make_setup_limited_pair(burst: u32, rate: f64) -> Vec<TestNode> {
    let configs = (0..2)
        .map(|_| {
            let mut config = Config::new();
            config.node.rate_limit.session_setup_burst = burst;
            config.node.rate_limit.session_setup_rate = rate;
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    nodes
}

/// Deliver one forged SessionSetup to `nodes[1]` over the link from
/// `nodes[0]`, naming a fresh source address nobody has seen.
///
/// Driven through `handle_session_datagram` rather than
/// `handle_session_payload` for two reasons: it is the only path that binds
/// the link peer the limiter keys on, and its coordinate-cache warming is
/// what gives the forged address a route, without which the ack send fails
/// and the entry is never inserted even in unlimited code.
pub(super) async fn deliver_forged_setup_over_link(nodes: &mut [TestNode]) {
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let forged_src = *Identity::generate().node_addr();

    let setup = forge_setup_from_stranger(nodes);
    let datagram = SessionDatagram::new(forged_src, node1_addr, setup).with_ttl(64);
    let encoded = datagram.encode();

    nodes[1]
        .node
        .handle_session_datagram(&node0_addr, &encoded[1..], false)
        .await;
}

#[tokio::test]
async fn test_forged_setups_from_one_link_peer_stop_creating_session_entries_once_the_bucket_is_drained()
 {
    const BURST: u32 = 4;
    // Slow enough that nothing refills during the test.
    let mut nodes = make_setup_limited_pair(BURST, 0.5).await;

    let before = nodes[1].node.sessions.len();
    for _ in 0..BURST {
        deliver_forged_setup_over_link(&mut nodes).await;
    }
    assert_eq!(
        nodes[1].node.sessions.len(),
        before + BURST as usize,
        "the burst must be admitted, or this test would pass for the wrong reason"
    );
    assert_eq!(nodes[1].node.sessions.stats().setup_rate_limited, 0);

    // Every SessionAck the handler emits goes out through
    // `send_session_datagram`, which is the only thing that bumps this
    // counter on a node with no transit traffic. A refused setup must not
    // move it: that is the ack amplification bound, measured rather than
    // argued from where the check sits.
    let originated = nodes[1].node.metrics().forwarding.originated_packets.get();

    for _ in 0..3 {
        deliver_forged_setup_over_link(&mut nodes).await;
    }

    assert_eq!(
        nodes[1].node.sessions.len(),
        before + BURST as usize,
        "a drained bucket must stop the session table growing"
    );
    assert_eq!(
        nodes[1].node.sessions.stats().setup_rate_limited,
        3,
        "each refusal must be counted; the DEBUG line is invisible by default"
    );
    assert_eq!(
        nodes[1].node.metrics().forwarding.originated_packets.get(),
        originated,
        "a refused setup must emit nothing at all, so it buys the sender no \
         packet to an address it chose"
    );

    cleanup_nodes(&mut nodes).await;
}

/// The limiter's clock for the refill test: tokio's paused clock, which the
/// test moves with `tokio::time::advance` and nothing else moves.
fn paused_now() -> crate::time::HostInstant {
    crate::time::HostInstant::from(tokio::time::Instant::now().into_std())
}

#[tokio::test]
async fn test_a_drained_setup_bucket_refills_and_admits_the_next_legitimate_setup() {
    const BURST: u32 = 2;
    const RATE: f64 = 2.0;
    let mut nodes = make_setup_limited_pair(BURST, RATE).await;

    // From here the limiter reads a clock only the test moves, so the drain
    // cannot race a refill however slowly each delivery runs, and the refill
    // below is exactly the one the test grants.
    tokio::time::pause();
    nodes[1].node.setup_clock = Some(paused_now);

    let before = nodes[1].node.sessions.stats().setup_rate_limited;
    for _ in 0..=BURST {
        deliver_forged_setup_over_link(&mut nodes).await;
    }
    assert_eq!(
        nodes[1].node.sessions.stats().setup_rate_limited,
        before + 1,
        "the burst must be admitted and the one setup past it refused"
    );

    // A full burst back from empty at the configured rate, so the legitimate
    // setup below meets a bucket the refill alone has restored. The denial
    // is transient and clears on its own; how long it lasts is a function of
    // the configured rate.
    tokio::time::advance(Duration::from_secs_f64(f64::from(BURST) / RATE)).await;
    establish_pair_session(&mut nodes).await;

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_a_drained_stranger_bucket_still_admits_a_setup_naming_an_established_peer() {
    // Burst 2: one token for the genuine msg1 that establishes the pair, one
    // for a forged stranger setup, and the third stranger setup is refused.
    let mut nodes = make_setup_limited_pair(2, 0.5).await;
    establish_pair_session(&mut nodes).await;

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    deliver_forged_setup_over_link(&mut nodes).await;
    deliver_forged_setup_over_link(&mut nodes).await;
    assert!(
        nodes[1].node.sessions.stats().setup_rate_limited > 0,
        "the stranger bucket must be drained before the established class is tested"
    );

    // The same message, but naming the established peer: this is the shape an
    // inbound rekey arrives in. It creates no new table entry, so it draws on
    // its own bucket rather than competing with stranger admission.
    let setup = forge_setup_from_stranger(&nodes);
    let datagram = SessionDatagram::new(node0_addr, node1_addr, setup).with_ttl(64);
    let encoded = datagram.encode();
    nodes[1]
        .node
        .handle_session_datagram(&node0_addr, &encoded[1..], false)
        .await;

    assert_eq!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .expect("the established session must still be there")
            .candidate_count(),
        1,
        "a drained stranger bucket must not stop an established peer's rekey \
         setup being answered: suppressed rotation is silent, and the \
         operator's only signal would be a flat rekey_armed"
    );
    assert_eq!(nodes[1].node.sessions.stats().rekey_armed, 1);

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Integration tests: the session-table population cap
// ============================================================================

/// Build a two-node routable mesh with the session table capped for a test
/// and the setup limiter opened wide, so the cap is the only thing refusing.
async fn make_session_capped_pair(max_sessions: usize) -> Vec<TestNode> {
    let configs = (0..2)
        .map(|_| {
            let mut config = Config::new();
            config.node.limits.max_sessions = max_sessions;
            config.node.rate_limit.session_setup_burst = 10_000;
            config.node.rate_limit.session_setup_rate = 10_000.0;
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    nodes
}

#[tokio::test]
async fn test_forged_setups_stop_growing_the_session_table_once_the_cap_is_reached() {
    // The table was the one remotely-grown map with no bound: each setup from
    // an address nobody has seen inserted an entry, and neither existing limit
    // reached it, the setup limiter governing arrival rate rather than
    // population and the idle purge only reaching entries a peer stops using.
    const MAX: usize = 8;
    let share = MAX / 2;
    let mut nodes = make_session_capped_pair(MAX).await;

    for _ in 0..share {
        deliver_forged_setup_over_link(&mut nodes).await;
    }
    assert_eq!(
        nodes[1].node.sessions.len(),
        share,
        "the admissible entries must be admitted, or this test would pass for \
         the wrong reason"
    );
    assert_eq!(nodes[1].node.sessions.stats().half_open_full, 0);

    // Every SessionAck goes out through `send_session_datagram`, the only
    // thing bumping this counter on a node with no transit traffic. A refused
    // setup must not move it.
    let originated = nodes[1].node.metrics().forwarding.originated_packets.get();

    for _ in 0..4 {
        deliver_forged_setup_over_link(&mut nodes).await;
    }

    assert_eq!(
        nodes[1].node.sessions.len(),
        share,
        "a table at its bound must stop growing"
    );
    assert_eq!(
        nodes[1].node.sessions.stats().half_open_full,
        4,
        "each refusal must be counted; the DEBUG line is invisible by default"
    );
    assert_eq!(
        nodes[1].node.metrics().forwarding.originated_packets.get(),
        originated,
        "a refused setup must emit nothing at all"
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_a_setup_that_would_grow_a_full_table_is_refused_and_counted() {
    // The table-full arm specifically: one established entry against a cap of
    // one, so the half-open share is not what refuses.
    let mut nodes = make_session_capped_pair(1).await;
    establish_pair_session(&mut nodes).await;
    assert_eq!(
        nodes[1].node.sessions.len(),
        1,
        "precondition: the table is full with the established peer"
    );

    let originated = nodes[1].node.metrics().forwarding.originated_packets.get();
    deliver_forged_setup_over_link(&mut nodes).await;

    assert_eq!(
        nodes[1].node.sessions.len(),
        1,
        "a full table must not grow for a stranger"
    );
    assert_eq!(nodes[1].node.sessions.stats().table_full, 1);
    assert_eq!(
        nodes[1].node.metrics().forwarding.originated_packets.get(),
        originated,
        "a refused setup must cost no ack"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Deliver to `nodes[1]`, over its link from `nodes[0]`, a new stranger's
/// setup that names `src` as its source.
async fn deliver_setup_naming(nodes: &mut [TestNode], src: NodeAddr) {
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let setup = forge_setup_from_stranger(nodes);
    let datagram = SessionDatagram::new(src, node1_addr, setup).with_ttl(64);
    let encoded = datagram.encode();
    nodes[1]
        .node
        .handle_session_datagram(&node0_addr, &encoded[1..], false)
        .await;
}

/// Two peered nodes, nodes[1] with room for `max_sessions` sessions and
/// `burst` setups over a link, which do not refill during a test.
async fn make_metered_capped_pair(max_sessions: usize, burst: u32) -> Vec<TestNode> {
    let configs = (0..2)
        .map(|_| {
            let mut config = Config::new();
            config.node.limits.max_sessions = max_sessions;
            config.node.rate_limit.session_setup_burst = burst;
            config.node.rate_limit.session_setup_rate = 0.001;
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    nodes
}

/// The cap comes before the limiter, so that a table some strangers filled
/// does not also use up what the link they came over may still open.
#[tokio::test]
async fn a_setup_refused_by_the_full_table_costs_the_link_peer_no_token() {
    let mut nodes = make_metered_capped_pair(1, 2).await;
    // Takes the first of the two tokens, and the table's one place.
    establish_pair_session(&mut nodes).await;
    for _ in 0..3 {
        deliver_forged_setup_over_link(&mut nodes).await;
    }
    let refused = nodes[1].node.sessions.stats();
    assert_eq!(
        (refused.table_full, refused.setup_rate_limited),
        (3, 0),
        "precondition: the table refused all three"
    );

    let peer = *nodes[0].node.node_addr();
    nodes[1].node.remove_session(&peer).expect("the session");
    deliver_forged_setup_over_link(&mut nodes).await;

    assert_eq!(
        nodes[1].node.sessions.stats().setup_rate_limited,
        0,
        "defect: a setup the full table refused took a token of its link peer's"
    );
    assert_eq!(nodes[1].node.sessions.len(), 1, "it opens a session");
    cleanup_nodes(&mut nodes).await;
}

/// The half-open share is asked about a setup that joins an entry only after
/// the limiter, since whether it takes a place is known only from the entry's
/// machine.
#[tokio::test]
async fn a_setup_refused_on_joining_an_entry_costs_the_link_peer_a_token() {
    let mut nodes = make_metered_capped_pair(2, 2).await;
    let claimed = *Identity::generate().node_addr();
    deliver_setup_naming(&mut nodes, claimed).await;
    assert_eq!(
        nodes[1].node.sessions.len(),
        1,
        "precondition: the first setup opened the entry, the whole share of two"
    );
    deliver_setup_naming(&mut nodes, claimed).await;
    let counts = |nodes: &[TestNode]| {
        let refused = nodes[1].node.sessions.stats();
        (refused.half_open_full, refused.setup_rate_limited)
    };
    assert_eq!(counts(&nodes), (1, 0), "precondition: the share refused it");

    deliver_setup_naming(&mut nodes, claimed).await;

    assert_eq!(
        counts(&nodes),
        (1, 1),
        "defect: a setup the share refused on joining an entry took no token"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_a_full_session_table_still_serves_a_setup_naming_an_existing_entry() {
    // The guard against writing the cap as "refuse strangers". A setup for an
    // entry already present cannot grow the table, and refusing it would break
    // the duplicate-ack resend an initiator depends on.
    let mut nodes = make_session_capped_pair(1).await;
    establish_pair_session(&mut nodes).await;

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let refused_before = nodes[1].node.sessions.stats().table_full;
    let originated = nodes[1].node.metrics().forwarding.originated_packets.get();

    // A setup naming the established peer: the shape an inbound rekey has.
    let setup = forge_setup_from_stranger(&nodes);
    let datagram = SessionDatagram::new(node0_addr, node1_addr, setup).with_ttl(64);
    let encoded = datagram.encode();
    nodes[1]
        .node
        .handle_session_datagram(&node0_addr, &encoded[1..], false)
        .await;

    assert_eq!(
        nodes[1].node.sessions.stats().table_full,
        refused_before,
        "a setup that cannot grow the table must not be refused by the cap"
    );
    assert!(
        nodes[1].node.metrics().forwarding.originated_packets.get() > originated,
        "and it must still be answered"
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_a_full_session_table_does_not_evict_an_established_session() {
    // Pins refuse-not-evict. The setup that triggers the decision is
    // unauthenticated at that point, so evicting would hand a stranger a way
    // to tear down a session it has nothing to do with.
    let mut nodes = make_session_capped_pair(1).await;
    establish_pair_session(&mut nodes).await;
    let node0_addr = *nodes[0].node.node_addr();

    for _ in 0..4 {
        deliver_forged_setup_over_link(&mut nodes).await;
    }

    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .expect("the established session must survive a flood at the cap")
            .is_established(),
        "a stranger's setup must never cost an established peer its session"
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_the_session_table_admits_again_after_the_handshake_reaper_drains_it() {
    // The cap is a ceiling, not a latch: a half-open entry ends with its last
    // candidate, 40 s after its setup, and the room it frees must be usable.
    const MAX: usize = 8;
    let share = MAX / 2;
    let mut nodes = make_session_capped_pair(MAX).await;

    for _ in 0..(share + 2) {
        deliver_forged_setup_over_link(&mut nodes).await;
    }
    assert!(
        nodes[1].node.sessions.stats().half_open_full > 0,
        "precondition: the table is refusing before the reaper runs"
    );

    let now = Node::session_now();
    nodes[1]
        .node
        .poll_session_rekeys(session_after(now, 40_001))
        .await;
    assert_eq!(
        nodes[1].node.sessions.len(),
        0,
        "precondition: the reaper freed the half-open entries"
    );

    deliver_forged_setup_over_link(&mut nodes).await;
    assert_eq!(
        nodes[1].node.sessions.len(),
        1,
        "room freed by the reaper must be usable, or the cap is a latch"
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn test_half_open_setups_cannot_consume_more_than_their_share_of_the_table() {
    // Half-open entries are unauthenticated and cheap to create, so they are
    // held to a share of the table rather than being allowed to fill it and
    // deny it to every peer that would complete a handshake.
    const MAX: usize = 16;
    let share = MAX / 2;
    let mut nodes = make_session_capped_pair(MAX).await;

    for _ in 0..(share + 2) {
        deliver_forged_setup_over_link(&mut nodes).await;
    }

    assert_eq!(
        nodes[1].node.sessions.len(),
        share,
        "half-open entries must stop at their share, well below the table cap"
    );
    assert_eq!(nodes[1].node.sessions.stats().half_open_full, 2);
    assert_eq!(
        nodes[1].node.sessions.stats().table_full,
        0,
        "the table itself is not full, so the refusals must be attributed to \
         the share rather than to the cap"
    );

    cleanup_nodes(&mut nodes).await;
}

#[test]
fn test_session_entry_size_stays_within_the_budget_the_cap_is_derived_from() {
    // The default `max_sessions` is derived from what one entry costs.
    // Measured at 6608 bytes of inline state when the cap was written, plus
    // heap for the MMP window and handshake payloads, so 1024 sessions is
    // roughly 7 MB. This is what fires if a large field is added later and
    // the arithmetic behind that default stops holding.
    const BUDGET: usize = 8192;
    assert!(
        std::mem::size_of::<SessionEntry>() <= BUDGET,
        "SessionEntry is {} bytes, over the {} the max_sessions default \
         assumes; re-derive the default or shrink the entry",
        std::mem::size_of::<SessionEntry>(),
        BUDGET
    );
}

// ============================================================================
// Integration tests: a forged SessionAck against an in-flight initiation
// ============================================================================

/// A forged SessionAck of exactly the right length, carrying `from`'s tree
/// coordinates.
///
/// The leading 33 bytes of its handshake payload are a valid compressed
/// point, which is what makes it discriminate a rollback: random bytes
/// usually fail `PublicKey::from_slice` before anything has been mixed into
/// the symmetric state. The epoch ciphertext after it is zeroed, so the read
/// fails only once the point has been mixed in.
fn forged_session_ack(from: &TestNode) -> Vec<u8> {
    let mut payload = Identity::generate().pubkey_full().serialize().to_vec();
    payload.extend_from_slice(&[0u8; fips_core::noise::EPOCH_ENCRYPTED_SIZE]);
    assert_eq!(payload.len(), fips_core::noise::XK_HANDSHAKE_MSG2_SIZE);
    let coords = from.node.tree_state().my_coords().clone();
    SessionAck::new(coords.clone(), coords)
        .with_handshake(payload)
        .encode()
}

#[tokio::test]
async fn test_forged_session_ack_leaves_the_initiation_able_to_complete_on_the_genuine_ack() {
    let mut nodes = make_routable_pair().await;

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    // Initiate but do not pump: node 0 sits in Initiating with its msg1 in
    // flight, which is the state the forgery targets.
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .expect("initiate_session failed");
    let activity_before = nodes[0]
        .node
        .get_session(&node1_addr)
        .expect("initiating entry present")
        .last_activity();

    let forged = forged_session_ack(&nodes[1]);

    nodes[0]
        .node
        .handle_session_payload(&node1_addr, &node1_addr, &forged, 1280, false)
        .await;

    let entry = nodes[0]
        .node
        .get_session(&node1_addr)
        .expect("an unauthenticated ack must not destroy the initiation");
    assert!(
        entry.is_initiating(),
        "the entry must still be the initiation it was, not a broken one"
    );
    assert_eq!(
        entry.last_activity(),
        activity_before,
        "the reinsert must not push the handshake sweep's deadline out, or a \
         spray would keep a dead entry alive"
    );
    assert_eq!(
        nodes[0].node.sessions.stats().ack_handshake_failed,
        1,
        "the refusal must be counted; its DEBUG line is invisible at the \
         default log level"
    );

    // The genuine exchange now runs to completion over the same handshake.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }

    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .expect("initiator session present")
            .is_established(),
        "the initiation must still complete when the genuine ack arrives"
    );
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .expect("responder session present")
            .is_established(),
        "and the responder must reach Established too"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A garbage msg3 that reaches the responder of an initial handshake after
/// the initiator has sent its genuine msg3 must not cost the genuine one the
/// half-open entry it completes.
#[tokio::test]
async fn test_forged_initial_msg3_leaves_the_responder_able_to_complete_on_the_genuine_msg3() {
    let mut nodes = make_routable_pair().await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .expect("initiate_session failed");
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..]).await;
    let activity_before = nodes[1]
        .node
        .get_session(&node0_addr)
        .filter(|e| e.is_awaiting_msg3())
        .expect("node 1 must be awaiting msg3 after answering the setup")
        .last_activity();
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[..1]).await;
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .is_some_and(|e| e.is_established()),
        "node 0 must be established once it has sent msg3"
    );

    // Hold node 0's genuine msg3 and deliver the forgery first.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let held: Vec<_> = std::iter::from_fn(|| nodes[1].packet_rx.try_recv().ok()).collect();
    assert!(!held.is_empty(), "node 0's msg3 must be queued at node 1");
    let forged = SessionMsg3::new(vec![0u8; fips_core::noise::XK_HANDSHAKE_MSG3_SIZE]).encode();
    nodes[1]
        .node
        .handle_session_payload(&node0_addr, &node0_addr, &forged, 1280, false)
        .await;
    let entry = nodes[1]
        .node
        .get_session(&node0_addr)
        .expect("an unauthenticated msg3 must not destroy the half-open entry");
    assert!(entry.is_awaiting_msg3());
    assert_eq!(
        entry.last_activity(),
        activity_before,
        "the reinsert must not push the handshake sweep's deadline out, or a \
         spray would keep a dead entry alive"
    );

    for packet in held {
        nodes[1].node.handle_encrypted_frame(packet).await;
    }
    pump_until_quiet(&mut nodes).await;
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .is_some_and(|e| e.is_established()),
        "the genuine msg3 must still complete the session at node 1"
    );

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Integration tests: a lost initial msg3
// ============================================================================

/// Build a two-node pair where node 0's initial msg3 was sent and dropped, so
/// node 0 is established and node 1 is still waiting for msg3.
///
/// The session is seconds old, far short of the rekey trigger, so no rekey
/// offers a second way to recover and the rekey drivers stay out of the
/// picture. Every step asserts its packet count, so a harness surprise fails loudly instead
/// of being read as the defect.
async fn pair_with_lost_initial_msg3() -> Vec<TestNode> {
    use crate::proto::fmp::wire::{CommonPrefix, PHASE_ESTABLISHED};

    let mut nodes = make_routable_pair().await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .expect("initiate_session failed");

    assert_eq!(
        process_available_packets(&mut nodes[1..]).await,
        1,
        "node 1 must have exactly node 0's SessionSetup queued"
    );
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .expect("responder entry present")
            .is_awaiting_msg3(),
        "node 1 must be awaiting msg3 after answering the SessionSetup"
    );

    assert_eq!(
        process_available_packets(&mut nodes[..1]).await,
        1,
        "node 0 must have exactly node 1's SessionAck queued"
    );
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .expect("initiator entry present")
            .is_established(),
        "node 0 must be established once it has sent msg3"
    );

    // Drop msg3: take it out of node 1's queue instead of processing it.
    let dropped: Vec<_> = std::iter::from_fn(|| nodes[1].packet_rx.try_recv().ok()).collect();
    assert_eq!(
        dropped.len(),
        1,
        "node 1 must have only node 0's msg3 queued"
    );
    assert_eq!(
        CommonPrefix::parse(&dropped[0].data).map(|p| p.phase),
        Some(PHASE_ESTABLISHED),
        "the dropped packet must be a link data frame carrying the msg3"
    );

    pump_until_quiet(&mut nodes).await;
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .expect("responder entry present")
            .is_awaiting_msg3(),
        "node 1 must still be awaiting msg3 after the drop"
    );
    assert_eq!(
        nodes[1].packet_rx.len(),
        0,
        "nothing may be left queued at node 1"
    );

    nodes
}

/// The initiator keeps its first msg3 and resends it on its ladder until a
/// frame from the responder authenticates: one lost msg3 costs one resend,
/// not the session, and the recovery does not depend on a rekey. Once the
/// responder completes, its prompt alone, with no application data, is that
/// frame, so the later rungs send nothing.
#[tokio::test]
async fn lost_first_handshake_msg3_is_resent_until_heard() {
    let mut nodes = pair_with_lost_initial_msg3().await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let t0 = Node::session_now();

    let (tun0_tx, tun0_rx) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tun0_tx);
    let (tun1_tx, tun1_rx) = std::sync::mpsc::channel();
    nodes[1].node.install_tun(tun1_tx);
    let fips0 = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let fips1 = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);

    // The ladder's first rung, 1 s after the install.
    nodes[0]
        .node
        .poll_session_rekeys(session_after(t0, 1_001))
        .await;
    assert_eq!(
        nodes[1].packet_rx.len(),
        1,
        "node 0 must resend its msg3 at the first rung"
    );
    pump_until_quiet(&mut nodes).await;
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .expect("responder entry present")
            .is_established(),
        "node 1 must complete the session once node 0 resends its msg3"
    );

    // The later rungs: node 1's prompt has been heard, so nothing is resent.
    for at in [3_001, 7_001, 15_001, 31_001] {
        nodes[0]
            .node
            .poll_session_rekeys(session_after(t0, at))
            .await;
        assert_eq!(
            nodes[1].packet_rx.len(),
            0,
            "a msg3 the responder has answered must not be resent ({at} ms)"
        );
    }

    let fwd = build_ipv6_packet(&fips0, &fips1, b"after msg3 resend 0 to 1");
    let rev = build_ipv6_packet(&fips1, &fips0, b"after msg3 resend 1 to 0");
    nodes[0].node.handle_tun_outbound(fwd.clone()).await;
    nodes[1].node.handle_tun_outbound(rev.clone()).await;
    pump_until_quiet(&mut nodes).await;
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun1_rx.try_recv().ok()).collect();
    assert_eq!(got, vec![fwd], "node 0 to node 1 must decode");
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun0_rx.try_recv().ok()).collect();
    assert_eq!(got, vec![rev], "node 1 to node 0 must decode");

    cleanup_nodes(&mut nodes).await;
}

/// Drain and count the packets queued at `node` without processing them.
fn drain_queued(node: &mut TestNode) -> usize {
    std::iter::from_fn(|| node.packet_rx.try_recv().ok()).count()
}

/// The resend is harmless to a responder that already completed: when the
/// responder's prompt is lost, the initiator resends its msg3, the
/// responder refuses it as a bad-state reject, and both directions keep
/// decoding. This is the wire-neutrality claim, observed rather than argued.
#[tokio::test]
async fn a_resent_msg3_reaching_an_established_responder_is_refused_and_the_session_keeps_working()
{
    let mut nodes = make_routable_pair().await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();

    // Setup, ack and msg3 delivered; node 1's prompt under the new keys lost.
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .expect("initiate_session failed");
    assert_eq!(process_available_packets(&mut nodes[1..]).await, 1);
    assert_eq!(process_available_packets(&mut nodes[..1]).await, 1);
    assert_eq!(process_available_packets(&mut nodes[1..]).await, 1);
    assert!(
        drain_queued(&mut nodes[0]) > 0,
        "precondition: node 1 prompted node 0 under the new keys"
    );
    let t0 = Node::session_now();

    let (tun0_tx, tun0_rx) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tun0_tx);
    let (tun1_tx, tun1_rx) = std::sync::mpsc::channel();
    nodes[1].node.install_tun(tun1_tx);
    let fips0 = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let fips1 = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);
    let before = nodes[1].node.sessions.stats().bad_state;

    nodes[0]
        .node
        .poll_session_rekeys(session_after(t0, 1_001))
        .await;
    assert_eq!(
        nodes[1].packet_rx.len(),
        1,
        "precondition: node 0 must have resent its msg3 to node 1"
    );
    pump_until_quiet(&mut nodes).await;

    assert_eq!(
        nodes[1].node.sessions.stats().bad_state,
        before + 1,
        "the duplicate msg3 must be refused as a bad-state reject"
    );
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .expect("responder session present")
            .is_established(),
        "the duplicate msg3 must not disturb the responder's session"
    );

    let fwd = build_ipv6_packet(&fips0, &fips1, b"after duplicate msg3 0 to 1");
    let rev = build_ipv6_packet(&fips1, &fips0, b"after duplicate msg3 1 to 0");
    nodes[0].node.handle_tun_outbound(fwd.clone()).await;
    nodes[1].node.handle_tun_outbound(rev.clone()).await;
    pump_until_quiet(&mut nodes).await;
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun1_rx.try_recv().ok()).collect();
    assert_eq!(got, vec![fwd], "node 0 to node 1 must decode");
    let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun0_rx.try_recv().ok()).collect();
    assert_eq!(got, vec![rev], "node 1 to node 0 must decode");

    cleanup_nodes(&mut nodes).await;
}

/// A setup that reaches a node while its first msg3 waits for the peer is
/// never answered with that msg3: the smaller node refuses it, sending
/// nothing, and the larger holds it as a candidate and answers it with its
/// own ack. Either way the pair then converges on one session.
#[tokio::test]
async fn a_setup_while_the_first_msg3_is_unconfirmed_is_never_answered_with_that_msg3() {
    for smaller in [true, false] {
        let mut nodes = make_routable_pair().await;
        let (small, large) = by_address(&nodes);
        let (x, y) = if smaller {
            (small, large)
        } else {
            (large, small)
        };
        let x_addr = *nodes[x].node.node_addr();
        let y_addr = *nodes[y].node.node_addr();
        let x_pubkey = nodes[x].node.identity().pubkey_full();
        let y_pubkey = nodes[y].node.identity().pubkey_full();

        // X opens; its setup and Y's ack are delivered; X's msg3 is lost.
        nodes[x]
            .node
            .initiate_session(y_addr, y_pubkey)
            .await
            .expect("initiation must start");
        assert_eq!(process_available_packets(&mut nodes[y..=y]).await, 1);
        assert_eq!(process_available_packets(&mut nodes[x..=x]).await, 1);
        assert_eq!(
            drain_queued(&mut nodes[y]),
            1,
            "precondition: X's msg3 was sent"
        );

        // Y, still holding X's setup, opens its own attempt; its setup
        // reaches X, whose msg3 is unconfirmed.
        nodes[y]
            .node
            .initiate_session(x_addr, x_pubkey)
            .await
            .expect("initiation must start");
        let pending_before = nodes[x].node.sessions.stats().rekey_pending;
        assert_eq!(process_available_packets(&mut nodes[x..=x]).await, 1);

        if smaller {
            assert_eq!(
                nodes[y].packet_rx.len(),
                0,
                "the smaller node must answer the setup with nothing at all"
            );
            assert_eq!(
                nodes[x].node.sessions.stats().rekey_pending - pending_before,
                1,
                "the refusal must be counted"
            );
        } else {
            assert_eq!(
                nodes[x]
                    .node
                    .get_session(&y_addr)
                    .map(|e| e.candidate_count()),
                Some(1),
                "the larger node must hold the setup as a candidate"
            );
            assert_eq!(process_available_packets(&mut nodes[y..=y]).await, 1);
            assert!(
                nodes[y]
                    .node
                    .get_session(&x_addr)
                    .is_some_and(|e| e.is_established() && e.is_initiator()),
                "the larger node must answer with an ack that completes Y's own \
                 attempt, not with its retained msg3"
            );
        }

        drain_to_quiescence(&mut nodes).await;
        nodes[x]
            .node
            .poll_session_rekeys(session_after(Node::session_now(), 1_001))
            .await;
        drain_to_quiescence(&mut nodes).await;
        assert!(
            session_frame_decodes(&mut nodes, x, y).await
                && session_frame_decodes(&mut nodes, y, x).await,
            "the pair must converge on one session (X smaller: {smaller})"
        );
        cleanup_nodes(&mut nodes).await;
    }
}

/// The first msg3's ladder is bounded: with every copy lost, it is resent
/// at 1, 3, 7, 15 and 31 s after the install (`handshake_max_resends` at
/// its default of five) and never otherwise, and after its last copy the
/// session, whose peer has not been heard under it, starts a repair rekey
/// at once, while staying established.
#[tokio::test]
async fn first_msg3_resends_end_at_their_fifth_copy_and_start_a_repair() {
    let mut nodes = pair_with_lost_initial_msg3().await;
    let node1_addr = *nodes[1].node.node_addr();
    let t0 = Node::session_now();

    let mut sent = Vec::new();
    for secs in 1..=31u64 {
        nodes[0]
            .node
            .poll_session_rekeys(session_after(t0, secs * 1_000 + 1))
            .await;
        let n = drain_queued(&mut nodes[1]);
        if n > 0 {
            sent.push((secs, n));
        }
    }
    assert_eq!(
        sent,
        vec![(1, 1), (3, 1), (7, 1), (15, 1), (31, 2)],
        "one msg3 copy per rung, and at the last the repair's setup beside it"
    );

    let entry = nodes[0]
        .node
        .get_session(&node1_addr)
        .expect("the ladder's end must not tear the session down");
    assert!(
        entry.is_established() && entry.rekey_attempt(),
        "node 0 must stay established with the repair rekey in flight"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A SessionAck that fails to read must not end an FSP rekey the node
/// initiated.
///
/// Nothing authenticates a SessionAck before its msg2 is read: the only tie
/// to the rekey is the datagram's source address, which the sender chooses.
/// So the rekey-initiator arm has to put its handshake back, rolled back to
/// its pre-read state, and let the genuine ack complete the cycle, as the
/// primary arm does for an initiation.
#[tokio::test]
async fn test_forged_session_ack_leaves_the_rekey_able_to_complete_on_the_genuine_ack() {
    use crate::proto::fmp::wire::{CommonPrefix, PHASE_ESTABLISHED};
    use crate::transport::ReceivedPacket;

    // node 0 rekeys after one message; node 1 never initiates.
    let mut cfg0 = Config::new();
    cfg0.node.rekey.after_messages = 1;
    let mut cfg1 = Config::new();
    cfg1.node.rekey.after_messages = u64::MAX;
    cfg1.node.rekey.after_secs = u64::MAX;
    let mut nodes = run_tree_test_with_configs(vec![cfg0, cfg1], &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    // One frame crosses node 0's rekey trigger.
    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, b"before the rekey")
        .await
        .expect("send_session_data failed");
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;

    // node 0 sends its rekey SessionSetup; only node 1 is pumped, so node 1
    // arms and its SessionAck waits in node 0's queue.
    nodes[0].node.poll_session_rekeys(Node::session_now()).await;
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .is_some_and(|e| e.rekey_attempt()),
        "node 0 must have initiated a rekey"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..]).await;
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .is_some_and(|e| e.candidate_count() > 0),
        "node 1 must have armed as the rekey responder"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    let held: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok()).collect();
    assert!(
        !held.is_empty(),
        "node 1's SessionAck must be queued at node 0"
    );
    for packet in &held {
        assert_eq!(
            CommonPrefix::parse(&packet.data).map(|p| p.phase),
            Some(PHASE_ESTABLISHED),
            "every held packet must be a link frame"
        );
    }

    // The forgery arrives first, under node 1's address.
    let forged = forged_session_ack(&nodes[1]);
    nodes[0]
        .node
        .handle_session_payload(&node1_addr, &node1_addr, &forged, 1280, false)
        .await;
    let entry = nodes[0]
        .node
        .get_session(&node1_addr)
        .expect("an unreadable ack must not remove the session");
    assert!(
        entry.rekey_attempt(),
        "the rekey must still be in flight after an ack that did not read"
    );
    assert_eq!(
        nodes[0].node.sessions.stats().ack_handshake_failed,
        1,
        "the refusal must be counted"
    );

    // Release the genuine ack. This is the assertion that tells the outcomes
    // apart: an initiator that abandoned on the forgery meets the genuine ack
    // with no rekey in flight and completes nothing.
    for packet in held {
        nodes[0].node.handle_encrypted_frame(packet).await;
    }
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    assert!(
        cut_over(&nodes[1], &node0_addr),
        "node 1 must cut over to the new session at the genuine ack's msg3"
    );
    assert!(
        cut_over(&nodes[0], &node1_addr),
        "node 0 must complete the rekey on the genuine ack and cut over on \
         node 1's prompt under the new keys"
    );

    let recv1_before = nodes[1]
        .node
        .get_session(&node0_addr)
        .unwrap()
        .traffic_counters()
        .1;
    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, b"after the rekey 0 to 1")
        .await
        .expect("send_session_data failed");
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;
    let entry1 = nodes[1].node.get_session(&node0_addr).unwrap();
    assert_eq!(
        entry1.traffic_counters().1,
        recv1_before + 1,
        "node 0 to node 1 must decode on the new epoch"
    );
    assert!(
        entry1.pending_new_session().is_none(),
        "node 1 holds no pending session after its cutover"
    );

    let recv0_before = nodes[0]
        .node
        .get_session(&node1_addr)
        .unwrap()
        .traffic_counters()
        .1;
    nodes[1]
        .node
        .send_session_data(&node0_addr, 0, 0, b"after the rekey 1 to 0")
        .await
        .expect("send_session_data failed");
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes).await;
    assert_eq!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .traffic_counters()
            .1,
        recv0_before + 1,
        "node 1 to node 0 must decode on the new epoch"
    );

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Integration tests: a destination with no cached coordinates
// ============================================================================

/// Build a two-node routable mesh with an established FSP session from node 0
/// to node 1, with node 0's coordinate warmup budget set to `warmup`.
///
/// node 1's budget is 0, so none of its frames carry coordinates: each one
/// that did would re-warm node 0's entry for node 1, and these tests need
/// that entry to stay gone once they remove it.
pub(super) async fn make_warmup_pair(warmup: u8) -> Vec<TestNode> {
    let configs = (0..2)
        .map(|i| {
            let mut config = Config::new();
            config.node.session.coords_warmup_packets = if i == 0 { warmup } else { 0 };
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;
    pump_until_quiet(&mut nodes).await;
    nodes
}

/// The address path `node` has cached for `addr`, if any.
///
/// Compared by address because coordinates carried in a session frame arrive
/// without the declaration metadata a node's own copy holds.
fn cached_path(node: &TestNode, addr: &NodeAddr) -> Option<Vec<NodeAddr>> {
    node.node
        .coord_cache()
        .get(addr, route_now())
        .map(addr_path)
}

/// The address path of a coordinate, self to root.
fn addr_path(coords: &crate::proto::stp::TreeCoordinate) -> Vec<NodeAddr> {
    coords.node_addrs().copied().collect()
}

/// Deliver a PathBroken naming `dest` to `nodes[at]`, reported by `reporter`.
/// The reporter must not be `dest`, or the signal is refused as forged before
/// it removes anything.
///
/// Nothing is pumped afterwards: the handler starts a lookup, and in a small
/// mesh its answer would refill the entry the signal removed before the test
/// could send into the miss.
async fn deliver_path_broken(
    nodes: &mut [TestNode],
    at: usize,
    dest: NodeAddr,
    reporter: NodeAddr,
) {
    use crate::proto::routing::PathBroken;
    let encoded = PathBroken::new(dest, reporter).encode();
    nodes[at]
        .node
        .handle_path_broken(&reporter, &reporter, &encoded[5..])
        .await;
}

/// A data frame to a destination whose coordinates this node does not have
/// cached must not carry this node's own coordinates in their place.
///
/// The shape reached in practice: a direct peer whose cache entry is gone,
/// here removed by a PathBroken from a third address. Every node on the path
/// files a frame's destination coordinates under the destination's address,
/// so a frame carrying the sender's coordinates as the destination's would
/// misdirect them; the frame must go without coordinates. Once the
/// coordinates are known again, the warmup budget the miss did not spend is
/// spent on frames that carry them, and the destination learns the sender's
/// coordinates from the first, once it authenticates.
#[tokio::test]
async fn test_a_data_frame_to_a_destination_with_no_cached_coordinates_carries_none_and_keeps_the_warmup()
 {
    use crate::proto::fsp::wire::{FSP_PHASE_ESTABLISHED, FspEncryptedHeader};

    let mut nodes = make_warmup_pair(1).await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node0_coords = nodes[0].node.tree_state().my_coords().clone();
    let node1_coords = nodes[1].node.tree_state().my_coords().clone();

    // A transit router reports the path to node 1 broken. It is a third
    // address: a report "from" node 1 about node 1 is refused as forged.
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    deliver_path_broken(&mut nodes, 0, node1_addr, reporter).await;
    assert!(
        nodes[0]
            .node
            .coord_cache()
            .get(&node1_addr, route_now())
            .is_none(),
        "precondition: the PathBroken must have removed node 0's entry for node 1"
    );
    let warmup = |nodes: &[TestNode]| {
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .coords_warmup_remaining()
    };
    assert_eq!(warmup(&nodes), 1, "PathBroken resets the warmup budget");

    let recv_before = nodes[1]
        .node
        .get_session(&node0_addr)
        .unwrap()
        .traffic_counters()
        .1;
    // Frames node 0 sealed before this one, such as its first CoordsWarmup,
    // may still be queued at node 1; the frame sent here is the one sealed
    // on the next counter.
    let counter = nodes[0]
        .node
        .get_session(&node1_addr)
        .unwrap()
        .send_counter();
    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, b"after the cache miss")
        .await
        .expect("send_session_data failed");
    // node 1 takes the frame, and node 0 then drops everything node 1 sent
    // back. That includes the answer to the lookup the PathBroken started,
    // which would both refill the cache and reset the warmup budget, and so
    // hide whether the miss spent it.
    let frames = deliver_keeping(&mut nodes, 1, &node0_addr, FSP_PHASE_ESTABLISHED).await;
    while nodes[0].packet_rx.try_recv().is_ok() {}

    let sent: Vec<FspEncryptedHeader> = frames
        .iter()
        .filter_map(|frame| FspEncryptedHeader::parse(frame))
        .filter(|header| header.counter == counter)
        .collect();
    assert_eq!(
        sent.len(),
        1,
        "precondition: node 0's frame must have been captured on its way to node 1"
    );
    assert!(
        !sent[0].has_coords(),
        "a frame to a destination with no cached coordinates must carry none"
    );
    assert_eq!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .unwrap()
            .traffic_counters()
            .1,
        recv_before + 1,
        "the frame must still be delivered"
    );
    assert_eq!(
        warmup(&nodes),
        1,
        "a frame sent without coordinates must not spend the warmup budget"
    );

    // Node 0's cache is refilled without a discovery answer, so the only
    // budget left to spend is the one the miss preserved. node 1's entry for
    // node 0 is removed first, so the only way node 1 can learn node 0's
    // coordinates again is from a frame that carries them.
    let _ = nodes[0].node.insert_coord_hint(
        node1_addr,
        node1_coords,
        route_now(),
        fips_core::cache::Funding::Uncharged,
    );
    nodes[1].node.coord_cache.remove(&node0_addr);
    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, b"after the refill")
        .await
        .expect("send_session_data failed");
    pump_until_quiet(&mut nodes).await;

    assert_eq!(
        cached_path(&nodes[1], &node0_addr),
        Some(addr_path(&node0_coords)),
        "the first frame after the refill must carry node 0's coordinates"
    );
    assert_eq!(
        warmup(&nodes),
        0,
        "and it spends the warmup budget the miss preserved"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A standalone CoordsWarmup to a destination with no cached coordinates
/// sends nothing: its only content would be this node's coordinates standing
/// in for the destination's.
#[tokio::test]
async fn test_a_coords_warmup_to_a_destination_with_no_cached_coordinates_sends_nothing() {
    let mut nodes = make_warmup_pair(5).await;
    let node1_addr = *nodes[1].node.node_addr();

    nodes[0].node.coord_cache.remove(&node1_addr);
    let warmup_before = nodes[0]
        .node
        .get_session(&node1_addr)
        .unwrap()
        .coords_warmup_remaining();
    assert_eq!(
        nodes[1].packet_rx.len(),
        0,
        "precondition: node 1's queue is empty"
    );

    let (logs, guard) = capture_logs_scoped();
    let why = WarmupFor::Data;
    nodes[0].node.send_warmup(node1_addr, why).await;
    drop(guard);

    let skipped = "No cached coordinates for destination, skipping CoordsWarmup";
    assert_eq!(logs.lines_with(skipped).len(), 1, "it is no failure");
    assert_eq!(
        nodes[1].packet_rx.len(),
        0,
        "no CoordsWarmup may be sent without the destination's coordinates"
    );
    assert_eq!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .unwrap()
            .coords_warmup_remaining(),
        warmup_before,
        "the warmup budget must not move"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A warmup sent ahead of data it does not fit beside uses one of the budget
/// whether or not it could be sent, and the data goes after it: a warmup that
/// always fails must not be tried before every frame.
#[tokio::test]
async fn a_warmup_that_cannot_be_sent_still_uses_one_of_the_budget_and_the_data_goes_after_it() {
    let mut nodes = make_warmup_pair(5).await;
    let node1_addr = *nodes[1].node.node_addr();
    let far = nodes[1].addr.clone();
    let left = |nodes: &[TestNode]| {
        let entry = nodes[0].node.get_session(&node1_addr).expect("the session");
        entry.coords_warmup_remaining()
    };
    let before = left(&nodes);
    assert!(
        before > 1 && nodes[0].node.cached_dest_coords(&node1_addr).is_some(),
        "precondition: node 0 is warming up a destination it has coordinates for"
    );
    let failed = "Failed to send standalone CoordsWarmup before data packet";
    let payload = vec![7; usize::from(nodes[0].node.native_max_payload())];

    // Node 1 is off the wire until the warmup has failed.
    let inbox = std::sync::Mutex::new(Some(unplug(&far)));
    let (logs, guard) = capture_logs_acting(failed, move || {
        if let Some(inbox) = inbox.lock().unwrap().take() {
            plug(&far, inbox);
        }
    });
    let sent = nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, &payload)
        .await;
    drop(guard);

    assert_eq!(
        logs.lines_with(failed).len(),
        1,
        "precondition: the payload leaves no room for coordinates, and the warmup failed"
    );
    assert!(sent.is_ok(), "defect: the data goes after it, got {sent:?}");
    assert_eq!(
        nodes[1].packet_rx.len(),
        1,
        "defect: only the data reaches node 1"
    );
    assert_eq!(
        left(&nodes),
        before - 1,
        "defect: the failed warmup uses one of the budget"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The key is registered before the first setup is sent, and stays: the
/// session is taken back, and the next try needs no lookup of the key.
#[tokio::test]
async fn a_key_stays_known_after_a_first_setup_that_could_not_be_sent_and_no_session_is_left() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let node1_addr = *nodes[1].node.node_addr();
    let key = nodes[1].node.identity().pubkey_full();
    nodes[0].node.identity_cache.remove(&node1_addr.prefix());
    assert!(
        !nodes[0].node.has_cached_identity(&node1_addr),
        "precondition: node 0 does not know the key"
    );
    let inbox = unplug(&nodes[1].addr);

    let opened = nodes[0].node.initiate_session(node1_addr, key).await;

    assert!(
        opened.is_err(),
        "precondition: the setup could not be sent, got {opened:?}"
    );
    assert!(
        nodes[0].node.get_session(&node1_addr).is_none(),
        "defect: no session is left"
    );
    assert!(
        nodes[0].node.has_cached_identity(&node1_addr),
        "defect: the key stays known"
    );
    plug(&nodes[1].addr, inbox);
    cleanup_nodes(&mut nodes).await;
}

/// Why the first setup could not be sent reaches whoever asked for the
/// session: a sender's line names the transport's reason, and so does the
/// report of a probe, which the user sees.
#[tokio::test]
async fn why_a_first_setup_could_not_be_sent_is_in_the_senders_line_and_the_probes_report() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let node1_addr = *nodes[1].node.node_addr();
    let (key, npub) = {
        let identity = nodes[1].node.identity();
        (identity.pubkey(), identity.npub())
    };
    let far = nodes[1].addr.clone();
    let inbox = unplug(&far);
    let why = format!(
        "send failed to {node1_addr}: transport send: send failed: no loopback route to {far}"
    );

    let flow = crate::native::registry::FlowKey {
        peer: node1_addr,
        remote: 7000,
        local: 7001,
    };
    let (logs, guard) = capture_logs_scoped();
    nodes[0]
        .node
        .handle_native_outbound(flow, key, vec![1; 10])
        .await;
    drop(guard);
    let lines = logs.lines_with("Failed to initiate a session for a native flow, trying discovery");
    assert_eq!(lines.len(), 1, "precondition: the setup could not be sent");
    assert!(
        lines[0].contains(&format!("error={why}")),
        "defect: the line does not say why: {}",
        lines[0]
    );

    let started = nodes[0].node.api_probe_start(&npub).await;
    let id = started.expect("probe admitted")["probe_id"]
        .as_u64()
        .unwrap();
    nodes[0].node.poll_probes().await;
    let data = nodes[0].node.api_probe_poll(id).expect("poll accepted");
    let session = &data["report"]["session"];
    assert_eq!(
        (&session["reason"], &session["detail"]),
        (&"send_error".into(), &why.as_str().into()),
        "defect: the report does not say why: {session}"
    );
    plug(&far, inbox);
    cleanup_nodes(&mut nodes).await;
}

/// A rekey SessionSetup to a direct peer whose cache entry is gone carries
/// the peer's own announced coordinates, not this node's.
#[tokio::test]
async fn test_a_rekey_setup_to_a_peer_with_no_cached_coordinates_carries_the_peers_announced_ones()
{
    use crate::proto::fsp::SessionSetup;
    use crate::proto::fsp::wire::FSP_COMMON_PREFIX_SIZE;

    // node 0 rekeys after one message; node 1 never initiates.
    let mut cfg0 = Config::new();
    cfg0.node.rekey.after_messages = 1;
    let mut cfg1 = Config::new();
    cfg1.node.rekey.after_messages = u64::MAX;
    cfg1.node.rekey.after_secs = u64::MAX;
    let mut nodes = run_tree_test_with_configs(vec![cfg0, cfg1], &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let node1_coords = nodes[1].node.tree_state().my_coords().clone();
    assert_eq!(
        nodes[0].node.tree_state().peer_coords(&node1_addr),
        Some(&node1_coords),
        "precondition: node 0 knows node 1's announced coordinates"
    );

    // One frame crosses node 0's rekey trigger, sent while the cache still
    // holds node 1, so only the rekey setup can meet the miss.
    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, b"before the rekey")
        .await
        .expect("send_session_data failed");
    pump_until_quiet(&mut nodes).await;

    nodes[0].node.coord_cache.remove(&node1_addr);
    let mismatch_before = nodes[1]
        .node
        .metrics()
        .forwarding
        .coord_warm_key_mismatch
        .get();

    nodes[0].node.poll_session_rekeys(Node::session_now()).await;
    let setups = deliver_keeping_setups(&mut nodes, 1, &node0_addr).await;
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }

    assert_eq!(setups.len(), 1, "node 0's rekey setup must reach node 1");
    let setup = SessionSetup::decode(&setups[0][FSP_COMMON_PREFIX_SIZE..]).expect("a SessionSetup");
    assert_eq!(
        addr_path(&setup.dest_coords),
        addr_path(&node1_coords),
        "the setup's destination coordinates must be node 1's own"
    );
    assert_eq!(
        nodes[1]
            .node
            .metrics()
            .forwarding
            .coord_warm_key_mismatch
            .get(),
        mismatch_before,
        "the rekey setup must not name node 0's coordinates as node 1's"
    );
    assert!(
        holds_new_keys(&nodes[0], &node1_addr),
        "the rekey must complete at node 0"
    );
    assert!(holds_new_keys(&nodes[1], &node0_addr), "and at node 1");

    cleanup_nodes(&mut nodes).await;
}

/// A transit router must not end up holding the destination under the
/// source's coordinates after the source's cache entry for it is gone.
///
/// Not a red-first test: a source routes to a destination that is not a
/// direct peer only through its coordinate cache, so on a miss there is no
/// next hop and no frame reaches the transit router at all. This constructs
/// that rather than leaving it to a reading of the routing code.
#[tokio::test]
async fn test_a_transit_router_does_not_learn_the_source_coordinates_as_the_destinations() {
    // Only A sends coordinates, so nothing but a frame from A can re-warm
    // A's entry for B once it is removed.
    let configs = (0..3)
        .map(|i| {
            let mut config = Config::new();
            if i != 0 {
                config.node.session.coords_warmup_packets = 0;
            }
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1), (1, 2)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let a_addr = *nodes[0].node.node_addr();
    let t_addr = *nodes[1].node.node_addr();
    let b_addr = *nodes[2].node.node_addr();
    let a_coords = nodes[0].node.tree_state().my_coords().clone();
    let b_pubkey = nodes[2].node.identity().pubkey_full();

    nodes[0]
        .node
        .initiate_session(b_addr, b_pubkey)
        .await
        .expect("initiate_session failed");
    pump_until_quiet(&mut nodes).await;
    assert!(
        nodes[0]
            .node
            .get_session(&b_addr)
            .is_some_and(|e| e.is_established()),
        "precondition: A and B must hold an established session"
    );
    assert!(
        nodes[2]
            .node
            .get_session(&a_addr)
            .is_some_and(|e| e.is_established()),
        "precondition: B must hold the session too"
    );

    // T reports the path to B broken, and A's entry for B goes.
    deliver_path_broken(&mut nodes, 0, b_addr, t_addr).await;
    assert!(
        nodes[0]
            .node
            .coord_cache()
            .get(&b_addr, route_now())
            .is_none(),
        "precondition: A's entry for B must be gone"
    );

    let mismatch_before = nodes[1]
        .node
        .metrics()
        .forwarding
        .coord_warm_key_mismatch
        .get();
    let sent = nodes[0]
        .node
        .send_session_data(&b_addr, 0, 0, b"after the cache miss")
        .await;
    pump_until_quiet(&mut nodes).await;

    assert_ne!(
        cached_path(&nodes[1], &b_addr),
        Some(addr_path(&a_coords)),
        "T must not hold B under A's coordinates"
    );
    assert_eq!(
        nodes[1]
            .node
            .metrics()
            .forwarding
            .coord_warm_key_mismatch
            .get(),
        mismatch_before,
        "T must not be sent a coordinate filed under the wrong address"
    );
    assert!(
        sent.is_err(),
        "with no coordinates cached for B, A has no route to it, which is why \
         no transit router can see the frame"
    );

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Tick-loop maintenance of an established session
// ============================================================================

/// Build a node holding one established session with `peer`, returning the
/// node and the peer's address.
fn make_node_with_established_peer(peer: &Identity) -> (Node, fips_core::identity::NodeAddr) {
    let mut node = make_node_with(Config::new());
    let peer_addr = install_established_peer(&mut node, peer);
    (node, peer_addr)
}

/// Install one established session with `peer` on an existing node.
///
/// Split out of `make_node_with_established_peer` for the tests that must
/// choose the peer identity relative to the node's own address, which needs
/// the node to exist first.
fn install_established_peer(node: &mut Node, peer: &Identity) -> fips_core::identity::NodeAddr {
    let peer_addr = *peer.node_addr();

    let session = make_noise_session(node.identity(), peer);
    let entry = crate::node::session::SessionEntry::keyed_as(
        peer_addr,
        session,
        node.session_params(),
        &node.session_node_keys(),
        *node.node_addr(),
        session_at(1000),
        true,
    );
    node.sessions.insert(peer_addr, entry);
    peer_addr
}

/// Generate an identity whose address sorts strictly above `node_addr`.
///
/// The dual-initiation tie-break compares the two addresses directly, so a
/// test that wants a specific side of it has to pick the peer to match.
/// Roughly two draws on average, as with `generate_odd_parity_identity`.
fn peer_identity_sorting_above(node_addr: &fips_core::identity::NodeAddr) -> Identity {
    loop {
        let id = Identity::generate();
        if id.node_addr() > node_addr {
            return id;
        }
    }
}

/// Now on the route clock, the clock the coordinate cache is read on.
fn route_now() -> crate::time::HostInstant {
    Node::route_now()
}

#[tokio::test]
async fn test_superseded_key_epoch_is_drained_by_the_tick_loop() {
    let peer = Identity::generate();
    let (mut node, peer_addr) = make_node_with_established_peer(&peer);

    // The peer's rekey completes here: its msg3 cuts this node over, and
    // the old keys drain.
    let msg3 = hold_rekey_setup(&mut node, &peer_addr, &peer);
    node.handle_session_payload(
        &peer_addr,
        &stub_link_peer(),
        &SessionMsg3::new(msg3).encode(),
        1280,
        false,
    )
    .await;
    assert!(node.sessions.get(&peer_addr).unwrap().is_draining());

    // Nothing shows the peer moved, so the drain runs to its ceiling; the
    // session clock is moved well past it.
    crate::time::advance(std::time::Duration::from_secs(3_600));
    node.poll_session_rekeys(Node::session_now()).await;

    assert!(
        !node.sessions.get(&peer_addr).unwrap().is_draining(),
        "a drain window that expired long ago must be completed"
    );
}

/// A rekey setup answered for the peer whose msg3 never comes is dropped at
/// the end of its candidate lifetime, 40 s after it arrived, leaving the
/// session as it was, and the expiry is counted.
#[tokio::test]
async fn test_an_answered_rekey_setup_with_no_msg3_expires_at_its_candidate_lifetime_and_is_counted()
 {
    let peer = Identity::generate();
    let attacker = Identity::generate();
    let (mut node, peer_addr) = make_node_with_established_peer(&peer);

    let _msg3 = hold_rekey_setup(&mut node, &peer_addr, &attacker);
    crate::time::advance(Duration::from_secs(39));
    node.poll_session_rekeys(Node::session_now()).await;
    assert_eq!(
        node.sessions.get(&peer_addr).unwrap().candidate_count(),
        1,
        "a candidate inside its lifetime is kept for its msg3"
    );

    crate::time::advance(Duration::from_secs(2));
    node.poll_session_rekeys(Node::session_now()).await;
    let entry = node.sessions.get(&peer_addr).unwrap();
    assert_eq!(
        entry.candidate_count(),
        0,
        "a setup answered for a peer that never sent msg3 must not persist \
         for the life of the session"
    );
    assert!(
        entry.is_established() && !entry.is_draining(),
        "expiring the candidate must leave the session intact"
    );
    assert_eq!(
        node.sessions.stats().rekey_expired,
        1,
        "the expired candidate must be counted"
    );
    assert_eq!(node.sessions.stats().pending_replaced, 0);
}

/// Forge a SessionSetup addressed to `node` from an unrelated identity,
/// as an off-path sender naming an established peer would send it.
fn forge_setup_for(node: &Node) -> Vec<u8> {
    use crate::noise::HandshakeState;
    use crate::proto::fsp::SessionSetup;

    let stranger = Identity::generate();
    let mut handshake =
        HandshakeState::new_xk_initiator(stranger.keypair(), node.identity().pubkey_full());
    handshake.set_local_epoch([0x5A; 8]);
    let msg1 = handshake
        .write_xk_message_1()
        .expect("stranger msg1 must build");

    let coords = node.tree_state().my_coords().clone();
    SessionSetup::new(coords.clone(), coords)
        .with_handshake(msg1)
        .encode()
}

/// Complete a rekey of `node`'s own toward `peer` through the session
/// entry's machine: its trigger starts the rekey once the session is past
/// the time trigger at any jitter, and the peer's ack completes it, so the
/// new keys wait for the peer to be heard under them. The machine's sends
/// (the setup, the msg3 and the probes) are not delivered; `node` has no
/// route to the peer.
fn complete_own_rekey(node: &mut Node, peer_addr: &fips_core::identity::NodeAddr, peer: &Identity) {
    use crate::noise::HandshakeState;
    use fips_core::proto::rekey::{MsgKind, Output};

    crate::time::advance(Duration::from_secs(140));
    let local = node.session_node_keys();
    let route = node.tree_state().my_coords().clone();
    let entry = node.sessions.get_mut(peer_addr).unwrap();
    let setup = entry
        .poll_rekey(Node::session_now(), true, &local)
        .into_iter()
        .find_map(|o| match o {
            Output::Send {
                msg,
                kind: MsgKind::Setup,
                ..
            } => Some(msg),
            _ => None,
        })
        .expect("the trigger starts a rekey");
    let mut responder = HandshakeState::new_xk_responder(peer.keypair());
    responder.set_local_epoch(crate::node::session::TEST_PEER_EPOCH);
    responder
        .read_xk_message_1(&setup)
        .expect("the setup reads");
    let ack = responder.write_xk_message_2().expect("the ack builds");
    let _ = entry.step_reply(&ack, route, Node::session_now(), &local);
    assert!(
        entry.pending_new_session().is_some(),
        "the ack completes the rekey into keys waiting for the peer"
    );
}

/// At the smaller address, a setup that arrives while this node's own
/// completed rekey waits for the peer is refused, not answered, and the
/// refusal is counted: a deployed peer commits on an ack.
#[tokio::test]
async fn test_setup_naming_peer_with_pending_session_is_dropped_and_counted() {
    let mut node = make_node_with(Config::new());
    let peer = peer_identity_sorting_above(node.node_addr());
    let peer_addr = install_established_peer(&mut node, &peer);

    // A rekey this node initiated completed and waits to hear the peer
    // under its new keys.
    complete_own_rekey(&mut node, &peer_addr, &peer);

    let forged = forge_setup_for(&node);
    node.handle_session_payload(&peer_addr, &stub_link_peer(), &forged, 1280, false)
        .await;

    let entry = node.sessions.get(&peer_addr).unwrap();
    assert_eq!(
        entry.candidate_count(),
        0,
        "a setup must not be answered while this node's completed rekey \
         waits for its cutover"
    );
    assert!(
        entry.pending_new_session().is_some(),
        "the pending session must survive the refused setup"
    );
    assert_eq!(
        node.sessions.stats().rekey_pending,
        1,
        "the refused setup must be counted, since its DEBUG line is \
         invisible at the default log level"
    );
    assert_eq!(
        node.sessions.stats().rekey_armed,
        0,
        "nothing was answered, so the answer counter must not move"
    );
}

/// At the smaller address, a setup that arrives after this node's completed
/// rekey has passed its confirmation deadline, before the tick has polled
/// the machine, is judged after that deadline: the rekey is assumed, and the
/// setup is answered as it would be at any later instant. A deployed peer
/// whose re-armed handshake dropped this node's msg3 starts its own rekey at
/// about that deadline and sends its setup once, so refusing it there would
/// leave this node's frames lost until its silence rule repairs the session.
#[tokio::test]
async fn test_setup_after_the_confirmation_deadline_is_answered_before_the_tick_polls() {
    let mut node = make_node_with(Config::new());
    let peer = peer_identity_sorting_above(node.node_addr());
    let peer_addr = install_established_peer(&mut node, &peer);
    complete_own_rekey(&mut node, &peer_addr, &peer);

    // Past the 31 s confirmation window, with no poll since the rekey
    // completed.
    crate::time::advance(Duration::from_secs(32));
    let setup = forge_setup_for(&node);
    node.handle_session_payload(&peer_addr, &stub_link_peer(), &setup, 1280, false)
        .await;

    let entry = node.sessions.get(&peer_addr).unwrap();
    assert!(
        entry.pending_new_session().is_none() && entry.is_draining(),
        "the confirmation deadline must be processed before the setup: the \
         rekey is assumed and the old keys drain"
    );
    assert_eq!(
        entry.candidate_count(),
        1,
        "a setup arriving after the confirmation deadline must be answered"
    );
    assert_eq!(
        (
            node.sessions.stats().rekey_pending,
            node.sessions.stats().rekey_armed
        ),
        (0, 1),
        "the setup must be counted as answered, not refused"
    );
}

/// A setup naming a session whose deadline has passed, unpolled, is admitted
/// against the table as the poll before it leaves it. Here the poll ends the
/// session (its first attempt unanswered at the handshake timeout), so the
/// setup would open a new half-open entry, and the half-open share, which a
/// forged session already fills, must refuse it as it refuses any other
/// setup opening an entry.
#[tokio::test]
async fn test_setup_naming_a_session_its_overdue_poll_ends_is_admitted_against_the_table_after_the_poll()
 {
    let mut config = Config::new();
    // A half-open share of one.
    config.node.limits.max_sessions = 2;
    let mut node = make_node_with(config);

    let target = Identity::generate();
    let target_addr = *target.node_addr();
    let opened = crate::node::session::SessionEntry::opened_for_test(
        &target.pubkey_full(),
        node.identity().keypair(),
        Node::session_now(),
    );
    node.sessions.insert(target_addr, opened);
    let timeout_secs = node.config().node.rate_limit.handshake_timeout_secs;
    crate::time::advance(Duration::from_secs(timeout_secs + 1));

    // A young forged session fills the half-open share.
    let forger = *Identity::generate().node_addr();
    let forged = crate::node::session::SessionEntry::answering_for_test(
        forger,
        node.identity().keypair(),
        Node::session_now(),
    );
    node.sessions.insert(forger, forged);
    let refused_before = node.sessions.stats().half_open_full;

    let setup = forge_setup_for(&node);
    node.handle_session_payload(&target_addr, &stub_link_peer(), &setup, 1280, false)
        .await;

    assert!(
        !node.sessions.contains_key(&target_addr),
        "a setup reopening a session its poll ended must not bypass the half-open share"
    );
    assert_eq!(
        node.sessions.stats().half_open_full - refused_before,
        1,
        "the refusal must be counted"
    );
}

// ============================================================================
// Integration tests: a rekey this node initiated that is never answered
// ============================================================================

/// Build an established two-node pair, with the handshake timeout set to
/// `timeout_secs` on both nodes when given and left at its default otherwise.
///
/// `rekeys[i]` says whether node `i` rekeys after a single sent message;
/// otherwise it never starts a rekey of its own. The session is opened from
/// node 0, which says nothing about which node later initiates a rekey.
pub(super) async fn rekey_pair(rekeys: [bool; 2], timeout_secs: Option<u64>) -> Vec<TestNode> {
    let configs = rekeys
        .iter()
        .map(|&rekeys| {
            let mut config = Config::new();
            if let Some(secs) = timeout_secs {
                config.node.rate_limit.handshake_timeout_secs = secs;
            }
            if rekeys {
                config.node.rekey.after_messages = 1;
            } else {
                config.node.rekey.after_messages = u64::MAX;
                config.node.rekey.after_secs = u64::MAX;
            }
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;
    // Past the 30 s dampening node 1's completion of the first handshake
    // opened, so either end can start the next rekey.
    crate::time::advance(Duration::from_secs(31));
    nodes
}

/// Send one data frame from `nodes[from]` across its rekey trigger, deliver
/// it, then poll `nodes[from]`'s session rekey machines so its trigger sends
/// a rekey SessionSetup, and assert it now holds an initiated rekey.
pub(super) async fn start_rekey(nodes: &mut [TestNode], from: usize) {
    let peer = *nodes[1 - from].node.node_addr();
    nodes[from]
        .node
        .send_session_data(&peer, 0, 0, b"crosses the rekey trigger")
        .await
        .expect("send_session_data failed");
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(nodes).await;

    nodes[from]
        .node
        .poll_session_rekeys(Node::session_now())
        .await;
    assert!(
        rekey_initiated(&nodes[from], &peer),
        "node {from} must have initiated a rekey"
    );
}

/// Whether `node` holds a rekey handshake toward `peer` that it initiated.
fn rekey_initiated(node: &TestNode, peer: &NodeAddr) -> bool {
    node.node
        .get_session(peer)
        .is_some_and(|e| e.rekey_attempt())
}

/// Whether `node`'s session with `peer` holds the keys of a completed
/// rekey: as an initiator still waiting to hear the peer under them, or
/// already current with the old keys draining.
fn holds_new_keys(node: &TestNode, peer: &NodeAddr) -> bool {
    node.node
        .get_session(peer)
        .is_some_and(|e| e.pending_new_session().is_some() || e.is_draining())
}

/// Whether `node`'s session with `peer` has cut over to a completed rekey:
/// nothing pending, nothing in flight, the old keys draining.
fn cut_over(node: &TestNode, peer: &NodeAddr) -> bool {
    node.node
        .get_session(peer)
        .is_some_and(|e| e.pending_new_session().is_none() && !e.rekey_attempt() && e.is_draining())
}

/// Discard every packet queued at `node` without processing it, as a lossy
/// link would, and return how many were dropped.
pub(super) fn drop_queued(node: &mut TestNode) -> usize {
    std::iter::from_fn(|| node.packet_rx.try_recv().ok()).count()
}

/// Run three delivery passes over every node.
async fn pump_all(nodes: &mut [TestNode]) {
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(nodes).await;
    }
}

/// Poll `nodes[at]`'s session rekey machines once a second for up to `secs`
/// seconds until it holds a rekey of its own toward `peer`; true when it
/// does. A retry waits out the abandon backoff, one tick plus a random part
/// of up to the rekey jitter.
async fn retried(nodes: &mut [TestNode], at: usize, peer: &NodeAddr, secs: u64) -> bool {
    for _ in 0..secs {
        crate::time::advance(Duration::from_secs(1));
        nodes[at]
            .node
            .poll_session_rekeys(Node::session_now())
            .await;
        if rekey_initiated(&nodes[at], peer) {
            return true;
        }
    }
    false
}

/// A rekey whose every SessionAck was lost resends its setup at 1, 3, 7 and
/// 15 s, each copy answered from the responder's one candidate with the ack
/// it stored; the rekey ends at its 30 s deadline, counted, and the retry,
/// after the abandon backoff, completes beside that candidate, which holds
/// nothing back.
#[tokio::test]
async fn test_a_rekey_whose_session_acks_were_all_lost_resends_its_setup_until_its_deadline_and_is_retried()
 {
    // The ladder is read one 1 s step at a time. With the clock running,
    // the real time each step takes adds to it, and on a loaded host enough
    // of it brings the 15 s rung due at 14 s.
    crate::time::freeze();
    let mut nodes = rekey_pair([true, false], None).await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    start_rekey(&mut nodes, 0).await;
    // Up to the last rung inside the deadline; the next would fall at 31 s.
    let mut copies = Vec::new();
    for second in 0..=16u64 {
        if second > 0 {
            crate::time::advance(Duration::from_secs(1));
            nodes[0].node.poll_session_rekeys(Node::session_now()).await;
        }
        let setups = deliver_keeping_setups(&mut nodes, 1, &node0_addr).await;
        copies.extend(setups.iter().map(|_| second));
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop_queued(&mut nodes[0]);
    }
    assert_eq!(
        copies,
        [0, 1, 3, 7, 15],
        "the setup must be resent on its ladder, from a 1 s first rung"
    );
    assert_eq!(
        nodes[1].node.sessions.stats().rekey_armed,
        1,
        "each copy is answered from the candidate it matches, not held again"
    );
    assert!(rekey_initiated(&nodes[0], &node1_addr));

    crate::time::advance(Duration::from_secs(14));
    nodes[0].node.poll_session_rekeys(Node::session_now()).await;
    assert!(
        !rekey_initiated(&nodes[0], &node1_addr),
        "an unanswered rekey this node initiated must end at its deadline, or \
         the trigger stays vetoed for good"
    );
    assert_eq!(
        nodes[0].node.sessions.stats().rekey_unanswered,
        1,
        "the abandoned rekey must be counted once"
    );

    assert!(
        retried(&mut nodes, 0, &node1_addr, 17).await,
        "the trigger must start a fresh rekey once the old one has ended"
    );
    pump_all(&mut nodes).await;
    assert_eq!(
        nodes[1].node.sessions.stats().rekey_armed,
        2,
        "the retried setup must reach node 1 and be answered"
    );
    assert!(
        holds_new_keys(&nodes[0], &node1_addr) && holds_new_keys(&nodes[1], &node0_addr),
        "the retried rekey must complete on both nodes"
    );
    assert_eq!(nodes[1].node.sessions.stats().rekey_unanswered, 0);

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Integration tests: forged setups naming an established peer
// ============================================================================
//
// A SessionSetup carries an ephemeral-only msg1 and names its source in the
// envelope, so anyone who can reach a node can name the node's established
// peer. These record what such setups must not be able to do to the pair's
// key rotation.

/// Deliver to `nodes[victim]` a setup naming `nodes[claimed]`, written by a
/// stranger, and return whether the victim answered it.
async fn forge_rekey_setup(nodes: &mut [TestNode], claimed: usize, victim: usize) -> bool {
    let claimed_addr = *nodes[claimed].node.node_addr();
    let forged = forge_setup_naming(&nodes[claimed], &nodes[victim]);
    let answered = nodes[victim].node.sessions.stats().rekey_armed;
    nodes[victim]
        .node
        .handle_session_payload(&claimed_addr, &claimed_addr, &forged, 1280, false)
        .await;
    nodes[victim].node.sessions.stats().rekey_armed > answered
}

/// Forged setups naming each end of an established pair, delivered to the
/// other end once per handshake timeout, must not stop the pair's scheduled
/// rotation: each end's own rekey trigger fires, and each end completes a
/// rekey with the other. A forged setup is held as a candidate beside the
/// session and answered, and holds nothing back: not the trigger, not the
/// dampening, not the peer's genuine setup.
#[tokio::test]
async fn forged_setups_at_both_ends_once_per_handshake_timeout_do_not_stop_the_pairs_rotation() {
    let mut nodes = rekey_pair([true, true], None).await;
    let addrs = [*nodes[0].node.node_addr(), *nodes[1].node.node_addr()];
    for from in 0..2 {
        nodes[from]
            .node
            .send_session_data(&addrs[1 - from], 0, 0, b"crosses the rekey trigger")
            .await
            .expect("send_session_data failed");
    }
    pump_all(&mut nodes).await;
    let timeout = Duration::from_secs(
        nodes[0]
            .node
            .config()
            .node
            .rate_limit
            .handshake_timeout_secs
            + 1,
    );

    let mut initiated = [false; 2];
    let mut completed = [false; 2];
    for window in 1..=3u64 {
        for victim in 0..2 {
            let answered = forge_rekey_setup(&mut nodes, 1 - victim, victim).await;
            assert!(
                answered || window > 1,
                "precondition: the first forged setup must reach node {victim} and be answered"
            );
        }
        for i in 0..2 {
            nodes[i].node.poll_session_rekeys(Node::session_now()).await;
            initiated[i] |= rekey_initiated(&nodes[i], &addrs[1 - i]);
        }
        pump_all(&mut nodes).await;
        for i in 0..2 {
            completed[i] |= holds_new_keys(&nodes[i], &addrs[1 - i]);
        }
        crate::time::advance(timeout);
        for end in nodes.iter_mut() {
            end.node.poll_session_rekeys(Node::session_now()).await;
        }
        pump_all(&mut nodes).await;
    }

    assert_eq!(
        initiated,
        [true, true],
        "each end's scheduled rekey must fire while forged setups name its peer"
    );
    assert_eq!(
        completed,
        [true, true],
        "each end must complete a rekey with its peer while forged setups name it"
    );
    cleanup_nodes(&mut nodes).await;
}

/// At the larger address, with this node's own rekey in flight, a forged
/// setup naming its peer must leave that rekey in flight, and the rekey then
/// completes with the peer: no tie-break runs at a setup, which proves
/// nothing about who sent it.
#[tokio::test]
async fn a_forged_setup_at_the_larger_address_leaves_its_own_rekey_in_flight_to_complete() {
    let mut nodes = rekey_pair([true, true], None).await;
    let (small, large) = by_address(&nodes);
    let small_addr = *nodes[small].node.node_addr();
    let large_addr = *nodes[large].node.node_addr();
    // A frame from the smaller node first, so that whichever node opened the
    // session has heard its peer on it and no longer holds its msg3.
    nodes[small]
        .node
        .send_session_data(&large_addr, 0, 0, b"heard on the session")
        .await
        .expect("send_session_data failed");
    pump_all(&mut nodes).await;

    start_rekey(&mut nodes, large).await;
    assert!(
        forge_rekey_setup(&mut nodes, small, large).await,
        "precondition: the forged setup must reach the larger node and be answered"
    );
    assert!(
        rekey_initiated(&nodes[large], &small_addr),
        "the larger node's own rekey must survive a forged setup naming its peer"
    );

    pump_all(&mut nodes).await;
    assert!(
        holds_new_keys(&nodes[large], &small_addr) && holds_new_keys(&nodes[small], &large_addr),
        "the larger node's own rekey must then complete with its peer"
    );
    cleanup_nodes(&mut nodes).await;
}

/// Deliver every frame queued at `nodes[to]` from `from`, and return the
/// session payload of each SessionSetup among them.
async fn deliver_keeping_setups(
    nodes: &mut [TestNode],
    to: usize,
    from: &NodeAddr,
) -> Vec<Vec<u8>> {
    use crate::proto::fsp::wire::FSP_PHASE_MSG1;
    deliver_keeping(nodes, to, from, FSP_PHASE_MSG1).await
}

/// Deliver every frame queued at `nodes[to]` from `from`, and return the
/// session payload of each session datagram among them in FSP `phase`. Each
/// link frame is first opened under `nodes[to]`'s link session with `from`
/// without moving its replay window, so the delivery that follows is
/// unaffected.
async fn deliver_keeping(
    nodes: &mut [TestNode],
    to: usize,
    from: &NodeAddr,
    phase: u8,
) -> Vec<Vec<u8>> {
    use crate::proto::fmp::wire::{EncryptedHeader, strip_inner_header};
    use crate::proto::fsp::wire::FspCommonPrefix;
    use crate::proto::link::LinkMessageType;
    use crate::transport::ReceivedPacket;

    tokio::time::sleep(Duration::from_millis(20)).await;
    let packets: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[to].packet_rx.try_recv().ok()).collect();
    let mut kept = Vec::new();
    for packet in packets {
        let link = EncryptedHeader::parse(&packet.data).and_then(|header| {
            nodes[to]
                .node
                .get_peer(from)?
                .noise_session()?
                .open_unmarked(
                    &packet.data[header.ciphertext_offset()..],
                    header.counter,
                    &header.header_bytes,
                )
                .ok()
        });
        if let Some(plaintext) = link
            && let Some((_, message)) = strip_inner_header(&plaintext)
            && message.first() == Some(&LinkMessageType::SessionDatagram.to_byte())
            && let Ok(datagram) = SessionDatagram::decode(&message[1..])
            && FspCommonPrefix::parse(&datagram.payload).is_some_and(|prefix| prefix.phase == phase)
        {
            kept.push(datagram.payload);
        }
        nodes[to].node.handle_encrypted_frame(packet).await;
    }
    kept
}

/// A rekey whose SessionAck was lost completes on its setup's first resend,
/// a second later. The resend carries the same Noise msg1 in a SessionSetup
/// built afresh with the destination coordinates cached when it is sent,
/// and the responder answers it from the candidate it matches with the ack
/// it stored, holding one candidate for both.
#[tokio::test]
async fn a_rekey_whose_session_ack_was_lost_completes_on_the_stored_ack_its_resent_setup_draws() {
    use crate::proto::fsp::SessionSetup;
    use crate::proto::fsp::wire::FSP_COMMON_PREFIX_SIZE;

    let mut nodes = rekey_pair([true, false], None).await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    start_rekey(&mut nodes, 0).await;
    let first = deliver_keeping_setups(&mut nodes, 1, &node0_addr).await;
    assert_eq!(first.len(), 1, "node 0's setup must reach node 1");
    assert_eq!(nodes[1].node.sessions.stats().rekey_armed, 1);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        drop_queued(&mut nodes[0]) > 0,
        "node 1's SessionAck must have been queued at node 0 to be lost"
    );

    // Coordinates for node 1 that differ from those the first copy carried,
    // so the resend shows which it was built with.
    let moved = nodes[0].node.tree_state().my_coords().clone();
    let _ = nodes[0]
        .node
        .coord_cache_mut()
        .insert(node1_addr, moved.clone(), Node::route_now());

    crate::time::advance(Duration::from_secs(1));
    nodes[0].node.poll_session_rekeys(Node::session_now()).await;
    let resent = deliver_keeping_setups(&mut nodes, 1, &node0_addr).await;
    assert_eq!(resent.len(), 1, "the setup must be resent at its 1 s rung");
    let decode = |payload: &[u8]| {
        SessionSetup::decode(&payload[FSP_COMMON_PREFIX_SIZE..]).expect("a SessionSetup")
    };
    let (first, resent) = (decode(&first[0]), decode(&resent[0]));
    assert_eq!(
        resent.handshake_payload, first.handshake_payload,
        "the resend must carry the same Noise msg1"
    );
    assert_ne!(
        addr_path(&first.dest_coords),
        addr_path(&moved),
        "precondition: the coordinates moved"
    );
    assert_eq!(
        addr_path(&resent.dest_coords),
        addr_path(&moved),
        "the resend must be wrapped with the coordinates of the moment"
    );
    assert_eq!(
        nodes[1].node.sessions.stats().rekey_armed,
        1,
        "the copy is answered from the candidate it matches, not held again"
    );
    assert_eq!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .unwrap()
            .candidate_count(),
        1
    );
    pump_all(&mut nodes).await;
    assert!(
        cut_over(&nodes[0], &node1_addr) && cut_over(&nodes[1], &node0_addr),
        "the stored ack must complete node 0's rekey, and both ends cut over"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A rekey whose msg3 was lost is completed at the responder by the
/// initiator's msg3 resend: nothing else delivers that msg3, since the
/// responder never resends its SessionAck.
#[tokio::test]
async fn a_rekey_whose_msg3_was_lost_is_completed_at_the_responder_by_the_initiators_msg3_resend() {
    let mut nodes = rekey_pair([true, false], None).await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    // The setup reaches node 1, which arms and answers; the SessionAck
    // reaches node 0, which derives the new session and sends msg3.
    start_rekey(&mut nodes, 0).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..=1]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[0..=0]).await;
    assert!(
        holds_new_keys(&nodes[0], &node1_addr) && !rekey_initiated(&nodes[0], &node1_addr),
        "precondition: node 0 read the SessionAck and holds the new session"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        drop_queued(&mut nodes[1]),
        3,
        "precondition: the msg3, its probe under the new keys and a keepalive \
         under the old ones are the packets lost"
    );
    assert!(
        !holds_new_keys(&nodes[1], &node0_addr),
        "precondition: node 1 has not completed the rekey"
    );

    // The machine's first msg3 rung, a second after completion.
    crate::time::advance(Duration::from_secs(1));
    nodes[0].node.poll_session_rekeys(Node::session_now()).await;
    pump_all(&mut nodes).await;

    assert!(
        cut_over(&nodes[1], &node0_addr),
        "the resent msg3 must complete the rekey at node 1"
    );
    assert!(
        cut_over(&nodes[0], &node1_addr),
        "node 1's prompt under the new keys must cut node 0 over"
    );
    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Integration tests: a forgery inside a rekey responder's msg2-to-msg3 window
// ============================================================================

/// An unauthenticated message delivered to a rekey responder after the
/// initiator has read its SessionAck and before the initiator's msg3 arrives.
#[derive(Clone, Copy, Debug)]
enum WindowForgery {
    /// Nothing is forged: the control the other two are measured against.
    Nothing,
    /// A SessionMsg3 of the right size whose first AEAD cannot open.
    Msg3,
    /// A SessionSetup carrying a stranger's ephemeral under the initiator's
    /// address, delivered at the larger address, where a tie-break at the
    /// setup would yield to it.
    Setup,
}

/// What a rekey left behind once a forgery may have reached its window.
#[derive(Debug, PartialEq, Eq)]
struct WindowOutcome {
    /// The responder completed the handshake on the initiator's genuine msg3
    /// and cut over.
    responder_completed: bool,
    /// The initiator cut over on the responder's prompt under the new keys.
    initiator_cut_over: bool,
    /// A frame the initiator sent after its cutover, and after its
    /// confirmation window, decoded at the responder.
    initiator_to_responder: bool,
    /// A frame the responder sent decoded at the initiator.
    responder_to_initiator: bool,
    /// After the responder's own next rekey, frames decode both ways.
    next_cycle_carries_both_ways: bool,
}

/// The outcome of a rekey nothing interfered with.
const WINDOW_HEALTHY: WindowOutcome = WindowOutcome {
    responder_completed: true,
    initiator_cut_over: true,
    initiator_to_responder: true,
    responder_to_initiator: true,
    next_cycle_carries_both_ways: true,
};

/// Send one data frame from `nodes[from]` to `nodes[to]`, deliver it, and
/// report whether it decoded at `nodes[to]`.
async fn session_frame_decodes(nodes: &mut [TestNode], from: usize, to: usize) -> bool {
    let from_addr = *nodes[from].node.node_addr();
    let to_addr = *nodes[to].node.node_addr();
    let received = |nodes: &[TestNode]| {
        nodes[to]
            .node
            .get_session(&from_addr)
            .expect("the session must survive")
            .traffic_counters()
            .1
    };
    let before = received(nodes);
    nodes[from]
        .node
        .send_session_data(&to_addr, 0, 0, b"window forgery probe")
        .await
        .expect("send_session_data failed");
    pump_all(nodes).await;
    received(nodes) == before + 1
}

/// The current epoch of `node`'s session with `peer`.
fn current_epoch(node: &TestNode, peer: &NodeAddr) -> Option<EpochTag> {
    node.node.get_session(peer).and_then(|e| e.current_tag())
}

/// Drive a genuine FSP rekey to the point where the initiator has read the
/// SessionAck and derived the new session, deliver `forgery` to the
/// responder, then release the initiator's genuine msg3 and follow the cycle
/// through the responder's cutover and prompt, the initiator's cutover, its
/// confirmation window, and one data frame each way. Then let the responder
/// start the next rekey and check that it carries frames both ways.
///
/// The responder is chosen at run time to hold the larger address, the end
/// at which a tie-break at the setup would yield. The forged msg3 reaches
/// the same dispatcher at either end.
///
/// Returns the outcome and a note of the responder's counters for the
/// failure message: msg3s refused for arriving with no handshake to read
/// them, and dual-initiation yields.
async fn rekey_with_window_forgery(forgery: WindowForgery) -> (WindowOutcome, String) {
    use crate::transport::ReceivedPacket;

    let mut nodes = rekey_pair([true, true], None).await;
    let (init, resp) = by_address(&nodes);
    let init_addr = *nodes[init].node.node_addr();
    let resp_addr = *nodes[resp].node.node_addr();
    assert!(
        resp_addr > init_addr,
        "the responder must hold the larger address"
    );

    // The setup reaches the responder only; it holds and answers it. The
    // initiator starts no rekey after this one.
    start_rekey(&mut nodes, init).await;
    quiet_trigger(&mut nodes[init], &resp_addr);
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[resp..=resp]).await;
    assert_eq!(
        nodes[resp].node.sessions.stats().rekey_armed,
        1,
        "the responder must have answered the setup"
    );

    // The SessionAck reaches the initiator only; it derives the new session
    // and sends msg3, which waits in the responder's queue.
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[init..=init]).await;
    assert!(
        holds_new_keys(&nodes[init], &resp_addr) && !rekey_initiated(&nodes[init], &resp_addr),
        "the initiator must have read the SessionAck and hold the new session"
    );
    assert!(
        nodes[resp]
            .node
            .get_session(&init_addr)
            .is_some_and(|e| e.candidate_count() > 0),
        "the responder must still be waiting for msg3"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    let held: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[resp].packet_rx.try_recv().ok()).collect();
    assert!(
        !held.is_empty(),
        "the initiator's msg3 must be queued at the responder"
    );

    match forgery {
        WindowForgery::Nothing => {}
        WindowForgery::Msg3 => {
            let forged =
                SessionMsg3::new(vec![0u8; fips_core::noise::XK_HANDSHAKE_MSG3_SIZE]).encode();
            nodes[resp]
                .node
                .handle_session_payload(&init_addr, &init_addr, &forged, 1280, false)
                .await;
        }
        WindowForgery::Setup => {
            let forged = forge_setup_for(&nodes[resp].node);
            nodes[resp]
                .node
                .handle_session_payload(&init_addr, &init_addr, &forged, 1280, false)
                .await;
            assert_eq!(
                nodes[resp].node.sessions.stats().rekey_armed,
                2,
                "the forged setup must have been held beside the genuine \
                 candidate, or the test measures nothing"
            );
        }
    }

    // Release the genuine msg3: the responder cuts over and prompts, and the
    // prompt cuts the initiator over.
    for packet in held {
        nodes[resp].node.handle_encrypted_frame(packet).await;
    }
    pump_all(&mut nodes).await;
    let responder_completed = cut_over(&nodes[resp], &init_addr);
    let initiator_cut_over = cut_over(&nodes[init], &resp_addr);

    // Past the initiator's confirmation window, nothing undoes the cutover.
    crate::time::advance(Duration::from_secs(40));
    nodes[init]
        .node
        .poll_session_rekeys(Node::session_now())
        .await;
    pump_all(&mut nodes).await;

    let initiator_to_responder = session_frame_decodes(&mut nodes, init, resp).await;
    let responder_to_initiator = session_frame_decodes(&mut nodes, resp, init).await;

    // The responder's own next rekey, past the dampening its completion of
    // the initiator's rekey opened. Its data frame above crossed its
    // trigger.
    let before = current_epoch(&nodes[resp], &init_addr);
    nodes[resp]
        .node
        .poll_session_rekeys(Node::session_now())
        .await;
    assert!(
        rekey_initiated(&nodes[resp], &init_addr),
        "the responder must start the next rekey"
    );
    pump_until_quiet(&mut nodes).await;
    let next_cycle_carries_both_ways = cut_over(&nodes[resp], &init_addr)
        && current_epoch(&nodes[resp], &init_addr) != before
        && session_frame_decodes(&mut nodes, resp, init).await
        && session_frame_decodes(&mut nodes, init, resp).await;

    let stats = nodes[resp].node.sessions.stats();
    let note = format!(
        "the responder refused {} msg3s and yielded {} times",
        stats.bad_state, stats.rekey_yielded
    );
    cleanup_nodes(&mut nodes).await;
    (
        WindowOutcome {
            responder_completed,
            initiator_cut_over,
            initiator_to_responder,
            responder_to_initiator,
            next_cycle_carries_both_ways,
        },
        note,
    )
}

/// The control: with nothing forged, the procedure that measures the two
/// forgeries completes the rekey and carries frames both ways on both cycles.
#[tokio::test]
async fn a_rekey_with_nothing_forged_in_the_responders_window_completes_and_carries_traffic_both_ways()
 {
    let (outcome, note) = rekey_with_window_forgery(WindowForgery::Nothing).await;
    assert_eq!(outcome, WINDOW_HEALTHY, "{note}");
}

/// A garbage msg3 that reaches a rekey responder after the initiator has read
/// the SessionAck must not cost the genuine msg3 its handshake.
#[tokio::test]
async fn a_forged_msg3_in_the_responders_window_does_not_split_the_rekey() {
    let (outcome, note) = rekey_with_window_forgery(WindowForgery::Msg3).await;
    assert_eq!(outcome, WINDOW_HEALTHY, "{note}");
}

/// A forged setup at a larger rekey responder, after the initiator has read
/// the SessionAck, must not cost the genuine msg3 its handshake.
#[tokio::test]
async fn a_forged_setup_at_the_larger_responder_in_its_window_does_not_split_the_rekey() {
    let (outcome, note) = rekey_with_window_forgery(WindowForgery::Setup).await;
    assert_eq!(outcome, WINDOW_HEALTHY, "{note}");
}

// ============================================================================
// Integration tests: who cuts over to a completed session rekey, and when
// ============================================================================

/// Run `node`'s session rekey tick at the session clock's now: the rekey
/// machines' poll.
async fn session_tick(node: &mut TestNode) {
    node.node.poll_session_rekeys(Node::session_now()).await;
}

/// Deliver every frame queued at `nodes[to]` from `from` except the session
/// msg3s, which are lost, and return how many were lost. Each link frame is
/// first opened under `nodes[to]`'s link session without moving its replay
/// window, so the delivery that follows is unaffected.
async fn deliver_losing_msg3(nodes: &mut [TestNode], to: usize, from: &NodeAddr) -> usize {
    use crate::proto::fmp::wire::{EncryptedHeader, strip_inner_header};
    use crate::proto::fsp::wire::{FSP_PHASE_MSG3, FspCommonPrefix};
    use crate::proto::link::LinkMessageType;
    use crate::transport::ReceivedPacket;

    tokio::time::sleep(Duration::from_millis(20)).await;
    let packets: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[to].packet_rx.try_recv().ok()).collect();
    let mut lost = 0;
    for packet in packets {
        let link = EncryptedHeader::parse(&packet.data).and_then(|header| {
            nodes[to]
                .node
                .get_peer(from)?
                .noise_session()?
                .open_unmarked(
                    &packet.data[header.ciphertext_offset()..],
                    header.counter,
                    &header.header_bytes,
                )
                .ok()
        });
        let msg3 = link
            .as_deref()
            .and_then(strip_inner_header)
            .is_some_and(|(_, message)| {
                message.first() == Some(&LinkMessageType::SessionDatagram.to_byte())
                    && SessionDatagram::decode(&message[1..]).is_ok_and(|datagram| {
                        FspCommonPrefix::parse(&datagram.payload)
                            .is_some_and(|prefix| prefix.phase == FSP_PHASE_MSG3)
                    })
            });
        if msg3 {
            lost += 1;
        } else {
            nodes[to].node.handle_encrypted_frame(packet).await;
        }
    }
    lost
}

/// Keep `node`'s rekey trigger toward `peer` from starting another rekey
/// for the rest of the test. A node that rekeys after every message would
/// otherwise start a new rekey on a tick once the first has cut over.
fn quiet_trigger(node: &mut TestNode, peer: &NodeAddr) {
    node.node
        .sessions
        .get_mut(peer)
        .expect("the session must exist")
        .quiet_rekeys();
}

/// How many data frames `node` has received on its session with `peer`.
fn received(node: &TestNode, peer: &NodeAddr) -> u64 {
    node.node
        .get_session(peer)
        .expect("the session must survive")
        .traffic_counters()
        .1
}

/// A rekey whose every msg3 copy is lost costs no frame either way. The
/// initiator keeps sealing its data under the old keys until it hears the
/// responder under the new ones; hearing the responder still on the old
/// keys after its last probe, it discards the new keys at its confirmation
/// deadline instead of moving to them, and the next rekey completes.
#[tokio::test]
async fn every_msg3_lost_loses_no_frame() {
    let mut nodes = rekey_pair([true, false], None).await;
    let addr0 = *nodes[0].node.node_addr();
    let addr1 = *nodes[1].node.node_addr();
    let old = current_epoch(&nodes[0], &addr1);

    start_rekey(&mut nodes, 0).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..=1]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[0..=0]).await;
    assert!(
        holds_new_keys(&nodes[0], &addr1),
        "precondition: node 0 read the SessionAck and holds the new keys"
    );
    let mut lost = deliver_losing_msg3(&mut nodes, 1, &addr0).await;

    // A second at a time through node 0's confirmation window, data both
    // ways each second; every msg3 copy is lost.
    for second in 1..=32 {
        crate::time::advance(Duration::from_secs(1));
        session_tick(&mut nodes[0]).await;
        session_tick(&mut nodes[1]).await;
        lost += deliver_losing_msg3(&mut nodes, 1, &addr0).await;
        if !rekey_initiated(&nodes[0], &addr1) {
            let before = received(&nodes[1], &addr0);
            nodes[0]
                .node
                .send_session_data(&addr1, 0, 0, b"node 0 waits for evidence")
                .await
                .expect("send_session_data failed");
            lost += deliver_losing_msg3(&mut nodes, 1, &addr0).await;
            assert_eq!(
                received(&nodes[1], &addr0),
                before + 1,
                "second {second}: node 0's frame must decrypt at node 1, which \
                 never got the msg3"
            );
            assert!(session_frame_decodes(&mut nodes, 1, 0).await);
        }
    }
    assert!(lost >= 5, "the msg3 and its resends must be lost: {lost}");
    assert_eq!(
        current_epoch(&nodes[0], &addr1),
        old,
        "past its confirmation deadline, node 0 must still seal under the keys \
         node 1 has: it heard node 1 on them, so it discarded the new keys \
         rather than move to them"
    );

    // With nothing lost from here, the repair node 0 started completes at
    // both ends.
    let mut rotated = false;
    for _ in 0..70 {
        crate::time::advance(Duration::from_secs(1));
        session_tick(&mut nodes[0]).await;
        session_tick(&mut nodes[1]).await;
        pump_until_quiet(&mut nodes).await;
        if cut_over(&nodes[0], &addr1)
            && cut_over(&nodes[1], &addr0)
            && current_epoch(&nodes[0], &addr1) != old
        {
            rotated = true;
            break;
        }
    }
    assert!(rotated, "a later rekey must complete at both ends");
    assert_eq!(
        (
            nodes[1].node.sessions.stats().rekey_held,
            nodes[0].node.sessions.stats().rekey_unanswered
        ),
        (0, 0),
        "the repair node 0 starts at its confirmation deadline must reach node 1 \
         after node 1's handshake for the lost rekey has expired, and complete"
    );
    assert!(session_frame_decodes(&mut nodes, 0, 1).await);
    assert!(session_frame_decodes(&mut nodes, 1, 0).await);

    cleanup_nodes(&mut nodes).await;
}

/// A rekey is confirmed at both ends by the responder's prompt alone: the
/// responder cuts over on msg3 and sends a CoordsWarmup under the new keys,
/// the initiator cuts over on it, and the initiator resends no msg3 though
/// neither end has data to send.
#[tokio::test]
async fn a_rekey_confirms_on_the_responders_prompt_with_no_reverse_traffic() {
    let mut nodes = rekey_pair([true, false], None).await;
    let addr0 = *nodes[0].node.node_addr();
    let addr1 = *nodes[1].node.node_addr();

    start_rekey(&mut nodes, 0).await;
    quiet_trigger(&mut nodes[0], &addr1);
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..=1]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[0..=0]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // node 0's msg3 is the first of what it sent; a probe under the new
    // keys and a keepalive under the old ones follow it.
    let msg3 = nodes[1]
        .packet_rx
        .try_recv()
        .expect("node 0's msg3 must be queued at node 1");
    nodes[1].node.handle_encrypted_frame(msg3).await;
    assert!(
        cut_over(&nodes[1], &addr0),
        "node 1 must cut over at msg3, before any frame of node 0's under the \
         new keys"
    );
    pump_until_quiet(&mut nodes).await;
    assert!(
        cut_over(&nodes[0], &addr1),
        "node 0 must cut over on node 1's prompt, with no timer run"
    );

    let refused = nodes[1].node.sessions.stats().bad_state;
    for _ in 0..32 {
        crate::time::advance(Duration::from_secs(1));
        session_tick(&mut nodes[0]).await;
        session_tick(&mut nodes[1]).await;
        pump_all(&mut nodes).await;
    }
    assert_eq!(
        nodes[1].node.sessions.stats().bad_state,
        refused,
        "node 0 must resend no msg3 once it has heard node 1 under the new keys"
    );
    assert!(session_frame_decodes(&mut nodes, 0, 1).await);
    assert!(session_frame_decodes(&mut nodes, 1, 0).await);

    cleanup_nodes(&mut nodes).await;
}

/// The previous keys are kept for one drain window after the first frame
/// that shows the peer moved, and a frame the peer sealed under them, held
/// back and delivered later, does not keep them longer.
#[tokio::test]
async fn a_withheld_previous_epoch_frame_never_extends_the_drain() {
    use crate::transport::ReceivedPacket;

    let mut nodes = rekey_pair([true, false], None).await;
    let addr0 = *nodes[0].node.node_addr();
    let addr1 = *nodes[1].node.node_addr();

    // A frame node 0 seals under the old keys is held back.
    nodes[0]
        .node
        .send_session_data(&addr1, 0, 0, b"held under the old keys")
        .await
        .expect("send_session_data failed");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let held: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[1].packet_rx.try_recv().ok()).collect();
    assert_eq!(held.len(), 1, "the held frame must be the one queued");

    start_rekey(&mut nodes, 0).await;
    quiet_trigger(&mut nodes[0], &addr1);
    pump_until_quiet(&mut nodes).await;
    crate::time::advance(Duration::from_millis(2_500));
    session_tick(&mut nodes[0]).await;
    session_tick(&mut nodes[1]).await;
    pump_until_quiet(&mut nodes).await;

    // node 0's first data frame under the new keys shows node 1 it moved.
    assert!(session_frame_decodes(&mut nodes, 0, 1).await);
    assert!(
        nodes[1].node.get_session(&addr0).unwrap().is_draining(),
        "node 1 must hold the previous keys while it drains them"
    );

    // Half a drain window later the held frame arrives, and still opens.
    crate::time::advance(Duration::from_secs(5));
    let before = received(&nodes[1], &addr0);
    for packet in held {
        nodes[1].node.handle_encrypted_frame(packet).await;
    }
    assert_eq!(
        received(&nodes[1], &addr0),
        before + 1,
        "the held frame must open under the previous keys"
    );

    crate::time::advance(Duration::from_millis(5_500));
    session_tick(&mut nodes[1]).await;
    assert!(
        !nodes[1].node.get_session(&addr0).unwrap().is_draining(),
        "the previous keys must go one drain window after node 0 was seen to \
         move, whatever arrives under them after that"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Send a session ReceiverReport claiming `highest` frames from `nodes[from]`
/// to `to`, sealed under `nodes[from]`'s current epoch.
async fn send_report(nodes: &mut [TestNode], from: usize, to: &NodeAddr, highest: u64) {
    let body = crate::proto::mmp::SessionReceiverReport::from(&receiver_report(highest)).encode();
    let node = &mut nodes[from].node;
    let entry = node.sessions.get_mut(to).expect("the session");
    let of = SessionMessageType::ReceiverReport.to_byte();
    let frame = entry.seal_frame(Node::session_now(), 0, of, &body);
    let frame = frame.expect("the report is sealed");
    let payload = [&frame.header[..], &frame.ciphertext].concat();
    let mut datagram = SessionDatagram::new(*node.node_addr(), *to, payload);
    let sent = node.send_session_datagram(&mut datagram).await;
    sent.expect("the report is sent");
}

/// An FSP rekey responder that has cut over keeps its new epoch's session
/// MMP free of what the initiator sealed under the old epoch.
///
/// node 1 reads node 0's msg3 and cuts over at once, but its prompt under the
/// new keys is lost, so node 0 keeps waiting for evidence with its data on
/// the old epoch, and node 1 opens node 0's frames under the epoch it is
/// draining. Their payload is still delivered, but they belong to the
/// retired epoch: a data frame's counter must not become the new epoch's
/// highest, which would count every new-epoch frame as reordered, and a
/// ReceiverReport about node 1's old-epoch frames must not become the
/// reference later reports are judged against. Once node 0 hears node 1
/// under the new epoch and moves to it, its frames and reports are counted
/// and accepted.
#[tokio::test]
async fn previous_epoch_report_does_not_reach_new_mmp() {
    let mut nodes = rekey_pair([true, false], None).await;
    let addr0 = *nodes[0].node.node_addr();
    let addr1 = *nodes[1].node.node_addr();

    // The setup reaches node 1, the ack reaches node 0, node 0's msg3
    // reaches node 1, and node 1's prompt under the new keys is lost.
    start_rekey(&mut nodes, 0).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..=1]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[0..=0]).await;
    assert!(
        holds_new_keys(&nodes[0], &addr1),
        "node 0 must hold the new epoch"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..=1]).await;
    assert!(cut_over(&nodes[1], &addr0), "node 1 must cut over at msg3");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        drop_queued(&mut nodes[0]) > 0,
        "node 1's prompt must be lost"
    );
    assert!(
        nodes[0]
            .node
            .get_session(&addr1)
            .unwrap()
            .pending_new_session()
            .is_some(),
        "node 0 must still wait for evidence"
    );
    let entry = nodes[1].node.get_session(&addr0).unwrap();
    let received = entry.traffic_counters().1;
    let mmp = entry.mmp().expect("node 1 must run session MMP");
    assert_eq!(mmp.receiver.highest_counter(), 0, "the cutover resets MMP");
    assert_eq!(mmp.metrics.rr_counters(), None, "the cutover resets MMP");
    let reports = mmp.metrics.reports_seen();

    // node 0, still on the old epoch, sends data and a report about node 1's
    // old-epoch frames. Only node 1's queue is delivered.
    nodes[0]
        .node
        .send_session_data(&addr1, 0, 0, b"old epoch 0 to 1")
        .await
        .expect("send_session_data failed");
    send_report(&mut nodes, 0, &addr1, 1_000).await;
    pump_all(&mut nodes[1..=1]).await;

    let entry = nodes[1].node.get_session(&addr0).unwrap();
    assert_eq!(
        entry.traffic_counters().1,
        received + 1,
        "an old-epoch frame's payload must still be delivered"
    );
    let mmp = entry.mmp().unwrap();
    assert_eq!(
        mmp.receiver.highest_counter(),
        0,
        "an old-epoch frame's counter must not become the new epoch's highest"
    );
    assert_eq!(
        mmp.metrics.reports_seen(),
        reports,
        "an old-epoch ReceiverReport must not reach the new epoch's metrics"
    );
    assert_eq!(mmp.metrics.rr_counters(), None);

    // node 1's repeated prompt a second later reaches node 0, which cuts
    // over; node 0's frames and reports then feed node 1's MMP.
    crate::time::advance(Duration::from_secs(1));
    nodes[1].node.poll_session_rekeys(Node::session_now()).await;
    pump_all(&mut nodes).await;
    assert!(cut_over(&nodes[0], &addr1), "node 0 must cut over");
    assert!(session_frame_decodes(&mut nodes, 0, 1).await);
    assert!(session_frame_decodes(&mut nodes, 1, 0).await);
    // A report about node 1's new-epoch frames, which number at least one.
    let highest = nodes[1].node.get_session(&addr0).unwrap().send_counter() - 1;
    send_report(&mut nodes, 0, &addr1, highest).await;
    pump_all(&mut nodes).await;
    let mmp = nodes[1].node.get_session(&addr0).unwrap().mmp().unwrap();
    assert!(
        mmp.receiver.highest_counter() > 0,
        "new-epoch frames must be counted"
    );
    assert_eq!(
        mmp.metrics.rr_counters().map(|(highest, _, _)| highest),
        Some(highest),
        "a new-epoch ReceiverReport must be accepted"
    );

    cleanup_nodes(&mut nodes).await;
}

/// The highest counter of the last ReceiverReport `nodes[at]`'s session MMP
/// toward `peer` took.
fn session_reference(nodes: &[TestNode], at: usize, peer: &NodeAddr) -> Option<u64> {
    let mmp = nodes[at].node.get_session(peer)?.mmp()?;
    mmp.metrics.rr_counters().map(|(highest, _, _)| highest)
}

/// A session ReceiverReport under the current epoch that claims session
/// counters the receiving node has not yet used is refused: it does not
/// become the reference, so the next honest report is still taken.
#[tokio::test]
async fn a_session_report_claiming_counters_never_sent_is_refused() {
    let mut nodes = rekey_pair([false, false], None).await;
    let addr0 = *nodes[0].node.node_addr();
    let addr1 = *nodes[1].node.node_addr();
    for _ in 0..3 {
        assert!(session_frame_decodes(&mut nodes, 1, 0).await);
    }
    let used = nodes[1].node.get_session(&addr0).unwrap().send_counter();
    assert!(used >= 3, "precondition: node 1 sent session frames");

    send_report(&mut nodes, 0, &addr1, used - 2).await;
    pump_all(&mut nodes).await;
    assert_eq!(
        session_reference(&nodes, 1, &addr0),
        Some(used - 2),
        "precondition: an honest report is taken"
    );

    send_report(&mut nodes, 0, &addr1, used + 1_000_000).await;
    pump_all(&mut nodes).await;
    assert_eq!(
        session_reference(&nodes, 1, &addr0),
        Some(used - 2),
        "a report claiming counters never sent must not become the reference"
    );

    let used = nodes[1].node.get_session(&addr0).unwrap().send_counter();
    send_report(&mut nodes, 0, &addr1, used - 1).await;
    pump_all(&mut nodes).await;
    assert_eq!(
        session_reference(&nodes, 1, &addr0),
        Some(used - 1),
        "the next honest report must still be taken"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Have `nodes[from]` send a session ReceiverReport on every session whose
/// report is due, with the report intervals at zero, and deliver it.
async fn session_reports(nodes: &mut [TestNode], from: usize) {
    for entry in nodes[from].node.sessions.values_mut() {
        if let Some(mmp) = entry.mmp_mut() {
            mmp.sender.update_report_interval_with_bounds(1_000, 0, 0);
            mmp.receiver.update_report_interval_with_bounds(1_000, 0, 0);
        }
    }
    nodes[from].node.check_session_mmp_reports().await;
    pump_all(nodes).await;
}

/// A session message whose link send failed after its session counter was
/// reserved never left the node. The destination sees the counter as a
/// gap, but the session's forward loss must not count it: ten failed sends
/// between ten delivered ones read as no loss.
#[tokio::test]
async fn session_sends_that_failed_locally_do_not_read_as_loss() {
    let mut nodes = rekey_pair([false, false], None).await;
    let addr1 = *nodes[1].node.node_addr();
    assert!(session_frame_decodes(&mut nodes, 0, 1).await);
    session_reports(&mut nodes, 1).await;
    let reference = |nodes: &[TestNode]| session_reference(nodes, 0, &addr1);
    assert!(
        reference(&nodes).is_some(),
        "precondition: node 0 holds a session report from node 1"
    );

    for _ in 0..10 {
        let failed = nodes[0]
            .node
            .send_session_data(&addr1, 0, 0, &[0u8; 2_000])
            .await;
        assert!(failed.is_err(), "precondition: the link refuses the frame");
        nodes[0]
            .node
            .send_session_data(&addr1, 0, 0, b"small")
            .await
            .expect("a small send is taken");
    }
    pump_all(&mut nodes).await;
    let before = reference(&nodes);
    session_reports(&mut nodes, 1).await;
    assert_ne!(reference(&nodes), before, "precondition: a new report");

    let mmp = nodes[0].node.get_session(&addr1).unwrap().mmp().unwrap();
    assert_eq!(
        mmp.metrics.delivery_ratio_forward, 1.0,
        "counters of messages that never left must not read as path loss"
    );
    assert_eq!(
        mmp.metrics.unsent_total(),
        10,
        "each failed message is counted"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Session messages node 0's session MMP toward `peer` has recorded as
/// never sent, over its life.
fn session_unsent(nodes: &[TestNode], peer: &NodeAddr) -> u64 {
    let mmp = nodes[0].node.get_session(peer).and_then(|e| e.mmp());
    mmp.expect("node 0 holds session MMP for the peer")
        .metrics
        .unsent_total()
}

/// A record of a session message that never left names the epoch it was
/// sealed under. One the node drains after the session has cut over to a new
/// epoch is dropped: its counter says nothing about the new epoch's
/// counters. A record under the new epoch is taken, so the drain does reach
/// the session's metrics.
#[tokio::test]
async fn an_unsent_record_of_a_replaced_session_epoch_is_dropped() {
    use crate::node::unsent::Unsent;

    let mut nodes = rekey_pair([true, false], None).await;
    let addr1 = *nodes[1].node.node_addr();
    let old = current_epoch(&nodes[0], &addr1).expect("node 0 has a current epoch");
    start_rekey(&mut nodes, 0).await;
    pump_until_quiet(&mut nodes).await;
    assert!(cut_over(&nodes[0], &addr1), "precondition: node 0 cut over");
    assert!(session_frame_decodes(&mut nodes, 0, 1).await);
    assert!(session_frame_decodes(&mut nodes, 1, 0).await);
    let new = current_epoch(&nodes[0], &addr1).expect("node 0 has a current epoch");
    assert_ne!(old, new, "precondition: the session moved to a new epoch");
    assert!(
        nodes[0]
            .node
            .sessions
            .get_mut(&addr1)
            .and_then(|e| e.epoch_mmp(new))
            .is_some(),
        "precondition: node 0's session MMP measures the new epoch"
    );

    let before = session_unsent(&nodes, &addr1);
    nodes[0].node.runtime.unsent.push(Unsent::Session {
        dest: addr1,
        tag: old,
        counter: 0,
    });
    nodes[0].node.drain_unsent();
    assert_eq!(
        session_unsent(&nodes, &addr1),
        before,
        "a record of the replaced epoch must not reach the new metrics"
    );

    nodes[0].node.runtime.unsent.push(Unsent::Session {
        dest: addr1,
        tag: new,
        counter: 0,
    });
    nodes[0].node.drain_unsent();
    assert_eq!(
        session_unsent(&nodes, &addr1),
        before + 1,
        "control: a record of the current epoch is taken"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Deliver every frame queued at `nodes[to]`, and return the FSP header
/// flags of each session datagram among them. Each link frame is first
/// opened under `nodes[to]`'s link session with `from` without moving that
/// session's replay window, so the delivery that follows is unaffected.
async fn delivered_flags(nodes: &mut [TestNode], to: usize, from: &NodeAddr) -> Vec<u8> {
    use crate::proto::fmp::wire::{EncryptedHeader, strip_inner_header};
    use crate::proto::link::LinkMessageType;
    use crate::transport::ReceivedPacket;

    tokio::time::sleep(Duration::from_millis(20)).await;
    let packets: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[to].packet_rx.try_recv().ok()).collect();
    let mut flags = Vec::new();
    for packet in packets {
        let link = EncryptedHeader::parse(&packet.data).and_then(|header| {
            nodes[to]
                .node
                .get_peer(from)?
                .noise_session()?
                .open_unmarked(
                    &packet.data[header.ciphertext_offset()..],
                    header.counter,
                    &header.header_bytes,
                )
                .ok()
        });
        if let Some(plaintext) = link
            && let Some((_, message)) = strip_inner_header(&plaintext)
            && message.first() == Some(&LinkMessageType::SessionDatagram.to_byte())
        {
            let datagram = SessionDatagram::decode(&message[1..]).expect("a session datagram");
            flags.push(datagram.payload[1]);
        }
        nodes[to].node.handle_encrypted_frame(packet).await;
    }
    flags
}

/// After a rekey, every message an established session sends carries the
/// key-epoch bit of the epoch it is sealed under: data, reports and a
/// standalone CoordsWarmup alike, and so does a message built for the
/// encrypt worker to seal.
#[tokio::test]
async fn every_send_path_takes_k_from_the_epoch() {
    use crate::proto::fsp::wire::{FSP_FLAG_CP, FSP_FLAG_K};

    let mut nodes = rekey_pair([true, false], None).await;
    let addr0 = *nodes[0].node.node_addr();
    let addr1 = *nodes[1].node.node_addr();
    start_rekey(&mut nodes, 0).await;
    pump_until_quiet(&mut nodes).await;
    assert!(cut_over(&nodes[1], &addr0), "node 1 must cut over at msg3");
    assert!(
        cut_over(&nodes[0], &addr1),
        "node 0 must cut over on node 1's prompt"
    );
    assert!(session_frame_decodes(&mut nodes, 0, 1).await);
    let k = nodes[0].node.get_session(&addr1).unwrap().current_k_bit();
    assert!(k, "one cutover sets the key-epoch bit");
    assert_eq!(
        nodes[1].node.get_session(&addr0).unwrap().current_k_bit(),
        k
    );

    let mut sent = Vec::new();
    nodes[0]
        .node
        .send_session_data(&addr1, 0, 0, b"data")
        .await
        .expect("send_session_data failed");
    sent.push(("data", delivered_flags(&mut nodes, 1, &addr0).await));
    send_report(&mut nodes, 0, &addr1, 1).await;
    sent.push(("report", delivered_flags(&mut nodes, 1, &addr0).await));
    nodes[0].node.send_warmup(addr1, WarmupFor::Data).await;
    sent.push(("warmup", delivered_flags(&mut nodes, 1, &addr0).await));
    for (path, flags) in &sent {
        assert_eq!(
            flags.len(),
            1,
            "{path}: one session datagram, got {flags:?}"
        );
        assert_eq!(
            flags[0] & FSP_FLAG_K != 0,
            k,
            "{path}: the K flag must be the epoch's"
        );
    }
    assert_ne!(sent[2].1[0] & FSP_FLAG_CP, 0, "a CoordsWarmup carries CP");

    let reserved = nodes[0]
        .node
        .sessions
        .get_mut(&addr1)
        .unwrap()
        .reserve_send(
            Node::session_now(),
            0,
            SessionMessageType::DataPacket.to_byte(),
            b"x",
        )
        .expect("the session reserves a counter")
        .expect("the session's keys hand out a send key");
    assert_eq!(
        reserved.header[1] & FSP_FLAG_K != 0,
        k,
        "a message built for the encrypt worker must carry the epoch's K flag"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A forged SessionAck arriving midway through an unanswered rekey must not
/// restart its deadline: the rekey ends at the deadline measured from the
/// setup this node sent.
#[tokio::test]
async fn test_forged_session_acks_do_not_hold_an_unanswered_rekey_open_past_its_deadline() {
    let mut nodes = rekey_pair([true, false], None).await;
    let node1_addr = *nodes[1].node.node_addr();

    start_rekey(&mut nodes, 0).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        drop_queued(&mut nodes[1]) > 0,
        "node 0's SessionSetup must have been queued at node 1 to be lost"
    );

    crate::time::advance(Duration::from_secs(20));
    let forged = forged_session_ack(&nodes[1]);
    nodes[0]
        .node
        .handle_session_payload(&node1_addr, &node1_addr, &forged, 1280, false)
        .await;
    assert_eq!(nodes[0].node.sessions.stats().ack_handshake_failed, 1);
    assert!(
        rekey_initiated(&nodes[0], &node1_addr),
        "the unreadable ack must leave the rekey in flight"
    );

    crate::time::advance(Duration::from_secs(10));
    nodes[0].node.poll_session_rekeys(Node::session_now()).await;
    assert!(
        !rekey_initiated(&nodes[0], &node1_addr),
        "a forged SessionAck must not restart the deadline of the rekey this \
         node initiated"
    );
    assert_eq!(
        nodes[0].node.sessions.stats().rekey_unanswered,
        1,
        "the abandoned rekey must be counted once"
    );

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Integration tests: a peer's cutover after a long silence
// ============================================================================

/// A rekey initiator that never hears its responder under the new keys
/// cuts over by assumption at its confirmation deadline, and its frames
/// under the new keys decrypt at a responder that cut over at msg3.
///
/// node 1 reads node 0's msg3 and cuts over, its prompt is lost, and it is
/// silent from then on (session MMP in minimal mode with traffic one way
/// sends nothing back), so node 0 has no evidence and nothing showing node 1
/// stayed on the old keys.
#[tokio::test]
async fn test_silent_responders_initiator_cuts_over_at_its_confirmation_deadline() {
    let mut nodes = rekey_pair([true, false], None).await;
    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    start_rekey(&mut nodes, 0).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..=1]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[0..=0]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..=1]).await;
    assert!(
        cut_over(&nodes[1], &node0_addr),
        "node 1 must cut over at msg3"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        drop_queued(&mut nodes[0]) > 0,
        "node 1's prompt must be lost"
    );
    assert!(
        holds_new_keys(&nodes[0], &node1_addr) && !cut_over(&nodes[0], &node1_addr),
        "node 0 must still wait for evidence"
    );

    // Past the confirmation window: the handshake timeout plus one tick.
    crate::time::advance(Duration::from_secs(32));
    nodes[0].node.poll_session_rekeys(Node::session_now()).await;
    assert!(
        cut_over(&nodes[0], &node1_addr),
        "node 0 must cut over by assumption at its confirmation deadline"
    );
    pump_all(&mut nodes).await;

    let recv_before = nodes[1]
        .node
        .get_session(&node0_addr)
        .unwrap()
        .traffic_counters()
        .1;
    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, b"after the assumed cutover")
        .await
        .expect("send_session_data failed");
    pump_all(&mut nodes).await;
    assert_eq!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .unwrap()
            .traffic_counters()
            .1,
        recv_before + 1,
        "node 0's frame under the keys it assumed must decrypt at node 1"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A peer that restarts while this node's own rekey waits for evidence is
/// not locked out by it. At the larger address the restarted peer's setup is
/// answered at once, and its authenticated msg3 replaces the waiting keys.
/// At the smaller address the setup is refused while the own rekey waits,
/// since a setup authenticates nothing and could be a deployed peer's rekey
/// that commits on the ack; once this node's confirmation deadline has
/// passed it is idle again and the peer's next attempt re-establishes the
/// session.
#[tokio::test]
async fn test_peer_restart_reestablishes_while_this_nodes_own_rekey_waits_for_evidence() {
    for larger in [true, false] {
        restart_beside_a_waiting_rekey(larger).await;
    }
}

/// The restart of [`test_peer_restart_reestablishes_while_this_nodes_own_rekey_waits_for_evidence`],
/// with the node whose rekey waits at the larger address when `larger`.
async fn restart_beside_a_waiting_rekey(larger: bool) {
    let mut nodes = rekey_pair([true, true], None).await;
    let (small, large) = by_address(&nodes);
    let (waits, restarts) = if larger {
        (large, small)
    } else {
        (small, large)
    };
    let waits_addr = *nodes[waits].node.node_addr();
    let restarts_addr = *nodes[restarts].node.node_addr();
    let waits_pubkey = nodes[waits].node.identity().pubkey_full();
    quiet_trigger(&mut nodes[restarts], &waits_addr);
    // A frame from the peer first, so that whichever node opened the
    // session has heard its peer on it and no longer holds its msg3.
    nodes[restarts]
        .node
        .send_session_data(&waits_addr, 0, 0, b"heard on the session")
        .await
        .expect("send_session_data failed");
    pump_all(&mut nodes).await;

    // The waiting node's rekey completes on the peer's ack, and its msg3 is
    // lost, so it waits for evidence that never comes.
    start_rekey(&mut nodes, waits).await;
    quiet_trigger(&mut nodes[waits], &restarts_addr);
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[restarts..=restarts]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[waits..=waits]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        drop_queued(&mut nodes[restarts]) > 0,
        "the msg3 must be lost"
    );
    assert!(
        nodes[waits]
            .node
            .get_session(&restarts_addr)
            .unwrap()
            .pending_new_session()
            .is_some(),
        "the waiting node must hold its rekey's keys waiting for evidence"
    );

    // The peer restarts and re-initiates.
    nodes[restarts].node.remove_session(&waits_addr);
    nodes[restarts]
        .node
        .initiate_session(waits_addr, waits_pubkey)
        .await
        .expect("re-initiate_session failed");
    pump_all(&mut nodes).await;

    let stats = nodes[waits].node.sessions.stats();
    if larger {
        assert_eq!(
            (stats.pending_replaced, stats.rekey_yielded),
            (1, 0),
            "the restarted peer's authenticated msg3 must be what replaces the \
             waiting session, counted as a replacement and not as a yielded \
             rekey in flight"
        );
    } else {
        assert_eq!(
            (stats.rekey_pending, stats.pending_replaced),
            (1, 0),
            "the smaller node refuses the setup while its own rekey waits"
        );
        // Past the confirmation deadline, with nothing heard, the waiting
        // node assumes its rekey and is idle; the peer's next attempt is
        // answered.
        crate::time::advance(Duration::from_secs(32));
        nodes[waits]
            .node
            .poll_session_rekeys(Node::session_now())
            .await;
        nodes[restarts].node.remove_session(&waits_addr);
        nodes[restarts]
            .node
            .initiate_session(waits_addr, waits_pubkey)
            .await
            .expect("re-initiate_session failed");
        pump_all(&mut nodes).await;
    }

    nodes[restarts]
        .node
        .send_session_data(&waits_addr, 0, 0, b"after the restart")
        .await
        .expect("send_session_data failed");
    pump_all(&mut nodes).await;

    let entry = nodes[waits].node.get_session(&restarts_addr).unwrap();
    assert!(
        entry.pending_new_session().is_none(),
        "larger {larger}: the restarted peer's keys must have replaced the waiting ones"
    );
    assert!(
        entry.traffic_counters().1 > 0,
        "larger {larger}: the waiting node must have decrypted the restarted peer's frame"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A peer that restarts loses the session and, holding none, sends nothing
/// on it, so this node's data goes nowhere. Thirty seconds after this node
/// last heard the peer while sending, its silence rule starts a rekey, which
/// the restarted peer answers as a first handshake. The SessionAck carries
/// the peer's new startup epoch, so the rekey reports a restart: this node
/// cuts over at its msg3 with the old keys retired rather than drained,
/// counts the restart, keeps the session, and the peer decrypts the next
/// frame it sends.
#[tokio::test]
async fn fsp_completion_that_reports_a_restart_keeps_the_session_and_delivers_the_next_frame() {
    let mut nodes = rekey_pair([false, false], None).await;
    let addr0 = *nodes[0].node.node_addr();
    let addr1 = *nodes[1].node.node_addr();
    for (from, to) in [(1, addr0), (0, addr1)] {
        nodes[from]
            .node
            .send_session_data(&to, 0, 0, b"before the restart")
            .await
            .expect("send_session_data failed");
    }
    pump_all(&mut nodes).await;
    let old = current_epoch(&nodes[0], &addr1);

    // The peer restarts: a new startup epoch and no session.
    nodes[1].node.remove_session(&addr0);
    nodes[1]
        .node
        .replace_context(|ctx| ctx.startup_epoch = [0x5A; 8]);
    nodes[0]
        .node
        .send_session_data(&addr1, 0, 0, b"into the void")
        .await
        .expect("send_session_data failed");
    pump_all(&mut nodes).await;

    crate::time::advance(Duration::from_secs(29));
    session_tick(&mut nodes[0]).await;
    assert!(
        !rekey_initiated(&nodes[0], &addr1),
        "no rekey before the silence interval has passed"
    );
    crate::time::advance(Duration::from_secs(1));
    session_tick(&mut nodes[0]).await;
    assert!(
        rekey_initiated(&nodes[0], &addr1),
        "the silence rule must start a rekey 30 s after the peer was last heard"
    );
    pump_all(&mut nodes).await;

    let entry = nodes[0]
        .node
        .get_session(&addr1)
        .expect("the session must survive the restart");
    assert_eq!(
        nodes[0].node.sessions.stats().peer_restarted,
        1,
        "the restart must be counted"
    );
    assert!(
        entry.is_established() && current_epoch(&nodes[0], &addr1) != old,
        "the session must continue under the new keys"
    );
    assert!(
        entry.pending_new_session().is_none() && !entry.is_draining(),
        "a restart cutover moves at the msg3 and retires the old keys, which \
         the restarted peer can no longer use"
    );

    nodes[0]
        .node
        .send_session_data(&addr1, 0, 0, b"after the restart")
        .await
        .expect("send_session_data failed");
    pump_all(&mut nodes).await;
    assert!(
        received(&nodes[1], &addr0) > 0,
        "the restarted peer must decrypt the next frame"
    );

    cleanup_nodes(&mut nodes).await;
}

// ---------------------------------------------------------------------------
// Reactive MtuExceeded: corroboration against what this node actually sent
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_reactive_mtu_exceeded_at_the_floor_no_longer_pins_a_session_this_node_has_not_overfilled()
 {
    // The defect itself. A report of exactly the floor is a legal value, and
    // the admission gate cannot tell an honest forwarder from anyone else, so
    // one packet drove a bound session's path MTU to the floor and pinned the
    // Ipv6Address-keyed entry the SYN-time MSS clamp reads. Nothing this node
    // sent could have overflowed a hop at that size, so no honest report of it
    // exists.
    let mut node = make_node();

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    let before = node
        .sessions
        .get(&dest)
        .and_then(|e| e.mmp())
        .map(|m| m.path_mtu.current_mtu());

    let inner =
        build_mtu_exceeded_inner(&dest, &reporter, crate::proto::mmp::MIN_REACTIVE_PATH_MTU);
    node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        node.sessions
            .get(&dest)
            .and_then(|e| e.mmp())
            .map(|m| m.path_mtu.current_mtu()),
        before,
        "an uncorroborated report must leave the session path MTU alone"
    );
    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        None,
        "an uncorroborated report must leave no clamp entry behind"
    );
    assert_eq!(
        node.metrics().errors.mtu_exceeded_uncorroborated.get(),
        1,
        "the refusal must be counted apart from the below-floor refusal"
    );
    assert_eq!(
        node.metrics().errors.mtu_exceeded_below_floor.get(),
        0,
        "the floor is not what refused this; the value is exactly at it"
    );
}

#[tokio::test]
async fn an_initiating_session_refuses_an_uncorroborated_report_and_accepts_a_corroborated_one() {
    // The lookup write is the effect that survives on an initiating session,
    // which has no MMP state at all, so this branch needs its own coverage:
    // a guard placed on the apply rather than ahead of it would miss it.
    let mut node = make_node();

    let remote = Identity::generate();
    install_initiating(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    let inner = build_mtu_exceeded_inner(&dest, &reporter, 800);
    node.handle_mtu_exceeded(&reporter, &inner).await;
    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        None,
        "nothing this node sent could have overflowed a hop at 800 bytes"
    );

    // A SessionSetup can itself be the datagram that overflows a hop, so an
    // initiating session must still be able to act on a real report.
    note_sent_wire_len(&mut node, &dest, 1400);
    node.handle_mtu_exceeded(&reporter, &inner).await;
    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        Some(800),
        "a report corroborated by an oversized send must still be applied"
    );
}

/// The MMP state of an established session installed by
/// `install_established_session_with_mmp`, for driving its path MTU directly.
fn session_mmp<'a>(
    node: &'a mut Node,
    dest: &NodeAddr,
) -> &'a mut crate::proto::mmp::MmpSessionState {
    node.sessions
        .get_mut(dest)
        .and_then(|e| e.mmp_mut())
        .expect("session with MMP must exist")
}

#[tokio::test]
async fn an_above_estimate_mtu_exceeded_does_not_count_toward_a_path_mtu_increase() {
    // A reactive MtuExceeded is unauthenticated and can only ever describe a
    // hop that is too small. Fed into the destination's two-way notification
    // path, an above-estimate value became one step of the increase ladder, so
    // anyone on the mesh supplied a third of an increase that only the
    // destination may drive.
    let mut node = make_node();

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    session_mmp(&mut node, &dest).path_mtu.seed_source_mtu(1200);

    note_sent_wire_len(&mut node, &dest, 1400);
    let t0 = crate::time::mono_ms();
    let inner = build_mtu_exceeded_inner(&dest, &reporter, 1300);
    node.handle_mtu_exceeded(&reporter, &inner).await;

    let path_mtu = &mut session_mmp(&mut node, &dest).path_mtu;
    path_mtu.apply_notification(1300, t0 + 10_000);
    path_mtu.apply_notification(1300, t0 + 25_000);

    assert_eq!(
        path_mtu.current_mtu(),
        1200,
        "two notifications are not an increase; the reactive report must not be the third"
    );
}

#[tokio::test]
async fn an_above_estimate_mtu_exceeded_does_not_reset_a_notification_driven_increase() {
    // The destination is building an honest increase to 1400. A different
    // above-estimate value from anywhere on the mesh used to replace the
    // pending value and restart the ladder, holding the estimate down.
    let mut node = make_node();

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);

    let path_mtu = &mut session_mmp(&mut node, &dest).path_mtu;
    path_mtu.seed_source_mtu(1200);
    path_mtu.apply_notification(1400, 0);
    path_mtu.apply_notification(1400, 10_000);

    note_sent_wire_len(&mut node, &dest, 1400);
    let inner = build_mtu_exceeded_inner(&dest, &reporter, 1300);
    node.handle_mtu_exceeded(&reporter, &inner).await;

    let path_mtu = &mut session_mmp(&mut node, &dest).path_mtu;
    path_mtu.apply_notification(1400, 25_000);
    assert_eq!(
        path_mtu.current_mtu(),
        1400,
        "the third matching notification must complete the increase the reactive report interrupted"
    );
}

#[tokio::test]
async fn an_above_estimate_mtu_exceeded_does_not_spend_the_evidence_an_honest_decrease_needs() {
    // A report that changes nothing must not consume the sent-frame evidence,
    // or the honest report that follows it is refused as uncorroborated.
    let mut node = make_node();

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    session_mmp(&mut node, &dest).path_mtu.seed_source_mtu(1200);

    note_sent_wire_len(&mut node, &dest, 1400);
    let above = build_mtu_exceeded_inner(&dest, &reporter, 1300);
    node.handle_mtu_exceeded(&reporter, &above).await;
    let below = build_mtu_exceeded_inner(&dest, &reporter, 1100);
    node.handle_mtu_exceeded(&reporter, &below).await;

    assert_eq!(
        session_mmp(&mut node, &dest).path_mtu.current_mtu(),
        1100,
        "the honest decrease must apply on the evidence the ignored report left unspent"
    );
    assert_eq!(
        node.metrics().errors.mtu_exceeded_uncorroborated.get(),
        0,
        "the honest decrease must not be refused as uncorroborated"
    );
}

#[tokio::test]
async fn a_second_reactive_decrease_needs_its_own_corroborating_send() {
    // The evidence is spent on the decrease it vouched for. Otherwise one
    // large send early in a session would vouch for every forged report for
    // the rest of that session's life.
    let mut node = make_node();

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);

    note_sent_wire_len(&mut node, &dest, 1400);
    let first = build_mtu_exceeded_inner(&dest, &reporter, 1200);
    node.handle_mtu_exceeded(&reporter, &first).await;
    assert_eq!(
        node.sessions
            .get(&dest)
            .and_then(|e| e.mmp())
            .map(|m| m.path_mtu.current_mtu()),
        Some(1200),
        "the corroborated first decrease is accepted"
    );

    let second = build_mtu_exceeded_inner(&dest, &reporter, 600);
    node.handle_mtu_exceeded(&reporter, &second).await;
    assert_eq!(
        node.sessions
            .get(&dest)
            .and_then(|e| e.mmp())
            .map(|m| m.path_mtu.current_mtu()),
        Some(1200),
        "a further decrease needs evidence of its own"
    );

    // A genuine re-route onto a smaller hop is preceded by a send that hop
    // drops, so the honest sequence still converges.
    note_sent_wire_len(&mut node, &dest, 900);
    node.handle_mtu_exceeded(&reporter, &second).await;
    assert_eq!(
        node.sessions
            .get(&dest)
            .and_then(|e| e.mmp())
            .map(|m| m.path_mtu.current_mtu()),
        Some(600),
        "once this node has again sent something that does not fit, the report applies"
    );
}

#[tokio::test]
async fn a_corroborated_report_below_the_reactive_floor_is_still_refused() {
    // Corroboration and the floor are independent refusals. A hop that really
    // is tiny still cannot drive the clamp into the band where the derived
    // MSS degenerates.
    let mut node = make_node();

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    note_sent_wire_len(&mut node, &dest, 1400);
    let inner = build_mtu_exceeded_inner(
        &dest,
        &reporter,
        crate::proto::mmp::MIN_REACTIVE_PATH_MTU - 1,
    );
    node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(node.path_mtu_lookup_get(&dest_fips), None);
    assert_eq!(node.metrics().errors.mtu_exceeded_below_floor.get(), 1);
    assert_eq!(node.metrics().errors.mtu_exceeded_uncorroborated.get(), 0);
}

#[tokio::test]
async fn the_authenticated_path_mtu_notification_still_applies_at_the_actionable_floor() {
    // The reactive guards must not leak onto the carrier that arrives inside
    // an established session on the decrypted path, which is authenticated and
    // needs no corroboration.
    let mut node = make_node();

    let remote = Identity::generate();
    install_established_session_with_mmp(&mut node, &remote);
    let dest = *remote.node_addr();

    let floor = crate::proto::mmp::MIN_ACTIONABLE_PATH_MTU;
    let body = build_path_mtu_notification_body(floor);
    node.handle_session_path_mtu_notification(&dest, &body);

    assert_eq!(
        node.sessions
            .get(&dest)
            .and_then(|e| e.mmp())
            .map(|m| m.path_mtu.current_mtu()),
        Some(floor),
        "the authenticated carrier still applies a value at the actionable floor"
    );
}

#[tokio::test]
async fn a_path_broken_flood_releases_the_stored_path_mtu_only_once_per_interval() {
    use crate::proto::routing::PathBroken;

    // PathBroken is unauthenticated and its release discards a bottleneck this
    // node learned the hard way. Unlimited, the claim can be repeated as fast
    // as it can be sent, so a genuinely learned value never survives.
    let mut node = make_node();

    let remote = Identity::generate();
    install_initiating(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);

    let encoded = PathBroken::new(dest, reporter).encode();
    let inner = &encoded[5..];

    node.path_mtu_lookup_insert(dest_fips, 700);
    node.handle_path_broken(&reporter, &reporter, inner).await;
    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        None,
        "the first PathBroken still releases"
    );

    node.path_mtu_lookup_insert(dest_fips, 700);
    node.handle_path_broken(&reporter, &reporter, inner).await;
    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        Some(700),
        "a second release for the same destination inside the interval is refused"
    );
}

/// Session data whose next hop's encrypt worker has exited is still
/// delivered, sealed on the main loop with the FSP and FMP counters the
/// worker path reserved.
#[cfg(unix)]
mod dead_encrypt_worker {
    use super::*;
    use crate::node::tests::pool_with_dead_worker_for;

    fn fsp_send_counter(node: &Node, dest: &NodeAddr) -> u64 {
        let entry = node.get_session(dest).expect("session");
        assert!(entry.is_established(), "session not established");
        entry.send_counter()
    }

    fn fmp_send_counter(node: &Node, peer: &NodeAddr) -> u64 {
        node.get_peer(peer)
            .expect("peer")
            .noise_session()
            .expect("link session")
            .current_send_counter()
    }

    #[tokio::test]
    async fn session_data_for_a_dead_workers_next_hop_is_still_delivered() {
        let mut nodes = vec![
            make_test_node_udp(1280).await,
            make_test_node_udp(1280).await,
        ];
        initiate_handshake(&mut nodes, 0, 1).await;
        drain_all_packets(&mut nodes, false).await;
        verify_tree_convergence(&nodes);
        populate_all_coord_caches(&mut nodes);
        establish_pair_session(&mut nodes).await;
        drain_all_packets(&mut nodes, false).await;

        let node0 = *nodes[0].node.node_addr();
        let node1 = *nodes[1].node.node_addr();
        let dest: std::net::SocketAddr = nodes[1].addr.to_string().parse().unwrap();
        let pool = pool_with_dead_worker_for(dest);
        nodes[0].node.runtime.pools.set_encrypt(Some(pool.clone()));

        let fsp_before = fsp_send_counter(&nodes[0].node, &node1);
        let fmp_before = fmp_send_counter(&nodes[0].node, &node1);
        let recv_before = nodes[1]
            .node
            .get_session(&node0)
            .unwrap()
            .traffic_counters()
            .1;

        nodes[0]
            .node
            .send_session_data(&node1, 0, 0, b"for a dead worker")
            .await
            .expect("send_session_data");
        // Read before anything else runs on A: one packet, one counter each.
        assert_eq!(fsp_send_counter(&nodes[0].node, &node1), fsp_before + 1);
        assert_eq!(fmp_send_counter(&nodes[0].node, &node1), fmp_before + 1);
        assert_eq!(pool.liveness().refused_dispatches(), 1);

        let delivered = |nodes: &[TestNode]| {
            nodes[1]
                .node
                .get_session(&node0)
                .unwrap()
                .traffic_counters()
                .1
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while delivered(&nodes) == recv_before && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
            process_available_packets(&mut nodes).await;
        }
        assert_eq!(
            delivered(&nodes),
            recv_before + 1,
            "the payload never reached the destination"
        );

        cleanup_nodes(&mut nodes).await;
    }
}

// ============================================================================
// A forged SessionSetup holding a half-open entry for an address it claims
// ============================================================================
//
// A SessionSetup's msg1 is a bare ephemeral and its source address is an
// envelope field, so any node that can get a datagram to the victim can
// name the address of a node it is not. These tests have the victim receive
// one such setup naming its real neighbour (the owner of that address), and
// then show what the half-open entry it leaves does to the owner's setup, to
// the victim's own initiation, and to the victim's own traffic.

/// A SessionSetup addressed to `victim` from an unrelated identity, carrying
/// `claimed`'s coordinates so the ack has a route toward the address it names.
fn forge_setup_naming(claimed: &TestNode, victim: &TestNode) -> Vec<u8> {
    use crate::noise::HandshakeState;
    use crate::proto::fsp::SessionSetup;

    let forger = Identity::generate();
    let mut handshake =
        HandshakeState::new_xk_initiator(forger.keypair(), victim.node.identity().pubkey_full());
    handshake.set_local_epoch([0xA5; 8]);
    let msg1 = handshake
        .write_xk_message_1()
        .expect("forged msg1 must build");

    SessionSetup::new(
        claimed.node.tree_state().my_coords().clone(),
        victim.node.tree_state().my_coords().clone(),
    )
    .with_handshake(msg1)
    .encode()
}

/// Deliver a forged setup naming `nodes[claimed]` to `nodes[victim]`, over
/// the link from the claimed node (the forger's datagram reaches the victim
/// through its neighbour).
async fn deliver_forged_setup_naming(nodes: &mut [TestNode], claimed: usize, victim: usize) {
    let claimed_addr = *nodes[claimed].node.node_addr();
    let forged = forge_setup_naming(&nodes[claimed], &nodes[victim]);
    nodes[victim]
        .node
        .handle_session_payload(&claimed_addr, &claimed_addr, &forged, 1280, false)
        .await;
    assert!(
        nodes[victim]
            .node
            .get_session(&claimed_addr)
            .is_some_and(|e| !e.is_established()),
        "the forged setup must have left a half-open entry, or the test is not \
         exercising it"
    );
}

#[tokio::test]
async fn a_forged_setup_does_not_stop_the_owners_setup_completing() {
    let mut nodes = make_routable_pair().await;
    let owner_addr = *nodes[0].node.node_addr();
    let victim_addr = *nodes[1].node.node_addr();
    let victim_pubkey = nodes[1].node.identity().pubkey_full();

    deliver_forged_setup_naming(&mut nodes, 0, 1).await;
    // The ack built for the forger's ephemeral reaches the owner, which has
    // no handshake toward the victim yet and drops it.
    drain_to_quiescence(&mut nodes).await;

    nodes[0]
        .node
        .initiate_session(victim_addr, victim_pubkey)
        .await
        .expect("the owner's initiation must start");
    drain_to_quiescence(&mut nodes).await;

    let owner_ack_failures = nodes[0].node.sessions.stats().ack_handshake_failed;
    assert!(
        nodes[0]
            .node
            .get_session(&victim_addr)
            .is_some_and(|e| e.is_established()),
        "the owner's own setup must complete despite the forged setup naming \
         its address; acks the owner could not read: {}",
        owner_ack_failures
    );
    assert!(
        nodes[1]
            .node
            .get_session(&owner_addr)
            .is_some_and(|e| e.is_established()),
        "the victim must reach Established with the owner"
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn losing_the_initiation_tie_break_to_a_forged_setup_keeps_our_handshake() {
    let mut nodes = make_routable_pair().await;
    // The victim is the node with the larger address: it loses the
    // simultaneous-initiation tie-break to any setup naming the other.
    let (owner, victim) = if nodes[0].node.node_addr() < nodes[1].node.node_addr() {
        (0, 1)
    } else {
        (1, 0)
    };
    let owner_addr = *nodes[owner].node.node_addr();
    let owner_pubkey = nodes[owner].node.identity().pubkey_full();
    assert!(
        nodes[victim].node.node_addr() > &owner_addr,
        "the victim must be the side with the larger address"
    );

    // The victim initiates toward the owner; its setup is in flight.
    nodes[victim]
        .node
        .initiate_session(owner_addr, owner_pubkey)
        .await
        .expect("the victim's initiation must start");
    assert!(
        nodes[victim]
            .node
            .get_session(&owner_addr)
            .is_some_and(|e| e.is_initiating()),
        "the victim must be initiating before the forgery arrives"
    );

    // Before the owner's ack comes back, a forged setup naming the owner.
    deliver_forged_setup_naming(&mut nodes, owner, victim).await;

    // The owner answers the victim's genuine setup.
    drain_to_quiescence(&mut nodes).await;

    let victim_entry = nodes[victim].node.get_session(&owner_addr);
    assert!(
        victim_entry.is_some_and(|e| e.is_established()),
        "the victim's own handshake must complete when the owner answers it, \
         whatever a forged setup naming the owner did meanwhile; the victim's \
         entry is {}",
        match victim_entry {
            None => "gone",
            Some(e) if e.is_initiating() => "initiating",
            Some(e) if e.is_awaiting_msg3() => "awaiting msg3 (the forger's half-open entry)",
            Some(_) => "in another state",
        }
    );

    cleanup_nodes(&mut nodes).await;
}

/// A setup naming an address, forged or genuine, never holds this node's
/// own first handshake toward that address back: outbound traffic behind the
/// session the setup opened sends this node's own setup at once, through
/// the TUN path and the native API alike, and the session completes.
#[tokio::test]
async fn outbound_traffic_behind_a_forged_half_open_session_sends_its_own_setup_at_once() {
    // TUN: the victim's own packet to the owner, behind a session a forged
    // setup opened a moment ago.
    let mut nodes = make_routable_pair().await;
    let owner_addr = *nodes[0].node.node_addr();
    let victim_addr = *nodes[1].node.node_addr();

    deliver_forged_setup_naming(&mut nodes, 0, 1).await;
    drain_to_quiescence(&mut nodes).await;

    let (tun_tx, tun_rx) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(tun_tx);

    let src_fips = fips_core::identity::Ipv6Address::from_node_addr(&victim_addr);
    let dst_fips = fips_core::identity::Ipv6Address::from_node_addr(&owner_addr);
    let ipv6_packet = build_ipv6_packet(&src_fips, &dst_fips, b"behind a forged half-open entry");
    nodes[1].node.handle_tun_outbound(ipv6_packet.clone()).await;
    assert!(
        nodes[1]
            .node
            .get_session(&owner_addr)
            .is_some_and(|e| e.is_initiating() && e.candidate_count() == 1),
        "the victim's own setup must go out at once, beside the forged setup's candidate"
    );
    drain_to_quiescence(&mut nodes).await;

    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert!(
        nodes[1]
            .node
            .get_session(&owner_addr)
            .is_some_and(|e| e.is_established()),
        "the victim's own traffic to the owner must start a session of its own \
         instead of waiting behind a half-open session nobody will complete; \
         packets delivered to the owner: {}",
        delivered.len()
    );
    assert_eq!(
        delivered,
        vec![ipv6_packet],
        "the queued packet must reach the owner"
    );
    cleanup_nodes(&mut nodes).await;

    // Native: the same through the native API's send path.
    let mut nodes = make_routable_pair().await;
    let owner_addr = *nodes[0].node.node_addr();
    let owner_xonly = nodes[0].node.identity().pubkey();

    deliver_forged_setup_naming(&mut nodes, 0, 1).await;
    drain_to_quiescence(&mut nodes).await;

    let flow = crate::native::registry::FlowKey {
        peer: owner_addr,
        remote: 7000,
        local: 7001,
    };
    nodes[1]
        .node
        .handle_native_outbound(flow, owner_xonly, b"native behind a forged entry".to_vec())
        .await;
    drain_to_quiescence(&mut nodes).await;

    assert!(
        nodes[1]
            .node
            .get_session(&owner_addr)
            .is_some_and(|e| e.is_established()),
        "the victim's own native datagram to the owner must start a session of \
         its own behind a half-open session"
    );
    assert!(
        !nodes[1].node.native_hold.holds(&owner_addr),
        "the held native datagram must have been sent once the session established"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_responder_that_receives_one_setup_sends_exactly_one_ack_across_the_handshake_timeout() {
    let mut nodes = make_routable_pair().await;
    let owner_addr = *nodes[0].node.node_addr();
    let timeout_ms = nodes[1]
        .node
        .config()
        .node
        .rate_limit
        .handshake_timeout_secs
        * 1000;

    // Every SessionAck the responder emits goes out through
    // `send_session_datagram`, the only thing that moves this counter on a
    // node with no transit traffic and no established session.
    let originated_before = nodes[1].node.metrics().forwarding.originated_packets.get();
    deliver_forged_setup_naming(&mut nodes, 0, 1).await;
    let t0 = Node::session_now();

    // Poll the session across the candidate's whole lifetime and past it,
    // with no further setup arriving.
    let mut now = t0;
    while now <= session_after(t0, timeout_ms.max(40_000) + 1_000) {
        now = session_after(now, 250);
        nodes[1].node.poll_session_rekeys(now).await;
    }
    assert!(
        nodes[1].node.get_session(&owner_addr).is_none(),
        "the half-open session must have ended, so the whole lifetime was run"
    );

    let acks = nodes[1].node.metrics().forwarding.originated_packets.get() - originated_before;
    assert_eq!(
        acks, 1,
        "a responder must send one SessionAck per setup it receives, not \
         resend it on its own timer toward an address the setup named"
    );

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Candidates, this node's own initiation, and one ack per setup
// ============================================================================
//
// A setup is unauthenticated, so the session it opens holds one candidate
// per distinct msg1 and neither silences another setup nor holds back this
// node's own attempt, and only an authenticated msg3 decides between
// crossing handshakes. These tests drive those rules through the node and
// the healthy paths they must leave working.

/// The index of the node with the smaller address and of the one with the
/// larger.
fn by_address(nodes: &[TestNode]) -> (usize, usize) {
    if nodes[0].node.node_addr() < nodes[1].node.node_addr() {
        (0, 1)
    } else {
        (1, 0)
    }
}

/// How many candidates `nodes[i]`'s session for `addr` holds.
fn candidates_at(nodes: &[TestNode], i: usize, addr: &NodeAddr) -> usize {
    nodes[i]
        .node
        .get_session(addr)
        .map_or(0, |e| e.candidate_count())
}

/// Discard everything queued at `nodes[i]`, standing for packets lost.
fn lose_queued(nodes: &mut [TestNode], i: usize) -> usize {
    std::iter::from_fn(|| nodes[i].packet_rx.try_recv().ok()).count()
}

/// A msg3 that proves its own candidate forged, by authenticating a key the
/// claimed address is not derived from, drops only that candidate: the
/// owner's candidate beside it stays and its msg3 completes the session.
#[tokio::test]
async fn a_forger_completing_its_own_candidate_does_not_drop_the_owners() {
    let mut node = make_node();
    let owner = Identity::generate();
    let forger = Identity::generate();
    let owner_addr = *owner.node_addr();
    let now = Node::session_now();

    let (mut entry, forger_msg3) = drive_xk_to_msg3(&node, owner_addr, &forger, now);
    let owner_msg3 = hold_another_setup(&node, &mut entry, &owner, now);
    assert_eq!(
        entry.candidate_count(),
        2,
        "precondition: both setups are held"
    );
    node.sessions.insert(owner_addr, entry);

    // The forger completes its own candidate, with its own static key.
    node.handle_session_payload(
        &owner_addr,
        &stub_link_peer(),
        &SessionMsg3::new(forger_msg3).encode(),
        1280,
        false,
    )
    .await;
    assert_eq!(
        node.sessions.stats().addr_mismatch,
        1,
        "precondition: the forger's msg3 authenticated with a key that does \
         not derive the address"
    );
    assert_eq!(
        node.get_session(&owner_addr).map(|e| e.candidate_count()),
        Some(1),
        "a msg3 proving one candidate forged must drop only that candidate"
    );

    node.handle_session_payload(
        &owner_addr,
        &stub_link_peer(),
        &SessionMsg3::new(owner_msg3).encode(),
        1280,
        false,
    )
    .await;
    assert!(
        node.get_session(&owner_addr)
            .is_some_and(|e| e.is_established()),
        "the owner's own msg3 must still complete its candidate"
    );
}

/// Hold a setup `initiator` writes to `node` in `entry`, beside what it
/// holds, at `now` and over a link of its own, and return the msg3 the
/// initiator writes on the ack.
fn hold_another_setup(
    node: &Node,
    entry: &mut crate::node::session::SessionEntry,
    initiator: &Identity,
    now: crate::node::session::SessionInstant,
) -> Vec<u8> {
    let mut hs = crate::noise::HandshakeState::new_xk_initiator(
        initiator.keypair(),
        node.identity().pubkey_full(),
    );
    hs.set_local_epoch([0x5A; 8]);
    let msg1 = hs.write_xk_message_1().unwrap();
    let carrier = NodeAddr::from_bytes([0xCD; 16]);
    let ack = entry
        .step_setup(
            &msg1,
            carrier,
            crate::proto::stp::TreeCoordinate::root(carrier),
            now,
            &node.session_node_keys(),
        )
        .into_iter()
        .find_map(|o| match o {
            fips_core::proto::rekey::Output::Send { msg, .. } => Some(msg),
            _ => None,
        })
        .expect("the setup is held and acknowledged");
    hs.read_xk_message_2(&ack).unwrap();
    hs.write_xk_message_3().unwrap()
}

#[tokio::test]
async fn forged_setups_inside_the_minimum_age_are_refused_and_the_owner_still_completes() {
    let mut nodes = make_routable_pair().await;
    let owner_addr = *nodes[0].node.node_addr();
    let victim_addr = *nodes[1].node.node_addr();
    let victim_pubkey = nodes[1].node.identity().pubkey_full();

    // The owner's genuine setup reaches the victim and is answered; the ack
    // is still on its way back.
    nodes[0]
        .node
        .initiate_session(victim_addr, victim_pubkey)
        .await
        .expect("the owner's initiation must start");
    let setup = nodes[1]
        .packet_rx
        .try_recv()
        .expect("precondition: the owner's setup is queued at the victim");
    nodes[1].node.handle_encrypted_frame(setup).await;
    assert_eq!(
        candidates_at(&nodes, 1, &owner_addr),
        1,
        "precondition: the owner's setup holds a candidate"
    );

    // Four forged setups over the owner's own link, all inside the minimum
    // age.
    for _ in 0..4 {
        deliver_forged_setup_naming(&mut nodes, 0, 1).await;
    }
    assert_eq!(
        candidates_at(&nodes, 1, &owner_addr),
        2,
        "the link's quota of two fills and the forgeries past it are refused"
    );

    drain_to_quiescence(&mut nodes).await;
    assert!(
        nodes[1]
            .node
            .get_session(&owner_addr)
            .is_some_and(|e| e.is_established()),
        "a forger flooding setups inside the minimum age must not evict the \
         owner's candidate before its msg3 arrives"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn adding_a_candidate_to_an_existing_entry_checks_the_half_open_share() {
    let configs = (0..2)
        .map(|_| {
            let mut config = Config::new();
            // A half-open share of two.
            config.node.limits.max_sessions = 4;
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    populate_all_coord_caches(&mut nodes);
    let owner_addr = *nodes[0].node.node_addr();

    let first = forge_setup_naming(&nodes[0], &nodes[1]);
    nodes[1]
        .node
        .handle_session_payload(&owner_addr, &owner_addr, &first, 1280, false)
        .await;
    deliver_forged_setup_naming(&mut nodes, 0, 1).await;
    assert_eq!(
        candidates_at(&nodes, 1, &owner_addr),
        2,
        "precondition: two candidates fill the half-open share"
    );
    let refused_before = nodes[1].node.sessions.stats().half_open_full;

    // A third, over another link, so the link's own quota of two is not
    // what refuses it.
    let forged = forge_setup_naming(&nodes[0], &nodes[1]);
    let other_link = NodeAddr::from_bytes([0xCC; 16]);
    nodes[1]
        .node
        .handle_session_payload(&owner_addr, &other_link, &forged, 1280, false)
        .await;

    assert_eq!(
        candidates_at(&nodes, 1, &owner_addr),
        2,
        "a candidate joining an existing entry must count toward the half-open \
         share like one opening an entry"
    );
    assert_eq!(
        nodes[1].node.sessions.stats().half_open_full - refused_before,
        1,
        "the refusal must be counted"
    );

    // A copy of a held setup takes no new place of the share: it still draws
    // the ack its candidate stored, which is how a lost ack is recovered.
    let originated = nodes[1].node.metrics().forwarding.originated_packets.get();
    nodes[1]
        .node
        .handle_session_payload(&owner_addr, &owner_addr, &first, 1280, false)
        .await;
    assert_eq!(
        (
            nodes[1].node.metrics().forwarding.originated_packets.get() - originated,
            nodes[1].node.sessions.stats().half_open_full - refused_before,
        ),
        (1, 1),
        "a copy of a held setup must draw its stored ack under a full share"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_signal_for_our_initiation_beside_a_forged_candidate_is_admitted() {
    let mut nodes = make_routable_pair().await;
    let owner_addr = *nodes[0].node.node_addr();
    let owner_pubkey = nodes[0].node.identity().pubkey_full();

    deliver_forged_setup_naming(&mut nodes, 0, 1).await;
    nodes[1]
        .node
        .initiate_session(owner_addr, owner_pubkey)
        .await
        .expect("the victim's initiation must start");
    assert!(
        nodes[1]
            .node
            .get_session(&owner_addr)
            .is_some_and(|e| e.is_initiating() && e.candidate_count() > 0),
        "precondition: our leg sits beside the forged candidate"
    );

    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&owner_addr);
    let refused_before = nodes[1].node.metrics().errors.unbound.mtu.get();
    note_sent_wire_len(&mut nodes[1].node, &owner_addr, 1400);
    let inner = build_mtu_exceeded_inner(&owner_addr, &reporter, 1234);
    nodes[1].node.handle_mtu_exceeded(&reporter, &inner).await;

    assert_eq!(
        nodes[1].node.metrics().errors.unbound.mtu.get(),
        refused_before,
        "a signal about a session this node initiated must be admitted though \
         a forged candidate shares its entry"
    );
    assert_eq!(
        nodes[1].node.path_mtu_lookup_get(&dest_fips),
        Some(1234),
        "the admitted signal must seed the clamp with the reported value"
    );
    cleanup_nodes(&mut nodes).await;
}

/// Both nodes initiate at once and their setups cross. Returns the indices
/// of the tie-break winner and loser, after one pass in which each has read
/// the other's setup.
async fn cross_setups(nodes: &mut [TestNode]) -> (usize, usize) {
    let (winner, loser) = by_address(nodes);
    for (from, to) in [(winner, loser), (loser, winner)] {
        let addr = *nodes[to].node.node_addr();
        let pubkey = nodes[to].node.identity().pubkey_full();
        nodes[from]
            .node
            .initiate_session(addr, pubkey)
            .await
            .expect("initiation must start");
    }
    process_available_packets(nodes).await;
    (winner, loser)
}

/// Both nodes open the session at once and their setups cross. The smaller
/// node refuses the larger's setup while its own attempt is young; the
/// larger holds the smaller's setup as a candidate beside its own attempt
/// and answers it; the smaller completes on that answer, and its msg3
/// completes the larger's candidate, which yields its own attempt. The pair
/// settles on one session, and the larger's attempt sends nothing more.
#[tokio::test]
async fn simultaneous_initiation_converges_with_no_rekey_armed() {
    let mut nodes = make_routable_pair().await;
    let (winner, loser) = cross_setups(&mut nodes).await;
    let winner_addr = *nodes[winner].node.node_addr();
    let loser_addr = *nodes[loser].node.node_addr();
    assert!(
        nodes[loser]
            .node
            .get_session(&winner_addr)
            .is_some_and(|e| e.is_initiating() && e.candidate_count() == 1),
        "precondition: the larger node answered the smaller's setup beside its own attempt"
    );
    assert!(
        nodes[winner]
            .node
            .get_session(&loser_addr)
            .is_some_and(|e| e.is_initiating() && e.candidate_count() == 0),
        "precondition: the smaller node refused the larger's young setup"
    );

    drain_to_quiescence(&mut nodes).await;
    // The larger node's resend schedule reaches its rungs: its attempt is
    // gone, so nothing is sent.
    nodes[loser]
        .node
        .poll_session_rekeys(session_after(Node::session_now(), 8_000))
        .await;
    drain_to_quiescence(&mut nodes).await;

    for i in [winner, loser] {
        let other = *nodes[1 - i].node.node_addr();
        let entry = nodes[i].node.get_session(&other).expect("entry present");
        assert!(entry.is_established(), "node {i} must be established");
        assert!(
            entry.candidate_count() == 0 && entry.pending_new_session().is_none(),
            "node {i} must hold no rekey: a setup of the loser's reaching \
             the established winner arms a spurious one"
        );
    }
    assert_eq!(
        (
            nodes[winner].node.sessions.stats().rekey_armed,
            nodes[loser].node.sessions.stats().rekey_armed
        ),
        (0, 0),
        "no setup may reach an established end"
    );
    assert!(
        session_frame_decodes(&mut nodes, winner, loser).await
            && session_frame_decodes(&mut nodes, loser, winner).await,
        "both ends must hold the same keys"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The initiator's first msg3 is lost; the responder, with traffic of its
/// own, opens its own attempt beside the candidate it holds; the
/// initiator's msg3 copy then completes that candidate while the
/// responder's attempt is unanswered, which yields. Both ends hold one
/// epoch, whatever the initiator did with the responder's setup.
#[tokio::test]
async fn a_late_msg3_after_this_node_initiated_leaves_one_established_epoch() {
    let mut nodes = make_routable_pair().await;
    let (initiator, responder) = (0, 1);
    let initiator_addr = *nodes[initiator].node.node_addr();
    let responder_addr = *nodes[responder].node.node_addr();
    let responder_pubkey = nodes[responder].node.identity().pubkey_full();

    nodes[initiator]
        .node
        .initiate_session(responder_addr, responder_pubkey)
        .await
        .expect("initiation must start");
    // Setup to the responder, ack back: the initiator establishes and sends
    // msg3, which is lost.
    process_available_packets(&mut nodes).await;
    process_available_packets(&mut nodes).await;
    assert!(
        nodes[initiator]
            .node
            .get_session(&responder_addr)
            .is_some_and(|e| e.is_established()),
        "precondition: the initiator is established at its end"
    );
    lose_queued(&mut nodes, responder);

    // The responder has traffic for the initiator and initiates itself
    // beside its candidate at once.
    let (tun_tx, tun_rx) = std::sync::mpsc::channel();
    nodes[initiator].node.install_tun(tun_tx);
    let packet = build_ipv6_packet(
        &fips_core::identity::Ipv6Address::from_node_addr(&responder_addr),
        &fips_core::identity::Ipv6Address::from_node_addr(&initiator_addr),
        b"late msg3",
    );
    nodes[responder]
        .node
        .handle_tun_outbound(packet.clone())
        .await;
    assert!(
        nodes[responder]
            .node
            .get_session(&initiator_addr)
            .is_some_and(|e| e.is_initiating() && e.candidate_count() > 0),
        "precondition: the responder initiated beside its candidate"
    );

    // The initiator's msg3 resend arrives late.
    nodes[initiator]
        .node
        .poll_session_rekeys(session_after(Node::session_now(), 1_500))
        .await;
    drain_to_quiescence(&mut nodes).await;

    for (i, other) in [(initiator, responder_addr), (responder, initiator_addr)] {
        let entry = nodes[i].node.get_session(&other).expect("entry present");
        assert!(entry.is_established(), "node {i} must be established");
        assert!(
            entry.pending_new_session().is_none(),
            "node {i} must hold no second epoch waiting for cut-over"
        );
    }
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
    assert_eq!(
        delivered,
        vec![packet],
        "the responder's packet must arrive on the one epoch both ends hold"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A setup never cancels this node's first attempt, at the smaller address
/// too: once the attempt is no longer young, the peer's crossing setup is
/// held as a candidate beside it and answered, and the decision waits for an
/// authenticated msg3, here the peer's, which the unanswered attempt yields
/// to. The pair settles on one session.
#[tokio::test]
async fn a_setup_never_cancels_the_first_handshake_attempt_and_the_pair_converges() {
    let mut nodes = make_routable_pair().await;
    let (small, large) = by_address(&nodes);
    let small_addr = *nodes[small].node.node_addr();
    let large_addr = *nodes[large].node.node_addr();
    let small_pubkey = nodes[small].node.identity().pubkey_full();
    let large_pubkey = nodes[large].node.identity().pubkey_full();

    // The smaller node opens the session and its first setup is lost; six
    // seconds pass, past the age below which its attempt refuses a setup.
    nodes[small]
        .node
        .initiate_session(large_addr, large_pubkey)
        .await
        .expect("the smaller node's initiation must start");
    assert!(
        lose_queued(&mut nodes, large) > 0,
        "precondition: the smaller node's setup was in flight"
    );
    crate::time::advance(Duration::from_secs(6));

    // The larger node opens too; its setup reaches the smaller node.
    nodes[large]
        .node
        .initiate_session(small_addr, small_pubkey)
        .await
        .expect("the larger node's initiation must start");
    process_available_packets(&mut nodes[small..=small]).await;
    assert!(
        nodes[small]
            .node
            .get_session(&large_addr)
            .is_some_and(|e| e.is_initiating() && e.candidate_count() == 1),
        "the smaller node must keep its own attempt beside the peer's setup, \
         not give it up on its unanswered age"
    );

    drain_to_quiescence(&mut nodes).await;
    for (i, other) in [(small, large_addr), (large, small_addr)] {
        assert!(
            nodes[i]
                .node
                .get_session(&other)
                .is_some_and(|e| e.is_established()),
            "node {i} must be established"
        );
    }
    assert!(
        session_frame_decodes(&mut nodes, small, large).await
            && session_frame_decodes(&mut nodes, large, small).await,
        "the pair must share one session"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn outbound_traffic_behind_a_half_open_session_with_no_route_starts_a_lookup() {
    let (mut nodes, _a_rx, _c_rx) = line_of_three_without_cached_coords().await;
    let a = *nodes[0].node.node_addr();
    let c = *nodes[2].node.node_addr();
    install_halfopen(&mut nodes[0].node, c);

    let initiated = nodes[0].node.metrics().lookup.req_initiated.get();
    let packet = build_ipv6_packet(
        &fips_core::identity::Ipv6Address::from_node_addr(&a),
        &fips_core::identity::Ipv6Address::from_node_addr(&c),
        b"behind a half-open session",
    );
    nodes[0].node.handle_tun_outbound(packet).await;

    assert!(
        !nodes[0]
            .node
            .get_session(&c)
            .is_some_and(|e| e.is_initiating()),
        "precondition: with no coordinates for the destination the initiation \
         fails"
    );
    assert_eq!(
        nodes[0].node.metrics().lookup.req_initiated.get(),
        initiated + 1,
        "a failed initiation behind a half-open session must ask \
         discovery for a route, as it does with no entry at all"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_lost_first_ack_is_recovered_by_the_initiators_resent_setup() {
    let mut nodes = make_routable_pair().await;
    let responder_addr = *nodes[1].node.node_addr();
    let initiator_addr = *nodes[0].node.node_addr();
    let responder_pubkey = nodes[1].node.identity().pubkey_full();

    nodes[0]
        .node
        .initiate_session(responder_addr, responder_pubkey)
        .await
        .expect("initiation must start");
    process_available_packets(&mut nodes).await;
    // The responder's only ack is lost.
    assert!(
        lose_queued(&mut nodes, 0) > 0,
        "precondition: the responder answered"
    );

    nodes[0]
        .node
        .poll_session_rekeys(session_after(Node::session_now(), 1_500))
        .await;
    drain_to_quiescence(&mut nodes).await;

    assert!(
        nodes[0]
            .node
            .get_session(&responder_addr)
            .is_some_and(|e| e.is_established())
            && nodes[1]
                .node
                .get_session(&initiator_addr)
                .is_some_and(|e| e.is_established()),
        "the initiator's resent setup must draw the stored ack, completing the \
         session with no ack timer at the responder"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A native flow behind a half-open session, to a destination this node holds no
/// key or coordinates for: the initiation finds no route and discovery is
/// asked, so the client's key must be cached for the answer to be accepted.
#[tokio::test]
async fn a_native_send_to_an_uncached_key_behind_a_half_open_session_establishes_after_discovery() {
    use crate::native::registry::FlowKey;
    let mut nodes = run_tree_test(3, &[(0, 1), (1, 2)], false).await;
    let node2_addr = *nodes[2].node.node_addr();
    let node2_xonly = nodes[2].node.identity().pubkey();
    assert!(
        !nodes[0].node.has_cached_identity(&node2_addr),
        "precondition: node 0 must not have node 2's key cached"
    );
    assert!(
        nodes[0].node.coord_cache().get_entry(&node2_addr).is_none(),
        "precondition: node 0 has no coordinates for node 2"
    );

    // A session a forged setup opened.
    {
        let node = &mut nodes[0].node;
        let entry = crate::node::session::SessionEntry::answering_for_test(
            node2_addr,
            node.identity().keypair(),
            Node::session_now(),
        );
        node.sessions.insert(node2_addr, entry);
    }

    let lookup = &nodes[0].node.metrics().lookup;
    let initiated_before = lookup.req_initiated.get();
    let identity_miss_before = lookup.resp_identity_miss.get();

    let flow = FlowKey {
        peer: node2_addr,
        remote: 7000,
        local: 7001,
    };
    nodes[0]
        .node
        .handle_native_outbound(flow, node2_xonly, b"behind a half-open session".to_vec())
        .await;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        process_available_packets(&mut nodes).await;
    }
    // A retransmit, after discovery has had its chance.
    nodes[0]
        .node
        .handle_native_outbound(flow, node2_xonly, b"retransmit".to_vec())
        .await;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        process_available_packets(&mut nodes).await;
    }

    let lookup = &nodes[0].node.metrics().lookup;
    let (initiated, identity_miss, accepted) = (
        lookup.req_initiated.get() - initiated_before,
        lookup.resp_identity_miss.get() - identity_miss_before,
        lookup.resp_accepted.get(),
    );
    let state = nodes[0].node.get_session(&node2_addr).map(|e| {
        (
            e.is_established(),
            e.is_initiating(),
            e.candidate_count() > 0,
        )
    });
    assert!(
        identity_miss == 0
            && nodes[0]
                .node
                .get_session(&node2_addr)
                .is_some_and(|e| e.is_established()),
        "discovery behind a half-open session must lead to an established session; \
         lookups initiated {initiated}, answers dropped for want of the key {identity_miss}, \
         answers accepted {accepted}, key cached {}, entry (established, initiator leg, candidates) {state:?}",
        nodes[0].node.has_cached_identity(&node2_addr)
    );
    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Session timers across a step of the system clock
// ============================================================================

/// A node holding one established session, touched now.
fn node_with_a_fresh_session(peer: &Identity) -> (Node, fips_core::identity::NodeAddr) {
    let (mut node, peer_addr) = make_node_with_established_peer(peer);
    let entry = node.sessions.get_mut(&peer_addr).unwrap();
    entry.touch(Node::session_now());
    (node, peer_addr)
}

#[test]
fn an_established_session_survives_a_forward_wall_clock_step_past_the_idle_timeout() {
    let peer = Identity::generate();
    let (mut node, peer_addr) = node_with_a_fresh_session(&peer);
    let idle_ms = node.config().node.session.idle_timeout_secs * 1000;

    crate::time::step_wall(i64::try_from(idle_ms).unwrap() + 110_000);
    node.purge_idle_sessions(Node::session_now());

    assert!(
        node.sessions.contains_key(&peer_addr),
        "a session touched just now must not be purged because the system clock jumped ahead"
    );
}

#[test]
fn a_backward_wall_clock_step_does_not_hold_the_idle_purge() {
    let peer = Identity::generate();
    let (mut node, peer_addr) = node_with_a_fresh_session(&peer);
    let idle_secs = node.config().node.session.idle_timeout_secs;

    crate::time::step_wall(-3_600_000);
    crate::time::advance(Duration::from_secs(idle_secs + 1));
    node.purge_idle_sessions(Node::session_now());

    assert!(
        !node.sessions.contains_key(&peer_addr),
        "a session idle for longer than the timeout must be purged although the \
         system clock stepped back"
    );
}

#[tokio::test]
async fn a_forward_wall_clock_step_does_not_trigger_the_time_based_rekey() {
    let configs = (0..2)
        .map(|_| {
            let mut config = Config::new();
            config.node.rekey.after_messages = u64::MAX;
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;
    let node1_addr = *nodes[1].node.node_addr();
    let after_secs = nodes[0].node.config().node.rekey.after_secs;

    let past_trigger_secs = after_secs + crate::node::REKEY_JITTER_SECS as u64 + 65;
    crate::time::step_wall(i64::try_from(past_trigger_secs * 1000).unwrap());
    nodes[0].node.poll_session_rekeys(Node::session_now()).await;

    assert!(
        !rekey_initiated(&nodes[0], &node1_addr),
        "a session established just now must not rekey because the system clock jumped ahead"
    );

    // Control: the same age on the monotonic clock does trigger it.
    crate::time::advance(Duration::from_secs(past_trigger_secs));
    nodes[0].node.poll_session_rekeys(Node::session_now()).await;
    assert!(
        rekey_initiated(&nodes[0], &node1_addr),
        "control: a session past the rekey interval must rekey"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_path_mtu_release_is_admitted_after_a_backward_wall_clock_step() {
    use crate::proto::routing::PathBroken;
    use fips_core::node::path_mtus::PATH_MTU_RELEASE_MIN_INTERVAL;

    let mut node = make_node();
    let remote = Identity::generate();
    install_initiating(&mut node, &remote);
    let dest = *remote.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let dest_fips = fips_core::identity::Ipv6Address::from_node_addr(&dest);
    let encoded = PathBroken::new(dest, reporter).encode();
    let inner = &encoded[5..];

    node.path_mtu_lookup_insert(dest_fips, 700);
    node.handle_path_broken(&reporter, &reporter, inner).await;
    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        None,
        "control: the first PathBroken releases"
    );

    crate::time::step_wall(-3_600_000);
    crate::time::advance(PATH_MTU_RELEASE_MIN_INTERVAL + Duration::from_millis(100));
    node.path_mtu_lookup_insert(dest_fips, 700);
    node.handle_path_broken(&reporter, &reporter, inner).await;
    assert_eq!(
        node.path_mtu_lookup_get(&dest_fips),
        None,
        "a release a full interval after the last must be admitted although the \
         system clock stepped back"
    );
}

/// Both signals ask for the same warmup, so a sender that alternates them
/// draws no more of them than one that repeats one.
#[tokio::test]
async fn a_coords_required_right_after_a_path_broken_sends_no_second_warmup() {
    use crate::proto::routing::{CoordsRequired, PathBroken};

    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;
    let node1_addr = *nodes[1].node.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let broken = PathBroken::new(node1_addr, reporter).encode();
    let wanted = CoordsRequired::new(node1_addr, reporter).encode();
    // Each warmup takes one send counter.
    let sent = |nodes: &[TestNode]| {
        let entry = nodes[0].node.get_session(&node1_addr);
        entry.expect("session present").send_counter()
    };

    let before = sent(&nodes);
    let node = &mut nodes[0].node;
    node.handle_path_broken(&reporter, &reporter, &broken[5..])
        .await;
    assert_eq!(
        sent(&nodes),
        before + 1,
        "control: the PathBroken is answered with a warmup"
    );
    // The report dropped the coordinates a warmup carries.
    populate_all_coord_caches(&mut nodes);
    let node = &mut nodes[0].node;
    node.handle_coords_required(&reporter, &wanted[5..]).await;
    assert_eq!(
        sent(&nodes),
        before + 1,
        "defect: the two signals have a budget each"
    );

    let session = &nodes[0].node.config().node.session;
    let interval_ms = session.coords_response_interval_ms;
    crate::time::advance(Duration::from_millis(interval_ms + 100));
    let node = &mut nodes[0].node;
    node.handle_coords_required(&reporter, &wanted[5..]).await;
    assert_eq!(
        sent(&nodes),
        before + 2,
        "control: once the interval has passed the CoordsRequired is answered"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_coords_response_is_admitted_after_a_backward_wall_clock_step() {
    use crate::proto::routing::CoordsRequired;

    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;
    let node1_addr = *nodes[1].node.node_addr();
    let reporter = NodeAddr::from_bytes([0xBB; 16]);
    let encoded = CoordsRequired::new(node1_addr, reporter).encode();
    let interval_ms = nodes[0]
        .node
        .config()
        .node
        .session
        .coords_response_interval_ms;
    // Each standalone CoordsWarmup the response sends takes one send counter.
    let sent = |nodes: &[TestNode]| {
        nodes[0]
            .node
            .get_session(&node1_addr)
            .expect("session present")
            .send_counter()
    };

    let before = sent(&nodes);
    nodes[0]
        .node
        .handle_coords_required(&reporter, &encoded[5..])
        .await;
    assert_eq!(
        sent(&nodes),
        before + 1,
        "control: the first CoordsRequired is answered with a CoordsWarmup"
    );

    crate::time::step_wall(-3_600_000);
    crate::time::advance(Duration::from_millis(interval_ms + 100));
    nodes[0]
        .node
        .handle_coords_required(&reporter, &encoded[5..])
        .await;
    assert_eq!(
        sent(&nodes),
        before + 2,
        "a response a full interval after the last must be admitted although the \
         system clock stepped back"
    );
    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// Integration tests: the identity store and live sessions
// ============================================================================

/// Whether `packet` is an ICMPv6 Destination Unreachable (next header 58,
/// type 1).
fn is_icmpv6_dest_unreachable(packet: &[u8]) -> bool {
    packet.len() > 40 && packet[6] == 58 && packet[40] == 1
}

#[tokio::test]
async fn a_host_reply_to_an_established_session_peer_is_sent_after_the_identity_store_evicts_its_key()
 {
    // The identity store is bounded and evicts by age with no regard for the
    // session table, and the TUN path resolves a destination only through it.
    // Once registrations by other nodes pushed a live session peer out, the
    // host could no longer reply to traffic that peer was still delivering.
    let mut cfg1 = crate::config::Config::new();
    cfg1.node.cache.identity_size = 3;
    let configs = vec![crate::config::Config::new(), cfg1];
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();

    // Age node 0's entry behind the registrations that follow.
    tokio::time::sleep(Duration::from_millis(5)).await;
    for _ in 0..4 {
        let other = Identity::generate();
        nodes[1]
            .node
            .register_identity(*other.node_addr(), other.pubkey_full());
    }
    assert!(
        !nodes[1].node.has_cached_identity(&node0_addr),
        "precondition: node 0's key has been evicted from node 1's store"
    );
    assert!(
        nodes[1]
            .node
            .get_session(&node0_addr)
            .is_some_and(|s| s.is_established()),
        "precondition: node 1's session to node 0 is still established"
    );

    let (_app_outbound, node0_tun) = nodes[0].node.enable_app_owned_tun();
    let (tun_tx, node1_tun) = std::sync::mpsc::channel();
    nodes[1].node.install_tun(tun_tx);

    let src = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);
    let dst = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let reply = build_ipv6_packet(&src, &dst, b"reply");
    nodes[1].node.handle_tun_outbound(reply.clone()).await;
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }

    let at_node1: Vec<Vec<u8>> = std::iter::from_fn(|| node1_tun.try_recv().ok()).collect();
    assert!(
        !at_node1.iter().any(|p| is_icmpv6_dest_unreachable(p)),
        "node 1 must not answer its own host's reply with Destination Unreachable"
    );
    let at_node0: Vec<Vec<u8>> = std::iter::from_fn(|| node0_tun.try_recv().ok()).collect();
    assert_eq!(
        at_node0,
        vec![reply],
        "the reply must reach node 0 on the established session"
    );
    assert!(
        nodes[1].node.has_cached_identity(&node0_addr),
        "the session's authenticated key restores node 0's entry in the store"
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_peer_evicted_from_the_identity_store_whose_session_keeps_delivering_is_delivered_and_answered()
 {
    // The inbound half of the eviction case above. The adapter is attached
    // with the identity feed before the eviction, and the tick's sweep runs
    // after it, so a session's key forgotten by the sweep would leave the
    // host's reply with no key to name its destination by.
    let mut cfg1 = crate::config::Config::new();
    cfg1.node.cache.identity_size = 3;
    cfg1.tun.enabled = true;
    cfg1.dns.enabled = false;
    let configs = vec![crate::config::Config::new(), cfg1];
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;

    let node0_addr = *nodes[0].node.node_addr();
    let node1_addr = *nodes[1].node.node_addr();
    let (_app_outbound, node0_tun) = nodes[0].node.enable_app_owned_tun();
    let (tun_tx, node1_tun) = std::sync::mpsc::channel();
    nodes[1].node.install_tun(tun_tx);
    nodes[1].node.attach_host();

    tokio::time::sleep(Duration::from_millis(5)).await;
    for _ in 0..4 {
        let other = Identity::generate();
        nodes[1]
            .node
            .register_identity(*other.node_addr(), other.pubkey_full());
    }
    assert!(
        !nodes[1].node.has_cached_identity(&node0_addr),
        "precondition: node 0's key has been evicted from node 1's store"
    );
    nodes[1].node.sweep_identities();

    let src = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst = fips_core::identity::Ipv6Address::from_node_addr(&node1_addr);
    let sent = build_ipv6_packet(&src, &dst, b"request");
    nodes[0]
        .node
        .send_session_data(
            &node1_addr,
            256,
            256,
            &crate::ipv6tun::ipv6_shim::compress_ipv6(&sent).unwrap(),
        )
        .await
        .unwrap();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    let at_node1: Vec<Vec<u8>> = std::iter::from_fn(|| node1_tun.try_recv().ok()).collect();
    assert_eq!(
        at_node1,
        vec![sent],
        "node 0's datagram reaches node 1's host from node 0's address"
    );

    let reply = build_ipv6_packet(&dst, &src, b"reply");
    nodes[1].node.handle_tun_outbound(reply.clone()).await;
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    let at_node1: Vec<Vec<u8>> = std::iter::from_fn(|| node1_tun.try_recv().ok()).collect();
    assert!(
        !at_node1.iter().any(|p| is_icmpv6_dest_unreachable(p)),
        "node 1 must not answer its own host's reply with Destination Unreachable"
    );
    let at_node0: Vec<Vec<u8>> = std::iter::from_fn(|| node0_tun.try_recv().ok()).collect();
    assert_eq!(
        at_node0,
        vec![reply],
        "the reply must reach node 0 on the established session"
    );
    assert!(
        nodes[1].node.has_cached_identity(&node0_addr),
        "the session's authenticated key restores node 0's entry in the store"
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn the_identity_store_fallback_ignores_a_session_that_is_not_established() {
    // Only a key the session has authenticated may stand in for a store
    // entry. A session still in its handshake holds a key nobody has proven.
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);

    let node1_addr = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();
    nodes[0]
        .node
        .initiate_session(node1_addr, node1_pubkey)
        .await
        .expect("initiate_session failed");
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .is_some_and(|s| !s.is_established()),
        "precondition: the session is still in its handshake"
    );

    let prefix = node1_addr.prefix();
    nodes[0].node.identity_cache.remove(&prefix);

    assert_eq!(
        nodes[0].node.lookup_by_fips_prefix(&prefix),
        None,
        "a session that is not established must not answer for the store"
    );

    cleanup_nodes(&mut nodes).await;
}

#[test]
fn registering_an_identity_into_a_full_store_never_evicts_the_entry_just_registered() {
    // Eviction picks the entry with the oldest millisecond stamp. When the
    // others are stamped no older than the new one, as happens whenever
    // several registrations land in one millisecond, the minimum could be
    // the entry just inserted, so a registration could undo itself. Stamping
    // the existing entries later than now makes that the only minimum.
    let mut config = crate::config::Config::new();
    config.node.cache.identity_size = 3;
    let mut node = make_node_with(config);
    for i in 0..3u64 {
        let other = Identity::generate();
        let news =
            node.identity_cache
                .register(*other.node_addr(), other.pubkey_full(), u64::MAX - i, 3);
        assert_eq!(news, None, "no adapter is told");
    }

    let newest = Identity::generate();
    node.register_identity(*newest.node_addr(), newest.pubkey_full());

    assert_eq!(node.identity_cache.len(), 3, "the store stays at its bound");
    assert!(
        node.has_cached_identity(newest.node_addr()),
        "the entry just registered must survive its own eviction pass"
    );
}

// ============================================================================
// Characterization: the default UDP MTU across a 1280-byte forwarder
// ============================================================================

/// Build a converged three-node chain with the given MTUs and an established
/// session from node 0 to node 2, warmed past the coordinate piggyback.
async fn session_chain(mtus: [u16; 3]) -> Vec<TestNode> {
    let mut nodes = run_tree_test_with_mtus(&mtus, &[(0, 1), (1, 2)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    let c_addr = *nodes[2].node.node_addr();
    let c_pubkey = nodes[2].node.identity().pubkey_full();
    nodes[0].node.register_identity(c_addr, c_pubkey);
    nodes[0]
        .node
        .initiate_session(c_addr, c_pubkey)
        .await
        .unwrap();
    drain_to_quiescence(&mut nodes).await;
    assert!(
        nodes[0].node.get_session(&c_addr).unwrap().is_established(),
        "setup: session A to C established"
    );
    let a_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[0].node.node_addr());
    let c_fips = fips_core::identity::Ipv6Address::from_node_addr(&c_addr);
    for _ in 0..5 {
        let small = build_ipv6_packet(&a_fips, &c_fips, &[0u8; 10]);
        nodes[0].node.handle_tun_outbound(small).await;
    }
    drain_to_quiescence(&mut nodes).await;
    nodes
}

/// A's view of the path to C: the session's path MTU and the TCP clamp's
/// lookup entry.
fn path_state(nodes: &[TestNode]) -> (u16, Option<u16>) {
    let c_addr = *nodes[2].node.node_addr();
    let c_fips = fips_core::identity::Ipv6Address::from_node_addr(&c_addr);
    let entry = nodes[0].node.get_session(&c_addr).unwrap();
    let session_mtu = entry.mmp().expect("MMP state").path_mtu.current_mtu();
    (session_mtu, nodes[0].node.path_mtu_lookup_get(&c_fips))
}

/// What one 1280-byte IPv6 packet from A's TUN to C produced: the packet
/// sizes C's TUN received, whether they reassemble to the packet sent, A's
/// ICMPv6 answers as (type, reported MTU), and A's path state and TCP clamp
/// toward C afterwards.
#[derive(Debug, PartialEq)]
struct Round {
    delivered: Vec<usize>,
    intact: bool,
    answers: Vec<(u8, u32)>,
    path: (u16, Option<u16>),
    clamp: u16,
}

/// Receivers for what A's TUN (ICMPv6 answers) and C's TUN (deliveries) are
/// handed.
type TunTaps = (
    std::sync::mpsc::Receiver<Vec<u8>>,
    std::sync::mpsc::Receiver<Vec<u8>>,
);

/// Install TUN receivers on A and C.
fn tun_taps(nodes: &mut [TestNode]) -> TunTaps {
    let (a_tx, a_rx) = std::sync::mpsc::channel();
    nodes[0].node.install_tun(a_tx);
    let (c_tx, c_rx) = std::sync::mpsc::channel();
    nodes[2].node.install_tun(c_tx);
    (a_rx, c_rx)
}

/// Send one packet from A's TUN, drain, and return the packets C's TUN
/// received and A's ICMPv6 answers as (type, reported MTU).
async fn send_one(
    nodes: &mut [TestNode],
    (a_rx, c_rx): &TunTaps,
    packet: Vec<u8>,
) -> (Vec<Vec<u8>>, Vec<(u8, u32)>) {
    nodes[0].node.handle_tun_outbound(packet).await;
    drain_to_quiescence(nodes).await;
    (
        std::iter::from_fn(|| c_rx.try_recv().ok()).collect(),
        icmpv6_answers(a_rx),
    )
}

/// The ICMPv6 answers a TUN receiver holds, as (type, reported MTU).
fn icmpv6_answers(rx: &std::sync::mpsc::Receiver<Vec<u8>>) -> Vec<(u8, u32)> {
    std::iter::from_fn(|| rx.try_recv().ok())
        .map(|p| (p[40], u32::from_be_bytes([p[44], p[45], p[46], p[47]])))
        .collect()
}

/// What a destination host reassembles from the packets its TUN received: a
/// lone unfragmented packet as it is, or a complete set of IPv6 fragments
/// (one identification, contiguous 8-byte-aligned offsets, M set on all but
/// the last) as the original packet. `None` for anything else.
fn reassemble_at_host(packets: &[Vec<u8>]) -> Option<Vec<u8>> {
    const FRAG: u8 = 44;
    let first = packets.first()?;
    if packets.len() == 1 && first[6] != FRAG {
        return Some(first.clone());
    }
    let mut data = Vec::new();
    for (i, f) in packets.iter().enumerate() {
        if f.len() < 48
            || f[6] != FRAG
            || f[8..40] != first[8..40]
            || f[40] != first[40]
            || f[44..48] != first[44..48]
            || u16::from_be_bytes([f[4], f[5]]) as usize + 40 != f.len()
        {
            return None;
        }
        let offset_m = u16::from_be_bytes([f[42], f[43]]);
        if (offset_m & 0xfff8) as usize != data.len()
            || (offset_m & 1 == 1) != (i + 1 < packets.len())
        {
            return None;
        }
        data.extend_from_slice(&f[48..]);
    }
    let mut packet = first[..40].to_vec();
    packet[4..6].copy_from_slice(&(data.len() as u16).to_be_bytes());
    packet[6] = first[40];
    packet.extend_from_slice(&data);
    Some(packet)
}

/// Send `rounds` 1280-byte IPv6 packets from A's TUN toward C, spaced past
/// the ICMP rate limit, and record what each produced. Also returns the TCP
/// clamp toward C before the first packet.
async fn send_rounds(nodes: &mut [TestNode], rounds: usize) -> (u16, Vec<Round>) {
    let a_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[0].node.node_addr());
    let c_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[2].node.node_addr());
    let c_bytes = c_fips.to_ipv6().octets();
    let taps = tun_taps(nodes);
    let global = crate::ipv6tun::icmp::mss_ceiling(nodes[0].node.transport_mtu());
    let clamp = |nodes: &[TestNode]| {
        crate::ipv6tun::mss::per_flow_max_mss(&nodes[0].node.test_replica(), &c_bytes, global)
    };

    let before = clamp(nodes);
    let mut out = Vec::new();
    for _ in 0..rounds {
        let pkt = build_ipv6_packet(&a_fips, &c_fips, &[0xAB; 1240]);
        assert_eq!(pkt.len(), 1280);
        let (delivered, answers) = send_one(nodes, &taps, pkt.clone()).await;
        out.push(Round {
            delivered: delivered.iter().map(Vec::len).collect(),
            intact: reassemble_at_host(&delivered).as_ref() == Some(&pkt),
            answers,
            path: path_state(nodes),
            clamp: clamp(nodes),
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    (before, out)
}

#[tokio::test]
async fn test_a_chain_of_default_udp_mtu_nodes_delivers_1280_byte_ipv6_packets_end_to_end() {
    let default_mtu = crate::config::UdpConfig::default().mtu();
    let mut nodes = session_chain([default_mtu; 3]).await;

    let (_, rounds) = send_rounds(&mut nodes, 2).await;
    for round in &rounds {
        assert_eq!(round.delivered, vec![1280], "{rounds:?}");
        assert!(round.answers.is_empty(), "{rounds:?}");
    }

    cleanup_nodes(&mut nodes).await;
}

/// A default node toward a destination behind a forwarder whose transport
/// MTU is 1280 (one still at the old default, or set by hand). The first
/// packet between 1204 and 1280 bytes is lost silently at the forwarder,
/// whose `MtuExceeded` tightens the sender's path MTU to 1280. Each later one
/// is sent as two IPv6 fragments that fit the path, and the destination host
/// reassembles them; before ingress fragmentation each was answered with a
/// Packet Too Big reporting 1203, which a host ignores (RFC 8201). The TCP
/// clamp shows which flows the first loss reaches: a cold destination clamps
/// to 1143 and its segments fit the forwarder; one whose path MTU was learned
/// at 1357 over an all-default path clamps to 1220, so a flow opened before
/// the path changed loses its first 1280-byte segment there and has the rest
/// fragmented, while flows opened after the `MtuExceeded` clamp to 1143.
#[tokio::test]
async fn a_default_node_behind_a_1280_byte_forwarder_loses_the_first_1280_byte_packet_and_fragments_the_rest()
 {
    let default_mtu = crate::config::UdpConfig::default().mtu();
    let fragmented = Round {
        delivered: vec![1200, 136],
        intact: true,
        answers: vec![],
        path: (1280, Some(1280)),
        clamp: 1143,
    };

    for learned in [None, Some(default_mtu)] {
        let mut nodes = session_chain([default_mtu, 1280, default_mtu]).await;
        assert_eq!(
            path_state(&nodes),
            (default_mtu, None),
            "setup: nothing learned yet"
        );
        if let Some(mtu) = learned {
            // As a discovery over an all-default path would have left it.
            let c_fips =
                fips_core::identity::Ipv6Address::from_node_addr(nodes[2].node.node_addr());
            nodes[0].node.path_mtu_lookup_insert(c_fips, mtu);
        }

        let (before, rounds) = send_rounds(&mut nodes, 3).await;
        let expected_before = match learned {
            None => 1143,
            Some(_) => 1220,
        };
        assert_eq!(
            before, expected_before,
            "TCP clamp before, learned {learned:?}"
        );
        assert_eq!(
            rounds[0],
            Round {
                delivered: vec![],
                intact: false,
                answers: vec![],
                path: (1280, Some(1280)),
                clamp: 1143,
            },
            "first packet, learned {learned:?}"
        );
        assert_eq!(rounds[1], fragmented, "second packet, learned {learned:?}");
        assert_eq!(rounds[2], fragmented, "third packet, learned {learned:?}");

        cleanup_nodes(&mut nodes).await;
    }
}

// ============================================================================
// TUN packets held behind a session: every discard answers the host
// ============================================================================

/// The ICMPv6 type of each packet written to the TUN, for failure messages.
fn icmp_types(answers: &[Vec<u8>]) -> Vec<u8> {
    answers
        .iter()
        .map(|a| a.get(40).copied().unwrap_or(0))
        .collect()
}

/// Packets held behind a session this node opened are answered with ICMPv6
/// no-route when the session's handshake times out, as a lookup timeout
/// answers them, rather than dropped in silence.
#[tokio::test]
async fn held_tun_packets_are_answered_with_no_route_when_the_session_handshake_times_out() {
    use super::discovery::{assert_no_route, drain_tun, install_tun_channel, tun_packet};

    let mut node = make_node();
    let rx = install_tun_channel(&mut node);
    let remote = Identity::generate();
    let dest = *remote.node_addr();
    node.sessions.insert(
        dest,
        crate::node::session::SessionEntry::opened_for_test(
            &remote.pubkey_full(),
            node.identity().keypair(),
            session_at(1000),
        ),
    );
    let peer = crate::ipv6tun::link::PeerKey::from_xonly(&remote.pubkey());
    let packet = tun_packet(&node, &dest);
    node.test_hold(dest, peer, packet.clone());
    node.test_hold(dest, peer, packet);
    assert_eq!(
        node.pending_tun_total_packets(),
        2,
        "precondition: two held"
    );

    let deadline = 1000 + node.config().node.rate_limit.handshake_timeout_secs * 1000;
    node.poll_session_rekeys(session_at(deadline)).await;
    assert!(
        !node.sessions.contains_key(&dest),
        "precondition: the handshake timeout removed the session"
    );
    assert_eq!(
        node.pending_tun_total_packets(),
        0,
        "precondition: nothing held"
    );

    let answers = drain_tun(&rx);
    assert_eq!(
        answers.len(),
        2,
        "each packet held behind the timed-out session must be answered (types written: {:?})",
        icmp_types(&answers)
    );
    for answer in &answers {
        assert_no_route(answer);
    }
}

/// Two linked nodes, the first outside the routing hold with a second peer
/// whose filter reaches `node1` when `reach` holds, and one TUN packet held
/// behind a session the first is setting up to `node1`. Returns the nodes,
/// the first node's TUN receiver and `node1`'s address.
async fn held_behind(reach: bool) -> (Vec<TestNode>, std::sync::mpsc::Receiver<Vec<u8>>, NodeAddr) {
    use super::discovery::{insert_filter_peer, install_tun_channel, leave_hold, tun_packet};

    let edges = vec![(0, 1)];
    let mut nodes = run_tree_test(2, &edges, false).await;
    verify_tree_convergence(&nodes);
    let node1_addr = *nodes[1].node.node_addr();
    let node1_identity = nodes[1].node.identity().clone();
    let reaches = if reach { vec![node1_addr] } else { Vec::new() };
    insert_filter_peer(&mut nodes[0].node, &reaches, false);
    leave_hold(&mut nodes[0].node);

    let rx = install_tun_channel(&mut nodes[0].node);
    let entry = crate::node::session::SessionEntry::opened_for_test(
        &node1_identity.pubkey_full(),
        nodes[0].node.identity().keypair(),
        session_at(1000),
    );
    nodes[0].node.sessions.insert(node1_addr, entry);
    let packet = tun_packet(&nodes[0].node, &node1_addr);
    nodes[0].node.test_hold(
        node1_addr,
        crate::ipv6tun::link::PeerKey::from_xonly(&node1_identity.pubkey()),
        packet,
    );
    (nodes, rx, node1_addr)
}

/// Removing a peer ends the session being set up to it but keeps the packet
/// held behind it, unanswered: the peer may be back at once, as after a
/// replacement or a restart, and the next session would send it. When no
/// other peer can reach the removed one, the held-packet backstop answers it
/// with no route at its next pass.
#[tokio::test]
async fn a_tun_packet_held_behind_a_removed_peers_session_is_kept_then_answered_once_unreachable() {
    use super::discovery::{assert_no_route, drain_tun};

    let (mut nodes, rx, node1_addr) = held_behind(false).await;
    nodes[0].node.remove_active_peer(&node1_addr);
    assert!(
        nodes[0].node.get_session(&node1_addr).is_none(),
        "precondition: the session went with the peer"
    );
    assert!(
        drain_tun(&rx).is_empty(),
        "the removal itself must not answer the held packet"
    );
    assert_eq!(
        nodes[0].node.pending_tun_total_packets(),
        1,
        "the packet held behind the removed peer's session must stay held, not be dropped"
    );

    nodes[0]
        .node
        .release_stranded_tun_packets(crate::time::mono_now());
    let answers = drain_tun(&rx);
    assert_eq!(
        answers.len(),
        1,
        "with no peer reaching the removed one, the backstop must answer the held \
         packet (types written: {:?})",
        icmp_types(&answers)
    );
    assert_no_route(&answers[0]);
    assert_eq!(nodes[0].node.pending_tun_total_packets(), 0);

    cleanup_nodes(&mut nodes).await;
}

/// A packet held behind the session to a removed peer that another peer's
/// filter still reaches is neither dropped nor answered: the destination may
/// be reached the other way, so it waits for the next session to it, as any
/// packet to a destination with a route does.
#[tokio::test]
async fn a_tun_packet_held_behind_a_removed_peers_session_stays_held_while_another_peer_reaches_it()
{
    use super::discovery::drain_tun;

    let (mut nodes, rx, node1_addr) = held_behind(true).await;
    nodes[0].node.remove_active_peer(&node1_addr);
    assert!(
        nodes[0].node.get_session(&node1_addr).is_none(),
        "precondition: the session went with the peer"
    );
    nodes[0]
        .node
        .release_stranded_tun_packets(crate::time::mono_now());

    let answers = drain_tun(&rx);
    assert!(
        answers.is_empty(),
        "a destination another peer reaches must not be answered as unreachable \
         (types written: {:?})",
        icmp_types(&answers)
    );
    assert_eq!(
        nodes[0].node.pending_tun_total_packets(),
        1,
        "the packet must stay held for the next session to the destination"
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_node_whose_own_transport_is_1280_fragments_a_1280_byte_packet_instead_of_answering_packet_too_big()
 {
    let mut nodes = session_chain([1280; 3]).await;

    let (_, rounds) = send_rounds(&mut nodes, 1).await;
    assert_eq!(rounds[0].delivered, vec![1200, 136], "{rounds:?}");
    assert!(rounds[0].intact, "{rounds:?}");
    assert!(rounds[0].answers.is_empty(), "{rounds:?}");

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_packet_over_1280_on_a_path_under_1280_is_answered_with_packet_too_big_reporting_1280() {
    let mut nodes = session_chain([1280; 3]).await;
    let taps = tun_taps(&mut nodes);
    let a_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[0].node.node_addr());
    let c_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[2].node.node_addr());
    let pkt = build_ipv6_packet(&a_fips, &c_fips, &[0xAB; 1260]);
    assert_eq!(pkt.len(), 1300);

    let (delivered, answers) = send_one(&mut nodes, &taps, pkt).await;
    assert!(delivered.is_empty(), "{delivered:?}");
    assert_eq!(answers, vec![(2, 1280)]);

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_packet_over_1280_on_a_session_whose_path_mtu_is_under_1280_is_answered_with_packet_too_big_reporting_1280()
 {
    // Node 0's own transport carries a 1300-byte packet, so it passes the
    // node-wide check and reaches the established session's, where the path
    // MTU learned from the middle node decides.
    let mut nodes = session_chain([1400, 1200, 1400]).await;
    let a_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[0].node.node_addr());
    let c_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[2].node.node_addr());
    let pkt = build_ipv6_packet(&a_fips, &c_fips, &[0xAB; 1260]);
    assert_eq!(pkt.len(), 1300);
    assert!(
        nodes[0].node.effective_ipv6_mtu() as usize >= pkt.len(),
        "precondition: the packet fits node 0's own transport"
    );
    for _ in 0..10 {
        if path_state(&nodes).0 == 1200 {
            break;
        }
        nodes[0].node.handle_tun_outbound(pkt.clone()).await;
        drain_to_quiescence(&mut nodes).await;
    }
    assert_eq!(
        path_state(&nodes).0,
        1200,
        "precondition: the session has learned the narrow path"
    );

    let taps = tun_taps(&mut nodes);
    let (delivered, answers) = send_one(&mut nodes, &taps, pkt).await;
    assert!(delivered.is_empty(), "{delivered:?}");
    assert_eq!(answers, vec![(2, 1280)]);

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_node_whose_own_transport_and_path_are_both_narrow_splits_once_at_the_smaller_mtu() {
    let mut nodes = session_chain([1280, 1200, 1280]).await;
    let a_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[0].node.node_addr());
    let c_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[2].node.node_addr());
    // Packets of node 0's own effective MTU fit its transport but not the
    // middle link; the middle node's `MtuExceeded` teaches the session the
    // narrow path, as the first oversized packet of any flow does.
    for _ in 0..10 {
        if path_state(&nodes).0 == 1200 {
            break;
        }
        let warm = build_ipv6_packet(&a_fips, &c_fips, &[0u8; 1163]);
        assert_eq!(warm.len(), 1203);
        nodes[0].node.handle_tun_outbound(warm).await;
        drain_to_quiescence(&mut nodes).await;
    }
    assert_eq!(
        path_state(&nodes).0,
        1200,
        "precondition: the session has learned the narrow path"
    );

    let (_, rounds) = send_rounds(&mut nodes, 1).await;
    assert_eq!(rounds[0].delivered, vec![1120, 216], "{rounds:?}");
    assert!(rounds[0].intact, "{rounds:?}");
    assert!(rounds[0].answers.is_empty(), "{rounds:?}");

    cleanup_nodes(&mut nodes).await;
}

// ============================================================================
// A TCP SYN held behind discovery is clamped again at release
// ============================================================================

/// Build a converged three-node chain with the given MTUs in which node 0
/// knows node 2's identity, as DNS resolution would leave it, and nothing
/// else: no coordinates and no session, so node 0's first packet to node 2
/// waits for discovery and the handshake.
async fn discovery_chain(mtus: [u16; 3]) -> Vec<TestNode> {
    let mut nodes = run_tree_test_with_mtus(&mtus, &[(0, 1), (1, 2)]).await;
    verify_tree_convergence(&nodes);
    let c_addr = *nodes[2].node.node_addr();
    let c_pubkey = nodes[2].node.identity().pubkey_full();
    nodes[0].node.register_identity(c_addr, c_pubkey);
    assert!(
        nodes[0].node.coord_cache().get_entry(&c_addr).is_none(),
        "setup: node 0 has no coordinates for node 2"
    );
    assert!(
        nodes[0].node.get_session(&c_addr).is_none(),
        "setup: no session from node 0 to node 2"
    );
    nodes
}

/// An IPv6 TCP segment from `src` to `dst` with the given flags and an MSS
/// option of `mss`, carrying a valid checksum.
fn build_tcp_segment(
    src: &fips_core::identity::Ipv6Address,
    dst: &fips_core::identity::Ipv6Address,
    flags: u8,
    mss: u16,
) -> Vec<u8> {
    let mut tcp = [0u8; 24];
    tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
    tcp[4..8].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    tcp[12] = 6 << 4; // data offset: 24 bytes
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
    tcp[20] = 2; // MSS option
    tcp[21] = 4;
    tcp[22..24].copy_from_slice(&mss.to_be_bytes());
    let mut packet = build_ipv6_packet(src, dst, &tcp);
    packet[6] = 6;
    crate::ipv6tun::tcp_mss::recalculate_l4_checksum(&mut packet);
    packet
}

/// An IPv6 TCP SYN from `src` to `dst` advertising MSS `mss`.
pub(super) fn build_tcp_syn(
    src: &fips_core::identity::Ipv6Address,
    dst: &fips_core::identity::Ipv6Address,
    mss: u16,
) -> Vec<u8> {
    build_tcp_segment(src, dst, 0x02, mss)
}

/// The MSS option value of a segment built by `build_tcp_segment`.
pub(super) fn tcp_mss_of(packet: &[u8]) -> u16 {
    assert_eq!(packet[60], 2, "MSS option kind");
    u16::from_be_bytes([packet[62], packet[63]])
}

/// Whether a TCP or UDP packet's checksum is the one its contents give.
fn l4_checksum_verifies(packet: &[u8]) -> bool {
    let mut recomputed = packet.to_vec();
    crate::ipv6tun::tcp_mss::recalculate_l4_checksum(&mut recomputed);
    recomputed == packet
}

/// A lone node, its address, and a destination on the mesh with its key,
/// for the re-clamp's unit tests.
fn reclamp_node() -> (
    Node,
    fips_core::identity::Ipv6Address,
    fips_core::identity::Ipv6Address,
    crate::ipv6tun::link::PeerKey,
) {
    let node = make_node();
    let src = fips_core::identity::Ipv6Address::from_node_addr(node.node_addr());
    let dst_identity = Identity::generate();
    let peer = crate::ipv6tun::link::PeerKey::from_xonly(&dst_identity.pubkey());
    let dst = fips_core::identity::Ipv6Address::from_node_addr(dst_identity.node_addr());
    assert_eq!(peer.address(), dst, "setup: the key names the destination");
    (node, src, dst, peer)
}

/// Hold `packet` as the adapter hands it to the node (compressed), release
/// it through `reclamp_held_syn`, and return what the re-clamp returned and
/// the packet the held payload now rebuilds to.
fn release_held(
    node: &Node,
    peer: &crate::ipv6tun::link::PeerKey,
    src: &fips_core::identity::Ipv6Address,
    packet: &[u8],
) -> (Option<u16>, Vec<u8>) {
    let mut payload = crate::ipv6tun::ipv6_shim::compress_ipv6(packet).unwrap();
    let mss = node.reclamp_held_syn(peer, &mut payload);
    let rebuilt = crate::ipv6tun::ipv6_shim::decompress_ipv6(
        &payload,
        *src.as_bytes(),
        *peer.address().as_bytes(),
    )
    .unwrap();
    (mss, rebuilt)
}

#[test]
fn a_held_syn_is_clamped_again_to_the_path_mtu_discovery_stored() {
    let (mut node, src, dst, peer) = reclamp_node();
    node.path_mtu_lookup_insert(dst, 1200);
    let syn = build_tcp_syn(&src, &dst, 1143);

    let (mss, released) = release_held(&node, &peer, &src, &syn);
    assert_eq!(mss, Some(1063));
    assert_eq!(tcp_mss_of(&released), 1063);
    assert!(l4_checksum_verifies(&released), "checksum recomputed");
}

#[test]
fn a_held_syn_keeps_its_mss_when_no_path_mtu_is_stored() {
    let (node, src, dst, peer) = reclamp_node();
    let syn = build_tcp_syn(&src, &dst, 1143);

    let (mss, released) = release_held(&node, &peer, &src, &syn);
    assert_eq!(mss, None);
    assert_eq!(released, syn);
}

#[test]
fn a_held_syn_above_the_conservative_ceiling_is_lowered_to_it_when_no_path_mtu_is_stored() {
    // A SYN the reader never clamped, as on an app-owned TUN.
    let (node, src, dst, peer) = reclamp_node();
    let syn = build_tcp_syn(&src, &dst, 1440);

    let (mss, released) = release_held(&node, &peer, &src, &syn);
    assert_eq!(mss, Some(1143));
    assert_eq!(tcp_mss_of(&released), 1143);
    assert!(l4_checksum_verifies(&released), "checksum recomputed");
}

#[test]
fn reclamping_never_raises_a_syn_mss() {
    let (mut node, src, dst, peer) = reclamp_node();
    node.path_mtu_lookup_insert(dst, 1500);
    // The ceiling for this destination is 1143 (the node's own, under the
    // 1363 the stored entry allows); a SYN below it would be raised by a
    // clamp that writes whenever the values differ.
    let syn = build_tcp_syn(&src, &dst, 1000);

    let (mss, released) = release_held(&node, &peer, &src, &syn);
    assert_eq!(mss, None);
    assert_eq!(released, syn);
}

#[test]
fn a_held_packet_that_is_not_a_tcp_syn_is_released_unchanged() {
    let (mut node, src, dst, peer) = reclamp_node();
    node.path_mtu_lookup_insert(dst, 1200);
    let ack = build_tcp_segment(&src, &dst, 0x10, 1143);
    let mut udp = build_ipv6_packet(&src, &dst, &[0u8; 64]);
    udp[6] = 17;
    udp[44..46].copy_from_slice(&64u16.to_be_bytes());
    crate::ipv6tun::tcp_mss::recalculate_l4_checksum(&mut udp);

    for packet in [ack, udp] {
        let (mss, released) = release_held(&node, &peer, &src, &packet);
        assert_eq!(mss, None);
        assert_eq!(released, packet);
    }

    // A held payload shorter than a shim header and a whole TCP header: a
    // SYN cut off after its flags.
    let syn = build_tcp_syn(&src, &dst, 1143);
    let held = crate::ipv6tun::ipv6_shim::compress_ipv6(&syn).unwrap();
    let mut short = held[..7 + 14].to_vec();
    assert!(short.len() < 27);
    let before = short.clone();
    assert_eq!(node.reclamp_held_syn(&peer, &mut short), None);
    assert_eq!(short, before);
}

/// Drive the chain until node 2's host has received something, or a bounded
/// number of quiet rounds have passed, and return what it received.
async fn drive_until_delivered(
    nodes: &mut [TestNode],
    rx: &std::sync::mpsc::Receiver<Vec<u8>>,
) -> Vec<Vec<u8>> {
    let mut delivered = Vec::new();
    for _ in 0..20 {
        drain_to_quiescence(nodes).await;
        delivered.extend(std::iter::from_fn(|| rx.try_recv().ok()));
        if !delivered.is_empty() {
            break;
        }
    }
    delivered
}

#[tokio::test]
async fn the_first_syn_to_a_new_destination_across_a_narrow_transit_link_arrives_with_the_mss_discovery_learned()
 {
    let mut nodes = discovery_chain([1357, 1200, 1357]).await;
    let a_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[0].node.node_addr());
    let c_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[2].node.node_addr());
    let (c_tx, c_rx) = std::sync::mpsc::channel();
    nodes[2].node.install_tun(c_tx);
    let initiated = nodes[0].node.metrics().lookup.req_initiated.get();

    // What the TUN reader leaves in a SYN to a destination it has no path
    // MTU for.
    let syn = build_tcp_syn(&a_fips, &c_fips, 1143);
    nodes[0].node.handle_tun_outbound(syn).await;
    assert_eq!(
        nodes[0].node.pending_tun_total_packets(),
        1,
        "precondition: the SYN is held"
    );

    let delivered = drive_until_delivered(&mut nodes, &c_rx).await;
    assert!(
        nodes[0].node.metrics().lookup.req_initiated.get() > initiated,
        "precondition: discovery ran"
    );
    assert_eq!(
        nodes[0].node.path_mtu_lookup_get(&c_fips),
        Some(1200),
        "precondition: discovery stored the narrow path"
    );
    assert_eq!(delivered.len(), 1, "the SYN arrives");
    assert_eq!(tcp_mss_of(&delivered[0]), 1063);
    assert!(l4_checksum_verifies(&delivered[0]), "checksum recomputed");

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_1280_byte_packet_held_behind_discovery_is_fragmented_when_the_session_is_established() {
    let mut nodes = discovery_chain([1280; 3]).await;
    let (a_rx, c_rx) = tun_taps(&mut nodes);
    let c_addr = *nodes[2].node.node_addr();
    let a_fips = fips_core::identity::Ipv6Address::from_node_addr(nodes[0].node.node_addr());
    let c_fips = fips_core::identity::Ipv6Address::from_node_addr(&c_addr);
    let mut udp = build_ipv6_packet(&a_fips, &c_fips, &[0xCD; 1240]);
    udp[6] = 17;
    udp[44..46].copy_from_slice(&1240u16.to_be_bytes());
    crate::ipv6tun::tcp_mss::recalculate_l4_checksum(&mut udp);
    assert_eq!(udp.len(), 1280);

    nodes[0].node.handle_tun_outbound(udp.clone()).await;
    let held: Vec<Vec<u8>> = nodes[0]
        .node
        .tun_hold
        .iter()
        .filter(|(dest, _)| **dest == c_addr)
        .flat_map(|(_, held)| held.payloads.iter().cloned())
        .collect();
    assert_eq!(
        held,
        vec![crate::ipv6tun::ipv6_shim::compress_ipv6(&udp).unwrap()],
        "precondition: the original is held whole"
    );

    let delivered = drive_until_delivered(&mut nodes, &c_rx).await;
    let sizes: Vec<usize> = delivered.iter().map(Vec::len).collect();
    assert_eq!(sizes, vec![1200, 136]);
    assert_eq!(reassemble_at_host(&delivered), Some(udp));
    assert_eq!(icmpv6_answers(&a_rx), vec![], "node 0 answered nothing");

    cleanup_nodes(&mut nodes).await;
}

/// A data frame a peer sealed under the epoch the receiver's cutover
/// retired still reaches its destination, on the IPv6 port and on a native
/// port alike, though the receiver's session MMP does not count it.
///
/// node 1 reads node 0's msg3 and cuts over, and its prompt under the new
/// keys is lost, so node 0 keeps sealing under the old epoch. Each frame then
/// authenticates under the epoch node 1 is draining, for which there is no
/// MMP record, so the delivery must not hang on the MMP lookup succeeding.
#[tokio::test]
async fn an_old_epoch_frame_reaching_a_receiver_that_cut_over_is_still_delivered_to_the_tun_and_the_native_port()
 {
    let mut nodes = rekey_pair([true, false], None).await;
    let addr0 = *nodes[0].node.node_addr();
    let addr1 = *nodes[1].node.node_addr();

    start_rekey(&mut nodes, 0).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..=1]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[0..=0]).await;
    assert!(
        holds_new_keys(&nodes[0], &addr1),
        "node 0 must hold the new epoch"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[1..=1]).await;
    assert!(cut_over(&nodes[1], &addr0), "node 1 must cut over at msg3");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        drop_queued(&mut nodes[0]) > 0,
        "node 1's prompt must be lost"
    );
    assert!(
        nodes[0]
            .node
            .get_session(&addr1)
            .unwrap()
            .pending_new_session()
            .is_some(),
        "node 0 must still seal under the old epoch"
    );
    let highest = |nodes: &[TestNode]| {
        nodes[1]
            .node
            .get_session(&addr0)
            .and_then(|entry| entry.mmp())
            .expect("node 1 must run session MMP")
            .receiver
            .highest_counter()
    };
    assert_eq!(highest(&nodes), 0, "the cutover resets MMP");

    let tun_rx = super::discovery::install_tun_channel(&mut nodes[1].node);
    let native = |nodes: &[TestNode]| {
        let native = &nodes[1].node.metrics().native;
        native.received_datagrams.get() + native.drop_no_port.get()
    };
    let dispatched = native(&nodes);

    let src = fips_core::identity::Ipv6Address::from_node_addr(&addr0);
    let dst = fips_core::identity::Ipv6Address::from_node_addr(&addr1);
    let packet = build_ipv6_packet(&src, &dst, b"old epoch to the tun");
    nodes[0].node.handle_tun_outbound(packet.clone()).await;
    nodes[0]
        .node
        .send_session_data(&addr1, 0, 0, b"old epoch to a native port")
        .await
        .expect("send_session_data failed");
    pump_all(&mut nodes[1..=1]).await;

    assert_eq!(
        super::discovery::drain_tun(&tun_rx),
        vec![packet],
        "the old-epoch packet must reach node 1's TUN"
    );
    assert_eq!(
        native(&nodes),
        dispatched + 1,
        "the old-epoch datagram must be dispatched to the native port"
    );
    assert_eq!(
        highest(&nodes),
        0,
        "both frames ran under the retired epoch, which MMP does not record"
    );

    cleanup_nodes(&mut nodes).await;
}
