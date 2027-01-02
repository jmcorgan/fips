//! Integration tests for end-to-end Noise IK handshake scenarios.

use super::*;
use crate::node::settle::PendingConnect;

#[tokio::test]
async fn test_two_node_handshake_udp() {
    use crate::config::UdpConfig;
    use crate::proto::fmp::wire::{build_msg1, prepend_inner_header};
    use crate::transport::udp::UdpTransport;
    use tokio::time::{Duration, timeout};

    // === Setup: Two nodes with UDP transports on localhost ===

    let mut node_a = make_node();
    let mut node_b = make_node();

    let transport_id_a = TransportId::new(1);
    let transport_id_b = TransportId::new(1);

    let udp_config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };

    let (packet_tx_a, mut packet_rx_a) = packet_channel(64);
    let (packet_tx_b, mut packet_rx_b) = packet_channel(64);

    let mut transport_a = UdpTransport::new(transport_id_a, None, udp_config.clone(), packet_tx_a);
    let mut transport_b = UdpTransport::new(transport_id_b, None, udp_config, packet_tx_b);

    transport_a.start_async().await.unwrap();
    transport_b.start_async().await.unwrap();

    let addr_a = transport_a.local_addr().unwrap();
    let addr_b = transport_b.local_addr().unwrap();
    let remote_addr_b = TransportAddr::from_string(&addr_b.to_string());
    let remote_addr_a = TransportAddr::from_string(&addr_a.to_string());

    node_a
        .runtime
        .transports
        .insert(transport_id_a, TransportHandle::Udp(transport_a));
    node_b
        .runtime
        .transports
        .insert(transport_id_b, TransportHandle::Udp(transport_b));

    // === Phase 1: Node A initiates handshake to Node B ===

    // Create peer identity for B (must use full key for ECDH parity)
    let peer_b_identity = PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full());
    let peer_b_node_addr = *peer_b_identity.node_addr();

    let link_id_a = node_a.allocate_link_id();

    // Allocate session index for A's outbound
    let our_index_a_lease = node_a.peers.lease().unwrap();
    let our_index_a = fips_core::utils::index::SessionIndex::new(our_index_a_lease.index());

    node_a
        .seed_handshake(
            HandshakeSeed::outbound(link_id_a, peer_b_identity, 1000)
                .with_our_index(our_index_a_lease)
                .with_transport_id(transport_id_a)
                .with_source_addr(remote_addr_b.clone()),
        )
        .unwrap();

    // Start handshake (generates Noise IK msg1)
    let our_keypair_a = node_a.identity().keypair();
    let startup_epoch_a = node_a.startup_epoch();
    let noise_msg1 = node_a
        .peers
        .handshake_mut(&link_id_a)
        .unwrap()
        .start_handshake(our_keypair_a, startup_epoch_a, LegStamp::at(1000))
        .unwrap();

    // Build wire msg1 and track in node state
    let wire_msg1 = build_msg1(our_index_a, &noise_msg1);

    let link_a = Link::connectionless(
        link_id_a,
        transport_id_a,
        remote_addr_b.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node_a.peers.raw_links().raw().insert(link_id_a, link_a);
    node_a.plant_dial_at((transport_id_a, our_index_a.as_u32()), link_id_a, None);

    // Send msg1 from A to B over UDP
    let transport = node_a.runtime.transports.get(&transport_id_a).unwrap();
    transport
        .send(&remote_addr_b, &wire_msg1)
        .await
        .expect("Failed to send msg1");

    // === Phase 2: Node B receives msg1, sends msg2, promotes ===

    let packet_b = timeout(Duration::from_secs(1), packet_rx_b.recv())
        .await
        .expect("Timeout waiting for msg1")
        .expect("Channel closed");

    node_b.handle_msg1(packet_b).await;

    // Verify B promoted the inbound connection
    let peer_a_node_addr =
        *PeerIdentity::from_pubkey_full(node_a.identity().pubkey_full()).node_addr();
    assert_eq!(
        node_b.peer_count(),
        1,
        "Node B should have 1 peer after msg1"
    );
    let peer_a_on_b = node_b
        .get_peer(&peer_a_node_addr)
        .expect("Node B should have peer A");
    assert!(
        peer_a_on_b.has_session(),
        "Peer A on B should have NoiseSession"
    );
    let our_index_b = peer_a_on_b.our_index().expect("B should have our_index");
    assert!(
        node_b.peers.by_index().contains_key(&our_index_b.as_u32()),
        "Node B peers_by_index should be populated"
    );

    // === Phase 3: Node A receives msg2, completes handshake, promotes ===

    let packet_a = timeout(Duration::from_secs(1), packet_rx_a.recv())
        .await
        .expect("Timeout waiting for msg2")
        .expect("Channel closed");

    node_a.handle_msg2(packet_a).await;

    // Verify A promoted the outbound connection
    assert_eq!(
        node_a.peer_count(),
        1,
        "Node A should have 1 peer after msg2"
    );
    let peer_b_on_a = node_a
        .get_peer(&peer_b_node_addr)
        .expect("Node A should have peer B");
    assert!(
        peer_b_on_a.has_session(),
        "Peer B on A should have NoiseSession"
    );
    assert_eq!(
        peer_b_on_a.our_index(),
        Some(our_index_a),
        "Peer B on A should have our_index matching what we allocated"
    );
    assert!(
        node_a.peers.by_index().contains_key(&our_index_a.as_u32()),
        "Node A peers_by_index should be populated"
    );

    // === Phase 4: Encrypted frame A → B ===

    // A encrypts a test message and sends to B
    // Prepend inner header (timestamp + msg_type) as the real send path does
    let msg_a = b"\x10test from A"; // msg_type 0x10 (TreeAnnounce) + dummy payload
    let inner_a = prepend_inner_header(0, msg_a);
    let peer_b = node_a.get_peer_mut(&peer_b_node_addr).unwrap();
    let their_index_b = peer_b.their_index().expect("A should know B's index");
    let wire_encrypted = peer_b.seal_test_frame(
        fips_core::proto::rekey::Slot::Current,
        their_index_b,
        0,
        &inner_a,
    );
    let transport = node_a.runtime.transports.get(&transport_id_a).unwrap();
    transport
        .send(&remote_addr_b, &wire_encrypted)
        .await
        .expect("Failed to send encrypted frame");

    // B receives and decrypts
    let encrypted_packet_b = timeout(Duration::from_secs(1), packet_rx_b.recv())
        .await
        .expect("Timeout waiting for encrypted frame")
        .expect("Channel closed");

    node_b.handle_encrypted_frame(encrypted_packet_b).await;

    // === Phase 5: Encrypted frame B → A ===

    // Prepend inner header (timestamp + msg_type) as the real send path does
    let msg_b = b"\x10test from B"; // msg_type 0x10 (TreeAnnounce) + dummy payload
    let inner_b = prepend_inner_header(0, msg_b);
    let peer_a = node_b.get_peer_mut(&peer_a_node_addr).unwrap();
    let their_index_a = peer_a.their_index().expect("B should know A's index");
    let wire_encrypted_b = peer_a.seal_test_frame(
        fips_core::proto::rekey::Slot::Current,
        their_index_a,
        0,
        &inner_b,
    );
    let transport = node_b.runtime.transports.get(&transport_id_b).unwrap();
    transport
        .send(&remote_addr_a, &wire_encrypted_b)
        .await
        .expect("Failed to send encrypted frame B→A");

    // A receives and decrypts
    let encrypted_packet_a = timeout(Duration::from_secs(1), packet_rx_a.recv())
        .await
        .expect("Timeout waiting for encrypted frame B→A")
        .expect("Channel closed");

    node_a.handle_encrypted_frame(encrypted_packet_a).await;

    // Clean up transports
    for (_, t) in node_a.runtime.transports.iter_mut() {
        t.stop().await.ok();
    }
    for (_, t) in node_b.runtime.transports.iter_mut() {
        t.stop().await.ok();
    }
}

/// Integration test: two nodes complete a handshake via run_rx_loop.
///
/// Unlike test_two_node_handshake_udp which calls handle_msg1/handle_msg2
/// directly, this test exercises the full rx loop dispatch path:
/// UDP socket → packet channel → run_rx_loop → process_packet →
/// discriminator dispatch → handler.
#[tokio::test]
async fn test_run_rx_loop_handshake() {
    use crate::config::UdpConfig;
    use crate::proto::fmp::wire::build_msg1;
    use crate::transport::udp::UdpTransport;
    use tokio::time::Duration;

    // === Setup: Two nodes with UDP transports on localhost ===

    let mut node_a = make_node();
    let mut node_b = make_node();

    let transport_id_a = TransportId::new(1);
    let transport_id_b = TransportId::new(1);

    let udp_config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };

    let (packet_tx_a, packet_rx_a) = packet_channel(64);
    let (packet_tx_b, packet_rx_b) = packet_channel(64);

    let mut transport_a = UdpTransport::new(transport_id_a, None, udp_config.clone(), packet_tx_a);
    let mut transport_b = UdpTransport::new(transport_id_b, None, udp_config, packet_tx_b);

    transport_a.start_async().await.unwrap();
    transport_b.start_async().await.unwrap();

    let addr_b = transport_b.local_addr().unwrap();
    let remote_addr_b = TransportAddr::from_string(&addr_b.to_string());

    node_a
        .runtime
        .transports
        .insert(transport_id_a, TransportHandle::Udp(transport_a));
    node_b
        .runtime
        .transports
        .insert(transport_id_b, TransportHandle::Udp(transport_b));

    // Store packet_rx on nodes for run_rx_loop
    node_a.runtime.inlets.stage_packets(None, packet_rx_a);
    node_b.runtime.inlets.stage_packets(None, packet_rx_b);

    // Set node state to Running (transports need to be operational)
    node_a.supervisor.force(NodeState::Running);
    node_b.supervisor.force(NodeState::Running);

    // === Phase 1: Node A initiates handshake to Node B ===

    let peer_b_identity = PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full());
    let peer_b_node_addr = *peer_b_identity.node_addr();

    let link_id_a = node_a.allocate_link_id();

    let our_index_a_lease = node_a.peers.lease().unwrap();
    let our_index_a = fips_core::utils::index::SessionIndex::new(our_index_a_lease.index());
    node_a
        .seed_handshake(
            HandshakeSeed::outbound(link_id_a, peer_b_identity, 1000)
                .with_our_index(our_index_a_lease)
                .with_transport_id(transport_id_a)
                .with_source_addr(remote_addr_b.clone()),
        )
        .unwrap();
    let our_keypair_a = node_a.identity().keypair();
    let startup_epoch_a = node_a.startup_epoch();
    let noise_msg1 = node_a
        .peers
        .handshake_mut(&link_id_a)
        .unwrap()
        .start_handshake(our_keypair_a, startup_epoch_a, LegStamp::at(1000))
        .unwrap();

    let wire_msg1 = build_msg1(our_index_a, &noise_msg1);

    let link_a = Link::connectionless(
        link_id_a,
        transport_id_a,
        remote_addr_b.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node_a.peers.raw_links().raw().insert(link_id_a, link_a);
    node_a.plant_dial_at((transport_id_a, our_index_a.as_u32()), link_id_a, None);

    // Send msg1 from A to B over real UDP
    let transport = node_a.runtime.transports.get(&transport_id_a).unwrap();
    transport
        .send(&remote_addr_b, &wire_msg1)
        .await
        .expect("Failed to send msg1");

    // Small delay to ensure msg1 is received by B's transport
    tokio::time::sleep(Duration::from_millis(50)).await;

    // === Phase 2: Run Node B's rx loop (processes msg1, sends msg2) ===
    //
    // This is the key difference from test_two_node_handshake_udp:
    // instead of calling handle_msg1() directly, we run the full rx loop
    // which dispatches based on the common prefix phase field.

    tokio::select! {
        result = node_b.run_rx_loop() => {
            panic!("Node B rx loop exited unexpectedly: {:?}", result);
        }
        _ = tokio::time::sleep(Duration::from_millis(500)) => {
            // Timeout: rx loop processed available packets
        }
    }

    // Verify Node B promoted the inbound connection via rx loop dispatch
    let peer_a_node_addr =
        *PeerIdentity::from_pubkey_full(node_a.identity().pubkey_full()).node_addr();

    assert_eq!(
        node_b.peer_count(),
        1,
        "Node B should have 1 peer after rx loop processed msg1"
    );
    let peer_a_on_b = node_b
        .get_peer(&peer_a_node_addr)
        .expect("Node B should have peer A");
    assert!(
        peer_a_on_b.has_session(),
        "Peer A on B should have NoiseSession"
    );
    let our_index_b = peer_a_on_b.our_index().expect("B should have our_index");
    assert!(
        peer_a_on_b.their_index().is_some(),
        "B should have their_index"
    );
    assert!(
        node_b.peers.by_index().contains_key(&our_index_b.as_u32()),
        "Node B peers_by_index should be populated"
    );

    // === Phase 3: Run Node A's rx loop (processes msg2) ===
    //
    // msg2 was sent by Node B during its rx loop processing of msg1.
    // It arrived at A's UDP transport, which forwarded it to A's packet channel.

    tokio::select! {
        result = node_a.run_rx_loop() => {
            panic!("Node A rx loop exited unexpectedly: {:?}", result);
        }
        _ = tokio::time::sleep(Duration::from_millis(500)) => {
            // Timeout: rx loop processed msg2
        }
    }

    // Verify Node A promoted the outbound connection via rx loop dispatch
    assert_eq!(
        node_a.peer_count(),
        1,
        "Node A should have 1 peer after rx loop processed msg2"
    );
    let peer_b_on_a = node_a
        .get_peer(&peer_b_node_addr)
        .expect("Node A should have peer B");
    assert!(
        peer_b_on_a.has_session(),
        "Peer B on A should have NoiseSession"
    );
    assert_eq!(
        peer_b_on_a.our_index(),
        Some(our_index_a),
        "Peer B on A should have our_index matching what we allocated"
    );
    assert!(
        peer_b_on_a.their_index().is_some(),
        "A should know B's index"
    );
    assert!(
        node_a.peers.by_index().contains_key(&our_index_a.as_u32()),
        "Node A peers_by_index should be populated"
    );

    // Clean up transports
    for (_, t) in node_a.runtime.transports.iter_mut() {
        t.stop().await.ok();
    }
    for (_, t) in node_b.runtime.transports.iter_mut() {
        t.stop().await.ok();
    }
}

/// Integration test: simultaneous cross-connection (both nodes initiate).
///
/// Simulates the live scenario where both nodes have auto_connect to each other.
/// Both send msg1 simultaneously, creating a cross-connection that must be
/// resolved by the tie-breaker rule. Exercises the addr_to_link fix that allows
/// inbound msg1 when an outbound link to the same address already exists.
#[tokio::test]
async fn test_cross_connection_both_initiate() {
    use crate::config::UdpConfig;
    use crate::proto::fmp::wire::build_msg1;
    use crate::transport::udp::UdpTransport;
    use tokio::time::{Duration, timeout};

    // === Setup: Two nodes with UDP transports on localhost ===

    let mut node_a = make_node();
    let mut node_b = make_node();

    let transport_id_a = TransportId::new(1);
    let transport_id_b = TransportId::new(1);

    let udp_config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };

    let (packet_tx_a, mut packet_rx_a) = packet_channel(64);
    let (packet_tx_b, mut packet_rx_b) = packet_channel(64);

    let mut transport_a = UdpTransport::new(transport_id_a, None, udp_config.clone(), packet_tx_a);
    let mut transport_b = UdpTransport::new(transport_id_b, None, udp_config, packet_tx_b);

    transport_a.start_async().await.unwrap();
    transport_b.start_async().await.unwrap();

    let addr_a = transport_a.local_addr().unwrap();
    let addr_b = transport_b.local_addr().unwrap();
    let remote_addr_b = TransportAddr::from_string(&addr_b.to_string());
    let remote_addr_a = TransportAddr::from_string(&addr_a.to_string());

    node_a
        .runtime
        .transports
        .insert(transport_id_a, TransportHandle::Udp(transport_a));
    node_b
        .runtime
        .transports
        .insert(transport_id_b, TransportHandle::Udp(transport_b));

    // Peer identities (must use full key for ECDH parity)
    let peer_b_identity = PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full());
    let peer_b_node_addr = *peer_b_identity.node_addr();
    let peer_a_identity = PeerIdentity::from_pubkey_full(node_a.identity().pubkey_full());
    let peer_a_node_addr = *peer_a_identity.node_addr();

    // === Phase 1: Both nodes initiate handshakes (simulate auto_connect) ===

    // Node A initiates to Node B
    let link_id_a_out = node_a.allocate_link_id();
    let our_index_a_lease = node_a.peers.lease().unwrap();
    let our_index_a = fips_core::utils::index::SessionIndex::new(our_index_a_lease.index());
    node_a
        .seed_handshake(
            HandshakeSeed::outbound(link_id_a_out, peer_b_identity, 1000)
                .with_our_index(our_index_a_lease)
                .with_transport_id(transport_id_a)
                .with_source_addr(remote_addr_b.clone()),
        )
        .unwrap();
    let our_keypair_a = node_a.identity().keypair();
    let startup_epoch_a = node_a.startup_epoch();
    let noise_msg1_a = node_a
        .peers
        .handshake_mut(&link_id_a_out)
        .unwrap()
        .start_handshake(our_keypair_a, startup_epoch_a, LegStamp::at(1000))
        .unwrap();

    let wire_msg1_a = build_msg1(our_index_a, &noise_msg1_a);

    let link_a_out = Link::connectionless(
        link_id_a_out,
        transport_id_a,
        remote_addr_b.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node_a
        .peers
        .raw_links()
        .raw()
        .insert(link_id_a_out, link_a_out);
    node_a
        .peers
        .raw_links()
        .raw_index()
        .insert((transport_id_a, remote_addr_b.clone()), link_id_a_out);
    node_a.plant_dial_at((transport_id_a, our_index_a.as_u32()), link_id_a_out, None);

    // Node B initiates to Node A
    let link_id_b_out = node_b.allocate_link_id();
    let our_index_b_lease = node_b.peers.lease().unwrap();
    let our_index_b = fips_core::utils::index::SessionIndex::new(our_index_b_lease.index());
    node_b
        .seed_handshake(
            HandshakeSeed::outbound(link_id_b_out, peer_a_identity, 1000)
                .with_our_index(our_index_b_lease)
                .with_transport_id(transport_id_b)
                .with_source_addr(remote_addr_a.clone()),
        )
        .unwrap();
    let our_keypair_b = node_b.identity().keypair();
    let startup_epoch_b = node_b.startup_epoch();
    let noise_msg1_b = node_b
        .peers
        .handshake_mut(&link_id_b_out)
        .unwrap()
        .start_handshake(our_keypair_b, startup_epoch_b, LegStamp::at(1000))
        .unwrap();

    let wire_msg1_b = build_msg1(our_index_b, &noise_msg1_b);

    let link_b_out = Link::connectionless(
        link_id_b_out,
        transport_id_b,
        remote_addr_a.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node_b
        .peers
        .raw_links()
        .raw()
        .insert(link_id_b_out, link_b_out);
    node_b
        .peers
        .raw_links()
        .raw_index()
        .insert((transport_id_b, remote_addr_a.clone()), link_id_b_out);
    node_b.plant_dial_at((transport_id_b, our_index_b.as_u32()), link_id_b_out, None);

    // Both send msg1 over UDP
    let transport = node_a.runtime.transports.get(&transport_id_a).unwrap();
    transport
        .send(&remote_addr_b, &wire_msg1_a)
        .await
        .expect("A send msg1");

    let transport = node_b.runtime.transports.get(&transport_id_b).unwrap();
    transport
        .send(&remote_addr_a, &wire_msg1_b)
        .await
        .expect("B send msg1");

    // === Phase 2: Both nodes receive the other's msg1 ===
    // Before the fix, addr_to_link would reject these because outbound links
    // already exist for these addresses.

    // B receives A's msg1
    let packet_at_b = timeout(Duration::from_secs(1), packet_rx_b.recv())
        .await
        .expect("Timeout")
        .expect("Channel closed");
    node_b.handle_msg1(packet_at_b).await;

    // B should have promoted the inbound connection
    assert_eq!(
        node_b.peer_count(),
        1,
        "Node B should have 1 peer after processing A's msg1"
    );
    assert!(
        node_b.get_peer(&peer_a_node_addr).is_some(),
        "Node B should have peer A"
    );

    // A receives B's msg1
    let packet_at_a = timeout(Duration::from_secs(1), packet_rx_a.recv())
        .await
        .expect("Timeout")
        .expect("Channel closed");
    node_a.handle_msg1(packet_at_a).await;

    // A should have promoted the inbound connection
    assert_eq!(
        node_a.peer_count(),
        1,
        "Node A should have 1 peer after processing B's msg1"
    );
    assert!(
        node_a.get_peer(&peer_b_node_addr).is_some(),
        "Node A should have peer B"
    );

    // === Phase 3: Both nodes receive msg2 responses ===
    // The msg2 was sent during handle_msg1 processing. When handle_msg2
    // processes it, it will detect the cross-connection and resolve.

    // A receives B's msg2 (response to A's original msg1)
    let msg2_at_a = timeout(Duration::from_secs(1), packet_rx_a.recv())
        .await
        .expect("Timeout waiting for msg2 at A")
        .expect("Channel closed");
    node_a.handle_msg2(msg2_at_a).await;

    // B receives A's msg2 (response to B's original msg1)
    let msg2_at_b = timeout(Duration::from_secs(1), packet_rx_b.recv())
        .await
        .expect("Timeout waiting for msg2 at B")
        .expect("Channel closed");
    node_b.handle_msg2(msg2_at_b).await;

    // === Verification ===
    // Both nodes should have exactly 1 peer each after cross-connection resolution
    assert_eq!(
        node_a.peer_count(),
        1,
        "Node A should have exactly 1 peer after cross-connection"
    );
    assert_eq!(
        node_b.peer_count(),
        1,
        "Node B should have exactly 1 peer after cross-connection"
    );

    let peer_b_on_a = node_a
        .get_peer(&peer_b_node_addr)
        .expect("A should have peer B");
    let peer_a_on_b = node_b
        .get_peer(&peer_a_node_addr)
        .expect("B should have peer A");

    assert!(peer_b_on_a.has_session(), "Peer B on A should have session");
    assert!(peer_a_on_b.has_session(), "Peer A on B should have session");

    // The winner's swap retired its inbound session's index and bound the
    // outbound one; the loser freed its outbound index. Each node's index
    // map and allocator hold exactly the sessions its peer keeps.
    super::link_index_audit::audit(&node_a, "the cross-connection resolution at A");
    super::link_index_audit::audit(&node_b, "the cross-connection resolution at B");

    // Clean up transports
    for (_, t) in node_a.runtime.transports.iter_mut() {
        t.stop().await.ok();
    }
    for (_, t) in node_b.runtime.transports.iter_mut() {
        t.stop().await.ok();
    }
}

/// Test that stale handshake connections are cleaned up by check_timeouts().
///
/// Simulates the scenario where a node initiates a handshake to a peer that
/// isn't running. The outbound connection should be cleaned up after the
/// handshake timeout expires.
#[tokio::test]
async fn test_stale_connection_cleanup() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);

    let peer_identity = make_peer_identity();
    let remote_addr = TransportAddr::from_string("10.0.0.2:2121");

    // Create outbound connection with a timestamp far in the past
    let past_time_ms = 1000; // A very early timestamp
    let link_id = node.allocate_link_id();

    // Allocate session index and set transport info
    let our_lease = node.peers.lease().unwrap();
    let our_index = fips_core::utils::index::SessionIndex::new(our_lease.index());
    node.seed_handshake(
        HandshakeSeed::outbound(link_id, peer_identity, past_time_ms)
            .with_our_index(our_lease)
            .with_transport_id(transport_id)
            .with_source_addr(remote_addr.clone()),
    )
    .unwrap();
    let our_keypair = node.identity().keypair();
    let startup_epoch = node.startup_epoch();
    let _noise_msg1 = node
        .peers
        .handshake_mut(&link_id)
        .unwrap()
        .start_handshake(our_keypair, startup_epoch, Node::leg_stamp())
        .unwrap();

    // Set up all the state that initiate_peer_connection would create
    let link = Link::connectionless(
        link_id,
        transport_id,
        remote_addr.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node.peers.raw_links().raw().insert(link_id, link);
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, remote_addr.clone()), link_id);
    node.plant_dial_at((transport_id, our_index.as_u32()), link_id, None);

    // Verify state before timeout check
    assert_eq!(node.connection_count(), 1);
    assert_eq!(node.link_count(), 1);
    assert!(
        node.pending_outbound()
            .contains_key(&(transport_id, our_index.as_u32()))
    );
    assert_eq!(node.peers.indices().count(), 1);

    // The leg's last activity was its msg1, just now. Once the handshake
    // timeout has passed on the monotonic clock, the connection is cleaned
    // up: the dial's leg is reaped at the peers' timers, as a dial's is.
    let timeout_ms = node.config().node.rate_limit.handshake_timeout_secs * 1000;
    crate::time::advance(Duration::from_millis(timeout_ms + 1_000));
    node.drive_peer_timers(Node::interval_ms()).await;
    node.check_timeouts().await;

    // Verify everything was cleaned up
    assert_eq!(
        node.connection_count(),
        0,
        "Stale connection should be removed"
    );
    assert_eq!(node.link_count(), 0, "Stale link should be removed");
    assert!(
        !node
            .pending_outbound()
            .contains_key(&(transport_id, our_index.as_u32())),
        "pending_outbound should be cleaned up"
    );
    assert_eq!(
        node.peers.indices().count(),
        0,
        "Session index should be freed"
    );
    assert!(
        !node
            .peers
            .links()
            .index()
            .contains_key(&(transport_id, remote_addr)),
        "addr_to_link should be cleaned up"
    );
}

/// Test that failed connections are cleaned up by check_timeouts().
#[tokio::test]
async fn test_failed_connection_cleanup() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);

    let peer_identity = make_peer_identity();
    let remote_addr = TransportAddr::from_string("10.0.0.2:2121");

    // Create a connection and mark it failed (simulating a send failure)
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let link_id = node.allocate_link_id();

    let our_lease = node.peers.lease().unwrap();
    let our_index = fips_core::utils::index::SessionIndex::new(our_lease.index());
    node.seed_handshake(
        HandshakeSeed::outbound(link_id, peer_identity, now_ms)
            .with_our_index(our_lease)
            .with_transport_id(transport_id)
            .with_source_addr(remote_addr.clone()),
    )
    .unwrap();
    let our_keypair = node.identity().keypair();
    let startup_epoch = node.startup_epoch();
    let _noise_msg1 = node
        .peers
        .handshake_mut(&link_id)
        .unwrap()
        .start_handshake(our_keypair, startup_epoch, Node::leg_stamp())
        .unwrap();

    let link = Link::connectionless(
        link_id,
        transport_id,
        remote_addr.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node.peers.raw_links().raw().insert(link_id, link);
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, remote_addr.clone()), link_id);
    node.plant_dial_at((transport_id, our_index.as_u32()), link_id, None);

    // Simulate a stored-handshake send failure on the handshake's entry —
    // the failure carrier the stale-connection sweep reads.
    {
        let entry = node
            .peers
            .handshake_mut(&link_id)
            .expect("entry seeded by the handshake seeder");
        entry.fail();
        assert!(entry.is_failed());
    }

    assert_eq!(node.connection_count(), 1);

    // Failed connections should be cleaned up immediately regardless of age
    node.check_timeouts().await;

    assert_eq!(
        node.connection_count(),
        0,
        "Failed connection should be removed"
    );
    assert_eq!(node.link_count(), 0, "Failed link should be removed");
    assert_eq!(
        node.peers.indices().count(),
        0,
        "Session index should be freed"
    );
}

/// Test that msg1 bytes are stored on connection for resend.
#[tokio::test]
async fn test_msg1_stored_for_resend() {
    use crate::proto::fmp::wire::build_msg1;

    let mut node = make_node();
    let transport_id = TransportId::new(1);

    let peer_identity = make_peer_identity();
    let remote_addr = TransportAddr::from_string("10.0.0.2:2121");

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut conn = outbound_leg(peer_identity, now_ms);

    let our_lease = node.peers.lease().unwrap();
    let our_index = fips_core::utils::index::SessionIndex::new(our_lease.index());
    let our_keypair = node.identity().keypair();
    let noise_msg1 = conn
        .start_handshake(our_keypair, node.startup_epoch(), LegStamp::at(now_ms))
        .unwrap();
    let _ = conn.set_conn_our_index(our_lease);
    conn.set_conn_transport_id(transport_id);
    conn.set_conn_source_addr(remote_addr.clone());

    // Build wire msg1 and store it (as initiate_peer_connection does)
    let wire_msg1 = build_msg1(our_index, &noise_msg1);
    conn.set_conn_handshake_msg1(wire_msg1.clone());

    // Verify stored msg1 matches what was built
    assert_eq!(conn.conn_handshake_msg1().unwrap(), &wire_msg1);
}

/// Test that resend scheduling respects max_resends and backoff.
#[tokio::test]
async fn test_resend_scheduling() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);

    let peer_identity = make_peer_identity();
    let remote_addr = TransportAddr::from_string("10.0.0.2:2121");

    let now_ms = 100_000u64; // Use a fixed time for predictable testing
    let link_id = node.allocate_link_id();
    let mut conn = outbound_leg(peer_identity, now_ms);

    let our_lease = node.peers.lease().unwrap();
    let our_index = fips_core::utils::index::SessionIndex::new(our_lease.index());
    let our_keypair = node.identity().keypair();
    let noise_msg1 = conn
        .start_handshake(our_keypair, node.startup_epoch(), LegStamp::at(now_ms))
        .unwrap();
    conn.set_conn_source_addr(remote_addr.clone());

    // Store msg1 with first resend at now + 1000ms
    let wire_msg1 = crate::proto::fmp::wire::build_msg1(our_index, &noise_msg1);

    let link = Link::connectionless(
        link_id,
        transport_id,
        remote_addr.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node.peers.raw_links().raw().insert(link_id, link);
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, remote_addr.clone()), link_id);

    // The msg1-resend counter and its due time live on the dial's leg; the
    // handshake's entry carries the pending connection. Give its leg a
    // resend at now + 1000ms, mirroring what a real dial schedules.
    let mut machine =
        crate::peer::handshake::Handshake::new_outbound(peer_identity, LegStamp::at(now_ms));
    // The msg1 wire lives on the entry's carrier (the retransmit driver's
    // resend source), mirroring `prepare_outbound_msg1`.
    machine.set_conn_handshake_msg1(wire_msg1);
    let _ = machine.set_conn_our_index(our_lease);
    machine.set_conn_transport_id(transport_id);
    machine.set_leg(conn.take_leg().unwrap());
    node.peers.raw_handshakes().raw().insert(link_id, machine);
    node.plant_dial_at(
        (transport_id, our_index.as_u32()),
        link_id,
        Some(now_ms + 1000),
    );

    // Before the scheduled time the timer isn't due, so nothing fires.
    node.drive_peer_timers(now_ms + 500).await;
    assert_eq!(
        node.connection_resend_count(link_id),
        0,
        "No resend before scheduled time"
    );

    // At the scheduled time the timer is due, but no transport is registered so
    // the send fails. Record-on-success: the count does NOT advance (and the
    // connection is not marked failed) — a failed resend just retries next tick.
    node.drive_peer_timers(now_ms + 1000).await;
    assert_eq!(
        node.connection_resend_count(link_id),
        0,
        "Failed send records no resend"
    );
}

/// Test that the timer driver reaps an outbound dial whose handshake leg is
/// past its deadline: the settlement core's poll of the legs reaps it, and the
/// node tears the connection down as the old `check_timeouts` Teardown path
/// did.
#[tokio::test]
async fn test_handshake_timeout_drive() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let peer_identity = make_peer_identity();
    let remote_addr = TransportAddr::from_string("10.0.0.2:2121");

    let dial_ms = 1000u64;
    let link_id = node.allocate_link_id();
    let mut conn = outbound_leg(peer_identity, dial_ms);
    let our_lease = node.peers.lease().unwrap();
    let our_index = fips_core::utils::index::SessionIndex::new(our_lease.index());
    let our_keypair = node.identity().keypair();
    let _ = conn
        .start_handshake(our_keypair, node.startup_epoch(), LegStamp::at(dial_ms))
        .unwrap();
    conn.set_conn_source_addr(remote_addr.clone());

    let link = Link::connectionless(
        link_id,
        transport_id,
        remote_addr.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node.peers.raw_links().raw().insert(link_id, link);
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, remote_addr.clone()), link_id);

    // The dial's entry, carrying the pending connection, with its dial's
    // leg due to time out at dial + 30s.
    let mut machine =
        crate::peer::handshake::Handshake::new_outbound(peer_identity, LegStamp::at(dial_ms));
    let _ = machine.set_conn_our_index(our_lease);
    machine.set_conn_transport_id(transport_id);
    machine.set_leg(conn.take_leg().unwrap());
    node.peers.raw_handshakes().raw().insert(link_id, machine);
    node.plant_dial_at((transport_id, our_index.as_u32()), link_id, None);

    assert_eq!(node.connection_count(), 1);

    // Well past dial + 30s: the timer is due and the leg is idle-timed-out.
    node.drive_peer_timers(dial_ms + 100_000).await;

    assert_eq!(
        node.connection_count(),
        0,
        "Timed-out leg reaped by the timer drive"
    );
    assert_eq!(node.peers.indices().count(), 0, "Session index freed");
    assert!(
        !node.peers.handshakes().contains_key(&link_id),
        "Handshake entry dropped with the reaped connection"
    );
    assert!(
        node.leg(link_id).is_none(),
        "Timer store dropped with the reaped connection"
    );
}

/// Test that msg2 is stored on the handshake entry's carrier for responder resend.
#[test]
fn test_msg2_stored_on_connection() {
    let mut machine = crate::peer::handshake::Handshake::new_inbound(LegStamp::at(1000));

    assert!(machine.conn_handshake_msg2().is_none());

    let msg2_bytes = vec![0x01, 0x02, 0x03, 0x04];
    machine.set_conn_handshake_msg2(msg2_bytes.clone());

    assert_eq!(machine.conn_handshake_msg2().unwrap(), &msg2_bytes);
}

/// Test that duplicate msg2 is silently dropped when pending_outbound is already cleared.
#[tokio::test]
async fn test_duplicate_msg2_dropped() {
    use crate::proto::fmp::wire::build_msg2;
    use crate::transport::ReceivedPacket;

    let mut node = make_node();
    let transport_id = TransportId::new(1);

    // No pending_outbound entry — simulate post-promotion state
    let receiver_idx = SessionIndex::new(42);
    let sender_idx = SessionIndex::new(99);

    // Build a fake msg2 packet
    let fake_noise_msg2 = vec![0u8; 57]; // Noise IK msg2 is 57 bytes (33 ephem + 24 encrypted epoch)
    let wire_msg2 = build_msg2(sender_idx, receiver_idx, &fake_noise_msg2);

    let packet = ReceivedPacket {
        transport_id,
        remote_addr: TransportAddr::from_string("10.0.0.2:2121"),
        data: wire_msg2,
        timestamp_ms: 1000,
    };

    // Should silently drop — no pending_outbound for this index
    node.handle_msg2(packet).await;
    // No panic, no state change — that's the test
    assert_eq!(node.connection_count(), 0);
    assert_eq!(node.peer_count(), 0);
}

/// `should_admit_msg1` admits when no transport is registered for the id.
/// (No gate to apply — the caller's other checks decide the outcome.)
///
/// This node is also the discriminator for the extraction of
/// `is_established_link_msg1`: with no transport registered the
/// `accept_connections` fallback admits, so the two predicates disagree
/// here and nowhere else. An extraction that dragged the fallback into
/// `is_established_link_msg1` fails the second assertion.
#[test]
fn test_should_admit_msg1_no_transport() {
    let node = make_node();
    let addr = TransportAddr::from_string("10.0.0.2:2121");
    assert!(node.should_admit_msg1(TransportId::new(1), &addr));
    assert!(
        !node.is_established_link_msg1(TransportId::new(1), &addr),
        "the accept_connections fallback must not be part of the \
         established-link predicate"
    );
}

/// `should_admit_msg1` rejects a fresh msg1 (no addr_to_link entry) when
/// the transport has accept_connections=false. Behavior unchanged from
/// before the carve-out.
#[tokio::test]
async fn test_should_admit_msg1_rejects_fresh_when_accept_off() {
    use crate::config::TcpConfig;
    use crate::transport::tcp::TcpTransport;

    let mut node = make_node();
    let transport_id = TransportId::new(1);

    // bind_addr=None → accept_connections() == false
    let cfg = TcpConfig {
        bind_addr: None,
        ..Default::default()
    };
    let (tx, _rx) = packet_channel(64);
    let tcp = TcpTransport::new(transport_id, None, cfg, tx);
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Tcp(tcp));

    let addr = TransportAddr::from_string("10.0.0.2:2121");
    assert!(!node.should_admit_msg1(transport_id, &addr));
}

/// Regression test: `should_admit_msg1` admits rekey/restart
/// msg1 from a peer with an existing link even when the transport has
/// accept_connections=false. Without this, the dual-init tie-breaker
/// deadlocks (the larger-NodeAddr side drops the winner's rekey msg1).
#[tokio::test]
async fn test_should_admit_msg1_admits_rekey_when_accept_off() {
    use crate::config::TcpConfig;
    use crate::transport::tcp::TcpTransport;

    let mut node = make_node();
    let transport_id = TransportId::new(1);

    let cfg = TcpConfig {
        bind_addr: None,
        ..Default::default()
    };
    let (tx, _rx) = packet_channel(64);
    let tcp = TcpTransport::new(transport_id, None, cfg, tx);
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Tcp(tcp));

    let addr = TransportAddr::from_string("10.0.0.2:2121");

    // Pre-populate addr_to_link as if a session were established for this
    // peer on this transport (rekey msg1 will arrive against this entry).
    let link_id = node.allocate_link_id();
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, addr.clone()), link_id);
    node.resync();

    assert!(node.should_admit_msg1(transport_id, &addr));
}

/// Same regression coverage as the TCP test above, but exercising the
/// UDP transport's new `accept_connections` config field (introduced
/// alongside the `outbound_only` mode). Proves the Node-level gate's
/// addr_to_link carve-out is transport-agnostic and that the new UDP
/// config knob is wired correctly through the Transport trait.
#[tokio::test]
async fn test_should_admit_msg1_admits_rekey_when_udp_accept_off() {
    use crate::config::UdpConfig;
    use crate::transport::udp::UdpTransport;

    let mut node = make_node();
    let transport_id = TransportId::new(1);

    let cfg = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        accept_connections: Some(false),
        ..Default::default()
    };
    let (tx, _rx) = packet_channel(64);
    let udp = UdpTransport::new(transport_id, None, cfg, tx);
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(udp));

    let addr = TransportAddr::from_string("10.0.0.2:2121");

    // Fresh msg1 (no addr_to_link entry) is rejected by the gate when
    // the transport refuses inbound.
    assert!(!node.should_admit_msg1(transport_id, &addr));

    // Pre-populate addr_to_link as if a session were established. The
    // rekey carve-out admits the msg1 even though the transport still
    // says accept_connections() == false.
    let link_id = node.allocate_link_id();
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, addr.clone()), link_id);
    node.resync();

    assert!(node.should_admit_msg1(transport_id, &addr));
}

/// Regression test for the udp.outbound_only rekey loop observed in
/// production 2026-04-30 (parallel to the rekey/restart admission case
/// above).
///
/// Production scenario: node A runs `udp.outbound_only=true` with peer
/// B configured by hostname (`node-b.example.net:2121`).
/// `initiate_connection` populates `addr_to_link` with the literal
/// hostname-form `TransportAddr`. B's later rekey msg1 arrives at
/// A with a numeric source addr (the kernel always reports
/// `SocketAddr` in numeric form via `recvfrom`), so the `addr_to_link`
/// lookup misses, the gate falls through to `accept_connections()`
/// (false in outbound_only mode), and rejects. Result: dual-init
/// tie-breaker stalls because the loser side never produces msg2.
///
/// The carve-out predicate must also consult peer state by source
/// address: `current_addr()` is updated from inbound encrypted-frame
/// source addrs (`dataplane/encrypted.rs`), so an established peer can
/// be matched even when the addr_to_link key is hostname-form and the
/// incoming addr is numeric.
#[tokio::test]
async fn test_should_admit_msg1_admits_rekey_when_addr_form_differs() {
    use crate::config::UdpConfig;
    use crate::peer::ActivePeer;
    use crate::transport::udp::UdpTransport;

    let mut node = make_node();
    let transport_id = TransportId::new(1);

    // outbound_only mode forces accept_connections() to false.
    let cfg = UdpConfig {
        outbound_only: Some(true),
        ..Default::default()
    };
    let (tx, _rx) = packet_channel(64);
    let udp = UdpTransport::new(transport_id, None, cfg, tx);
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(udp));

    // Simulate initiate_connection's effect when peer config carries a
    // hostname: addr_to_link is populated with hostname-form, not
    // numeric-form.
    let hostname_addr = TransportAddr::from_string("node-b.example.net:2121");
    let link_id = node.allocate_link_id();
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, hostname_addr.clone()), link_id);

    // Promote a peer at the hostname's resolved numeric form
    // (current_addr is set from the SocketAddr in udp_receive_loop).
    let peer_full = crate::Identity::generate();
    let peer_identity = PeerIdentity::from_pubkey(peer_full.pubkey());
    let peer_node_addr = *peer_identity.node_addr();
    let mut peer = ActivePeer::new(peer_identity, link_id, 1000);
    let numeric_addr = TransportAddr::from_string("100.64.0.5:2121");
    peer.set_current_addr(transport_id, numeric_addr.clone());
    node.peers.raw().insert(peer_node_addr, peer);
    node.resync();

    // Sanity: legacy carve-out still works for the hostname-form lookup.
    assert!(node.should_admit_msg1(transport_id, &hostname_addr));

    // The bug: incoming rekey msg1 arrives with numeric source addr.
    // Without the additional carve-out, this is rejected (addr_to_link
    // miss → accept_connections() false → drop).
    assert!(
        node.should_admit_msg1(transport_id, &numeric_addr),
        "rekey msg1 from established peer must be admitted even when \
         addr_to_link is keyed by a different addr-form (hostname vs \
         numeric); the carve-out must consult peer current_addr"
    );

    // Negative: a stranger at a different numeric addr is still rejected
    // (no peer there, no addr_to_link entry, falls to accept_connections).
    let stranger_addr = TransportAddr::from_string("198.51.100.1:2121");
    assert!(
        !node.should_admit_msg1(transport_id, &stranger_addr),
        "fresh msg1 from unknown source must still be rejected"
    );

    // The same two predicates read directly: both addr-forms of the
    // established peer are established links, the stranger is not.
    assert!(node.is_established_link_msg1(transport_id, &hostname_addr));
    assert!(node.is_established_link_msg1(transport_id, &numeric_addr));
    assert!(!node.is_established_link_msg1(transport_id, &stranger_addr));
}

// ============================================================================
// Frame-length validation at the dispatch point
// ============================================================================

/// The link's original pair's address, as `seed_completed_connection` gives
/// it: a frame that fails to authenticate counts only on a path of the link.
const ORIGINAL: &str = "127.0.0.1:5000";

/// Build a promoted peer and return the node, the peer's address, and the
/// session index inbound frames must name to reach it.
///
/// `handle_encrypted_frame` looks a frame up by `receiver_idx` in
/// `peers.by_index`, so a frame carrying this index reaches the decrypt and,
/// from the link's original pair, bumps the peer's failure counter. That
/// counter is how the tests below tell "the frame reached its handler" apart
/// from "the frame was dropped before the dispatch": an unknown session is
/// dropped silently and counts nothing.
fn node_with_promoted_peer(transport_id: TransportId) -> (Node, NodeAddr, SessionIndex) {
    let mut node = make_node();
    let link_id = LinkId::new(1);
    let identity = seed_completed_connection(&mut node, link_id, transport_id, 1_000);
    let node_addr = *identity.node_addr();
    node.install_handshake(link_id, identity, 2_000).unwrap();
    let our_index = node
        .get_peer(&node_addr)
        .and_then(|p| p.our_index())
        .expect("promoted peer must have our_index");
    (node, node_addr, our_index)
}

/// A well-formed established frame carrying 40 bytes of inner plaintext.
///
/// 16-byte header + 40 + 16-byte tag = 72 bytes on the wire, declaring 40.
/// The ciphertext is filler: these tests are about the length check, and
/// every one of them stops before or at the AEAD.
fn established_frame_declaring_40(receiver_idx: SessionIndex) -> Vec<u8> {
    use crate::proto::fmp::wire::{build_encrypted, build_established_header};
    use fips_core::noise::TAG_SIZE;

    let header = build_established_header(receiver_idx, 0, 0, 40);
    build_encrypted(&header, &[0u8; 40 + TAG_SIZE])
}

#[tokio::test]
async fn an_established_frame_whose_declared_payload_len_disagrees_with_its_length_is_dropped() {
    let transport_id = TransportId::new(1);
    let (mut node, node_addr, our_index) = node_with_promoted_peer(transport_id);

    let mut frame = established_frame_declaring_40(our_index);
    // Bytes 2-3 are the little-endian payload_len. 68 is what a validator
    // written to the field's looser description would compute for this frame
    // (72 on the wire minus the 4-byte common prefix), so it is both a wrong
    // value and the specific wrong value worth naming.
    frame[2..4].copy_from_slice(&68u16.to_le_bytes());

    node.process_packet(ReceivedPacket::new(
        transport_id,
        TransportAddr::from_string(ORIGINAL),
        frame,
    ))
    .await;

    assert_eq!(
        node.stats().transport.payload_len_mismatch,
        1,
        "the frame must be counted as a framing drop"
    );
    assert_eq!(
        node.get_peer(&node_addr)
            .expect("peer must survive a dropped frame")
            .consecutive_decrypt_failures(),
        0,
        "the frame must be dropped before the phase dispatch, so the \
         encrypted-frame handler never sees it"
    );
}

#[tokio::test]
async fn an_established_frame_with_a_correct_payload_len_is_not_dropped() {
    let transport_id = TransportId::new(1);
    let (mut node, node_addr, our_index) = node_with_promoted_peer(transport_id);

    let frame = established_frame_declaring_40(our_index);

    node.process_packet(ReceivedPacket::new(
        transport_id,
        TransportAddr::from_string(ORIGINAL),
        frame,
    ))
    .await;

    assert_eq!(
        node.stats().transport.payload_len_mismatch,
        0,
        "a frame whose header agrees with its length must not be dropped"
    );
    assert_eq!(
        node.get_peer(&node_addr)
            .expect("peer must survive a failed decrypt below the threshold")
            .consecutive_decrypt_failures(),
        1,
        "the frame must reach the encrypted-frame handler, where the filler \
         ciphertext fails the AEAD tag"
    );
}

#[tokio::test]
async fn a_msg1_with_a_correct_payload_len_is_not_dropped() {
    use crate::proto::fmp::wire::build_msg1;

    let mut node = make_node();
    let transport_id = TransportId::new(1);

    // A real-shaped msg1 with filler Noise bytes: `build_msg1` writes the
    // only payload_len the msg1 arm accepts, and the handshake fails one
    // step later at the DH, which is the observable that it got there.
    let frame = build_msg1(SessionIndex::new(1), &[0u8; 106]);

    node.process_packet(ReceivedPacket::new(
        transport_id,
        TransportAddr::from_string("127.0.0.1:2121"),
        frame,
    ))
    .await;

    assert_eq!(
        node.stats().transport.payload_len_mismatch,
        0,
        "a msg1 built by the encoder must not be dropped by the length check"
    );
    assert_eq!(
        node.stats().handshake.bad_state,
        1,
        "the msg1 must reach handle_msg1, which rejects the filler Noise \
         payload at the DH"
    );
}

// ============================================================================
// Identity confirmation after the DH (the address-keyed msg1 carve-out)
// ============================================================================

/// A node whose only transport refuses fresh inbound handshakes, paired with
/// a second started UDP socket standing in for the far end.
///
/// Returns the node, the far end's address, the far end's receive channel,
/// and the far end's transport, which the caller must keep alive for its
/// receive loop to go on running.
///
/// Both transports are started on purpose. A msg2 the node decides to send
/// then really leaves it and really arrives on the returned channel, which is
/// what makes "no msg2 was sent" an observation about the confirmation rather
/// than a property of the fixture: on an unstarted transport every send
/// fails, and the send-failure arm records the same reject the confirmation
/// records, so the two worlds would be indistinguishable.
async fn node_refusing_inbound(
    transport_id: TransportId,
) -> (
    Node,
    TransportAddr,
    crate::transport::PacketRx,
    crate::transport::udp::UdpTransport,
) {
    use crate::config::UdpConfig;
    use crate::transport::udp::UdpTransport;

    let mut node = make_node();

    let refusing = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        accept_connections: Some(false),
        ..Default::default()
    };
    let (tx, _rx) = packet_channel(64);
    let mut udp = UdpTransport::new(transport_id, None, refusing, tx);
    udp.start_async().await.expect("node transport must bind");
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(udp));

    let far_end_config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let (far_tx, far_rx) = packet_channel(64);
    let mut far_end = UdpTransport::new(TransportId::new(200), None, far_end_config, far_tx);
    far_end.start_async().await.expect("far end must bind");
    let far_addr = TransportAddr::from_string(
        &far_end
            .local_addr()
            .expect("a started transport has a local address")
            .to_string(),
    );

    (node, far_addr, far_rx, far_end)
}

/// A real, cryptographically valid msg1 from `initiator` addressed to
/// `responder`'s static key.
///
/// It has to be valid under our static, or `receive_handshake_init` refuses
/// it for the wrong reason and the test passes without ever reaching the
/// confirmation.
fn genuine_msg1(initiator: &Node, responder: &Node) -> Vec<u8> {
    use crate::proto::fmp::wire::build_msg1;

    let responder_identity = PeerIdentity::from_pubkey_full(responder.identity().pubkey_full());
    let mut machine = outbound_leg(responder_identity, 1_000);
    let noise_msg1 = machine
        .start_handshake(
            initiator.identity().keypair(),
            initiator.startup_epoch(),
            LegStamp::at(1_000),
        )
        .expect("the initiator side of a real msg1 must build");
    build_msg1(SessionIndex::new(7), &noise_msg1)
}

/// The node address a `Node`'s own identity presents to its peers.
fn node_addr_of(node: &Node) -> NodeAddr {
    *PeerIdentity::from_pubkey_full(node.identity().pubkey_full()).node_addr()
}

/// The FMP phase byte of a packet, for telling a msg1 from a msg2 on the wire.
fn wire_phase(data: &[u8]) -> Option<u8> {
    crate::proto::fmp::wire::CommonPrefix::parse(data).map(|p| p.phase)
}

/// Assert that nothing arrives on `rx` within a window long enough for a
/// localhost datagram to have been delivered had one been sent.
async fn assert_nothing_sent(rx: &mut crate::transport::PacketRx, why: &str) {
    let arrival = tokio::time::timeout(std::time::Duration::from_millis(250), rx.recv()).await;
    assert!(arrival.is_err(), "{}", why);
}

#[tokio::test]
async fn a_msg1_spoofed_from_an_established_peers_address_is_dropped_after_the_dh_reveals_a_different_identity()
 {
    use crate::peer::ActivePeer;

    let transport_id = TransportId::new(1);
    let (mut node, victim_addr, mut far_rx, _far_end) = node_refusing_inbound(transport_id).await;

    // The victim: a promoted peer at the address the spoofed msg1 will be
    // sourced from, so the carve-out admits the msg1 past the refusing gate.
    let victim = make_node();
    let victim_identity = PeerIdentity::from_pubkey_full(victim.identity().pubkey_full());
    let victim_node_addr = *victim_identity.node_addr();
    let victim_link = node.allocate_link_id();
    let mut victim_peer = ActivePeer::new(victim_identity, victim_link, 1_000);
    victim_peer.set_current_addr(transport_id, victim_addr.clone());
    node.peers.raw().insert(victim_node_addr, victim_peer);
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, victim_addr.clone()), victim_link);

    // The off-path party: a genuine msg1 under our static, built with a
    // different identity's keypair, sourced from the victim's address.
    let attacker = make_node();
    let attacker_node_addr = node_addr_of(&attacker);
    let wire_msg1 = genuine_msg1(&attacker, &node);

    let bad_state_before = node.stats().handshake.bad_state;
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        victim_addr.clone(),
        wire_msg1,
        2_000,
    ))
    .await;

    assert!(
        node.get_peer(&attacker_node_addr).is_none(),
        "the identity the DH revealed does not own the address the waiver \
         matched, so it must not become a peer"
    );
    assert_eq!(
        node.peer_count(),
        1,
        "only the victim may remain a peer after the spoofed msg1"
    );
    assert_eq!(
        node.connection_count(),
        0,
        "the rejected msg1 must leave no connection behind"
    );
    assert_eq!(
        node.link_count(),
        0,
        "the rejected msg1 must leave no link behind"
    );
    assert_eq!(
        node.stats().handshake.bad_state - bad_state_before,
        1,
        "the drop must be counted"
    );
    assert_nothing_sent(
        &mut far_rx,
        "no msg2 may reach the victim's address: the responder answers only \
         after the confirmation, and this msg1 must not get that far",
    )
    .await;
}

#[tokio::test]
async fn a_msg1_admitted_by_a_link_no_identity_owns_is_dropped_after_the_dh() {
    let transport_id = TransportId::new(1);
    let (mut node, source_addr, mut far_rx, _far_end) = node_refusing_inbound(transport_id).await;

    // The fixture `test_should_admit_msg1_admits_rekey_when_accept_off` uses:
    // a reverse-address entry with no peer and no connection behind it. It is
    // enough to waive the refusing gate, and it attributes the address to
    // nobody.
    let link_id = node.allocate_link_id();
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, source_addr.clone()), link_id);
    node.resync();

    assert!(
        node.should_admit_msg1(transport_id, &source_addr),
        "the fixture must exercise the carve-out, not the gate"
    );

    let initiator = make_node();
    let initiator_node_addr = node_addr_of(&initiator);
    let wire_msg1 = genuine_msg1(&initiator, &node);

    let bad_state_before = node.stats().handshake.bad_state;
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        source_addr.clone(),
        wire_msg1,
        2_000,
    ))
    .await;

    assert!(
        node.get_peer(&initiator_node_addr).is_none(),
        "a msg1 the waiver could attribute to no identity must not promote \
         the identity the DH revealed"
    );
    assert_eq!(node.peer_count(), 0, "no peer may be created");
    assert_eq!(
        node.connection_count(),
        0,
        "the rejected msg1 must leave no connection behind"
    );
    assert_eq!(
        node.link_count(),
        0,
        "the rejected msg1 must leave no link behind"
    );
    assert_eq!(
        node.stats().handshake.bad_state - bad_state_before,
        1,
        "the drop must be counted"
    );
    assert_nothing_sent(
        &mut far_rx,
        "no msg2 may leave the node for an address no identity owns",
    )
    .await;
}

#[tokio::test]
async fn a_msg1_from_a_link_whose_dial_expects_this_identity_is_admitted() {
    let transport_id = TransportId::new(1);
    let (mut node, peer_addr, mut far_rx, _far_end) = node_refusing_inbound(transport_id).await;

    // UDP is connectionless, so `initiate_connection` runs `start_handshake`
    // in the same synchronous stretch: the reverse-address entry and the
    // connection carrying the dialled identity land together, and the
    // classifier can attribute the address. Do not substitute a
    // connection-oriented transport here; that arm defers `start_handshake`
    // and is the window the next test is about.
    let peer = make_node();
    let peer_identity = PeerIdentity::from_pubkey_full(peer.identity().pubkey_full());
    node.initiate_connection(transport_id, peer_addr.clone(), peer_identity)
        .await
        .expect("the dial must register the link and the connection");

    // Our own dial's msg1 went out first; drain it so the assertion below is
    // about the answer to the crossing msg1.
    let ours = tokio::time::timeout(std::time::Duration::from_secs(1), far_rx.recv())
        .await
        .expect("our dial's msg1 must arrive")
        .expect("the far end's channel must be open");
    assert_eq!(
        wire_phase(&ours.data),
        Some(crate::proto::fmp::wire::PHASE_MSG1),
        "the dial's own packet is a msg1"
    );

    let bad_state_before = node.stats().handshake.bad_state;
    let wire_msg1 = genuine_msg1(&peer, &node);
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        peer_addr.clone(),
        wire_msg1,
        2_000,
    ))
    .await;

    let answer = tokio::time::timeout(std::time::Duration::from_secs(1), far_rx.recv())
        .await
        .expect("the crossing msg1 must be answered")
        .expect("the far end's channel must be open");
    assert_eq!(
        wire_phase(&answer.data),
        Some(crate::proto::fmp::wire::PHASE_MSG2),
        "a simultaneous open with the peer we dialled must still be answered"
    );
    assert_eq!(
        node.stats().handshake.bad_state - bad_state_before,
        0,
        "a crossing msg1 from the identity the dial expects must not be \
         rejected"
    );
}

#[tokio::test]
async fn a_crossing_msg1_in_the_connection_oriented_dial_window_is_rejected() {
    use crate::config::TcpConfig;
    use crate::transport::tcp::TcpTransport;

    let mut node = make_node();
    let transport_id = TransportId::new(1);

    // bind_addr=None makes accept_connections() false, the idiom
    // `test_should_admit_msg1_rejects_fresh_when_accept_off` uses.
    let cfg = TcpConfig {
        bind_addr: None,
        ..Default::default()
    };
    let (tx, _rx) = packet_channel(64);
    let tcp = TcpTransport::new(transport_id, None, cfg, tx);
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Tcp(tcp));

    let peer = make_node();
    let peer_identity = PeerIdentity::from_pubkey_full(peer.identity().pubkey_full());
    let addr = TransportAddr::from_string("10.0.0.2:2121");

    // The state `initiate_connection`'s connection-oriented arm leaves behind
    // while the transport connect is outstanding: a link, a reverse-address
    // entry, a pending connect, and no connection yet. Built directly rather
    // than by driving a connect, which would need a reachable peer.
    let link_id = node.allocate_link_id();
    let link = Link::new(
        link_id,
        transport_id,
        addr.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node.peers.raw_links().raw().insert(link_id, link);
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, addr.clone()), link_id);
    node.peers.connect_out(PendingConnect {
        link_id,
        transport_id,
        remote_addr: addr.clone(),
        peer_identity,
        origin: crate::peer::handshake::DialOrigin::Addressed,
    });

    let bad_state_before = node.stats().handshake.bad_state;
    let wire_msg1 = genuine_msg1(&peer, &node);
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        addr.clone(),
        wire_msg1,
        2_000,
    ))
    .await;

    // This is the assertion that separates the two worlds, and it is the one
    // to read first when the test reds. After the change the reject returns
    // above every registry mutation, so the dial's own entry is untouched.
    // Without it, `handle_msg1` allocates a fresh link id, writes it over
    // this entry, and then removes the entry outright when the msg2 send
    // fails on the unstarted transport.
    assert_eq!(
        node.peers
            .links()
            .index()
            .get(&(transport_id, addr.clone())),
        Some(&link_id),
        "the dial's reverse-address entry must still name the dial's own link"
    );
    // The remaining three state the shape of the outcome. They hold either
    // way for this fixture, whose unstarted TCP transport cannot send, so
    // they are not what makes this test able to fail.
    assert_eq!(node.peer_count(), 0, "no peer may be created");
    assert_eq!(node.connection_count(), 0, "no connection may be created");
    assert_eq!(
        node.stats().handshake.bad_state - bad_state_before,
        1,
        "the drop must be counted"
    );
}

#[tokio::test]
async fn msg1_waiver_classifies_all_three_outcomes() {
    use crate::config::UdpConfig;
    use crate::node::handlers::handshake::Msg1Waiver;
    use crate::peer::ActivePeer;
    use crate::transport::udp::UdpTransport;

    let mut node = make_node();

    // A registered accepting transport, not an unregistered id, so the
    // NotNeeded assertion exercises the `accept_connections()` limb of the
    // guard rather than its absent-transport fallback.
    let accepting_id = TransportId::new(1);
    let (accept_tx, _accept_rx) = packet_channel(64);
    let accepting = UdpTransport::new(
        accepting_id,
        None,
        UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            accept_connections: Some(true),
            ..Default::default()
        },
        accept_tx,
    );
    node.runtime
        .transports
        .insert(accepting_id, TransportHandle::Udp(accepting));

    let refusing_id = TransportId::new(2);
    let (refuse_tx, _refuse_rx) = packet_channel(64);
    let refusing = UdpTransport::new(
        refusing_id,
        None,
        UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            accept_connections: Some(false),
            ..Default::default()
        },
        refuse_tx,
    );
    node.runtime
        .transports
        .insert(refusing_id, TransportHandle::Udp(refusing));

    let classify = |node: &Node, transport_id: TransportId, addr: &TransportAddr| {
        node.msg1_waiver(
            node.is_established_link_msg1(transport_id, addr),
            transport_id,
            addr,
        )
    };

    // NotNeeded: the gate would have admitted this msg1 anyway, so nothing
    // was waived and there is nothing to confirm.
    let fresh = TransportAddr::from_string("10.0.0.2:2121");
    assert_eq!(
        classify(&node, accepting_id, &fresh),
        Msg1Waiver::NotNeeded,
        "an accepting transport waives nothing"
    );

    // Unattributed: the carve-out admits on a bare reverse-address entry
    // that names neither a promoted peer nor a carrier.
    let bare = TransportAddr::from_string("10.0.0.3:2121");
    let bare_link = node.allocate_link_id();
    node.peers
        .raw_links()
        .raw_index()
        .insert((refusing_id, bare.clone()), bare_link);
    node.resync();
    assert_eq!(
        classify(&node, refusing_id, &bare),
        Msg1Waiver::Unattributed,
        "a link no identity owns must fail closed"
    );

    // Expect, by promoted peer. `ActivePeer::new` sets neither transport_id
    // nor current_addr, so this peer is reached through the reverse-address
    // entry that names its link.
    let promoted_addr = TransportAddr::from_string("10.0.0.4:2121");
    let promoted_link = node.allocate_link_id();
    let promoted = make_peer_identity();
    let promoted_node_addr = *promoted.node_addr();
    node.peers.raw().insert(
        promoted_node_addr,
        ActivePeer::new(promoted, promoted_link, 1_000),
    );
    node.peers
        .raw_links()
        .raw_index()
        .insert((refusing_id, promoted_addr.clone()), promoted_link);
    node.resync();
    assert_eq!(
        classify(&node, refusing_id, &promoted_addr),
        Msg1Waiver::Expect(promoted_node_addr),
        "an address whose link a promoted peer owns is attributed to that peer"
    );

    // Expect, by carrier: a link with no promoted peer yet, whose connection
    // carries the identity the dial expects.
    let carrier_addr = TransportAddr::from_string("10.0.0.5:2121");
    let carrier_link = node.allocate_link_id();
    let dialled = make_peer_identity();
    let dialled_node_addr = *dialled.node_addr();
    node.seed_handshake(HandshakeSeed::outbound(carrier_link, dialled, 1_000))
        .unwrap();
    node.peers
        .raw_links()
        .raw_index()
        .insert((refusing_id, carrier_addr.clone()), carrier_link);
    node.resync();
    assert_eq!(
        classify(&node, refusing_id, &carrier_addr),
        Msg1Waiver::Expect(dialled_node_addr),
        "an address whose link carries a dialled identity is attributed to it"
    );
}

#[tokio::test]
async fn a_stale_reverse_address_entry_does_not_hide_a_peer_reachable_by_address() {
    use crate::config::UdpConfig;
    use crate::node::handlers::handshake::Msg1Waiver;
    use crate::peer::ActivePeer;
    use crate::transport::udp::UdpTransport;

    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let (tx, _rx) = packet_channel(64);
    let udp = UdpTransport::new(
        transport_id,
        None,
        UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            accept_connections: Some(false),
            ..Default::default()
        },
        tx,
    );
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(udp));

    // A live peer whose current_addr is the numeric form inbound packets
    // carry, which is the second predicate's whole reason for existing.
    let numeric = TransportAddr::from_string("100.64.0.5:2121");
    let peer_link = node.allocate_link_id();
    let peer_identity = make_peer_identity();
    let peer_node_addr = *peer_identity.node_addr();
    let mut peer = ActivePeer::new(peer_identity, peer_link, 1_000);
    peer.set_current_addr(transport_id, numeric.clone());
    node.peers.raw().insert(peer_node_addr, peer);

    // A reverse-address entry at that same numeric address naming a link
    // that no longer exists. `remove_link` clears the reverse lookup only
    // under the key it rebuilds from the removed link's own remote address,
    // so an entry inserted for that link under a second address form outlives
    // it, and link ids are never reused.
    let dead_link = node.allocate_link_id();
    assert_ne!(
        dead_link, peer_link,
        "the stale entry names a different link"
    );
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, numeric.clone()), dead_link);
    node.resync();

    assert_eq!(
        node.msg1_waiver(
            node.is_established_link_msg1(transport_id, &numeric),
            transport_id,
            &numeric
        ),
        Msg1Waiver::Expect(peer_node_addr),
        "the stale entry must not hide the peer the address scan finds: \
         classifying this Unattributed would reject the peer's rekey msg1 \
         after the DH, and would go on rejecting it, because the reject \
         returns above the insert that would overwrite the stale entry"
    );
}

// ===== Epoch-restart dampening =====
//
// An epoch-mismatch msg1 is authentic, because the epoch travels inside the
// AEAD, but it is replayable: a captured one stays valid forever and
// accepting it destroys a working peering. Two receiver-local conditions
// gate the teardown, and each of the first two cases below breaks one of
// them.

/// Install a peering for `initiator` that carries an epoch its genuine msg1
/// does not, and that has gone `idle_secs` without authenticated inbound
/// traffic. Returns the link the peering is bound to.
fn install_peering_at_a_different_epoch(
    node: &mut Node,
    initiator: &Node,
    transport_id: TransportId,
    source_addr: &TransportAddr,
    idle_secs: u64,
) -> LinkId {
    let identity = PeerIdentity::from_pubkey_full(initiator.identity().pubkey_full());
    let node_addr = *identity.node_addr();
    let link_id = node.allocate_link_id();
    let authenticated_at = Node::now_ms().saturating_sub(idle_secs * 1000);
    let mut peer = keyed_peer(node, initiator.identity(), link_id, authenticated_at);
    peer.test_backdate_promoted(Duration::from_secs(idle_secs));
    peer.test_backdate_heard(Duration::from_secs(idle_secs));
    peer.set_current_addr(transport_id, source_addr.clone());
    // Anything but the epoch the initiator's msg1 carries, so the msg1 reads
    // as a restart.
    peer.set_remote_epoch(Some([0xAA; 8]));
    node.peers.raw().insert(node_addr, peer);
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, source_addr.clone()), link_id);
    link_id
}

/// A peering long enough past its last authenticated inbound frame that the
/// liveness gate does not hold the restart back.
const IDLE_SECS: u64 = 60;

#[tokio::test]
async fn an_epoch_mismatch_msg1_against_a_live_peering_leaves_it_intact() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let source_addr = TransportAddr::from_string("127.0.0.1:41001");

    // The peering is carrying authenticated traffic: it decrypted a frame a
    // moment ago. Under replay that is always the case, because the genuine
    // peer is heartbeating.
    let peer_link =
        install_peering_at_a_different_epoch(&mut node, &initiator, transport_id, &source_addr, 0);

    let bad_state_before = node.stats().handshake.bad_state;
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        source_addr.clone(),
        genuine_msg1(&initiator, &node),
        Node::now_ms(),
    ))
    .await;

    let peer = node
        .get_peer(&initiator_addr)
        .expect("a live peering must survive an epoch-mismatch msg1");
    assert_eq!(
        peer.link_id(),
        peer_link,
        "the peering must be the one that was already established, not a \
         replacement promoted from the msg1"
    );
    assert_eq!(
        peer.remote_epoch(),
        Some([0xAA; 8]),
        "the stored epoch must not have moved to the one the msg1 carried"
    );
    assert_eq!(
        node.connection_count(),
        0,
        "the dropped msg1 must leave no connection behind"
    );
    assert_eq!(
        node.stats().handshake.bad_state - bad_state_before,
        1,
        "the drop must be counted"
    );
}

#[tokio::test]
async fn a_second_epoch_change_inside_the_dampening_interval_leaves_the_peering_intact() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let source_addr = TransportAddr::from_string("127.0.0.1:41002");

    // First epoch change: the peering is genuinely idle, so it is accepted
    // into a leg beside the peering, and the leg's first frame replaces the
    // peering and stamps the dampener.
    let first_link = install_peering_at_a_different_epoch(
        &mut node,
        &initiator,
        transport_id,
        &source_addr,
        IDLE_SECS,
    );
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        source_addr.clone(),
        genuine_msg1(&initiator, &node),
        Node::now_ms(),
    ))
    .await;
    assert!(
        prove_leg(&mut node, &initiator_addr).await,
        "precondition: the first epoch change is held as a leg"
    );
    let promoted = node
        .get_peer(&initiator_addr)
        .expect("the first epoch change must be accepted");
    assert_ne!(
        promoted.link_id(),
        first_link,
        "the first epoch change's first frame must have replaced the peering"
    );

    // The peer moves epoch again straight away. Nothing about the second
    // msg1 is distinguishable from the first, which is why the interval,
    // not the message, has to be what refuses it.
    let second_link = install_peering_at_a_different_epoch(
        &mut node,
        &initiator,
        transport_id,
        &source_addr,
        IDLE_SECS,
    );

    let bad_state_before = node.stats().handshake.bad_state;
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        source_addr.clone(),
        genuine_msg1(&initiator, &node),
        Node::now_ms(),
    ))
    .await;

    let peer = node
        .get_peer(&initiator_addr)
        .expect("a second epoch change inside the interval must not tear the peering down");
    assert_eq!(
        peer.link_id(),
        second_link,
        "the peering must be the one that was already established"
    );
    assert_eq!(
        peer.remote_epoch(),
        Some([0xAA; 8]),
        "the stored epoch must not have moved to the one the msg1 carried"
    );
    assert_eq!(
        node.connection_count(),
        0,
        "the dropped msg1 must leave no connection behind"
    );
    assert_eq!(
        node.stats().handshake.bad_state - bad_state_before,
        1,
        "the drop must be counted"
    );
}

/// A REFUSED epoch-mismatch msg1 must not slide the dampening window.
///
/// The stamp is written on acceptance only. If it were written on every
/// sighting, a sender replaying a captured msg1 faster than the interval would
/// hold the window open indefinitely and a genuinely restarting peer could
/// never re-peer — the refusal would become the denial of service it exists to
/// prevent. The 15s interval is far longer than a test can wait, so this pins
/// the ordering directly: after an accepted change stamps the dampener,
/// repeated refused msg1s must leave that stamp byte-identical.
///
/// Discriminator: stamping the dampener at a refusal as well, in the
/// settlement core's `Gates::gate`, reds this.
#[tokio::test]
async fn a_refused_epoch_change_does_not_slide_the_dampening_window() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let source_addr = TransportAddr::from_string("127.0.0.1:41009");

    // Accepted change, held as a leg until its first frame, which stamps
    // the dampener.
    install_peering_at_a_different_epoch(
        &mut node,
        &initiator,
        transport_id,
        &source_addr,
        IDLE_SECS,
    );
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        source_addr.clone(),
        genuine_msg1(&initiator, &node),
        Node::now_ms(),
    ))
    .await;
    assert_eq!(
        node.restart_dampener_stamp(&initiator_addr),
        None,
        "precondition: the epoch change's msg1 alone stamps nothing"
    );
    assert!(
        prove_leg(&mut node, &initiator_addr).await,
        "precondition: the epoch change is held as a leg"
    );
    let stamped = node
        .restart_dampener_stamp(&initiator_addr)
        .expect("an accepted epoch change's first frame must stamp the dampener");

    // Sustained replay: every one of these is refused by the dampener, so
    // none opens a leg.
    for _ in 0..5 {
        install_peering_at_a_different_epoch(
            &mut node,
            &initiator,
            transport_id,
            &source_addr,
            IDLE_SECS,
        );
        node.handle_msg1(ReceivedPacket::with_timestamp(
            transport_id,
            source_addr.clone(),
            genuine_msg1(&initiator, &node),
            Node::now_ms(),
        ))
        .await;
        assert!(
            !prove_leg(&mut node, &initiator_addr).await,
            "precondition: a refused epoch change opens no leg"
        );
    }

    assert_eq!(
        node.restart_dampener_stamp(&initiator_addr),
        Some(stamped),
        "a refused epoch change must not restamp the dampener; if it does, a \
         sustained replay holds the window open and starves a real restart"
    );
}

/// Healthy path, and NOT discriminating: this passes with or without the
/// gates. It is here so that tightening either one, or a bug that stamps the
/// dampener on a refusal, reds the suite instead of silently refusing every
/// genuine restart.
#[tokio::test]
async fn a_first_epoch_change_against_a_silent_peering_still_restarts_it() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let source_addr = TransportAddr::from_string("127.0.0.1:41003");

    let stale_link = install_peering_at_a_different_epoch(
        &mut node,
        &initiator,
        transport_id,
        &source_addr,
        IDLE_SECS,
    );

    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        source_addr.clone(),
        genuine_msg1(&initiator, &node),
        Node::now_ms(),
    ))
    .await;
    assert_eq!(
        node.get_peer(&initiator_addr).map(|p| p.link_id()),
        Some(stale_link),
        "precondition: the restart is held beside the stale peering until its first frame"
    );
    assert!(
        prove_leg(&mut node, &initiator_addr).await,
        "precondition: the restart is held as a leg"
    );

    let peer = node
        .get_peer(&initiator_addr)
        .expect("a restart with no prior epoch change must be promoted at its first frame");
    assert_ne!(
        peer.link_id(),
        stale_link,
        "the stale peering must have been torn down and replaced"
    );
    assert_eq!(
        peer.remote_epoch(),
        Some(initiator.startup_epoch()),
        "the replacement must carry the epoch the msg1 announced"
    );
}

/// The restart dampener measures on the node's monotonic clock: once that
/// clock has moved past the restart interval since an accepted restart, a
/// second epoch change is accepted too. A dampener left on the raw clock
/// would still see the first restart as moments old and refuse the second.
#[tokio::test]
async fn a_second_epoch_restart_past_the_interval_on_the_node_clock_is_accepted() {
    // The restart interval, the restart gates' `Params::interval`, plus a second.
    const PAST_THE_INTERVAL: Duration = Duration::from_secs(15 + 1);

    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let source_addr = TransportAddr::from_string("127.0.0.1:41010");

    // Each round installs a peering at an epoch the genuine msg1 does not
    // carry, idle past the liveness gate, then moves the node's clock past
    // the interval, so only the dampener can refuse the restart.
    for round in 1..=2 {
        let installed = install_peering_at_a_different_epoch(
            &mut node,
            &initiator,
            transport_id,
            &source_addr,
            IDLE_SECS,
        );
        crate::time::advance(PAST_THE_INTERVAL);
        node.handle_msg1(ReceivedPacket::with_timestamp(
            transport_id,
            source_addr.clone(),
            genuine_msg1(&initiator, &node),
            Node::now_ms(),
        ))
        .await;
        assert!(
            prove_leg(&mut node, &initiator_addr).await,
            "restart {round} must be accepted into a leg; none pending means \
             it was refused, the second one by a dampener that did not see \
             the node's clock move past the interval"
        );

        let peer = node
            .get_peer(&initiator_addr)
            .expect("an accepted restart promotes a peering");
        assert_ne!(
            peer.link_id(),
            installed,
            "restart {round} must replace the peering; the installed one \
             still standing means it was refused, the second one by a \
             dampener that did not see the node's clock move past the interval"
        );
        assert!(
            node.restart_dampener_stamp(&initiator_addr).is_some(),
            "restart {round}'s first frame must stamp the dampener"
        );
    }
}

/// The restart dampener's window on the node's monotonic clock, from inside:
/// a restart accepted at `t` stamps the dampener, so a second epoch change at
/// `t + 12 s` is refused, by the dampener and not by a floor, since the
/// peering it would tear down is idle past both, and a third at `t + 16 s`,
/// past the interval, is accepted.
#[tokio::test]
async fn a_second_epoch_restart_inside_the_interval_on_the_node_clock_is_refused_by_the_dampener_and_a_third_past_it_is_accepted()
 {
    // The refusal line of a restart msg1.
    const REFUSED: &str = "Epoch mismatch inside the peering's restart interval, dropping msg1";

    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let source_addr = TransportAddr::from_string("127.0.0.1:41012");

    // Each restart meets a peering installed at an epoch the genuine msg1
    // does not carry, idle past the liveness gate, so only the dampener can
    // refuse it.
    let installed = install_peering_at_a_different_epoch(
        &mut node,
        &initiator,
        transport_id,
        &source_addr,
        IDLE_SECS,
    );
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        source_addr.clone(),
        genuine_msg1(&initiator, &node),
        Node::now_ms(),
    ))
    .await;
    assert!(
        prove_leg(&mut node, &initiator_addr).await,
        "precondition: the first restart is held as a leg"
    );
    assert!(
        node.get_peer(&initiator_addr)
            .is_some_and(|p| p.link_id() != installed)
            && node.restart_dampener_stamp(&initiator_addr).is_some(),
        "precondition: the first restart's first frame replaces the peering and stamps the dampener"
    );

    crate::time::advance(Duration::from_secs(12));
    let installed = install_peering_at_a_different_epoch(
        &mut node,
        &initiator,
        transport_id,
        &source_addr,
        IDLE_SECS,
    );
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        source_addr.clone(),
        genuine_msg1(&initiator, &node),
        Node::now_ms(),
    ))
    .await;
    drop(guard);
    assert!(
        node.get_peer(&initiator_addr)
            .is_some_and(|p| p.link_id() == installed)
            && node.peers.redials().of(&initiator_addr).is_none(),
        "defect: a restart 12 s after an accepted one, inside the dampener's \
         interval on the node's clock, was held as a leg or tore down the peering"
    );
    let line = logs.line(REFUSED);
    assert_eq!(
        line.as_deref()
            .and_then(|l| crate::testutil::log_field(l, "reason")),
        Some("\"dampened\""),
        "precondition: the dampener refused the second restart, not a floor: {line:?}"
    );

    crate::time::advance(Duration::from_secs(4));
    let installed = install_peering_at_a_different_epoch(
        &mut node,
        &initiator,
        transport_id,
        &source_addr,
        IDLE_SECS,
    );
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        source_addr.clone(),
        genuine_msg1(&initiator, &node),
        Node::now_ms(),
    ))
    .await;
    assert!(
        prove_leg(&mut node, &initiator_addr).await,
        "the third restart, 16 s after the first and past the interval, must be held as a leg"
    );
    assert!(
        node.get_peer(&initiator_addr)
            .is_some_and(|p| p.link_id() != installed),
        "the third restart, 16 s after the first and past the interval, must replace the peering at its first frame"
    );
}

/// A transient send failure during msg2 leaves the half-built link alone.
///
/// The interface under the transport is absent or mid-rebind, and the binder
/// is already working to bring it back. Tearing the link down here meant the
/// initiator's msg1 resend had nothing to land on, and — worse — recorded
/// `HandshakeReject::BadState`, a counter whose whole meaning is "the remote
/// sent something invalid". A local interface flap is not the remote's fault,
/// and an operator reading that counter would conclude it was.
///
/// Nothing leaks by staying: an initiator that never resends leaves a stale
/// connection, which `check_timeouts` reaps at `handshake_timeout_secs` like
/// any other abandoned handshake.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_transient_msg2_failure_keeps_the_link_for_the_retry() {
    use crate::config::EthernetConfig;
    use crate::proto::fmp::wire::build_msg1;
    use crate::transport::TransportHandle;
    use crate::transport::ethernet::EthernetTransport;

    let mut node_b = make_node();
    let node_a = make_node();
    let transport_id = TransportId::new(1);
    node_b.supervisor.force(NodeState::Running);

    // An interface no host has, so every send off this transport reports
    // `InterfaceUnavailable` — the real error, from the real code path,
    // rather than a stub that merely returns something transient.
    let config = EthernetConfig {
        interface: "fips-absent-x0".to_string(),
        ethertype: None,
        mtu: None,
        recv_buf_size: None,
        send_buf_size: None,
        listen: Some(true),
        announce: Some(false),
        auto_connect: None,
        accept_connections: Some(true),
        beacon_interval_secs: None,
        optional: Some(true),
        role: crate::config::TransportRole::default(),
    };
    let (tx, _rx) = crate::transport::packet_channel(8);
    let mut eth = EthernetTransport::new(transport_id, Some("lab".into()), config, tx);
    eth.start_async()
        .await
        .expect("an absent interface is not a start failure");
    node_b
        .runtime
        .transports
        .insert(transport_id, TransportHandle::Ethernet(eth));

    let rejects_before = node_b.stats().handshake.snapshot().bad_state;

    let peer_b_identity = PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full());
    let mut conn_a = outbound_leg(peer_b_identity, 1000);
    let noise_msg1 = conn_a
        .start_handshake(
            node_a.identity().keypair(),
            node_a.startup_epoch(),
            LegStamp::at(1000),
        )
        .unwrap();
    let wire_msg1 = build_msg1(SessionIndex::new(7), &noise_msg1);
    let packet = ReceivedPacket::with_timestamp(
        transport_id,
        TransportAddr::from_string("aa:bb:cc:dd:ee:ff"),
        wire_msg1,
        1000,
    );

    node_b.handle_msg1(packet).await;

    assert_eq!(
        node_b.link_count(),
        1,
        "the link must survive a transport that is merely between interfaces"
    );
    assert_eq!(
        node_b.stats().handshake.snapshot().bad_state,
        rejects_before,
        "a local interface flap must not be recorded as the peer's misbehaviour"
    );
}

/// A transient msg2 failure on the RESTART path leaves the fresh leg pending.
///
/// The epoch-mismatch restart arm holds the restart as a leg beside the stale
/// peering, which only a frame under the leg replaces, and sends msg2 for the
/// leg. When the interface under the transport is absent, that send is
/// deferred rather than failed, so the handshake's entry stays registered
/// with its handshake pending and the stale peering stands: a third outcome
/// beside a sent and a failed leg.
///
/// It also pins the deferral's own contract on this arm: the half-built link
/// survives for the initiator's msg1 resend, and a local interface flap is not
/// charged to the peer as `HandshakeReject::BadState`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_transient_msg2_failure_on_the_restart_path_leaves_the_fresh_leg_pending() {
    use crate::config::EthernetConfig;
    use crate::transport::TransportHandle;
    use crate::transport::ethernet::EthernetTransport;

    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let source_addr = TransportAddr::from_string("aa:bb:cc:dd:ee:ff");
    node.supervisor.force(NodeState::Running);

    // An interface no host has, so every send off this transport reports
    // `InterfaceUnavailable` — the real error from the real code path.
    let config = EthernetConfig {
        interface: "fips-absent-x0".to_string(),
        ethertype: None,
        mtu: None,
        recv_buf_size: None,
        send_buf_size: None,
        listen: Some(true),
        announce: Some(false),
        auto_connect: None,
        accept_connections: Some(true),
        beacon_interval_secs: None,
        optional: Some(true),
        role: crate::config::TransportRole::default(),
    };
    let (tx, _rx) = crate::transport::packet_channel(8);
    let mut eth = EthernetTransport::new(transport_id, Some("lab".into()), config, tx);
    eth.start_async()
        .await
        .expect("an absent interface is not a start failure");
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Ethernet(eth));

    let stale_link = install_peering_at_a_different_epoch(
        &mut node,
        &initiator,
        transport_id,
        &source_addr,
        IDLE_SECS,
    );
    let rejects_before = node.stats().handshake.snapshot().bad_state;

    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        source_addr.clone(),
        genuine_msg1(&initiator, &node),
        Node::now_ms(),
    ))
    .await;

    let fresh_link = node
        .peers
        .links()
        .index()
        .get(&(transport_id, source_addr.clone()))
        .copied()
        .expect("the fresh leg's reverse map entry must survive the deferral");
    assert_ne!(
        fresh_link, stale_link,
        "the restart's leg must have its own link beside the stale one"
    );
    assert!(
        node.peers
            .handshakes()
            .get(&fresh_link)
            .is_some_and(|e| e.leg().is_some() && e.shown_state() == "received_msg1"),
        "a deferred msg2 must leave the entry pending, not promoted and not gone"
    );
    assert_eq!(
        node.get_peer(&initiator_addr).map(|p| p.link_id()),
        Some(stale_link),
        "no promotion can have happened: the restart is held as a leg beside \
         the stale peering, which no frame under the leg has replaced"
    );
    assert_eq!(
        node.stats().handshake.snapshot().bad_state,
        rejects_before,
        "a local interface flap must not be recorded as the peer's misbehaviour"
    );
}

/// Link messages to a peer whose encrypt worker has exited are still sent,
/// sealed on the main loop with the counter the worker path reserved.
#[cfg(unix)]
mod dead_encrypt_worker {
    use super::*;
    use crate::config::UdpConfig;
    use crate::node::encrypt_worker::EncryptWorkerPool;
    use crate::node::tests::pool_with_dead_worker_for;
    use crate::node::worker_set::TestWorker;
    use crate::proto::fmp::wire::{EncryptedHeader, build_msg1};
    use crate::transport::ReceivedPacket;
    use crate::transport::udp::UdpTransport;
    use tokio::time::{Duration, timeout};

    /// Two nodes on real UDP sockets with an established link from A to B.
    struct Pair {
        node_a: Node,
        node_b: Node,
        packet_rx_b: crate::transport::PacketRx,
        peer_a: NodeAddr,
        peer_b: NodeAddr,
        addr_b: std::net::SocketAddr,
    }

    async fn linked_pair() -> Pair {
        let mut node_a = make_node();
        let mut node_b = make_node();
        let tid = TransportId::new(1);
        let udp_config = UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            mtu: Some(1280),
            ..Default::default()
        };
        let (packet_tx_a, mut packet_rx_a) = packet_channel(64);
        let (packet_tx_b, mut packet_rx_b) = packet_channel(64);
        let mut transport_a = UdpTransport::new(tid, None, udp_config.clone(), packet_tx_a);
        let mut transport_b = UdpTransport::new(tid, None, udp_config, packet_tx_b);
        transport_a.start_async().await.unwrap();
        transport_b.start_async().await.unwrap();
        let addr_b = transport_b.local_addr().unwrap();
        let remote_addr_b = TransportAddr::from_string(&addr_b.to_string());
        node_a
            .runtime
            .transports
            .insert(tid, TransportHandle::Udp(transport_a));
        node_b
            .runtime
            .transports
            .insert(tid, TransportHandle::Udp(transport_b));

        let peer_b_identity = PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full());
        let peer_b = *peer_b_identity.node_addr();
        let peer_a = *PeerIdentity::from_pubkey_full(node_a.identity().pubkey_full()).node_addr();
        let link_id = node_a.allocate_link_id();
        let our_lease = node_a.peers.lease().unwrap();
        let our_index = fips_core::utils::index::SessionIndex::new(our_lease.index());
        node_a
            .seed_handshake(
                HandshakeSeed::outbound(link_id, peer_b_identity, 1000)
                    .with_our_index(our_lease)
                    .with_transport_id(tid)
                    .with_source_addr(remote_addr_b.clone()),
            )
            .unwrap();
        let keypair = node_a.identity().keypair();
        let epoch = node_a.startup_epoch();
        let msg1 = node_a
            .peers
            .handshake_mut(&link_id)
            .unwrap()
            .start_handshake(keypair, epoch, LegStamp::at(1000))
            .unwrap();
        node_a.peers.raw_links().raw().insert(
            link_id,
            Link::connectionless(
                link_id,
                tid,
                remote_addr_b.clone(),
                LinkDirection::Outbound,
                Duration::from_millis(100),
            ),
        );
        node_a.plant_dial_at((tid, our_index.as_u32()), link_id, None);
        node_a
            .runtime
            .transports
            .get(&tid)
            .unwrap()
            .send(&remote_addr_b, &build_msg1(our_index, &msg1))
            .await
            .expect("send msg1");

        let msg1 = next_packet(&mut packet_rx_b).await;
        node_b.handle_msg1(msg1).await;
        let msg2 = next_packet(&mut packet_rx_a).await;
        node_a.handle_msg2(msg2).await;
        assert!(node_a.get_peer(&peer_b).is_some(), "A promoted B");
        assert!(node_b.get_peer(&peer_a).is_some(), "B promoted A");

        Pair {
            node_a,
            node_b,
            packet_rx_b,
            peer_a,
            peer_b,
            addr_b,
        }
    }

    async fn next_packet(rx: &mut crate::transport::PacketRx) -> ReceivedPacket {
        timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("no packet within the bound")
            .expect("packet channel closed")
    }

    /// Send one link message from A to B through `pool` and have B process
    /// it. Returns (the frame's FMP counter, A's send counter before the
    /// send, A's packets-sent delta, B's packets-received delta, encrypt
    /// WARN lines).
    async fn send_through(
        pair: &mut Pair,
        pool: &EncryptWorkerPool,
    ) -> (u64, u64, u64, u64, Vec<String>) {
        // Let B take whatever A sent on promotion before measuring.
        while let Ok(Some(packet)) =
            timeout(Duration::from_millis(100), pair.packet_rx_b.recv()).await
        {
            pair.node_b.handle_encrypted_frame(packet).await;
        }
        pair.node_a.runtime.pools.set_encrypt(Some(pool.clone()));
        let peer = pair.node_a.get_peer(&pair.peer_b).unwrap();
        let counter_before = peer.noise_session().unwrap().current_send_counter();
        let sent_before = peer.link_stats().packets_sent;
        let recv_before = pair
            .node_b
            .get_peer(&pair.peer_a)
            .unwrap()
            .link_stats()
            .packets_recv;

        let (logs, guard) = crate::testutil::capture_logs_scoped();
        pair.node_a
            .send_encrypted_link_message(&pair.peer_b, b"\x10dead worker test")
            .await
            .expect("link message send");
        drop(guard);

        let packet = next_packet(&mut pair.packet_rx_b).await;
        let frame_counter = EncryptedHeader::parse(&packet.data)
            .expect("an established frame")
            .counter;
        pair.node_b.handle_encrypted_frame(packet).await;

        let sent = pair
            .node_a
            .get_peer(&pair.peer_b)
            .unwrap()
            .link_stats()
            .packets_sent
            - sent_before;
        let recv = pair
            .node_b
            .get_peer(&pair.peer_a)
            .unwrap()
            .link_stats()
            .packets_recv
            - recv_before;
        let warnings = logs
            .warnings()
            .into_iter()
            .filter(|line| line.contains("pool=\"encrypt\""))
            .collect();
        (frame_counter, counter_before, sent, recv, warnings)
    }

    #[tokio::test]
    async fn a_link_message_for_a_dead_workers_peer_is_still_sent() {
        let mut pair = linked_pair().await;
        let pool = pool_with_dead_worker_for(pair.addr_b);
        let (frame_counter, counter_before, sent, recv, warnings) =
            send_through(&mut pair, &pool).await;

        assert_eq!(recv, 1, "B did not authenticate the frame");
        assert_eq!(
            frame_counter, counter_before,
            "the frame must carry the counter reserved for it, not a fresh one"
        );
        assert_eq!(sent, 1, "A counted the packet other than once");
        assert_eq!(pool.liveness().refused_dispatches(), 1);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
    }

    #[tokio::test]
    async fn a_link_message_through_live_workers_is_sent_by_the_worker() {
        let mut pair = linked_pair().await;
        let pool = EncryptWorkerPool::for_test(vec![TestWorker::Run, TestWorker::Run]);
        let (frame_counter, counter_before, sent, recv, warnings) =
            send_through(&mut pair, &pool).await;

        assert_eq!(recv, 1, "B did not authenticate the frame");
        assert_eq!(frame_counter, counter_before);
        assert_eq!(sent, 1);
        assert_eq!(pool.liveness().refused_dispatches(), 0);
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}

// ============================================================================
// A replayed msg1 from a sender with no peering here
// ============================================================================
//
// A msg1 authenticates its sender's static key but carries nothing fresh, so
// a captured copy, replayed while the sender has no peering at this node,
// promotes the sender on whatever link the copy arrived on. These tests drive
// that through `handle_msg1` with two genuine msg1s built from the same
// initiator: the first stands for a capture replayed from the attacker's
// address, the second for the initiator's own fresh dial from its real one.

/// The address a replayed capture is sourced from: a link the replayer holds.
fn replayer_addr() -> TransportAddr {
    TransportAddr::from_string("127.0.0.1:41101")
}

/// The genuine initiator's own address.
fn genuine_addr() -> TransportAddr {
    TransportAddr::from_string("127.0.0.1:41102")
}

/// Advance the test clock past the age at which an unheard peering may be
/// replaced, as between a replay and a msg1 that arrives that long after it.
fn advance_past_unheard_age() {
    crate::time::advance(Duration::from_millis(
        crate::node::handlers::handshake::UNHEARD_PEERING_MIN_AGE_MS + 500,
    ));
}

/// Deliver a fresh genuine msg1 from `initiator` to `node` from `addr` on
/// `transport_id`, stamped `at_ms`. Each call builds a new msg1, so two calls
/// stand for two distinct captures.
async fn deliver_msg1(
    node: &mut Node,
    initiator: &Node,
    transport_id: TransportId,
    addr: &TransportAddr,
    at_ms: u64,
) {
    let msg1 = genuine_msg1(initiator, node);
    node.handle_msg1(ReceivedPacket::with_timestamp(
        transport_id,
        addr.clone(),
        msg1,
        at_ms,
    ))
    .await;
}

#[tokio::test]
async fn a_genuine_msg1_replaces_a_phantom_promoted_by_a_replay() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    // The capture, replayed while the initiator is not peered here.
    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &replayer_addr(),
        Node::now_ms(),
    )
    .await;
    assert_eq!(
        node.get_peer(&initiator_addr)
            .and_then(|p| p.current_addr().cloned()),
        Some(replayer_addr()),
        "the replay must have promoted a peer on the replayer's address, or \
         this test is not exercising the replay"
    );
    advance_past_unheard_age();

    // The initiator dials from its own address with a fresh msg1. Nothing
    // has been heard from the phantom: no frame authenticated on its session.
    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &genuine_addr(),
        Node::now_ms(),
    )
    .await;

    assert_eq!(
        node.get_peer(&initiator_addr)
            .and_then(|p| p.current_addr().cloned()),
        Some(genuine_addr()),
        "the initiator's own msg1 must replace a peering promoted from a \
         replay that has never carried an authenticated frame; instead the \
         peering stays on the replayer's address"
    );
}

#[tokio::test]
async fn two_replayed_msg1s_do_not_stamp_the_restart_dampener() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    // First capture, replayed long enough ago that the phantom it promoted
    // has gone past the restart interval with nothing heard on it (it is
    // reaped only at the 30 s link-dead check).
    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &replayer_addr(),
        Node::now_ms(),
    )
    .await;
    node.get_peer_mut(&initiator_addr)
        .expect("the first replay must have promoted a phantom")
        .test_backdate_promoted(Duration::from_secs(IDLE_SECS));

    // Second, distinct capture from another address the replayer holds. It
    // replaces the first phantom, which was never heard from.
    let second_replayer = TransportAddr::from_string("127.0.0.1:41103");
    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &second_replayer,
        Node::now_ms(),
    )
    .await;
    assert_eq!(
        node.get_peer(&initiator_addr)
            .and_then(|p| p.current_addr().cloned()),
        Some(second_replayer.clone()),
        "the second replay must have replaced the first phantom, or this test \
         is not exercising the dampener stamp"
    );

    assert_eq!(
        node.restart_dampener_stamp(&initiator_addr),
        None,
        "tearing down a peering that was never heard from must not stamp the \
         restart dampener: two replays would then refuse the initiator's own \
         msg1 for the whole interval"
    );

    advance_past_unheard_age();
    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &genuine_addr(),
        Node::now_ms(),
    )
    .await;
    assert_eq!(
        node.get_peer(&initiator_addr)
            .and_then(|p| p.current_addr().cloned()),
        Some(genuine_addr()),
        "the initiator's own msg1 must be promoted after two replays"
    );
}

#[tokio::test]
async fn find_next_hop_does_not_return_a_phantom() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &replayer_addr(),
        Node::now_ms(),
    )
    .await;
    assert!(
        node.get_peer(&initiator_addr).is_some(),
        "the replay must have promoted a phantom"
    );

    let next_hop = node
        .find_next_hop(&initiator_addr)
        .and_then(|p| p.current_addr().cloned());
    assert_eq!(
        next_hop, None,
        "traffic for the initiator must not be routed to a peering promoted \
         from a replay that has never carried an authenticated frame"
    );
}

// ============================================================================
// What counts as hearing from a peering, and the memory of used captures
// ============================================================================
//
// A responder promotion is evidence of nothing until the peer's first
// authenticated frame, so the genuine peer's own msg1 can replace a phantom.
// What bounds that churn is a per-peer memory of the ephemerals that promoted
// an unheard peering in the last 15 s.

/// `msg1` with the sender index in its header changed. The index lies
/// outside Noise, so the copy authenticates exactly as the original does,
/// while its whole-message digest no longer matches the original's.
fn with_sender_idx(msg1: &[u8], sender_idx: u32) -> Vec<u8> {
    let mut copy = msg1.to_vec();
    copy[4..8].copy_from_slice(&sender_idx.to_le_bytes());
    copy
}

/// The link of `node`'s peering with `peer`, if it holds one.
fn peering_link(node: &Node, peer: &NodeAddr) -> Option<LinkId> {
    node.get_peer(peer).map(|p| p.link_id())
}

/// Deliver `msg1` to `node` from `addr` at `at_ms`, and report whether it
/// promoted a new peering for `peer`.
async fn promotes(
    node: &mut Node,
    peer: &NodeAddr,
    addr: &TransportAddr,
    msg1: Vec<u8>,
    at_ms: u64,
) -> bool {
    let before = peering_link(node, peer);
    node.handle_msg1(ReceivedPacket::with_timestamp(
        TransportId::new(1),
        addr.clone(),
        msg1,
        at_ms,
    ))
    .await;
    let after = peering_link(node, peer);
    after.is_some() && after != before
}

/// A msg1 at another epoch against a peering silent past the interval, as
/// a replay is, is held as a leg beside the peering: the peering stays as
/// it was, heard, and the dampener unstamped, until a frame authenticates
/// under the leg, which no replay sends. At such a frame the leg replaces
/// the peering, and since the peering it ends had been heard, the dampener
/// is stamped then.
#[tokio::test]
async fn a_replayed_msg1_against_a_silent_peer_leaves_it_and_its_dampener_until_a_frame_under_its_leg()
 {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    // A peering silent past the interval, at another epoch: the replay is
    // accepted as a restart, into a leg.
    let stale_link = install_peering_at_a_different_epoch(
        &mut node,
        &initiator,
        transport_id,
        &genuine_addr(),
        IDLE_SECS,
    );
    assert!(
        node.get_peer(&initiator_addr).is_some_and(|p| p.is_heard()),
        "precondition: the silent peering had been heard from"
    );
    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &replayer_addr(),
        Node::now_ms(),
    )
    .await;

    let peer = node
        .get_peer(&initiator_addr)
        .expect("the silent peering must stand");
    assert!(
        peer.link_id() == stale_link && peer.is_heard(),
        "defect: a msg1 no frame has followed replaced the silent peering or \
         left it unheard"
    );
    assert_eq!(
        node.restart_dampener_stamp(&initiator_addr),
        None,
        "defect: a msg1 no frame has followed stamped the dampener"
    );
    assert!(
        prove_leg(&mut node, &initiator_addr).await,
        "precondition: the msg1 is held as a leg"
    );
    assert_ne!(
        peering_link(&node, &initiator_addr),
        Some(stale_link),
        "the leg's first frame replaces the silent peering"
    );
    assert!(
        node.restart_dampener_stamp(&initiator_addr).is_some(),
        "tearing down a peering that had been heard from at the leg's first \
         frame stamps the dampener"
    );
}

#[tokio::test]
async fn a_replay_with_a_changed_sender_idx_is_dropped_before_teardown() {
    dropped_before_teardown(|capture| with_sender_idx(capture, 0x0bad_cafe)).await;
}

#[tokio::test]
async fn a_replay_with_the_ephemerals_first_byte_changed_is_dropped_before_teardown() {
    dropped_before_teardown(establish_chartests::with_other_parity).await;
}

/// Promote a peering from a capture, and send what `change` makes of the
/// capture from another address: it is refused as answered before, and the
/// peering stands.
async fn dropped_before_teardown(change: impl Fn(&[u8]) -> Vec<u8>) {
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let capture = genuine_msg1(&initiator, &node);

    // Promoted long enough ago that the phantom's age alone would not
    // refuse a replacement: only the ephemeral memory can.
    assert!(
        promotes(
            &mut node,
            &initiator_addr,
            &replayer_addr(),
            capture.clone(),
            Node::now_ms(),
        )
        .await,
        "precondition: the capture promoted a phantom"
    );
    advance_past_unheard_age();
    let phantom = peering_link(&node, &initiator_addr);
    let links = node.link_count();
    let answered_before = node.stats().handshake.answered_before;

    // The same capture changed where nothing authenticates it, so the
    // resend check does not recognise it, from another address the replayer
    // holds.
    let copy = change(&capture);
    assert_ne!(
        crate::proto::fmp::Msg1Digest::of(&copy),
        crate::proto::fmp::Msg1Digest::of(&capture),
        "precondition: the copy does not digest as a resend"
    );
    node.handle_msg1(ReceivedPacket::with_timestamp(
        TransportId::new(1),
        TransportAddr::from_string("127.0.0.1:41104"),
        copy,
        Node::now_ms(),
    ))
    .await;

    assert_eq!(
        peering_link(&node, &initiator_addr),
        phantom,
        "a changed copy of the capture that promoted the peering must \
         not tear it down and promote again"
    );
    assert_eq!(
        node.link_count(),
        links,
        "the dropped copy must leave no link behind, so no msg2 went out"
    );
    assert_eq!(
        node.stats().handshake.answered_before - answered_before,
        1,
        "the drop must be counted: the peering's link recorded the capture \
         it was promoted from, so the copy is refused as answered before"
    );
}

#[tokio::test]
async fn alternating_two_captures_twenty_times_in_fifteen_seconds_promotes_at_most_two_phantoms() {
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let captures = [
        (replayer_addr(), genuine_msg1(&initiator, &node)),
        (
            TransportAddr::from_string("127.0.0.1:41103"),
            genuine_msg1(&initiator, &node),
        ),
    ];

    let mut promoted = 0;
    for i in 0..20u64 {
        let (addr, msg1) = &captures[(i % 2) as usize];
        if promotes(
            &mut node,
            &initiator_addr,
            addr,
            msg1.clone(),
            timeline_ms(i * 700),
        )
        .await
        {
            promoted += 1;
        }
    }
    assert!(
        promoted >= 1,
        "precondition: the first capture promoted a phantom"
    );
    assert!(
        promoted <= 2,
        "two captures replayed in turn must promote at most one phantom each \
         inside the interval; promoted {promoted}"
    );
}

#[tokio::test]
async fn nine_distinct_captures_in_fifteen_seconds_promote_at_most_eight() {
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    let mut promoted = 0;
    for i in 0..9u64 {
        let addr = TransportAddr::from_string(&format!("127.0.0.1:{}", 41200 + i));
        let msg1 = genuine_msg1(&initiator, &node);
        let at = timeline_ms(i * 1000);
        if promotes(&mut node, &initiator_addr, &addr, msg1, at).await {
            promoted += 1;
        }
    }
    assert!(
        promoted >= 1,
        "precondition: the first capture promoted a phantom"
    );
    assert!(
        promoted <= 8,
        "nine distinct captures inside the interval must promote at most \
         eight phantoms; promoted {promoted}"
    );
    assert_eq!(
        node.replayed_msg1_count(&initiator_addr),
        promoted,
        "every promotion of an unheard peering is remembered"
    );
}

#[tokio::test]
async fn the_genuine_msg1_still_replaces_a_phantom_after_the_ephemeral_is_stored() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &replayer_addr(),
        Node::now_ms(),
    )
    .await;
    assert_eq!(
        node.replayed_msg1_count(&initiator_addr),
        1,
        "precondition: the replay's ephemeral is remembered"
    );
    advance_past_unheard_age();

    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &genuine_addr(),
        Node::now_ms(),
    )
    .await;
    assert_eq!(
        node.get_peer(&initiator_addr)
            .and_then(|p| p.current_addr().cloned()),
        Some(genuine_addr()),
        "a remembered ephemeral must refuse only its own msg1, not the \
         initiator's fresh one"
    );
}

/// The initiator's msg1 that meets a phantom promoted just before it is
/// refused and put off, so its resend a second later is refused as answered
/// before too; the initiator's next dial, with a fresh msg1, replaces the
/// phantom once it has had the minimum age.
#[tokio::test]
async fn a_genuine_msg1_meeting_a_phantom_promoted_just_before_it_is_refused_with_its_resend_and_its_next_dial_replaces_the_phantom()
 {
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    deliver_msg1(
        &mut node,
        &initiator,
        TransportId::new(1),
        &replayer_addr(),
        timeline_ms(0),
    )
    .await;
    // The initiator's own msg1 lands just after the replay: a second msg1
    // this soon is what a dialer opening two paths sends, so it is refused.
    let genuine = genuine_msg1(&initiator, &node);
    assert!(
        !promotes(
            &mut node,
            &initiator_addr,
            &genuine_addr(),
            genuine.clone(),
            timeline_ms(100),
        )
        .await,
        "a second msg1 inside the minimum age must not replace the peering"
    );

    // Its first resend, the same bytes a second later, is inside the wait a
    // msg1 put off is held for, and a copy until then.
    let answered_before = node.stats().handshake.answered_before;
    assert!(
        !promotes(
            &mut node,
            &initiator_addr,
            &genuine_addr(),
            genuine,
            timeline_ms(100 + 1_000),
        )
        .await,
        "a resend of the refused msg1 must not replace the phantom"
    );
    assert_eq!(
        node.stats().handshake.answered_before,
        answered_before + 1,
        "the resend is refused as answered before"
    );

    // The initiator's next dial carries a fresh msg1.
    let next = genuine_msg1(&initiator, &node);
    assert!(
        promotes(
            &mut node,
            &initiator_addr,
            &genuine_addr(),
            next,
            timeline_ms(100 + 2_000),
        )
        .await,
        "the initiator's next msg1 must replace a phantom that has had the \
         minimum age and was never heard from"
    );
    assert_eq!(
        node.get_peer(&initiator_addr)
            .and_then(|p| p.current_addr().cloned()),
        Some(genuine_addr())
    );
}

/// [`a_genuine_msg1_meeting_a_phantom_promoted_just_before_it_is_refused_with_its_resend_and_its_next_dial_replaces_the_phantom`],
/// with the initiator's second resend in place of a next dial: the same
/// msg1 three seconds after its first copy, past the wait, replaces the
/// phantom, which was never heard from.
#[tokio::test]
async fn a_genuine_msg1_meeting_a_phantom_promoted_just_before_it_replaces_the_phantom_at_its_second_resend()
 {
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    deliver_msg1(
        &mut node,
        &initiator,
        TransportId::new(1),
        &replayer_addr(),
        timeline_ms(0),
    )
    .await;
    let genuine = genuine_msg1(&initiator, &node);
    let mut replaced = Vec::new();
    for at in [100, 1_100, 3_100] {
        let promoted = promotes(
            &mut node,
            &initiator_addr,
            &genuine_addr(),
            genuine.clone(),
            timeline_ms(at),
        )
        .await;
        replaced.push(promoted);
    }
    assert_eq!(
        replaced,
        [false, false, true],
        "defect: not the second resend alone of a msg1 put off replaced the phantom"
    );
    assert_eq!(
        node.get_peer(&initiator_addr)
            .and_then(|p| p.current_addr().cloned()),
        Some(genuine_addr()),
        "defect: the peering is not at the genuine peer's address"
    );
}

/// A decrypt-worker bounce for a frame that authenticated on `receiver_idx`,
/// as the worker hands it back to the receive loop: an empty link message
/// behind the inner timestamp.
#[cfg(unix)]
fn bounce_from(
    source: NodeAddr,
    transport_id: TransportId,
    remote_addr: TransportAddr,
    receiver_idx: u32,
) -> crate::node::decrypt_worker::DecryptFallback {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.push(0xFF);
    crate::node::decrypt_worker::DecryptFallback {
        source_node_addr: source,
        transport_id,
        remote_addr,
        timestamp_ms: Node::now_ms(),
        packet_len: data.len() + 32,
        receiver_idx,
        fmp_counter: 1,
        fmp_flags: 0,
        fmp_plaintext_len: data.len(),
        packet_data: data,
        fmp_plaintext_offset: 0,
    }
}

// The genuine peering is still unheard 1.5 s after its promotion, and its
// first frame has gone to the decrypt worker. Before the worker's bounce is
// handled, a replayed capture replaces the peering. The bounce authenticates
// only the torn-down session, so it must not count as hearing the phantom.
#[cfg(unix)]
#[tokio::test]
async fn a_worker_bounce_from_a_replaced_session_does_not_mark_the_phantom_heard() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &genuine_addr(),
        Node::now_ms(),
    )
    .await;
    let genuine = node.get_peer(&initiator_addr).expect("genuine peering");
    assert!(!genuine.is_heard(), "precondition: genuine peering unheard");
    let genuine_idx = genuine.our_index().expect("genuine index").as_u32();
    advance_past_unheard_age();

    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &replayer_addr(),
        Node::now_ms(),
    )
    .await;
    let phantom = node.get_peer(&initiator_addr).expect("phantom peering");
    assert_eq!(
        phantom.current_addr().cloned(),
        Some(replayer_addr()),
        "precondition: the replay replaced the genuine peering"
    );
    assert_ne!(phantom.our_index().map(|i| i.as_u32()), Some(genuine_idx));

    node.process_decrypt_fallback(bounce_from(
        initiator_addr,
        transport_id,
        genuine_addr(),
        genuine_idx,
    ))
    .await;

    let phantom = node.get_peer(&initiator_addr).expect("phantom peering");
    let heard = phantom.is_heard();
    let addr = phantom.current_addr().cloned();
    let next_hop = node.find_next_hop(&initiator_addr).is_some();
    assert!(
        !heard && !next_hop && addr == Some(replayer_addr()),
        "a frame authenticated on a session that no longer belongs to the \
         peering must not count as hearing the phantom that replaced it; \
         phantom heard {heard}, address now {addr:?}, find_next_hop returns \
         it {next_hop}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_worker_bounce_on_the_current_session_marks_the_peering_heard() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &genuine_addr(),
        Node::now_ms(),
    )
    .await;
    let idx = node
        .get_peer(&initiator_addr)
        .and_then(|p| p.our_index())
        .expect("promoted peering")
        .as_u32();

    node.process_decrypt_fallback(bounce_from(
        initiator_addr,
        transport_id,
        genuine_addr(),
        idx,
    ))
    .await;

    assert!(
        node.get_peer(&initiator_addr).is_some_and(|p| p.is_heard()),
        "a frame the worker authenticated on the peering's own session must \
         mark it heard"
    );
}

/// Install an established end-to-end session between `node` and `initiator`,
/// built from a real XK handshake, as if it ran over the mesh rather than over
/// any link peering between the two.
fn install_end_to_end_session(node: &mut Node, initiator: &Node) {
    use crate::node::session::SessionEntry;
    use crate::noise::HandshakeState;

    let mut ini = HandshakeState::new_xk_initiator(
        initiator.identity().keypair(),
        node.identity().pubkey_full(),
    );
    ini.set_local_epoch(initiator.startup_epoch());
    let mut resp = HandshakeState::new_xk_responder(node.identity().keypair());
    resp.set_local_epoch(node.startup_epoch());
    let m1 = ini.write_xk_message_1().unwrap();
    resp.read_xk_message_1(&m1).unwrap();
    let m2 = resp.write_xk_message_2().unwrap();
    ini.read_xk_message_2(&m2).unwrap();
    let m3 = ini.write_xk_message_3().unwrap();
    resp.read_xk_message_3(&m3).unwrap();
    let session = resp.into_session().unwrap();
    let mut entry =
        SessionEntry::keyed(node_addr_of(initiator), session, Node::session_now(), false);
    entry.touch(Node::session_now());
    node.sessions.insert(node_addr_of(initiator), entry);
}

/// Whether `node` holds an established end-to-end session with `peer`.
fn end_to_end_alive(node: &Node, peer: &NodeAddr) -> bool {
    node.get_session(peer).is_some_and(|e| e.is_established())
}

#[tokio::test]
async fn a_replay_replacing_an_unheard_phantom_leaves_the_end_to_end_session_alone() {
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    // A capture replayed while the initiator has no link peering here.
    let capture = genuine_msg1(&initiator, &node);
    let at = timeline_ms(0);
    assert!(
        promotes(&mut node, &initiator_addr, &replayer_addr(), capture, at).await,
        "precondition: the first capture promoted a phantom"
    );
    install_end_to_end_session(&mut node, &initiator);

    // A second, distinct capture once the phantom may be replaced.
    let capture = genuine_msg1(&initiator, &node);
    let replaced = promotes(
        &mut node,
        &initiator_addr,
        &TransportAddr::from_string("127.0.0.1:41103"),
        capture,
        timeline_ms(1_100),
    )
    .await;
    assert!(
        replaced,
        "precondition: the second capture replaced the phantom"
    );
    assert!(
        end_to_end_alive(&node, &initiator_addr),
        "a replayed msg1 replacing a phantom that never carried a frame must \
         not end the end-to-end session with that node"
    );
}

#[tokio::test]
async fn eight_captures_in_fifteen_seconds_never_end_the_end_to_end_session() {
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    install_end_to_end_session(&mut node, &initiator);

    let mut replacements = 0;
    let mut endings = 0;
    for i in 0..8u64 {
        let capture = genuine_msg1(&initiator, &node);
        let before = peering_link(&node, &initiator_addr);
        if promotes(
            &mut node,
            &initiator_addr,
            &TransportAddr::from_string(&format!("127.0.0.1:{}", 41200 + i)),
            capture,
            timeline_ms(i * 1_100),
        )
        .await
            && before.is_some()
        {
            replacements += 1;
        }
        if !end_to_end_alive(&node, &initiator_addr) {
            endings += 1;
            install_end_to_end_session(&mut node, &initiator);
        }
    }
    assert!(
        replacements >= 2,
        "precondition: the captures replaced the phantom repeatedly \
         ({replacements} replacements)"
    );
    assert_eq!(
        endings, 0,
        "distinct captures replacing an unheard phantom must not end the \
         end-to-end session ({replacements} replacements)"
    );
}

#[tokio::test]
async fn removing_an_unheard_peering_keeps_the_end_to_end_session() {
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let capture = genuine_msg1(&initiator, &node);

    assert!(
        promotes(
            &mut node,
            &initiator_addr,
            &replayer_addr(),
            capture,
            Node::now_ms(),
        )
        .await,
        "precondition: the capture promoted a phantom"
    );
    install_end_to_end_session(&mut node, &initiator);
    let rx = crate::node::tests::discovery::install_tun_channel(&mut node);
    let packet = crate::node::tests::discovery::tun_packet(&node, &initiator_addr);
    node.test_hold(
        initiator_addr,
        crate::ipv6tun::link::PeerKey::from_xonly(&initiator.identity().pubkey()),
        packet,
    );

    // The link-dead reap of a phantom goes through the same removal.
    node.remove_active_peer(&initiator_addr);

    assert!(
        node.get_peer(&initiator_addr).is_none(),
        "precondition: the peering was removed"
    );
    assert!(
        end_to_end_alive(&node, &initiator_addr),
        "removing a peering that never carried a frame must not end the \
         end-to-end session with that node"
    );
    assert_eq!(
        node.pending_tun_total_packets(),
        1,
        "nor drop the TUN packets held for that node"
    );
    assert!(
        crate::node::tests::discovery::drain_tun(&rx).is_empty(),
        "nor answer them"
    );
}

/// The session an unheard peering's removal keeps also keeps what it measured:
/// the removal releases the path MTU state of the peer, and the session is set
/// aside around that release, so its own estimate of its path is not reset.
#[tokio::test]
async fn removing_an_unheard_peering_keeps_the_estimate_its_session_made() {
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);
    let capture = genuine_msg1(&initiator, &node);

    assert!(
        promotes(
            &mut node,
            &initiator_addr,
            &replayer_addr(),
            capture,
            Node::now_ms(),
        )
        .await,
        "precondition: the capture promoted a phantom"
    );
    install_end_to_end_session(&mut node, &initiator);
    let session_mmp = node.config().node.session_mmp.clone();
    let entry = node.sessions.get_mut(&initiator_addr).unwrap();
    entry.init_mmp(&session_mmp);
    entry
        .mmp_mut()
        .expect("precondition: the session holds MMP state")
        .path_mtu
        .seed_source_mtu(1200);

    let clamped = fips_core::identity::Ipv6Address::from_node_addr(&initiator_addr);
    node.path_mtu_lookup_insert(clamped, 1200);
    let (log, guard) = crate::testutil::capture_logs_scoped();

    node.remove_active_peer(&initiator_addr);

    drop(guard);
    assert!(
        node.get_peer(&initiator_addr).is_none(),
        "precondition: the peering was removed"
    );
    let mtu = node
        .get_session(&initiator_addr)
        .expect("precondition: the session stayed")
        .mmp()
        .expect("precondition: the session holds MMP state")
        .path_mtu
        .current_mtu();
    assert_eq!(
        mtu, 1200,
        "defect: removing an unheard peering reset the estimate its kept session made"
    );
    // The line names the node as it did when the session was out of the table
    // during the release, by its address and not by the session's npub.
    let released = log
        .line("Released path_mtu_lookup entry for an invalidated path")
        .expect("precondition: the entry was released");
    let address = initiator_addr.short_hex();
    assert_ne!(
        node.peer_display_name(&initiator_addr),
        address,
        "precondition: the kept session would give another name"
    );
    assert_eq!(
        crate::testutil::log_field(&released, "dest"),
        Some(address.as_str()),
        "defect: the release names the kept session's node by its session"
    );
    assert_eq!(
        node.runtime.seams.take_gone(),
        [],
        "defect: a session that stays is told of as gone"
    );
}

#[tokio::test]
async fn a_restart_of_a_heard_peering_still_ends_the_end_to_end_session() {
    let transport_id = TransportId::new(1);
    let mut node = make_node();
    let initiator = make_node();
    let initiator_addr = node_addr_of(&initiator);

    let stale_link = install_peering_at_a_different_epoch(
        &mut node,
        &initiator,
        transport_id,
        &genuine_addr(),
        IDLE_SECS,
    );
    assert!(
        node.get_peer(&initiator_addr).is_some_and(|p| p.is_heard()),
        "precondition: the peering had been heard from"
    );
    install_end_to_end_session(&mut node, &initiator);

    deliver_msg1(
        &mut node,
        &initiator,
        transport_id,
        &genuine_addr(),
        Node::now_ms(),
    )
    .await;
    assert!(
        prove_leg(&mut node, &initiator_addr).await,
        "precondition: the restart is held as a leg"
    );

    assert_ne!(
        peering_link(&node, &initiator_addr),
        Some(stale_link),
        "precondition: the restart's first frame replaced the peering"
    );
    assert!(
        !end_to_end_alive(&node, &initiator_addr),
        "a restart of a peering that had been heard from must still end the \
         end-to-end session, which the restarted peer no longer holds"
    );
}

mod heard {
    //! Two loopback nodes over a real handshake: A dials B.

    use super::super::spanning_tree::{
        TestNode, cleanup_nodes, drain_all_packets, initiate_handshake, make_test_node,
        process_available_packets,
    };
    use super::*;
    use crate::proto::fmp::wire::{CommonPrefix, PHASE_MSG2};

    const A: usize = 0;
    const B: usize = 1;

    /// Two loopback nodes, A having sent B its msg1, which is queued at B.
    async fn dialled_pair() -> Vec<TestNode> {
        let mut nodes = vec![make_test_node().await, make_test_node().await];
        initiate_handshake(&mut nodes, A, B).await;
        nodes
    }

    /// Hand `tn` a msg1 from `remote_addr`, arriving now.
    async fn msg1_at(tn: &mut TestNode, remote_addr: &TransportAddr, data: Vec<u8>) {
        let transport_id = tn.transport_id;
        tn.node
            .handle_msg1(ReceivedPacket::with_timestamp(
                transport_id,
                remote_addr.clone(),
                data,
                Node::now_ms(),
            ))
            .await;
    }

    #[tokio::test]
    async fn an_identical_resend_after_a_lost_msg2_still_draws_the_stored_msg2() {
        let mut nodes = dialled_pair().await;
        let a_addr = node_addr_of(&nodes[A].node);
        let setup = nodes[B]
            .packet_rx
            .try_recv()
            .expect("precondition: A's msg1 is queued at B");
        let copy = setup.clone();
        nodes[B].node.handle_msg1(setup).await;
        let link = peering_link(&nodes[B].node, &a_addr).expect("precondition: B promoted A");
        assert!(
            !nodes[B].node.get_peer(&a_addr).unwrap().is_heard(),
            "precondition: B has heard nothing from A yet"
        );
        // A's msg2 is lost: everything B sent is discarded unread.
        let first: Vec<Vec<u8>> = std::iter::from_fn(|| nodes[A].packet_rx.try_recv().ok())
            .map(|p| p.data)
            .collect();
        let stored = first
            .iter()
            .find(|d| CommonPrefix::parse(d).is_some_and(|p| p.phase == PHASE_MSG2))
            .expect("precondition: B answered with a msg2")
            .clone();

        msg1_at(&mut nodes[B], &copy.remote_addr, copy.data.clone()).await;

        let answers: Vec<Vec<u8>> = std::iter::from_fn(|| nodes[A].packet_rx.try_recv().ok())
            .map(|p| p.data)
            .collect();
        assert_eq!(
            answers,
            vec![stored],
            "A's own resend of its msg1 must draw B's stored msg2, not the \
             replay memory's refusal"
        );
        assert_eq!(
            peering_link(&nodes[B].node, &a_addr),
            Some(link),
            "the resend must leave B's peering as it was"
        );
        cleanup_nodes(&mut nodes).await;
    }

    #[tokio::test]
    async fn a_responder_peering_that_has_decrypted_a_frame_still_refuses_a_replay_inside_the_interval()
     {
        let mut nodes = dialled_pair().await;
        let a_addr = node_addr_of(&nodes[A].node);
        let a_link_addr = nodes[A].addr.clone();
        let setup = nodes[B]
            .packet_rx
            .try_recv()
            .expect("precondition: A's msg1 is queued at B");
        nodes[B].node.handle_msg1(setup).await;
        assert_eq!(
            nodes[B].node.replayed_msg1_count(&a_addr),
            1,
            "precondition: B remembers the msg1 that promoted A unheard"
        );
        drain_all_packets(&mut nodes, false).await;
        let link = {
            let p = nodes[B]
                .node
                .get_peer(&a_addr)
                .expect("precondition: B holds A");
            assert!(
                p.is_heard(),
                "an authenticated frame from A must mark B's peering heard"
            );
            p.link_id()
        };
        assert_eq!(
            nodes[B].node.replayed_msg1_count(&a_addr),
            0,
            "hearing from A must clear the memory of msg1s that promoted it"
        );

        let capture = genuine_msg1(&nodes[A].node, &nodes[B].node);
        msg1_at(&mut nodes[B], &replayer_addr(), capture).await;

        let p = nodes[B]
            .node
            .get_peer(&a_addr)
            .expect("a peering carrying authenticated frames must survive a replay");
        assert_eq!(
            (p.link_id(), p.current_addr().cloned()),
            (link, Some(a_link_addr)),
            "a peering heard from inside the interval must refuse a replayed msg1"
        );
        cleanup_nodes(&mut nodes).await;
    }

    #[tokio::test]
    async fn an_initiator_promoted_peering_refuses_a_replay_immediately() {
        let mut nodes = dialled_pair().await;
        let b_addr = node_addr_of(&nodes[B].node);
        let b_link_addr = nodes[B].addr.clone();
        let setup = nodes[B]
            .packet_rx
            .try_recv()
            .expect("precondition: A's msg1 is queued at B");
        nodes[B].node.handle_msg1(setup).await;

        // A reads B's msg2 and nothing else: no frame from B is processed.
        let replies: Vec<ReceivedPacket> =
            std::iter::from_fn(|| nodes[A].packet_rx.try_recv().ok()).collect();
        let msg2 = replies
            .into_iter()
            .find(|p| CommonPrefix::parse(&p.data).is_some_and(|c| c.phase == PHASE_MSG2))
            .expect("precondition: B answered with a msg2");
        nodes[A].node.handle_msg2(msg2).await;
        let link = peering_link(&nodes[A].node, &b_addr).expect("precondition: A promoted B");

        let capture = genuine_msg1(&nodes[B].node, &nodes[A].node);
        msg1_at(&mut nodes[A], &replayer_addr(), capture).await;

        let p = nodes[A]
            .node
            .get_peer(&b_addr)
            .expect("a peering this node initiated must survive a replay");
        assert_eq!(
            (p.link_id(), p.current_addr().cloned()),
            (link, Some(b_link_addr)),
            "a peering promoted by our own msg1's answer is fresh evidence, \
             and must refuse a replay before any frame arrives"
        );
        cleanup_nodes(&mut nodes).await;
    }

    /// Two loopback nodes, returned with the indices of the dialer and the
    /// responder, the dialer's address larger than the responder's when
    /// `dialer_larger`.
    async fn ordered_pair(dialer_larger: bool) -> (Vec<TestNode>, usize, usize) {
        let nodes = vec![make_test_node().await, make_test_node().await];
        let zero_larger = nodes[0].node.node_addr() > nodes[1].node.node_addr();
        if zero_larger == dialer_larger {
            (nodes, 0, 1)
        } else {
            (nodes, 1, 0)
        }
    }

    /// A dialer sends the responder two link-setup msg1s in one tick, as it
    /// does when it opens several paths to one peer at once, and both ends
    /// must then hold a peering that has decrypted the other's frames.
    async fn two_msg1s_in_one_tick_leave_a_working_peering(dialer_larger: bool) {
        let (mut nodes, d, r) = ordered_pair(dialer_larger).await;
        let d_addr = node_addr_of(&nodes[d].node);
        let r_addr = node_addr_of(&nodes[r].node);
        initiate_handshake(&mut nodes, d, r).await;
        initiate_handshake(&mut nodes, d, r).await;
        drain_all_packets(&mut nodes, false).await;

        let at_r = nodes[r]
            .node
            .get_peer(&d_addr)
            .map(|p| (p.is_heard(), p.link_stats().packets_recv));
        let at_d = nodes[d]
            .node
            .get_peer(&r_addr)
            .map(|p| p.link_stats().packets_recv);
        assert!(
            at_r.is_some_and(|(heard, n)| heard && n > 0),
            "the responder must have decrypted the dialer's frames on the \
             peering it kept; (heard, frames) {at_r:?}"
        );
        assert!(
            at_d.is_some_and(|n| n > 0),
            "the dialer must have decrypted the responder's frames on the \
             peering it kept; frames {at_d:?}"
        );
        cleanup_nodes(&mut nodes).await;
    }

    #[tokio::test]
    async fn two_msg1s_in_one_tick_from_the_larger_address_leave_a_working_peering() {
        two_msg1s_in_one_tick_leave_a_working_peering(true).await;
    }

    #[tokio::test]
    async fn two_msg1s_in_one_tick_from_the_smaller_address_leave_a_working_peering() {
        two_msg1s_in_one_tick_leave_a_working_peering(false).await;
    }

    /// A dialer sends the responder two link-setup msg1s at once, the second
    /// reaching it after the peering the first promoted is old enough to be
    /// replaced, and before any frame of that peering. The responder replaces
    /// the peering with the second dial, so the dialer must move to the
    /// second dial's session too, and both ends must then hold a peering
    /// that has decrypted the other's frames.
    async fn a_second_msg1_after_the_replaceable_age_leaves_a_working_peering(dialer_larger: bool) {
        use crate::node::handlers::handshake::UNHEARD_PEERING_MIN_AGE_MS;

        let (mut nodes, d, r) = ordered_pair(dialer_larger).await;
        let d_addr = node_addr_of(&nodes[d].node);
        let r_addr = node_addr_of(&nodes[r].node);
        initiate_handshake(&mut nodes, d, r).await;
        initiate_handshake(&mut nodes, d, r).await;
        let mut first = nodes[r]
            .packet_rx
            .try_recv()
            .expect("precondition: the first msg1 is queued at the responder");
        let mut second = nodes[r]
            .packet_rx
            .try_recv()
            .expect("precondition: the second msg1 is queued at the responder");

        // The first msg1 arrives 1.5 s before the second.
        first.timestamp_ms = Node::now_ms();
        nodes[r].node.handle_msg1(first).await;
        let first_link = peering_link(&nodes[r].node, &d_addr)
            .expect("precondition: the first msg1 promoted the dialer");

        // The dialer completes its first dial on the first msg2 and sends
        // under it; every frame it sends waits at the responder until after
        // the second msg1.
        process_available_packets(std::slice::from_mut(&mut nodes[d])).await;
        let before = nodes[d]
            .node
            .get_peer(&r_addr)
            .map(|p| p.link_stats().packets_recv)
            .expect("precondition: the dialer promoted the responder on the first msg2");

        crate::time::advance(Duration::from_millis(UNHEARD_PEERING_MIN_AGE_MS + 500));
        second.timestamp_ms = Node::now_ms();
        nodes[r].node.handle_msg1(second).await;
        assert!(
            peering_link(&nodes[r].node, &d_addr).is_some_and(|l| l != first_link),
            "precondition: the second msg1 replaced the unheard peering"
        );
        drain_all_packets(&mut nodes, false).await;

        let at_r = nodes[r]
            .node
            .get_peer(&d_addr)
            .map(|p| (p.is_heard(), p.link_stats().packets_recv));
        let at_d = nodes[d]
            .node
            .get_peer(&r_addr)
            .map(|p| p.link_stats().packets_recv);
        assert!(
            at_r.is_some_and(|(heard, n)| heard && n > 0),
            "the responder must have decrypted the dialer's frames on the \
             peering that replaced the first; (heard, frames) {at_r:?}"
        );
        assert!(
            at_d.is_some_and(|n| n > before),
            "the dialer must have decrypted the responder's frames sent after \
             the replacement; frames {at_d:?}, {before} before it"
        );
        cleanup_nodes(&mut nodes).await;
    }

    #[tokio::test]
    async fn a_second_msg1_after_the_replaceable_age_from_the_larger_address_leaves_a_working_peering()
     {
        a_second_msg1_after_the_replaceable_age_leaves_a_working_peering(true).await;
    }

    #[tokio::test]
    async fn a_second_msg1_after_the_replaceable_age_from_the_smaller_address_leaves_a_working_peering()
     {
        a_second_msg1_after_the_replaceable_age_leaves_a_working_peering(false).await;
    }

    /// The dialer pins its link once its first dial completes. The responder
    /// then replaces that young peering with the dialer's second dial, so the
    /// dialer moves to the second dial's session; the peer was replaced
    /// through a new handshake, so the dialer's pin ends.
    async fn a_pin_ends_when_the_peer_replaces_the_peering_with_our_second_dial(
        dialer_larger: bool,
    ) {
        use crate::node::handlers::handshake::UNHEARD_PEERING_MIN_AGE_MS;
        use fips_core::proto::path::Input;

        let (mut nodes, d, r) = ordered_pair(dialer_larger).await;
        let d_addr = node_addr_of(&nodes[d].node);
        let r_addr = node_addr_of(&nodes[r].node);
        initiate_handshake(&mut nodes, d, r).await;
        initiate_handshake(&mut nodes, d, r).await;
        let mut first = nodes[r]
            .packet_rx
            .try_recv()
            .expect("precondition: the first msg1 is queued at the responder");
        let mut second = nodes[r]
            .packet_rx
            .try_recv()
            .expect("precondition: the second msg1 is queued at the responder");
        first.timestamp_ms = Node::now_ms();
        nodes[r].node.handle_msg1(first).await;
        let first_link = peering_link(&nodes[r].node, &d_addr)
            .expect("precondition: the first msg1 promoted the dialer");
        process_available_packets(std::slice::from_mut(&mut nodes[d])).await;
        let (transport, addr, index) = {
            let p = nodes[d]
                .node
                .get_peer(&r_addr)
                .expect("precondition: the dialer promoted the responder");
            let a = p.active_path().expect("precondition: an active path");
            (a.transport_id(), a.addr().clone(), p.our_index())
        };
        nodes[d]
            .node
            .step_path(
                &r_addr,
                Input::Pin {
                    transport,
                    addr: Some(addr),
                },
            )
            .await;
        assert!(
            nodes[d]
                .node
                .get_peer(&r_addr)
                .and_then(|p| p.bundle())
                .is_some_and(|b| b.pin().is_some()),
            "precondition: the dialer pinned its link"
        );

        crate::time::advance(Duration::from_millis(UNHEARD_PEERING_MIN_AGE_MS + 500));
        second.timestamp_ms = Node::now_ms();
        nodes[r].node.handle_msg1(second).await;
        assert!(
            peering_link(&nodes[r].node, &d_addr).is_some_and(|l| l != first_link),
            "precondition: the second msg1 replaced the unheard peering"
        );
        drain_all_packets(&mut nodes, false).await;

        let p = nodes[d]
            .node
            .get_peer(&r_addr)
            .expect("the dialer still holds the responder");
        assert_ne!(
            p.our_index(),
            index,
            "precondition: the dialer moved to the second dial's session"
        );
        assert!(
            p.bundle().is_some_and(|b| b.pin().is_none()),
            "the dialer's pin ends when the responder replaced the peering"
        );
        cleanup_nodes(&mut nodes).await;
    }

    #[tokio::test]
    async fn a_pin_ends_when_the_peer_replaces_the_peering_with_our_second_dial_from_the_larger_address()
     {
        a_pin_ends_when_the_peer_replaces_the_peering_with_our_second_dial(true).await;
    }

    #[tokio::test]
    async fn a_pin_ends_when_the_peer_replaces_the_peering_with_our_second_dial_from_the_smaller_address()
     {
        a_pin_ends_when_the_peer_replaces_the_peering_with_our_second_dial(false).await;
    }
}

/// Each refusal of a msg1, by the classification or by the peer's link rekey
/// machine, is counted on a counter of its own, and the split conserves the
/// old total: one input of each refusal that used to record `BadState` moves
/// the new counters by exactly as much, in all, as it used to move
/// `bad_state` alone, leaves `bad_state` itself unmoved, and the silent
/// back-off stays outside both.
#[test]
fn msg1_refusals_each_land_on_their_own_counter_and_conserve_the_old_bad_state_total() {
    use crate::node::handlers::handshake::{msg1_refusal, msg1_reject};
    use crate::node::reject::HandshakeReject;
    use crate::node::stats::HandshakeStats;
    use crate::proto::fmp::InboundReject;
    use fips_core::proto::rekey::Reason;
    use std::collections::HashSet;

    // A refusal added to the classification stops this compiling until it is
    // placed here.
    for reason in [&InboundReject::AtMaxPeers, &InboundReject::SilentBackoff] {
        match reason {
            InboundReject::AtMaxPeers | InboundReject::SilentBackoff => {}
        }
    }
    let formerly_bad_state = [
        msg1_reject(&InboundReject::AtMaxPeers),
        msg1_refusal(Reason::PendingHeld),
        msg1_refusal(Reason::DualInitWon),
        msg1_refusal(Reason::AnsweredBefore),
        msg1_refusal(Reason::OffLink),
    ];

    let mut stats = HandshakeStats::default();
    let mut counters = HashSet::new();
    for counted in formerly_bad_state {
        assert_ne!(
            counted,
            HandshakeReject::BadState,
            "{counted:?} must leave bad_state"
        );
        assert!(counters.insert(counted), "{counted:?} shares a counter");
        stats.record_reject(counted);
    }
    stats.record_reject(msg1_reject(&InboundReject::SilentBackoff));

    let snap = stats.snapshot();
    let split = [
        snap.max_peers,
        snap.rekey_pending,
        snap.rekey_tiebreak,
        snap.answered_before,
        snap.off_link,
    ];
    assert_eq!(
        split, [1; 5],
        "each refusal is counted once, on its own counter"
    );
    assert_eq!(
        split.iter().sum::<u64>() + snap.bad_state,
        formerly_bad_state.len() as u64,
        "the new counters and the residual bad_state together keep the old total"
    );
    assert_eq!(
        (snap.bad_state, snap.silent_backoff, snap.unknown_connection),
        (0, 1, 0)
    );
}
