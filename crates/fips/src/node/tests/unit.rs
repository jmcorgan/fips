use super::*;
use crate::node::peering::retry::peering_at;
use crate::node::peering::vet::Provenance;
use crate::nostr::{BootstrapEvent, NostrRendezvous};
use crate::proto::fmp::PromotionResult;
use crate::transport::udp::UdpTransport;
use crate::transport::{Link, TransportHandle, packet_channel};
use fips_core::node::rate_limit::Msg1Class;
use fips_core::node::rate_limit::Msg1Refusal;
use std::sync::Arc;

#[test]
fn test_node_creation() {
    let node = make_node();

    assert_eq!(node.state(), NodeState::Created);
    assert_eq!(node.peer_count(), 0);
    assert_eq!(node.connection_count(), 0);
    assert_eq!(node.link_count(), 0);
    assert!(!node.is_leaf_only());
}

#[test]
fn test_node_with_identity() {
    let identity = Identity::generate();
    let expected_node_addr = *identity.node_addr();
    let config = Config::new();

    let node = Node::with_identity(identity, config).unwrap();

    assert_eq!(node.node_addr(), &expected_node_addr);
}

#[test]
fn test_node_with_identity_validates_config() {
    let identity = Identity::generate();
    let mut config = Config::new();
    config.node.rendezvous.nostr.enabled = false;
    config.peers = vec![crate::config::PeerConfig {
        npub: "npub1peer".to_string(),
        via_nostr: true,
        ..Default::default()
    }];

    let err = Node::with_identity(identity, config).expect_err("expected config validation error");
    assert!(matches!(err, NodeError::Config(_)));
}

#[test]
fn test_node_with_identity_runs_leaf_only_when_config_sets_leaf_only() {
    let mut config = Config::new();
    config.node.leaf_only = true;

    let node = Node::with_identity(Identity::generate(), config).unwrap();

    assert!(node.is_leaf_only());
    assert!(node.bloom_state().is_leaf_only());
}

#[test]
fn test_node_with_identity_takes_lookup_backoff_and_forward_interval_from_config() {
    let mut config = Config::new();
    config.node.lookup.backoff_base_secs = 10;
    config.node.lookup.backoff_max_secs = 60;
    config.node.lookup.forward_min_interval_secs = 0;

    let mut node = Node::with_identity(Identity::generate(), config).unwrap();

    // Backoff is off by default; configured, a failure suppresses the target.
    let target = *Identity::generate().node_addr();
    let now = Node::route_now();
    node.lookups.backoff_mut().record_failure(&target, now);
    assert!(node.lookups.backoff().is_suppressed(&target, now));
    // The default two-second interval would refuse the second forward.
    let from = *Identity::generate().node_addr();
    assert!(
        node.lookups
            .forward_limiter_mut()
            .should_forward(&from, &target, now)
    );
    assert!(
        node.lookups
            .forward_limiter_mut()
            .should_forward(&from, &target, now)
    );
}

#[test]
fn test_node_leaf_only() {
    let config = Config::new();
    let node = Node::leaf_only(config).unwrap();

    assert!(node.is_leaf_only());
    assert!(node.bloom_state().is_leaf_only());
}

#[tokio::test]
async fn test_nat_bootstrap_failure_falls_back_to_direct_udp_address() {
    let peer_identity = Identity::generate();
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime
        .inlets
        .stage_packets(packet_tx.clone(), packet_rx);

    let transport_id = TransportId::new(1);
    let mut udp = UdpTransport::new(
        transport_id,
        Some("main".to_string()),
        crate::config::UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        },
        packet_tx,
    );
    udp.start_async().await.unwrap();
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(udp));

    let peer_config = crate::config::PeerConfig {
        npub: peer_identity.npub(),
        alias: None,
        addresses: vec![
            crate::config::PeerAddress::with_priority("udp", "nat", 1),
            crate::config::PeerAddress::with_priority("udp", "127.0.0.1:9", 2),
        ],
        connect_policy: crate::config::ConnectPolicy::AutoConnect,
        auto_reconnect: true,
        via_nostr: false,
    };
    let peer_identity = PeerIdentity::from_npub(&peer_config.npub).unwrap();

    node.try_peer_addresses(&peer_config, peer_identity, false, Provenance::Held)
        .await
        .unwrap();

    assert_eq!(node.connection_count(), 1);

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_try_peer_addresses_races_all_concrete_udp_candidates() {
    let peer_identity = Identity::generate();
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime
        .inlets
        .stage_packets(packet_tx.clone(), packet_rx);

    let transport_id = TransportId::new(1);
    let mut udp = UdpTransport::new(
        transport_id,
        Some("main".to_string()),
        crate::config::UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        },
        packet_tx,
    );
    udp.start_async().await.unwrap();
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(udp));

    let peer_config = crate::config::PeerConfig {
        npub: peer_identity.npub(),
        alias: None,
        addresses: vec![
            crate::config::PeerAddress::with_priority("udp", "127.0.0.1:9", 1),
            crate::config::PeerAddress::with_priority("udp", "127.0.0.1:10", 2),
        ],
        connect_policy: crate::config::ConnectPolicy::AutoConnect,
        auto_reconnect: true,
        via_nostr: false,
    };
    let peer_identity = PeerIdentity::from_npub(&peer_config.npub).unwrap();

    node.try_peer_addresses(&peer_config, peer_identity, false, Provenance::Held)
        .await
        .unwrap();

    let mut addrs = node
        .connections()
        .filter_map(|(_, machine)| machine.conn_source_addr().and_then(|addr| addr.as_str()))
        .collect::<Vec<_>>();
    addrs.sort();
    assert_eq!(addrs, vec!["127.0.0.1:10", "127.0.0.1:9"]);

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_node_state_transitions() {
    // A transport-less node now resolves to `Failed` on start, so exercise
    // state transitions with a genuinely healthy node.
    let mut node = make_healthy_node();

    assert!(!node.is_running());
    assert!(node.state().can_start());

    node.start().await.unwrap();
    assert!(node.is_running());
    assert_eq!(node.state(), NodeState::Running);
    assert!(!node.state().can_start());

    node.stop().await.unwrap();
    assert!(!node.is_running());
    assert_eq!(node.state(), NodeState::Stopped);
}

#[tokio::test]
async fn test_transportless_start_fails_and_publishes_failed() {
    // The intended behavioral change: a node with zero
    // transports up cannot serve, so `start()` returns `NoOperationalTransports`
    // and leaves the published state at `Failed` (not operational, not
    // restartable in-process).
    let mut node = make_node();
    assert!(node.state().can_start());

    let result = node.start().await;
    assert!(matches!(result, Err(NodeError::NoOperationalTransports)));
    assert_eq!(node.state(), NodeState::Failed);
    assert!(!node.is_running());
    assert!(!node.state().is_operational());
    assert!(!node.state().can_start());
}

#[tokio::test]
async fn test_drain_publishes_draining_state() {
    let mut node = make_healthy_node();
    node.start().await.unwrap();
    assert_eq!(node.state(), NodeState::Running);
    assert!(node.state().is_operational());

    // Enter the bounded drain in place: publishes the operator-visible
    // `Draining` state (not operational) without tearing down.
    node.enter_drain().await;
    assert_eq!(node.state(), NodeState::Draining);
    assert!(!node.state().is_operational());
    // `Draining` is neither startable nor externally stoppable; the daemon
    // drain finishes via the supervisor's `DrainDeadlineElapsed`, not `stop()`.
    assert!(!node.state().can_start());
    assert!(!node.state().can_stop());

    // Finishing shutdown from `Draining` tears down to `Stopped`.
    node.finish_shutdown().await;
    assert_eq!(node.state(), NodeState::Stopped);
}

#[tokio::test]
async fn test_immediate_stop_never_publishes_draining() {
    let mut node = make_healthy_node();
    node.start().await.unwrap();
    assert_eq!(node.state(), NodeState::Running);

    // The immediate stop() path (used by tests and the stop-now path)
    // transitions Running → Stopping → Stopped and never enters `Draining`.
    node.stop().await.unwrap();
    assert_eq!(node.state(), NodeState::Stopped);
    assert_ne!(node.state(), NodeState::Draining);
}

#[tokio::test]
async fn test_node_start_does_not_wait_for_nostr_relay_startup() {
    let mut config = Config::new();
    config.node.control.enabled = false;
    config.node.rendezvous.nostr.enabled = true;
    config.node.rendezvous.nostr.advertise = true;
    config.node.rendezvous.nostr.policy = crate::config::NostrRendezvousPolicy::Open;
    config.node.rendezvous.nostr.advert_relays = vec!["wss://127.0.0.1:9".to_string()];
    config.node.rendezvous.nostr.dm_relays = vec!["wss://127.0.0.1:9".to_string()];
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        advertise_on_nostr: Some(true),
        public: Some(false),
        accept_connections: Some(true),
        ..Default::default()
    });

    let mut node = Node::new(config).unwrap();
    tokio::time::timeout(std::time::Duration::from_millis(500), node.start())
        .await
        .expect("node start should not wait for relay I/O")
        .unwrap();

    assert!(node.is_running());
    assert!(node.nostr_rendezvous_handle().is_some());

    node.stop().await.unwrap();
    assert!(
        node.nostr_rendezvous_handle().is_none(),
        "defect: a stopped node still holds the Nostr rendezvous it shut down"
    );
}

#[tokio::test]
async fn test_node_double_start() {
    let mut node = make_healthy_node();
    node.start().await.unwrap();

    let result = node.start().await;
    assert!(matches!(result, Err(NodeError::AlreadyStarted)));

    // Clean up
    node.stop().await.unwrap();
}

#[tokio::test]
async fn test_node_stop_not_started() {
    let mut node = make_node();

    let result = node.stop().await;
    assert!(matches!(result, Err(NodeError::NotStarted)));
}

#[test]
fn test_node_link_management() {
    let mut node = make_node();

    let link_id = node.allocate_link_id();
    let link = Link::connectionless(
        link_id,
        TransportId::new(1),
        TransportAddr::from_string("test"),
        LinkDirection::Outbound,
        Duration::from_millis(50),
    );

    node.add_link(link).unwrap();
    assert_eq!(node.link_count(), 1);

    assert!(node.get_link(&link_id).is_some());

    // Test addr_to_link lookup
    assert_eq!(
        node.find_link_by_addr(TransportId::new(1), &TransportAddr::from_string("test")),
        Some(link_id)
    );

    node.remove_link(&link_id);
    assert_eq!(node.link_count(), 0);

    // Lookup should be gone
    assert!(
        node.find_link_by_addr(TransportId::new(1), &TransportAddr::from_string("test"))
            .is_none()
    );
}

#[test]
fn remove_link_clears_a_reverse_lookup_entry_keyed_on_a_second_address_form() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);

    let link_id = node.allocate_link_id();
    node.add_link(Link::connectionless(
        link_id,
        transport_id,
        TransportAddr::from_string("10.128.2.4:2121"),
        LinkDirection::Inbound,
        Duration::from_millis(50),
    ))
    .unwrap();

    // The cross-connection arms key the surviving link on the *packet's*
    // source address, which need not be the form the link itself carries.
    node.links.raw_index().insert(
        (transport_id, TransportAddr::from_string("node-b:2121")),
        link_id,
    );

    // An entry another link has claimed is not this link's to remove.
    let other_link_id = node.allocate_link_id();
    node.links.raw_index().insert(
        (transport_id, TransportAddr::from_string("10.128.2.5:2121")),
        other_link_id,
    );

    node.remove_link(&link_id);

    assert!(
        node.find_link_by_addr(transport_id, &TransportAddr::from_string("10.128.2.4:2121"))
            .is_none()
    );
    assert!(
        node.find_link_by_addr(transport_id, &TransportAddr::from_string("node-b:2121"))
            .is_none(),
        "the second address form outlived the link it named"
    );
    assert_eq!(
        node.find_link_by_addr(transport_id, &TransportAddr::from_string("10.128.2.5:2121")),
        Some(other_link_id)
    );
}

#[test]
fn test_node_link_limit() {
    let mut node = make_node_with_max_links(2);

    for i in 0..2 {
        let link_id = node.allocate_link_id();
        let link = Link::connectionless(
            link_id,
            TransportId::new(1),
            TransportAddr::from_string(&format!("test{}", i)),
            LinkDirection::Outbound,
            Duration::from_millis(50),
        );
        node.add_link(link).unwrap();
    }

    let link_id = node.allocate_link_id();
    let link = Link::connectionless(
        link_id,
        TransportId::new(1),
        TransportAddr::from_string("test_extra"),
        LinkDirection::Outbound,
        Duration::from_millis(50),
    );

    let result = node.add_link(link);
    assert!(matches!(result, Err(NodeError::MaxLinksExceeded { .. })));
}

#[test]
fn test_node_connection_management() {
    let mut node = make_node();

    let identity = make_peer_identity();
    let link_id = LinkId::new(1);
    node.seed_handshake_machine(HandshakeSeed::outbound(link_id, identity, 1000))
        .unwrap();

    assert_eq!(node.connection_count(), 1);

    assert!(node.has_pending_leg(&link_id));

    node.remove_handshake(link_id);
    assert_eq!(node.connection_count(), 0);
}

#[test]
fn test_node_connection_duplicate() {
    let mut node = make_node();

    let identity = make_peer_identity();
    let link_id = LinkId::new(1);
    node.seed_handshake_machine(HandshakeSeed::outbound(link_id, identity, 1000))
        .unwrap();

    let result = node.seed_handshake_machine(HandshakeSeed::outbound(link_id, identity, 2000));

    assert!(matches!(result, Err(NodeError::ConnectionAlreadyExists(_))));
}

#[cfg(debug_assertions)]
#[test]
fn test_peer_maps_coherent_after_seeding_a_handshake() {
    let mut node = make_node();

    let identity = make_peer_identity();
    let link_id = LinkId::new(1);
    node.seed_handshake_machine(HandshakeSeed::outbound(link_id, identity, 1000))
        .unwrap();

    assert!(
        node.handshakes.contains_key(&link_id),
        "seeding a handshake creates its control machine"
    );
    node.debug_assert_peer_maps_coherent();
}

#[cfg(debug_assertions)]
#[test]
fn test_peer_maps_coherent_through_establish() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);

    let link_id = LinkId::new(1);
    let identity = seed_completed_connection(&mut node, link_id, transport_id, 1000);

    node.debug_assert_peer_maps_coherent();

    let result = node.install_handshake(link_id, identity, 2000).unwrap();
    assert!(matches!(result, PromotionResult::Promoted(_)));

    // The leg's connection entry is consumed by the promote; the active peer
    // on the same link is now the machine's carrier.
    node.debug_assert_peer_maps_coherent();
}

#[cfg(debug_assertions)]
#[test]
fn test_peer_maps_coherence_detects_orphaned_machine() {
    let mut node = make_node();

    // A machine with no connection, no active peer, and no pending connect
    // has no live carrier; the check must panic on it.
    let link_id = LinkId::new(7);
    let machine = crate::peer::handshake::Handshake::new_inbound(link_id, LegStamp::at(1000));
    node.handshakes.raw().insert(link_id, machine);

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        node.debug_assert_peer_maps_coherent();
    }));
    assert!(
        result.is_err(),
        "coherence check accepts a machine with no live carrier"
    );
}

/// Promotion detaches the pending connection before it validates anything, and
/// then validates the required fields in a fixed order. Both properties are
/// depended on: the caller of a rejected promotion disposes of a machine it
/// expects to be leg-less, and the reported error names the first field that is
/// missing, not an arbitrary one.
#[test]
fn test_promote_connection_error_order_and_leg_detach() {
    fn expect_promotion_failure(
        shape: impl FnOnce(HandshakeSeed) -> HandshakeSeed,
        expected_reason: &str,
    ) {
        let mut node = make_node();
        let link_id = LinkId::new(1);
        let identity = seed_completed_connection_with(&mut node, link_id, 1000, shape);

        let err = node
            .install_handshake(link_id, identity, 2000)
            .expect_err("promotion must reject an incomplete connection");
        match err {
            NodeError::PromotionFailed { reason, .. } => assert_eq!(
                reason, expected_reason,
                "promotion named the wrong missing field"
            ),
            other => panic!("expected PromotionFailed, got {other:?}"),
        }
        assert!(
            node.handshakes
                .get(&link_id)
                .expect("the control machine survives a failed promotion")
                .leg()
                .is_none(),
            "a failed promotion must leave the machine leg-less"
        );
        assert_eq!(node.peer_count(), 0);
    }

    // Each case leaves every later field missing as well, so a promotion that
    // gathered all of them before validating would name the wrong one.
    expect_promotion_failure(|seed| seed, "missing our_index");
    expect_promotion_failure(
        |seed| seed.with_our_index(fips_core::proto::rekey::IndexLease::for_test(7)),
        "missing their_index",
    );
    expect_promotion_failure(
        |seed| {
            seed.with_our_index(fips_core::proto::rekey::IndexLease::for_test(7))
                .with_their_index(SessionIndex::new(42))
        },
        "missing transport_id",
    );
    expect_promotion_failure(
        |seed| {
            seed.with_our_index(fips_core::proto::rekey::IndexLease::for_test(7))
                .with_their_index(SessionIndex::new(42))
                .with_transport_id(TransportId::new(1))
        },
        "missing source_addr",
    );

    // An unknown link and a machine carrying no connection are both
    // ConnectionNotFound, ahead of every field check.
    let mut node = make_node();
    let identity = make_peer_identity();
    assert!(matches!(
        node.install_handshake(LinkId::new(9), identity, 2000),
        Err(NodeError::ConnectionNotFound(_))
    ));

    let link_id = LinkId::new(2);
    node.handshakes
        .raw()
        .insert(link_id, Handshake::new_inbound(link_id, LegStamp::at(1000)));
    assert!(matches!(
        node.install_handshake(link_id, identity, 2000),
        Err(NodeError::ConnectionNotFound(_))
    ));

    // A connection that never ran the handshake fails on the session check,
    // after the detach and ahead of every field check — the seed below
    // supplies none of the four fields above.
    let link_id = LinkId::new(3);
    node.seed_handshake_machine(HandshakeSeed::outbound(link_id, identity, 1000))
        .unwrap();
    assert!(matches!(
        node.install_handshake(link_id, identity, 2000),
        Err(NodeError::HandshakeIncomplete(_))
    ));
    assert!(
        node.handshakes
            .get(&link_id)
            .expect("the control machine survives a failed promotion")
            .leg()
            .is_none(),
        "an incomplete handshake must still leave the machine leg-less"
    );
}

#[test]
fn test_node_promote_connection() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);

    let link_id = LinkId::new(1);
    let identity = seed_completed_connection(&mut node, link_id, transport_id, 1000);
    let node_addr = *identity.node_addr();

    assert_eq!(node.connection_count(), 1);
    assert_eq!(node.peer_count(), 0);

    let result = node.install_handshake(link_id, identity, 2000).unwrap();

    assert!(matches!(result, PromotionResult::Promoted(_)));
    assert_eq!(node.connection_count(), 0);
    assert_eq!(node.peer_count(), 1);

    let peer = node.get_peer(&node_addr).unwrap();
    assert_eq!(peer.authenticated_at(), 2000);
    assert!(peer.has_session(), "Promoted peer should have NoiseSession");
    assert!(
        peer.our_index().is_some(),
        "Promoted peer should have our_index"
    );
    assert!(
        peer.their_index().is_some(),
        "Promoted peer should have their_index"
    );

    // Verify peers_by_index is populated
    let our_index = peer.our_index().unwrap();
    assert_eq!(
        node.peers_by_index.get(&our_index.as_u32()),
        Some(&node_addr)
    );
}

#[test]
fn test_node_cross_connection_resolution() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);

    // First connection and promotion (becomes active peer)
    let link_id1 = LinkId::new(1);
    let identity = seed_completed_connection(&mut node, link_id1, transport_id, 1000);
    let node_addr = *identity.node_addr();

    node.install_handshake(link_id1, identity, 1500).unwrap();

    assert_eq!(node.peer_count(), 1);
    assert_eq!(node.get_peer(&node_addr).unwrap().link_id(), link_id1);

    // Cross-connection tie-breaker logic is tested in peer/mod.rs tests.
    // The integration test will cover the real cross-connection path with
    // two actual nodes. Here we verify promotion works correctly.

    // Verify first promotion populated peers_by_index
    let peer = node.get_peer(&node_addr).unwrap();
    let our_idx = peer.our_index().unwrap();
    assert_eq!(node.peers_by_index.get(&our_idx.as_u32()), Some(&node_addr));

    // Still only one peer
    assert_eq!(node.peer_count(), 1);
}

/// Complete a handshake toward `remote` on `link_id`, under a fresh index of
/// `node`'s allocator, on transport 1 at the address the other seeded
/// connections use. Returns the identity and the index.
fn seed_held_identity_leg(
    node: &mut Node,
    link_id: LinkId,
    remote: &Identity,
    current_time_ms: u64,
) -> (PeerIdentity, u32) {
    let lease = fips_core::proto::rekey::allocate(&mut node.index_allocator).unwrap();
    let index = lease.index();
    let identity = seed_completed_connection_from(node, link_id, remote, current_time_ms, |seed| {
        seed.with_our_index(lease)
            .with_their_index(SessionIndex::new(42))
            .with_transport_id(TransportId::new(1))
            .with_source_addr(TransportAddr::from_string("127.0.0.1:5000"))
    });
    (identity, index)
}

/// A promotion for an identity the node already holds is refused: the held
/// peer keeps its link and its index binding, and the refused connection's
/// index goes back to the allocator.
#[test]
fn a_promotion_for_a_held_identity_is_refused_and_keeps_the_peer() {
    let mut node = make_node();
    let remote = Identity::generate();
    let first = LinkId::new(1);
    let second = LinkId::new(2);

    let (identity, _) = seed_held_identity_leg(&mut node, first, &remote, 1000);
    let node_addr = *identity.node_addr();
    node.install_handshake(first, identity, 2000).unwrap();
    let held_index = node.get_peer(&node_addr).unwrap().our_index().unwrap();

    let (again, refused_index) = seed_held_identity_leg(&mut node, second, &remote, 3000);
    let result = node.install_handshake(second, again, 4000);

    let peer = node.get_peer(&node_addr).unwrap();
    assert_eq!(peer.link_id(), first, "the held peer stays on its own link");
    assert_eq!(
        peer.our_index(),
        Some(held_index),
        "the held peer keeps its index"
    );
    assert_eq!(node.peer_count(), 1);
    assert_eq!(
        *node.peers_by_index,
        std::collections::HashMap::from([(held_index.as_u32(), node_addr)]),
        "peers_by_index holds the held peer's index and nothing else"
    );
    assert!(
        node.index_allocator.is_allocated(held_index),
        "the held peer's index stays allocated"
    );
    assert!(
        !node
            .index_allocator
            .is_allocated(SessionIndex::new(refused_index)),
        "the refused connection's index is freed"
    );
    assert!(
        matches!(result, Err(NodeError::IdentityHeld(link)) if link == second),
        "expected IdentityHeld for the second link, got {result:?}"
    );
}

/// The promotion's error arm asserts, in a debug build, that a refusal for
/// a held identity never reaches it: every promotion runs with no peer
/// held, so one would mean a path that skipped resolving its crossing.
#[cfg(debug_assertions)]
#[tokio::test]
#[should_panic(expected = "a promotion reached the executor for an identity already held")]
async fn the_executor_asserts_that_no_held_identity_reaches_a_promotion() {
    let mut node = make_node();
    let remote = Identity::generate();
    let first = LinkId::new(1);
    let second = LinkId::new(2);

    let (identity, _) = seed_held_identity_leg(&mut node, first, &remote, 1000);
    node.install_handshake(first, identity, 2000).unwrap();

    let (again, index) = seed_held_identity_leg(&mut node, second, &remote, 3000);
    let ambient = crate::node::dataplane::Ambient {
        verified_identity: again,
        transport_id: TransportId::new(1),
        remote_addr: TransportAddr::from_string("127.0.0.1:5000"),
        our_index: Some(SessionIndex::new(index)),
        their_index: Some(SessionIndex::new(42)),
        now_ms: 4000,
        is_outbound: true,
        pending_outbound_key: None,
        why: None,
    };
    node.promote(second, &ambient, None).await;
}

#[test]
fn test_node_peer_limit() {
    let mut node = make_node_with_max_peers(2);
    let transport_id = TransportId::new(1);

    // Add two peers via promotion
    for i in 0..2 {
        let link_id = LinkId::new(i as u64 + 1);
        let identity = seed_completed_connection(&mut node, link_id, transport_id, 1000);
        node.install_handshake(link_id, identity, 2000).unwrap();
    }

    assert_eq!(node.peer_count(), 2);

    // Third should fail
    let link_id = LinkId::new(3);
    let identity = seed_completed_connection(&mut node, link_id, transport_id, 3000);

    let result = node.install_handshake(link_id, identity, 4000);
    assert!(matches!(result, Err(NodeError::MaxPeersExceeded { .. })));
}

#[test]
fn test_node_link_id_allocation() {
    let mut node = make_node();

    let id1 = node.allocate_link_id();
    let id2 = node.allocate_link_id();
    let id3 = node.allocate_link_id();

    assert_ne!(id1, id2);
    assert_ne!(id2, id3);
    assert_eq!(id1.as_u64(), 1);
    assert_eq!(id2.as_u64(), 2);
    assert_eq!(id3.as_u64(), 3);
}

#[test]
fn test_node_transport_management() {
    let mut node = make_node();

    // Initially no transports (transports are created during start())
    assert_eq!(node.transport_count(), 0);

    // Allocating IDs still works
    let id1 = node.allocate_transport_id();
    let id2 = node.allocate_transport_id();
    assert_ne!(id1, id2);

    // get_transport returns None when transport doesn't exist
    assert!(node.get_transport(&id1).is_none());
    assert!(node.get_transport(&id2).is_none());

    // transport_ids() iterator is empty
    assert_eq!(node.transport_ids().count(), 0);
}

// === RX Loop Tests ===

#[test]
fn test_node_index_allocator_initialized() {
    let node = make_node();
    // Index allocator should be empty on creation
    assert_eq!(node.index_allocator.count(), 0);
}

#[test]
fn test_node_pending_outbound_tracking() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let link_id = LinkId::new(1);

    // Allocate an index
    let index = node.index_allocator.allocate().unwrap();

    // Track in pending_outbound
    node.pending_outbound
        .raw()
        .insert((transport_id, index.as_u32()), link_id);

    // Verify we can look it up
    let found = node.pending_outbound.get(&(transport_id, index.as_u32()));
    assert_eq!(found, Some(&link_id));

    // Clean up
    node.pending_outbound
        .raw()
        .remove(&(transport_id, index.as_u32()));
    let _ = node.index_allocator.free(index);

    assert_eq!(node.index_allocator.count(), 0);
    assert!(node.pending_outbound.is_empty());
}

#[test]
fn test_node_peers_by_index_tracking() {
    let mut node = make_node();
    let node_addr = make_node_addr(42);

    // Allocate an index
    let index = node.index_allocator.allocate().unwrap();

    // Track in peers_by_index
    node.peers_by_index.raw().insert(index.as_u32(), node_addr);

    // Verify lookup
    let found = node.peers_by_index.get(&index.as_u32());
    assert_eq!(found, Some(&node_addr));

    // Clean up
    node.peers_by_index.raw().remove(&index.as_u32());
    let _ = node.index_allocator.free(index);

    assert!(node.peers_by_index.is_empty());
}

#[tokio::test]
async fn test_node_rx_loop_requires_start() {
    let mut node = make_node();

    // RX loop should fail if node not started (no packet_rx)
    let result = node.run_rx_loop().await;
    assert!(matches!(result, Err(NodeError::NotStarted)));
}

#[tokio::test]
async fn test_node_rx_loop_takes_channel() {
    let mut node = make_healthy_node();
    node.start().await.unwrap();

    // packet_rx should be available after start
    assert!(node.packet_rx().is_some());

    // After run_rx_loop takes ownership, it should be None
    // We can't actually run the loop (it blocks), but we can test the take
    let rx = node.runtime.inlets.take_packets();
    assert!(rx.is_some());
    assert!(node.packet_rx().is_none());

    node.stop().await.unwrap();
}

#[test]
fn test_rate_limiter_initialized() {
    let mut node = make_node();

    // Rate limiter should allow handshakes initially
    assert!(
        node.msg1_rate_limiter
            .can_start_handshake(Msg1Class::Stranger, crate::time::HostClock.now())
    );

    // Start a handshake
    let slot = node
        .msg1_rate_limiter
        .start_handshake(Msg1Class::Stranger, crate::time::HostClock.now())
        .expect("a fresh limiter admits the first stranger msg1");
    assert_eq!(node.msg1_rate_limiter.pending_count(), 1);

    // Complete it (the guard releases the slot on drop)
    drop(slot);
    assert_eq!(node.msg1_rate_limiter.pending_count(), 0);
}

// === Promotion / Retry Tests ===

/// Test that promoting a connection cleans up a pending outbound to the same peer.
///
/// Simulates the scenario where node A has a pending outbound handshake to B
/// (unanswered because B wasn't running), then B starts and initiates to A.
/// When A promotes B's inbound connection, it should immediately clean up the
/// stale pending outbound rather than waiting for the 30s timeout.
#[test]
fn test_promote_cleans_up_pending_outbound_to_same_peer() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);

    // Generate peer B's identity (shared between the two connections)
    let peer_b_full = Identity::generate();
    let peer_b_identity = PeerIdentity::from_pubkey_full(peer_b_full.pubkey_full());
    let peer_b_node_addr = *peer_b_identity.node_addr();

    // --- Set up the pending outbound to B (link_id 1) ---
    // This simulates A having sent msg1 to B before B was running.
    let pending_link_id = LinkId::new(1);
    let pending_time_ms = 1000;
    let pending_index_lease = fips_core::proto::rekey::allocate(&mut node.index_allocator).unwrap();
    let pending_index = fips_core::utils::index::SessionIndex::new(pending_index_lease.index());
    let pending_addr = TransportAddr::from_string("10.0.0.2:2121");
    node.seed_handshake_machine(
        HandshakeSeed::outbound(pending_link_id, peer_b_identity, pending_time_ms)
            .with_our_index(pending_index_lease)
            .with_transport_id(transport_id)
            .with_source_addr(pending_addr.clone()),
    )
    .unwrap();

    let our_keypair = node.identity().keypair();
    let startup_epoch = node.startup_epoch();
    let _msg1 = node
        .handshakes
        .get_mut(&pending_link_id)
        .unwrap()
        .start_handshake(our_keypair, startup_epoch, LegStamp::at(pending_time_ms))
        .unwrap();

    let pending_link = Link::connectionless(
        pending_link_id,
        transport_id,
        pending_addr.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node.links.raw().insert(pending_link_id, pending_link);
    node.links
        .raw_index()
        .insert((transport_id, pending_addr.clone()), pending_link_id);
    node.pending_outbound
        .raw()
        .insert((transport_id, pending_index.as_u32()), pending_link_id);

    // Verify pending state
    assert_eq!(node.connection_count(), 1);
    assert_eq!(node.link_count(), 1);
    assert_eq!(node.index_allocator.count(), 1);

    // --- Set up the completing inbound from B (link_id 2) ---
    // Simulate B's outbound arriving at A and completing the handshake.
    // We use make_completed_connection's pattern but with B's known identity.
    let completing_link_id = LinkId::new(2);
    let completing_time_ms = 2000;

    let completing_index_lease =
        fips_core::proto::rekey::allocate(&mut node.index_allocator).unwrap();
    node.seed_handshake_machine(
        HandshakeSeed::outbound(completing_link_id, peer_b_identity, completing_time_ms)
            .with_our_index(completing_index_lease)
            .with_their_index(SessionIndex::new(99))
            .with_transport_id(transport_id)
            .with_source_addr(TransportAddr::from_string("10.0.0.2:4001")),
    )
    .unwrap();

    let our_keypair = node.identity().keypair();
    let startup_epoch = node.startup_epoch();
    let msg1 = node
        .handshakes
        .get_mut(&completing_link_id)
        .unwrap()
        .start_handshake(our_keypair, startup_epoch, LegStamp::at(completing_time_ms))
        .unwrap();

    // B responds
    let mut resp_conn = inbound_leg(LinkId::new(999), completing_time_ms);
    let peer_keypair = peer_b_full.keypair();
    let mut resp_epoch = [0u8; 8];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut resp_epoch);
    let msg2 = resp_conn
        .receive_handshake_init(
            peer_keypair,
            resp_epoch,
            &msg1,
            None,
            LegStamp::at(completing_time_ms),
        )
        .unwrap();

    let (msg3, _neg) = node
        .handshakes
        .get_mut(&completing_link_id)
        .unwrap()
        .complete_handshake_accepting(&msg2, None, LegStamp::at(completing_time_ms))
        .unwrap();
    resp_conn
        .complete_handshake_msg3(&msg3, LegStamp::at(completing_time_ms))
        .unwrap();

    // Now 2 connections, 1 link (pending has link, completing doesn't yet need one for this test)
    assert_eq!(node.connection_count(), 2);
    assert_eq!(node.index_allocator.count(), 2);

    // --- Promote the completing connection ---
    let result = node
        .install_handshake(completing_link_id, peer_b_identity, completing_time_ms)
        .unwrap();

    assert!(matches!(result, PromotionResult::Promoted(_)));

    // The pending outbound should NOT be cleaned up during promotion —
    // it's deferred so handle_msg2 can learn the peer's inbound index.
    assert_eq!(
        node.connection_count(),
        1,
        "Pending outbound should be preserved (deferred cleanup)"
    );
    assert_eq!(node.peer_count(), 1, "Promoted peer should exist");
    assert!(
        node.pending_outbound
            .contains_key(&(transport_id, pending_index.as_u32())),
        "pending_outbound entry should still exist (awaiting msg2)"
    );
    assert_eq!(
        node.index_allocator.count(),
        2,
        "Both indices should remain until msg2 cleanup"
    );

    // Verify the promoted peer is correct
    let peer = node.get_peer(&peer_b_node_addr).unwrap();
    assert_eq!(peer.link_id(), completing_link_id);
}

/// Test that schedule_retry creates a retry entry for auto-connect peers.
#[test]
fn test_schedule_retry_creates_entry() {
    let peer_identity = Identity::generate();
    let peer_npub = peer_identity.npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();

    let mut config = Config::new();
    config.peers.push(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "10.0.0.2:2121",
    ));

    let mut node = Node::new(config).unwrap();

    assert!(node.peering.reconciler.retry_pending.is_empty());

    node.note_handshake_timeout(peer_node_addr, peering_at(1000));

    assert_eq!(node.peering.reconciler.retry_pending.len(), 1);
    let state = node
        .peering
        .reconciler
        .retry_pending
        .get(&peer_node_addr)
        .unwrap();
    assert_eq!(state.retry_count, 1);
    assert!(
        state.reconnect,
        "an auto-connect peer that keeps auto_reconnect gets reconnect=true"
    );
    // Default base = 5s, 2^1 = 10s, but first retry is 2^0... let me check:
    // retry_count is set to 1, backoff_ms(5000) = 5000 * 2^1 = 10000
    assert_eq!(state.retry_after, Some(peering_at(1000 + 10_000)));
}

/// Test that schedule_retry increments on subsequent calls.
#[test]
fn test_schedule_retry_increments() {
    let peer_identity = Identity::generate();
    let peer_npub = peer_identity.npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();

    let mut config = Config::new();
    config.peers.push(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "10.0.0.2:2121",
    ));

    let mut node = Node::new(config).unwrap();

    // First failure
    node.note_handshake_timeout(peer_node_addr, peering_at(1000));
    assert_eq!(
        node.peering
            .reconciler
            .retry_pending
            .get(&peer_node_addr)
            .unwrap()
            .retry_count,
        1
    );

    // Second failure
    node.note_handshake_timeout(peer_node_addr, peering_at(11_000));
    let state = node
        .peering
        .reconciler
        .retry_pending
        .get(&peer_node_addr)
        .unwrap();
    assert_eq!(state.retry_count, 2);
    // backoff_ms(5000) with retry_count=2 = 5000 * 4 = 20000
    assert_eq!(state.retry_after, Some(peering_at(11_000 + 20_000)));
}

/// A node with one auto-connect peer whose handshake has just timed out, so
/// one retry is scheduled (retry_count 1, due after the 10 s first backoff),
/// and the node running so the retry-dial phase acts.
fn node_with_one_scheduled_retry() -> (Node, NodeAddr) {
    let peer_npub = Identity::generate().npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();
    let mut config = Config::new();
    config.peers.push(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "10.0.0.2:2121",
    ));
    let mut node = Node::new(config).unwrap();
    node.note_handshake_timeout(peer_node_addr, Node::peering_now());
    node.supervisor.force(NodeState::Running);
    (node, peer_node_addr)
}

/// The retry count of the one scheduled retry: 1 while it waits, 2 once the
/// retry-dial phase has attempted it (with no transport the dial fails at
/// once and the reflex reschedules it with the next backoff).
fn scheduled_retry_count(node: &Node, peer: &NodeAddr) -> u32 {
    node.peering
        .reconciler
        .retry_pending
        .get(peer)
        .expect("the retry stays scheduled")
        .retry_count
}

/// A backward step of the system clock must not hold a scheduled retry: the
/// schedule measures elapsed time, which the step does not change.
#[tokio::test]
async fn a_scheduled_peer_retry_fires_on_time_after_a_backward_wall_clock_step() {
    let (mut node, peer) = node_with_one_scheduled_retry();
    assert_eq!(scheduled_retry_count(&node, &peer), 1);

    // 11 s pass (past the 10 s backoff) on both clocks, and the wall clock is
    // stepped back an hour.
    let elapsed = std::time::Duration::from_secs(11);
    crate::time::advance(elapsed);
    crate::time::step_wall(elapsed.as_millis() as i64 - 3_600_000);
    node.process_pending_retries(Node::peering_now()).await;

    assert_eq!(
        scheduled_retry_count(&node, &peer),
        2,
        "the retry is attempted once its backoff has elapsed"
    );
}

/// A forward step of the system clock must not fire a scheduled retry before
/// its backoff has elapsed.
#[tokio::test]
async fn a_forward_wall_clock_step_does_not_fire_a_peer_retry_early() {
    let (mut node, peer) = node_with_one_scheduled_retry();
    assert_eq!(scheduled_retry_count(&node, &peer), 1);

    // 1 s passes (well inside the 10 s backoff) on both clocks, and the wall
    // clock is stepped forward an hour.
    let elapsed = std::time::Duration::from_secs(1);
    crate::time::advance(elapsed);
    crate::time::step_wall(elapsed.as_millis() as i64 + 3_600_000);
    node.process_pending_retries(Node::peering_now()).await;

    assert_eq!(
        scheduled_retry_count(&node, &peer),
        1,
        "the retry waits for its backoff"
    );
}

/// Without a clock step, a retry fires once its backoff has elapsed and not
/// before: the healthy path both reproductions above depend on.
#[tokio::test]
async fn a_peer_retry_fires_after_its_backoff_and_not_before_without_a_clock_step() {
    let (mut node, peer) = node_with_one_scheduled_retry();

    let early = std::time::Duration::from_secs(1);
    crate::time::advance(early);
    crate::time::step_wall(early.as_millis() as i64);
    node.process_pending_retries(Node::peering_now()).await;
    assert_eq!(scheduled_retry_count(&node, &peer), 1, "not yet due");

    let rest = std::time::Duration::from_secs(10);
    crate::time::advance(rest);
    crate::time::step_wall(rest.as_millis() as i64);
    node.process_pending_retries(Node::peering_now()).await;
    assert_eq!(scheduled_retry_count(&node, &peer), 2, "due and attempted");
}

/// Retry processing is paced so a large due set cannot start every
/// handshake candidate in one maintenance tick.
#[tokio::test]
async fn test_process_pending_retries_is_budgeted_per_tick() {
    let mut node = make_node();
    let mut addrs = Vec::new();

    for _ in 0..20 {
        let identity = Identity::generate();
        let npub = identity.npub();
        let peer_identity = PeerIdentity::from_npub(&npub).unwrap();
        let node_addr = *peer_identity.node_addr();
        node.peering.reconciler.retry_pending.insert(
            node_addr,
            crate::node::peering::retry::RetryState {
                peer_config: crate::config::PeerConfig::new(npub, "udp", "10.0.0.2:2121"),
                retry_count: 0,
                retry_after: None,
                reconnect: true,
                expires_at: None,
                source: Provenance::Held,
            },
        );
        addrs.push(node_addr);
    }

    // The retry-dial tick runs only under a `Reconciling` gate (it fires from the
    // rx loop, which spins only after start() reaches Running). Put the node in
    // Running so the retry-dial budget — the property under test — is exercised.
    node.supervisor.force(crate::node::NodeState::Running);
    node.process_pending_retries(peering_at(1)).await;

    let processed = addrs
        .iter()
        .filter(|addr| {
            node.peering
                .reconciler
                .retry_pending
                .get(addr)
                .is_some_and(|state| state.retry_count > 0)
        })
        .count();
    let deferred = addrs.len().saturating_sub(processed);

    assert_eq!(processed, 16);
    assert_eq!(deferred, 4);
    assert_eq!(node.peering.reconciler.retry_pending.len(), 20);
}

/// Test that auto-connect peers that keep auto_reconnect (the default) retry
/// indefinitely (never exhaust).
#[test]
fn test_schedule_retry_auto_connect_never_exhausts() {
    let peer_identity = Identity::generate();
    let peer_npub = peer_identity.npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();

    let mut config = Config::new();
    config.node.retry.max_retries = 2;
    config.peers.push(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "10.0.0.2:2121",
    ));

    let mut node = Node::new(config).unwrap();

    // All attempts should keep the entry alive despite max_retries=2
    node.note_handshake_timeout(peer_node_addr, peering_at(1000));
    assert!(
        node.peering
            .reconciler
            .retry_pending
            .contains_key(&peer_node_addr)
    );

    node.note_handshake_timeout(peer_node_addr, peering_at(2000));
    assert!(
        node.peering
            .reconciler
            .retry_pending
            .contains_key(&peer_node_addr)
    );

    // Attempt 3 would have exhausted before, but now retries indefinitely
    node.note_handshake_timeout(peer_node_addr, peering_at(3000));
    assert!(
        node.peering
            .reconciler
            .retry_pending
            .contains_key(&peer_node_addr),
        "auto-connect peers with auto_reconnect should never exhaust retries"
    );
    assert_eq!(
        node.peering
            .reconciler
            .retry_pending
            .get(&peer_node_addr)
            .unwrap()
            .retry_count,
        3
    );
}

/// Test that schedule_retry does nothing when max_retries is 0.
#[test]
fn test_schedule_retry_disabled() {
    let peer_identity = Identity::generate();
    let peer_npub = peer_identity.npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();

    let mut config = Config::new();
    config.node.retry.max_retries = 0;
    config.peers.push(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "10.0.0.2:2121",
    ));

    let mut node = Node::new(config).unwrap();

    node.note_handshake_timeout(peer_node_addr, peering_at(1000));
    assert!(
        node.peering.reconciler.retry_pending.is_empty(),
        "No retry should be scheduled when max_retries=0"
    );
}

/// Test that schedule_retry does nothing for non-auto-connect peers.
#[test]
fn test_schedule_retry_ignores_non_autoconnect() {
    let peer_identity = Identity::generate();
    let peer_node_addr = *peer_identity.node_addr();

    // No peers configured at all
    let mut node = make_node();

    node.note_handshake_timeout(peer_node_addr, peering_at(1000));
    assert!(
        node.peering.reconciler.retry_pending.is_empty(),
        "No retry for unconfigured peer"
    );
}

/// Test that schedule_retry does nothing if peer is already connected.
#[test]
fn test_schedule_retry_skips_connected_peer() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);

    // Promote a peer so it's in the peers map
    let link_id = LinkId::new(1);
    let identity = seed_completed_connection(&mut node, link_id, transport_id, 1000);
    let node_addr = *identity.node_addr();
    node.install_handshake(link_id, identity, 2000).unwrap();
    assert_eq!(node.peer_count(), 1);

    // Scheduling a retry for an already-connected peer should be a no-op
    node.note_handshake_timeout(node_addr, peering_at(3000));
    assert!(
        node.peering.reconciler.retry_pending.is_empty(),
        "No retry for already-connected peer"
    );
}

#[tokio::test]
async fn test_try_peer_addresses_skips_connected_peer() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let link_id = LinkId::new(1);
    let peer_identity = seed_completed_connection(&mut node, link_id, transport_id, 1000);
    let peer_config = crate::config::PeerConfig::new(peer_identity.npub(), "udp", "127.0.0.1:9");

    node.install_handshake(link_id, peer_identity, 2000)
        .unwrap();
    let link_count = node.link_count();
    let connection_count = node.connection_count();

    node.try_peer_addresses(&peer_config, peer_identity, true, Provenance::Held)
        .await
        .unwrap();

    assert_eq!(
        node.link_count(),
        link_count,
        "stale retry/traversal fallback must not create a duplicate link"
    );
    assert_eq!(
        node.connection_count(),
        connection_count,
        "stale retry/traversal fallback must not create a duplicate handshake"
    );
}

#[tokio::test]
async fn test_try_peer_addresses_skips_connecting_peer() {
    let mut node = make_node();
    let peer_identity = make_peer_identity();
    let peer_config = crate::config::PeerConfig::new(peer_identity.npub(), "udp", "127.0.0.1:9");
    node.seed_handshake_machine(HandshakeSeed::outbound(LinkId::new(1), peer_identity, 1000))
        .unwrap();

    node.try_peer_addresses(&peer_config, peer_identity, true, Provenance::Held)
        .await
        .unwrap();

    assert_eq!(
        node.connection_count(),
        1,
        "stale retry/traversal fallback must not start a second handshake"
    );
    assert_eq!(
        node.link_count(),
        0,
        "stale retry/traversal fallback must not allocate a link while a handshake is pending"
    );
}

#[test]
fn a_peer_heard_from_within_the_heartbeat_interval_has_a_live_link() {
    let mut node = make_node();
    let peer_full = Identity::generate();
    let peer_identity = PeerIdentity::from_pubkey_full(peer_full.pubkey_full());
    let peer_node_addr = *peer_identity.node_addr();
    let transport_id = TransportId::new(1);
    let current_addr = TransportAddr::from_string("127.0.0.1:9");
    let mut active_peer = ActivePeer::new(peer_identity, LinkId::new(7), Node::now_ms());
    active_peer.set_current_addr(transport_id, current_addr.clone());
    node.peers.raw().insert(peer_node_addr, active_peer);

    // A link heard from just now is live, so discovery must not dial this
    // peer at all — on this path or on any other.
    assert!(node.active_peer_link_is_live(&peer_node_addr));
}

#[test]
fn a_peer_quiet_past_the_heartbeat_interval_no_longer_has_a_live_link() {
    let mut node = make_node();
    let peer_full = Identity::generate();
    let peer_identity = PeerIdentity::from_pubkey_full(peer_full.pubkey_full());
    let peer_node_addr = *peer_identity.node_addr();
    let transport_id = TransportId::new(1);
    let current_addr = TransportAddr::from_string("127.0.0.1:9");
    let stale_at = Node::now_ms().saturating_sub(
        node.config()
            .node
            .heartbeat_interval_secs
            .saturating_add(1)
            .saturating_mul(1000),
    );
    let mut active_peer = ActivePeer::new(peer_identity, LinkId::new(7), stale_at);
    active_peer.set_current_addr(transport_id, current_addr.clone());
    node.peers.raw().insert(peer_node_addr, active_peer);

    // Gone quiet past the heartbeat interval: every path is dialable again,
    // which is what keeps failover working now that a live link is never
    // displaced.
    assert!(!node.active_peer_link_is_live(&peer_node_addr));
}

/// A bootstrap-held peer is never its own configured candidate.
///
/// `adopt_established_traversal` refuses a peer that is already connected, so
/// an adopted NAT-traversal transport is the way *on* to a traversed path and
/// not the way off. Now that beacon discovery asks only whether the link it
/// holds is answering, the configured-peer refresh is the one automatic
/// off-ramp left, and it works only because a bootstrap-held peer is refused
/// as a match for its own address: a configured `udp` address can be
/// byte-identical to the traversal's remote address and the transport kinds
/// match, so without this carve-out `has_alternative` would be false and the
/// peer could never be moved off the traversed socket at all.
#[test]
fn a_bootstrap_held_peer_is_never_its_own_configured_candidate() {
    let mut node = make_node();
    let peer_full = Identity::generate();
    let peer_identity = PeerIdentity::from_pubkey_full(peer_full.pubkey_full());
    let peer_node_addr = *peer_identity.node_addr();
    let npub = peer_identity.npub();
    let transport_id = TransportId::new(1);
    let current_addr = TransportAddr::from_string("203.0.113.5:41234");

    let (packet_tx, _packet_rx) = packet_channel(8);
    let udp = UdpTransport::new(
        transport_id,
        Some("main".to_string()),
        crate::config::UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        },
        packet_tx,
    );
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(udp));

    let mut active_peer = ActivePeer::new(peer_identity, LinkId::new(7), Node::now_ms());
    active_peer.set_current_addr(transport_id, current_addr);
    node.peers.raw().insert(peer_node_addr, active_peer);
    node.runtime.transports.adopted_mut().insert(
        transport_id,
        npub,
        peer_node_addr,
        "203.0.113.5:41234".parse().unwrap(),
    );

    assert!(
        !node.active_peer_matches_candidate(
            &peer_node_addr,
            &crate::config::PeerAddress::new("udp", "203.0.113.5:41234")
        ),
        "a bootstrap-held peer must not count its own traversal address as its \
         current path, or the configured-peer refresh can never migrate it off"
    );
}

/// An instance-qualified candidate is the peer's *current* path only when it
/// names the instance the peer is actually on. Without this, every qualified
/// address looked like a different path from the `"udp"` a transport reports as
/// its type, so a platform lane that re-pushes its peers — Wi-Fi Aware does, on
/// every data-path callback — would re-dial a peer it is already connected to,
/// for as long as it stayed connected.
#[tokio::test]
async fn an_instance_qualified_candidate_matches_only_its_own_instance() {
    let mut listeners = std::collections::HashMap::new();
    for name in ["main", "backup"] {
        listeners.insert(
            name.to_string(),
            crate::config::UdpConfig {
                bind_addr: Some("127.0.0.1:0".to_string()),
                ..Default::default()
            },
        );
    }
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Named(listeners);
    config.dns.enabled = false;

    let mut node = make_node_with(config);
    node.start().await.unwrap();

    let main_id = *node
        .runtime
        .transports
        .iter()
        .find(|(_, handle)| handle.name() == Some("main"))
        .expect("the `main` listener came up")
        .0;

    let peer_full = Identity::generate();
    let peer_identity = PeerIdentity::from_pubkey_full(peer_full.pubkey_full());
    let peer_node_addr = *peer_identity.node_addr();
    let mut active_peer = ActivePeer::new(peer_identity, LinkId::new(7), Node::now_ms());
    active_peer.set_current_addr(main_id, TransportAddr::from_string("127.0.0.1:9"));
    node.peers.raw().insert(peer_node_addr, active_peer);

    // Path matching, which still gates the *configured-peer* refresh even
    // though beacon discovery now gates on liveness alone.
    let matches = |transport: &str| {
        let candidate = crate::config::PeerAddress::new(transport, "127.0.0.1:9");
        node.active_peer_matches_candidate(&peer_node_addr, &candidate)
    };

    assert!(
        matches("udp"),
        "an unqualified candidate still matches, as it always did",
    );
    assert!(
        matches("udp/main"),
        "the instance the peer is on is the same path, not an alternative",
    );
    assert!(
        !matches("udp/backup"),
        "a different instance is a genuinely different path",
    );

    node.stop().await.unwrap();
}

/// A configured address matches the peer's current path only at its active
/// pair: a standby path the link holds at another address is still an
/// alternative, as the address comparison it replaces also said.
/// Mutation: match any proven path, not only the active one.
#[test]
fn a_candidate_at_a_standby_paths_pair_is_an_alternative_and_one_at_the_active_pair_is_not() {
    let mut node = make_node();
    for (id, name) in [(1, "main"), (2, "backup")] {
        let (packet_tx, _packet_rx) = packet_channel(8);
        let udp = UdpTransport::new(
            TransportId::new(id),
            Some(name.to_string()),
            crate::config::UdpConfig {
                bind_addr: Some("127.0.0.1:0".to_string()),
                ..Default::default()
            },
            packet_tx,
        );
        node.runtime
            .transports
            .insert(TransportId::new(id), TransportHandle::Udp(udp));
    }
    let peer_full = Identity::generate();
    let peer_identity = PeerIdentity::from_pubkey_full(peer_full.pubkey_full());
    let peer_node_addr = *peer_identity.node_addr();
    let active = TransportAddr::from_string("192.0.2.1:2121");
    let standby = TransportAddr::from_string("192.0.2.2:2121");
    let mut active_peer = ActivePeer::new(peer_identity, LinkId::new(7), Node::now_ms());
    active_peer.set_current_addr(TransportId::new(1), active);
    active_peer.admit_path(TransportId::new(2), standby.clone());
    active_peer.ack_path(TransportId::new(2), &standby);
    assert!(
        matches!(
            active_peer.path_match(TransportId::new(2), &standby),
            fips_core::proto::path::Match::Proven { active: false, .. }
        ),
        "precondition: the standby is a proven path that is not active"
    );
    node.peers.raw().insert(peer_node_addr, active_peer);

    let matches = |transport: &str, addr: &str| {
        let candidate = crate::config::PeerAddress::new(transport, addr);
        node.active_peer_matches_candidate(&peer_node_addr, &candidate)
    };
    assert!(
        matches("udp", "192.0.2.1:2121"),
        "the active pair is the current path"
    );
    assert!(
        matches("udp/main", "192.0.2.1:2121"),
        "so is the active pair named with its instance"
    );
    assert!(
        !matches("udp", "192.0.2.2:2121"),
        "the standby's pair is an alternative"
    );
    assert!(
        !matches("udp/backup", "192.0.2.2:2121"),
        "and so is the standby's pair named with its instance"
    );
}

#[tokio::test]
async fn node_context_mirrors_config_and_immutable_facades() {
    let mut node = make_node();

    // The immutable facades read the shared NodeContext.
    let expected_addr = *node.identity().node_addr();
    assert_eq!(node.node_addr(), &expected_addr);
    assert!(!node.is_leaf_only());
    let _ = node.uptime();
    assert_eq!(node.config().peers().len(), 0);

    // update_peers must rebuild the context so config() — which now reads the
    // context — reflects the new peer list. Guards the copy-on-write sync.
    let peer = Identity::generate();
    let new_peer = crate::config::PeerConfig {
        npub: peer.npub(),
        alias: None,
        addresses: vec![],
        connect_policy: crate::config::ConnectPolicy::OnDemand,
        auto_reconnect: false,
        via_nostr: false,
    };
    node.update_peers(vec![new_peer]).await.unwrap();

    assert_eq!(
        node.config().peers().len(),
        1,
        "config() must reflect update_peers through the rebuilt context"
    );
    assert_eq!(node.config().peers()[0].npub, peer.npub());
}

/// A node holding one auto-connect UDP peer on `127.0.0.1:9`, last heard at
/// `last_seen_ms`, and that peer's config re-announced with a second address
/// `127.0.0.1:10`.
struct HeldPeerUpdate {
    node: Node,
    new_peer: crate::config::PeerConfig,
    peer_node_addr: NodeAddr,
    current_addr: TransportAddr,
    new_addr: TransportAddr,
    link_id: LinkId,
}

/// Build a [`HeldPeerUpdate`] whose peer was last heard at `last_seen_ms`.
async fn held_peer_with_new_address(last_seen_ms: u64) -> HeldPeerUpdate {
    // The node's *current* (pre-update) peer set must contain `old_peer`, so it
    // is baked into the Config at construction (immutable context = sole store).
    let peer_full = Identity::generate();
    let old_peer = crate::config::PeerConfig {
        npub: peer_full.npub(),
        alias: None,
        addresses: vec![crate::config::PeerAddress::new("udp", "127.0.0.1:9")],
        connect_policy: crate::config::ConnectPolicy::AutoConnect,
        auto_reconnect: true,
        via_nostr: false,
    };
    let mut config = Config::new();
    config.peers = vec![old_peer.clone()];
    let mut node = make_node_with(config);
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime
        .inlets
        .stage_packets(packet_tx.clone(), packet_rx);

    let transport_id = TransportId::new(1);
    let mut udp = UdpTransport::new(
        transport_id,
        Some("main".to_string()),
        crate::config::UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        },
        packet_tx,
    );
    udp.start_async().await.unwrap();
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(udp));

    let peer_identity = PeerIdentity::from_pubkey_full(peer_full.pubkey_full());
    let peer_node_addr = *peer_identity.node_addr();
    let current_addr = TransportAddr::from_string("127.0.0.1:9");
    let new_addr = TransportAddr::from_string("127.0.0.1:10");
    let link_id = LinkId::new(7);
    let mut active_peer = ActivePeer::new(peer_identity, link_id, last_seen_ms);
    active_peer.set_current_addr(transport_id, current_addr.clone());
    node.peers.raw().insert(peer_node_addr, active_peer);
    node.links.raw().insert(
        link_id,
        Link::connectionless(
            link_id,
            transport_id,
            current_addr.clone(),
            LinkDirection::Outbound,
            Duration::from_millis(100),
        ),
    );

    let new_peer = crate::config::PeerConfig {
        addresses: vec![
            crate::config::PeerAddress::new("udp", "127.0.0.1:9"),
            crate::config::PeerAddress::new("udp", "127.0.0.1:10"),
        ],
        ..old_peer
    };

    HeldPeerUpdate {
        node,
        new_peer,
        peer_node_addr,
        current_addr,
        new_addr,
        link_id,
    }
}

#[tokio::test]
async fn update_peers_does_not_dial_a_new_address_for_a_live_peer() {
    let HeldPeerUpdate {
        mut node,
        new_peer,
        peer_node_addr,
        current_addr,
        link_id,
        ..
    } = held_peer_with_new_address(Node::now_ms()).await;

    let outcome = node.update_peers(vec![new_peer]).await.unwrap();

    assert_eq!(outcome.updated, 1);
    assert_eq!(node.peer_count(), 1, "the live peer is kept");
    assert_eq!(
        node.connection_count(),
        0,
        "a new address for a live peer is not dialled"
    );
    let active = node.get_peer(&peer_node_addr).unwrap();
    assert_eq!(active.link_id(), link_id);
    assert_eq!(active.current_addr(), Some(&current_addr));

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn update_peers_races_new_alternative_for_a_quiet_peer_without_dropping_it() {
    // Quiet past the heartbeat interval of the config the helper builds.
    let stale_at = Node::now_ms().saturating_sub(
        Config::new()
            .node
            .heartbeat_interval_secs
            .saturating_add(1)
            .saturating_mul(1000),
    );
    let HeldPeerUpdate {
        mut node,
        new_peer,
        peer_node_addr,
        current_addr,
        new_addr,
        link_id,
    } = held_peer_with_new_address(stale_at).await;

    let outcome = node.update_peers(vec![new_peer]).await.unwrap();

    assert_eq!(outcome.updated, 1);
    assert_eq!(node.peer_count(), 1, "existing link must stay live");
    assert_eq!(node.connection_count(), 1);
    assert_eq!(
        node.connections()
            .next()
            .and_then(|(_, machine)| machine.conn_source_addr()),
        Some(&new_addr)
    );
    let active = node.get_peer(&peer_node_addr).unwrap();
    assert_eq!(active.link_id(), link_id);
    assert_eq!(active.current_addr(), Some(&current_addr));

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_nostr_traversal_failure_skips_connected_peer() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let link_id = LinkId::new(1);
    let peer_identity = seed_completed_connection(&mut node, link_id, transport_id, 1000);
    node.install_handshake(link_id, peer_identity, 2000)
        .unwrap();

    let bootstrap = Arc::new(NostrRendezvous::new_for_test());
    bootstrap.push_event_for_test(BootstrapEvent::Failed {
        peer_config: crate::config::PeerConfig::new(peer_identity.npub(), "udp", "127.0.0.1:9"),
        reason: "stale traversal failure".to_string(),
    });
    node.runtime
        .features
        .nostr_mut()
        .set_engine(bootstrap.clone());

    node.poll_nostr_rendezvous().await;
    bootstrap.settled_for_test().await;

    assert!(
        bootstrap.failure_state_snapshot().is_empty(),
        "stale failures for connected peers must not affect traversal cooldown"
    );
    assert!(
        node.peering.reconciler.retry_pending.is_empty(),
        "stale failures for connected peers must not enqueue reconnect attempts"
    );
}

#[tokio::test]
async fn test_nostr_traversal_established_skips_connected_peer() {
    use crate::nostr::EstablishedTraversal;
    use std::net::UdpSocket;

    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let link_id = LinkId::new(1);
    let peer_identity = seed_completed_connection(&mut node, link_id, transport_id, 1000);
    node.install_handshake(link_id, peer_identity, 2000)
        .unwrap();
    let link_count = node.link_count();
    let connection_count = node.connection_count();

    let bootstrap = Arc::new(NostrRendezvous::new_for_test());
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind local UDP socket");
    let remote_addr = "127.0.0.1:9999".parse().expect("parse remote addr");
    bootstrap.push_event_for_test(BootstrapEvent::Established {
        traversal: EstablishedTraversal::new(
            "test-session",
            peer_identity.npub(),
            remote_addr,
            socket,
        ),
    });
    node.runtime
        .features
        .nostr_mut()
        .set_engine(bootstrap.clone());

    node.poll_nostr_rendezvous().await;

    assert_eq!(
        node.link_count(),
        link_count,
        "stale established handoff must not allocate a new link"
    );
    assert_eq!(
        node.connection_count(),
        connection_count,
        "stale established handoff must not start a new handshake"
    );
    assert!(
        node.peering.reconciler.retry_pending.is_empty(),
        "stale established handoff must not enqueue a reconnect"
    );
}

#[tokio::test]
async fn test_process_pending_retries_drops_expired_entries() {
    let mut node = make_node();
    let peer_identity = Identity::generate();
    let peer_npub = peer_identity.npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();

    let mut state = super::super::peering::retry::RetryState::new(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "127.0.0.1:9",
    ));
    state.retry_after = None;
    state.expires_at = Some(peering_at(1_000));
    state.reconnect = true;
    node.peering
        .reconciler
        .retry_pending
        .insert(peer_node_addr, state);

    // Retry-dial runs only under a `Reconciling` gate; put the node in Running so
    // the expired-entry drop (the property under test) is reached.
    node.supervisor.force(crate::node::NodeState::Running);
    node.process_pending_retries(peering_at(1_000)).await;

    assert!(
        !node
            .peering
            .reconciler
            .retry_pending
            .contains_key(&peer_node_addr),
        "expired retry entries should be dropped before retry processing"
    );
}

/// Test that schedule_reconnect preserves accumulated backoff across link-dead cycles.
///
/// Regression test for issue #5: previously `schedule_reconnect` always created a
/// fresh `RetryState` with `retry_count=0`, discarding any backoff accumulated by
/// prior failed handshake attempts. On repeated link-dead evictions the node would
/// restart exponential backoff from the base interval every time instead of
/// continuing to back off.
#[test]
fn test_schedule_reconnect_preserves_backoff() {
    let peer_identity = Identity::generate();
    let peer_npub = peer_identity.npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();

    let mut config = Config::new();
    config.peers.push(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "10.0.0.2:2121",
    ));

    let mut node = Node::new(config).unwrap();

    // Simulate two stale handshake timeouts incrementing the retry count.
    node.note_handshake_timeout(peer_node_addr, peering_at(1_000)); // count=1, delay=10s
    node.note_handshake_timeout(peer_node_addr, peering_at(11_000)); // count=2, delay=20s
    {
        let state = node
            .peering
            .reconciler
            .retry_pending
            .get(&peer_node_addr)
            .unwrap();
        assert_eq!(state.retry_count, 2, "Two failures should yield count=2");
    }

    // Now simulate a link-dead removal triggering schedule_reconnect.
    // The existing retry entry (count=2) should be preserved and bumped to 3,
    // NOT reset to 0 as it was before the fix.
    node.note_link_dead(peer_node_addr, peering_at(31_000));

    let state = node
        .peering
        .reconciler
        .retry_pending
        .get(&peer_node_addr)
        .unwrap();
    assert!(state.reconnect, "Entry should be marked as reconnect");
    assert_eq!(
        state.retry_count, 3,
        "schedule_reconnect should increment existing count (was 2), not reset to 0 (regression: issue #5)"
    );

    // With count=3, backoff should be 5s * 2^3 = 40s.
    let base_ms = node.config().node.retry.base_interval_secs * 1000;
    let max_ms = node.config().node.retry.max_backoff_secs * 1000;
    let expected_delay = crate::proto::fmp::backoff_ms(state.retry_count, base_ms, max_ms);
    assert_eq!(
        state.retry_after,
        Some(peering_at(31_000 + expected_delay)),
        "retry_after should reflect count=3 backoff"
    );
}

/// Test that schedule_reconnect on a fresh peer (no prior retry entry) starts at count=0.
#[test]
fn test_schedule_reconnect_fresh_state() {
    let peer_identity = Identity::generate();
    let peer_npub = peer_identity.npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();

    let mut config = Config::new();
    config.peers.push(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "10.0.0.2:2121",
    ));

    let mut node = Node::new(config).unwrap();

    // No prior retry entry — first reconnect should use base delay.
    node.note_link_dead(peer_node_addr, peering_at(1_000));

    let state = node
        .peering
        .reconciler
        .retry_pending
        .get(&peer_node_addr)
        .unwrap();
    assert!(state.reconnect, "Entry should be marked as reconnect");
    assert_eq!(
        state.retry_count, 0,
        "Fresh reconnect should start at count=0"
    );
    // Base delay: 5s * 2^0 = 5s
    let base_ms = node.config().node.retry.base_interval_secs * 1000;
    let max_ms = node.config().node.retry.max_backoff_secs * 1000;
    let expected_delay = crate::proto::fmp::backoff_ms(state.retry_count, base_ms, max_ms);
    assert_eq!(state.retry_after, Some(peering_at(1_000 + expected_delay)));
}

/// Test that a graceful Disconnect from an auto-connect peer schedules reconnect.
///
/// Regression test for issue #60: `handle_disconnect` previously called
/// `remove_active_peer` without `schedule_reconnect`, orphaning auto-connect
/// entries on a clean upstream shutdown. Other peer-removal paths (link-dead,
/// decrypt failure, peer restart) all schedule reconnect.
#[test]
fn test_disconnect_schedules_reconnect() {
    use crate::proto::fmp::{Disconnect, DisconnectReason};

    let peer_identity = Identity::generate();
    let peer_npub = peer_identity.npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();

    let mut config = Config::new();
    config.peers.push(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "10.0.0.2:2121",
    ));

    let mut node = Node::new(config).unwrap();

    let payload = Disconnect::new(DisconnectReason::Shutdown).encode();
    node.handle_disconnect(&peer_node_addr, &payload);

    let state = node
        .peering
        .reconciler
        .retry_pending
        .get(&peer_node_addr)
        .expect("handle_disconnect should schedule reconnect for auto-connect peer");
    assert!(state.reconnect, "Entry should be marked as reconnect");
    assert_eq!(
        state.retry_count, 0,
        "Fresh reconnect after disconnect should start at count=0"
    );
}

/// Test that install_handshake clears retry_pending.
#[test]
fn test_promote_clears_retry_pending() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);

    let link_id = LinkId::new(1);
    let identity = seed_completed_connection(&mut node, link_id, transport_id, 1000);
    let node_addr = *identity.node_addr();

    // Simulate a retry entry existing for this peer
    node.peering.reconciler.retry_pending.insert(
        node_addr,
        super::super::peering::retry::RetryState::new(crate::config::PeerConfig::default()),
    );
    assert_eq!(node.peering.reconciler.retry_pending.len(), 1);

    node.install_handshake(link_id, identity, 2000).unwrap();

    assert!(
        !node
            .peering
            .reconciler
            .retry_pending
            .contains_key(&node_addr),
        "retry_pending should be cleared on successful promotion"
    );
}

/// Initial peer-init failure at startup must enqueue a retry. Otherwise a peer
/// whose addresses cannot be dialed at boot (no operational transport for the
/// configured transport types, all addresses unreachable, NAT rebind, etc.)
/// stays dead forever — pings arrive but cannot be answered until the daemon
/// is manually restarted.
#[tokio::test]
async fn test_initiate_peer_connections_schedules_retry_on_no_transport() {
    let peer_identity = Identity::generate();
    let peer_npub = peer_identity.npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();

    let mut config = Config::new();
    // udp address but no UDP transport registered on the node — every dial
    // attempt resolves to NodeError::NoTransportForType.
    config.peers.push(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "10.0.0.2:2121",
    ));

    let mut node = Node::new(config).unwrap();
    assert!(node.peering.reconciler.retry_pending.is_empty());

    node.initiate_peer_connections().await;

    assert!(
        node.peering
            .reconciler
            .retry_pending
            .contains_key(&peer_node_addr),
        "startup peer-init failure must enqueue a retry so the peer can recover \
         without a daemon restart"
    );
}

// ============================================================================
// transport_mtu() — minimum-across-transports regression coverage
// ============================================================================

/// Helper: spawn a UdpTransport with the given mtu, started and operational.
async fn make_udp_transport_with_mtu(id: u32, mtu: u16) -> TransportHandle {
    udp_transport(id, Some(mtu)).await
}

/// Helper: spawn a started, operational UdpTransport; `None` leaves `mtu`
/// unset so the transport takes the configuration default.
async fn udp_transport(id: u32, mtu: Option<u16>) -> TransportHandle {
    let (packet_tx, _packet_rx) = packet_channel(64);
    let transport_id = TransportId::new(id);
    let mut udp = UdpTransport::new(
        transport_id,
        Some(format!("udp{}", id)),
        crate::config::UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            mtu,
            ..Default::default()
        },
        packet_tx,
    );
    udp.start_async().await.unwrap();
    TransportHandle::Udp(udp)
}

#[tokio::test]
async fn test_transport_mtu_returns_min_across_operational() {
    // Multiple operational transports with varied MTUs. The picker must
    // return the smallest, deterministically, regardless of HashMap
    // iteration order. This is the core regression test for that.
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let udp1 = make_udp_transport_with_mtu(1, 1497).await;
    let udp2 = make_udp_transport_with_mtu(2, 1280).await;
    let udp3 = make_udp_transport_with_mtu(3, 1400).await;

    node.runtime.transports.insert(TransportId::new(1), udp1);
    node.runtime.transports.insert(TransportId::new(2), udp2);
    node.runtime.transports.insert(TransportId::new(3), udp3);

    // Expect the smallest (UDP-1280), not whichever HashMap iterates first.
    assert_eq!(node.transport_mtu(), 1280);

    // effective_ipv6_mtu = 1280 - 77 = 1203, max_mss = 1203 - 60 = 1143
    // (verifies the downstream clamp value).
    assert_eq!(node.effective_ipv6_mtu(), 1203);

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn the_tun_mss_ceiling_follows_a_transport_arriving_and_leaving() {
    // The TUN reader and writer used to be handed a `u16` computed once at
    // spawn. Every other consumer of `transport_mtu()` reads it live, so once
    // a transport could bind minutes after start the daemon reported one
    // effective MTU in `show_status` and clamped to another.
    //
    // Both directions. A narrow transport arriving has to tighten the ceiling
    // or traffic egressing over it is clamped too loose; the same transport
    // leaving has to release it, or unplugging a low-MTU adapter leaves the
    // node over-clamped until it restarts.
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let wide = make_udp_transport_with_mtu(1, 1452).await;
    node.runtime.transports.insert(TransportId::new(1), wide);
    node.refresh_tun_mss_ceiling();
    let wide_ceiling = node.tun_mss_ceiling();
    assert_eq!(
        wide_ceiling,
        crate::ipv6tun::icmp::mss_ceiling(1452),
        "the seeded ceiling must match the only bound transport"
    );

    // A narrower transport arrives after the TUN threads would already be
    // running. The shared ceiling has to tighten.
    let narrow = make_udp_transport_with_mtu(2, 1280).await;
    node.runtime.transports.insert(TransportId::new(2), narrow);
    node.refresh_tun_mss_ceiling();
    let narrow_ceiling = node.tun_mss_ceiling();
    assert_eq!(narrow_ceiling, crate::ipv6tun::icmp::mss_ceiling(1280));
    assert!(
        narrow_ceiling < wide_ceiling,
        "a narrower transport must tighten the clamp, not be ignored"
    );
    assert_eq!(
        narrow_ceiling,
        crate::ipv6tun::icmp::mss_ceiling(node.transport_mtu()),
        "the clamp and the reported MTU must not disagree"
    );

    // ...and leaving has to release it again.
    if let Some(mut gone) = node.runtime.transports.remove(&TransportId::new(2)) {
        gone.stop().await.ok();
    }
    node.refresh_tun_mss_ceiling();
    assert_eq!(
        node.tun_mss_ceiling(),
        wide_ceiling,
        "the ceiling must rise again when the narrow transport goes away"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn a_presence_edge_refreshes_the_tun_mss_ceiling_without_being_asked() {
    // The one above pins the arithmetic; this pins the wiring. A presence
    // edge arriving has to refresh the ceiling on its own — if the refresh is
    // dropped from the edge handlers the value silently stops tracking, which
    // is the defect in its original form.
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let (presence_tx, presence_rx) = tokio::sync::mpsc::channel(4);
    node.runtime
        .inlets
        .stage_presence(presence_tx.clone(), presence_rx);

    // Nothing bound: the conservative seed.
    node.refresh_tun_mss_ceiling();
    let seeded = node.tun_mss_ceiling();
    assert_eq!(seeded, crate::ipv6tun::icmp::mss_ceiling(1280));

    // A wide transport appears, and an edge announces it. No explicit
    // refresh call here — draining the edge is the whole trigger.
    let wide = make_udp_transport_with_mtu(1, 1452).await;
    node.runtime.transports.insert(TransportId::new(1), wide);
    presence_tx
        .send(crate::transport::TransportPresence {
            transport_id: TransportId::new(1),
            present: true,
            health_relevant: true,
        })
        .await
        .expect("presence edge queued");
    node.drain_transport_presence();

    assert_eq!(
        node.tun_mss_ceiling(),
        crate::ipv6tun::icmp::mss_ceiling(1452),
        "draining a presence edge must refresh the ceiling on its own"
    );
    assert_ne!(
        node.tun_mss_ceiling(),
        seeded,
        "the ceiling stayed at its seed, so the edge did not refresh it"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

/// Set up a running node with one wide (1452) UDP transport and a seeded
/// ceiling, plus a traversal handoff whose transport is narrower (1280).
///
/// The wide transport's id comes from the node's allocator: the counter does
/// not consult the transport map, so a hand-picked id would collide with the
/// one the adoption allocates and silently replace the wide transport.
async fn make_node_with_wide_transport_and_narrow_handoff() -> (Node, crate::EstablishedTraversal) {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);
    node.supervisor.force(NodeState::Running);

    let wide_id = node.allocate_transport_id();
    let wide = make_udp_transport_with_mtu(wide_id.as_u32(), 1452).await;
    node.runtime.transports.insert(wide_id, wide);
    node.refresh_tun_mss_ceiling();
    assert_eq!(
        node.tun_mss_ceiling(),
        crate::ipv6tun::icmp::mss_ceiling(1452),
        "the seeded ceiling must match the only bound transport"
    );

    let peer = make_node();
    let handoff = crate::EstablishedTraversal::new(
        "sess-mss",
        peer.npub(),
        "127.0.0.1:9".parse().unwrap(),
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
    )
    .with_transport_name("nostr-punched")
    .with_transport_config(crate::config::UdpConfig {
        mtu: Some(1280),
        ..Default::default()
    });
    (node, handoff)
}

/// The `UdpConfig` handed over with a traversal comes from the embedding
/// application, not from the node's configuration, whose bounds are applied
/// when the node is built.
#[tokio::test]
async fn an_adopted_traversal_transport_given_an_mtu_below_256_runs_at_256() {
    let (mut node, handoff) = make_node_with_wide_transport_and_narrow_handoff().await;
    let handoff = handoff.with_transport_config(crate::config::UdpConfig {
        mtu: Some(200),
        ..Default::default()
    });

    node.adopt_established_traversal(handoff)
        .await
        .expect("adoption succeeds");

    assert_eq!(node.transport_mtu(), 256);
}

#[tokio::test]
async fn adopting_a_narrower_traversal_transport_tightens_the_tun_mss_ceiling() {
    // An adopted traversal transport is bound the moment it is inserted, so
    // it enters the node's minimum transport MTU at once. Packet Too Big
    // reads that minimum live; the SYN clamp reads the shared ceiling. The
    // adoption itself has to refresh the ceiling or the two disagree until
    // some unrelated event happens to refresh it.
    let (mut node, handoff) = make_node_with_wide_transport_and_narrow_handoff().await;

    node.adopt_established_traversal(handoff)
        .await
        .expect("adoption succeeds");

    assert_eq!(
        node.transport_mtu(),
        1280,
        "precondition: the adopted transport must lower the node's transport MTU"
    );
    assert_eq!(
        node.tun_mss_ceiling(),
        crate::ipv6tun::icmp::mss_ceiling(1280),
        "adopting a narrower transport must tighten the clamp on its own"
    );
    assert_eq!(
        node.tun_mss_ceiling(),
        crate::ipv6tun::icmp::mss_ceiling(node.transport_mtu()),
        "the clamp and the Packet Too Big threshold must not disagree"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn dropping_an_unused_bootstrap_transport_restores_the_tun_mss_ceiling() {
    // The reverse: once the adopted transport's handshake is reaped and
    // nothing references it, the drop has to release the ceiling, or the
    // node stays over-clamped for every new TCP flow.
    let (mut node, handoff) = make_node_with_wide_transport_and_narrow_handoff().await;

    let result = node
        .adopt_established_traversal(handoff)
        .await
        .expect("adoption succeeds");
    assert_eq!(
        node.tun_mss_ceiling(),
        crate::ipv6tun::icmp::mss_ceiling(1280)
    );

    let link_id = node
        .links()
        .find(|link| link.transport_id() == result.transport_id)
        .map(|link| link.link_id())
        .expect("the adoption opened a link on the adopted transport");
    node.cleanup_stale_connection(link_id, 0).await;

    assert!(
        node.get_transport(&result.transport_id).is_none(),
        "precondition: reaping the handshake must drop the unused bootstrap transport"
    );
    assert_eq!(node.transport_mtu(), 1452);
    assert_eq!(
        node.tun_mss_ceiling(),
        crate::ipv6tun::icmp::mss_ceiling(1452),
        "dropping the narrow transport must release the clamp on its own"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn a_failed_traversal_adoption_leaves_the_tun_mss_ceiling_where_it_was() {
    // When the handshake cannot be started the adoption undoes its insert.
    // The ceiling has to follow the undo back, not stay at the narrow value
    // the insert set.
    let (mut node, handoff) = make_node_with_wide_transport_and_narrow_handoff().await;
    node.index_allocator = crate::utils::index::IndexAllocator::with_max_attempts(0);

    let result = node.adopt_established_traversal(handoff).await;
    assert!(
        result.is_err(),
        "the adoption must fail when no session index can be allocated"
    );
    assert_eq!(
        node.runtime.transports.len(),
        1,
        "the failed adoption must remove its transport, leaving only the wide one"
    );
    assert_eq!(
        node.tun_mss_ceiling(),
        crate::ipv6tun::icmp::mss_ceiling(1452),
        "a failed adoption must leave the clamp where it was"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_transport_mtu_fallback_when_no_operational_transports() {
    // No transports configured at all → falls back to 1280 (IPv6 minimum).
    let node = make_node();
    assert_eq!(node.transport_mtu(), 1280);
}

// ============================================================================
// Default MTUs carry every IPv6 packet up to the IPv6 minimum
// ============================================================================

/// An IPv6 packet from `tun_packet(node, dest)` padded to `len` bytes, with its
/// payload length field set to match.
fn sized_packet(node: &Node, dest: &NodeAddr, len: usize) -> Vec<u8> {
    use super::discovery::tun_packet;

    let mut pkt = tun_packet(node, dest);
    pkt.resize(len, 0);
    let payload = u16::try_from(len - 40).unwrap();
    pkt[4..6].copy_from_slice(&payload.to_be_bytes());
    pkt
}

#[tokio::test]
async fn test_node_with_a_default_udp_transport_forwards_a_1280_byte_ipv6_packet_and_reports_at_least_1280_for_a_larger_one()
 {
    use super::discovery::{assert_no_route, drain_tun, install_tun_channel};

    let mut node = make_node();
    let udp = udp_transport(1, None).await;
    assert!(
        udp.is_operational(),
        "setup: the inserted transport must be operational, so transport_mtu reads it and not the fallback"
    );
    node.runtime.transports.insert(TransportId::new(1), udp);
    assert_eq!(
        node.transport_mtu(),
        crate::config::UdpConfig::default().mtu(),
        "setup: the node's transport MTU is the UDP default"
    );
    let rx = install_tun_channel(&mut node);

    // A destination absent from the identity cache: a packet that passes the
    // size check is refused only for want of a route.
    let dest = *Identity::generate().node_addr();

    node.handle_tun_outbound(sized_packet(&node, &dest, 1280))
        .await;
    let answers = drain_tun(&rx);
    assert_eq!(
        answers.len(),
        1,
        "exactly one answer to the 1280-byte packet"
    );
    assert_ne!(
        answers[0][40],
        2,
        "a 1280-byte IPv6 packet drew Packet Too Big reporting {}",
        u32::from_be_bytes([
            answers[0][44],
            answers[0][45],
            answers[0][46],
            answers[0][47]
        ])
    );
    assert_no_route(&answers[0]);

    node.handle_tun_outbound(sized_packet(&node, &dest, 1281))
        .await;
    let answers = drain_tun(&rx);
    assert_eq!(
        answers.len(),
        1,
        "exactly one answer to the 1281-byte packet"
    );
    assert_eq!(answers[0][40], 2, "ICMPv6 type must be Packet Too Big");
    let reported = u32::from_be_bytes([
        answers[0][44],
        answers[0][45],
        answers[0][46],
        answers[0][47],
    ]);
    assert!(
        reported >= 1280,
        "Packet Too Big must report at least the IPv6 minimum, got {reported}"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[test]
fn test_node_with_only_a_default_udp_config_reports_an_ipv6_mtu_of_at_least_1280() {
    // Not started: transport_mtu takes the configured UDP instance's mtu().
    let node = make_healthy_node();
    assert!(
        node.runtime
            .transports
            .values()
            .all(|t| !t.is_operational()),
        "setup: no transport is operational, so the config fallback is read"
    );
    let mtu = node.effective_ipv6_mtu();
    assert!(mtu >= 1280, "effective IPv6 MTU at the default is {mtu}");
}

#[tokio::test]
async fn test_ipv6_shortfall_names_the_bytes_a_transport_below_1357_is_short_and_nothing_at_or_above_it()
 {
    let cases: [(Option<u16>, Option<u16>); 4] = [
        (Some(1280), Some(77)),
        (Some(1356), Some(1)),
        (Some(1357), None),
        (None, None),
    ];
    for (mtu, expected) in cases {
        let mut node = make_node();
        let udp = udp_transport(1, mtu).await;
        assert!(udp.is_operational(), "setup: transport operational");
        node.runtime.transports.insert(TransportId::new(1), udp);
        assert_eq!(
            node.ipv6_shortfall(),
            expected,
            "transport mtu {mtu:?}: effective IPv6 MTU {}",
            node.effective_ipv6_mtu()
        );
        for transport in node.runtime.transports.values_mut() {
            transport.stop().await.ok();
        }
    }

    // Nothing operational: nothing bound to judge, even though the
    // transport_mtu fallback would give an effective MTU below 1280.
    let node = make_node();
    assert_eq!(node.ipv6_shortfall(), None);
}

/// An Ethernet transport whose interface is absent is operational but bound
/// to nothing, so it gives no MTU to judge and must not draw the warning.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn test_ipv6_shortfall_is_none_when_the_only_transport_is_an_ethernet_one_whose_interface_is_absent()
 {
    use crate::config::EthernetConfig;
    use crate::transport::ethernet::EthernetTransport;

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
    let (tx, _rx) = packet_channel(8);
    let mut eth = EthernetTransport::new(TransportId::new(1), Some("lab".into()), config, tx);
    eth.start_async()
        .await
        .expect("an absent interface is not a start failure");
    let mut node = make_node();
    node.runtime
        .transports
        .insert(TransportId::new(1), TransportHandle::Ethernet(eth));
    let handle = node.runtime.transports.values().next().unwrap();
    assert!(
        handle.is_operational() && !handle.is_bound(),
        "setup: operational but not bound"
    );

    assert_eq!(
        node.ipv6_shortfall(),
        None,
        "effective IPv6 MTU {} from the fallback",
        node.effective_ipv6_mtu()
    );
}

#[tokio::test]
async fn test_transport_mtu_min_with_single_operational() {
    // Single transport: trivially returns its MTU. Pins the picker doesn't
    // accidentally drop down to a smaller fallback when one transport is
    // operational.
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let udp = make_udp_transport_with_mtu(1, 1452).await;
    node.runtime.transports.insert(TransportId::new(1), udp);

    assert_eq!(node.transport_mtu(), 1452);

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

// path_mtu_lookup seeding for direct-link (configured) peers — closes the
// B3 coverage gap where configured/auto-connect peers never go through the
// discovery Lookup flow and so their Ipv6Address was missing from
// path_mtu_lookup, causing the SYN-time TCP MSS clamp to fall back to the
// global ceiling.

/// A peer's node address and the key it derives from, for tests that seed
/// the path MTU map, which checks that the two agree.
fn seed_peer() -> (NodeAddr, crate::ipv6tun::link::PeerKey) {
    let identity = crate::Identity::generate();
    (
        *identity.node_addr(),
        crate::ipv6tun::link::PeerKey::from_xonly(&identity.pubkey()),
    )
}

#[tokio::test]
async fn test_seed_path_mtu_inserts_when_empty() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let udp = make_udp_transport_with_mtu(1, 1452).await;
    node.runtime.transports.insert(TransportId::new(1), udp);

    let (peer_addr, peer_key) = seed_peer();
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&peer_addr);
    let transport_addr = TransportAddr::from_string("10.0.0.2:2121");

    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(1), &transport_addr);

    let stored = node.path_mtu_lookup_get(&fips_addr);
    assert_eq!(
        stored,
        Some(1452),
        "Empty lookup should be seeded with the link MTU"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_seeded_narrow_link_mtu_reaches_the_clamp_as_a_tight_ceiling() {
    // The seed and the SYN-time MSS clamp are two halves of one mechanism: the
    // seed writes the node's own outgoing link MTU, the clamp reads it. A
    // narrow link is the case that matters, because BLE negotiates its MTU per
    // connection and lands below the remote-value floor routinely, and a
    // direct link has no forwarder to answer an over-large segment with
    // MtuExceeded. Driving the real seed rather than inserting into the map
    // pins that the clamp honours what the seed actually stores.
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let udp = make_udp_transport_with_mtu(1, 240).await;
    node.runtime.transports.insert(TransportId::new(1), udp);

    let (peer_addr, peer_key) = seed_peer();
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&peer_addr);
    let transport_addr = TransportAddr::from_string("10.0.0.6:2121");

    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(1), &transport_addr);

    assert_eq!(
        node.path_mtu_lookup_get(&fips_addr),
        Some(240),
        "the seed stores a narrow link MTU unchanged"
    );
    // 240 - 77 encap - 40 IPv6 - 20 TCP = 103. A clamp that discarded the
    // seeded value would advertise the 1143 conservative ceiling instead, and
    // every full-size segment would be refused by the transport with no
    // feedback to the TCP stack.
    assert_eq!(
        crate::ipv6tun::mss::per_flow_max_mss(&node.test_replica(), fips_addr.as_bytes(), 1360),
        103,
        "the clamp must honour the seeded link MTU, not fall back to 1143"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_seed_path_mtu_keeps_tighter_existing_value() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let udp = make_udp_transport_with_mtu(1, 1452).await;
    node.runtime.transports.insert(TransportId::new(1), udp);

    let (peer_addr, peer_key) = seed_peer();
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&peer_addr);
    let transport_addr = TransportAddr::from_string("10.0.0.3:2121");

    // Pre-populate with a tighter value, e.g. learned from discovery's
    // reverse-path bottleneck.
    node.path_mtu_lookup_insert(fips_addr, 1280);

    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(1), &transport_addr);

    let stored = node.path_mtu_lookup_get(&fips_addr);
    assert_eq!(
        stored,
        Some(1280),
        "Existing tighter value (1280) must not be loosened by direct-link seed (1452)"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_seed_path_mtu_tightens_looser_existing_value() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let udp = make_udp_transport_with_mtu(1, 1280).await;
    node.runtime.transports.insert(TransportId::new(1), udp);

    let (peer_addr, peer_key) = seed_peer();
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&peer_addr);
    let transport_addr = TransportAddr::from_string("10.0.0.4:2121");

    // Pre-populate with a looser stale value.
    node.path_mtu_lookup_insert(fips_addr, 1452);

    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(1), &transport_addr);

    let stored = node.path_mtu_lookup_get(&fips_addr);
    assert_eq!(
        stored,
        Some(1280),
        "Direct-link seed (1280) must overwrite looser existing value (1452)"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_seed_path_mtu_noop_for_unknown_transport() {
    let mut node = make_node();
    let (peer_addr, peer_key) = seed_peer();
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&peer_addr);
    let transport_addr = TransportAddr::from_string("10.0.0.5:2121");

    // No transport registered — call must be a no-op, not panic.
    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(99), &transport_addr);

    assert!(
        node.path_mtu_lookup_get(&fips_addr).is_none(),
        "Seed must be a no-op when transport_id is not registered"
    );
}

/// Every line a seed logs prints under the lookup handler's module, which is
/// not the module the code is in, so a log filter that names it goes on
/// matching.
#[tokio::test]
async fn every_line_of_a_path_mtu_seed_is_logged_under_the_lookup_handlers_module() {
    let mut node = make_node();
    // Too narrow for a TCP payload byte, so the seed warns as well.
    let udp = make_udp_transport_with_mtu(1, 100).await;
    node.runtime.transports.insert(TransportId::new(1), udp);
    let (peer, key) = seed_peer();
    let addr = TransportAddr::from_string("10.0.0.13:2121");
    let (logs, guard) = crate::testutil::capture_logs_scoped();

    // No such transport; then the first seed, and one that changes nothing.
    for transport in [99, 1, 1] {
        node.seed_path_mtu_for_link_peer(&peer, key, TransportId::new(transport), &addr);
    }
    drop(guard);

    let lines: Vec<_> = logs
        .records()
        .into_iter()
        .map(|(_, target, message)| (target, message))
        .collect();
    let warned = "Link MTU leaves no room for a TCP payload byte; TCP to this peer \
                  will not work until the link or the transport's mtu setting changes";
    let want = [
        "seed_path_mtu_for_link_peer: transport not registered, skipping seed",
        warned,
        "seed_path_mtu_for_link_peer: wrote link MTU",
        warned,
        "seed_path_mtu_for_link_peer: keeping tighter existing value",
    ]
    .map(|message| ("fips::node::handlers::lookup", message.to_string()));
    assert_eq!(lines, want, "defect: the module a seed's lines print under");

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

/// The upgrade case, and the reason the seeding transport is tracked.
///
/// A peer first reachable only over a narrow link, then moving to a wider
/// one, must not stay clamped to the narrow link's MTU. Every writer of
/// The tighter value is kept, so without recording which link
/// a value described, the low MTU outlives the link it came from and pins the
/// peer for the process lifetime.
#[tokio::test]
async fn test_seed_path_mtu_reseeds_when_peer_moves_to_wider_transport() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let narrow = make_udp_transport_with_mtu(1, 1280).await;
    let wide = make_udp_transport_with_mtu(2, 1452).await;
    node.runtime.transports.insert(TransportId::new(1), narrow);
    node.runtime.transports.insert(TransportId::new(2), wide);

    let (peer_addr, peer_key) = seed_peer();
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&peer_addr);
    let narrow_addr = TransportAddr::from_string("10.0.0.6:2121");
    let wide_addr = TransportAddr::from_string("10.0.0.7:2121");

    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(1), &narrow_addr);
    assert_eq!(
        node.path_mtu_lookup_get(&fips_addr),
        Some(1280),
        "first seed takes the narrow link's MTU"
    );

    // The peer moves to the wider transport.
    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(2), &wide_addr);
    assert_eq!(
        node.path_mtu_lookup_get(&fips_addr),
        Some(1452),
        "a seed from a different transport must replace a value describing \
         the link the peer has left"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

/// A value learned *about the narrow link* is discarded on the move too — it
/// measured a path the peer no longer uses.
#[tokio::test]
async fn test_seed_path_mtu_discards_learned_value_from_abandoned_link() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let narrow = make_udp_transport_with_mtu(1, 1280).await;
    let wide = make_udp_transport_with_mtu(2, 1452).await;
    node.runtime.transports.insert(TransportId::new(1), narrow);
    node.runtime.transports.insert(TransportId::new(2), wide);

    let (peer_addr, peer_key) = seed_peer();
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&peer_addr);
    let narrow_addr = TransportAddr::from_string("10.0.0.8:2121");
    let wide_addr = TransportAddr::from_string("10.0.0.9:2121");

    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(1), &narrow_addr);
    // Reactive MtuExceeded tightens further, still on the narrow link.
    node.path_mtu_lookup_insert(fips_addr, 900);

    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(2), &wide_addr);
    assert_eq!(
        node.path_mtu_lookup_get(&fips_addr),
        Some(1452),
        "a tighter value measured on the abandoned link must not clamp the new one"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

/// The guard against over-loosening. Promotion re-seeds on every handshake,
/// so discarding a tighter learned value on a *same-link* re-seed would reset
/// genuine PMTU discovery repeatedly and the estimate would never converge.
#[tokio::test]
async fn test_seed_path_mtu_keeps_tighter_value_when_reseeding_same_transport() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let udp = make_udp_transport_with_mtu(1, 1452).await;
    node.runtime.transports.insert(TransportId::new(1), udp);

    let (peer_addr, peer_key) = seed_peer();
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&peer_addr);
    let transport_addr = TransportAddr::from_string("10.0.0.10:2121");

    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(1), &transport_addr);
    // Reactive learning tightens the same link.
    node.path_mtu_lookup_insert(fips_addr, 1200);

    // Re-promotion on the same transport.
    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(1), &transport_addr);
    assert_eq!(
        node.path_mtu_lookup_get(&fips_addr),
        Some(1200),
        "re-seeding the same link must not undo reactive learning"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

/// The seeding record is bounded by the same lifecycle that writes it.
///
/// Promotion seeds; release drops. Without the release the map keeps a row
/// per peer this node has ever linked with, for the life of the process, and
/// the two stores drift apart: the value is gone while the record still
/// names the transport that supplied it.
#[tokio::test]
async fn test_releasing_a_path_drops_the_seeding_transport_record_with_the_value() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let udp = make_udp_transport_with_mtu(1, 1452).await;
    node.runtime.transports.insert(TransportId::new(1), udp);

    let (peer_addr, peer_key) = seed_peer();
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&peer_addr);
    let transport_addr = TransportAddr::from_string("10.0.0.11:2121");

    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(1), &transport_addr);
    assert_eq!(
        node.path_mtus.seeded_by(&fips_addr),
        Some(TransportId::new(1)),
        "the seed records the transport it came from"
    );

    // No entry in `node.peers`, so nothing reseeds behind the release — the
    // departed-peer case.
    node.path_mtu_lookup_release(&peer_addr);

    assert!(
        node.path_mtu_lookup_get(&fips_addr).is_none(),
        "release drops the stored value"
    );
    assert!(
        node.path_mtus.seeded_by(&fips_addr).is_none(),
        "release must drop the seeding record with it, or the map grows for \
         the life of the process"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

/// The live-link case: release is immediately followed by a reseed, so both
/// stores come back rather than leaving a linked peer on the fallback ceiling.
#[tokio::test]
async fn test_releasing_a_path_for_a_still_linked_peer_reseeds_both_stores() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);

    let udp = make_udp_transport_with_mtu(1, 1452).await;
    node.runtime.transports.insert(TransportId::new(1), udp);

    let identity = make_peer_identity();
    let peer_addr = *identity.node_addr();
    let peer_key = crate::ipv6tun::link::PeerKey::from_xonly(&identity.pubkey());
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&peer_addr);
    let transport_addr = TransportAddr::from_string("10.0.0.12:2121");

    let mut peer = crate::peer::ActivePeer::new(identity, LinkId::new(1), 0);
    peer.set_current_addr(TransportId::new(1), transport_addr.clone());
    node.peers.raw().insert(peer_addr, peer);

    node.seed_path_mtu_for_link_peer(&peer_addr, peer_key, TransportId::new(1), &transport_addr);
    node.path_mtu_lookup_release(&peer_addr);

    assert_eq!(
        node.path_mtu_lookup_get(&fips_addr),
        Some(1452),
        "a peer whose link is still up is reseeded from that link"
    );
    assert_eq!(
        node.path_mtus.seeded_by(&fips_addr),
        Some(TransportId::new(1)),
        "and the seeding record comes back with it, so a later move is still \
         detectable"
    );

    for transport in node.runtime.transports.values_mut() {
        transport.stop().await.ok();
    }
}

// === Outbound admission gate tests ===

/// Inject `count` synthetic active peers into `node.peers` so peer_count()
/// reflects a desired saturation level for admission-gate tests.
fn inject_dummy_peers(node: &mut Node, count: usize) {
    use crate::peer::ActivePeer;
    for i in 0..count {
        let identity = make_peer_identity();
        let addr = *identity.node_addr();
        let peer = ActivePeer::new(identity, LinkId::new((i + 1) as u64), 0);
        node.peers.raw().insert(addr, peer);
    }
}

#[test]
fn outbound_admission_check_direct() {
    // max_peers cap honored: above-cap returns false, below-cap returns true.
    let mut node = make_node_with_max_peers(3);

    assert!(node.outbound_admission_check(), "0/3 should be admissible");
    inject_dummy_peers(&mut node, 2);
    assert!(node.outbound_admission_check(), "2/3 should be admissible");
    inject_dummy_peers(&mut node, 1);
    assert!(
        !node.outbound_admission_check(),
        "3/3 (at cap) should suppress"
    );
    inject_dummy_peers(&mut node, 1);
    assert!(
        !node.outbound_admission_check(),
        "4/3 (above cap) should suppress"
    );

    // No-cap sentinel: max_peers == 0 admits unconditionally.
    let mut uncapped = make_node_with_max_peers(0);
    assert!(uncapped.outbound_admission_check());
    inject_dummy_peers(&mut uncapped, 50);
    assert!(
        uncapped.outbound_admission_check(),
        "max_peers=0 (no cap) must always admit"
    );
}

#[tokio::test]
async fn process_pending_retries_gated_at_capacity() {
    let mut node = make_node_with_max_peers(2);
    inject_dummy_peers(&mut node, 2);

    // Queue a retry that would otherwise be due.
    let peer_identity = Identity::generate();
    let peer_npub = peer_identity.npub();
    let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();
    let mut state = super::super::peering::retry::RetryState::new(crate::config::PeerConfig::new(
        peer_npub,
        "udp",
        "127.0.0.1:9",
    ));
    state.retry_after = None;
    state.reconnect = true;
    node.peering
        .reconciler
        .retry_pending
        .insert(peer_node_addr, state);

    let before_peers = node.peer_count();
    let before_connections = node.connection_count();

    // Running gate so the admission short-circuit (not the startup gate) is what
    // suppresses the dial — the fingerprint this test asserts on.
    node.supervisor.force(crate::node::NodeState::Running);
    node.process_pending_retries(peering_at(1_000)).await;

    // At capacity: gate short-circuits before due-list collection. The
    // retry entry must still be present (untouched) and no connection
    // attempt may have been started. Without the gate, the due-list
    // collector would pick the entry up, fire `initiate_peer_connection`
    // (which fails without a registered transport), and the failure
    // handler would call `schedule_retry`, bumping `retry_count` to 1.
    let state = node
        .peering
        .reconciler
        .retry_pending
        .get(&peer_node_addr)
        .expect("retry entry must be preserved when suppressed at capacity");
    assert_eq!(
        state.retry_count, 0,
        "gate must short-circuit before initiate_peer_connection; \
         a bumped retry_count is the fingerprint of the ungated path"
    );
    assert_eq!(
        state.retry_after, None,
        "gate must short-circuit before initiate_peer_connection; \
         retry_after still unset means no attempt fired"
    );
    assert_eq!(
        node.peer_count(),
        before_peers,
        "no peer adoption while suppressed"
    );
    assert_eq!(
        node.connection_count(),
        before_connections,
        "no connection initiated while suppressed"
    );
}

/// A TCP listener that accepts connections and then never speaks. A relay
/// URL pointed at it makes the nostr client's websocket handshake hang, so
/// `refetch_advert_for_stale_check` burns its full 2s fetch timeout without
/// any network egress.
fn spawn_blackhole_relay() -> String {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind blackhole listener");
    let port = listener.local_addr().expect("blackhole local addr").port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept() {
            held.push(stream);
        }
    });
    format!("ws://127.0.0.1:{port}")
}

/// The author filter on advert selection must not swallow a genuine eviction.
///
/// Dropping foreign-authored events narrows what the selection can return, and
/// the eviction arm is guarded on a relay having finished its answer with
/// nothing at all. If that guard is written too broadly it also suppresses the
/// real case this function exists for: the peer withdrew its advert and the
/// cached entry has to go. Discriminator: a seeded cache entry plus a relay
/// that holds nothing and says so must still come back `Evicted` with the
/// entry gone.
#[tokio::test]
async fn refetch_still_evicts_a_cached_advert_when_the_relays_return_nothing() {
    let peer_npub = Identity::generate().npub();
    let bootstrap = crate::nostr::NostrRendezvous::new_for_test();
    let relay = nostr_sdk::local_relay::LocalRelay::builder().build();
    relay.run().await.expect("the in-process relay starts");
    bootstrap
        .set_advert_relays_for_test(vec![relay.url().await.to_string()])
        .await;

    let endpoint = crate::nostr::OverlayEndpointAdvert {
        transport: crate::nostr::OverlayTransportKind::Udp,
        addr: "203.0.113.7:2121".to_string(),
    };
    let advert =
        crate::nostr::NostrRendezvous::cached_advert_for_test(peer_npub.clone(), endpoint, 1_000);
    bootstrap
        .insert_advert_for_test(peer_npub.clone(), advert)
        .await;

    let outcome = bootstrap.refetch_advert_for_stale_check(&peer_npub).await;

    assert_eq!(
        outcome,
        crate::nostr::NostrRefetchOutcome::Evicted,
        "an empty relay answer is still evidence the advert is gone"
    );
    assert!(
        bootstrap
            .cached_created_at_for_test(&peer_npub)
            .await
            .is_none(),
        "the stale entry should have been removed from the cache"
    );
}

/// The per-tick retry loop must not await the pre-dial advert refetch.
///
/// `process_pending_retries` runs inline on the node's 1s rx-loop tick. Each
/// due peer's refetch carries a 2s relay-fetch timeout, so awaiting it stalls
/// the whole tick by 2s per peer — up to `MAX_RETRY_CONNECTIONS_PER_TICK`
/// times in one tick body. The refresh is fire-and-forget: it exists to make
/// the *next* retry dial a fresh endpoint, and retries are backoff-paced.
///
/// Discriminator: wall-clock duration of one `process_pending_retries` call
/// with several due peers whose refetches all hang. Awaited, the call takes
/// `2s * peers`; spawned, it returns without waiting on any of them.
#[tokio::test]
async fn process_pending_retries_does_not_await_advert_refetch() {
    use std::time::Instant;

    const DUE_PEERS: usize = 4;
    // Awaited: >= 8s (4 x 2s). Spawned: milliseconds. A 3s bound sits far
    // from both, so neither machine load nor the 2s timeout's own slack can
    // flip the verdict.
    const MAX_TICK_MS: u128 = 3_000;

    let mut node = make_node_with_max_peers(64);

    let bootstrap = crate::nostr::NostrRendezvous::new_for_test();
    bootstrap
        .set_advert_relays_for_test(vec![spawn_blackhole_relay()])
        .await;
    node.runtime
        .features
        .nostr_mut()
        .set_engine(Arc::new(bootstrap));
    // Running gate, so the admission short-circuit is not what suppresses the
    // dial — same fingerprint the capacity-gate test relies on.
    node.supervisor.force(crate::node::NodeState::Running);

    let mut queued = Vec::new();
    for _ in 0..DUE_PEERS {
        let peer_npub = Identity::generate().npub();
        let peer_node_addr = *PeerIdentity::from_npub(&peer_npub).unwrap().node_addr();
        let mut state = super::super::peering::retry::RetryState::new(
            crate::config::PeerConfig::new(peer_npub, "udp", "127.0.0.1:9"),
        );
        state.retry_after = None;
        state.reconnect = true;
        node.peering
            .reconciler
            .retry_pending
            .insert(peer_node_addr, state);
        queued.push(peer_node_addr);
    }

    let started = Instant::now();
    node.process_pending_retries(peering_at(1_000)).await;
    let elapsed = started.elapsed();

    assert!(
        elapsed.as_millis() < MAX_TICK_MS,
        "retry tick must not block on the advert refetch: took {}ms for {} due peers \
         (a per-peer 2s relay-fetch timeout awaited inline is the fingerprint)",
        elapsed.as_millis(),
        DUE_PEERS
    );

    // The rest of the loop body is unchanged: every due peer was still
    // attempted, failed for want of a transport, and was rescheduled.
    for addr in &queued {
        let state = node
            .peering
            .reconciler
            .retry_pending
            .get(addr)
            .expect("due peer must remain queued after a failed attempt");
        assert_eq!(
            state.retry_count, 1,
            "each due peer must still have been attempted and rescheduled"
        );
    }
}

#[tokio::test]
async fn poll_nostr_rendezvous_established_gated_at_capacity() {
    use crate::nostr::EstablishedTraversal;
    use std::net::UdpSocket;

    let mut node = make_node_with_max_peers(2);
    inject_dummy_peers(&mut node, 2);

    let bootstrap = Arc::new(NostrRendezvous::new_for_test());
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind local UDP socket");
    let remote_addr = "127.0.0.1:9999".parse().expect("parse remote addr");
    let peer_identity = Identity::generate();
    bootstrap.push_event_for_test(BootstrapEvent::Established {
        traversal: EstablishedTraversal::new(
            "cap-test-session",
            peer_identity.npub(),
            remote_addr,
            socket,
        ),
    });
    node.runtime
        .features
        .nostr_mut()
        .set_engine(bootstrap.clone());

    let before_peers = node.peer_count();
    let before_links = node.link_count();
    let before_connections = node.connection_count();

    node.poll_nostr_rendezvous().await;

    assert_eq!(
        node.peer_count(),
        before_peers,
        "Established event must not add a peer while at capacity"
    );
    assert_eq!(
        node.link_count(),
        before_links,
        "Established event must not allocate a link while at capacity"
    );
    assert_eq!(
        node.connection_count(),
        before_connections,
        "Established event must not start a handshake while at capacity"
    );
}

/// Two-node UDP scaffold for driving a full Noise XX handshake
/// (Msg1 -> Msg2 -> Msg3) from `node_a` (initiator) into `node_b`
/// (responder, the unit under test). Mirrors `test_two_node_handshake_udp`
/// in `handshake.rs`, condensed for the cap-check tests.
///
/// `node_a` and `node_b` must already have a UDP transport under
/// `TransportId::new(1)`; the test passes in the bound local addrs and the
/// two receive channels. After this returns, `node_b` has processed the
/// initiator's Msg3 and the cap-enforcement decision has been made. Returns
/// the initiator's `NodeAddr`.
///
/// Critically for the silent-drop test: `node_a` is the only initiator —
/// `node_b` never dials `node_a`, so there is no pending-outbound connection
/// to bypass the cap. The inbound peer is therefore truly unsolicited.
async fn drive_xx_handshake(
    node_a: &mut Node,
    node_b: &mut Node,
    transport_id: TransportId,
    addr_b: std::net::SocketAddr,
    packet_rx_a: &mut crate::transport::PacketRx,
    packet_rx_b: &mut crate::transport::PacketRx,
) -> NodeAddr {
    use crate::proto::fmp::wire::build_msg1;
    use tokio::time::{Duration, timeout};

    let remote_addr_b = TransportAddr::from_string(&addr_b.to_string());

    let peer_b_identity = PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full());

    // node_a initiates the outbound handshake.
    let link_id_a = node_a.allocate_link_id();
    let our_lease_a = fips_core::proto::rekey::allocate(&mut node_a.index_allocator).unwrap();
    let our_index_a = SessionIndex::new(our_lease_a.index());
    // Mirror the production dial path: the seam seeds the outbound leg's
    // control machine, which owns the handshake crypto.
    node_a
        .seed_handshake_machine(
            HandshakeSeed::outbound(link_id_a, peer_b_identity, 1000)
                .with_our_index(our_lease_a)
                .with_transport_id(transport_id)
                .with_source_addr(remote_addr_b.clone()),
        )
        .unwrap();
    let our_keypair_a = node_a.identity().keypair();
    let startup_epoch_a = node_a.startup_epoch();
    let noise_msg1 = node_a
        .handshakes
        .get_mut(&link_id_a)
        .unwrap()
        .start_handshake(our_keypair_a, startup_epoch_a, LegStamp::at(1000))
        .unwrap();
    let wire_msg1 = build_msg1(our_index_a, &noise_msg1);

    let link_a = Link::connectionless(
        link_id_a,
        transport_id,
        remote_addr_b.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node_a.links.raw().insert(link_id_a, link_a);
    node_a
        .pending_outbound
        .raw()
        .insert((transport_id, our_index_a.as_u32()), link_id_a);

    let transport = node_a.runtime.transports.get(&transport_id).unwrap();
    transport
        .send(&remote_addr_b, &wire_msg1)
        .await
        .expect("Failed to send msg1");

    // node_b receives Msg1, replies Msg2 (XX: no promotion yet).
    let packet_b = timeout(Duration::from_secs(1), packet_rx_b.recv())
        .await
        .expect("Timeout waiting for msg1")
        .expect("Channel closed");
    node_b.handle_msg1(packet_b).await;

    // node_a receives Msg2, sends Msg3, promotes locally.
    let packet_a = timeout(Duration::from_secs(1), packet_rx_a.recv())
        .await
        .expect("Timeout waiting for msg2")
        .expect("Channel closed");
    node_a.handle_msg2(packet_a).await;

    // node_b receives Msg3 — the cap-enforcement decision happens here.
    let packet_b_msg3 = timeout(Duration::from_secs(1), packet_rx_b.recv())
        .await
        .expect("Timeout waiting for msg3")
        .expect("Channel closed");
    node_b.handle_msg3(packet_b_msg3).await;

    *PeerIdentity::from_pubkey_full(node_a.identity().pubkey_full()).node_addr()
}

/// Register a UDP transport on `node` under `TransportId::new(1)`, returning
/// the bound local address and the packet receive channel.
async fn register_udp_transport(
    node: &mut Node,
) -> (std::net::SocketAddr, crate::transport::PacketRx) {
    use crate::config::UdpConfig;

    let transport_id = TransportId::new(1);
    let udp_config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };
    let (packet_tx, packet_rx) = packet_channel(64);
    let mut transport = UdpTransport::new(transport_id, None, udp_config, packet_tx);
    transport.start_async().await.unwrap();
    let addr = transport.local_addr().unwrap();
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(transport));
    (addr, packet_rx)
}

// The inbound max_peers cap on the XX FMP handshake is enforced solely by
// the late `install_handshake` check (the early `handle_msg3` gate was
// removed: on XX, identity isn't known until Msg3, by which point all three
// messages have crossed the wire, so an early gate saved no bytes and
// duplicated the late check's peer set). These two tests assert the
// path-agnostic invariant — no promotion over cap, peer count unchanged, no
// index-allocator/connection leak — driven through the full XX three-message
// pump. They do NOT assert the IK "no Msg2 on the wire" discriminator
// (false on XX: Msg2 is the responder ephemeral, sent before identity is
// known), nor the IK rate-limiter rebalance (the msg3 cap-reject path does
// not touch `msg1_rate_limiter`).
#[tokio::test]
async fn handle_msg3_silent_drops_at_cap_for_new_peer() {
    let transport_id = TransportId::new(1);

    // node_b is the cap'd unit under test: max_peers=1, already at cap.
    let mut node_b = make_node_with_max_peers(1);
    inject_dummy_peers(&mut node_b, 1);
    assert_eq!(node_b.peer_count(), 1, "precondition: node_b at cap");

    // node_a is a truly-unsolicited inbound initiator. node_b never dials
    // node_a, so `is_pending_outbound` is false and the cap (not the
    // cross-connection path) governs.
    let mut node_a = make_node();

    let (addr_b, mut packet_rx_b) = register_udp_transport(&mut node_b).await;
    let (_addr_a, mut packet_rx_a) = register_udp_transport(&mut node_a).await;

    // Snapshot node_b resource state before the over-cap handshake.
    let before_peers = node_b.peer_count();
    let before_connections = node_b.connection_count();
    let before_links = node_b.link_count();
    let before_index_count = node_b.index_allocator.count();

    let peer_a_node_addr = drive_xx_handshake(
        &mut node_a,
        &mut node_b,
        transport_id,
        addr_b,
        &mut packet_rx_a,
        &mut packet_rx_b,
    )
    .await;

    // Path-agnostic invariant: no promotion over cap.
    assert_eq!(
        node_b.peer_count(),
        before_peers,
        "cap'd node must not promote a net-new peer over max_peers"
    );
    assert!(
        !node_b.peers.contains_key(&peer_a_node_addr),
        "denied peer must not appear in node_b's peers map"
    );

    // Resource non-leak: the rejected handshake's connection, link, and
    // allocated index must all be released, returning node_b to its
    // pre-handshake bookkeeping baseline.
    assert_eq!(
        node_b.connection_count(),
        before_connections,
        "rejected handshake's pending connection must be cleaned up"
    );
    assert_eq!(
        node_b.link_count(),
        before_links,
        "rejected handshake's link must be removed"
    );
    assert_eq!(
        node_b.index_allocator.count(),
        before_index_count,
        "rejected handshake's allocated session index must be freed"
    );

    // The refusal is counted as the cap's, not as a bad state.
    let hs = &node_b.stats().handshake;
    assert_eq!(hs.max_peers, 1, "the cap refusal must count as max_peers");
    assert_eq!(
        hs.bad_state, 0,
        "the cap refusal must not count as bad_state"
    );
}

/// Regression guard: a full XX handshake from a KNOWN-identity peer at cap
/// must be admitted (reconnect/cross-connection bypass), not evicted. The
/// existing peer's key must remain present and the peer count must hold.
#[tokio::test]
async fn handle_msg3_admits_existing_peer_at_cap() {
    let transport_id = TransportId::new(1);

    // node_a is the initiator whose identity we pre-insert as node_b's
    // existing peer, so node_b is at cap WITH the incoming peer already known.
    let mut node_a = make_node();
    let mut node_b = make_node_with_max_peers(1);

    let existing_pid = PeerIdentity::from_pubkey_full(node_a.identity().pubkey_full());
    let existing_node_addr = *existing_pid.node_addr();
    {
        use crate::peer::ActivePeer;
        let peer = ActivePeer::new(existing_pid, LinkId::new(7777), 0);
        node_b.peers.raw().insert(existing_node_addr, peer);
    }
    assert_eq!(
        node_b.peer_count(),
        1,
        "precondition: node_b at cap with node_a already known"
    );

    let (addr_b, mut packet_rx_b) = register_udp_transport(&mut node_b).await;
    let (_addr_a, mut packet_rx_a) = register_udp_transport(&mut node_a).await;

    let peer_a_node_addr = drive_xx_handshake(
        &mut node_a,
        &mut node_b,
        transport_id,
        addr_b,
        &mut packet_rx_a,
        &mut packet_rx_b,
    )
    .await;
    assert_eq!(
        peer_a_node_addr, existing_node_addr,
        "sanity: initiator carries the existing peer's NodeAddr"
    );

    // The known peer is admitted (session replaced cleanly), not evicted,
    // and the cap is not breached.
    assert_eq!(
        node_b.peer_count(),
        1,
        "peer count must hold at cap (known peer admitted, not double-counted)"
    );
    assert!(
        node_b.peers.contains_key(&existing_node_addr),
        "existing peer must still be present after a known-peer reconnect"
    );
}

/// App-owned TUN seam: `enable_app_owned_tun` wires the embedder's packet
/// channels (an Android `VpnService` owns the fd) and marks the TUN active so
/// `start()` skips system-TUN creation.
#[test]
fn app_owned_tun_seam_wires_channels() {
    let mut config = crate::Config::new();
    config.tun.enabled = true;
    let mut node = make_node_with(config);

    let (outbound_tx, tun_rx) = node.enable_app_owned_tun();

    // TUN is active and the inbound (mesh→app) sender is installed, so `start()`
    // will skip `TunDevice::create` (it gates on `tun_tx.is_none()`).
    assert_eq!(node.tun_state(), crate::ipv6tun::tun::TunState::Active);
    assert!(node.tun_tx().is_some(), "inbound sender installed");

    // mesh → app: a packet the node delivers to its `tun_tx` reaches the app's rx.
    let pkt = vec![0x60u8, 0, 0, 0, 0, 0];
    node.tun_tx().unwrap().send(pkt.clone()).unwrap();
    assert_eq!(
        tun_rx
            .recv_timeout(std::time::Duration::from_millis(200))
            .unwrap(),
        pkt,
        "the app pulls the same bytes the node wrote",
    );

    // app → mesh: the returned sender is live (its matching rx is held by the node
    // and drained by `run_rx_loop` → `handle_tun_outbound`).
    assert!(outbound_tx.try_send(vec![0x60]).is_ok());
}

/// With an app-owned TUN configured, `start()` must NOT create a system TUN
/// device: it leaves `tun_name` unset (a real device records its interface name)
/// and keeps the TUN `Active` with the app-owned channels.
#[tokio::test]
async fn start_skips_system_tun_when_app_owned() {
    // Mirror `make_healthy_node` (one loopback UDP transport so bring-up
    // reaches `Full`), plus tun.enabled so the Tun child WOULD spawn if the
    // app-owned gate failed.
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.dns.enabled = false;
    config.tun.enabled = true;
    let mut node = make_node_with(config);

    let (_outbound_tx, _tun_rx) = node.enable_app_owned_tun();
    node.start().await.unwrap();

    // No system device was created (that path records the interface name); the
    // app-owned TUN stayed active.
    assert!(
        node.tun_name().is_none(),
        "app-owned TUN must not create a named system device",
    );
    assert_eq!(node.tun_state(), crate::ipv6tun::tun::TunState::Active);

    node.stop().await.unwrap();
}

/// An app-owned TUN spawns no Tun child, so `start()` itself must warn when
/// the transports cannot carry a 1280-byte IPv6 packet, once, and stay quiet
/// at the default UDP MTU.
#[tokio::test]
async fn test_start_with_an_app_owned_tun_warns_once_when_the_udp_mtu_is_too_small_for_a_1280_byte_ipv6_packet_and_not_at_the_default()
 {
    for (mtu, expected) in [(Some(1280), 1), (None, 0)] {
        let mut config = crate::Config::new();
        config.transports.udp =
            crate::config::TransportInstances::Single(crate::config::UdpConfig {
                bind_addr: Some("127.0.0.1:0".to_string()),
                mtu,
                ..Default::default()
            });
        config.dns.enabled = false;
        config.tun.enabled = true;
        let mut node = make_node_with(config);
        let (_outbound_tx, _tun_rx) = node.enable_app_owned_tun();

        let (logs, guard) = crate::testutil::capture_logs_scoped();
        node.start().await.unwrap();
        drop(guard);

        let warnings = logs.warnings();
        let hits = warnings
            .iter()
            .filter(|line| line.contains("too small for the IPv6 minimum"))
            .count();
        assert_eq!(hits, expected, "udp mtu {mtu:?}: {warnings:?}");
        node.stop().await.unwrap();
    }
}

/// Config for the app-owned-UDP-fd tests: one loopback UDP transport on an
/// ephemeral port and no DNS, mirroring `make_healthy_node`.
#[cfg(unix)]
fn udp_loopback_config() -> crate::Config {
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.dns.enabled = false;
    config
}

/// App-owned UDP fd seam: the embedder gets the descriptor of the socket the
/// transport actually bound, and gets it only once the bind has happened —
/// there is no fd to hand out before `start()`.
#[cfg(unix)]
#[tokio::test]
async fn app_owned_udp_fd_seam_delivers_the_bound_socket() {
    let mut node = make_node_with(udp_loopback_config());
    let rx = node.enable_app_owned_udp_fd();

    assert!(
        rx.try_recv().is_err(),
        "nothing is delivered at arm time — the socket is not bound until start()",
    );

    node.start().await.unwrap();

    let socket = rx
        .try_recv()
        .expect("the seam fires once the UDP socket is bound");
    let live_fd = node
        .runtime
        .transports
        .values()
        .next()
        .expect("the loopback UDP transport came up")
        .raw_fd();
    assert_eq!(
        Some(socket.fd),
        live_fd,
        "the delivered fd must be the live transport's socket, not some other descriptor",
    );
    assert_eq!(
        socket.instance, None,
        "a `Single` UDP config has no instance name to report",
    );

    assert!(
        rx.try_recv().is_err(),
        "one UDP transport bound means exactly one delivery",
    );

    node.stop().await.unwrap();
}

/// One message per UDP transport that binds: an embedder pinning sockets to a
/// network needs every listener's fd, not just the first, so the seam does not
/// latch after the first send.
#[cfg(unix)]
#[tokio::test]
async fn app_owned_udp_fd_seam_delivers_every_udp_listener_that_binds() {
    let mut listeners = std::collections::HashMap::new();
    for name in ["main", "backup"] {
        listeners.insert(
            name.to_string(),
            crate::config::UdpConfig {
                bind_addr: Some("127.0.0.1:0".to_string()),
                ..Default::default()
            },
        );
    }
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Named(listeners);
    config.dns.enabled = false;

    let mut node = make_node_with(config);
    let rx = node.enable_app_owned_udp_fd();
    node.start().await.unwrap();

    let mut delivered: Vec<_> = rx
        .try_iter()
        .map(|socket| (socket.instance, socket.fd))
        .collect();
    delivered.sort_unstable();
    let mut live: Vec<_> = node
        .runtime
        .transports
        .values()
        .filter_map(|handle| {
            handle
                .raw_fd()
                .map(|fd| (handle.name().map(str::to_string), fd))
        })
        .collect();
    live.sort_unstable();
    assert_eq!(
        delivered, live,
        "every UDP listener that bound must be handed out, not just the first",
    );
    assert_eq!(delivered.len(), 2, "both named listeners bound");

    // The label is what makes two descriptors usable: an embedder pins each
    // socket to a different network, and arrival order — the transports come
    // out of a `HashMap` — cannot tell it which is which.
    let names: Vec<_> = delivered
        .iter()
        .map(|(instance, _)| instance.as_deref())
        .collect();
    assert!(
        names.contains(&Some("main")) && names.contains(&Some("backup")),
        "each fd names the configured instance it belongs to, got {names:?}",
    );
    assert_ne!(
        delivered[0].1, delivered[1].1,
        "two instances are two distinct sockets",
    );

    node.stop().await.unwrap();
}

/// No UDP transport means no fd: the channel stays silent rather than
/// delivering a sentinel, so a receive that times out is how an embedder tells
/// "there is no socket" from "here is the socket".
#[cfg(unix)]
#[tokio::test]
async fn app_owned_udp_fd_seam_stays_silent_without_a_udp_transport() {
    let mut config = crate::Config::new();
    config.dns.enabled = false;
    let mut node = make_node_with(config);
    let rx = node.enable_app_owned_udp_fd();

    // A node with no transports configured fails bring-up with
    // `NoOperationalTransports`; asserted so this test cannot silently stop
    // exercising the no-UDP path if that outcome ever changes.
    let started = node.start().await;
    assert!(
        started.is_err(),
        "a transportless node has no operational transports",
    );

    assert!(
        rx.try_recv().is_err(),
        "no UDP transport means no fd is ever delivered",
    );
}

/// A UDP transport that never bound has no fd to hand out. The bind address is
/// deliberately unparseable, so the failure is in parsing and cannot depend on
/// what else happens to hold a port while the suite runs.
#[cfg(unix)]
#[tokio::test]
async fn app_owned_udp_fd_seam_stays_silent_when_the_udp_transport_fails_to_start() {
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("not-a-socket-addr".to_string()),
        ..Default::default()
    });
    config.dns.enabled = false;
    let mut node = make_node_with(config);
    let rx = node.enable_app_owned_udp_fd();

    // Transport-start failure is warn-and-continue; the node's overall start
    // outcome is not what this test pins.
    let _ = node.start().await;

    assert!(
        rx.try_recv().is_err(),
        "a UDP transport that never bound has no fd to hand out",
    );
}

/// The seam is per-`Node` state with a fresh channel per arming, so an embedder
/// that tears the mesh down and rebuilds the node — a radio off→on cycle — gets
/// the new socket on the new node's channel, with nothing shared between them.
#[cfg(unix)]
#[tokio::test]
async fn app_owned_udp_fd_seam_rearms_on_a_rebuilt_node() {
    let mut node_a = make_node_with(udp_loopback_config());
    let rx_a = node_a.enable_app_owned_udp_fd();
    node_a.start().await.unwrap();
    rx_a.try_recv()
        .expect("node A's socket reached node A's rx");
    node_a.stop().await.unwrap();
    drop(node_a);

    let mut node_b = make_node_with(udp_loopback_config());
    let rx_b = node_b.enable_app_owned_udp_fd();
    node_b.start().await.unwrap();
    rx_b.try_recv()
        .expect("node B's socket reached node B's rx");

    // Nothing from B reaches A's channel. (A is dropped, so this is
    // `Disconnected` rather than `Empty`; the specific variant is not part of
    // the contract, only that no fd arrives.)
    assert!(
        rx_a.try_recv().is_err(),
        "the channels are per-node — no shared or global arming state",
    );

    node_b.stop().await.unwrap();
}

/// Arming twice on the same node replaces the first arming: the last receiver
/// wins and the earlier one is disconnected. Asserted by firing through the
/// installed sender directly, so the test needs no real bind.
#[cfg(unix)]
#[test]
fn app_owned_udp_fd_seam_second_arm_replaces_the_first() {
    let mut node = make_node_with(udp_loopback_config());
    let rx1 = node.enable_app_owned_udp_fd();
    let rx2 = node.enable_app_owned_udp_fd();

    let sent = crate::node::AppOwnedUdpSocket {
        instance: Some("aware".to_string()),
        fd: 7,
    };
    node.runtime
        .seams
        .hand_udp(sent.instance.as_deref(), sent.fd);

    assert_eq!(
        rx2.try_recv().ok(),
        Some(sent),
        "the last receiver armed is the one the node feeds",
    );
    assert!(
        rx1.try_recv().is_err(),
        "the replaced receiver gets nothing",
    );
}

/// The app-owned BLE radio seam. The slot is live from the moment it is armed
/// — before `start()`, which is when the transport that reads it gets built —
/// and installing a radio through it is a slot operation, not a node one.
#[cfg(all(ble_available, any(target_os = "android", test)))]
#[test]
fn app_owned_ble_radio_seam_hands_out_a_live_slot_before_start() {
    use crate::transport::ble::io_android::{AndroidBleBridge, BleRadioSlot};

    let mut node = make_node();
    let slot: std::sync::Arc<BleRadioSlot> = node.enable_app_owned_ble_radio();

    assert!(
        !slot.is_installed(),
        "arming supplies the slot, not a radio to put in it",
    );

    slot.install(AndroidBleBridge::new(std::sync::Arc::new(
        test_radio::TestRadio,
    )));
    assert!(slot.is_installed(), "the embedder installs whenever it can");

    slot.clear();
    assert!(!slot.is_installed(), "and can take it away again");
}

/// Arming twice returns the same slot, so a second call cannot orphan a radio
/// installed through the first. This is where the seam deliberately differs
/// from `enable_app_owned_udp_fd`, whose last arming wins: a channel can be
/// replaced because nothing was delivered on it yet, while a slot may already
/// be holding the embedder's live radio.
#[cfg(all(ble_available, any(target_os = "android", test)))]
#[test]
fn app_owned_ble_radio_seam_second_arm_returns_the_same_slot() {
    use crate::transport::ble::io_android::AndroidBleBridge;

    let mut node = make_node();
    let first = node.enable_app_owned_ble_radio();
    first.install(AndroidBleBridge::new(std::sync::Arc::new(
        test_radio::TestRadio,
    )));

    let second = node.enable_app_owned_ble_radio();

    assert!(
        std::sync::Arc::ptr_eq(&first, &second),
        "re-arming must not hand back a different slot",
    );
    assert!(
        second.is_installed(),
        "the radio installed through the first handle is still there",
    );
}

/// The slot is per-node state, which is the whole reason it is not a process
/// global: two nodes in one process each drive their own radio.
#[cfg(all(ble_available, any(target_os = "android", test)))]
#[test]
fn app_owned_ble_radio_slots_are_per_node() {
    use crate::transport::ble::io_android::AndroidBleBridge;

    let mut node_a = make_node();
    let mut node_b = make_node();
    let slot_a = node_a.enable_app_owned_ble_radio();
    let slot_b = node_b.enable_app_owned_ble_radio();

    slot_a.install(AndroidBleBridge::new(std::sync::Arc::new(
        test_radio::TestRadio,
    )));

    assert!(slot_a.is_installed());
    assert!(
        !slot_b.is_installed(),
        "node B's radio is node B's — no shared or global slot",
    );
}

/// A node that never armed the seam has no slot to hand the transport, which
/// is how a build with the embedder-supplied backend distinguishes "no radio
/// yet" from "this embedder does not supply one at all".
#[cfg(all(ble_available, any(target_os = "android", test)))]
#[test]
fn app_owned_ble_radio_seam_is_absent_until_armed() {
    let node = make_node();
    assert!(node.runtime.seams.ble().is_none());
}

/// A configured `ble:` block that this build cannot turn into a transport is
/// named in a warning, once per instance, rather than dropped silently.
///
/// `BleConfig` parses on every platform, so a node on a build with no BLE
/// backend (macOS, Windows, FreeBSD, musl, and a test build) would otherwise
/// start and report healthy with the configured radio simply absent. Not
/// `cfg`-gated: the warning is for exactly the builds that lack BLE.
#[tokio::test]
async fn configured_ble_instances_each_draw_a_warning_when_no_backend_can_build_them() {
    let mut config = crate::Config::new();
    config.node.control.enabled = false;
    config.transports.ble = crate::config::TransportInstances::Named(
        [
            ("alpha".to_string(), crate::config::BleConfig::default()),
            ("beta".to_string(), crate::config::BleConfig::default()),
        ]
        .into_iter()
        .collect(),
    );
    let mut node = make_node_with(config);
    let (tx, _rx) = packet_channel(8);

    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let transports = node.create_transports(&tx).await;
    drop(guard);

    assert!(
        transports.is_empty(),
        "no transport can be built from a BLE block on this build",
    );
    let warnings = logs.warnings();
    for instance in ["alpha", "beta"] {
        let field = format!("instance=\"{instance}\"");
        let hits = warnings
            .iter()
            .filter(|line| line.contains("ignoring configured instance") && line.contains(&field))
            .count();
        assert_eq!(
            hits, 1,
            "expected one warning naming BLE instance {instance}, got {warnings:?}",
        );
    }
}

/// The healthy side of the check above: with no `ble:` block there is nothing
/// to warn about, so the new warning must not fire on an ordinary config.
#[tokio::test]
async fn a_node_without_ble_config_draws_no_ble_warning() {
    let mut config = crate::Config::new();
    config.node.control.enabled = false;
    let mut node = make_node_with(config);
    let (tx, _rx) = packet_channel(8);

    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let transports = node.create_transports(&tx).await;
    drop(guard);

    assert!(
        transports.is_empty(),
        "the default config builds no transport"
    );
    let warnings = logs.warnings();
    assert!(
        !warnings.iter().any(|line| line.contains("BLE transport")),
        "no BLE block is configured, got {warnings:?}",
    );
}

/// The inbound idle deadline is the node's link-silence bound where that is
/// above 64 s, its value at stock settings: it moves one for one with a raised
/// link-dead timeout, and is never below the link-dead timeout plus a tick, the
/// shortest silence after which the node itself would reap the link.
#[test]
fn the_inbound_idle_deadline_is_the_link_silence_bound_and_tracks_a_raised_link_dead_timeout() {
    use crate::node::handlers::rekey::inbound_idle_timeout;
    use crate::transport::tcp::INBOUND_IDLE_TIMEOUT;

    // 31 s of msg1 ladder (1+2+4+8+16), three 1 s ticks, 30 s link-dead.
    let stock = crate::config::NodeConfig::default();
    assert_eq!(inbound_idle_timeout(&stock), Duration::from_secs(64));
    // The transport default a TCP or Tor instance holds before the node sets
    // it must be the same stock value, so the two cannot drift apart.
    assert_eq!(inbound_idle_timeout(&stock), INBOUND_IDLE_TIMEOUT);

    let raised = crate::config::NodeConfig {
        link_dead_timeout_secs: 300,
        ..Default::default()
    };
    assert_eq!(
        inbound_idle_timeout(&raised),
        inbound_idle_timeout(&stock) + Duration::from_secs(270)
    );
    // The link rekey msg1 ladder the bound covers resends at 1, 3, 7, 15 and
    // 31 s whatever the handshake resend interval and backoff say.
    let reshaped = crate::config::NodeConfig {
        rate_limit: crate::config::RateLimitConfig {
            handshake_resend_interval_ms: 500,
            handshake_resend_backoff: 1.5,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        inbound_idle_timeout(&reshaped),
        inbound_idle_timeout(&stock)
    );

    for node in [
        stock,
        raised,
        crate::config::NodeConfig {
            heartbeat_interval_secs: 90,
            ..Default::default()
        },
        crate::config::NodeConfig {
            link_dead_timeout_secs: 10,
            ..Default::default()
        },
    ] {
        let floor = Duration::from_secs(
            node.link_dead_timeout_secs
                .max(node.heartbeat_interval_secs),
        ) + crate::node::TICK;
        assert!(
            inbound_idle_timeout(&node) > floor,
            "idle deadline {:?} must exceed {:?} for heartbeat {} s, link-dead {} s, tick {:?}",
            inbound_idle_timeout(&node),
            floor,
            node.heartbeat_interval_secs,
            node.link_dead_timeout_secs,
            crate::node::TICK,
        );
    }
}

/// A node must not close an inbound connection for want of its next frame
/// sooner than 64 s after the last (FRC-1301). Fewer handshake
/// resends shorten the link-silence bound, not this deadline.
#[test]
fn the_inbound_idle_deadline_is_never_below_64_s_however_few_resends_are_configured() {
    use crate::node::handlers::rekey::{inbound_idle_timeout, link_silence_ms};

    for (resends, silence) in [(0, 33_000), (1, 34_000), (4, 48_000)] {
        let node = crate::config::NodeConfig {
            rate_limit: crate::config::RateLimitConfig {
                handshake_max_resends: resends,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            inbound_idle_timeout(&node),
            Duration::from_secs(64),
            "{resends} resends"
        );
        assert_eq!(link_silence_ms(&node), silence, "{resends} resends");
    }
}

/// `create_transports` hands every TCP and Tor instance the idle deadline
/// derived from the node's own liveness timers, not the transport default.
///
/// Break-check: remove either `set_inbound_idle_timeout` call and that
/// transport keeps `INBOUND_IDLE_TIMEOUT`, which the non-default timers here
/// are chosen to differ from.
#[tokio::test]
async fn create_transports_sets_the_inbound_idle_deadline_from_the_node_liveness_timers() {
    use crate::node::handlers::rekey::inbound_idle_timeout;
    use crate::transport::tcp::INBOUND_IDLE_TIMEOUT;

    let mut config = crate::Config::new();
    config.node.control.enabled = false;
    config.node.heartbeat_interval_secs = 5;
    config.node.link_dead_timeout_secs = 120;
    config.transports.tcp =
        crate::config::TransportInstances::Single(crate::config::TcpConfig::default());
    config.transports.tor =
        crate::config::TransportInstances::Single(crate::config::TorConfig::default());
    let expected = inbound_idle_timeout(&config.node);
    // 31 s of ladder, three 1 s ticks, 120 s link-dead.
    assert_eq!(expected, Duration::from_secs(154));
    assert_ne!(expected, INBOUND_IDLE_TIMEOUT);

    let mut node = make_node_with(config);
    let (tx, _rx) = packet_channel(8);
    let transports = node.create_transports(&tx).await;

    let mut seen = (0, 0);
    for handle in &transports {
        match handle {
            crate::transport::TransportHandle::Tcp(t) => {
                assert_eq!(t.inbound_idle_timeout(), expected, "TCP idle deadline");
                seen.0 += 1;
            }
            crate::transport::TransportHandle::Tor(t) => {
                assert_eq!(t.inbound_idle_timeout(), expected, "Tor idle deadline");
                seen.1 += 1;
            }
            _ => {}
        }
    }
    assert_eq!(
        seen,
        (1, 1),
        "one TCP and one Tor transport should be built"
    );
}

#[cfg(all(ble_available, any(target_os = "android", test)))]
mod test_radio {
    use crate::transport::ble::addr::BleAddr;
    use crate::transport::ble::io_android::AndroidRadio;

    /// A radio that does nothing. These tests are about the seam handing one
    /// over, not about what it then does — that is covered where the backend
    /// lives.
    pub(super) struct TestRadio;

    impl AndroidRadio for TestRadio {
        fn listen(&self) -> u16 {
            0
        }
        fn connect(&self, _connect_id: i64, _addr: &BleAddr, _psm: u16) {}
        fn start_advertising(&self, _psm: u16) {}
        fn stop_advertising(&self) {}
        fn start_scanning(&self) {}
        fn stop_scanning(&self) {}
        fn close_channel(&self, _ch_id: i64) {}
    }
}

/// The embedder-facing DNS contract, end to end.
///
/// An embedder that owns the TUN fd (Android `VpnService`) has no system DNS
/// socket to point at us, so it proxies `.fips` query payloads it lifts out of
/// its own tunnel to the built-in responder. That requires three things to
/// hold, and this pins all three:
///
/// 1. `dns_local_addr()` publishes where to send — read back off the bound
///    socket, so a `port = 0` config reports the assigned port, not 0.
/// 2. The responder answers a proxied query with the right AAAA.
/// 3. The resolved key reaches the link's report channel — the channel
///    `run_rx_loop` drains into `register_identity`. This is the leg that
///    populates the identity cache, without which the first packet to a
///    freshly-resolved `<npub>.fips` is rejected with ICMPv6 "No route".
#[tokio::test]
async fn dns_responder_serves_a_proxying_embedder() {
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.dns.enabled = true;
    config.dns.bind_addr = Some("::1".to_string());
    // Port 0: proves the address is read back off the socket rather than
    // echoed from config — an embedder dialling 0 would reach nothing.
    config.dns.port = Some(0);
    // The TUN is app-owned, as it is on the platform this seam serves.
    let mut node = make_node_with(config);
    let (_outbound_tx, _tun_rx) = node.enable_app_owned_tun();

    assert!(
        node.dns_local_addr().is_none(),
        "no responder before start()",
    );

    node.start().await.unwrap();

    let dns_addr = node
        .dns_local_addr()
        .expect("responder is up, so its address is published");
    assert_ne!(dns_addr.port(), 0, "must report the kernel-assigned port");

    // Proxy a query the way the embedder would: payload only, no IP/UDP header
    // (it strips those off the packet it read from its own TUN fd).
    let peer = Identity::generate();
    let query = {
        use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, TYPE};
        let mut packet = Packet::new_query(0x1234);
        packet.questions.push(Question::new(
            Name::new_unchecked(&format!("{}.fips", peer.npub())).into_owned(),
            QTYPE::TYPE(TYPE::AAAA),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        packet.build_bytes_vec().unwrap()
    };
    let client = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
    client.send_to(&query, dns_addr).await.unwrap();

    let mut buf = [0u8; 512];
    let (len, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.recv_from(&mut buf),
    )
    .await
    .expect("responder answered within the timeout")
    .unwrap();

    let answer = simple_dns::Packet::parse(&buf[..len]).expect("well-formed DNS response");
    let rdata = &answer.answers.first().expect("one AAAA answer").rdata;
    let simple_dns::rdata::RData::AAAA(aaaa) = rdata else {
        panic!("expected an AAAA record, got {rdata:?}");
    };
    assert_eq!(
        std::net::Ipv6Addr::from(aaaa.address),
        peer.address().to_ipv6(),
        "AAAA must be the peer's Ipv6Address",
    );

    // The identity leg. `run_rx_loop` owns the node for its whole life, so the
    // embedder cannot register identities itself — the responder publishes them
    // on this channel instead. Drain and register exactly as the rx-loop arm in
    // `dataplane/rx_loop.rs` does, then assert the cache is populated.
    let identity = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        node.runtime
            .adapter
            .learned_mut()
            .expect("the attach installed the identity receiver")
            .recv(),
    )
    .await
    .expect("identity published within the timeout")
    .expect("channel is open");

    assert_eq!(
        fips_core::identity::NodeAddr::from_pubkey(
            &identity
                .peer
                .to_xonly()
                .expect("the responder reports a parsed key")
        ),
        *peer.node_addr()
    );
    node.register_learned(identity);
    assert!(
        node.has_cached_identity(peer.node_addr()),
        "resolving a name must warm the identity cache, or the first packet \
         to that address is rejected with ICMPv6 \"No route\"",
    );

    node.stop().await.unwrap();
    assert!(
        node.dns_local_addr().is_none(),
        "the published address must be retracted with the listener",
    );
}

/// The adapter's handling of a DNS exit clears the published address.
///
/// Scoped to the adapter's call deliberately, and named for that rather than
/// for the scenario: no responder dies here, and deleting the `run_rx_loop`
/// call site leaves this green. The rx-loop wiring is pinned separately, by
/// `a_dns_exit_on_the_adapter_channel_degrades_the_node_and_retracts_its_address`.
/// The producer side reports `Exit::Dns` only when the responder panics, since
/// `run_dns_responder` has no ordinary exit.
///
/// What it does pin is the behavior the wiring depends on: the FSM's
/// `ChildExited` handling only republishes node health, so without this
/// retraction `dns_local_addr()` would keep naming a socket nobody is listening
/// on, and a proxying embedder would see `.fips` queries silently time out
/// rather than any error it could act on.
#[tokio::test]
async fn an_adapter_dns_exit_clears_the_dns_address() {
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.dns.enabled = true;
    config.dns.bind_addr = Some("::1".to_string());
    config.dns.port = Some(0);
    let mut node = make_node_with(config);

    node.start().await.unwrap();
    assert!(node.dns_local_addr().is_some(), "responder came up");

    // What `run_rx_loop` does when the DNS task self-reports its exit.
    node.runtime
        .adapter
        .ipv6tun_mut()
        .exited(crate::ipv6tun::lifecycle::Exit::Dns);

    assert!(
        node.dns_local_addr().is_none(),
        "a dead responder must not keep publishing an address to dial",
    );

    node.stop().await.unwrap();
}

/// A node with a UDP transport and a DNS responder on an ephemeral port, and
/// no control socket for the rx loop to bind.
fn dns_config() -> crate::Config {
    let mut config = crate::Config::new();
    config.node.control.enabled = false;
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.dns.enabled = true;
    config.dns.bind_addr = Some("::1".to_string());
    config.dns.port = Some(0);
    config
}

/// A DNS exit on the adapter's exit channel degrades the node and retracts the
/// responder's published address, through the real rx loop.
///
/// The exit is queued before the loop starts and the loop is driven in place
/// under a bound, so the node's state is readable afterwards. The shutdown
/// future never fires, which keeps the loop out of the drain path.
#[tokio::test]
async fn a_dns_exit_on_the_adapter_channel_degrades_the_node_and_retracts_its_address() {
    let mut node = make_node_with(dns_config());
    node.start().await.unwrap();
    assert_eq!(node.state(), NodeState::Running);
    assert!(node.dns_local_addr().is_some(), "responder came up");

    node.runtime
        .adapter
        .ipv6tun()
        .exit_sender()
        .unwrap()
        .send(crate::ipv6tun::lifecycle::Exit::Dns)
        .await
        .unwrap();
    let drive = tokio::time::timeout(
        Duration::from_millis(500),
        node.run_rx_loop_with_shutdown(std::future::pending()),
    )
    .await;
    assert!(
        drive.is_err(),
        "the rx loop must still be running: {drive:?}"
    );

    assert_eq!(node.state(), NodeState::Degraded);
    assert!(
        node.dns_local_addr().is_none(),
        "a dead responder must not keep publishing an address to dial",
    );

    node.stop().await.unwrap();
}

/// The node opens the adapter's exit channel before its DNS responder starts,
/// so the responder's task holds a sender on the channel the node's receive
/// loop reads.
///
/// The loop test above sends on the adapter's sender itself, so it stays
/// green if the node opened the channel only after its children started: the
/// responder would then report on no channel, or on a dead one, and a panic in
/// it would leave the node `Running` with its address still published.
#[tokio::test]
async fn the_node_opens_the_adapter_exit_channel_before_its_dns_responder_starts() {
    let mut node = make_node_with(dns_config());
    node.start().await.unwrap();
    assert!(node.dns_local_addr().is_some(), "responder came up");

    let sender = node.runtime.adapter.ipv6tun().exit_sender().unwrap();
    assert_eq!(
        sender.strong_count(),
        3,
        "the handles' sender, this clone and the responder task's",
    );
    drop(sender);

    node.stop().await.unwrap();
}

/// A restarted node opens a fresh exit channel for the adapter, its DNS
/// responder reports on it, and a DNS exit on it reaches the new receive loop:
/// the node degrades and the responder's address is retracted.
///
/// The first run's loop takes that start's receiver and drops it, as a real
/// stop does, so a node that kept the first start's channel would leave the
/// restarted responder reporting on a channel nobody reads.
#[tokio::test]
async fn an_adapter_exit_after_a_restart_reaches_the_new_receive_loop() {
    let mut node = make_node_with(dns_config());
    node.start().await.unwrap();
    let first = node.runtime.adapter.ipv6tun().exit_sender().unwrap();
    let drive = tokio::time::timeout(
        Duration::from_millis(100),
        node.run_rx_loop_with_shutdown(std::future::pending()),
    )
    .await;
    assert!(
        drive.is_err(),
        "the first loop must still be running: {drive:?}"
    );
    node.stop().await.unwrap();

    node.start().await.unwrap();
    assert_eq!(node.state(), NodeState::Running);
    assert!(node.dns_local_addr().is_some(), "responder came up again");
    let sender = node.runtime.adapter.ipv6tun().exit_sender().unwrap();
    assert!(
        !sender.same_channel(&first),
        "a restart must open a fresh exit channel",
    );
    assert_eq!(
        sender.strong_count(),
        3,
        "the handles' sender, this clone and the restarted responder task's",
    );
    drop(first);

    sender
        .send(crate::ipv6tun::lifecycle::Exit::Dns)
        .await
        .unwrap();
    drop(sender);
    let drive = tokio::time::timeout(
        Duration::from_millis(500),
        node.run_rx_loop_with_shutdown(std::future::pending()),
    )
    .await;
    assert!(
        drive.is_err(),
        "the second loop must still be running: {drive:?}"
    );

    assert_eq!(node.state(), NodeState::Degraded);
    assert!(
        node.dns_local_addr().is_none(),
        "a dead responder must not keep publishing an address to dial",
    );

    node.stop().await.unwrap();
}

/// Each exit the IPv6 adapter reports is handled as the child it names, so
/// a TUN thread's exit degrades the TUN and a DNS exit the responder.
#[test]
fn an_adapter_exit_is_handled_as_the_child_it_names() {
    use crate::ipv6tun::lifecycle::Exit;
    use crate::node::lifecycle::supervisor::Child;
    assert_eq!(Child::from(Exit::Tun), Child::Tun);
    assert_eq!(Child::from(Exit::Dns), Child::Dns);
}

/// The healthy side of the wiring test: the same drive with no exit queued
/// leaves the node `Running` and its responder's address published.
#[tokio::test]
async fn an_rx_loop_with_no_child_exit_leaves_the_node_running_and_its_dns_address_published() {
    let mut node = make_node_with(dns_config());
    node.start().await.unwrap();

    let drive = tokio::time::timeout(
        Duration::from_millis(500),
        node.run_rx_loop_with_shutdown(std::future::pending()),
    )
    .await;
    assert!(
        drive.is_err(),
        "the rx loop must still be running: {drive:?}"
    );

    assert_eq!(node.state(), NodeState::Running);
    assert!(node.dns_local_addr().is_some());

    node.stop().await.unwrap();
}

/// `dns.enabled` with a bind that fails must report `None`, not an address.
///
/// This is the third state an embedder has to tell apart, and the one that
/// would otherwise be indistinguishable from a healthy responder by reading
/// config alone: DNS is switched on, so `config.dns.bind_addr()` names a
/// plausible target, but nothing is listening there. A bind failure is only
/// warned about and leaves the node running, so config is not evidence —
/// `dns_local_addr()` is.
///
/// The failure is forced with `EADDRINUSE` against a socket this test holds
/// open, rather than by naming an address the host has no interface for.
/// `bind_dns_socket` sets neither `SO_REUSEADDR` nor `SO_REUSEPORT`, so the
/// collision is deterministic on Linux and macOS. A non-local address is not:
/// `net.ipv4.ip_nonlocal_bind = 1` is ordinary on hosts running keepalived or
/// HAProxy and makes the bind succeed, which reds the test on a developer
/// machine while CI — at the default `0` — stays green.
#[tokio::test]
async fn dns_local_addr_stays_none_when_the_bind_fails() {
    // Hold the port for the whole test so the responder's bind collides.
    let squatter = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
    let taken = squatter.local_addr().unwrap();

    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.dns.enabled = true;
    config.dns.bind_addr = Some("::1".to_string());
    config.dns.port = Some(taken.port());
    let mut node = make_node_with(config);

    node.start().await.unwrap();

    assert!(
        node.dns_local_addr().is_none(),
        "an unbound responder must not publish an address",
    );

    node.stop().await.unwrap();
    drop(squatter);
}

/// A connection whose handshake failed is retained with BOTH Noise handles
/// empty, and the stale-connection sweep depends on that: presence of the
/// pending connection — not presence of a handle — is what marks a machine as
/// handshake-phase. If presence were ever derived from the handles, every
/// failed connection would become invisible to the sweep and leak forever,
/// holding a peering-budget slot and a wrong `connection_count` permanently.
#[test]
fn test_failed_connection_is_retained_and_reaped() {
    let mut node = make_node();
    let link_id = LinkId::new(1);
    let peer_identity = make_peer_identity();

    node.seed_handshake_machine(HandshakeSeed::outbound(link_id, peer_identity, 1000))
        .unwrap();
    let our_keypair = node.identity().keypair();
    let startup_epoch = node.startup_epoch();
    node.handshakes
        .get_mut(&link_id)
        .unwrap()
        .start_handshake(our_keypair, startup_epoch, LegStamp::at(1000))
        .unwrap();

    // The send of that stored initiation fails.
    let machine = node.handshakes.get_mut(&link_id).unwrap();
    machine.mark_failed();
    machine.mark_send_failed();

    // Both handles are now empty — the initiation handle was dropped and no
    // session was ever reached — yet the connection is deliberately retained.
    let leg = node.handshakes.get(&link_id).unwrap().leg().unwrap();
    assert!(
        leg.noise_handshake.is_none() && leg.noise_session.is_none(),
        "a failed connection holds neither handle"
    );

    // (a) it still counts while it waits for the sweep
    assert_eq!(
        node.connection_count(),
        1,
        "a failed connection stays counted until it is reaped"
    );

    // (b) the sweep yields it
    let stale = node.stale_connections(2000, 30_000);
    assert_eq!(
        stale.len(),
        1,
        "the sweep must see a failed connection despite its empty handles"
    );
    assert_eq!(stale[0].link, link_id);

    // (c) reaping it clears the carrier
    node.remove_handshake(link_id);
    assert_eq!(node.connection_count(), 0);
}

/// Handshake-phase membership is decided by whether a crypto carrier is
/// ATTACHED, never by whether either Noise handle inside it is populated.
///
/// The distinction is the whole reason the carrier is a struct rather than a
/// pair of bare handle fields. A carrier legitimately sits attached and empty:
/// `mark_failed` drops the initiation handle and deliberately keeps the
/// carrier so the sweep can reclaim it, `take_session` empties the other, and
/// every handshake begins with both handles unset. If presence were derived
/// from the handles, every failed handshake would vanish from the sweep,
/// the count, and the peering budget at once — a permanent leak that no
/// existing test would notice.
///
/// This drives the empty-carrier shape past every presence predicate on
/// `Node` and asserts each one reports "present", then detaches and asserts
/// each reports "absent".
#[test]
fn handshake_presence_tracks_the_carrier_not_the_noise_handles() {
    let mut node = make_node();
    let link_id = LinkId::new(31);
    let transport_id = TransportId::new(9);
    let peer_identity = make_peer_identity();
    let peer_addr = TransportAddr::from_string("10.0.0.9:9999");

    node.seed_handshake_machine(
        HandshakeSeed::outbound(link_id, peer_identity, 1000)
            .with_transport_id(transport_id)
            .with_source_addr(peer_addr.clone()),
    )
    .unwrap();

    // A freshly seeded carrier holds neither handle — the construction window.
    let leg = node.handshakes.get(&link_id).unwrap().leg().unwrap();
    assert!(
        leg.noise_handshake.is_none() && leg.noise_session.is_none(),
        "the seeded carrier must start with both handles empty"
    );

    // Every presence predicate must see it, handles or not.
    let assert_present = |node: &Node, when: &str| {
        assert_eq!(node.connection_count(), 1, "connection_count: {when}");
        assert_eq!(node.connections().count(), 1, "connections(): {when}");
        assert!(node.has_pending_leg(&link_id), "has_pending_leg: {when}");
        assert_eq!(
            node.stale_connections(1_000_000, 30_000).len(),
            1,
            "stale_connections: {when}"
        );
        assert!(
            node.is_connecting_to_peer_on_path(peer_identity.node_addr(), transport_id, &peer_addr),
            "is_connecting_to_peer_on_path: {when}"
        );
        // The last two predicates sit inline in functions with no callable
        // seam, so these MIRROR them rather than exercising them: the shape is
        // pinned here, but a mutation at the production site would not fail
        // this test. Both sites read `machine.leg().is_some()` verbatim.
        assert!(
            node.handshakes.values().any(|machine| {
                machine.leg().is_some() && machine.conn_transport_id() == Some(transport_id)
            }),
            "transport-in-use: {when}"
        );
        // The complement of the rekey-msg2 discriminator: a machine carrying
        // a pending handshake marks a fresh establish, so `handle_msg2` must
        // NOT take its rekey-completion branch.
        assert!(
            node.handshakes
                .get(&link_id)
                .is_some_and(|machine| machine.leg().is_some()),
            "rekey-msg2 discriminator: {when}"
        );
        // Fires the live-carrier coherence assertion; a machine that had gone
        // invisible would panic here rather than fail an assert_eq above. The
        // helper only exists in debug builds, so the rest of this test carries
        // on without it under `--release`.
        #[cfg(debug_assertions)]
        node.debug_assert_peer_maps_coherent();
    };

    assert_present(&node, "freshly seeded, both handles empty");

    // Drive to the failed shape: the initiation handle is dropped and the
    // carrier is deliberately retained for the sweep.
    let our_keypair = node.identity().keypair();
    let startup_epoch = node.startup_epoch();
    let machine = node.handshakes.get_mut(&link_id).unwrap();
    machine
        .start_handshake(our_keypair, startup_epoch, LegStamp::at(1000))
        .unwrap();
    assert!(
        machine.leg().unwrap().noise_handshake.is_some(),
        "start_handshake arms the initiation handle"
    );
    machine.mark_failed();
    machine.mark_send_failed();

    let leg = node.handshakes.get(&link_id).unwrap().leg().unwrap();
    assert!(
        leg.noise_handshake.is_none() && leg.noise_session.is_none(),
        "a failed handshake holds neither handle"
    );
    assert_present(&node, "failed, both handles empty");

    // Detaching the carrier — and only that — ends handshake-phase membership.
    node.handshakes.get_mut(&link_id).unwrap().take_leg();
    assert_eq!(node.connection_count(), 0, "connection_count after detach");
    assert_eq!(node.connections().count(), 0, "connections() after detach");
    assert!(
        !node.has_pending_leg(&link_id),
        "has_pending_leg after detach"
    );
    assert_eq!(
        node.stale_connections(1_000_000, 30_000).len(),
        0,
        "stale_connections after detach"
    );
    assert!(
        !node.is_connecting_to_peer_on_path(peer_identity.node_addr(), transport_id, &peer_addr),
        "is_connecting_to_peer_on_path after detach"
    );
}

/// The identity a handshake learns must land on the surviving carrier — the
/// machine's own `ConnectionState` — and not stay locked inside the Noise
/// handle. Every reader that names a peer mid-handshake goes to the carrier:
/// the promotion hand-off in `handle_msg2`/`handle_msg3` reads
/// `conn_expected_identity` to decide who is being admitted, and the
/// stale-connection sweep reads it to decide whether a reaped leg is retried
/// or torn down. A blank or stale value there silently changes both.
///
/// Noise XX carries no static key in msg1, so there is no identity to record
/// at that step. Each role learns its peer exactly once, at a different
/// message: the initiator learns the responder from msg2 (`complete_handshake`)
/// and the responder learns the initiator from msg3
/// (`complete_handshake_msg3`). Both writes are asserted here.
///
/// The wrong-on-purpose expectation the initiator starts from is the whole
/// point of this test and must not be "simplified" to the real responder.
/// The full-flow test alongside it checks the same values but seeds the
/// dialing side with the true responder identity, so dropping the msg2 write
/// leaves the correct value sitting there pre-seeded and that test still
/// passes. Only a starting value that is deliberately wrong can tell a real
/// write apart from a stale one.
#[test]
fn xx_handshake_records_each_learned_identity_on_the_carrier() {
    let initiator = Identity::generate();
    let responder = Identity::generate();
    let initiator_identity = PeerIdentity::from_pubkey_full(initiator.pubkey_full());
    let responder_identity = PeerIdentity::from_pubkey_full(responder.pubkey_full());

    // The dial-time expectation is a third party: whoever actually answers
    // overwrites it here. The dial intent is not lost with it — it lives on in
    // the carrier's separate write-once `dialed_identity`, which `handle_msg2`
    // holds the learned key up against. That comparison is the caller's
    // decision, run by `complete_handshake` before anything is consumed; this
    // test's decision accepts, and the leaf performs the write once the
    // decision accepts, which is what is asserted below. The sibling test after
    // this one shows a rejecting decision leaves the decoy in place.
    let decoy = PeerIdentity::from_pubkey_full(Identity::generate().pubkey_full());
    assert_ne!(decoy, responder_identity);

    let mut conn_i = outbound_leg(LinkId::new(1), decoy, 1000);
    let mut conn_r = inbound_leg(LinkId::new(2), 1000);

    let noise_msg1 = conn_i
        .start_handshake(initiator.keypair(), [0x11; 8], LegStamp::at(1000))
        .unwrap();
    let noise_msg2 = conn_r
        .receive_handshake_init(
            responder.keypair(),
            [0x22; 8],
            &noise_msg1,
            None,
            LegStamp::at(1100),
        )
        .unwrap();

    // The responder is still anonymous: msg1 revealed nothing about who dialed.
    assert_eq!(
        conn_r.conn_expected_identity(),
        None,
        "XX msg1 is ephemeral-only, so the responder learns no identity there"
    );

    let (noise_msg3, _) = conn_i
        .complete_handshake_accepting(&noise_msg2, None, LegStamp::at(1200))
        .unwrap();
    assert_eq!(
        conn_i.conn_expected_identity(),
        Some(&responder_identity),
        "the identity learned from msg2 must be recorded on the surviving carrier"
    );
    assert_eq!(
        conn_i.conn_dialed_identity(),
        Some(&decoy),
        "the dial intent must survive the msg2 write, or there is nothing left \
         to compare the learned identity against"
    );
    assert_eq!(
        conn_r.conn_dialed_identity(),
        None,
        "an inbound leg dialed nobody"
    );

    conn_r
        .complete_handshake_msg3(&noise_msg3, LegStamp::at(1300))
        .unwrap();
    assert_eq!(
        conn_r.conn_expected_identity(),
        Some(&initiator_identity),
        "the identity learned from msg3 must be recorded on the surviving carrier"
    );
}

/// The sibling of the test above with a decision that rejects the answering
/// static: nothing learned from that msg2 reaches the carrier. The expected
/// identity stays the dial-time value, no epoch is recorded, no session is
/// made, and the handshake stays in the leg for the dialed peer's own msg2.
#[test]
fn xx_handshake_rejected_by_the_dial_decision_leaves_the_carrier_as_dialed() {
    use crate::peer::handshake::DialMsg2Step;
    use crate::proto::fmp::{DialMsg2Decision, DialMsg2Reject};

    let initiator = Identity::generate();
    let responder = Identity::generate();
    let decoy = PeerIdentity::from_pubkey_full(Identity::generate().pubkey_full());

    let mut conn_i = outbound_leg(LinkId::new(1), decoy, 1000);
    let mut conn_r = inbound_leg(LinkId::new(2), 1000);

    let noise_msg1 = conn_i
        .start_handshake(initiator.keypair(), [0x11; 8], LegStamp::at(1000))
        .unwrap();
    let noise_msg2 = conn_r
        .receive_handshake_init(
            responder.keypair(),
            [0x22; 8],
            &noise_msg1,
            None,
            LegStamp::at(1100),
        )
        .unwrap();

    let step = conn_i
        .complete_handshake(&noise_msg2, None, LegStamp::at(1200), |_| {
            DialMsg2Decision::Reject {
                reason: DialMsg2Reject::StaticMismatch,
            }
        })
        .expect("a rejected msg2 leaves the leg able to continue");
    assert!(
        matches!(step, DialMsg2Step::Rejected { .. }),
        "the decision rejected the msg2, got {step:?}"
    );
    assert_eq!(
        conn_i.conn_expected_identity(),
        Some(&decoy),
        "a rejected msg2 must not write its identity onto the carrier"
    );
    assert_eq!(conn_i.conn_remote_epoch(), None);
    assert!(!conn_i.has_session());
    assert!(
        conn_i
            .leg()
            .is_some_and(|leg| leg.noise_handshake.is_some()),
        "the handshake stays in the leg"
    );
}

/// A msg1 that fails Noise processing must leave no trace in the registry.
/// The control machine is built above the crypto so it can drive the
/// handshake, but it stays a local until a promote tail inserts it — a
/// rejected msg1 drops it.
#[tokio::test]
async fn test_rejected_msg1_leaves_no_registry_trace() {
    let mut node = make_node();

    // Well-formed framing, garbage Noise payload: processing fails.
    let wire_msg1 = crate::proto::fmp::wire::build_msg1(
        SessionIndex::new(7),
        &[0u8; fips_core::noise::HANDSHAKE_MSG1_SIZE],
    );
    let packet = ReceivedPacket::with_timestamp(
        TransportId::new(1),
        TransportAddr::from_string("127.0.0.1:5000"),
        wire_msg1,
        1000,
    );

    node.handle_msg1(packet).await;

    assert!(
        node.handshakes.is_empty(),
        "a rejected msg1 must leave no control machine behind"
    );
    assert_eq!(node.connection_count(), 0);
    assert_eq!(node.peer_count(), 0);
    assert_eq!(node.link_count(), 0);
    assert!(
        node.peers_by_index.is_empty(),
        "a rejected msg1 must allocate no session index"
    );
    assert_eq!(
        node.stats().handshake.bad_state,
        1,
        "the rejection is attributed to the handshake state-machine counter"
    );
}

/// The outbound path registers its control machine at dial, before msg1 is
/// prepared, so a preparation failure has to unwind that registration rather
/// than drop a local.
#[tokio::test]
async fn test_failed_msg1_preparation_unwinds_the_dial_machine() {
    let mut node = make_node();
    let link_id = LinkId::new(1);
    let transport_id = TransportId::new(1);
    let remote_addr = TransportAddr::from_string("127.0.0.1:5000");
    let peer_identity = make_peer_identity();

    // Stand in for the dial: the machine exists before msg1 is prepared.
    node.handshakes.raw().insert(
        link_id,
        Handshake::new_outbound(link_id, Some(peer_identity), LegStamp::at(1000)),
    );
    // Force the index allocation inside msg1 preparation to fail.
    node.index_allocator = crate::utils::index::IndexAllocator::with_max_attempts(0);

    let result = node.prepare_outbound_msg1(link_id, transport_id, &remote_addr, peer_identity);

    assert!(matches!(result, Err(NodeError::IndexAllocationFailed(_))));
    assert!(
        !node.handshakes.contains_key(&link_id),
        "a failed msg1 preparation must unwind the dial-time machine"
    );
    assert_eq!(node.connection_count(), 0);
}

/// The link, direction, and peer address that promotion and the operator view
/// read now come from the control machine rather than the pending connection.
/// A machine's direction is seeded at construction and must match the side that
/// actually opened the link, and its address must be populated by the time
/// promotion needs it.
///
/// This covers the two shapes that seed a carrier independently: the dial and
/// an accepted inbound message 1. The cross-connection winner derives both
/// values from a carrier one of those two already seeded, so it has nothing
/// separate to pin.
#[tokio::test]
async fn test_machine_carries_link_direction_and_address_on_dial_and_inbound() {
    // Outbound: the dial builds the machine, msg1 preparation fills it in.
    let mut node = make_node();
    let link_id = LinkId::new(1);
    let transport_id = TransportId::new(1);
    let remote_addr = TransportAddr::from_string("127.0.0.1:5000");
    let peer_identity = make_peer_identity();
    node.handshakes.raw().insert(
        link_id,
        Handshake::new_outbound(link_id, Some(peer_identity), LegStamp::at(1000)),
    );
    node.prepare_outbound_msg1(link_id, transport_id, &remote_addr, peer_identity)
        .unwrap();

    let machine = node.handshakes.get(&link_id).unwrap();
    assert_eq!(machine.link_id(), link_id);
    assert!(machine.conn_is_outbound(), "a dial is outbound");
    assert!(!machine.conn_is_inbound());
    assert_eq!(machine.conn_direction(), LinkDirection::Outbound);
    assert_eq!(
        machine.conn_source_addr(),
        Some(&remote_addr),
        "the dialled address must reach the surviving carrier"
    );

    // Inbound: msg1 builds the machine from the packet.
    let mut responder = make_node();
    let initiator = make_node();
    let responder_identity = PeerIdentity::from_pubkey_full(responder.identity().pubkey_full());
    let mut initiator_leg = outbound_leg(LinkId::new(9), responder_identity, 1000);
    let noise_msg1 = initiator_leg
        .start_handshake(
            initiator.identity().keypair(),
            initiator.startup_epoch(),
            LegStamp::at(1000),
        )
        .unwrap();
    let inbound_addr = TransportAddr::from_string("127.0.0.1:6000");
    let packet = ReceivedPacket::with_timestamp(
        TransportId::new(1),
        inbound_addr.clone(),
        crate::proto::fmp::wire::build_msg1(SessionIndex::new(7), &noise_msg1),
        1000,
    );
    responder.handle_msg1(packet).await;

    // The responder completes at msg1 and promotes, so the machine survives as
    // the active peer's control machine — the carrier outlives the connection.
    let (link, machine) = responder
        .handshakes
        .iter()
        .next()
        .expect("msg1 leaves a control machine behind");
    assert!(machine.conn_is_inbound(), "an accepted msg1 is inbound");
    assert!(!machine.conn_is_outbound());
    assert_eq!(machine.conn_direction(), LinkDirection::Inbound);
    assert_eq!(
        machine.conn_source_addr(),
        Some(&inbound_addr),
        "the sender's address must reach the surviving carrier"
    );
    assert_eq!(machine.link_id(), *link);
}

#[test]
fn test_peer_display_name_uses_cached_short_npub() {
    // Path 3 of `peer_display_name` (no host entry, no alias) reads the
    // per-peer cached short npub; it must still equal the value derived
    // from the peer's identity.
    let mut node = make_node();
    let peer_identity_full = Identity::generate();
    let peer_addr = *peer_identity_full.node_addr();
    let peer_identity = PeerIdentity::from_pubkey(peer_identity_full.pubkey());
    node.peers
        .raw()
        .insert(peer_addr, ActivePeer::new(peer_identity, LinkId::new(1), 0));

    assert_eq!(
        node.peer_display_name(&peer_addr),
        peer_identity.short_npub()
    );
}

#[test]
fn test_peer_display_name_tracks_alias_change() {
    // The display name is NOT cached on the peer: the alias is a
    // runtime-mutable entry (`update_peers` sets and removes it), so
    // a cached name would go stale. Caching only the immutable short npub
    // must leave that tracking intact.
    let mut node = make_node();
    let peer_identity_full = Identity::generate();
    let peer_addr = *peer_identity_full.node_addr();
    let peer_identity = PeerIdentity::from_pubkey(peer_identity_full.pubkey());
    node.peers
        .raw()
        .insert(peer_addr, ActivePeer::new(peer_identity, LinkId::new(1), 0));

    assert_eq!(
        node.peer_display_name(&peer_addr),
        peer_identity.short_npub()
    );

    node.names.set_alias(peer_addr, "gateway".to_string());
    assert_eq!(node.peer_display_name(&peer_addr), "gateway");

    node.names.forget(&peer_addr);
    assert_eq!(
        node.peer_display_name(&peer_addr),
        peer_identity.short_npub()
    );
}

// ===========================================================================
// msg1 rate-limiter metering: established-link traffic vs stranger admission
// ===========================================================================

/// Drive exactly one msg1 from `node_a` into `node_b` and stop there.
///
/// This is the first leg of [`drive_xx_handshake`] on its own. Metering tests
/// need a *single* msg1 rather than a completed three-message handshake, and
/// it has to carry a real Noise payload: the `build_msg1`-with-garbage idiom
/// used elsewhere in this file lands in the processing-failure arm, which
/// returns before the `addr_to_link` insert that the pending-inbound state
/// depends on.
///
/// The msg1 goes out over `node_a`'s registered transport, so `node_b`
/// observes `node_a`'s real socket address as the source. That matters: the
/// classifier keys on the source address, so a synthetic sender socket would
/// not exercise the same lookup.
async fn pump_one_msg1(
    node_a: &mut Node,
    node_b: &mut Node,
    transport_id: TransportId,
    addr_b: std::net::SocketAddr,
    packet_rx_b: &mut crate::transport::PacketRx,
) {
    use crate::proto::fmp::wire::build_msg1;
    use tokio::time::{Duration, timeout};

    let remote_addr_b = TransportAddr::from_string(&addr_b.to_string());
    let peer_b_identity = PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full());

    let link_id_a = node_a.allocate_link_id();
    let our_lease_a = fips_core::proto::rekey::allocate(&mut node_a.index_allocator).unwrap();
    let our_index_a = SessionIndex::new(our_lease_a.index());
    node_a
        .seed_handshake_machine(
            HandshakeSeed::outbound(link_id_a, peer_b_identity, 1000)
                .with_our_index(our_lease_a)
                .with_transport_id(transport_id)
                .with_source_addr(remote_addr_b.clone()),
        )
        .unwrap();
    let our_keypair_a = node_a.identity().keypair();
    let startup_epoch_a = node_a.startup_epoch();
    let noise_msg1 = node_a
        .handshakes
        .get_mut(&link_id_a)
        .unwrap()
        .start_handshake(our_keypair_a, startup_epoch_a, LegStamp::at(1000))
        .unwrap();
    let wire_msg1 = build_msg1(our_index_a, &noise_msg1);

    node_a
        .runtime
        .transports
        .get(&transport_id)
        .unwrap()
        .send(&remote_addr_b, &wire_msg1)
        .await
        .expect("Failed to send msg1");

    let packet_b = timeout(Duration::from_secs(1), packet_rx_b.recv())
        .await
        .expect("Timeout waiting for msg1")
        .expect("Channel closed");
    node_b.handle_msg1(packet_b).await;
}

/// Drain a packet channel to empty, returning how many packets were taken,
/// and assert that none of them was handshake traffic.
///
/// `drive_xx_handshake` does not leave the channels empty: the
/// `PromoteToActive` executor arm sends a tree announce for *both*
/// directions, after each channel's last read, so on return both channels
/// hold a queued encrypted `TreeAnnounce`. A metering test that reads a
/// channel expecting a msg2 would otherwise match that announce and pass
/// under its own break-check.
///
/// `try_recv` cannot be used: the transport's reader task fills the channel
/// asynchronously, so an empty `try_recv` proves nothing about what is still
/// in flight. The inner assertion is what keeps this from becoming a blanket
/// swallow.
async fn drain_handshake_free(rx: &mut crate::transport::PacketRx) -> usize {
    use crate::proto::fmp::wire::{Msg1Header, Msg2Header, Msg3Header};
    use tokio::time::{Duration, timeout};

    let mut n = 0;
    while let Ok(Some(p)) = timeout(Duration::from_millis(200), rx.recv()).await {
        assert!(
            Msg1Header::parse(&p.data).is_none()
                && Msg2Header::parse(&p.data).is_none()
                && Msg3Header::parse(&p.data).is_none(),
            "handshake traffic left queued after drive_xx_handshake; the \
             helper's read sequence changed and this test's observation \
             point is no longer clean"
        );
        n += 1;
    }
    n
}

/// The acceptance criterion: the two msg1 classes are metered separately.
///
/// With the stranger bucket drained to empty and never refilling, a msg1
/// from a genuinely promoted peer must still be admitted and answered with
/// msg2, because it draws on the established-link bucket instead.
#[tokio::test]
async fn established_link_msg1_admitted_when_stranger_bucket_drained() {
    let transport_id = TransportId::new(1);

    let mut config_b = Config::new();
    // Stranger bucket never refills. The burst must be greater than 1: the
    // setup's own promotion runs a msg1 through the limiter at a moment when
    // node_b holds no promoted peer at node_a's address, so that msg1 is
    // correctly classed Stranger and spends a token itself.
    config_b.node.rate_limit.handshake_burst = 4;
    config_b.node.rate_limit.handshake_rate = 0.0;
    let mut node_b = make_node_with(config_b);
    let mut node_a = make_node();

    let (addr_a, mut packet_rx_a) = register_udp_transport(&mut node_a).await;
    let (addr_b, mut packet_rx_b) = register_udp_transport(&mut node_b).await;

    drive_xx_handshake(
        &mut node_a,
        &mut node_b,
        transport_id,
        addr_b,
        &mut packet_rx_a,
        &mut packet_rx_b,
    )
    .await;

    assert_eq!(
        node_b.peer_count(),
        1,
        "setup precondition: node_b promoted node_a"
    );

    // Both channels hold a post-promotion tree announce. Take them out, or
    // the msg2 assertion below would match one of them.
    drain_handshake_free(&mut packet_rx_a).await;
    drain_handshake_free(&mut packet_rx_b).await;

    // The classification precondition. Without this, a setup that promoted
    // at some other address would send the second msg1 down the Stranger
    // path for a reason that has nothing to do with the code under test.
    let addr_a_transport = TransportAddr::from_string(&addr_a.to_string());
    assert!(
        node_b.is_established_link_msg1(transport_id, &addr_a_transport),
        "setup did not produce a promoted peer at node_a's source address, \
         so the second msg1 would be classed Stranger for the wrong reason"
    );

    // Drain the stranger bucket by counting, rather than assuming how many
    // tokens the promotion above spent.
    while let Ok(slot) = node_b
        .msg1_rate_limiter
        .start_handshake(Msg1Class::Stranger, crate::time::HostClock.now())
    {
        drop(slot);
    }
    // This probe is non-destructive: start_handshake checks pending first and
    // takes the slot only after try_acquire succeeds, so a RateLimit refusal
    // consumes no token and leaves no slot behind.
    assert_eq!(
        node_b
            .msg1_rate_limiter
            .start_handshake(Msg1Class::Stranger, crate::time::HostClock.now())
            .unwrap_err(),
        Msg1Refusal::RateLimit,
        "the established-link msg1 below must be the only thing that could answer"
    );

    // A second msg1 from the promoted peer's own socket.
    pump_one_msg1(
        &mut node_a,
        &mut node_b,
        transport_id,
        addr_b,
        &mut packet_rx_b,
    )
    .await;

    let reply = tokio::time::timeout(std::time::Duration::from_secs(1), packet_rx_a.recv())
        .await
        .expect("established-link msg1 was refused: no reply at all")
        .expect("channel closed");
    assert!(
        crate::proto::fmp::wire::Msg2Header::parse(&reply.data).is_some(),
        "the reply to an established-link msg1 must be a msg2; the stranger \
         bucket is empty, so answering at all requires the second bucket"
    );
}

/// The test that distinguishes this port from a verbatim copy of the
/// `master` predicate, and the one with no `master` equivalent.
///
/// A stranger's *pending* inbound handshake leaves an `addr_to_link` entry
/// behind at XX, before any identity is known. A predicate that reads a bare
/// `addr_to_link` hit as "established" would therefore let a stranger promote
/// itself into the established-link bucket by sending one msg1 first, which
/// is exactly the population that bucket exists to protect against.
#[tokio::test]
async fn pending_inbound_stranger_msg1_stays_stranger_class() {
    let transport_id = TransportId::new(1);

    let mut config_b = Config::new();
    // Exactly one stranger token, never refilled.
    config_b.node.rate_limit.handshake_burst = 1;
    config_b.node.rate_limit.handshake_rate = 0.0;
    // The established bucket set explicitly small so the drain count below is
    // exact. The rate must be finite and strictly positive or validate()
    // rejects it; at 0.001/s no whole token refills over this test's life.
    config_b.node.rate_limit.established_handshake_burst = Some(2);
    config_b.node.rate_limit.established_handshake_rate = Some(0.001);
    let mut node_b = make_node_with(config_b);
    let mut node_a = make_node();

    let (_addr_a, mut packet_rx_a) = register_udp_transport(&mut node_a).await;
    let (addr_b, mut packet_rx_b) = register_udp_transport(&mut node_b).await;

    // First msg1: admitted on the single stranger token, msg2 sent, and an
    // addr_to_link entry created for a still-pending inbound connection.
    pump_one_msg1(
        &mut node_a,
        &mut node_b,
        transport_id,
        addr_b,
        &mut packet_rx_b,
    )
    .await;

    // Prove the contaminated state was actually reached, so the assertions
    // below cannot pass vacuously.
    assert_eq!(
        node_b.peer_count(),
        0,
        "XX promotes nobody at msg1: the link must still be pending"
    );
    assert_eq!(
        node_b.links.index().len(),
        1,
        "msg1 must have left an addr_to_link entry for the pending link"
    );

    // The first msg1's msg2 is on the wire; take it out of the way.
    let first_reply = tokio::time::timeout(std::time::Duration::from_secs(1), packet_rx_a.recv())
        .await
        .expect("first msg1 should have been admitted on the one stranger token")
        .expect("channel closed");
    assert!(
        crate::proto::fmp::wire::Msg2Header::parse(&first_reply.data).is_some(),
        "the first msg1 must be answered with msg2"
    );

    // Second msg1 from the same source address.
    pump_one_msg1(
        &mut node_a,
        &mut node_b,
        transport_id,
        addr_b,
        &mut packet_rx_b,
    )
    .await;

    // Discriminator 1: the established bucket is untouched. Counted by
    // draining rather than read directly — established_bucket() hands back a
    // shared reference and TokenBucket::tokens() needs a mutable one.
    let mut drained = 0;
    while let Ok(slot) = node_b
        .msg1_rate_limiter
        .start_handshake(Msg1Class::EstablishedLink, crate::time::HostClock.now())
    {
        drop(slot);
        drained += 1;
    }
    assert_eq!(
        drained, 2,
        "a pending inbound stranger's msg1 must not have drawn on the \
         established bucket"
    );

    // Discriminator 2: no msg2 came back. Correct behaviour classes the
    // second msg1 Stranger, finds that bucket empty, and refuses it at the
    // limiter before any crypto.
    let second_reply =
        tokio::time::timeout(std::time::Duration::from_millis(300), packet_rx_a.recv()).await;
    assert!(
        second_reply.is_err(),
        "the second msg1 from a still-pending stranger must be refused by \
         the stranger bucket, not answered"
    );
}

/// Every reject arm of `handle_msg1` must release its own pending slot and
/// no one else's. A foreign slot is held for the whole test; if an arm
/// released a slot it never took, the count would fall below 1.
///
/// Coverage gap, recorded rather than discharged: the index-allocation arm
/// and the msg2-send-failure arm of `handle_msg1` are not driven here, so
/// their slot release is unexercised. Both need the handler to get most of
/// the way through a successful msg1 and then fail on a resource the test
/// cannot withhold without contorting the setup.
#[tokio::test]
async fn msg1_reject_arms_do_not_release_another_handshakes_slot() {
    use crate::config::UdpConfig;
    use crate::transport::udp::UdpTransport;

    let transport_id = TransportId::new(1);

    // --- Arm: accept_connections gate ------------------------------------
    {
        let mut node = make_node();
        let cfg = UdpConfig {
            outbound_only: Some(true),
            ..Default::default()
        };
        let (tx, _rx) = packet_channel(64);
        node.runtime.transports.insert(
            transport_id,
            TransportHandle::Udp(UdpTransport::new(transport_id, None, cfg, tx)),
        );

        let seed = node
            .msg1_rate_limiter
            .start_handshake(Msg1Class::Stranger, crate::time::HostClock.now())
            .expect("foreign slot");
        assert_eq!(node.msg1_rate_limiter.pending_count(), 1);

        node.handle_msg1(ReceivedPacket::with_timestamp(
            transport_id,
            TransportAddr::from_string("198.51.100.7:2121"),
            crate::proto::fmp::wire::build_msg1(
                SessionIndex::new(7),
                &[0u8; fips_core::noise::HANDSHAKE_MSG1_SIZE],
            ),
            1000,
        ))
        .await;

        assert_eq!(
            node.stats().handshake.bad_state,
            1,
            "setup must actually reach the accept_connections arm"
        );
        assert_eq!(
            node.msg1_rate_limiter.pending_count(),
            1,
            "accept_connections arm must not release the foreign slot"
        );
        drop(seed);
        assert_eq!(node.msg1_rate_limiter.pending_count(), 0);
    }

    // --- Arm: invalid msg1 header ----------------------------------------
    {
        let mut node = make_node();
        let seed = node
            .msg1_rate_limiter
            .start_handshake(Msg1Class::Stranger, crate::time::HostClock.now())
            .expect("foreign slot");

        node.handle_msg1(ReceivedPacket::with_timestamp(
            transport_id,
            TransportAddr::from_string("198.51.100.8:2121"),
            vec![0u8; 4],
            1000,
        ))
        .await;

        assert_eq!(
            node.stats().handshake.bad_state,
            1,
            "setup must actually reach the invalid-header arm"
        );
        assert_eq!(
            node.msg1_rate_limiter.pending_count(),
            1,
            "invalid-header arm must not release the foreign slot"
        );
        drop(seed);
        assert_eq!(node.msg1_rate_limiter.pending_count(), 0);
    }

    // --- Arm: receive_handshake_init failure ------------------------------
    {
        let mut node = make_node();
        let seed = node
            .msg1_rate_limiter
            .start_handshake(Msg1Class::Stranger, crate::time::HostClock.now())
            .expect("foreign slot");

        // Well-formed framing, garbage Noise payload.
        node.handle_msg1(ReceivedPacket::with_timestamp(
            transport_id,
            TransportAddr::from_string("198.51.100.9:2121"),
            crate::proto::fmp::wire::build_msg1(
                SessionIndex::new(7),
                &[0u8; fips_core::noise::HANDSHAKE_MSG1_SIZE],
            ),
            1000,
        ))
        .await;

        assert_eq!(
            node.stats().handshake.bad_state,
            1,
            "setup must actually reach the Noise-processing arm"
        );
        assert_eq!(
            node.msg1_rate_limiter.pending_count(),
            1,
            "Noise-processing arm must not release the foreign slot"
        );
        drop(seed);
        assert_eq!(node.msg1_rate_limiter.pending_count(), 0);
    }

    // --- Arm: duplicate msg1 with no stored msg2 --------------------------
    {
        let mut node = make_node();
        let addr = TransportAddr::from_string("198.51.100.10:2121");

        // An inbound link at this address with no control machine behind it,
        // so find_stored_msg2 misses and the arm fires.
        let link_id = node.allocate_link_id();
        node.links.raw().insert(
            link_id,
            Link::connectionless(
                link_id,
                transport_id,
                addr.clone(),
                LinkDirection::Inbound,
                Duration::from_millis(100),
            ),
        );
        node.links
            .raw_index()
            .insert((transport_id, addr.clone()), link_id);

        let seed = node
            .msg1_rate_limiter
            .start_handshake(Msg1Class::Stranger, crate::time::HostClock.now())
            .expect("foreign slot");

        node.handle_msg1(ReceivedPacket::with_timestamp(
            transport_id,
            addr,
            crate::proto::fmp::wire::build_msg1(
                SessionIndex::new(7),
                &[0u8; fips_core::noise::HANDSHAKE_MSG1_SIZE],
            ),
            1000,
        ))
        .await;

        assert_eq!(
            node.stats().handshake.unknown_connection,
            1,
            "setup must actually reach the duplicate-msg1 arm"
        );
        assert_eq!(
            node.msg1_rate_limiter.pending_count(),
            1,
            "duplicate-msg1 arm must not release the foreign slot"
        );
        drop(seed);
        assert_eq!(node.msg1_rate_limiter.pending_count(), 0);
    }
}

/// The established-link bucket is wired from config at construction:
/// derived from `max_peers` by default, overridden when the operator sets
/// the key. This is the only test covering the config → limiter path.
#[test]
fn node_established_bucket_is_derived_then_overridable() {
    let mut config = Config::new();
    config.node.limits.max_peers = 300;
    let node = make_node_with(config);
    assert_eq!(
        node.msg1_rate_limiter.established_bucket().capacity(),
        300,
        "derived burst tracks max_peers"
    );

    let mut config = Config::new();
    config.node.limits.max_peers = 300;
    config.node.rate_limit.established_handshake_burst = Some(7);
    let node = make_node_with(config);
    assert_eq!(
        node.msg1_rate_limiter.established_bucket().capacity(),
        7,
        "an explicit key wins over the derivation"
    );
}

/// The DNS mesh-interface filter is keyed on the device the node actually
/// created, not on the configured name. macOS and FreeBSD hand out utunN and
/// tunN of the kernel's choosing, so a filter keyed on the configured name
/// resolved to nothing there and was permanently off.
#[cfg(unix)]
#[test]
fn mesh_filter_resolves_the_live_tun_device_rather_than_the_configured_name() {
    let loopback = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let c_name = std::ffi::CString::new(loopback).unwrap();
    let expected = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if expected == 0 {
        return;
    }

    let mut config = Config::new();
    config.tun.name = Some("fips-absent-dev".to_string());
    let mut node = Node::new(config).unwrap();

    assert_eq!(node.runtime.adapter.ipv6tun().mesh_ifindex(), None);

    node.runtime.adapter.ipv6tun_mut().name_tun(loopback);
    assert_eq!(
        node.runtime.adapter.ipv6tun().mesh_ifindex(),
        Some(expected)
    );
}

/// The msg1 handler keeps its pending slot for as long as it is running.
///
/// The complement of `msg1_reject_arms_do_not_release_another_handshakes_slot`:
/// that one covers releasing a slot the handler never took, this one covers
/// releasing its own slot too early. Rebinding `handle_msg1`'s `let _slot` to
/// a bare `_` drops the guard at acquire time, so the limiter's concurrency
/// limb stops bounding anything — and every counter this test could read
/// afterwards is identical either way, because the slot comes back at the end
/// of the handler in both worlds. The difference exists only while the handler
/// is on the stack, which is why the observation lives there: the
/// `#[cfg(test)]` assertion in `handle_msg1` immediately below the acquire
/// fires under the premature release and under nothing else.
///
/// Two packets, so the handler is entered twice on different paths past the
/// acquire, and each arm asserts the reject counter it must bump. Without
/// that, a msg1 refused before the acquire (an empty bucket, say) would leave
/// this test passing while sampling nothing.
#[tokio::test]
async fn msg1_handler_holds_its_pending_slot_while_the_handler_runs() {
    use crate::proto::fmp::wire::build_msg1;
    use fips_core::noise::HANDSHAKE_MSG1_SIZE;
    use fips_core::utils::index::SessionIndex;

    // No transport is registered: both arms reject before any send, and the
    // absent transport admits past the `accept_connections` gate.
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let source = TransportAddr::from_string("198.51.100.9:4141");
    let packet = |data: Vec<u8>| ReceivedPacket {
        transport_id,
        remote_addr: source.clone(),
        data,
        timestamp_ms: 1000,
    };

    assert_eq!(
        node.msg1_rate_limiter.pending_count(),
        0,
        "baseline: no handshake in flight"
    );

    // Arm 1: rejected at the header parse, the shortest path past the acquire.
    let before = node.stats().handshake.bad_state;
    node.handle_msg1(packet(vec![0u8; 8])).await;
    assert_eq!(
        node.stats().handshake.bad_state,
        before + 1,
        "arm 1 must reach the invalid-header reject, not a rate-limit refusal"
    );

    // Arm 2: well-formed header, unusable Noise payload — rejected further in,
    // after the duplicate short-circuit and the DH attempt.
    let before = node.stats().handshake.bad_state;
    node.handle_msg1(packet(build_msg1(
        SessionIndex::new(0x4242),
        &[0u8; HANDSHAKE_MSG1_SIZE],
    )))
    .await;
    assert_eq!(
        node.stats().handshake.bad_state,
        before + 1,
        "arm 2 must reach the receive_handshake_init reject"
    );

    assert_eq!(
        node.msg1_rate_limiter.pending_count(),
        0,
        "each handler released its own slot exactly once on the way out"
    );
}

/// The tick's crypto worker liveness sweep: a lost worker degrades the node and
/// is logged with the live count; a healthy pool changes nothing.
#[cfg(unix)]
mod worker_liveness {
    use super::*;
    use crate::node::decrypt_worker::DecryptWorkerPool;
    use crate::node::encrypt_worker::EncryptWorkerPool;
    use crate::node::lifecycle::supervisor::Child;
    use crate::node::worker_set::{TestWorker, WorkerLiveness, wait_for};
    use std::collections::HashSet;
    use std::sync::mpsc;

    /// A node seeded straight into a full `Running` with both pools up.
    fn running_node() -> Node {
        let mut node = make_node();
        node.supervisor.seed(vec![
            Child::Transport(TransportId::new(1)),
            Child::EncryptWorkers,
            Child::DecryptWorkers,
        ]);
        node.supervisor.force(NodeState::Running);
        node
    }

    /// Two workers that each exit when their sender is used.
    fn two_workers() -> (Vec<TestWorker>, [mpsc::Sender<()>; 2]) {
        let (kill0, exit0) = mpsc::channel();
        let (kill1, exit1) = mpsc::channel();
        (
            vec![TestWorker::ExitOn(exit0), TestWorker::ExitOn(exit1)],
            [kill0, kill1],
        )
    }

    /// An encrypt pool of two workers that each exit when their sender is
    /// used.
    fn pool_of_two() -> (EncryptWorkerPool, [mpsc::Sender<()>; 2]) {
        let (plan, kills) = two_workers();
        (EncryptWorkerPool::for_test(plan), kills)
    }

    /// Signal one worker of `workers` to exit and wait until `live_after`
    /// remain.
    fn kill_worker(workers: &dyn WorkerLiveness, kill: &mpsc::Sender<()>, live_after: usize) {
        kill.send(()).expect("worker gone before its signal");
        assert!(
            wait_for(|| workers.live_workers() == live_after),
            "worker never exited"
        );
    }

    fn kill(node: &Node, kill: &mpsc::Sender<()>, live_after: usize) {
        let pool = node.runtime.pools.encrypt().unwrap();
        kill_worker(pool.liveness(), kill, live_after);
    }

    #[tokio::test]
    async fn a_dead_worker_degrades_the_node_and_names_the_live_count() {
        let mut node = running_node();
        let (pool, kills) = pool_of_two();
        node.runtime.pools.set_encrypt(Some(pool));
        kill(&node, &kills[1], 1);

        let ((), logs) = crate::testutil::capture_logs(|| node.poll_worker_liveness());
        assert_eq!(node.state(), NodeState::Degraded);
        assert!(node.supervisor.degraded().contains(&Child::EncryptWorkers));
        let warnings = logs.warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains(" pool=\"encrypt\""), "{warnings:?}");
        assert!(warnings[0].contains(" live=1"), "{warnings:?}");
        assert!(warnings[0].contains(" configured=2"), "{warnings:?}");

        // Nothing new: no second report.
        let ((), logs) = crate::testutil::capture_logs(|| node.poll_worker_liveness());
        assert!(logs.warnings().is_empty(), "{:?}", logs.warnings());
        assert_eq!(node.state(), NodeState::Degraded);

        // The last worker goes: reported with the new count, and the node is
        // still degraded, not failed.
        kill(&node, &kills[0], 0);
        let ((), logs) = crate::testutil::capture_logs(|| node.poll_worker_liveness());
        let warnings = logs.warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains(" live=0"), "{warnings:?}");
        assert_eq!(node.state(), NodeState::Degraded);
    }

    #[tokio::test]
    async fn a_dead_decrypt_worker_degrades_the_node_and_names_its_pool() {
        let mut node = running_node();
        let (encrypt, _encrypt_kills) = pool_of_two();
        node.runtime.pools.set_encrypt(Some(encrypt));
        let (plan, kills) = two_workers();
        node.runtime
            .pools
            .set_decrypt(Some(DecryptWorkerPool::for_test(plan)));
        let pool = node.runtime.pools.decrypt().unwrap();
        kill_worker(pool.liveness(), &kills[0], 1);

        let ((), logs) = crate::testutil::capture_logs(|| node.poll_worker_liveness());
        assert_eq!(node.state(), NodeState::Degraded);
        assert_eq!(
            node.supervisor.degraded(),
            HashSet::from([Child::DecryptWorkers])
        );
        let warnings = logs.warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains(" pool=\"decrypt\""), "{warnings:?}");
        assert!(warnings[0].contains(" live=1"), "{warnings:?}");
        assert!(warnings[0].contains(" configured=2"), "{warnings:?}");
    }

    #[tokio::test]
    async fn healthy_pools_leave_the_node_running() {
        let mut node = running_node();
        let (pool, _kills) = pool_of_two();
        node.runtime.pools.set_encrypt(Some(pool));
        let (plan, _decrypt_kills) = two_workers();
        node.runtime
            .pools
            .set_decrypt(Some(DecryptWorkerPool::for_test(plan)));

        let ((), logs) = crate::testutil::capture_logs(|| node.poll_worker_liveness());
        assert!(logs.warnings().is_empty(), "{:?}", logs.warnings());
        assert_eq!(node.state(), NodeState::Running);
    }

    /// What start-up made of the pools a test staged for it.
    struct StartOutcome {
        state: NodeState,
        degraded: HashSet<Child>,
        encrypt_installed: bool,
        decrypt_installed: bool,
    }

    /// Start a node that installs `encrypt` and `decrypt` in place of the
    /// pools it would spawn, then stop it. Fails if start-up did not take both
    /// staged pools, since the outcome would then say nothing about them.
    async fn start_with_staged(
        encrypt: EncryptWorkerPool,
        decrypt: DecryptWorkerPool,
    ) -> StartOutcome {
        let mut node = make_healthy_node();
        node.runtime.pools.staged().encrypt = Some(encrypt);
        node.runtime.pools.staged().decrypt = Some(decrypt);
        node.start().await.unwrap();
        let staged = &node.runtime.pools.staged();
        let taken = staged.encrypt.is_none() && staged.decrypt.is_none();
        let outcome = StartOutcome {
            state: node.state(),
            degraded: node.supervisor.degraded(),
            encrypt_installed: node.runtime.pools.encrypt().is_some(),
            decrypt_installed: node.runtime.pools.decrypt().is_some(),
        };
        node.stop().await.unwrap();
        assert!(taken, "start-up did not install both staged pools");
        outcome
    }

    #[tokio::test]
    async fn a_worker_that_fails_to_start_leaves_the_node_degraded_with_its_pool_installed() {
        let outcome = start_with_staged(
            EncryptWorkerPool::for_test(vec![TestWorker::Run, TestWorker::FailSpawn]),
            DecryptWorkerPool::for_test(vec![TestWorker::Run, TestWorker::Run]),
        )
        .await;
        assert_eq!(outcome.state, NodeState::Degraded);
        assert_eq!(outcome.degraded, HashSet::from([Child::EncryptWorkers]));
        assert!(
            outcome.encrypt_installed,
            "a pool with a live worker is kept"
        );
        assert!(outcome.decrypt_installed);
    }

    #[tokio::test]
    async fn a_pool_with_no_worker_started_leaves_the_node_degraded_and_is_not_installed() {
        let outcome = start_with_staged(
            EncryptWorkerPool::for_test(vec![TestWorker::Run, TestWorker::Run]),
            DecryptWorkerPool::for_test(vec![TestWorker::FailSpawn, TestWorker::FailSpawn]),
        )
        .await;
        assert_eq!(outcome.state, NodeState::Degraded);
        assert_eq!(outcome.degraded, HashSet::from([Child::DecryptWorkers]));
        assert!(outcome.encrypt_installed);
        assert!(
            !outcome.decrypt_installed,
            "a pool with no live worker is dropped for the main-loop path"
        );
    }

    #[tokio::test]
    async fn staged_pools_with_every_worker_started_leave_the_node_running() {
        let outcome = start_with_staged(
            EncryptWorkerPool::for_test(vec![TestWorker::Run, TestWorker::Run]),
            DecryptWorkerPool::for_test(vec![TestWorker::Run, TestWorker::Run]),
        )
        .await;
        assert_eq!(outcome.state, NodeState::Running);
        assert!(outcome.degraded.is_empty(), "{:?}", outcome.degraded);
        assert!(outcome.encrypt_installed && outcome.decrypt_installed);
    }

    /// Start a node, swap in a pool of two, optionally kill one worker, and
    /// drive the real rx loop past one tick. Returns the state it published.
    async fn drive_with_pool(kill_one: bool) -> NodeState {
        let mut node = make_healthy_node();
        node.start().await.unwrap();
        assert_eq!(node.state(), NodeState::Running);
        let (pool, kills) = pool_of_two();
        node.runtime.pools.set_encrypt(Some(pool));
        if kill_one {
            kill(&node, &kills[1], 1);
        }

        let drive = tokio::time::timeout(
            Duration::from_millis(1500),
            node.run_rx_loop_with_shutdown(std::future::pending()),
        )
        .await;
        assert!(
            drive.is_err(),
            "the rx loop must still be running: {drive:?}"
        );
        let state = node.state();
        node.stop().await.unwrap();
        state
    }

    #[tokio::test]
    async fn a_dead_worker_degrades_the_node_through_the_rx_loop() {
        assert_eq!(drive_with_pool(true).await, NodeState::Degraded);
    }

    #[tokio::test]
    async fn a_healthy_pool_leaves_the_node_running_through_the_rx_loop() {
        assert_eq!(drive_with_pool(false).await, NodeState::Running);
    }
}

/// Each link's rekey machine is built with the node's rekey thresholds, its
/// resend count and handshake timeout, the fixed tick and the pending hold; a time
/// trigger below the jitter plus the link age at which a peer answers a
/// rekey is raised to that sum, and timers the machine refuses fall back
/// to the link defaults.
#[test]
fn link_params_take_the_configured_thresholds_timers_and_age_floors_raise_a_short_interval_and_fall_back_only_when_they_cannot_fit()
 {
    use crate::node::handlers::rekey::link_params;
    use fips_core::proto::rekey::Config;

    let stock = crate::config::NodeConfig::default();
    let config = *link_params(&stock).config();
    assert_eq!(
        (config.after, config.messages, config.resends),
        (Duration::from_secs(120), 65_536, 5)
    );
    assert_eq!(config.hold, Duration::from_secs(120));
    assert_eq!(
        (config.floor_link, config.floor_session),
        (Duration::from_secs(31), Duration::from_secs(31))
    );

    let mut node = crate::config::NodeConfig::default();
    node.rekey.after_secs = 300;
    node.rekey.after_messages = 7;
    node.rate_limit.handshake_max_resends = 3;
    node.rate_limit.handshake_timeout_secs = 20;
    let config = *link_params(&node).config();
    assert_eq!(
        (
            config.after,
            config.messages,
            config.resends,
            config.handshake,
            config.check
        ),
        (
            Duration::from_secs(300),
            7,
            3,
            Duration::from_secs(20),
            crate::node::TICK
        ),
        "the configured thresholds and timers, and the fixed tick, reach the machine"
    );
    assert_eq!(
        (config.floor_link, config.floor_session),
        (Duration::from_secs(31), Duration::from_secs(31)),
        "own rekeys wait one tick past the 30 s link age and the 30 s after a cutover"
    );

    node.rekey.after_secs = 35;
    assert_eq!(
        link_params(&node).config().after,
        Duration::from_secs(45),
        "an interval below the jitter plus the 30 s link age is raised to it"
    );

    node.rate_limit.handshake_timeout_secs = 3;
    let config = *link_params(&node).config();
    assert_eq!(
        (config.handshake, config.check, config.resends),
        (
            Config::fmp().handshake,
            Config::fmp().check,
            Config::fmp().resends
        ),
        "timers the machine refuses fall back to the link defaults"
    );
}

/// A link rekey attempt ends within 30 s whatever the handshake timeout: with
/// 60 s configured, every link rekey parameter is the one 30 s gives except
/// the pending hold, which keeps the longer term a peer's own retry may run
/// to.
#[test]
fn link_params_cap_the_rekey_handshake_term_at_30_s_and_keep_only_the_pending_hold_from_a_longer_timeout()
 {
    use crate::node::handlers::rekey::{link_params, link_silence_ms};
    use fips_core::proto::rekey::{Config, Params};

    let with_timeout = |secs: u64| {
        let mut node = crate::config::NodeConfig::default();
        node.rate_limit.handshake_timeout_secs = secs;
        node
    };
    let long = with_timeout(60);
    let capped = link_params(&long);
    let stock = link_params(&with_timeout(30));
    assert_eq!(
        capped.config().handshake,
        Duration::from_secs(30),
        "a 60 s handshake timeout reached the link rekey machine, so an unanswered attempt \
         runs past 31 s"
    );
    let hold = Config {
        handshake: Duration::from_secs(60),
        ..*stock.config()
    }
    .with_hold(Duration::from_millis(link_silence_ms(&long)))
    .hold;
    assert_eq!(
        capped.config().hold,
        hold,
        "the pending hold is computed from the configured 60 s"
    );
    assert_eq!(
        capped,
        Params::new(Config {
            hold,
            ..*stock.config()
        })
        .unwrap(),
        "apart from the hold, 60 s configured gives exactly the parameters 30 s does"
    );
}

/// The first packet to a name the DNS responder has just resolved is held
/// behind session setup, not answered with no route, even when the receive
/// loop reaches the packet before the resolved identity.
#[tokio::test]
async fn the_first_packet_to_a_name_just_resolved_is_held_even_when_it_reaches_the_loop_before_the_identity()
 {
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.tun.enabled = true;
    config.dns.enabled = true;
    config.dns.bind_addr = Some("::1".to_string());
    config.dns.port = Some(0);
    config.node.control.enabled = false;
    let mut node = make_node_with(config);
    let (app_outbound, app_inbound) = node.enable_app_owned_tun();
    node.start().await.unwrap();
    let dns_addr = node.dns_local_addr().expect("responder is up");

    // Resolve a name, as the host's resolver would, while the receive loop
    // is not running: the identity is left waiting for it.
    let peer = Identity::generate();
    let query = {
        use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, TYPE};
        let mut packet = Packet::new_query(0x4242);
        packet.questions.push(Question::new(
            Name::new_unchecked(&format!("{}.fips", peer.npub())).into_owned(),
            QTYPE::TYPE(TYPE::AAAA),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        packet.build_bytes_vec().unwrap()
    };
    let client = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
    client.send_to(&query, dns_addr).await.unwrap();
    let mut buf = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("answered")
        .unwrap();

    // The host's first packet to the address it was given.
    let mut packet = vec![0u8; 80];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&40u16.to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(node.identity().address().as_bytes());
    packet[24..40].copy_from_slice(peer.address().as_bytes());
    app_outbound.send(packet).await.unwrap();

    let _ = tokio::time::timeout(Duration::from_millis(300), node.run_rx_loop()).await;
    let answers: Vec<Vec<u8>> = std::iter::from_fn(|| app_inbound.try_recv().ok()).collect();
    assert!(
        answers.is_empty(),
        "the first packet must be held, not answered: {answers:?}"
    );
    assert!(node.has_cached_identity(peer.node_addr()));
    assert_eq!(
        node.pending_tun_total_packets(),
        1,
        "held behind session setup"
    );
    node.stop().await.unwrap();
}

/// A running node whose transports carried a 1280-byte IPv6 packet at start
/// warns when a narrower transport binds later and its presence edge reaches
/// the receive loop: the shortfall is judged where the bound set changes, not
/// only once at start. A second edge that leaves the node as short as before
/// does not warn again.
#[tokio::test]
async fn a_narrow_transport_binding_after_start_draws_one_ipv6_minimum_warning_from_the_rx_loop() {
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.dns.enabled = false;
    config.tun.enabled = true;
    config.node.control.enabled = false;
    let mut node = make_node_with(config);
    let (_outbound_tx, _tun_rx) = node.enable_app_owned_tun();
    node.start().await.unwrap();
    assert_eq!(
        node.ipv6_shortfall(),
        None,
        "precondition: the default UDP MTU carries a 1280-byte IPv6 packet at start"
    );

    // An interface-bound transport binds after start, onto a narrow link,
    // and its binder reports the edge to the running node.
    let late = node.allocate_transport_id();
    let narrow = make_udp_transport_with_mtu(late.as_u32(), 1280).await;
    node.runtime.transports.insert(late, narrow);
    assert_eq!(
        node.ipv6_shortfall(),
        Some(77),
        "precondition: the late transport leaves the node short of the IPv6 minimum"
    );
    let presence = node
        .runtime
        .inlets
        .presence_tx()
        .expect("a started node holds the presence sender");
    for _ in 0..2 {
        presence
            .send(crate::transport::TransportPresence {
                transport_id: late,
                present: true,
                health_relevant: false,
            })
            .await
            .expect("presence edge queued");
    }

    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let _ = tokio::time::timeout(Duration::from_millis(300), node.run_rx_loop()).await;
    drop(guard);

    assert_eq!(
        node.tun_mss_ceiling(),
        crate::ipv6tun::icmp::mss_ceiling(1280),
        "control: the rx loop handled the edge and tightened the ceiling"
    );
    let warnings = logs.warnings();
    let hits = warnings
        .iter()
        .filter(|line| line.contains("too small for the IPv6 minimum"))
        .count();
    assert_eq!(
        hits, 1,
        "a late-bound narrow transport must draw the IPv6-minimum warning once, \
         not per edge: {warnings:?}"
    );
    node.stop().await.unwrap();
}

/// A stopped node judges the IPv6 minimum no more: a change to its bound set
/// after `stop()` draws no warning, so a later start warns only once its own
/// TUN is up.
#[tokio::test]
async fn a_stopped_node_does_not_warn_of_the_ipv6_minimum_when_its_bound_set_changes() {
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.dns.enabled = false;
    config.tun.enabled = true;
    config.node.control.enabled = false;
    let mut node = make_node_with(config);
    let (_outbound_tx, _tun_rx) = node.enable_app_owned_tun();
    node.start().await.unwrap();
    assert_eq!(
        node.ipv6_shortfall(),
        None,
        "precondition: the default UDP MTU carries a 1280-byte IPv6 packet at start"
    );
    node.stop().await.unwrap();

    let late = node.allocate_transport_id();
    let narrow = make_udp_transport_with_mtu(late.as_u32(), 1280).await;
    node.runtime.transports.insert(late, narrow);
    assert!(
        node.ipv6_shortfall().is_some(),
        "precondition: the inserted transport leaves the node short of the IPv6 minimum"
    );

    let (logs, guard) = crate::testutil::capture_logs_scoped();
    node.refresh_tun_mss_ceiling();
    drop(guard);
    let warnings = logs.warnings();
    let hits = warnings
        .iter()
        .filter(|line| line.contains("too small for the IPv6 minimum"))
        .count();
    assert_eq!(
        hits, 0,
        "a stopped node has no TUN to warn about: {warnings:?}"
    );
}

/// A node whose TUN thread has ended judges the IPv6 minimum no more: a
/// narrow transport that binds afterwards draws no warning, since there is no
/// TUN left to carry the packets it would be about.
///
/// An app-owned TUN has no threads, so the exit is sent on the adapter's
/// channel as a system TUN's thread would send it; the receive loop's arm
/// reads only the exit. Had the arm not stopped the watch, the narrow edge
/// would warn, so the test cannot pass with the exit unheard.
///
/// Both are queued before the one run of the loop: the loop takes its
/// receivers and a second run would read empty stand-ins.
#[tokio::test]
async fn a_node_whose_tun_thread_ended_draws_no_ipv6_minimum_warning_when_a_narrow_link_binds() {
    let mut config = crate::Config::new();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.dns.enabled = false;
    config.tun.enabled = true;
    config.node.control.enabled = false;
    let mut node = make_node_with(config);
    let (_outbound_tx, _tun_rx) = node.enable_app_owned_tun();
    node.start().await.unwrap();
    assert_eq!(
        node.ipv6_shortfall(),
        None,
        "precondition: the default UDP MTU carries a 1280-byte IPv6 packet at start"
    );

    // A TUN thread ends on its own, and then a narrow transport binds. The
    // loop's arms are biased, the adapter's exits ahead of presence edges, so
    // it hears of the exit first.
    node.runtime
        .adapter
        .ipv6tun()
        .exit_sender()
        .expect("a started node holds the adapter's exit sender")
        .send(crate::ipv6tun::lifecycle::Exit::Tun)
        .await
        .expect("exit queued");
    let late = node.allocate_transport_id();
    let narrow = make_udp_transport_with_mtu(late.as_u32(), 1280).await;
    node.runtime.transports.insert(late, narrow);
    node.runtime
        .inlets
        .presence_tx()
        .expect("a started node holds the presence sender")
        .send(crate::transport::TransportPresence {
            transport_id: late,
            present: true,
            health_relevant: false,
        })
        .await
        .expect("presence edge queued");

    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let _ = tokio::time::timeout(Duration::from_millis(300), node.run_rx_loop()).await;
    drop(guard);

    assert_eq!(
        node.tun_mss_ceiling(),
        crate::ipv6tun::icmp::mss_ceiling(1280),
        "control: the rx loop handled the edge and tightened the ceiling"
    );
    let hits = logs
        .warnings()
        .iter()
        .filter(|line| line.contains("too small for the IPv6 minimum"))
        .count();
    assert_eq!(
        hits, 0,
        "a node whose TUN thread ended has no TUN to warn about"
    );
    node.stop().await.unwrap();
}

// --- Which UDP binding mDNS advertises ---

/// A node with LAN discovery on a service type of its own, no control socket
/// or DNS, and the UDP bindings `udp`.
fn lan_node_with_udp(udp: crate::config::TransportInstances<crate::config::UdpConfig>) -> Node {
    let mut config = Config::new();
    config.node.control.enabled = false;
    config.dns.enabled = false;
    config.node.rendezvous.lan.enabled = true;
    config.node.rendezvous.lan.service_type =
        format!("_fipstest-srv-{:08x}._udp.local.", rand::random::<u32>());
    config.transports.udp = udp;
    Node::new(config).unwrap()
}

/// What a node with the UDP bindings `udp` does over mDNS once started:
/// whether LAN discovery runs, the port it advertises, and the bound port of
/// each UDP binding with whether it accepts inbound handshakes.
async fn lan_advert(
    udp: crate::config::TransportInstances<crate::config::UdpConfig>,
) -> (bool, Option<u16>, Vec<(u16, bool)>) {
    let mut node = lan_node_with_udp(udp);
    node.start().await.unwrap();
    let running = node.runtime.features.lan().is_some();
    let advertised = node
        .runtime
        .features
        .lan()
        .and_then(|lan| lan.advertised_port());
    let bindings = node
        .runtime
        .transports
        .values()
        .filter(|h| h.transport_type().name == "udp")
        .map(|h| {
            let port = h.local_addr().expect("a started binding is bound").port();
            (port, h.accept_connections())
        })
        .collect();
    node.stop().await.unwrap();
    assert!(
        node.runtime.features.lan().is_none(),
        "defect: a stopped node still holds the mDNS rendezvous it shut down"
    );
    (running, advertised, bindings)
}

fn single(
    udp: crate::config::UdpConfig,
) -> crate::config::TransportInstances<crate::config::UdpConfig> {
    crate::config::TransportInstances::Single(udp)
}

#[tokio::test]
async fn an_accepting_udp_binding_is_advertised_over_mdns() {
    let (running, advertised, bindings) = lan_advert(single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    }))
    .await;
    assert!(running, "LAN discovery must run");
    assert_eq!(advertised, Some(bindings[0].0));
}

#[tokio::test]
async fn an_outbound_only_udp_binding_is_not_advertised_over_mdns_and_the_node_still_browses() {
    let (running, advertised, bindings) = lan_advert(single(crate::config::UdpConfig {
        outbound_only: Some(true),
        ..Default::default()
    }))
    .await;
    assert!(
        !bindings[0].1,
        "setup: an outbound-only binding refuses handshakes"
    );
    assert_eq!(
        advertised, None,
        "advertised outbound-only UDP port {} over mDNS",
        bindings[0].0
    );
    assert!(running, "the node must still browse for LAN peers");
}

#[tokio::test]
async fn a_udp_binding_refusing_new_connections_is_not_advertised_over_mdns_and_the_node_still_browses()
 {
    let (running, advertised, bindings) = lan_advert(single(crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        accept_connections: Some(false),
        ..Default::default()
    }))
    .await;
    assert!(!bindings[0].1, "setup: the binding refuses new handshakes");
    assert_eq!(
        advertised, None,
        "advertised non-accepting UDP port {} over mDNS",
        bindings[0].0
    );
    assert!(running, "the node must still browse for LAN peers");
}

#[tokio::test]
async fn with_an_outbound_only_and_an_accepting_udp_binding_the_accepting_one_is_advertised() {
    // Named instances take their ids in HashMap order, so either binding may
    // hold the lowest id; the advert must not depend on which does.
    let bindings = std::collections::HashMap::from([
        (
            "client".to_string(),
            crate::config::UdpConfig {
                outbound_only: Some(true),
                ..Default::default()
            },
        ),
        (
            "listener".to_string(),
            crate::config::UdpConfig {
                bind_addr: Some("127.0.0.1:0".to_string()),
                ..Default::default()
            },
        ),
    ]);
    let (running, advertised, bindings) =
        lan_advert(crate::config::TransportInstances::Named(bindings)).await;
    let accepting: Vec<u16> = bindings
        .iter()
        .filter(|(_, accepts)| *accepts)
        .map(|(port, _)| *port)
        .collect();
    assert_eq!(accepting.len(), 1, "setup: {bindings:?}");
    assert!(running, "LAN discovery must run");
    assert_eq!(advertised, Some(accepting[0]), "{bindings:?}");
}

/// A traversal needs a relay to carry its signals, so with every relay down
/// each one fails, and the failures say nothing about the peer. Were they
/// counted up to the threshold, the peer would be left alone for the extended
/// cooldown, though a relay might be back in a minute.
#[tokio::test]
async fn failed_traversals_while_every_relay_is_unreachable_put_a_peer_in_no_cooldown() {
    let relay = {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("ws://{}", closed.local_addr().unwrap())
    };
    let peer = make_peer_identity();
    let mut config = Config::new();
    config.node.rendezvous.nostr.enabled = true;
    config.node.rendezvous.nostr.advert_relays = vec![relay.clone()];
    config.node.rendezvous.nostr.dm_relays = vec![relay.clone()];
    config.node.rendezvous.nostr.stun_servers = Vec::new();
    config.node.rendezvous.nostr.failure_streak_threshold = 2;
    // How long a traversal waits for an answer; a running node waits longer.
    config.node.rendezvous.nostr.signal_ttl_secs = 1;
    let nostr = config.node.rendezvous.nostr.clone();
    let peer_config = crate::config::PeerConfig {
        npub: peer.npub(),
        alias: None,
        addresses: Vec::new(),
        connect_policy: crate::config::ConnectPolicy::AutoConnect,
        auto_reconnect: true,
        via_nostr: true,
    };
    config.peers = vec![peer_config.clone()];
    let mut node = make_node_with(config);
    node.supervisor.force(crate::node::NodeState::Running);

    let bootstrap = Arc::new(NostrRendezvous::new_for_test_with_config(nostr.clone()));
    bootstrap.set_advert_relays_for_test(vec![relay]).await;
    let advert = NostrRendezvous::cached_advert_for_test(
        peer.npub(),
        crate::nostr::OverlayEndpointAdvert {
            transport: crate::nostr::OverlayTransportKind::Udp,
            addr: "nat".to_string(),
        },
        Node::now_ms() / 1000,
    );
    bootstrap.insert_advert_for_test(peer.npub(), advert).await;
    node.runtime
        .features
        .nostr_mut()
        .set_engine(bootstrap.clone());
    let mut state = super::super::peering::retry::RetryState::new(peer_config);
    state.reconnect = true;
    node.peering
        .reconciler
        .retry_pending
        .insert(*peer.node_addr(), state);

    let addr = *peer.node_addr();
    for round in 1..=nostr.failure_streak_threshold {
        let retry = node
            .peering
            .reconciler
            .retry_pending
            .get_mut(&addr)
            .unwrap();
        retry.retry_after = None;
        let failed = retry.retry_count;
        node.process_pending_retries(Node::peering_now()).await;
        assert_eq!(
            node.peering.reconciler.retry_pending[&addr].retry_count, failed,
            "setup: the retry started a traversal"
        );
        tokio::time::timeout(Duration::from_secs(20), async {
            while node.peering.reconciler.retry_pending[&addr].retry_count == failed {
                tokio::time::sleep(Duration::from_millis(10)).await;
                node.poll_nostr_rendezvous().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("setup: traversal {round} did not fail"));
        bootstrap.settled_for_test().await;
        assert_eq!(
            bootstrap.cooldown_until(&peer.npub(), Node::now_ms()),
            None,
            "after {round} failed traversals"
        );
    }
    assert!(
        bootstrap
            .cached_created_at_for_test(&peer.npub())
            .await
            .is_some(),
        "the advert is still there to dial"
    );
}
