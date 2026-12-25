//! Integration tests for bootstrap handoff into the FIPS node.

use super::*;
use crate::EstablishedTraversal;
use crate::config::{TransportInstances, UdpConfig};
use crate::proto::fmp::wire::{PHASE_MSG1, PHASE_MSG2, PHASE_MSG3};
use crate::transport::udp::UdpTransport;
use crate::utils::index::IndexAllocator;
use std::collections::{HashMap, HashSet};
use tokio::time::{Duration, timeout, timeout_at};

/// The hand-over types live in the node and keep both public paths a
/// library user names them by: the crate root's and `fips::nostr`'s, each
/// the same type. Removing either re-export fails to compile here.
#[test]
fn the_handoff_types_keep_their_crate_root_and_nostr_paths() {
    let traversal: fn(crate::EstablishedTraversal) -> crate::nostr::EstablishedTraversal = |t| t;
    let result: fn(crate::BootstrapHandoffResult) -> crate::nostr::BootstrapHandoffResult = |r| r;
    let _ = (traversal, result);
}

#[tokio::test]
async fn test_adopted_udp_traversal_completes_handshake() {
    let mut node_a = make_node();
    let mut node_b = make_node();

    let transport_id_b = TransportId::new(1);
    let udp_config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };

    let (packet_tx_a, packet_rx_a) = packet_channel(64);
    let (packet_tx_b, packet_rx_b) = packet_channel(64);

    node_a.supervisor.packet_tx = Some(packet_tx_a.clone());
    node_a.packet_rx = Some(packet_rx_a);
    node_a.supervisor.state = NodeState::Running;

    let mut transport_b = UdpTransport::new(transport_id_b, None, udp_config, packet_tx_b.clone());
    transport_b.start_async().await.unwrap();

    let addr_b = transport_b.local_addr().unwrap();
    node_b.supervisor.packet_tx = Some(packet_tx_b.clone());
    node_b.packet_rx = Some(packet_rx_b);
    node_b.supervisor.state = NodeState::Running;
    node_b
        .transports
        .insert(transport_id_b, TransportHandle::Udp(transport_b));

    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handoff = EstablishedTraversal::new("sess-1", node_b.npub(), addr_b, adopted_socket)
        .with_transport_name("nostr-punched");

    let result = node_a.adopt_established_traversal(handoff).await.unwrap();
    assert_eq!(result.remote_addr, addr_b);
    assert!(node_a.get_transport(&result.transport_id).is_some());

    // XX three-way handshake (drive directly so the cancellation pattern
    // doesn't strand `packet_rx` after one rx_loop iteration).
    //   1. node_a (initiator) sent msg1 in adopt_established_traversal
    //   2. node_b receives msg1, generates msg2 (reveals node_b identity)
    //   3. node_a receives msg2, generates msg3 (reveals node_a identity)
    //   4. node_b receives msg3, promotes node_a as peer
    let mut rx_a = node_a.packet_rx.take().expect("node_a packet_rx");
    let mut rx_b = node_b.packet_rx.take().expect("node_b packet_rx");

    let pkt_at_b = timeout(Duration::from_secs(1), rx_b.recv())
        .await
        .expect("timeout waiting for node_a -> node_b msg1")
        .expect("node_b channel closed");
    assert_eq!(pkt_at_b.data[0] & 0x0f, PHASE_MSG1);
    node_b.handle_msg1(pkt_at_b).await;

    let pkt_at_a = timeout(Duration::from_secs(1), rx_a.recv())
        .await
        .expect("timeout waiting for node_b -> node_a msg2")
        .expect("node_a channel closed");
    assert_eq!(pkt_at_a.data[0] & 0x0f, PHASE_MSG2);
    node_a.handle_msg2(pkt_at_a).await;

    let pkt_at_b = timeout(Duration::from_secs(1), rx_b.recv())
        .await
        .expect("timeout waiting for node_a -> node_b msg3")
        .expect("node_b channel closed");
    assert_eq!(pkt_at_b.data[0] & 0x0f, PHASE_MSG3);
    node_b.handle_msg3(pkt_at_b).await;

    let peer_a_node_addr =
        *PeerIdentity::from_pubkey_full(node_a.identity().pubkey_full()).node_addr();
    let peer_b_node_addr =
        *PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full()).node_addr();

    assert_eq!(
        node_a.peer_count(),
        1,
        "node_a should promote node_b after receiving msg2"
    );
    assert_eq!(
        node_b.peer_count(),
        1,
        "node_b should promote node_a after receiving msg3"
    );
    assert!(node_a.get_peer(&peer_b_node_addr).unwrap().has_session());
    assert!(node_b.get_peer(&peer_a_node_addr).unwrap().has_session());

    for (_, transport) in node_a.transports.iter_mut() {
        transport.stop().await.ok();
    }
    for (_, transport) in node_b.transports.iter_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_failed_adopted_traversal_cleans_up_transport() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.supervisor.packet_tx = Some(packet_tx);
    node.packet_rx = Some(packet_rx);
    node.supervisor.state = NodeState::Running;
    node.index_allocator = IndexAllocator::with_max_attempts(0);

    let peer = make_node();
    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handoff = EstablishedTraversal::new(
        "sess-fail",
        peer.npub(),
        "127.0.0.1:9".parse().unwrap(),
        adopted_socket,
    )
    .with_transport_name("nostr-punched");

    let result = node.adopt_established_traversal(handoff).await;
    assert!(
        result.is_err(),
        "handoff should fail when handshake setup cannot allocate a session index"
    );
    assert!(
        node.transports.is_empty(),
        "failed handoff should remove the adopted transport"
    );
}

#[tokio::test]
async fn test_adopted_traversal_skips_already_connected_peer() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.supervisor.packet_tx = Some(packet_tx);
    node.packet_rx = Some(packet_rx);
    node.supervisor.state = NodeState::Running;

    let transport_id = TransportId::new(1);
    let link_id = LinkId::new(1);
    let peer_identity = seed_completed_connection(&mut node, link_id, transport_id, 1_000);
    let peer_node_addr = *peer_identity.node_addr();
    node.install_handshake(link_id, peer_identity, 2_000)
        .unwrap();

    let link_count = node.link_count();
    let transport_count = node.transport_count();

    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handoff = EstablishedTraversal::new(
        "sess-stale",
        peer_identity.npub(),
        "127.0.0.1:9".parse().unwrap(),
        adopted_socket,
    )
    .with_transport_name("nostr-stale");

    let result = node.adopt_established_traversal(handoff).await;
    assert!(
        matches!(result, Err(NodeError::PeerAlreadyExists(addr)) if addr == peer_node_addr),
        "stale traversal handoff should be ignored once the peer is already active"
    );
    assert_eq!(
        node.link_count(),
        link_count,
        "ignored traversal must not create a duplicate link"
    );
    assert_eq!(
        node.transport_count(),
        transport_count,
        "ignored traversal must not leak an adopted transport"
    );
}

#[tokio::test]
async fn test_third_peer_can_handshake_via_adopted_transport_socket() {
    let mut node_a = make_node(); // Existing traversal peer (Alice)
    let mut node_b = make_node(); // Node with adopted socket (Bob)
    let mut node_c = make_node(); // New peer onboarding via Bob socket (Colin)

    let transport_id_a = TransportId::new(1);
    let transport_id_c = TransportId::new(1);
    let udp_config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };

    let (packet_tx_a, packet_rx_a) = packet_channel(64);
    let (packet_tx_b, packet_rx_b) = packet_channel(64);
    let (packet_tx_c, packet_rx_c) = packet_channel(64);

    node_a.supervisor.packet_tx = Some(packet_tx_a.clone());
    node_a.packet_rx = Some(packet_rx_a);
    node_a.supervisor.state = NodeState::Running;

    node_b.supervisor.packet_tx = Some(packet_tx_b.clone());
    node_b.packet_rx = Some(packet_rx_b);
    node_b.supervisor.state = NodeState::Running;

    node_c.supervisor.packet_tx = Some(packet_tx_c.clone());
    node_c.packet_rx = Some(packet_rx_c);
    node_c.supervisor.state = NodeState::Running;

    let mut transport_a = UdpTransport::new(transport_id_a, None, udp_config.clone(), packet_tx_a);
    transport_a.start_async().await.unwrap();
    let addr_a = transport_a.local_addr().unwrap();
    node_a
        .transports
        .insert(transport_id_a, TransportHandle::Udp(transport_a));

    // Bob adopts a traversal socket already "established" to Alice.
    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handoff = EstablishedTraversal::new("sess-existing", node_a.npub(), addr_a, adopted_socket)
        .with_transport_name("nostr-nat");
    let handoff_result = node_b.adopt_established_traversal(handoff).await.unwrap();

    // Drive Alice/Bob handshake manually (msg1 -> msg2).
    let mut rx_a = node_a.packet_rx.take().expect("node_a packet_rx");
    let mut rx_b = node_b.packet_rx.take().expect("node_b packet_rx");

    let pkt_at_a = timeout(Duration::from_secs(1), rx_a.recv())
        .await
        .expect("timeout waiting for Bob->Alice msg1")
        .expect("node_a channel closed");
    assert_eq!(pkt_at_a.data[0] & 0x0f, PHASE_MSG1);
    node_a.handle_msg1(pkt_at_a).await;

    let pkt_at_b = timeout(Duration::from_secs(1), rx_b.recv())
        .await
        .expect("timeout waiting for Alice->Bob msg2")
        .expect("node_b channel closed");
    assert_eq!(pkt_at_b.data[0] & 0x0f, PHASE_MSG2);
    node_b.handle_msg2(pkt_at_b).await;

    // XX msg3: Bob (initiator of Alice/Bob sub-handshake) sent msg3 in
    // response to msg2; Alice receives it and promotes Bob.
    let pkt_at_a = timeout(Duration::from_secs(1), rx_a.recv())
        .await
        .expect("timeout waiting for Bob->Alice msg3")
        .expect("node_a channel closed");
    assert_eq!(pkt_at_a.data[0] & 0x0f, PHASE_MSG3);
    node_a.handle_msg3(pkt_at_a).await;

    let node_a_addr = *PeerIdentity::from_pubkey_full(node_a.identity().pubkey_full()).node_addr();
    assert!(
        node_b.get_peer(&node_a_addr).is_some(),
        "node_b should first be connected to node_a via adopted transport"
    );

    // Start Colin UDP transport and connect to Bob's adopted socket address.
    let mut transport_c = UdpTransport::new(transport_id_c, None, udp_config, packet_tx_c);
    transport_c.start_async().await.unwrap();
    let addr_c = transport_c.local_addr().unwrap();
    node_c
        .transports
        .insert(transport_id_c, TransportHandle::Udp(transport_c));

    let peer_b_identity = PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full());
    let adopted_addr = TransportAddr::from_string(&handoff_result.local_addr.to_string());
    node_c
        .initiate_connection(transport_id_c, adopted_addr, Some(peer_b_identity))
        .await
        .unwrap();

    // Drive Bob/Colin handshake manually (msg1 -> msg2).
    let mut rx_c = node_c.packet_rx.take().expect("node_c packet_rx");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let pkt_at_b = loop {
        let pkt = timeout_at(deadline, rx_b.recv())
            .await
            .expect("timeout waiting for Colin->Bob msg1")
            .expect("node_b channel closed");
        if pkt.remote_addr.as_str() == Some(&addr_c.to_string())
            && pkt.data.first().map(|b| b & 0x0f) == Some(PHASE_MSG1)
        {
            break pkt;
        }
    };
    node_b.handle_msg1(pkt_at_b).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let pkt_at_c = loop {
        let pkt = timeout_at(deadline, rx_c.recv())
            .await
            .expect("timeout waiting for Bob->Colin msg2")
            .expect("node_c channel closed");
        if pkt.data.first().map(|b| b & 0x0f) == Some(PHASE_MSG2) {
            break pkt;
        }
    };
    node_c.handle_msg2(pkt_at_c).await;

    // XX msg3: node_c (initiator) sent msg3 in response to msg2.
    // node_b receives msg3 and promotes node_c.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let pkt_at_b = loop {
        let pkt = timeout_at(deadline, rx_b.recv())
            .await
            .expect("timeout waiting for Colin->Bob msg3")
            .expect("node_b channel closed");
        if pkt.remote_addr.as_str() == Some(&addr_c.to_string())
            && pkt.data.first().map(|b| b & 0x0f) == Some(PHASE_MSG3)
        {
            break pkt;
        }
    };
    node_b.handle_msg3(pkt_at_b).await;

    let node_c_addr = *PeerIdentity::from_pubkey_full(node_c.identity().pubkey_full()).node_addr();
    assert!(
        node_b.get_peer(&node_c_addr).is_some(),
        "node_b should promote node_c when node_c handshakes via adopted socket"
    );

    for (_, transport) in node_a.transports.iter_mut() {
        transport.stop().await.ok();
    }
    for (_, transport) in node_b.transports.iter_mut() {
        transport.stop().await.ok();
    }
    for (_, transport) in node_c.transports.iter_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_adopted_udp_inherits_mtu_from_single_primary_config() {
    let mut config = Config::new();
    config.transports.udp = TransportInstances::Single(UdpConfig {
        mtu: Some(1500),
        ..Default::default()
    });
    let mut node = make_node_with(config);

    let (packet_tx, packet_rx) = packet_channel(64);
    node.supervisor.packet_tx = Some(packet_tx);
    node.packet_rx = Some(packet_rx);
    node.supervisor.state = NodeState::Running;

    let peer = make_node();
    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handoff = EstablishedTraversal::new(
        "sess-inherit-single",
        peer.npub(),
        "127.0.0.1:9".parse().unwrap(),
        adopted_socket,
    );

    let result = node.adopt_established_traversal(handoff).await.unwrap();
    let adopted = node
        .get_transport(&result.transport_id)
        .expect("adopted transport present");
    assert_eq!(
        adopted.mtu(),
        1500,
        "adopted UDP transport should inherit MTU from the primary [transports.udp] config",
    );

    for (_, transport) in node.transports.iter_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_adopted_udp_inherits_mtu_from_named_primary_config() {
    let mut named = HashMap::new();
    named.insert(
        "primary".to_string(),
        UdpConfig {
            mtu: Some(1500),
            ..Default::default()
        },
    );
    named.insert(
        "secondary".to_string(),
        UdpConfig {
            mtu: Some(1280),
            ..Default::default()
        },
    );
    let mut config = Config::new();
    config.transports.udp = TransportInstances::Named(named);
    let mut node = make_node_with(config);

    let (packet_tx, packet_rx) = packet_channel(64);
    node.supervisor.packet_tx = Some(packet_tx);
    node.packet_rx = Some(packet_rx);
    node.supervisor.state = NodeState::Running;

    let peer = make_node();
    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handoff = EstablishedTraversal::new(
        "sess-inherit-named",
        peer.npub(),
        "127.0.0.1:9".parse().unwrap(),
        adopted_socket,
    )
    .with_transport_name("primary");

    let result = node.adopt_established_traversal(handoff).await.unwrap();
    let adopted = node
        .get_transport(&result.transport_id)
        .expect("adopted transport present");
    assert_eq!(
        adopted.mtu(),
        1500,
        "adopted UDP transport should inherit MTU from the named [transports.udp.<name>] config matching transport_name",
    );

    for (_, transport) in node.transports.iter_mut() {
        transport.stop().await.ok();
    }
}

/// A peer reached through an adopted traversal socket gets a per-peer
/// connected UDP socket on that socket's own port, as a peer on a configured
/// listener does. The traversal socket comes from a plain bind with no reuse
/// flags, and the kernel refuses the connected socket's bind to a port whose
/// holder did not opt in to sharing it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_connected_udp_activates_on_an_adopted_traversal_transport_and_on_a_configured_one() {
    let mut node_a = make_node();
    let mut node_b = make_node();

    let transport_id_b = TransportId::new(1);
    let udp_config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };

    let (packet_tx_a, packet_rx_a) = packet_channel(64);
    let (packet_tx_b, packet_rx_b) = packet_channel(64);

    node_a.supervisor.packet_tx = Some(packet_tx_a.clone());
    node_a.packet_rx = Some(packet_rx_a);
    node_a.supervisor.state = NodeState::Running;

    let mut transport_b = UdpTransport::new(transport_id_b, None, udp_config, packet_tx_b.clone());
    transport_b.start_async().await.unwrap();

    let addr_b = transport_b.local_addr().unwrap();
    node_b.supervisor.packet_tx = Some(packet_tx_b.clone());
    node_b.packet_rx = Some(packet_rx_b);
    node_b.supervisor.state = NodeState::Running;
    node_b
        .transports
        .insert(transport_id_b, TransportHandle::Udp(transport_b));

    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handoff =
        EstablishedTraversal::new("sess-connected", node_b.npub(), addr_b, adopted_socket)
            .with_transport_name("nostr-punched");

    let result = node_a.adopt_established_traversal(handoff).await.unwrap();

    // XX three-way handshake, driven directly: node_a sent msg1 on adoption,
    // node_b answers with msg2, node_a sends msg3, and node_b promotes node_a
    // only once it has processed msg3.
    let mut rx_a = node_a.packet_rx.take().expect("node_a packet_rx");
    let mut rx_b = node_b.packet_rx.take().expect("node_b packet_rx");

    let pkt_at_b = timeout(Duration::from_secs(1), rx_b.recv())
        .await
        .expect("timeout waiting for node_a -> node_b msg1")
        .expect("node_b channel closed");
    assert_eq!(pkt_at_b.data[0] & 0x0f, PHASE_MSG1);
    node_b.handle_msg1(pkt_at_b).await;

    let pkt_at_a = timeout(Duration::from_secs(1), rx_a.recv())
        .await
        .expect("timeout waiting for node_b -> node_a msg2")
        .expect("node_a channel closed");
    assert_eq!(pkt_at_a.data[0] & 0x0f, PHASE_MSG2);
    node_a.handle_msg2(pkt_at_a).await;

    let pkt_at_b = timeout(Duration::from_secs(1), rx_b.recv())
        .await
        .expect("timeout waiting for node_a -> node_b msg3")
        .expect("node_b channel closed");
    assert_eq!(pkt_at_b.data[0] & 0x0f, PHASE_MSG3);
    node_b.handle_msg3(pkt_at_b).await;

    let peer_a_node_addr =
        *PeerIdentity::from_pubkey_full(node_a.identity().pubkey_full()).node_addr();
    let peer_b_node_addr =
        *PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full()).node_addr();

    // Preconditions: both sides are peered, and node_a reaches node_b over
    // the adopted transport rather than some other one.
    assert_eq!(node_a.peer_count(), 1, "node_a should promote node_b");
    assert_eq!(node_b.peer_count(), 1, "node_b should promote node_a");
    assert!(node_b.get_peer(&peer_a_node_addr).unwrap().has_session());
    let peer_on_a = node_a.get_peer(&peer_b_node_addr).unwrap();
    assert!(peer_on_a.has_session());
    assert_eq!(
        peer_on_a.transport_id(),
        Some(result.transport_id),
        "node_a's peer must be on the adopted transport",
    );
    assert!(peer_on_a.current_addr().is_some());

    node_b.activate_connected_udp_sessions().await;
    node_a.activate_connected_udp_sessions().await;

    assert!(
        node_b
            .get_peer(&peer_a_node_addr)
            .unwrap()
            .connected_udp()
            .is_some(),
        "node_b's peer on its configured listener must get a connected UDP socket; \
         if it does not, check whether FIPS_CONNECTED_UDP turns the fast path off here",
    );

    let Some(connected) = node_a.get_peer(&peer_b_node_addr).unwrap().connected_udp() else {
        let direct = match crate::transport::udp::open_connected_fd(
            result.local_addr,
            addr_b,
            65536,
            65536,
            None,
        ) {
            Ok(_) => "succeeds".to_string(),
            Err(e) => format!("fails with {e}"),
        };
        panic!(
            "node_a's peer on the adopted transport must get a connected UDP socket; \
             opening one on the adopted socket's address directly {direct}"
        );
    };
    assert_eq!(
        connected.local_addr(),
        result.local_addr,
        "the connected socket must join the adopted socket's port, not another transport's",
    );
    drop(connected);

    for (_, transport) in node_a.transports.iter_mut() {
        transport.stop().await.ok();
    }
    for (_, transport) in node_b.transports.iter_mut() {
        transport.stop().await.ok();
    }
}

/// An on-demand configured peer on a placeholder address nothing dials.
pub(super) fn on_demand_peer(npub: String) -> crate::config::PeerConfig {
    crate::config::PeerConfig {
        npub,
        alias: None,
        addresses: vec![crate::config::PeerAddress::new("udp", "127.0.0.1:9")],
        connect_policy: crate::config::ConnectPolicy::OnDemand,
        auto_reconnect: false,
        via_nostr: false,
    }
}

/// The node tick tells the advert cache which authors to keep when it is
/// full: configured peers (in canonical form, whatever case the configuration
/// wrote) and peers with an established link, following link loss and
/// configuration reloads.
#[tokio::test]
async fn the_peering_tick_pushes_configured_and_linked_npubs_to_the_advert_cache() {
    let configured = make_peer_identity();
    let mut config = Config::new();
    config.peers = vec![on_demand_peer(configured.npub().to_uppercase())];
    let mut node = make_node_with(config);

    let link_id = LinkId::new(1);
    let linked = seed_completed_connection(&mut node, link_id, TransportId::new(1), 1000);
    node.install_handshake(link_id, linked, 2000).unwrap();

    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());

    node.poll_nostr_rendezvous().await;
    let protected = engine.advert_protection_for_test().await;
    assert!(protected.contains(&linked.npub()), "linked peer protected");
    assert!(
        protected.contains(&configured.npub()),
        "configured peer protected under its canonical npub"
    );

    node.remove_peer(linked.node_addr());
    node.poll_nostr_rendezvous().await;
    assert!(
        !engine
            .advert_protection_for_test()
            .await
            .contains(&linked.npub()),
        "a dropped link loses protection on the next tick"
    );

    let added = make_peer_identity();
    node.update_peers(vec![on_demand_peer(added.npub())])
        .await
        .unwrap();
    node.poll_nostr_rendezvous().await;
    let protected = engine.advert_protection_for_test().await;
    assert!(
        !protected.contains(&configured.npub()),
        "removed peer dropped"
    );
    assert!(protected.contains(&added.npub()), "added peer protected");
}

/// A Nostr engine started again on the same node gets the configured authors
/// at once, before any tick, even though the set has not changed since the
/// last push to the previous engine.
#[tokio::test]
async fn a_restarted_nostr_engine_receives_the_configured_set_before_any_tick() {
    let configured = make_peer_identity();
    let mut config = Config::new();
    config.peers = vec![on_demand_peer(configured.npub())];
    let mut node = make_node_with(config);

    let engine_a = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.install_advert_protection(&engine_a);
    node.supervisor
        .nostr_rendezvous
        .set_engine(engine_a.clone());
    node.poll_nostr_rendezvous().await;

    let engine_b = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.install_advert_protection(&engine_b);
    node.supervisor
        .nostr_rendezvous
        .set_engine(engine_b.clone());

    assert!(
        engine_b
            .advert_protection_for_test()
            .await
            .contains(&configured.npub())
    );
}

/// A configuration with Nostr rendezvous on, as a `via_nostr` peer needs.
fn nostr_config() -> Config {
    let mut config = Config::new();
    config.node.rendezvous.nostr.enabled = true;
    config
}

/// An on-demand configured peer with no address, reached through its Nostr
/// advert.
fn via_nostr_peer(npub: String) -> crate::config::PeerConfig {
    crate::config::PeerConfig {
        addresses: Vec::new(),
        via_nostr: true,
        ..on_demand_peer(npub)
    }
}

/// An on-demand configured peer whose one address is `udp` `nat`, without
/// `via_nostr`.
fn nat_peer(npub: String) -> crate::config::PeerConfig {
    crate::config::PeerConfig {
        addresses: vec![crate::config::PeerAddress::new("udp", "nat")],
        ..on_demand_peer(npub)
    }
}

/// The node tick gives the Nostr engine the configured peers whose offers
/// it answers under a gating policy: those with `via_nostr` and those with
/// a `udp` `nat` address, in canonical form whatever case the configuration
/// wrote, and not a peer reached only on dialled addresses.
#[tokio::test]
async fn the_tick_pushes_the_configured_peers_that_use_nostr_as_the_offer_peer_set() {
    let via = make_peer_identity();
    let nat = make_peer_identity();
    let dialled = make_peer_identity();
    let mut config = nostr_config();
    config.peers = vec![
        via_nostr_peer(via.npub().to_uppercase()),
        nat_peer(nat.npub()),
        on_demand_peer(dialled.npub()),
    ];
    let mut node = make_node_with(config);
    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());

    node.poll_nostr_rendezvous().await;
    assert_eq!(
        engine.offer_peers_for_test().await,
        HashSet::from([via.npub(), nat.npub()])
    );
}

/// `update_peers` hands the engine the new offer peer set itself, before
/// any tick: an added peer that uses Nostr is in it and a removed one is
/// not, so the engine answers the one and drops the other from then on.
#[tokio::test]
async fn update_peers_pushes_the_offer_peer_set_without_waiting_for_a_tick() {
    let removed = make_peer_identity();
    let mut config = nostr_config();
    config.peers = vec![via_nostr_peer(removed.npub())];
    let mut node = make_node_with(config);
    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    node.poll_nostr_rendezvous().await;
    assert_eq!(
        engine.offer_peers_for_test().await,
        HashSet::from([removed.npub()]),
        "precondition: the tick pushed the configured peer"
    );

    let added = make_peer_identity();
    node.update_peers(vec![via_nostr_peer(added.npub())])
        .await
        .unwrap();
    assert_eq!(
        engine.offer_peers_for_test().await,
        HashSet::from([added.npub()])
    );
}

/// A Nostr engine started again on the same node gets the offer peer set
/// at once, before any tick, even though the set has not changed since the
/// last push to the previous engine.
#[tokio::test]
async fn a_restarted_nostr_engine_receives_the_offer_peer_set_before_any_tick() {
    let configured = make_peer_identity();
    let mut config = nostr_config();
    config.peers = vec![via_nostr_peer(configured.npub())];
    let mut node = make_node_with(config);

    let engine_a = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.install_offer_peers(&engine_a);
    node.supervisor
        .nostr_rendezvous
        .set_engine(engine_a.clone());
    node.poll_nostr_rendezvous().await;

    let engine_b = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.install_offer_peers(&engine_b);
    assert_eq!(
        engine_b.offer_peers_for_test().await,
        HashSet::from([configured.npub()])
    );
}

/// The node tick hands its transports to the engine only when they have
/// changed since it last did: not on a tick that sees the same ones, and
/// not on the first tick after start-up, which handed them over already.
#[tokio::test]
async fn the_tick_sends_the_transports_only_when_they_change() {
    let mut node = make_node_with(Config::new());
    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    let nostr_cfg = node.config().node.rendezvous.nostr.clone();
    node.supervisor
        .nostr_rendezvous
        .publish_initial_advert(&engine, Vec::new(), &nostr_cfg)
        .await
        .expect("assembled");
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    assert_eq!(engine.transports_received_for_test().await, 1, "start-up");

    node.poll_nostr_rendezvous().await;
    node.poll_nostr_rendezvous().await;
    assert_eq!(
        engine.transports_received_for_test().await,
        1,
        "ticks with the same transports send nothing"
    );

    let changed = vec![crate::nostr::AdvertTransportSnapshot::Tor {
        advertise: true,
        onion_addr: None,
        advertised_port: 443,
    }];
    let nostr_cfg = crate::config::NostrRendezvousConfig {
        enabled: true,
        ..nostr_cfg
    };
    node.supervisor
        .nostr_rendezvous
        .refresh_overlay_advert(&engine, changed.clone(), &nostr_cfg)
        .await
        .unwrap();
    assert_eq!(
        engine.transports_received_for_test().await,
        2,
        "a change is sent"
    );
    node.supervisor
        .nostr_rendezvous
        .refresh_overlay_advert(&engine, changed, &nostr_cfg)
        .await
        .unwrap();
    assert_eq!(engine.transports_received_for_test().await, 2);
}

#[tokio::test]
async fn the_capacity_is_sent_only_when_it_changes() {
    let mut node = make_node_with(Config::new());
    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());

    node.poll_nostr_rendezvous().await;
    node.poll_nostr_rendezvous().await;
    assert_eq!(
        engine.capacity_received_for_test().await,
        1,
        "the first tick sends the capacity and the next, unchanged, sends nothing"
    );

    let driver = &mut node.supervisor.nostr_rendezvous;
    driver.send_capacity(&engine, false);
    assert_eq!(
        engine.capacity_received_for_test().await,
        2,
        "a change is sent"
    );
    driver.send_capacity(&engine, false);
    assert_eq!(engine.capacity_received_for_test().await, 2);
    driver.send_capacity(&engine, true);
    assert_eq!(engine.capacity_received_for_test().await, 3);
}

/// A running node with one started UDP transport on loopback, for driving
/// LAN discovery through the real dial path.
pub(super) async fn lan_node() -> Node {
    lan_node_with(Config::new()).await
}

/// [`lan_node`] built from `config`.
pub(super) async fn lan_node_with(config: Config) -> Node {
    let mut node = make_node_with(config);
    let transport_id = TransportId::new(1);
    let (packet_tx, packet_rx) = packet_channel(1024);
    node.supervisor.packet_tx = Some(packet_tx.clone());
    node.packet_rx = Some(packet_rx);
    node.supervisor.state = NodeState::Running;
    let mut transport = UdpTransport::new(
        transport_id,
        None,
        UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            mtu: Some(1280),
            ..Default::default()
        },
        packet_tx,
    );
    transport.start_async().await.unwrap();
    node.transports
        .insert(transport_id, TransportHandle::Udp(transport));
    node
}

/// The interface index the tests' loopback prefix and adverts use.
pub(super) const LAN_TEST_IF: u32 = 1;

/// One mDNS discovery of a fresh npub at `addr`, arriving on
/// [`LAN_TEST_IF`].
fn lan_event(addr: &str) -> crate::mdns::LanChange {
    lan_event_on(addr, LAN_TEST_IF)
}

/// One mDNS discovery of a fresh npub at `addr`, arriving on `interface`.
fn lan_event_on(addr: &str, interface: u32) -> crate::mdns::LanChange {
    crate::mdns::LanChange::Discovered(crate::mdns::LanDiscoveredPeer {
        npub: make_peer_identity().npub(),
        scope: None,
        addr: addr.parse().unwrap(),
        interfaces: vec![interface],
        observed_at: std::time::Instant::now(),
    })
}

/// 127.0.0.1/32 on interface [`LAN_TEST_IF`].
pub(super) fn loopback_prefix() -> fips_core::utils::onlink::OnLinkPrefixes {
    fips_core::utils::onlink::OnLinkPrefixes::from_indexed([(
        "127.0.0.1".parse().unwrap(),
        32,
        Some(LAN_TEST_IF),
    )])
}

pub(super) async fn stop_transports(node: &mut Node) {
    for transport in node.transports.values_mut() {
        transport.stop().await.ok();
    }
}

/// An mDNS advert naming an address off this node's links (one an mDNS
/// reflector could carry in from another subnet) is not dialled.
#[tokio::test]
async fn an_off_link_lan_advert_is_not_dialled() {
    let mut node = lan_node().await;
    let before = node.connection_count();

    node.handle_lan_events(vec![lan_event("127.0.0.2:9")], &loopback_prefix())
        .await;
    assert_eq!(node.connection_count(), before, "off-link advert dialled");

    // Control: the same path dials an on-link advert.
    node.handle_lan_events(vec![lan_event("127.0.0.1:9")], &loopback_prefix())
        .await;
    assert_eq!(node.connection_count(), before + 1);
    stop_transports(&mut node).await;
}

/// An advert that arrived on one interface naming an address in another
/// interface's prefix (a VPN or container network on the same node) is not
/// dialled, though both prefixes are this node's own.
#[tokio::test]
async fn a_lan_advert_naming_another_interfaces_prefix_is_not_dialled() {
    let mut node = lan_node().await;
    let before = node.connection_count();
    let prefixes = fips_core::utils::onlink::OnLinkPrefixes::from_indexed([
        ("127.0.0.1".parse().unwrap(), 32, Some(1)),
        ("127.0.0.2".parse().unwrap(), 32, Some(2)),
    ]);

    node.handle_lan_events(vec![lan_event_on("127.0.0.2:9", 1)], &prefixes)
        .await;
    assert_eq!(
        node.connection_count(),
        before,
        "advert on interface 1 dialled into interface 2's prefix"
    );

    // Control: the same path dials an address on the arrival interface.
    node.handle_lan_events(vec![lan_event_on("127.0.0.1:9", 1)], &prefixes)
        .await;
    assert_eq!(node.connection_count(), before + 1);
    stop_transports(&mut node).await;
}

/// 127.0.0.0/8 on interface [`LAN_TEST_IF`], for tests that dial several
/// loopback addresses.
fn loopback_net() -> fips_core::utils::onlink::OnLinkPrefixes {
    fips_core::utils::onlink::OnLinkPrefixes::from_indexed([(
        "127.0.0.0".parse().unwrap(),
        8,
        Some(LAN_TEST_IF),
    )])
}

/// 100 adverts under fresh keys, two at each of 50 loopback addresses, so
/// the per-address limit does not hide the in-flight cap.
///
/// The addresses need not answer, or even accept a send: macOS and FreeBSD
/// configure only 127.0.0.1, and a dial whose msg1 send fails keeps its
/// handshake leg until the stale-connection sweep, so it counts as in
/// flight just as one that was sent does.
fn spread_burst() -> Vec<crate::mdns::LanChange> {
    (0..100u16)
        .map(|i| lan_event(&format!("127.0.0.{}:{}", 1 + i / 2, 10_001 + i)))
        .collect()
}

/// A burst of adverts under fresh keys, none of which will ever complete a
/// handshake, starts no more handshakes than the in-flight cap.
#[tokio::test]
async fn a_burst_of_lan_adverts_under_fresh_keys_is_dialled_at_the_in_flight_cap() {
    let mut node = lan_node().await;
    let before = node.connection_count();

    node.handle_lan_events(spread_burst(), &loopback_net())
        .await;
    assert_eq!(node.connection_count() - before, 8);
    stop_transports(&mut node).await;
}

/// Adverts under any number of fresh npubs that all resolve to one host's
/// address, at ports the sender chooses (as forged npubs sharing a FIPS
/// node's host name do), start at most two handshakes to that host, on the
/// first tick and while those two are still connecting.
#[tokio::test]
async fn adverts_under_many_npubs_for_one_address_start_at_most_two_handshakes_to_it() {
    let mut node = lan_node().await;
    let before = node.connection_count();
    let events = (10_001..=10_100u16)
        .map(|port| lan_event(&format!("127.0.0.1:{port}")))
        .collect();

    node.handle_lan_events(events, &loopback_prefix()).await;
    assert_eq!(node.connection_count() - before, 2);
    node.dial_pending_lan(&loopback_prefix()).await;
    assert_eq!(node.connection_count() - before, 2);
    stop_transports(&mut node).await;
}

/// The off-link check acts before the pending set, so an off-link advert
/// never takes a slot there: it neither stays held nor, at a full set,
/// displaces a held on-link candidate.
#[tokio::test]
async fn an_off_link_lan_advert_never_enters_the_pending_set() {
    let mut node = lan_node().await;
    node.handle_lan_events(vec![lan_event("127.0.0.2:9")], &loopback_prefix())
        .await;
    assert!(node.peering.lan.is_empty());

    // A full set of held on-link candidates, all at one address, then a
    // burst of off-link adverts: the dial pass takes the two that address
    // allows, and the other 62 are all still held.
    let mut rng = rand::rng();
    let none = std::collections::HashSet::new();
    for port in 20_001..=20_064u16 {
        let identity = make_peer_identity();
        let pair = crate::node::peering::lan::PendingPair {
            node: *identity.node_addr(),
            identity,
            transport_id: TransportId::new(1),
            addr: format!("127.0.0.1:{port}").parse().unwrap(),
            interfaces: vec![LAN_TEST_IF],
            first_seen_ms: 0,
        };
        node.peering.lan.offer(pair, &none, 0, &mut rng);
    }
    let off_link = (1..=20u16)
        .map(|i| lan_event(&format!("127.0.0.2:{i}")))
        .collect();
    node.handle_lan_events(off_link, &loopback_prefix()).await;
    assert_eq!(
        node.peering.lan.len(),
        64 - crate::node::peering::lan::MAX_LAN_DIALS_PER_ADDR
    );
    stop_transports(&mut node).await;
}

/// Held candidates are not dialled again while the first eight dials are
/// still connecting.
#[tokio::test]
async fn pending_lan_dials_are_not_repeated_while_the_first_eight_are_connecting() {
    let mut node = lan_node().await;
    let before = node.connection_count();
    node.handle_lan_events(spread_burst(), &loopback_net())
        .await;
    assert_eq!(node.connection_count() - before, 8);
    assert!(!node.peering.lan.is_empty(), "the rest are held");

    node.dial_pending_lan(&loopback_net()).await;
    assert_eq!(node.connection_count() - before, 8);
    stop_transports(&mut node).await;
}

/// The set-full latch is released by the tick itself, without any further
/// mDNS event or held candidate.
#[tokio::test]
async fn the_lan_set_full_latch_is_released_on_ticks_with_no_mdns_events() {
    let mut node = lan_node().await;
    let mut rng = rand::rng();
    let none = std::collections::HashSet::new();
    for i in 0..=crate::node::peering::lan::MAX_PENDING_LAN_CANDIDATES {
        let identity = make_peer_identity();
        let pair = crate::node::peering::lan::PendingPair {
            node: *identity.node_addr(),
            identity,
            transport_id: TransportId::new(1),
            addr: format!("192.168.1.{}:2121", 1 + i % 250).parse().unwrap(),
            interfaces: vec![LAN_TEST_IF],
            first_seen_ms: 0,
        };
        node.peering.lan.offer(pair, &none, 0, &mut rng);
    }
    assert!(node.peering.lan.is_latched());
    node.peering
        .lan
        .retain_on_link(&fips_core::utils::onlink::OnLinkPrefixes::default());
    assert!(node.peering.lan.is_empty());

    let t = 1_000;
    node.lan_tick(Vec::new(), t).await;
    assert!(node.peering.lan.is_latched(), "held for a minute first");
    node.lan_tick(Vec::new(), t + 60_000).await;
    assert!(!node.peering.lan.is_latched());
    stop_transports(&mut node).await;
}

/// A multi-homed peer's other held addresses go once it connects through
/// one of them, on a tick with no mDNS events, so the held set does not keep
/// the per-tick interface read running for nothing.
#[tokio::test]
async fn a_connected_peers_other_lan_addresses_are_dropped_on_a_tick_without_adverts() {
    let mut node = lan_node().await;
    let link_id = LinkId::new(1);
    let peer = seed_completed_connection(&mut node, link_id, TransportId::new(1), 1000);
    node.install_handshake(link_id, peer, 2000).unwrap();
    let mut rng = rand::rng();
    let none = std::collections::HashSet::new();
    for port in [9u16, 10] {
        let pair = crate::node::peering::lan::PendingPair {
            node: *peer.node_addr(),
            identity: peer,
            transport_id: TransportId::new(1),
            addr: format!("127.0.0.1:{port}").parse().unwrap(),
            interfaces: vec![LAN_TEST_IF],
            first_seen_ms: 0,
        };
        node.peering.lan.offer(pair, &none, 0, &mut rng);
    }
    assert_eq!(node.peering.lan.len(), 2);

    node.dial_pending_lan(&loopback_prefix()).await;
    assert!(
        node.peering.lan.is_empty(),
        "a connected peer's addresses are still held"
    );
    stop_transports(&mut node).await;
}

/// A failed interface read is not taken for a host with no addresses: the
/// held candidates are kept, undialled, for the next tick, because mDNS
/// would not report them again.
#[tokio::test]
async fn a_failed_interface_read_keeps_held_lan_candidates_for_the_next_tick() {
    let mut node = lan_node().await;
    let before = node.connection_count();
    let mut rng = rand::rng();
    let none = std::collections::HashSet::new();
    let identity = make_peer_identity();
    let pair = crate::node::peering::lan::PendingPair {
        node: *identity.node_addr(),
        identity,
        transport_id: TransportId::new(1),
        addr: "127.0.0.1:9".parse().unwrap(),
        interfaces: vec![LAN_TEST_IF],
        first_seen_ms: 0,
    };
    node.peering.lan.offer(pair, &none, 0, &mut rng);

    node.dial_pending_lan(&fips_core::utils::onlink::OnLinkPrefixes::failed())
        .await;
    assert_eq!(node.peering.lan.len(), 1, "held candidate discarded");
    assert_eq!(node.connection_count(), before);

    // The next tick's good read dials it.
    node.dial_pending_lan(&loopback_prefix()).await;
    assert_eq!(node.connection_count(), before + 1);
    stop_transports(&mut node).await;
}

/// One honest on-link advert is dialled once, and not again on the next
/// call.
#[tokio::test]
async fn one_on_link_lan_advert_is_dialled_once() {
    let mut node = lan_node().await;
    let before = node.connection_count();
    node.handle_lan_events(vec![lan_event("127.0.0.1:9")], &loopback_prefix())
        .await;
    assert_eq!(node.connection_count(), before + 1);
    node.dial_pending_lan(&loopback_prefix()).await;
    assert_eq!(node.connection_count(), before + 1);
    stop_transports(&mut node).await;
}

/// An unknown-version datagram on an adopted traversal transport.
fn unknown_version_from(transport_id: TransportId, from: &str) -> crate::transport::ReceivedPacket {
    crate::transport::ReceivedPacket::new(
        transport_id,
        TransportAddr::from_string(from),
        vec![0x40, 0, 0, 0],
    )
}

/// A node with a Nostr engine and one adopted traversal transport (id 7)
/// that reached `peer` at 198.51.100.7:4000.
fn node_with_traversed_peer(
    peer: PeerIdentity,
) -> (Node, std::sync::Arc<crate::nostr::NostrRendezvous>) {
    let mut node = make_node();
    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    node.supervisor.nostr_rendezvous.insert_bootstrap_transport(
        TransportId::new(7),
        peer.npub(),
        *peer.node_addr(),
        "198.51.100.7:4000".parse().unwrap(),
    );
    (node, engine)
}

/// Only the traversed address can set the protocol-mismatch cooldown; a
/// datagram from anywhere else on the adopted transport cannot.
#[tokio::test]
async fn a_foreign_source_on_an_adopted_transport_cannot_set_a_mismatch_cooldown() {
    let peer = make_peer_identity();
    let (mut node, engine) = node_with_traversed_peer(peer);

    node.process_packet(unknown_version_from(
        TransportId::new(7),
        "203.0.113.99:5000",
    ))
    .await;
    engine.settled_for_test().await;
    assert_eq!(engine.cooldown_until(&peer.npub(), Node::now_ms()), None);

    // Control: the same datagram from the traversed address sets it.
    node.process_packet(unknown_version_from(
        TransportId::new(7),
        "198.51.100.7:4000",
    ))
    .await;
    engine.settled_for_test().await;
    assert!(
        engine
            .cooldown_until(&peer.npub(), Node::now_ms())
            .is_some()
    );
}

/// Once a link to the traversed peer exists, the version check has already
/// been passed, so a later unknown-version datagram from its address sets
/// no cooldown, even after that peer leaves the peer table.
#[tokio::test]
async fn a_mismatch_from_the_traversed_address_after_the_link_is_up_sets_no_cooldown() {
    let mut node = make_node();
    let link_id = LinkId::new(1);
    let peer = seed_completed_connection(&mut node, link_id, TransportId::new(7), 1000);
    node.install_handshake(link_id, peer, 2000).unwrap();
    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    node.supervisor.nostr_rendezvous.insert_bootstrap_transport(
        TransportId::new(7),
        peer.npub(),
        *peer.node_addr(),
        "198.51.100.7:4000".parse().unwrap(),
    );

    node.process_packet(unknown_version_from(
        TransportId::new(7),
        "198.51.100.7:4000",
    ))
    .await;
    engine.settled_for_test().await;
    assert_eq!(engine.cooldown_until(&peer.npub(), Node::now_ms()), None);

    node.poll_nostr_rendezvous().await;
    node.remove_peer(peer.node_addr());
    node.process_packet(unknown_version_from(
        TransportId::new(7),
        "198.51.100.7:4000",
    ))
    .await;
    engine.settled_for_test().await;
    assert_eq!(
        engine.cooldown_until(&peer.npub(), Node::now_ms()),
        None,
        "the link was seen, so the window has closed"
    );
}

/// The honest case the cooldown exists for: a peer on another FMP version
/// answers the traversal from the traversed address before any link. The
/// cooldown is set once and a repeat leaves it where it was.
#[tokio::test]
async fn an_unknown_version_from_the_traversed_address_before_any_link_sets_the_cooldown_once() {
    let peer = make_peer_identity();
    let (mut node, engine) = node_with_traversed_peer(peer);

    node.process_packet(unknown_version_from(
        TransportId::new(7),
        "198.51.100.7:4000",
    ))
    .await;
    engine.settled_for_test().await;
    let first = engine.cooldown_until(&peer.npub(), Node::now_ms());
    assert!(first.is_some());

    tokio::time::sleep(Duration::from_millis(5)).await;
    node.process_packet(unknown_version_from(
        TransportId::new(7),
        "198.51.100.7:4000",
    ))
    .await;
    engine.settled_for_test().await;
    assert_eq!(engine.cooldown_until(&peer.npub(), Node::now_ms()), first);
}

/// The address the receive path reports for a datagram on a real adopted
/// socket matches the one stored at adoption, so an honest mismatch is
/// still recognised end to end.
#[tokio::test]
async fn an_unknown_version_datagram_on_a_real_adopted_socket_sets_the_cooldown() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.supervisor.packet_tx = Some(packet_tx);
    node.packet_rx = Some(packet_rx);
    node.supervisor.state = NodeState::Running;
    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());

    let peer = make_peer_identity();
    let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer_socket.local_addr().unwrap();
    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let adopted_addr = adopted_socket.local_addr().unwrap();
    let handoff =
        EstablishedTraversal::new("sess-mismatch", peer.npub(), peer_addr, adopted_socket)
            .with_transport_name("nostr-punched");
    node.adopt_established_traversal(handoff).await.unwrap();

    peer_socket.send_to(&[0x40, 0, 0, 0], adopted_addr).unwrap();
    tokio::select! {
        result = node.run_rx_loop() => {
            panic!("rx loop exited unexpectedly: {:?}", result);
        }
        _ = tokio::time::sleep(Duration::from_millis(300)) => {}
    }
    engine.settled_for_test().await;

    assert!(
        engine
            .cooldown_until(&peer.npub(), Node::now_ms())
            .is_some()
    );
    stop_transports(&mut node).await;
}

/// Whether `handle` is a UDP transport with a registered datagram classifier.
fn has_classifier(handle: &TransportHandle) -> Option<bool> {
    match handle {
        TransportHandle::Udp(t) => Some(t.classifier().is_some()),
        _ => None,
    }
}

#[tokio::test]
async fn every_configured_udp_instance_carries_the_nostr_classifier_only_while_rendezvous_is_enabled()
 {
    for enabled in [true, false] {
        let mut named = HashMap::new();
        for name in ["primary", "secondary"] {
            named.insert(
                name.to_string(),
                UdpConfig {
                    bind_addr: Some("127.0.0.1:0".to_string()),
                    ..Default::default()
                },
            );
        }
        let mut config = Config::new();
        config.transports.udp = TransportInstances::Named(named);
        config.node.rendezvous.nostr.enabled = enabled;
        let mut node = make_node_with(config);
        let (packet_tx, _packet_rx) = packet_channel(8);
        let handles = node.create_transports(&packet_tx).await;
        let registered: Vec<_> = handles.iter().filter_map(has_classifier).collect();
        assert_eq!(
            registered,
            vec![enabled; 2],
            "rendezvous enabled: {enabled}"
        );
    }
}

#[tokio::test]
async fn a_punched_udp_instance_carries_the_nostr_classifier() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.supervisor.packet_tx = Some(packet_tx);
    node.packet_rx = Some(packet_rx);
    node.supervisor.state = NodeState::Running;

    let peer = make_node();
    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handoff = EstablishedTraversal::new(
        "sess-classifier",
        peer.npub(),
        "127.0.0.1:9".parse().unwrap(),
        adopted_socket,
    );
    let result = node.adopt_established_traversal(handoff).await.unwrap();
    let adopted = node
        .get_transport(&result.transport_id)
        .expect("adopted transport present");
    assert_eq!(has_classifier(adopted), Some(true));
    for (_, transport) in node.transports.iter_mut() {
        transport.stop().await.ok();
    }
}
