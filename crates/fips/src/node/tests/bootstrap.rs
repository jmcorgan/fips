//! Integration tests for bootstrap handoff into the FIPS node.

use super::*;
use crate::EstablishedTraversal;
use crate::config::{TcpConfig, TransportInstances, UdpConfig};
use crate::node::runtime::{MismatchEvidence, TransportDropState};
use crate::proto::fmp::wire::{PHASE_MSG1, PHASE_MSG2, PHASE_MSG3};
use crate::transport::tcp::TcpTransport;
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

    node_a
        .runtime
        .inlets
        .stage_packets(packet_tx_a.clone(), packet_rx_a);
    node_a.supervisor.force(NodeState::Running);

    let mut transport_b = UdpTransport::new(transport_id_b, None, udp_config, packet_tx_b.clone());
    transport_b.start_async().await.unwrap();

    let addr_b = transport_b.local_addr().unwrap();
    node_b
        .runtime
        .inlets
        .stage_packets(packet_tx_b.clone(), packet_rx_b);
    node_b.supervisor.force(NodeState::Running);
    node_b
        .runtime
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
    let mut rx_a = node_a
        .runtime
        .inlets
        .take_packets()
        .expect("node_a packet_rx");
    let mut rx_b = node_b
        .runtime
        .inlets
        .take_packets()
        .expect("node_b packet_rx");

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

    for (_, transport) in node_a.runtime.transports.iter_mut() {
        transport.stop().await.ok();
    }
    for (_, transport) in node_b.runtime.transports.iter_mut() {
        transport.stop().await.ok();
    }
}

#[tokio::test]
async fn test_failed_adopted_traversal_cleans_up_transport() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);
    node.supervisor.force(NodeState::Running);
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
        node.runtime.transports.is_empty(),
        "failed handoff should remove the adopted transport"
    );
}

/// The hand-over brings its own socket, so it does not depend on the
/// listeners the node has lost.
#[tokio::test]
async fn a_faulted_node_still_adopts_a_traversal() {
    let mut config = Config::new();
    config.node.control.enabled = false;
    config.dns.enabled = false;
    config.transports.udp = TransportInstances::Single(UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    let mut node = make_node_with(config);
    node.start().await.expect("precondition: the node starts");
    match node.runtime.transports.values().next() {
        Some(TransportHandle::Udp(udp)) => udp.end_receive().await,
        _ => panic!("precondition: a UDP transport"),
    }
    node.poll_transport_exits();
    assert_eq!(node.state(), NodeState::Faulted, "precondition");

    let handoff = EstablishedTraversal::new(
        "sess-faulted",
        make_peer_identity().npub(),
        "127.0.0.1:9".parse().unwrap(),
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
    );
    let adopted = node
        .adopt_established_traversal(handoff)
        .await
        .expect("defect: a node with no listener left refuses a hole-punched path");
    assert!(node.runtime.transports.contains_key(&adopted.transport_id));
    node.stop().await.unwrap();
}

/// A transport's drop sample as the tick leaves it while the kernel drops.
fn dropping_sample() -> TransportDropState {
    TransportDropState {
        prev_drops: 100,
        dropping: true,
    }
}

/// A stop takes an adopted transport out, and leaves what is kept beside it:
/// the record of its adoption and its last drop sample.
#[tokio::test]
async fn a_stop_leaves_the_record_and_the_drop_sample_of_an_adopted_transport() {
    let mut node = lan_node().await;
    let handoff = EstablishedTraversal::new(
        "sess-stop",
        make_peer_identity().npub(),
        "127.0.0.1:9".parse().unwrap(),
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
    );
    let adopted = node
        .adopt_established_traversal(handoff)
        .await
        .expect("precondition: the adoption succeeds");
    let id = adopted.transport_id;
    node.runtime
        .transports
        .drops_mut()
        .insert(id, dropping_sample());

    node.stop().await.expect("precondition: the node stops");

    assert!(
        node.runtime.transports.is_empty(),
        "precondition: the stop takes every transport out"
    );
    assert!(
        node.runtime.transports.adopted().contains(&id),
        "defect: the stop dropped the record of the adoption"
    );
    assert!(
        node.runtime.transports.drops_mut().contains_key(&id),
        "defect: the stop dropped the transport's drop sample"
    );
}

/// An adoption that fails takes back the transport and its record, and leaves
/// a drop sample taken of it.
#[tokio::test]
async fn a_failed_adoption_leaves_the_drop_sample_of_its_transport() {
    let mut node = lan_node().await;
    // No session index can be allocated, so the dial that ends the adoption
    // fails.
    node.index_allocator = IndexAllocator::with_max_attempts(0);
    let handoff = EstablishedTraversal::new(
        "sess-sample",
        make_peer_identity().npub(),
        "127.0.0.1:9".parse().unwrap(),
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
    );
    // The adoption gives its transport the id after this one. It is taken back
    // before the call returns, so its sample is planted ahead of it.
    let id = TransportId::new(node.runtime.transports.next_id().as_u32() + 1);
    node.runtime
        .transports
        .drops_mut()
        .insert(id, dropping_sample());

    let result = node.adopt_established_traversal(handoff).await;

    assert!(result.is_err(), "precondition: the adoption fails");
    assert_eq!(
        node.runtime.transports.next_id().as_u32(),
        id.as_u32() + 1,
        "precondition: the adoption gave its transport the id of the sample"
    );
    assert!(
        !node.runtime.transports.contains_key(&id)
            && !node.runtime.transports.adopted().contains(&id),
        "precondition: the failed adoption takes back its transport and record"
    );
    assert!(
        node.runtime.transports.drops_mut().contains_key(&id),
        "defect: the failed adoption dropped the transport's drop sample"
    );
    stop_transports(&mut node).await;
}

#[tokio::test]
async fn test_adopted_traversal_skips_already_connected_peer() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);
    node.supervisor.force(NodeState::Running);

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

    node_a
        .runtime
        .inlets
        .stage_packets(packet_tx_a.clone(), packet_rx_a);
    node_a.supervisor.force(NodeState::Running);

    node_b
        .runtime
        .inlets
        .stage_packets(packet_tx_b.clone(), packet_rx_b);
    node_b.supervisor.force(NodeState::Running);

    node_c
        .runtime
        .inlets
        .stage_packets(packet_tx_c.clone(), packet_rx_c);
    node_c.supervisor.force(NodeState::Running);

    let mut transport_a = UdpTransport::new(transport_id_a, None, udp_config.clone(), packet_tx_a);
    transport_a.start_async().await.unwrap();
    let addr_a = transport_a.local_addr().unwrap();
    node_a
        .runtime
        .transports
        .insert(transport_id_a, TransportHandle::Udp(transport_a));

    // Bob adopts a traversal socket already "established" to Alice.
    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handoff = EstablishedTraversal::new("sess-existing", node_a.npub(), addr_a, adopted_socket)
        .with_transport_name("nostr-nat");
    let handoff_result = node_b.adopt_established_traversal(handoff).await.unwrap();

    // Drive Alice/Bob handshake manually (msg1 -> msg2).
    let mut rx_a = node_a
        .runtime
        .inlets
        .take_packets()
        .expect("node_a packet_rx");
    let mut rx_b = node_b
        .runtime
        .inlets
        .take_packets()
        .expect("node_b packet_rx");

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
        .runtime
        .transports
        .insert(transport_id_c, TransportHandle::Udp(transport_c));

    let peer_b_identity = PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full());
    let adopted_addr = TransportAddr::from_string(&handoff_result.local_addr.to_string());
    node_c
        .initiate_connection(transport_id_c, adopted_addr, Some(peer_b_identity))
        .await
        .unwrap();

    // Drive Bob/Colin handshake manually (msg1 -> msg2).
    let mut rx_c = node_c
        .runtime
        .inlets
        .take_packets()
        .expect("node_c packet_rx");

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

    for (_, transport) in node_a.runtime.transports.iter_mut() {
        transport.stop().await.ok();
    }
    for (_, transport) in node_b.runtime.transports.iter_mut() {
        transport.stop().await.ok();
    }
    for (_, transport) in node_c.runtime.transports.iter_mut() {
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
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);
    node.supervisor.force(NodeState::Running);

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

    for (_, transport) in node.runtime.transports.iter_mut() {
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
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);
    node.supervisor.force(NodeState::Running);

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

    for (_, transport) in node.runtime.transports.iter_mut() {
        transport.stop().await.ok();
    }
}

/// Hand a node on `config` a traversal under `name`, with the embedder's
/// `own` UDP config if any, and return the interface the adopted transport
/// names.
async fn adopted_interface(config: Config, name: &str, own: Option<UdpConfig>) -> Option<String> {
    let mut node = make_node_with(config);
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);
    node.supervisor.force(NodeState::Running);

    let peer = make_node();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut handoff = EstablishedTraversal::new(
        "sess-interface",
        peer.npub(),
        "127.0.0.1:9".parse().unwrap(),
        socket,
    )
    .with_transport_name(name);
    if let Some(own) = own {
        handoff = handoff.with_transport_config(own);
    }
    let result = node.adopt_established_traversal(handoff).await.unwrap();
    let Some(TransportHandle::Udp(udp)) = node.get_transport(&result.transport_id) else {
        panic!("the adopted transport is a UDP one");
    };
    let interface = udp.interface().map(str::to_string);
    for (_, transport) in node.runtime.transports.iter_mut() {
        transport.stop().await.ok();
    }
    interface
}

/// A UDP block bound to the interface `name`.
fn udp_on(name: &str) -> UdpConfig {
    UdpConfig {
        interface: Some(name.to_string()),
        ..Default::default()
    }
}

/// A traversal's socket is bound to no interface, so the transport that
/// adopts it names none, whether it takes the operator's unnamed UDP block or
/// the named one it is called after.
#[tokio::test]
async fn an_adopted_traversal_names_no_interface_when_the_operators_udp_block_does() {
    let mut config = Config::new();
    config.transports.udp = TransportInstances::Single(udp_on("wan0"));
    assert_eq!(adopted_interface(config, "nostr-nat", None).await, None);

    let mut config = Config::new();
    config.transports.udp =
        TransportInstances::Named(HashMap::from([("primary".to_string(), udp_on("wan0"))]));
    assert_eq!(adopted_interface(config, "primary", None).await, None);
}

/// An embedder that hands over a UDP config of its own may have bound the
/// socket to the interface it names, so that one is kept.
#[tokio::test]
async fn an_adopted_traversal_keeps_the_interface_of_the_embedders_own_config() {
    let mut config = Config::new();
    config.transports.udp = TransportInstances::Single(udp_on("wan0"));
    assert_eq!(
        adopted_interface(config, "nostr-nat", Some(udp_on("wan1"))).await,
        Some("wan1".to_string())
    );
}

/// Carry the three messages of the handshake that `dialer`'s dial began,
/// each read off its receiver's channel and handled directly, so that both
/// ends hold the other as a peer.
#[cfg(target_os = "linux")]
async fn carry_handshake(dialer: &mut Node, answerer: &mut Node) {
    /// The next packet `node` received, which is of `phase`.
    async fn next(node: &mut Node, phase: u8) -> ReceivedPacket {
        let rx = node.packet_rx().expect("the node's packet_rx");
        let packet = timeout(PEERING_BOUND, rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timeout waiting for a packet of phase {phase}"))
            .expect("the node's channel is open");
        assert_eq!(packet.data[0] & 0x0f, phase);
        packet
    }

    let msg1 = next(answerer, PHASE_MSG1).await;
    answerer.handle_msg1(msg1).await;
    let msg2 = next(dialer, PHASE_MSG2).await;
    dialer.handle_msg2(msg2).await;
    let msg3 = next(answerer, PHASE_MSG3).await;
    answerer.handle_msg3(msg3).await;
}

/// Peer a node whose UDP block names `lo` with another over an adopted
/// traversal, handed over with the embedder's `own` UDP config if any, and
/// return the interface the kernel holds for the peer's connected socket:
/// empty for none.
#[cfg(target_os = "linux")]
async fn traversed_peers_socket_interface(own: Option<UdpConfig>) -> String {
    use std::os::unix::io::AsRawFd;

    let mut config = Config::new();
    config.transports.udp = TransportInstances::Single(udp_on("lo"));
    let mut node_a = make_node_with(config);
    let mut node_b = make_node();
    let (tx_a, rx_a) = packet_channel(64);
    let (tx_b, rx_b) = packet_channel(64);
    node_a.runtime.inlets.stage_packets(tx_a, rx_a);
    node_a.supervisor.force(NodeState::Running);

    let id_b = TransportId::new(1);
    let listen = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut transport_b = UdpTransport::new(id_b, None, listen, tx_b.clone());
    transport_b.start_async().await.unwrap();
    let addr_b = transport_b.local_addr().unwrap();
    node_b.runtime.inlets.stage_packets(tx_b, rx_b);
    node_b.supervisor.force(NodeState::Running);
    node_b
        .runtime
        .transports
        .insert(id_b, TransportHandle::Udp(transport_b));

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut handoff = EstablishedTraversal::new("sess-bound", node_b.npub(), addr_b, socket)
        .with_transport_name("nostr-nat");
    if let Some(own) = own {
        handoff = handoff.with_transport_config(own);
    }
    node_a.adopt_established_traversal(handoff).await.unwrap();
    carry_handshake(&mut node_a, &mut node_b).await;
    node_a.activate_connected_udp_sessions().await;

    let peer_b = *PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full()).node_addr();
    let bound = {
        let connected = node_a
            .get_peer(&peer_b)
            .expect("precondition: node_a promoted node_b")
            .connected_udp()
            .expect("precondition: the traversed peer has a connected socket");
        crate::transport::udp::io::bound_interface(connected.as_raw_fd()).unwrap()
    };
    for node in [&mut node_a, &mut node_b] {
        for (_, transport) in node.runtime.transports.iter_mut() {
            transport.stop().await.ok();
        }
    }
    bound
}

/// The connected socket opened for a traversed peer goes the way the
/// traversal did, by the routing table, though the operator's UDP block names
/// an interface. The second case, where the embedder's own config names one,
/// shows that the read-back sees a binding.
///
/// Needs no privilege on kernel 5.7 or later; an older one needs
/// `CAP_NET_RAW` for the second case.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_connected_socket_of_a_traversed_peer_is_bound_to_no_interface_of_the_operators() {
    assert_eq!(traversed_peers_socket_interface(None).await, "");
    assert_eq!(
        traversed_peers_socket_interface(Some(udp_on("lo"))).await,
        "lo"
    );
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

    node_a
        .runtime
        .inlets
        .stage_packets(packet_tx_a.clone(), packet_rx_a);
    node_a.supervisor.force(NodeState::Running);

    let mut transport_b = UdpTransport::new(transport_id_b, None, udp_config, packet_tx_b.clone());
    transport_b.start_async().await.unwrap();

    let addr_b = transport_b.local_addr().unwrap();
    node_b
        .runtime
        .inlets
        .stage_packets(packet_tx_b.clone(), packet_rx_b);
    node_b.supervisor.force(NodeState::Running);
    node_b
        .runtime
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
    let mut rx_a = node_a
        .runtime
        .inlets
        .take_packets()
        .expect("node_a packet_rx");
    let mut rx_b = node_b
        .runtime
        .inlets
        .take_packets()
        .expect("node_b packet_rx");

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

    for (_, transport) in node_a.runtime.transports.iter_mut() {
        transport.stop().await.ok();
    }
    for (_, transport) in node_b.runtime.transports.iter_mut() {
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
    node.runtime.features.nostr_mut().set_engine(engine.clone());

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
    node.runtime
        .features
        .nostr_mut()
        .set_engine(engine_a.clone());
    node.poll_nostr_rendezvous().await;

    let engine_b = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.install_advert_protection(&engine_b);
    node.runtime
        .features
        .nostr_mut()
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
    node.runtime.features.nostr_mut().set_engine(engine.clone());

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
    node.runtime.features.nostr_mut().set_engine(engine.clone());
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
    node.runtime
        .features
        .nostr_mut()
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
    node.runtime
        .features
        .nostr_mut()
        .publish_initial_advert(&engine, Vec::new(), &nostr_cfg)
        .await
        .expect("assembled");
    node.runtime.features.nostr_mut().set_engine(engine.clone());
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
    node.runtime
        .features
        .nostr_mut()
        .refresh_overlay_advert(&engine, changed.clone(), &nostr_cfg)
        .await
        .unwrap();
    assert_eq!(
        engine.transports_received_for_test().await,
        2,
        "a change is sent"
    );
    node.runtime
        .features
        .nostr_mut()
        .refresh_overlay_advert(&engine, changed, &nostr_cfg)
        .await
        .unwrap();
    assert_eq!(engine.transports_received_for_test().await, 2);
}

#[tokio::test]
async fn the_capacity_is_sent_only_when_it_changes() {
    let mut node = make_node_with(Config::new());
    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.runtime.features.nostr_mut().set_engine(engine.clone());

    node.poll_nostr_rendezvous().await;
    node.poll_nostr_rendezvous().await;
    assert_eq!(
        engine.capacity_received_for_test().await,
        1,
        "the first tick sends the capacity and the next, unchanged, sends nothing"
    );

    let driver = node.runtime.features.nostr_mut();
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
    node.runtime
        .inlets
        .stage_packets(packet_tx.clone(), packet_rx);
    node.supervisor.force(NodeState::Running);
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
    node.runtime
        .transports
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
    for transport in node.runtime.transports.values_mut() {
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
    node.runtime.features.nostr_mut().set_engine(engine.clone());
    node.runtime.transports.adopted_mut().insert(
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
    node.runtime.features.nostr_mut().set_engine(engine.clone());
    node.runtime.transports.adopted_mut().insert(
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

/// The poll notes that a traversed peer has a link only while the Nostr
/// engine runs. Without one the record is as it was, and the peer's address
/// still counts as evidence once the link is gone.
#[tokio::test]
async fn a_traversed_peers_link_is_noted_only_while_the_nostr_engine_runs() {
    let mut node = make_node();
    let link_id = LinkId::new(1);
    let peer = seed_completed_connection(&mut node, link_id, TransportId::new(7), 1000);
    node.install_handshake(link_id, peer, 2000).unwrap();
    let from: std::net::SocketAddr = "198.51.100.7:4000".parse().unwrap();
    node.runtime.transports.adopted_mut().insert(
        TransportId::new(7),
        peer.npub(),
        *peer.node_addr(),
        from,
    );
    // The evidence with the link gone, so only a link noted earlier refuses it.
    let judged = |node: &Node| {
        node.runtime
            .transports
            .adopted()
            .evidence(&TransportId::new(7), Some(from), |_| false)
            .label()
    };

    node.poll_nostr_rendezvous().await;
    assert_eq!(
        judged(&node),
        "traversed",
        "defect: the link was noted with no engine running"
    );

    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.runtime.features.nostr_mut().set_engine(engine);
    node.poll_nostr_rendezvous().await;
    assert_eq!(
        judged(&node),
        "after-link",
        "defect: the link was not noted with the engine running"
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
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);
    node.supervisor.force(NodeState::Running);
    let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
    node.runtime.features.nostr_mut().set_engine(engine.clone());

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

/// A datagram that is no punch packet.
const ORDINARY: &[u8] = b"an-ordinary-datagram";

/// Send a punch probe, a punch ack and then an ordinary datagram from `from`
/// to `to`, and return what reached `rx` up to and including the ordinary
/// one. One socket sends all three and loopback keeps their order, so a punch
/// packet that was let through is in the list ahead of the ordinary datagram,
/// whose arrival shows that the instance was receiving.
async fn past_the_filter(
    from: &std::net::UdpSocket,
    to: std::net::SocketAddr,
    rx: &mut PacketRx,
) -> Vec<Vec<u8>> {
    use crate::nostr::{PUNCH_ACK_MAGIC, PUNCH_MAGIC};
    for magic in [PUNCH_MAGIC, PUNCH_ACK_MAGIC] {
        let mut punch = [0u8; 24];
        punch[..4].copy_from_slice(&magic.to_be_bytes());
        from.send_to(&punch, to).unwrap();
    }
    from.send_to(ORDINARY, to).unwrap();
    let mut got = Vec::new();
    while got.last().map(Vec::as_slice) != Some(ORDINARY) {
        let packet = timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("the ordinary datagram should arrive")
            .expect("the packet channel should stay open");
        got.push(packet.data);
    }
    got
}

#[tokio::test]
async fn a_configured_udp_instance_keeps_punch_packets_from_the_node_with_rendezvous_on_or_off() {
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
        let (packet_tx, mut packet_rx) = packet_channel(8);
        let mut handles = node.create_transports(&packet_tx).await;
        assert_eq!(handles.len(), 2);
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for handle in &mut handles {
            handle.start().await.unwrap();
            let to = handle.local_addr().unwrap();
            assert_eq!(
                past_the_filter(&sender, to, &mut packet_rx).await,
                vec![ORDINARY.to_vec()],
                "rendezvous enabled: {enabled}"
            );
            handle.stop().await.unwrap();
        }
    }
}

#[tokio::test]
async fn an_adopted_udp_instance_keeps_punch_packets_from_the_node() {
    let mut node = make_node();
    node.runtime.inlets.open_packets(64);
    let mut packet_rx = node.runtime.inlets.take_packets().unwrap();
    node.supervisor.force(NodeState::Running);

    let peer = make_node();
    let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let adopted_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let adopted_addr = adopted_socket.local_addr().unwrap();
    let handoff = EstablishedTraversal::new(
        "sess-late-punch",
        peer.npub(),
        peer_socket.local_addr().unwrap(),
        adopted_socket,
    );
    node.adopt_established_traversal(handoff).await.unwrap();

    assert_eq!(
        past_the_filter(&peer_socket, adopted_addr, &mut packet_rx).await,
        vec![ORDINARY.to_vec()]
    );
    stop_transports(&mut node).await;
}

/// How long the tests below wait for packets that cross real sockets.
///
/// A wait, not a window: a healthy run returns in milliseconds. The bound is
/// sized for a loaded host.
const PEERING_BOUND: Duration = Duration::from_secs(10);

/// One end of the traversal tests below: a running node with a UDP
/// transport of its own, whose received packets the test hands on, so it can
/// say in which order the two ends' packets are taken.
struct End {
    node: Node,
    rx: crate::transport::PacketRx,
    engine: std::sync::Arc<crate::nostr::NostrRendezvous>,
    /// The node's own UDP transport and its address.
    own: TransportId,
    addr: std::net::SocketAddr,
}

/// How far one [`run`] step moves the clocks.
const STEP: Duration = Duration::from_millis(500);

/// The seconds a dial stays in flight when nothing answers it.
const DIAL_SECS: u64 = 30;

impl End {
    async fn new(identity: Identity, config: Config) -> End {
        let mut node = Node::with_identity(identity, config).unwrap();
        let tx = node.runtime.inlets.open_packets(256);
        let rx = node.runtime.inlets.take_packets().unwrap();
        let own = node.allocate_transport_id();
        let udp = UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            mtu: Some(1280),
            ..Default::default()
        };
        let mut udp = UdpTransport::new(own, None, udp, tx);
        udp.start_async().await.unwrap();
        let addr = udp.local_addr().unwrap();
        node.runtime
            .transports
            .insert(own, TransportHandle::Udp(udp));
        node.supervisor.force(NodeState::Running);
        let engine = std::sync::Arc::new(crate::nostr::NostrRendezvous::new_for_test());
        node.runtime.features.nostr_mut().set_engine(engine.clone());
        End {
            node,
            rx,
            engine,
            own,
            addr,
        }
    }

    fn id(&self) -> PeerIdentity {
        PeerIdentity::from_pubkey_full(self.node.identity().pubkey_full())
    }

    /// Dial `peer` at `addr` from the node's own transport.
    async fn dial(&mut self, peer: PeerIdentity, addr: std::net::SocketAddr) {
        self.node
            .initiate_connection(self.own, TransportAddr::from_socket_addr(addr), Some(peer))
            .await
            .expect("precondition: the dial starts");
    }

    /// A traversal to `peer` at `remote` on `socket` finishes: queue its
    /// event, which the next [`End::poll`] takes.
    fn traversed(
        &self,
        peer: PeerIdentity,
        remote: std::net::SocketAddr,
        socket: std::net::UdpSocket,
    ) {
        self.engine
            .push_event_for_test(crate::nostr::BootstrapEvent::Established {
                traversal: EstablishedTraversal::new("sess", peer.npub(), remote, socket),
            });
    }

    /// Give the node a listening TCP transport and return its id and
    /// address.
    async fn listen_tcp(&mut self) -> (TransportId, TransportAddr) {
        let id = self.node.allocate_transport_id();
        let config = TcpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        };
        let tx = self.node.runtime.inlets.packet_tx().unwrap();
        let mut tcp = TcpTransport::new(id, None, config, tx);
        tcp.start_async().await.unwrap();
        let addr = TransportAddr::from_socket_addr(tcp.local_addr().unwrap());
        self.node
            .runtime
            .transports
            .insert(id, TransportHandle::Tcp(tcp));
        (id, addr)
    }

    async fn poll(&mut self) {
        self.node.poll_nostr_rendezvous().await;
    }

    /// Hand `packet` to the node. It is stamped with the test's wall clock:
    /// a UDP transport stamps what it reads on a thread of its own, which
    /// the test's steps do not move.
    async fn take(&mut self, mut packet: crate::transport::ReceivedPacket) {
        packet.timestamp_ms = Node::now_ms();
        self.node.process_packet(packet).await;
    }

    /// Wait until `n` msg1s have arrived and return them, untaken.
    async fn msg1s(&mut self, n: usize) -> Vec<crate::transport::ReceivedPacket> {
        let mut got = Vec::new();
        while got.len() < n {
            let packet = timeout(PEERING_BOUND, self.rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{} of {n} msg1s arrived", got.len()))
                .expect("the packet channel is open");
            assert_eq!(packet.data[0] & 0x0f, PHASE_MSG1, "a msg1 arrives");
            got.push(packet);
        }
        got
    }

    /// The transports adopted from traversals that are still held.
    fn adopted(&self) -> Vec<TransportId> {
        let udp = |handle: &TransportHandle| matches!(handle, TransportHandle::Udp(_));
        let held = self.node.runtime.transports.iter().filter(|(_, h)| udp(h));
        let mut ids: Vec<_> = held.map(|(id, _)| *id).collect();
        ids.retain(|id| *id != self.own);
        for id in &ids {
            assert!(
                self.node.runtime.transports.adopted().contains(id),
                "{id} is held but not recorded as adopted"
            );
        }
        ids
    }
}

/// Whether `end` still has any record of having adopted `id`: that it was,
/// or for which peer.
fn recorded(end: &End, id: TransportId) -> bool {
    let adopted = end.node.runtime.transports.adopted();
    adopted.contains(&id)
        || adopted.evidence(&id, None, |_| false) != MismatchEvidence::NotBootstrap
}

/// The adopted transports of `end` that nothing is on.
fn unused(end: &End) -> Vec<TransportId> {
    let mut ids = end.adopted();
    ids.retain(|id| !end.node.transport_in_use(*id));
    ids
}

/// How many path candidates on `transport` the link of `end` with `other`
/// holds.
fn candidates_on(end: &End, other: &End, transport: TransportId) -> usize {
    let peer = end.node.get_peer(other.node.node_addr()).unwrap();
    peer.bundle()
        .iter()
        .flat_map(|bundle| bundle.candidates().iter())
        .filter(|c| c.transport() == transport)
        .count()
}

/// The larger and the smaller of two nodes, and a socket nothing answers at.
async fn larger_smaller_hole(multipath: bool) -> (End, End, std::net::UdpSocket) {
    let config = super::settle::with_path(Config::new(), multipath);
    larger_smaller_with(config.clone(), config).await
}

/// [`larger_smaller_hole`] with a configuration for each node.
async fn larger_smaller_with(larger: Config, smaller: Config) -> (End, End, std::net::UdpSocket) {
    crate::time::freeze();
    let (small, large) = super::spanning_tree::ordered_ids(true, Identity::generate);
    let l = End::new(large, larger).await;
    let s = End::new(small, smaller).await;
    assert!(l.node.node_addr() > s.node.node_addr());
    (l, s, loopback_socket().0)
}

/// A bound loopback socket and its address.
fn loopback_socket() -> (std::net::UdpSocket, std::net::SocketAddr) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    (socket, addr)
}

/// Hand both nodes what they are sent until nothing has arrived for a while.
async fn pump(a: &mut End, b: &mut End) {
    let mut quiet = 0;
    while quiet < 3 {
        let mut moved = false;
        for end in [&mut *a, &mut *b] {
            while let Ok(packet) = end.rx.try_recv() {
                end.take(packet).await;
                moved = true;
            }
        }
        quiet = if moved { 0 } else { quiet + 1 };
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Run both nodes for `secs` seconds of their clocks.
async fn run(a: &mut End, b: &mut End, secs: u64) {
    pump(a, b).await;
    for _ in 0..secs * 1000 / STEP.as_millis() as u64 {
        tick_both(a, b).await;
        pump(a, b).await;
    }
}

/// Move the clocks one [`STEP`] and tick both nodes.
async fn tick_both(a: &mut End, b: &mut End) {
    crate::time::advance(STEP);
    crate::time::step_wall(STEP.as_millis() as i64);
    super::roam_redial::tick(&mut a.node).await;
    super::roam_redial::tick(&mut b.node).await;
}

/// Assert that each node holds the other as its one peer, both on the same
/// session, with no handshake left and no link but the peer's.
fn assert_one_link(a: &End, b: &End, when: &str) {
    for (end, other) in [(a, b), (b, a)] {
        assert_eq!(end.node.peer_count(), 1, "{when}: one peer");
        assert_eq!(end.node.link_count(), 1, "{when}: one link");
        assert_eq!(end.node.connection_count(), 0, "{when}: no handshake left");
        let mine = end.node.get_peer(other.node.node_addr()).unwrap();
        let theirs = other.node.get_peer(end.node.node_addr()).unwrap();
        assert!(mine.has_session(), "{when}: a session");
        assert!(mine.our_index().is_some(), "{when}: an index");
        assert_eq!(
            mine.our_index(),
            theirs.their_index(),
            "{when}: the same session at both ends"
        );
    }
}

/// The link of `end` with `other` runs on an adopted transport.
fn on_adopted(end: &End, other: &End) -> bool {
    let at = end
        .node
        .get_peer(other.node.node_addr())
        .and_then(|peer| peer.transport_id());
    at.is_some_and(|id| end.adopted().contains(&id))
}

async fn stop_ends(ends: [End; 2]) {
    for mut end in ends {
        stop_transports(&mut end.node).await;
    }
}

/// The larger node has dials to dead addresses in flight, one or as many as
/// it may have at once, when a traversal to the same peer finishes. The
/// smaller node, which dials over its end of the traversed path and nowhere
/// else, reaches it there.
#[tokio::test]
async fn the_larger_node_with_a_dead_dial_in_flight_links_over_the_traversed_path() {
    for (multipath, dials) in [(false, 1), (true, 1), (true, 4)] {
        let (mut l, mut s, _hole) = larger_smaller_hole(multipath).await;
        let holes: Vec<_> = (0..dials).map(|_| loopback_socket()).collect();
        for (_, at) in &holes {
            l.dial(s.id(), *at).await;
        }
        assert_eq!(l.node.connection_count(), dials, "precondition: the dials");

        let ((sl, at_l), (ss, at_s)) = (loopback_socket(), loopback_socket());
        l.traversed(s.id(), at_s, sl);
        s.traversed(l.id(), at_l, ss);
        l.poll().await;
        s.poll().await;
        run(&mut l, &mut s, DIAL_SECS - 5).await;

        assert!(
            on_adopted(&l, &s) && on_adopted(&s, &l),
            "no link over the traversed path (multipath {multipath}, {dials} dials): \
             larger {} peers {} transports, smaller {} peers {} transports",
            l.node.peer_count(),
            l.node.transport_count(),
            s.node.peer_count(),
            s.node.transport_count(),
        );
        run(&mut l, &mut s, 10).await;
        assert_one_link(&l, &s, "after the dead dial ended");
        assert!(on_adopted(&l, &s) && on_adopted(&s, &l));
        stop_ends([l, s]).await;
    }
}

/// Both nodes have a dead dial in flight and finish a traversal at once, so
/// their msg1s cross on the traversed path. Whichever is taken first, they
/// end with one link on it and the same session at both ends.
#[tokio::test]
async fn two_nodes_that_dial_over_one_traversed_path_at_once_end_with_one_session() {
    for multipath in [false, true] {
        for larger_first in [false, true] {
            let (mut l, mut s, hole) = larger_smaller_hole(multipath).await;
            l.dial(s.id(), hole.local_addr().unwrap()).await;
            s.dial(l.id(), hole.local_addr().unwrap()).await;

            let ((sl, at_l), (ss, at_s)) = (loopback_socket(), loopback_socket());
            l.traversed(s.id(), at_s, sl);
            s.traversed(l.id(), at_l, ss);
            l.poll().await;
            s.poll().await;
            let to_l = l.msg1s(1).await;
            let to_s = s.msg1s(1).await;
            for l_turn in [larger_first, !larger_first] {
                let (end, packets) = if l_turn {
                    (&mut l, &to_l)
                } else {
                    (&mut s, &to_s)
                };
                for packet in packets {
                    end.take(packet.clone()).await;
                }
            }
            run(&mut l, &mut s, DIAL_SECS + 5).await;
            assert_one_link(&l, &s, "after the crossed dials");
            assert!(on_adopted(&l, &s) && on_adopted(&s, &l));
            stop_ends([l, s]).await;
        }
    }
}

/// The larger node's direct dial and its dial over the traversed path both
/// reach the smaller node, whose own dial crosses them. In every order the
/// smaller node can take them in, both ends settle on one session.
#[tokio::test]
async fn a_live_direct_dial_beside_a_traversed_path_ends_with_one_session() {
    for multipath in [false, true] {
        for larger_first in [false, true] {
            for reversed in [false, true] {
                let (mut l, mut s, _hole) = larger_smaller_hole(multipath).await;
                let ((sl, at_l), (ss, at_s)) = (loopback_socket(), loopback_socket());
                l.dial(s.id(), s.addr).await;
                l.traversed(s.id(), at_s, sl);
                s.traversed(l.id(), at_l, ss);
                s.poll().await;
                l.poll().await;
                let to_l = l.msg1s(1).await;
                let mut to_s = s.msg1s(2).await;
                to_s.sort_by_key(|packet| (packet.transport_id == s.own) == reversed);
                for l_turn in [larger_first, !larger_first] {
                    let (end, packets) = if l_turn {
                        (&mut l, &to_l)
                    } else {
                        (&mut s, &to_s)
                    };
                    for packet in packets {
                        end.take(packet.clone()).await;
                    }
                }
                run(&mut l, &mut s, DIAL_SECS + 5).await;
                assert_one_link(
                    &l,
                    &s,
                    &format!(
                        "multipath {multipath}, larger first {larger_first}, reversed {reversed}"
                    ),
                );
                stop_ends([l, s]).await;
            }
        }
    }
}

/// The larger node's direct dial succeeds while its dial over the traversed
/// path gets no answer, because the smaller node was linked already when its
/// own traversal finished and dropped it. The traversed socket is held until
/// that dial ends, and then the transport, its record, the handshake, the
/// link, the address as a path candidate and the socket itself are gone.
#[tokio::test]
async fn an_unused_traversed_socket_goes_when_its_dial_ends() {
    for multipath in [false, true] {
        let (mut l, mut s, _hole) = larger_smaller_hole(multipath).await;
        let ((sl, at_l), (ss, at_s)) = (loopback_socket(), loopback_socket());
        l.dial(s.id(), s.addr).await;
        l.traversed(s.id(), at_s, sl);
        l.poll().await;
        let adopted = l.adopted();
        assert_eq!(adopted.len(), 1, "the traversed socket is adopted");

        let msg1s = s.msg1s(1).await;
        // The link comes up some seconds into the dials, so it has been
        // heard from within the heartbeat interval when the unused one ends.
        crate::time::advance(Duration::from_secs(4));
        crate::time::step_wall(4000);
        for packet in msg1s {
            s.take(packet).await;
        }
        // The smaller node holds the peer once the msg3 has reached it.
        timeout(PEERING_BOUND, async {
            while s.node.peer_count() == 0 {
                pump(&mut l, &mut s).await;
            }
        })
        .await
        .expect("precondition: the direct dial links the two");
        s.traversed(l.id(), at_l, ss);
        s.poll().await;
        assert!(s.adopted().is_empty(), "precondition: dropped when linked");
        run(&mut l, &mut s, 5).await;
        assert_eq!(l.node.peer_count(), 1, "linked by the direct dial");
        assert_eq!(l.node.connection_count(), 1, "the other dial goes on");
        assert_eq!(l.adopted(), adopted);

        run(&mut l, &mut s, DIAL_SECS).await;
        assert_one_link(&l, &s, "after the unused dial ended");
        let peer = l.node.get_peer(s.node.node_addr()).unwrap();
        assert_eq!(peer.transport_id(), Some(l.own));
        assert!(l.adopted().is_empty(), "the transport is gone");
        assert!(!recorded(&l, adopted[0]), "its record is gone");
        assert_eq!(candidates_on(&l, &s, adopted[0]), 0, "candidates left");
        std::net::UdpSocket::bind(at_l).expect("the socket is closed");
        stop_ends([l, s]).await;
    }
}

/// Two nodes finish a traversal while the smaller one's TCP connection to the
/// larger is still opening, and run for 5 s. The dial over that connection is
/// answered once they are linked over the traversed path, and moves the link
/// to it. Returns the larger node, the smaller one, and the traversed
/// transport, which nothing is on any more at the smaller one.
async fn crossed_off_a_traversal(
    larger_path: bool,
    smaller_path: bool,
    larger_first: bool,
) -> (End, End, TransportId) {
    let config = |on| super::settle::with_path(Config::new(), on);
    let (mut l, mut s, hole) = larger_smaller_with(config(larger_path), config(smaller_path)).await;
    let (_, tcp_l) = l.listen_tcp().await;
    let (tcp_s, _) = s.listen_tcp().await;
    l.dial(s.id(), hole.local_addr().unwrap()).await;
    let to = l.id();
    let dial = s.node.initiate_connection(tcp_s, tcp_l.clone(), Some(to));
    dial.await.unwrap();
    assert_eq!(s.node.connection_count(), 0, "precondition: connecting");

    let ((sl, at_l), (ss, at_s)) = (loopback_socket(), loopback_socket());
    l.traversed(s.id(), at_s, sl);
    s.traversed(l.id(), at_l, ss);
    if larger_first {
        l.poll().await;
        s.poll().await;
    } else {
        s.poll().await;
        l.poll().await;
    }
    // The connection opens and packets arrive in real time, which the steps
    // of the test's clocks do not wait for, so each part is waited for here.
    let on = |end: &End, other: &End| {
        let peer = end.node.get_peer(other.node.node_addr());
        peer.and_then(|peer| peer.transport_id())
    };
    let open = |s: &End| {
        let tcp = s.node.get_transport(&tcp_s).unwrap();
        tcp.connection_state(&tcp_l) == crate::transport::ConnectionState::Connected
    };
    timeout(PEERING_BOUND, async {
        while !(open(&s) && on(&l, &s).is_some() && on(&s, &l).is_some()) {
            pump(&mut l, &mut s).await;
        }
        // On its next tick the smaller node dials over the connection and
        // sends its first frames on the link. They come over two sockets, in
        // either order. The larger node is handed the frames first, only so
        // that every run takes them in the same order.
        tick_both(&mut l, &mut s).await;
        let is_msg1 =
            |packet: &crate::transport::ReceivedPacket| packet.data[0] & 0x0f == PHASE_MSG1;
        let mut came = Vec::new();
        while !(came.iter().any(is_msg1) && came.iter().any(|packet| !is_msg1(packet))) {
            came.push(l.rx.recv().await.expect("the packet channel is open"));
        }
        came.sort_by_key(is_msg1);
        for packet in came {
            l.take(packet).await;
        }
        while on(&s, &l) != Some(tcp_s) {
            pump(&mut l, &mut s).await;
        }
    })
    .await
    .expect("precondition: the dial over the connection moved the link");
    run(&mut l, &mut s, 4).await;
    let peer = s.node.get_peer(l.node.node_addr()).unwrap();
    assert_eq!(peer.transport_id(), Some(tcp_s), "precondition: moved");
    assert_eq!(unused(&s).len(), 1, "precondition: left with nothing on it");
    let left = unused(&s)[0];
    (l, s, left)
}

/// A crossing that moves the link to another dial leaves the traversed
/// socket on nobody's link, with no dial left on it that will end. With
/// multipath off it goes once it has been so for a dial's length, with its
/// record. With multipath on at both ends the link takes the pair it left up
/// again as a second path before that, so the socket is in use and stays.
#[tokio::test]
async fn a_traversed_socket_goes_after_a_crossing_moved_the_link_off_it() {
    for multipath in [false, true] {
        for larger_first in [false, true] {
            let when = format!("multipath {multipath}, larger first {larger_first}");
            let (mut l, mut s, left) =
                crossed_off_a_traversal(multipath, multipath, larger_first).await;
            run(&mut l, &mut s, DIAL_SECS + 5).await;
            assert_one_link(&l, &s, &when);
            assert_eq!(
                s.adopted().contains(&left),
                multipath,
                "{when}: whether {left} is held is not whether the link has a path on it"
            );
            assert_eq!(s.node.transport_in_use(left), multipath, "{when}");
            assert_eq!(recorded(&s, left), multipath, "{when}");
            assert!(unused(&s).is_empty(), "{when}: {:?} left", unused(&s));
            assert!(unused(&l).is_empty(), "{when}: {:?} left", unused(&l));
            stop_ends([l, s]).await;
        }
    }
}

/// The path candidates a link holds on an unused traversed socket, the pair
/// it left and another, go with the socket. A peer without multipath has none
/// of them opened, so they would keep their places in its table for as long
/// as the link lasts.
#[tokio::test]
async fn an_unused_traversed_socket_takes_its_path_candidates_with_it() {
    let (mut l, mut s, left) = crossed_off_a_traversal(false, true, true).await;
    let candidate = fips_core::proto::path::Input::Candidate {
        transport: left,
        addr: TransportAddr::from_string("127.0.0.1:9"),
        source: fips_core::proto::path::Source::Request,
    };
    let to = *l.node.node_addr();
    s.node.step_path(&to, candidate).await;
    assert_eq!(candidates_on(&s, &l, left), 2, "precondition: held");
    assert_eq!(unused(&s), vec![left], "precondition: not opened");

    run(&mut l, &mut s, DIAL_SECS + 5).await;
    assert_one_link(&l, &s, "after the transport went");
    assert!(!s.adopted().contains(&left));
    assert_eq!(candidates_on(&s, &l, left), 0, "a candidate is left");
    stop_ends([l, s]).await;
}

/// The smaller node gives up its own dial for a finished traversal, so it
/// has one dial in flight, on the traversed path.
#[tokio::test]
async fn the_smaller_node_gives_up_its_dial_for_a_traversed_path() {
    let (mut l, mut s, hole) = larger_smaller_hole(true).await;
    s.dial(l.id(), hole.local_addr().unwrap()).await;
    let dialled: Vec<_> = s.node.links().map(|link| link.link_id()).collect();

    let ((sl, at_l), (ss, at_s)) = (loopback_socket(), loopback_socket());
    s.traversed(l.id(), at_l, ss);
    s.poll().await;
    assert_eq!(s.node.connection_count(), 1, "one dial in flight");
    assert_eq!(s.node.link_count(), 1);
    let link = s.node.links().next().unwrap();
    assert!(!dialled.contains(&link.link_id()), "its first dial is gone");
    assert_eq!(vec![link.transport_id()], s.adopted());

    l.traversed(s.id(), at_s, sl);
    l.poll().await;
    run(&mut l, &mut s, 5).await;
    assert_one_link(&l, &s, "after the traversal");
    assert!(on_adopted(&l, &s) && on_adopted(&s, &l));
    stop_ends([l, s]).await;
}

/// Each node finishes two traversals with the other, as when each asked for
/// one. The smaller node keeps only the later, so the larger one links only
/// if it did not drop that one for having dialled over the earlier.
#[tokio::test]
async fn two_traversals_to_one_peer_end_with_one_link_over_the_one_the_smaller_node_kept() {
    let (mut l, mut s, _hole) = larger_smaller_hole(true).await;
    for _ in 0..2 {
        let ((sl, at_l), (ss, at_s)) = (loopback_socket(), loopback_socket());
        l.traversed(s.id(), at_s, sl);
        s.traversed(l.id(), at_l, ss);
    }
    l.poll().await;
    s.poll().await;
    assert_eq!(s.adopted().len(), 1, "the smaller node keeps one");
    run(&mut l, &mut s, 5).await;
    assert!(on_adopted(&l, &s) && on_adopted(&s, &l), "linked");
    run(&mut l, &mut s, DIAL_SECS).await;
    assert_one_link(&l, &s, "after the other dial ended");
    assert_eq!(l.adopted().len(), 1, "the unused one is gone");
    stop_ends([l, s]).await;
}

/// A peer that keeps finishing traversals and never answers a handshake
/// holds at most as many sockets as one peer may have addresses dialled at
/// once, and none beyond the node's handshake limit.
#[tokio::test]
async fn traversals_beside_a_dial_are_bounded() {
    for (max_connections, most) in [(256, 4), (2, 2)] {
        let mut config = Config::new();
        config.node.limits.max_connections = max_connections;
        let (mut l, s, hole) = larger_smaller_with(config.clone(), config).await;
        for _ in 0..6 {
            let (socket, _) = loopback_socket();
            l.traversed(s.id(), hole.local_addr().unwrap(), socket);
        }
        l.poll().await;
        assert_eq!(l.adopted().len(), most, "limit {max_connections}");
        assert_eq!(l.node.connection_count(), most);
        stop_ends([l, s]).await;
    }
}

/// The public hand-over still refuses a peer this node is dialling, whichever
/// address is the larger.
#[tokio::test]
async fn the_public_handover_refuses_a_peer_being_dialled() {
    let (mut l, mut s, hole) = larger_smaller_hole(true).await;
    let (l_id, s_id) = (l.id(), s.id());
    for (end, peer) in [(&mut l, s_id), (&mut s, l_id)] {
        end.dial(peer, hole.local_addr().unwrap()).await;
        let (socket, _) = loopback_socket();
        let handoff = EstablishedTraversal::new("sess", peer.npub(), end.addr, socket);
        let result = end.node.adopt_established_traversal(handoff).await;
        assert!(matches!(result, Err(NodeError::PeerAlreadyExists(_))));
        assert!(end.adopted().is_empty());
    }
    stop_ends([l, s]).await;
}
