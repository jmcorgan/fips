//! Which UDP instance a numeric address is dialled on, by the address
//! families its socket sends to.
//!
//! A socket bound to `[::]` is dual-stack unless `IPV6_V6ONLY` is set, and
//! then sends to an IPv4 peer at the IPv4-mapped form of its address. That is
//! also the form its receive side reports the peer in, so a link dialled from
//! a plain IPv4 address must hold the mapped one, or the node would take the
//! configured address for another path to the same peer. The tests open real
//! sockets, since `IPV6_V6ONLY` is read from the socket.

use super::spanning_tree::{TestNode, bridge_to_unbounded, cleanup_nodes, drain_all_packets};
use super::*;
use crate::config::{Config, PeerAddress, UdpConfig};
use crate::transport::TransportHandle;
use crate::transport::udp::UdpTransport;
use fips_core::transport::TransportId;
use std::net::SocketAddr;

/// A UDP socket bound at `bind`, with `IPV6_V6ONLY` set to `only_v6` if it is
/// an IPv6 one. It is set rather than left to the host, whose default is
/// dual-stack on Linux and macOS and IPv6-only on FreeBSD and Windows.
fn socket(bind: &str, only_v6: bool) -> std::net::UdpSocket {
    use socket2::{Domain, Protocol, Socket, Type};

    let bind: SocketAddr = bind.parse().unwrap();
    let sock = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP)).unwrap();
    if bind.is_ipv6() {
        sock.set_only_v6(only_v6).unwrap();
    }
    sock.bind(&bind.into()).unwrap();
    sock.into()
}

/// A node from `config` with a UDP instance on each of `sockets`, given with
/// the instance's name and numbered from 1 in order. Its `addr` is the first
/// instance's.
async fn udp_node(config: Config, sockets: Vec<(&str, std::net::UdpSocket)>) -> TestNode {
    let mut node = make_node_with(config);
    let (tx, rx) = packet_channel(256);
    for (id, (name, sock)) in (1..).zip(sockets) {
        let id = TransportId::new(id);
        let config = UdpConfig {
            mtu: Some(1280),
            ..Default::default()
        };
        let mut udp = UdpTransport::new(id, Some(name.to_string()), config, tx.clone());
        udp.adopt_socket_async(sock).await.expect("start on it");
        node.runtime
            .transports
            .insert(id, TransportHandle::Udp(udp));
    }
    let transport_id = TransportId::new(1);
    let local = node.runtime.transports[&transport_id].local_addr().unwrap();
    TestNode {
        node,
        transport_id,
        packet_rx: bridge_to_unbounded(rx),
        addr: TransportAddr::from_socket_addr(local),
    }
}

/// The instance and address `node` dials the peer address `addr` at, written
/// for `transport`.
fn dialled(node: &Node, transport: &str, addr: &str) -> Option<(u32, String)> {
    node.resolve_peer_address(&PeerAddress::new(transport, addr))
        .map(|(id, addr)| (id.as_u32(), addr.to_string()))
}

/// The address `dialled` gives, for comparison with a literal.
fn at(id: u32, addr: &str) -> Option<(u32, String)> {
    Some((id, addr.to_string()))
}

/// A node on `[::]` links to a configured peer written as `127.0.0.1:port`,
/// and the link's one path is the pair the configuration names: the address
/// the peer is heard from and the configured one are the same pair, so the
/// configured address is neither a second path nor an alternative to dial.
#[tokio::test]
async fn a_dual_stack_wildcard_socket_links_to_a_peer_written_as_a_numeric_ipv4_address() {
    let b = udp_node(Config::new(), vec![("main", socket("127.0.0.1:0", false))]).await;
    let b_addr = *b.node.node_addr();
    let written = b.addr.to_string();
    let mapped = TransportAddr::from_string(&format!(
        "[::ffff:127.0.0.1]:{}",
        written.parse::<SocketAddr>().unwrap().port()
    ));

    let mut config = Config::new();
    config.peers = vec![crate::config::PeerConfig::new(
        b.node.npub(),
        "udp",
        &written,
    )];
    let a = udp_node(config, vec![("main", socket("[::]:0", false))]).await;
    let mut nodes = vec![a, b];
    let b_npub = nodes[1].node.npub();

    nodes[0]
        .node
        .api_connect(&b_npub, &written, "udp")
        .await
        .expect("a dual-stack socket dials an IPv4 peer");
    drain_all_packets(&mut nodes, false).await;

    let id = nodes[0].transport_id;
    let peer = nodes[0].node.get_peer(&b_addr).expect("the link is up");
    assert_eq!(peer.current_addr(), Some(&mapped));
    assert!(
        nodes[0]
            .node
            .active_peer_matches_candidate(&b_addr, &PeerAddress::new("udp", &written)),
        "the configured address is the link's active path, not an alternative"
    );
    nodes[0].node.offer_configs().await;
    assert_eq!(
        nodes[0]
            .node
            .peers
            .paths()
            .listings()
            .listed(&b_addr, crate::node::settle::Feed::Config),
        [(id, mapped)],
        "the configuration lists the pair the peer is heard at"
    );
    cleanup_nodes(&mut nodes).await;
}

/// With an IPv4 and a dual-stack IPv6 instance both up, an IPv4 address stays
/// on the IPv4 one although the other has the lower number, and an IPv6
/// address on the IPv6 one. Naming the dual-stack instance dials from it.
#[tokio::test]
async fn an_ipv4_address_prefers_an_ipv4_instance_over_a_lower_numbered_dual_stack_one() {
    let mut n = udp_node(
        Config::new(),
        vec![
            ("dual", socket("[::]:0", false)),
            ("four", socket("0.0.0.0:0", false)),
            ("more", socket("0.0.0.0:0", false)),
        ],
    )
    .await;
    let node = &n.node;
    assert_eq!(
        dialled(node, "udp", "192.0.2.7:2121"),
        at(2, "192.0.2.7:2121")
    );
    assert_eq!(
        dialled(node, "udp", "[2001:db8::7]:2121"),
        at(1, "[2001:db8::7]:2121")
    );
    assert_eq!(
        dialled(node, "udp/dual", "192.0.2.7:2121"),
        at(1, "[::ffff:192.0.2.7]:2121")
    );
    assert_eq!(
        dialled(node, "udp/four", "[2001:db8::7]:2121"),
        None,
        "an IPv4 socket cannot send to an IPv6 address"
    );
    super::bootstrap::stop_transports(&mut n.node).await;
}

/// A socket that cannot send to IPv4 is not chosen for an IPv4 address: a
/// wildcard one with `IPV6_V6ONLY` set, which some hosts make the default,
/// and one bound to a specific IPv6 address.
#[tokio::test]
async fn an_ipv6_only_socket_is_not_chosen_for_an_ipv4_address() {
    let mut n = udp_node(
        Config::new(),
        vec![
            ("loop", socket("[::1]:0", false)),
            ("only", socket("[::]:0", true)),
        ],
    )
    .await;

    for transport in ["udp", "udp/loop", "udp/only"] {
        assert_eq!(dialled(&n.node, transport, "127.0.0.1:2121"), None);
    }
    assert_eq!(
        dialled(&n.node, "udp/only", "[2001:db8::7]:2121"),
        at(2, "[2001:db8::7]:2121"),
        "control: the instance is up and takes an IPv6 address"
    );
    super::bootstrap::stop_transports(&mut n.node).await;
}

/// An mDNS advert of an IPv4 address is dialled from a dual-stack socket too,
/// and the handshake reaches the advertised address.
#[tokio::test]
async fn an_mdns_advert_of_an_ipv4_address_is_dialled_from_a_dual_stack_socket() {
    let mut n = udp_node(Config::new(), vec![("main", socket("[::]:0", false))]).await;
    n.node.supervisor.force(NodeState::Running);
    let (sock, addr, identity) = super::udp_dns::peer();
    let advert = crate::mdns::LanChange::Discovered(crate::mdns::LanDiscoveredPeer {
        npub: PeerIdentity::from_pubkey(identity.pubkey()).npub(),
        scope: None,
        addr,
        interfaces: vec![super::bootstrap::LAN_TEST_IF],
        observed_at: std::time::Instant::now(),
    });
    n.node
        .handle_lan_events(vec![advert], &super::bootstrap::loopback_prefix())
        .await;
    assert_eq!(n.node.connection_count(), 1, "the advert was not dialled");
    let (_msg1, from) = super::udp_dns::recv(&sock).await;
    let local: SocketAddr = n.addr.to_string().parse().unwrap();
    assert_eq!(from.port(), local.port());
    assert!(
        n.node.peering.lan.is_empty(),
        "the dialled pair is not held"
    );
    super::bootstrap::stop_transports(&mut n.node).await;
}

/// The port a node dials a new peer from when its advert arrives on interface
/// `arrived`: the node has an unbound instance numbered 1 and an instance
/// numbered 2 bound to the loopback interface. Gives the two instances' ports
/// and the source port of the peer's first datagram.
#[cfg(target_os = "linux")]
async fn dialled_from_for_an_advert_on(arrived: u32, multipath: bool) -> (u16, u16, u16) {
    let mut config = Config::new();
    config.node.path.enabled = multipath;
    let mut n = udp_node(config, vec![("any", socket("127.0.0.1:0", false))]).await;
    let bound = TransportId::new(2);
    let (tx, _rx) = packet_channel(64);
    let config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        interface: Some("lo".to_string()),
        ..Default::default()
    };
    let mut udp = UdpTransport::new(bound, Some("lan".to_string()), config, tx);
    udp.start_async().await.expect("start bound to lo");
    n.node
        .runtime
        .transports
        .insert(bound, TransportHandle::Udp(udp));
    let port = |id| n.node.runtime.transports[&id].local_addr().unwrap().port();
    let (any, lan) = (port(TransportId::new(1)), port(bound));

    n.node.supervisor.force(NodeState::Running);
    let (sock, addr, identity) = super::udp_dns::peer();
    let advert = crate::mdns::LanChange::Discovered(crate::mdns::LanDiscoveredPeer {
        npub: PeerIdentity::from_pubkey(identity.pubkey()).npub(),
        scope: None,
        addr,
        interfaces: vec![arrived],
        observed_at: std::time::Instant::now(),
    });
    let on_link =
        fips_core::utils::onlink::OnLinkPrefixes::from_indexed([(addr.ip(), 32, Some(arrived))]);
    n.node.handle_lan_events(vec![advert], &on_link).await;
    let (_msg1, from) = super::udp_dns::recv(&sock).await;
    super::bootstrap::stop_transports(&mut n.node).await;
    (any, lan, from.port())
}

/// A new peer found by mDNS is dialled from the instance bound to the
/// interface its advert arrived on, not from the lowest-numbered one, whose
/// datagrams may leave on another link. This holds with multipath off too.
/// Linux only: binding a socket to an interface needs `SO_BINDTODEVICE`.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_new_peers_mdns_advert_is_dialled_from_the_instance_bound_to_its_interface() {
    for multipath in [true, false] {
        let (_, lan, from) =
            dialled_from_for_an_advert_on(super::bootstrap::LAN_TEST_IF, multipath).await;
        assert_eq!(from, lan, "multipath {multipath}");
    }
}

/// An advert on an interface no instance is bound to is dialled from the
/// lowest-numbered instance, as a configured address is.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_new_peers_mdns_advert_on_an_interface_no_instance_is_bound_to_takes_the_lowest_one() {
    for multipath in [true, false] {
        let (any, _, from) = dialled_from_for_an_advert_on(u32::MAX, multipath).await;
        assert_eq!(from, any, "multipath {multipath}");
    }
}
