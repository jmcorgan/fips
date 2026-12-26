//! A start that is refused after transports have come up.
//!
//! `Node::start` gives up partway in three places. Two are the check of the
//! IPv6 adapter's port against the native API's grants, made before the
//! first TUN or DNS child when there is one and after the last child when
//! there is none. The third is a TUN device that opened but whose threads
//! did not start. By then transports are bound, so a refused start has to
//! close them again, and to end in the state a failed start ends in.

use super::app_tun::{app_tun_config, udp_addr};
use super::*;
use crate::node::NodeState;
use std::net::UdpSocket;

/// What a refused start left behind.
#[derive(Debug, PartialEq, Eq)]
struct Left {
    /// The state the node ended in.
    state: NodeState,
    /// How many transports it still has.
    transports: usize,
    /// Whether the address its UDP transport was given can be bound again.
    port_free: bool,
}

/// A free UDP address on loopback, not held once this returns.
fn free_addr() -> std::net::SocketAddr {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|socket| socket.local_addr())
        .expect("precondition: a loopback UDP port is free")
}

/// Start a node whose app-owned TUN needs port 256 while its configuration
/// grants that port to a user, and return what the refused start left. With
/// `dns` on, the refusal comes before the DNS responder would start; with it
/// off, after every child has started.
async fn left_by_a_refused_start(dns: bool) -> Left {
    let addr = free_addr();
    let mut config = app_tun_config();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some(addr.to_string()),
        ..Default::default()
    });
    config.tun.enabled = false;
    config.dns.enabled = dns;
    config.dns.port = Some(0);
    config.node.native_api.grants = vec![crate::config::GrantConfig {
        uid: Some(0),
        ports: vec![256],
        ..Default::default()
    }];
    let mut node = Node::new(config).expect("precondition: the node is built");
    let _app = node.enable_app_owned_tun();
    let refused = node
        .start()
        .await
        .expect_err("precondition: the start is refused");
    assert!(
        matches!(&refused, NodeError::Config(_)) && refused.to_string().contains("port 256"),
        "precondition: the start is refused over port 256, not: {refused}"
    );
    if node.transport_count() > 0 {
        assert_eq!(
            udp_addr(&node),
            addr,
            "precondition: the transport left up holds the address given to it"
        );
    }
    Left {
        state: node.state(),
        transports: node.transport_count(),
        port_free: UdpSocket::bind(addr).is_ok(),
    }
}

/// A start refused after its transports came up tears them down and ends
/// `Failed`, as a start with no transport at all does, whether the refusal
/// comes before the DNS responder starts or after the last child.
///
/// Not covered: a TUN device that opens and whose threads then fail to
/// start. That return needs a real device, and no test reaches it.
#[tokio::test]
#[ignore = "known defect: a refused start leaves the node starting, with its transports up"]
async fn a_start_refused_midway_is_torn_down() {
    let torn_down = || Left {
        state: NodeState::Failed,
        transports: 0,
        port_free: true,
    };
    let after_the_last_child = left_by_a_refused_start(false).await;
    let before_dns = left_by_a_refused_start(true).await;
    assert_eq!(
        (after_the_last_child, before_dns),
        (torn_down(), torn_down()),
        "defect: a start refused after the last child, and one refused before DNS, are not torn down"
    );
}
