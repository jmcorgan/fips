//! A TCP connect that ends when the node may no longer be waiting for it: the
//! connection opens after the node has given the dial up, or has closed again
//! before the node's next look. What the transport does with either is tested
//! beside the transport; here a node starts the connect, forgets it or looks.

use super::paths::{enabled, exchange, t2};
use super::settle::tcp_node;
use super::spanning_tree::{TestNode, cleanup_nodes};
use super::*;
use crate::config::{PathKind, TcpConfig};
use crate::testutil::{capture_logs_scoped, wait_until};
use crate::transport::tcp::TcpTransport;
use crate::transport::{PacketRx, TransportHandle, packet_channel};
use fips_core::transport::TransportAddr;
use std::time::Duration;

/// Longest wait for something loopback TCP does on its own.
const SOON: Duration = Duration::from_secs(5);

/// Let `time` go by at once, for both nodes. The sockets do not wait with it.
async fn passes(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

/// The TCP transport of `tn` at `t2()`.
fn tcp(tn: &TestNode) -> &TcpTransport {
    match &tn.node.runtime.transports[&t2()] {
        TransportHandle::Tcp(t) => t,
        _ => unreachable!("the test made it a TCP transport"),
    }
}

/// How many connections `tn`'s TCP transport has, accepted and dialled.
fn pool(tn: &TestNode) -> (u64, u64) {
    let s = tcp(tn).stats().snapshot();
    (s.pool_inbound, s.pool_outbound)
}

/// Give `tn` a TCP transport on loopback at `t2()`, of the internet kind, so that a
/// path on it may join a loopback link. Returns the address it listens at, and the
/// frames it receives, which the caller keeps.
async fn second_tcp(tn: &mut TestNode) -> (TransportAddr, PacketRx) {
    let config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1400),
        kind: Some(PathKind::Internet),
        ..Default::default()
    };
    let (tx, rx) = packet_channel(256);
    let mut t = TcpTransport::new(t2(), None, config, tx);
    // It would close a silent connection after 30 s too, and hide who did.
    t.set_first_frame_timeout(Duration::from_secs(1000));
    t.start_async().await.unwrap();
    let listen = TransportAddr::from_socket_addr(t.local_addr().unwrap());
    let transports = &mut tn.node.runtime.transports;
    transports.insert(t2(), TransportHandle::Tcp(t));
    (listen, rx)
}

/// A peer goes while the node opens a second path to it over TCP. The node forgets
/// the connect with the peer, and nothing tells the transport. The connection opens
/// all the same, and nobody uses it. It is closed at the node's next call to the
/// transport after 30 s, and the far end gets the place back that it held there.
#[tokio::test]
async fn a_connection_that_opens_after_its_peer_was_removed_is_closed_after_30_s() {
    let mut nodes = super::rekey_parity::linked_pair(enabled(), enabled()).await;
    let far = *nodes[1].node.node_addr();
    let (_, _frames) = second_tcp(&mut nodes[0]).await;
    let (to, _far_frames) = second_tcp(&mut nodes[1]).await;
    nodes[0].node.offer_path(&far, t2(), to.clone()).await;
    exchange(&mut nodes).await;
    assert_eq!(
        nodes[0].node.peers.paths().connects(&far).len(),
        1,
        "precondition: the node waits for a connection to the peer"
    );

    let npub = nodes[1].node.npub();
    nodes[0].node.api_disconnect(&npub).await.unwrap();
    assert!(
        nodes[0].node.peers.paths().connects(&far).is_empty(),
        "precondition: it waits no longer"
    );
    assert!(
        wait_until(
            || (pool(&nodes[0]), pool(&nodes[1])) == ((0, 1), (1, 0)),
            SOON
        )
        .await,
        "precondition: the connection opens: {:?} {:?}",
        pool(&nodes[0]),
        pool(&nodes[1])
    );

    let elsewhere = TransportAddr::from_string("192.0.2.1:9");
    passes(Duration::from_secs(29)).await;
    tcp(&nodes[0]).has_connection(&elsewhere).await;
    assert_eq!(pool(&nodes[0]), (0, 1), "defect: closed before its time");
    passes(Duration::from_secs(1)).await;
    tcp(&nodes[0]).has_connection(&elsewhere).await;
    assert_eq!(
        pool(&nodes[0]),
        (0, 0),
        "defect: a connection nobody uses stays open"
    );
    assert!(
        wait_until(|| pool(&nodes[1]).0 == 0, SOON).await,
        "defect: the far end still holds a place for it"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A far end with no place left accepts and closes at once. The node, which looks
/// once a second, finds that out from the transport. It gives the dial up there
/// and then and names the reason, where it would have started a handshake on a
/// connection that is gone.
#[tokio::test]
async fn a_connection_closed_before_the_node_looks_is_a_failed_connect_with_its_reason() {
    let mut node = tcp_node(false).await;
    let tid = node.transport_id;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = TransportAddr::from_socket_addr(listener.local_addr().unwrap());
    node.node
        .initiate_connection(tid, to, make_peer_identity())
        .await
        .unwrap();
    drop(listener.accept().await.unwrap());
    let transport = match &node.node.runtime.transports[&tid] {
        TransportHandle::Tcp(t) => t.stats().clone(),
        _ => unreachable!("a TCP test node"),
    };
    assert!(
        wait_until(
            || transport.snapshot().recv_errors == 1 && transport.snapshot().pool_outbound == 0,
            SOON
        )
        .await,
        "precondition: the connection opened, and its reader saw it close"
    );

    let (logs, guard) = capture_logs_scoped();
    node.node.poll_pending_connects().await;
    drop(guard);
    assert!(
        node.node.peers.links().is_empty() && node.node.pending_outbound().is_empty(),
        "defect: a handshake was started on a connection that is gone"
    );
    let lines = logs.lines();
    let failed: Vec<_> = lines
        .iter()
        .filter(|line| line.contains("Transport connect failed"))
        .collect();
    assert!(
        matches!(failed[..], [line] if line.contains("connection closed before it was used: remote-closed")),
        "defect: how the failed connect is logged: {lines:?}"
    );
    cleanup_nodes(std::slice::from_mut(&mut node)).await;
}
