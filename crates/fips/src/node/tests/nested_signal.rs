//! No routing signal about a routing signal (FRC-1501 Section 4.6.1).
//!
//! A transit that cannot forward a SessionDatagram answers its source with
//! CoordsRequired or PathBroken (no route) or MtuExceeded (the next link
//! refused it as too large). When the undeliverable datagram is itself a
//! routing signal (FSP phase 0x0 with the U flag set), the transit drops it
//! without answering. Each test pairs the routing signal with an ordinary
//! datagram on the same path, which must still draw its signal.
//!
//! Two loopback nodes: node 0 is the transit, node 1 its link peer and the
//! datagram's source, so a signal node 0 emits goes back over the one link
//! and arrives in node 1's receive queue.

use super::spanning_tree::*;
use super::*;
use crate::proto::link::SessionDatagram;
use crate::proto::routing::CoordsRequired;

/// An ordinary established-phase FSP prefix with no flags set.
fn ordinary_payload(len: usize) -> Vec<u8> {
    vec![0x00u8; len.max(4)]
}

/// A CoordsRequired routing signal, padded to `len` bytes.
fn signal_payload(len: usize) -> Vec<u8> {
    let mut payload = CoordsRequired::new(make_node_addr(0xD1), make_node_addr(0xD2)).encode();
    if payload.len() < len {
        payload.resize(len, 0);
    }
    payload
}

/// Packets waiting in node `i`'s receive queue, drained.
fn drain_queue(nodes: &mut [TestNode], i: usize) -> usize {
    let mut n = 0;
    while nodes[i].packet_rx.try_recv().is_ok() {
        n += 1;
    }
    n
}

/// Converge a two-node mesh and return it with node 1's address.
async fn transit_and_source() -> (Vec<TestNode>, NodeAddr) {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let source = *nodes[1].node.node_addr();
    drain_queue(&mut nodes, 1);
    (nodes, source)
}

/// Hand node 0 a transit datagram from node 1 and return how many packets
/// node 0 sent back to node 1 and how many undeliverable signals it counted.
async fn transit(
    nodes: &mut [TestNode],
    source: NodeAddr,
    dest: NodeAddr,
    payload: Vec<u8>,
) -> (usize, u64) {
    let encoded = SessionDatagram::new(source, dest, payload)
        .with_ttl(8)
        .encode();
    nodes[0]
        .node
        .handle_session_datagram(&source, &encoded[1..], false)
        .await;
    let counted = nodes[0].node.metrics().errors.signal_undeliverable.get();
    (drain_queue(nodes, 1), counted)
}

#[tokio::test]
async fn an_unroutable_transit_routing_signal_draws_no_signal_while_an_ordinary_one_still_does() {
    let (mut nodes, source) = transit_and_source().await;

    let (sent, counted) = transit(
        &mut nodes,
        source,
        make_node_addr(0xE1),
        ordinary_payload(4),
    )
    .await;
    assert_eq!(
        sent, 1,
        "an unroutable ordinary datagram must draw one routing signal"
    );
    assert_eq!(counted, 0);

    // A different destination, so the per-destination gate does not decide.
    let no_route_before = nodes[0]
        .node
        .metrics()
        .forwarding
        .drop_no_route_packets
        .get();
    let (sent, counted) =
        transit(&mut nodes, source, make_node_addr(0xE2), signal_payload(0)).await;
    assert_eq!(
        sent, 0,
        "an unroutable routing signal must not draw a routing signal"
    );
    assert_eq!(counted, 1, "the dropped signal must be counted");
    assert_eq!(
        nodes[0]
            .node
            .metrics()
            .forwarding
            .drop_no_route_packets
            .get(),
        no_route_before + 1,
        "the dropped signal is still a no-route drop"
    );

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn an_oversized_transit_routing_signal_draws_no_mtu_exceeded_while_an_ordinary_one_still_does()
 {
    // The forward goes back over node 0's only link to node 1, its
    // destination; the signal answering it, a few dozen bytes, still fits.
    const MTU: u16 = 600;
    const LEN: usize = 700;
    let (mut nodes, source) = transit_and_source().await;
    set_loopback_mtu(&mut nodes, 0, MTU);

    let (sent, counted) = transit(&mut nodes, source, source, ordinary_payload(LEN)).await;
    assert_eq!(
        sent, 1,
        "an oversized ordinary datagram must draw one MtuExceeded"
    );
    assert_eq!(counted, 0);
    let mtu_drops = nodes[0]
        .node
        .metrics()
        .forwarding
        .drop_mtu_exceeded_packets
        .get();
    assert_eq!(
        mtu_drops, 1,
        "setup: the forward must be refused as too large"
    );

    // The per-destination gate keys MtuExceeded on the destination and holds
    // it for 100 ms; wait it out so only the payload decides.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (sent, counted) = transit(&mut nodes, source, source, signal_payload(LEN)).await;
    assert_eq!(
        sent, 0,
        "an oversized routing signal must not draw an MtuExceeded"
    );
    assert_eq!(counted, 1, "the dropped signal must be counted");
    assert_eq!(
        nodes[0]
            .node
            .metrics()
            .forwarding
            .drop_mtu_exceeded_packets
            .get(),
        mtu_drops + 1,
        "the dropped signal is still an MTU drop"
    );

    cleanup_nodes(&mut nodes).await;
}
