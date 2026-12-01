//! The native API's payload bound against a session's path MTU.
//!
//! A native datagram within the node's own limit but over the path MTU its
//! session has learned is dropped at the source and counted in
//! `drop_oversize`, whether it is sent on the session at once or held while
//! the session was set up, rather than sent for a narrower transit to drop
//! every time. The client is not told; that is a separate change.

use super::spanning_tree::{
    TestNode, cleanup_nodes, populate_all_coord_caches, process_available_packets,
    run_tree_test_with_mtus, verify_tree_convergence,
};
use super::*;
use crate::native::registry::FlowKey;
use crate::node::handlers::PendingNative;

/// Hand packets between the nodes until two rounds in a row move none.
async fn settle(nodes: &mut [TestNode]) {
    let mut idle = 0;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        if process_available_packets(nodes).await == 0 {
            idle += 1;
            if idle >= 2 {
                break;
            }
        } else {
            idle = 0;
        }
    }
}

/// An established session from node 0 to node `to`.
async fn establish(nodes: &mut [TestNode], to: usize) -> NodeAddr {
    let addr = *nodes[to].node.node_addr();
    let pubkey = nodes[to].node.identity().pubkey_full();
    nodes[0].node.register_identity(addr, pubkey);
    nodes[0].node.initiate_session(addr, pubkey).await.unwrap();
    settle(nodes).await;
    assert!(
        nodes[0]
            .node
            .get_session(&addr)
            .is_some_and(|s| s.is_established()),
        "precondition: the session is established"
    );
    addr
}

/// A native flow from node 0 to `peer`.
fn flow(peer: NodeAddr) -> FlowKey {
    FlowKey {
        peer,
        remote: 7000,
        local: 7001,
    }
}

#[tokio::test]
async fn a_native_datagram_over_a_narrower_transit_is_dropped_and_counted_at_the_source_once_the_path_is_learned()
 {
    // A(1400) - B(800) - C(800): A's own limit is 1290 bytes of native
    // payload, the path's 690.
    let mut nodes = run_tree_test_with_mtus(&[1400, 800, 800], &[(0, 1), (1, 2)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    let c = establish(&mut nodes, 2).await;
    let c_key = nodes[2].node.identity().pubkey();
    let key = flow(c);
    assert!(
        usize::from(nodes[0].node.native_max_payload()) >= 750,
        "precondition: 750 bytes is within A's own limit"
    );

    // Small datagrams first, so the coordinates warmup is spent and the
    // large ones carry no coordinates.
    for _ in 0..5 {
        nodes[0]
            .node
            .handle_native_outbound(key, c_key, vec![0; 10])
            .await;
    }
    settle(&mut nodes).await;

    // The first large datagram is sent while A knows no narrower path; the
    // transit drops it and its MtuExceeded teaches A the path.
    nodes[0]
        .node
        .handle_native_outbound(key, c_key, vec![0; 750])
        .await;
    settle(&mut nodes).await;
    let mtu = nodes[0]
        .node
        .get_session(&c)
        .and_then(|s| s.mmp())
        .map(|m| m.path_mtu.current_mtu())
        .unwrap();
    assert!(mtu <= 800, "control: A learned the narrower path ({mtu})");

    let transit_drops = nodes[1]
        .node
        .metrics()
        .forwarding
        .drop_mtu_exceeded_packets
        .get();
    let oversize = nodes[0].node.metrics().native.drop_oversize.get();
    for _ in 0..2 {
        nodes[0]
            .node
            .handle_native_outbound(key, c_key, vec![0; 750])
            .await;
    }
    settle(&mut nodes).await;

    let transit = nodes[1]
        .node
        .metrics()
        .forwarding
        .drop_mtu_exceeded_packets
        .get()
        - transit_drops;
    let source = nodes[0].node.metrics().native.drop_oversize.get() - oversize;
    eprintln!("native-mtu transit: dropped at the transit {transit}, at the source {source}");
    assert_eq!(transit, 0, "the transit drops none of the later datagrams");
    assert_eq!(source, 2, "the source drops and counts each later datagram");

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_held_native_datagram_over_the_path_known_at_the_flush_is_dropped_and_counted_and_the_rest_is_sent()
 {
    let mut nodes = run_tree_test_with_mtus(&[1500, 1500], &[(0, 1)]).await;
    let b = establish(&mut nodes, 1).await;
    // The path MTU the session holds at the flush is below the node's own
    // limit: 1090 bytes of payload against 1390.
    nodes[0]
        .node
        .sessions
        .get_mut(&b)
        .unwrap()
        .mmp_mut()
        .unwrap()
        .path_mtu
        .seed_source_mtu(1200);
    let key = flow(b);
    nodes[0].node.pending_native.entry(b).or_default().extend([
        PendingNative {
            key,
            payload: vec![1; 1200],
        },
        PendingNative {
            key,
            payload: vec![2; 1000],
        },
    ]);
    let sent = nodes[0].node.metrics().native.sent_datagrams.get();
    let oversize = nodes[0].node.metrics().native.drop_oversize.get();

    nodes[0].node.flush_pending_native(&b).await;

    let sent = nodes[0].node.metrics().native.sent_datagrams.get() - sent;
    let oversize = nodes[0].node.metrics().native.drop_oversize.get() - oversize;
    eprintln!("native-mtu flush: sent {sent}, dropped as oversize {oversize}");
    assert_eq!(
        oversize, 1,
        "the datagram over the path is dropped and counted"
    );
    assert_eq!(sent, 1, "only the datagram that fits the path is sent");
    assert!(!nodes[0].node.pending_native.contains_key(&b));

    cleanup_nodes(&mut nodes).await;
}
