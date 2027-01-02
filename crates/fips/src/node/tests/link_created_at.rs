//! `show_links` reports when each link was created.
//!
//! The control reference lists `created_at_ms` for every link, and fipstop's
//! link detail renders it as the link's age. A link the node opens through
//! its own dial path, and the link it opens for an inbound msg1, must carry a
//! real creation time, not 0, in the on-loop answer and in the entity
//! snapshot the off-loop answer is rendered from. So must the link of a pending
//! redial and one a caller adds. The link table stamps nothing itself: each
//! place that adds a link does.

use super::roam_redial::{Multipath, Pair, arm_from_tap};
use super::*;
use crate::node::tests::spanning_tree::{cleanup_nodes, drain_all_packets, make_test_node};

/// Every `created_at_ms` in a `show_links` reply.
fn stamps(reply: &serde_json::Value) -> Vec<u64> {
    reply["links"]
        .as_array()
        .expect("links array")
        .iter()
        .map(|l| l["created_at_ms"].as_u64().expect("created_at_ms is a u64"))
        .collect()
}

/// Render `show_links` on the loop, then publish a tick and render it again
/// from the snapshot the control socket serves.
fn show_links_both_renders(node: &mut Node) -> [(&'static str, serde_json::Value); 2] {
    let on_loop = crate::control::queries::show_links(node);
    node.record_stats_history();
    let off_loop = crate::control::queries::show_links_from_handle(&node.control_read_handle());
    [("on-loop", on_loop), ("snapshot", off_loop)]
}

#[tokio::test]
async fn show_links_reports_a_creation_time_for_dialled_and_answered_links() {
    let mut nodes = vec![make_test_node().await, make_test_node().await];
    let node1 = PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
    let (tid, addr) = (nodes[0].transport_id, nodes[1].addr.clone());
    let before = Node::now_ms();
    nodes[0]
        .node
        .initiate_connection(tid, addr, node1)
        .await
        .expect("node 0 dials node 1");
    drain_all_packets(&mut nodes, false).await;
    assert_eq!(nodes[0].node.peer_count(), 1, "node 0 is peered");
    assert_eq!(nodes[1].node.peer_count(), 1, "node 1 is peered");

    for (i, tn) in nodes.iter_mut().enumerate() {
        for (view, reply) in show_links_both_renders(&mut tn.node) {
            let stamps = stamps(&reply);
            assert!(!stamps.is_empty(), "node {i} lists its link {view}");
            for stamp in stamps {
                assert!(
                    stamp >= before,
                    "node {i} reports created_at_ms {stamp} {view}, before the dial at {before}"
                );
            }
        }
    }
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn show_links_reports_a_creation_time_for_a_pending_redials_link_and_an_added_one() {
    let mut pair = Pair::new(Multipath::Off, true).await;
    pair.run(60).await;
    let before = Node::now_ms();
    let _tap = arm_from_tap(&mut pair, 0xD1A1).await;
    let node = &mut pair.nodes[1].node;
    let id = node.allocate_link_id();
    node.add_link(Link::connectionless(
        id,
        TransportId::new(9),
        TransportAddr::from_string("added"),
        LinkDirection::Outbound,
        std::time::Duration::from_millis(100),
    ))
    .expect("the node takes one more link");
    for (view, reply) in show_links_both_renders(node) {
        let stamps = stamps(&reply);
        assert_eq!(stamps.len(), 3, "precondition: the held link and two more");
        let fresh = stamps.iter().filter(|stamp| **stamp >= before).count();
        assert!(
            fresh >= 2 && !stamps.contains(&0),
            "defect: a link added since {before} has no creation time {view}: {stamps:?}"
        );
    }
}
