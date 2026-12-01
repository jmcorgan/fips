//! `show_tree` stays readable by a JSON reader limited to `i64`.
//!
//! A peer whose coordinates sit under another root is at no finite tree
//! distance, and `TreeCoordinate::distance_to` says so with `usize::MAX`.
//! Published as is, that is 18446744073709551615, which jansson and many `jq`
//! builds refuse, losing the whole reply. Each `distance_to_us` must be
//! `null` or a number such a reader can hold.

use super::*;
use crate::node::tests::spanning_tree::{
    TestNode, cleanup_nodes, make_test_node, process_available_packets,
};
use crate::proto::stp::ParentDeclaration;
use serde_json::{Value, json};

/// Every `distance_to_us` in a `show_tree` reply that is neither `null` nor
/// within `i64`.
fn wide_distances(reply: &Value) -> Vec<Value> {
    reply["peers"]
        .as_array()
        .expect("peers array")
        .iter()
        .filter_map(|p| p.get("distance_to_us"))
        .filter(|d| !d.is_null() && d.as_i64().is_none())
        .cloned()
        .collect()
}

/// Both renders the control socket serves.
fn both_renders(node: &Node) -> [Value; 2] {
    [
        crate::control::queries::show_tree(node),
        crate::control::queries::show_tree_from_handle(&node.control_read_handle()),
    ]
}

#[test]
fn show_tree_publishes_null_distance_for_a_peer_under_another_root() {
    let mut node = make_node();
    let peer = make_node_addr(0x01);
    let other_root = make_node_addr(0x00);
    let decl = ParentDeclaration::new(peer, other_root, 1, 0);
    let coords = TreeCoordinate::from_addrs(vec![peer, other_root]).unwrap();
    assert!(node.tree_state_mut().update_peer(decl, coords));
    assert_ne!(
        *node.tree_state().root(),
        other_root,
        "the peer is under another root"
    );
    node.record_stats_history();

    for reply in both_renders(&node) {
        assert_eq!(reply["peers"].as_array().unwrap().len(), 1);
        assert_eq!(wide_distances(&reply), Vec::<Value>::new(), "{reply}");
        assert!(reply["peers"][0]["distance_to_us"].is_null(), "{reply}");
    }
}

#[test]
fn show_tree_publishes_a_number_distance_for_a_peer_under_the_same_root() {
    let mut node = make_node();
    let me = *node.tree_state().my_node_addr();
    let peer = make_node_addr(0x01);
    let decl = ParentDeclaration::new(peer, me, 1, 0);
    let coords = TreeCoordinate::from_addrs(vec![peer, me]).unwrap();
    assert!(node.tree_state_mut().update_peer(decl, coords));
    node.record_stats_history();

    for reply in both_renders(&node) {
        assert_eq!(reply["peers"][0]["distance_to_us"], json!(1), "{reply}");
    }
}

/// The same through two real nodes meeting: before the tree converges, a
/// node can hold its new peer's coordinates under the peer's own root.
#[tokio::test]
async fn show_tree_publishes_no_out_of_i64_distance_while_two_nodes_converge() {
    let mut nodes: Vec<TestNode> = vec![make_test_node().await, make_test_node().await];
    let node1 = PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
    let (tid, addr) = (nodes[0].transport_id, nodes[1].addr.clone());
    nodes[0]
        .node
        .initiate_connection(tid, addr, Some(node1))
        .await
        .expect("node 0 dials node 1");

    let mut seen = Vec::new();
    for _ in 0..4 {
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            process_available_packets(&mut nodes).await;
            for tn in nodes.iter() {
                seen.extend(wide_distances(&crate::control::queries::show_tree(
                    &tn.node,
                )));
            }
        }
        // Past the TreeAnnounce rate limit, so held announces go out.
        tokio::time::sleep(Duration::from_millis(550)).await;
        for tn in nodes.iter_mut() {
            tn.node.send_pending_tree_announces().await;
        }
    }
    assert_eq!(nodes[0].node.peer_count(), 1, "node 0 is peered");
    assert_eq!(
        seen,
        Vec::<Value>::new(),
        "show_tree published distances an i64 reader refuses"
    );
    cleanup_nodes(&mut nodes).await;
}
