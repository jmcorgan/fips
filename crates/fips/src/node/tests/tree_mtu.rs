//! TreeAnnounce sends the link refuses as too large.
//!
//! A TreeAnnounce grows by 32 bytes per ancestry entry, so a deep node or a
//! small configured link MTU can make the link refuse every one. The send
//! stays pending and is retried each tick, as any failed send is; the
//! operator must still be told, once per peering at warning level, that the
//! peer cannot learn this node's tree position over that link. The loopback
//! transport the test nodes use enforces its MTU on send as UDP does, and the
//! nodes spawn no encrypt workers, so every send takes the inline path that
//! reports the refusal.

use super::spanning_tree::*;
use super::*;
use crate::node::tree::sign_declaration;

/// Below the child's 200-byte TreeAnnounce frame (136 bytes plus 32 for each
/// of its two ancestry entries).
const SMALL_MTU: u16 = 180;

/// Indices of the attached child (the sender) and the root of a converged
/// two-node tree.
fn child_and_root(nodes: &[TestNode]) -> (usize, usize) {
    if nodes[0].node.tree_state().is_root() {
        (1, 0)
    } else {
        (0, 1)
    }
}

/// Give node `s` a new declaration sequence with the same parent, signed, so
/// it has a TreeAnnounce to send.
fn bump(nodes: &mut [TestNode], s: usize, parent: NodeAddr) {
    let identity = nodes[s].node.identity().clone();
    let ts = nodes[s].node.tree_state_mut();
    let seq = ts.my_declaration().sequence() + 1;
    let timestamp = ts.my_declaration().timestamp() + 1;
    ts.set_parent(parent, seq, timestamp, crate::time::mono_ms());
    ts.recompute_coords();
    sign_declaration(ts.my_declaration_mut(), &identity).unwrap();
}

/// Clear the rate limit on `s`'s link to `peer`, so a send is attempted now.
fn open_rate_limit(nodes: &mut [TestNode], s: usize, peer: &NodeAddr) {
    nodes[s]
        .node
        .peers
        .get_mut(peer)
        .expect("setup: peer exists")
        .set_last_tree_announce_sent_ms(None);
}

/// The warnings in `lines` that report a refused TreeAnnounce.
fn refusal_warnings(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter(|l| l.contains("TreeAnnounce") && l.contains("mtu=180"))
        .cloned()
        .collect()
}

/// Shrink the child's link below its announce, bump its declaration and make
/// one send attempt to the root, which the link refuses.
async fn refuse_once(nodes: &mut [TestNode], s: usize, parent: NodeAddr) {
    set_loopback_mtu(nodes, s, SMALL_MTU);
    bump(nodes, s, parent);
    open_rate_limit(nodes, s, &parent);
    let failed_before = nodes[s].node.metrics().tree.send_failed.get();
    let result = nodes[s].node.send_tree_announce_to_peer(&parent).await;
    assert!(
        matches!(result, Err(NodeError::MtuExceeded { .. })),
        "setup: the link must refuse the announce as too large: {result:?}"
    );
    assert_eq!(
        nodes[s].node.metrics().tree.send_failed.get(),
        failed_before + 1,
        "setup: the refused send must be counted"
    );
}

#[tokio::test]
async fn a_tree_announce_the_link_refuses_as_too_large_is_warned_once_per_peering_and_again_after_a_new_peering()
 {
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let (s, r) = child_and_root(&nodes);
    let parent = *nodes[r].node.node_addr();
    let peer = nodes[s].node.peer_display_name(&parent);
    assert!(
        logs.warnings()
            .iter()
            .all(|l| !l.contains("TreeAnnounce refused")),
        "a tree that converged over a link wide enough for its announces must not warn"
    );

    refuse_once(&mut nodes, s, parent).await;
    let warned = refusal_warnings(&logs.warnings());
    assert_eq!(
        warned.len(),
        1,
        "a refused TreeAnnounce must be warned once: {warned:?}"
    );
    assert!(
        warned[0].contains(&peer) && warned[0].contains("packet_size=200"),
        "the warning must name peer {peer}, the link MTU and the frame size: {}",
        warned[0]
    );

    // The retry continues each tick, and the warning does not repeat.
    let failed_before = nodes[s].node.metrics().tree.send_failed.get();
    for _ in 0..3 {
        nodes[s].node.check_tree_state().await;
    }
    assert_eq!(
        nodes[s].node.metrics().tree.send_failed.get(),
        failed_before + 3,
        "the refused announce must still be retried each tick"
    );
    assert_eq!(
        refusal_warnings(&logs.warnings()).len(),
        1,
        "a refused announce must be warned once per peering, not per retry"
    );

    // The peering ends and forms again over a link wide enough for the
    // handshake; a refusal on the new peering is warned again.
    set_loopback_mtu(&mut nodes, s, 1280);
    let child = *nodes[s].node.node_addr();
    nodes[s].node.remove_active_peer(&parent);
    nodes[r].node.remove_active_peer(&child);
    initiate_handshake(&mut nodes, s, r).await;
    drain_all_packets(&mut nodes, false).await;
    assert!(
        nodes[s].node.get_peer(&parent).is_some(),
        "setup: the peering must form again"
    );
    refuse_once(&mut nodes, s, parent).await;
    assert_eq!(
        refusal_warnings(&logs.warnings()).len(),
        2,
        "a refusal on a new peering must be warned again"
    );

    drop(guard);
    cleanup_nodes(&mut nodes).await;
}
