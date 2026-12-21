//! ParentDeclaration, TreeState, parent-selection, and find_next_hop unit tests.

use alloc::collections::{BTreeMap, BTreeSet};

use super::util::{add_peer, make_coords, make_costs, make_node_addr, make_tree_state};
use crate::proto::stp::{
    ParentDeclaration, ParentEval, Stp, TreeCoordinate, TreeDecision, TreeState,
};
use alloc::vec::Vec;

// ===== ParentDeclaration Tests =====

#[test]
fn test_parent_declaration_new() {
    let node = make_node_addr(1);
    let parent = make_node_addr(2);

    let decl = ParentDeclaration::new(node, parent, 1, 1000);

    assert_eq!(decl.node_addr(), &node);
    assert_eq!(decl.parent_id(), &parent);
    assert_eq!(decl.sequence(), 1);
    assert_eq!(decl.timestamp(), 1000);
    assert!(!decl.is_root());
    assert!(!decl.is_signed());
}

#[test]
fn test_parent_declaration_self_root() {
    let node = make_node_addr(1);

    let decl = ParentDeclaration::self_root(node, 5, 2000);

    assert!(decl.is_root());
    assert_eq!(decl.node_addr(), decl.parent_id());
}

#[test]
fn test_parent_declaration_freshness() {
    let node = make_node_addr(1);
    let parent = make_node_addr(2);

    let old_decl = ParentDeclaration::new(node, parent, 1, 1000);
    let new_decl = ParentDeclaration::new(node, parent, 2, 2000);

    assert!(new_decl.is_fresher_than(&old_decl));
    assert!(!old_decl.is_fresher_than(&new_decl));
    assert!(!old_decl.is_fresher_than(&old_decl));
}

#[test]
fn test_parent_declaration_signing_bytes() {
    let node = make_node_addr(1);
    let parent = make_node_addr(2);

    let decl = ParentDeclaration::new(node, parent, 100, 1234567890);
    let bytes = decl.signing_bytes();

    // Should be 48 bytes: 16 + 16 + 8 + 8
    assert_eq!(bytes.len(), 48);

    // Verify structure
    assert_eq!(&bytes[0..16], node.as_bytes());
    assert_eq!(&bytes[16..32], parent.as_bytes());
    assert_eq!(&bytes[32..40], &100u64.to_le_bytes());
    assert_eq!(&bytes[40..48], &1234567890u64.to_le_bytes());
}

#[test]
fn test_parent_declaration_equality() {
    let node = make_node_addr(1);
    let parent = make_node_addr(2);

    let decl1 = ParentDeclaration::new(node, parent, 1, 1000);
    let decl2 = ParentDeclaration::new(node, parent, 1, 1000);
    let decl3 = ParentDeclaration::new(node, parent, 2, 1000);

    assert_eq!(decl1, decl2);
    assert_ne!(decl1, decl3);
}

// ===== TreeState Tests =====

#[test]
fn test_tree_state_new() {
    let node = make_node_addr(1);
    let state = TreeState::new(node, 1000);

    assert_eq!(state.my_node_addr(), &node);
    assert!(state.is_root());
    assert_eq!(state.root(), &node);
    assert_eq!(state.my_coords().depth(), 0);
    assert_eq!(state.peer_count(), 0);
}

#[test]
fn test_tree_state_update_peer() {
    let my_node = make_node_addr(0);
    let mut state = TreeState::new(my_node, 1000);

    let peer = make_node_addr(1);
    let root = make_node_addr(2);

    let decl = ParentDeclaration::new(peer, root, 1, 1000);
    let coords = make_coords(&[1, 2]);

    assert!(state.update_peer(decl.clone(), coords.clone()));
    assert_eq!(state.peer_count(), 1);
    assert!(state.peer_coords(&peer).is_some());
    assert!(state.peer_declaration(&peer).is_some());

    // Same sequence should not update
    let decl2 = ParentDeclaration::new(peer, root, 1, 1000);
    assert!(!state.update_peer(decl2, coords.clone()));

    // Higher sequence should update
    let decl3 = ParentDeclaration::new(peer, root, 2, 2000);
    assert!(state.update_peer(decl3, coords));
}

#[test]
fn test_tree_state_remove_peer() {
    let my_node = make_node_addr(0);
    let mut state = TreeState::new(my_node, 1000);

    let peer = make_node_addr(1);
    let root = make_node_addr(2);

    let decl = ParentDeclaration::new(peer, root, 1, 1000);
    let coords = make_coords(&[1, 2]);

    state.update_peer(decl, coords);
    assert_eq!(state.peer_count(), 1);

    state.remove_peer(&peer);
    assert_eq!(state.peer_count(), 0);
    assert!(state.peer_coords(&peer).is_none());
}

#[test]
fn test_tree_state_distance_to_peer() {
    let my_node = make_node_addr(0);
    let mut state = TreeState::new(my_node, 1000);

    let peer = make_node_addr(1);

    // Both are roots in their own trees initially - different roots
    let peer_coords = TreeCoordinate::root(peer);
    let decl = ParentDeclaration::self_root(peer, 1, 1000);
    state.update_peer(decl, peer_coords);

    // Different roots = MAX distance
    assert_eq!(state.distance_to_peer(&peer), Some(usize::MAX));

    // If they share a root, distance should be finite
    let shared_root = make_node_addr(99);

    // Update my state to have shared root
    state.set_parent(shared_root, 1, 1000, 1000);
    let my_new_coords = make_coords(&[0, 99]);
    // Manually set coords for test (normally done by recompute_coords)
    state.my_coords = my_new_coords;
    state.root = shared_root;

    // Update peer to have same root
    let peer_coords = make_coords(&[1, 99]);
    let decl = ParentDeclaration::new(peer, shared_root, 2, 2000);
    state.update_peer(decl, peer_coords);

    // Now distance should be 2 (me -> root -> peer)
    assert_eq!(state.distance_to_peer(&peer), Some(2));
}

#[test]
fn test_tree_state_peer_ids() {
    let my_node = make_node_addr(0);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    let peer2 = make_node_addr(2);

    state.update_peer(
        ParentDeclaration::self_root(peer1, 1, 1000),
        TreeCoordinate::root(peer1),
    );
    state.update_peer(
        ParentDeclaration::self_root(peer2, 1, 1000),
        TreeCoordinate::root(peer2),
    );

    let ids: Vec<_> = state.peer_ids().collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&&peer1));
    assert!(ids.contains(&&peer2));
}

// ===== Parent Selection Tests =====

#[test]
fn test_evaluate_parent_picks_smallest_root() {
    // Node 5 starts as root. Peers 3 and 7 each claim different roots.
    // Peer 3's path: [3, 1] (root=1)
    // Peer 7's path: [7, 2] (root=2)
    // Should pick peer 3 because root 1 < root 2.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer3 = make_node_addr(3);
    let peer7 = make_node_addr(7);

    state.update_peer(
        ParentDeclaration::new(peer3, make_node_addr(1), 1, 1000),
        make_coords(&[3, 1]),
    );
    state.update_peer(
        ParentDeclaration::new(peer7, make_node_addr(2), 1, 1000),
        make_coords(&[7, 2]),
    );

    let result = state
        .evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer3));
}

#[test]
fn test_evaluate_parent_prefers_shallowest_depth() {
    // Node 5, root=0 (shared). Peer 1 at depth 1, peer 2 at depth 3.
    // Both reach root 0. Should pick peer 1 (shallowest).
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    let peer2 = make_node_addr(2);
    let root = make_node_addr(0);

    // Peer 1: depth 1 (path = [1, 0])
    state.update_peer(
        ParentDeclaration::new(peer1, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    // Peer 2: depth 3 (path = [2, 3, 4, 0])
    state.update_peer(
        ParentDeclaration::new(peer2, make_node_addr(3), 1, 1000),
        make_coords(&[2, 3, 4, 0]),
    );

    let result = state
        .evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer1));
}

#[test]
fn test_evaluate_parent_stays_root_when_smallest() {
    // Node 0 (smallest possible) should stay root even if peers exist.
    let my_node = make_node_addr(0);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    // Peer 1 has root 0 (us) — shouldn't trigger switch
    state.update_peer(
        ParentDeclaration::new(peer1, my_node, 1, 1000),
        make_coords(&[1, 0]),
    );

    assert_eq!(
        state
            .evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
            .switch_target(),
        None
    );
}

#[test]
fn test_evaluate_parent_no_switch_when_already_best() {
    // Node 5, already using peer 1 as parent. No better option.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    let root = make_node_addr(0);

    state.update_peer(
        ParentDeclaration::new(peer1, root, 1, 1000),
        make_coords(&[1, 0]),
    );

    // Switch to peer1 as parent first
    state.set_parent(peer1, 1, 1000, 1000);
    state.recompute_coords();

    // Now evaluate — should return None since peer1 is already our parent
    assert_eq!(
        state
            .evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
            .switch_target(),
        None
    );
}

#[test]
fn test_evaluate_parent_no_peers() {
    let my_node = make_node_addr(5);
    let state = TreeState::new(my_node, 1000);

    assert_eq!(
        state
            .evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
            .switch_target(),
        None
    );
}

#[test]
fn test_evaluate_parent_depth_threshold() {
    // Node 5, currently at depth 4 through peer 2.
    // Peer 1 offers depth 3 (improvement of 1, which equals threshold).
    // Peer 3 offers depth 1 (improvement of 3, exceeds threshold).
    // Should switch to peer 3.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer2 = make_node_addr(2);
    let peer3 = make_node_addr(3);
    let root = make_node_addr(0);

    // Peer 2: depth 3 (we'd be depth 4 through them)
    state.update_peer(
        ParentDeclaration::new(peer2, make_node_addr(6), 1, 1000),
        make_coords(&[2, 6, 7, 0]),
    );

    // Set peer2 as our parent, making us depth 4
    state.set_parent(peer2, 1, 1000, 1000);
    state.recompute_coords();
    assert_eq!(state.my_coords().depth(), 4);

    // Peer 3: depth 1 (we'd be depth 2 through them) — improvement of 2
    state.update_peer(
        ParentDeclaration::new(peer3, root, 1, 1000),
        make_coords(&[3, 0]),
    );

    let result = state
        .evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer3));
}

#[test]
fn test_evaluate_parent_rejects_loop_candidate() {
    // Node 5 with peer 1 whose ancestry contains node 5 — selecting
    // peer 1 would create a coordinate loop. evaluate_parent must skip it.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    let _root = make_node_addr(0);

    // Peer 1's ancestry: [1, 5, 0] — contains us (node 5)
    state.update_peer(
        ParentDeclaration::new(peer1, my_node, 1, 1000),
        make_coords(&[1, 5, 0]),
    );

    // Should return None — the only candidate creates a loop
    assert_eq!(
        state
            .evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
            .switch_target(),
        None
    );
}

#[test]
fn test_evaluate_parent_picks_loop_free_over_loopy() {
    // Two peers reach the same root. Peer 1's ancestry contains us (loop),
    // peer 2's does not. Should pick peer 2 even though peer 1 is shallower.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    let peer2 = make_node_addr(2);
    let _root = make_node_addr(0);

    // Peer 1: depth 2, but ancestry contains us — loop
    state.update_peer(
        ParentDeclaration::new(peer1, my_node, 1, 1000),
        make_coords(&[1, 5, 0]),
    );
    // Peer 2: depth 3, loop-free
    state.update_peer(
        ParentDeclaration::new(peer2, make_node_addr(3), 1, 1000),
        make_coords(&[2, 3, 4, 0]),
    );

    let result = state
        .evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer2));
}

#[test]
fn test_handle_parent_lost_finds_alternative() {
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    let peer2 = make_node_addr(2);
    let root = make_node_addr(0);

    state.update_peer(
        ParentDeclaration::new(peer1, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    state.update_peer(
        ParentDeclaration::new(peer2, root, 1, 1000),
        make_coords(&[2, 0]),
    );

    // Set peer1 as parent
    state.set_parent(peer1, 1, 1000, 1000);
    state.recompute_coords();

    // Remove peer1 (parent lost)
    state.remove_peer(&peer1);
    let changed = state.handle_parent_lost(&BTreeMap::new(), 1000, 1000);

    assert!(changed);
    // Should have switched to peer2
    assert_eq!(state.my_declaration().parent_id(), &peer2);
    assert!(!state.is_root());
}

#[test]
fn test_handle_parent_lost_becomes_root_when_self_smaller_than_remaining() {
    // Regression: self (NodeAddr 1) had peer 0 as parent. Peer 0 disappears,
    // leaving only peers with bigger NodeAddrs (and bigger roots). The old
    // evaluate_parent() picked one of them — recompute_coords() then
    // produced [self, peer, ..., peer_root] where last (peer_root) > min
    // (self), an ancestry that recipients reject as
    // "advertised root X is not the minimum path entry Y". This is the
    // bug seen in production where ubuntu-dev (3847a4..) advertised itself
    // as root while its path still contained mac (312c79..).
    let my_node = make_node_addr(1); // our addr is the smallest
    let mut state = TreeState::new(my_node, 1000);

    let smaller = make_node_addr(0);
    let bigger1 = make_node_addr(2);
    let bigger2 = make_node_addr(3);

    // Initially: peer 0 (smaller) is our parent.
    state.update_peer(
        ParentDeclaration::self_root(smaller, 1, 1000),
        make_coords(&[0]),
    );
    // Bigger peers exist, both rooted at themselves (no smaller node visible
    // through them).
    state.update_peer(
        ParentDeclaration::self_root(bigger1, 1, 1000),
        make_coords(&[2]),
    );
    state.update_peer(
        ParentDeclaration::self_root(bigger2, 1, 1000),
        make_coords(&[3]),
    );

    state.set_parent(smaller, 2, 2000, 2000);
    state.recompute_coords();
    assert_eq!(state.my_coords().entries().len(), 2);
    assert_eq!(state.root(), &smaller);

    // Smaller peer disconnects.
    state.remove_peer(&smaller);
    let changed = state.handle_parent_lost(&BTreeMap::new(), 1000, 1000);
    assert!(changed);

    // Must become root (we're the smallest visible), NOT pick bigger1/bigger2.
    assert!(
        state.is_root(),
        "must self-root when no smaller peer remains"
    );
    assert_eq!(state.root(), &my_node);
    assert_eq!(state.my_coords().entries().len(), 1);

    // The resulting ancestry must be valid: last == min.
    let entries = state.my_coords().entries();
    let min = entries.iter().map(|e| e.node_addr).min().unwrap();
    assert_eq!(*state.my_coords().root_id(), min);
}

#[test]
fn test_recompute_coords_demotes_when_self_smaller_than_parent_root() {
    // Defensive: even if set_parent is called with a parent whose root is
    // bigger than us (e.g., a stale evaluate_parent decision in some legacy
    // path), recompute_coords must produce a valid ancestry by demoting to
    // self-root rather than emit [self, peer, peer_root] with last > min.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let bigger_peer = make_node_addr(7);
    state.update_peer(
        ParentDeclaration::self_root(bigger_peer, 1, 1000),
        make_coords(&[7]),
    );

    state.set_parent(bigger_peer, 2, 2000, 2000);
    state.recompute_coords();

    assert!(state.is_root(), "recompute_coords demoted to self-root");
    assert_eq!(state.root(), &my_node);
    assert_eq!(state.my_coords().entries().len(), 1);
    let entries = state.my_coords().entries();
    let min = entries.iter().map(|e| e.node_addr).min().unwrap();
    assert_eq!(*state.my_coords().root_id(), min);
}

#[test]
fn test_leaf_does_not_self_elect_and_selects_full_upstream() {
    // A Leaf holding the smallest NodeAddr must NOT self-elect as root. Peers
    // refuse a non-Full node as a parent (non_full_peers skip), so a self-elected
    // Leaf becomes an isolated second root and partitions the mesh. With the leaf
    // gate it instead selects its Full upstream as parent.
    let leaf = make_node_addr(1); // smallest addr in the mesh
    let upstream = make_node_addr(3); // Full upstream, a depth-1 member of B's tree
    let real_root = make_node_addr(2); // the upstream is rooted here

    let mut state = TreeState::new(leaf, 1000);
    state.set_self_is_leaf(true);
    state.update_peer(
        ParentDeclaration::new(upstream, real_root, 1, 1000),
        make_coords(&[3, 2]),
    );

    let eval = state.evaluate_parent(&BTreeMap::new(), &BTreeSet::new());
    assert_eq!(
        eval.switch_target(),
        Some(upstream),
        "leaf must attach under its Full upstream, not self-elect"
    );
    assert!(
        !state.should_be_root(),
        "leaf must not claim root even as the smallest NodeAddr"
    );

    // Break-test: the identical topology on a NON-leaf (Full) self reproduces
    // the self-election the gate suppresses — proving the gate is what fires.
    let mut full = TreeState::new(leaf, 1000);
    full.update_peer(
        ParentDeclaration::new(upstream, real_root, 1, 1000),
        make_coords(&[3, 2]),
    );
    assert_eq!(
        full.evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
            .switch_target(),
        None,
        "a Full smallest-addr node self-elects (evaluate_parent returns None)"
    );
    assert!(
        full.should_be_root(),
        "a Full smallest-addr node claims root"
    );
}

#[test]
fn test_leaf_keeps_coord_under_larger_rooted_parent() {
    // A Leaf attaching under a larger-rooted Full parent keeps the
    // [self, parent, root] coordinate rather than demoting to self-root, so
    // it lives as a depth-N member of the single tree. The coordinate's
    // self < root is safe because a Leaf never announces it (it reaches peers
    // only via the coords carried on its session frames, which are not
    // root-min validated). Contrast with
    // test_recompute_coords_demotes_when_self_smaller_than_parent_root, where a
    // Full self in the same position (default self_is_leaf=false) demotes.
    let leaf = make_node_addr(1);
    let upstream = make_node_addr(3);
    let real_root = make_node_addr(2);

    let mut state = TreeState::new(leaf, 1000);
    state.set_self_is_leaf(true);
    state.update_peer(
        ParentDeclaration::new(upstream, real_root, 1, 1000),
        make_coords(&[3, 2]),
    );

    state.set_parent(upstream, 2, 2000, 2000);
    state.recompute_coords();

    assert!(!state.is_root(), "leaf must not demote to self-root");
    assert_eq!(state.root(), &real_root, "leaf adopts its upstream's root");
    assert_eq!(
        state.my_coords().entries().len(),
        3,
        "coordinate is [leaf, upstream, root]"
    );
}

#[test]
fn test_handle_parent_lost_becomes_root() {
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    let root = make_node_addr(0);

    state.update_peer(
        ParentDeclaration::new(peer1, root, 1, 1000),
        make_coords(&[1, 0]),
    );

    // Set peer1 as parent
    state.set_parent(peer1, 1, 1000, 1000);
    state.recompute_coords();
    let seq_before = state.my_declaration().sequence();

    // Remove peer1 (only parent)
    state.remove_peer(&peer1);
    let changed = state.handle_parent_lost(&BTreeMap::new(), 1000, 1000);

    assert!(changed);
    assert!(state.is_root());
    assert!(state.my_declaration().sequence() > seq_before);
    assert_eq!(state.root(), &my_node);
}

// === find_next_hop tests ===

#[test]
fn test_find_next_hop_chain() {
    // Chain: 0 (root) <- 5 (us) <- 1 <- 2
    // Both peers 1 and 2 are in our peer_ancestry. Peer 2 IS the
    // destination (distance 0), so it's the best next hop.
    let mut state = make_tree_state(5, &[5, 0]);
    add_peer(&mut state, 1, &[1, 5, 0]);
    add_peer(&mut state, 2, &[2, 1, 5, 0]);

    let dest = make_coords(&[2, 1, 5, 0]);
    assert_eq!(
        state.find_next_hop(&dest, &BTreeSet::new()),
        Some(make_node_addr(2))
    );
}

#[test]
fn test_find_next_hop_chain_indirect() {
    // Chain: 0 (root) <- 5 (us) <- 1
    // Dest is node 2 at [2, 1, 5, 0] but peer 2 is NOT in our peer
    // list — only peer 1 is. So we route via peer 1 (distance 1).
    let mut state = make_tree_state(5, &[5, 0]);
    add_peer(&mut state, 1, &[1, 5, 0]);

    let dest = make_coords(&[2, 1, 5, 0]);
    assert_eq!(
        state.find_next_hop(&dest, &BTreeSet::new()),
        Some(make_node_addr(1))
    );
}

#[test]
fn test_find_next_hop_toward_root() {
    // Tree: 0 (root) <- 1 <- 5 (us)
    // Routing toward root should pick node 1 (our parent).
    let mut state = make_tree_state(5, &[5, 1, 0]);
    add_peer(&mut state, 1, &[1, 0]);

    let dest = make_coords(&[0]);
    assert_eq!(
        state.find_next_hop(&dest, &BTreeSet::new()),
        Some(make_node_addr(1))
    );
}

#[test]
fn test_find_next_hop_sibling() {
    // Tree: 0 (root) <- 5 (us), 0 <- 3
    // Routing to sibling 3: should go through parent 0... but 0 is
    // the root and not in our peer list. Our only peer is 3 itself.
    // But 3 is not a "closer" peer in tree distance — distance from
    // us to 3 is 2 (up to root, down to 3), and distance from 3 to
    // 3 is 0, so 3 IS closer. Should pick 3.
    let mut state = make_tree_state(5, &[5, 0]);
    add_peer(&mut state, 3, &[3, 0]);

    let dest = make_coords(&[3, 0]);
    assert_eq!(
        state.find_next_hop(&dest, &BTreeSet::new()),
        Some(make_node_addr(3))
    );
}

#[test]
fn test_find_next_hop_tie_breaking() {
    // Tree: 0 (root) <- 5 (us), 0 <- 3, 0 <- 2
    // Both peers are siblings at depth 1, equidistant to a dest
    // at [4, 0]. Should pick node 2 (smaller node_addr).
    let mut state = make_tree_state(5, &[5, 0]);
    add_peer(&mut state, 3, &[3, 0]);
    add_peer(&mut state, 2, &[2, 0]);

    let dest = make_coords(&[4, 0]);
    // Our distance: 2 (up to root, down to 4)
    // Peer 3 distance: 2 (up to root, down to 4)
    // Peer 2 distance: 2 (up to root, down to 4)
    // All equal to our distance — no peer is strictly closer.
    assert_eq!(state.find_next_hop(&dest, &BTreeSet::new()), None);
}

#[test]
fn test_find_next_hop_different_root() {
    let mut state = make_tree_state(5, &[5, 0]);
    add_peer(&mut state, 1, &[1, 0]);

    // Destination in a different tree (root = 9)
    let dest = make_coords(&[3, 9]);
    assert_eq!(state.find_next_hop(&dest, &BTreeSet::new()), None);
}

#[test]
fn test_find_next_hop_no_peers() {
    let state = make_tree_state(5, &[5, 0]);
    let dest = make_coords(&[3, 0]);
    assert_eq!(state.find_next_hop(&dest, &BTreeSet::new()), None);
}

#[test]
fn test_find_next_hop_local_minimum() {
    // Tree: 0 (root) <- 5 (us), 5 <- 8
    // Routing to node 3 at [3, 0]. Our distance = 2.
    // Peer 8's distance = 4 (8→5→0→3 but via coords: [8,5,0] to [3,0] = 3).
    // Actually: lca of [8,5,0] and [3,0] is root 0 at depth 0.
    // dist = (2-0) + (1-0) = 3. Our dist = (1-0) + (1-0) = 2.
    // Peer is farther, so no hop.
    let mut state = make_tree_state(5, &[5, 0]);
    add_peer(&mut state, 8, &[8, 5, 0]);

    let dest = make_coords(&[3, 0]);
    assert_eq!(state.find_next_hop(&dest, &BTreeSet::new()), None);
}

#[test]
fn test_find_next_hop_best_of_multiple() {
    // Tree: 0 (root) <- 1 <- 5 (us), 1 <- 3 <- 7
    // Dest is node 7 at [7, 3, 1, 0].
    // Peer 1 coords [1, 0]: dist to dest = 0 + 2 = 2
    // Peer 3 coords [3, 1, 0]: dist to dest = 0 + 1 = 1
    // Our coords [5, 1, 0]: dist to dest = 1 + 2 = 3
    // Peer 3 is closest. Should pick 3.
    let mut state = make_tree_state(5, &[5, 1, 0]);
    add_peer(&mut state, 1, &[1, 0]);
    add_peer(&mut state, 3, &[3, 1, 0]);

    let dest = make_coords(&[7, 3, 1, 0]);
    assert_eq!(
        state.find_next_hop(&dest, &BTreeSet::new()),
        Some(make_node_addr(3))
    );
}

// === Cost-based parent selection tests ===

#[test]
fn test_effective_depth_selects_lower_cost_deeper_peer() {
    // Peer A at depth 1 with high cost (LoRa), peer B at depth 2 with low cost (fiber).
    // effective_depth(A) = 1 + 6.0 = 7.0
    // effective_depth(B) = 2 + 1.01 = 3.01
    // Should select B despite being deeper.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer_a = make_node_addr(1);
    let peer_b = make_node_addr(2);
    let root = make_node_addr(0);

    // Peer A: depth 1
    state.update_peer(
        ParentDeclaration::new(peer_a, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    // Peer B: depth 2
    state.update_peer(
        ParentDeclaration::new(peer_b, make_node_addr(3), 1, 1000),
        make_coords(&[2, 3, 0]),
    );

    let costs = make_costs(&[(1, 6.0), (2, 1.01)]);
    let result = state
        .evaluate_parent(&costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer_b));
}

#[test]
fn test_effective_depth_equal_cost_degenerates_to_depth() {
    // Both peers at cost 1.0 (default). Should pick shallowest, same as v1.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    let peer2 = make_node_addr(2);
    let root = make_node_addr(0);

    // Peer 1: depth 1
    state.update_peer(
        ParentDeclaration::new(peer1, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    // Peer 2: depth 3
    state.update_peer(
        ParentDeclaration::new(peer2, make_node_addr(3), 1, 1000),
        make_coords(&[2, 3, 4, 0]),
    );

    let costs = make_costs(&[(1, 1.0), (2, 1.0)]);
    let result = state
        .evaluate_parent(&costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer1));
}

#[test]
fn test_effective_depth_tiebreak_by_node_addr() {
    // Two peers with identical effective_depth. Smaller NodeAddr wins.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    let peer2 = make_node_addr(2);
    let root = make_node_addr(0);

    // Both at depth 1, cost 1.0 → effective_depth 2.0
    state.update_peer(
        ParentDeclaration::new(peer1, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    state.update_peer(
        ParentDeclaration::new(peer2, root, 1, 1000),
        make_coords(&[2, 0]),
    );

    let costs = make_costs(&[(1, 1.0), (2, 1.0)]);
    let result = state
        .evaluate_parent(&costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer1)); // smaller NodeAddr
}

#[test]
fn test_hysteresis_prevents_marginal_switch() {
    // Current parent eff_depth 3.5, candidate 3.2.
    // With 20% hysteresis, threshold = 3.5 * 0.8 = 2.8.
    // 3.2 > 2.8, so no switch.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);
    state.set_parent_hysteresis(0.2);

    let peer_a = make_node_addr(1); // current parent
    let peer_b = make_node_addr(2); // candidate
    let root = make_node_addr(0);

    // Peer A: depth 1, cost 2.5 → eff 3.5
    state.update_peer(
        ParentDeclaration::new(peer_a, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    // Peer B: depth 1, cost 2.2 → eff 3.2
    state.update_peer(
        ParentDeclaration::new(peer_b, root, 1, 1000),
        make_coords(&[2, 0]),
    );

    // Set peer_a as current parent
    state.set_parent(peer_a, 1, 1000, 1000);
    state.recompute_coords();

    let costs = make_costs(&[(1, 2.5), (2, 2.2)]);
    let result = state
        .evaluate_parent(&costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, None); // marginal improvement blocked by hysteresis
}

#[test]
fn test_hysteresis_allows_significant_switch() {
    // Current parent eff_depth 7.0, candidate 3.01.
    // With 20% hysteresis, threshold = 7.0 * 0.8 = 5.6.
    // 3.01 < 5.6, so switch occurs.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);
    state.set_parent_hysteresis(0.2);

    let peer_a = make_node_addr(1); // current parent (LoRa)
    let peer_b = make_node_addr(2); // candidate (fiber)
    let root = make_node_addr(0);

    // Peer A: depth 1, cost 6.0 → eff 7.0
    state.update_peer(
        ParentDeclaration::new(peer_a, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    // Peer B: depth 2, cost 1.01 → eff 3.01
    state.update_peer(
        ParentDeclaration::new(peer_b, make_node_addr(3), 1, 1000),
        make_coords(&[2, 3, 0]),
    );

    // Set peer_a as current parent
    state.set_parent(peer_a, 1, 1000, 1000);
    state.recompute_coords();

    let costs = make_costs(&[(1, 6.0), (2, 1.01)]);
    let result = state
        .evaluate_parent(&costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer_b));
}

#[test]
fn test_cold_start_default_cost() {
    // Peer with no cost entry in map gets default 1.0.
    // This degenerates to depth-only selection.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1);
    let peer2 = make_node_addr(2);
    let root = make_node_addr(0);

    // Peer 1: depth 1, peer 2: depth 3
    state.update_peer(
        ParentDeclaration::new(peer1, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    state.update_peer(
        ParentDeclaration::new(peer2, make_node_addr(3), 1, 1000),
        make_coords(&[2, 3, 4, 0]),
    );

    // Empty cost map — all peers get default 1.0
    let result = state
        .evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer1)); // shallowest wins
}

#[test]
fn test_hold_down_suppresses_reeval() {
    // After a parent switch, re-evaluation returns None during hold-down.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);
    state.set_hold_down(60); // 60s hold-down

    let peer_a = make_node_addr(1);
    let peer_b = make_node_addr(2);
    let root = make_node_addr(0);

    state.update_peer(
        ParentDeclaration::new(peer_a, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    state.update_peer(
        ParentDeclaration::new(peer_b, root, 1, 1000),
        make_coords(&[2, 0]),
    );

    // Switch to peer_a (sets last_parent_switch)
    state.set_parent(peer_a, 1, 1000, 1000);
    state.recompute_coords();

    // Peer_b now offers better cost, but hold-down suppresses
    let costs = make_costs(&[(1, 5.0), (2, 1.0)]);
    state.set_parent_hysteresis(0.0); // no hysteresis, only hold-down
    // The hold-down veto now lives at the shell edge, not inside evaluate_parent.
    // The clock-free core still finds peer_b as a discretionary candidate; the shell
    // suppresses it because hold-down is active — same net "no switch" as before.
    assert!(state.is_switch_suppressed(1000)); // hold-down active at the edge
    assert!(matches!(
        state.evaluate_parent(&costs, &BTreeSet::new()),
        ParentEval::Discretionary(p) if p == peer_b
    ));
}

#[test]
fn test_mandatory_switch_bypasses_hold_down() {
    // Parent loss during hold-down still triggers switch.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);
    state.set_hold_down(60); // 60s hold-down

    let peer_a = make_node_addr(1);
    let peer_b = make_node_addr(2);
    let root = make_node_addr(0);

    state.update_peer(
        ParentDeclaration::new(peer_a, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    state.update_peer(
        ParentDeclaration::new(peer_b, root, 1, 1000),
        make_coords(&[2, 0]),
    );

    // Switch to peer_a
    state.set_parent(peer_a, 1, 1000, 1000);
    state.recompute_coords();

    // Remove peer_a (parent lost) — should bypass hold-down
    state.remove_peer(&peer_a);
    // Hold-down is active at the edge, but a parent-lost switch is mandatory and
    // bypasses the veto: the core returns Mandatory and the switch is taken anyway.
    assert!(state.is_switch_suppressed(1000)); // hold-down active
    assert!(matches!(
        state.evaluate_parent(&BTreeMap::new(), &BTreeSet::new()),
        ParentEval::Mandatory(p) if p == peer_b
    ));
}

#[test]
fn test_heterogeneous_7node_avoids_bottleneck() {
    // 7-node topology simulating a mixed fiber/LoRa network:
    //
    //   0 (root)
    //   ├── 1 (fiber, cost 1.01) — depth 1
    //   │   ├── 3 (fiber, cost 1.01) — depth 2
    //   │   └── 4 (fiber, cost 1.01) — depth 2
    //   ├── 2 (LoRa, cost 6.0)  — depth 1
    //   │   └── 5 (fiber, cost 1.01) — depth 2 (inherits LoRa bottleneck!)
    //   └── 6 (wifi, cost 1.07) — depth 1
    //
    // Node 5 is connected to both node 2 (LoRa parent, depth 1) and
    // node 1 (fiber, depth 1). Without cost-awareness, node 5 could
    // pick node 2 as parent (both at depth 1, tiebreak by addr).
    // With cost-awareness, node 5 should pick node 1 (eff 2.01) over
    // node 2 (eff 7.0).

    let root = make_node_addr(0);

    // Test from node 5's perspective
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer1 = make_node_addr(1); // fiber peer at depth 1
    let peer2 = make_node_addr(2); // LoRa peer at depth 1

    // Both peers reach root 0 at depth 1
    state.update_peer(
        ParentDeclaration::new(peer1, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    state.update_peer(
        ParentDeclaration::new(peer2, root, 1, 1000),
        make_coords(&[2, 0]),
    );

    // Without costs (all 1.0): picks peer 1 (smaller addr) — correct by luck
    let result_no_cost = state
        .evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
        .switch_target();
    assert_eq!(result_no_cost, Some(peer1));

    // With costs: fiber (1.01) vs LoRa (6.0) — fiber wins definitively
    let costs = make_costs(&[(1, 1.01), (2, 6.0)]);
    let result_with_cost = state
        .evaluate_parent(&costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result_with_cost, Some(peer1));

    // Now test the critical case: node 5 currently has LoRa parent (peer 2).
    // Even without hysteresis, it should want to switch to fiber (peer 1).
    state.set_parent(peer2, 1, 1000, 1000);
    state.recompute_coords();
    assert_eq!(state.my_coords().depth(), 2); // depth 2 through LoRa peer

    let result_switch = state
        .evaluate_parent(&costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result_switch, Some(peer1)); // switches away from LoRa bottleneck

    // With hysteresis enabled, still switches because the cost difference is large
    state.set_parent_hysteresis(0.2);
    // current_parent_eff = 1 + 6.0 = 7.0, best_eff = 1 + 1.01 = 2.01
    // threshold = 7.0 * 0.8 = 5.6, 2.01 < 5.6 → switch
    let result_hyst = state
        .evaluate_parent(&costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result_hyst, Some(peer1));
}

// =====================================================================
// Cost degradation tests (periodic re-evaluation scenarios)
// =====================================================================
//
// These test evaluate_parent() with changing cost maps, validating the
// scenarios that periodic re-evaluation is designed to catch: link
// quality changes after the tree has stabilized.

#[test]
fn test_cost_degradation_triggers_switch() {
    // Node 5 has two peers at depth 1. Initially both have similar costs
    // (both fiber). After stabilization, peer A's link degrades (becomes
    // LoRa-like). Re-evaluation with updated costs should trigger a switch.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);
    state.set_parent_hysteresis(0.2);

    let peer_a = make_node_addr(1);
    let peer_b = make_node_addr(2);
    let root = make_node_addr(0);

    state.update_peer(
        ParentDeclaration::new(peer_a, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    state.update_peer(
        ParentDeclaration::new(peer_b, root, 1, 1000),
        make_coords(&[2, 0]),
    );

    // Initial: both fiber-like costs. Node picks peer_a (smaller addr).
    let initial_costs = make_costs(&[(1, 1.05), (2, 1.08)]);
    let result = state
        .evaluate_parent(&initial_costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer_a));

    state.set_parent(peer_a, 1, 1000, 1000);
    state.recompute_coords();

    // Verify stable: no switch with same costs
    let result = state
        .evaluate_parent(&initial_costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, None);

    // Peer A's link degrades significantly (LoRa-like latency + loss)
    // current_parent_eff = 1 + 6.0 = 7.0
    // best_eff = 1 + 1.08 = 2.08
    // threshold = 7.0 * 0.8 = 5.6, 2.08 < 5.6 → switch
    let degraded_costs = make_costs(&[(1, 6.0), (2, 1.08)]);
    let result = state
        .evaluate_parent(&degraded_costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer_b));
}

#[test]
fn test_cost_improvement_within_hysteresis_no_switch() {
    // Node 5 has parent peer_a. Peer_b's cost improves slightly but
    // stays within the hysteresis band. Re-evaluation should not switch.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);
    state.set_parent_hysteresis(0.2);

    let peer_a = make_node_addr(1);
    let peer_b = make_node_addr(2);
    let root = make_node_addr(0);

    state.update_peer(
        ParentDeclaration::new(peer_a, root, 1, 1000),
        make_coords(&[1, 0]),
    );
    state.update_peer(
        ParentDeclaration::new(peer_b, root, 1, 1000),
        make_coords(&[2, 0]),
    );

    state.set_parent(peer_a, 1, 1000, 1000);
    state.recompute_coords();

    // Peer B slightly better: cost 1.5 vs peer A cost 2.0
    // current_parent_eff = 1 + 2.0 = 3.0
    // best_eff = 1 + 1.5 = 2.5
    // threshold = 3.0 * 0.8 = 2.4, 2.5 > 2.4 → no switch
    let costs = make_costs(&[(1, 2.0), (2, 1.5)]);
    let result = state
        .evaluate_parent(&costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, None);
}

#[test]
fn test_single_peer_no_reeval_benefit() {
    // With only one peer, evaluate_parent should select it initially,
    // but once it's our parent, re-evaluation returns None regardless
    // of cost changes (no alternative exists).
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let peer_a = make_node_addr(1);
    let root = make_node_addr(0);

    state.update_peer(
        ParentDeclaration::new(peer_a, root, 1, 1000),
        make_coords(&[1, 0]),
    );

    // Initial selection: picks the only peer
    let costs = make_costs(&[(1, 1.05)]);
    let result = state
        .evaluate_parent(&costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, Some(peer_a));

    state.set_parent(peer_a, 1, 1000, 1000);
    state.recompute_coords();

    // Even with terrible cost, no switch (no alternative)
    let bad_costs = make_costs(&[(1, 50.0)]);
    let result = state
        .evaluate_parent(&bad_costs, &BTreeSet::new())
        .switch_target();
    assert_eq!(result, None);
}

// === Skip peers (non-routing/leaf profile exclusion) ===

#[test]
fn test_evaluate_parent_skips_non_full_peer() {
    // Two peers reaching the same root (0). Peer 3 is shallower (depth 1)
    // but in skip set. Peer 7 is deeper (depth 2) but not skipped.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let root = make_node_addr(0);
    let peer3 = make_node_addr(3);
    let peer7 = make_node_addr(7);

    // Peer 3: depth 1, root 0
    state.update_peer(
        ParentDeclaration::new(peer3, root, 1, 1000),
        make_coords(&[3, 0]),
    );
    // Peer 7: depth 2, root 0
    state.update_peer(
        ParentDeclaration::new(peer7, make_node_addr(2), 1, 1000),
        make_coords(&[7, 2, 0]),
    );

    let mut skip = BTreeSet::new();
    skip.insert(peer3);
    let result = state
        .evaluate_parent(&BTreeMap::new(), &skip)
        .switch_target();
    assert_eq!(result, Some(peer7));
}

#[test]
fn test_evaluate_parent_all_skipped_returns_none() {
    // Only peer is in skip set — no valid parent.
    let my_node = make_node_addr(5);
    let mut state = TreeState::new(my_node, 1000);

    let root = make_node_addr(0);
    let peer3 = make_node_addr(3);
    state.update_peer(
        ParentDeclaration::new(peer3, root, 1, 1000),
        make_coords(&[3, 0]),
    );

    let mut skip = BTreeSet::new();
    skip.insert(peer3);
    assert_eq!(
        state
            .evaluate_parent(&BTreeMap::new(), &skip)
            .switch_target(),
        None
    );
}

#[test]
fn test_find_next_hop_skips_non_full_peer() {
    // Chain: 0 (root) <- 5 (us), peers 1 and 2.
    // Peer 2 is the destination but is in skip set.
    // Peer 1 is closer than us and not skipped, so route through 1.
    let mut state = make_tree_state(5, &[5, 0]);
    add_peer(&mut state, 1, &[1, 5, 0]);
    add_peer(&mut state, 2, &[2, 1, 5, 0]);

    let dest = make_coords(&[2, 1, 5, 0]);
    let mut skip = BTreeSet::new();
    skip.insert(make_node_addr(2));
    assert_eq!(state.find_next_hop(&dest, &skip), Some(make_node_addr(1)));
}

#[test]
fn test_find_next_hop_all_closer_skipped() {
    // Only peer closer to dest is in skip set — returns None.
    let mut state = make_tree_state(5, &[5, 0]);
    add_peer(&mut state, 1, &[1, 5, 0]);

    let dest = make_coords(&[2, 1, 5, 0]);
    let mut skip = BTreeSet::new();
    skip.insert(make_node_addr(1));
    assert_eq!(state.find_next_hop(&dest, &skip), None);
}

// ===== Unmeasured peers on a smaller root =====

fn switches_to(decision: &TreeDecision, to: u8) -> bool {
    matches!(decision, TreeDecision::Switch { new_parent, .. } if *new_parent == make_node_addr(to))
}

/// Node 50 under measured parent 60 on root 40; peer 70 is on root 10 and has
/// no round-trip measurement.
fn bridged_state() -> TreeState {
    let mut state = TreeState::new(make_node_addr(50), 1000);
    add_peer(&mut state, 60, &[60, 40]);
    add_peer(&mut state, 70, &[70, 10]);
    state.set_parent(make_node_addr(60), 2, 1000, 1000);
    state.recompute_coords();
    assert_eq!(*state.root(), make_node_addr(40));
    state
}

#[test]
fn an_unmeasured_peer_on_a_smaller_root_is_adopted_when_no_measured_peer_reaches_it() {
    let state = bridged_state();
    let none = BTreeSet::new();

    // Precondition: with no measurements at all the fixture reaches the switch.
    let cold = BTreeMap::new();
    assert!(switches_to(
        &Stp::classify_periodic(&state, &cold, &none, false),
        70
    ));

    // Only the current parent is measured: the root must still be corrected.
    let costs = make_costs(&[(60, 1.0)]);
    assert!(switches_to(
        &Stp::classify_periodic(&state, &costs, &none, false),
        70
    ));
    assert!(switches_to(
        &Stp::classify_announce(&state, make_node_addr(70), &costs, &none, false),
        70
    ));
    // The switch is mandatory, so an active veto does not hold it back.
    assert!(switches_to(
        &Stp::classify_periodic(&state, &costs, &none, true),
        70
    ));
}

#[test]
fn parent_loss_takes_the_unmeasured_peer_on_a_smaller_root_rather_than_self_rooting() {
    let mut state = TreeState::new(make_node_addr(50), 1000);
    add_peer(&mut state, 60, &[60, 40]);
    add_peer(&mut state, 61, &[61, 40]);
    add_peer(&mut state, 70, &[70, 10]);
    state.set_parent(make_node_addr(60), 2, 1000, 1000);
    state.recompute_coords();

    state.remove_peer(&make_node_addr(60));
    let costs = make_costs(&[(61, 1.0)]);
    assert!(state.recover(&costs, &BTreeSet::new(), 2000, 2000).changed);

    assert!(!state.is_root());
    assert_eq!(*state.my_declaration().parent_id(), make_node_addr(70));
    assert_eq!(*state.root(), make_node_addr(10));

    // Stable afterwards.
    let none = BTreeSet::new();
    assert!(matches!(
        Stp::classify_periodic(&state, &costs, &none, false),
        TreeDecision::PeriodicRebroadcast
    ));
    assert!(matches!(
        Stp::classify_announce(&state, make_node_addr(61), &costs, &none, false),
        TreeDecision::NoChange
    ));
}

#[test]
fn a_measured_peer_on_the_smallest_root_still_beats_a_shallower_unmeasured_one() {
    let mut state = TreeState::new(make_node_addr(50), 1000);
    add_peer(&mut state, 60, &[60, 62, 10]);
    add_peer(&mut state, 70, &[70, 10]);
    add_peer(&mut state, 80, &[80, 40]);
    state.set_parent(make_node_addr(80), 2, 1000, 1000);
    state.recompute_coords();

    // 60 is at effective depth 5.0; 70 would be 2.0 if it were ranked.
    let costs = make_costs(&[(60, 3.0), (80, 1.0)]);
    assert!(switches_to(
        &Stp::classify_periodic(&state, &costs, &BTreeSet::new(), false),
        60
    ));
}

#[test]
fn an_unmeasured_candidate_never_wins_a_cost_based_switch() {
    // On root 10 under unmeasured 70 (deep); unmeasured 71 is shallower on the
    // same root, and measured 60 is on root 40.
    let mut state = TreeState::new(make_node_addr(50), 1000);
    add_peer(&mut state, 60, &[60, 40]);
    add_peer(&mut state, 70, &[70, 72, 73, 10]);
    add_peer(&mut state, 71, &[71, 10]);
    state.set_parent(make_node_addr(70), 2, 1000, 1000);
    state.recompute_coords();
    assert_eq!(*state.root(), make_node_addr(10));

    let costs = make_costs(&[(60, 1.0)]);
    assert!(matches!(
        state.evaluate_parent(&costs, &BTreeSet::new()),
        ParentEval::None
    ));
}

// ===== Unconfirmed parent: two nodes picking each other across a silent link =====
//
// n05 sits under n02 and n04 under root n01. The link between n04 and n05
// then carries nothing, while each still holds the other's coordinate from
// before: n05 sees n04 at [4, 1], n04 sees n05 at [5, 2, 1], both at a cheap
// frozen cost, and the links to n02 and n01 have degraded. Each switches to
// the other and the two become each other's parent.

const B_COSTS: [(u8, f64); 2] = [(2, 3.0), (4, 1.0)];
const A_COSTS: [(u8, f64); 2] = [(1, 5.0), (5, 1.0)];

fn parent_of(state: &TreeState) -> crate::identity::NodeAddr {
    *state.my_declaration().parent_id()
}

fn add_root_peer(state: &mut TreeState, addr: u8) {
    let peer = make_node_addr(addr);
    state.update_peer(
        ParentDeclaration::self_root(peer, 1, 1000),
        make_coords(&[addr]),
    );
}

/// n04 (`a`) and n05 (`b`) before the silence, with the given hold-down.
fn silent_link_pair(hold_down_secs: u64) -> (TreeState, TreeState) {
    let mut b = TreeState::new(make_node_addr(5), 1000);
    b.set_parent_hysteresis(0.2);
    b.set_hold_down(hold_down_secs);
    add_peer(&mut b, 2, &[2, 1]);
    add_peer(&mut b, 4, &[4, 1]);
    b.set_parent(make_node_addr(2), 2, 1000, 1000);
    b.recompute_coords();
    b.heard_from(&make_node_addr(2), 1001);

    let mut a = TreeState::new(make_node_addr(4), 1000);
    a.set_parent_hysteresis(0.2);
    a.set_hold_down(hold_down_secs);
    add_root_peer(&mut a, 1);
    add_peer(&mut a, 5, &[5, 2, 1]);
    a.set_parent(make_node_addr(1), 2, 1000, 1000);
    a.recompute_coords();
    a.heard_from(&make_node_addr(1), 1001);
    (a, b)
}

/// Run one periodic evaluation at `now_ms` and take a switch if it yields one.
fn tick(state: &mut TreeState, costs: &[(u8, f64)], now_ms: u64) -> bool {
    let decision = Stp::classify_periodic(
        state,
        &make_costs(costs),
        &BTreeSet::new(),
        state.is_switch_suppressed(now_ms),
    );
    if let TreeDecision::Switch {
        new_parent,
        new_seq,
    } = decision
    {
        state.set_parent(new_parent, new_seq, 2000, now_ms);
        state.recompute_coords();
        return true;
    }
    false
}

fn looped(a: &TreeState, b: &TreeState) -> bool {
    parent_of(a) == make_node_addr(5) && parent_of(b) == make_node_addr(4)
}

/// Form the loop: n05 switches at 100 s, n04 at 101 s.
fn form_loop(a: &mut TreeState, b: &mut TreeState) {
    assert!(tick(b, &B_COSTS, 100_000));
    assert!(tick(a, &A_COSTS, 101_000));
    assert!(
        looped(a, b),
        "precondition: the two are each other's parent"
    );
}

/// As `form_loop`, except n02 follows n05 over its live link first, so n05
/// holds n02 below itself and has no other candidate.
fn form_loop_with_n02_below_n05(a: &mut TreeState, b: &mut TreeState) {
    assert!(tick(b, &B_COSTS, 100_000));
    b.update_peer(
        ParentDeclaration::new(make_node_addr(2), make_node_addr(5), 2, 1001),
        make_coords(&[2, 5, 4, 1]),
    );
    assert!(tick(a, &A_COSTS, 101_000));
    assert!(
        looped(a, b),
        "precondition: the two are each other's parent"
    );
}

fn abandon(state: &mut TreeState, costs: &[(u8, f64)], now_ms: u64) -> bool {
    state
        .abandon_unconfirmed(&make_costs(costs), &BTreeSet::new(), 3000, now_ms)
        .is_some()
}

#[test]
fn a_parent_change_leaves_the_new_parent_unconfirmed_until_a_later_frame() {
    let (mut a, mut b) = silent_link_pair(0);
    form_loop(&mut a, &mut b);
    assert_eq!(a.unconfirmed_parent(), Some((make_node_addr(5), 101_000)));

    // A frame no later than the switch is the stale view itself.
    a.heard_from(&make_node_addr(5), 101_000);
    assert!(a.unconfirmed_parent().is_some());
    // A frame from another peer confirms nothing.
    a.heard_from(&make_node_addr(1), 102_000);
    assert!(a.unconfirmed_parent().is_some());

    a.heard_from(&make_node_addr(5), 101_001);
    assert_eq!(a.unconfirmed_parent(), None);
}

#[test]
fn an_unconfirmed_parent_is_dropped_for_another_candidate_at_the_deadline() {
    let (mut a, mut b) = silent_link_pair(0);
    form_loop(&mut a, &mut b);

    assert!(abandon(&mut a, &A_COSTS, 116_000));
    assert_eq!(parent_of(&a), make_node_addr(1));
    assert!(a.is_shunned(&make_node_addr(5)));
    assert!(!a.my_coords().contains(&make_node_addr(5)));
    // The replacement must itself be heard from.
    assert_eq!(a.unconfirmed_parent(), Some((make_node_addr(1), 116_000)));

    assert!(abandon(&mut b, &B_COSTS, 115_000));
    assert_eq!(parent_of(&b), make_node_addr(2));
    assert!(!looped(&a, &b));
}

#[test]
fn an_unconfirmed_parent_with_no_other_candidate_is_kept() {
    let (mut a, mut b) = silent_link_pair(0);
    form_loop_with_n02_below_n05(&mut a, &mut b);
    let seq = b.my_declaration().sequence();

    assert!(!abandon(&mut b, &B_COSTS, 115_000));
    assert_eq!(parent_of(&b), make_node_addr(4));
    assert_eq!(b.my_declaration().sequence(), seq);
    assert!(!b.is_root());
    assert!(!b.is_shunned(&make_node_addr(4)));
    assert_eq!(b.unconfirmed_parent(), Some((make_node_addr(4), 100_000)));
}

#[test]
fn an_unconfirmed_parent_is_kept_when_the_only_other_peers_were_dropped_before() {
    let (mut a, mut b) = silent_link_pair(0);
    form_loop(&mut a, &mut b);
    assert!(abandon(&mut a, &A_COSTS, 116_000));
    assert_eq!(parent_of(&a), make_node_addr(1));

    // n01 goes silent too: n05 is the only other peer, and nothing has been
    // heard from it since it was dropped, so moving back gains nothing.
    assert!(!abandon(&mut a, &A_COSTS, 131_000));
    assert_eq!(parent_of(&a), make_node_addr(1));
}

#[test]
fn a_silent_parent_is_dropped_for_a_peer_on_its_root_though_a_child_names_a_smaller_one() {
    // Node 5 is under node 2, with node 3 on the same root. Its child 7 may
    // still name root 0, lost since, by a path through node 5.
    for child in [false, true] {
        let mut tree = make_tree_state(5, &[5]);
        add_peer(&mut tree, 2, &[2, 1]);
        add_peer(&mut tree, 3, &[3, 1]);
        assert!(tick(&mut tree, &[], 1_000));
        assert_eq!(
            tree.unconfirmed_parent(),
            Some((make_node_addr(2), 1_000)),
            "precondition: node 2 is the parent and has sent nothing since"
        );
        if child {
            add_peer(&mut tree, 7, &[7, 5, 9, 0]);
        }

        assert!(
            abandon(&mut tree, &[], 16_000),
            "defect: child {child}: the silent parent was kept beside a peer on its root"
        );
        assert_eq!(parent_of(&tree), make_node_addr(3));
    }
}

#[test]
fn a_silent_parent_alone_on_the_smallest_root_is_dropped_for_a_peer_on_a_larger_one() {
    let mut tree = make_tree_state(5, &[5]);
    add_peer(&mut tree, 2, &[2, 0]);
    add_peer(&mut tree, 3, &[3, 1]);
    assert!(tick(&mut tree, &[], 1_000));
    assert_eq!(
        tree.unconfirmed_parent(),
        Some((make_node_addr(2), 1_000)),
        "precondition: node 2 is the parent and has sent nothing since"
    );

    assert!(
        abandon(&mut tree, &[], 16_000),
        "the silent parent's own root counted, so no other peer could replace it"
    );
    assert_eq!(parent_of(&tree), make_node_addr(3));
    assert_eq!(*tree.root(), make_node_addr(1));
}

#[test]
fn a_parent_heard_from_before_the_deadline_is_never_dropped() {
    let (mut a, mut b) = silent_link_pair(0);
    form_loop(&mut a, &mut b);
    a.heard_from(&make_node_addr(5), 105_000);

    assert!(!abandon(&mut a, &A_COSTS, 116_000));
    assert!(!abandon(&mut a, &A_COSTS, 200_000));
    assert_eq!(parent_of(&a), make_node_addr(5));
    assert!(!a.is_shunned(&make_node_addr(5)));
}

#[test]
fn the_undo_is_taken_under_an_active_hold_down() {
    let (mut a, mut b) = silent_link_pair(30);
    form_loop(&mut a, &mut b);
    assert!(
        a.is_switch_suppressed(116_000),
        "precondition: hold-down active"
    );

    assert!(abandon(&mut a, &A_COSTS, 116_000));
    assert_eq!(parent_of(&a), make_node_addr(1));
}

#[test]
fn an_abandoned_parent_is_not_taken_back_at_later_evaluations_while_silent() {
    for hold_down in [0, 5, 30] {
        // Both nodes hold another candidate.
        let (mut a, mut b) = silent_link_pair(hold_down);
        form_loop(&mut a, &mut b);
        assert!(abandon(&mut b, &B_COSTS, 115_000));
        assert!(abandon(&mut a, &A_COSTS, 116_000));
        for t in (117_000u64..=200_000).step_by(1000) {
            assert!(
                !tick(&mut b, &B_COSTS, t),
                "hold-down {hold_down}: n05 switched at {t} ms"
            );
            assert!(
                !tick(&mut a, &A_COSTS, t),
                "hold-down {hold_down}: n04 switched at {t} ms"
            );
            assert!(
                !looped(&a, &b),
                "hold-down {hold_down}: loop re-formed at {t} ms"
            );
        }

        // n05 has no other candidate and keeps n04; n04 moves to n01.
        let (mut a, mut b) = silent_link_pair(hold_down);
        form_loop_with_n02_below_n05(&mut a, &mut b);
        assert!(!abandon(&mut b, &B_COSTS, 115_000));
        assert!(abandon(&mut a, &A_COSTS, 116_000));
        for t in (117_000u64..=200_000).step_by(1000) {
            tick(&mut a, &A_COSTS, t);
            tick(&mut b, &B_COSTS, t);
            assert_eq!(
                parent_of(&a),
                make_node_addr(1),
                "hold-down {hold_down}: n04 left n01 at {t} ms"
            );
            assert!(
                !looped(&a, &b),
                "hold-down {hold_down}: loop re-formed at {t} ms"
            );
        }
    }
}

#[test]
fn an_abandoned_parent_competes_again_once_heard_from() {
    let (mut a, mut b) = silent_link_pair(0);
    form_loop(&mut a, &mut b);
    assert!(abandon(&mut a, &A_COSTS, 116_000));

    // A frame no later than the switch to it, the stale view itself, does
    // not lift it.
    a.heard_from(&make_node_addr(5), 101_000);
    assert!(a.is_shunned(&make_node_addr(5)));
    assert!(!tick(&mut a, &A_COSTS, 117_000));

    a.heard_from(&make_node_addr(5), 117_500);
    assert!(!a.is_shunned(&make_node_addr(5)));
    assert!(tick(&mut a, &A_COSTS, 118_000));
    assert_eq!(parent_of(&a), make_node_addr(5));
}

#[test]
fn a_removed_peer_leaves_no_confirmation_state_behind() {
    let (mut a, mut b) = silent_link_pair(0);
    form_loop(&mut a, &mut b);
    assert!(abandon(&mut a, &A_COSTS, 116_000));
    a.remove_peer(&make_node_addr(5));
    assert!(!a.is_shunned(&make_node_addr(5)));
    a.remove_peer(&make_node_addr(1));
    assert_eq!(a.unconfirmed_parent(), None);
    assert_eq!(a.awaiting_frames().count(), 0);
}

#[test]
fn a_node_whose_only_remaining_peer_is_abandoned_takes_it_rather_than_becoming_root() {
    let (mut a, mut b) = silent_link_pair(0);
    form_loop(&mut a, &mut b);
    assert!(abandon(&mut a, &A_COSTS, 116_000));
    assert!(a.is_shunned(&make_node_addr(5)));

    a.remove_peer(&make_node_addr(1));
    assert!(a.handle_parent_lost(&make_costs(&[(5, 1.0)]), 3000, 120_000));
    assert!(!a.is_root(), "became root while holding an eligible peer");
    assert_eq!(parent_of(&a), make_node_addr(5));
    assert!(!a.is_shunned(&make_node_addr(5)));
}

#[test]
fn the_tree_announce_mtu_warning_is_given_once_per_peering_and_again_after_the_peer_is_removed() {
    let mut state = make_tree_state(0, &[0]);
    let peer = make_node_addr(1);
    let other = make_node_addr(2);

    assert!(state.warn_mtu(&peer), "first refusal for a peering warns");
    assert!(!state.warn_mtu(&peer), "a retry does not warn again");
    assert!(state.warn_mtu(&other), "another peer warns on its own");

    state.remove_peer(&peer);
    assert!(state.warn_mtu(&peer), "a new peering warns again");
    assert!(!state.warn_mtu(&other));
}
