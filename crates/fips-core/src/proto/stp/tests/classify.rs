//! `Stp::classify_announce` tests for an announce from our current parent.
//!
//! Each test builds a `TreeState` for node X (address 5) under parent P
//! (address 4), stores P's new declaration the way the announce path does
//! (`update_peer` first, no `recompute_coords`), then classifies the announce.
//! Costs are cold-start (empty map, every link 1.0), and no peer is skipped
//! except in the last test, which covers recovery with the caller's skip set.

use alloc::collections::{BTreeMap, BTreeSet};

use super::util::{add_peer, make_coords, make_node_addr, make_tree_state};
use crate::identity::NodeAddr;
use crate::proto::stp::{ParentDeclaration, ParentEval, Stp, TreeDecision, TreeState};
use alloc::vec;
use alloc::vec::Vec;

const X: u8 = 5;
const P: u8 = 4;

/// X under P, with each `(addr, path)` added as a peer at sequence 1.
///
/// `hold_down_secs` is set before the parent switch so the hold-down timer is
/// armed by it.
fn under_parent(p_path: &[u8], others: &[(u8, &[u8])], hold_down_secs: u64) -> TreeState {
    let mut tree = make_tree_state(X, &[X]);
    tree.set_hold_down(hold_down_secs);
    add_peer(&mut tree, P, p_path);
    for &(addr, path) in others {
        add_peer(&mut tree, addr, path);
    }
    tree.set_parent(make_node_addr(P), 2, 1000, 1000);
    tree.recompute_coords();
    let mut expected = vec![X];
    expected.extend_from_slice(p_path);
    let path: Vec<NodeAddr> = tree.my_coords().node_addrs().copied().collect();
    let want: Vec<NodeAddr> = expected.iter().map(|&a| make_node_addr(a)).collect();
    assert_eq!(path, want);
    assert_eq!(tree.root(), make_coords(p_path).root_id());
    tree
}

/// Store P's announce that it is now its own root, at sequence 2.
fn parent_self_roots(tree: &mut TreeState) {
    let stored = tree.update_peer(
        ParentDeclaration::self_root(make_node_addr(P), 2, 2000),
        make_coords(&[P]),
    );
    assert!(
        stored,
        "P's self-root announce must be fresher than its first"
    );
}

/// Store P's announce that it now has `parent` and ancestry `path`, at sequence 2.
fn parent_reannounces(tree: &mut TreeState, parent: u8, path: &[u8]) {
    let stored = tree.update_peer(
        ParentDeclaration::new(make_node_addr(P), make_node_addr(parent), 2, 2000),
        make_coords(path),
    );
    assert!(stored, "P's re-announce must be fresher than its first");
}

fn evaluate(tree: &TreeState) -> ParentEval {
    tree.evaluate_parent(&BTreeMap::new(), &BTreeSet::new())
}

fn classify(tree: &TreeState, switch_suppressed: bool) -> TreeDecision {
    Stp::classify_announce(
        tree,
        make_node_addr(P),
        &BTreeMap::new(),
        &BTreeSet::new(),
        switch_suppressed,
    )
}

fn assert_switch(decision: TreeDecision, to: NodeAddr, seq: u64) {
    assert!(
        matches!(
            decision,
            TreeDecision::Switch { new_parent, new_seq } if new_parent == to && new_seq == seq
        ),
        "expected Switch to {to:?} at seq {seq}"
    );
}

fn assert_ancestry_update(decision: TreeDecision, seq: u64) {
    assert!(
        matches!(
            decision,
            TreeDecision::AncestryUpdate { parent, new_seq }
                if parent == make_node_addr(P) && new_seq == seq
        ),
        "expected AncestryUpdate from P at seq {seq}"
    );
}

#[test]
fn parent_moving_to_worse_root_switches_to_peer_still_on_better_root() {
    let q = make_node_addr(2);
    let mut tree = under_parent(&[P, 1], &[(2, &[2, 1])], 0);
    parent_self_roots(&mut tree);

    assert!(matches!(evaluate(&tree), ParentEval::Mandatory(p) if p == q));
    assert_switch(classify(&tree, false), q, 3);
}

#[test]
fn parent_moving_to_worse_root_switches_even_while_hold_down_is_active() {
    let q = make_node_addr(2);
    let mut tree = under_parent(&[P, 1], &[(2, &[2, 1])], 30);
    assert!(tree.is_switch_suppressed(1500), "hold-down must be engaged");
    parent_self_roots(&mut tree);

    assert_switch(classify(&tree, true), q, 3);
}

#[test]
fn parent_ancestry_change_with_no_better_root_yields_ancestry_update() {
    let mut tree = under_parent(&[P, 1], &[(2, &[2, 6, 7, 1])], 0);
    parent_reannounces(&mut tree, 3, &[P, 3, 1]);

    assert!(matches!(evaluate(&tree), ParentEval::None));
    assert_ancestry_update(classify(&tree, false), 3);
}

#[test]
fn parent_moving_to_worse_root_with_no_better_root_visible_yields_ancestry_update() {
    let mut tree = under_parent(&[P, 1], &[], 0);
    parent_self_roots(&mut tree);

    assert!(matches!(evaluate(&tree), ParentEval::None));
    assert_ancestry_update(classify(&tree, false), 3);
}

#[test]
fn parent_moving_to_better_root_yields_ancestry_update() {
    let mut tree = under_parent(&[P, 1], &[(2, &[2, 1])], 0);
    parent_reannounces(&mut tree, 0, &[P, 0]);

    assert!(matches!(evaluate(&tree), ParentEval::None));
    assert_ancestry_update(classify(&tree, false), 3);
}

#[test]
fn parent_moving_to_worse_root_does_not_switch_to_sibling_reached_through_parent() {
    // Q's stored path runs through P, so it is stale once P has moved: Q will
    // follow P and announce, and X re-evaluates then.
    let mut tree = under_parent(&[P, 1], &[(3, &[3, P, 1])], 0);
    parent_self_roots(&mut tree);

    assert!(matches!(evaluate(&tree), ParentEval::None));
    assert_ancestry_update(classify(&tree, false), 3);
}

#[test]
fn parent_moving_to_worse_root_follows_parent_when_best_candidate_is_reached_through_parent() {
    // W is on the better root by a path that avoids P, but the stale Q is the
    // best candidate, so X follows P now and picks W when Q's update arrives.
    let mut tree = under_parent(&[P, 1], &[(3, &[3, P, 1]), (2, &[2, 6, 7, 1])], 0);
    parent_self_roots(&mut tree);

    assert!(matches!(evaluate(&tree), ParentEval::None));
    assert_ancestry_update(classify(&tree, false), 3);
}

#[test]
fn parent_ancestry_change_on_same_root_leaves_better_peer_to_the_hold_down_veto() {
    // Q is a same-root improvement, so the switch stays discretionary and the
    // engaged hold-down keeps X on P.
    let q = make_node_addr(2);
    let mut tree = under_parent(&[P, 6, 7, 1], &[(2, &[2, 1])], 30);
    assert!(tree.is_switch_suppressed(1500), "hold-down must be engaged");
    parent_reannounces(&mut tree, 8, &[P, 8, 7, 1]);

    assert!(matches!(evaluate(&tree), ParentEval::Discretionary(p) if p == q));
    assert_ancestry_update(classify(&tree, true), 3);
}

/// Apply P's announce the way the announce handler does: classify it with the
/// veto verdict the shell reads at `now_ms`, then drive a `Switch` or a
/// `LoopDrop` (parent-loss recovery). Fails on any other decision, since P's
/// ancestry now contains X and X must stop declaring P.
fn drive_announce(tree: &mut TreeState, now_ms: u64) {
    let suppressed = tree.is_switch_suppressed(now_ms);
    match classify(tree, suppressed) {
        TreeDecision::Switch {
            new_parent,
            new_seq,
        } => {
            tree.set_parent(new_parent, new_seq, 3000, now_ms);
            tree.recompute_coords();
        }
        TreeDecision::LoopDrop => {
            assert!(
                tree.recover(&BTreeMap::new(), &BTreeSet::new(), 3000, now_ms)
                    .changed
            );
        }
        _ => panic!("expected Switch or LoopDrop for an announce whose ancestry contains us"),
    }
}

#[test]
fn loop_drop_takes_a_loop_free_candidate_on_the_same_root_while_hold_down_is_active() {
    // P now declares X as its parent, so P's ancestry contains X. Q reaches the
    // same root loop-free. `recover` documents that the node becomes root only
    // when no alternative parent is available.
    let q = make_node_addr(2);
    let mut tree = under_parent(&[P, 1], &[(2, &[2, 1])], 30);
    assert!(tree.is_switch_suppressed(1500), "hold-down must be engaged");
    parent_reannounces(&mut tree, X, &[P, X, 9, 1]);

    drive_announce(&mut tree, 1500);

    assert!(
        !tree.is_root(),
        "defect: loop drop declared root although Q is a loop-free candidate"
    );
    assert_eq!(
        *tree.my_declaration().parent_id(),
        q,
        "defect: loop drop did not take the loop-free candidate Q"
    );
}

#[test]
fn loop_drop_takes_a_loop_free_candidate_that_does_not_clear_the_hysteresis_margin() {
    // No veto. Q's effective depth (3 + 1.0) equals the looping P's (3 + 1.0),
    // so the discretionary margin is not met, yet P can no longer be a parent.
    let q = make_node_addr(2);
    let mut tree = under_parent(&[P, 1], &[(2, &[2, 8, 7, 1])], 0);
    tree.set_parent_hysteresis(0.2);
    parent_reannounces(&mut tree, X, &[P, X, 9, 1]);

    drive_announce(&mut tree, 1500);

    assert!(
        !tree.is_root(),
        "defect: loop drop declared root although Q is a loop-free candidate"
    );
    assert_eq!(
        *tree.my_declaration().parent_id(),
        q,
        "defect: loop drop did not take the loop-free candidate Q"
    );
}

// ===== A path that contains this node offers no root =====
//
// C is a peer whose stored path runs through X, as a child's does. It can
// name a root that no other peer reaches.

#[test]
fn a_parent_that_loops_on_a_smaller_root_leaves_the_node_under_a_peer_on_a_larger_one() {
    let q = make_node_addr(2);
    for hold_down in [0, 30] {
        let mut tree = under_parent(&[P, 0], &[(2, &[2, 1])], hold_down);
        parent_reannounces(&mut tree, X, &[P, X, 9, 0]);

        drive_announce(&mut tree, 1500);

        assert!(
            !tree.is_root(),
            "defect: the node made itself root beside a peer that offers root 1"
        );
        assert_eq!(*tree.my_declaration().parent_id(), q);
        assert_eq!(tree.root(), &make_node_addr(1));
    }
}

#[test]
fn a_root_beside_a_looping_path_to_a_smaller_root_takes_the_peer_that_offers_one() {
    let q = make_node_addr(2);
    let mut tree = make_tree_state(X, &[X]);
    add_peer(&mut tree, 7, &[7, X, 9, 0]);
    add_peer(&mut tree, 2, &[2, 1]);

    let none = BTreeSet::new();
    for suppressed in [false, true] {
        let periodic = Stp::classify_periodic(&tree, &BTreeMap::new(), &none, suppressed);
        assert!(
            matches!(periodic, TreeDecision::Switch { new_parent, .. } if new_parent == q),
            "defect: the periodic check left the node root beside a peer that offers root 1"
        );
    }
    let announce = Stp::classify_announce(&tree, q, &BTreeMap::new(), &none, false);
    assert!(matches!(announce, TreeDecision::Switch { new_parent, .. } if new_parent == q));
}

#[test]
fn parent_loss_takes_a_peer_on_a_larger_root_while_a_child_still_names_the_lost_one() {
    // Root 0 is gone with P, and node 2 has moved to root 1. A child, or a
    // child's child that is also a direct peer, has not heard yet.
    let below: [(u8, &[u8]); 2] = [(7, &[7, X, P, 0]), (8, &[8, 7, X, P, 0])];
    for (peer, path) in below {
        let mut tree = under_parent(&[P, 0], &[(peer, path), (2, &[2, 1])], 30);
        tree.remove_peer(&make_node_addr(P));

        assert!(tree.handle_parent_lost(&BTreeMap::new(), 3000, 1500));

        assert!(
            !tree.is_root(),
            "defect: the lost root node {peer} still names kept the node from the root node 2 offers"
        );
        assert_eq!(*tree.my_declaration().parent_id(), make_node_addr(2));
    }
}

#[test]
fn parent_loss_with_only_children_left_makes_the_node_root() {
    let mut tree = under_parent(&[P, 0], &[(7, &[7, X, P, 0]), (8, &[8, 7, X, P, 0])], 0);
    tree.remove_peer(&make_node_addr(P));

    assert!(tree.handle_parent_lost(&BTreeMap::new(), 3000, 1500));
    assert!(tree.is_root());

    let none = BTreeSet::new();
    assert!(matches!(
        Stp::classify_periodic(&tree, &BTreeMap::new(), &none, false),
        TreeDecision::PeriodicRebroadcast
    ));
}

#[test]
fn a_peer_on_the_root_a_child_names_is_taken_before_a_peer_on_a_larger_root() {
    // Same root as the looping path, and a smaller root than the other peer.
    let mut tree = make_tree_state(X, &[X]);
    add_peer(&mut tree, 7, &[7, X, 9, 0]);
    add_peer(&mut tree, 2, &[2, 1]);
    add_peer(&mut tree, 3, &[3, 8, 6, 0]);

    assert!(matches!(evaluate(&tree), ParentEval::Mandatory(p) if p == make_node_addr(3)));
}

#[test]
fn a_looping_path_does_not_draw_the_node_to_a_root_larger_than_itself() {
    let mut tree = make_tree_state(X, &[X]);
    add_peer(&mut tree, 7, &[7, X, 9, 0]);
    add_peer(&mut tree, 8, &[8, 6]);

    assert!(matches!(evaluate(&tree), ParentEval::None));
}

#[test]
fn a_parent_moving_to_a_larger_root_than_the_node_makes_it_root_while_a_child_names_a_smaller_one()
{
    let mut tree = make_tree_state(X, &[X]);
    add_peer(&mut tree, 9, &[9, 1]);
    tree.set_parent(make_node_addr(9), 2, 1000, 1000);
    tree.recompute_coords();
    add_peer(&mut tree, 7, &[7, X, 9, 0]);
    tree.update_peer(
        ParentDeclaration::new(make_node_addr(9), make_node_addr(6), 2, 2000),
        make_coords(&[9, 6]),
    );

    let decision = Stp::classify_announce(
        &tree,
        make_node_addr(9),
        &BTreeMap::new(),
        &BTreeSet::new(),
        false,
    );
    let TreeDecision::AncestryUpdate { parent, new_seq } = decision else {
        panic!("precondition: the parent's move is an ancestry update");
    };
    tree.set_parent(parent, new_seq, 3000, 3000);
    tree.recompute_coords();
    assert!(tree.is_root());
}

#[test]
fn loop_drop_with_only_candidates_reached_through_this_node_still_becomes_root() {
    // R's stored path runs through X, so it is no candidate: with P looping
    // there is no parent left and X must fall back to root.
    let mut tree = under_parent(&[P, 1], &[(3, &[3, X, P, 1])], 0);
    parent_reannounces(&mut tree, X, &[P, X, 9, 1]);

    assert!(matches!(evaluate(&tree), ParentEval::None));
    assert!(
        matches!(classify(&tree, false), TreeDecision::LoopDrop),
        "expected LoopDrop when no loop-free candidate exists"
    );
    drive_announce(&mut tree, 1500);

    assert!(
        tree.is_root(),
        "a loop drop with no loop-free candidate must leave X root"
    );
    assert_eq!(tree.root(), &make_node_addr(X));
}

/// N (address 2) reaches root 1 loop-free, but is in the caller's skip set as
/// a non-transit peer. P's announce runs back through X, so X drops P; the
/// recovery that follows, given the same skip set, must not adopt N, and a
/// periodic evaluation with that set must not leave X under N.
#[test]
fn recover_after_a_loop_drop_does_not_adopt_a_peer_in_the_skip_set() {
    let n = make_node_addr(2);
    let mut tree = under_parent(&[P, 1], &[(2, &[2, 1])], 30);
    parent_reannounces(&mut tree, X, &[P, X, 9, 1]);
    let skip: BTreeSet<NodeAddr> = [n].into_iter().collect();
    let suppressed = tree.is_switch_suppressed(1500);
    assert!(
        suppressed,
        "precondition: the hold-down armed at 1000 ms is active"
    );
    let decision = Stp::classify_announce(
        &tree,
        make_node_addr(P),
        &BTreeMap::new(),
        &skip,
        suppressed,
    );
    assert!(
        matches!(decision, TreeDecision::LoopDrop),
        "precondition: classifying with the skip set gives LoopDrop"
    );

    assert!(tree.recover(&BTreeMap::new(), &skip, 3000, 1500).changed);
    assert_ne!(
        *tree.my_declaration().parent_id(),
        n,
        "defect: recover adopted a peer in the skip set as parent"
    );

    let periodic = Stp::classify_periodic(
        &tree,
        &BTreeMap::new(),
        &skip,
        tree.is_switch_suppressed(1500),
    );
    let parent_after = match periodic {
        TreeDecision::Switch { new_parent, .. } => new_parent,
        TreeDecision::SelfRoot => make_node_addr(X),
        _ => *tree.my_declaration().parent_id(),
    };
    assert_ne!(
        parent_after, n,
        "defect: a periodic evaluation with the skip set leaves X under N"
    );
}
