//! Children that give this node's own filter back: what is concluded, and
//! what is merged for them.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use super::super::limits::{
    CONFIRM_AFTER_MS, CONFIRM_FOR_MS, DOUBT_MS, LIMIT_SPARE_BITS, PAUSE_ADDED_BITS, PAUSE_GAP_MS,
    PAUSE_LONGEST_MS, PAUSE_MS, UNSEEN_MS,
};
use super::super::{ACCEPT_FPR_CAP, Around, BloomFilter, BloomState, ChildView, Standing, Turn};
use crate::identity::NodeAddr;

/// The address numbered `i` of the group `tag`.
fn at(tag: u8, i: u16) -> NodeAddr {
    let mut bytes = [tag; 16];
    bytes[1..3].copy_from_slice(&i.to_le_bytes());
    NodeAddr::from_bytes(bytes)
}

/// A filter of `heads` and of the first `count` addresses of the group `tag`.
fn region(tag: u8, count: u16, heads: &[NodeAddr]) -> BloomFilter {
    let mut filter = BloomFilter::new();
    (0..count).for_each(|i| filter.insert(&at(tag, i)));
    heads.iter().for_each(|head| filter.insert(head));
    filter
}

fn both(a: &BloomFilter, b: &BloomFilter) -> BloomFilter {
    a.union(b).unwrap()
}

/// A node, its tree neighbours and what they last sent it.
struct Rig {
    state: BloomState,
    us: NodeAddr,
    ancestors: Vec<NodeAddr>,
    children: Vec<NodeAddr>,
    latest: BTreeMap<NodeAddr, BloomFilter>,
    now: u64,
    turns: Vec<Turn>,
}

fn around<'a>(
    ancestors: &[NodeAddr],
    children: &[NodeAddr],
    latest: &'a BTreeMap<NodeAddr, BloomFilter>,
) -> Around<'a> {
    Around {
        parent: ancestors.first().copied(),
        ancestors: ancestors.to_vec(),
        children: children.to_vec(),
        filters: latest
            .iter()
            .map(|(peer, filter)| (*peer, filter))
            .collect(),
    }
}

impl Rig {
    /// A node under `ancestors`, its parent first, with `children`.
    fn new(ancestors: &[NodeAddr], children: &[NodeAddr]) -> Self {
        let us = at(0xEE, 0);
        Self {
            state: BloomState::new(us),
            us,
            ancestors: ancestors.to_vec(),
            children: children.to_vec(),
            latest: BTreeMap::new(),
            now: 1_000_000,
            turns: Vec::new(),
        }
    }

    /// `from` announces `filter`. Whether it was judged a return.
    fn hear(&mut self, from: NodeAddr, filter: &BloomFilter) -> bool {
        let replaced = self.latest.insert(from, filter.clone());
        if !self.children.contains(&from) {
            return false;
        }
        let (returned, turn) = self
            .state
            .judge_announce(&from, filter, replaced, self.now, || {
                around(&self.ancestors, &self.children, &self.latest)
            });
        self.turns.extend(turn);
        returned.is_some()
    }

    /// One second passes and the node ticks. Whether a pause ended.
    fn second(&mut self) -> bool {
        self.now += 1_000;
        let around = around(&self.ancestors, &self.children, &self.latest);
        let (turns, ended) = self.state.judge_children(&around, ACCEPT_FPR_CAP, self.now);
        self.turns.extend(turns);
        ended
    }

    fn seconds(&mut self, n: u64) {
        (0..n).for_each(|_| {
            self.second();
        });
    }

    /// What is merged for the peer `from`.
    fn merged(&self, from: &NodeAddr) -> BloomFilter {
        let latest = &self.latest[from];
        if !self.children.contains(from) {
            return latest.clone();
        }
        match self.state.child_view(from) {
            ChildView::Latest => latest.clone(),
            ChildView::Kept(kept) => kept.clone(),
            ChildView::Alone => region(0, 0, &[*from]),
            ChildView::Nothing => BloomFilter::new(),
        }
    }

    /// The filter this node sends `to` now, recorded as sent.
    fn send(&mut self, to: NodeAddr) -> BloomFilter {
        let filters = self.latest.keys().map(|p| (*p, self.merged(p))).collect();
        let filter = self.state.compute_outgoing_filter(&to, &filters);
        self.state.record_sent_filter(to, filter.clone());
        filter
    }

    /// `child` says again that we are its parent.
    fn repeat(&mut self, child: NodeAddr) {
        self.state.note_declared(&child, true, true, true, self.now);
    }

    fn standing(&self, child: &NodeAddr) -> Option<Standing> {
        self.state.child_standing(child)
    }
}

const ROOT: u8 = 0xA0;
const KID: u8 = 0xB0;

/// A node under one parent, the root, with 800 entries on that side, and
/// `kids` children of 20 entries each; everyone was sent a filter.
fn settled(kids: u16) -> (Rig, NodeAddr, Vec<NodeAddr>) {
    let root = at(ROOT, 0);
    let children: Vec<NodeAddr> = (0..kids).map(|i| at(KID, i)).collect();
    let mut rig = Rig::new(&[root], &children);
    rig.hear(root, &region(0x01, 800, &[root]));
    for (i, child) in children.iter().enumerate() {
        rig.hear(*child, &region(0x10 + i as u8, 20, &[*child]));
    }
    for child in &children {
        rig.send(*child);
    }
    rig.send(root);
    rig.second();
    assert!(rig.turns.is_empty(), "setup: no child is doubted");
    (rig, root, children)
}

#[test]
fn a_return_is_a_filter_that_claims_our_ancestors_although_our_many_children_are_not_in_it() {
    let (mut rig, root, kids) = settled(6);
    let theirs = both(&region(0x01, 800, &[root]), &region(0x10, 20, &[kids[0]]));
    assert!(!theirs.contains(&rig.us), "setup: this node is not claimed");
    assert!(rig.hear(kids[0], &theirs));
}

#[test]
fn a_return_is_a_filter_that_claims_our_side_although_our_ancestors_are_not_in_it() {
    let far = [at(ROOT, 0), at(ROOT, 1), at(ROOT, 2), at(ROOT, 3)];
    let kids = [at(KID, 0), at(KID, 1)];
    let mut rig = Rig::new(&far, &kids);
    rig.hear(far[0], &region(0x01, 800, &far));
    rig.hear(kids[0], &region(0x10, 20, &[kids[0]]));
    rig.hear(kids[1], &region(0x11, 20, &[kids[1]]));
    rig.send(kids[0]);
    let us = rig.us;
    assert!(rig.hear(kids[0], &region(0x01, 800, &[us, kids[1]])));
}

#[test]
fn a_child_that_is_elsewhere_is_not_one_of_our_side() {
    let (parent, child, gone) = (at(ROOT, 0), at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[parent], &[child, gone]);
    let us = rig.us;
    // `gone` hangs below our parent by now and gives our filter back.
    rig.hear(parent, &region(0x01, 800, &[parent, gone]));
    let back = both(&rig.send(gone), &region(0, 0, &[gone]));
    assert!(rig.hear(gone, &back));
    rig.seconds(DOUBT_MS / 1000);
    assert_eq!(rig.standing(&gone), Some(Standing::Elsewhere), "setup");

    let sent = rig.send(child);
    assert!(sent.contains(&us) && sent.contains(&gone), "setup");
    // This return claims us and not `gone`, nor our parent. Of us and `gone`
    // that would not be most.
    let old = region(0x01, 800, &[us, child]);
    assert!(!old.contains(&gone) && !old.contains(&parent), "setup");
    assert!(rig.hear(child, &old));
}

#[test]
fn a_filter_that_holds_five_sixths_of_what_we_sent_and_claims_our_ancestors_is_a_return() {
    // What went round lacks a branch of the mesh, such as our own.
    let (mut rig, root, kids) = settled(3);
    let back = both(&region(0x01, 660, &[root]), &region(0x10, 20, &[kids[0]]));
    let sent = rig.state.last_sent_filter(&kids[0]).unwrap();
    let overlap = back.overlap(sent).unwrap();
    assert!((0.82..0.88).contains(&overlap), "setup: {overlap}");
    assert!(!back.echoes(sent, 0.8), "setup: far from the whole of it");
    assert!(rig.hear(kids[0], &back));
    // It is not merged as the child's own.
    assert!(!rig.merged(&kids[0]).contains(&root));
}

#[test]
fn a_region_that_moved_below_a_child_is_no_return_and_is_merged_at_once() {
    let (mut rig, root, kids) = settled(3);
    let moved = both(&region(0x01, 750, &[]), &region(0x10, 20, &[kids[0]]));
    assert!(!moved.contains(&root) && !moved.contains(&rig.us), "setup");
    assert!(!rig.hear(kids[0], &moved));
    assert_eq!(rig.merged(&kids[0]), moved);
}

/// About one filter of 1,000 entries in 50 holds a given address by chance. For
/// a node with one child, a moved region that holds this node's is a return.
#[test]
fn a_moved_region_that_claims_us_by_chance_is_merged_after_one_doubt_and_one_pause() {
    let (mut rig, root, kids) = settled(1);
    let us = rig.us;
    let moved = both(&region(0x01, 750, &[us]), &region(0x10, 20, &[kids[0]]));
    assert!(rig.hear(kids[0], &moved));
    assert_ne!(rig.merged(&kids[0]), moved);
    // The region is no longer on our parent's side.
    let mut rest = BloomFilter::new();
    (750..800).for_each(|i| rest.insert(&at(0x01, i)));
    rest.insert(&root);
    rig.hear(root, &rest);
    rig.seconds((DOUBT_MS + PAUSE_MS) / 1000);
    for _ in 0..600 {
        assert_eq!(rig.merged(&kids[0]), moved);
        assert!(!rig.second(), "no further pause");
    }
}

#[test]
fn a_filter_that_claims_our_side_but_holds_little_of_what_we_sent_is_no_return() {
    let (mut rig, root, kids) = settled(3);
    let us = rig.us;
    let filter = region(0x01, 250, &[root, us, kids[0], kids[1], kids[2]]);
    assert!(!rig.hear(kids[0], &filter));
    assert_eq!(rig.merged(&kids[0]), filter);
}

#[test]
fn a_child_that_holds_most_of_the_mesh_is_merged_whole_and_never_doubted() {
    let (root, child, other) = (at(ROOT, 0), at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[root], &[child, other]);
    rig.hear(root, &region(0x01, 150, &[root]));
    rig.hear(other, &region(0x02, 50, &[other]));
    for i in 0..60 {
        // 800 of 1,000 entries, one replaced each second.
        let mut filter = region(0x03, 800, &[child]);
        filter.insert(&at(0x04, i));
        rig.hear(child, &filter);
        rig.send(child);
        rig.send(root);
        rig.second();
        assert_eq!(rig.merged(&child), filter);
    }
    assert_eq!(rig.turns, []);
}

#[test]
fn a_wrong_child_is_taken_for_elsewhere_once_another_peer_claimed_it_for_ten_seconds() {
    let (mut rig, _, kids) = settled(3);
    let back = both(&rig.send(kids[0]), &region(0x10, 20, &[kids[0]]));
    // The child now hangs below kids[1].
    rig.hear(kids[1], &region(0x11, 20, &[kids[1], kids[0]]));
    rig.hear(kids[0], &back);
    rig.seconds(DOUBT_MS / 1000 - 1);
    assert_eq!(rig.standing(&kids[0]), Some(Standing::Doubted));
    rig.second();
    assert_eq!(rig.standing(&kids[0]), Some(Standing::Elsewhere));
    assert_eq!(rig.merged(&kids[0]), BloomFilter::new());
}

#[test]
fn a_peer_with_a_false_declaration_whose_first_filter_is_a_return_is_merged_for_20_s_at_most() {
    let (mut rig, root, kids) = settled(2);
    let wrong = at(KID, 9);
    rig.children.push(wrong);
    rig.state.note_declared(&wrong, false, true, false, rig.now);
    let mesh = rig.send(wrong);
    assert!(rig.hear(wrong, &both(&mesh, &region(0, 0, &[wrong]))));
    // The rest of the mesh learns only later where it is.
    rig.seconds(5);
    rig.hear(kids[1], &region(0x11, 20, &[kids[1], wrong]));
    let mut merged = 5;
    while rig.standing(&wrong) != Some(Standing::Elsewhere) {
        merged += 1;
        assert!(merged <= 20, "still {:?}", rig.standing(&wrong));
        rig.second();
    }
    let up = rig.send(root);
    assert_eq!((0..50).filter(|i| up.contains(&at(0x01, *i))).count(), 0);
}

#[test]
fn our_parent_is_no_witness_when_its_filter_claims_our_side() {
    let (mut rig, root, kids) = settled(3);
    let back = both(&rig.send(kids[0]), &region(0x10, 20, &[kids[0]]));
    rig.hear(kids[0], &back);
    let us = rig.us;
    // Everything of ours comes back through the parent, the child with it.
    rig.hear(
        root,
        &region(0x01, 800, &[root, us, kids[0], kids[1], kids[2]]),
    );
    rig.seconds(60);
    assert_eq!(rig.standing(&kids[0]), Some(Standing::Tainted));

    rig.hear(root, &region(0x01, 800, &[root, kids[0]]));
    rig.seconds(DOUBT_MS / 1000 + 1);
    assert_eq!(rig.standing(&kids[0]), Some(Standing::Elsewhere));
}

#[test]
fn a_child_that_gives_ours_back_itself_is_no_witness_for_another() {
    let (mut rig, _, kids) = settled(3);
    let backs = [0, 1].map(|i| both(&rig.send(kids[i]), &region(0x10 + i as u8, 20, &[kids[i]])));
    assert!(backs[0].contains(&kids[1]) && backs[1].contains(&kids[0]));
    rig.hear(kids[0], &backs[0]);
    rig.hear(kids[1], &backs[1]);
    rig.seconds(60);
    assert_eq!(rig.standing(&kids[0]), Some(Standing::Tainted));
    assert_eq!(rig.standing(&kids[1]), Some(Standing::Tainted));
}

/// A child with a loop below it, which another child's filter claims by
/// chance from the start.
fn falsely_seen() -> (Rig, NodeAddr) {
    let (mut rig, _, kids) = settled(3);
    let back = both(&rig.send(kids[0]), &region(0x10, 20, &[kids[0]]));
    rig.hear(kids[1], &region(0x11, 20, &[kids[1], kids[0]]));
    rig.hear(kids[0], &back);
    rig.seconds(DOUBT_MS / 1000);
    assert_eq!(rig.standing(&kids[0]), Some(Standing::Elsewhere), "setup");
    (rig, kids[0])
}

/// A node near the root with two children, a big one with a loop below it
/// whose return is due, and one whose filter holds the first one's address by
/// chance. Returns also what the big one honestly holds.
fn claimed_by_chance() -> (Rig, NodeAddr, NodeAddr, BloomFilter) {
    let (root, big, other) = (at(ROOT, 0), at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[root], &[big, other]);
    rig.hear(root, &region(0x01, 500, &[root]));
    rig.hear(other, &region(0x11, 300, &[other, big]));
    let own = region(0x10, 300, &[big]);
    rig.hear(big, &own);
    (rig, big, other, own)
}

#[test]
fn a_child_whose_address_alone_another_claims_is_never_taken_for_elsewhere() {
    let (mut rig, big, _, own) = claimed_by_chance();
    // Honest announces between its returns: each return is a new finding, and
    // no declaration comes in time for any.
    for _ in 0..20 {
        let back = both(&rig.send(big), &own);
        assert!(rig.hear(big, &back));
        for _ in 0..28 {
            rig.second();
            assert_ne!(rig.standing(&big), Some(Standing::Elsewhere));
        }
        assert!(!rig.hear(big, &own));
        rig.seconds(2);
    }
}

#[test]
fn a_child_that_another_claims_with_all_below_it_is_elsewhere() {
    let (mut rig, big, other, own) = claimed_by_chance();
    let back = both(&rig.send(big), &own);
    assert!(rig.hear(big, &back));
    // The child moved below the other one, but for the twelfth part of what
    // was below it.
    let moved = both(&region(0x11, 300, &[other]), &region(0x10, 275, &[big]));
    rig.hear(other, &moved);
    rig.seconds(DOUBT_MS / 1000 + 1);
    assert_eq!(rig.standing(&big), Some(Standing::Elsewhere));
    // It stays so while what is below it there is replaced.
    rig.hear(
        other,
        &both(&region(0x11, 300, &[other, big]), &region(0x12, 300, &[])),
    );
    for _ in 0..2 * UNSEEN_MS / 1000 {
        rig.second();
        assert_eq!(rig.standing(&big), Some(Standing::Elsewhere));
    }
}

#[test]
fn a_child_that_says_again_that_we_are_its_parent_is_no_longer_elsewhere() {
    let (mut rig, child) = falsely_seen();
    rig.repeat(child);
    for _ in 0..4 {
        rig.second();
        assert_eq!(rig.standing(&child), Some(Standing::Tainted));
        rig.seconds(59);
        rig.repeat(child);
    }
    // Of two repeats one may be lost.
    rig.seconds(119);
    assert_eq!(rig.standing(&child), Some(Standing::Tainted));
}

#[test]
fn a_declaration_counts_for_two_and_a_half_minutes() {
    let (mut rig, child) = falsely_seen();
    rig.repeat(child);
    rig.seconds(CONFIRM_FOR_MS / 1000);
    assert_eq!(rig.standing(&child), Some(Standing::Tainted));
    rig.second();
    assert_eq!(rig.standing(&child), Some(Standing::Elsewhere));
}

#[test]
fn a_fresh_declaration_that_came_before_the_return_says_nothing() {
    let (mut rig, _, kids) = settled(3);
    rig.state
        .note_declared(&kids[0], true, true, false, rig.now);
    let back = both(&rig.send(kids[0]), &region(0x10, 20, &[kids[0]]));
    rig.hear(kids[1], &region(0x11, 20, &[kids[1], kids[0]]));
    rig.now += CONFIRM_AFTER_MS - 1_001;
    rig.hear(kids[0], &back);
    rig.seconds(DOUBT_MS / 1000);
    assert_eq!(rig.standing(&kids[0]), Some(Standing::Elsewhere));
}

#[test]
fn a_child_elsewhere_that_nobody_claimed_for_a_while_is_elsewhere_again_once_its_address_is() {
    let (mut rig, big, other, own) = claimed_by_chance();
    let back = both(&rig.send(big), &own);
    rig.hear(big, &back);
    rig.hear(
        other,
        &both(&region(0x11, 300, &[other]), &region(0x10, 300, &[big])),
    );
    rig.seconds(DOUBT_MS / 1000 + 1);
    assert_eq!(rig.standing(&big), Some(Standing::Elsewhere), "setup");
    rig.hear(other, &region(0x11, 300, &[other]));
    rig.seconds(UNSEEN_MS / 1000 + 1);
    assert_eq!(rig.standing(&big), Some(Standing::Tainted), "setup");
    // All that was below it has been replaced meanwhile.
    rig.hear(
        other,
        &both(&region(0x11, 300, &[other, big]), &region(0x12, 300, &[])),
    );
    rig.seconds(DOUBT_MS / 1000 + 1);
    assert_eq!(rig.standing(&big), Some(Standing::Elsewhere));
}

#[test]
fn the_last_honest_filter_of_a_child_is_kept_while_its_latest_is_a_return_merged_or_not() {
    let (mut rig, big, _, own) = claimed_by_chance();
    assert_eq!(rig.state.kept_filter(&big), None, "no return yet");
    let back = both(&rig.send(big), &own);
    rig.hear(big, &back);
    assert_eq!(rig.state.child_view(&big), ChildView::Kept(&own));
    assert_eq!(rig.state.kept_filter(&big), Some(&own));
    rig.seconds(DOUBT_MS / 1000 + PAUSE_LONGEST_MS / 1000 + 1);
    assert_eq!(rig.state.child_view(&big), ChildView::Latest, "setup");
    assert_eq!(rig.state.kept_filter(&big), Some(&own));
    rig.hear(big, &own);
    assert_eq!(rig.state.kept_filter(&big), None, "its latest is honest");
}

#[test]
fn a_return_found_only_on_a_tick_leaves_no_last_honest_filter() {
    let (mut rig, big, _, own) = claimed_by_chance();
    let back = both(&rig.send(big), &own);
    rig.hear(big, &back);
    assert_eq!(rig.state.kept_filter(&big), Some(&own), "setup");
    // The child leaves and comes back, and its filter stays the same.
    rig.state.note_declared(&big, true, false, false, rig.now);
    rig.state.note_declared(&big, false, true, false, rig.now);
    assert_eq!(rig.standing(&big), None, "setup: forgotten");
    rig.second();
    assert_eq!(rig.standing(&big), Some(Standing::Doubted));
    assert_eq!(rig.state.kept_filter(&big), None);
    assert_eq!(rig.state.child_view(&big), ChildView::Latest);
}

#[test]
fn a_child_doubted_again_later_is_merged_with_its_latest_filter() {
    let (mut rig, big, other, own) = claimed_by_chance();
    let back = both(&rig.send(big), &own);
    rig.hear(big, &back);
    assert_eq!(rig.merged(&big), own);
    rig.seconds(DOUBT_MS / 1000 + PAUSE_LONGEST_MS / 1000 + 1);
    assert_eq!(rig.standing(&big), Some(Standing::Tainted), "setup");
    let newer = both(&back, &region(0x13, 50, &[]));
    rig.hear(big, &newer);
    rig.hear(
        other,
        &both(&region(0x11, 300, &[other]), &region(0x10, 300, &[big])),
    );
    rig.second();
    assert_eq!(rig.standing(&big), Some(Standing::Doubted));
    assert_eq!(rig.merged(&big), newer);
}

#[test]
fn a_child_that_repeats_its_declaration_is_not_taken_for_elsewhere_whatever_others_claim() {
    let (mut rig, big, other, own) = claimed_by_chance();
    // Most of what was below the child moved below the other one, and only a
    // part of its announces are returns: each return is a new finding.
    rig.hear(
        other,
        &both(&region(0x11, 300, &[other]), &region(0x10, 275, &[big])),
    );
    rig.repeat(big);
    for i in 1..=12 {
        let back = both(&rig.send(big), &own);
        assert!(rig.hear(big, &back));
        rig.seconds(28);
        assert_eq!(rig.standing(&big), Some(Standing::Tainted), "after {i}");
        assert!(!rig.hear(big, &own));
        rig.seconds(2);
        if i % 2 == 0 {
            rig.repeat(big);
        }
    }
    // Silent for too long, it can be anywhere.
    rig.seconds(CONFIRM_FOR_MS / 1000);
    let back = both(&rig.send(big), &own);
    rig.hear(big, &back);
    rig.seconds(28);
    assert_eq!(rig.standing(&big), Some(Standing::Elsewhere));
}

#[test]
fn a_child_that_repeated_its_declaration_and_then_returned_ours_is_doubted_first() {
    let (mut rig, _, kids) = settled(3);
    rig.repeat(kids[0]);
    let own = rig.latest[&kids[0]].clone();
    let back = both(&rig.send(kids[0]), &own);
    rig.hear(kids[0], &back);
    rig.seconds(DOUBT_MS / 1000 - 1);
    assert_eq!(rig.standing(&kids[0]), Some(Standing::Doubted));
    assert_eq!(rig.merged(&kids[0]), own);
}

#[test]
fn a_child_is_ours_again_when_nobody_else_claimed_it_for_thirty_seconds() {
    let (mut rig, child) = falsely_seen();
    rig.hear(at(KID, 1), &region(0x11, 20, &[at(KID, 1)]));
    rig.seconds(UNSEEN_MS / 1000);
    assert_eq!(rig.standing(&child), Some(Standing::Elsewhere));
    rig.second();
    assert_eq!(rig.standing(&child), Some(Standing::Tainted));
}

#[test]
fn a_child_whose_honest_filters_alternate_with_returns_is_merged_with_its_last_honest_one() {
    let (mut rig, root, kids) = settled(3);
    for i in 0..20 {
        let honest = region(0x10, 20 + i, &[kids[0]]);
        assert!(!rig.hear(kids[0], &honest));
        assert_eq!(rig.merged(&kids[0]), honest);
        rig.seconds(4);
        let back = both(&rig.send(kids[0]), &honest);
        assert!(rig.hear(kids[0], &back));
        rig.seconds(4);
        assert_eq!(rig.merged(&kids[0]), honest);
        assert!(!rig.send(root).contains(&at(0x01, 0)));
    }
}

#[test]
fn a_new_childs_whole_mesh_filter_stays_merged_until_its_own_arrives() {
    let (mut rig, _, _) = settled(2);
    let new = at(KID, 7);
    // While it was no child it was sent everything, and it sent everything.
    let mesh = rig.send(new);
    let whole = both(&mesh, &region(0x17, 60, &[new]));
    rig.hear(new, &whole);
    rig.children.push(new);
    rig.state.note_declared(&new, false, true, false, rig.now);
    rig.seconds(3);
    assert_eq!(rig.standing(&new), Some(Standing::Doubted));
    assert_eq!(rig.merged(&new), whole);

    let own = region(0x17, 60, &[new]);
    rig.hear(new, &own);
    assert_eq!(rig.standing(&new), None);
    assert_eq!(rig.merged(&new), own);
}

/// The root, with a child that has a loop below it and was doubted for all but
/// the last second, and nothing merged for it before.
fn looped() -> (Rig, NodeAddr) {
    let (child, other) = (at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[], &[child, other]);
    rig.hear(other, &region(0x01, 800, &[other]));
    let back = both(&rig.send(child), &region(0x10, 20, &[child]));
    assert!(rig.hear(child, &back));
    rig.seconds(DOUBT_MS / 1000 - 1);
    assert_eq!(rig.standing(&child), Some(Standing::Doubted), "setup");
    (rig, child)
}

#[test]
fn a_pause_leaves_a_looped_child_at_its_address_for_eight_seconds() {
    let (mut rig, child) = looped();
    let whole = rig.latest[&child].clone();
    rig.second();
    for _ in 0..PAUSE_MS / 1000 {
        assert_eq!(rig.state.child_view(&child), ChildView::Alone);
        rig.second();
    }
    assert_eq!(rig.merged(&child), whole);
}

#[test]
fn the_next_pause_waits_until_the_child_alone_added_enough_and_the_gap_is_over() {
    let (mut rig, child) = looped();
    // One pause to know what the child adds.
    rig.seconds(1 + PAUSE_LONGEST_MS / 1000 + 1);
    assert_eq!(rig.state.child_view(&child), ChildView::Latest);
    // Nothing new: no pause, however long it lasts.
    for _ in 0..3 * PAUSE_GAP_MS / 1000 {
        assert!(!rig.second());
        assert_eq!(rig.state.child_view(&child), ChildView::Latest);
    }
    let more = both(&rig.latest[&child], &region(0x55, 160, &[]));
    let grown = more.ones_without(&rig.latest[&child]);
    assert!(grown >= PAUSE_ADDED_BITS, "setup: {grown} bits");
    rig.hear(child, &more);
    rig.second();
    assert_eq!(rig.state.child_view(&child), ChildView::Alone);
    rig.seconds(PAUSE_MS / 1000);
    assert_eq!(rig.state.child_view(&child), ChildView::Latest);
    // Enough again at once: the gap holds the next one back.
    rig.seconds(PAUSE_LONGEST_MS / 1000);
    rig.hear(child, &both(&more, &region(0x56, 400, &[])));
    rig.seconds((PAUSE_GAP_MS - PAUSE_LONGEST_MS) / 1000 - 1);
    assert_eq!(rig.state.child_view(&child), ChildView::Latest);
    rig.second();
    assert_eq!(rig.state.child_view(&child), ChildView::Alone);
}

/// The root with a real child below which a loop of `hops` nodes comes back.
/// In `way` is what is on its way round, a second a node: what we send now
/// comes back through the child after `hops` seconds.
struct Loop {
    rig: Rig,
    child: NodeAddr,
    own: BloomFilter,
    way: Vec<BloomFilter>,
}

impl Loop {
    fn new(hops: usize) -> Self {
        let (child, other) = (at(KID, 0), at(KID, 1));
        let mut rig = Rig::new(&[], &[child, other]);
        rig.hear(other, &region(0x01, 800, &[other]));
        let own = region(0x10, 60, &[child]);
        rig.hear(child, &own);
        rig.send(child);
        let way = vec![BloomFilter::new(); hops - 1];
        let mut round = Self {
            rig,
            child,
            own,
            way,
        };
        for _ in 0..hops as u64 + DOUBT_MS / 1000 {
            assert!(!round.second());
        }
        assert_eq!(round.rig.standing(&child), Some(Standing::Tainted));
        round
    }

    /// One second. Whether a pause runs after it.
    fn second(&mut self) -> bool {
        // What goes round is what we send a peer outside: everything.
        let filters = self.rig.latest.keys().map(|p| (*p, self.rig.merged(p)));
        let filters = filters.collect();
        let all = self
            .rig
            .state
            .compute_outgoing_filter(&at(0xCC, 0), &filters);
        self.way.push(all);
        let back = both(&self.way.remove(0), &self.own);
        self.rig.send(self.child);
        self.rig.hear(self.child, &back);
        self.rig.second();
        self.rig.standing(&self.child) == Some(Standing::Tainted)
            && self.rig.state.child_view(&self.child) == ChildView::Alone
    }

    /// 160 entries of the group `tag` leave the mesh and only go round. How
    /// long the pause for them lasts.
    fn pause(&mut self, tag: u8) -> usize {
        for part in &mut self.way {
            *part = both(part, &region(tag, 160, &[]));
        }
        assert!((0..200).any(|_| self.second()), "no pause");
        1 + (0..60).position(|_| !self.second()).unwrap()
    }

    /// Whether what left the mesh still goes round 20 s later.
    fn stale(&mut self, tag: u8) -> bool {
        (0..20).for_each(|_| {
            self.second();
        });
        self.way.iter().any(|part| part.contains(&at(tag, 0)))
    }
}

#[test]
fn a_pause_is_over_shortly_after_the_child_is_down_to_what_it_added_before() {
    let mut round = Loop::new(4);
    for tag in 0x55..0x58 {
        let lasted = round.pause(tag);
        assert!((4..=6).contains(&lasted), "{lasted} s");
        assert!(!round.stale(tag), "all that only went round is gone");
    }
}

#[test]
fn a_pause_that_was_over_too_early_makes_the_next_one_last_until_it_has_gone_round() {
    let mut round = Loop::new(12);
    assert_eq!(round.pause(0x55), PAUSE_MS as usize / 1000);
    assert!(
        round.stale(0x55),
        "setup: one pause does not clear this loop"
    );
    let second = round.pause(0x56);
    assert!((12..=14).contains(&second), "{second} s");
    assert!(!round.stale(0x55) && !round.stale(0x56));
}

#[test]
fn the_length_of_a_loop_is_forgotten_with_it() {
    let mut round = Loop::new(12);
    round.pause(0x55);
    round.stale(0x55);
    assert!(round.pause(0x56) > PAUSE_MS as usize / 1000, "setup");
    let (mut rig, child, own) = (round.rig, round.child, round.own);
    assert!(!rig.hear(child, &own));
    rig.seconds(PAUSE_GAP_MS / 1000);
    // Later something below the child keeps an old return.
    let old = both(&both(&rig.send(child), &own), &region(0x57, 200, &[]));
    rig.hear(child, &old);
    let paused = |rig: &mut Rig| {
        rig.second();
        rig.state.child_view(&child) == ChildView::Alone
    };
    assert!((0..20).any(|_| paused(&mut rig)));
    let lasted = 1 + (0..60).position(|_| !paused(&mut rig)).unwrap();
    assert_eq!(lasted, PAUSE_MS as usize / 1000);
}

#[test]
fn a_loop_longer_than_the_longest_pause_leaves_the_next_one_as_short_as_before() {
    let mut round = Loop::new(30);
    assert_eq!(round.pause(0x55), PAUSE_MS as usize / 1000);
    assert!(round.stale(0x55));
    // Twice as much must pile up after a pause that cleared nothing.
    for part in &mut round.way {
        *part = both(part, &region(0x57, 250, &[]));
    }
    assert_eq!(round.pause(0x56), PAUSE_MS as usize / 1000);
}

/// `whole` after `gone` of the 800 entries of region 0x01 were replaced.
fn aged(gone: u16, heads: &[NodeAddr]) -> BloomFilter {
    let mut filter = region(0x02, gone, heads);
    (gone..800).for_each(|i| filter.insert(&at(0x01, i)));
    filter
}

#[test]
fn an_old_return_kept_below_a_child_is_still_one_when_it_holds_little_of_what_we_send() {
    let (mut rig, child) = looped();
    let other = at(KID, 1);
    let old = rig.latest[&child].clone();
    rig.second();
    // The mesh changes; what a node below the child keeps does not.
    rig.hear(other, &aged(700, &[other]));
    (0..5).for_each(|i| {
        rig.hear(other, &aged(700 + i, &[other]));
        rig.send(child);
    });
    rig.second();
    let sent = rig.state.last_sent_filter(&child).unwrap();
    assert!(!old.echoes(sent, 0.5), "setup: it holds little of it");
    assert_eq!(rig.standing(&child), Some(Standing::Tainted));
    // As a child's first return it would be none.
    let (_, back) = (rig.hear(child, &region(0x10, 20, &[child])), old);
    assert_eq!(rig.standing(&child), None);
    assert!(!rig.hear(child, &back));
}

#[test]
fn a_node_below_another_on_the_loop_stays_so_while_the_old_return_goes_up() {
    let root = at(ROOT, 0);
    let (child, other) = (at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[root], &[child, other]);
    rig.hear(root, &region(0x01, 800, &[root]));
    rig.hear(other, &region(0x11, 20, &[other]));
    let back = both(&rig.send(child), &region(0x10, 20, &[child]));
    rig.hear(child, &back);
    rig.seconds(DOUBT_MS / 1000);
    assert_eq!(rig.standing(&child), Some(Standing::Tainted));
    rig.hear(root, &aged(700, &[root]));
    (0..60).for_each(|_| {
        rig.second();
        assert_ne!(rig.state.child_view(&child), ChildView::Alone);
    });
}

#[test]
fn what_a_child_adds_is_taken_from_the_whole_time_a_pause_is_watched() {
    // An announce lost on the way: the child is clean for a moment only, long
    // after the pause.
    let (mut rig, child) = looped();
    let (stale, own) = (rig.latest[&child].clone(), region(0x10, 20, &[child]));
    let piled = both(&stale, &region(0x55, 300, &[]));
    rig.hear(child, &piled);
    rig.seconds(1 + PAUSE_MS / 1000 + 3);
    let sent = rig.state.last_sent_filter(&child).unwrap().clone();
    rig.hear(child, &both(&sent, &own));
    rig.second();
    rig.hear(child, &piled);
    // The next pause counts from that moment, though nothing more came.
    let next = (PAUSE_MS + PAUSE_GAP_MS) / 1000;
    let started = (0..next).any(|_| {
        rig.second();
        rig.state.child_view(&child) == ChildView::Alone
    });
    assert!(started);
}

/// A child below which a node keeps its old return through every pause, with
/// more in it each second. How many bits it gained between the starts of the
/// pauses.
fn stuck_pauses() -> Vec<usize> {
    let (child, other) = (at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[], &[child, other]);
    rig.hear(other, &region(0x01, 800, &[other]));
    let own = region(0x10, 20, &[child]);
    rig.hear(child, &own);
    let mut old = both(&rig.send(child), &own);
    let mut starts = Vec::new();
    for i in 0..900 {
        old.insert(&at(0x55, i));
        rig.hear(child, &old);
        let ran = rig.state.child_view(&child) == ChildView::Alone;
        rig.second();
        if !ran && rig.state.child_view(&child) == ChildView::Alone {
            starts.push(old.count_ones());
        }
    }
    starts.windows(2).map(|w| w[1] - w[0]).collect()
}

#[test]
fn a_child_that_moved_just_before_its_first_return_is_paused_for_by_what_a_pause_left() {
    // Its last honest filter lacks the 200 entries that came below it since.
    let (child, other) = (at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[], &[child, other]);
    rig.hear(other, &region(0x01, 800, &[other]));
    rig.hear(child, &region(0x10, 20, &[child]));
    let own = both(&region(0x10, 20, &[child]), &region(0x12, 200, &[]));
    let back = both(&rig.send(child), &own);
    rig.hear(child, &back);
    let paused = |rig: &mut Rig, secs: u64| {
        (0..secs).any(|_| {
            rig.second();
            rig.state.child_view(&child) == ChildView::Alone
        })
    };
    assert!(paused(&mut rig, 11));
    rig.seconds(PAUSE_GAP_MS / 1000);
    // That pause cleared nothing, for there was nothing: it does not make the
    // next one wait for more.
    assert!(!paused(&mut rig, PAUSE_GAP_MS / 1000));
    rig.hear(child, &both(&back, &region(0x55, 180, &[])));
    assert!(paused(&mut rig, 1));
}

#[test]
fn a_pause_that_cleared_nothing_makes_the_next_one_wait_for_twice_as_much() {
    // The first pause tells what the child holds in one. What comes in during
    // a pause is on top.
    let about = |bits: usize, gained: usize| (bits..bits + 100).contains(&gained);
    let gained = stuck_pauses();
    assert!(about(PAUSE_ADDED_BITS, gained[0]), "{gained:?}");
    assert!(about(2 * PAUSE_ADDED_BITS, gained[1]), "{gained:?}");
}

#[test]
fn pauses_end_when_what_comes_back_does_not_change() {
    let (mut rig, _) = looped();
    // A node below the child keeps its old return through every pause.
    let ended = (0..3600).filter(|_| rig.second()).count();
    assert_eq!(ended, 1);
}

#[test]
fn a_node_below_another_on_the_loop_starts_no_pause() {
    // Enough of our parent's side comes back through the child, and goes up.
    let root = at(ROOT, 0);
    let (child, other) = (at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[root], &[child, other]);
    rig.hear(root, &region(0x01, 800, &[root]));
    rig.hear(other, &region(0x11, 20, &[other]));
    let back = both(&rig.send(child), &region(0x10, 20, &[child]));
    rig.hear(child, &back);
    for _ in 0..60 {
        rig.second();
        assert_ne!(rig.state.child_view(&child), ChildView::Alone);
    }
    assert_eq!(rig.standing(&child), Some(Standing::Tainted));

    // Without anything of the parent's in it the loop is ours to break.
    let above = at(ROOT, 1);
    rig.ancestors = vec![above];
    rig.latest.remove(&root);
    rig.hear(above, &region(0x99, 800, &[above]));
    rig.second();
    assert_eq!(rig.state.child_view(&child), ChildView::Alone);
}

#[test]
fn a_node_that_was_below_another_on_an_earlier_loop_pauses_for_a_later_one_of_its_own() {
    let root = at(ROOT, 0);
    let (child, other) = (at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[root], &[child, other]);
    rig.hear(root, &region(0x01, 800, &[root]));
    rig.hear(other, &region(0x11, 20, &[other]));
    let own = region(0x10, 20, &[child]);
    let back = both(&rig.send(child), &own);
    rig.hear(child, &back);
    rig.seconds(60);
    assert_ne!(rig.state.child_view(&child), ChildView::Alone, "setup");
    // That child leaves. A later one has a loop below it that holds our other
    // child's side and, by chance, our parent's address.
    rig.children.retain(|c| *c != child);
    rig.latest.remove(&child);
    rig.state.note_declared(&child, true, false, false, rig.now);
    rig.second();
    let late = at(KID, 5);
    rig.children.push(late);
    rig.state.note_declared(&late, false, true, false, rig.now);
    rig.hear(late, &region(0x12, 20, &[late]));
    rig.hear(root, &region(0x99, 100, &[root]));
    rig.hear(other, &region(0x11, 800, &[other]));
    rig.send(late);
    let us = rig.us;
    let side = region(0x11, 800, &[us, other, root]);
    assert!(rig.hear(late, &both(&side, &region(0x55, 300, &[late]))));
    rig.seconds(DOUBT_MS / 1000);
    assert_eq!(rig.standing(&late), Some(Standing::Tainted));
    assert_eq!(rig.state.child_view(&late), ChildView::Alone);
}

/// The most bits of what this node would send a peer outside the tree.
fn limit() -> usize {
    BloomFilter::most_ones(ACCEPT_FPR_CAP) - LIMIT_SPARE_BITS
}

#[test]
fn the_acceptance_limit_is_the_most_bits_whose_rate_is_within_it() {
    let most = BloomFilter::most_ones(ACCEPT_FPR_CAP);
    assert_eq!(most, 5937);
    let rate = |bits: usize| (bits as f64 / 8192.0).powi(5);
    assert!(rate(most) <= ACCEPT_FPR_CAP && rate(most + 1) > ACCEPT_FPR_CAP);
    assert_eq!(BloomFilter::most_ones(1.0), 8192);
    assert_eq!(BloomFilter::most_ones(0.0), 0);
}

/// A mesh near the limit whose child returns, with 700 stale entries in it.
fn near_limit() -> (Rig, NodeAddr) {
    let root = at(ROOT, 0);
    let kids = [at(KID, 0), at(KID, 1)];
    let mut rig = Rig::new(&[root], &kids);
    rig.hear(root, &region(0x01, 1700, &[root]));
    rig.hear(kids[1], &region(0x11, 20, &[kids[1]]));
    rig.hear(kids[0], &region(0x10, 20, &[kids[0]]));
    let back = both(&rig.send(kids[0]), &region(0x77, 700, &[kids[0]]));
    rig.hear(kids[0], &back);
    (rig, kids[0])
}

#[test]
fn a_child_in_short_doubt_is_not_held_back_at_the_limit() {
    let (mut rig, child) = near_limit();
    // It joined just now: no filter of before to merge instead.
    rig.state.note_declared(&child, false, true, false, rig.now);
    for _ in 0..DOUBT_MS / 1000 {
        rig.second();
        assert_eq!(rig.standing(&child), Some(Standing::Doubted));
        assert_eq!(rig.state.child_view(&child), ChildView::Latest);
    }
}

#[test]
fn a_child_with_a_loop_below_it_is_left_at_its_address_while_the_filter_is_at_the_limit() {
    let (mut rig, child) = near_limit();
    let outside = at(0xCC, 0);
    // Said again, as the parent's fuller filter claims many by chance.
    rig.seconds(CONFIRM_AFTER_MS / 1000);
    rig.repeat(child);
    rig.second();
    assert_eq!(rig.standing(&child), Some(Standing::Tainted));
    for _ in 0..30 {
        rig.second();
        assert_eq!(rig.state.child_view(&child), ChildView::Alone);
        assert!(rig.send(outside).count_ones() <= limit());
    }
    // With room again it is merged.
    rig.hear(at(ROOT, 0), &region(0x01, 800, &[at(ROOT, 0)]));
    let back = both(&rig.send(child), &region(0x77, 100, &[child]));
    assert!(rig.hear(child, &back));
    rig.second();
    assert_eq!(rig.standing(&child), Some(Standing::Tainted));
    assert_eq!(rig.state.child_view(&child), ChildView::Latest);
}

#[test]
fn a_child_whose_loop_is_over_is_merged_whole_at_the_limit_too() {
    let (mut rig, child) = near_limit();
    rig.seconds(CONFIRM_AFTER_MS / 1000);
    rig.repeat(child);
    rig.seconds(5);
    assert_eq!(rig.state.child_view(&child), ChildView::Alone, "setup");
    // Its own part of the mesh is large enough to stay over the limit.
    let clean = region(0x78, 700, &[child]);
    assert!(!rig.hear(child, &clean));
    assert!(both(&clean, &rig.latest[&at(ROOT, 0)]).count_ones() > limit());
    for _ in 0..30 {
        rig.second();
        assert_eq!(rig.merged(&child), clean);
    }
}

#[test]
fn nobody_is_left_out_at_the_limit_when_that_does_not_bring_the_filter_under_it() {
    let (mut rig, child) = near_limit();
    let other = at(KID, 1);
    rig.hear(other, &region(0x99, 2300, &[other]));
    assert!(rig.latest[&other].count_ones() > limit(), "setup");
    rig.seconds(CONFIRM_AFTER_MS / 1000);
    rig.repeat(child);
    // Past the pause.
    rig.seconds(1 + PAUSE_LONGEST_MS / 1000);
    for _ in 0..30 {
        rig.second();
        assert_eq!(rig.standing(&child), Some(Standing::Tainted));
        assert_eq!(rig.state.child_view(&child), ChildView::Latest);
    }
}

#[test]
fn the_one_that_adds_most_is_left_out_first_at_the_limit() {
    let (big, small) = (at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[], &[big, small, at(KID, 2)]);
    rig.hear(at(KID, 2), &region(0x01, 1700, &[at(KID, 2)]));
    for (child, stale) in [(small, 60), (big, 600)] {
        let back = both(&rig.send(child), &region(0x70, stale, &[child]));
        let own = both(&back, &region(0x71 + (stale == 60) as u8, stale, &[]));
        rig.hear(child, &own);
    }
    // The third child's full filter claims many by chance.
    rig.seconds(CONFIRM_AFTER_MS / 1000);
    rig.repeat(big);
    rig.repeat(small);
    rig.seconds(PAUSE_LONGEST_MS / 1000 + 2);
    assert_eq!(rig.standing(&small), Some(Standing::Tainted));
    assert_eq!(rig.state.child_view(&big), ChildView::Alone);
    assert_eq!(rig.state.child_view(&small), ChildView::Latest);
}

#[test]
fn an_old_return_kept_below_a_child_through_our_restart_is_found_and_ours_to_break() {
    // We restarted: the child's first filter is what a node below it kept, and
    // nothing of before is known.
    let (child, other) = (at(KID, 0), at(KID, 1));
    let mut rig = Rig::new(&[], &[child, other]);
    rig.state.note_declared(&child, false, true, false, rig.now);
    let us = rig.us;
    let old = both(
        &region(0x01, 700, &[us, other, child]),
        &region(0x55, 300, &[]),
    );
    rig.hear(child, &old);
    rig.hear(other, &region(0x01, 800, &[other]));
    rig.send(child);
    let mut standing = Vec::new();
    for _ in 0..=DOUBT_MS / 1000 {
        rig.second();
        standing.push(rig.standing(&child));
    }
    assert_eq!(standing[0], Some(Standing::Doubted));
    assert_eq!(rig.standing(&child), Some(Standing::Tainted));
    assert_eq!(rig.state.child_view(&child), ChildView::Alone);
}

#[test]
fn two_nodes_that_each_hold_the_other_as_a_child_both_take_it_for_elsewhere() {
    let (above_a, above_b) = (at(ROOT, 1), at(ROOT, 2));
    let mut a = Rig::new(&[above_a], &[at(KID, 1)]);
    let mut b = Rig::new(&[above_b], &[at(KID, 2)]);
    (a.us, b.us) = (at(KID, 11), at(KID, 12));
    (a.state, b.state) = (BloomState::new(a.us), BloomState::new(b.us));
    a.children.push(b.us);
    b.children.push(a.us);
    a.hear(at(KID, 1), &region(0x21, 100, &[at(KID, 1)]));
    b.hear(at(KID, 2), &region(0x22, 100, &[at(KID, 2)]));
    // Each parent holds the rest of the mesh, the other node with it.
    let side_a = region(0x21, 100, &[at(KID, 1), a.us]);
    let side_b = region(0x22, 100, &[at(KID, 2), b.us]);
    let mesh = region(0x01, 800, &[above_a, above_b]);
    a.hear(above_a, &both(&mesh, &side_b));
    b.hear(above_b, &both(&mesh, &side_a));
    let mut settled = None;
    for t in 0..120 {
        let (to_b, to_a) = (a.send(b.us), b.send(a.us));
        a.hear(b.us, &to_a);
        b.hear(a.us, &to_b);
        a.second();
        b.second();
        for rig in [&mut a, &mut b] {
            assert!(rig.send(at(0xCC, 0)).count_ones() <= limit());
        }
        let out = |rig: &Rig, other| rig.standing(other) == Some(Standing::Elsewhere);
        if out(&a, &b.us) && out(&b, &a.us) {
            settled.get_or_insert(t);
        } else {
            assert_eq!(settled, None, "at {t}: {:?} {:?}", a.turns, b.turns);
        }
    }
    assert!(settled.is_some_and(|t| t <= 20), "{settled:?}");
}

#[test]
fn a_child_that_leaves_or_a_removed_peer_is_forgotten() {
    let (mut rig, child) = falsely_seen();
    rig.state.note_declared(&child, true, false, false, rig.now);
    assert_eq!(rig.standing(&child), None);
    let (mut rig, child) = falsely_seen();
    rig.state.remove_peer_state(&child);
    assert_eq!(rig.standing(&child), None);
}

#[test]
fn a_child_that_restarted_is_no_longer_doubted() {
    let (mut rig, child) = falsely_seen();
    rig.state.forget_sent(&child);
    rig.second();
    assert_eq!(rig.standing(&child), None);
}

/// A peer that restarts loses its declaration and its filter at once, and no
/// declaration tells of it.
#[test]
fn a_looped_child_that_lost_its_place_without_a_declaration_is_dropped_on_the_tick() {
    let (mut rig, child) = looped();
    rig.second();
    assert_eq!(rig.standing(&child), Some(Standing::Tainted), "setup");
    rig.children.retain(|c| *c != child);
    rig.latest.remove(&child);
    rig.second();
    assert_eq!(rig.standing(&child), None);
}
