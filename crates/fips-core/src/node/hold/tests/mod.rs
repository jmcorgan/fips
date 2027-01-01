//! Tests for the bounds that the owners here share.

use super::*;
use crate::testutil::make_node_addr;
use alloc::vec::Vec;

#[test]
fn a_full_queue_drops_its_oldest_and_a_full_table_admits_only_what_it_has() {
    let limits = HoldLimits {
        dests: 2,
        per_dest: 2,
    };
    let mut queue = VecDeque::new();
    for n in 1..=3 {
        limits.push(&mut queue, n);
    }
    assert_eq!(Vec::from(queue), [2, 3], "defect: the oldest goes");

    let [one, two, three] = [1, 2, 3].map(make_node_addr);
    let mut held = BTreeMap::from([(one, ())]);
    assert!(limits.admit(&held, &two), "there is room for another");
    held.insert(two, ());
    assert!(limits.admit(&held, &one), "defect: it has a queue already");
    assert!(!limits.admit(&held, &three), "defect: the table is full");
}
