//! Tests for the pure FSP session decision core.

use crate::proto::fsp::core::{Fsp, FspAction};
use crate::testutil::make_node_addr;
use alloc::vec;

// ===== coords emit-policy =====

#[test]
fn plan_coords_required_lookup_gated_on_identity() {
    let fsp = Fsp::new();
    let dest = make_node_addr(5);
    assert_eq!(
        fsp.plan_coords_required_lookup(dest, true),
        vec![FspAction::InitiateLookup { dest }]
    );
    assert!(fsp.plan_coords_required_lookup(dest, false).is_empty());
}
