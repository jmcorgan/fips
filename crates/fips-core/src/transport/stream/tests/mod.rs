//! Tests for `mod.rs`: its limits, and which frame is a msg2.

use super::*;
use crate::proto::fmp::wire::{PHASE_ESTABLISHED, PHASE_MSG1};

/// A sender counts on 64 data frames and 8 path messages waiting before one is
/// refused, and a peer on these times before it is dropped. A change of one is
/// a change of behaviour between deployed nodes, so it is made here as well.
#[test]
fn the_limits_are_the_ones_peers_and_senders_count_on() {
    assert_eq!(
        (SEND_QUEUE_DEPTH, PATH_QUEUE_DEPTH),
        (64, 8),
        "defect: how many frames wait before one is refused"
    );
    assert_eq!(
        [
            INBOUND_FIRST_FRAME_TIMEOUT,
            INBOUND_IDLE_TIMEOUT,
            WRITER_DRAIN_TIMEOUT
        ]
        .map(|limit| limit.as_secs()),
        [30, 64, 5],
        "defect: the first-frame, idle and drain times"
    );
}

#[test]
fn a_msg2_is_told_by_its_version_and_phase() {
    let first = |version: u8, phase: u8| is_msg2(&[version << 4 | phase, 0, 0, 0]);
    assert_eq!(
        [
            first(FMP_VERSION, PHASE_MSG2),
            first(FMP_VERSION, PHASE_MSG1),
            first(FMP_VERSION, PHASE_ESTABLISHED),
            first(FMP_VERSION + 1, PHASE_MSG2),
            is_msg2(&[]),
        ],
        [true, false, false, false, false],
        "defect: which frames are a msg2"
    );
}
