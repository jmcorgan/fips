//! Unit tests for the `PathBroken` link quorum.

use crate::identity::NodeAddr;
use crate::proto::fsp::quorum::{Broken, LinkQuorum, QUORUM_LINKS, QUORUM_WINDOW_MS};
use crate::testutil::TestInstant;

fn addr(v: u8) -> NodeAddr {
    let mut bytes = [0u8; 16];
    bytes[0] = v;
    NodeAddr::from_bytes(bytes)
}

const T0: u64 = 1_000_000;

#[test]
fn the_quorum_needs_two_links() {
    // The tests below are written for this value; a change to it should be a
    // deliberate edit here too.
    assert_eq!(QUORUM_LINKS, 2);
}

/// A hint has nothing for the quorum to protect: it goes at the first report,
/// and the report does not count toward a quorum about coordinates a lookup
/// verifies later.
#[test]
fn a_report_against_coordinates_nothing_verified_forgets_them_and_is_not_counted() {
    let mut q = LinkQuorum::new();
    let at = TestInstant(T0);
    assert_eq!(q.broken(addr(1), addr(0xA), false, at), Broken::Forget);
    assert_eq!(q.broken(addr(1), addr(0xB), false, at), Broken::Forget);
    assert_eq!(q.len(), 0, "defect: a report about a hint is remembered");
    assert_eq!(
        q.broken(addr(1), addr(0xB), true, at),
        Broken::Keep { distinct: 1 },
        "defect: a report about a hint counts toward the quorum"
    );
}

#[test]
fn one_report_stays_below_the_quorum() {
    let mut q = LinkQuorum::new();
    assert_eq!(
        q.broken(addr(1), addr(0xA), true, TestInstant(T0)),
        Broken::Keep { distinct: 1 }
    );
}

#[test]
fn two_distinct_links_inside_the_window_reach_the_quorum() {
    let mut q = LinkQuorum::new();
    let _ = q.broken(addr(1), addr(0xA), true, TestInstant(T0));
    assert_eq!(
        q.broken(addr(1), addr(0xB), true, TestInstant(T0 + QUORUM_WINDOW_MS)),
        Broken::Demote
    );
}

#[test]
fn the_same_link_repeated_never_reaches_the_quorum() {
    let mut q = LinkQuorum::new();
    for i in 0..10 {
        assert_eq!(
            q.broken(addr(1), addr(0xA), true, TestInstant(T0 + i)),
            Broken::Keep { distinct: 1 },
            "repeat {i} counted again"
        );
    }
}

#[test]
fn links_further_apart_than_the_window_do_not_combine() {
    let mut q = LinkQuorum::new();
    let _ = q.broken(addr(1), addr(0xA), true, TestInstant(T0));
    assert_eq!(
        q.broken(
            addr(1),
            addr(0xB),
            true,
            TestInstant(T0 + QUORUM_WINDOW_MS + 1)
        ),
        Broken::Keep { distinct: 1 }
    );
}

#[test]
fn a_repeat_does_not_refresh_its_links_first_seen_time() {
    let mut q = LinkQuorum::new();
    let _ = q.broken(addr(1), addr(0xA), true, TestInstant(T0));
    let _ = q.broken(addr(1), addr(0xA), true, TestInstant(T0 + QUORUM_WINDOW_MS));
    // Had the repeat refreshed A's time, this would combine with it.
    assert_eq!(
        q.broken(
            addr(1),
            addr(0xB),
            true,
            TestInstant(T0 + QUORUM_WINDOW_MS + 1)
        ),
        Broken::Keep { distinct: 1 }
    );
}

#[test]
fn reaching_the_quorum_clears_the_destination() {
    let mut q = LinkQuorum::new();
    let _ = q.broken(addr(1), addr(0xA), true, TestInstant(T0));
    assert_eq!(
        q.broken(addr(1), addr(0xB), true, TestInstant(T0 + 1)),
        Broken::Demote
    );
    assert_eq!(q.len(), 0);
    assert_eq!(
        q.broken(addr(1), addr(0xA), true, TestInstant(T0 + 2)),
        Broken::Keep { distinct: 1 },
        "the next demotion must need a fresh quorum"
    );
}

#[test]
fn clear_forgets_the_reports_about_a_destination() {
    let mut q = LinkQuorum::new();
    let _ = q.broken(addr(1), addr(0xA), true, TestInstant(T0));
    q.clear(&addr(1));
    assert_eq!(
        q.broken(addr(1), addr(0xB), true, TestInstant(T0 + 1)),
        Broken::Keep { distinct: 1 }
    );
}

#[test]
fn destinations_are_counted_separately() {
    let mut q = LinkQuorum::new();
    let _ = q.broken(addr(1), addr(0xA), true, TestInstant(T0));
    assert_eq!(
        q.broken(addr(2), addr(0xB), true, TestInstant(T0)),
        Broken::Keep { distinct: 1 }
    );
}

#[test]
fn the_sweep_drops_destinations_with_no_live_link() {
    let mut q = LinkQuorum::new();
    for d in 0..100 {
        let _ = q.broken(addr(d), addr(0xA), true, TestInstant(T0));
    }
    assert_eq!(q.len(), 100);
    // One report a window and a millisecond later sweeps the stale records.
    let _ = q.broken(
        addr(200),
        addr(0xA),
        true,
        TestInstant(T0 + QUORUM_WINDOW_MS + 1),
    );
    assert_eq!(q.len(), 1);
}

/// A tracker that has never swept sweeps on its first report, even at the
/// clock's first instant, so the sweep's schedule starts there and a record
/// gone stale by the next window is dropped.
#[test]
fn a_quorum_that_has_never_swept_sweeps_from_the_clocks_first_instant() {
    let mut q = LinkQuorum::new();
    let _ = q.broken(addr(1), addr(0xA), true, TestInstant(0));
    let _ = q.broken(addr(2), addr(0xA), true, TestInstant(QUORUM_WINDOW_MS + 1));
    assert_eq!(q.len(), 1, "the record from the first instant was swept");
}
