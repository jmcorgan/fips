//! Tests for `../bound_log.rs`.

use super::BOUND_LOG_HOLD;
use crate::testutil::TestInstant;
use crate::time::{Duration, deadline};

type BoundLog = super::BoundLog<TestInstant>;

/// `at` and `d` more.
fn after(at: TestInstant, d: Duration) -> TestInstant {
    deadline(at, d)
}

#[test]
fn a_thousand_refusals_set_the_latch_once() {
    let mut log = BoundLog::default();
    let latches = (0..1000).filter(|_| log.refused(1)).count();
    assert_eq!(latches, 1);
    assert!(!log.refused(0), "no refusals is not a note");
}

#[test]
fn the_latch_clears_only_after_a_full_hold_below_the_bound_with_the_count() {
    let mut log = BoundLog::default();
    let t0 = TestInstant(0);
    assert!(log.refused(1000));
    assert_eq!(log.tick(true, t0), None);
    assert_eq!(log.tick(false, t0), None, "the hold starts here");
    assert_eq!(
        log.tick(false, after(t0, BOUND_LOG_HOLD - Duration::from_millis(1))),
        None,
        "59,999 ms below the bound must not clear the latch"
    );
    assert_eq!(log.tick(false, after(t0, BOUND_LOG_HOLD)), Some(1000));
    assert_eq!(
        log.tick(false, after(t0, BOUND_LOG_HOLD * 2)),
        None,
        "cleared once"
    );
    assert!(log.refused(1), "a refusal after the clear latches again");
}

#[test]
fn a_return_to_the_bound_inside_the_hold_restarts_the_wait_without_a_second_latch() {
    let mut log = BoundLog::default();
    let t0 = TestInstant(0);
    assert!(log.refused(1));
    assert_eq!(log.tick(false, t0), None);
    assert_eq!(log.tick(true, after(t0, Duration::from_secs(30))), None);
    assert!(!log.refused(1), "still latched: no second warn");
    assert_eq!(log.tick(false, after(t0, Duration::from_secs(40))), None);
    assert_eq!(
        log.tick(
            false,
            after(
                t0,
                Duration::from_secs(40) + BOUND_LOG_HOLD - Duration::from_millis(1)
            )
        ),
        None,
        "the wait restarted when the table returned to its bound"
    );
    assert_eq!(
        log.tick(false, after(t0, Duration::from_secs(40) + BOUND_LOG_HOLD)),
        Some(2)
    );
}

#[test]
fn an_unlatched_log_never_clears() {
    let mut log = BoundLog::default();
    assert_eq!(log.tick(false, after(TestInstant(0), BOUND_LOG_HOLD)), None);
}

/// The table can be below its bound at each tick and still refuse between two.
#[test]
fn a_refusal_between_two_ticks_below_the_bound_restarts_the_wait() {
    let mut log = BoundLog::default();
    let t0 = TestInstant(0);
    assert!(log.refused(1));
    assert_eq!(log.tick(false, t0), None);
    assert!(!log.refused(1), "still latched: no second warn");
    let restart = after(t0, Duration::from_secs(1));
    assert_eq!(log.tick(false, restart), None);
    assert_eq!(
        log.tick(false, after(t0, BOUND_LOG_HOLD)),
        None,
        "defect: the wait goes on from before the refusal"
    );
    assert_eq!(log.tick(false, after(restart, BOUND_LOG_HOLD)), Some(2));
}

#[test]
fn a_second_flood_reports_only_its_own_refusals() {
    let mut log = BoundLog::default();
    let t0 = TestInstant(0);
    assert!(log.refused(1000));
    assert_eq!(log.tick(false, t0), None);
    let cleared = after(t0, BOUND_LOG_HOLD);
    assert_eq!(log.tick(false, cleared), Some(1000), "precondition");

    assert!(log.refused(3));
    assert_eq!(log.tick(false, cleared), None);
    assert_eq!(
        log.tick(false, after(cleared, BOUND_LOG_HOLD)),
        Some(3),
        "defect: the first flood is counted again"
    );
}
