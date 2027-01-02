//! The pauses after failed reads, the times beacons are due, and when either loop
//! gives its socket up, on a clock that only the test moves.

use super::*;
use crate::testutil::TestInstant;
use alloc::vec::Vec;

const EVERY: Duration = Duration::from_secs(30);

/// The wait after a failed read, in milliseconds.
fn pause(failed: ReadFailed) -> Option<u128> {
    failed.wait.map(|wait| wait.as_millis())
}

#[test]
fn the_pause_grows_with_each_failed_read_and_the_fifth_in_a_row_gives_the_socket_up() {
    let mut reads = Reads::default();
    let failures: Vec<_> = (0..5).map(|_| reads.failed()).collect();
    let errors: Vec<_> = failures.iter().map(|f| f.errors).collect();
    assert_eq!(errors, [1, 2, 3, 4, 5]);
    let pauses: Vec<_> = failures.into_iter().map(pause).collect();
    assert_eq!(pauses, [Some(100), Some(200), Some(300), Some(400), None]);
}

#[test]
fn a_read_that_gives_a_frame_ends_the_streak_wherever_it_stands() {
    let mut reads = Reads::default();
    for failures in [1, 2, 3, 4, 4] {
        for errors in 1..=failures {
            let failed = reads.failed();
            assert_eq!(failed.errors, errors);
            assert!(failed.wait.is_some(), "gave up after {errors}");
        }
        reads.came();
    }
    assert_eq!(pause(reads.failed()), Some(100));
}

#[test]
fn the_first_beacon_goes_out_at_once_and_the_rest_at_even_times_from_when_it_had_gone() {
    let mut beacons = Beacons::new(EVERY);
    assert_eq!(beacons.due(), None);
    // The first took 7 ms to send. The third is 45 s late, past the time of the
    // fourth, which then goes out at once, and the fifth is on time again.
    for (now, due) in [
        (7, 30_007),
        (30_010, 60_007),
        (105_000, 90_007),
        (105_001, 120_007),
        (120_007, 150_007),
    ] {
        assert_eq!(beacons.sent(TestInstant(now)), None);
        assert_eq!(beacons.due(), Some(TestInstant(due)), "sent at {now}");
    }
}

#[test]
fn a_beacon_that_cannot_be_sent_moves_the_next_one_like_one_that_went_out() {
    let mut beacons = Beacons::new(EVERY);
    for (now, due) in [(0, 30_000), (30_500, 60_000), (60_000, 90_000)] {
        beacons.failed(TestInstant(now));
        assert_eq!(beacons.due(), Some(TestInstant(due)), "failed at {now}");
    }
}

/// `n` in a row have failed.
fn later(n: u32, give_up: bool) -> BeaconFailed {
    BeaconFailed::Later { errors: n, give_up }
}

#[test]
fn three_failures_after_the_first_beacon_give_the_socket_up_and_its_own_is_no_part_of_them() {
    let mut beacons = Beacons::new(EVERY);
    let failures: Vec<_> = (0..4).map(|n| beacons.failed(TestInstant(n))).collect();
    let want = [
        BeaconFailed::First,
        later(1, false),
        later(2, false),
        later(3, true),
    ];
    assert_eq!(failures, want);
}

#[test]
fn a_beacon_that_goes_out_ends_the_streak_and_tells_how_long_it_was() {
    let mut beacons = Beacons::new(EVERY);
    let now = TestInstant(0);
    assert_eq!(beacons.failed(now), BeaconFailed::First);
    assert_eq!(beacons.sent(now), None, "the first is no part of a streak");
    assert_eq!(beacons.failed(now), later(1, false));
    assert_eq!(beacons.failed(now), later(2, false));
    assert_eq!(beacons.sent(now), Some(2));
    assert_eq!(beacons.sent(now), None);
    assert_eq!(beacons.failed(now), later(1, false), "a new streak");
}
