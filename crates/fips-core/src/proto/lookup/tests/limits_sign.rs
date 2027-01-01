//! Unit tests for the lookup signing budget in `limits.rs`. Attached as that
//! module's `sign_limiter_tests` child.

use super::*;
use crate::testutil::TestInstant;

/// The instant `ms` milliseconds into the test.
fn t(ms: u64) -> TestInstant {
    TestInstant(ms)
}

fn addr(val: u8) -> NodeAddr {
    let mut bytes = [0u8; 16];
    bytes[0] = val;
    NodeAddr::from_bytes(bytes)
}

#[test]
fn test_sign_budget_is_spent_per_peer_and_does_not_touch_another_peer() {
    let mut limiter = LookupSignRateLimiter::with_params(4.0, 0.0);
    for _ in 0..4 {
        assert!(limiter.should_sign(&addr(1), t(0)));
    }
    assert!(
        !limiter.should_sign(&addr(1), t(0)),
        "the burst is the whole budget when nothing refills it"
    );
    assert!(
        limiter.should_sign(&addr(2), t(0)),
        "one peer spending its budget must not spend another's"
    );
    assert_eq!(limiter.len(), 2);
}

#[test]
fn test_sign_budget_of_zero_burst_is_read_as_unlimited() {
    let mut limiter = LookupSignRateLimiter::with_params(0.0, 0.0);
    for _ in 0..1000 {
        assert!(limiter.should_sign(&addr(1), t(0)));
    }
    assert_eq!(limiter.len(), 0, "unlimited keeps no per-peer state");
}

#[test]
fn a_peer_that_was_idle_past_a_full_refill_may_buy_one_burst_and_no_more() {
    let mut limiter = LookupSignRateLimiter::with_params(4.0, 1.0);
    let mut bought = |ms| {
        let tries = (0..10).filter(|_| limiter.should_sign(&addr(1), t(ms)));
        tries.count()
    };
    assert_eq!(bought(0), 4, "precondition: the first burst");
    assert_eq!(bought(2_000), 2, "precondition: one a second comes back");
    assert_eq!(
        bought(102_000),
        4,
        "defect: signatures were saved up over the burst"
    );
}

#[test]
fn a_bucket_idle_for_five_minutes_is_dropped_when_another_peer_signs() {
    let mut limiter = LookupSignRateLimiter::with_params(4.0, 1.0);
    assert!(limiter.should_sign(&addr(1), t(0)));
    assert!(limiter.should_sign(&addr(2), t(299_999)));
    assert_eq!(limiter.len(), 2, "precondition: not idle for long enough");
    assert!(limiter.should_sign(&addr(2), t(300_000)));
    assert_eq!(limiter.len(), 1, "defect: the idle peer's bucket is kept");
}
