//! The damping of bindings that keep dying young: what of a bind and of a
//! detach is said, and how long to wait after one.

use super::*;
use crate::testutil::TestInstant;

/// `d` after `t`.
fn after(t: TestInstant, d: Duration) -> TestInstant {
    t.checked_add(d).expect("the test clock reaches that far")
}

#[test]
fn a_healthy_bind_and_detach_is_not_churn() {
    let mut g = ChurnGuard::default();
    let t0 = TestInstant(0);
    assert!(g.bound(t0), "a first bind is a recovery");

    // Held well past the stability floor, then lost.
    let out = g.detached(after(t0, MIN_STABLE_BINDING + Duration::from_secs(60)));
    assert!(out.retract, "an announced binding must be retracted");
    assert!(out.log_edge, "an isolated detach is worth a line");
    assert!(!out.entered_churn);
    assert_eq!(out.backoff, None, "one clean outage must not back off");
    assert_eq!(g.streak(), 0);
}

#[test]
fn an_unseeded_guard_retracts_nothing_and_never_repairs_itself() {
    // Why the bind of a start is told to the guard like any other.
    //
    // A guard that was never told about a bind believes it has announced
    // nothing, so it asks for no retraction — and health, which learned
    // `present: true` from the inline bind, would keep reading `Full` with
    // the interface gone. `stabilized` cannot rescue it either: with no
    // `bound_at` there is nothing for it to judge stable.
    let mut g = ChurnGuard::default();
    let t0 = TestInstant(0);

    assert!(
        !g.stabilized(after(t0, MIN_STABLE_BINDING + Duration::from_secs(60))),
        "a guard with no recorded bind has nothing to stabilize"
    );

    let out = g.detached(after(t0, Duration::from_secs(60)));
    assert!(
        !out.retract,
        "an unseeded guard retracts nothing — which is exactly why the \
         binder must seed it from the inline bind"
    );
}

#[test]
fn a_seeded_guard_retracts_the_edge_the_inline_bind_published() {
    // The fix, from the binder's angle: seeding with `bound` is what makes
    // the first detach after a clean start reach node health.
    let mut g = ChurnGuard::default();
    let t0 = TestInstant(0);
    g.bound(t0);

    let out = g.detached(after(t0, MIN_STABLE_BINDING + Duration::from_secs(60)));
    assert!(
        out.retract,
        "the edge `start_async` published must be retracted on detach"
    );
    assert!(out.log_edge);
}

#[test]
fn short_lived_bindings_back_off() {
    // The failure this guards: a receive loop that gives up on a
    // persistent error while the interface stays UP. Bind succeeds, dies,
    // rebinds, dies — once per second, forever, undamped.
    let mut g = ChurnGuard::default();
    let mut t = TestInstant(0);

    for expected in [1u64, 2, 4] {
        g.bound(t);
        t = after(t, Duration::from_secs(1));
        let out = g.detached(t);
        assert_eq!(
            out.backoff,
            Some(Duration::from_secs(expected)),
            "streak {} should back off {expected}s",
            g.streak()
        );
    }
    assert_eq!(g.streak(), 3);
}

#[test]
fn churn_stops_announcing_and_stops_logging() {
    let mut g = ChurnGuard::default();
    let mut t = TestInstant(0);

    // The detaches below the threshold are still news and still logged.
    for _ in 0..CHURN_THRESHOLD - 1 {
        assert!(g.bound(t));
        t = after(t, Duration::from_secs(1));
        let out = g.detached(t);
        assert!(out.log_edge, "the first few detaches are still news");
        assert!(!out.entered_churn);
    }

    // The detach that crosses the threshold reports the churn instead of
    // the edge: one line saying "this keeps happening", not two saying
    // "it happened" and "it keeps happening".
    assert!(g.bound(t));
    t = after(t, Duration::from_secs(1));
    let crossing = g.detached(t);
    assert!(crossing.entered_churn, "crossing must be announced once");
    assert!(!crossing.log_edge, "the churn line replaces the edge line");

    // Past the threshold: bindings are no longer announced as recoveries,
    // so node health stays put instead of flapping every second, and the
    // edges stop being logged.
    for _ in 0..5 {
        assert!(!g.bound(t), "a churning bind is not a recovery");
        t = after(t, Duration::from_secs(1));
        let out = g.detached(t);
        assert!(!out.log_edge, "churn must not log per cycle");
        assert!(!out.retract, "nothing was announced, so nothing to retract");
        assert!(
            !out.entered_churn,
            "the threshold is crossed once, not repeatedly"
        );
    }
}

#[test]
fn backoff_during_churn_is_capped() {
    let mut g = ChurnGuard::default();
    let mut t = TestInstant(0);
    let mut last = None;
    for _ in 0..12 {
        g.bound(t);
        t = after(t, Duration::from_secs(1));
        last = g.detached(t).backoff;
    }
    assert_eq!(
        last,
        Some(Duration::from_secs(30)),
        "churn backoff must climb to the ceiling and stop"
    );
}

#[test]
fn a_binding_that_lasts_ends_the_streak_and_announces_once() {
    let mut g = ChurnGuard::default();
    let mut t = TestInstant(0);

    // Churn into the held-back state.
    for _ in 0..CHURN_THRESHOLD + 1 {
        g.bound(t);
        t = after(t, Duration::from_secs(1));
        g.detached(t);
    }
    assert!(!g.bound(t));

    // Not yet stable: still nothing to say.
    assert!(!g.stabilized(after(t, Duration::from_secs(1))));

    // Survived the floor: announce exactly once, and the streak is over.
    let stable_at = after(t, MIN_STABLE_BINDING);
    assert!(
        g.stabilized(stable_at),
        "a binding that lasts is a recovery"
    );
    assert!(
        !g.stabilized(after(stable_at, Duration::from_secs(60))),
        "recovery is announced once, not on every tick"
    );
    assert_eq!(g.streak(), 0);

    // And the next detach behaves like an ordinary one again.
    let out = g.detached(after(stable_at, Duration::from_secs(60)));
    assert!(out.retract);
    assert!(out.log_edge);
    assert_eq!(out.backoff, None);
}

#[test]
fn stabilized_is_silent_for_an_ordinary_binding() {
    // A bind that was announced immediately must not be announced again
    // when it passes the stability floor.
    let mut g = ChurnGuard::default();
    let t = TestInstant(0);
    assert!(g.bound(t));
    assert!(!g.stabilized(after(t, MIN_STABLE_BINDING + Duration::from_secs(1))));
}
