//! The presence state and its absence clock, the bind back-off, the absence
//! policy's labels, and the damping of bindings that keep dying young.

use super::*;
use std::sync::Arc;

#[test]
fn presence_starts_absent() {
    let p = PresenceState::new();
    assert_eq!(p.presence(), Presence::Absent);
    assert_eq!(p.binds(), 0);
    assert_eq!(p.attempts(), 0);
    assert!(p.last_mac().is_none());
}

#[test]
fn transition_reports_edges_only() {
    let p = PresenceState::new();
    assert!(p.transition(Presence::Binding));
    assert!(!p.transition(Presence::Binding));
    assert!(p.transition(Presence::Present));
}

#[test]
fn bind_records_mac_and_clears_attempts() {
    let p = PresenceState::new();
    p.record_attempt();
    p.record_attempt();
    assert_eq!(p.attempts(), 2);

    let mac = [0x02, 0, 0, 0, 0, 1];
    assert!(!p.record_bind(mac), "first bind is not a hardware change");
    assert_eq!(p.attempts(), 0);
    assert_eq!(p.binds(), 1);
    assert_eq!(p.presence(), Presence::Present);
    assert_eq!(p.last_mac(), Some(mac));
}

#[test]
fn rebind_on_same_mac_is_not_a_hardware_change() {
    let p = PresenceState::new();
    let mac = [0x02, 0, 0, 0, 0, 1];
    p.record_bind(mac);
    p.transition(Presence::Absent);
    assert!(!p.record_bind(mac));
    assert_eq!(p.binds(), 2);
}

#[test]
fn rebind_on_different_mac_is_a_hardware_change() {
    let p = PresenceState::new();
    p.record_bind([0x02, 0, 0, 0, 0, 1]);
    p.transition(Presence::Absent);
    assert!(p.record_bind([0x02, 0, 0, 0, 0, 2]));
}

#[test]
fn backoff_climbs_to_a_ceiling() {
    assert_eq!(bind_backoff(0), Duration::from_secs(1));
    assert_eq!(bind_backoff(1), Duration::from_secs(1));
    assert_eq!(bind_backoff(2), Duration::from_secs(2));
    assert_eq!(bind_backoff(3), Duration::from_secs(4));
    assert_eq!(bind_backoff(6), Duration::from_secs(30));
    assert_eq!(bind_backoff(u32::MAX), Duration::from_secs(30));
}

#[test]
fn the_error_deadline_outlasts_an_ordinary_bring_up_race() {
    // The window has to clear the races it exists to absorb — a veth
    // arriving a fraction of a second late, a container starting — while
    // staying short enough that a radio which never appears is named
    // during the boot somebody is watching. It is also the one deadline:
    // start-time absence and a runtime detach share it.
    assert!(
        ABSENCE_ERROR_AFTER >= Duration::from_secs(5),
        "shorter than a bring-up race would report the ordinary case"
    );
    assert!(
        ABSENCE_ERROR_AFTER <= Duration::from_secs(60),
        "longer and a required interface that never appears goes unsaid \
         for the whole boot"
    );
}

// ── The absence clock measures an episode, not a phase ────────────────

#[test]
fn a_failed_bind_does_not_restart_the_absence_clock() {
    // An interface that is present but refuses to bind walks
    // Absent → Binding → Absent on every retry. If those edges reset the
    // clock, `since_secs` reads as a one-second-old absence forever and
    // the error deadline is never reached — so a permission error would
    // sit silently behind a healthy-looking counter.
    let p = PresenceState::new();
    std::thread::sleep(Duration::from_millis(30));
    let before = p.since();

    assert!(p.transition(Presence::Binding));
    assert!(p.transition(Presence::Absent));
    assert!(p.transition(Presence::Binding));
    assert!(p.transition(Presence::Absent));

    assert!(
        p.since() >= before,
        "the absence clock ran backwards across failed binds"
    );
}

#[test]
fn the_clock_restarts_only_when_boundness_changes() {
    let p = PresenceState::new();
    std::thread::sleep(Duration::from_millis(30));

    // Absent → Present restarts it: a new episode began.
    p.record_bind([0x02, 0, 0, 0, 0, 1]);
    assert!(p.since() < Duration::from_millis(30));

    std::thread::sleep(Duration::from_millis(30));
    let bound_for = p.since();

    // Present → Present is not an edge at all.
    assert!(!p.transition(Presence::Present));
    assert!(p.since() >= bound_for);

    // Present → Absent restarts it: the episode ended.
    assert!(p.transition(Presence::Absent));
    assert!(p.since() < Duration::from_millis(30));
}

// ── Poisoning must not be a stuck state ───────────────────────────────

#[test]
fn a_poisoned_lock_still_reports_presence() {
    // `.ok()`-style handling would make a poisoned lock read as "no MAC,
    // no socket, tasks dead" — a transport reporting itself present while
    // every send fails, and a binder rebinding once a second forever.
    // Poisoning carries no information about plain data, so it is ignored.
    let p = Arc::new(PresenceState::new());
    p.record_bind([0x02, 0, 0, 0, 0, 7]);

    let poisoner = Arc::clone(&p);
    let panicked = std::thread::spawn(move || {
        let _guard = poisoner.last_mac.write().unwrap();
        panic!("poison the lock while holding it");
    })
    .join();
    assert!(panicked.is_err(), "the helper thread was supposed to panic");
    assert!(
        p.last_mac.is_poisoned(),
        "the lock was supposed to be poisoned"
    );

    assert_eq!(
        p.last_mac(),
        Some([0x02, 0, 0, 0, 0, 7]),
        "a poisoned lock must not erase the binding"
    );
    // And the clock still answers rather than collapsing to zero.
    let _ = p.since();
}

// ── Rebind churn ──────────────────────────────────────────────────────

#[test]
fn a_healthy_bind_and_detach_is_not_churn() {
    let mut g = ChurnGuard::new();
    let t0 = Instant::now();
    assert!(g.bound(t0).announce, "a first bind is a recovery");

    // Held well past the stability floor, then lost.
    let out = g.detached(t0 + MIN_STABLE_BINDING + Duration::from_secs(60));
    assert!(out.retract, "an announced binding must be retracted");
    assert!(out.log_edge, "an isolated detach is worth a line");
    assert!(!out.entered_churn);
    assert_eq!(out.backoff, None, "one clean outage must not back off");
    assert_eq!(g.streak(), 0);
}

#[test]
fn an_unseeded_guard_retracts_nothing_and_never_repairs_itself() {
    // Why `binder_loop` seeds the guard when it inherits a binding from
    // `start_async`, rather than leaving it fresh.
    //
    // A guard that was never told about a bind believes it has announced
    // nothing, so it asks for no retraction — and health, which learned
    // `present: true` from the inline bind, would keep reading `Full` with
    // the interface gone. `stabilized` cannot rescue it either: with no
    // `bound_at` there is nothing for it to judge stable.
    let mut g = ChurnGuard::new();
    let t0 = Instant::now();

    assert!(
        !g.stabilized(t0 + MIN_STABLE_BINDING + Duration::from_secs(60)),
        "a guard with no recorded bind has nothing to stabilize"
    );

    let out = g.detached(t0 + Duration::from_secs(60));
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
    let mut g = ChurnGuard::new();
    let t0 = Instant::now();
    g.bound(t0);

    let out = g.detached(t0 + MIN_STABLE_BINDING + Duration::from_secs(60));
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
    let mut g = ChurnGuard::new();
    let mut t = Instant::now();

    for expected in [1u64, 2, 4] {
        g.bound(t);
        t += Duration::from_secs(1);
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
    let mut g = ChurnGuard::new();
    let mut t = Instant::now();

    // The detaches below the threshold are still news and still logged.
    for _ in 0..CHURN_THRESHOLD - 1 {
        assert!(g.bound(t).announce);
        t += Duration::from_secs(1);
        let out = g.detached(t);
        assert!(out.log_edge, "the first few detaches are still news");
        assert!(!out.entered_churn);
    }

    // The detach that crosses the threshold reports the churn instead of
    // the edge: one line saying "this keeps happening", not two saying
    // "it happened" and "it keeps happening".
    assert!(g.bound(t).announce);
    t += Duration::from_secs(1);
    let crossing = g.detached(t);
    assert!(crossing.entered_churn, "crossing must be announced once");
    assert!(!crossing.log_edge, "the churn line replaces the edge line");

    // Past the threshold: bindings are no longer announced as recoveries,
    // so node health stays put instead of flapping every second, and the
    // edges stop being logged.
    for _ in 0..5 {
        assert!(!g.bound(t).announce, "a churning bind is not a recovery");
        t += Duration::from_secs(1);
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
    let mut g = ChurnGuard::new();
    let mut t = Instant::now();
    let mut last = None;
    for _ in 0..12 {
        g.bound(t);
        t += Duration::from_secs(1);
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
    let mut g = ChurnGuard::new();
    let mut t = Instant::now();

    // Churn into the held-back state.
    for _ in 0..CHURN_THRESHOLD + 1 {
        g.bound(t);
        t += Duration::from_secs(1);
        g.detached(t);
    }
    assert!(!g.bound(t).announce);

    // Not yet stable: still nothing to say.
    assert!(!g.stabilized(t + Duration::from_secs(1)));

    // Survived the floor: announce exactly once, and the streak is over.
    let stable_at = t + MIN_STABLE_BINDING;
    assert!(
        g.stabilized(stable_at),
        "a binding that lasts is a recovery"
    );
    assert!(
        !g.stabilized(stable_at + Duration::from_secs(60)),
        "recovery is announced once, not on every tick"
    );
    assert_eq!(g.streak(), 0);

    // And the next detach behaves like an ordinary one again.
    let out = g.detached(stable_at + Duration::from_secs(60));
    assert!(out.retract);
    assert!(out.log_edge);
    assert_eq!(out.backoff, None);
}

#[test]
fn stabilized_is_silent_for_an_ordinary_binding() {
    // A bind that was announced immediately must not be announced again
    // when it passes the stability floor.
    let mut g = ChurnGuard::new();
    let t = Instant::now();
    assert!(g.bound(t).announce);
    assert!(!g.stabilized(t + MIN_STABLE_BINDING + Duration::from_secs(1)));
}

#[test]
fn policy_labels() {
    assert_eq!(AbsencePolicy::from_optional(true), AbsencePolicy::Optional);
    assert_eq!(AbsencePolicy::from_optional(false), AbsencePolicy::Required);
    assert!(AbsencePolicy::Optional.is_optional());
    assert!(!AbsencePolicy::Required.is_optional());
    assert_eq!(AbsencePolicy::Required.as_str(), "required");
    // Both labels, not just one. `show_transports` renders this string and
    // fipstop's severity split keys on it, so a swapped pair would paint
    // every expected interface as the tolerated kind and vice versa —
    // while a test that checks only `Required` stays green through it.
    assert_eq!(AbsencePolicy::Optional.as_str(), "optional");
}

#[test]
fn a_first_bind_is_not_a_hardware_change() {
    // The boundary the flush hangs off. `record_bind` returns "different
    // hardware", and on the very first bind there is no previous MAC to
    // differ from — so it must answer false, or every clean start would
    // drop a neighbour cache it had just built and log a hardware swap
    // that never happened.
    let state = PresenceState::new();
    assert!(
        !state.record_bind([1, 2, 3, 4, 5, 6]),
        "the first bind has nothing to differ from"
    );
    assert_eq!(state.binds(), 1);
    assert_eq!(state.presence(), Presence::Present);
}

#[test]
fn a_rebind_on_new_hardware_reports_the_change_once() {
    // And it reports the change once, not on every subsequent bind: the
    // caller drops its cached neighbours on a `true`, so a sticky answer
    // would flush the cache on every rebind forever.
    let state = PresenceState::new();
    state.record_bind([1, 2, 3, 4, 5, 6]);

    assert!(
        state.record_bind([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
        "a name returning on a different MAC is different hardware"
    );
    assert!(
        !state.record_bind([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
        "the same hardware rebinding is not a change"
    );
    assert_eq!(state.binds(), 3);
}

#[test]
fn every_presence_label_is_distinct_and_round_trips() {
    // The labels are the operator-facing vocabulary — `show_transports`
    // emits them and the fipstop State column renders them — and
    // `Presence::as_str` had no test at all, so `binding` in particular was
    // never observed by anything.
    use std::collections::HashSet;
    let all = [Presence::Absent, Presence::Binding, Presence::Present];
    let labels: HashSet<&str> = all.iter().map(|p| p.as_str()).collect();
    assert_eq!(labels.len(), 3, "each phase needs its own label");
    assert!(labels.contains("binding"));

    for phase in all {
        assert_eq!(
            Presence::from_u8(phase.as_u8()),
            phase,
            "{phase} must survive the atomic round trip the state uses"
        );
        assert_eq!(phase.to_string(), phase.as_str(), "Display must agree");
    }

    // Anything outside the enum reads as absent rather than panicking: the
    // byte comes out of an AtomicU8 that a torn write could leave at any
    // value, and the safe answer there is "not bound".
    assert_eq!(Presence::from_u8(99), Presence::Absent);
}
