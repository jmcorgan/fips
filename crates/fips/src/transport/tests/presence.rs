//! The presence state and its absence clock.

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
fn every_phase_survives_the_byte_it_is_stored_as() {
    for phase in [Presence::Absent, Presence::Binding, Presence::Present] {
        assert_eq!(phase_of(byte_of(phase)), phase);
    }
    // Anything else reads as absent rather than panicking.
    assert_eq!(phase_of(99), Presence::Absent);
}
