//! The rules the presence machine goes by: the back-off and the deadlines, the
//! labels an operator reads, and when and why a binding is over.

use super::*;
use alloc::string::ToString;
use std::collections::HashSet;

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
fn every_presence_label_is_distinct() {
    // The labels are the operator-facing vocabulary — `show_transports`
    // emits them and the fipstop State column renders them.
    let all = [Presence::Absent, Presence::Binding, Presence::Present];
    let labels: HashSet<&str> = all.iter().map(|p| p.as_str()).collect();
    assert_eq!(labels.len(), 3, "each phase needs its own label");
    assert!(labels.contains("binding"));
    for phase in all {
        assert_eq!(phase.to_string(), phase.as_str(), "Display must agree");
    }
}

#[test]
fn every_detach_classification_is_total_and_ordered() {
    // All eight probe combinations, because the branch between them was
    // the untested part. `Replaced` and `SocketDied` are otherwise
    // unreachable from a test: both need a bind that succeeded and then a
    // specific external event, and the integration suite cannot arrange
    // the recreate deterministically either — the netlink event from a
    // delete is acted on within microseconds, so `Gone` wins that race.
    use DetachReason::{Gone, Replaced, SocketDied};

    // (gone, replaced, dead) -> expected
    let cases = [
        ((false, false, false), None),
        ((false, false, true), Some(SocketDied)),
        ((false, true, false), Some(Replaced)),
        ((false, true, true), Some(Replaced)),
        ((true, false, false), Some(Gone)),
        ((true, false, true), Some(Gone)),
        ((true, true, false), Some(Gone)),
        ((true, true, true), Some(Gone)),
    ];
    for ((gone, replaced, dead), expected) in cases {
        assert_eq!(
            classify(gone, replaced, dead),
            expected,
            "classify({gone}, {replaced}, {dead})"
        );
    }
}

#[test]
fn a_healthy_binding_is_the_only_unclassified_state() {
    // The gate the loop actually uses: anything other than all-three-false
    // is a detach. Stated separately from the table so a future fourth
    // probe cannot be added and silently default to "still bound".
    assert!(classify(false, false, false).is_none());
    for (gone, replaced, dead) in [
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        assert!(
            classify(gone, replaced, dead).is_some(),
            "a failing probe must detach"
        );
    }
}

#[test]
fn detach_reason_labels_are_the_ones_greppers_expect() {
    // These strings are an interface: operators grep the detach log line
    // for them.
    assert_eq!(DetachReason::Gone.as_str(), "interface down");
    assert_eq!(DetachReason::Replaced.as_str(), "interface replaced");
    assert_eq!(DetachReason::SocketDied.as_str(), "socket died");

    // And they are distinct, or a grep cannot tell two causes apart.
    let labels = HashSet::from([
        DetachReason::Gone.as_str(),
        DetachReason::Replaced.as_str(),
        DetachReason::SocketDied.as_str(),
    ]);
    assert_eq!(labels.len(), 3);
}

#[test]
fn the_probe_floor_sits_under_the_poll_interval() {
    // The floor coalesces a firehose event source (`PF_ROUTE` on macOS has
    // no group filter, so it delivers every routing message on the box)
    // without becoming the thing that governs detection latency. If it
    // ever reached the poll interval it would be the cadence rather than a
    // bound on it.
    assert!(PROBE_GAP < PROBE_EVERY);
    assert!(!PROBE_GAP.is_zero(), "a zero floor coalesces nothing");
}

#[test]
fn a_device_is_replaced_when_its_name_has_another_index_or_the_socket_has_none() {
    assert!(!replaced(Some(3), Some(3)), "the same device");
    assert!(replaced(Some(4), Some(3)), "recreated under its name");
    assert!(
        replaced(Some(3), Some(-1)),
        "a device that left and came back keeps its index, and the socket has lost it"
    );
    assert!(!replaced(None, Some(3)), "a name that is gone is absence");
    assert!(!replaced(Some(3), None), "nothing is bound");
}
