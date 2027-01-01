//! What a held packet's fate, its age and the routing hold are, over time.

use super::{BLOOM_CONVERGENCE_HOLD, HeldFate, HeldStamp, Restamp, RoutingHold, held_fate};
use crate::proto::probe::LookupOutcomeKind;
use std::time::{Duration, Instant};

#[test]
fn held_fate_holds_only_while_a_lookup_is_pending_or_inside_the_hold_for_unconverged_routing() {
    use HeldFate::{Answer, Discard, Hold};
    use LookupOutcomeKind::*;
    let table = [
        (Sent, true, false, Hold),
        (Sent, false, false, Hold),
        (Sent, false, true, Hold),
        (Deduplicated, true, false, Hold),
        (Deduplicated, false, false, Hold),
        (Deduplicated, false, true, Hold),
        (BloomMiss, true, false, Hold),
        (BloomMiss, true, true, Hold),
        (BloomMiss, false, false, Answer),
        (BloomMiss, false, true, Discard),
        (ZeroFanout, true, false, Hold),
        (ZeroFanout, true, true, Hold),
        (ZeroFanout, false, false, Answer),
        (ZeroFanout, false, true, Discard),
        (Suppressed, true, false, Hold),
        (Suppressed, true, true, Hold),
        (Suppressed, false, false, Answer),
        (Suppressed, false, true, Discard),
    ];
    for (kind, in_hold, routed, want) in table {
        assert_eq!(
            held_fate(kind, in_hold, routed),
            want,
            "{kind:?}, in_hold={in_hold}, routed={routed}"
        );
    }
}

#[test]
fn a_held_stamp_restarts_on_each_lookup_sent_and_session_started_but_only_once_for_packets_riding_a_lookup()
 {
    let t0 = Instant::now();
    let at = |secs| t0 + Duration::from_secs(secs);

    let mut ridden = HeldStamp::new(t0);
    ridden.restart(Restamp::LookupRidden, at(30));
    assert_eq!(ridden.since, at(30), "the first ride restarts the age");
    ridden.restart(Restamp::LookupRidden, at(60));
    ridden.restart(Restamp::LookupRidden, at(90));
    assert_eq!(ridden.since, at(30), "later rides leave it alone");

    let mut sent = HeldStamp::new(t0);
    sent.restart(Restamp::LookupSent, at(10));
    sent.restart(Restamp::LookupRidden, at(20));
    assert_eq!(
        sent.since,
        at(10),
        "a ride after a sent lookup adds nothing"
    );
    sent.restart(Restamp::LookupSent, at(40));
    assert_eq!(sent.since, at(40), "each new lookup restarts the age");
    sent.restart(Restamp::SessionStarted, at(50));
    assert_eq!(sent.since, at(50), "a session start restarts the age");
    sent.restart(Restamp::SessionStarted, at(70));
    assert_eq!(sent.since, at(70), "and so does each later one");

    let mut session = HeldStamp::new(t0);
    session.restart(Restamp::SessionStarted, at(5));
    session.restart(Restamp::LookupRidden, at(15));
    assert_eq!(
        session.since,
        at(15),
        "a session start does not use up the one ride"
    );
}

#[test]
fn routing_hold_is_active_with_no_peers_and_for_the_hold_after_peers_appear_and_rearms_after_they_all_go()
 {
    let t0 = Instant::now();
    let mut hold = RoutingHold::default();
    assert!(hold.active(t0), "no observation yet means no peers");

    hold.observe(false, t0);
    assert!(hold.active(t0 + Duration::from_secs(600)), "no peers: held");

    let up = t0 + Duration::from_secs(1);
    hold.observe(true, up);
    assert!(hold.active(up));
    assert!(hold.active(up + BLOOM_CONVERGENCE_HOLD - Duration::from_millis(1)));
    assert!(!hold.active(up + BLOOM_CONVERGENCE_HOLD));

    // Still having peers does not move the start.
    hold.observe(true, up + Duration::from_secs(20));
    assert!(!hold.active(up + BLOOM_CONVERGENCE_HOLD));

    // All peers gone: held again, and the next peer re-arms the hold.
    let down = up + Duration::from_secs(100);
    hold.observe(false, down);
    assert!(hold.active(down));
    let back = down + Duration::from_secs(5);
    hold.observe(true, back);
    assert!(hold.active(back + BLOOM_CONVERGENCE_HOLD - Duration::from_millis(1)));
    assert!(!hold.active(back + BLOOM_CONVERGENCE_HOLD));
}
