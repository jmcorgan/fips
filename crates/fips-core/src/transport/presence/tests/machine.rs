//! The machine as a host drives it, on a clock that only the test moves. Each
//! script states one rule as a list of events, each with every effect that
//! answers it; and random sequences of the same events hold the machine to what
//! must always be so.

use super::*;
use crate::testutil::{SplitMix64, TestClock, TestInstant};
use crate::time::Clock;
use crate::transport::presence::AbsencePolicy::{Optional, Required};

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const OTHER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

/// The interface is not there, and nothing is bound.
const AWAY: Seen = Seen {
    up: Some(false),
    named: None,
    held: None,
    running: false,
};
/// The interface is there, and nothing is bound.
const UP: Seen = Seen {
    up: Some(true),
    named: Some(3),
    held: None,
    running: false,
};
/// A binding with nothing wrong.
const FINE: Seen = Seen {
    held: Some(3),
    running: true,
    ..UP
};
/// A binding whose interface went away.
const GONE: Seen = Seen {
    up: Some(false),
    named: None,
    ..FINE
};
/// A binding whose loops have ended.
const DEAD: Seen = Seen {
    running: false,
    ..FINE
};

use Effect::{Bind, FailStart, Forget, Probe, TearDown};
use Made::{At, Failed};

type Effects = Vec<Effect<TestInstant>>;

/// Wait for a link event, or until `ms`.
fn look(ms: u64) -> Effect<TestInstant> {
    Effect::Wait {
        until: TestInstant(ms),
        links: true,
    }
}

/// Wait until `ms`, whatever a link does.
fn pause(ms: u64) -> Effect<TestInstant> {
    Effect::Wait {
        until: TestInstant(ms),
        links: false,
    }
}

/// An edge of a required interface.
fn edge(present: bool) -> Effect<TestInstant> {
    Effect::Edge {
        present,
        health: true,
    }
}

fn tell(tell: Tell) -> Effect<TestInstant> {
    Effect::Tell(tell)
}

fn started(rebind: bool) -> Effect<TestInstant> {
    tell(Tell::Started { rebind })
}

/// A machine and the clock it is handed.
struct Host {
    machine: Machine<TestInstant>,
    clock: TestClock,
}

impl Host {
    fn new(policy: AbsencePolicy) -> Self {
        let clock = TestClock::default();
        Self {
            machine: Machine::new(policy, clock.now()),
            clock,
        }
    }

    /// Move the clock to `ms` after it began.
    fn at(&mut self, ms: u64) -> &mut Self {
        let now = self.clock.now().0;
        self.clock
            .advance(ms.checked_sub(now).expect("time passes"));
        self
    }

    fn start(&mut self) -> Effects {
        self.machine.start(self.clock.now())
    }

    fn wake(&mut self) -> Effects {
        self.machine.wake(self.clock.now())
    }

    fn sees(&mut self, seen: Seen) -> Effects {
        self.machine.probed(self.clock.now(), seen)
    }

    fn made(&mut self, made: Made) -> Effects {
        self.machine.made(self.clock.now(), made)
    }

    fn stop(&mut self) -> Effects {
        self.machine.stop(self.clock.now())
    }

    fn since(&self) -> u64 {
        u64::try_from(self.machine.since(self.clock.now()).as_millis()).expect("it fits")
    }

    /// Look at `ms`, with nothing said before the look.
    fn looks(&mut self, ms: u64, seen: Seen) -> Effects {
        assert_eq!(self.at(ms).wake(), [Probe], "a look at {ms} ms");
        self.sees(seen)
    }

    /// A transport bound by its start, at 0 ms.
    fn bound(policy: AbsencePolicy) -> Self {
        let mut host = Self::new(policy);
        host.start();
        assert_eq!(host.sees(UP), [Bind]);
        host.made(At(MAC));
        assert_eq!(host.machine.presence(), Presence::Present);
        host
    }

    /// A transport whose start, at 0 ms, did not find its interface.
    fn waiting(policy: AbsencePolicy) -> Self {
        let mut host = Self::new(policy);
        host.start();
        host.sees(AWAY);
        assert_eq!(host.machine.presence(), Presence::Absent);
        host
    }
}

// ── The start ─────────────────────────────────────────────────────────

#[test]
fn a_machine_that_was_never_started_is_absent_and_has_counted_nothing() {
    let host = Host::new(Required);
    assert_eq!(host.machine.presence(), Presence::Absent);
    assert_eq!((host.machine.binds(), host.machine.attempts()), (0, 0));
    assert_eq!(host.machine.absence_policy(), Required);
}

#[test]
fn a_start_that_finds_the_interface_binds_it_and_tells_the_node() {
    let mut host = Host::new(Required);
    assert_eq!(host.start(), [Probe]);
    assert_eq!(host.sees(UP), [Bind]);
    assert_eq!(host.machine.presence(), Presence::Binding);
    assert_eq!(
        host.at(5).made(At(MAC)),
        [started(false), edge(true), look(1_005)],
        "a first bind is no recovery, and no change of hardware"
    );
    assert_eq!(host.machine.presence(), Presence::Present);
    assert_eq!((host.machine.binds(), host.machine.attempts()), (1, 0));

    for second in 1..30 {
        let now = second * 1_000 + 5;
        assert_eq!(host.looks(now, FINE), [look(now + 1_000)], "nothing to say");
    }
}

#[test]
fn a_start_without_the_interface_waits_for_it() {
    for (policy, health) in [(Required, true), (Optional, false)] {
        let mut host = Host::new(policy);
        assert_eq!(host.start(), [Probe]);
        assert_eq!(
            host.sees(AWAY),
            [
                tell(Tell::AbsentAtStart),
                Effect::Edge {
                    present: false,
                    health
                },
                look(1_000)
            ],
            "absence of an optional interface is told, and does not count"
        );
        assert_eq!(
            host.looks(1_000, AWAY),
            [look(2_000)],
            "and not said again at each look"
        );
        assert_eq!(
            host.machine.presence(),
            Presence::Absent,
            "nothing is tried"
        );
        assert_eq!(host.machine.attempts(), 0, "absence is no failed bind");

        assert_eq!(host.looks(2_000, UP), [Bind]);
        assert_eq!(
            host.made(At(MAC)),
            [
                started(false),
                tell(Tell::Recovered),
                Effect::Edge {
                    present: true,
                    health
                },
                look(3_000)
            ]
        );
    }
}

#[test]
fn an_interface_that_goes_during_the_bind_of_a_start_is_absent() {
    let mut host = Host::new(Required);
    host.start();
    assert_eq!(host.sees(UP), [Bind]);
    assert_eq!(
        host.made(Made::Absent),
        [tell(Tell::AbsentAtStart), edge(false), look(1_000)]
    );
    assert_eq!(host.machine.presence(), Presence::Absent);
}

#[test]
fn a_look_that_fails_at_the_start_reads_as_absence() {
    let mut host = Host::new(Required);
    host.start();
    assert_eq!(
        host.sees(Seen { up: None, ..AWAY }),
        [tell(Tell::AbsentAtStart), edge(false), look(1_000)]
    );
}

#[test]
fn a_bind_fault_fails_the_start_and_leaves_nothing_behind() {
    let mut host = Host::new(Required);
    host.start();
    host.sees(UP);
    assert_eq!(host.made(Failed), [FailStart], "no edge and no retry");
    assert_eq!(host.machine.presence(), Presence::Absent);
    assert_eq!(host.machine.attempts(), 0);

    assert_eq!(host.at(50).start(), [Probe], "it can be tried again");
    assert_eq!(host.sees(UP), [Bind]);
    assert_eq!(
        host.made(At(MAC)),
        [started(false), edge(true), look(1_050)]
    );
}

// ── How long an absence has lasted ────────────────────────────────────

#[test]
fn a_required_interface_is_reported_once_it_has_been_away_for_ten_seconds() {
    let mut host = Host::waiting(Required);
    assert_eq!(host.looks(9_999, AWAY), [look(10_999)], "still a race");
    assert_eq!(
        host.at(10_999).wake(),
        [tell(Tell::StillAbsent { secs: 10 }), Probe]
    );
    assert_eq!(host.sees(AWAY), [look(11_999)]);
    assert_eq!(host.looks(60_000, AWAY), [look(61_000)], "said once");

    // The next absence is judged by its own length.
    assert_eq!(host.looks(61_000, UP), [Bind]);
    host.made(At(MAC));
    host.looks(80_000, GONE);
    assert_eq!(host.looks(89_999, AWAY), [look(90_999)]);
    assert_eq!(
        host.at(90_000).wake(),
        [pause(90_099)],
        "the gap holds here as well"
    );
    assert_eq!(
        host.at(90_099).wake(),
        [tell(Tell::StillAbsent { secs: 10 }), Probe]
    );
}

#[test]
fn an_absence_is_reported_at_exactly_ten_seconds() {
    let mut host = Host::waiting(Required);
    assert_eq!(
        host.at(10_000).wake(),
        [tell(Tell::StillAbsent { secs: 10 }), Probe]
    );
}

#[test]
fn an_optional_interface_is_never_reported_as_missing() {
    let mut host = Host::waiting(Optional);
    for second in 1..100 {
        assert_eq!(
            host.looks(second * 1_000, AWAY),
            [look(second * 1_000 + 1_000)]
        );
    }
}

#[test]
fn the_time_to_come_up_runs_from_the_start_and_not_from_when_the_transport_was_made() {
    let mut host = Host::new(Required);
    host.at(60_000).start();
    host.sees(AWAY);
    assert_eq!(host.since(), 0);
    assert_eq!(host.looks(61_000, AWAY), [look(62_000)]);
    assert_eq!(host.since(), 1_000);
}

#[test]
fn a_failed_bind_does_not_restart_the_absence_clock() {
    // An interface that is present but refuses to bind goes from absent to
    // binding and back at every retry. If that moved the clock, `since_secs`
    // would read as a young absence forever, and the deadline would never be
    // reached.
    let mut host = Host::waiting(Required);
    assert_eq!(host.looks(1_000, UP), [Bind]);
    assert_eq!(host.since(), 1_000, "a bind in flight is still an absence");
    host.made(Failed);
    assert_eq!(host.looks(2_000, UP), [Bind]);
    host.made(Failed);
    assert_eq!(host.looks(4_000, UP), [Bind]);
    host.made(Failed);
    assert_eq!(host.at(8_000).since(), 8_000);
    assert_eq!(host.looks(8_000, UP), [Bind]);
    host.made(Failed);
    assert_eq!(
        host.at(16_000).wake(),
        [tell(Tell::StillAbsent { secs: 16 }), Probe]
    );
}

#[test]
fn the_clock_restarts_when_the_interface_is_bound_and_when_it_is_lost() {
    let mut host = Host::waiting(Required);
    host.looks(4_000, UP);
    host.made(At(MAC));
    assert_eq!(host.since(), 0);
    host.looks(7_000, FINE);
    assert_eq!(
        host.since(),
        3_000,
        "a look that finds nothing moves nothing"
    );
    host.looks(8_000, GONE);
    assert_eq!(host.since(), 0);
}

// ── When to look ──────────────────────────────────────────────────────

#[test]
fn a_link_event_hard_on_a_look_waits_out_the_gap_and_a_lone_one_for_nothing() {
    let mut host = Host::waiting(Required);
    assert_eq!(
        host.at(30).wake(),
        [pause(100)],
        "the start has just looked"
    );
    assert_eq!(
        host.at(100).wake(),
        [Probe],
        "at the end of the gap, not after"
    );
    assert_eq!(
        host.sees(AWAY),
        [look(1_000)],
        "an event moves the next regular look nowhere"
    );
    assert_eq!(host.at(130).wake(), [pause(200)]);
    assert_eq!(host.looks(200, AWAY), [look(1_000)]);
    assert_eq!(host.looks(700, AWAY), [look(1_000)], "after a quiet time");

    // The regular look falls into the gap of one that an event asked for.
    assert_eq!(host.looks(950, AWAY), [look(1_000)]);
    assert_eq!(host.at(1_000).wake(), [pause(1_050)]);
    assert_eq!(host.looks(1_050, AWAY), [look(2_000)]);
}

// ── The end of a binding ──────────────────────────────────────────────

#[test]
fn a_binding_ends_for_the_first_of_three_reasons() {
    use DetachReason::{Gone, Replaced, SocketDied};
    for (gone, replaced, dead, reason) in [
        (false, false, false, None),
        (false, false, true, Some(SocketDied)),
        (false, true, false, Some(Replaced)),
        (false, true, true, Some(Replaced)),
        (true, false, false, Some(Gone)),
        (true, false, true, Some(Gone)),
        (true, true, false, Some(Gone)),
        (true, true, true, Some(Gone)),
    ] {
        let mut host = Host::bound(Required);
        let seen = Seen {
            up: Some(!gone),
            named: Some(3),
            held: Some(if replaced { -1 } else { 3 }),
            running: !dead,
        };
        let effects = host.looks(20_000, seen);
        let Some(reason) = reason else {
            assert_eq!(effects, [look(21_000)]);
            continue;
        };
        assert_eq!(
            effects,
            [
                TearDown,
                Forget,
                tell(Tell::Detached(reason)),
                edge(false),
                look(21_000)
            ],
            "gone {gone}, replaced {replaced}, dead {dead}"
        );
        assert_eq!(host.machine.presence(), Presence::Absent);
    }
}

#[test]
fn a_look_that_fails_holds_the_binding_and_does_not_hide_a_dead_socket() {
    let mut host = Host::bound(Required);
    assert_eq!(
        host.looks(20_000, Seen { up: None, ..FINE }),
        [tell(Tell::ProbeFailed), look(21_000)]
    );
    assert_eq!(
        host.looks(21_000, Seen { up: None, ..DEAD }),
        [
            tell(Tell::ProbeFailed),
            TearDown,
            Forget,
            tell(Tell::Detached(DetachReason::SocketDied)),
            edge(false),
            look(22_000)
        ]
    );
    assert_eq!(
        host.looks(22_000, Seen { up: None, ..AWAY }),
        [look(23_000)],
        "with no binding to hold there is nothing to say"
    );
}

#[test]
fn a_binding_that_lasted_is_bound_again_at_the_next_look() {
    let mut host = Host::bound(Required);
    host.looks(10_000, GONE);
    assert_eq!(host.looks(10_100, UP), [Bind]);
    assert_eq!(
        host.made(At(MAC)),
        [
            started(true),
            tell(Tell::Recovered),
            edge(true),
            look(11_000)
        ]
    );
    assert_eq!(host.machine.binds(), 2);
}

/// The socket dies a second after each of five binds. The node is told of the
/// first three, and then no more until a binding has lasted.
#[test]
fn bindings_that_die_young_back_off_and_are_told_again_only_once_one_lasts() {
    let detached = tell(Tell::Detached(DetachReason::SocketDied));
    let mut host = Host::bound(Required);
    let mut now = 1_000;
    for (death, back_off) in [(1, 1_000), (2, 2_000), (3, 4_000), (4, 8_000), (5, 16_000)] {
        let mut expected = vec![TearDown, Forget];
        match death {
            1 | 2 => expected.extend([detached, edge(false)]),
            3 => expected.extend([tell(Tell::Churning { streak: 3 }), edge(false)]),
            _ => {}
        }
        expected.push(pause(now + back_off));
        assert_eq!(host.looks(now, DEAD), expected, "death {death}");

        now += back_off;
        let mut expected = vec![Probe];
        if death == 5 {
            // Not bound for that long is reported, whatever it is for.
            expected.insert(0, tell(Tell::StillAbsent { secs: 16 }));
        }
        assert_eq!(host.at(now).wake(), expected, "after death {death}");
        assert_eq!(host.sees(UP), [Bind]);
        let mut expected = vec![started(true)];
        if death < 3 {
            expected.extend([tell(Tell::Recovered), edge(true)]);
        }
        expected.push(look(now + 1_000));
        assert_eq!(host.made(At(MAC)), expected, "after death {death}");
        if death < 5 {
            now += 1_000;
        }
    }

    assert_eq!(host.looks(now + 9_999, FINE), [look(now + 10_999)]);
    assert_eq!(
        host.looks(now + 10_999, FINE),
        [tell(Tell::Stable), edge(true), look(now + 11_999)]
    );
    assert_eq!(
        host.looks(now + 11_999, FINE),
        [look(now + 12_999)],
        "told once"
    );
    // The series is over, so the next end is an ordinary one.
    assert_eq!(
        host.looks(now + 12_999, DEAD),
        [TearDown, Forget, detached, edge(false), look(now + 13_999)]
    );
}

// ── Binds that fail ───────────────────────────────────────────────────

#[test]
fn a_bind_that_keeps_failing_is_told_once_and_backs_off_to_thirty_seconds() {
    let mut host = Host::waiting(Optional);
    let mut now = 1_000;
    for (attempt, back_off) in [1, 2, 4, 8, 16, 30, 30].into_iter().enumerate() {
        assert_eq!(host.looks(now, UP), [Bind]);
        let mut expected = Vec::new();
        if attempt == 0 {
            expected.push(tell(Tell::WontBind));
        }
        now += back_off * 1_000;
        expected.push(pause(now));
        assert_eq!(host.made(Failed), expected, "attempt {}", attempt + 1);
        assert_eq!(host.machine.presence(), Presence::Absent);
        assert_eq!(host.machine.attempts() as usize, attempt + 1);
    }

    assert_eq!(host.looks(now, UP), [Bind]);
    host.made(At(MAC));
    assert_eq!(
        host.machine.attempts(),
        0,
        "a bind that works ends the count"
    );
}

/// An interface that goes between the look and the bind is absent, not faulty:
/// were it counted, the fault that follows would never be logged.
#[test]
fn an_absence_met_by_a_bind_is_not_counted_as_a_failure() {
    let mut host = Host::waiting(Required);
    assert_eq!(host.looks(1_000, UP), [Bind]);
    assert_eq!(host.made(Made::Absent), [look(2_000)], "and not told");
    assert_eq!(host.machine.attempts(), 0);
    assert_eq!(host.looks(2_000, UP), [Bind]);
    assert_eq!(host.made(Failed), [tell(Tell::WontBind), pause(3_000)]);

    assert_eq!(host.looks(3_000, UP), [Bind]);
    assert_eq!(host.made(Made::Absent), [look(4_000)]);
    assert_eq!(host.looks(4_000, UP), [Bind]);
    assert_eq!(
        host.made(Failed),
        [pause(6_000)],
        "the second of its series"
    );
}

// ── What the node is owed ─────────────────────────────────────────────

#[test]
fn an_edge_that_was_refused_is_told_at_the_next_wake_until_it_lands() {
    let mut host = Host::waiting(Required);
    host.machine.refused(false);
    for ms in [1_000, 2_000] {
        assert_eq!(host.at(ms).wake(), [edge(false), Probe]);
        host.machine.refused(false);
        host.sees(AWAY);
    }
    assert_eq!(host.at(3_000).wake(), [edge(false), Probe]);
    host.sees(AWAY);
    assert_eq!(host.at(4_000).wake(), [Probe], "it landed");
}

/// Health is a level, and whoever hears of it does not look for repeats. So an
/// edge that lands takes the place of the one that waits, in both directions: a
/// stale `true` would leave health reading an interface that is gone as present.
#[test]
fn an_edge_that_lands_supersedes_the_one_that_was_refused() {
    let mut host = Host::bound(Required);
    host.machine.refused(true);
    assert_eq!(host.at(20_000).wake(), [edge(true), Probe]);
    host.machine.refused(true);
    assert!(host.sees(GONE).contains(&edge(false)));
    assert_eq!(
        host.at(21_000).wake(),
        [Probe],
        "the `true` is not repeated"
    );
    host.sees(AWAY);

    host.machine.refused(false);
    assert_eq!(host.at(22_000).wake(), [edge(false), Probe]);
    host.machine.refused(false);
    assert_eq!(host.sees(UP), [Bind]);
    assert!(host.made(At(MAC)).contains(&edge(true)));
    assert_eq!(host.at(23_000).wake(), [Probe], "nor is the `false`");
}

/// A binding that was held back has told the node nothing, so its end takes
/// nothing back, and an edge still owed from before stays owed.
#[test]
fn the_end_of_a_binding_that_was_never_told_leaves_what_is_owed() {
    let mut host = Host::bound(Required);
    for (death, bound_at) in [(1_000, 2_000), (3_000, 5_000), (6_000, 10_000)] {
        host.looks(death, DEAD);
        host.looks(bound_at, UP);
        host.made(At(MAC));
    }
    host.machine.refused(false);
    assert_eq!(host.at(11_000).wake(), [edge(false), Probe]);
    host.machine.refused(false);
    assert_eq!(host.sees(DEAD), [TearDown, Forget, pause(19_000)]);
    assert_eq!(host.at(19_000).wake(), [edge(false), Probe]);
}

// ── Stop and restart ──────────────────────────────────────────────────

#[test]
fn a_stop_takes_back_what_is_bound_and_tells_the_node_if_something_was() {
    let mut host = Host::bound(Required);
    assert_eq!(host.at(500).stop(), [TearDown, edge(false)]);
    assert_eq!(host.machine.presence(), Presence::Absent);
    assert_eq!(host.stop(), [], "a second stop finds nothing to do");
    assert_eq!(host.at(2_000).wake(), [], "and nothing comes after it");
    assert_eq!(host.sees(UP), []);

    let mut host = Host::waiting(Required);
    assert_eq!(host.stop(), [TearDown], "the node knows already");
}

#[test]
fn a_stop_restarts_the_clock_of_what_was_bound_and_not_of_an_absence() {
    let mut host = Host::bound(Required);
    host.at(5_000).stop();
    assert_eq!(host.since(), 0);
    host.at(7_000);
    assert_eq!(host.since(), 2_000);

    let mut host = Host::waiting(Required);
    host.at(5_000).stop();
    assert_eq!(host.since(), 5_000);
}

#[test]
fn a_stop_tells_the_node_of_a_binding_that_was_held_back() {
    let mut host = Host::bound(Required);
    for (death, bound_at) in [(1_000, 2_000), (3_000, 5_000), (6_000, 10_000)] {
        host.looks(death, DEAD);
        host.looks(bound_at, UP);
        host.made(At(MAC));
    }
    assert_eq!(host.stop(), [TearDown, edge(false)]);
}

/// A bind cannot be called off. One that ends after the stop has made a socket
/// that nobody else will close.
#[test]
fn a_bind_that_ends_after_the_stop_is_undone() {
    let mut host = Host::waiting(Required);
    assert_eq!(host.looks(1_000, UP), [Bind]);
    assert_eq!(host.stop(), [TearDown]);
    assert_eq!(host.made(At(MAC)), [started(false), TearDown]);
    assert_eq!(host.machine.presence(), Presence::Absent);

    for made in [Made::Absent, Failed] {
        let mut host = Host::waiting(Required);
        host.looks(1_000, UP);
        host.stop();
        assert_eq!(host.made(made), [], "{made:?}");
        assert_eq!(host.machine.attempts(), 0);
    }
}

#[test]
fn a_restart_begins_afresh_and_remembers_that_it_was_bound_before() {
    let mut host = Host::bound(Required);
    for (death, bound_at) in [(1_000, 2_000), (3_000, 5_000), (6_000, 10_000)] {
        host.looks(death, DEAD);
        host.looks(bound_at, UP);
        host.made(At(MAC));
    }
    host.stop();
    host.machine.refused(false);

    assert_eq!(host.at(20_000).start(), [Probe]);
    assert_eq!(host.sees(UP), [Bind]);
    assert_eq!(
        host.made(At(MAC)),
        [started(true), edge(true), look(21_000)],
        "neither the series of young deaths nor the edge it was owed is left"
    );
    assert_eq!(host.machine.binds(), 5);
    assert_eq!(host.looks(21_000, FINE), [look(22_000)]);
}

/// The same outage, met by a second run of the transport, is that run's to
/// report.
#[test]
fn a_restart_reports_a_missing_interface_again_ten_seconds_after_it() {
    let mut host = Host::waiting(Required);
    let missing = [tell(Tell::StillAbsent { secs: 10 }), Probe];
    assert_eq!(host.at(10_000).wake(), missing);
    assert_eq!(host.sees(AWAY), [look(11_000)]);

    host.at(20_000).stop();
    assert_eq!(host.at(30_000).start(), [Probe]);
    host.sees(AWAY);
    assert_eq!(host.looks(39_999, AWAY), [look(40_999)]);
    assert_eq!(host.at(40_999).wake(), missing);
}

// ── Other hardware ────────────────────────────────────────────────────

#[test]
fn a_name_that_comes_back_at_another_mac_is_new_hardware_and_is_told_once() {
    let mut host = Host::bound(Required);
    let mut now = 20_000;
    for (mac, new) in [(MAC, false), (OTHER_MAC, true), (OTHER_MAC, false)] {
        host.looks(now, GONE);
        host.looks(now + 1_000, UP);
        let mut expected = Vec::new();
        if new {
            expected.extend([Forget, tell(Tell::NewHardware)]);
        }
        expected.extend([
            started(true),
            tell(Tell::Recovered),
            edge(true),
            look(now + 2_000),
        ]);
        assert_eq!(host.made(At(mac)), expected, "at {mac:?}");
        now += 20_000;
    }
}

// ── Whatever happens ──────────────────────────────────────────────────

/// A host and the world around it, both of them random, and what has to be so
/// of them.
struct World {
    host: Host,
    rng: SplitMix64,
    /// The interface: up, its index and MAC address, and whether it can be bound.
    up: bool,
    index: u32,
    mac: u8,
    bindable: bool,
    /// The index the socket is bound to, and whether its loops run.
    held: Option<i64>,
    running: bool,
    /// Whether the channel to the node is full.
    full: bool,

    stopped: bool,
    /// What the machine waits for.
    asked: Option<Effect<TestInstant>>,
    /// What the node was last told, and what it could not be told.
    landed: Option<bool>,
    owed: Option<bool>,
    last_probe: Option<TestInstant>,
    /// No bind before this.
    not_before: TestInstant,
    bound_at: TestInstant,
    /// Since when nothing has been bound, while nothing is.
    away_since: TestInstant,
    /// Bindings in a row that died young, counted here as well.
    young: u32,
    binds: u64,
    reported: bool,
}

/// What the effects answer, where it makes a difference to them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum To {
    Start,
    Look,
    Bind(Made),
    Stop,
    Wake,
}

impl World {
    fn new(seed: u64) -> Self {
        let mut rng = SplitMix64::new(seed);
        let policy = AbsencePolicy::from_optional(rng.chance(500));
        Self {
            host: Host::new(policy),
            up: rng.chance(500),
            index: 1,
            mac: 1,
            bindable: true,
            held: None,
            running: false,
            full: false,
            stopped: true,
            asked: None,
            landed: None,
            owed: None,
            last_probe: None,
            not_before: TestInstant(0),
            bound_at: TestInstant(0),
            away_since: TestInstant(0),
            young: 0,
            binds: 0,
            reported: false,
            rng,
        }
    }

    fn now(&self) -> TestInstant {
        self.host.clock.now()
    }

    /// Something changes, or nothing does.
    fn change(&mut self) {
        match self.rng.below(24) {
            0 | 1 => self.up = !self.up,
            2 => {
                self.index += 1;
                self.held = self.held.map(|_| -1);
            }
            3 => self.mac = 3 - self.mac,
            4 | 5 => self.running = false,
            6 => self.bindable = !self.bindable,
            7 => self.full = !self.full,
            _ => {}
        }
    }

    /// The next thing the host does.
    fn step(&mut self) {
        self.change();
        if !self.stopped && self.rng.chance(20) {
            // A stop in the middle of whatever was asked for. What that comes to
            // is then reported all the same.
            let asked = self.asked.take();
            let effects = self.host.stop();
            self.carry_out(To::Stop, effects);
            self.stopped = true;
            if matches!(asked, Some(Effect::Probe | Effect::Bind)) {
                self.asked = asked;
                self.answer();
            }
            assert_eq!(self.asked, None, "a stopped transport waits for nothing");
            assert_eq!(self.held, None, "a stopped transport holds no socket");
            return;
        }
        if self.stopped {
            self.host.clock.advance(self.rng.below(2_000));
            self.stopped = false;
            self.last_probe = None;
            self.not_before = self.now();
            self.away_since = self.now();
            self.young = 0;
            self.owed = None;
            self.reported = false;
            let effects = self.host.start();
            self.carry_out(To::Start, effects);
            return;
        }
        self.answer();
    }

    /// Do what the machine asked for, and report it.
    fn answer(&mut self) {
        match self.asked.take() {
            Some(Effect::Probe) => {
                self.host.clock.advance(self.rng.below(5));
                let seen = Seen {
                    up: (!self.rng.chance(50)).then_some(self.up),
                    named: self.up.then_some(self.index),
                    held: self.held,
                    running: self.held.is_some() && self.running,
                };
                let effects = self.host.sees(seen);
                self.carry_out(To::Look, effects);
            }
            Some(Effect::Bind) => {
                self.host.clock.advance(self.rng.below(5));
                let made = match (self.up, self.bindable) {
                    (false, _) => Made::Absent,
                    (true, false) => Failed,
                    (true, true) => At([2, 0, 0, 0, 0, self.mac]),
                };
                if let At(_) = made {
                    assert_eq!(self.held, None, "the binding before was not torn down");
                    self.held = Some(self.index.into());
                    self.running = true;
                    self.bound_at = self.now();
                    self.binds += 1;
                }
                let effects = self.host.made(made);
                self.carry_out(To::Bind(made), effects);
            }
            Some(Effect::Wait { until, links }) => {
                let left = until.0.saturating_sub(self.now().0);
                let early = links && self.rng.chance(300);
                let wait = if early {
                    self.rng.below(left + 1)
                } else {
                    left
                };
                self.host.clock.advance(wait);
                let effects = self.host.wake();
                self.carry_out(To::Wake, effects);
            }
            other => panic!("the machine waits for {other:?}"),
        }
    }

    fn carry_out(&mut self, to: To, effects: Effects) {
        let now = self.now();
        for (i, effect) in effects.iter().enumerate() {
            match *effect {
                Effect::TearDown => {
                    if self.held.take().is_some() {
                        let age = now.saturating_duration_since(self.bound_at);
                        self.young = if age < Duration::from_secs(10) {
                            self.young + 1
                        } else {
                            0
                        };
                        if self.young > 0 {
                            self.not_before = deadline(now, bind_backoff(self.young));
                        }
                        self.reported = false;
                        self.away_since = now;
                    } else {
                        assert!(to == To::Stop, "nothing was bound");
                    }
                }
                Effect::Edge { present, health } => {
                    assert_eq!(health, self.host.machine.absence_policy() == Required);
                    if self.full {
                        self.owed = Some(present);
                        self.host.machine.refused(present);
                    } else {
                        self.owed = None;
                        self.landed = Some(present);
                    }
                }
                Effect::Tell(Tell::StillAbsent { secs }) => {
                    assert!(secs >= 10, "reported after {secs} s");
                    assert_eq!(self.host.machine.absence_policy(), Required);
                    assert!(!self.reported, "an absence is reported twice");
                    self.reported = true;
                }
                Effect::Forget | Effect::Tell(_) => {}
                asked => {
                    assert_eq!(i + 1, effects.len(), "{asked:?} is not the last effect");
                    self.asked = Some(asked);
                }
            }
        }
        match self.asked {
            Some(Effect::Probe) => {
                if let Some(last) = self.last_probe.replace(now) {
                    let gap = now.saturating_duration_since(last);
                    assert!(gap >= Duration::from_millis(100), "two looks in {gap:?}");
                }
                let away = now.saturating_duration_since(self.away_since);
                let missed = self.held.is_none() && away >= Duration::from_secs(10);
                let optional = self.host.machine.absence_policy() == Optional;
                assert!(
                    !missed || self.reported || optional,
                    "away for {away:?} and not reported"
                );
            }
            Some(Effect::Bind) => {
                assert!(now >= self.not_before, "a bind inside a back-off");
            }
            Some(Effect::FailStart) => {
                assert_eq!(to, To::Bind(Failed));
                assert_eq!(self.held, None);
                self.asked = None;
                self.stopped = true;
            }
            Some(_) => {
                if to == To::Bind(Failed) {
                    let failed = self.host.machine.attempts();
                    self.not_before = deadline(now, bind_backoff(failed));
                }
                self.node_knows();
            }
            None => {}
        }
        let bound = self.host.machine.presence() == Presence::Present;
        assert_eq!(bound, self.held.is_some(), "the socket is the presence");
        assert_eq!(self.host.machine.binds(), self.binds);
    }

    /// The node has the truth, or is owed it, or it is held back until the
    /// binding has lasted.
    fn node_knows(&self) {
        let bound = self.held.is_some();
        let held_back = bound && self.young >= 3;
        assert!(
            held_back || self.owed.or(self.landed) == Some(bound),
            "bound {bound}, and the node was told {:?} and is owed {:?}",
            self.landed,
            self.owed
        );
    }
}

/// A failure names the seed, which replays it.
#[test]
fn nothing_that_can_happen_breaks_a_rule() {
    let mut binds = 0;
    for seed in 0..500 {
        let replay = std::panic::catch_unwind(|| {
            let mut world = World::new(seed);
            for _ in 0..400 {
                world.step();
            }
            world.binds
        });
        binds += replay.unwrap_or_else(|_| panic!("seed {seed} breaks a rule"));
    }
    assert!(binds > 5_000, "the sequences bound only {binds} times");
}
