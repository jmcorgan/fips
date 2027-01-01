//! When the sessions report what they measure, and what a tick whose reports
//! fail comes to (`../reports.rs`).

use super::*;
use crate::config::SessionMmpConfig;
use crate::node::session::effect::{
    Ask, ReportKind, Sent, SessionEffect, SessionNote, SessionStep, What,
};
use crate::proto::mmp::MmpMode;
use fips_core::utils::verdict::{Cause, Verdict};

/// When the tick under test begins.
const NOW: u64 = 1_000_000;

fn dest(n: u8) -> NodeAddr {
    NodeAddr::from_bytes([n; 16])
}

/// Hold an established session to `dest` that reports by `mode`, with a report
/// on what it sent, one on what it received and a path MTU all due. It has just
/// logged what it measures.
fn hold(s: &mut Sessions, dest: NodeAddr, mode: MmpMode) {
    let (_, ours) = xx_pair(1, 2);
    let mut entry = entry_as(ours, false);
    entry.init_mmp(&SessionMmpConfig {
        mode,
        ..SessionMmpConfig::default()
    });
    let mmp = entry.mmp_mut().expect("it measures");
    mmp.mark_logged(NOW);
    s.insert(dest, entry);
    arm(s, dest);
}

/// Let traffic both ways make every report of the session to `dest` due.
fn arm(s: &mut Sessions, dest: NodeAddr) {
    let mmp = s.get_mut(&dest).and_then(SessionEntry::mmp_mut);
    let mmp = mmp.expect("it measures");
    mmp.sender.record_sent(1, 100, 500);
    mmp.receiver.record_recv(1, 100, 500, false, NOW);
    mmp.path_mtu.observe_incoming_mtu(1200);
}

/// What `effects` ask to be sent, each with whom it is for; a line is `None`.
fn asked(effects: &[SessionEffect]) -> Vec<Option<(NodeAddr, ReportKind)>> {
    let ask = |effect: &SessionEffect| match effect {
        SessionEffect::Send(Ask::Report { dest, kind, .. }) => Some((*dest, *kind)),
        _ => None,
    };
    effects.iter().map(ask).collect()
}

#[test]
fn a_session_sends_the_reports_of_its_mode_in_order_and_the_path_mtu_in_every_mode() {
    use ReportKind::{OurSends, PathMtu, TheirSends};
    for (mode, kinds) in [
        (MmpMode::Full, vec![OurSends, TheirSends, PathMtu]),
        (MmpMode::Lightweight, vec![TheirSends, PathMtu]),
        (MmpMode::Minimal, vec![PathMtu]),
    ] {
        let mut s = sessions(1);
        hold(&mut s, dest(1), mode);
        let effects = s.reports(NOW);
        let mut want: Vec<_> = kinds.iter().map(|kind| Some((dest(1), *kind))).collect();
        want.push(None);
        assert_eq!(asked(&effects), want, "defect: {mode}");
        assert_eq!(
            effects.last(),
            Some(&SessionEffect::Step(SessionStep::Settle)),
            "the tick is counted after its last report"
        );
    }
}

/// The path MTU is about the path and not the traffic, so it waits for no other
/// report.
#[test]
fn a_path_mtu_that_is_due_alone_is_sent_in_every_mode() {
    for mode in [MmpMode::Full, MmpMode::Lightweight, MmpMode::Minimal] {
        let mut s = sessions(1);
        let (_, ours) = xx_pair(1, 2);
        let mut entry = entry_as(ours, false);
        entry.init_mmp(&SessionMmpConfig {
            mode,
            ..SessionMmpConfig::default()
        });
        let mmp = entry.mmp_mut().expect("it measures");
        mmp.mark_logged(NOW);
        mmp.path_mtu.observe_incoming_mtu(1200);
        s.insert(dest(1), entry);
        let want = [Some((dest(1), ReportKind::PathMtu)), None];
        assert_eq!(asked(&s.reports(NOW)), want, "defect: {mode}");
    }
}

#[test]
fn a_session_with_nothing_due_asks_for_nothing() {
    let mut s = sessions(1);
    dial(&mut s);
    let (_, ours) = xx_pair(1, 2);
    let mut entry = entry_as(ours, false);
    entry.init_mmp(&SessionMmpConfig::default());
    entry.mmp_mut().expect("it measures").mark_logged(NOW);
    s.insert(dest(1), entry);
    assert_eq!(s.reports(NOW), []);
}

#[test]
fn each_session_logs_once_an_interval_and_every_line_comes_before_the_first_report() {
    let mut s = sessions(1);
    for n in 1..4 {
        hold(&mut s, dest(n), MmpMode::Full);
    }
    let interval = SessionMmpConfig::default().log_interval_secs * 1000;
    let effects = s.reports(NOW + interval);
    let line = |effect: &SessionEffect| matches!(effect, SessionEffect::Note(SessionNote::Metrics(m)) if m.sent == 1);
    assert_eq!(effects.iter().take_while(|effect| line(effect)).count(), 3);
    assert_eq!(effects.iter().filter(|effect| line(effect)).count(), 3);

    let sends: Vec<_> = asked(&effects).into_iter().flatten().collect();
    let whom: Vec<NodeAddr> = sends.iter().map(|(dest, _)| *dest).collect();
    assert_eq!(whom.len(), 9);
    for three in whom.chunks(3) {
        assert!(
            three.iter().all(|dest| *dest == three[0]),
            "defect: a session's reports are apart: {whom:?}"
        );
    }
    let again = s.reports(NOW + interval + 1);
    assert!(
        !again.iter().any(line),
        "defect: a line within the interval"
    );
}

/// Answer one report to each of `came` as it says, and count the tick. Returns
/// the lines.
fn tick(s: &mut Sessions, came: &[(NodeAddr, bool)]) -> Vec<SessionEffect> {
    let mut lines = Vec::new();
    for (dest, good) in came {
        let sent = Sent {
            dest: *dest,
            what: What::Report(0x11),
            frame: None,
            wire: 0,
        };
        let verdict = match good {
            true => Verdict::Accepted,
            false => Verdict::Refused(Cause::new("no route")),
        };
        lines.extend(s.sent(sent, verdict));
    }
    lines.extend(s.step(SessionStep::Settle));
    lines
}

fn failures(s: &Sessions, dest: NodeAddr) -> u32 {
    let mmp = s.get(&dest).and_then(SessionEntry::mmp);
    mmp.expect("it measures").sender.consecutive_send_failures()
}

#[test]
fn a_tick_is_a_failed_one_for_a_destination_only_if_every_report_to_it_failed() {
    let mut s = sessions(1);
    for n in 1..4 {
        hold(&mut s, dest(n), MmpMode::Full);
        tick(&mut s, &[(dest(n), false)]);
        assert_eq!(failures(&s, dest(n)), 1, "precondition");
    }
    let came = [(2, false), (1, true), (3, true), (1, false), (2, false)];
    let lines = tick(&mut s, &came.map(|(n, good)| (dest(n), good)));
    assert_eq!(lines.len(), 3, "a line for each that failed");
    assert_eq!(
        [1, 2, 3].map(|n| failures(&s, dest(n))),
        [0, 2, 0],
        "defect: one good report is enough, and a tick counts once"
    );
}

/// The lines stop, and the end of a long row of failed ticks has one.
#[test]
fn failed_ticks_are_logged_three_times_then_once_that_they_are_not_and_their_end_after_that() {
    let mut s = sessions(1);
    hold(&mut s, dest(1), MmpMode::Full);
    let failed = || SessionNote::ReportFailed(dest(1), 0x11, Cause::new("no route"));
    let bad = [(dest(1), false)];
    for _ in 0..3 {
        assert_eq!(tick(&mut s, &bad), [SessionEffect::Note(failed())]);
    }
    let stops = SessionEffect::Note(SessionNote::ReportsSuppressed(dest(1)));
    assert_eq!(tick(&mut s, &bad), [stops]);
    assert_eq!(tick(&mut s, &bad), []);
    let resumed = SessionEffect::Note(SessionNote::ReportsResumed(dest(1), 5));
    assert_eq!(tick(&mut s, &[(dest(1), true)]), [resumed]);
    assert_eq!(tick(&mut s, &[(dest(1), true)]), []);
}

/// The lines of one tick are in an order that does not depend on how the table
/// happens to be laid out.
#[test]
fn destinations_whose_failed_ticks_end_in_one_tick_have_their_lines_in_address_order() {
    let mut s = sessions(1);
    let dests = [3, 1, 2].map(dest);
    for dest in dests {
        hold(&mut s, dest, MmpMode::Full);
        for _ in 0..4 {
            tick(&mut s, &[(dest, false)]);
        }
    }
    let resumed = |n| SessionEffect::Note(SessionNote::ReportsResumed(dest(n), 4));
    assert_eq!(
        tick(&mut s, &dests.map(|dest| (dest, true))),
        [1, 2, 3].map(resumed),
        "defect: the order of the lines"
    );
}

/// The next tick starts from nothing.
#[test]
fn what_a_dropped_tick_left_is_not_counted_with_the_next_one() {
    let mut s = sessions(1);
    hold(&mut s, dest(1), MmpMode::Full);
    let sent = Sent {
        dest: dest(1),
        what: What::Report(0x11),
        frame: None,
        wire: 0,
    };
    assert_eq!(s.sent(sent, Verdict::Accepted), []);
    let _dropped = s.reports(NOW);
    tick(&mut s, &[(dest(1), false)]);
    assert_eq!(
        failures(&s, dest(1)),
        1,
        "defect: a report of the tick before"
    );
}
