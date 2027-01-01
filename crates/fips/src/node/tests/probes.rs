//! Tests for `../probes.rs`: what the probes ask for at each event. No node,
//! no clock and no queue: a test plays the shell's part by saying what it saw
//! and what came of each effect.

use super::*;
use crate::Identity;
use crate::node::session::session_at;
use crate::proto::probe::{RttCounters, describe_path};
use crate::proto::stp::TreeCoordinate;
use crate::time::HostClock;
use fips_core::time::Clock as _;

const TICK_MS: u64 = 1_000;

/// Probes, and who they are of.
struct Bench {
    probes: Probes,
    route_now: HostInstant,
}

fn bench() -> Bench {
    Bench {
        probes: Probes::new(),
        route_now: HostClock.now(),
    }
}

fn anyone() -> PeerIdentity {
    PeerIdentity::from_pubkey(Identity::generate().pubkey())
}

impl Bench {
    /// Start a probe of `target` at 0, if there is room for it: its id, and
    /// what to do first.
    fn try_start(&mut self, target: &PeerIdentity) -> Option<(u64, Vec<ProbeEffect>)> {
        let budgets = Budgets::derive(TICK_MS, &[3]);
        let found = Preflight::default();
        self.probes
            .start("npub", target, budgets, found, 0, self.route_now)
    }

    /// Start a probe of `target` at 0: its id, having asked to be observed.
    fn start(&mut self, target: &PeerIdentity) -> u64 {
        let (id, effects) = self.try_start(target).expect("room for a probe");
        assert_eq!(asks(&effects), [(id, self.observe(0))]);
        id
    }

    fn observe(&self, now_ms: u64) -> ProbeAsk {
        ProbeAsk::Observe {
            now_ms,
            route_now: self.route_now,
        }
    }

    /// Give the probe `id` the `answer` to `ask`: what it asks for next.
    fn answer(&mut self, id: u64, ask: ProbeAsk, answer: ProbeAnswer) -> Vec<ProbeAsk> {
        let asked = self.probes.job(id).expect("a job").effect(ask);
        let effects = self.probes.answered(asked, answer);
        effects.into_iter().map(|effect| effect.ask).collect()
    }

    /// Show the probe `id` its target at `now_ms`, a peer beside this node or
    /// one it knows nothing of, with this session.
    fn show(
        &mut self,
        id: u64,
        now_ms: u64,
        peer: bool,
        session: Option<SessionFacts>,
    ) -> Vec<ProbeAsk> {
        self.give(id, seen(now_ms, peer, session))
    }

    /// Give the probe `id` what was `seen` for it.
    fn give(&mut self, id: u64, seen: Seen) -> Vec<ProbeAsk> {
        let ask = self.observe(seen.observation.now_ms);
        self.answer(id, ask, ProbeAnswer::Seen(Box::new(seen)))
    }

    /// A probe of a peer that has opened its session, created at 5.
    fn opened(&mut self) -> u64 {
        let target = anyone();
        let id = self.start(&target);
        let open = ProbeAsk::OpenSession(target.pubkey_full());
        assert_eq!(self.show(id, 0, true, None), [open]);
        let answer = ProbeAnswer::SessionOpened(Some(session_at(5)));
        assert_eq!(self.answer(id, open, answer), []);
        id
    }

    fn cancel(&mut self, id: u64, session: Option<SessionFacts>) -> Vec<ProbeAsk> {
        let effects = self.probes.cancel(id, session, 10);
        effects.into_iter().map(|effect| effect.ask).collect()
    }
}

/// What [`Bench::show`] shows.
fn seen(now_ms: u64, peer: bool, session: Option<SessionFacts>) -> Seen {
    Seen {
        observation: Observation {
            now_ms,
            coords_cached: false,
            lookup_pending: false,
            lookup_outcome: None,
            lookup_fanout: None,
            path: None,
            next_hop: None,
            no_hop_reason: None,
            session_present: session.is_some(),
            session_established: session.is_some_and(|session| session.established),
            session_is_ours: false,
            session_error: None,
            target_is_direct_peer: peer,
            counters: RttCounters::default(),
            last_rtt_ms: None,
            srtt_ms: None,
            path_mtu: None,
        },
        attempt: None,
        session,
    }
}

/// Which probe asks for what.
fn asks(effects: &[ProbeEffect]) -> Vec<(u64, ProbeAsk)> {
    let ask = |effect: &ProbeEffect| (effect.id, effect.ask);
    effects.iter().map(ask).collect()
}

/// The session a probe opened at 5, its handshake under way.
fn opening() -> SessionFacts {
    SessionFacts {
        created: session_at(5),
        initiator: true,
        established: false,
        candidates: 0,
        usage: (session_at(5), (0, 0, 0, 0)),
    }
}

const FINISHED: ProbeAsk = ProbeAsk::Note(ProbeNote::Finished);

#[test]
fn a_probe_of_an_unknown_target_asks_for_a_lookup_and_goes_by_what_it_came_to() {
    let mut bench = bench();
    let id = bench.start(&anyone());
    assert_eq!(bench.show(id, 0, false, None), [ProbeAsk::StartLookup]);
    let sent = ProbeAnswer::LookupStarted(LookupOutcomeKind::Sent, Some(2));
    assert_eq!(bench.answer(id, ProbeAsk::StartLookup, sent), []);
    let attempts = bench.probes.job(id).unwrap().lookup_attempts();
    assert_eq!(attempts, Some(1), "counted though never seen in flight");
    assert_eq!(bench.show(id, 1_000, false, None), []);
    let snapshot = bench.probes.job(id).unwrap().probe().snapshot();
    assert_eq!(snapshot.lookup_fanout, Some(2));

    let id = bench.start(&anyone());
    bench.show(id, 0, false, None);
    let refused = ProbeAnswer::LookupStarted(LookupOutcomeKind::BloomMiss, None);
    bench.answer(id, ProbeAsk::StartLookup, refused);
    assert_eq!(bench.probes.job(id).unwrap().lookup_attempts(), None);
    assert_eq!(bench.show(id, 1_000, false, None), [FINISHED]);
}

/// Coordinates in another tree give no path, whatever else kept the node from
/// naming a next hop.
#[test]
fn a_target_in_another_tree_is_reported_as_that_whatever_kept_a_next_hop_from_it() {
    let coords = |byte| TreeCoordinate::root(NodeAddr::from_bytes([byte; 16]));
    for (theirs, reason) in [
        (coords(1), NoHopReason::NoCloserPeer),
        (coords(2), NoHopReason::DisjointTrees),
    ] {
        let mut bench = bench();
        let id = bench.start(&anyone());
        let mut seen = seen(0, false, None);
        seen.observation.coords_cached = true;
        seen.observation.path = Some(describe_path(&coords(1), &theirs));
        seen.observation.no_hop_reason = Some(NoHopReason::NoCloserPeer);
        bench.give(id, seen);
        let snapshot = bench.probes.job(id).unwrap().probe().snapshot();
        assert_eq!(snapshot.no_hop_reason, Some(reason));
    }
}

#[test]
fn a_tick_observes_each_probe_in_flight_by_itself_and_forgets_the_ones_long_over() {
    let mut bench = bench();
    let [over, first, second] = [0; 3].map(|_| bench.start(&anyone()));
    assert_eq!(bench.cancel(over, None), [FINISHED]);

    let now_ms = 10 + REAP_MS - 1;
    let effects = bench.probes.tick(now_ms, bench.route_now);
    let observe = bench.observe(now_ms);
    assert_eq!(
        asks(&effects),
        [(first, observe), (second, observe)],
        "defect: each probe is observed when the queue comes to it"
    );
    assert!(bench.probes.job(over).is_some(), "kept for a late poll");
    bench.probes.tick(now_ms + 1, bench.route_now);
    assert!(bench.probes.job(over).is_none(), "defect: kept too long");
    assert!(bench.probes.job(first).is_some());
}

#[test]
fn a_probe_removes_only_the_unfinished_session_it_opened_and_says_why_it_left_another() {
    let own = opening();
    let up = SessionFacts {
        established: true,
        ..own
    };
    let left = |note| vec![ProbeAsk::Note(note), FINISHED];
    let cases = [
        (
            "its own",
            Some(own),
            None,
            vec![ProbeAsk::CloseSession, FINISHED],
        ),
        ("gone", None, None, vec![FINISHED]),
        (
            "established",
            Some(up),
            Some(LeftIntact::IdleTimeout),
            left(ProbeNote::LeftToIdle),
        ),
        (
            "holding the target's setup",
            Some(SessionFacts {
                candidates: 1,
                ..own
            }),
            Some(LeftIntact::Replaced),
            left(ProbeNote::LeftToTarget),
        ),
        (
            "created since",
            Some(SessionFacts {
                created: session_at(6),
                ..own
            }),
            Some(LeftIntact::Replaced),
            vec![FINISHED],
        ),
        (
            "the target's",
            Some(SessionFacts {
                initiator: false,
                ..up
            }),
            Some(LeftIntact::Replaced),
            vec![FINISHED],
        ),
    ];
    for (what, session, why, then) in cases {
        let mut bench = bench();
        let id = bench.opened();
        assert_eq!(bench.cancel(id, session), then, "defect: a session {what}");
        let job = bench.probes.job(id).unwrap();
        assert_eq!(job.teardown_refused(), why, "defect: a session {what}");
    }
}

#[test]
fn a_session_used_since_it_was_first_seen_established_is_no_longer_the_probes() {
    let up = SessionFacts {
        established: true,
        usage: (session_at(7), (1, 1, 40, 40)),
        ..opening()
    };
    for (usage, why) in [
        (up.usage, LeftIntact::IdleTimeout),
        ((session_at(8), up.usage.1), LeftIntact::AdoptedByTraffic),
        ((up.usage.0, (1, 2, 40, 90)), LeftIntact::AdoptedByTraffic),
    ] {
        let mut bench = bench();
        let id = bench.opened();
        assert_eq!(bench.show(id, 1, true, Some(up)), [ProbeAsk::SendWarmup]);
        bench.cancel(id, Some(SessionFacts { usage, ..up }));
        let job = bench.probes.job(id).unwrap();
        assert_eq!(job.teardown_refused(), Some(why), "defect: used {usage:?}");
    }
}

#[test]
fn one_probe_at_a_time_may_open_a_session_to_a_target() {
    let mut bench = bench();
    let target = anyone();
    let open = ProbeAsk::OpenSession(target.pubkey_full());
    let [first, second] = [0; 2].map(|_| bench.start(&target));
    assert_eq!(bench.show(first, 0, true, None), [open]);
    assert_eq!(bench.show(second, 0, true, None), [], "defect: both open");
    bench.cancel(second, None);
    let third = bench.start(&target);
    assert_eq!(
        bench.show(third, 0, true, None),
        [],
        "defect: freed by another"
    );
    bench.cancel(first, None);
    let fourth = bench.start(&target);
    assert_eq!(
        bench.show(fourth, 0, true, None),
        [open],
        "defect: not freed"
    );
}

#[test]
fn a_session_that_did_not_open_is_reported_or_only_logged() {
    let mut bench = bench();
    let target = anyone();
    let open = ProbeAsk::OpenSession(target.pubkey_full());
    let id = bench.start(&target);
    bench.show(id, 0, true, None);
    let declined = bench.answer(id, open, ProbeAnswer::SessionPresent);
    assert_eq!(declined, [ProbeAsk::Note(ProbeNote::Declined)]);
    bench.answer(id, open, ProbeAnswer::SessionRefused("full".to_string()));
    assert_eq!(bench.show(id, 1_000, true, None), [FINISHED]);
    let snapshot = bench.probes.job(id).unwrap().probe().snapshot();
    assert_eq!(snapshot.session.detail.as_deref(), Some("full"));
}

/// An event can be dropped while an effect is carried out. The probe it was
/// for is kept, with its claim, and goes on at the next tick.
#[test]
fn a_probe_whose_effect_is_never_answered_is_still_stepped_to_its_end() {
    let mut bench = bench();
    let target = anyone();
    let id = bench.start(&target);
    assert_eq!(bench.show(id, 0, false, None), [ProbeAsk::StartLookup]);
    let effects = bench.probes.tick(1_000, bench.route_now);
    assert_eq!(asks(&effects), [(id, bench.observe(1_000))]);
    assert_eq!(bench.show(id, 1_000, false, None), []);
    assert_eq!(bench.show(id, 60_000, false, None), [FINISHED]);
    let next = bench.start(&target);
    let open = ProbeAsk::OpenSession(target.pubkey_full());
    assert_eq!(bench.show(next, 0, true, None), [open], "its claim is free");
}

#[test]
fn a_probe_past_the_limit_is_refused_and_changes_nothing() {
    let mut bench = bench();
    let ids = [0; MAX_CONCURRENT_PROBES].map(|_| bench.start(&anyone()));
    let target = anyone();

    assert_eq!(bench.try_start(&target), None, "defect: no limit");
    assert_eq!(bench.probes.jobs.len(), MAX_CONCURRENT_PROBES);

    bench.cancel(ids[0], None);
    let next = bench.start(&target);
    assert_eq!(
        next,
        ids[MAX_CONCURRENT_PROBES - 1] + 1,
        "defect: the refused probe took an id"
    );
    let open = ProbeAsk::OpenSession(target.pubkey_full());
    assert_eq!(
        bench.show(next, 0, true, None),
        [open],
        "defect: the refused probe took the claim to its target"
    );
}

#[test]
fn a_probe_that_is_over_leaves_room_for_another_and_its_report_is_given_once() {
    let mut bench = bench();
    let ids = [0; MAX_CONCURRENT_PROBES].map(|_| bench.start(&anyone()));
    bench.probes.reported(ids[0]);
    assert!(bench.probes.job(ids[0]).is_some(), "still in flight");
    bench.cancel(ids[0], None);
    bench.start(&anyone());
    assert!(bench.probes.job(ids[0]).is_some(), "kept beside the others");
    assert_eq!(bench.cancel(ids[0], None), [], "it ends once");
    bench.probes.reported(ids[0]);
    assert!(bench.probes.job(ids[0]).is_none(), "defect: given again");
}
