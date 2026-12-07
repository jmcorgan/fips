//! A path whose round trip, 4 s, is ten times the 400 ms floor of the
//! probe timeout, as the loaded-standby chaos scenario's bridge path has,
//! delayed 2 s each way.
//!
//! Three orderings model the scenario's recorded failures, in which the
//! slow path's answers to its first probes, the capability probe's among
//! them, were lost to a record too short to keep the probes they answered.
//! In the first, the logs' own, the redial has left the slow path the
//! link's lone original, not probed, so the capability probe sent once the
//! delay is on is the only probe whose answer can come back before the
//! path, probed on the ring from the peer turning capable 2 s later, is
//! retired. In the second, the slow path is already probed on the ring
//! when the delay starts. In the third, the peer's `ACTIVE` on it keeps it
//! at the active cadence, so it is retired before its first answer comes
//! back; it is swept across cuts on both sides of the scenario's. In each
//! the slow path loses everything from the load to the cut, and the
//! standby must be Live within the scenario's bound, 2 x 2 s + 1 s, of the
//! cut, as its `rescue` assertion requires.
//!
//! The flag tests cover a separate defect, which neither failed run's logs
//! show: the peer's probes on the path setting and clearing `ACTIVE`
//! (multipath v1 draft, Sections 5.6 and 5.7), where each change from set
//! to clear asked for a probe at once and so spent a Probing path's eight
//! probes faster than a 4 s round trip answers them. Such a change now asks
//! for no probe at once on a path it leaves Probing. Whatever the flag
//! does, the path must learn its round trip within the scenario's bound, go
//! Live without being given up for want of answers, and, once starved to
//! Dead, be Live within the same bound after the active path loses
//! carrier. The flag changing every one or two probes at 100 to 500 ms is
//! the case that defect broke; slower patterns are its control.
//!
//! The runs answer the fast path at once and the slow path after its round
//! trip, stepping each answer, each wake and each of the peer's probes in
//! order of its instant.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::shell::*;
use crate::proto::path::{Input, PathRef, PathState, Refusal, Why};
use crate::testutil::TestInstant;
use crate::time::Duration;

/// The slow path's round trip in milliseconds: 2 s each way.
const SLOW: u64 = 4_000;

/// The loaded-standby scenario's bound on the standby going Live, in
/// milliseconds: two one-way delays and a second.
const BOUND: u64 = 2 * 2_000 + 1_000;

/// One change of the slow path's state: the instant in milliseconds, from,
/// next, why, and the probe timeout the change carried, if one did.
type Seen = (
    u64,
    Option<PathState>,
    Option<PathState>,
    Why,
    Option<Duration>,
);

/// What a run saw on the slow path.
struct Run {
    /// Each change of its state.
    changes: Vec<Seen>,
    /// The instant it first held a round trip of at least [`SLOW`].
    learned: Option<u64>,
    /// The slow path's state when it first held that round trip.
    learned_in: Option<PathState>,
    /// How many of its answers were refused as matching no probe.
    unmatched: usize,
    /// Just before each input was stepped: the instant, and the slow
    /// path's state, unanswered count, outstanding probes and whether it
    /// was acked.
    before_inputs: Vec<(u64, PathState, u32, usize, bool)>,
}

impl Run {
    /// The instant of its first change to Live at or after `from`.
    fn live_from(&self, from: u64) -> Option<u64> {
        self.changes
            .iter()
            .find(|c| c.0 >= from && c.2 == Some(PathState::Live))
            .map(|c| c.0)
    }

    /// Its state just before `at`, from the changes before it.
    fn state_before(&self, at: u64, first: PathState) -> PathState {
        self.changes
            .iter()
            .rev()
            .filter(|c| c.0 < at)
            .find_map(|c| c.2)
            .unwrap_or(first)
    }

    /// Its changes to Dead for exhaustion, with each instant and timeout.
    fn exhausted(&self) -> Vec<(u64, Option<Duration>)> {
        self.changes
            .iter()
            .filter(|c| c.2 == Some(PathState::Dead) && c.3 == Why::Exhausted)
            .map(|c| (c.0, c.4))
            .collect()
    }

    /// A one-line account of the run, for a failure's message.
    fn told(&self) -> String {
        format!(
            "learned {:?} in {:?}, {} refused unmatched, exhausted {:?}, retired {:?}",
            self.learned,
            self.learned_in,
            self.unmatched,
            self.exhausted(),
            self.retired()
        )
    }

    /// The instants of its changes to Dead for retirement from Suspect.
    fn retired(&self) -> Vec<u64> {
        self.changes
            .iter()
            .filter(|c| c.2 == Some(PathState::Dead) && c.3 == Why::Retired)
            .map(|c| c.0)
            .collect()
    }
}

/// The peer's probes on the slow path every `every` ms from `every` until
/// `until`, the `k`-th (from 0) with `ACTIVE` set when `(k / flip)` is odd:
/// the flag changes every `flip` probes.
fn flipping(every: u64, flip: u64, until: u64) -> Vec<(u64, bool)> {
    (1..)
        .map(|k| k * every)
        .take_while(|&at| at < until)
        .enumerate()
        .map(|(k, at)| (at, (k as u64 / flip) % 2 == 1))
        .collect()
}

/// Run `n` from its instant to `until` ms. `first` is the outputs of the
/// step that made the slow path `slow`. Each of our probes is answered
/// after `rtt(sent, pair)` ms, or never for `None`; the peer's probes on
/// `slow` arrive at the instants of `peer_probes`, with `ACTIVE` as given;
/// and each of `inputs` is stepped at its instant. At one instant an input
/// goes first, then the peer's probe, then an answer, then a wake.
fn drive(
    n: &mut Node,
    first: &[Out],
    slow: &PathRef,
    until: u64,
    rtt: &dyn Fn(u64, &PathRef) -> Option<u64>,
    peer_probes: &[(u64, bool)],
    inputs: &[(u64, Input)],
) -> Run {
    let mut run = Run {
        changes: Vec::new(),
        learned: None,
        learned_in: None,
        unmatched: 0,
        before_inputs: Vec::new(),
    };
    let mut queue: Vec<(u64, PathRef, crate::proto::path::wire::PathAck)> = Vec::new();
    let answers = |queue: &mut Vec<_>, now: u64, out: &[Out]| {
        for (to, probe) in probes(out) {
            if let Some(after) = rtt(now, &to) {
                queue.push((now + after, to.clone(), ack_for(&probe, peer(&to))));
            }
        }
    };
    answers(&mut queue, n.now.0, first);
    let (mut next_peer, mut next_input) = (0usize, 0usize);
    let mut probe_id = 1u32;
    loop {
        let input = inputs.get(next_input).map(|i| (i.0, 0u8));
        let probe = peer_probes.get(next_peer).map(|p| (p.0, 1u8));
        let answer = queue
            .iter()
            .enumerate()
            .min_by_key(|(i, (at, _, _))| (*at, *i))
            .map(|(_, (at, _, _))| (*at, 2u8));
        let wake = n.b.next_wake().map(|w| (w.0, 3u8));
        let Some((at, what)) = [input, probe, answer, wake]
            .into_iter()
            .flatten()
            .min()
            .filter(|&(at, _)| at < until)
        else {
            break;
        };
        n.now = TestInstant(at.max(n.now.0));
        let out = match what {
            0 => {
                let held = path(n, slow);
                let live = held.live();
                run.before_inputs.push((
                    at,
                    held.state(),
                    live.misses(),
                    live.outstanding(),
                    held.acked(),
                ));
                next_input += 1;
                n.step(inputs[next_input - 1].1.clone())
            }
            1 => {
                let (_, active) = peer_probes[next_peer];
                next_peer += 1;
                probe_id += 1;
                n.probe(
                    slow.transport,
                    slow.addr.clone(),
                    marked(peer(slow), probe_id, active),
                )
            }
            2 => {
                let i = queue
                    .iter()
                    .enumerate()
                    .min_by_key(|(i, (at, _, _))| (*at, *i))
                    .map(|(i, _)| i)
                    .expect("an answer queued");
                let (_, to, ack) = queue.remove(i);
                n.ack(to.transport, to.addr, ack)
            }
            _ => n.poll(),
        };
        let now = n.now.0;
        answers(&mut queue, now, &out);
        run.unmatched += refusals(&out)
            .iter()
            .filter(|r| r.0 == *slow && r.1 == Refusal::Unmatched)
            .count();
        let timeouts = waited(&out);
        for c in states(&out).into_iter().filter(|c| c.0 == *slow) {
            let timeout = timeouts.iter().find(|w| w.0 == *slow).map(|w| w.4);
            run.changes.push((now, c.2, c.3, c.4, timeout));
        }
        let learnt = path(n, slow)
            .live()
            .rtt()
            .is_some_and(|r| r >= Duration::from_millis(SLOW));
        if run.learned.is_none() && learnt {
            run.learned = Some(now);
            run.learned_in = Some(path(n, slow).state());
        }
    }
    n.now = TestInstant(until.max(n.now.0));
    run
}

/// The fast original path answered at once, the slow path on `slow` after
/// [`SLOW`] unless its probe goes inside `lost`, a span in milliseconds.
fn wire(slow: PathRef, lost: (u64, u64)) -> impl Fn(u64, &PathRef) -> Option<u64> {
    move |sent, to| {
        if *to != slow {
            Some(0)
        } else if (lost.0..lost.1).contains(&sent) {
            None
        } else {
            Some(SLOW)
        }
    }
}

/// Add the slow path q as a candidate to a capable node `seed` at instant
/// 0, and run it to 30 s under the peer's probes `peer_probes`. Returns
/// what q saw.
fn discovery(seed: u64, peer_probes: &[(u64, bool)]) -> Run {
    let mut n = Node::capable(seed);
    let out = n.candidate(t(2), addr(2));
    let net = wire(q(), (0, 0));
    drive(&mut n, &out, &q(), 30_000, &net, peer_probes, &[])
}

/// Whether the slow path in `run`, added at instant 0, learned its round
/// trip within [`BOUND`], was never given up for want of answers, and went
/// Live in the run; the reason when it did not. Its first probes go under
/// the 400 ms floor, so its first answer is late and gives the round trip
/// alone, and the path goes Live on the answer to a probe sent under a
/// timeout of three round trips.
fn discovered(run: &Run) -> Result<(), String> {
    if run.learned.is_none_or(|l| l > BOUND) {
        return Err(format!(
            "the round trip not learned within {BOUND} ms; {}",
            run.told()
        ));
    }
    if !run.exhausted().is_empty() {
        return Err(format!("given up for want of answers; {}", run.told()));
    }
    if run.live_from(0).is_none() {
        return Err(format!("never Live; {}", run.told()));
    }
    Ok(())
}

/// The loaded-standby scenario's shape, from instant 0 to 90 s: the slow
/// path q added as a candidate at 0 under the peer's probes
/// `peer_probes`; q's answers and the peer's probes lost from 20 s to
/// 80 s, the load starving it, long enough that it is Dead under every
/// pattern; and at 80 s carrier lost on the fast original path's
/// transport, the cut, after which q's answers come back. Returns what q
/// saw and the cut's instant.
fn rescue(seed: u64, peer_probes: &[(u64, bool)]) -> (Run, u64) {
    const LOAD: (u64, u64) = (20_000, 80_000);
    let cut = LOAD.1;
    let mut n = Node::capable(seed);
    let out = n.candidate(t(2), addr(2));
    let net = wire(q(), LOAD);
    let before: Vec<(u64, bool)> = peer_probes
        .iter()
        .copied()
        .filter(|p| p.0 < LOAD.0)
        .collect();
    let run = drive(
        &mut n,
        &out,
        &q(),
        LOAD.1 + 10_000,
        &net,
        &before,
        &[(cut, down(1))],
    );
    (run, cut)
}

/// Whether the slow path in `run` was Dead at the cut, as the scenario
/// requires of its standby, and went Live within [`BOUND`] after it; the
/// reason when it did not.
fn rescued(run: &Run, cut: u64) -> Result<(), String> {
    let before = run.state_before(cut, PathState::Probing);
    if before != PathState::Dead {
        return Err(format!(
            "precondition: q {before:?} at the cut, not Dead; {}",
            run.told()
        ));
    }
    let live = run.live_from(cut);
    if live.is_none_or(|l| l - cut > BOUND) {
        let earlier = run.live_from(0).filter(|&l| l < cut);
        return Err(format!(
            "Live at {live:?} ms after the cut at {cut} ms, not within {BOUND} ms (first \
             Live before the cut at {earlier:?} ms); {}",
            run.told()
        ));
    }
    Ok(())
}

/// The flag changing every one or two of the peer's probes, which arrive
/// every 100 to 500 ms: the patterns that ask for a probe at once faster
/// than a 4 s round trip can answer one.
fn fast_flips() -> Vec<(u64, u64)> {
    let mut v = Vec::new();
    for every in [100u64, 200, 300, 500] {
        for flip in [1u64, 2] {
            v.push((every, flip));
        }
    }
    v
}

/// The flag changing every three to eight probes at 200 ms, or every one
/// or two at 1 s: the control patterns.
fn slow_flips() -> Vec<(u64, u64)> {
    let mut v: Vec<(u64, u64)> = (3..=8).map(|flip| (200, flip)).collect();
    v.extend([(1_000, 1), (1_000, 2)]);
    v
}

/// Run `check` over each pattern of `patterns` and fail with every
/// pattern that broke it.
fn each(patterns: &[(u64, u64)], check: &dyn Fn(u64, u64) -> Result<(), String>) {
    let broke: Vec<String> = patterns
        .iter()
        .filter_map(|&(every, flip)| {
            check(every, flip)
                .err()
                .map(|e| format!("peer's probes every {every} ms, flag changing every {flip}: {e}"))
        })
        .collect();
    assert!(
        broke.is_empty(),
        "{} of {} patterns broke it:\n{}",
        broke.len(),
        patterns.len(),
        broke.join("\n")
    );
}

#[test]
fn a_four_second_standby_learns_its_round_trip_within_five_seconds_and_goes_live_never_exhausted_while_the_peers_active_flag_changes_every_one_or_two_probes()
 {
    each(&fast_flips(), &|every, flip| {
        discovered(&discovery(
            744 + every + flip,
            &flipping(every, flip, 30_000),
        ))
    });
}

#[test]
fn a_four_second_standby_learns_its_round_trip_within_five_seconds_and_goes_live_never_exhausted_while_the_peers_active_flag_changes_slowly()
 {
    each(&slow_flips(), &|every, flip| {
        discovered(&discovery(
            744 + every + flip,
            &flipping(every, flip, 30_000),
        ))
    });
}

#[test]
fn a_dead_four_second_standby_is_live_within_five_seconds_of_the_cut_after_the_peers_active_flag_changed_every_one_or_two_probes()
 {
    each(&fast_flips(), &|every, flip| {
        let (run, cut) = rescue(745 + every + flip, &flipping(every, flip, 60_000));
        rescued(&run, cut)
    });
}

#[test]
fn a_dead_four_second_standby_is_live_within_five_seconds_of_the_cut_after_the_peers_active_flag_changed_slowly()
 {
    each(&slow_flips(), &|every, flip| {
        let (run, cut) = rescue(745 + every + flip, &flipping(every, flip, 60_000));
        rescued(&run, cut)
    });
}

/// The instant the bridge's delay starts in the orderings below, in
/// milliseconds: from it on, the slow path's round trip is [`SLOW`].
const DELAY: u64 = 1_000;

/// When the load starts, after the instant an ordering times from.
const LOAD_AFTER: u64 = 8_500;

/// When the cut comes, after the instant an ordering times from.
const CUT_AFTER: u64 = 50_000;

/// The network of the orderings below: every path but `slow` answered at
/// once; `slow` at once for a probe sent before `from`, after [`SLOW`]
/// for one sent from then on, and never for a probe sent, or an answer
/// due, from `load` until `cut`: the load loses everything on it.
fn delayed(slow: PathRef, from: u64, load: u64, cut: u64) -> impl Fn(u64, &PathRef) -> Option<u64> {
    move |sent, to| {
        let lost = |at: u64| (load..cut).contains(&at);
        if *to != slow || sent < from {
            Some(0)
        } else if lost(sent) || lost(sent + SLOW) {
            None
        } else {
            Some(SLOW)
        }
    }
}

/// The peer's probes on the slow path every 250 ms from `from` until
/// `until`, with `ACTIVE` set on those arriving before `active_until`: the
/// peer's flag as it was 2 s earlier, when it sent them.
fn stale(from: u64, active_until: u64, until: u64) -> Vec<(u64, bool)> {
    (0..)
        .map(|k| from + k * 250)
        .take_while(|&at| at < until)
        .map(|at| (at, at < active_until))
        .collect()
}

/// Whether the slow path in `run` learned a round trip of at least
/// [`SLOW`] within 4.5 s of `from`, was not retired before it did, had no
/// answer refused as matching no probe, was Dead at `cut`, and was Live
/// within [`BOUND`] after it; the reason when it was not.
fn learned_then_rescued(run: &Run, from: u64, cut: u64) -> Result<(), String> {
    if run.learned.is_none_or(|l| l > from + 4_500) {
        return Err(format!(
            "the round trip not learned within 4.5 s of {from} ms; {}",
            run.told()
        ));
    }
    if run.retired().iter().any(|&r| Some(r) < run.learned) {
        return Err(format!("retired before it learned; {}", run.told()));
    }
    if run.unmatched != 0 {
        return Err(format!("answers refused unmatched; {}", run.told()));
    }
    rescued(run, cut)
}

/// The logs' ordering: the redial has made the slow path p the link's
/// lone original, Live and not probed, the delay already on. The
/// candidate cable q is listed at `cap` = [`DELAY`] + 1.9 s, which sends
/// the capability probe on p; the peer's own capability probe arrives 2 s
/// later and makes it capable, q is Live at once and p is probed on the
/// ring. The peer's probes on p follow every 250 ms, with `ACTIVE` set
/// until 4.9 s after `cap`, when its own p went Suspect 2 s earlier. Load
/// at `cap` + 8.5 s; at `cap` + 50 s, the cut: carrier lost on q's
/// transport. Returns what p saw, `cap` and the cut.
fn capability_ordering(seed: u64) -> (Run, u64, u64) {
    let cap = DELAY + 1_900;
    let (load, cut) = (cap + LOAD_AFTER, cap + CUT_AFTER);
    let mut n = Node::new(seed);
    n.now = TestInstant(cap);
    let first = n.candidate(t(2), addr(2));
    let net = delayed(p(), 0, load, cut);
    let peer_probes = stale(cap + 2_000, cap + 4_900, load);
    let run = drive(
        &mut n,
        &first,
        &p(),
        cut + 10_000,
        &net,
        &peer_probes,
        &[(cut, down(2))],
    );
    (run, cap, cut)
}

/// A link whose original p and standby q are both Live, p active and
/// probed on the ring, when the delay starts on p at [`DELAY`]. The
/// peer's probes on p arrive every 250 ms, with `ACTIVE` set before
/// `active_until`. Load at [`DELAY`] + 8.5 s; at [`DELAY`] + 50 s, the
/// cut: carrier lost on q's transport. Returns what p saw and the cut.
fn ring_ordering(seed: u64, active_until: u64) -> (Run, u64) {
    ring_cut(seed, active_until, CUT_AFTER)
}

/// [`ring_ordering`] with the cut at [`DELAY`] + `cut_after`, run to 20 s
/// after it.
fn ring_cut(seed: u64, active_until: u64, cut_after: u64) -> (Run, u64) {
    let (load, cut) = (DELAY + LOAD_AFTER, DELAY + cut_after);
    let mut n = two(seed);
    let net = delayed(p(), DELAY, load, cut);
    let peer_probes = stale(250, active_until, load);
    let run = drive(
        &mut n,
        &[],
        &p(),
        cut + 20_000,
        &net,
        &peer_probes,
        &[(cut, down(2))],
    );
    (run, cut)
}

/// The seed each ordering runs with. A seed draws identifiers only, never
/// an instant, so another seed runs the same timing.
const SEED: u64 = 744;

#[test]
fn a_lone_original_slowed_to_four_seconds_learns_its_round_trip_from_the_capability_probes_late_answer_and_is_live_within_five_seconds_of_the_cut()
 {
    let (run, cap, cut) = capability_ordering(SEED);
    if let Err(e) = learned_then_rescued(&run, cap, cut) {
        panic!("{e}");
    }
}

#[test]
fn a_ring_probed_standby_slowed_to_four_seconds_learns_its_round_trip_from_a_late_answer_before_it_is_retired_and_is_live_within_five_seconds_of_the_cut()
 {
    // The peer's ACTIVE on p is clear throughout.
    let (run, cut) = ring_ordering(SEED, 0);
    if let Err(e) = learned_then_rescued(&run, DELAY, cut) {
        panic!("{e}");
    }
}

/// The probes a Probing path sends in all, the default discovery limit.
const DISCOVERY: usize = 8;

/// What ordering (c) shows at a cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AtCut {
    /// p Probing and acked, with fewer than [`DISCOVERY`] probes spent,
    /// unanswered and outstanding counted alike: the probe at once the cut
    /// asks for goes, and p is Live within [`BOUND`].
    Spare,
    /// p Probing and acked with all [`DISCOVERY`] spent, the last
    /// outstanding: the probe at once is dropped, and p is Live only after
    /// that probe times out, making it Dead, and a Dead probe is answered,
    /// later than [`BOUND`] after the cut.
    Spent,
    /// p Dead: Live within [`BOUND`].
    Dead,
}

/// The cuts ordering (c) is run at, after [`DELAY`] in milliseconds, with
/// what holds at each. The scenario's cut falls about 50 to 52 s after the
/// delay starts, and [`CUT_AFTER`] is 50 s. The slow-failover window, cuts
/// from 53 s to 64 s, opens 1 s after the latest of those: there the
/// seventh discovery probe has gone unanswered and the eighth is
/// outstanding, and p is Live 16.6 s to 5.6 s after the cut. From 65 s the
/// eighth has timed out and p is Dead.
const CUTS: [(u64, AtCut); 9] = [
    (30_000, AtCut::Spare),
    (40_000, AtCut::Spare),
    (CUT_AFTER, AtCut::Spare),
    (52_000, AtCut::Spare),
    (53_000, AtCut::Spent),
    (58_000, AtCut::Spent),
    (64_000, AtCut::Spent),
    (65_000, AtCut::Dead),
    (70_000, AtCut::Dead),
];

/// Whether ordering (c), cut at [`DELAY`] + `cut_after`, shows `want`; the
/// reason when it does not.
fn at_cut(cut_after: u64, want: AtCut) -> Result<(), String> {
    // The peer's ACTIVE on p stays set until 5 s after the delay starts,
    // so p keeps the active cadence and is retired before its first answer
    // comes back.
    let (run, cut) = ring_cut(SEED, DELAY + 5_000, cut_after);
    if run.retired().first().is_none_or(|&r| r >= DELAY + SLOW) {
        return Err(format!(
            "precondition: p retired before {} ms; {}",
            DELAY + SLOW,
            run.told()
        ));
    }
    let Some(&(_, state, misses, outstanding, acked)) =
        run.before_inputs.iter().find(|b| b.0 == cut)
    else {
        return Err(format!("the cut not stepped; {}", run.told()));
    };
    let spent = misses as usize + outstanding;
    let seen = match (state, acked) {
        (PathState::Probing, true) if spent < DISCOVERY => Some(AtCut::Spare),
        (PathState::Probing, true) if outstanding > 0 => Some(AtCut::Spent),
        (PathState::Dead, _) => Some(AtCut::Dead),
        _ => None,
    };
    if seen != Some(want) {
        return Err(format!(
            "p {state:?}, acked {acked}, {misses} unanswered and {outstanding} outstanding at \
             the cut: {seen:?}, not {want:?}; {}",
            run.told()
        ));
    }
    let live = run.live_from(cut);
    let within = live.is_some_and(|l| l - cut <= BOUND);
    match want {
        AtCut::Spare | AtCut::Dead if !within => Err(format!(
            "Live at {live:?} ms after the cut at {cut} ms, not within {BOUND} ms; {}",
            run.told()
        )),
        AtCut::Spent => {
            let gone = run.exhausted().iter().map(|e| e.0).find(|&e| e > cut);
            let after = gone.zip(live).is_some_and(|(e, l)| l > e && l <= e + BOUND);
            if within || !after {
                return Err(format!(
                    "Live at {live:?} ms after the cut at {cut} ms, exhausted at {gone:?}: not \
                     later than {BOUND} ms after the cut and within {BOUND} ms of the \
                     exhaustion; {}",
                    run.told()
                ));
            }
            Ok(())
        }
        AtCut::Spare | AtCut::Dead => Ok(()),
    }
}

/// Ordering (c), swept over [`CUTS`]. At the scenario's cut it holds only
/// because the peer's `ACTIVE` clearing asks for no probe at once on a path
/// left Probing: when it did, the window opened at 42 s, and at a 50 s cut
/// p had seven probes unanswered and one outstanding, and was Live 8 s
/// after it. Whether the scenario's control should accept a standby
/// Probing and acked at the cut, rather than Dead, is left open here; the
/// sweep records where the window lies against the scenario's cut.
#[test]
fn a_standby_retired_before_its_first_four_second_answer_is_live_within_five_seconds_of_a_cut_up_to_52_s_or_from_65_s_after_the_delay_starts_with_fewer_than_eight_probes_spent_or_dead_and_between_only_after_its_eighth_probe_times_out()
 {
    let broke: Vec<String> = CUTS
        .iter()
        .filter_map(|&(after, want)| {
            at_cut(after, want)
                .err()
                .map(|e| format!("cut {after} ms after the delay starts: {e}"))
        })
        .collect();
    assert!(
        broke.is_empty(),
        "{} of {} cuts broke it:\n{}",
        broke.len(),
        CUTS.len(),
        broke.join("\n")
    );
}
