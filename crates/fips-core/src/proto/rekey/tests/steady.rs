//! `Rekey::step_frame` against `Rekey::step`: the steady branch answers a
//! frame exactly as the full row does.
//!
//! Each scenario is written once and run on two twin pairs of stub nodes,
//! built alike from the same seeds: one pair feeds every frame through
//! `step` (`FrameRoute::Step`), the other through `step_frame`
//! (`FrameRoute::StepFrame`). Every input, frame or not, is recorded with
//! the events it produced, both machines' state digests after it, and,
//! for a frame on the `step_frame` route, whether the steady branch
//! answered it.
//!
//! Two groups of tests run the scenarios:
//!
//! - **Equivalence** (`..._match_step_and_step_frame`, and the replay case
//!   named for what it asserts): after every input both twins produced the
//!   same events, delivered bytes included, and the same digests. Nothing
//!   else is asserted, so a red one means the twins diverged. The guard
//!   switch rows of `faults.rs` name these.
//! - **Route** (`..._take_the_steady_branch_only_in_steady_state`): which
//!   variant `step_frame` returned for each frame, so a scenario fails both
//!   when the steady branch is skipped where it applies and when it is
//!   taken where it must not be. No guard row names these.
//!
//! A frame buffer too short for the plaintext is not built here: the stub
//! keys read the ciphertext from the hint's body to the end of the buffer
//! and put a tag after it, so the plaintext always fits, and the one
//! refusal `room` can make is the short plaintext, which is.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::stub::{
    DATA, Ev, FrameRoute, Ik, Msg, Node, Stub, Xk, XkFrame, fmp, frames, fsp, last, ordered, pair,
    seal_to,
};
use crate::proto::rekey::{MsgKind, Params, ResponderCutover, Slot};

/// The time trigger at the defaults with no jitter.
const T: u64 = 120_000;

/// The stub CoordsWarmup plaintext, which the session profiles read as a
/// probe.
const WARMUP: [u8; 6] = [0x14, 0, 0, 0, 0, 0];

/// What a route test expects of one input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Want {
    /// A frame `step_frame` must answer through its steady branch.
    Steady,
    /// A frame `step_frame` must hand to the full row.
    Full,
    /// Not a frame, or a frame whose route the scenario leaves open.
    Any,
}

/// One input to one twin, as recorded.
#[derive(Debug)]
struct Rec<T> {
    /// What the input was, for a failure's message.
    what: String,
    /// The events it produced.
    evs: Vec<Ev<T>>,
    /// Both machines' state digests after it (`None` for no machine).
    digests: [Option<String>; 2],
    /// For a frame on the `step_frame` route: whether the steady branch
    /// answered it.
    steady: Option<bool>,
    /// What the route test expects.
    want: Want,
}

/// One twin: a pair of stub nodes and the record of every input.
struct Twin<P: Stub> {
    n: [Node<P>; 2],
    recs: Vec<Rec<P::Transport>>,
}

impl<P: Stub> Twin<P> {
    /// Record an input whose events were `evs`.
    fn note(&mut self, what: String, evs: Vec<Ev<P::Transport>>, steady: Option<bool>, want: Want) {
        let digests = [0, 1].map(|x| self.n[x].m.as_ref().map(|_| self.n[x].digest()));
        self.recs.push(Rec {
            what,
            evs,
            digests,
            steady,
            want,
        });
    }

    /// Feed the frame bytes `f` to node `x` at `now`, as `what`, through
    /// its route.
    fn frame(&mut self, x: usize, now: u64, f: &[u8], what: &str, want: Want) {
        let (evs, steady) = self.n[x].frame_routed(now, f);
        self.note(format!("n{x} {what} at {now}"), evs, steady, want);
    }

    /// Deliver `msg` to node `x` at `now`: a frame through
    /// [`Twin::frame`], anything else through `recv`.
    fn recv(&mut self, x: usize, now: u64, msg: &Msg, what: &str, want: Want) {
        match msg {
            Msg::Frame(f, _) => self.frame(x, now, f, what, want),
            Msg::Hs(..) => {
                let evs = self.n[x].recv(now, msg);
                self.note(format!("n{x} {what} at {now}"), evs, None, Want::Any);
            }
        }
    }

    /// Poll node `x` at `now`.
    fn poll(&mut self, x: usize, now: u64) {
        let evs = self.n[x].poll(now);
        self.note(format!("n{x} poll at {now}"), evs, None, Want::Any);
    }

    /// Node `from` seals `plaintext` under its current epoch at `now`, and
    /// the other node takes it.
    fn data(&mut self, from: usize, now: u64, plaintext: &[u8], what: &str, want: Want) {
        let f = self.n[from].data(now, plaintext);
        self.frame(1 - from, now, &f, what, want);
    }

    /// Deliver every frame node `from` has sent to the other at `now`.
    fn flush(&mut self, from: usize, now: u64, what: &str, want: Want) {
        for f in frames(&mut self.n[from].wire) {
            self.recv(1 - from, now, &f, what, want);
        }
    }
}

/// Run `scenario` on two twins made by `make`, one feeding frames through
/// `step` and one through `step_frame`; return their records, in that
/// order.
fn twins<P: Stub>(
    make: impl Fn() -> (Node<P>, Node<P>),
    scenario: impl Fn(&mut Twin<P>),
) -> [Vec<Rec<P::Transport>>; 2] {
    [FrameRoute::Step, FrameRoute::StepFrame].map(|route| {
        let (mut a, mut b) = make();
        a.route = route;
        b.route = route;
        let mut t = Twin {
            n: [a, b],
            recs: Vec::new(),
        };
        scenario(&mut t);
        t.recs
    })
}

/// The equivalence check: after every input both twins produced the same
/// events and the same digests.
fn equivalent<T: PartialEq + core::fmt::Debug>(name: &str, recs: &[Vec<Rec<T>>; 2]) {
    let [full, fast] = recs;
    assert_eq!(
        full.len(),
        fast.len(),
        "{name}: both twins took every input"
    );
    for (f, s) in full.iter().zip(fast) {
        assert_eq!(
            f.evs, s.evs,
            "{name}: {}: step and step_frame produced the same events",
            f.what
        );
        assert_eq!(
            f.digests, s.digests,
            "{name}: {}: step and step_frame left the same state",
            f.what
        );
    }
}

/// The route check: every frame the scenario marked took the branch it
/// names on the `step_frame` twin; returns how many took the steady branch.
fn routed<T: core::fmt::Debug>(name: &str, recs: &[Vec<Rec<T>>; 2]) -> usize {
    let mut steady = 0;
    for r in &recs[1] {
        match r.want {
            Want::Steady => {
                assert_eq!(
                    r.steady,
                    Some(true),
                    "{name}: {} takes the steady branch: {:?}",
                    r.what,
                    r.evs
                );
                steady += 1;
            }
            Want::Full => assert_eq!(
                r.steady,
                Some(false),
                "{name}: {} takes the full row: {:?}",
                r.what,
                r.evs
            ),
            Want::Any => {}
        }
    }
    steady
}

/// A pair of profile `P` set up at 0 with `params`, node 0 the smaller.
fn pair_of<P: Stub>(params: Params) -> (Node<P>, Node<P>) {
    let (a, b) = ordered(1, 2);
    pair::<P>(a, b, 0, params)
}

/// Two nodes of profile `P` with no machine yet, node 0 the smaller.
fn fresh<P: Stub>() -> (Node<P>, Node<P>) {
    let (a, b) = ordered(1, 2);
    (Node::<P>::new(a), Node::<P>::new(b))
}

/// A frame under node `x`'s epoch in `slot`, as its peer would seal it on
/// `counter` with key-epoch bit `k`, toward `x`'s index for that epoch.
fn sealed_for<P: Stub>(n: &Node<P>, slot: Slot, counter: u64, k: bool) -> Vec<u8> {
    let m = n.m();
    let keys = m.keys(slot).expect("the epoch is held");
    seal_to(keys, m.ours(slot).unwrap_or(0), counter, k, DATA)
}

// ---- the scenarios ----

/// Steady frames each way on an established pair: the first frame each
/// end hears is its epoch's first and takes the full row; later ones are
/// steady. A forged frame and a short plaintext between them take the
/// full row and change nothing the steady frames after them see.
fn steady_frames<P: Stub>(t: &mut Twin<P>) {
    t.data(1, 10, DATA, "the first frame", Want::Full);
    t.data(1, 20, DATA, "a second frame", Want::Steady);
    t.data(1, 30, &WARMUP, "a warmup", Want::Steady);
    t.data(0, 40, DATA, "the first frame back", Want::Full);
    t.data(0, 50, DATA, "a second frame back", Want::Steady);
    let mut forged = t.n[1].data(60, DATA);
    let end = forged.len() - 1;
    forged[end] ^= 1;
    t.frame(0, 60, &forged, "a forged frame", Want::Full);
    t.data(1, 70, &[1, 2, 3, 4], "a short plaintext", Want::Full);
    t.data(1, 80, DATA, "a frame after them", Want::Steady);
}

/// A frame under the current epoch whose key-epoch bit differs from the
/// epoch's, with no pending epoch: a trial profile tries the (absent)
/// pending epoch first, then opens it under the current one in steady
/// state.
fn mismatched_bit<P: Stub>(t: &mut Twin<P>) {
    t.data(1, 10, DATA, "the first frame", Want::Full);
    t.data(1, 20, DATA, "a second frame", Want::Steady);
    let k = t.n[0].m().k();
    let f = sealed_for(&t.n[0], Slot::Current, 40, !k);
    t.frame(
        0,
        30,
        &f,
        "a frame with the other key-epoch bit",
        Want::Steady,
    );
    t.data(1, 40, DATA, "a frame after it", Want::Steady);
}

/// A steady frame, then a byte-identical copy of it: the first is
/// delivered through the steady branch, the copy refused as a replay.
fn steady_replay<P: Stub>(t: &mut Twin<P>) {
    t.data(1, 10, DATA, "the first frame", Want::Full);
    let f = t.n[1].data(20, DATA);
    t.frame(0, 20, &f, "a steady frame", Want::Steady);
    t.frame(0, 30, &f, "its copy", Want::Full);
    t.data(1, 40, DATA, "a frame after the copy", Want::Steady);
}

/// A first handshake: node 0 opens, node 1 is opened by the setup, node 0
/// installs at the ack and retains its msg3, node 1 installs at the msg3
/// and prompts. The first frame node 0 hears confirms the retained msg3
/// (the full row); the first data frame node 1 hears is its epoch's first.
/// A warmup node 0 sends is a probe, which an XK responder cannot learn
/// from, so it takes the full row there however long the epoch has run.
fn first_handshake<P: Stub>(t: &mut Twin<P>) {
    let key = t.n[1].local.key;
    let evs = t.n[0].open_out(0, key, fsp());
    t.note(String::from("n0 opens"), evs, None, Want::Any);
    let setup = last(&mut t.n[0].wire, MsgKind::Setup);
    let claimed = t.n[0].local.addr();
    let evs = t.n[1].open_in(10, claimed, &setup, fsp());
    t.note(String::from("n1 is opened"), evs, None, Want::Any);
    let ack = last(&mut t.n[1].wire, MsgKind::Ack);
    t.recv(0, 20, &ack, "the ack", Want::Any);
    let m3 = last(&mut t.n[0].wire, MsgKind::Msg3);
    t.recv(1, 30, &m3, "the msg3", Want::Any);
    t.flush(1, 40, "the responder's prompt", Want::Full);
    t.data(1, 50, DATA, "a frame after the confirmation", Want::Steady);
    // At an XK responder that cuts over at proof a warmup is a probe it
    // cannot learn from: it is heard, but the initiator has not moved, and
    // the next probe still takes the full row. A responder that cuts over
    // on frames learns from it, so its next frames are steady.
    let probe = blind::<P>(Want::Full, Want::Full);
    t.data(0, 60, &WARMUP, "a warmup before data", Want::Full);
    t.data(
        0,
        70,
        DATA,
        "the initiator's first data",
        blind::<P>(Want::Full, Want::Steady),
    );
    t.data(0, 80, DATA, "the initiator's second data", Want::Steady);
    t.data(
        0,
        90,
        &WARMUP,
        "a warmup after data",
        blind::<P>(probe, Want::Steady),
    );
    t.data(0, 100, DATA, "data after the warmup", Want::Steady);
}

/// An XK rekey node 0 starts at the trigger: its msg3 cuts node 1 over at
/// proof (`Xk`) or makes it pending until a frame (`XkFrame`); node 0's
/// probe and keepalive reach node 1, node 1's prompt cuts node 0 over on
/// the pending epoch's frame, tried first by its key-epoch bit. Then each
/// end's first frames under the new epoch, a warmup after the initiator
/// moved, and a frame the peer sealed under the drained epoch.
fn proof_cutover<P: Stub>(t: &mut Twin<P>) {
    t.data(1, 10, DATA, "the first frame", Want::Full);
    t.data(0, 20, DATA, "the first frame back", Want::Full);
    t.data(1, 30, DATA, "a steady frame", Want::Steady);
    t.poll(0, T);
    let setup = last(&mut t.n[0].wire, MsgKind::Setup);
    t.recv(1, T + 10, &setup, "the setup", Want::Any);
    let ack = last(&mut t.n[1].wire, MsgKind::Ack);
    t.recv(0, T + 20, &ack, "the ack", Want::Any);
    let m3 = last(&mut t.n[0].wire, MsgKind::Msg3);
    let sent = frames(&mut t.n[0].wire);
    t.recv(1, T + 30, &m3, "the msg3", Want::Any);
    t.recv(1, T + 31, &sent[0], "the probe", Want::Full);
    t.recv(1, T + 31, &sent[1], "the keepalive", Want::Full);
    t.flush(1, T + 40, "the responder's prompt", Want::Full);
    t.data(1, T + 50, DATA, "the responder's data", Want::Steady);
    // At proof the responder has heard the probe but not seen the initiator
    // move, so the initiator's first data is the full row; on frames the
    // probe was the cutover's own frame, which marks the epoch moved to.
    t.data(
        0,
        T + 60,
        DATA,
        "the initiator's first data",
        blind::<P>(Want::Full, Want::Steady),
    );
    t.data(0, T + 70, DATA, "the initiator's second data", Want::Steady);
    t.data(
        0,
        T + 80,
        &WARMUP,
        "a warmup after data",
        blind::<P>(Want::Full, Want::Steady),
    );
    t.data(0, T + 90, DATA, "data after the warmup", Want::Steady);
    if t.n[1].m().drain_deadline().is_some() {
        let f = sealed_for(&t.n[1], Slot::Previous, 900, false);
        t.frame(
            1,
            T + 100,
            &f,
            "a frame under the drained epoch",
            Want::Full,
        );
    }
    t.data(0, T + 110, DATA, "data after it", Want::Steady);
}

/// An XK rekey whose msg3 is lost: node 0 holds its completed attempt,
/// waiting for evidence, with its probe sent, while node 1 stays on the
/// old epoch. Node 1's frames under the old epoch take the full row at
/// node 0, inside the probe grace and past it, where the second shows that
/// node 1 stayed.
fn stayed<P: Stub>(t: &mut Twin<P>) {
    t.data(1, 10, DATA, "the first frame", Want::Full);
    t.data(1, 20, DATA, "a steady frame", Want::Steady);
    t.poll(0, T);
    let setup = last(&mut t.n[0].wire, MsgKind::Setup);
    t.recv(1, T + 10, &setup, "the setup", Want::Any);
    let ack = last(&mut t.n[1].wire, MsgKind::Ack);
    t.recv(0, T + 20, &ack, "the ack", Want::Any);
    let _lost = last(&mut t.n[0].wire, MsgKind::Msg3);
    let _ = frames(&mut t.n[0].wire);
    t.data(
        1,
        T + 30,
        DATA,
        "an old-epoch frame inside the grace",
        Want::Full,
    );
    t.data(
        1,
        T + 3_030,
        DATA,
        "an old-epoch frame past the grace",
        Want::Full,
    );
    t.poll(0, T + 3_040);
}

/// An XK rekey whose evidence never reaches node 0: node 1 cuts over at
/// the msg3, but its prompt is lost, so node 0 assumes the cutover at the
/// confirmation deadline. Node 1's next frames are node 0's first under
/// the assumed epoch (the full row), then steady.
fn assumed<P: Stub>(t: &mut Twin<P>) {
    t.data(1, 10, DATA, "the first frame", Want::Full);
    t.data(1, 20, DATA, "a steady frame", Want::Steady);
    t.poll(0, T);
    let setup = last(&mut t.n[0].wire, MsgKind::Setup);
    t.recv(1, T + 10, &setup, "the setup", Want::Any);
    let ack = last(&mut t.n[1].wire, MsgKind::Ack);
    t.recv(0, T + 20, &ack, "the ack", Want::Any);
    let m3 = last(&mut t.n[0].wire, MsgKind::Msg3);
    t.recv(1, T + 30, &m3, "the msg3", Want::Any);
    let _lost = frames(&mut t.n[1].wire);
    let mut at = T + 1_000;
    while t.n[0].m().view().pending.is_some() && at < T + 120_000 {
        t.poll(0, at);
        let _lost = frames(&mut t.n[0].wire);
        at += 1_000;
    }
    t.data(
        1,
        at,
        DATA,
        "the first frame under the assumed epoch",
        Want::Full,
    );
    t.data(1, at + 10, DATA, "a steady frame after it", Want::Steady);
}

/// An IK rekey node 0 starts at the trigger: node 1 answers into a
/// pending epoch, node 0 cuts over at its poll, and node 0's frame under
/// the new epoch is node 1's pending-slot frame, which cuts it over and is
/// delivered; node 1's next frame from node 0 is steady. Node 0's first
/// frame from node 1 under the new epoch is its first, then steady, and a
/// frame node 1 sealed under the drained epoch takes the full row.
fn link_cutover(t: &mut Twin<Ik>) {
    t.data(1, 10, DATA, "the first frame", Want::Full);
    t.data(0, 20, DATA, "the first frame back", Want::Full);
    t.data(1, 30, DATA, "a steady frame", Want::Steady);
    t.poll(0, T);
    let m1 = last(&mut t.n[0].wire, MsgKind::Msg1);
    t.recv(1, T + 10, &m1, "the msg1", Want::Any);
    let m2 = last(&mut t.n[1].wire, MsgKind::Msg2);
    t.recv(0, T + 20, &m2, "the msg2", Want::Any);
    t.poll(0, T + 21);
    t.flush(
        0,
        T + 30,
        "the initiator's frame after its cutover",
        Want::Full,
    );
    t.data(0, T + 31, DATA, "the initiator's data", Want::Steady);
    t.data(
        0,
        T + 32,
        DATA,
        "more of the initiator's data",
        Want::Steady,
    );
    t.data(1, T + 40, DATA, "the responder's first data", Want::Full);
    t.data(1, T + 50, DATA, "the responder's second data", Want::Steady);
    if t.n[0].m().drain_deadline().is_some() {
        let f = sealed_for(&t.n[0], Slot::Previous, 900, false);
        t.frame(0, T + 60, &f, "a frame under the drained epoch", Want::Full);
    }
    t.data(1, T + 70, DATA, "data after it", Want::Steady);
}

/// `at_proof` for a profile whose responder cuts over at proof (where a
/// probe shows nothing), `on_frame` for one that cuts over on frames.
fn blind<P: Stub>(at_proof: Want, on_frame: Want) -> Want {
    if P::RESPONDER_CUTOVER == ResponderCutover::AtProof {
        at_proof
    } else {
        on_frame
    }
}

/// The records of the steady scenarios: steady frames on every profile,
/// and a frame with the other key-epoch bit on the trial profiles.
macro_rules! steady_runs {
    ($check:ident) => {
        $check(
            "ik steady",
            &twins(|| pair_of::<Ik>(fmp()), steady_frames::<Ik>),
        );
        $check(
            "xk steady",
            &twins(|| pair_of::<Xk>(fsp()), steady_frames::<Xk>),
        );
        $check(
            "xk frame steady",
            &twins(|| pair_of::<XkFrame>(fsp()), steady_frames::<XkFrame>),
        );
        $check(
            "xk bit",
            &twins(|| pair_of::<Xk>(fsp()), mismatched_bit::<Xk>),
        );
        $check(
            "xk frame bit",
            &twins(|| pair_of::<XkFrame>(fsp()), mismatched_bit::<XkFrame>),
        );
    };
}

// ---- equivalence ----

#[test]
fn steady_frames_of_every_profile_match_step_and_step_frame() {
    steady_runs!(equivalent);
}

#[test]
fn first_frames_after_a_first_handshake_match_step_and_step_frame() {
    equivalent("xk", &twins(fresh::<Xk>, first_handshake::<Xk>));
    equivalent(
        "xk frame",
        &twins(fresh::<XkFrame>, first_handshake::<XkFrame>),
    );
}

#[test]
fn frames_around_a_session_cutover_by_proof_or_frame_match_step_and_step_frame() {
    equivalent("xk", &twins(|| pair_of::<Xk>(fsp()), proof_cutover::<Xk>));
    equivalent(
        "xk frame",
        &twins(|| pair_of::<XkFrame>(fsp()), proof_cutover::<XkFrame>),
    );
}

#[test]
fn frames_around_a_link_cutover_match_step_and_step_frame() {
    equivalent("ik", &twins(|| pair_of::<Ik>(fmp()), link_cutover));
}

#[test]
fn frames_around_an_assumed_cutover_match_step_and_step_frame() {
    equivalent("xk", &twins(|| pair_of::<Xk>(fsp()), assumed::<Xk>));
}

#[test]
fn old_epoch_frames_beside_a_completed_attempt_waiting_for_evidence_match_step_and_step_frame() {
    equivalent("xk", &twins(|| pair_of::<Xk>(fsp()), stayed::<Xk>));
}

#[test]
fn a_steady_frame_replayed_after_steady_delivery_is_refused_by_both_routes() {
    equivalent("ik", &twins(|| pair_of::<Ik>(fmp()), steady_replay::<Ik>));
    equivalent("xk", &twins(|| pair_of::<Xk>(fsp()), steady_replay::<Xk>));
}

// ---- route ----

/// The route check over one scenario's records, which must hold at least
/// one steady frame.
fn routes<T: core::fmt::Debug>(name: &str, recs: &[Vec<Rec<T>>; 2]) {
    assert!(routed(name, recs) > 0, "{name}: some frame is steady");
}

#[test]
fn steady_frames_of_every_profile_take_the_steady_branch_only_in_steady_state() {
    steady_runs!(routes);
}

#[test]
fn first_frames_after_a_first_handshake_take_the_steady_branch_only_in_steady_state() {
    routes("xk", &twins(fresh::<Xk>, first_handshake::<Xk>));
    routes(
        "xk frame",
        &twins(fresh::<XkFrame>, first_handshake::<XkFrame>),
    );
}

#[test]
fn frames_around_a_session_cutover_take_the_steady_branch_only_in_steady_state() {
    routes("xk", &twins(|| pair_of::<Xk>(fsp()), proof_cutover::<Xk>));
    routes(
        "xk frame",
        &twins(|| pair_of::<XkFrame>(fsp()), proof_cutover::<XkFrame>),
    );
}

#[test]
fn frames_around_a_link_cutover_take_the_steady_branch_only_in_steady_state() {
    routes("ik", &twins(|| pair_of::<Ik>(fmp()), link_cutover));
}

#[test]
fn frames_around_an_assumed_cutover_take_the_steady_branch_only_in_steady_state() {
    let recs = twins(|| pair_of::<Xk>(fsp()), assumed::<Xk>);
    assert!(
        recs[1].iter().any(|r| r.evs.iter().any(|e| matches!(
            e,
            Ev::Installed(_, _, crate::proto::rekey::EvidenceKind::Assumed)
        ))),
        "the cutover was assumed"
    );
    routes("xk", &recs);
}

#[test]
fn old_epoch_frames_beside_a_completed_attempt_take_the_full_path_and_show_the_peer_stayed() {
    let recs = twins(|| pair_of::<Xk>(fsp()), stayed::<Xk>);
    routes("xk", &recs);
    let past = recs[1]
        .iter()
        .find(|r| r.what.contains("past the grace"))
        .expect("the frame past the grace");
    assert!(
        past.digests[0]
            .as_ref()
            .is_some_and(|d| d.contains("stayed: true")),
        "the frame past the grace showed the peer stayed: {:?}",
        past.digests[0]
    );
}

#[test]
fn a_steady_frame_and_its_replay_take_the_steady_branch_then_the_full_path() {
    for recs in [
        twins(|| pair_of::<Ik>(fmp()), steady_replay::<Ik>).map(|r| {
            r.into_iter()
                .map(|r| (r.what, r.steady, format!("{:?}", r.evs)))
                .collect::<Vec<_>>()
        }),
        twins(|| pair_of::<Xk>(fsp()), steady_replay::<Xk>).map(|r| {
            r.into_iter()
                .map(|r| (r.what, r.steady, format!("{:?}", r.evs)))
                .collect::<Vec<_>>()
        }),
    ] {
        let fast = &recs[1];
        let steady = fast
            .iter()
            .find(|r| r.0.contains("a steady frame"))
            .expect("the steady frame");
        let copy = fast
            .iter()
            .find(|r| r.0.contains("its copy"))
            .expect("the copy");
        assert_eq!(steady.1, Some(true), "the first delivery is steady");
        assert_eq!(copy.1, Some(false), "the copy takes the full row");
        assert!(copy.2.contains("Replay"), "the copy is refused: {}", copy.2);
    }
}

// ---- the simulator on both routes ----

/// Run the simulator's faulty, clean, crossing and forged configurations
/// of `P` with frames through `step` and through `step_frame`, and assert
/// each pair of runs logged the same events and passed through the same
/// machine states; then that the `step_frame` runs answered some frames
/// through the steady branch.
fn sim_routes<P: Stub>(name: &str) {
    use super::sim::{Cfg, Report, Routed, clean_routed, heal, params, run_routed};
    let both = |run: &dyn Fn(Option<FrameRoute>) -> (Report, Routed)| {
        let (full, f) = run(Some(FrameRoute::Step));
        let (fast, s) = run(Some(FrameRoute::StepFrame));
        (full, f, fast, s)
    };
    let mut steady = 0;
    let mut check = |what: String, (full, f, fast, s): (Report, Routed, Report, Routed)| {
        assert_eq!(
            full.failure, fast.failure,
            "{name} {what}: the same outcome on both routes"
        );
        assert_eq!(
            full.log, fast.log,
            "{name} {what}: the same event log on both routes"
        );
        let (f, s) = (f.expect("a routed run"), s.expect("a routed run"));
        assert_eq!(
            f.0, s.0,
            "{name} {what}: the same machine states on both routes"
        );
        steady += s.1;
    };
    for seed in 0..4 {
        let bound = Some(heal(&params::<P>()));
        let run = |r| {
            let cfg = Cfg::faulty(seed, 300_000, P::INDEXED);
            run_routed::<P>(seed, cfg, false, bound, None, r)
        };
        check(format!("faulty seed {seed}"), both(&run));
    }
    for seed in 0..2 {
        let run = |r| clean_routed::<P>(seed, [500, 500], true, false, r);
        check(format!("clean seed {seed}"), both(&run));
    }
    for seed in 0..4 {
        let run = |r| clean_routed::<P>(seed, [300, 700], false, false, r);
        check(format!("crossing seed {seed}"), both(&run));
    }
    for seed in 0..2 {
        let run = |r| {
            let mut cfg = Cfg::clean();
            cfg.adversary = 2_000;
            cfg.fault_end = 600_000;
            run_routed::<P>(seed, cfg, false, Some(0), None, r)
        };
        check(format!("forged seed {seed}"), both(&run));
    }
    assert!(
        steady > 0,
        "{name}: the step_frame runs answered some frames through the steady branch"
    );
}

#[test]
fn simulator_runs_are_identical_whether_frames_take_step_or_step_frame() {
    sim_routes::<Ik>("ik");
    sim_routes::<Xk>("xk");
    sim_routes::<XkFrame>("xk frame");
}
