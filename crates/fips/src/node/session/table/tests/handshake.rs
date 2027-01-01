//! What the messages of a handshake lead to and in what order
//! (`../handshake.rs`), and by what places in the tree they go
//! (`../send.rs`).

use super::*;
use crate::config::NodeConfig;
use crate::node::session::effect::{
    Ask, Call, Message, RekeyNote, SessionAnswer, SessionAsked, SessionEffect, SessionNote,
    SessionView, Setup, SetupCame, Unmade, WarmupFor, What,
};
use crate::proto::fsp::wire::{FSP_COMMON_PREFIX_SIZE, FSP_HEADER_SIZE, parse_encrypted_coords};
use crate::proto::fsp::{SessionAck, SessionSetup};
use crate::proto::stp::TreeCoordinate;
use fips_core::noise::{HANDSHAKE_MSG2_SIZE, HANDSHAKE_MSG3_SIZE};
use fips_core::proto::rekey::{MsgKind, NodeKeys, Role};
use fips_core::utils::verdict::{Cause, Verdict};

/// A node made up for a test: where it is, and where it takes others to be.
struct Made {
    addr: NodeAddr,
    coords: TreeCoordinate,
    cached: Option<TreeCoordinate>,
    announced: Option<TreeCoordinate>,
}

impl SessionView for Made {
    fn addr(&self) -> NodeAddr {
        self.addr
    }
    fn coords(&self) -> &TreeCoordinate {
        &self.coords
    }
    fn cached(&self, _: &NodeAddr) -> Option<TreeCoordinate> {
        self.cached.clone()
    }
    fn announced(&self, _: &NodeAddr) -> Option<TreeCoordinate> {
        self.announced.clone()
    }
}

/// A root of its own, told from the others by `n`.
fn place(n: u8) -> TreeCoordinate {
    TreeCoordinate::root(NodeAddr::from_bytes([n; 16]))
}

/// The view of the node `me`, at the place 1, which knows no other place.
fn view(me: &Identity) -> Made {
    Made {
        addr: *me.node_addr(),
        coords: place(1),
        cached: None,
        announced: None,
    }
}

/// One end of a handshake: its key, its keys as a machine takes them, its
/// settings, its sessions and its view.
pub(super) struct End {
    id: Identity,
    keys: NodeKeys,
    pub(super) node: NodeConfig,
    pub(super) s: Sessions,
    view: Made,
}

pub(super) fn end() -> End {
    let id = Identity::generate();
    End {
        keys: NodeKeys::new(id.keypair(), [7; 8]),
        node: NodeConfig::default(),
        s: sessions(100),
        view: view(&id),
        id,
    }
}

impl End {
    fn addr(&self) -> NodeAddr {
        *self.id.node_addr()
    }

    /// Open a session to `far` as this node does, and give its msg1.
    fn dial(&mut self, far: &End, now: SessionInstant) -> Vec<u8> {
        noise(&self.open(far, now), MsgKind::Setup)
    }

    /// Tell its sessions of `event`.
    pub(super) fn tell(&mut self, event: SessionEvent) -> Vec<SessionEffect> {
        let call = Call {
            node: &self.node,
            keys: &self.keys,
        };
        self.s.handle(event, &call, &self.view)
    }

    fn open(&mut self, far: &End, now: SessionInstant) -> Vec<SessionEffect> {
        let (dest, key) = (far.addr(), far.id.pubkey_full());
        self.tell(SessionEvent::Open { dest, key, now })
    }

    /// Have the machine of the session to `far` polled at `now`, with a next
    /// hop to it.
    fn poll(&mut self, far: NodeAddr, now: SessionInstant) -> Vec<SessionEffect> {
        let asked = SessionAsked::Poll { dest: far, now };
        let answer = SessionAnswer::Reachable(true);
        self.tell(SessionEvent::Answer(asked, answer))
    }

    /// Take an ack of `far` with `msg2`, which states the place 8.
    fn ack(&mut self, far: NodeAddr, msg2: Vec<u8>, now: SessionInstant) -> Vec<SessionEffect> {
        let (src, coords) = (far, place(8));
        self.tell(SessionEvent::Ack {
            src,
            msg2,
            coords,
            now,
        })
    }

    /// Take a msg3 of `far`.
    fn msg3(&mut self, far: NodeAddr, msg3: Vec<u8>, now: SessionInstant) -> Vec<SessionEffect> {
        let src = far;
        self.tell(SessionEvent::Msg3 { src, msg3, now })
    }

    /// Have the one send that `effects` ask for made, and come to `verdict`.
    fn send(&mut self, effects: Vec<SessionEffect>, verdict: Verdict) {
        let mut effects = effects.into_iter();
        let (Some(SessionEffect::Send(ask)), None) = (effects.next(), effects.next()) else {
            panic!("defect: one send and nothing else is asked for");
        };
        let made = build(&mut self.s, ask, &self.view);
        let sent = made.ok().expect("the setup is made").sent;
        let answer = SessionAnswer::Sent(sent, verdict);
        let after = self.tell(SessionEvent::Answer(SessionAsked::Nothing, answer));
        assert_eq!(after, []);
    }

    /// Take a setup of `far` with `msg1`, which states the place 9.
    fn setup(&mut self, far: &End, msg1: Vec<u8>, now: SessionInstant) -> Vec<SessionEffect> {
        let setup = Setup {
            src: far.addr(),
            link_peer: far.addr(),
            msg1,
            coords: place(9),
            now,
        };
        let charged_at = now;
        self.tell(SessionEvent::Setup { setup, charged_at })
    }
}

/// The Noise message of the one send of a message `kind` in `effects`.
fn noise(effects: &[SessionEffect], kind: MsgKind) -> Vec<u8> {
    let mut sends = effects.iter().filter_map(|effect| match effect {
        SessionEffect::Send(Ask::Handshake { msg, kind: k, .. }) if *k == kind => Some(msg),
        _ => None,
    });
    let msg = sends.next().expect("the message is asked for").clone();
    assert!(sends.next().is_none(), "it is asked for once");
    msg
}

/// Ask `s` for `ask`, by `view`.
fn build(s: &mut Sessions, ask: Ask, view: &Made) -> Result<Message, Unmade> {
    s.build(ask, session_at(1_000), view)
}

fn handshake(dest: NodeAddr, kind: MsgKind, opening: bool) -> Ask {
    let answering = (kind == MsgKind::Ack).then(|| place(9));
    Ask::Handshake {
        dest,
        msg: vec![5; 33],
        kind,
        opening,
        first: false,
        answering,
    }
}

fn refused(why: &str) -> Verdict {
    Verdict::Refused(Cause::new(why))
}

/// Whoever wanted the session is told why there is none, and may ask anew. The
/// reason is of that one opening: a later one does not repeat it.
#[test]
fn a_session_is_opened_only_if_its_first_setup_leaves_and_the_reason_it_did_not_is_told_once() {
    let (mut a, b, c) = (end(), end(), end());
    let now = session_at(1_000);

    let effects = a.open(&b, now);
    assert!(a.s.contains_key(&b.addr()), "it is there while it is sent");
    a.send(effects, refused("the link is down"));
    assert!(!a.s.contains_key(&b.addr()), "defect: it is kept");
    let why = Err(Cause::new("the link is down"));
    assert_eq!(a.s.opened(), why, "defect: the reason is lost");
    assert_eq!(a.s.opened(), Ok(()), "defect: it is told again");

    let effects = a.open(&b, now);
    a.send(effects, refused("nobody asks for this reason"));
    let effects = a.open(&c, now);
    a.send(effects, Verdict::Accepted);
    assert_eq!(a.s.opened(), Ok(()), "defect: the reason of another");
    assert!(a.s.contains_key(&c.addr()), "defect: it is not kept");
}

/// What the peer's setups opened does not depend on this node's own, whose
/// machine sends it again. The control socket shows that as one sent again.
#[test]
fn a_refused_setup_beside_the_peers_and_one_sent_again_leave_the_session() {
    let (mut a, mut b) = (end(), end());
    let now = session_at(1_000);
    let effects = a.open(&b, now);
    let msg1 = noise(&effects, MsgKind::Setup);
    a.send(effects, Verdict::Accepted);
    let _ = b.setup(&a, msg1, now);
    let effects = b.open(&a, now);
    b.send(effects, refused("the link is down"));
    let entry =
        b.s.get(&a.addr())
            .expect("defect: the peer's setup is lost");
    assert!(entry.is_initiating(), "defect: this node's own attempt");
    assert_eq!(b.s.opened(), Ok(()), "defect: it is told as not opened");

    let entry = a.s.get(&b.addr()).expect("the one a opened");
    let mut late = now;
    while !entry.wake_due(late) {
        late = session_after(late, 1_000);
    }
    let again = a.poll(b.addr(), late);
    a.send(again, refused("the link is down"));
    let entry = a.s.get(&b.addr()).expect("defect: a resend ends it");
    assert_eq!(entry.resend_count(), 1, "defect: the first is not counted");
    assert_eq!(a.s.opened(), Ok(()));
}

/// The coordinates each message goes by are its last word on them, so this
/// node's own stand in for a destination's only when it has none at all.
#[test]
fn a_setup_goes_by_the_cached_place_or_else_the_announced_one_or_else_this_nodes_own() {
    let mut s = sessions(1);
    let dest = dial(&mut s);
    let mut view = view(&Identity::generate());
    for (cached, announced, want) in [
        (Some(place(2)), Some(place(3)), place(2)),
        (None, Some(place(3)), place(3)),
        (None, None, place(1)),
    ] {
        (view.cached, view.announced) = (cached, announced);
        let made = build(&mut s, handshake(dest, MsgKind::Setup, true), &view);
        let payload = made.ok().expect("a setup is made").payload;
        let setup = SessionSetup::decode_strict(&payload[FSP_COMMON_PREFIX_SIZE..]).unwrap();
        assert_eq!((setup.src_coords, setup.dest_coords), (place(1), want));
    }
}

#[test]
fn an_ack_goes_by_the_place_its_setup_stated_whatever_is_cached() {
    let mut s = sessions(1);
    let dest = stranger();
    let mut view = view(&Identity::generate());
    view.cached = Some(place(2));
    let made = build(&mut s, handshake(dest, MsgKind::Ack, true), &view);
    let payload = made.ok().expect("an ack is made").payload;
    let ack = SessionAck::decode_strict(&payload[FSP_COMMON_PREFIX_SIZE..]).unwrap();
    assert_eq!((ack.src_coords, ack.dest_coords), (place(1), place(9)));
}

/// The control socket shows how often this node sent its first setup again.
#[test]
fn only_a_setup_of_the_first_handshake_counts_as_one_sent_again() {
    let mut s = sessions(1);
    let dest = dial(&mut s);
    let view = view(&Identity::generate());
    for (kind, opening, resends) in [
        (MsgKind::Setup, false, 0),
        (MsgKind::Msg3, true, 0),
        (MsgKind::Setup, true, 1),
    ] {
        assert!(build(&mut s, handshake(dest, kind, opening), &view).is_ok());
        assert_eq!(s.get(&dest).unwrap().resend_count(), resends);
    }
}

/// An established session with no cached place for its peer, whose prompt goes
/// by the peer's announced one, and none at all.
#[test]
fn a_prompt_goes_by_the_cached_place_or_else_the_announced_one_and_is_lost_with_its_counter_without()
 {
    let mut s = sessions(1);
    let dest = stranger();
    let (_, ours) = xx_pair(1, 2);
    s.insert(dest, entry_as(ours, false));
    let tag = s.get(&dest).unwrap().current_tag().expect("it is up");
    let mut view = view(&Identity::generate());
    for (cached, announced, want) in [
        (Some(place(2)), Some(place(3)), place(2)),
        (None, Some(place(3)), place(3)),
    ] {
        (view.cached, view.announced) = (cached, announced);
        let made = build(&mut s, Ask::Prompt { dest, tag }, &view);
        let payload = made.ok().expect("a prompt is made").payload;
        let coords = parse_encrypted_coords(&payload[FSP_HEADER_SIZE..]);
        let (ours, theirs, _) = coords.unwrap();
        assert_eq!((ours, theirs), (Some(place(1)), Some(want)));
    }
    (view.cached, view.announced) = (None, None);
    let counter = s.get(&dest).unwrap().send_counter();
    let Err(Unmade::Lost { frame, line, .. }) = build(&mut s, Ask::Prompt { dest, tag }, &view)
    else {
        panic!("defect: a prompt with nowhere to go is made");
    };
    assert_eq!((frame.tag, frame.counter), (tag, counter));
    assert_eq!(line, SessionNote::Rekey(dest, RekeyNote::PromptUnplaced));
}

/// This node's own place in the destination's stead would be filed under the
/// destination's address all along the way.
#[test]
fn a_warmup_goes_only_by_a_cached_place() {
    let mut s = sessions(1);
    let dest = stranger();
    let mut view = view(&Identity::generate());
    view.announced = Some(place(3));
    let why = WarmupFor::Data;
    let came = build(&mut s, Ask::Warmup { dest, why }, &view);
    let unknown = SessionNote::PlaceUnknown(dest);
    assert!(matches!(came, Err(Unmade::Nothing(Some(line))) if line == unknown));
    view.cached = Some(place(2));
    let came = build(&mut s, Ask::Warmup { dest, why }, &view);
    let Err(Unmade::Unsealed(sent, _)) = came else {
        panic!("there is no session to seal it");
    };
    assert_eq!((sent.what, sent.frame), (What::Warmup(why), None));
}

/// What this node sends on a session is measured once it is sent, and not when
/// it is made.
#[test]
fn a_sealed_message_is_measured_when_it_is_sent_and_not_when_it_is_refused() {
    let mut s = sessions(1);
    let dest = stranger();
    let (_, ours) = xx_pair(1, 2);
    let mut entry = entry_as(ours, false);
    entry.init_mmp(&NodeConfig::default().session_mmp);
    s.insert(dest, entry);
    let mut view = view(&Identity::generate());
    view.cached = Some(place(2));
    let sent = |s: &Sessions| {
        let mmp = s.get(&dest).and_then(SessionEntry::mmp);
        mmp.expect("it measures").sender.cumulative_packets_sent()
    };
    let why = WarmupFor::Data;
    for (verdict, count) in [(refused("no route"), 0), (Verdict::Accepted, 1)] {
        let made = build(&mut s, Ask::Warmup { dest, why }, &view);
        let made = made.ok().expect("it is sealed");
        let before = sent(&s);
        assert_eq!(s.sent(made.sent, verdict), []);
        assert_eq!(sent(&s) - before, count);
    }
}

/// That the session with `far`, on whose side of the handshake this end was
/// `role`, is up.
fn up(far: &End, role: Role) -> SessionEffect {
    let (dest, key) = (far.addr(), far.id.pubkey());
    SessionEffect::Up { dest, key, role }
}

/// The whole first handshake. Each side keeps what the other has proven before
/// it answers, so that the answer goes by it, and is up after that.
#[test]
fn a_first_handshake_keeps_what_is_proven_before_its_answer_and_each_side_is_up_once_after_it() {
    let (mut a, mut b) = (end(), end());
    let now = session_at(1_000);
    let msg1 = a.dial(&b, now);

    let effects = b.setup(&a, msg1.clone(), now);
    let opened = SessionNote::SetupCame(a.addr(), SetupCame::Opened);
    assert_eq!(effects[0], SessionEffect::Note(opened));
    let msg2 = noise(&effects, MsgKind::Ack);
    let answering = |effect: &SessionEffect| {
        matches!(effect, SessionEffect::Send(Ask::Handshake { answering, .. })
            if *answering == Some(place(9)))
    };
    assert!(answering(&effects[1]), "defect: the ack's way back");
    assert_eq!(effects.len(), 2, "defect: a setup brings a session up");
    let again = b.setup(&a, msg1, now);
    assert_eq!(noise(&again, MsgKind::Ack), msg2, "the stored ack");

    let effects = a.ack(b.addr(), msg2.clone(), now);
    let stated = SessionEffect::StateCoords {
        dest: b.addr(),
        coords: place(8),
    };
    assert_eq!(effects[0], stated, "defect: the msg3 goes first");
    let msg3 = noise(&effects, MsgKind::Msg3);
    assert_eq!(
        effects[2..],
        [up(&b, Role::Initiator)],
        "defect: it is up when the msg3 has gone, and once"
    );
    let entry = a.s.get(&b.addr()).unwrap();
    assert!(entry.mmp().is_some() && entry.is_initiator());
    assert_eq!(
        entry.coords_warmup_remaining(),
        a.node.session.coords_warmup_packets
    );
    let again = a.ack(b.addr(), msg2, now);
    let twice =
        |effect: &SessionEffect| *effect == stated || matches!(effect, SessionEffect::Up { .. });
    assert!(
        !again.iter().any(twice),
        "defect: a copy brings it up again"
    );

    let effects = b.msg3(a.addr(), msg3, now);
    let proven = SessionEffect::KeyProven(a.addr(), a.id.pubkey());
    assert_eq!(effects[0], proven, "defect: something goes before it");
    assert_eq!(effects.last(), Some(&up(&a, Role::Responder)));
    let ups = effects
        .iter()
        .filter(|e| matches!(e, SessionEffect::Up { .. }));
    assert_eq!(ups.count(), 1, "defect: it is up twice");
    let entry = b.s.get(&a.addr()).unwrap();
    assert!(entry.mmp().is_some() && !entry.is_initiator());
}

/// Whoever waits for a session has it since its first handshake.
#[test]
fn a_rekey_moves_both_sides_to_new_keys_and_brings_no_session_up() {
    let (mut a, mut b) = (end(), end());
    let now = session_at(1_000);
    let msg1 = a.dial(&b, now);
    let msg2 = noise(&b.setup(&a, msg1, now), MsgKind::Ack);
    let msg3 = noise(&a.ack(b.addr(), msg2, now), MsgKind::Msg3);
    let _ = b.msg3(a.addr(), msg3, now);

    let secs = a.node.rekey.after_secs + crate::node::REKEY_JITTER_SECS as u64 + 1;
    let late = session_after(now, secs * 1_000);
    let started = a.poll(b.addr(), late);
    let mut seen = started.clone();
    let _ = b.poll(a.addr(), late);
    let effects = b.setup(&a, noise(&started, MsgKind::Setup), late);
    let msg2 = noise(&effects, MsgKind::Ack);
    seen.extend(effects);
    let effects = a.ack(b.addr(), msg2, late);
    let msg3 = noise(&effects, MsgKind::Msg3);
    seen.extend(effects);
    let effects = b.msg3(a.addr(), msg3, late);
    let moved = |effect: &SessionEffect| {
        matches!(
            effect,
            SessionEffect::Note(SessionNote::Rekey(_, RekeyNote::Moved { .. }))
        )
    };
    assert!(effects.iter().any(moved), "precondition: b has new keys");
    seen.extend(effects);
    let up = |effect: &SessionEffect| matches!(effect, SessionEffect::Up { .. });
    assert!(!seen.iter().any(up), "defect: a rekey brings it up again");
}

/// Whether a handshake is a session's first, and when: one that starts at 1 s
/// and the rekey that `end`'s settings make due after it.
fn first_and_rekey(end: &End) -> [(bool, SessionInstant); 2] {
    let start = session_at(1_000);
    let secs = end.node.rekey.after_secs + crate::node::REKEY_JITTER_SECS as u64 + 1;
    [(true, start), (false, session_after(start, secs * 1_000))]
}

/// The msg1 of the attempt `a` starts at `now` toward `b`: its first, or the
/// rekey that is due.
fn attempt(a: &mut End, b: &mut End, opening: bool, now: SessionInstant) -> Vec<u8> {
    if opening {
        return a.dial(b, now);
    }
    let _ = b.poll(a.addr(), now);
    noise(&a.poll(b.addr(), now), MsgKind::Setup)
}

/// The two ends of a session negotiate once, in its first handshake.
#[test]
fn only_the_ack_and_msg3_of_a_first_handshake_carry_a_negotiation_payload() {
    let (mut a, mut b) = (end(), end());
    for (opening, now) in first_and_rekey(&a) {
        let msg1 = attempt(&mut a, &mut b, opening, now);
        let msg2 = noise(&b.setup(&a, msg1, now), MsgKind::Ack);
        let msg3 = noise(&a.ack(b.addr(), msg2.clone(), now), MsgKind::Msg3);
        assert_eq!(
            (
                msg2.len() > HANDSHAKE_MSG2_SIZE,
                msg3.len() > HANDSHAKE_MSG3_SIZE
            ),
            (opening, opening),
            "defect: the ack and the msg3, opening {opening}"
        );
        let _ = b.msg3(a.addr(), msg3, now);
    }
}

/// Somebody else answers this node's setups, under the peer's address. That is
/// told from an ack that does not read, and the peer's own ack still completes
/// each attempt.
#[test]
fn an_ack_under_another_key_is_counted_apart_and_leaves_the_attempt_to_the_peers_own() {
    let (mut a, mut b) = (end(), end());
    for (opening, now) in first_and_rekey(&a) {
        let msg1 = attempt(&mut a, &mut b, opening, now);
        let foreign = noise(&end().setup(&a, msg1.clone(), now), MsgKind::Ack);
        let src = b.addr();
        assert_eq!(
            a.ack(src, foreign, now),
            [SessionEffect::Note(SessionNote::AckMismatch {
                src,
                opening
            })],
            "defect: what it leads to, opening {opening}"
        );
        let stats = a.s.stats();
        let counted = (stats.ack_identity_mismatch, stats.rekey_key_mismatch);
        assert_eq!(
            (counted, stats.ack_handshake_failed),
            ((1, u64::from(!opening)), 0),
            "defect: how it is counted, opening {opening}"
        );

        let msg2 = noise(&b.setup(&a, msg1, now), MsgKind::Ack);
        let msg3 = noise(&a.ack(b.addr(), msg2, now), MsgKind::Msg3);
        let _ = b.msg3(a.addr(), msg3, now);
        assert!(a.s.get(&b.addr()).unwrap().is_established());
    }
}

#[test]
fn an_ack_or_a_msg3_of_a_node_with_no_session_is_counted_and_has_its_own_line() {
    let mut a = end();
    let (src, now) = (stranger(), session_at(1_000));
    let ack = a.ack(src, vec![0; 57], now);
    assert_eq!(ack, [SessionEffect::Note(SessionNote::AckUnknown(src))]);
    let msg3 = a.msg3(src, vec![0; 73], now);
    assert_eq!(msg3, [SessionEffect::Note(SessionNote::Msg3Unknown(src))]);
    assert_eq!(a.s.stats().unknown_session, 2);
}

/// A setup with no way to the peer would be one more message lost, and a rekey
/// abandoned.
#[test]
fn a_rekey_that_is_due_is_started_only_if_there_is_a_next_hop_to_the_peer() {
    let mut a = end();
    let (_, ours) = xx_pair(1, 2);
    let dest = stranger();
    a.s.insert(dest, entry_as(ours, false));
    let call = Call {
        node: &a.node,
        keys: &a.keys,
    };
    let secs = a.node.rekey.after_secs + crate::node::REKEY_JITTER_SECS as u64 + 1;
    let late = session_after(session_at(1_000), secs * 1_000);
    assert_eq!(a.s.polled(dest, late, false, &call), []);
    let effects = a.s.polled(dest, late, true, &call);
    let _ = noise(&effects, MsgKind::Setup);
}

/// A setup is not judged by a state that a deadline has already ended.
#[test]
fn a_setup_waits_for_the_poll_of_the_session_it_names_only_if_that_is_overdue() {
    let (mut a, mut b) = (end(), end());
    let now = session_at(1_000);
    let msg1 = a.dial(&b, now);
    let first = b.setup(&a, msg1.clone(), now);
    assert!(
        matches!(first[0], SessionEffect::Note(_)),
        "none is there yet"
    );
    let entry = b.s.get(&a.addr()).unwrap();
    let mut late = now;
    while !entry.wake_due(late) {
        late = session_after(late, 1_000);
    }

    let effects = b.setup(&a, msg1.clone(), late);
    let poll = SessionEffect::Poll {
        dest: a.addr(),
        now: late,
    };
    let setup = Setup {
        src: a.addr(),
        link_peer: a.addr(),
        msg1,
        coords: place(9),
        now: late,
    };
    let waits = SessionEffect::Setup(Box::new(setup.clone()));
    assert_eq!(effects, [poll, waits]);
    assert!(b.s.contains_key(&a.addr()), "nothing is done before it");

    let _ = b.poll(a.addr(), late);
    let (asked, answer) = (
        SessionAsked::Setup(Box::new(setup)),
        SessionAnswer::Now(late),
    );
    let taken = b.tell(SessionEvent::Answer(asked, answer));
    let _ = noise(&taken, MsgKind::Ack);
}

#[test]
fn every_session_is_polled_and_one_that_is_gone_by_its_turn_asks_for_nothing() {
    let mut a = end();
    let now = session_at(1_000);
    let mut dests: Vec<NodeAddr> = (0..3).map(|_| dial(&mut a.s)).collect();
    let polls = a.tell(SessionEvent::Polls { now });
    let mut asked: Vec<NodeAddr> = polls
        .iter()
        .filter_map(|effect| match effect {
            SessionEffect::Poll { dest, now: at } if *at == now => Some(*dest),
            _ => None,
        })
        .collect();
    asked.sort();
    dests.sort();
    assert_eq!((asked.len(), &asked), (polls.len(), &dests));
    let _ = a.s.end(&dests[0]);
    assert_eq!(a.poll(dests[0], now), []);
}
