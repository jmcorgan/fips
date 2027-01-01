//! Which routing signals are believed, and what one that is changes
//! (`../signals.rs`).

use super::*;
use crate::config::{NodeConfig, SessionMmpConfig};
use crate::node::session::effect::{
    Ask, Call, Disbelief, SessionAnswer, SessionAsked, SessionCount, SessionEffect, SessionNote,
    SessionStep, Signal, WarmupFor,
};
use crate::node::session::{Estimate, Exceeded};
use fips_core::utils::counts::Counts;
use std::cell::RefCell;

/// What was counted, in order.
#[derive(Default)]
struct Counted(RefCell<Vec<SessionCount>>);

impl Counts<SessionCount> for Counted {
    fn count(&self, what: SessionCount) {
        self.0.borrow_mut().push(what);
    }
}

/// Hold an established session that measures.
fn up(s: &mut Sessions) -> NodeAddr {
    let (_, ours) = xk_pair(1, 2);
    let mut entry = entry_as(ours, false);
    entry.init_mmp(&SessionMmpConfig::default());
    let dest = stranger();
    s.insert(dest, entry);
    dest
}

fn warmup(dest: NodeAddr, signal: Signal) -> SessionEffect {
    let why = WarmupFor::Signal(signal);
    SessionEffect::Send(Ask::Warmup { dest, why })
}

#[test]
fn a_signal_is_believed_only_about_a_destination_this_node_has_bound_itself() {
    use Disbelief::{Forged, Unbound};
    let mut s = sessions(1);
    let (me, src, claimed) = (stranger(), stranger(), stranger());
    let (dialled, held) = (dial(&mut s), up(&mut s));
    answer(&mut s, claimed);
    answer(&mut s, me);
    for (src, dest, want) in [
        (src, dialled, Ok(())),
        (src, held, Ok(())),
        (src, claimed, Err(Unbound)),
        (src, stranger(), Err(Unbound)),
        (src, me, Err(Forged)),
        (held, held, Err(Forged)),
    ] {
        let counted = Counted::default();
        let before = s.stats().unknown_session;
        let came = s.believes(Signal::PathBroken, &src, &dest, &me, &counted);
        assert_eq!(came, want);
        let count = |why| SessionCount::Disbelieved(Signal::PathBroken, why);
        let counts: Vec<_> = want.err().into_iter().map(count).collect();
        assert_eq!(counted.0.take(), counts);
        let refused = s.stats().unknown_session - before;
        assert_eq!(refused, u64::from(want.is_err()));
    }
}

/// One budget for both, which ask for the same.
#[test]
fn a_signal_is_answered_once_an_interval_whichever_the_one_before_was() {
    let mut s = sessions(1);
    let dest = up(&mut s);
    let at = session_at(0);
    let sent = |signal| Some(warmup(dest, signal));
    let paced = |signal| Some(SessionEffect::Note(SessionNote::Paced(signal, dest)));
    let (coords, broken) = (Signal::CoordsRequired, Signal::PathBroken);
    assert_eq!(s.warm(broken, dest, at), sent(broken));
    assert_eq!(s.warm(coords, dest, at), paced(coords));
    let later = session_after(at, 1000);
    assert_eq!(s.warm(coords, dest, later), sent(coords));
}

#[test]
fn a_signal_about_a_session_not_yet_up_sends_nothing_and_spends_the_interval() {
    let mut s = sessions(1);
    let dest = dial(&mut s);
    let (at, signal) = (session_at(0), Signal::PathBroken);
    assert_eq!(s.warm(signal, dest, at), None);
    let paced = SessionEffect::Note(SessionNote::Paced(signal, dest));
    assert_eq!(s.warm(signal, dest, at), Some(paced));
    let later = session_after(at, 1000);
    assert_eq!(s.warm(signal, dest, later), None);
}

/// The answer of a lookup is verified against the target's key. The packets
/// carry the coordinates again after all else, so that a session that ends
/// meanwhile has no line about it.
#[test]
fn a_transit_that_cannot_place_a_destination_leads_to_a_warmup_a_lookup_if_its_key_is_known_and_a_refill()
 {
    let signal = Signal::CoordsRequired;
    for known in [true, false] {
        let mut s = sessions(1);
        let dest = up(&mut s);
        let effects = s.coords_wanted(dest, known, 5, session_at(0));
        let lookup = match known {
            true => SessionEffect::Lookup(dest),
            false => SessionEffect::Note(SessionNote::KeyUnknown(dest)),
        };
        let packets = 5;
        let refill = SessionStep::Refill {
            dest,
            packets,
            signal,
        };
        let want = [warmup(dest, signal), lookup, SessionEffect::Step(refill)];
        assert_eq!(effects, want);
        assert_eq!(s.get(&dest).unwrap().coords_warmup_remaining(), 0);
        let line = SessionNote::Refilled(signal, dest, packets);
        assert_eq!(s.step(refill), [SessionEffect::Note(line)]);
        assert_eq!(s.get(&dest).unwrap().coords_warmup_remaining(), packets);
        let _ = s.end(&dest);
        assert_eq!(s.step(refill), []);
    }
}

/// Told of as events, as the node does it, each is answered in its own name, and
/// the packets that carry the coordinates again are as many as the node is set to.
#[test]
fn the_way_in_answers_each_signal_as_itself_and_goes_by_the_nodes_number_of_packets() {
    let mut node = NodeConfig::default();
    let packets = node.session.coords_warmup_packets + 2;
    node.session.coords_warmup_packets = packets;
    let mut s = sessions(1);
    let (dest, now) = (up(&mut s), session_at(0));
    let mut tell = |event| s.handle(event, &Call { node: &node });
    let (coords, broken) = (Signal::CoordsRequired, Signal::PathBroken);
    let effects = tell(SessionEvent::PathBroken { dest, now });
    assert_eq!(effects, [warmup(dest, broken)]);

    let effects = tell(SessionEvent::CoordsRequired {
        dest,
        key_known: true,
        now: session_after(now, 1000),
    });
    let refill = |signal| SessionStep::Refill {
        dest,
        packets,
        signal,
    };
    let lookup = SessionEffect::Lookup(dest);
    let step = SessionEffect::Step(refill(coords));
    assert_eq!(effects, [warmup(dest, coords), lookup, step]);

    let line = |signal| SessionEffect::Note(SessionNote::Refilled(signal, dest, packets));
    let reached = SessionEvent::Answer(SessionAsked::Step(refill(coords)), SessionAnswer::Done);
    assert_eq!(tell(reached), [line(coords)]);
    let last = SessionEvent::Step(refill(broken));
    assert_eq!(tell(last), [line(broken)]);
}

/// Each decrease needs a frame of its own that was larger.
#[test]
fn an_exceeded_mtu_is_held_to_what_was_sent_and_spends_it_unless_it_lowers_nothing() {
    let mut s = sessions(1);
    let dest = up(&mut s);
    let counted = Counted::default();
    let entry = s.get_mut(&dest).unwrap();
    entry.record_sent_wire_len(1400);
    entry.mmp_mut().unwrap().path_mtu.seed_source_mtu(1350);
    let key = entry.key();
    let holds = |estimate| Exceeded::Holds { key, estimate };

    assert_eq!(s.mtu_exceeded(&dest, 100, &counted), Exceeded::BelowFloor);
    let unproven = |sent| Exceeded::Unproven { sent };
    assert_eq!(s.mtu_exceeded(&dest, 1400, &counted), unproven(1400));
    let kept = holds(Estimate::Kept(1350));
    assert_eq!(s.mtu_exceeded(&dest, 1350, &counted), kept);
    let (old, new) = (1350, 1300);
    let lowered = holds(Estimate::Lowered { old, new });
    assert_eq!(
        s.mtu_exceeded(&dest, new, &counted),
        lowered,
        "defect: a signal that lowered nothing spent what was sent"
    );
    assert_eq!(
        s.mtu_exceeded(&dest, 1290, &counted),
        unproven(0),
        "defect: one frame vouches twice"
    );
    assert_eq!(
        counted.0.take(),
        [
            SessionCount::ExceededMtuBelowFloor,
            SessionCount::ExceededMtuUnproven,
            SessionCount::ExceededMtuUnproven,
        ]
    );
}

/// A session still being opened measures nothing yet.
#[test]
fn an_exceeded_mtu_about_a_session_being_opened_spends_what_was_sent_too() {
    let mut s = sessions(1);
    let dest = dial(&mut s);
    let entry = s.get_mut(&dest).unwrap();
    entry.record_sent_wire_len(1400);
    let key = entry.key();
    assert!(key.is_some(), "precondition: the key this node dialled");
    let counted = Counted::default();
    let estimate = Estimate::Absent;
    let held = s.mtu_exceeded(&dest, 1300, &counted);
    assert_eq!(held, Exceeded::Holds { key, estimate });
    let again = s.mtu_exceeded(&dest, 1200, &counted);
    assert_eq!(again, Exceeded::Unproven { sent: 0 });
}
