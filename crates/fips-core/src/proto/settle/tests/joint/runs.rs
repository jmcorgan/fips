//! The per-start runs of the joint world that the switches' rows name: the
//! cheapest test that shows each guard of the core can fail in a world of
//! joint nodes, and the two rekey schedules that reach the rekey machine's
//! own rules on simultaneous rekeys and on a refused msg1 coming again.
//!
//! A switch the scripts red is named on every start's script at both
//! settings, here at On with On and in `party.rs` at Off with Off. The
//! rekey schedules are written out step by step, since no named start's
//! path holds them: a start offers one rekey per path, and none delivers a
//! rekey msg1 from a pair the link holds no path at.

use alloc::format;
use alloc::vec::Vec;

use super::super::super::model::history::{Addr, Event, Hs};
use super::super::super::model::judge::{Class, Gate};
use super::super::explore::{Act, apply, replay};
use super::super::oracle::{Breach, every_step, heal, healed, scripted};
use super::super::shadow::{Entry, Rec, Refusal};
use super::super::starts::{
    A, B, Do, Maker, UDP, Want, age, dial, flipped, home, run, second, settle, starts, world_of,
};
use super::super::world::{Pkt, World};
use super::feeds::{arrive, paired, peer};

/// What node `x` logged for the msg1 of handshake `hs`, the first time.
fn logged(w: &World, x: usize, hs: Hs) -> Option<Rec> {
    w.parties[x].view().log.into_iter().find_map(|e| match e {
        Entry::Ev {
            ev: Event::Msg1 { hs: h, .. },
            rec,
            ..
        } if h == hs => Some(rec),
        Entry::Ev { .. }
        | Entry::Abandon { .. }
        | Entry::Unadopted { .. }
        | Entry::Restart
        | Entry::Fallback
        | Entry::NoRedial => None,
    })
}

/// The msg1 node `x` sends node `y`, taken out of flight with the address
/// it was sent from.
fn msg1_of(w: &mut World, x: usize, y: usize) -> (Addr, Pkt) {
    let id = w.ids[x];
    let i = w
        .net
        .flight
        .iter()
        .position(|f| f.to == y && matches!(f.pkt, Pkt::Msg1 { id: s, .. } if s == id))
        .unwrap_or_else(|| panic!("n{x} sends n{y} a msg1"));
    let f = w.net.flight.remove(i);
    (f.src, f.pkt)
}

/// Whether node `x` has a msg2 for node `y` in flight.
fn answers(w: &World, x: usize, y: usize) -> bool {
    let id = w.ids[x];
    w.net
        .flight
        .iter()
        .any(|f| f.to == y && matches!(f.pkt, Pkt::Msg2 { id: s, .. } if s == id))
}

/// The handshake a msg1 names.
fn named(pkt: Pkt) -> Hs {
    match pkt {
        Pkt::Msg1 { hs, .. } => hs,
        other @ (Pkt::Msg2 { .. } | Pkt::Frame { .. } | Pkt::Eof) => panic!("a msg1: {other:?}"),
    }
}

#[test]
fn every_start_settles_scripted_on_with_on() {
    let mut wrong = Vec::new();
    for st in starts().into_iter().filter(|s| !matches!(s.number, 6 | 7)) {
        let mut st = st;
        st.maker = super::on;
        for b in scripted(&st) {
            wrong.push(format!(
                "{} (on with on): {:?} at n{}: {}",
                st.name, b.oracle, b.node, b.what
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn simultaneous_rekeys_settle_on_one_session() {
    let mut st = starts()
        .into_iter()
        .find(|s| s.number == 1)
        .expect("start 1 exists");
    st.maker = super::off;
    let mut scratch = replay(&st, &[]);
    let script = (st.script)(&mut scratch);
    let mut w = replay(&st, &script);
    settle(&mut w);
    age(&mut w, 40_000);
    let first = peer(&w, 0, 1).cur;
    assert_eq!(peer(&w, 1, 0).cur, first, "precondition: one session");
    assert!(
        w.parties[0].rekeyable(w.ids[1]) && w.parties[1].rekeyable(w.ids[0]),
        "precondition: both ends past both floors"
    );
    apply(&mut w, Act::Rekey(0, 1));
    apply(&mut w, Act::Rekey(1, 0));
    let smaller = peer(&w, 0, 1).rekey.expect("node 0's own rekey is out");
    let larger = peer(&w, 1, 0).rekey.expect("node 1's own rekey is out");
    assert_ne!(smaller, larger, "precondition: two rekeys");
    // Both msg1s arrive before either answer: each node reads the other's
    // while its own attempt is unanswered.
    let (from0, to1) = msg1_of(&mut w, 0, 1);
    let (from1, to0) = msg1_of(&mut w, 1, 0);
    arrive(&mut w, 1, from0, to1);
    arrive(&mut w, 0, from1, to0);
    settle(&mut w);
    w.run_until(w.net.now + 1_000);
    settle(&mut w);
    let (p, q) = (peer(&w, 0, 1), peer(&w, 1, 0));
    assert_eq!(
        (p.cur, q.cur),
        (smaller, smaller),
        "both ends cut over to the smaller node's rekey, the larger node's given up"
    );
    heal(&mut w);
    let left: Vec<Breach> = every_step(&w).into_iter().chain(healed(&w)).collect();
    assert!(left.is_empty(), "every property holds after: {left:?}");
}

/// Node 0's rekey msg1 reaches node 1 first from a pair node 1's link holds
/// no path at, which is answered as a redial (a local
/// rule); the same msg1 then on the link is a copy, refused and left
/// unanswered.
#[test]
fn a_rekey_msg1_answered_as_a_redial_off_the_link_is_refused_as_a_copy_when_it_comes_on_the_link() {
    let mut w = paired(super::off);
    age(&mut w, 40_000);
    assert!(
        w.parties[0].rekeyable(B),
        "precondition: node 0 is past both floors"
    );
    apply(&mut w, Act::Rekey(0, 1));
    let (from, msg1) = msg1_of(&mut w, 0, 1);
    assert_eq!(from, home(0, UDP), "precondition: sent on the link");
    let hs = named(msg1);
    // First from a pair node 1's link holds no path at.
    arrive(&mut w, 1, second(0, UDP), msg1);
    assert_eq!(
        logged(&w, 1, hs).and_then(|r| r.class),
        Some(Class::Redial),
        "precondition: the msg1 from a pair no path holds is answered as a redial"
    );
    let msg2s = |w: &World| {
        w.net
            .flight
            .iter()
            .filter(|f| f.to == 0 && matches!(f.pkt, Pkt::Msg2 { .. }))
            .count()
    };
    assert!(answers(&w, 1, 0), "precondition: and draws an answer");
    let answered = msg2s(&w);
    // Then the same msg1 on the link.
    arrive(&mut w, 1, from, msg1);
    assert_eq!(
        last(&w, 1, hs).and_then(|r| r.class),
        Some(Class::Recorded),
        "defect: the copy of an armed redial's msg1 on the link is not refused as recorded"
    );
    assert_eq!(
        msg2s(&w),
        answered,
        "defect: the copy of an armed redial's msg1 is answered again"
    );
    let left: Vec<Breach> = every_step(&w);
    assert!(left.is_empty(), "every property holds: {left:?}");
}

/// The last msg1 of handshake `hs` node `x` logged, with what was decided.
fn last(w: &World, x: usize, hs: Hs) -> Option<Rec> {
    w.parties[x]
        .view()
        .log
        .into_iter()
        .filter_map(|e| match e {
            Entry::Ev {
                ev: Event::Msg1 { hs: h, .. },
                rec,
                ..
            } if h == hs => Some(rec),
            Entry::Ev { .. }
            | Entry::Abandon { .. }
            | Entry::Unadopted { .. }
            | Entry::Restart
            | Entry::Fallback
            | Entry::NoRedial => None,
        })
        .next_back()
}

/// The handshake of the first handshake message of kind `want` in flight
/// from node `x` to node `y`.
fn sent(w: &World, x: usize, y: usize, want: Want) -> Option<Hs> {
    w.net.flight.iter().find_map(|f| match (want, f.pkt) {
        (Want::Msg1, Pkt::Msg1 { id, hs, .. }) | (Want::Msg2, Pkt::Msg2 { id, hs, .. })
            if f.to == y && id == w.ids[x] =>
        {
            Some(hs)
        }
        _ => None,
    })
}

/// How many msg2s of handshake `hs` node `x` has sent.
fn msg2s(w: &World, x: usize, hs: Hs) -> usize {
    let me = w.ids[x];
    w.net
        .log
        .iter()
        .filter(|l| l.contains(&format!("n{x} sends Msg2 {{ id: {me:?}, hs: {hs:?},")))
        .count()
}

#[test]
fn a_copy_of_an_answered_rekey_msg1_after_a_move_is_refused_as_answered_before() {
    // The larger node, node 0 here, holds the smaller on an aged link and
    // starts its own rekey; the smaller node's dial of the larger node's
    // second address reaches it; a copy of the rekey msg1 is made; the
    // smaller node answers the rekey, then reads the larger node's answer to
    // its dial and moves onto that session, which closes its rekey machine
    // with the pending it had armed and builds another from what it
    // carried; then the copy arrives. Joint nodes at Off with Off.
    let st = super::starts::off()
        .into_iter()
        .find(|s| s.name == "dial on the peer's aged link, then own rekey")
        .expect("the aged-link start");
    let mut w = flipped(|| (st.build)(super::off));
    w.net.logging = true;
    assert!(
        w.ids[0] > w.ids[1],
        "precondition: node 0 is the larger node"
    );
    run(&mut w, &[Do::Then(Act::Rekey(0, 1))]);
    let rekey = sent(&w, 0, 1, Want::Msg1).expect("precondition: node 0's own rekey is out");
    run(
        &mut w,
        &[
            Do::Get(0, Want::Msg1, Some(1)),
            Do::Copy(1, Want::Msg1, Some(0)),
            Do::Get(1, Want::Msg1, Some(0)),
        ],
    );
    assert_eq!(
        msg2s(&w, 1, rekey),
        1,
        "precondition: the smaller node answered the rekey"
    );
    let dial = sent(&w, 0, 1, Want::Msg2).expect("precondition: the larger node answered the dial");
    run(&mut w, &[Do::Get(1, Want::Msg2, Some(0))]);
    let v = w.parties[1].view();
    let p = v.peers.iter().find(|p| p.peer == w.ids[0]).expect("held");
    assert_eq!(
        p.cur, dial,
        "precondition: the smaller node moved onto its dial's session"
    );
    run(&mut w, &[Do::Get(1, Want::Msg1, Some(0))]);
    let rec = last(&w, 1, rekey).expect("the copy is logged");
    let v = w.parties[1].view();
    let p = v.peers.iter().find(|p| p.peer == w.ids[0]).expect("held");
    assert_eq!(
        (rec.class, msg2s(&w, 1, rekey), p.pending),
        (Some(Class::Recorded), 1, None),
        "the copy is refused as answered before: no second answer and no pending\n{}",
        w.net.log.join("\n")
    );
}

/// Let `ms` pass in steps of 100 ms, delivering everything but what node 1
/// sends from its home address, which is lost.
fn one_way(w: &mut World, ms: u64) {
    let end = w.net.now + ms;
    loop {
        w.net
            .flight
            .retain(|f| !(f.to == 0 && f.src == home(1, UDP)));
        let Some(id) = w.net.flight.first().map(|f| f.id) else {
            if w.net.now >= end {
                return;
            }
            w.run_until((w.net.now + 100).min(end));
            continue;
        };
        w.deliver(id);
    }
}

/// Node 0 dials two addresses of node 1, the first of which carries nothing
/// back. Node 1 installs a peering from the first msg1 and its floor refuses
/// the second, 100 ms later. The second msg1's first resend is a copy, and
/// its resend about three seconds in replaces the peering: the pair is on one
/// session from then on, at either multipath setting, and node 1 judged each
/// msg1 as the model does.
#[test]
fn a_dial_of_two_addresses_whose_first_is_one_way_settles_at_the_seconds_resend_after_the_wait() {
    for mk in [super::off as Maker, super::on] {
        let mut w = world_of(mk, &[A, B], &[]);
        dial(&mut w, 0, 1, home(1, UDP), Some(home(0, UDP)));
        dial(&mut w, 0, 1, second(1, UDP), Some(second(0, UDP)));
        let msg1s: Vec<(u64, Pkt)> = w.net.flight.iter().map(|f| (f.id, f.pkt)).collect();
        let [(first, _), (_, late)] = msg1s[..] else {
            panic!("precondition: two msg1s are out: {msg1s:?}");
        };
        let hs = named(late);
        w.deliver(first);
        // What is in flight is lost when the clock moves, so the second msg1
        // is put back once it has.
        w.run_until(w.net.now + 100);
        w.net.inject(1, second(1, UDP), second(0, UDP), late);
        let late = w.net.flight.last().expect("injected").id;
        w.deliver(late);
        assert_eq!(
            logged(&w, 1, hs).and_then(|r| r.refused),
            Some(Refusal::Gate(Gate::Unheard)),
            "precondition: the floor refuses the second msg1"
        );
        one_way(&mut w, 2_000);
        assert_eq!(
            last(&w, 1, hs).and_then(|r| r.class),
            Some(Class::Copy),
            "defect: the second msg1's first resend is not a copy"
        );
        one_way(&mut w, 2_000);
        assert_eq!(
            peer(&w, 1, 0).cur,
            hs,
            "defect: the resend after the wait did not replace the peering"
        );
        assert_eq!(peer(&w, 0, 1).cur, hs, "defect: the pair is not settled");
        let left: Vec<Breach> = every_step(&w).into_iter().chain(healed(&w)).collect();
        assert!(left.is_empty(), "defect: {left:?}");
    }
}

/// Node 0 restarts while node 1 holds it and, 16 s on, dials two addresses
/// of node 1, the first of which carries nothing back. Node 1 holds the
/// first msg1's restart as a leg and the second back beside it: at that
/// msg1's first resend still, and at the one about three seconds in answered
/// in the leg's place. The pair is on its session, at either multipath
/// setting, and node 1 judged each msg1 as the model does.
#[test]
fn a_restarted_nodes_dial_of_two_addresses_whose_first_is_one_way_settles_at_the_seconds_resend_after_the_wait()
 {
    for mk in [super::off as Maker, super::on] {
        let mut w = world_of(mk, &[A, B], &[]);
        dial(&mut w, 0, 1, home(1, UDP), None);
        settle(&mut w);
        assert_eq!(peer(&w, 1, 0).cur, peer(&w, 0, 1).cur, "precondition");
        w.restart(0);
        one_way(&mut w, 16_000);
        dial(&mut w, 0, 1, home(1, UDP), Some(home(0, UDP)));
        dial(&mut w, 0, 1, second(1, UDP), Some(second(0, UDP)));
        let late = w
            .net
            .flight
            .iter()
            .filter(|f| f.to == 1)
            .map(|f| named(f.pkt))
            .next_back()
            .expect("precondition: two msg1s are out");
        one_way(&mut w, 2_000);
        let refused = last(&w, 1, late).and_then(|r| r.refused);
        assert_eq!(
            refused,
            Some(Refusal::Gate(Gate::Slot)),
            "defect: the second msg1's first resend abandoned a leg whose answer the peer may just have read"
        );
        one_way(&mut w, 2_000);
        assert_eq!(
            (peer(&w, 1, 0).cur, peer(&w, 0, 1).cur),
            (late, late),
            "defect: the pair is not settled on the second msg1's session"
        );
        let left: Vec<Breach> = every_step(&w).into_iter().chain(healed(&w)).collect();
        assert!(left.is_empty(), "defect: {left:?}");
    }
}

/// Node 0 holds node 1 on an aged link, starts its rekey and dials node 1
/// from a second address, and node 1 reads both msg1s before node 0 reads
/// an answer: the rekey's first when `rekey_first`. Node 1 answers the first
/// and puts the second off, so node 0 reads one answer, and the pair ends on
/// its session with every resend of the other msg1 a copy, at either
/// multipath setting, node 1 judging each msg1 as the model does.
fn rekey_beside_dial(rekey_first: bool) {
    for mk in [super::off as Maker, super::on] {
        let mut w = paired(mk);
        age(&mut w, 40_000);
        assert!(
            w.parties[0].rekeyable(B),
            "precondition: node 0 is past both floors"
        );
        apply(&mut w, Act::Rekey(0, 1));
        let (link, rekey) = msg1_of(&mut w, 0, 1);
        dial(&mut w, 0, 1, second(1, UDP), Some(second(0, UDP)));
        let (away, redial) = msg1_of(&mut w, 0, 1);
        let (first, then) = if rekey_first {
            ((link, rekey), (away, redial))
        } else {
            ((away, redial), (link, rekey))
        };
        for (src, pkt) in [first, then] {
            let local = if src == link {
                home(1, UDP)
            } else {
                second(1, UDP)
            };
            w.net.inject(1, local, src, pkt);
            let id = w.net.flight.last().expect("injected").id;
            w.deliver(id);
        }
        let (won, lost) = (named(first.1), named(then.1));
        assert_eq!(
            last(&w, 1, lost).and_then(|r| r.class),
            Some(Class::Pending),
            "defect: the msg1 read second, rekey first {rekey_first}, is not put off"
        );
        age(&mut w, 20_000);
        assert_eq!(
            (peer(&w, 0, 1).cur, peer(&w, 1, 0).cur),
            (won, won),
            "defect: the pair is not on the session of the one answer, rekey first {rekey_first}"
        );
        assert!(
            logged(&w, 1, won).is_some() && !answers(&w, 1, 0),
            "precondition: the first msg1 was answered and nothing is in flight"
        );
        let left: Vec<Breach> = every_step(&w).into_iter().chain(healed(&w)).collect();
        assert!(left.is_empty(), "defect: {left:?}");
    }
}

#[test]
fn a_dial_read_behind_the_same_nodes_rekey_is_put_off_and_the_pair_ends_on_the_rekey() {
    rekey_beside_dial(true);
}

#[test]
fn a_rekey_read_behind_the_same_nodes_dial_is_put_off_and_the_pair_ends_on_the_dial() {
    rekey_beside_dial(false);
}
