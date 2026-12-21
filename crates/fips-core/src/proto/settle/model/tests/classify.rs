//! FRC-1201 Section 5.7: one test per classification rule, in order, with
//! rule 4.4 resolved at both ends by Section 7.3, Section 7.4's cutover at
//! the peer's frame, and an own rekey ended with its peer (Section 6.4).

use super::*;
use crate::proto::settle::model::judge::{Class, Gate, LocalRule, Reply, Transition};

/// Long enough for the link and its session to be eligible as a rekey.
const AGED: Ms = 30_000;

#[test]
fn rule_1_a_msg1_from_an_identity_not_held_installs_the_peer() {
    // FRC-1201 Section 5.7, rule 1; and Section 5.6, whether or not this
    // node's own dial is in flight.
    for own in [false, true] {
        let mut j = judge(SMALL, LARGE);
        if own {
            j.step(dial(1, 7, at(9), Binding::Connectionless));
        }
        let s = j.step(msg1(10, 100, E1, 1, at(9), Binding::Connectionless));
        assert_eq!(s.class, Some(Class::NotHeld));
        assert_eq!(s.reply, Some(Reply::Msg2));
        assert_eq!(s.change, Some(Transition::Promote));
        assert_eq!(j.settled(), Some((Hs(10), LinkId(1), at(9))));
    }
}

#[test]
fn rule_2_a_changed_epoch_is_a_restart() {
    // FRC-1201 Section 5.7, rule 2, and Section 5.5: answered into a
    // restart candidate beside the peering, which the peer's first frame
    // under it installs.
    let mut j = responder(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            wait(20_000),
            msg1(11, 110, E2, 2, at(8), Binding::Connectionless),
        ],
    );
    assert_eq!(s.class, Some(Class::Restart));
    assert_eq!(s.reply, Some(Reply::Msg2));
    assert_eq!(s.change, None, "the restart is held as a candidate");
    assert_eq!(j.settled(), Some((Hs(10), LinkId(1), at(9))));
    assert_eq!(j.peering.as_ref().map(|p| p.epoch), Some(E1));
    let s = j.step(frame(11, at(8)));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(2), at(8))));
    assert_eq!(j.peering.as_ref().map(|p| p.epoch), Some(E2));
}

#[test]
fn rule_3_1_a_resend_of_the_setup_msg1_draws_the_same_msg2() {
    // FRC-1201 Section 5.7, rule 3.1: answered with the msg2 sent then;
    // nothing allocated.
    let mut j = responder(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            wait(500),
            msg1(10, 100, E1, 1, at(9), Binding::Connectionless),
        ],
    );
    assert_eq!(s.class, Some(Class::Resend));
    assert_eq!(s.reply, Some(Reply::Stored));
    assert_eq!(s.change, None);
    assert_eq!(j.settled(), Some((Hs(10), LinkId(1), at(9))));
}

#[test]
fn rule_3_2_a_copy_with_a_rewritten_header_is_discarded() {
    // FRC-1201 Section 5.7, rule 3.2: the record holds the setup msg1's
    // ephemeral.
    let mut j = responder(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            wait(500),
            msg1(10, 101, E1, 1, at(9), Binding::Connectionless),
        ],
    );
    assert_eq!(s.class, Some(Class::Copy));
    assert_eq!(s.reply, Some(Reply::Silent));
    assert_eq!(s.change, None);
}

#[test]
fn rule_3_3_any_other_msg1_on_a_young_link_replaces_the_peer() {
    // FRC-1201 Section 5.7, rule 3.3: a fresh dial on the link from a peer
    // that lost its side, past the gates: the frame was 15 s ago and the
    // link is still too young. Off the link it is a redial (Section 5.7,
    // "A redial"), which the model answers as one.
    let mut j = responder(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            wait(15_000),
            msg1(11, 110, E1, 2, at(9), Binding::Connectionless),
        ],
    );
    assert_eq!(s.class, Some(Class::Replacement));
    assert_eq!(s.reply, Some(Reply::Msg2));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(2), at(9))));
}

#[test]
fn rule_3_3_a_refused_replacement_is_recorded_so_its_resends_are_copies() {
    // FRC-1201 Section 5.7, rule 3.3, at the heard floor. At the unheard
    // floor a resend is judged again by a local rule (the next test).
    let mut j = responder(SMALL, LARGE);
    let refused = last(
        &mut j,
        &[
            wait(500),
            msg1(11, 110, E1, 2, at(9), Binding::Connectionless),
        ],
    );
    assert_eq!(refused.class, Some(Class::Replacement));
    assert_eq!(refused.reply, Some(Reply::Silent));
    assert!(refused.refused.is_some());
    let resend = last(
        &mut j,
        &[
            wait(20_000),
            msg1(11, 110, E1, 2, at(9), Binding::Connectionless),
        ],
    );
    assert_eq!(resend.class, Some(Class::Copy));
    assert_eq!(resend.reply, Some(Reply::Silent));
    assert_eq!(j.settled(), Some((Hs(10), LinkId(1), at(9))));
}

#[test]
fn a_msg1_the_unheard_floor_refused_is_judged_again_after_its_wait_and_is_a_copy_before_it() {
    // `LocalRule::FloorPutsOff`, where FRC-1201 Section 5.7, rule 3.3,
    // makes every resend of a refused replacement a copy: the second msg1
    // of a dial over two paths, whose first resend is a copy and whose
    // second, 2.5 s or more after the refusal, replaces the peering still
    // not heard from.
    let second = |at| msg1(11, 110, E1, 2, at, Binding::Connectionless);
    let mut j = judge(SMALL, LARGE);
    let refused = last(
        &mut j,
        &[
            msg1(10, 100, E1, 1, at(9), Binding::Connectionless),
            wait(100),
            second(at(8)),
        ],
    );
    assert_eq!(refused.class, Some(Class::Replacement));
    assert_eq!(refused.refused, Some(Gate::Unheard));
    assert_eq!(refused.rule, Some(LocalRule::FloorPutsOff));
    let first = last(&mut j, &[wait(2_499), second(at(8))]);
    assert_eq!(first.class, Some(Class::Copy), "before its wait");
    assert_eq!(first.reply, Some(Reply::Silent));
    let elsewhere = last(&mut j, &[wait(1), second(at(7))]);
    assert_eq!(elsewhere.class, Some(Class::Copy), "from another address");
    let mut heard = j.clone();
    let resend = j.step(second(at(8)));
    assert_eq!(resend.class, Some(Class::Replacement));
    assert_eq!(resend.reply, Some(Reply::Msg2));
    assert_eq!(resend.change, Some(Transition::Replace));
    assert_eq!(resend.rule, Some(LocalRule::FloorPutsOff));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(2), at(8))));
    // Once the peering is heard, the same resend is a copy.
    let copy = last(&mut heard, &[frame(10, at(9)), second(at(8))]);
    assert_eq!(copy.class, Some(Class::Copy));
    assert_eq!(copy.reply, Some(Reply::Silent));
    assert_eq!(heard.settled(), Some((Hs(10), LinkId(1), at(9))));
}

#[test]
fn a_msg1_put_off_at_the_unheard_floor_keeps_its_wait_past_a_replacement_and_is_a_copy_in_it() {
    // `LocalRule::FloorPutsOff` and `LocalRule::RecordScope`: two msg1s of a
    // dial put off under one peering, the first of which replaces it. The
    // second is in the new peering's record, and its wait still runs from
    // its own first refusal.
    let dial = |hs, at| msg1(hs, hs * 10, E1, hs, at, Binding::Connectionless);
    let mut j = judge(SMALL, LARGE);
    j.run(&[dial(10, at(9)), wait(100), dial(11, at(8))]);
    j.run(&[wait(800), dial(12, at(7)), wait(1_700), dial(11, at(8))]);
    assert_eq!(j.settled(), Some((Hs(11), LinkId(11), at(8))));
    let early = last(&mut j, &[wait(799), dial(12, at(7))]);
    assert_eq!(early.class, Some(Class::Copy), "before its own wait");
    let floor = last(&mut j, &[wait(1), dial(12, at(7))]);
    assert_eq!(
        floor.class,
        Some(Class::Replacement),
        "its own wait is over"
    );
    assert_eq!(floor.refused, Some(Gate::Unheard), "every gate is asked");
    let late = last(&mut j, &[wait(200), dial(12, at(7))]);
    assert_eq!(late.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(12), LinkId(12), at(7))));
}

#[test]
fn rule_4_1_an_eligible_copy_off_a_reachable_link_is_discarded() {
    // FRC-1201 Section 5.7, rule 4.1: a second path, not a rekey of this
    // link. A copy of the setup msg1 with a rewritten header; a fresh msg1
    // there is a redial (Section 5.7, "A redial"), which the model answers
    // as one.
    let mut j = responder(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            wait(AGED),
            msg1(10, 101, E1, 2, at(8), Binding::Connectionless),
        ],
    );
    assert_eq!(s.class, Some(Class::OffLink));
    assert_eq!(s.reply, Some(Reply::Silent));
    assert_eq!(j.peering.as_ref().and_then(|p| p.pending), None);
}

#[test]
fn rule_4_1_an_eligible_msg1_off_an_unreachable_link_goes_on_to_the_next_rule() {
    // FRC-1201 Section 5.7, rule 4.1: the link's connection has closed.
    let mut j = judge(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            msg1(10, 100, E1, 1, at(9), Binding::Connected),
            frame(10, at(9)),
            wait(AGED),
            Event::Close { at: at(9) },
            msg1(11, 110, E1, 2, at(8), Binding::Connected),
        ],
    );
    assert_eq!(s.class, Some(Class::Rekey));
    assert_eq!(s.reply, Some(Reply::Msg2));
}

#[test]
fn rule_4_2_while_a_pending_session_is_held_only_its_arming_msg1_is_answered() {
    // FRC-1201 Section 5.7, rule 4.2: the arming msg1's resend draws its
    // msg2; a copy of it under another header is discarded, and so is a
    // fresh msg1, under a responder pending by a local rule (the next test)
    // and under this node's own completed rekey by rule 4.2.
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(AGED),
        msg1(11, 110, E1, 1, at(9), Binding::Connectionless),
    ]);
    let resend = j.step(msg1(11, 110, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(resend.class, Some(Class::Pending));
    assert_eq!(resend.reply, Some(Reply::Stored));
    let copy = j.step(msg1(11, 111, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(copy.class, Some(Class::Pending));
    assert_eq!(copy.reply, Some(Reply::Silent));
    let fresh = j.step(msg1(12, 120, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(fresh.class, Some(Class::Pending));
    assert_eq!(fresh.reply, Some(Reply::Silent));
    let mut own = responder(SMALL, LARGE);
    own.run(&[
        wait(AGED),
        Event::RekeyStart { hs: Hs(20) },
        Event::RekeyMsg2 {
            hs: Hs(20),
            epoch: E1,
        },
    ]);
    let other = own.step(msg1(12, 120, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(other.class, Some(Class::Pending));
    assert_eq!(other.reply, Some(Reply::Silent));
    let p = own.peering.as_ref().expect("the peer is kept");
    assert!(p.record.contains(&Hs(12)), "the refused msg1 is recorded");
}

#[test]
fn a_fresh_msg1_under_a_responder_pending_is_refused_and_recorded_and_the_pending_kept() {
    // `LocalRule::PendingRefuses`, where FRC-1201 Section 5.7, rule 4.2,
    // answers the msg1 as the peer's rekey: the pending is still the first
    // handshake's, its arming msg1's resend still draws its msg2, and the
    // refused msg1 is in the record.
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(AGED),
        msg1(11, 110, E1, 1, at(9), Binding::Connectionless),
    ]);
    let s = j.step(msg1(12, 120, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(s.class, Some(Class::Pending));
    assert_eq!(s.reply, Some(Reply::Silent));
    assert_eq!(s.rule, Some(LocalRule::PendingRefuses));
    let p = j.peering.as_ref().expect("the peer is kept");
    assert_eq!(p.pending.map(|pd| pd.hs), Some(Hs(11)));
    assert!(p.record.contains(&Hs(12)), "the refused msg1 is recorded");
    let copy = j.step(msg1(12, 120, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(copy.class, Some(Class::Pending));
    assert_eq!(copy.reply, Some(Reply::Silent));
    assert_eq!(copy.rule, None, "a copy is rule 4.2's to discard");
    let resend = j.step(msg1(11, 110, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(resend.class, Some(Class::Pending));
    assert_eq!(resend.reply, Some(Reply::Stored));
}

#[test]
fn rule_4_3_an_eligible_copy_the_record_holds_is_discarded() {
    // FRC-1201 Section 5.7, rule 4.3: a copy of the setup msg1, header
    // rewritten, on the link once it is old enough to rekey.
    let mut j = responder(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            wait(AGED),
            msg1(10, 101, E1, 1, at(9), Binding::Connectionless),
        ],
    );
    assert_eq!(s.class, Some(Class::Recorded));
    assert_eq!(s.reply, Some(Reply::Silent));
}

#[test]
fn rule_4_4_a_rekey_msg1_during_this_nodes_own_rekey_is_discarded_by_the_smaller_node() {
    // FRC-1201 Section 5.7, rule 4.4, resolved by Section 7.3: the smaller
    // node discards the peer's rekey msg1 while its own attempt runs, and
    // the larger answers it.
    for (me, peer, answer) in [(SMALL, LARGE, Reply::Silent), (LARGE, SMALL, Reply::Msg2)] {
        let mut j = responder(me, peer);
        let s = last(
            &mut j,
            &[
                wait(AGED),
                Event::RekeyStart { hs: Hs(20) },
                msg1(11, 110, E1, 1, at(9), Binding::Connectionless),
            ],
        );
        assert_eq!(s.class, Some(Class::Simultaneous));
        assert_eq!(s.reply, Some(answer));
        assert!(!s.open, "Section 7.3 decides both ends");
    }
}

#[test]
fn rule_4_4_the_larger_node_abandons_its_own_rekey_and_its_msg2_later_changes_nothing() {
    // FRC-1201 Section 7.3: the larger node abandons its own cycle,
    // discarding its handshake state, and answers the peer's msg1 as
    // responder, so a msg2 of the abandoned cycle completes nothing.
    let mut j = responder(LARGE, SMALL);
    j.run(&[
        wait(AGED),
        Event::RekeyStart { hs: Hs(20) },
        msg1(11, 110, E1, 1, at(9), Binding::Connectionless),
    ]);
    assert_eq!(j.rekey, None, "the larger node's own cycle is abandoned");
    let late = j.step(Event::RekeyMsg2 {
        hs: Hs(20),
        epoch: E1,
    });
    assert_eq!(late, Step::default());
    let cut = j.step(Event::RekeyCutover);
    assert_eq!(cut.change, None, "no pending of its own to cut over to");
    let pending = j.peering.as_ref().and_then(|p| p.pending);
    assert_eq!(
        pending.map(|pd| (pd.hs, pd.initiator)),
        Some((Hs(11), false))
    );
    let s = j.step(frame(11, at(9)));
    assert_eq!(s.change, Some(Transition::RekeyCutover));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(1), at(9))));
}

#[test]
fn rule_4_4_the_smaller_node_records_the_msg1_it_discards_so_a_later_copy_is_discarded() {
    // FRC-1201 Section 7.3: "A smaller node that keeps the record of
    // Section 5.7 records the msg1 it discards", so a copy of it that
    // arrives after the smaller node's own rekey has cut over is
    // discarded under rule 4.3, not answered as a fresh rekey.
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), Event::RekeyStart { hs: Hs(20) }]);
    let s = j.step(msg1(12, 120, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(s.class, Some(Class::Simultaneous));
    assert_eq!(s.reply, Some(Reply::Silent));
    j.run(&[
        Event::RekeyMsg2 {
            hs: Hs(20),
            epoch: E1,
        },
        Event::RekeyCutover,
        wait(10_000),
    ]);
    let copy = j.step(msg1(12, 121, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(copy.class, Some(Class::Recorded));
    assert_eq!(copy.reply, Some(Reply::Silent));
    assert_eq!(j.settled(), Some((Hs(20), LinkId(1), at(9))));
}

#[test]
fn rule_4_5_an_eligible_msg1_on_the_link_is_the_peers_rekey() {
    // FRC-1201 Section 5.7, rule 4.5: answered, and a pending session armed
    // by it.
    let mut j = responder(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            wait(AGED),
            msg1(11, 110, E1, 1, at(9), Binding::Connectionless),
        ],
    );
    assert_eq!(s.class, Some(Class::Rekey));
    assert_eq!(s.reply, Some(Reply::Msg2));
    assert_eq!(s.change, None);
    let pending = j.peering.as_ref().and_then(|p| p.pending).map(|p| p.hs);
    assert_eq!(pending, Some(Hs(11)));
    // The peer's first frame under it is the cutover.
    let cut = j.step(frame(11, at(9)));
    assert_eq!(cut.change, Some(Transition::RekeyCutover));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(1), at(9))));
}

#[test]
fn a_frame_under_this_nodes_own_pending_session_cuts_it_over_before_the_check() {
    // FRC-1201 Section 7.4: a node that holds a pending session, in either
    // role, cuts over when a frame from the peer authenticates under it,
    // an initiator before its check; the frame hears the peering and, from
    // a new address on the link's transport, moves it (Section 6.4).
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(AGED),
        Event::RekeyStart { hs: Hs(20) },
        Event::RekeyMsg2 {
            hs: Hs(20),
            epoch: E1,
        },
        wait(200),
    ]);
    let s = j.step(frame(20, at(7)));
    assert_eq!(s.change, Some(Transition::RekeyCutover));
    assert_eq!(j.settled(), Some((Hs(20), LinkId(1), at(7))));
    let p = j.peering.as_ref().expect("held");
    assert_eq!(
        (p.pending, p.sessionborn, p.last),
        (None, AGED + 200, Some(AGED + 200))
    );
    assert_eq!(p.linkborn, 0, "a rekey keeps the link's age");
    let check = j.step(Event::RekeyCutover);
    assert_eq!(
        check.change, None,
        "the check finds nothing left to cut over"
    );
}

#[test]
fn this_nodes_own_rekey_ends_with_the_peer_it_rekeyed() {
    // FRC-1201 Section 6.4: removing the peer discards its handshake state,
    // so the msg2 of a rekey begun before the loss completes nothing at a
    // peer installed afresh after it.
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(31_000), Event::RekeyStart { hs: Hs(20) }, Event::Lost]);
    assert_eq!(j.rekey, None);
    let s = j.step(msg1(30, 300, E1, 2, at(8), Binding::Connectionless));
    assert_eq!(s.change, Some(Transition::Promote));
    let late = j.step(Event::RekeyMsg2 {
        hs: Hs(20),
        epoch: E1,
    });
    assert_eq!(late, Step::default());
    assert_eq!(j.step(Event::RekeyCutover).change, None);
    assert_eq!(j.settled(), Some((Hs(30), LinkId(2), at(8))));
}
