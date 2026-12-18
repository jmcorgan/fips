//! FRC-1201 Section 5.7: one test per classification rule, in order, with
//! rule 4.4 resolved at both ends by Section 7.3, Section 7.4's cutover at
//! the peer's frame, and an own rekey ended with its peer (Section 6.4).

use super::*;
use crate::proto::settle::model::judge::{Class, Reply, Transition};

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
    // FRC-1201 Section 5.7, rule 3.3.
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
    // msg2; a copy of it under another header is discarded, and so, under
    // this node's own completed rekey, is any msg1. A fresh msg1 under a
    // responder pending is answered as the peer's rekey instead (the next
    // test).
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
}

#[test]
fn a_fresh_msg1_under_a_responder_pending_displaces_it_as_the_peers_rekey() {
    // FRC-1201 Section 5.7, rule 4.2: the fresh msg1 is answered as rule
    // 4.5's rekey, its pending displaces the one held, and the displaced
    // pending's msg1 stays in the record, so its resend is no longer
    // answered.
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(AGED),
        msg1(11, 110, E1, 1, at(9), Binding::Connectionless),
    ]);
    let s = j.step(msg1(12, 120, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(s.class, Some(Class::Rekey));
    assert_eq!(s.reply, Some(Reply::Msg2));
    assert_eq!(s.rule, None, "an FRC rule, not a local one");
    let p = j.peering.as_ref().expect("the peer is kept");
    assert_eq!(p.pending.map(|pd| pd.hs), Some(Hs(12)));
    let resend = j.step(msg1(11, 110, E1, 1, at(9), Binding::Connectionless));
    assert_eq!(resend.class, Some(Class::Pending));
    assert_eq!(resend.reply, Some(Reply::Silent));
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
