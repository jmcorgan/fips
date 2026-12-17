//! FRC-1201 Section 5.7, "A redial": a fresh same-epoch msg1 off the
//! established link of a held peering that has been heard from is answered
//! into a candidate peering beside the peering, which only the peer's first
//! frame under the candidate's session replaces. A peering not yet heard
//! from keeps the replacement at the msg1. A first frame on the held link
//! from another transport than the candidate's moves the held peering onto
//! the candidate's session instead ("A redial proven at the held link").
//! The slot and the dampener that decline a redial, and the timeout that
//! drops a candidate, are `LocalRule::DeferredRedial`.

use super::*;
use crate::proto::settle::model::judge::{Class, Gate, LocalRule, Reply, Transition};

/// Long enough for the link and its session to be eligible as a rekey.
const AGED: Ms = 30_000;

/// A fresh msg1 of the peer's from a new address, `at(8)`.
fn redial(hs: u32) -> Event {
    msg1(hs, hs * 10, E1, hs, at(8), Binding::Connectionless)
}

#[test]
fn a_fresh_msg1_off_an_eligible_reachable_link_is_answered_and_leaves_the_peering_until_its_frame()
{
    let mut j = responder(SMALL, LARGE);
    let s = last(&mut j, &[wait(AGED), redial(11)]);
    assert_eq!(s.class, Some(Class::Redial));
    assert_eq!(s.reply, Some(Reply::Msg2));
    assert_eq!(s.change, None);
    assert_eq!(s.rule, None);
    assert_eq!(j.settled(), Some((Hs(10), LinkId(1), at(9))));
    let swap = j.step(frame(11, at(8)));
    assert_eq!(swap.change, Some(Transition::Replace));
    assert_eq!(swap.rule, None);
    assert_eq!(j.settled(), Some((Hs(11), LinkId(11), at(8))));
    assert!(j.peering.as_ref().is_some_and(|p| p.heard));
}

#[test]
fn a_fresh_msg1_off_a_young_link_is_answered_as_a_redial_and_not_held_by_the_heard_floor() {
    let mut j = responder(SMALL, LARGE);
    let s = last(&mut j, &[wait(500), redial(11)]);
    assert_eq!(s.class, Some(Class::Redial));
    assert_eq!(s.refused, None);
    assert_eq!(s.reply, Some(Reply::Msg2));
    assert_eq!(j.step(frame(11, at(8))).change, Some(Transition::Replace));
}

#[test]
fn a_frame_under_the_held_session_leaves_the_redial_pending_and_its_timeout_drops_it() {
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial(11), frame(10, at(9))]);
    assert_eq!(j.settled(), Some((Hs(10), LinkId(1), at(9))));
    assert!(j.redial.is_some());
    let t = j.step(Event::Timeout { hs: Hs(11) });
    assert_eq!(t.rule, Some(LocalRule::DeferredRedial));
    assert!(j.redial.is_none());
    assert_eq!(j.step(frame(11, at(8))).change, None);
    assert_eq!(j.settled(), Some((Hs(10), LinkId(1), at(9))));
}

#[test]
fn a_fresh_msg1_off_the_link_of_an_unheard_peering_is_a_replacement_at_the_msg1_and_not_a_redial() {
    let mut j = judge(SMALL, LARGE);
    j.step(msg1(10, 100, E1, 1, at(9), Binding::Connectionless));
    let s = last(&mut j, &[wait(999), redial(11)]);
    assert_eq!(s.class, Some(Class::Replacement));
    assert_eq!(s.refused, Some(Gate::Unheard));
    assert_eq!(s.reply, Some(Reply::Silent));
    assert!(j.redial.is_none());
    let again = last(&mut j, &[wait(1), redial(12)]);
    assert_eq!(again.class, Some(Class::Replacement));
    assert_eq!(again.refused, None);
    assert_eq!(again.change, Some(Transition::Replace));
    assert!(j.redial.is_none());
    assert_eq!(j.settled().map(|(hs, ..)| hs), Some(Hs(12)));
}

#[test]
fn a_second_redial_within_one_second_is_refused_and_a_later_one_replaces_it() {
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial(11)]);
    let early = last(&mut j, &[wait(999), redial(12)]);
    assert_eq!(early.refused, Some(Gate::Slot));
    let late = last(&mut j, &[wait(1), redial(12)]);
    assert_eq!(late.refused, None);
    assert_eq!(late.reply, Some(Reply::Msg2));
    assert_eq!(j.redial.map(|r| r.leg.hs), Some(Hs(12)));
    assert_eq!(j.step(frame(11, at(8))).change, None);
}

#[test]
fn the_swap_of_a_heard_peering_stamps_the_dampener_and_an_answered_redial_does_not() {
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial(11)]);
    assert_eq!(j.stamp, None);
    j.step(frame(11, at(8)));
    assert_eq!(j.stamp, Some(AGED));
    let held = last(
        &mut j,
        &[
            wait(5_000),
            msg1(12, 120, E1, 12, at(7), Binding::Connectionless),
        ],
    );
    assert_eq!(held.refused, Some(Gate::Dampened));
}

#[test]
fn an_armed_redials_copy_is_a_copy_and_its_byte_identical_resend_draws_the_stored_msg2() {
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial(11)]);
    let resend = last(&mut j, &[wait(1_000), redial(11)]);
    assert_eq!(resend.reply, Some(Reply::Stored));
    let copy = last(
        &mut j,
        &[msg1(11, 111, E1, 13, at(7), Binding::Connectionless)],
    );
    assert_eq!(copy.class, Some(Class::OffLink));
    assert_eq!(copy.reply, Some(Reply::Silent));
}

#[test]
fn a_redial_whose_peering_is_lost_first_installs_the_peer_at_its_frame() {
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial(11), Event::Lost]);
    assert_eq!(j.settled(), None);
    let s = j.step(frame(11, at(8)));
    assert_eq!(s.change, Some(Transition::Promote));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(11), at(8))));
}

/// An address on a second transport.
fn second(port: u16) -> Addr {
    Addr {
        transport: 2,
        at: port,
    }
}

/// A fresh msg1 of the peer's on a connection to the second transport,
/// from `second(8)`.
fn redial_second(hs: u32) -> Event {
    msg1(hs, hs * 10, E1, hs, second(8), Binding::Connected)
}

#[test]
fn a_redial_proven_at_the_held_address_from_another_transport_moves_the_held_link_onto_its_session()
{
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial_second(11)]);
    let s = j.step(frame(11, at(9)));
    assert_eq!(s.change, Some(Transition::Move));
    assert_eq!(s.rule, None);
    assert_eq!(s.closes, alloc::vec![second(8)], "the redial's connection");
    assert_eq!(j.settled(), Some((Hs(11), LinkId(1), at(9))));
    assert!(j.redial.is_none());
    assert_eq!(j.stamp, Some(AGED), "stamped as a replacement is");
    let p = j.peering.as_ref().expect("held");
    assert!(p.heard && p.setup == at(9) && p.linkborn == 0);
}

#[test]
fn a_redial_proven_at_its_own_address_on_another_transport_replaces_the_peering() {
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial_second(11)]);
    let s = j.step(frame(11, second(8)));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(11), second(8))));
}

#[test]
fn a_redial_proven_from_a_third_transport_not_of_the_held_link_replaces_the_peering() {
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial_second(11)]);
    let third = Addr {
        transport: 3,
        at: 6,
    };
    let s = j.step(frame(11, third));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(11), third)));
}

#[test]
fn an_adopted_redials_msg1_sent_again_is_refused_and_opens_no_redial() {
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial_second(11), frame(11, at(9))]);
    let again = last(&mut j, &[wait(1_000), redial_second(11)]);
    assert_eq!(again.reply, Some(Reply::Silent));
    assert_eq!(again.change, None);
    assert!(j.redial.is_none());
    assert_eq!(j.settled(), Some((Hs(11), LinkId(1), at(9))));
}

#[test]
fn a_redial_within_the_dampener_of_an_adoption_is_refused() {
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial_second(11), frame(11, at(9))]);
    let held = last(
        &mut j,
        &[
            wait(5_000),
            msg1(12, 120, E1, 12, second(7), Binding::Connected),
        ],
    );
    assert_eq!(held.class, Some(Class::Redial));
    assert_eq!(held.refused, Some(Gate::Dampened));
}

#[test]
fn an_adoption_drops_this_nodes_own_rekey_attempt_so_its_msg2_later_cuts_nothing_over() {
    // FRC-1201 Section 5.7, "A redial proven at the held link": Sections
    // 7.2 and 7.5 treat the adoption as a move of the peer, which discards
    // its pending session, and Section 7.2 discards the attempt still
    // awaiting its msg2 with the session it was made on.
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(31_000),
        Event::RekeyStart { hs: Hs(20) },
        redial_second(11),
    ]);
    let s = j.step(frame(11, at(9)));
    assert_eq!(s.change, Some(Transition::Move));
    assert_eq!(s.rule, None, "an FRC rule");
    assert_eq!(j.rekey, None);
    let late = j.step(Event::RekeyMsg2 {
        hs: Hs(20),
        epoch: E1,
    });
    assert_eq!(late, Step::default());
    assert_eq!(j.step(Event::RekeyCutover).change, None);
    assert_eq!(j.settled(), Some((Hs(11), LinkId(1), at(9))));
}

#[test]
fn a_redial_candidates_install_drops_this_nodes_own_rekey_attempt() {
    // FRC-1201 Section 7.2: the candidate is installed in place of the
    // held peering (Section 5.7), and the attempt made on the held session,
    // still awaiting its msg2, is discarded with it.
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(31_000), Event::RekeyStart { hs: Hs(20) }, redial(11)]);
    let s = j.step(frame(11, at(8)));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(s.rule, None, "an FRC rule");
    assert_eq!(j.rekey, None);
    let late = j.step(Event::RekeyMsg2 {
        hs: Hs(20),
        epoch: E1,
    });
    assert_eq!(late, Step::default());
    assert_eq!(j.settled(), Some((Hs(11), LinkId(11), at(8))));
}

#[test]
fn an_adoption_discards_the_previous_session_so_a_frame_under_it_is_not_heard() {
    // FRC-1201 Section 5.7: Sections 7.2 and 7.5 treat an adoption as a
    // move of the peer, which discards the previous session (Section 5.6),
    // so a later frame under it no longer counts.
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(31_000),
        Event::RekeyStart { hs: Hs(20) },
        Event::RekeyMsg2 {
            hs: Hs(20),
            epoch: E1,
        },
        Event::RekeyCutover,
        wait(1_000),
        redial_second(11),
    ]);
    assert_eq!(j.peering.as_ref().and_then(|p| p.previous), Some(Hs(10)));
    let s = j.step(frame(11, at(9)));
    assert_eq!(
        s.change,
        Some(Transition::Move),
        "precondition: the adoption"
    );
    assert_eq!(j.peering.as_ref().and_then(|p| p.previous), None);
    let before = j.peering.as_ref().and_then(|p| p.last);
    let f = last(&mut j, &[wait(2_000), frame(10, at(9))]);
    assert_eq!(f, Step::default());
    assert_eq!(j.peering.as_ref().and_then(|p| p.last), before);
}
