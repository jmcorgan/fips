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
fn a_second_redial_or_restart_is_refused_beside_a_young_one_until_its_own_wait_ends() {
    // `LocalRule::DeferredRedial`: refused first 999 ms after the candidate
    // was answered, so held back until 2.5 s after that, for a redial and for
    // a restart beside a pending restart.
    for epoch in [E1, E2] {
        let leg = |hs: u32, port| msg1(hs, hs * 10, epoch, hs, at(port), Binding::Connectionless);
        let mut j = responder(SMALL, LARGE);
        j.run(&[wait(AGED), leg(11, 8)]);
        let early = last(&mut j, &[wait(999), leg(12, 7)]);
        assert_eq!(early.refused, Some(Gate::Slot));
        let inside = last(&mut j, &[wait(2_499), leg(12, 7)]);
        assert_eq!(inside.refused, Some(Gate::Slot), "inside its own wait");
        let late = last(&mut j, &[wait(1), leg(12, 7)]);
        assert_eq!(late.refused, None);
        assert_eq!(late.reply, Some(Reply::Msg2));
        assert_eq!(j.redial.map(|r| r.leg.hs), Some(Hs(12)));
        assert_eq!(j.step(frame(11, at(8))).change, None);
    }
}

#[test]
fn a_redial_that_first_arrives_beside_a_candidate_past_the_wait_replaces_it_at_once() {
    // `LocalRule::DeferredRedial`: the candidate is 2.5 s old, so its answer
    // has had its time.
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial(11)]);
    let mut early = j.clone();
    let held = last(&mut early, &[wait(2_499), redial(12)]);
    assert_eq!(held.refused, Some(Gate::Slot));
    let late = last(&mut j, &[wait(2_500), redial(12)]);
    assert_eq!(late.reply, Some(Reply::Msg2));
    assert_eq!(j.redial.map(|r| r.leg.hs), Some(Hs(12)));
}

/// A fresh rekey or replacement msg1 of the peer's on the link, `at(9)`.
fn onlink(hs: u32) -> Event {
    msg1(hs, hs * 10, E1, 1, at(9), Binding::Connectionless)
}

#[test]
fn a_redial_beside_an_answered_rekey_is_put_off_and_is_a_copy_once_the_rekey_is_adopted() {
    // `LocalRule::DeferredRedial`: the peer may hold the rekey's answer.
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), onlink(11)]);
    let s = last(&mut j, &[wait(100), redial(12)]);
    assert_eq!(s.class, Some(Class::Pending));
    assert_eq!(s.reply, Some(Reply::Silent));
    assert_eq!(s.rule, Some(LocalRule::DeferredRedial));
    assert!(j.redial.is_none());
    let mut adopted = j.clone();
    let early = last(&mut j, &[wait(2_499), redial(12)]);
    assert_eq!(
        early.class,
        Some(Class::Pending),
        "its own wait, not the rekey's age"
    );
    let late = last(&mut j, &[wait(1), redial(12)]);
    assert_eq!(late.class, Some(Class::Redial));
    assert_eq!(late.reply, Some(Reply::Msg2));
    let copy = last(&mut adopted, &[frame(11, at(9)), wait(15_000), redial(12)]);
    assert_eq!(copy.class, Some(Class::OffLink));
    assert_eq!(copy.reply, Some(Reply::Silent));
}

#[test]
fn a_rekey_or_replacement_beside_an_answered_candidate_is_put_off_until_its_own_wait_ends() {
    // `LocalRule::CandidateFirst`, where FRC-1201 Section 5.7 answers it: on
    // a link old enough to rekey and on one too young, the candidate renewed
    // before the resend, so only the msg1's own wait lets it through.
    for (idle, class) in [(AGED, Class::Rekey), (17_000, Class::Replacement)] {
        let mut j = responder(SMALL, LARGE);
        j.run(&[wait(idle), redial(12), wait(100)]);
        let s = j.step(onlink(11));
        assert_eq!(s.class, Some(Class::Pending));
        assert_eq!(s.reply, Some(Reply::Silent));
        assert_eq!(s.rule, Some(LocalRule::CandidateFirst));
        let renewed = msg1(13, 130, E1, 13, at(7), Binding::Connectionless);
        j.run(&[wait(2_499), renewed]);
        assert_eq!(j.redial.map(|r| r.leg.hs), Some(Hs(13)), "a new candidate");
        assert_eq!(j.step(onlink(11)).class, Some(Class::Pending));
        let late = last(&mut j, &[wait(1), onlink(11)]);
        assert_eq!(late.class, Some(class), "past its own wait");
        assert_eq!(late.reply, Some(Reply::Msg2));
    }
}

#[test]
fn a_msg1_put_off_beside_a_candidate_waits_for_its_own_time_after_the_candidate_is_old() {
    // `LocalRule::CandidateFirst`: at the msg1's first resend the candidate
    // is old, and the frame that proves it may still be on its way.
    for (idle, class) in [(AGED, Class::Rekey), (17_000, Class::Replacement)] {
        let mut j = responder(SMALL, LARGE);
        j.run(&[wait(idle), redial(12), wait(1_100)]);
        assert_eq!(j.step(onlink(11)).class, Some(Class::Pending));
        let early = last(&mut j, &[wait(2_499), onlink(11)]);
        assert_eq!(early.class, Some(Class::Pending));
        assert_eq!(early.rule, Some(LocalRule::CandidateFirst));
        let late = last(&mut j, &[wait(1), onlink(11)]);
        assert_eq!(late.class, Some(class));
        assert_eq!(late.reply, Some(Reply::Msg2));
    }
}

#[test]
fn a_msg1_put_off_beside_a_candidate_is_a_copy_once_the_candidate_is_installed() {
    // `LocalRule::CandidateFirst` and `LocalRule::RecordScope`: the peering
    // that replaces the one the msg1 met takes it for a copy, before and
    // after the dampener the install stamped has cleared.
    for idle in [AGED, 17_000] {
        let mut j = responder(SMALL, LARGE);
        j.run(&[wait(idle), redial(12), wait(100), onlink(11)]);
        assert_eq!(j.step(frame(12, at(8))).change, Some(Transition::Replace));
        for later in [1_000, 14_000] {
            let s = last(&mut j, &[wait(later), onlink(11)]);
            assert_eq!(s.class, Some(Class::Copy));
            assert_eq!(s.reply, Some(Reply::Silent));
        }
    }
}

#[test]
fn a_msg1_still_put_off_when_the_link_is_declared_dead_is_no_copy_on_the_next_peering_until_it_is_heard()
 {
    // `LocalRule::CandidateFirst` and `LocalRule::DeferredRedial`: the next
    // peering's first floor puts the msg1 off in its turn, and a resend is
    // answered. One whose dial has ended is a copy there.
    for (first, second) in [(onlink(11), redial(12)), (redial(12), onlink(11))] {
        for (waited, class, reply) in [
            (29_999, Class::Replacement, Reply::Msg2),
            (30_000, Class::Copy, Reply::Silent),
        ] {
            let mut j = responder(SMALL, LARGE);
            j.run(&[wait(AGED), first, second]);
            j.run(&[wait(waited), Event::Lost, redial(13)]);
            let s = last(&mut j, &[second, wait(2_500), second]);
            assert_eq!((s.class, s.reply), (Some(class), Some(reply)), "{second:?}");
        }
        // Its own wait goes on under a peering past the first floor.
        let mut j = responder(SMALL, LARGE);
        j.run(&[
            wait(AGED),
            first,
            second,
            wait(500),
            Event::Lost,
            redial(13),
        ]);
        let early = last(&mut j, &[wait(1_999), second]);
        assert_eq!(
            (early.class, early.reply),
            (Some(Class::Pending), Some(Reply::Silent))
        );
        let late = last(&mut j, &[wait(1), second]);
        assert_eq!(
            (late.class, late.reply),
            (Some(Class::Replacement), Some(Reply::Msg2))
        );
        // The peer's frame shows which answer it read.
        let mut j = responder(SMALL, LARGE);
        j.run(&[wait(AGED), first, second, wait(1_000), Event::Lost]);
        j.run(&[redial(13), frame(13, at(8))]);
        for later in [0, 14_000] {
            let s = last(&mut j, &[wait(later), second]);
            assert_eq!((s.class, s.reply), (Some(Class::Copy), Some(Reply::Silent)));
        }
    }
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

#[test]
fn a_redial_whose_peering_is_lost_first_installs_the_peer_at_the_next_send_of_its_msg2() {
    // FRC-1201 Section 5.7: once the held peer is lost, the candidate is
    // installed as a new peer at its first frame or at the first successful
    // send of its msg2 after the loss, such as one answering a resend of the
    // candidate's msg1 (Section 5.8).
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial(11), Event::Lost]);
    let resend = j.step(redial(11));
    assert_eq!(resend.reply, Some(Reply::Stored));
    assert_eq!(j.settled(), None, "precondition: no send yet");
    let s = j.step(Event::Msg2Sent { hs: Hs(11) });
    assert_eq!(s.change, Some(Transition::Promote));
    assert!(j.redial.is_none());
    assert_eq!(j.settled(), Some((Hs(11), LinkId(11), at(8))));
}

#[test]
fn a_redial_candidate_stays_held_when_this_nodes_own_rekey_msg2_reveals_a_restart() {
    // FRC-1201 Section 5.7: a held candidate stays held when a msg2 of this
    // node's own rekey reveals a restart (Section 5.5), through the cutover
    // that reports it.
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(AGED),
        Event::RekeyStart { hs: Hs(20) },
        redial(11),
        Event::RekeyMsg2 {
            hs: Hs(20),
            epoch: E2,
        },
    ]);
    assert_eq!(j.redial.map(|r| r.leg.hs), Some(Hs(11)));
    let cut = j.step(Event::RekeyCutover);
    assert_eq!(cut.change, Some(Transition::Restarted));
    assert_eq!(j.redial.map(|r| r.leg.hs), Some(Hs(11)));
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
    // FRC-1201 Section 5.3 sets the installed peer's address from the
    // candidate's msg1, and a frame from another transport than the link's
    // moves no address (Sections 6.4 and 4.3).
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial_second(11)]);
    let third = Addr {
        transport: 3,
        at: 6,
    };
    let s = j.step(frame(11, third));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(11), second(8))));
}

#[test]
fn a_redial_proven_from_a_new_address_on_its_own_transport_installs_there() {
    // FRC-1201 Section 6.4: the frame that installs the candidate moves
    // the address set from its msg1 as any frame on the link's transport
    // does.
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial(11)]);
    let s = j.step(frame(11, at(6)));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(11), at(6))));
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
fn a_copy_of_a_redial_candidates_msg1_after_the_peer_is_lost_is_discarded_and_its_resend_draws_its_msg2()
 {
    // FRC-1201 Section 5.7: any copy of a candidate's msg1 other than its
    // resend, byte for byte, from its address is discarded silently, here
    // with no peer held, where rule 1 would otherwise install it.
    let mut j = responder(SMALL, LARGE);
    j.run(&[wait(AGED), redial(11), Event::Lost]);
    let copy = j.step(msg1(11, 110, E1, 13, at(7), Binding::Connectionless));
    assert_eq!(copy.class, Some(Class::NotHeld));
    assert_eq!(copy.reply, Some(Reply::Silent));
    assert_eq!(copy.change, None);
    assert_eq!(j.settled(), None);
    let resend = j.step(redial(11));
    assert_eq!(resend.reply, Some(Reply::Stored));
}

#[test]
fn a_copy_of_a_redial_candidates_msg1_the_held_peerings_record_holds_keeps_its_rule() {
    // FRC-1201 Section 5.7: while the held peering's record holds the
    // candidate's ephemeral, rules 3.2, 4.1 and 4.3 discard a copy of its
    // msg1 silently under their own classes.
    let cases = [
        (500, at(9), Class::Copy),
        (AGED, at(7), Class::OffLink),
        (AGED, at(9), Class::Recorded),
    ];
    for (after, from, class) in cases {
        let mut j = responder(SMALL, LARGE);
        j.run(&[wait(after), redial(11)]);
        let s = j.step(msg1(11, 111, E1, 13, from, Binding::Connectionless));
        assert_eq!(s.class, Some(class), "{from:?}");
        assert_eq!(s.reply, Some(Reply::Silent), "{from:?}");
        assert_eq!(s.change, None, "{from:?}");
    }
}

#[test]
fn a_copy_of_a_redial_candidates_msg1_held_across_a_replacement_changes_nothing() {
    // FRC-1201 Section 5.7: a held candidate stays held when the peering
    // beside it is replaced (rule 3.3). It is not in the new peering's
    // record, and a copy of its msg1 is still discarded silently, not taken
    // for a replacement.
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(500),
        redial(11),
        wait(15_000),
        msg1(12, 120, E1, 12, at(9), Binding::Connectionless),
    ]);
    assert_eq!(j.settled().map(|(hs, ..)| hs), Some(Hs(12)), "precondition");
    assert_eq!(j.redial.map(|r| r.leg.hs), Some(Hs(11)));
    let s = last(
        &mut j,
        &[
            wait(15_100),
            msg1(11, 111, E1, 13, at(6), Binding::Connectionless),
        ],
    );
    assert_eq!(s.class, Some(Class::Redial));
    assert_eq!(s.reply, Some(Reply::Silent));
    assert_eq!(s.change, None);
    assert_eq!(j.settled().map(|(hs, ..)| hs), Some(Hs(12)));
}

#[test]
fn a_copy_of_a_redial_candidates_msg1_held_across_an_own_msg2_restart_is_not_answered_as_a_restart()
{
    // FRC-1201 Section 5.7: a held candidate stays held when a msg2 of this
    // node's own initial handshake reveals a restart (Section 5.5), and a
    // copy of its msg1 at the old epoch is then discarded silently, not
    // answered into a restart candidate.
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(500),
        redial(11),
        wait(15_000),
        dial(1, 20, at(5), Binding::Connectionless),
        msg2(1, E2, at(5)),
    ]);
    assert_eq!(j.settled().map(|(hs, ..)| hs), Some(Hs(1)), "precondition");
    let s = last(
        &mut j,
        &[
            wait(2_000),
            msg1(11, 111, E1, 13, at(6), Binding::Connectionless),
        ],
    );
    assert_eq!(s.class, Some(Class::Redial));
    assert_eq!(s.reply, Some(Reply::Silent));
    assert_eq!(s.change, None);
    assert_eq!(j.redial.map(|r| r.leg.hs), Some(Hs(11)));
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
