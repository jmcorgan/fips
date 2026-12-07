//! `LocalRule::RedialLoop` (the operator's decision, 2026-12-07): redial
//! swaps of a held peer whose session frames, over its own link, could not
//! be read since the last swap make a chain, and the proof that would make
//! four in a row is refused and the identity barred.

use super::*;
use crate::proto::settle::model::judge::{Class, Gate, LocalRule, Reply, Transition};

/// Long enough for the link and its session to be eligible as a rekey.
const AGED: Ms = 30_000;

/// A session frame of the peer's: readable or not.
fn session(readable: bool) -> Event {
    Event::Session { readable }
}

/// Redial `hs` from `at(100 + hs)`, proven by its first frame there, then
/// 20 s with the peer's session frames as `seen` says: `Some(true)` one
/// readable, `Some(false)` one unreadable 10 s after the swap, `None`
/// nothing. The proof's step.
fn round(j: &mut Judge, hs: u32, seen: Option<bool>) -> Step {
    let from = at(100 + hs as u16);
    j.step(msg1(hs, hs * 10, E1, hs, from, Binding::Connectionless));
    let proof = j.step(frame(hs, from));
    j.step(wait(10_000));
    if let Some(readable) = seen {
        j.step(session(readable));
    }
    j.step(wait(10_000));
    proof
}

#[test]
fn the_proof_that_would_make_four_split_redial_swaps_in_a_row_is_refused_and_the_peer_barred() {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    for hs in 11..14 {
        let s = round(&mut j, hs, Some(false));
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
    }
    let s = round(&mut j, 14, Some(false));
    assert_eq!(s.refused, Some(Gate::Looped));
    assert_eq!(s.change, Some(Transition::Remove));
    assert!(s.disconnect);
    assert_eq!(s.rule, Some(LocalRule::RedialLoop));
    assert_eq!(j.settled(), None);
}

#[test]
fn a_readable_session_frame_since_the_last_swap_starts_the_chain_again() {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    for (hs, seen) in [
        (11, Some(false)),
        (12, Some(false)),
        (13, Some(true)),
        (14, Some(false)),
        (15, Some(false)),
        (16, Some(false)),
    ] {
        let s = round(&mut j, hs, seen);
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
    }
}

#[test]
fn unreadable_frames_inside_the_grace_or_none_at_all_show_no_split() {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    for hs in 11..17 {
        let from = at(100 + hs as u16);
        j.step(msg1(hs, hs * 10, E1, hs, from, Binding::Connectionless));
        let s = j.step(frame(hs, from));
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
        j.step(wait(4_000));
        j.step(session(false));
        j.step(wait(16_000));
    }
    for hs in 21..27 {
        let s = round(&mut j, hs, None);
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
    }
}

#[test]
fn split_swaps_more_than_ten_minutes_apart_never_join() {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    for hs in 11..17 {
        let s = round(&mut j, hs, Some(false));
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
        j.step(wait(600_000));
    }
}

#[test]
fn a_barred_identitys_msg1_and_this_nodes_dial_to_it_are_refused_until_the_bar_ends() {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    for hs in 11..15 {
        round(&mut j, hs, Some(false));
    }
    let m = j.step(msg1(30, 300, E1, 30, at(50), Binding::Connectionless));
    assert_eq!(m.class, Some(Class::NotHeld));
    assert_eq!(m.refused, Some(Gate::Barred));
    assert_eq!(m.reply, Some(Reply::Silent));
    let d = j.step(dial(31, 31, at(51), Binding::Connectionless));
    assert_eq!(d.refused, Some(Gate::Barred));
    assert!(j.attempts.is_empty(), "the refused dial opens nothing");
    j.step(wait(1_800_000));
    let m = j.step(msg1(32, 320, E1, 32, at(52), Binding::Connectionless));
    assert_eq!(
        m.change,
        Some(Transition::Promote),
        "admitted once the bar ends"
    );
}

#[test]
fn an_adoption_on_the_held_link_ends_the_chain() {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    round(&mut j, 11, Some(false));
    round(&mut j, 12, Some(false));
    // A redial on transport 2, proven at the held link's address on
    // transport 1: an adoption.
    let held = j.settled().map(|(_, _, a)| a).expect("held");
    let other = Addr {
        transport: 2,
        at: 113,
    };
    j.step(msg1(13, 130, E1, 13, other, Binding::Connectionless));
    let s = j.step(frame(13, held));
    assert_eq!(s.change, Some(Transition::Move), "the redial is adopted");
    j.step(wait(10_000));
    j.step(session(false));
    j.step(wait(10_000));
    for hs in 14..17 {
        let s = round(&mut j, hs, Some(false));
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
    }
}
