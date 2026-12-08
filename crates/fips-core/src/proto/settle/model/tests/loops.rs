//! `LocalRule::RedialLoop` (the operator's decisions, 2026-12-07 and
//! 2026-12-08): redial swaps of a held peer whose session frames, over its
//! own link, could not be read since the last swap make a chain, and the
//! proof that would make four in a row is refused and the identity barred;
//! redial swaps that each move the peer onto the other transport make a
//! second chain, whose sixth proof is refused whatever the session frames.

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

/// An address on `transport`.
fn on(transport: u8, port: u16) -> Addr {
    Addr {
        transport,
        at: port,
    }
}

/// Redial `hs` from a fresh port on the transport the peer is not held on
/// (1 or 2), proven by its first frame there, then 20 s with no session
/// frame of the peer at all. The proof's step.
fn alternate(j: &mut Judge, hs: u32) -> Step {
    let held = j.settled().map(|(_, _, a)| a.transport).unwrap_or(1);
    let other = if held == 1 { 2 } else { 1 };
    hop(j, hs, other)
}

/// Redial `hs` from a fresh port on `transport`, proven by its first frame
/// there, then 20 s with no session frame. The proof's step.
fn hop(j: &mut Judge, hs: u32, transport: u8) -> Step {
    let from = on(transport, 200 + hs as u16);
    j.step(msg1(hs, hs * 10, E1, hs, from, Binding::Connectionless));
    let proof = j.step(frame(hs, from));
    j.step(wait(20_000));
    proof
}

#[test]
fn the_proof_that_would_make_six_alternating_redial_swaps_is_refused_and_the_peer_barred_whatever_the_session_frames()
 {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    for hs in 11..16 {
        let s = alternate(&mut j, hs);
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
        // A readable session frame after every swap: the split chain never
        // grows, and the alternating one does not care.
        j.step(session(true));
    }
    let s = alternate(&mut j, 16);
    assert_eq!(s.refused, Some(Gate::Looped));
    assert_eq!(s.change, Some(Transition::Remove));
    assert!(s.disconnect);
    assert_eq!(s.rule, Some(LocalRule::RedialLoop));
    assert_eq!(j.settled(), None);
    let m = j.step(msg1(30, 300, E1, 30, on(2, 50), Binding::Connectionless));
    assert_eq!(m.refused, Some(Gate::Barred), "the identity is barred");
}

#[test]
fn five_alternating_redial_swaps_all_run() {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    for hs in 11..16 {
        let s = alternate(&mut j, hs);
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
    }
    assert!(j.settled().is_some());
    assert_eq!(j.flips.0.len(), 5);
}

#[test]
fn a_redial_swap_on_the_held_transport_starts_the_alternating_count_again() {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    for hs in 11..16 {
        alternate(&mut j, hs);
    }
    let held = j.settled().map(|(_, _, a)| a.transport).expect("held");
    let s = hop(&mut j, 16, held);
    assert_eq!(
        s.change,
        Some(Transition::Replace),
        "the same-transport swap runs"
    );
    for hs in 17..22 {
        let s = alternate(&mut j, hs);
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
    }
    let s = alternate(&mut j, 22);
    assert_eq!(
        s.refused,
        Some(Gate::Looped),
        "the sixth after the reset bars"
    );
}

#[test]
fn an_adoption_ends_the_alternating_chain() {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    for hs in 11..16 {
        alternate(&mut j, hs);
    }
    // A redial from the other transport, proven at the held address: an
    // adoption.
    let held = j.settled().map(|(_, _, a)| a).expect("held");
    let other = on(if held.transport == 1 { 2 } else { 1 }, 199);
    j.step(msg1(16, 160, E1, 16, other, Binding::Connectionless));
    let s = j.step(frame(16, held));
    assert_eq!(s.change, Some(Transition::Move), "the redial is adopted");
    assert!(j.flips.0.is_empty());
    j.step(wait(20_000));
    for hs in 17..22 {
        let s = alternate(&mut j, hs);
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
    }
}

#[test]
fn alternating_redial_swaps_more_than_ten_minutes_apart_never_join() {
    let mut j = responder(SMALL, LARGE);
    j.step(wait(AGED));
    for hs in 11..18 {
        let s = alternate(&mut j, hs);
        assert_eq!(s.change, Some(Transition::Replace), "swap {hs} runs");
        j.step(wait(600_000 - 20_000 + 1));
    }
}
