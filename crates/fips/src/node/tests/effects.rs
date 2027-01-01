//! Tests for `../effects.rs`: whom an effect's answer goes to.

use super::*;
use crate::node::session::effect::{SessionNote, SessionStep};
use fips_core::identity::NodeAddr;
use fips_core::node::hold::native::{HeldNative, NativeNote};

#[test]
fn a_step_of_the_lookups_comes_back_to_them_and_no_other_effect_of_theirs_does() {
    let target = NodeAddr::from_bytes([7; 16]);
    let step = LookupStep::Retry { target, attempt: 2 };

    let asker = NodeEffect::Lookup(LookupEffect::Step(step)).asker();
    assert_eq!(
        asker,
        Asker::Lookup(Some(step)),
        "the answer brings it back"
    );
    let asker = NodeEffect::Lookup(LookupEffect::RetryHeld(target)).asker();
    assert_eq!(asker, Asker::Lookup(None));
}

#[test]
fn a_held_native_datagrams_send_brings_its_verdict_back_with_what_was_sent_and_a_note_brings_none()
{
    let dest = NodeAddr::from_bytes([7; 16]);
    let datagram = HeldNative {
        local: 1,
        remote: 2,
        payload: vec![0; 30],
    };
    let asker = NodeEffect::Native(NativeEffect::Send { dest, datagram }).asker();
    let sent = NativeSent { dest, bytes: 30 };
    assert_eq!(asker, Asker::Native(Some(sent)), "defect: the wrong send");

    let (len, max) = (30, 20);
    let note = NativeNote::TooLong { dest, len, max };
    let asker = NodeEffect::Native(NativeEffect::Note(note)).asker();
    assert_eq!(asker, Asker::Native(None));
}

#[test]
fn a_step_of_the_sessions_comes_back_to_them_and_their_other_effects_bring_nothing_of_their_own() {
    let asker = NodeEffect::Session(SessionEffect::Step(SessionStep::Settle)).asker();
    assert_eq!(
        asker,
        Asker::Session(SessionAsked::Step(SessionStep::Settle))
    );
    let line = SessionNote::ReportsSuppressed(NodeAddr::from_bytes([7; 16]));
    let asker = NodeEffect::Session(SessionEffect::Note(line)).asker();
    assert_eq!(asker, Asker::Session(SessionAsked::Nothing));
}
