//! Unit tests for `Sessions` (`../mod.rs`): who may open a session and what a
//! routing signal asks for. What the node does by it, and in which order a
//! setup meets the bounds, is tested on nodes in `node/tests/`.

use super::*;
use crate::Identity;
use crate::node::session::overlapping_epoch_tests::{coords, entry_as, keypair, local, xk_pair};
use crate::node::session::{session_after, session_at};
use crate::noise::HandshakeState;

/// Sessions of a node whose link peers may send `burst` setups each, and
/// whose warmups for one destination go 1 s apart.
fn sessions(burst: u32) -> Sessions {
    let bucket = (burst, 0.001);
    Sessions::new(SessionSetupRateLimiter::with_params(bucket, bucket), 1000)
}

fn stranger() -> NodeAddr {
    *Identity::generate().node_addr()
}

/// Open a session as one setup that claims `claimed` does.
fn answer(sessions: &mut Sessions, claimed: NodeAddr) {
    let keypair = Identity::generate().keypair();
    let entry = SessionEntry::answering_for_test(claimed, keypair, session_at(0));
    sessions.insert(claimed, entry);
}

/// Open a session as this node does, and say to whom.
fn dial(sessions: &mut Sessions) -> NodeAddr {
    let remote = Identity::generate();
    let keypair = Identity::generate().keypair();
    let entry = SessionEntry::opened_for_test(&remote.pubkey_full(), keypair, session_at(0));
    sessions.insert(*remote.node_addr(), entry);
    *remote.node_addr()
}

/// Ask for a setup from a stranger over the link to `link_peer`.
fn knock(sessions: &mut Sessions, link_peer: &NodeAddr, max: usize) -> Result<(), Refused> {
    let now = session_at(0);
    sessions.admit_setup(&stranger(), link_peer, &[7; 33], max, now, now)
}

#[test]
fn a_session_of_our_own_is_refused_only_by_a_full_table_and_never_one_that_exists() {
    let mut s = sessions(1);
    let held = dial(&mut s);
    assert!(s.admit(&stranger(), 2), "there is room for a second");
    assert!(!s.admit(&stranger(), 1));
    assert!(s.admit(&held, 1), "one that exists grows nothing");
    assert!(s.admit(&stranger(), 0), "0 is no bound");
    assert_eq!(s.stats().table_full, 1, "the one refusal is counted");
}

/// The share is of what strangers hold: this node's own attempts take none.
#[test]
fn a_setup_is_refused_once_setups_nobody_has_proven_hold_half_the_table() {
    let mut s = sessions(100);
    let link = stranger();
    for _ in 0..4 {
        dial(&mut s);
    }
    answer(&mut s, stranger());
    answer(&mut s, stranger());
    assert_eq!(knock(&mut s, &link, 7), Ok(()), "two of three are taken");
    answer(&mut s, stranger());
    assert_eq!(
        knock(&mut s, &link, 8),
        Ok(()),
        "defect: this node's own attempts count toward the share"
    );
    answer(&mut s, stranger());
    let refused = Refused::HalfOpenFull {
        half_open: 4,
        share: 4,
    };
    assert_eq!(knock(&mut s, &link, 9), Err(refused));
    assert_eq!(knock(&mut s, &link, 8), Err(Refused::TableFull));
    assert_eq!(knock(&mut s, &link, 0), Ok(()), "0 is no bound");
    assert_eq!((s.stats().half_open_full, s.stats().table_full), (1, 1));
}

/// A peer's rekey setups are bounded by its own session, so a node that many
/// peers rekey with still answers strangers.
#[test]
fn the_rekey_setups_an_established_session_holds_take_none_of_the_strangers_share() {
    let mut s = sessions(100);
    let (_, ours) = xk_pair(1, 2);
    let mut entry = entry_as(ours, false);
    let now = session_at(1_000);
    for link in [0xA1, 0xA2] {
        let mut peer = HandshakeState::new_xk_initiator(keypair(1), keypair(2).public_key());
        peer.set_local_epoch([0xA5; 8]);
        let msg1 = peer.write_xk_message_1().unwrap();
        entry.step_setup(
            &msg1,
            NodeAddr::from_bytes([link; 16]),
            coords(),
            now,
            &local(),
        );
    }
    assert!(
        entry.is_established() && entry.candidate_count() == 2,
        "precondition: the session holds as many as strangers may"
    );
    s.insert(stranger(), entry);
    assert_eq!(
        knock(&mut s, &stranger(), 4),
        Ok(()),
        "defect: an established session's setups count toward the strangers' share"
    );
}

#[test]
fn each_link_peer_has_a_budget_of_setups_of_its_own() {
    let mut s = sessions(1);
    let (one, other) = (stranger(), stranger());
    assert_eq!(knock(&mut s, &one, 0), Ok(()));
    let refused = Err(Refused::RateLimited(Msg1Class::Stranger));
    assert_eq!(knock(&mut s, &one, 0), refused);
    assert_eq!(knock(&mut s, &other, 0), Ok(()));
    assert_eq!(s.stats().setup_rate_limited, 1);
}

/// The answer of a lookup is verified against the target's key.
#[test]
fn a_destination_a_transit_cannot_place_is_looked_up_only_if_its_key_is_known() {
    let mut s = sessions(1);
    let dest = dial(&mut s);
    for known in [true, false] {
        let wanted = s.coords_wanted(&dest, known, session_at(0));
        assert_eq!(wanted.lookup, known);
    }
}

#[test]
fn a_signal_about_a_session_not_yet_up_sends_nothing_and_spends_the_interval() {
    let mut s = sessions(1);
    let dest = dial(&mut s);
    let at = session_at(0);
    assert_eq!(s.warmup_due(&dest, at), Warmup::NoSession);
    assert_eq!(s.warmup_due(&dest, at), Warmup::Paced);
    let later = session_after(at, 1000);
    assert_eq!(s.warmup_due(&dest, later), Warmup::NoSession);
}

#[test]
fn only_an_established_session_is_told_to_send_its_coordinates_again() {
    let mut s = sessions(1);
    let dest = dial(&mut s);
    assert!(!s.rewarm(&dest, 5));
    assert_eq!(s.get(&dest).unwrap().coords_warmup_remaining(), 0);
    assert!(!s.rewarm(&stranger(), 5));
}
