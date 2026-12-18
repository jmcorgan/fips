//! FRC-1201 Section 5.5: the restart gates' edges, the definition of heard
//! from, the dampener stamping the model chooses, the restart candidate
//! and its copies, a restart revealed in a rekey msg2, and the previous
//! session's frames and discard (Section 7.5).

use super::*;
use crate::proto::settle::model::judge::{Class, Gate, LocalRule, Reply, Transition};

/// A replacement msg1 on the link, from its setup address, on a link
/// still too young to rekey. From a new address, the msg1 of a peering
/// heard from would be a redial (FRC-1201 Section 5.7, "A redial"); that
/// of a peering not heard from is still a replacement, which `redial.rs`
/// covers.
fn replacement(hs: u32) -> Event {
    msg1(hs, hs * 10, E1, hs, at(9), Binding::Connectionless)
}

/// A judge holding the peer from its msg1 at time 0, never heard from.
fn unheard() -> Judge {
    let mut j = judge(SMALL, LARGE);
    j.step(msg1(10, 100, E1, 1, at(9), Binding::Connectionless));
    j
}

#[test]
fn the_unheard_floor_refuses_a_replacement_until_the_peering_is_one_second_old() {
    // FRC-1201 Section 5.5, the first floor.
    let mut j = unheard();
    let early = last(&mut j, &[wait(999), replacement(11)]);
    assert_eq!(early.refused, Some(Gate::Unheard));
    assert_eq!(early.change, None);
    let mut j = unheard();
    let late = last(&mut j, &[wait(1_000), replacement(11)]);
    assert_eq!(late.refused, None);
    assert_eq!(late.change, Some(Transition::Replace));
}

#[test]
fn the_heard_floor_refuses_a_replacement_within_fifteen_seconds_of_the_last_frame() {
    // FRC-1201 Section 5.5, the second floor: counted from the last
    // authenticated frame.
    let mut j = unheard();
    j.run(&[wait(5_000), frame(10, at(9))]);
    let early = last(&mut j, &[wait(14_999), replacement(11)]);
    assert_eq!(early.refused, Some(Gate::Heard));
    let late = last(&mut j, &[wait(1), replacement(12)]);
    assert_eq!(late.refused, None);
    assert_eq!(late.change, Some(Transition::Replace));
}

#[test]
fn the_heard_floor_counts_from_installation_when_no_frame_has_arrived() {
    // FRC-1201 Section 5.5, the second floor: a peering this node set up by
    // its own handshake is heard from at once, with no frame yet.
    let mut j = judge(SMALL, LARGE);
    j.run(&[
        dial(1, 1, at(9), Binding::Connectionless),
        wait(2_000),
        msg2(1, E1, at(9)),
    ]);
    let early = last(&mut j, &[wait(14_999), replacement(11)]);
    assert_eq!(early.refused, Some(Gate::Heard));
    let late = last(&mut j, &[wait(1), replacement(12)]);
    assert_eq!(late.refused, None);
}

#[test]
fn heard_from_starts_at_the_first_frame_for_a_peering_installed_from_a_msg1() {
    // FRC-1201 Section 5.5, "Heard from": unheard until a frame
    // authenticates, so only the one-second floor holds before it; heard
    // from at the frame.
    let mut j = unheard();
    let before = last(&mut j, &[wait(1_500), replacement(11)]);
    assert_eq!(before.refused, None);
    let mut j = unheard();
    let after = last(
        &mut j,
        &[wait(1_000), frame(10, at(9)), wait(500), replacement(11)],
    );
    assert_eq!(after.refused, Some(Gate::Heard));
}

#[test]
fn the_dampener_refuses_until_fifteen_seconds_after_the_last_accepted_restart() {
    // FRC-1201 Section 5.5: the ceiling counts from both the peering's last
    // frame and the last accepted restart or replacement. A restart is
    // accepted when the first frame under its candidate installs it, which
    // stamps the dampener; its msg1 alone stamps nothing.
    let mut j = unheard();
    let first = last(
        &mut j,
        &[
            frame(10, at(9)),
            wait(15_000),
            msg1(11, 110, E2, 2, at(8), Binding::Connectionless),
        ],
    );
    assert_eq!(first.refused, None);
    assert_eq!(first.change, None, "the restart is held as a candidate");
    assert_eq!(j.stamp, None, "the restart's msg1 stamps nothing");
    let proven = last(&mut j, &[wait(1_000), frame(11, at(8))]);
    assert_eq!(proven.change, Some(Transition::Replace));
    assert_eq!(j.stamp, Some(16_000), "the candidate's first frame stamps");
    // The candidate's frame also heard the new peering, so its heard floor ends
    // with the dampener's ceiling: a restart is refused until both have
    // passed, fifteen seconds after the accepted restart.
    let early = last(
        &mut j,
        &[
            wait(14_999),
            msg1(12, 120, Epoch(3), 3, at(7), Binding::Connectionless),
        ],
    );
    assert!(early.refused.is_some(), "refused at 14.999 s: {early:?}");
    let late = last(
        &mut j,
        &[
            wait(1),
            msg1(12, 120, Epoch(3), 3, at(7), Binding::Connectionless),
        ],
    );
    assert_eq!(late.refused, None);
    assert_eq!(late.change, None, "the restart is held as a candidate");
    let proven = j.step(frame(12, at(7)));
    assert_eq!(proven.change, Some(Transition::Replace));
    assert_eq!(j.stamp, Some(31_000));
}

#[test]
fn between_the_floors_and_the_ceiling_the_model_refuses_only_while_dampened() {
    // FRC-1201 Section 5.5 leaves it to the node: an unheard peering two
    // seconds old, never dampened, is replaced.
    let mut j = unheard();
    let s = last(&mut j, &[wait(2_000), replacement(11)]);
    assert_eq!(s.refused, None);
    assert_eq!(s.change, Some(Transition::Replace));
}

#[test]
fn a_replacement_at_a_msg1_stamps_the_dampener_only_if_the_old_peering_was_heard() {
    // The model's stamping rule: heard, stamped; unheard, not.
    let mut j = unheard();
    let s = last(&mut j, &[wait(2_000), replacement(11)]);
    assert_eq!(s.rule, Some(LocalRule::DampenerStamp));
    assert_eq!(j.stamp, None);
    let mut j = unheard();
    let s = last(&mut j, &[frame(10, at(9)), wait(15_000), replacement(11)]);
    assert_eq!(s.rule, Some(LocalRule::DampenerStamp));
    assert_eq!(j.stamp, Some(15_000));
}

#[test]
fn a_restart_found_at_this_nodes_own_msg2_does_not_stamp_the_dampener() {
    // The model's stamping rule, with FRC-1201 Section 5.5: a changed epoch
    // in an initial msg2 tears down and installs, without the tie-break.
    let mut j = judge(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            msg1(10, 100, E1, 1, at(9), Binding::Connectionless),
            frame(10, at(9)),
            wait(20_000),
            dial(1, 2, at(8), Binding::Connectionless),
            msg2(1, E2, at(8)),
        ],
    );
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(s.rule, Some(LocalRule::DampenerStamp));
    assert_eq!(j.stamp, None);
    assert_eq!(j.settled(), Some((Hs(1), LinkId(2), at(8))));
}

#[test]
fn a_restart_revealed_in_a_rekey_msg2_keeps_the_link_and_does_not_stamp_the_dampener() {
    // The model's stamping rule, with FRC-1201 Section 5.5: the link is
    // kept, the report waits for the cutover, and the link's age restarts.
    let mut j = responder(SMALL, LARGE);
    let pending = last(
        &mut j,
        &[
            wait(30_000),
            Event::RekeyStart { hs: Hs(20) },
            Event::RekeyMsg2 {
                hs: Hs(20),
                epoch: E2,
            },
        ],
    );
    assert_eq!(pending.change, None);
    let cut = j.step(Event::RekeyCutover);
    assert_eq!(cut.change, Some(Transition::Restarted));
    assert_eq!(cut.rule, Some(LocalRule::DampenerStamp));
    assert_eq!(j.stamp, None);
    let p = j.peering.as_ref().expect("the peer is kept");
    assert_eq!((p.link, p.epoch, p.linkborn), (LinkId(1), E2, 30_000));
}

#[test]
fn a_restart_candidate_no_frame_proves_changes_nothing_at_its_timeout() {
    // FRC-1201 Section 5.5: a candidate that no frame proves changes
    // nothing at the held peering and is discarded, so a msg1 of the peer's
    // earlier run never ends the peering.
    let mut j = responder(SMALL, LARGE);
    let t = last(
        &mut j,
        &[
            wait(20_000),
            msg1(11, 110, E2, 2, at(8), Binding::Connectionless),
            wait(10_000),
            Event::Timeout { hs: Hs(11) },
        ],
    );
    assert_eq!(t.change, None);
    assert!(j.redial.is_none(), "the candidate is discarded");
    assert_eq!(j.settled(), Some((Hs(10), LinkId(1), at(9))));
    assert_eq!(j.peering.as_ref().map(|p| p.epoch), Some(E1));
    assert_eq!(j.stamp, None, "nothing was accepted");
}

#[test]
fn the_restart_gates_apply_at_the_msg1_and_a_frame_on_the_held_peering_does_not_stop_the_install() {
    // FRC-1201 Section 5.5: a node applies the bounds to a restart when
    // the msg1 arrives. A frame on the held peering after the answer would
    // put the heard floor back over a later msg1, but the candidate's
    // first frame installs it with no gate asked again.
    let mut j = responder(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            wait(20_000),
            msg1(11, 110, E2, 2, at(8), Binding::Connectionless),
            wait(500),
            frame(10, at(9)),
            wait(500),
            frame(11, at(8)),
        ],
    );
    assert_eq!(s.refused, None);
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(2), at(8))));
    assert_eq!(j.peering.as_ref().map(|p| p.epoch), Some(E2));
}

#[test]
fn a_frame_under_a_pending_session_whose_msg2_revealed_a_restart_cuts_over_and_reports_the_restart()
{
    // FRC-1201 Section 5.5: the restarted peer sends under the new session
    // at once, so its frame can cut the initiator over before its check
    // (Section 7.4). The cutover records the new epoch, keeps the link,
    // restarts its age and reports the restart; the dampener is not
    // stamped.
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(30_000),
        Event::RekeyStart { hs: Hs(20) },
        Event::RekeyMsg2 {
            hs: Hs(20),
            epoch: E2,
        },
        wait(200),
    ]);
    let s = j.step(frame(20, at(9)));
    assert_eq!(s.change, Some(Transition::Restarted));
    assert_eq!(j.stamp, None);
    let p = j.peering.as_ref().expect("the peer is kept");
    assert_eq!(
        (p.hs, p.link, p.epoch, p.linkborn),
        (Hs(20), LinkId(1), E2, 30_200)
    );
    assert_eq!(j.step(Event::RekeyCutover).change, None);
}

#[test]
fn a_copy_of_a_restart_candidates_msg1_is_discarded_silently_and_its_resend_draws_its_msg2() {
    // FRC-1201 Section 5.7: a resend, byte for byte, of the msg1 that set
    // up a candidate, from its address, is answered with the msg2 sent for
    // it; any other copy of that msg1 is discarded silently, from another
    // address or with its header rewritten, early or late, so a copy never
    // sets up a second candidate.
    let copies = [
        msg1(11, 110, E2, 3, at(7), Binding::Connectionless),
        msg1(11, 111, E2, 2, at(8), Binding::Connectionless),
    ];
    for after in [1_500, 16_000] {
        for copy in copies {
            let mut j = responder(SMALL, LARGE);
            j.run(&[
                wait(20_000),
                msg1(11, 110, E2, 2, at(8), Binding::Connectionless),
                wait(after),
            ]);
            let s = j.step(copy);
            assert_eq!(s.class, Some(Class::Restart), "{after} {copy:?}");
            assert_eq!(s.refused, None, "{after} {copy:?}");
            assert_eq!(s.reply, Some(Reply::Silent), "{after} {copy:?}");
            assert_eq!(s.change, None, "{after} {copy:?}");
            assert_eq!(
                j.redial.map(|r| (r.leg.hs, r.leg.from, r.at)),
                Some((Hs(11), at(8), 20_000)),
                "{after} {copy:?}: the candidate is as it was"
            );
            let resend = j.step(msg1(11, 110, E2, 2, at(8), Binding::Connectionless));
            assert_eq!(resend.reply, Some(Reply::Stored), "{after} {copy:?}");
        }
    }
}

#[test]
fn frames_under_the_previous_session_keep_the_peering_heard_within_the_second_floor() {
    // FRC-1201 Section 5.5's second floor counts from a frame under a
    // session of the peering, and Section 6.4 counts a frame under the
    // previous session for liveness while the drain holds it (Section
    // 7.5): after this node's own cutover the peer keeps sending under the
    // previous session, so a restart msg1 5 s after its last frame is
    // refused.
    let mut j = responder(SMALL, LARGE);
    j.run(&[
        wait(31_000),
        Event::RekeyStart { hs: Hs(20) },
        Event::RekeyMsg2 {
            hs: Hs(20),
            epoch: E1,
        },
        Event::RekeyCutover,
    ]);
    for _ in 0..3 {
        let f = last(&mut j, &[wait(5_000), frame(10, at(9))]);
        assert_eq!(f.change, None, "no cutover, no move");
    }
    assert_eq!(j.settled(), Some((Hs(20), LinkId(1), at(9))));
    assert_eq!(j.peering.as_ref().and_then(|p| p.previous), Some(Hs(10)));
    let s = last(
        &mut j,
        &[
            wait(5_000),
            msg1(40, 400, E2, 3, at(8), Binding::Connectionless),
        ],
    );
    assert_eq!(s.refused, Some(Gate::Heard));
}

#[test]
fn a_rekey_cutover_that_reveals_a_restart_discards_the_previous_session() {
    // FRC-1201 Section 7.5: a node may discard the previous session at the
    // cutover of a rekey whose msg2 revealed a restart, since the restarted
    // peer holds no session it could send under. The model does, as the
    // node does, so a late frame under the old run's session is not heard
    // and does not move the peer.
    let mut j = responder(SMALL, LARGE);
    let cut = last(
        &mut j,
        &[
            wait(31_000),
            Event::RekeyStart { hs: Hs(20) },
            Event::RekeyMsg2 {
                hs: Hs(20),
                epoch: E2,
            },
            Event::RekeyCutover,
        ],
    );
    assert_eq!(cut.change, Some(Transition::Restarted));
    assert_eq!(j.peering.as_ref().and_then(|p| p.previous), None);
    let late = j.step(frame(10, at(7)));
    assert_eq!(
        late,
        Step::default(),
        "a frame of the old run changes nothing"
    );
    assert_eq!(j.settled(), Some((Hs(20), LinkId(1), at(9))));
    assert_eq!(
        j.peering.as_ref().and_then(|p| p.last),
        Some(0),
        "not heard"
    );
}
