//! FRC-1201 Section 5.6: the tie-break in both address orders, the
//! own-dial rule and when a held link stops counting as one this node
//! dialed, a msg1 after the peer is held, a msg2 with a changed epoch, a
//! restart and a redial that cross an own dial, what a move discards
//! (Section 7.2), and the local rules for a late second dial, a late stored
//! msg2 and an aged link.

use super::*;
use crate::proto::settle::model::judge::{Class, LocalRule, Reply, Transition};

/// The smaller node's listen address and the larger node's, and the
/// source port each dials from.
const SMALL_AT: u16 = 1;
const LARGE_AT: u16 = 2;
const SMALL_SRC: u16 = 11;
const LARGE_SRC: u16 = 12;

/// One end of a crossing: `me` dials the peer (handshake `mine`), reads
/// the peer's msg1 (handshake `theirs`), then reads the msg2 of its own.
fn crossing(me: Node, peer: Node, binding: Binding) -> (Judge, Step) {
    let (mine, theirs, peer_at, peer_src) = if me < peer {
        (1, 2, LARGE_AT, LARGE_SRC)
    } else {
        (2, 1, SMALL_AT, SMALL_SRC)
    };
    let mut j = judge(me, peer);
    let s = last(
        &mut j,
        &[
            dial(mine, 1, at(peer_at), binding),
            msg1(theirs, theirs * 100, E1, 2, at(peer_src), binding),
            msg2(mine, E1, at(peer_at)),
        ],
    );
    (j, s)
}

#[test]
fn the_tie_break_moves_the_smaller_node_onto_its_own_dial() {
    // FRC-1201 Section 5.6, the tie-break.
    let (j, s) = crossing(SMALL, LARGE, Binding::Connectionless);
    assert_eq!(s.change, Some(Transition::Move));
    assert_eq!(j.settled(), Some((Hs(1), LinkId(1), at(LARGE_AT))));
    let p = j.peering.as_ref().expect("held");
    // The moved node holds the link as one it dialed, keeps its setup msg1,
    // and keeps the link's age (Section 5.6).
    assert!(p.dialed);
    assert_eq!(p.setup, at(LARGE_AT));
    assert_eq!(p.msg1, Some(Bytes(200)));
    assert_eq!(p.linkborn, 0);
}

#[test]
fn the_tie_break_keeps_the_larger_nodes_inbound_handshake() {
    // FRC-1201 Section 5.6, the tie-break.
    let (j, s) = crossing(LARGE, SMALL, Binding::Connectionless);
    assert_eq!(s.change, Some(Transition::Keep));
    assert_eq!(j.settled(), Some((Hs(1), LinkId(2), at(SMALL_SRC))));
}

#[test]
fn both_ends_of_a_crossing_settle_on_the_handshake_the_smaller_node_dialed() {
    // FRC-1201 Section 5.6: the outcomes are complements, whichever node
    // address is the smaller.
    for (a, b) in [(Node(1), Node(2)), (Node(9), Node(3))] {
        let (ja, _) = crossing(a, b, Binding::Connectionless);
        let (jb, _) = crossing(b, a, Binding::Connectionless);
        let ha = ja.settled().map(|s| s.0);
        let hb = jb.settled().map(|s| s.0);
        assert_eq!(ha, hb);
        assert_eq!(ha, Some(Hs(1)), "the smaller node's dial is handshake 1");
    }
}

#[test]
fn a_held_link_this_node_dialed_moves_onto_its_later_dial_whatever_the_ordering() {
    // FRC-1201 Section 5.6, for the larger node, which the tie-break alone
    // would keep where it is.
    let mut j = judge(LARGE, SMALL);
    let s = last(
        &mut j,
        &[
            dial(1, 1, at(SMALL_AT), Binding::Connectionless),
            msg2(1, E1, at(SMALL_AT)),
            wait(2_000),
            dial(2, 2, at(5), Binding::Connectionless),
            msg2(2, E1, at(5)),
        ],
    );
    assert_eq!(s.change, Some(Transition::Move));
    assert_eq!(j.settled(), Some((Hs(2), LinkId(2), at(5))));
}

#[test]
fn a_msg2_with_a_changed_epoch_is_not_a_cross_connection() {
    // FRC-1201 Sections 5.6 and 5.5.
    let mut j = judge(LARGE, SMALL);
    let s = last(
        &mut j,
        &[
            dial(2, 1, at(SMALL_AT), Binding::Connectionless),
            msg1(1, 100, E1, 2, at(SMALL_SRC), Binding::Connectionless),
            msg2(2, E2, at(SMALL_AT)),
        ],
    );
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(2), LinkId(1), at(SMALL_AT))));
}

#[test]
fn a_msg1_that_arrives_on_the_link_after_the_peer_is_held_is_a_replacement_the_heard_floor_refuses()
{
    // FRC-1201 Section 5.6: the first handshake to complete is kept.
    let mut j = judge(LARGE, SMALL);
    let s = last(
        &mut j,
        &[
            dial(2, 1, at(SMALL_AT), Binding::Connectionless),
            msg2(2, E1, at(SMALL_AT)),
            msg1(1, 100, E1, 2, at(SMALL_AT), Binding::Connectionless),
        ],
    );
    assert_eq!(s.reply, Some(Reply::Silent));
    assert!(s.refused.is_some());
    assert_eq!(j.settled(), Some((Hs(2), LinkId(1), at(SMALL_AT))));
}

#[test]
fn a_msg1_that_arrives_off_the_link_after_the_peer_is_held_is_a_redial_its_first_frame_settles() {
    // FRC-1201 Section 5.6, "A msg1 that arrives after the peer is held",
    // second paragraph, with Section 5.7: the crossing msg1 from another
    // address is answered as a redial into a candidate beside the held
    // link, which its dialer's first frame under it installs, so both ends
    // end on the handshake the dialer uses.
    let mut j = judge(LARGE, SMALL);
    let s = last(
        &mut j,
        &[
            dial(2, 1, at(SMALL_AT), Binding::Connectionless),
            msg2(2, E1, at(SMALL_AT)),
            msg1(1, 100, E1, 2, at(SMALL_SRC), Binding::Connectionless),
        ],
    );
    assert_eq!(s.class, Some(Class::Redial));
    assert_eq!(s.reply, Some(Reply::Msg2));
    assert_eq!(s.change, None);
    assert_eq!(j.settled(), Some((Hs(2), LinkId(1), at(SMALL_AT))));
    let s = j.step(frame(1, at(SMALL_SRC)));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(1), LinkId(2), at(SMALL_SRC))));
}

#[test]
fn after_a_late_second_dial_the_peers_first_frame_under_the_old_session_moves_back() {
    // The model's late-second-dial local rule.
    let mut j = judge(LARGE, SMALL);
    let moved = last(
        &mut j,
        &[
            dial(1, 1, at(SMALL_AT), Binding::Connected),
            msg2(1, E1, at(SMALL_AT)),
            wait(2_000),
            dial(2, 2, at(5), Binding::Connected),
            msg2(2, E1, at(5)),
        ],
    );
    assert_eq!(moved.change, Some(Transition::Move));
    assert_eq!(moved.rule, Some(LocalRule::LateSecondDial));
    assert!(moved.closes.is_empty(), "the old session is kept");
    let back = j.step(frame(1, at(SMALL_AT)));
    assert_eq!(back.change, Some(Transition::Move));
    assert_eq!(back.rule, Some(LocalRule::LateSecondDial));
    assert_eq!(back.closes, alloc::vec![at(5)]);
    assert_eq!(j.settled(), Some((Hs(1), LinkId(1), at(SMALL_AT))));
}

#[test]
fn after_a_late_second_dial_the_peers_first_frame_under_the_new_session_drops_the_old() {
    // The model's late-second-dial local rule.
    let mut j = judge(LARGE, SMALL);
    j.run(&[
        dial(1, 1, at(SMALL_AT), Binding::Connected),
        msg2(1, E1, at(SMALL_AT)),
        wait(2_000),
        dial(2, 2, at(5), Binding::Connected),
        msg2(2, E1, at(5)),
    ]);
    let kept = j.step(frame(2, at(5)));
    assert_eq!(kept.change, None);
    assert_eq!(kept.rule, Some(LocalRule::LateSecondDial));
    assert_eq!(kept.closes, alloc::vec![at(SMALL_AT)]);
    assert_eq!(j.settled(), Some((Hs(2), LinkId(2), at(5))));
    assert_eq!(j.peering.as_ref().and_then(|p| p.fallback), None);
}

/// Records current behaviour (rule S-03: the late stored answer installs nothing): open to
/// change by decision. Its other assertions are not.
#[test]
fn a_stored_msg2_sent_after_the_peer_is_held_elsewhere_installs_nothing() {
    // The model's late-stored-msg2 rule.
    let mut j = judge(LARGE, SMALL);
    let s = last(
        &mut j,
        &[
            dial(2, 1, at(SMALL_AT), Binding::Connected),
            Event::Msg1 {
                hs: Hs(1),
                bytes: Bytes(100),
                epoch: E1,
                link: LinkId(2),
                from: at(SMALL_SRC),
                binding: Binding::Connected,
                sent: false,
            },
            msg2(2, E1, at(SMALL_AT)),
            Event::Msg2Sent { hs: Hs(1) },
        ],
    );
    assert_eq!(s.reply, Some(Reply::Stored));
    assert_eq!(s.change, None);
    assert_eq!(s.rule, Some(LocalRule::StoredLate));
    assert_eq!(j.settled(), Some((Hs(2), LinkId(1), at(SMALL_AT))));
    assert!(j.legs.is_empty());
}

#[test]
fn a_stored_msg2_sent_with_no_peer_held_installs_the_peer() {
    // FRC-1201 Section 5.8: install once a send of the stored msg2
    // succeeds.
    let mut j = judge(SMALL, LARGE);
    let s = last(
        &mut j,
        &[
            Event::Msg1 {
                hs: Hs(2),
                bytes: Bytes(200),
                epoch: E1,
                link: LinkId(1),
                from: at(LARGE_SRC),
                binding: Binding::Connected,
                sent: false,
            },
            Event::Msg2Sent { hs: Hs(2) },
        ],
    );
    assert_eq!(s.change, Some(Transition::Promote));
    assert_eq!(j.settled(), Some((Hs(2), LinkId(1), at(LARGE_SRC))));
}

#[test]
fn a_dial_on_the_peers_aged_link_completing_while_held_is_left_open() {
    // The model's aged-link rule: undecided, so the model answers open and
    // changes nothing.
    let mut j = judge(LARGE, SMALL);
    let s = last(
        &mut j,
        &[
            msg1(1, 100, E1, 1, at(SMALL_SRC), Binding::Connectionless),
            frame(1, at(SMALL_SRC)),
            wait(30_000),
            dial(2, 2, at(SMALL_SRC), Binding::Connectionless),
            msg2(2, E1, at(SMALL_SRC)),
        ],
    );
    assert!(s.open);
    assert_eq!(s.rule, Some(LocalRule::AgedLink));
    assert_eq!(s.change, None);
    assert_eq!(j.settled(), Some((Hs(1), LinkId(1), at(SMALL_SRC))));
}

/// A restart crossing this node's own dial (FRC-1201 Section 5.6, "A
/// restart that crosses this node's own dial"): the peer held from its
/// msg1 on a connection and heard; 20 s on, its restart msg1 at `E2` from
/// `at(8)` answered into a restart candidate, its msg2 sent if `sent`; then
/// this node's own dial to `at(5)`, whose msg2 carries `epoch`.
fn restart_crossing(sent: bool, epoch: Epoch) -> Vec<Event> {
    alloc::vec![
        msg1(10, 100, E1, 1, at(9), Binding::Connected),
        frame(10, at(9)),
        wait(20_000),
        Event::Msg1 {
            hs: Hs(11),
            bytes: Bytes(110),
            epoch: E2,
            link: LinkId(2),
            from: at(8),
            binding: Binding::Connected,
            sent,
        },
        dial(1, 3, at(5), Binding::Connected),
        msg2(1, epoch, at(5)),
    ]
}

#[test]
fn a_restart_that_crosses_the_larger_nodes_dial_installs_the_candidate_at_the_msg2() {
    // FRC-1201 Section 5.6: the larger node discards its own handshake and
    // its link, and installs the candidate at the msg2, without waiting for
    // a frame under it; the restart is accepted then.
    let mut j = judge(LARGE, SMALL);
    let s = last(&mut j, &restart_crossing(true, E2));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(s.closes, alloc::vec![at(5)], "the dial's link");
    assert_eq!(j.settled(), Some((Hs(11), LinkId(2), at(8))));
    assert!(j.redial.is_none());
    assert_eq!(j.stamp, Some(20_000), "accepted at the msg2");
}

#[test]
fn a_restart_that_crosses_the_smaller_nodes_dial_is_replaced_by_the_dial_and_its_frame_changes_nothing()
 {
    // FRC-1201 Section 5.6: the smaller node keeps its own dial, replaces
    // the peering by it as a restart (Section 5.5), and never installs the
    // candidate, which it discards at the first frame under it.
    let mut j = judge(SMALL, LARGE);
    let s = last(&mut j, &restart_crossing(true, E2));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(1), LinkId(3), at(5))));
    let f = j.step(frame(11, at(8)));
    assert_eq!(f.change, None);
    assert_eq!(f.closes, alloc::vec![at(8)], "the candidate's link");
    assert!(j.redial.is_none());
    assert_eq!(j.settled(), Some((Hs(1), LinkId(3), at(5))));
}

#[test]
fn a_restart_candidate_at_another_epoch_or_unsent_takes_no_part_at_the_msg2() {
    // FRC-1201 Section 5.6, and Section 5.5's bullet on an initial msg2: a
    // candidate at an epoch other than the msg2's, or one whose msg2 was
    // not sent, takes no part, and the msg2 is a restart, even at the
    // larger node.
    for (sent, epoch) in [(true, Epoch(3)), (false, E2)] {
        let mut j = judge(LARGE, SMALL);
        let s = last(&mut j, &restart_crossing(sent, epoch));
        assert_eq!(s.change, Some(Transition::Replace), "sent {sent}");
        assert!(s.closes.is_empty(), "sent {sent}: {:?}", s.closes);
        assert_eq!(j.settled(), Some((Hs(1), LinkId(3), at(5))));
        assert!(
            j.redial.is_some_and(|r| r.leg.hs == Hs(11) && !r.yields),
            "sent {sent}: the candidate is left as it was"
        );
    }
}

/// The smaller node holds the larger from its msg1 at `at(12)` and hears
/// it; 31 s on, past the rekey floors, `then` runs, and the smaller node's
/// own dial to `at(2)` completes: the tie-break moves it there.
fn moved_after(then: &[Event]) -> (Judge, Step) {
    let mut j = judge(SMALL, LARGE);
    j.run(&[
        msg1(10, 100, E1, 1, at(12), Binding::Connectionless),
        frame(10, at(12)),
        wait(31_000),
    ]);
    j.run(then);
    j.step(dial(1, 2, at(2), Binding::Connectionless));
    let s = j.step(msg2(1, E1, at(2)));
    (j, s)
}

#[test]
fn a_move_discards_the_pending_session_the_peers_rekey_armed_on_the_left_link() {
    // FRC-1201 Section 5.6: the node that moves discards the inbound
    // session with any pending session it holds for that link (Section
    // 7.2), so a frame under that pending session changes nothing.
    let (mut j, s) = moved_after(&[msg1(11, 110, E1, 1, at(12), Binding::Connectionless)]);
    assert_eq!(s.change, Some(Transition::Move));
    assert_eq!(s.rule, None, "an FRC rule");
    assert_eq!(j.peering.as_ref().and_then(|p| p.pending), None);
    let f = j.step(frame(11, at(12)));
    assert_eq!(f.change, None);
    assert_eq!(j.settled(), Some((Hs(1), LinkId(2), at(2))));
}

#[test]
fn a_move_drops_this_nodes_own_rekey_attempt_so_its_msg2_later_cuts_nothing_over() {
    // FRC-1201 Section 7.2: an attempt that still awaits its msg2 is
    // discarded with the session it was made on, as when the node moves
    // the peer in a cross-connection (Section 5.6).
    let (mut j, s) = moved_after(&[Event::RekeyStart { hs: Hs(20) }]);
    assert_eq!(s.change, Some(Transition::Move));
    assert_eq!(s.rule, None, "an FRC rule");
    assert_eq!(j.rekey, None);
    let late = j.step(Event::RekeyMsg2 {
        hs: Hs(20),
        epoch: E1,
    });
    assert_eq!(late, Step::default());
    assert_eq!(j.step(Event::RekeyCutover).change, None);
    assert_eq!(j.settled(), Some((Hs(1), LinkId(2), at(2))));
}

/// The larger node holds the smaller on a link it dialed to `at(1)`, on
/// `binding`; 31 s on, past the rekey floors, `then` runs, and the larger
/// node's own later dial to `at(5)` completes.
fn dialed_then(binding: Binding, then: &[Event]) -> (Judge, Step) {
    let mut j = judge(LARGE, SMALL);
    j.run(&[
        dial(1, 1, at(SMALL_AT), binding),
        msg2(1, E1, at(SMALL_AT)),
        wait(31_000),
    ]);
    j.run(then);
    j.step(dial(2, 3, at(5), binding));
    let s = j.step(msg2(2, E1, at(5)));
    (j, s)
}

/// An address on a second transport.
fn other(port: u16) -> Addr {
    Addr {
        transport: 2,
        at: port,
    }
}

#[test]
fn after_an_adoption_the_held_link_is_no_longer_one_this_node_dialed_and_the_ordering_decides() {
    // FRC-1201 Section 5.6, "A held link this node dialed": the held link
    // stops counting as one this node dialed once this node has moved the
    // held peering onto a redial's session on it (Section 5.7), so the
    // larger node keeps its inbound handshake at its later dial.
    let (j, s) = dialed_then(
        Binding::Connectionless,
        &[
            msg1(11, 110, E1, 11, other(8), Binding::Connected),
            frame(11, at(SMALL_AT)),
        ],
    );
    assert_eq!(s.change, Some(Transition::Keep));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(1), at(SMALL_AT))));
}

#[test]
fn after_a_rekey_answered_on_the_peers_new_connection_the_ordering_decides_the_later_dial() {
    // FRC-1201 Section 5.6: the held link stops counting as one this node
    // dialed when a frame has cut over, at this node as responder, a rekey
    // whose msg2 went out on the connection the peer's msg1 arrived on
    // because the link's own connection had closed (Section 5.7, rule
    // 4.1). The frame from the new address on the link's transport moves
    // the peer there (Section 6.4).
    let (j, s) = dialed_then(
        Binding::Connected,
        &[
            Event::Close { at: at(SMALL_AT) },
            msg1(11, 110, E1, 2, at(7), Binding::Connected),
            frame(11, at(7)),
        ],
    );
    assert_eq!(s.change, Some(Transition::Keep));
    assert_eq!(s.closes, alloc::vec![at(5)], "the given-up dial's link");
    assert_eq!(j.settled(), Some((Hs(11), LinkId(1), at(7))));
}

#[test]
fn a_rekey_answered_from_another_transport_leaves_the_link_one_this_node_dialed() {
    // FRC-1201 Section 5.6: a rekey the peer starts otherwise leaves the
    // link one this node dialed; an answer on the arrival connection is
    // allowed only on the link's transport (Section 5.7), so the larger
    // node still moves onto its later dial.
    let (_, s) = dialed_then(
        Binding::Connected,
        &[
            Event::Close { at: at(SMALL_AT) },
            msg1(11, 110, E1, 2, other(7), Binding::Connected),
            frame(11, other(7)),
        ],
    );
    assert_eq!(s.change, Some(Transition::Move));
}

#[test]
fn a_rekey_answered_on_the_link_leaves_the_link_one_this_node_dialed() {
    // FRC-1201 Section 5.6: a rekey the peer starts on the link leaves the
    // link one this node dialed.
    let (_, s) = dialed_then(
        Binding::Connectionless,
        &[
            msg1(11, 110, E1, 1, at(SMALL_AT), Binding::Connectionless),
            frame(11, at(SMALL_AT)),
        ],
    );
    assert_eq!(s.change, Some(Transition::Move));
}

/// The peer's redial: a fresh msg1 of handshake 11 on a connection from
/// `at(13)`.
fn crossing_redial() -> Event {
    msg1(11, 110, E1, 4, at(13), Binding::Connected)
}

/// The smaller node holds the larger from its msg1 on a connection from
/// `at(12)` and hears it; its own dial to `at(2)` is opened, `before` runs,
/// and the dial's msg2 moves the peer onto it by the tie-break.
fn smaller_moved(before: &[Event]) -> Judge {
    let mut j = judge(SMALL, LARGE);
    j.run(&[
        msg1(10, 100, E1, 1, at(12), Binding::Connected),
        frame(10, at(12)),
        wait(1_000),
        dial(1, 2, at(2), Binding::Connected),
    ]);
    j.run(before);
    let s = j.step(msg2(1, E1, at(2)));
    assert_eq!(s.change, Some(Transition::Move), "precondition: the move");
    j
}

#[test]
fn a_redial_held_at_the_smaller_nodes_move_crosses_its_dial_and_its_frame_changes_nothing() {
    // FRC-1201 Section 5.6, "A redial that crosses this node's own dial":
    // a candidate held at the move crosses the dial, and at its first frame
    // the smaller node keeps its own dial and discards the candidate,
    // tearing its link down as a losing handshake's.
    let mut j = smaller_moved(&[crossing_redial()]);
    let s = j.step(frame(11, at(13)));
    assert_eq!(s.change, None);
    assert_eq!(s.closes, alloc::vec![at(13)], "the candidate's link");
    assert!(j.redial.is_none());
    assert_eq!(j.settled(), Some((Hs(1), LinkId(2), at(2))));
}

#[test]
fn a_redial_held_at_the_larger_nodes_move_crosses_its_dial_and_its_frame_installs_it() {
    // FRC-1201 Section 5.6: the larger node installs a crossing candidate
    // as Section 5.7 states. It moves only off a link it dialed.
    let mut j = judge(LARGE, SMALL);
    j.run(&[
        dial(1, 1, at(SMALL_AT), Binding::Connected),
        msg2(1, E1, at(SMALL_AT)),
        wait(2_000),
        dial(2, 3, at(5), Binding::Connected),
        crossing_redial(),
    ]);
    let moved = j.step(msg2(2, E1, at(5)));
    assert_eq!(
        moved.change,
        Some(Transition::Move),
        "precondition: the move"
    );
    let s = j.step(frame(11, at(13)));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(4), at(13))));
}

#[test]
fn a_redial_answered_inside_the_window_after_the_smaller_nodes_move_crosses_its_dial() {
    // FRC-1201 Section 5.6: answered after the move, while the peer is
    // still held on the dial, no frame from it has authenticated and less
    // than the handshake timeout has passed, the candidate crosses.
    let mut j = smaller_moved(&[]);
    j.run(&[wait(29_999), crossing_redial()]);
    let s = j.step(frame(11, at(13)));
    assert_eq!(s.change, None);
    assert_eq!(s.closes, alloc::vec![at(13)]);
    assert_eq!(j.settled(), Some((Hs(1), LinkId(2), at(2))));
}

#[test]
fn a_redial_answered_after_this_nodes_own_rekey_cut_over_on_the_moved_to_dial_still_crosses_it() {
    // FRC-1201 Section 5.6: the window holds while the peer is still held
    // on the dial, and a rekey runs on the existing link (Section 7.2, "not
    // a new link"), so this node's own rekey cut over at its check, with no
    // frame from the peer, leaves a later redial crossing the dial.
    let mut j = smaller_moved(&[]);
    j.run(&[
        wait(1_000),
        Event::RekeyStart { hs: Hs(20) },
        Event::RekeyMsg2 {
            hs: Hs(20),
            epoch: E1,
        },
    ]);
    let cut = j.step(Event::RekeyCutover);
    assert_eq!(
        cut.change,
        Some(Transition::RekeyCutover),
        "precondition: the cutover"
    );
    j.run(&[wait(1_000), crossing_redial()]);
    let s = j.step(frame(11, at(13)));
    assert_eq!(s.change, None);
    assert_eq!(s.closes, alloc::vec![at(13)], "the candidate's link");
    assert_eq!(j.settled(), Some((Hs(20), LinkId(2), at(2))));
}

#[test]
fn a_redial_answered_after_a_frame_under_the_moved_to_session_is_installed_at_its_frame() {
    // FRC-1201 Section 5.6: a frame from the peer under the moved-to session
    // ends the window, so a later redial crosses nothing.
    let mut j = smaller_moved(&[]);
    j.run(&[wait(500), frame(1, at(2)), wait(500), crossing_redial()]);
    let s = j.step(frame(11, at(13)));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(4), at(13))));
}

#[test]
fn a_redial_answered_at_the_handshake_timeout_after_the_move_is_installed_at_its_frame() {
    // FRC-1201 Section 5.6: the window is less than `HANDSHAKE_TIMEOUT`.
    let mut j = smaller_moved(&[]);
    j.run(&[wait(30_000), crossing_redial()]);
    let s = j.step(frame(11, at(13)));
    assert_eq!(s.change, Some(Transition::Replace));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(4), at(13))));
}

#[test]
fn a_redial_held_at_the_smaller_nodes_move_is_installed_at_its_frame_once_the_peer_is_lost() {
    // FRC-1201 Section 5.7: if the held peer is lost meanwhile, the
    // candidate replaces nothing and is installed as a new peer at its first
    // frame. The dial it crossed (Section 5.6) went with the peer, so the
    // smaller node has no dial left to keep.
    let mut j = smaller_moved(&[crossing_redial()]);
    assert_eq!(j.step(Event::Lost).change, Some(Transition::Remove));
    let s = j.step(frame(11, at(13)));
    assert_eq!(s.change, Some(Transition::Promote));
    assert!(s.closes.is_empty());
    assert!(j.redial.is_none());
    assert_eq!(j.settled(), Some((Hs(11), LinkId(4), at(13))));
}

#[test]
fn a_redial_held_at_the_smaller_nodes_move_no_longer_crosses_once_a_replacement_leaves_the_dial() {
    // FRC-1201 Section 5.6: a candidate crosses a dial this node moved the
    // peer onto. A rule 3.3 replacement (Section 5.7) leaves that dial, so
    // the smaller node has no dial left to keep at the candidate's frame.
    // The candidate stays held across the replacement (Section 5.7).
    let mut j = smaller_moved(&[crossing_redial()]);
    let s = last(
        &mut j,
        &[
            wait(15_000),
            msg1(12, 120, E1, 5, at(2), Binding::Connected),
        ],
    );
    assert_eq!(
        s.change,
        Some(Transition::Replace),
        "precondition: rule 3.3"
    );
    assert_eq!(
        j.redial.map(|r| (r.leg.hs, r.yields)),
        Some((Hs(11), false))
    );
    assert_eq!(j.moved, None);
}

#[test]
fn a_redial_held_at_the_smaller_nodes_move_no_longer_crosses_once_its_own_msg2_restarts_the_peer() {
    // FRC-1201 Section 5.6: a restart found at this node's own msg2 replaces
    // the peering by that dial (Section 5.5), leaving the dial the candidate
    // crossed. The candidate, a redial's, stays held across the restart
    // (Section 5.7).
    let mut j = smaller_moved(&[crossing_redial()]);
    let s = last(
        &mut j,
        &[dial(3, 6, at(3), Binding::Connected), msg2(3, E2, at(3))],
    );
    assert_eq!(
        s.change,
        Some(Transition::Replace),
        "precondition: the restart"
    );
    assert_eq!(
        j.redial.map(|r| (r.leg.hs, r.yields)),
        Some((Hs(11), false))
    );
    assert_eq!(j.moved, None);
}
