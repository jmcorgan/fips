//! Where the peer is: FRC-1201 Section 6.4 ("The peer's address"), which
//! the multipath v1 draft extends: the peer's current address follows the
//! path bundle of its link, as the node holds it (the README's "Where the
//! peer is"). A node with no bundle models the v0.5.3 release.

use super::*;
use crate::proto::settle::model::judge::Transition;

#[test]
fn a_switch_of_the_active_path_moves_the_peer_there_and_is_no_transition() {
    // The bundle switched the link's active path from the setup address to
    // a second one; this node's frames to the peer go there now.
    let mut j = responder(LARGE, SMALL);
    let s = j.step(Event::Switch { to: at(7) });
    assert_eq!(s, Step::default(), "a switch changes no session or link");
    assert_eq!(
        j.settled().map(|(_, _, current)| current),
        Some(at(7)),
        "the peer is at the new active path"
    );
    let f = j.step(frame(10, at(7)));
    assert_eq!(
        f.change, None,
        "a frame from the active path the peer was switched to moves nothing"
    );
}

#[test]
fn a_switch_with_no_peer_held_changes_nothing() {
    let mut j = judge(LARGE, SMALL);
    let s = j.step(Event::Switch { to: at(7) });
    assert_eq!(s, Step::default());
    assert_eq!(j.settled(), None, "no peer is held");
}

#[test]
fn a_frame_from_a_new_address_on_the_one_paths_transport_roams_the_peer() {
    // A bundle of one path roams it inside its transport at an authentic
    // frame from a new address there (multipath v1 draft, Section 5.3).
    let mut j = responder(LARGE, SMALL);
    let f = j.step(frame(10, at(8)));
    assert_eq!(f.change, Some(Transition::Roam), "the one path roamed");
    assert_eq!(j.settled().map(|(_, _, current)| current), Some(at(8)));
}

#[test]
fn a_frame_from_another_transport_moves_nothing_at_one_path() {
    // The bundle's one path is on transport 1; a frame from transport 2
    // moves no address.
    let mut j = responder(LARGE, SMALL);
    let other = Addr {
        transport: 2,
        at: 9,
    };
    let f = j.step(frame(10, other));
    assert_eq!(f.change, None, "a frame from another transport is no roam");
    assert_eq!(
        j.settled().map(|(_, _, current)| current),
        Some(at(9)),
        "the peer stays at its one path"
    );
}

/// A frame under handshake 10 from `from`, on a link whose bundle held
/// `paths` paths, a path message if `message`.
fn told(from: Addr, paths: u8, message: bool) -> Event {
    Event::Frame {
        hs: Hs(10),
        from,
        paths,
        message,
    }
}

#[test]
fn a_frame_from_a_new_address_moves_nothing_while_the_link_holds_several_paths() {
    // With more than one path no frame moves an address (multipath v1
    // draft, Section 5.3).
    let mut j = responder(LARGE, SMALL);
    let f = j.step(told(at(8), 2, false));
    assert_eq!(f.change, None, "a frame is no roam at several paths");
    assert_eq!(
        j.settled().map(|(_, _, current)| current),
        Some(at(9)),
        "the peer stays at the active path"
    );
    let back = j.step(told(at(8), 1, false));
    assert_eq!(
        back.change,
        Some(Transition::Roam),
        "down to one path again, a frame roams it"
    );
}

#[test]
fn a_path_message_from_a_new_address_moves_nothing_on_a_link_that_runs_multipath() {
    // A path message on a link that runs multipath moves no address by the
    // frame rule, even at one path (multipath v1 draft, Section 5.3).
    let mut j = responder(LARGE, SMALL);
    let f = j.step(told(at(8), 1, true));
    assert_eq!(f.change, None, "a path message is no roam");
    assert_eq!(
        j.settled().map(|(_, _, current)| current),
        Some(at(9)),
        "the peer stays at its one path"
    );
}

#[test]
fn a_follow_of_the_path_the_peer_is_at_moves_the_peer_and_is_no_transition() {
    // The link holds two paths; a NAT rebinds the peer's address of the
    // active path, and the bundle follows a path message from there.
    let mut j = responder(LARGE, SMALL);
    let f = j.step(told(at(8), 2, true));
    assert_eq!(f.change, None, "the frame alone moves nothing");
    let s = j.step(Event::Follow {
        from: at(9),
        to: at(8),
    });
    assert_eq!(s, Step::default(), "a follow changes no session or link");
    assert_eq!(
        j.settled().map(|(_, _, current)| current),
        Some(at(8)),
        "the peer moved with the path it was at"
    );
}

#[test]
fn a_follow_of_another_path_leaves_the_peer() {
    // The bundle followed its second path to a new address; the peer stays
    // at the active path.
    let mut j = responder(LARGE, SMALL);
    let s = j.step(Event::Follow {
        from: at(7),
        to: at(8),
    });
    assert_eq!(s, Step::default());
    assert_eq!(
        j.settled().map(|(_, _, current)| current),
        Some(at(9)),
        "the peer stays at the active path"
    );
}

#[test]
fn a_frame_at_a_node_with_no_bundle_roams_the_peer_from_any_transport() {
    // The deployed release has no path bundle: its address rule moves the
    // peer to every authentic frame's source, on any transport.
    let mut j = responder(LARGE, SMALL);
    let other = Addr {
        transport: 2,
        at: 9,
    };
    let f = j.step(told(other, 0, false));
    assert_eq!(
        f.change,
        Some(Transition::Roam),
        "the frame roamed the peer"
    );
    assert_eq!(j.settled().map(|(_, _, current)| current), Some(other));
}

/// The peer's rekey answered on the link at 30 s, then its first frame
/// under the new session, from `from`, on a link whose bundle held `paths`
/// paths.
fn cut_from(from: Addr, paths: u8) -> (Judge, Step) {
    let mut j = responder(LARGE, SMALL);
    j.run(&[
        wait(30_000),
        msg1(11, 110, E1, 1, at(9), Binding::Connectionless),
    ]);
    let s = j.step(Event::Frame {
        hs: Hs(11),
        from,
        paths,
        message: false,
    });
    (j, s)
}

#[test]
fn a_frame_that_cuts_a_rekey_over_from_a_new_address_on_the_links_transport_moves_the_peer() {
    // FRC-1201 Section 6.4: the most recent authenticated frame on the
    // transport of the peer's link sets its address, under any of its
    // sessions, the one that cuts a rekey over included. The step reports
    // the cutover.
    let (j, s) = cut_from(at(7), 1);
    assert_eq!(s.change, Some(Transition::RekeyCutover));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(1), at(7))));
}

#[test]
fn a_frame_that_cuts_a_rekey_over_from_another_transport_leaves_the_address() {
    // FRC-1201 Section 6.4: a frame that arrived on another transport
    // moves no address.
    let other = Addr {
        transport: 2,
        at: 7,
    };
    let (j, s) = cut_from(other, 1);
    assert_eq!(s.change, Some(Transition::RekeyCutover));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(1), at(9))));
}

#[test]
fn a_frame_that_cuts_a_rekey_over_on_a_link_of_several_paths_leaves_the_address() {
    // With more than one path no frame moves an address (multipath v1
    // draft, Section 5.3).
    let (j, s) = cut_from(at(7), 2);
    assert_eq!(s.change, Some(Transition::RekeyCutover));
    assert_eq!(j.settled(), Some((Hs(11), LinkId(1), at(9))));
}

#[test]
fn a_frame_under_the_previous_session_from_a_new_address_on_the_links_transport_moves_the_peer() {
    // FRC-1201 Section 6.4: a frame under any of the peer's sessions sets
    // its address, the previous session's while the drain holds it
    // (Section 7.5). It neither cuts over nor ends the drain.
    let mut j = responder(LARGE, SMALL);
    j.run(&[
        wait(31_000),
        Event::RekeyStart { hs: Hs(20) },
        Event::RekeyMsg2 {
            hs: Hs(20),
            epoch: E1,
        },
        Event::RekeyCutover,
    ]);
    let f = j.step(frame(10, at(7)));
    assert_eq!(f.change, Some(Transition::Roam));
    assert_eq!(j.settled(), Some((Hs(20), LinkId(1), at(7))));
    assert_eq!(j.peering.as_ref().and_then(|p| p.previous), Some(Hs(10)));
}
