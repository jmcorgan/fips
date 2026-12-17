//! The known shapes the model's convergence with itself exempts, each
//! shown once on the schedule that found it.
//!
//! Each test here is an observation, not a pin: it passes when the shape
//! is still there. It replays the schedule with the model at both ends,
//! heals, and asserts that the world saw the shape and that the two ends
//! split; then it replays the same schedule with the model of `master` at
//! both ends and asserts that they do not split, which is where the FRC's
//! rules and the current node differ. A further test shows that each
//! start's own script shows only the shape that start carries by design,
//! with the model and with joint nodes, so an exemption is spent on its
//! shape alone, and another that the two pinned shapes, the late second
//! dial and the dial on the aged link, show in the models of the current
//! and the deployed node.
//!
//! - [`Shape::StaleFrame`]: a counterexample to the late-dial local
//!   rule, as the model encodes it. The responder replaces the first
//!   session at the second msg1 after sending a frame under the first; the
//!   dialer moves to its later dial and keeps the first as its fallback;
//!   the responder's earlier frame then moves the dialer back to the
//!   session the responder dropped. The comparison of the two candidate
//!   late-dial rules decides whether the rule is built.
//! - [`Shape::OldLife`]: once an observation against FRC-1201, a msg1 from
//!   the peer's previous life accepted as a restart past the unheard floor,
//!   reached by a delay longer than the world allows (with the bound lifted
//!   for one world) and by replay. The model now holds a restart as a leg
//!   beside the peering until a frame under it, which a previous life never
//!   sends, so the two schedules that showed it show neither the shape nor
//!   a split: those two tests assert its absence.
//! - [`Shape::RekeyInstall`]: a restarted node installed from the peer's
//!   rekey msg1, which FRC-1201 Section 5.5 has the peer complete as a
//!   restart revealed in its rekey msg2. The schedule that found it once
//!   showed the pair parted by the restarted node's late crossing dial,
//!   while the peer waited for its check to cut over; the peer now cuts
//!   over at the restarted node's first frame under the new session
//!   (Section 7.4), so the schedule shows the shape and no split.
//! - [`Shape::LaterDialFirst`] and [`Shape::DialAsRekey`]: the late second
//!   dial answered in the other order and the dial on the peer's aged
//!   link, two accepted behaviours (a split the link-dead timer and the
//!   redial end, and a pending the peer's next rekey displaces), which no
//!   exemption spares ([`Shape::pinned`]).

use alloc::string::String;
use alloc::vec::Vec;

use super::explore::{Act, apply};
use super::joint::off;
use super::legacy::maint::maint;
use super::legacy::master::master;
use super::oracle::{Oracle, every_step, heal, healed};
use super::starts::{Maker, Start, model, starts};
use super::world::{Shape, World};

/// Start `number`'s variant named with `name`, with nodes made by `mk`,
/// after `path` and a heal; `unbounded` lifts the delivery bound.
fn after(number: u8, name: &str, mk: Maker, path: &[Act], unbounded: bool) -> World {
    let st = starts()
        .into_iter()
        .find(|s| s.number == number && s.name.contains(name))
        .expect("the start exists");
    let mut w = (st.build)(mk);
    w.net.unbounded = unbounded;
    for &a in path {
        apply(&mut w, a);
    }
    heal(&mut w);
    w
}

/// The splits a healed world shows.
fn splits(w: &World) -> Vec<String> {
    every_step(w)
        .into_iter()
        .chain(healed(w))
        .filter(|b| b.oracle == Oracle::OneSession && b.what.starts_with("split:"))
        .map(|b| b.what)
        .collect()
}

/// Asserts that `path` shows `shape` and a split with the model at both
/// ends, and no split with the model of `master`.
fn observe(number: u8, name: &str, path: &[Act], unbounded: bool, shape: Shape) {
    let w = after(number, name, model, path, unbounded);
    assert_eq!(
        w.kinds(),
        [shape],
        "start {number} {name}: the model shows the shape"
    );
    assert!(
        !splits(&w).is_empty(),
        "start {number} {name}: the model splits"
    );
    let w = after(number, name, master, path, unbounded);
    assert!(
        splits(&w).is_empty(),
        "start {number} {name}: the model of master converges: {:?}",
        splits(&w)
    );
}

#[test]
fn a_stale_frame_moves_a_late_dialer_back_onto_the_session_its_peer_dropped() {
    let path = [Act::Frame(1), Act::Deliver(4), Act::Deliver(6)];
    for name in ["larger dialer", "smaller dialer"] {
        observe(5, name, &path, false, Shape::StaleFrame);
    }
}

/// Asserts that `path` shows neither `shape` nor a split with the model at
/// both ends.
fn unobserved(number: u8, name: &str, path: &[Act], unbounded: bool, shape: Shape) {
    let w = after(number, name, model, path, unbounded);
    assert!(
        !w.kinds().contains(&shape),
        "defect: start {number} {name}: the model still shows {shape:?}: {:?}",
        w.kinds()
    );
    assert!(
        splits(&w).is_empty(),
        "defect: start {number} {name}: the model splits: {:?}",
        splits(&w)
    );
}

#[test]
fn a_late_msg1_from_the_peers_previous_life_is_held_as_a_leg_and_parts_nothing() {
    let path = [
        Act::Deliver(0),
        Act::Advance,
        Act::Restart(0),
        Act::Deliver(4),
        Act::Advance,
    ];
    unobserved(8, "restart", &path, true, Shape::OldLife);
}

#[test]
fn a_replayed_msg1_from_the_peers_previous_life_is_held_as_a_leg_and_parts_nothing() {
    let path = [
        Act::Deliver(0),
        Act::Advance,
        Act::Restart(0),
        Act::Deliver(4),
        Act::Advance,
        Act::Replay(0),
    ];
    unobserved(13, "spray", &path, false, Shape::OldLife);
}

#[test]
fn observed_a_restarted_node_installed_from_the_peers_rekey_and_its_late_crossing_dial_keep_one_session()
 {
    let path = [
        Act::Deliver(15),
        Act::Deliver(16),
        Act::Restart(0),
        Act::Rekey(1, 0),
    ];
    let w = after(9, "drain", model, &path, false);
    assert_eq!(
        w.kinds(),
        [Shape::RekeyInstall],
        "start 9 drain: the model shows the shape"
    );
    assert!(
        splits(&w).is_empty(),
        "start 9 drain: the model, cut over at the restarted node's frame, converges: {:?}",
        splits(&w)
    );
    let w = after(9, "drain", master, &path, false);
    assert!(
        splits(&w).is_empty(),
        "start 9 drain: the model of master converges: {:?}",
        splits(&w)
    );
}

/// The shapes start `st`'s own script shows, healed, with nodes made by
/// `mk`.
fn scripted(st: &Start, mk: Maker) -> Vec<Shape> {
    let mut w = (st.build)(mk);
    (st.script)(&mut w);
    heal(&mut w);
    w.kinds()
}

/// The shape a start carries by design: the late second dial answered in
/// the other order, and the dial on the peer's aged link. With the model at
/// both ends (`model`), a crossing during a rekey also shows a stale frame:
/// the crossing msg1 reaches the responder off its link and is answered as
/// a redial, so the responder keeps sending under the session it holds,
/// and the dialer, which moved onto its own dial and kept that session as
/// its fallback (`LocalRule::LateSecondDial`), moves back onto it at the
/// first such frame; the redial is then never proven. The two ends settle
/// on the session they began with, and joint nodes, which keep no
/// fallback, show nothing.
fn carried(number: u8, model: bool) -> Vec<Shape> {
    match number {
        6 => alloc::vec![Shape::LaterDialFirst],
        7 => alloc::vec![Shape::DialAsRekey],
        9 if model => alloc::vec![Shape::StaleFrame],
        _ => Vec::new(),
    }
}

#[test]
fn each_starts_own_script_shows_only_the_shape_it_carries() {
    for st in starts().into_iter().filter(|s| s.number != 12) {
        assert_eq!(
            scripted(&st, st.maker),
            carried(st.number, true),
            "{}: its script's shapes",
            st.name
        );
        assert_eq!(
            scripted(&st, off),
            carried(st.number, false),
            "{}: its script's shapes on joint nodes",
            st.name
        );
    }
}

#[test]
fn the_late_second_dial_and_the_dial_on_the_aged_link_show_their_shapes_in_the_current_and_deployed_node()
 {
    // The late second dial (both dialer orders) and the dial on the aged
    // link, each on its start's own script with the model of `master` at
    // both ends; the late dial also with the model of `maint`, whose
    // smaller dialer swaps onto its earlier dial as `master` does.
    for st in starts().into_iter().filter(|s| matches!(s.number, 6 | 7)) {
        assert_eq!(
            scripted(&st, master),
            carried(st.number, false),
            "{} with master",
            st.name
        );
    }
    let smaller = starts()
        .into_iter()
        .find(|s| s.number == 6 && s.name.contains("smaller dialer"))
        .expect("the start exists");
    assert_eq!(
        scripted(&smaller, maint),
        [Shape::LaterDialFirst],
        "{} with maint",
        smaller.name
    );
}
