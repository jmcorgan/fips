//! Scripted schedules of the settlement core in the world, on joint nodes
//! with multipath off: the late second dial answered in the other order and
//! the dial on the peer's aged link, each tested as the accepted behaviour
//! it is and each beside a control; and one schedule per earlier
//! settlement defect the core can see, each reaching the state the defect
//! broke and asserting it holds (the defect's shape is a switch that turns
//! the schedule red).
//!
//! - A late second dial answered in the other order: the dialer reads its
//!   second dial's msg2 first and then moves onto the first, which the
//!   responder has replaced, so the two ends split. The split is accepted,
//!   as FRC-1201 Section 5.6 accepts it ("Late orderings that leave two
//!   sessions", ordering 1): neither end hears the other, one end's link-dead timer removes the
//!   peer, and the redial settles both ends on a session of its own. Its
//!   tests bound that recovery by one heal and show the timer and the
//!   redial did it (`TimerNever` turns them red). Its control is the same
//!   dials answered in order, which settle at once.
//! - A dial on the peer's aged link: the larger node dials again while the
//!   smaller node holds it on a link old enough to rekey, so the smaller
//!   node takes the dial for a rekey and arms a pending, which the larger
//!   node never adopts, keeping its inbound session by the tie-break. The
//!   two ends keep one session and no timer ends anything. While the
//!   pending is held the smaller node refuses the larger node's own rekey,
//!   and once its 120 s hold ends a rekey completes on one new session,
//!   which its test asserts (`FreshDisplaces`, the rekey displacing the
//!   pending, turns it red). Its control dials on a link too young to
//!   rekey, and the larger node's later rekey is answered.

use alloc::vec::Vec;

use super::explore::Act;
use super::joint::off;
use super::oracle::{Oracle, every_step, heal, healed};
use super::starts::{Do, Maker, Start, Want, age, dial, run, second, starts};
use super::world::{Pkt, World};

/// Start `number`'s variant named with `name`.
fn start(number: u8, name: &str) -> Start {
    starts()
        .into_iter()
        .find(|s| s.number == number && s.name.contains(name))
        .expect("the start exists")
}

/// Start `number`'s variant named with `name`, with nodes made by `mk`.
fn built(mk: Maker, number: u8, name: &str) -> World {
    (start(number, name).build)(mk)
}

/// Start `number`'s variant named with `name` with nodes made by `mk`, after
/// its own script and a heal.
fn scripted(mk: Maker, number: u8, name: &str) -> World {
    let st = start(number, name);
    let mut w = (st.build)(mk);
    let _ = (st.script)(&mut w);
    heal(&mut w);
    w
}

/// The splits a healed world shows.
fn splits(w: &World) -> Vec<alloc::string::String> {
    healed(w)
        .into_iter()
        .filter(|b| b.oracle == Oracle::OneSession && b.what.starts_with("split:"))
        .map(|b| b.what)
        .collect()
}

/// The splits joint nodes at multipath off at both ends show after the
/// late second dial of start `number`'s variant named with `name`, for the
/// candidate rules, which a joint node runs as the test chooses.
#[cfg(feature = "slow-tests")]
pub(super) fn late_dial_splits(number: u8, name: &str) -> Vec<alloc::string::String> {
    dial_splits(off, number, name)
}

/// The splits nodes made by `mk` show after the late second dial of start
/// `number`'s variant named with `name`, its preconditions held.
fn dial_splits(mk: Maker, number: u8, name: &str) -> Vec<alloc::string::String> {
    let w = scripted(mk, number, name);
    assert!(
        w.parties[0].held().len() == 1 && w.parties[1].held().len() == 1,
        "precondition: both ends hold the other after the schedule"
    );
    splits(&w)
}

fn one_session_after_a_late_second_dial(number: u8, name: &str) {
    let t = std::time::Instant::now();
    let split = dial_splits(off, number, name);
    std::eprintln!("{name}: {} ms", t.elapsed().as_millis());
    assert!(
        split.is_empty(),
        "defect: {name}: the two ends of a late second dial hold different sessions: {split:?}"
    );
}

#[test]
fn after_a_late_second_dial_answered_in_order_both_ends_hold_one_session_larger_dialer() {
    one_session_after_a_late_second_dial(5, "in order, larger dialer");
}

#[test]
fn after_a_late_second_dial_answered_in_order_both_ends_hold_one_session_smaller_dialer() {
    one_session_after_a_late_second_dial(5, "in order, smaller dialer");
}

/// The text of the one-session clause a split the link-dead timer ended
/// leaves (`oracle::healed`), which records that the timer did it.
const ENDED: &str = "removed here by the link-dead timer";

/// Start 6's variant named with `name`, at joint nodes at multipath off:
/// the late second dial answered in the other order splits the two ends,
/// and within one heal one end's link-dead timer removes the peer that
/// holds it on another session and the redial settles both ends on its
/// own handshake, with nothing else left.
fn one_session_within_a_heal_of_a_late_second_dial(name: &str) {
    let t = std::time::Instant::now();
    let st = start(6, name);
    let mut w = (st.build)(off);
    let _ = (st.script)(&mut w);
    assert!(
        !splits(&w).is_empty() && w.ended.is_empty(),
        "precondition: {name}: the schedule leaves the two ends on different sessions"
    );
    heal(&mut w);
    std::eprintln!("{name}: {} ms", t.elapsed().as_millis());
    let left: Vec<_> = every_step(&w)
        .into_iter()
        .chain(healed(&w))
        .filter(|b| !(b.oracle == Oracle::OneSession && b.what.ends_with(ENDED)))
        .map(|b| (b.oracle, b.node, b.what))
        .collect();
    assert!(
        left.is_empty(),
        "{name}: the pair holds one session within a heal of the split: {left:?}"
    );
    let ends: Vec<_> = (0..2)
        .map(|x| {
            w.parties[x]
                .view()
                .peers
                .iter()
                .find(|p| p.peer == w.ids[1 - x])
                .map(|p| (p.origin, p.cur))
        })
        .collect();
    let ended: Vec<_> = w.ended.iter().flat_map(|(_, _, pair)| *pair).collect();
    assert!(
        !ended.is_empty()
            && ends[0].is_some()
            && ends[0] == ends[1]
            && ends[0].is_some_and(|(origin, _)| !ended.contains(&origin)),
        "{name}: the link-dead timer ended the split and the redial settled both ends on a handshake of its own: {ends:?}, ended {:?}",
        w.ended
    );
}

#[test]
fn after_a_late_second_dial_answered_in_the_other_order_the_link_dead_timer_and_the_redial_settle_one_session_within_a_heal_larger_dialer()
 {
    one_session_within_a_heal_of_a_late_second_dial("second msg2 first, larger dialer");
}

#[test]
fn after_a_late_second_dial_answered_in_the_other_order_the_link_dead_timer_and_the_redial_settle_one_session_within_a_heal_smaller_dialer()
 {
    one_session_within_a_heal_of_a_late_second_dial("second msg2 first, smaller dialer");
}

/// Node 1 (the larger) has dialed node 0 (the smaller) again, at node 0's
/// second address, on the link node 0 dialed; node 0 reads it. On the aged
/// link node 0 answers and node 1 reads the answer. On a young link node 0
/// refuses it, and the link is left to age until node 1 may rekey. Then
/// node 1 starts its own rekey and node 0 reads it. Whether node 0 answered
/// that rekey.
fn rekey_answered_after_a_second_dial(w: &mut World, aged: bool) -> bool {
    rekey_answered_after(w, aged, false)
}

/// Whether node 0 answers node 1's rekey after node 1's dial on the aged
/// link, with joint nodes at multipath off at both ends, for the candidate
/// rules, which a joint node runs as the test chooses; with `frame_first`,
/// node 1's frames sent once it read the dial's answer reach node 0, and
/// 15 s pass, before node 1 starts its rekey.
#[cfg(feature = "slow-tests")]
pub(super) fn aged_rekey_answered(frame_first: bool) -> bool {
    rekey_answered_after(&mut aged_pair(off), true, frame_first)
}

/// Whether node 0, after node 1's dial on the aged link and node 1's frames
/// sent once it read the dial's answer, no longer holds the responder
/// pending the dial left: node 1 moved onto its dial and node 0 adopted the
/// pending at the frame. Joint nodes at multipath off at both ends, for the
/// candidate rules, which a joint node runs as the test chooses.
#[cfg(feature = "slow-tests")]
pub(super) fn aged_pending_adopted() -> bool {
    let mut w = built(off, 7, "aged link");
    run(&mut w, &[Do::Get(0, Want::Msg1, Some(1))]);
    let held = |w: &World| {
        w.parties[0]
            .view()
            .peers
            .first()
            .is_some_and(|p| p.pending.is_some_and(|(_, mine)| !mine))
    };
    assert!(
        held(&w),
        "precondition: node 0 took the dial on the aged link for a rekey and holds its pending"
    );
    run(&mut w, &[Do::Get(1, Want::Msg2, Some(0))]);
    let frames: Vec<u64> = w
        .net
        .flight
        .iter()
        .filter(|f| f.to == 0 && matches!(f.pkt, Pkt::Frame { .. }))
        .map(|f| f.id)
        .collect();
    assert!(
        !frames.is_empty(),
        "precondition: node 1 sent a frame once it read the answer"
    );
    for id in frames {
        run(&mut w, &[Do::Then(Act::Deliver(id))]);
    }
    !held(&w)
}

/// The aged-link start's world with nodes made by `mk`, the pair up on
/// node 0's dial.
fn aged_pair(mk: Maker) -> World {
    let w = built(mk, 7, "aged link");
    assert!(
        w.parties[0].held().len() == 1 && w.parties[1].held().len() == 1,
        "precondition: the pair is up on node 0's dial"
    );
    w
}

fn rekey_answered_after(w: &mut World, aged: bool, frame_first: bool) -> bool {
    run(w, &[Do::Get(0, Want::Msg1, Some(1))]);
    if aged {
        assert!(
            w.parties[0]
                .view()
                .peers
                .first()
                .is_some_and(|p| p.pending.is_some_and(|(_, mine)| !mine)),
            "precondition: node 0 took the dial on the aged link for a rekey and holds its pending"
        );
        run(w, &[Do::Get(1, Want::Msg2, Some(0))]);
        if frame_first {
            let frames: Vec<u64> = w
                .net
                .flight
                .iter()
                .filter(|f| f.to == 0 && matches!(f.pkt, Pkt::Frame { .. }))
                .map(|f| f.id)
                .collect();
            assert!(
                !frames.is_empty(),
                "precondition: node 1 sent a frame once it read the answer"
            );
            for id in frames {
                run(w, &[Do::Then(Act::Deliver(id))]);
            }
            // Past the rekey machine's session age, so a session the
            // frame cut over to may be rekeyed.
            age(w, 15_000);
        }
    } else {
        assert!(
            !w.net
                .flight
                .iter()
                .any(|f| f.to == 1 && matches!(f.pkt, Pkt::Msg2 { .. })),
            "precondition: node 0 refuses the dial on a link too young to rekey"
        );
        age(w, 40_000);
    }
    run(w, &[Do::Then(Act::Rekey(1, 0))]);
    let rekey = w.parties[1]
        .view()
        .peers
        .first()
        .and_then(|p| p.rekey)
        .expect("precondition: node 1's own rekey is in flight");
    run(w, &[Do::Get(0, Want::Msg1, Some(1))]);
    w.net
        .flight
        .iter()
        .any(|f| f.to == 1 && matches!(f.pkt, Pkt::Msg2 { hs, .. } if hs == rekey))
}

#[test]
fn after_a_dial_on_the_peers_aged_link_the_larger_nodes_rekey_is_refused_and_one_completes_once_the_pendings_hold_ends()
 {
    let mut w = aged_pair(off);
    let both = |w: &World| (session(w, 0, 1), session(w, 1, 0));
    let held = |w: &World| {
        w.parties[0]
            .view()
            .peers
            .first()
            .and_then(|p| p.pending)
            .map(|(hs, _)| hs)
    };
    let was = both(&w);
    assert!(
        was.0.is_some() && was.0 == was.1,
        "precondition: the pair is on one session: {was:?}"
    );
    let dialed = w.net.now;
    let answered = rekey_answered_after(&mut w, true, false);
    let stray = held(&w);
    assert!(
        !answered && stray.is_some() && both(&w) == was,
        "defect: node 0 did not refuse node 1's rekey and keep the pending node 1's dial left: answered {answered}, pending {stray:?}, sessions {:?}",
        both(&w)
    );
    // Nothing further is scripted: the nodes' own timers run, a second at a
    // time. The sessions stay as they are while the pending is held, for
    // its 120 s, and a rekey of either end completes within 5 s of its end.
    while held(&w) == stray {
        assert_eq!(
            both(&w),
            was,
            "defect: the pair left its session while node 0 held the stray pending"
        );
        assert!(
            w.net.now < dialed + 121_000,
            "defect: the stray pending outlived its hold"
        );
        age(&mut w, 1_000);
    }
    let ended = w.net.now;
    assert!(
        ended >= dialed + 120_000,
        "defect: the stray pending ended {} ms after the dial, before its hold",
        ended - dialed
    );
    age(&mut w, 5_000);
    let now = both(&w);
    assert!(
        now.0.is_some() && now.0 == now.1 && now.0 != was.0 && held(&w).is_none(),
        "defect: no rekey completed on one session within 5 s of the hold's end: {now:?}, before {was:?}, pending {:?}",
        held(&w)
    );
}

#[test]
fn after_a_dial_on_the_peers_young_link_the_peer_answers_the_larger_nodes_rekey() {
    // The aged-link start's world, with node 1's dial made while the link is
    // younger than the rekey machine's link age.
    let mut w = super::starts::world_of(
        off,
        &[super::starts::A, super::starts::B],
        &[&[(1, super::starts::UDP)], &[]],
    );
    super::starts::dial_home(&mut w, 0, 1, super::starts::UDP);
    super::starts::settle(&mut w);
    age(&mut w, 15_000);
    dial(&mut w, 1, 0, second(0, super::starts::UDP), None);
    assert!(
        rekey_answered_after_a_second_dial(&mut w, false),
        "node 0 answers node 1's rekey"
    );
}

/// Every breach joint nodes at both ends show on start `number`'s variant
/// named with `name`, along its script and once healed.
fn breaches(number: u8, name: &str) -> Vec<alloc::string::String> {
    let mut st = starts()
        .into_iter()
        .find(|s| s.number == number && s.name.contains(name))
        .expect("the start exists");
    st.maker = off;
    super::oracle::scripted(&st)
        .into_iter()
        .map(|b| alloc::format!("{:?} at n{}: {}", b.oracle, b.node, b.what))
        .collect()
}

/// The session node `x` holds node `y` on.
fn session(w: &World, x: usize, y: usize) -> Option<super::super::model::history::Hs> {
    let id = w.ids[y];
    w.parties[x]
        .view()
        .peers
        .iter()
        .find(|p| p.peer == id)
        .map(|p| p.cur)
}

/// The handshake that set up the link node `x` holds node `y` on, and that
/// link's address.
fn link(
    w: &World,
    x: usize,
    y: usize,
) -> Option<(
    super::super::model::history::Hs,
    super::super::model::history::Addr,
)> {
    let id = w.ids[y];
    w.parties[x]
        .view()
        .peers
        .iter()
        .find(|p| p.peer == id)
        .map(|p| (p.link, p.at))
}

/// Two nodes on one connection-oriented transport, node 0 dialing node 1,
/// settled.
fn stream_pair() -> World {
    let mut w = super::starts::world_of(
        off,
        &[super::starts::A, super::starts::B],
        &[&[(1, super::starts::TCP)], &[]],
    );
    super::starts::dial_home(&mut w, 0, 1, super::starts::TCP);
    super::starts::settle(&mut w);
    w
}

#[test]
fn a_removed_peers_link_leaves_no_entry_in_the_address_index() {
    // A connection-oriented pair, then the connection fails at node 0: the
    // link is retired and its address must leave the index with it.
    let mut w = stream_pair();
    assert!(
        session(&w, 1, 0).is_some(),
        "node 1 holds node 0 before the failure"
    );
    let c = w.net.conns[0].id;
    w.fail(c, 0);
    super::starts::settle(&mut w);
    let wrong: Vec<_> = super::oracle::every_step(&w)
        .into_iter()
        .filter(|b| b.oracle == Oracle::MapsAgree)
        .collect();
    assert!(wrong.is_empty(), "{wrong:?}");
}

#[test]
fn a_crossing_over_two_transports_settles_on_one_session() {
    let found = breaches(2, "two transports");
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn a_crossing_moves_the_smaller_node_with_a_reset_and_keeps_the_maps() {
    let found = breaches(1, "connectionless");
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn a_stored_answer_whose_send_failed_installs_at_the_resend() {
    let found = breaches(10, "stored msg2");
    assert!(found.is_empty(), "{found:#?}");
    let mut w = built(off, 10, "stored msg2");
    let st = starts()
        .into_iter()
        .find(|s| s.number == 10)
        .expect("the start exists");
    let _ = (st.script)(&mut w);
    assert!(
        session(&w, 1, 0).is_some() && session(&w, 0, 1) == session(&w, 1, 0),
        "the resend's answer installed one session at both ends"
    );
}

#[test]
fn a_restart_dial_inside_the_heard_floor_is_judged_on_one_clock() {
    let found = breaches(14, "wall step");
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn a_replayed_msg1_that_promoted_an_unheard_peering_stays_refused() {
    // Node 0's first msg1 promotes an unheard peering at node 1; 1.5 s
    // later node 0 restarts and its next dial is held beside it as a leg,
    // which node 0's first frame under it swaps in; then an attacker
    // replays the first msg1. On one epoch the replaced peering's filed
    // record would refuse the replay at the rekey machine; across a restart
    // the replay comes to the core's gates, as a restart, and must leave
    // node 1 on the second session. The first frame made the second
    // peering heard and emptied the replay memory, so the heard floor
    // refuses the replay here, and a restart held as a leg would need a
    // frame the replayer cannot send; the replay memory is tested in the
    // gates' own tests.
    let mut w = super::starts::world_of(off, &[super::starts::A, super::starts::B], &[&[], &[]]);
    super::starts::dial_home(&mut w, 0, 1, super::starts::UDP);
    run(&mut w, &[Do::Get(1, Want::Msg1, Some(0))]);
    let first = session(&w, 1, 0).expect("precondition: the first msg1 promoted node 0");
    w.run_until(1_500);
    run(&mut w, &[Do::Then(Act::Restart(0))]);
    super::starts::dial_home(&mut w, 0, 1, super::starts::UDP);
    run(&mut w, &[Do::Get(1, Want::Msg1, Some(0))]);
    assert_eq!(
        session(&w, 1, 0),
        Some(first),
        "precondition: the restart is held as a leg until its first frame"
    );
    super::starts::settle(&mut w);
    run(&mut w, &[Do::Then(Act::Frame(0))]);
    super::starts::settle(&mut w);
    let second = session(&w, 1, 0).expect("node 1 holds node 0");
    assert_ne!(
        first, second,
        "precondition: the second dial's first frame replaced the first"
    );
    // Past the unheard floor of the second peering.
    w.run_until(2_700);
    run(
        &mut w,
        &[Do::Then(Act::Replay(0)), Do::Get(1, Want::Msg1, Some(0))],
    );
    assert_eq!(
        session(&w, 1, 0),
        Some(second),
        "the replayed first msg1 left node 1 on the second session"
    );
}

#[test]
fn an_own_dial_answered_from_a_restarted_peer_replaces_the_stale_session() {
    // Node 0 dialed node 1, which answered and was heard; node 1 restarts
    // unnoticed, and node 0 dials it again one second after its last
    // frame. The answer carries node 1's new epoch: node 0 must take it
    // as a restart and hold the new session, inside the heard floor too.
    let mut w = super::starts::world_of(off, &[super::starts::A, super::starts::B], &[&[], &[]]);
    super::starts::dial_home(&mut w, 0, 1, super::starts::UDP);
    super::starts::settle(&mut w);
    w.run_until(2_000);
    super::starts::settle(&mut w);
    let old = session(&w, 0, 1).expect("precondition: node 0 holds node 1");
    run(&mut w, &[Do::Then(Act::Frame(1))]);
    super::starts::settle(&mut w);
    run(&mut w, &[Do::Then(Act::Restart(1))]);
    super::starts::dial_home(&mut w, 0, 1, super::starts::UDP);
    run(
        &mut w,
        &[
            Do::Get(1, Want::Msg1, Some(0)),
            Do::Get(0, Want::Msg2, Some(1)),
        ],
    );
    let new = session(&w, 1, 0).expect("precondition: node 1 answered the dial");
    assert_ne!(new, old, "precondition: node 1's session is new");
    assert_eq!(
        session(&w, 0, 1),
        Some(new),
        "node 0 replaced the stale session with the restarted peer's"
    );
}

#[test]
fn a_second_restart_inside_the_dampener_interval_is_refused() {
    // Node 0 holds node 1, heard. Node 1 restarts and dials once the heard
    // floor has passed and before node 0's liveness timer would remove it;
    // node 0 holds the restart as a leg, and node 1's first frame under it
    // replaces the peering, which stamps the dampener. Ten seconds later
    // node 1 restarts and dials again, inside the dampener's interval (and
    // the first frame's heard floor, which ends with it): node 0 refuses it
    // and keeps the first restart's session.
    let mut w = super::starts::world_of(off, &[super::starts::A, super::starts::B], &[&[], &[]]);
    super::starts::dial_home(&mut w, 0, 1, super::starts::UDP);
    super::starts::settle(&mut w);
    age(&mut w, 2_000);
    let old = session(&w, 0, 1).expect("precondition: node 0 holds node 1");
    run(&mut w, &[Do::Then(Act::Restart(1))]);
    age(&mut w, 20_000);
    super::starts::dial_home(&mut w, 1, 0, super::starts::UDP);
    run(&mut w, &[Do::Get(0, Want::Msg1, Some(1))]);
    assert_eq!(
        session(&w, 0, 1),
        Some(old),
        "precondition: the restart is held as a leg until its first frame"
    );
    super::starts::settle(&mut w);
    run(&mut w, &[Do::Then(Act::Frame(1))]);
    super::starts::settle(&mut w);
    let first = session(&w, 0, 1).expect("node 0 holds node 1");
    assert_ne!(
        first, old,
        "precondition: node 1's first frame replaced the peering"
    );
    let at = w.net.now + 10_000;
    w.run_until(at);
    run(&mut w, &[Do::Then(Act::Restart(1))]);
    super::starts::dial_home(&mut w, 1, 0, super::starts::UDP);
    run(&mut w, &[Do::Get(0, Want::Msg1, Some(1))]);
    // Whatever node 1 can send under an answer it read, which would prove
    // a second restart node 0 had held as a leg.
    super::starts::settle(&mut w);
    run(&mut w, &[Do::Then(Act::Frame(1))]);
    super::starts::settle(&mut w);
    assert_eq!(
        session(&w, 0, 1),
        Some(first),
        "node 0 refused the second restart inside the dampener interval"
    );
}

/// A model of the deployed release (`legacy::maint`, `v0.5.3`) at node 0 and
/// a joint node at multipath off at node 1.
fn maint_first(
    ix: usize,
    me: super::super::model::history::Node,
    configured: Vec<super::party::Configured>,
) -> alloc::boxed::Box<dyn super::world::Party> {
    if ix == 0 {
        super::legacy::maint::maint(ix, me, configured)
    } else {
        off(ix, me, configured)
    }
}

/// Start 26 with the deployed release dialing: node 1 has heard node 0 on
/// UDP when node 0's dial of its TCP address arrives, and answers it as a
/// redial; node 0 takes the answer as its own dial's and, by the address
/// tie-break, either keeps its session or swaps onto the answer's, keeping
/// its UDP link and address either way, and closes the TCP connection.
/// Both ends must hold one session once healed, and no liveness timer may
/// have ended a split.
fn deployed_second_dial() {
    let mut w = built(maint_first, 26, "another transport, heard");
    assert!(
        session(&w, 1, 0).is_some() && session(&w, 1, 0) == session(&w, 0, 1),
        "precondition: one session after the first dial"
    );
    let first = session(&w, 0, 1);
    let held = link(&w, 1, 0);
    let st = start(26, "another transport, heard");
    let _ = (st.script)(&mut w);
    // The release sends under the session it keeps before it closes its
    // second connection, so its frames reach node 1 ahead of that close.
    // The joint party reaps a responder's leg at its connection's close,
    // where the node keeps it to its handshake timeout (the legacy
    // README's transcription differences).
    let frames: Vec<u64> = w
        .net
        .flight
        .iter()
        .filter(|f| f.to == 1 && matches!(f.pkt, Pkt::Frame { .. }) && w.net.deliverable(f))
        .map(|f| f.id)
        .collect();
    for id in frames {
        w.deliver(id);
    }
    heal(&mut w);
    let (at0, at1) = (session(&w, 0, 1), session(&w, 1, 0));
    if at0 != first {
        assert_eq!(
            link(&w, 1, 0),
            held,
            "defect: node 1 left the link it held for the redial's, though the release kept its address"
        );
    }
    assert!(
        at0.is_some() && at0 == at1 && w.ended.is_empty(),
        "defect: the deployed release's second dial on another transport left node 0 on {at0:?} and node 1 on {at1:?}, with timers ending {:?}",
        w.ended
    );
    let broken: Vec<_> = healed(&w)
        .into_iter()
        .map(|b| alloc::format!("{:?} at n{}: {}", b.oracle, b.node, b.what))
        .collect();
    assert!(
        broken.is_empty(),
        "defect: the healed world breaks a settlement property: {broken:#?}"
    );
}

#[test]
fn a_deployed_releases_late_second_dial_on_another_transport_leaves_one_session_smaller_dialer() {
    deployed_second_dial();
}

#[test]
fn a_deployed_releases_late_second_dial_on_another_transport_leaves_one_session_larger_dialer() {
    super::starts::flipped(deployed_second_dial);
}
