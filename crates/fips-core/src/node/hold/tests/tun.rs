//! Tests for the IPv6 adapter's held datagrams: what becomes of each, what a
//! flush sends of them and in what order, what an age is counted from, and how
//! long the routing hold applies.

use super::*;
use crate::testutil::{TestInstant, allocations, make_keypair, make_node_addr};
use LookupOutcomeKind::{BloomMiss, Deduplicated, Sent, Suppressed, ZeroFanout};
use alloc::vec;

type Hold = TunHold<TestInstant>;

const LIMITS: HoldLimits = HoldLimits {
    dests: 2,
    per_dest: 3,
};
const MAX_AGE: Duration = Duration::from_secs(50);

fn at(secs: u64) -> TestInstant {
    TestInstant(secs * 1000)
}

fn key() -> PeerKey {
    PeerKey::from_xonly(&make_keypair().x_only_public_key().0)
}

/// `payloads` as they are held for `peer`.
fn held(peer: PeerKey, payloads: &[u8]) -> HeldTun {
    HeldTun {
        peer,
        payloads: payloads.iter().map(|n| vec![*n]).collect(),
    }
}

/// Outside the routing hold at 100 s, with `payloads` held for `dest` since
/// then.
fn holding(dest: NodeAddr, peer: PeerKey, payloads: &[u8]) -> Hold {
    let mut hold = Hold::new();
    assert!(hold.in_hold(true, at(10)), "setup: a peer at 10 s");
    for n in payloads {
        assert_eq!(hold.hold(dest, peer, vec![*n], LIMITS, at(100)), Ok(()));
    }
    hold
}

/// The limit every flush here goes by.
const LIMIT: u16 = 1200;

/// Take the first datagram held for `dest`, as a flush does, and give it back as
/// it was. Returns it.
fn ready(hold: &mut Hold, dest: NodeAddr) -> Option<Vec<u8>> {
    let (_, payload) = hold.first(&dest)?;
    hold.ready(&dest, payload.clone());
    Some(payload)
}

const GO_ON: ControlFlow<()> = ControlFlow::Continue(());
const STOP: ControlFlow<()> = ControlFlow::Break(());

/// Flush what is held for `dest`, behind its session, until the first `sent`
/// datagrams have gone and the one behind them is refused, and give what is
/// left. With all of them sent there is nothing left.
fn flushed(hold: &mut Hold, dest: NodeAddr, sent: usize) -> Option<HeldTun> {
    let flush = hold.flush(dest, LIMIT, After::Up)?;
    let mut end = GO_ON;
    let mut gone = 0;
    while end == GO_ON && ready(hold, dest).is_some() {
        end = hold.sent(&dest, 0, gone < sent);
        gone += 1;
    }
    match hold.flushed(flush, end) {
        None => None,
        Some(Left::Seek(unsent)) => Some(unsent),
        other => panic!("defect: a refused flush asks for {other:?}"),
    }
}

fn sought(lookup: LookupOutcomeKind, routed: bool) -> Sought {
    Sought {
        lookup,
        has_peers: true,
        routed,
    }
}

#[test]
fn a_datagram_is_held_only_while_a_lookup_is_pending_or_inside_the_routing_hold() {
    let table = [
        (Sent, true, false, Fate::Hold),
        (Sent, false, false, Fate::Hold),
        (Sent, false, true, Fate::Hold),
        (Deduplicated, true, false, Fate::Hold),
        (Deduplicated, false, false, Fate::Hold),
        (Deduplicated, false, true, Fate::Hold),
        (BloomMiss, true, false, Fate::Hold),
        (BloomMiss, true, true, Fate::Hold),
        (BloomMiss, false, false, Fate::Answer),
        (BloomMiss, false, true, Fate::Drop),
        (ZeroFanout, true, false, Fate::Hold),
        (ZeroFanout, true, true, Fate::Hold),
        (ZeroFanout, false, false, Fate::Answer),
        (ZeroFanout, false, true, Fate::Drop),
        (Suppressed, true, false, Fate::Hold),
        (Suppressed, true, true, Fate::Hold),
        (Suppressed, false, false, Fate::Answer),
        (Suppressed, false, true, Fate::Drop),
    ];
    for (lookup, in_hold, routed, want) in table {
        assert_eq!(
            fate(lookup, in_hold, routed),
            want,
            "defect: {lookup:?}, in_hold={in_hold}, routed={routed}"
        );
    }
}

#[test]
fn an_age_restarts_on_each_lookup_sent_but_only_once_for_datagrams_riding_one() {
    let mut ridden = Age::new(at(0));
    ridden.sought(Deduplicated, at(30));
    assert_eq!(ridden.since, at(30), "the first ride restarts the age");
    ridden.sought(Deduplicated, at(60));
    ridden.sought(Deduplicated, at(90));
    assert_eq!(ridden.since, at(30), "defect: later rides leave it alone");
    ridden.sought(Sent, at(95));
    assert_eq!(ridden.since, at(95), "each new lookup restarts the age");

    let mut idle = Age::new(at(0));
    for lookup in [BloomMiss, ZeroFanout, Suppressed] {
        idle.sought(lookup, at(5));
    }
    assert_eq!(idle.since, at(0), "defect: no lookup is running");
    idle.sought(Deduplicated, at(6));
    assert_eq!(idle.since, at(6), "and none of them was the one ride");
}

#[test]
fn a_session_start_restarts_the_age_each_time_and_leaves_the_one_ride() {
    let dest = make_node_addr(1);
    let mut hold = holding(dest, key(), &[1]);
    for secs in [105, 110] {
        hold.session_started(&dest, at(secs));
        assert_eq!(hold.since(&dest), Some(at(secs)), "defect: each start");
    }
    let rode = hold.unopened(
        dest,
        key(),
        vec![2],
        sought(Deduplicated, false),
        LIMITS,
        at(115),
    );
    assert_eq!((rode, hold.since(&dest)), (Unopened::Held, Some(at(115))));

    let none = make_node_addr(2);
    hold.session_started(&none, at(120));
    assert_eq!(hold.since(&none), None, "defect: nothing held, so no age");
}

#[test]
fn the_routing_hold_applies_with_no_peers_and_for_a_while_after_the_first_and_again_after_the_last_went()
 {
    let mut hold = Hold::new();
    assert!(hold.in_hold(false, at(0)));
    assert!(hold.in_hold(false, at(600)), "no peers: held");

    assert!(hold.in_hold(true, at(601)));
    let last = TestInstant(at(631).0 - 1);
    assert!(hold.in_hold(true, last), "up to its end");
    assert!(!hold.in_hold(true, at(631)), "defect: still having peers");

    assert!(hold.in_hold(false, at(700)), "all peers gone: held again");
    assert!(hold.in_hold(true, at(705)), "defect: the next peer arms it");
    assert!(hold.in_hold(true, at(734)));
    assert!(!hold.in_hold(true, at(735)));
}

#[test]
fn an_answer_gives_back_what_was_held_and_the_datagram_and_leaves_no_age() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1, 2]);
    let answer = |released| Unopened::Answer {
        released,
        payload: vec![3],
    };

    let first = hold.unopened(
        dest,
        peer,
        vec![3],
        sought(BloomMiss, false),
        LIMITS,
        at(200),
    );
    assert_eq!(first, answer(Some(held(peer, &[1, 2]))));
    assert_eq!((hold.len(), hold.since(&dest)), (0, None), "defect: left");
    let second = hold.unopened(
        dest,
        peer,
        vec![3],
        sought(BloomMiss, false),
        LIMITS,
        at(200),
    );
    assert_eq!(second, answer(None), "nothing was held");

    let mut hold = holding(dest, peer, &[1]);
    let routed = hold.unopened(
        dest,
        peer,
        vec![3],
        sought(BloomMiss, true),
        LIMITS,
        at(200),
    );
    assert_eq!(
        (routed, hold.count(&dest)),
        (Unopened::Dropped, Some(1)),
        "defect: a drop leaves what is held"
    );
}

/// The age goes on through a hold that no lookup is behind, and starts again
/// at one.
#[test]
fn a_datagram_held_behind_a_lookup_ages_its_destination_from_the_lookup() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = Hold::new();
    for (lookup, secs, since) in [(BloomMiss, 1, 1), (BloomMiss, 5, 1), (Sent, 9, 9)] {
        let sought = Sought {
            has_peers: false,
            ..sought(lookup, false)
        };
        let done = hold.unopened(dest, peer, vec![0], sought, LIMITS, at(secs));
        assert_eq!(done, Unopened::Held);
        assert_eq!(hold.since(&dest), Some(at(since)), "defect: {lookup:?}");
    }
    assert_eq!(hold.count(&dest), Some(3));
}

#[test]
fn a_full_table_refuses_a_new_destination_counts_it_and_says_so_first_only_once() {
    let [one, two, three] = [1, 2, 3].map(make_node_addr);
    let peer = key();
    let mut hold = holding(one, peer, &[1]);
    assert_eq!(hold.hold(two, peer, vec![2], LIMITS, at(100)), Ok(()));

    let refused = hold.hold(three, peer, vec![3], LIMITS, at(100));
    assert_eq!(refused, Err(Full { first: true }));
    let sent = sought(Sent, false);
    let refused = hold.unopened(three, peer, vec![3], sent, LIMITS, at(100));
    assert_eq!(refused, Unopened::Full(Full { first: false }));
    let back = held(peer, &[4]);
    let refused = hold.unsent(three, back.clone(), None, true, LIMITS, at(100));
    assert_eq!(refused, Unsent::Full(back, Full { first: false }));
    assert_eq!((hold.refused(), hold.len()), (3, 2), "defect: each counts");
    assert_eq!(hold.since(&three), None, "defect: a refusal starts no age");

    assert_eq!(
        hold.hold(one, peer, vec![5], LIMITS, at(100)),
        Ok(()),
        "defect: a destination that has a queue is not refused"
    );
}

/// The table says so once it has had room for a minute, and not while it is
/// full, however long that is.
#[test]
fn a_table_with_room_again_says_how_often_it_was_full() {
    let [one, two, three] = [1, 2, 3].map(make_node_addr);
    let mut hold = holding(one, key(), &[1]);
    let _ = hold.hold(two, key(), vec![2], LIMITS, at(100));
    for _ in 0..2 {
        assert!(hold.hold(three, key(), vec![3], LIMITS, at(100)).is_err());
    }
    let ages = Duration::from_secs(1000);
    let tick = |hold: &mut Hold, secs| hold.tick(LIMITS, ages, true, at(secs), |_| true).1;
    assert_eq!(tick(&mut hold, 101), None);
    assert_eq!(tick(&mut hold, 170), None, "defect: it is still full");
    assert!(hold.release(&two).is_some());
    assert_eq!(tick(&mut hold, 171), None, "it has only now had room");
    assert_eq!(tick(&mut hold, 231), Some(2));
    assert_eq!(tick(&mut hold, 300), None, "defect: said once");
}

/// A datagram waits for all the pieces of the one before it, which is held until
/// its last piece has gone.
#[test]
fn a_flush_sends_one_datagram_at_a_time_in_order_and_ends_the_age_with_the_last() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1, 2]);
    let (limit, after) = (LIMIT, After::Up);
    let flush = Flush { dest, limit, after };

    assert_eq!(hold.flush(dest, LIMIT, after), Some(flush));
    assert_eq!(hold.first(&dest), Some((peer, vec![1])));
    hold.ready(&dest, vec![1]);
    for left in [2, 1] {
        assert_eq!(hold.sent(&dest, left, true), GO_ON);
        assert_eq!(
            (hold.count(&dest), ready(&mut hold, dest)),
            (Some(2), Some(vec![1])),
            "defect: it is given up with {left} pieces to go"
        );
    }

    assert_eq!(hold.sent(&dest, 0, true), GO_ON);
    assert_eq!(hold.first(&dest), Some((peer, vec![2])), "defect: the next");
    hold.ready(&dest, vec![2]);
    assert!(hold.since(&dest).is_some());
    assert_eq!(hold.sent(&dest, 0, true), GO_ON);
    assert_eq!(hold.first(&dest), None);
    assert_eq!(hold.flushed(flush, GO_ON), None);
    assert_eq!(
        (hold.len(), hold.since(&dest)),
        (0, None),
        "defect: all went, and something is left"
    );
}

/// The host has been answered for a datagram the path cannot carry, which the
/// hold is told of as of its last piece.
#[test]
fn an_answered_datagram_is_as_good_as_sent() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1, 2]);
    assert_eq!(ready(&mut hold, dest), Some(vec![1]));
    assert_eq!(
        hold.sent(&dest, 0, true),
        GO_ON,
        "defect: it ends the flush"
    );
    assert_eq!(ready(&mut hold, dest), Some(vec![2]));
    assert_eq!(hold.sent(&dest, 0, true), GO_ON);
    assert_eq!(hold.since(&dest), None);
    assert!(hold.is_empty(), "defect: an answered one is held");
}

/// The third piece could be sent and is not: the datagram is of no use without
/// the second. It is left as it was made ready, not as it was held before.
#[test]
fn a_refused_piece_leaves_its_whole_datagram_first_and_nothing_behind_it_is_sent() {
    let (dest, peer) = (make_node_addr(1), key());
    let left = |payloads: &[&[u8]]| HeldTun {
        peer,
        payloads: payloads.iter().map(|payload| payload.to_vec()).collect(),
    };
    for after in [After::Up, After::Lookup] {
        let mut hold = holding(dest, peer, &[1, 2]);
        let flush = hold.flush(dest, LIMIT, after).expect("two are held");
        assert_eq!(hold.first(&dest), Some((peer, vec![1])));
        hold.ready(&dest, vec![9]);
        assert_eq!(hold.sent(&dest, 2, true), GO_ON);
        let end = hold.sent(&dest, 1, false);
        assert_eq!(end, STOP, "defect: a piece behind the refused one is sent");
        let unsent = left(&[&[9], &[2]]);
        let (want, aged) = match after {
            After::Up => (Left::Seek(unsent), true),
            After::Lookup => (Left::Answer(unsent), false),
        };
        assert_eq!(hold.flushed(flush, end), Some(want), "defect: {after:?}");
        assert_eq!(
            (hold.len(), hold.since(&dest).is_some()),
            (0, aged),
            "defect: {after:?}: the age ends only where the host is answered"
        );
    }
}

/// The event ends while a piece is out, so no answer comes.
#[test]
fn a_flush_that_is_dropped_at_a_send_leaves_everything_to_the_next_one() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1, 2]);
    let _ = hold.flush(dest, LIMIT, After::Up);
    let _ = ready(&mut hold, dest);
    let _ = hold.sent(&dest, 2, true);
    assert_eq!(hold.count(&dest), Some(2), "defect: one is lost");
    assert_eq!(hold.since(&dest), Some(at(100)), "defect: its age is lost");

    assert!(hold.flush(dest, LIMIT, After::Up).is_some());
    let first = ready(&mut hold, dest);
    assert_eq!(first, Some(vec![1]), "defect: not from its start");
    assert_eq!(hold.sent(&dest, 0, true), GO_ON);
    assert_eq!(ready(&mut hold, dest), Some(vec![2]));
}

/// Over a link whose send queue is full a send from here is refused for nearly
/// every packet, so neither may cost more than the send.
#[test]
fn a_datagram_sent_or_refused_from_the_hold_is_not_copied_and_nothing_is_allocated_for_it() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1, 2]);
    let held = hold
        .iter()
        .next()
        .map(|(_, held)| held.payloads[1].as_ptr());
    let flush = |hold: &mut Hold| {
        [true, false].map(|taken| {
            let (_, payload) = hold.first(&dest).expect("one is held");
            hold.ready(&dest, payload);
            hold.sent(&dest, 0, taken)
        })
    };
    // The first refusal in a process reads the fault switches from its
    // environment, which allocates on some platforms, so it is made on another
    // hold and not counted.
    let warmed = flush(&mut holding(dest, peer, &[1, 2]));
    assert_eq!(warmed, [GO_ON, STOP], "setup: one is refused");
    let before = allocations();
    let ends = flush(&mut hold);
    assert_eq!(allocations(), before, "defect: the hold allocated");
    assert_eq!(ends, [GO_ON, STOP]);
    let (_, payload) = hold.first(&dest).expect("the refused one is held");
    assert_eq!(Some(payload.as_ptr()), held, "defect: it is a copy");
}

#[test]
fn what_is_held_after_a_lookup_that_opened_nothing_is_given_up_unless_there_is_a_session() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1]);
    assert_eq!(hold.orphaned(&dest, true), None);
    assert_eq!(
        (hold.count(&dest), hold.since(&dest)),
        (Some(1), Some(at(100))),
        "defect: the session's end or start settles it"
    );
    assert_eq!(hold.orphaned(&dest, false), Some(held(peer, &[1])));
    assert_eq!((hold.len(), hold.since(&dest)), (0, None), "defect: left");
}

#[test]
fn datagrams_whose_send_failed_go_back_to_the_head_and_the_oldest_over_the_limit_go() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1, 2, 3]);
    let left = flushed(&mut hold, dest, 1).expect("the second was refused");
    assert_eq!(left, held(peer, &[2, 3]));
    let _ = hold.hold(dest, peer, vec![4], LIMITS, at(101));
    let _ = hold.hold(dest, peer, vec![5], LIMITS, at(101));

    assert_eq!(
        hold.unsent(dest, left, None, true, LIMITS, at(101)),
        Unsent::Held
    );
    assert_eq!(
        hold.forget(&dest),
        Some(held(peer, &[3, 4, 5])),
        "defect: they go before what came after them, and the oldest goes"
    );
}

/// Where none may be held for a destination, the ones put back are dropped. The
/// queue they leave counts as a destination until something ends it.
#[test]
fn a_flush_that_finds_a_queue_with_nothing_in_it_ends_the_queue_and_its_age() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1]);
    let left = flushed(&mut hold, dest, 0).expect("the first was refused");
    let none = HoldLimits {
        per_dest: 0,
        ..LIMITS
    };
    let done = hold.unsent(dest, left, None, true, none, at(101));
    assert_eq!(done, Unsent::Held);
    assert_eq!(hold.count(&dest), Some(0), "setup: an empty queue is left");

    assert_eq!(flushed(&mut hold, dest, 0), None);
    assert_eq!(
        (hold.len(), hold.since(&dest)),
        (0, None),
        "defect: the destination keeps its place in the table"
    );
}

#[test]
fn datagrams_put_back_keep_the_age_they_find_unless_a_lookup_starts() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1]);
    for (lookup, secs, since) in [(None, 105, 100), (Some(Sent), 110, 110)] {
        let left = flushed(&mut hold, dest, 0).expect("the first was refused");
        let done = hold.unsent(dest, left, lookup, true, LIMITS, at(secs));
        assert_eq!(done, Unsent::Held);
        assert_eq!(hold.since(&dest), Some(at(since)), "defect: {lookup:?}");
    }

    assert_eq!(flushed(&mut hold, dest, 1), None);
    assert_eq!(hold.since(&dest), None, "all sent: the age ends");
    let done = hold.unsent(dest, held(peer, &[1]), None, true, LIMITS, at(120));
    assert_eq!((done, hold.since(&dest)), (Unsent::Held, Some(at(120))));
}

#[test]
fn datagrams_whose_lost_route_nothing_looks_for_are_answered_only_outside_the_routing_hold() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1]);
    let back = flushed(&mut hold, dest, 0).expect("the first was refused");
    let done = hold.unsent(dest, back.clone(), Some(BloomMiss), true, LIMITS, at(200));
    assert_eq!(done, Unsent::Answer(back.clone()));
    assert!(!hold.holds(&dest));

    let done = hold.unsent(dest, back, Some(BloomMiss), false, LIMITS, at(201));
    assert_eq!(done, Unsent::Held, "defect: no peers, so it is held");
}

/// A failed send says whether the node has peers also when nothing was looked
/// up, so the routing hold runs from the first one seen.
#[test]
fn a_failed_send_with_a_next_hop_in_place_still_starts_and_ends_the_routing_hold() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = Hold::new();
    let fail = |hold: &mut Hold, has_peers, secs| {
        let unsent = held(peer, &[1]);
        let unsent = hold.unsent(dest, unsent, None, has_peers, LIMITS, at(secs));
        assert_eq!(unsent, Unsent::Held);
    };
    fail(&mut hold, true, 10);
    assert!(
        !hold.in_hold(true, at(40)),
        "defect: the hold does not run from the failed send at 10 s"
    );
    fail(&mut hold, false, 50);
    assert!(
        hold.in_hold(true, at(60)),
        "defect: having no peer at 50 s does not arm the hold again"
    );
}

#[test]
fn a_release_ends_the_age_and_what_is_forgotten_leaves_it_to_the_tick() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1]);
    assert_eq!(hold.release(&dest), Some(held(peer, &[1])));
    assert_eq!(hold.since(&dest), None, "defect: a release ends the age");

    let mut hold = holding(dest, peer, &[1]);
    assert_eq!(hold.forget(&dest), Some(held(peer, &[1])));
    assert_eq!(hold.since(&dest), Some(at(100)), "defect: the age is left");
    let ticked = hold.tick(LIMITS, MAX_AGE, true, at(101), |_| true);
    assert_eq!((ticked.0, hold.since(&dest)), (vec![], None), "it goes");

    let mut hold = holding(dest, peer, &[1]);
    let _ = hold.forget(&dest);
    let _ = hold.hold(dest, peer, vec![2], LIMITS, at(130));
    assert_eq!(
        hold.since(&dest),
        Some(at(130)),
        "defect: a new queue goes on with the age an old one left"
    );
}

#[test]
fn a_tick_releases_a_destination_nothing_works_to_reach_after_the_routing_hold_or_past_its_age() {
    let (dest, peer) = (make_node_addr(1), key());
    // (live, in the routing hold, age in seconds, released)
    let table = [
        (false, false, 0, true),
        (false, true, 0, false),
        (true, false, 0, false),
        (true, true, 0, false),
        (false, true, 50, false),
        (true, false, 50, false),
        (true, true, 51, true),
        (true, false, 51, true),
        (false, true, 51, true),
        (false, false, 51, true),
    ];
    for (live, in_hold, age, released) in table {
        let mut hold = holding(dest, peer, &[1, 2]);
        let ticked = hold.tick(LIMITS, MAX_AGE, !in_hold, at(100 + age), |_| live);
        let want = released.then(|| Stranded {
            dest,
            held: held(peer, &[1, 2]),
            aged: age > 50,
        });
        let case = (live, in_hold, age);
        assert_eq!(Vec::from_iter(want), ticked.0, "defect: {case:?}");
        assert_eq!(hold.is_empty(), released, "defect: {case:?}");
        assert_eq!(hold.since(&dest).is_none(), released, "defect: {case:?}");
    }
}

/// The queue is there while the last of its datagrams is being sent, so another
/// goes behind it, is sent by the same flush, and keeps the queue's age.
#[test]
fn a_datagram_held_while_the_last_one_is_being_sent_is_sent_after_it() {
    let (dest, peer) = (make_node_addr(1), key());
    let mut hold = holding(dest, peer, &[1]);
    let _ = hold.flush(dest, LIMIT, After::Up);
    let _ = ready(&mut hold, dest);
    let _ = hold.hold(dest, peer, vec![2], LIMITS, at(130));
    assert_eq!(hold.since(&dest), Some(at(100)));
    assert_eq!(hold.sent(&dest, 0, true), GO_ON);
    assert_eq!(
        ready(&mut hold, dest),
        Some(vec![2]),
        "defect: it is left behind"
    );
    assert_eq!(hold.since(&dest), Some(at(100)), "defect: a new age");
}

/// The tick runs each second.
#[test]
fn a_flush_and_a_tick_with_nothing_held_allocate_nothing() {
    let dest = make_node_addr(1);
    let mut hold = Hold::new();
    let before = allocations();
    let flushed = hold.flush(dest, LIMIT, After::Up);
    let ticked = hold.tick(LIMITS, MAX_AGE, true, at(1), |_| false);
    assert_eq!(allocations(), before, "defect: a quiet call allocated");
    assert_eq!((flushed, ticked), (None, (vec![], None)));
    let _ = hold.hold(dest, key(), vec![1], LIMITS, at(1));
    assert!(allocations() > before, "the counter missed an allocation");
}
