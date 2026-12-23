//! Candidates on connection-oriented transports: a candidate on such a
//! transport has a connection opened, with `Output::Connect`, before its
//! first probe, and a failed connection counts as one unanswered discovery
//! probe. And a path whose connection the host finds gone: it has another
//! opened where the peer may be dialled at its address, at once the first
//! time and with a growing gap while they open and drop. Every test drives a `Bundle` in the shell, which also checks
//! after every step that a connection is asked for only on a
//! connection-oriented transport, to a path held, with no probe beside it
//! on that path.

use alloc::vec::Vec;

use super::shell::*;
use crate::proto::fmp::wire::FRAME_OVERHEAD;
use crate::proto::path::wire::{PathCaps, PathFlags, PathProbe};
use crate::proto::path::{Input, PathRef, PathState, Source, Why};
use crate::testutil::TestInstant;

/// A capable node whose transport 2 is connection-oriented.
fn node(seed: u64) -> Node {
    Node::capable(seed).with(Stub::default().oriented(t(2)))
}

/// The candidate `to`.
fn found(to: &PathRef) -> Input {
    Input::Candidate {
        transport: to.transport,
        addr: to.addr.clone(),
        source: Source::Config,
    }
}

/// The connection asked for to `to` settled, opened when `ok`.
fn settled(to: &PathRef, ok: bool) -> Input {
    Input::Connected {
        transport: to.transport,
        addr: to.addr.clone(),
        ok,
    }
}

/// The connections asked for in `log`, by instant, on `to`.
fn dials(log: &Log, to: &PathRef) -> Vec<u64> {
    log.connects
        .iter()
        .filter(|(_, p)| p == to)
        .map(|(at, _)| *at)
        .collect()
}

#[test]
fn a_connection_oriented_candidate_is_connected_before_it_is_probed() {
    let mut n = node(101);
    let out = step(&mut n, 0, found(&q()));
    assert_eq!(asked(&out), [q()]);
    assert!(probes(&out).iter().all(|(to, _)| *to != q()), "{out:?}");
    let logged: Vec<_> = states(&out).into_iter().map(|c| (c.0, c.3, c.4)).collect();
    assert_eq!(logged, [(q(), Some(PathState::Probing), Why::Candidate)]);

    // Opened 50 ms on, the path is probed at once, padded to the link MTU,
    // and its answer makes it Live.
    let out = step(&mut n, 50, settled(&q(), true));
    assert!(asked(&out).is_empty(), "{out:?}");
    let probe = probe_on(&out, &q());
    assert_eq!(probe.len, 1280 - FRAME_OVERHEAD);
    n.now = TestInstant(60);
    n.ack(t(2), addr(2), ack_for(&probe, peer(&q())));
    assert_eq!(state(&n, &q()), PathState::Live);

    // A candidate on a connectionless transport is probed at once.
    let out = step(&mut n, 70, found(&r()));
    assert!(asked(&out).is_empty(), "{out:?}");
    probe_on(&out, &r());

    // Once open, the path needs no other connection, and a report of a
    // connection it did not ask for changes nothing.
    let out = step(&mut n, 80, settled(&q(), false));
    assert!(states(&out).is_empty(), "{out:?}");
    assert_eq!(path(&n, &q()).live().misses(), 0);
    let mut log = Log::default();
    run(&mut n, &mut log, 30_000, &mut all);
    assert!(log.connects.is_empty(), "{:?}", log.connects);
    assert!(!log.on(&q()).is_empty());
}

#[test]
fn a_failed_connect_counts_one_unanswered_discovery_probe() {
    let mut n = node(102);
    let mut log = Log::default();
    at(&mut n, &mut log, 0, found(&q()));
    // Each connection fails 30 ms after it is asked for. The next is asked
    // for a discovery interval on: 200 ms doubling with each failure, up
    // to the 10 s heartbeat.
    let gaps = [400, 800, 1_600, 3_200, 6_400, 10_000, 10_000];
    let mut asked_at = 0;
    let mut want = Vec::from([0]);
    for k in 1..=8u32 {
        let failed = asked_at + 30;
        let out = at(&mut n, &mut log, failed, settled(&q(), false));
        assert!(asked(&out).is_empty(), "{out:?}");
        assert!(probes(&out).iter().all(|(to, _)| *to != q()), "{out:?}");
        if k == 8 {
            let logged: Vec<_> = states(&out).into_iter().map(|c| (c.0, c.3, c.4)).collect();
            assert_eq!(logged, [(q(), Some(PathState::Dead), Why::Connect)]);
            break;
        }
        assert_eq!(state(&n, &q()), PathState::Probing);
        assert_eq!(path(&n, &q()).live().misses(), k);
        asked_at = failed + gaps[k as usize - 1];
        run(&mut n, &mut log, asked_at, &mut all);
        want.push(asked_at);
        assert_eq!(dials(&log, &q()), want);
    }
    // Never acked, the Dead path is neither connected nor probed again.
    run(&mut n, &mut log, asked_at + 120_000, &mut all);
    assert_eq!(dials(&log, &q()), want);
    assert!(log.on(&q()).is_empty());
}

#[test]
fn nothing_is_probed_while_a_connect_is_pending() {
    let mut n = node(103);
    let mut log = Log::default();
    at(&mut n, &mut log, 0, found(&q()));
    assert_eq!(dials(&log, &q()), [0]);

    // The peer's probes on the pair are answered, and its `ACTIVE` turning
    // off asks for no probe at once on a path still Probing. So this checks
    // the pending gate against probes on the path's cadence only; a probe
    // asked for at once on a pending path is checked on a proven one, whose
    // connection has gone
    // (`a_proven_path_waiting_for_its_connection_is_not_probed_at_once`).
    let flagged = |active: bool, probe_id: u32| {
        PathProbe::new(
            probe_id,
            0xE,
            PathFlags::with_active(active),
            PathCaps::default(),
        )
    };
    let out = at(&mut n, &mut log, 100, probe_in(&q(), flagged(true, 1)));
    assert_eq!(sent_acks(&out).len(), 1);
    let out = at(&mut n, &mut log, 200, probe_in(&q(), flagged(false, 2)));
    assert_eq!(sent_acks(&out).len(), 1);

    // Minutes of polls, with the active path probed and answered meanwhile.
    run(&mut n, &mut log, 180_000, &mut all);
    assert!(log.on(&q()).is_empty(), "{:?}", log.on(&q()));
    assert_eq!(dials(&log, &q()), [0]);
    assert!(!log.on(&p()).is_empty());
    assert_eq!(state(&n, &q()), PathState::Probing);
    assert_eq!(path(&n, &q()).live().outstanding(), 0);
}

#[test]
fn a_path_a_probe_created_needs_no_connect() {
    let mut n = node(104);
    let from = pair(t(2), addr(5));
    let out = n.probe(t(2), addr(5), probe_from(0xE, 1, 27));
    assert!(asked(&out).is_empty(), "{out:?}");
    assert_eq!(sent_acks(&out).len(), 1);
    let probe = probe_on(&out, &from);
    n.now = TestInstant(10);
    n.ack(t(2), addr(5), ack_for(&probe, 0xE));
    assert_eq!(state(&n, &from), PathState::Live);
}

/// The peer's probe `msg` arriving on the pair `to`.
fn probe_in(to: &PathRef, msg: PathProbe) -> Input {
    Input::Probe {
        transport: to.transport,
        addr: to.addr.clone(),
        msg,
    }
}

/// A send on `to` found its connection gone.
fn dropped(to: &PathRef) -> Input {
    Input::Dropped {
        transport: to.transport,
        addr: to.addr.clone(),
    }
}

/// Answer, 5 ms on, the probe `out` holds on `to`: the path is Live.
fn answer(n: &mut Node, log: &mut Log, ms: u64, out: &[Out], to: &PathRef) {
    let probe = probe_on(out, to);
    let input = Input::Ack {
        transport: to.transport,
        addr: to.addr.clone(),
        msg: ack_for(&probe, peer(to)),
    };
    at(n, log, ms + 5, input);
    assert_eq!(state(n, to), PathState::Live, "precondition: proven");
}

/// A capable node holding `q`, a configured candidate on the
/// connection-oriented transport, proven over the connection opened for it
/// at 0 and run to 60 s, so its loss is the first of a run.
fn proven(seed: u64) -> (Node, Log) {
    let mut n = node(seed);
    let mut log = Log::default();
    at(&mut n, &mut log, 0, found(&q()));
    let out = at(&mut n, &mut log, 20, settled(&q(), true));
    answer(&mut n, &mut log, 20, &out, &q());
    run(&mut n, &mut log, 60_000, &mut all);
    assert_eq!(state(&n, &q()), PathState::Live, "precondition");
    assert_eq!(
        dials(&log, &q()),
        [0],
        "precondition: one connection asked for"
    );
    (n, log)
}

/// `q`'s changes of state in `out`, with why.
fn turned(out: &[Out]) -> Vec<(Option<PathState>, Why)> {
    states(out)
        .into_iter()
        .filter(|c| c.0 == q())
        .map(|c| (c.3, c.4))
        .collect()
}

#[test]
fn a_proven_path_whose_connection_is_gone_is_connected_again_at_once_and_live_once_probed() {
    let (mut n, mut log) = proven(105);
    let out = at(&mut n, &mut log, 60_100, dropped(&q()));
    assert_eq!(
        turned(&out),
        [(Some(PathState::Suspect), Why::Dropped)],
        "a path with no connection carries nothing"
    );
    assert_eq!(
        asked(&out),
        [q()],
        "defect: no other connection is asked for"
    );
    // Every send that finds no connection says so: only the first counts.
    let out = at(&mut n, &mut log, 60_110, dropped(&q()));
    assert!(asked(&out).is_empty() && states(&out).is_empty(), "{out:?}");
    let before = log.on(&q()).len();
    run(&mut n, &mut log, 60_300, &mut all);
    assert_eq!(log.on(&q()).len(), before, "nothing is probed meanwhile");

    let out = at(&mut n, &mut log, 60_300, settled(&q(), true));
    answer(&mut n, &mut log, 60_300, &out, &q());
    run(&mut n, &mut log, 180_000, &mut all);
    assert_eq!(state(&n, &q()), PathState::Live);
    assert_eq!(dials(&log, &q()), [0, 60_100]);
}

#[test]
fn a_path_whose_address_only_the_peer_sent_from_is_not_dialled_and_moves_to_its_next_connection() {
    // The far end of the same connection: the peer opened it, so the path
    // is at the peer's source port, where nothing listens.
    let mut n = node(106);
    let mut log = Log::default();
    let (old, new) = (pair(t(2), addr(51)), pair(t(2), addr(52)));
    let out = at(&mut n, &mut log, 0, probe_in(&old, probe_from(0xE, 1, 27)));
    let probe = probe_on(&out, &old);
    n.now = TestInstant(5);
    n.ack(old.transport, old.addr.clone(), ack_for(&probe, 0xE));
    assert_eq!(state(&n, &old), PathState::Live, "precondition");
    // Hearing the peer from the port makes it a listed pair all the same.
    let heard = Input::Candidate {
        transport: old.transport,
        addr: old.addr.clone(),
        source: Source::Heard,
    };
    at(&mut n, &mut log, 10, heard);

    at(&mut n, &mut log, 1_000, dropped(&old));
    assert_eq!(state(&n, &old), PathState::Suspect);
    run(&mut n, &mut log, 3_000, &mut |_, to: &PathRef| *to == p());
    assert!(
        log.connects.is_empty(),
        "defect: a port nothing listens on is dialled: {:?}",
        log.connects
    );
    let id = path(&n, &old).path_id();
    let out = at(
        &mut n,
        &mut log,
        3_000,
        probe_in(&new, probe_from(0xE, 2, 27)),
    );
    assert_eq!(sent_acks(&out).len(), 1, "{out:?}");
    assert_eq!(path(&n, &new).path_id(), id, "the path moved there");
    run(&mut n, &mut log, 5_000, &mut |_, _| true);
    assert_eq!(state(&n, &new), PathState::Live);
}

#[test]
fn a_connection_that_opens_and_drops_is_opened_again_at_a_growing_gap() {
    // Each connection opens 10 ms after it is asked for, proves the path
    // with one answer, and is found gone 100 ms after that, so neither the
    // opening nor the answer ends the run.
    let (mut n, mut log) = proven(107);
    let mut now = 60_100;
    for _ in 0..9 {
        let k = dials(&log, &q()).len();
        at(&mut n, &mut log, now, dropped(&q()));
        while dials(&log, &q()).len() == k {
            let out = n.tick(TestInstant(now + 60_000)).expect("a wake");
            handle(&mut n, &mut log, out, &mut |_, to: &PathRef| *to == p());
        }
        let asked = *dials(&log, &q()).last().expect("asked for");
        let out = at(&mut n, &mut log, asked + 10, settled(&q(), true));
        answer(&mut n, &mut log, asked + 10, &out, &q());
        now = asked + 110;
        run(&mut n, &mut log, now, &mut all);
    }
    let asks = dials(&log, &q());
    let gaps: Vec<u64> = asks[1..].windows(2).map(|w| w[1] - w[0]).collect();
    // Each gap runs from the opening, 10 ms after the request before it.
    assert_eq!(
        gaps,
        [1_010, 2_010, 4_010, 8_010, 16_010, 30_010, 30_010, 30_010],
        "defect: a connection that keeps dropping is opened again without a bound: {asks:?}"
    );

    // One that lasts 30 s ends the run: the next drop is answered at once.
    run(&mut n, &mut log, now + 30_000, &mut all);
    let out = at(&mut n, &mut log, now + 30_000, dropped(&q()));
    assert_eq!(asked(&out), [q()]);
}

#[test]
fn a_dropped_path_whose_peer_stopped_listening_goes_dead_and_is_live_again_when_it_listens() {
    let (mut n, mut log) = proven(108);
    at(&mut n, &mut log, 60_100, dropped(&q()));
    // Every connection asked for after the first fails 10 ms later.
    let mut done = 1;
    let mut fail_until = |n: &mut Node, log: &mut Log, end: u64| {
        loop {
            let asks = dials(log, &q());
            if asks.len() > done {
                done = asks.len();
                at(n, log, asks[done - 1] + 10, settled(&q(), false));
            } else if let Some(out) = n.tick(TestInstant(end)) {
                handle(n, log, out, &mut all);
            } else {
                break;
            }
        }
    };
    fail_until(&mut n, &mut log, 90_000);
    let deaths: Vec<_> = log
        .changes(&q())
        .into_iter()
        .filter(|c| c.2 == Some(PathState::Dead))
        .map(|c| (c.0, c.3))
        .collect();
    assert_eq!(deaths.len(), 1, "{deaths:?}");
    assert_eq!(deaths[0].1, Why::Connect);
    assert!(
        deaths[0].0 < 72_000,
        "ten failures a second apart: {deaths:?}"
    );
    // The Dead cadence asks for connections, never sooner than a second
    // apart and at most 30 s, and the path is live once one opens.
    fail_until(&mut n, &mut log, 300_000);
    let asks = dials(&log, &q());
    let late: Vec<u64> = asks
        .iter()
        .copied()
        .filter(|at| *at > deaths[0].0)
        .collect();
    assert!(
        late.windows(2)
            .all(|w| (1_000..=30_100).contains(&(w[1] - w[0]))),
        "{late:?}"
    );
    assert!((10..20).contains(&late.len()), "{late:?}");
    let k = asks.len();
    while dials(&log, &q()).len() == k {
        let out = n.tick(TestInstant(400_000)).expect("a wake");
        handle(&mut n, &mut log, out, &mut all);
    }
    let now = *dials(&log, &q()).last().expect("asked for") + 10;
    let out = at(&mut n, &mut log, now, settled(&q(), true));
    answer(&mut n, &mut log, now, &out, &q());
}

#[test]
fn a_proven_path_waiting_for_its_connection_is_not_probed_at_once() {
    // The peer last said it sends on q, and says it no longer does while
    // q's connection is being opened: a change that has any other path
    // probed at once.
    let (mut n, mut log) = proven(109);
    at(
        &mut n,
        &mut log,
        60_010,
        probe_in(&q(), marked(peer(&q()), 1, true)),
    );
    let out = at(&mut n, &mut log, 60_100, dropped(&q()));
    assert_eq!(
        asked(&out),
        [q()],
        "precondition: its connection is asked for"
    );
    let out = at(
        &mut n,
        &mut log,
        60_110,
        probe_in(&q(), marked(peer(&q()), 2, false)),
    );
    assert_eq!(sent_acks(&out).len(), 1, "{out:?}");
    assert!(probes(&out).iter().all(|(to, _)| *to != q()), "{out:?}");
    assert!(asked(&out).is_empty(), "{out:?}");
}

#[test]
fn a_path_moved_while_its_connection_was_being_opened_waits_for_it_no_longer() {
    let (mut n, mut log) = proven(110);
    at(&mut n, &mut log, 60_100, dropped(&q()));
    // The peer's own connection reaches this node first, and its probe
    // names the same path.
    let new = pair(t(2), addr(52));
    at(
        &mut n,
        &mut log,
        60_200,
        probe_in(&new, probe_from(peer(&q()), 7, 27)),
    );
    run(&mut n, &mut log, 62_000, &mut |_, _| true);
    assert_eq!(
        state(&n, &new),
        PathState::Live,
        "probed on that connection"
    );
    assert_eq!(dials(&log, &new), [0u64; 0]);
}

#[test]
fn a_dropped_path_is_not_dialled_where_path_policy_no_longer_lets_the_node_probe_it() {
    let (mut n, mut log) = proven(111);
    n.facts.change(t(2), Fact::Dials(false));
    at(&mut n, &mut log, 60_100, dropped(&q()));
    assert_eq!(state(&n, &q()), PathState::Suspect);
    run(&mut n, &mut log, 90_000, &mut |_, to: &PathRef| *to == p());
    assert_eq!(dials(&log, &q()), [0]);
    // Nor is anything asked for on a transport with no connections, nor
    // for a pair no path is held at.
    let out = at(&mut n, &mut log, 90_010, dropped(&p()));
    assert!(asked(&out).is_empty() && states(&out).is_empty(), "{out:?}");
    let out = at(&mut n, &mut log, 90_020, dropped(&pair(t(2), addr(9))));
    assert!(asked(&out).is_empty() && states(&out).is_empty(), "{out:?}");
}
