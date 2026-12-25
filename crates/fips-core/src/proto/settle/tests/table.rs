//! Tests of the judgements for the rows the reference model has no
//! history for: path events, attribution by a proven path, a punched dial,
//! a failed msg2 send, a failed dial resend, an orphaned bundle, the
//! admission cap, the links a move retires, the reset a move hands the
//! per-peer data, the answer a msg1 is asked for only once admitted, the
//! max-peers cap at each of its three sites, the link a rekey answer
//! adopted on its msg1's connection turns, and a flow's hold of a peer on
//! its link with an answer's session.

use alloc::vec::Vec;

use super::*;
use crate::proto::rekey::IndexLease;
use crate::proto::settle::gates::{Loop, Refusal};
use crate::proto::settle::input::Seen;
use crate::testutil::TestInstant;
use crate::transport::{TransportAddr, TransportId};

fn pair(port: u16) -> Pair {
    Pair {
        transport: TransportId::new(1),
        addr: TransportAddr::from_string(&alloc::format!("10.0.0.1:{port}")),
    }
}

/// The smaller node.
fn small() -> NodeAddr {
    NodeAddr::from_bytes([1; 16])
}

/// The larger node.
fn large() -> NodeAddr {
    NodeAddr::from_bytes([2; 16])
}

/// A heartbeat's link message type: a frame that shows the path the peer
/// sends on.
fn heartbeat() -> u8 {
    crate::proto::link::LinkMessageType::Heartbeat.to_byte()
}

fn t(ms: u64) -> TestInstant {
    TestInstant(ms)
}

fn eph(n: u32) -> EphemeralDigest {
    let mut key = [0u8; 33];
    key[..4].copy_from_slice(&n.to_be_bytes());
    EphemeralDigest::of_noise_msg1(&key).expect("33 bytes carry an ephemeral")
}

const E1: Epoch = [1; 8];

/// The epoch of a peer that restarted.
const E2: Epoch = [2; 8];

/// The msg2 answering msg1 `n`.
fn answer(n: u32) -> Vec<u8> {
    [&[2u8][..], &n.to_be_bytes()].concat()
}

/// Msg1 `n` from `peer` at `port`, at `epoch`.
fn read(peer: NodeAddr, n: u32, port: u16, epoch: Epoch) -> Read {
    Read {
        peer,
        from: pair(port),
        bytes: n.to_be_bytes().to_vec(),
        ephemeral: eph(n),
        epoch,
    }
}

/// Msg1 `n` from `peer` at `port`, epoch 1.
fn msg1(peer: NodeAddr, n: u32, port: u16) -> Input {
    Input::Msg1 {
        read: read(peer, n, port, E1),
        reachable: true,
    }
}

/// The answer the shell builds for msg1 `n` once asked on `link`.
fn reply(link: LinkNo, n: u32) -> Input {
    Input::Hello(Hello {
        link,
        msg2: answer(n),
        lease: IndexLease::for_test(n),
    })
}

/// The link of the ask in `out`, if the core asked for an answer.
fn asked(out: &[Output]) -> Option<LinkNo> {
    out.iter().find_map(|o| {
        if let Output::Ask { link, .. } = o {
            Some(*link)
        } else {
            None
        }
    })
}

/// Take `input`, msg1 `n`, at `at`, and give the answer the core asks for,
/// if it asks; the outputs of both steps.
fn greet(table: &mut Table<TestInstant>, input: Input, n: u32, at: u64) -> Vec<Output> {
    let mut out = go(table, input, at);
    if let Some(link) = asked(&out) {
        out.extend(go(table, reply(link, n), at));
    }
    out
}

/// Msg1 `n` from `peer` at `port`, epoch 1, answered if the core asks.
fn hi(table: &mut Table<TestInstant>, peer: NodeAddr, n: u32, port: u16, at: u64) -> Vec<Output> {
    greet(table, msg1(peer, n, port), n, at)
}

fn dial(peer: NodeAddr, n: u32, port: u16) -> Dial {
    Dial {
        peer,
        to: pair(port),
        msg1: n.to_be_bytes().to_vec(),
        lease: IndexLease::for_test(n),
        resends: None,
        link: None,
    }
}

/// Release every lease in `out`; an install is kept as the link opened.
fn drain(out: Vec<Output>) -> Vec<Output> {
    out.into_iter()
        .filter_map(|o| match o {
            Output::Free { lease } => {
                lease.release();
                None
            }
            Output::Install(i) => {
                let link = i.link;
                i.lease.release();
                Some(Output::Opened { link })
            }
            other @ (Output::Opened { .. }
            | Output::Ask { .. }
            | Output::Answer { .. }
            | Output::Resend { .. }
            | Output::Rekey { .. }
            | Output::Reset { .. }
            | Output::Remove { .. }
            | Output::Retire { .. }
            | Output::Release { .. }
            | Output::Close { .. }
            | Output::Swapped { .. }
            | Output::Turned { .. }
            | Output::Retry { .. }
            | Output::Reject { .. }
            | Output::Hold { .. }
            | Output::Settle { .. }) => Some(other),
        })
        .collect()
}

fn go(table: &mut Table<TestInstant>, input: Input, at: u64) -> Vec<Output> {
    drain(table.step(input, t(at)))
}

/// The link a dial opened.
fn opened(out: &[Output]) -> LinkNo {
    out.iter()
        .find_map(|o| {
            if let Output::Opened { link } = o {
                Some(*link)
            } else {
                None
            }
        })
        .expect("a dial opens a link")
}

/// The link a fresh answer went out on.
fn answered(out: &[Output]) -> LinkNo {
    out.iter()
        .find_map(|o| {
            if let Output::Answer {
                link,
                stored: false,
                ..
            } = o
            {
                Some(*link)
            } else {
                None
            }
        })
        .expect("precondition: the msg1 was answered")
}

/// Whether `out` refuses for the admission cap.
fn full(out: &[Output]) -> bool {
    out.iter().any(|o| {
        matches!(
            o,
            Output::Reject {
                why: Denial::Full,
                ..
            }
        )
    })
}

/// `me` holding `large()` from its msg1 `n` at `port`, its answer sent.
fn responder(me: NodeAddr, n: u32, port: u16) -> (Table<TestInstant>, LinkNo) {
    let mut table = Table::new(me, Params::default());
    let link = answered(&hi(&mut table, large(), n, port, 0));
    go(&mut table, Input::Sent { link }, 0);
    assert!(
        table.held(&large()).is_some(),
        "precondition: the peer is held"
    );
    (table, link)
}

/// `small()` holding `large()` on its own dial to `port`.
fn dialer(port: u16) -> (Table<TestInstant>, LinkNo) {
    let mut table = Table::new(small(), Params::default());
    let link = opened(&go(&mut table, Input::Dial(dial(large(), 1, port)), 0));
    let msg2 = Input::Msg2 {
        link,
        epoch: E1,
        from: pair(port),
    };
    go(&mut table, msg2, 0);
    assert_eq!(
        table.held(&large()).map(|h| h.link),
        Some(link),
        "precondition: the peer is held on the dial"
    );
    (table, link)
}

fn indexed(table: &Table<TestInstant>, port: u16, link: LinkNo) -> bool {
    table.links().index().contains(&(pair(port), link))
}

/// A switch to a Live path at `to`.
fn switched(link: LinkNo, to: u16) -> Input {
    Input::Switched {
        link,
        to: pair(to),
        proven: Proven::Live,
    }
}

/// The peer's rekey revealed its restart at its msg2 and took the new
/// epoch, and the cutover that reports the restart has not come: a msg1
/// at that epoch is judged as the peer's rekey judges it, a rekey, as the
/// node judges it from the rekey's epoch.
#[test]
fn a_restarted_peers_epoch_its_rekey_took_makes_its_msg1_at_that_epoch_a_rekey() {
    let (mut table, _) = dialer(1);
    go(
        &mut table,
        Input::PeerEpoch {
            peer: large(),
            epoch: E2,
        },
        1_000,
    );
    assert_eq!(
        table.held(&large()).map(|h| h.epoch),
        Some(E2),
        "defect: the core holds the peer at the epoch its rekey left"
    );
    let input = Input::Msg1 {
        read: read(large(), 7, 1, E2),
        reachable: true,
    };
    let out = go(&mut table, input, 1_000);
    assert!(
        out.iter().any(|o| matches!(o, Output::Rekey { .. })),
        "defect: a msg1 at the epoch the peer's rekey took was not a rekey: {out:?}"
    );
}

#[test]
fn a_path_moved_rekeys_the_links_index_entry_to_the_new_pair() {
    let (mut table, link) = dialer(1);
    go(&mut table, switched(link, 5), 0);
    assert!(
        indexed(&table, 5, link),
        "precondition: the path is indexed"
    );
    let moved = Input::Moved {
        link,
        from: pair(5),
        to: pair(6),
        roam: false,
    };
    go(&mut table, moved, 0);
    assert!(
        indexed(&table, 6, link),
        "the moved path is indexed at its new pair"
    );
    assert!(!indexed(&table, 5, link), "and not at the pair it left");
}

#[test]
fn a_path_switched_adds_the_new_pair_to_the_index() {
    let (mut table, link) = dialer(1);
    go(&mut table, switched(link, 7), 0);
    assert!(indexed(&table, 7, link));
    assert!(indexed(&table, 1, link), "the setup address stays");
}

#[test]
fn a_path_released_drops_its_pair_and_closes_unless_in_use_or_kept() {
    let (mut table, link) = dialer(1);
    let other = opened(&go(&mut table, Input::Dial(dial(small(), 2, 3)), 0));
    for (port, on) in [(5, link), (6, link), (8, link), (8, other)] {
        let state = Input::State {
            link: on,
            pair: pair(port),
            proven: Proven::Live,
        };
        go(&mut table, state, 0);
    }
    let mut released = |port, keep| {
        let input = Input::Released {
            link,
            pair: pair(port),
            keep,
        };
        match go(&mut table, input, 0).as_slice() {
            [Output::Release { closes, .. }] => closes.clone(),
            other => panic!("a release reports its closes, got {other:?}"),
        }
    };
    assert_eq!(released(5, false), alloc::vec![pair(5)]);
    assert!(released(6, true).is_empty(), "kept");
    assert!(released(8, false).is_empty(), "another link's live path");
    assert!(
        !indexed(&table, 5, link),
        "a released pair leaves the index"
    );
    assert!(!indexed(&table, 8, link));
}

/// Records current behaviour (rule S-57: a Probing path not in use): open to change by
/// decision. Its other assertions are not.
#[test]
fn a_path_state_change_to_probing_stops_it_counting_as_in_use() {
    let (mut table, link) = dialer(1);
    go(&mut table, switched(link, 5), 0);
    assert!(table.links().in_use(&pair(5), LinkNo(u64::MAX)));
    let probing = Input::State {
        link,
        pair: pair(5),
        proven: Proven::Probing,
    };
    go(&mut table, probing, 0);
    assert!(!indexed(&table, 5, link), "a probing path is not indexed");
    assert!(!table.links().in_use(&pair(5), LinkNo(u64::MAX)));
}

#[test]
fn a_msg1_from_a_proven_path_is_on_the_link() {
    let (mut table, link) = responder(small(), 10, 9);
    let state = Input::State {
        link,
        pair: pair(4),
        proven: Proven::Live,
    };
    go(&mut table, state, 0);
    let mut on = |n, port| {
        hi(&mut table, large(), n, port, 0)
            .into_iter()
            .find_map(|o| {
                if let Output::Rekey { arrival, .. } = o {
                    Some(arrival.on_link)
                } else {
                    None
                }
            })
            .expect("a same-epoch msg1 goes to the rekey machine")
    };
    assert!(on(11, 4), "from the proven path");
    assert!(on(12, 9), "from the setup address");
    assert!(!on(13, 3), "from elsewhere");
}

/// Whether `table` takes msg1 `n` of `large()` from `port`, at its epoch
/// on record, as on the link.
fn on_link(table: &mut Table<TestInstant>, n: u32, port: u16) -> bool {
    go(table, msg1(large(), n, port), 0)
        .into_iter()
        .find_map(|o| {
            if let Output::Rekey { arrival, .. } = o {
                Some(arrival.on_link)
            } else {
                None
            }
        })
        .expect("precondition: a same-epoch msg1 goes to the rekey machine")
}

/// `small()` holding `large()` on its own dial to `to`, answered from
/// `from`, so the core's record of where the peer is starts at `from` and
/// the link's setup pair is `to`.
fn answered_from(to: u16, from: u16) -> (Table<TestInstant>, LinkNo) {
    let mut table = Table::new(small(), Params::default());
    let link = opened(&go(&mut table, Input::Dial(dial(large(), 1, to)), 0));
    let msg2 = Input::Msg2 {
        link,
        epoch: E1,
        from: pair(from),
    };
    go(&mut table, msg2, 0);
    assert!(
        table
            .held(&large())
            .is_some_and(|h| h.link == link && h.current == pair(from)),
        "precondition: the peer is held on the dial, at the msg2's source"
    );
    (table, link)
}

/// A held link's setup pair is on the link while the peer is not capable,
/// and off it once the bundle finds the peer capable and holds no path
/// there; a proven path stays on the link. The node counts a capable
/// peer's pair its bundle holds no path at as off the link (multipath draft
/// Section 5.10).
#[test]
fn a_capable_peers_bare_setup_pair_is_off_the_link_in_the_table() {
    let (mut table, link) = answered_from(9, 4);
    let state = Input::State {
        link,
        pair: pair(4),
        proven: Proven::Live,
    };
    go(&mut table, state, 0);
    assert!(
        on_link(&mut table, 11, 9),
        "precondition: a peer not capable is on the link at its setup pair"
    );
    go(&mut table, Input::Capable { link }, 0);
    assert!(
        table.links().get(link).is_some_and(|r| r.capable),
        "defect: the record does not hold the link capable"
    );
    assert!(
        !on_link(&mut table, 12, 9),
        "defect: a capable peer's setup pair, at which no path is held, is on the link"
    );
    assert!(
        on_link(&mut table, 13, 4),
        "defect: a capable peer's proven path is off the link"
    );
}

/// A msg1 from the pair the core's record of the peer is at, where the
/// link holds no path and the index names no link, is off the link: the
/// node counts the bundle's proven paths and the index, never where the
/// peer was last seen. The setup pair of a peer not capable stays on it.
///
/// Records current behaviour (rule S-08: the core's record of the peer counts for nothing):
/// open to change by decision. Its other assertions are not.
#[test]
fn a_msg1_from_the_pair_the_core_holds_the_peer_at_with_no_path_there_is_off_the_link() {
    let (mut table, _) = answered_from(9, 4);
    assert!(
        on_link(&mut table, 11, 9),
        "precondition: the setup pair of a peer not capable is on the link"
    );
    assert!(
        !on_link(&mut table, 12, 4),
        "defect: the pair the core holds the peer at, with no path or index entry there, is on the link"
    );
}

/// A msg1 from a pair whose path is still probing is off the link, at the
/// setup pair and at the pair the core holds the peer at alike; once the
/// path is acknowledged it is on the link.
#[test]
fn a_msg1_from_a_pair_whose_path_is_probing_is_off_the_link() {
    let (mut table, link) = answered_from(9, 4);
    for port in [9, 4] {
        let probing = Input::State {
            link,
            pair: pair(port),
            proven: Proven::Probing,
        };
        go(&mut table, probing, 0);
    }
    assert!(
        !on_link(&mut table, 11, 9),
        "defect: the setup pair, whose path is probing, is on the link"
    );
    assert!(
        !on_link(&mut table, 12, 4),
        "defect: the pair the core holds the peer at, whose path is probing, is on the link"
    );
    let acked = Input::State {
        link,
        pair: pair(4),
        proven: Proven::Acked,
    };
    go(&mut table, acked, 0);
    assert!(
        on_link(&mut table, 13, 4),
        "defect: an acknowledged path is off the link"
    );
}

/// A msg1 from a held link's setup pair, at which the link holds no path,
/// is off the link once the index no longer names the link there: when
/// the bundle released the path at the pair, and when a newer link, here
/// a second dial to the same pair, is the one the index names, as the
/// node's index names the newest.
///
/// Records current behaviour (rule S-08: the newer link and the released setup pair): open to
/// change by decision. Its other assertions are not.
#[test]
fn a_msg1_from_a_setup_pair_the_index_names_another_link_at_is_off_the_link() {
    let (mut table, link) = dialer(1);
    assert!(
        on_link(&mut table, 11, 1),
        "precondition: the setup pair of a peer not capable is on the link"
    );
    let second = opened(&go(&mut table, Input::Dial(dial(large(), 2, 1)), 0));
    assert!(
        indexed(&table, 1, second) && second > link,
        "precondition: the second dial is the newer link at the pair"
    );
    assert!(
        !on_link(&mut table, 12, 1),
        "defect: the setup pair is on the link where the index names a newer link"
    );

    let (mut table, link) = dialer(1);
    let released = Input::Released {
        link,
        pair: pair(1),
        keep: true,
    };
    go(&mut table, released, 0);
    assert!(
        !on_link(&mut table, 13, 1),
        "defect: the setup pair whose path the bundle released is on the link"
    );
}

#[test]
fn a_punched_input_opens_a_dial_leg_at_the_punched_pair() {
    let mut table = Table::new(small(), Params::default());
    let link = opened(&go(&mut table, Input::Punched(dial(large(), 1, 6)), 0));
    assert_eq!(
        table.links().get(link).map(|r| r.setup.clone()),
        Some(pair(6))
    );
    assert_eq!(
        table.legs().get(link).map(|l| l.kind().clone()),
        Some(Kind::Dial)
    );
}

#[test]
fn a_failed_msg2_send_keeps_the_stored_answer_for_the_resend() {
    let mut table = Table::new(small(), Params::default());
    let link = answered(&hi(&mut table, large(), 10, 9, 0));
    go(&mut table, Input::SendFailed { link }, 0);
    let again = hi(&mut table, large(), 10, 9, 500);
    let expect = Output::Answer {
        link,
        msg2: answer(10),
        stored: true,
    };
    assert!(
        again.contains(&expect),
        "the resend draws the stored msg2: {again:?}"
    );
}

#[test]
fn an_unsent_dial_resend_is_tried_again_at_the_next_tick_and_not_before() {
    // The unsent-resend probe, through the table: an executor that sleeps until
    // `next_wake`, never into the past (a wake at or before its last poll
    // polls again a millisecond on), and whose every msg1 resend fails to
    // send. The node re-arms a failed resend at its tick, one second on
    // (`TICK`, `crates/fips/src/node/mod.rs:66`), and tries it once a tick until the
    // dial's deadline.
    let mut table = Table::new(small(), Params::default());
    let link = opened(&go(&mut table, Input::Dial(dial(large(), 1, 1)), 0));
    let mut now = table.next_wake().expect("a dial wakes for its resend").0;
    let mut polls = 0u32;
    let mut tried = Vec::new();
    loop {
        let out = drain(table.poll(t(now)));
        polls += 1;
        if out
            .iter()
            .any(|o| matches!(o, Output::Retire { link: l, .. } if *l == link))
        {
            break;
        }
        let resent = out
            .iter()
            .any(|o| matches!(o, Output::Resend { link: l, .. } if *l == link));
        assert!(
            resent,
            "precondition: a poll at the dial's wake {now} resends or reaps it: {out:?}"
        );
        tried.push(now);
        go(&mut table, Input::SendFailed { link }, now);
        let wake = table.next_wake().expect("the dial is still in flight").0;
        now = wake.max(now + 1);
    }
    let want: Vec<u64> = (1..30).map(|s| s * 1_000).collect();
    assert_eq!(
        (polls, tried.len()),
        (30, want.len()),
        "defect: {polls} polls and {} resends before the dial's deadline, \
         where the node tries a failed resend once a tick",
        tried.len()
    );
    assert_eq!(tried, want, "each failed resend is tried again one tick on");
}

/// Records current behaviour (rule S-55: due again at the next poll): open to change by
/// decision. Its other assertions are not.
#[test]
fn a_failed_dial_resend_is_due_at_the_next_poll_whatever_its_instant() {
    // The node re-arms a failed resend at the instant it failed
    // (`Legs::unsent`, which the node's `resend_msg1` reaches with
    // `Input::SendFailed`), so its next tick tries it again
    // wherever that tick falls. A failed resend stored as due one tick on
    // agrees with that only when the polls fall on that grid, so this
    // executor polls off it: one millisecond after a failure, then just
    // short of the tick.
    let mut table = Table::new(small(), Params::default());
    let link = opened(&go(&mut table, Input::Dial(dial(large(), 1, 1)), 0));
    let resends = |out: &[Output]| {
        out.iter()
            .filter(|o| matches!(o, Output::Resend { link: l, .. } if *l == link))
            .count()
    };
    let first = table.next_wake().expect("a dial wakes for its resend").0;
    assert_eq!(
        resends(&drain(table.poll(t(first)))),
        1,
        "precondition: the dial's first resend is asked for at its wake {first}"
    );
    let mut failed = first;
    go(&mut table, Input::SendFailed { link }, failed);
    for at in [first + 1, first + 999] {
        let wake = table.next_wake().expect("the dial is still in flight").0;
        assert_eq!(
            wake,
            failed + 1_000,
            "defect: the wake reported after a resend failed at {failed} is {wake}, \
             not one tick on"
        );
        assert_eq!(
            resends(&drain(table.poll(t(at)))),
            1,
            "defect: a poll at {at}, after a resend failed at {failed} and before \
             the tick at {wake}, does not try it again"
        );
        failed = at;
        go(&mut table, Input::SendFailed { link }, failed);
    }
    let at = first + 1_500;
    assert_eq!(
        resends(&drain(table.poll(t(at)))),
        1,
        "precondition: the resend that failed at {failed} is asked for at {at}"
    );
    go(&mut table, Input::Sent { link }, at);
    assert_eq!(
        resends(&drain(table.poll(t(at + 1)))),
        0,
        "defect: a resend sent at {at} is asked for again a millisecond on"
    );
}

/// Records current behaviour (rule S-55: no retry after the last resend): open to change by
/// decision. Its other assertions are not.
#[test]
fn a_send_failure_after_a_dials_last_resend_asks_for_no_more() {
    // A dial with its last resend sent has none to try again, whatever cap
    // stopped it, so a failed send reported after that (one no resend asked
    // for) leaves the dial waiting for its deadline.
    let params = Params {
        resends: 2,
        ..Params::default()
    };
    let mut table = Table::new(small(), params);
    let link = opened(&go(&mut table, Input::Dial(dial(large(), 1, 1)), 0));
    let resends = |out: &[Output]| {
        out.iter()
            .filter(|o| matches!(o, Output::Resend { link: l, .. } if *l == link))
            .count()
    };
    let mut last = 0;
    for n in 1..=2 {
        last = table.next_wake().expect("the dial is still in flight").0;
        assert_eq!(
            resends(&drain(table.poll(t(last)))),
            1,
            "precondition: resend {n} is asked for at {last}"
        );
        go(&mut table, Input::Sent { link }, last);
    }
    let deadline = 30_000;
    assert_eq!(
        table.next_wake().map(|w| w.0),
        Some(deadline),
        "precondition: with both resends sent the dial waits for its deadline"
    );
    go(&mut table, Input::SendFailed { link }, last + 1);
    assert_eq!(
        resends(&drain(table.poll(t(last + 2)))),
        0,
        "defect: a send failure after the dial's last resend asks for a third"
    );
    assert_eq!(
        table.next_wake().map(|w| w.0),
        Some(deadline),
        "the dial still waits for its deadline"
    );
}

/// An answer whose msg2 could not be sent, for a cause no resend outlasts,
/// is given up: its lease returns and its link is retired, and, as the node
/// forgets such a link and leaves its connection to the transport, no
/// connection is closed, though no other link uses the msg1's pair.
#[test]
fn an_answer_whose_msg2_cannot_be_sent_is_given_up_and_closes_nothing() {
    let mut table = Table::new(small(), Params::default());
    let link = answered(&hi(&mut table, large(), 10, 9, 0));
    let unused = !table.links().in_use(&pair(9), link);
    let out = table.step(Input::Unsendable { link }, t(0));
    let freed = out
        .iter()
        .filter(|o| matches!(o, Output::Free { .. }))
        .count();
    let out = drain(out);
    assert!(unused, "precondition: no other link uses the msg1's pair");
    assert_eq!(freed, 1, "the answer's lease returns");
    assert_eq!(
        out,
        [Output::Retire {
            link,
            closes: alloc::vec![],
        }],
        "defect: an answer given up for a send that cannot be made closed the msg1's pair"
    );
    assert!(table.legs().get(link).is_none(), "the leg is gone");
    assert!(table.links().get(link).is_none(), "the link is retired");
}

#[test]
fn a_msg1_from_the_address_of_an_unsent_answer_draws_that_answer_whatever_its_bytes() {
    // FRC-1201 Section 5.8: the stored msg2 alone, before any Noise read,
    // to any msg1 from that address, as the model and the current node
    // answer it; a peer that restarted meanwhile sends a msg1 of its own.
    let mut table = Table::new(small(), Params::default());
    let link = answered(&hi(&mut table, large(), 10, 9, 0));
    go(&mut table, Input::SendFailed { link }, 0);
    let other = hi(&mut table, large(), 11, 9, 500);
    let expect = Output::Answer {
        link,
        msg2: answer(10),
        stored: true,
    };
    assert!(
        other.contains(&expect),
        "another msg1 from that address draws the stored msg2: {other:?}"
    );
}

#[test]
fn an_orphaned_bundle_removes_the_peer_and_retires_its_link() {
    let (mut table, link) = dialer(1);
    let out = go(&mut table, Input::Orphaned { peer: large() }, 0);
    assert!(out.contains(&Output::Remove {
        peer: large(),
        why: Why::Orphaned,
    }));
    assert!(table.held(&large()).is_none());
    assert!(table.links().get(link).is_none(), "its link is retired");
}

/// The node routes an orphaned bundle through its link-dead path, which
/// notes the loss for a reconnect, as it does for a dead link.
///
/// Records current behaviour (rule S-09: the reconnect after an orphan): open to change by
/// decision. Its other assertions are not.
#[test]
fn an_orphaned_bundles_peer_is_retried() {
    let (mut table, _) = dialer(1);
    let out = go(&mut table, Input::Orphaned { peer: large() }, 0);
    assert!(
        out.contains(&Output::Retry { peer: large() }),
        "defect: an orphaned bundle's peer is not retried: {out:?}"
    );
}

/// A peer held at epoch 1 torn down, past the unheard floor, in each of
/// the three ways a new session replaces it: a msg1 at a new epoch, at the
/// first frame of the leg it is held in, the rekey machine's replacement
/// request, and this node's own dial answered at a new epoch. The node notes each loss for a reconnect before the new
/// session is promoted, as at a dead link.
///
/// Records current behaviour (rule S-09: the reconnect after each new session): open to change
/// by decision. Its other assertions are not.
#[test]
fn a_restarted_or_replaced_peer_is_retried_in_each_of_the_three_ways() {
    const LATER: Epoch = [2; 8];
    // The restart is held as a leg beside the peering, and its first
    // frame replaces the peering.
    let restart = || {
        let (mut table, _) = responder(small(), 10, 9);
        let leg = restart_leg(&mut table, 11, pair(9), 2_000);
        leg_frame(&mut table, leg, pair(9), 2_100)
    };
    let replacement = || {
        let (mut table, _) = responder(small(), 10, 9);
        go(&mut table, Input::Replace(read(large(), 11, 9, E1)), 2_000)
    };
    let own = || {
        let (mut table, _) = dialer(1);
        let link = opened(&go(&mut table, Input::Dial(dial(large(), 2, 5)), 2_000));
        let msg2 = Input::Msg2 {
            link,
            epoch: LATER,
            from: pair(5),
        };
        go(&mut table, msg2, 2_000)
    };
    let ways: [(Why, &dyn Fn() -> Vec<Output>); 3] = [
        (Why::Restart, &restart),
        (Why::Replacement, &replacement),
        (Why::OwnRestart, &own),
    ];
    for (why, way) in ways {
        let out = way();
        assert!(
            out.contains(&Output::Remove { peer: large(), why }),
            "precondition: the held peer is removed for {why:?}: {out:?}"
        );
        assert!(
            out.contains(&Output::Retry { peer: large() }),
            "defect: a peer removed for {why:?} is not retried: {out:?}"
        );
    }
}

/// The connections the table's outputs `out` close for a retired link.
fn retired(out: &[Output]) -> Vec<Pair> {
    out.iter()
        .find_map(|o| {
            if let Output::Retire { closes, .. } = o {
                Some(closes.clone())
            } else {
                None
            }
        })
        .expect("precondition: the link is retired")
}

/// The node's removal hands back the paths the bundle still holds and
/// closes the ones it does not mark to keep; the path at the setup pair,
/// released before the bundle was orphaned and marked to keep, was not
/// closed at its release, and the removal does not close it either. The
/// link is capable, as one whose bundle holds a second path is.
///
/// Records current behaviour (rule S-40: what an orphan closes): open to change by decision.
/// Its other assertions are not.
#[test]
fn an_orphaned_peer_closes_its_bundles_paths_and_not_a_setup_pair_released_to_keep() {
    let (mut table, link) = dialer(1);
    go(&mut table, Input::Capable { link }, 0);
    for (port, proven) in [(1, Proven::Live), (5, Proven::Probing)] {
        let state = Input::State {
            link,
            pair: pair(port),
            proven,
        };
        go(&mut table, state, 0);
    }
    let release = Input::Released {
        link,
        pair: pair(1),
        keep: true,
    };
    assert!(
        released(&go(&mut table, release, 0)).is_empty(),
        "precondition: the setup pair's path is released to keep"
    );
    let out = go(&mut table, Input::Orphaned { peer: large() }, 0);
    assert_eq!(
        retired(&out),
        alloc::vec![pair(5)],
        "defect: the removal closes the setup pair its release kept: {out:?}"
    );
}

/// `small()` holding `large()` on its own dial to `at(1)`, the link holding
/// a second path at `at(5)` as well, both live, and capable if `capable`.
fn two_paths(capable: bool) -> (Table<TestInstant>, LinkNo) {
    let (mut table, link) = dialer(1);
    for port in [1, 5] {
        let state = Input::State {
            link,
            pair: pair(port),
            proven: Proven::Live,
        };
        go(&mut table, state, 0);
    }
    if capable {
        go(&mut table, Input::Capable { link }, 0);
    }
    (table, link)
}

/// A link's teardown closes what its bundle does not keep, as the node's
/// removal does: on a capable link, each path other than the one the peer
/// sends on (the source of its last frame) that no other link uses, at a
/// dead link as at one its rekey machine ended, and not the path the peer
/// sends on.
#[test]
fn a_teardown_of_a_capable_link_closes_each_path_but_the_one_the_peer_sends_on() {
    for why in ["dead", "ended"] {
        let (mut table, _) = two_paths(true);
        let frame = Input::Heard {
            peer: large(),
            from: pair(1),
            kind: heartbeat(),
        };
        go(&mut table, frame, 0);
        let input = if why == "dead" {
            Input::Dead { peer: large() }
        } else {
            Input::Ended { peer: large() }
        };
        let out = go(&mut table, input, 0);
        assert_eq!(
            retired(&out),
            alloc::vec![pair(5)],
            "defect: the {why} teardown of a capable link closed other than its unkept path: {out:?}"
        );
    }
}

/// On a link not known capable the bundle keeps every path it releases, so
/// an operator disconnect closes only the pair the peer was held at, as the
/// node closes it, though no other link uses the second path.
#[test]
fn a_link_not_known_capable_keeps_its_other_paths_at_an_operator_disconnect() {
    let (mut table, _) = two_paths(false);
    let out = go(&mut table, Input::Admin { peer: large() }, 0);
    assert_eq!(
        retired(&out),
        alloc::vec![pair(1)],
        "defect: an operator disconnect closed a path the bundle keeps: {out:?}"
    );
}

/// A move off a link not known capable closes the connection of the link it
/// leaves and none of that link's other paths, which its bundle keeps, as
/// the node closes it, though no other link uses the second path.
#[test]
fn a_link_not_known_capable_keeps_its_other_paths_at_a_move() {
    let mut table = Table::new(small(), Params::default());
    let dialed = opened(&go(&mut table, Input::Dial(dial(large(), 1, 2)), 0));
    let inbound = answered(&hi(&mut table, large(), 2, 12, 0));
    go(&mut table, Input::Sent { link: inbound }, 0);
    for port in [12, 6] {
        let state = Input::State {
            link: inbound,
            pair: pair(port),
            proven: Proven::Live,
        };
        go(&mut table, state, 0);
    }
    let msg2 = Input::Msg2 {
        link: dialed,
        epoch: E1,
        from: pair(2),
    };
    let out = go(&mut table, msg2, 0);
    assert_eq!(
        table.held(&large()).map(|h| h.link),
        Some(dialed),
        "precondition: the peering moved onto the dial"
    );
    assert_eq!(
        retired(&out),
        alloc::vec![pair(12)],
        "defect: the move closed a path of the left link the bundle keeps: {out:?}"
    );
}

/// The node's operator disconnect closes the connection at the pair the
/// peer was held at, without asking whether another link uses it, as a
/// stale connection's cleanup does.
///
/// Records current behaviour (rule S-40: the held pair closed whatever uses it): open to change
/// by decision. Its other assertions are not.
#[test]
fn an_operator_disconnect_closes_the_peers_pair_though_a_dial_uses_it() {
    let (mut table, _) = responder(small(), 10, 9);
    let third = NodeAddr::from_bytes([3; 16]);
    let dialed = opened(&go(&mut table, Input::Dial(dial(third, 2, 9)), 0));
    assert!(
        table.links().in_use(&pair(9), LinkNo(u64::MAX)),
        "precondition: the dial uses the peer's pair"
    );
    let out = go(&mut table, Input::Admin { peer: large() }, 0);
    assert_eq!(
        retired(&out),
        alloc::vec![pair(9)],
        "defect: the disconnect keeps the peer's pair open: {out:?}"
    );
    assert!(table.links().get(dialed).is_some(), "the dial's link stays");
}

/// Records current behaviour (rule S-15: the admission cap's shape): open to change by
/// decision. Its other assertions are not.
#[test]
fn a_msg1_past_the_admission_cap_is_rejected_and_holds_no_leg() {
    let params = Params {
        pending: 2,
        ..Params::default()
    };
    let mut table = Table::new(small(), params);
    for n in 3..5u8 {
        let peer = NodeAddr::from_bytes([n; 16]);
        let link = answered(&hi(&mut table, peer, n.into(), n.into(), 0));
        go(&mut table, Input::SendFailed { link }, 0);
    }
    assert_eq!(
        table.legs().answering(),
        2,
        "precondition: two answers in flight"
    );
    let out = hi(&mut table, NodeAddr::from_bytes([5; 16]), 5, 5, 0);
    assert!(full(&out), "the third is refused: {out:?}");
    assert_eq!(table.legs().answering(), 2, "and holds no leg");
    let early = Input::Arrived {
        from: pair(6),
        bytes: alloc::vec![6],
    };
    assert!(
        full(&go(&mut table, early, 0)),
        "refused before any Diffie-Hellman too"
    );
}

/// The smaller node's crossing: its dial to `at(2)`, the larger node's
/// msg1 from `at(12)` answered and sent, then the dial's msg2 from `at(2)`.
fn crossing() -> (Table<TestInstant>, LinkNo, LinkNo, Vec<Output>) {
    crossed(2)
}

/// The smaller node's crossing as [`crossing`] makes it, with the dial's
/// msg2 from `at(from)`.
fn crossed(from: u16) -> (Table<TestInstant>, LinkNo, LinkNo, Vec<Output>) {
    let mut table = Table::new(small(), Params::default());
    let dialed = opened(&go(&mut table, Input::Dial(dial(large(), 1, 2)), 0));
    let inbound = answered(&hi(&mut table, large(), 2, 12, 0));
    go(&mut table, Input::Sent { link: inbound }, 0);
    let msg2 = Input::Msg2 {
        link: dialed,
        epoch: E1,
        from: pair(from),
    };
    let out = go(&mut table, msg2, 0);
    (table, dialed, inbound, out)
}

#[test]
fn a_crossing_moves_the_smaller_node_and_retires_the_inbound_link() {
    let (table, dialed, inbound, out) = crossing();
    assert_eq!(table.held(&large()).map(|h| h.link), Some(dialed));
    let retired = Output::Retire {
        link: inbound,
        closes: alloc::vec![pair(12)],
    };
    assert!(
        out.contains(&retired),
        "the inbound link is retired and its connection closed: {out:?}"
    );
    assert!(table.links().get(inbound).is_none());
}

/// A crossing with neither this node's own dial held nor a dial made while
/// the peer was held is decided by the tie-break alone: the smaller node
/// moves the peering onto its dial and leaves the inbound session.
#[test]
fn a_crossing_decided_by_the_tie_break_alone_moves_the_smaller_node_onto_its_dial() {
    let (table, dialed, _, out) = crossing();
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Swapped {
                own: false,
                unpin: false,
                ..
            }
        )),
        "defect: the smaller node kept its inbound session at a crossing the tie-break decides: {out:?}"
    );
    assert_eq!(table.held(&large()).map(|h| h.link), Some(dialed));
}

/// The larger node's second dial to a peer held on its own first dial
/// moves the peer onto the second whatever the tie-break says: the link it
/// holds is this node's own dial.
#[test]
fn a_second_dial_to_a_peer_held_on_this_nodes_own_dial_moves_the_peer_onto_it() {
    let mut table = Table::new(large(), Params::default());
    let first = opened(&go(&mut table, Input::Dial(dial(small(), 1, 1)), 0));
    let msg2 = Input::Msg2 {
        link: first,
        epoch: E1,
        from: pair(1),
    };
    go(&mut table, msg2, 0);
    let second = opened(&go(&mut table, Input::Dial(dial(small(), 2, 5)), 2_000));
    let msg2 = Input::Msg2 {
        link: second,
        epoch: E1,
        from: pair(5),
    };
    let out = go(&mut table, msg2, 2_000);
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Swapped { own: true, .. })),
        "defect: the larger node kept the peer off its own second dial: {out:?}"
    );
    assert_eq!(table.held(&small()).map(|h| h.link), Some(second));
}

/// A move onto this node's own dial makes the peering heard, as a
/// completed dial of this node's is (FRC-1201 Section 5.5).
#[test]
fn a_move_onto_this_nodes_own_dial_makes_the_peering_heard() {
    let (table, dialed, _, _) = crossing();
    assert_eq!(
        table.held(&large()).map(|h| h.link),
        Some(dialed),
        "precondition: the crossing moved the peering onto the dial"
    );
    assert_eq!(
        table.held(&large()).map(|h| h.heard),
        Some(true),
        "defect: the move left the peering unheard"
    );
}

/// A frame of a held peering moves the instant of its last frame to the
/// frame's, which the restart gates read the heard floor from.
#[test]
fn a_frame_moves_the_instant_of_the_peerings_last_frame() {
    let mut table = Table::new(small(), Params::default());
    let inbound = answered(&hi(&mut table, large(), 2, 12, 0));
    go(&mut table, Input::Sent { link: inbound }, 0);
    let heard = Input::Heard {
        peer: large(),
        from: pair(12),
        kind: heartbeat(),
    };
    go(&mut table, heard, 5_000);
    assert_eq!(
        table.held(&large()).map(|h| h.heard),
        Some(true),
        "precondition: the frame made the peering heard"
    );
    assert_eq!(
        table.held(&large()).and_then(|h| h.last),
        Some(t(5_000)),
        "defect: the frame left the instant of the peering's last frame where it was"
    );
}

/// The smaller node's dial to `at(2)` is answered over the larger node's
/// dial connection, from `at(12)`, the pair its msg1 came from: the move
/// lands the peering on that pair, so the inbound link it retires leaves
/// that connection open, as the node keeps it by renewing the bundle there
/// before it closes the link it leaves.
#[test]
fn a_move_onto_a_dial_answered_from_the_peers_other_pair_keeps_that_pair_open() {
    let (table, dialed, inbound, out) = crossed(12);
    assert_eq!(
        table.held(&large()).map(|h| (h.link, h.current.clone())),
        Some((dialed, pair(12))),
        "precondition: the peering moved onto the dial, at the msg2's pair"
    );
    let closes = retired(&out);
    assert!(
        !closes.contains(&pair(12)),
        "defect: the move closed the connection the peering moved onto: {out:?}"
    );
    assert!(
        table.links().in_use(&pair(12), inbound),
        "the moved-onto link uses the msg2's pair"
    );
}

/// The same move leaves the dial's own connection, at `at(2)`, used by no
/// path of the moved-onto link and by no handshake, so it closes with the
/// link the move retires, as the node closes it once the move is done.
#[test]
fn a_move_onto_a_dial_answered_from_the_peers_other_pair_closes_the_dials_own_connection() {
    let (table, dialed, inbound, out) = crossed(12);
    assert_eq!(
        table.held(&large()).map(|h| (h.link, h.current.clone())),
        Some((dialed, pair(12))),
        "precondition: the peering moved onto the dial, at the msg2's pair"
    );
    assert!(
        !table.links().in_use(&pair(2), inbound),
        "precondition: no link uses the dial's own connection after the move"
    );
    assert!(
        retired(&out).contains(&pair(2)),
        "defect: the move left the dial's own connection open with no link using it: {out:?}"
    );
}

/// The smaller node's crossing, its peering promoted unheard from the
/// larger node's msg1 and then moved onto its own dial, which makes it
/// heard: the replay memory of the msg1 that promoted it goes, as the node
/// forgets it at the move, and a silent session counted before stays, since
/// only a frame forgets that.
///
/// Records current behaviour (rule S-27: the silent sessions kept): open to change by decision.
/// Its other assertions are not.
#[test]
fn a_move_that_makes_the_peering_heard_forgets_its_replay_memory_and_keeps_its_silent_sessions() {
    let mut table = Table::new(small(), Params::default());
    let params = Params::default();
    table
        .gates
        .ended(large(), Some(E1), None, t(0), None, &params);
    let dialed = opened(&go(&mut table, Input::Dial(dial(large(), 1, 2)), 0));
    let inbound = answered(&hi(&mut table, large(), 2, 12, 0));
    go(&mut table, Input::Sent { link: inbound }, 0);
    let before = (
        table.held(&large()).map(|h| h.heard),
        table.gates().replays(&large()),
        table.gates().silent(&large()),
    );
    let msg2 = Input::Msg2 {
        link: dialed,
        epoch: E1,
        from: pair(2),
    };
    go(&mut table, msg2, 0);
    assert_eq!(
        before,
        (Some(false), 1, Some(1)),
        "precondition: the peering is promoted unheard, its msg1 remembered, one silent session counted"
    );
    assert_eq!(
        table.held(&large()).map(|h| (h.link, h.heard)),
        Some((dialed, true)),
        "precondition: the move holds the peering on the dial, heard"
    );
    assert_eq!(
        (
            table.gates().replays(&large()),
            table.gates().silent(&large())
        ),
        (0, Some(1)),
        "defect: the move that made the peering heard did not forget its replay memory alone"
    );
}

/// A peering of the larger node promoted unheard from its msg1 ends with no
/// frame, which counts a silent session and leaves the msg1 in the replay
/// memory; then this node's own dial to it completes, heard from its
/// install, and its first frame comes. As the node, the frame forgets the
/// silent sessions and keeps the replay memory, which only a frame or a
/// move that makes a peering heard forgets.
///
/// Records current behaviour (rule S-36: the replay memory kept): open to change by decision.
/// Its other assertions are not.
#[test]
fn a_frame_on_a_peering_heard_from_its_install_keeps_the_replay_memory_and_forgets_the_silent_sessions()
 {
    let mut table = Table::new(small(), Params::default());
    let inbound = answered(&hi(&mut table, large(), 2, 12, 0));
    go(&mut table, Input::Sent { link: inbound }, 0);
    go(&mut table, Input::Ended { peer: large() }, 1_000);
    let dialed = opened(&go(&mut table, Input::Dial(dial(large(), 3, 2)), 2_000));
    let msg2 = Input::Msg2 {
        link: dialed,
        epoch: E1,
        from: pair(2),
    };
    go(&mut table, msg2, 2_000);
    let before = (
        table.held(&large()).map(|h| (h.heard, h.last.is_some())),
        table.gates().replays(&large()),
        table.gates().silent(&large()),
    );
    let frame = Input::Heard {
        peer: large(),
        from: pair(2),
        kind: heartbeat(),
    };
    go(&mut table, frame, 3_000);
    assert_eq!(
        before,
        (Some((true, false)), 1, Some(1)),
        "precondition: the dial's peering is heard with no frame yet, one msg1 remembered, one silent session counted"
    );
    assert_eq!(
        (
            table.gates().replays(&large()),
            table.gates().silent(&large())
        ),
        (1, None),
        "defect: the frame on a peering heard from its install did not keep the replay memory and forget the silent sessions"
    );
}

/// This node's own dial completes, so its peering is heard from its
/// install, and the peer is removed before one frame of the session comes.
/// As the node, the session counts toward the identity's silent-session
/// back-off, which reads whether the session carried a frame, not whether
/// the peering was heard; a second dial whose session carries a frame
/// before it ends counts nothing more.
///
/// Records current behaviour (rule S-38: an own dial's session counts): open to change by
/// decision. Its other assertions are not.
#[test]
fn an_own_dials_session_that_ends_before_the_peers_first_frame_counts_as_a_silent_session() {
    let mut table = Table::new(small(), Params::default());
    let first = opened(&go(&mut table, Input::Dial(dial(large(), 1, 2)), 0));
    let msg2 = Input::Msg2 {
        link: first,
        epoch: E1,
        from: pair(2),
    };
    go(&mut table, msg2, 0);
    let before = table.held(&large()).map(|h| (h.heard, h.last.is_some()));
    go(&mut table, Input::Dead { peer: large() }, 1_000);
    assert_eq!(
        before,
        Some((true, false)),
        "precondition: the dial's peering is heard from its install with no frame yet"
    );
    assert_eq!(
        table.gates().silent(&large()),
        Some(1),
        "defect: an own dial's session that ended before the peer's first frame did not count as a silent session"
    );
    let second = opened(&go(&mut table, Input::Dial(dial(large(), 2, 2)), 2_000));
    let msg2 = Input::Msg2 {
        link: second,
        epoch: E1,
        from: pair(2),
    };
    go(&mut table, msg2, 2_000);
    let frame = Input::Heard {
        peer: large(),
        from: pair(2),
        kind: heartbeat(),
    };
    go(&mut table, frame, 2_500);
    go(&mut table, Input::Dead { peer: large() }, 3_000);
    assert_eq!(
        table.gates().silent(&large()),
        None,
        "a session that carried a frame forgot the count and added nothing to it"
    );
}

#[test]
fn a_late_second_dial_in_order_retires_the_link_moved_off() {
    let mut table = Table::new(large(), Params::default());
    let first = opened(&go(&mut table, Input::Dial(dial(small(), 1, 1)), 0));
    let msg2 = Input::Msg2 {
        link: first,
        epoch: E1,
        from: pair(1),
    };
    go(&mut table, msg2, 0);
    let second = opened(&go(&mut table, Input::Dial(dial(small(), 2, 5)), 2_000));
    let msg2 = Input::Msg2 {
        link: second,
        epoch: E1,
        from: pair(5),
    };
    let out = go(&mut table, msg2, 2_000);
    assert_eq!(table.held(&small()).map(|h| h.link), Some(second));
    let retired = Output::Retire {
        link: first,
        closes: alloc::vec![pair(1)],
    };
    assert!(
        out.contains(&retired),
        "the link moved off is retired: {out:?}"
    );
}

#[test]
fn a_move_resets_peer_data() {
    let (_, _, _, out) = crossing();
    let reset = Output::Reset {
        peer: large(),
        transition: Transition::Move,
    };
    assert!(out.contains(&reset));
}

/// The connections the table's outputs `out` close for a released path.
fn released(out: &[Output]) -> Vec<Pair> {
    out.iter()
        .find_map(|o| {
            if let Output::Release { closes, .. } = o {
                Some(closes.clone())
            } else {
                None
            }
        })
        .unwrap_or_default()
}

/// The table and a shell's record of a link read each bundle report the
/// same way, through `Links::mirror`: a switch adds the path Live, a state
/// change sets its state, a move keeps its state at the new pair, and a
/// release drops it and closes its connection. Each record is held to the
/// paths stated here, so each of the table's switches over those reports
/// turns this red.
#[test]
fn the_table_and_the_record_read_the_mirror_the_same_way() {
    let (mut table, link) = dialer(1);
    let mut record = Links::new();
    let at = record.open(pair(1), Dir::Outbound, Holder::Peer(large()));
    let reports = |l: LinkNo| {
        [
            switched(l, 5),
            Input::State {
                link: l,
                pair: pair(5),
                proven: Proven::Probing,
            },
            Input::Moved {
                link: l,
                from: pair(5),
                to: pair(6),
                roam: false,
            },
            Input::State {
                link: l,
                pair: pair(6),
                proven: Proven::Live,
            },
            Input::Released {
                link: l,
                pair: pair(6),
                keep: false,
            },
        ]
    };
    let expected = [
        (alloc::vec![(pair(5), Proven::Live)], alloc::vec![]),
        (alloc::vec![(pair(5), Proven::Probing)], alloc::vec![]),
        (alloc::vec![(pair(6), Proven::Probing)], alloc::vec![]),
        (alloc::vec![(pair(6), Proven::Live)], alloc::vec![]),
        (alloc::vec![], alloc::vec![pair(6)]),
    ];
    for ((to_table, to_record), (paths, closes)) in
        reports(link).into_iter().zip(reports(at)).zip(expected)
    {
        let shown = alloc::format!("{to_record:?}");
        let out = go(&mut table, to_table, 0);
        let closed = record.mirror(&to_record);
        assert_eq!(
            record.get(at).expect("the record holds the link").paths,
            paths,
            "the record after {shown}"
        );
        assert_eq!(closed, closes, "the record's closes after {shown}");
        assert_eq!(
            table
                .links()
                .get(link)
                .expect("the table holds the link")
                .paths,
            paths,
            "the table after {shown}"
        );
        assert_eq!(released(&out), closes, "the table's closes after {shown}");
    }
}

/// Records current behaviour (rules S-12 and S-14: the link before the msg1, and a failed
/// connect's retire alone): open to change by decision. Its other assertions are not.
#[test]
fn a_connecting_dials_pair_is_in_use_before_its_msg1_and_a_failed_connect_retires_it_with_no_lease()
{
    let mut table = Table::new(small(), Params::default());
    let connecting = Input::Connecting {
        peer: large(),
        to: pair(7),
        resends: None,
    };
    let link = opened(&go(&mut table, connecting, 0));
    assert!(
        table.links().derived().contains(&(pair(7), link))
            && table.links().in_use(&pair(7), LinkNo(u64::MAX)),
        "defect: a connecting dial's address is not in the index or in use before its msg1"
    );
    assert!(table.legs().get(link).is_none(), "no leg before the msg1");
    let out = table.step(Input::ConnectFailed { link }, t(500));
    assert_eq!(
        out,
        [Output::Retire {
            link,
            closes: alloc::vec![],
        }],
        "the failed connect retires the link, closes nothing and frees no lease"
    );
    assert!(table.links().get(link).is_none());
}

/// A dial on a connection still to be opened is given up before its msg1:
/// its connect failed, or its msg1 could not be built. Its link is retired
/// and, as the node closes nothing for a dial it gives up before its msg1,
/// no connection is closed, though no other link uses the pair it dialed.
#[test]
fn a_dial_given_up_while_connecting_closes_nothing() {
    let mut table = Table::new(small(), Params::default());
    let connecting = Input::Connecting {
        peer: large(),
        to: pair(7),
        resends: None,
    };
    let link = opened(&go(&mut table, connecting, 0));
    let unused = !table.links().in_use(&pair(7), link);
    let out = table.step(Input::ConnectFailed { link }, t(500));
    assert!(unused, "precondition: no other link uses the pair dialed");
    assert_eq!(
        out,
        [Output::Retire {
            link,
            closes: alloc::vec![],
        }],
        "defect: a dial given up while connecting closed the pair it dialed"
    );
    assert!(table.links().get(link).is_none(), "the link is retired");
}

/// Records current behaviour (rule S-11: a dial's bookkeeping): open to change by decision. Its
/// other assertions are not.
#[test]
fn a_dial_after_its_connect_starts_its_leg_on_the_link_the_connect_opened() {
    let mut table = Table::new(small(), Params::default());
    let connecting = Input::Connecting {
        peer: large(),
        to: pair(8),
        resends: Some(2),
    };
    let link = opened(&go(&mut table, connecting, 0));
    let msg1 = Dial {
        link: Some(link),
        ..dial(large(), 1, 8)
    };
    let out = go(&mut table, Input::Dial(msg1), 200);
    assert!(
        out.is_empty(),
        "defect: the dial after its connect opens another link, got {out:?}"
    );
    let leg = table
        .legs()
        .get(link)
        .expect("the leg is on the connect's link");
    assert_eq!(leg.peer(), Some(large()));
    // The connect's cap of two resends holds, not the configured five.
    let mut resends = Vec::new();
    for at in [1_200, 3_200, 7_200] {
        for o in drain(table.poll(t(at))) {
            if let Output::Resend { link: l, .. } = o {
                assert_eq!(l, link, "the resend is on the connect's link");
                resends.push(at);
                go(&mut table, Input::Sent { link }, at);
            }
        }
    }
    assert_eq!(resends, [1_200, 3_200], "the connect's resend cap holds");

    let stray = Dial {
        link: Some(LinkNo(99)),
        ..dial(large(), 2, 9)
    };
    let out = table.step(Input::Dial(stray), t(7_300));
    let [Output::Free { lease }] = <[Output; 1]>::try_from(out).expect("one output") else {
        panic!("a dial naming a link no connect holds frees its lease alone");
    };
    assert_eq!(lease.release(), 2);
}

/// The `Swapped` output in `out`, as `(own, unpin)`.
fn swapped(out: &[Output]) -> Option<(bool, bool)> {
    out.iter().find_map(|o| {
        if let Output::Swapped { own, unpin, .. } = o {
            Some((*own, *unpin))
        } else {
            None
        }
    })
}

/// The msg2 of `small()`'s dial on `link`, from `port`, at `at`.
fn msg2(table: &mut Table<TestInstant>, link: LinkNo, port: u16, at: u64) -> Vec<Output> {
    go(
        table,
        Input::Msg2 {
            link,
            epoch: E1,
            from: pair(port),
        },
        at,
    )
}

#[test]
fn a_move_onto_a_later_dial_to_a_peer_held_on_the_link_it_dialled_ends_the_pin() {
    // The smaller node holds the larger on the link the larger dialed (an
    // answered msg1), dials it again at another address, and the
    // same-epoch msg2 moves it: the held link was not this node's dial, but
    // the dial was made while the peer was held on it.
    let (mut table, inbound) = responder(small(), 1, 3);
    let dialed = opened(&go(&mut table, Input::Dial(dial(large(), 2, 5)), 1_000));
    let out = msg2(&mut table, dialed, 5, 1_100);
    assert_eq!(
        table.held(&large()).map(|h| h.link),
        Some(dialed),
        "precondition: the msg2 moved the peer off {inbound:?} onto the dial"
    );
    assert_eq!(
        swapped(&out),
        Some((false, true)),
        "defect: the pin of a peer held on the link it dialed is kept at a move onto a later dial"
    );
}

#[test]
fn a_move_onto_a_dial_made_before_the_peer_was_held_keeps_the_pin() {
    // The dial starts with the peer not held; the peer's msg1 is answered
    // and installs it on the link it dialed; then the dial's msg2 moves it.
    let mut table = Table::new(small(), Params::default());
    let dialed = opened(&go(&mut table, Input::Dial(dial(large(), 1, 5)), 0));
    let inbound = answered(&hi(&mut table, large(), 2, 3, 100));
    go(&mut table, Input::Sent { link: inbound }, 100);
    assert!(
        table.held(&large()).is_some_and(|h| h.link == inbound),
        "precondition: the answer installed the peer"
    );
    let out = msg2(&mut table, dialed, 5, 200);
    assert_eq!(table.held(&large()).map(|h| h.link), Some(dialed));
    assert_eq!(
        swapped(&out),
        Some((false, false)),
        "a dial made before the peer was held keeps the pin"
    );
}

#[test]
fn a_second_dial_made_before_the_peer_was_held_and_answered_after_a_crossing_ends_the_pin() {
    // Two dials before the peer is held; its msg1 is answered and installs
    // it; the first dial's msg2 moves it (the crossing), and the second's
    // then moves it again, off a link this node dialed.
    let mut table = Table::new(small(), Params::default());
    let first = opened(&go(&mut table, Input::Dial(dial(large(), 1, 5)), 0));
    let second = opened(&go(&mut table, Input::Dial(dial(large(), 2, 6)), 0));
    let inbound = answered(&hi(&mut table, large(), 3, 3, 100));
    go(&mut table, Input::Sent { link: inbound }, 100);
    let crossing = msg2(&mut table, first, 5, 200);
    assert_eq!(
        swapped(&crossing),
        Some((false, false)),
        "precondition: the crossing moves the peer and keeps the pin"
    );
    let out = msg2(&mut table, second, 6, 300);
    assert_eq!(table.held(&large()).map(|h| h.link), Some(second));
    assert_eq!(
        swapped(&out),
        Some((true, true)),
        "a move off this node's own dial ends the pin"
    );
}

/// The outputs `out`, each named by its variant, in order.
fn kinds(out: &[Output]) -> Vec<&'static str> {
    out.iter()
        .map(|o| match o {
            Output::Opened { .. } => "Opened",
            Output::Ask { .. } => "Ask",
            Output::Answer { .. } => "Answer",
            Output::Resend { .. } => "Resend",
            Output::Rekey { .. } => "Rekey",
            Output::Install(_) => "Install",
            Output::Reset { .. } => "Reset",
            Output::Remove { .. } => "Remove",
            Output::Retire { .. } => "Retire",
            Output::Release { .. } => "Release",
            Output::Close { .. } => "Close",
            Output::Free { .. } => "Free",
            Output::Swapped { .. } => "Swapped",
            Output::Turned { .. } => "Turned",
            Output::Retry { .. } => "Retry",
            Output::Reject { .. } => "Reject",
            Output::Hold { .. } => "Hold",
            Output::Settle { .. } => "Settle",
            Output::Flow(x) => match *x {},
        })
        .collect()
}

/// A msg1 at a new epoch from the held peer `large()`, msg1 `n`.
fn restart(n: u32, port: u16) -> Input {
    Input::Msg1 {
        read: read(large(), n, port, E2),
        reachable: true,
    }
}

#[test]
fn a_refused_msg1_asks_for_no_answer() {
    // The current node classifies a msg1 and runs its late check before it
    // writes a msg2 or draws an index (`handle_msg1`), so a refused msg1
    // costs neither.
    let (mut table, _) = responder(small(), 10, 9);
    let out = go(&mut table, restart(11, 9), 500);
    assert!(
        kinds(&out).contains(&"Reject"),
        "precondition: a restart inside the unheard floor is refused: {out:?}"
    );
    assert!(
        asked(&out).is_none(),
        "defect: a refused msg1 asks for an answer: {out:?}"
    );
    assert!(
        !kinds(&out).contains(&"Free"),
        "and hands back no lease, since it took none: {out:?}"
    );
}

#[test]
fn a_rekey_msg1_asks_for_no_answer() {
    // A same-epoch msg1 of a held peer is the rekey machine's to answer.
    let (mut table, _) = responder(small(), 10, 9);
    let out = go(&mut table, msg1(large(), 11, 9), 2_000);
    assert!(
        kinds(&out).contains(&"Rekey"),
        "precondition: the msg1 goes to the rekey machine: {out:?}"
    );
    assert!(
        asked(&out).is_none(),
        "defect: a rekey msg1 asks the core's shell for an answer: {out:?}"
    );
    assert!(
        !kinds(&out).contains(&"Free"),
        "and hands back no lease, since it took none: {out:?}"
    );
}

#[test]
fn an_abandoned_answer_frees_its_link_and_takes_no_lease() {
    // The shell's late check refuses a msg1 the core admitted: the link the
    // msg1 opened is retired, and no leg ever held a lease for it.
    let mut table = Table::new(small(), Params::default());
    let out = go(&mut table, msg1(large(), 10, 9), 0);
    let link = asked(&out).expect("precondition: the msg1 is admitted");
    assert!(indexed(&table, 9, link), "precondition: its link is open");
    let out = go(
        &mut table,
        Input::Abandon {
            link,
            authorized: false,
        },
        0,
    );
    assert_eq!(
        kinds(&out),
        ["Retire"],
        "the abandon retires the link and frees nothing: {out:?}"
    );
    assert!(table.links().get(link).is_none(), "its link is retired");
    assert!(!indexed(&table, 9, link), "and leaves the index");
    assert!(table.legs().get(link).is_none(), "no leg was opened");
    assert!(table.held(&large()).is_none(), "and no peer installed");
    let late = table.step(reply(link, 10), t(0));
    assert_eq!(
        kinds(&late),
        ["Free"],
        "an answer to the abandoned ask hands its lease back: {late:?}"
    );
    drain(late);
    assert!(table.legs().get(link).is_none(), "and opens no leg");
}

#[test]
fn a_restarts_teardown_comes_at_its_legs_first_frame_after_its_answer_is_asked_for() {
    // The restart is classified and admitted before its answer is asked
    // for, once, as a leg beside the held peer; the teardown, and the note
    // that the peer was lost, come only at the leg's first frame.
    let (mut table, _) = responder(small(), 10, 9);
    let out = go(&mut table, restart(11, 9), 2_000);
    let order = kinds(&out);
    assert_eq!(
        order,
        ["Ask"],
        "defect: the restart's msg1 did more than ask for its answer once: {out:?}"
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Ask { leg: true, .. })),
        "precondition: the answer opens a leg beside the held peer: {out:?}"
    );
    let link = asked(&out).expect("an ask");
    go(&mut table, reply(link, 11), 2_000);
    go(&mut table, Input::Sent { link }, 2_000);
    assert!(
        table.held(&large()).is_some_and(|h| h.link != link),
        "precondition: the held peer stays until the leg's first frame"
    );
    let out = leg_frame(&mut table, link, pair(9), 2_100);
    let order = kinds(&out);
    let removed = order.iter().position(|k| *k == "Remove");
    let retry = order.iter().position(|k| *k == "Retry");
    assert!(
        removed.is_some() && retry.is_some(),
        "defect: the leg's first frame did not tear the held peer down and note it lost: {order:?}"
    );
}

/// A table for `small()` with a max-peers cap of `peers`, holding
/// `held` peers, each from its own answered msg1.
fn capped(peers: usize, held: u8) -> Table<TestInstant> {
    let params = Params {
        peers,
        ..Params::default()
    };
    let mut table = Table::new(small(), params);
    for n in 0..held {
        let peer = NodeAddr::from_bytes([10 + n; 16]);
        let link = answered(&hi(&mut table, peer, (10 + n).into(), (10 + n).into(), 0));
        go(&mut table, Input::Sent { link }, 0);
        assert!(
            table.held(&peer).is_some(),
            "precondition: {peer:?} is held"
        );
    }
    table
}

/// Whether `out` refuses for the max-peers cap.
fn cap(out: &[Output]) -> bool {
    out.iter().any(|o| {
        matches!(
            o,
            Output::Reject {
                why: Denial::Cap,
                ..
            }
        )
    })
}

#[test]
fn a_msg1_from_a_new_identity_at_the_peer_cap_is_refused_before_any_answer() {
    // The node's early gate drops a msg1 from an identity it does not hold
    // at `max_peers`, before any msg2 and before the restart gates.
    let mut table = capped(2, 2);
    let out = go(&mut table, msg1(large(), 1, 1), 0);
    assert!(
        cap(&out),
        "defect: a new identity's msg1 at the peer cap is not refused for it: {out:?}"
    );
    assert!(asked(&out).is_none(), "and no answer is asked for: {out:?}");
    assert!(table.legs().answering() == 0, "no leg is opened");
    assert!(table.held(&large()).is_none());
}

#[test]
fn a_replacement_for_an_identity_not_held_at_the_peer_cap_is_refused_before_any_answer() {
    // The rekey machine asks for a replacement only for a held peer, but
    // the core takes the input as given: one for an identity it does not
    // hold is a msg1 from a new identity, refused at the cap before any
    // answer, not answered and then refused at its install.
    let mut table = capped(2, 2);
    let Input::Msg1 { read, .. } = msg1(large(), 1, 1) else {
        unreachable!("msg1 builds a msg1");
    };
    let out = go(&mut table, Input::Replace(read), 0);
    assert!(
        cap(&out) && asked(&out).is_none(),
        "defect: a replacement for an identity not held at the peer cap is answered: {out:?}"
    );
    assert!(table.legs().answering() == 0, "no leg is opened");
    assert!(table.held(&large()).is_none());
}

#[test]
fn a_held_identity_at_the_peer_cap_restarts_as_before() {
    // The cap counts identities not held: a held peer's restart is held as
    // a leg, and replaces it at the leg's first frame, at the cap as it
    // would below it.
    let mut table = capped(2, 2);
    let peer = NodeAddr::from_bytes([10; 16]);
    let restart = Input::Msg1 {
        read: read(peer, 20, 10, E2),
        reachable: true,
    };
    let out = greet(&mut table, restart, 20, 2_000);
    assert!(
        !cap(&out),
        "a held identity is not refused for the cap: {out:?}"
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Ask { leg: true, .. })),
        "the restart is held as a leg: {out:?}"
    );
    let link = answered(&out);
    let out = go(&mut table, Input::Sent { link }, 2_000);
    assert!(!cap(&out), "its answer's send is not refused: {out:?}");
    let out = leg_frame(&mut table, link, pair(10), 2_100);
    assert!(
        !cap(&out),
        "and its first frame installs it at the cap: {out:?}"
    );
    assert!(
        out.contains(&Output::Remove {
            peer,
            why: Why::Restart,
        }),
        "the leg's first frame tears the held peer down: {out:?}"
    );
    assert_eq!(table.held(&peer).map(|h| h.link), Some(link));
}

#[test]
fn a_dial_completing_to_a_new_identity_at_the_peer_cap_is_not_installed() {
    // The node refuses a promotion at `max_peers` and frees its index; the
    // dial's link goes with it.
    let mut table = capped(2, 2);
    let link = opened(&go(&mut table, Input::Dial(dial(large(), 1, 1)), 0));
    let msg2 = Input::Msg2 {
        link,
        epoch: E1,
        from: pair(1),
    };
    let out = table.step(msg2, t(0));
    let freed = out.iter().any(|o| matches!(o, Output::Free { .. }));
    let installed = out.iter().any(|o| matches!(o, Output::Install(_)));
    let out = drain(out);
    assert!(
        cap(&out) && !installed,
        "defect: a dial to a new identity at the peer cap installs it: {out:?}"
    );
    assert!(freed, "its lease comes back: {out:?}");
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Retire { link: l, .. } if *l == link)),
        "and its link is retired: {out:?}"
    );
    assert!(table.held(&large()).is_none());
    assert!(table.legs().get(link).is_none());
    assert!(table.links().get(link).is_none());
}

/// Records current behaviour (rule S-02: the refusal of an install the max-peers cap fills
/// before): open to change by decision. Its other assertions are not.
#[test]
fn an_answer_sent_to_a_new_identity_once_the_peer_cap_filled_is_not_installed() {
    // Two msg1s are admitted below the cap; the second's answer goes out
    // first and fills it. The node refuses the first's promotion at
    // `max_peers` and frees its index; its link goes with it.
    let mut table = capped(2, 1);
    let other = NodeAddr::from_bytes([3; 16]);
    let first = answered(&hi(&mut table, large(), 1, 1, 0));
    let second = answered(&hi(&mut table, other, 2, 2, 0));
    go(&mut table, Input::Sent { link: second }, 0);
    assert!(
        table.held(&other).is_some(),
        "precondition: the second answer filled the cap"
    );
    let out = table.step(Input::Sent { link: first }, t(0));
    let freed = out.iter().any(|o| matches!(o, Output::Free { .. }));
    let installed = out.iter().any(|o| matches!(o, Output::Install(_)));
    let out = drain(out);
    assert!(
        cap(&out) && !installed,
        "defect: an answer sent to a new identity at the peer cap installs it: {out:?}"
    );
    assert!(freed, "its lease comes back: {out:?}");
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Retire { link: l, .. } if *l == first)),
        "and its link is retired: {out:?}"
    );
    assert!(table.held(&large()).is_none());
    assert!(table.legs().get(first).is_none());
    assert!(table.links().get(first).is_none());
}

#[test]
fn a_zero_peer_cap_admits_any_number() {
    // `max_peers` 0 means no cap.
    let mut table = capped(0, 3);
    let out = go(&mut table, msg1(large(), 1, 1), 0);
    assert!(!cap(&out), "nothing is refused for the cap: {out:?}");
    assert!(asked(&out).is_some(), "the msg1 is admitted: {out:?}");
}

#[test]
fn a_switch_moves_the_held_record_to_the_new_active_path_in_the_table() {
    // The bundle switched the link's active path from the setup address to
    // a second path; the bundle and the node hold the peer there now.
    let (mut table, link) = dialer(1);
    assert_eq!(
        table.held(&large()).map(|h| h.current.clone()),
        Some(pair(1)),
        "precondition: the peer is held at the dial's address"
    );
    go(&mut table, switched(link, 5), 0);
    assert_eq!(
        table.held(&large()).map(|h| h.current.clone()),
        Some(pair(5)),
        "defect: the core keeps the peer at the path switched away from"
    );
}

/// The pair at `port` on a second transport.
fn other(port: u16) -> Pair {
    Pair {
        transport: TransportId::new(2),
        addr: TransportAddr::from_string(&alloc::format!("10.0.0.1:{port}")),
    }
}

/// The roam resets among `out`.
fn roams(out: &[Output]) -> usize {
    out.iter()
        .filter(|o| {
            matches!(
                o,
                Output::Reset {
                    transition: Transition::Roam,
                    ..
                }
            )
        })
        .count()
}

#[test]
fn a_frame_from_another_transport_moves_nothing_in_the_core() {
    // A one-path bundle follows a frame's source on its own transport only;
    // a frame from another transport leaves the bundle, and the node, with
    // the peer at the active path.
    let (mut table, _) = dialer(1);
    let heard = Input::Heard {
        peer: large(),
        from: other(1),
        kind: heartbeat(),
    };
    let out = go(&mut table, heard, 1_000);
    let h = table
        .held(&large())
        .expect("precondition: the peer is held");
    assert_eq!(
        (h.heard, h.last),
        (true, Some(t(1_000))),
        "the frame sets the peering heard and its last frame"
    );
    assert_eq!(
        (h.current.clone(), roams(&out)),
        (pair(1), 0),
        "defect: the frame moved the core's record of the peer off the active path"
    );
}

/// Records current behaviour (rule S-34: the one reset at a roam): open to change by decision.
/// Its other assertions are not.
#[test]
fn a_one_path_roam_moves_the_cores_record_and_resets_once() {
    // The frame from the new address, then the bundle's roam to it, as a
    // shell feeds them: the roam moves the peer and resets once.
    let (mut table, link) = dialer(1);
    let heard = Input::Heard {
        peer: large(),
        from: pair(4),
        kind: heartbeat(),
    };
    let mut out = go(&mut table, heard, 1_000);
    let roam = Input::Moved {
        link,
        from: pair(1),
        to: pair(4),
        roam: true,
    };
    out.extend(go(&mut table, roam, 1_000));
    assert_eq!(
        table.held(&large()).map(|h| h.current.clone()),
        Some(pair(4)),
        "defect: the roam left the core's record of the peer at the pair it left"
    );
    assert_eq!(
        roams(&out),
        1,
        "defect: the roam did not reset exactly once"
    );
}

/// Records current behaviour (rule S-34: no reset at a follow): open to change by decision. Its
/// other assertions are not.
#[test]
fn a_path_the_bundle_followed_moves_the_cores_record_and_resets_nothing() {
    // The link holds two paths. A NAT rebinds the peer's address of the
    // active path, and the bundle follows a path message from there: the
    // frame, then the bundle's move, as a shell feeds them. The node runs
    // that move as a column of its own, Follow, and resets nothing as a
    // roam.
    let (mut table, link) = dialer(1);
    let second = Input::State {
        link,
        pair: pair(5),
        proven: Proven::Live,
    };
    go(&mut table, second, 0);
    let heard = Input::Heard {
        peer: large(),
        from: pair(4),
        kind: heartbeat(),
    };
    let mut out = go(&mut table, heard, 1_000);
    let follow = Input::Moved {
        link,
        from: pair(1),
        to: pair(4),
        roam: false,
    };
    out.extend(go(&mut table, follow, 1_000));
    assert_eq!(
        table.held(&large()).map(|h| h.current.clone()),
        Some(pair(4)),
        "defect: the follow left the core's record of the peer at the pair it left"
    );
    assert_eq!(
        roams(&out),
        0,
        "defect: the follow reset the peer's data as a roam"
    );
}

#[test]
fn a_switch_to_an_acknowledged_path_leaves_it_acknowledged() {
    // The bundle hands over to a path acknowledged and not Live, a Suspect
    // one say, and holds it acknowledged: the switch records it so.
    let (mut table, link) = dialer(1);
    let acked = Input::State {
        link,
        pair: pair(5),
        proven: Proven::Acked,
    };
    go(&mut table, acked, 0);
    let handover = Input::Switched {
        link,
        to: pair(5),
        proven: Proven::Acked,
    };
    go(&mut table, handover, 0);
    let rec = table.links().get(link).expect("the table holds the link");
    assert_eq!(
        rec.paths,
        alloc::vec![(pair(5), Proven::Acked)],
        "defect: the switch recorded the acknowledged path as Live"
    );
    assert_eq!(
        table.held(&large()).map(|h| h.current.clone()),
        Some(pair(5)),
        "and the peer is held there"
    );
}

/// A table holding the larger node, heard, from its msg1 1 at port 9,
/// at 40 s: past both floors.
fn held_heard() -> Table<TestInstant> {
    let mut table = Table::new(small(), Params::default());
    let out = hi(&mut table, large(), 1, 9, 0);
    let link = answered(&out);
    go(&mut table, Input::Sent { link }, 0);
    go(
        &mut table,
        Input::Heard {
            peer: large(),
            from: pair(9),
            kind: heartbeat(),
        },
        40_000,
    );
    table
}

/// Redial `n` of the larger node from `port`, answered and sent at `at`:
/// the leg's link.
fn redialed(table: &mut Table<TestInstant>, n: u32, port: u16, at: u64) -> LinkNo {
    let out = greet(table, Input::Redial(read(large(), n, port, E1)), n, at);
    let link = answered(&out);
    let out = go(table, Input::Sent { link }, at);
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::Opened { .. } | Output::Remove { .. })),
        "defect: a redial's sent answer installed or removed: {out:?}"
    );
    link
}

#[test]
fn a_redial_opens_a_leg_and_leaves_the_held_peer() {
    let mut table = held_heard();
    let before = table.held(&large()).map(|h| h.link);
    let link = redialed(&mut table, 2, 8, 40_100);
    assert_eq!(table.held(&large()).map(|h| h.link), before);
    assert_eq!(table.redialing(&large()), Some(link));
    assert!(table.legs().get(link).is_some());
}

/// Once sent, a stored answer answers only the msg1 it was written for:
/// another msg1 from its address, such as a fresh dial of the peer or a
/// capture spoofed from it, is read and classified, as the node reads it,
/// while the byte-identical resend still draws the stored msg2.
#[test]
fn a_msg1_from_the_address_of_a_sent_answer_is_read_unless_it_is_the_msg1_answered() {
    let mut table = held_heard();
    let link = redialed(&mut table, 2, 8, 40_100);
    let stored = Output::Answer {
        link,
        msg2: answer(2),
        stored: true,
    };
    let other = go(&mut table, msg1(large(), 3, 8), 40_200);
    assert!(
        !other.contains(&stored),
        "defect: another msg1 from a sent answer's address drew its stored msg2: {other:?}"
    );
    assert!(
        other.iter().any(|o| matches!(o, Output::Rekey { .. })),
        "the other msg1 is classified as the held peer's: {other:?}"
    );
    let resend = go(&mut table, msg1(large(), 2, 8), 40_300);
    assert!(
        resend.contains(&stored),
        "the answered msg1's resend draws the stored msg2: {resend:?}"
    );
}

#[test]
fn a_frame_under_a_sent_redial_leg_replaces_the_held_peer_for_redial() {
    let mut table = held_heard();
    let old = table.held(&large()).map(|h| h.link).expect("held");
    let link = redialed(&mut table, 2, 8, 40_100);
    let out = go(
        &mut table,
        Input::LegHeard {
            link,
            from: pair(8),
            seen: Seen::default(),
        },
        40_200,
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Remove {
                why: Why::Redial,
                ..
            }
        )) && out.iter().any(
            |o| matches!(o, Output::Retire { link: l, closes } if *l == old && closes.is_empty())
        ) && out.iter().any(|o| matches!(
            o,
            Output::Reset {
                transition: Transition::Replace,
                ..
            }
        )),
        "defect: the leg's frame did not replace the peer for a redial: {out:?}"
    );
    // The frame that proved the redial is heard as any frame is.
    go(
        &mut table,
        Input::Heard {
            peer: large(),
            from: pair(8),
            kind: heartbeat(),
        },
        40_200,
    );
    let h = table.held(&large()).expect("held");
    assert!(h.link == link && h.heard && h.current == pair(8));
    assert_eq!(table.redialing(&large()), None);
}

#[test]
fn a_redial_leg_reaped_at_its_deadline_leaves_the_held_peer() {
    let mut table = held_heard();
    let old = table.held(&large()).map(|h| h.link);
    let link = redialed(&mut table, 2, 8, 40_100);
    let out = drain(table.poll(t(40_100 + 30_000)));
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Retire { link: l, .. } if *l == link)),
        "the leg is reaped: {out:?}"
    );
    assert_eq!(table.held(&large()).map(|h| h.link), old);
    assert_eq!(table.redialing(&large()), None);
    let late = go(
        &mut table,
        Input::LegHeard {
            link,
            from: pair(8),
            seen: Seen::default(),
        },
        70_200,
    );
    assert!(
        late.is_empty(),
        "a reaped leg is heard by nothing: {late:?}"
    );
}

#[test]
fn a_redial_leg_whose_peer_is_gone_installs_at_its_send_and_is_no_longer_a_redial() {
    let mut table = held_heard();
    let out = greet(
        &mut table,
        Input::Redial(read(large(), 2, 8, E1)),
        2,
        40_100,
    );
    let link = answered(&out);
    go(&mut table, Input::Dead { peer: large() }, 40_150);
    let out = go(&mut table, Input::Sent { link }, 40_200);
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Reset {
                transition: Transition::Promote,
                ..
            }
        )),
        "{out:?}"
    );
    assert_eq!(table.held(&large()).map(|h| h.link), Some(link));
    assert_eq!(table.redialing(&large()), None);
}

#[test]
fn one_redial_leg_per_identity() {
    let mut table = held_heard();
    let first = redialed(&mut table, 2, 8, 40_100);
    let early = greet(
        &mut table,
        Input::Redial(read(large(), 3, 7, E1)),
        3,
        41_099,
    );
    assert!(
        early.iter().any(|o| matches!(
            o,
            Output::Reject {
                why: Denial::Held,
                ..
            }
        )),
        "{early:?}"
    );
    assert_eq!(table.redialing(&large()), Some(first));
    // Held back for 2.5 s from its own first refusal, whatever the leg's age.
    let inside = greet(
        &mut table,
        Input::Redial(read(large(), 3, 7, E1)),
        3,
        43_598,
    );
    assert_eq!(
        table.redialing(&large()),
        Some(first),
        "defect: the second redial abandoned a leg whose answer the peer may just have read: {inside:?}"
    );
    let late = greet(
        &mut table,
        Input::Redial(read(large(), 3, 7, E1)),
        3,
        43_599,
    );
    assert!(
        late.iter()
            .any(|o| matches!(o, Output::Retire { link, .. } if *link == first)),
        "the older leg is abandoned: {late:?}"
    );
    assert_ne!(table.redialing(&large()), Some(first));
}

#[test]
fn the_redial_memory_refuses_a_seen_ephemeral() {
    let mut table = held_heard();
    let first = redialed(&mut table, 2, 8, 40_100);
    go(&mut table, Input::ConnectFailed { link: first }, 40_200);
    let again = greet(
        &mut table,
        Input::Redial(read(large(), 2, 7, E1)),
        2,
        42_000,
    );
    assert!(
        again.iter().any(|o| matches!(
            o,
            Output::Reject {
                why: Denial::Gate(Refusal::Redialed),
                ..
            }
        )),
        "defect: {again:?}"
    );
}

/// The test hook's reap of one leg is a poll's reap of that leg alone: a
/// leg not yet at its deadline is kept, one at it is reaped, its link
/// retired, and another leg at its deadline at the same instant is left
/// for the poll.
#[test]
fn a_reap_of_one_leg_reaps_only_that_leg_and_only_from_its_deadline() {
    let mut table = Table::new(small(), Params::default());
    let first = opened(&go(&mut table, Input::Dial(dial(large(), 1, 1)), 0));
    let other = NodeAddr::from_bytes([3; 16]);
    let second = opened(&go(&mut table, Input::Dial(dial(other, 2, 2)), 0));
    let deadline = Params::default().handshake.as_millis() as u64;
    let early = drain(table.reap_leg(first, t(deadline - 1)));
    let kept = table.legs().get(first).is_some();
    let late = drain(table.reap_leg(first, t(deadline)));
    let (reaped, left) = (
        table.legs().get(first).is_none(),
        table.legs().get(second).is_some(),
    );
    drain(table.close(t(deadline)));
    assert!(
        early.is_empty() && kept,
        "defect: a leg was reaped before its deadline: {early:?}"
    );
    assert!(
        reaped
            && late
                .iter()
                .any(|o| matches!(o, Output::Retire { link, .. } if *link == first)),
        "defect: a leg at its deadline was not reaped with its link retired: {late:?}"
    );
    assert!(
        left,
        "defect: the reap of one leg reaped another at its deadline too"
    );
}

/// A second redial of the identity under the unheard floor of the first
/// is held back, and the first stays pending: the slot rule.
#[test]
fn a_second_redial_within_the_unheard_floor_of_the_first_is_held_back() {
    let mut table = held_heard();
    let first = redialed(&mut table, 2, 8, 40_100);
    let early = greet(
        &mut table,
        Input::Redial(read(large(), 3, 7, E1)),
        3,
        40_500,
    );
    let held = early.iter().any(|o| {
        matches!(
            o,
            Output::Reject {
                why: Denial::Held,
                ..
            }
        )
    });
    assert!(
        held && table.redialing(&large()) == Some(first),
        "defect: a second redial within the floor was not held back: {early:?}"
    );
}

/// A redial within the dampener's interval of a swap that replaced a heard
/// peering is refused by the dampener, as a restart there is.
#[test]
fn a_redial_within_the_dampener_of_a_swap_is_refused() {
    let mut table = held_heard();
    let link = redialed(&mut table, 2, 8, 40_100);
    go(
        &mut table,
        Input::LegHeard {
            link,
            from: pair(8),
            seen: Seen::default(),
        },
        40_200,
    );
    go(
        &mut table,
        Input::Heard {
            peer: large(),
            from: pair(8),
            kind: heartbeat(),
        },
        40_300,
    );
    let again = greet(
        &mut table,
        Input::Redial(read(large(), 3, 7, E1)),
        3,
        45_000,
    );
    assert!(
        again.iter().any(|o| matches!(
            o,
            Output::Reject {
                why: Denial::Gate(Refusal::Dampened),
                ..
            }
        )),
        "defect: a redial within the dampener of a swap was answered: {again:?}"
    );
}

/// A redial's answer leaves the held peer as it is: only a frame under the
/// answer's keys replaces it.
#[test]
fn a_redials_answer_leaves_the_held_peer_until_a_frame_proves_it() {
    let mut table = held_heard();
    let old = table.held(&large()).map(|h| h.link);
    let out = greet(
        &mut table,
        Input::Redial(read(large(), 2, 8, E1)),
        2,
        40_100,
    );
    let replaced = out
        .iter()
        .any(|o| matches!(o, Output::Remove { .. } | Output::Install(_)));
    assert!(
        !replaced && table.held(&large()).map(|h| h.link) == old,
        "defect: a redial's answer replaced the held peer with no frame: {out:?}"
    );
}

/// A pending redial's leg that no frame proves is reaped at the handshake
/// deadline, as any answer's is.
#[test]
fn a_pending_redials_leg_is_reaped_at_its_deadline() {
    let mut table = held_heard();
    let link = redialed(&mut table, 2, 8, 40_100);
    let out = drain(table.poll(t(40_100 + 30_000)));
    let reaped = out
        .iter()
        .any(|o| matches!(o, Output::Retire { link: l, .. } if *l == link));
    assert!(
        reaped && table.legs().get(link).is_none(),
        "defect: a pending redial's leg outlived its deadline: {out:?}"
    );
}

/// A redial's leg installed at its send, once the peer it would have
/// replaced is gone, is no longer a pending redial.
#[test]
fn a_redials_leg_installed_at_its_send_is_no_longer_a_pending_redial() {
    let mut table = held_heard();
    let out = greet(
        &mut table,
        Input::Redial(read(large(), 2, 8, E1)),
        2,
        40_100,
    );
    let link = answered(&out);
    go(&mut table, Input::Dead { peer: large() }, 40_150);
    go(&mut table, Input::Sent { link }, 40_200);
    assert_eq!(
        (
            table.held(&large()).map(|h| h.link),
            table.redialing(&large())
        ),
        (Some(link), None),
        "defect: the installed leg is still a pending redial"
    );
}

/// A redial the shell's ACL passed and no session index could be drawn
/// for has its ephemeral noted in the redial memory, as the node notes it
/// before the draw: the same ephemeral is refused as seen afterwards. One
/// the ACL refused leaves no mark.
#[test]
fn a_redial_abandoned_after_its_acl_passed_is_noted_in_the_redial_memory() {
    let mut table = held_heard();
    let out = go(&mut table, Input::Redial(read(large(), 2, 8, E1)), 40_100);
    let link = asked(&out).expect("precondition: the redial is asked for");
    go(
        &mut table,
        Input::Abandon {
            link,
            authorized: true,
        },
        40_100,
    );
    let again = greet(
        &mut table,
        Input::Redial(read(large(), 2, 7, E1)),
        2,
        40_200,
    );
    assert!(
        again.iter().any(|o| matches!(
            o,
            Output::Reject {
                why: Denial::Gate(Refusal::Redialed),
                ..
            }
        )),
        "defect: an authorized redial left no mark in the redial memory: {again:?}"
    );
    let out = go(&mut table, Input::Redial(read(large(), 3, 6, E1)), 40_300);
    let link = asked(&out).expect("precondition: the second redial is asked for");
    go(
        &mut table,
        Input::Abandon {
            link,
            authorized: false,
        },
        40_300,
    );
    let refused = go(&mut table, Input::Redial(read(large(), 3, 5, E1)), 40_400);
    assert!(
        asked(&refused).is_some(),
        "a redial the ACL refused is judged again at its resend: {refused:?}"
    );
}

#[test]
fn a_peer_a_redials_swap_replaces_is_retried() {
    // The node notes the held peering's loss for a reconnect before it
    // promotes the redial's leg, as for a replacement.
    let mut table = held_heard();
    let link = redialed(&mut table, 2, 8, 40_100);
    let out = go(
        &mut table,
        Input::LegHeard {
            link,
            from: pair(8),
            seen: Seen::default(),
        },
        40_200,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Retry { peer } if *peer == large())),
        "defect: the swap asked for no reconnect: {out:?}"
    );
}

#[test]
fn a_redials_swap_installs_the_peer_unheard_and_its_frames_heard_hears_it() {
    // As the node: the redial's leg is promoted unheard, its msg1's
    // ephemeral noted in the replay memory, and the proving frame's own
    // entry, a later one under decrypt workers, hears it.
    let mut table = held_heard();
    let link = redialed(&mut table, 2, 8, 40_100);
    go(
        &mut table,
        Input::LegHeard {
            link,
            from: pair(8),
            seen: Seen::default(),
        },
        40_200,
    );
    let swapped = table.held(&large()).map(|h| (h.link, h.heard, h.last));
    let replays = table.gates().replays(&large());
    go(
        &mut table,
        Input::Heard {
            peer: large(),
            from: pair(8),
            kind: heartbeat(),
        },
        40_300,
    );
    let heard = table.held(&large()).map(|h| (h.heard, h.last));
    let after = table.gates().replays(&large());
    assert_eq!(
        (swapped, replays),
        (Some((link, false, None)), 1),
        "defect: the swap installed the peer heard, or noted no ephemeral"
    );
    assert_eq!(
        (heard, after),
        (Some((true, Some(t(40_300)))), 0),
        "defect: the frame's Heard did not hear the swapped peer"
    );
}

#[test]
fn an_operator_disconnect_abandons_the_peers_pending_redial() {
    // As the node: the disconnect drops the pending redial with the peer,
    // its lease back and its link retired, so its frame promotes nothing.
    let mut table = held_heard();
    let link = redialed(&mut table, 2, 8, 40_100);
    let out = go(&mut table, Input::Admin { peer: large() }, 40_200);
    let kept = (table.redialing(&large()), table.legs().get(link).is_some());
    let late = go(
        &mut table,
        Input::LegHeard {
            link,
            from: pair(8),
            seen: Seen::default(),
        },
        40_300,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Retire { link: l, .. } if *l == link)),
        "defect: the disconnect left the redial's link: {out:?}"
    );
    assert_eq!(
        kept,
        (None, false),
        "defect: the pending redial outlived the disconnect"
    );
    assert!(
        table.held(&large()).is_none() && late.is_empty(),
        "defect: the dropped redial's frame promoted the peer: {late:?}"
    );
}

#[test]
fn a_redials_answer_given_up_as_unsendable_is_no_longer_a_pending_redial() {
    // As the node: a redial's msg2 that cannot be sent at all gives the
    // answer up, and the redial goes with its leg's machine, so a later
    // redial is not held by the slot of one that is gone.
    let mut table = held_heard();
    let out = greet(
        &mut table,
        Input::Redial(read(large(), 2, 8, E1)),
        2,
        40_100,
    );
    let link = answered(&out);
    go(&mut table, Input::Unsendable { link }, 40_100);
    let left = table.redialing(&large());
    let again = greet(
        &mut table,
        Input::Redial(read(large(), 3, 7, E1)),
        3,
        40_200,
    );
    assert_eq!(
        left, None,
        "defect: the unsendable redial's mark outlived its leg"
    );
    assert!(
        !again.iter().any(|o| matches!(
            o,
            Output::Reject {
                why: Denial::Held,
                ..
            }
        )),
        "defect: a later redial was held by the slot of the given-up one: {again:?}"
    );
}

/// A held peer's adoption of a rekey answer that went out on its msg1's
/// connection, the link's own connection having gone, turns a link this
/// node dialed into one the peer set up: the record says `Inbound`, and the
/// shell is told to follow.
#[test]
fn an_adopted_answer_on_the_msg1s_connection_turns_a_dialed_link_inbound() {
    use crate::proto::settle::links::Dir;

    let (mut table, link) = dialer(2);
    let out = go(&mut table, Input::Adopted { peer: large() }, 0);
    assert_eq!(
        out,
        alloc::vec![Output::Turned {
            link,
            dir: Dir::Inbound
        }],
        "defect: the adoption did not tell the shell the link turned"
    );
    assert_eq!(
        table.links().get(link).map(|r| r.dir),
        Some(Dir::Inbound),
        "defect: the dialed link's record still says this node set it up"
    );
}

/// The same adoption on a link the peer set up, or for an identity not
/// held, changes no record and asks nothing of the shell.
#[test]
fn an_adopted_answer_on_a_link_the_peer_set_up_or_for_no_held_peer_changes_nothing() {
    use crate::proto::settle::links::Dir;

    let (mut table, link) = responder(small(), 1, 12);
    let out = go(&mut table, Input::Adopted { peer: large() }, 0);
    assert!(
        out.is_empty(),
        "defect: an adoption on an inbound link asked for {out:?}"
    );
    assert_eq!(
        table.links().get(link).map(|r| r.dir),
        Some(Dir::Inbound),
        "defect: the inbound link's record changed"
    );
    let mut table = Table::new(small(), Params::default());
    let out = go(&mut table, Input::Adopted { peer: large() }, 0);
    assert!(
        out.is_empty(),
        "defect: an adoption for no held peer asked for {out:?}"
    );
}

/// The larger node holding `small()` on its own dial to `at(1)`, with an
/// answer to the peer's msg1 from `at(3)` taken from its leg unsent: the
/// table, the dial's link and the answer's leg.
fn held_beside_an_answer() -> (Table<TestInstant>, LinkNo, Leg<TestInstant>) {
    let mut table = Table::new(large(), Params::default());
    let dialed = opened(&go(&mut table, Input::Dial(dial(small(), 1, 1)), 0));
    let inbound = answered(&hi(&mut table, small(), 2, 3, 0));
    let msg2 = Input::Msg2 {
        link: dialed,
        epoch: E1,
        from: pair(1),
    };
    go(&mut table, msg2, 0);
    assert_eq!(
        table.held(&small()).map(|h| h.link),
        Some(dialed),
        "precondition: the peer is held on the dial"
    );
    table.answered.remove(&inbound);
    let leg = table
        .legs
        .take(inbound)
        .expect("precondition: the answer's leg is open");
    (table, dialed, leg)
}

/// A flow that keeps a held peer on its link with an answer's session
/// gets the answer's lease on that link, at the pair it names, rebuilt
/// from the closed machine's carry and told as a move; the answer's link
/// goes, closing nothing, and the held link's record is unchanged.
#[test]
fn holding_a_peer_on_its_link_with_an_answers_session_installs_the_answers_lease_there_and_retires_the_answers_link()
 {
    let (mut table, dialed, leg) = held_beside_an_answer();
    let inbound = leg.link();
    let record = table.links().get(dialed).cloned();
    let mut out = Vec::new();
    Ops { t: &mut table }.hold_answer(small(), leg, pair(4), E1, eph(2), t(10), &mut out);
    let lease = out.iter().find_map(|o| {
        if let Output::Install(i) = o {
            Some(i.lease.index())
        } else {
            None
        }
    });
    assert_eq!(lease, Some(2), "the answer's lease is installed: {out:?}");
    let out = drain(out);
    assert_eq!(
        out,
        alloc::vec![
            Output::Opened { link: dialed },
            Output::Reset {
                peer: small(),
                transition: Transition::Move,
            },
            Output::Retire {
                link: inbound,
                closes: Vec::new(),
            },
        ],
        "installed on the held link, told as a move, the answer's link retired"
    );
    let held = table.held(&small()).expect("the peer stays held");
    assert_eq!(held.link, dialed, "on the link it held");
    assert_eq!(held.current, pair(4), "at the pair named");
    assert_eq!(held.setup, Some(eph(2)), "from the answer's msg1");
    assert!(!held.heard, "unheard, as an answer's install leaves it");
    assert_eq!(table.links().get(dialed).cloned(), record);
    assert!(table.links().get(inbound).is_none());
}

/// The move renews the peer's bundle, which forgets that the peer is
/// capable: the held link's record no longer holds it capable, and keeps
/// the rest of what it held.
#[test]
fn holding_a_peer_on_a_link_known_capable_leaves_its_record_not_capable_as_the_renewed_bundle_is() {
    let (mut table, dialed, leg) = held_beside_an_answer();
    table.links.capable(dialed);
    let before = table
        .links()
        .get(dialed)
        .cloned()
        .expect("the held link's record");
    assert!(
        before.capable,
        "precondition: the held link is known capable"
    );
    let mut out = Vec::new();
    Ops { t: &mut table }.hold_answer(small(), leg, pair(4), E1, eph(2), t(10), &mut out);
    drain(out);
    let after = table
        .links()
        .get(dialed)
        .cloned()
        .expect("the held link's record");
    assert!(
        !after.capable,
        "defect: the record still holds the peer capable"
    );
    assert_eq!(
        LinkRec {
            capable: true,
            ..after
        },
        before,
        "nothing else in the record changed"
    );
}

/// The rebuilt machine's install says so.
#[test]
fn holding_a_peer_on_its_link_with_an_answers_session_rebuilds_from_the_carry_as_responder() {
    let (mut table, dialed, leg) = held_beside_an_answer();
    let mut out = Vec::new();
    Ops { t: &mut table }.hold_answer(small(), leg, pair(4), E1, eph(2), t(10), &mut out);
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Install(i) if i.link == dialed
                && i.pair == pair(4)
                && i.rekey == Build::FromCarry
                && !i.initiator
        )),
        "{out:?}"
    );
    drain(out);
}

/// With no peer held, holding takes nothing: the answer's lease goes back
/// and its link is retired, closing nothing.
#[test]
fn holding_a_peer_not_held_frees_the_answers_lease_and_retires_its_link() {
    let (mut table, _, leg) = held_beside_an_answer();
    let inbound = leg.link();
    let mut out = Vec::new();
    Ops { t: &mut table }.hold_answer(large(), leg, pair(4), E1, eph(2), t(10), &mut out);
    assert!(
        matches!(out.first(), Some(Output::Free { lease }) if lease.index() == 2),
        "{out:?}"
    );
    assert_eq!(
        drain(out),
        alloc::vec![Output::Retire {
            link: inbound,
            closes: Vec::new(),
        }]
    );
    assert!(table.held(&large()).is_none());
    assert!(table.links().get(inbound).is_none());
}

/// A flow that moves a held peer onto an answer's link gets the answer's
/// lease installed on that link, at the pair it names, rebuilt from the
/// closed machine's carry and told as a move; the answer's link is the
/// peer's, and the link it held is retired, closing its pair, which no
/// remaining link uses.
#[test]
fn moving_a_peer_onto_an_answers_link_installs_the_answers_lease_there_and_retires_the_link_it_held()
 {
    let (mut table, dialed, leg) = held_beside_an_answer();
    let inbound = leg.link();
    let mut out = Vec::new();
    Ops { t: &mut table }.move_answer(small(), leg, pair(3), E1, eph(2), t(10), &mut out);
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Install(i) if i.link == inbound
                && i.pair == pair(3)
                && i.rekey == Build::FromCarry
                && !i.initiator
                && i.lease.index() == 2
        )),
        "the answer's lease is installed on its link, rebuilt from the carry: {out:?}"
    );
    let out = drain(out);
    assert_eq!(
        out,
        alloc::vec![
            Output::Opened { link: inbound },
            Output::Reset {
                peer: small(),
                transition: Transition::Move,
            },
            Output::Retire {
                link: dialed,
                closes: alloc::vec![pair(1)],
            },
        ],
        "installed on the answer's link, told as a move, the held link retired"
    );
    let held = table.held(&small()).expect("the peer stays held");
    assert_eq!(held.link, inbound, "on the answer's link");
    assert_eq!(held.current, pair(3), "at the pair named");
    assert_eq!(held.setup, Some(eph(2)), "from the answer's msg1");
    assert!(held.heard, "heard, as the peering on this node's dial was");
    assert_eq!(
        table.links().get(inbound).map(|r| r.holder),
        Some(Holder::Peer(small())),
        "the answer's record is the peer's"
    );
    assert!(table.links().get(dialed).is_none());
}

/// The move changes the peer's session, not its peering: it keeps whether
/// it was heard, its install instant and its last frame, which the restart
/// gate and the silent count read, as the dialer's move at its msg2 keeps
/// them.
#[test]
fn moving_a_peer_onto_an_answers_link_keeps_whether_it_was_heard_its_install_instant_and_its_last_frame()
 {
    let (mut table, _, leg) = held_beside_an_answer();
    let frame = Input::Heard {
        peer: small(),
        from: pair(1),
        kind: heartbeat(),
    };
    go(&mut table, frame, 1_000);
    let before = table
        .held(&small())
        .cloned()
        .expect("precondition: the peer is held");
    assert_eq!(
        before.last,
        Some(t(1_000)),
        "precondition: the frame is the peering's last"
    );
    let mut out = Vec::new();
    Ops { t: &mut table }.move_answer(small(), leg, pair(3), E1, eph(2), t(30_000), &mut out);
    drain(out);
    let after = table.held(&small()).expect("the peer stays held");
    assert_eq!(
        (after.heard, after.installed, after.last),
        (before.heard, before.installed, before.last),
        "defect: the move seats the peer as a fresh install"
    );
}

/// With no peer held, moving takes nothing: the answer's lease goes back
/// and its link is retired, closing nothing.
#[test]
fn moving_a_peer_not_held_frees_the_answers_lease_and_retires_its_link() {
    let (mut table, dialed, leg) = held_beside_an_answer();
    let inbound = leg.link();
    let mut out = Vec::new();
    Ops { t: &mut table }.move_answer(large(), leg, pair(3), E1, eph(2), t(10), &mut out);
    assert!(
        matches!(out.first(), Some(Output::Free { lease }) if lease.index() == 2),
        "{out:?}"
    );
    assert_eq!(
        drain(out),
        alloc::vec![Output::Retire {
            link: inbound,
            closes: Vec::new(),
        }]
    );
    assert!(table.held(&large()).is_none());
    assert!(table.links().get(inbound).is_none());
    assert!(table.links().get(dialed).is_some(), "the held link stays");
}

/// The pair at `port` on a third transport.
fn third(port: u16) -> Pair {
    Pair {
        transport: TransportId::new(3),
        addr: TransportAddr::from_string(&alloc::format!("10.0.0.1:{port}")),
    }
}

/// Redial `n` of the larger node from `from`, answered and sent at `at`:
/// the leg's link.
fn redialed_from(table: &mut Table<TestInstant>, n: u32, from: Pair, at: u64) -> LinkNo {
    let mut read = read(large(), n, 0, E1);
    read.from = from;
    let out = greet(table, Input::Redial(read), n, at);
    let link = answered(&out);
    go(table, Input::Sent { link }, at);
    assert_eq!(
        table.redialing(&large()),
        Some(link),
        "precondition: the redial is pending"
    );
    link
}

/// [`held_heard`] with a redial from port 8 of the second transport
/// pending: the table, the held link and the leg's link.
fn redialed_on_the_second_transport() -> (Table<TestInstant>, LinkNo, LinkNo) {
    let mut table = held_heard();
    let held = table.held(&large()).map(|h| h.link).expect("held");
    let leg = redialed_from(&mut table, 2, other(8), 40_100);
    (table, held, leg)
}

/// Whether `out` replaced the held peering for the redial: a removal for a
/// redial and a replacement's reset.
fn swapped_for_redial(out: &[Output]) -> bool {
    out.iter().any(|o| {
        matches!(
            o,
            Output::Remove {
                why: Why::Redial,
                ..
            }
        )
    }) && out.iter().any(|o| {
        matches!(
            o,
            Output::Reset {
                transition: Transition::Replace,
                ..
            }
        )
    })
}

/// A redial answered on the second transport, proven by a frame that
/// arrived on the first, at the held link's pair: the peer moved onto the
/// redial's session without moving address, as a deployed release that
/// wins the tie-break between its two dials does. The held link keeps the
/// peer, at its pair, rebuilt on the leg's session from the carry and told
/// as a move; the leg's link is retired, closing its connection, which no
/// other link uses; nothing is removed; and the peering keeps whether it
/// was heard, its install instant and its last frame, with the msg1's
/// ephemeral in the replay memory.
#[test]
fn a_redial_proven_at_the_held_pair_from_another_transport_moves_the_held_link_onto_its_session() {
    let (mut table, held, leg) = redialed_on_the_second_transport();
    let before = table.held(&large()).map(|h| (h.installed, h.last));
    let out = go(
        &mut table,
        Input::LegHeard {
            link: leg,
            from: pair(9),
            seen: Seen::default(),
        },
        40_200,
    );
    assert_eq!(
        out,
        alloc::vec![
            Output::Opened { link: held },
            Output::Reset {
                peer: large(),
                transition: Transition::Move,
            },
            Output::Retire {
                link: leg,
                closes: alloc::vec![other(8)],
            },
        ],
        "defect: the proof on the held link did not move the held link onto the redial's session"
    );
    let h = table.held(&large()).expect("the peer stays held");
    assert_eq!(
        (h.link, h.current.clone(), h.heard),
        (held, pair(9), true),
        "on the link it held, at that link's pair, still heard"
    );
    assert_eq!(
        Some((h.installed, h.last)),
        before,
        "the same peering keeps its install instant and its last frame"
    );
    assert_eq!(h.setup, Some(eph(2)), "from the redial's msg1");
    assert_eq!(table.gates().replays(&large()), 1);
    assert_eq!(table.redialing(&large()), None);
    assert!(table.legs().get(leg).is_none() && table.links().get(leg).is_none());
}

/// The redial's install on the held link rebuilds the peer's machine from
/// the closed one's carry, as responder, with the leg's lease.
#[test]
fn a_redial_proven_at_the_held_pair_from_another_transport_rebuilds_from_the_carry_with_the_legs_lease()
 {
    let (mut table, held, leg) = redialed_on_the_second_transport();
    let out = table.step(
        Input::LegHeard {
            link: leg,
            from: pair(9),
            seen: Seen::default(),
        },
        t(40_200),
    );
    let install = out.into_iter().find_map(|o| {
        if let Output::Install(i) = o {
            Some(i)
        } else {
            None
        }
    });
    let install = install.expect("defect: the proof on the held link installed nothing");
    assert_eq!(
        (
            install.link,
            install.pair.clone(),
            install.rekey,
            install.initiator,
            install.lease.index()
        ),
        (held, pair(9), Build::FromCarry, false, 2),
        "defect: the held link was not rebuilt from the carry with the leg's lease"
    );
    install.lease.release();
}

/// A proof from the leg's own pair, on its own transport, is today's swap.
#[test]
fn a_redial_proven_at_the_legs_own_pair_replaces_the_peering() {
    let (mut table, _, leg) = redialed_on_the_second_transport();
    let out = go(
        &mut table,
        Input::LegHeard {
            link: leg,
            from: other(8),
            seen: Seen::default(),
        },
        40_200,
    );
    assert!(
        swapped_for_redial(&out),
        "defect: a proof at the leg's pair did not replace the peering: {out:?}"
    );
    let h = table.held(&large()).expect("held");
    assert_eq!((h.link, h.current.clone()), (leg, other(8)));
}

/// Under multipath the held link can hold a counting path on the leg's
/// transport. A proof from that path is attributed to the held link, but
/// it arrived on the leg's transport, as a peer that moved to the leg
/// sends: today's swap, not the adoption.
#[test]
fn a_redial_proven_at_a_counting_path_of_the_held_link_on_the_legs_transport_replaces_the_peering()
{
    let (mut table, held, leg) = redialed_on_the_second_transport();
    let state = Input::State {
        link: held,
        pair: other(7),
        proven: Proven::Live,
    };
    go(&mut table, state, 40_150);
    let mut probe = read(large(), 31, 0, E1);
    probe.from = other(7);
    let probe = Input::Msg1 {
        read: probe,
        reachable: true,
    };
    assert!(
        go(&mut table, probe, 40_160)
            .iter()
            .any(|o| matches!(o, Output::Rekey { arrival, .. } if arrival.on_link)),
        "precondition: the held link's path on the leg's transport counts as on the link"
    );
    let out = go(
        &mut table,
        Input::LegHeard {
            link: leg,
            from: other(7),
            seen: Seen::default(),
        },
        40_200,
    );
    assert!(
        swapped_for_redial(&out),
        "defect: a proof on the leg's transport moved the held link onto the redial: {out:?}"
    );
    assert_eq!(table.held(&large()).map(|h| h.link), Some(leg));
}

/// A proof from a third transport at a pair the held link does not hold
/// is today's swap.
#[test]
fn a_redial_proven_at_a_third_transports_pair_not_of_the_held_link_replaces_the_peering() {
    let (mut table, _, leg) = redialed_on_the_second_transport();
    let out = go(
        &mut table,
        Input::LegHeard {
            link: leg,
            from: third(6),
            seen: Seen::default(),
        },
        40_200,
    );
    assert!(
        swapped_for_redial(&out),
        "defect: a proof from a pair not of the held link moved the held link onto the redial: {out:?}"
    );
    assert_eq!(table.held(&large()).map(|h| h.link), Some(leg));
}

/// The adopted redial's msg1 sent again from the leg's pair after the
/// adoption is refused and opens no redial: the adoption stamped the
/// dampener, and the msg1's ephemeral is in the replay memory. In the node
/// the held link's machine, rebuilt from the carry, also holds it in its
/// record, so the copy never reaches the core as a redial.
#[test]
fn a_redial_msg1_sent_again_after_an_adoption_is_refused_and_opens_no_redial() {
    let (mut table, held, leg) = redialed_on_the_second_transport();
    go(
        &mut table,
        Input::LegHeard {
            link: leg,
            from: pair(9),
            seen: Seen::default(),
        },
        40_200,
    );
    assert_eq!(
        (
            table.held(&large()).map(|h| h.link),
            table.redialing(&large())
        ),
        (Some(held), None),
        "precondition: the proof on the held link was adopted"
    );
    let mut again = read(large(), 2, 0, E1);
    again.from = other(8);
    let out = greet(&mut table, Input::Redial(again), 2, 41_000);
    assert!(
        asked(&out).is_none()
            && out.iter().any(|o| matches!(
                o,
                Output::Reject {
                    why: Denial::Gate(Refusal::Dampened),
                    ..
                }
            )),
        "defect: the adopted redial's msg1 sent again was answered: {out:?}"
    );
    assert_eq!(table.redialing(&large()), None);
}

/// A redial within the dampener's interval of an adoption is refused by
/// the dampener, as one after a swap is
/// (`a_redial_within_the_dampener_of_a_swap_is_refused`).
#[test]
fn a_redial_within_the_dampener_of_an_adoption_is_refused() {
    let (mut table, held, leg) = redialed_on_the_second_transport();
    go(
        &mut table,
        Input::LegHeard {
            link: leg,
            from: pair(9),
            seen: Seen::default(),
        },
        40_200,
    );
    assert_eq!(
        (
            table.held(&large()).map(|h| h.link),
            table.redialing(&large())
        ),
        (Some(held), None),
        "precondition: the proof on the held link was adopted"
    );
    let mut next = read(large(), 3, 0, E1);
    next.from = other(7);
    let again = greet(&mut table, Input::Redial(next), 3, 45_000);
    assert!(
        again.iter().any(|o| matches!(
            o,
            Output::Reject {
                why: Denial::Gate(Refusal::Dampened),
                ..
            }
        )),
        "defect: a redial within the dampener of an adoption was answered: {again:?}"
    );
}

/// The larger node holding the smaller on its own dial at port 9 on the
/// first transport, heard at 40 s: the end [`held_heard`] is the other end
/// of.
fn dialer_heard() -> Table<TestInstant> {
    let mut table = Table::new(large(), Params::default());
    let link = opened(&go(&mut table, Input::Dial(dial(small(), 1, 9)), 0));
    let msg2 = Input::Msg2 {
        link,
        epoch: E1,
        from: pair(9),
    };
    go(&mut table, msg2, 0);
    go(
        &mut table,
        Input::Heard {
            peer: small(),
            from: pair(9),
            kind: heartbeat(),
        },
        40_000,
    );
    table
}

/// This node's second dial to `peer`, msg1 `n`, to `other(8)` at `at`: its
/// link.
fn second_dial(table: &mut Table<TestInstant>, peer: NodeAddr, n: u32, at: u64) -> LinkNo {
    let dial = Dial {
        to: other(8),
        ..dial(peer, n, 0)
    };
    opened(&go(table, Input::Dial(dial), at))
}

/// `peer`'s dial msg1 `n` from `from`, answered as a redial and sent at
/// `at`: the leg's link.
fn leg_for(table: &mut Table<TestInstant>, peer: NodeAddr, n: u32, from: Pair, at: u64) -> LinkNo {
    let mut read = read(peer, n, 0, E1);
    read.from = from;
    let link = answered(&greet(table, Input::Redial(read), n, at));
    go(table, Input::Sent { link }, at);
    assert_eq!(
        table.redialing(&peer),
        Some(link),
        "precondition: the redial is pending"
    );
    link
}

/// The msg2 of this node's dial on `link`, from `other(8)`, at `at`.
fn moved(table: &mut Table<TestInstant>, link: LinkNo, at: u64) -> Vec<Output> {
    go(
        table,
        Input::Msg2 {
            link,
            epoch: E1,
            from: other(8),
        },
        at,
    )
}

/// The first frame under the leg on `link`, from `from`, at `at`.
fn leg_frame(table: &mut Table<TestInstant>, link: LinkNo, from: Pair, at: u64) -> Vec<Output> {
    go(
        table,
        Input::LegHeard {
            link,
            from,
            seen: Seen::default(),
        },
        at,
    )
}

/// One end of a pair whose second dials crossed: its table, its own second
/// dial's link and the link of the leg answering the peer's dial.
struct End {
    table: Table<TestInstant>,
    dial: LinkNo,
    leg: LinkNo,
}

/// The smaller and the larger node after their second dials crossed on the
/// second transport, at `other(8)` both ways, while each held the other on
/// the first: each answers the other's dial as a redial, and only then
/// reads its own dial's msg2 and moves onto that dial, the larger because
/// the link it leaves is its own dial, the smaller by the tie-break. The
/// smaller node's dial is msg1 10 and the larger's msg1 20.
fn crossed_redials() -> (End, End) {
    let mut s = held_heard();
    let mut l = dialer_heard();
    let s_dial = second_dial(&mut s, large(), 10, 40_100);
    let l_dial = second_dial(&mut l, small(), 20, 40_100);
    let s_leg = leg_for(&mut s, large(), 20, other(8), 40_200);
    let l_leg = leg_for(&mut l, small(), 10, other(8), 40_200);
    for (table, dial, peer) in [(&mut s, s_dial, large()), (&mut l, l_dial, small())] {
        moved(table, dial, 40_300);
        assert_eq!(
            table.held(&peer).map(|h| h.link),
            Some(dial),
            "precondition: each node moved onto its own dial at its msg2"
        );
    }
    (
        End {
            table: s,
            dial: s_dial,
            leg: s_leg,
        },
        End {
            table: l,
            dial: l_dial,
            leg: l_leg,
        },
    )
}

/// Whether the larger node holds the smaller on the session of the
/// smaller's dial (msg1 10), the leg that answered it.
fn on_smallers_dial(l: &Table<TestInstant>) -> bool {
    l.held(&small()).map(|h| h.setup) == Some(Some(eph(10)))
}

/// Crossed second dials, each answered as a redial before its dialer's own
/// msg2 moved it onto its dial: at each leg's first frame the tie-break
/// that decides a crossing at a msg2 (FRC-1201 Section 5.6) decides again.
/// The smaller node's dial wins, so the smaller node retires the larger's
/// leg, its lease back and its link gone, and stays on its own dial, and
/// the larger swaps onto its leg, the smaller's dial: both end on the
/// session of the smaller node's dial.
#[test]
fn crossed_redials_settle_both_nodes_on_the_smaller_nodes_dial_at_the_legs_first_frames() {
    let (mut s, mut l) = crossed_redials();
    let s_out = leg_frame(&mut s.table, s.leg, other(8), 40_400);
    let l_out = leg_frame(&mut l.table, l.leg, other(8), 40_400);
    assert!(
        !s_out.iter().any(|o| matches!(o, Output::Remove { .. }))
            && s_out
                .iter()
                .any(|o| matches!(o, Output::Retire { link, .. } if *link == s.leg)),
        "defect: the smaller node did not retire the larger's crossed leg: {s_out:?}"
    );
    assert_eq!(
        (
            s.table.held(&large()).map(|h| h.link),
            s.table.redialing(&large()),
            s.table.legs().get(s.leg).is_some(),
            s.table.links().get(s.leg).is_some(),
        ),
        (Some(s.dial), None, false, false),
        "defect: the smaller node left its own dial for the larger's crossed leg"
    );
    assert!(
        swapped_for_redial(&l_out),
        "the larger node swaps onto the smaller's dial: {l_out:?}"
    );
    assert!(
        l.table.held(&small()).map(|h| h.link) == Some(l.leg) && on_smallers_dial(&l.table),
        "defect: the larger node is not on the smaller node's dial"
    );
    assert!(l.table.links().get(l.dial).is_none());
}

/// A frame under the crossed leg the smaller node retired, arriving after
/// the retirement, changes nothing: the leg is gone, so nothing hears it,
/// and the peer stays on the smaller node's dial.
#[test]
fn a_late_frame_under_a_crossed_leg_the_tie_break_retired_changes_nothing() {
    let (mut s, _) = crossed_redials();
    leg_frame(&mut s.table, s.leg, other(8), 40_400);
    assert_eq!(
        (
            s.table.held(&large()).map(|h| h.link),
            s.table.legs().get(s.leg).is_some()
        ),
        (Some(s.dial), false),
        "precondition: the smaller node retired the crossed leg"
    );
    let late = leg_frame(&mut s.table, s.leg, other(8), 41_000);
    assert!(
        late.is_empty(),
        "defect: a late frame under the retired leg changed something: {late:?}"
    );
    assert_eq!(s.table.held(&large()).map(|h| h.link), Some(s.dial));
}

/// The other arrival order: the larger node's dial msg1 reaches the
/// smaller node only after the smaller has moved onto its own dial, from a
/// pair off that dial (its own connection, `other(7)`), so the smaller
/// node records no crossing; the larger reads the smaller's dial first, as
/// in [`crossed_redials`]. Each node's frames after its move reach the
/// other's leg, the larger's first. The pair ends on one dial's session.
#[test]
fn a_redial_answered_after_the_smaller_node_moved_onto_its_dial_leaves_the_pair_on_one_dial() {
    let mut s = held_heard();
    let mut l = dialer_heard();
    let s_dial = second_dial(&mut s, large(), 10, 40_100);
    let l_dial = second_dial(&mut l, small(), 20, 40_100);
    let l_leg = leg_for(&mut l, small(), 10, other(8), 40_200);
    moved(&mut s, s_dial, 40_200);
    assert_eq!(
        s.held(&large()).map(|h| h.link),
        Some(s_dial),
        "precondition: the smaller node moved onto its own dial"
    );
    let mut read = read(large(), 20, 0, E1);
    read.from = other(7);
    let judged = go(
        &mut s,
        Input::Msg1 {
            read,
            reachable: true,
        },
        40_300,
    );
    assert!(
        judged.iter().any(|o| matches!(
            o,
            Output::Rekey { arrival, .. } if !arrival.on_link && arrival.heard
        )),
        "precondition: the larger node's dial msg1 is off the smaller's moved-onto dial: {judged:?}"
    );
    let s_leg = leg_for(&mut s, large(), 20, other(7), 40_300);
    moved(&mut l, l_dial, 40_400);
    assert_eq!(
        l.held(&small()).map(|h| h.link),
        Some(l_dial),
        "precondition: the larger node moved onto its own dial"
    );
    leg_frame(&mut l, l_leg, other(8), 40_500);
    leg_frame(&mut s, s_leg, other(7), 40_500);
    let s_on = s.held(&large()).map(|h| h.link);
    let l_on = l.held(&small()).map(|h| h.link);
    let one = (s_on == Some(s_dial) && l_on == Some(l_leg) && on_smallers_dial(&l))
        || (s_on == Some(s_leg) && l_on == Some(l_dial));
    assert!(
        one,
        "defect: the pair split across two dials: smaller {s_on:?}, larger {l_on:?}"
    );
}

/// The smaller node, holding the larger on the larger's dial, moved onto
/// its own second dial at 40.2 s; then `between` runs on its table, and
/// the larger's dial msg1 20 from its own connection `other(7)` is answered
/// as a redial at `at` and its leg's first frame read 100 ms later.
/// Returns the table, the smaller's dial and the leg, and the frame's
/// outputs.
fn late_leg(
    between: impl FnOnce(&mut Table<TestInstant>),
    at: u64,
) -> (Table<TestInstant>, LinkNo, LinkNo, Vec<Output>) {
    let mut s = held_heard();
    let s_dial = second_dial(&mut s, large(), 10, 40_100);
    moved(&mut s, s_dial, 40_200);
    assert_eq!(
        s.held(&large()).map(|h| h.link),
        Some(s_dial),
        "precondition: the smaller node moved onto its own dial"
    );
    between(&mut s);
    let leg = leg_for(&mut s, large(), 20, other(7), at);
    let out = leg_frame(&mut s, leg, other(7), at + 100);
    (s, s_dial, leg, out)
}

/// A frame of the larger node on the smaller's moved-onto dial shows the
/// larger has taken that dial, so a redial of the larger answered after
/// it did not cross the dial: its first frame swaps the smaller onto it,
/// as any redial's does.
#[test]
fn a_redial_answered_after_a_frame_on_the_moved_onto_dial_is_swapped_in_at_its_first_frame() {
    let heard = |s: &mut Table<TestInstant>| {
        go(
            s,
            Input::Heard {
                peer: large(),
                from: other(8),
                kind: heartbeat(),
            },
            40_250,
        );
    };
    let (s, _, leg, out) = late_leg(heard, 40_300);
    assert!(
        swapped_for_redial(&out) && s.held(&large()).map(|h| h.link) == Some(leg),
        "defect: a redial answered after a frame on the moved-onto dial was yielded as a crossing: {out:?}"
    );
}

/// A redial of the larger node answered a handshake timeout after the
/// smaller moved onto its own dial cannot be the dial that crossed it:
/// the larger's leg answering the smaller's dial is gone by then. Its
/// first frame swaps the smaller onto it.
#[test]
fn a_redial_answered_a_handshake_timeout_after_the_move_is_swapped_in_at_its_first_frame() {
    let late = 40_200 + Params::default().handshake.as_millis() as u64;
    let (s, _, leg, out) = late_leg(|_| {}, late);
    assert!(
        swapped_for_redial(&out) && s.held(&large()).map(|h| h.link) == Some(leg),
        "defect: a redial answered past the crossing window was yielded as a crossing: {out:?}"
    );
}

/// The same redial answered inside the window, with no frame of the larger
/// since the move, is the crossing: the smaller retires its leg at the
/// leg's first frame and stays on its own dial.
#[test]
fn a_redial_answered_inside_the_crossing_window_is_retired_at_its_first_frame() {
    let (s, dial, leg, out) = late_leg(|_| {}, 40_300);
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Retire { link, .. } if *link == leg))
            && !out.iter().any(|o| matches!(o, Output::Install(_))),
        "defect: the smaller node did not retire a crossed leg answered after its move: {out:?}"
    );
    assert_eq!(s.held(&large()).map(|h| h.link), Some(dial));
}

/// Crossed second dials as in [`crossed_redials`], except that the larger
/// node's leg answering the smaller's dial is proven by a frame from the
/// held link's pair on the first transport, so the larger adopts the leg's
/// session on its held link, which it dialed, and only then reads its own
/// second dial's msg2. The adopted session is the smaller's dial, so the
/// tie-break decides the larger's dial and the larger keeps: both stay on
/// the smaller's dial, and the smaller's leg goes unheard.
#[test]
fn crossed_redials_where_the_larger_adopts_its_leg_before_its_msg2_end_on_one_dial() {
    let mut s = held_heard();
    let mut l = dialer_heard();
    let s_dial = second_dial(&mut s, large(), 10, 40_100);
    let l_dial = second_dial(&mut l, small(), 20, 40_100);
    let s_leg = leg_for(&mut s, large(), 20, other(8), 40_200);
    let l_leg = leg_for(&mut l, small(), 10, other(8), 40_200);
    moved(&mut s, s_dial, 40_300);
    let adopt = leg_frame(&mut l, l_leg, pair(9), 40_350);
    assert!(
        l.redialing(&small()).is_none() && l.legs().get(l_leg).is_none(),
        "precondition: the larger adopted its leg: {adopt:?}"
    );
    let held = l.held(&small()).map(|h| h.link);
    let ends = Adopted {
        s_dial,
        s_leg,
        held,
        l_dial,
    };
    settle_adopted(&mut s, &mut l, &ends, other(8));
}

/// The links of crossed second dials where the larger node adopted the
/// leg answering the smaller's dial on the link it holds: the smaller's
/// dial and its leg answering the larger's dial, and the larger's held
/// link and dial.
struct Adopted {
    s_dial: LinkNo,
    s_leg: LinkNo,
    held: Option<LinkNo>,
    l_dial: LinkNo,
}

/// The larger node `l` reads its own dial's msg2 at 40.4 s; only a larger
/// that moved onto that dial sends under it, so only then does its first
/// frame reach the smaller node `s` under the leg, from `from`, at 40.5 s.
/// Assert that both ends hold one session: the smaller on its own dial and
/// the larger on its held link with the smaller's dial session it adopted,
/// or the smaller on its leg and the larger on its own dial. First assert
/// that the adoption left the larger's held link's direction, which says
/// who set up its connection, as the larger's dial.
fn settle_adopted(s: &mut Table<TestInstant>, l: &mut Table<TestInstant>, e: &Adopted, from: Pair) {
    let dir = e.held.and_then(|h| l.links().get(h)).map(|r| r.dir);
    assert_eq!(
        dir,
        Some(Dir::Outbound),
        "defect: the adoption turned the larger's held link, which it dialed"
    );
    let l_moved = moved(l, e.l_dial, 40_400);
    let moves = l_moved.iter().any(|o| matches!(o, Output::Swapped { .. }));
    let s_out = if moves {
        leg_frame(s, e.s_leg, from, 40_500)
    } else {
        Vec::new()
    };
    let s_on = s.held(&large()).map(|h| h.link);
    let l_on = l.held(&small()).map(|h| h.link);
    let smallers = s_on == Some(e.s_dial) && l_on == e.held && on_smallers_dial(l);
    let largers = s_on == Some(e.s_leg) && l_on == Some(e.l_dial);
    assert!(
        smallers || largers,
        "defect: the pair split: smaller {s_on:?} (dial {:?}, leg {:?}), larger {l_on:?} (held {:?}, dial {:?}); the larger's msg2 gave {l_moved:?}; the smaller's frame gave {s_out:?}",
        e.s_dial,
        e.s_leg,
        e.held,
        e.l_dial
    );
}

/// The other arrival order with the adoption: the smaller node moves onto
/// its own dial, the larger adopts the leg answering that dial on the link
/// it holds, from a frame at the held link's pair, and only then is the
/// larger's own dial answered at the smaller, inside the crossing window,
/// and read by the larger. The adopted session is the smaller's dial, so
/// the larger's dial is decided by the tie-break and the larger keeps,
/// sending nothing under it: both stay on the smaller's dial.
#[test]
fn a_redial_answered_after_the_smaller_moved_where_the_larger_adopts_its_leg_before_its_msg2_ends_on_one_dial()
 {
    let mut s = held_heard();
    let mut l = dialer_heard();
    let s_dial = second_dial(&mut s, large(), 10, 40_100);
    let l_dial = second_dial(&mut l, small(), 20, 40_100);
    let l_leg = leg_for(&mut l, small(), 10, other(8), 40_200);
    moved(&mut s, s_dial, 40_200);
    let held = l.held(&small()).map(|h| h.link);
    let adopt = leg_frame(&mut l, l_leg, pair(9), 40_250);
    assert!(
        l.redialing(&small()).is_none() && l.legs().get(l_leg).is_none(),
        "precondition: the larger adopted its leg: {adopt:?}"
    );
    let s_leg = leg_for(&mut s, large(), 20, other(7), 40_300);
    let ends = Adopted {
        s_dial,
        s_leg,
        held,
        l_dial,
    };
    settle_adopted(&mut s, &mut l, &ends, other(7));
}

/// The larger node's restart msg1 `n`, at epoch 2 from `from`, answered at
/// `at` and sent: it is held as a leg beside the peering. The leg's link.
fn restart_leg(table: &mut Table<TestInstant>, n: u32, from: Pair, at: u64) -> LinkNo {
    restart_leg_of(table, large(), n, from, at)
}

/// A restart leg answered inside the crossing window the smaller node's
/// move onto its own dial opened is never taken as a crossing: at its first
/// frame it replaces the peering as a restart.
#[test]
fn a_restart_leg_answered_inside_the_crossing_window_is_installed_at_its_first_frame() {
    let mut s = held_heard();
    let s_dial = second_dial(&mut s, large(), 10, 40_100);
    moved(&mut s, s_dial, 40_200);
    assert_eq!(s.held(&large()).map(|h| h.link), Some(s_dial));
    // Past the heard floor of the last frame at 40 s, inside the window
    // the move at 40.2 s opened.
    let leg = restart_leg(&mut s, 30, other(7), 56_000);
    let out = leg_frame(&mut s, leg, other(7), 56_100);
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Remove {
                why: Why::Restart,
                ..
            }
        )) && s
            .held(&large())
            .is_some_and(|h| h.link == leg && h.epoch == E2),
        "defect: the restart leg was not installed at its first frame: {out:?}"
    );
}

/// A restart leg pending when the smaller node moves onto its own dial is
/// never recorded as a crossing: at its first frame it replaces the
/// peering as a restart.
#[test]
fn a_restart_leg_pending_at_the_move_is_installed_at_its_first_frame() {
    let mut s = held_heard();
    let s_dial = second_dial(&mut s, large(), 10, 40_100);
    let leg = restart_leg(&mut s, 30, other(7), 56_000);
    moved(&mut s, s_dial, 56_100);
    assert_eq!(s.held(&large()).map(|h| h.link), Some(s_dial));
    let out = leg_frame(&mut s, leg, other(7), 56_200);
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Remove {
                why: Why::Restart,
                ..
            }
        )) && s
            .held(&large())
            .is_some_and(|h| h.link == leg && h.epoch == E2),
        "defect: the restart leg was not installed at its first frame: {out:?}"
    );
}

/// A node that kept running (D) and a peer that restarted (R) dial each
/// other: D's tables and R's after R's restart msg1, at epoch 2, is held as
/// a leg at D, D's own dial is answered by R, and R reads its own dial's
/// msg2. D's own dial's msg2 is not yet read.
struct Restarted {
    d: Table<TestInstant>,
    r: Table<TestInstant>,
    d_addr: NodeAddr,
    r_addr: NodeAddr,
    /// D's own dial, msg1 20.
    d_dial: LinkNo,
    /// D's leg answering R's restart msg1 10.
    d_leg: LinkNo,
    /// R's own dial, msg1 10.
    r_dial: LinkNo,
}

/// `peer`'s restart msg1 `n`, at epoch 2 from `from`, answered and sent at
/// `at`: held as a leg beside the peering. The leg's link.
fn restart_leg_of(
    table: &mut Table<TestInstant>,
    peer: NodeAddr,
    n: u32,
    from: Pair,
    at: u64,
) -> LinkNo {
    let mut read = read(peer, n, 0, E2);
    read.from = from;
    let out = greet(
        table,
        Input::Msg1 {
            read,
            reachable: true,
        },
        n,
        at,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Ask { leg: true, .. }))
            && !out.iter().any(|o| matches!(o, Output::Remove { .. })),
        "precondition: the restart is held as a leg, the peering left: {out:?}"
    );
    let link = answered(&out);
    go(table, Input::Sent { link }, at);
    assert_eq!(
        table.redialing(&peer),
        Some(link),
        "precondition: the leg is pending"
    );
    link
}

/// [`Restarted`], with D the smaller address when `d_smaller`, and D's own
/// dial opened before R's restart msg1 reaches it when `dial_first`. D
/// dialed R's previous run and last heard it 16 s before the dials, past
/// the heard floor.
fn restarted(d_smaller: bool, dial_first: bool) -> Restarted {
    let (d_addr, r_addr) = if d_smaller {
        (small(), large())
    } else {
        (large(), small())
    };
    let mut d = Table::new(d_addr, Params::default());
    let first = opened(&go(&mut d, Input::Dial(dial(r_addr, 1, 9)), 0));
    let msg2 = Input::Msg2 {
        link: first,
        epoch: E1,
        from: pair(9),
    };
    go(&mut d, msg2, 0);
    go(
        &mut d,
        Input::Heard {
            peer: r_addr,
            from: pair(9),
            kind: heartbeat(),
        },
        40_000,
    );
    let mut r = Table::new(r_addr, Params::default());
    let at = 56_000;
    let r_dial = opened(&go(&mut r, Input::Dial(dial(d_addr, 10, 9)), at));
    let early = dial_first.then(|| second_dial(&mut d, r_addr, 20, at));
    let d_leg = restart_leg_of(&mut d, r_addr, 10, pair(9), at);
    let d_dial = early.unwrap_or_else(|| second_dial(&mut d, r_addr, 20, at));
    // D's msg1 20 reaches R, which holds nothing: answered, and installed
    // at its send.
    let r_answer = answered(&hi(&mut r, d_addr, 20, 8, at + 100));
    go(&mut r, Input::Sent { link: r_answer }, at + 100);
    // R reads its own dial's msg2, D's answer on the leg: R moves onto its
    // dial when it is the smaller, and keeps D's dial when the larger.
    let msg2 = Input::Msg2 {
        link: r_dial,
        epoch: E1,
        from: pair(9),
    };
    go(&mut r, msg2, at + 200);
    let on = r.held(&d_addr).map(|h| h.link);
    assert_eq!(
        on,
        Some(if d_smaller { r_answer } else { r_dial }),
        "precondition: R holds the smaller node's dial"
    );
    Restarted {
        d,
        r,
        d_addr,
        r_addr,
        d_dial,
        d_leg,
        r_dial,
    }
}

/// D's own dial's msg2, at R's new epoch, at 56.3 s.
fn restart_msg2(x: &mut Restarted) -> Vec<Output> {
    let msg2 = Input::Msg2 {
        link: x.d_dial,
        epoch: E2,
        from: other(8),
    };
    go(&mut x.d, msg2, 56_300)
}

/// D, the larger node, holds R's restart leg when its own dial's msg2
/// proves the restart. The leg crossed the dial, and the dial tie-break
/// (FRC-1201 Section 5.6) gives it to the smaller R's dial: D gives up its
/// own dial and replaces the peering by the leg at the msg2, with no frame
/// under the leg, so both ends hold R's dial at once, and the swap stamps
/// the restart dampener there, R's previous run having been heard. In both
/// orders of D's dial and R's restart msg1.
///
/// The stamp's break, the swap at the msg2 stamping nothing (`swapped`
/// told the peering was heard only when a frame proved the leg), has no
/// switch: it is a scratch edit run by hand and logged with the commit.
#[test]
fn a_restart_leg_crossing_the_larger_nodes_own_dial_replaces_the_peering_at_the_dials_msg2() {
    for dial_first in [true, false] {
        let mut x = restarted(false, dial_first);
        assert_eq!(
            x.d.gates().stamp(&x.r_addr),
            None,
            "precondition: nothing stamped D's dampener before the msg2"
        );
        let out = restart_msg2(&mut x);
        assert!(
            out.iter().any(|o| matches!(
                o,
                Output::Remove {
                    why: Why::Restart,
                    ..
                }
            )) && out
                .iter()
                .any(|o| matches!(o, Output::Retire { link, .. } if *link == x.d_dial)),
            "defect: D did not give up its dial for R's restart leg (dial first {dial_first}): {out:?}"
        );
        let held = x.d.held(&x.r_addr).map(|h| (h.link, h.epoch, h.setup));
        assert_eq!(
            held,
            Some((x.d_leg, E2, Some(eph(10)))),
            "defect: D does not hold R's dial at the msg2, with no frame (dial first {dial_first})"
        );
        assert_eq!(
            (
                x.d.redialing(&x.r_addr),
                x.d.links().get(x.d_dial).is_some(),
                x.r.held(&x.d_addr).map(|h| h.link),
            ),
            (None, false, Some(x.r_dial)),
            "defect: the leg is still pending, D's dial is still open, or R left its dial"
        );
        assert_eq!(
            x.d.gates().stamp(&x.r_addr),
            Some(t(56_300)),
            "defect: the swap at D's msg2 did not stamp the dampener (dial first {dial_first})"
        );
    }
}

/// D, the smaller node, holds R's restart leg when its own dial's msg2
/// proves the restart: D's dial wins the tie-break, so D moves onto it as
/// a restart and R, the larger, keeps it. The crossed leg is given up at
/// its first frame, should one come, and D stays on its dial. In both
/// orders of D's dial and R's restart msg1.
///
/// Records current behaviour (rules S-05 and S-25: the own dial's msg2
/// that replaces the peering stamps no dampener): open to change by
/// decision. Its other assertions are not.
#[test]
fn a_restart_leg_crossing_the_smaller_nodes_own_dial_is_given_up_and_the_dial_kept() {
    for dial_first in [true, false] {
        let mut x = restarted(true, dial_first);
        assert_eq!(
            x.d.gates().stamp(&x.r_addr),
            None,
            "precondition: nothing stamped D's dampener before the msg2"
        );
        let out = restart_msg2(&mut x);
        assert!(
            out.iter().any(|o| matches!(
                o,
                Output::Remove {
                    why: Why::OwnRestart,
                    ..
                }
            )),
            "precondition: D's dial replaced the peering as a restart: {out:?}"
        );
        assert_eq!(
            x.d.held(&x.r_addr).map(|h| (h.link, h.epoch)),
            Some((x.d_dial, E2)),
            "defect: D is not on its own dial at the msg2 (dial first {dial_first})"
        );
        assert_eq!(
            x.d.gates().stamp(&x.r_addr),
            None,
            "defect: D's own dial's msg2 stamped the dampener (dial first {dial_first})"
        );
        assert_eq!(
            x.r.held(&x.d_addr).map(|h| h.setup),
            Some(Some(eph(20))),
            "precondition: R holds D's dial"
        );
        let late = leg_frame(&mut x.d, x.d_leg, pair(9), 56_400);
        assert!(
            !late.iter().any(|o| matches!(o, Output::Remove { .. }))
                && late
                    .iter()
                    .any(|o| matches!(o, Output::Retire { link, .. } if *link == x.d_leg)),
            "defect: a frame under the crossed restart leg moved D off its dial (dial first {dial_first}): {late:?}"
        );
        assert_eq!(
            (
                x.d.held(&x.r_addr).map(|h| h.link),
                x.d.redialing(&x.r_addr)
            ),
            (Some(x.d_dial), None),
            "defect: D left its own dial for the crossed restart leg (dial first {dial_first})"
        );
    }
}

/// D, the larger node, holding R's previous run at epoch 1, heard 16 s
/// before its own dial at 56 s, with a restart leg of R's at `leg_epoch`
/// pending beside the peering, its msg2 sent when `sent`, when its own
/// dial's msg2 at epoch 2 proves R restarted. What D holds then, its dial
/// and the leg.
fn dial_against_leg(leg_epoch: Epoch, sent: bool) -> (Option<(LinkNo, Epoch)>, LinkNo, LinkNo) {
    let (d_addr, r_addr) = (large(), small());
    let mut d = Table::new(d_addr, Params::default());
    let first = opened(&go(&mut d, Input::Dial(dial(r_addr, 1, 9)), 0));
    let msg2 = Input::Msg2 {
        link: first,
        epoch: E1,
        from: pair(9),
    };
    go(&mut d, msg2, 0);
    let heard = Input::Heard {
        peer: r_addr,
        from: pair(9),
        kind: heartbeat(),
    };
    go(&mut d, heard, 40_000);
    let at = 56_000;
    let d_dial = second_dial(&mut d, r_addr, 20, at);
    let mut read = read(r_addr, 10, 0, leg_epoch);
    read.from = pair(9);
    let msg1 = Input::Msg1 {
        read,
        reachable: true,
    };
    let out = greet(&mut d, msg1, 10, at);
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Ask { leg: true, .. })),
        "precondition: R's msg1 is held as a leg: {out:?}"
    );
    let leg = answered(&out);
    if sent {
        go(&mut d, Input::Sent { link: leg }, at);
    }
    assert_eq!(
        d.redialing(&r_addr),
        Some(leg),
        "precondition: the leg is pending"
    );
    let msg2 = Input::Msg2 {
        link: d_dial,
        epoch: E2,
        from: other(8),
    };
    let out = go(&mut d, msg2, 56_300);
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Remove {
                why: Why::OwnRestart | Why::Restart,
                ..
            }
        )),
        "precondition: D's msg2 replaced R's previous run: {out:?}"
    );
    let held = d.held(&r_addr).map(|h| (h.link, h.epoch));
    (held, d_dial, leg)
}

/// A restart leg whose msg1 carried another epoch than the one the larger
/// node's own dial's msg2 proves, such as a captured msg1 of an earlier run
/// of the peer, did not cross the dial: the larger node replaces the
/// peering by its own dial, as at any restart found at its own msg2, and
/// does not take the leg.
#[test]
fn a_restart_leg_at_another_epoch_than_the_larger_nodes_dial_msg2_is_not_taken() {
    let (held, d_dial, leg) = dial_against_leg([3; 8], true);
    assert_eq!(
        held,
        Some((d_dial, E2)),
        "defect: D took the restart leg {leg:?} at another epoch than its msg2's"
    );
}

/// A restart leg whose msg2 was not sent, which the peer cannot hold, did
/// not cross the larger node's own dial: the larger node replaces the
/// peering by its own dial and does not take the leg.
#[test]
fn a_restart_leg_whose_msg2_was_not_sent_is_not_taken_by_the_larger_nodes_dial_msg2() {
    let (held, d_dial, leg) = dial_against_leg(E2, false);
    assert_eq!(
        held,
        Some((d_dial, E2)),
        "defect: D took the restart leg {leg:?} whose msg2 was never sent"
    );
}

/// A restart of the held larger node within the unheard floor of its
/// pending redial leg is refused by the slot rule, as a second redial is,
/// and its resend past its own wait is answered.
#[test]
fn a_restart_refused_beside_a_pending_redial_is_answered_two_and_a_half_seconds_after_its_refusal()
{
    let mut table = held_heard();
    let redial = redialed(&mut table, 2, 8, 55_500);
    let mut restart = read(large(), 3, 0, E2);
    restart.from = other(7);
    let mut answered_at = Vec::new();
    for at in [56_000, 57_000, 58_499, 58_500] {
        let input = Input::Msg1 {
            read: restart.clone(),
            reachable: true,
        };
        let out = greet(&mut table, input, 3, at);
        if asked(&out).is_some() {
            answered_at.push(at);
            break;
        }
    }
    assert_ne!(
        table.redialing(&large()),
        Some(redial),
        "defect: the restart never has a leg of its own"
    );
    assert_eq!(
        answered_at,
        [58_500],
        "defect: a restart refused beside a young leg is not answered at its own wait alone"
    );
}

/// A restart of the held larger node within the unheard floor of its
/// pending redial leg is refused by the slot rule, as a second redial is;
/// one that first arrives once the leg is 2.5 s old replaces it, the leg
/// abandoned, and is held as a leg beside the peering in its place.
#[test]
fn a_restart_within_the_unheard_floor_of_a_pending_redial_is_refused_and_one_past_the_wait_replaces_the_redial()
 {
    let mut table = held_heard();
    let redial = redialed(&mut table, 2, 8, 55_500);
    assert_eq!(table.redialing(&large()), Some(redial));
    let mut early = read(large(), 3, 0, E2);
    early.from = other(7);
    let out = go(
        &mut table,
        Input::Msg1 {
            read: early,
            reachable: true,
        },
        56_000,
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Reject {
                why: Denial::Held,
                ..
            }
        )) && asked(&out).is_none(),
        "defect: a restart inside the unheard floor of a pending redial was not refused as held: {out:?}"
    );
    assert_eq!(
        table.redialing(&large()),
        Some(redial),
        "the redial leg is left"
    );
    let mut late = read(large(), 4, 0, E2);
    late.from = other(7);
    let out = greet(
        &mut table,
        Input::Msg1 {
            read: late,
            reachable: true,
        },
        4,
        58_000,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Ask { leg: true, .. }))
            && out
                .iter()
                .any(|o| matches!(o, Output::Retire { link, .. } if *link == redial)),
        "defect: a restart past the wait did not replace the pending redial: {out:?}"
    );
    let leg = answered(&out);
    go(&mut table, Input::Sent { link: leg }, 58_000);
    assert_eq!(table.redialing(&large()), Some(leg));
    assert!(
        table.legs().get(redial).is_none(),
        "the redial's leg is gone"
    );
    let out = leg_frame(&mut table, leg, other(7), 58_100);
    assert!(
        out.contains(&Output::Remove {
            peer: large(),
            why: Why::Restart,
        }) && table
            .held(&large())
            .is_some_and(|h| h.link == leg && h.epoch == E2),
        "the restart leg replaces the peering at its first frame: {out:?}"
    );
}

/// A restart held as a leg stamps the restart dampener only when its
/// first frame replaces the heard peering, never at its msg1 or its sent
/// answer, so a replay, which no frame follows, cannot stamp it.
#[test]
fn a_restart_held_as_a_leg_stamps_the_dampener_at_its_first_frame_not_at_its_msg1() {
    let mut table = held_heard();
    let leg = restart_leg(&mut table, 30, other(7), 56_000);
    assert_eq!(
        table.gates().stamp(&large()),
        None,
        "defect: the restart's msg1 or sent answer stamped the dampener"
    );
    leg_frame(&mut table, leg, other(7), 56_100);
    assert_eq!(
        table.gates().stamp(&large()),
        Some(t(56_100)),
        "defect: the leg's first frame did not stamp the dampener"
    );
}

/// Evidence of a split interval since the last promotion: nothing
/// readable, and unreadable frames up to 19 s after it.
fn split_seen() -> Seen {
    Seen {
        readable: 0,
        unreadable: 30,
        lastbad: Some(crate::time::Duration::from_secs(19)),
    }
}

/// Redial `n` of the larger node from port `port` at `at`, proven at its
/// own pair 100 ms later with `seen`, and the proving frame heard: the
/// outputs of the proof.
fn redial_round(
    table: &mut Table<TestInstant>,
    n: u32,
    port: u16,
    at: u64,
    seen: Seen,
) -> Vec<Output> {
    let link = redialed(table, n, port, at);
    let out = go(
        table,
        Input::LegHeard {
            link,
            from: pair(port),
            seen,
        },
        at + 100,
    );
    go(
        table,
        Input::Heard {
            peer: large(),
            from: pair(port),
            kind: heartbeat(),
        },
        at + 100,
    );
    out
}

/// Three split redial swaps of the larger node, 20 s apart from 60 s on:
/// the instant of the last.
fn three_split_swaps(table: &mut Table<TestInstant>) -> u64 {
    let mut at = 40_000;
    for i in 0..3u16 {
        at += 20_000;
        let out = redial_round(table, 10 + u32::from(i), 100 + i, at, split_seen());
        assert!(
            swapped_for_redial(&out),
            "precondition: swap {i} ran: {out:?}"
        );
    }
    at
}

/// Whether `out` refused the proof as a redial loop.
fn looped(out: &[Output]) -> bool {
    out.iter().any(|o| {
        matches!(
            o,
            Output::Reject {
                why: Denial::Gate(Refusal::Looped(_)),
                ..
            }
        )
    })
}

#[test]
fn the_fourth_split_redial_proof_is_not_swapped_and_the_peer_is_removed_and_its_leg_and_dials_retired()
 {
    let mut table = held_heard();
    let mut at = three_split_swaps(&mut table);
    let held = table.held(&large()).map(|h| h.link).expect("held");
    let dial_link = opened(&go(&mut table, Input::Dial(dial(large(), 50, 200)), at));
    let connect = opened(&go(
        &mut table,
        Input::Connecting {
            peer: large(),
            to: pair(201),
            resends: None,
        },
        at,
    ));
    at += 20_000;
    let leg = redialed(&mut table, 20, 120, at);
    let out = table.step(
        Input::LegHeard {
            link: leg,
            from: pair(120),
            seen: split_seen(),
        },
        t(at + 100),
    );
    let frees = out
        .iter()
        .filter(|o| matches!(o, Output::Free { .. }))
        .count();
    let out = drain(out);
    assert!(
        looped(&out),
        "defect: the fourth split swap is refused as a loop: {out:?}"
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Remove {
                why: Why::Admin,
                ..
            }
        )) && !out.iter().any(|o| matches!(o, Output::Opened { .. })),
        "defect: the peer is removed and nothing installed: {out:?}"
    );
    for (what, l) in [
        ("held link", held),
        ("leg", leg),
        ("dial", dial_link),
        ("connect", connect),
    ] {
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Retire { link, .. } if *link == l)),
            "defect: the {what} is retired: {out:?}"
        );
    }
    assert_eq!(frees, 2, "the leg's and the dial's leases come back");
    assert!(table.held(&large()).is_none());
    assert_eq!(table.redialing(&large()), None);
    assert_eq!(table.legs().iter().count(), 0, "no leg is left in flight");
    assert!(table.gates().barred(&large(), t(at + 100)).is_some());
}

#[test]
fn a_redial_proof_whose_swap_cannot_run_records_no_chain_instant() {
    let mut table = held_heard();
    // From the other transport, so the swap would alternate as well.
    let link = redialed_from(&mut table, 2, other(8), 60_000);
    // The leg's link record is gone, as a shell's own retirement of it
    // leaves it, while the leg is still pending: the swap cannot run.
    let _ = table.records().retire(link);
    let out = go(
        &mut table,
        Input::LegHeard {
            link,
            from: other(8),
            seen: split_seen(),
        },
        60_100,
    );
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::Remove { .. } | Output::Opened { .. })),
        "precondition: the proof swapped nothing: {out:?}"
    );
    assert!(
        table.gates().looping(&large()).is_none(),
        "defect: a proof that swapped nothing recorded a chain instant"
    );
    assert!(
        table.gates().flipping(&large()).is_none(),
        "defect: a proof that swapped nothing recorded an alternating instant"
    );
}

#[test]
fn redials_proven_on_the_held_link_from_another_transport_never_bar() {
    let mut table = held_heard();
    let mut at = 40_000;
    for i in 0..6u16 {
        at += 20_000;
        let leg = redialed_from(&mut table, 10 + u32::from(i), other(100 + i), at);
        let out = go(
            &mut table,
            Input::LegHeard {
                link: leg,
                from: pair(9),
                seen: split_seen(),
            },
            at + 100,
        );
        assert!(
            !looped(&out),
            "defect: adoption {i} with split evidence barred the peer: {out:?}"
        );
        assert!(
            out.iter().any(|o| matches!(
                o,
                Output::Reset {
                    transition: Transition::Move,
                    ..
                }
            )),
            "precondition: adoption {i} moved the held link: {out:?}"
        );
    }
    assert!(table.held(&large()).is_some());
}

#[test]
fn an_adoption_between_split_redial_swaps_ends_the_chain_so_two_more_do_not_bar() {
    let mut table = held_heard();
    let mut at = 40_000;
    for i in 0..2u16 {
        at += 20_000;
        let out = redial_round(&mut table, 10 + u32::from(i), 100 + i, at, split_seen());
        assert!(
            swapped_for_redial(&out),
            "precondition: swap {i} ran: {out:?}"
        );
    }
    assert_eq!(
        table.gates().looping(&large()).map(|l| l.swaps),
        Some(2),
        "precondition: two split swaps make a chain of two"
    );
    // A redial from the other transport proven on the held link, now at
    // port 101, is adopted onto it.
    at += 20_000;
    let leg = redialed_from(&mut table, 20, other(120), at);
    let out = go(
        &mut table,
        Input::LegHeard {
            link: leg,
            from: pair(101),
            seen: split_seen(),
        },
        at + 100,
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Reset {
                transition: Transition::Move,
                ..
            }
        )) && !looped(&out),
        "precondition: the redial was adopted onto the held link: {out:?}"
    );
    assert!(
        table.gates().looping(&large()).is_none(),
        "defect: the adoption left the chain in place"
    );
    for i in 0..2u16 {
        at += 20_000;
        let out = redial_round(&mut table, 30 + u32::from(i), 130 + i, at, split_seen());
        assert!(
            !looped(&out) && swapped_for_redial(&out),
            "defect: split swap {i} after the adoption barred the peer: {out:?}"
        );
    }
    assert_eq!(table.gates().looping(&large()).map(|l| l.swaps), Some(2));
    assert!(table.gates().barred(&large(), t(at + 100)).is_none());
}

#[test]
fn restart_leg_swaps_never_extend_a_chain() {
    let mut table = held_heard();
    let at = three_split_swaps(&mut table);
    // The peer restarts: its msg1 at a new epoch is held as a leg, and the
    // leg's first frame swaps it in as a restart.
    let out = greet(&mut table, msg1_at(large(), 30, 130, E2), 30, at + 20_000);
    let link = answered(&out);
    go(&mut table, Input::Sent { link }, at + 20_000);
    let out = go(
        &mut table,
        Input::LegHeard {
            link,
            from: pair(130),
            seen: split_seen(),
        },
        at + 20_100,
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Remove {
                why: Why::Restart,
                ..
            }
        )) && !looped(&out),
        "defect: a restart's leg is swapped in, never counted as a loop: {out:?}"
    );
    assert_eq!(table.gates().looping(&large()).map(|l| l.swaps), Some(3));
}

/// Msg1 `n` from `peer` at `port`, at `epoch`.
fn msg1_at(peer: NodeAddr, n: u32, port: u16, epoch: Epoch) -> Input {
    Input::Msg1 {
        read: read(peer, n, port, epoch),
        reachable: true,
    }
}

#[test]
fn a_barred_identitys_msg1_is_refused_before_any_ask() {
    let mut table = Table::new(small(), Params::default());
    let p = Params::default();
    table.gates_mut().0.bar(large(), t(0), &p);
    let out = go(&mut table, msg1(large(), 1, 9), 1_000);
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Reject {
                why: Denial::Gate(Refusal::Barred),
                ..
            }
        )) && asked(&out).is_none(),
        "defect: a barred identity's msg1 is refused before any ask: {out:?}"
    );
}

#[test]
fn a_dial_msg2_from_a_barred_identity_is_refused_and_its_leg_abandoned() {
    let mut table = Table::new(small(), Params::default());
    let link = opened(&go(&mut table, Input::Dial(dial(large(), 1, 9)), 0));
    let p = Params::default();
    table.gates_mut().0.bar(large(), t(100), &p);
    let out = go(
        &mut table,
        Input::Msg2 {
            link,
            epoch: E1,
            from: pair(9),
        },
        200,
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Reject {
                source: Some(Source::OwnMsg2),
                why: Denial::Gate(Refusal::Barred),
                ..
            }
        )) && out
            .iter()
            .any(|o| matches!(o, Output::Retire { link: l, .. } if *l == link)),
        "defect: the barred identity's msg2 is refused and the dial abandoned: {out:?}"
    );
    assert!(table.held(&large()).is_none());
}

#[test]
fn connecting_to_a_barred_identity_is_refused_and_opens_no_link() {
    let mut table = Table::new(small(), Params::default());
    let p = Params::default();
    table.gates_mut().0.bar(large(), t(0), &p);
    let out = go(
        &mut table,
        Input::Connecting {
            peer: large(),
            to: pair(9),
            resends: None,
        },
        1_000,
    );
    assert_eq!(
        out,
        alloc::vec![Output::Reject {
            peer: Some(large()),
            source: Some(Source::Dial),
            why: Denial::Gate(Refusal::Barred),
        }],
        "defect: a dial to a barred identity is refused and opens no link"
    );
    assert!(table.links().index().is_empty());
}

#[test]
fn the_unbar_input_clears_a_bar() {
    let mut table = Table::new(small(), Params::default());
    let p = Params::default();
    table.gates_mut().0.bar(large(), t(0), &p);
    go(&mut table, Input::Unbar { peer: large() }, 1_000);
    assert!(
        table.gates().barred(&large(), t(1_000)).is_none(),
        "defect: the unbar input ends the bar"
    );
    let out = go(&mut table, msg1(large(), 1, 9), 2_000);
    assert!(
        asked(&out).is_some(),
        "the identity's msg1 is admitted again"
    );
}

#[test]
fn a_crossed_redial_leg_that_yields_extends_no_chain() {
    let (mut s, _) = crossed_redials();
    let p = Params::default();
    for at in [20_000, 30_000, 40_000] {
        s.table
            .gates_mut()
            .0
            .chained(large(), E1, &split_seen(), t(at), &p);
    }
    let out = go(
        &mut s.table,
        Input::LegHeard {
            link: s.leg,
            from: other(8),
            seen: split_seen(),
        },
        40_400,
    );
    assert!(
        !looped(&out) && s.table.held(&large()).map(|h| h.link) == Some(s.dial),
        "defect: a crossed leg that yields is neither swapped nor counted: {out:?}"
    );
    assert_eq!(s.table.gates().looping(&large()).map(|l| l.swaps), Some(3));
}

/// The pair on the transport the larger node is not held on, of the first
/// two, at `port`.
fn away(table: &Table<TestInstant>, port: u16) -> Pair {
    let held = table.held(&large()).map(|h| h.current.transport);
    if held == Some(TransportId::new(1)) {
        other(port)
    } else {
        pair(port)
    }
}

/// The pair on the transport the larger node is held on, at `port`.
fn home(table: &Table<TestInstant>, port: u16) -> Pair {
    let held = table.held(&large()).map(|h| h.current.transport);
    if held == Some(TransportId::new(1)) {
        pair(port)
    } else {
        other(port)
    }
}

/// Redial `n` of the larger node from `from` at `at`, proven there 100 ms
/// later with `seen`, and the proving frame heard: the outputs of the proof.
fn redial_round_from(
    table: &mut Table<TestInstant>,
    n: u32,
    from: Pair,
    at: u64,
    seen: Seen,
) -> Vec<Output> {
    let link = redialed_from(table, n, from.clone(), at);
    let out = go(
        table,
        Input::LegHeard {
            link,
            from: from.clone(),
            seen,
        },
        at + 100,
    );
    go(
        table,
        Input::Heard {
            peer: large(),
            from,
            kind: heartbeat(),
        },
        at + 100,
    );
    out
}

/// Redial `n` of the larger node from port `100 + n` of the transport it is
/// not held on, at `at`, with nothing seen of its session traffic: one
/// alternating swap. The outputs of the proof.
fn alternating_round(table: &mut Table<TestInstant>, n: u32, at: u64) -> Vec<Output> {
    let from = away(table, 100 + n as u16);
    redial_round_from(table, n, from, at, Seen::default())
}

/// Whether `out` refused the proof as an alternating-transport loop.
fn flipped_out(out: &[Output]) -> bool {
    out.iter().any(|o| {
        matches!(
            o,
            Output::Reject {
                why: Denial::Gate(Refusal::Looped(Loop::Alternating)),
                ..
            }
        )
    })
}

/// Five alternating swaps of the larger node, 20 s apart from 60 s on,
/// each checked to run: the instant of the last.
fn five_alternating_swaps(table: &mut Table<TestInstant>) -> u64 {
    let mut at = 40_000;
    for n in 10..15u32 {
        at += 20_000;
        let out = alternating_round(table, n, at);
        assert!(
            swapped_for_redial(&out) && !looped(&out),
            "precondition: alternating swap {n} ran: {out:?}"
        );
    }
    at
}

#[test]
fn the_sixth_alternating_redial_proof_is_not_swapped_and_the_peer_is_removed_and_barred_as_alternating()
 {
    let mut table = held_heard();
    let mut at = five_alternating_swaps(&mut table);
    assert_eq!(
        table.gates().flipping(&large()).map(|l| l.swaps),
        Some(5),
        "precondition: five alternating swaps make a chain of five"
    );
    at += 20_000;
    let out = alternating_round(&mut table, 20, at);
    assert!(
        flipped_out(&out),
        "defect: the sixth alternating swap is refused as an alternating loop: {out:?}"
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Remove {
                why: Why::Admin,
                ..
            }
        )) && !swapped_for_redial(&out),
        "defect: the peer is removed and nothing swapped in: {out:?}"
    );
    assert!(table.held(&large()).is_none());
    assert!(table.gates().barred(&large(), t(at + 100)).is_some());
    assert!(table.gates().flipping(&large()).is_none());
}

#[test]
fn redial_swaps_on_the_held_transport_from_new_addresses_never_alternate() {
    let mut table = held_heard();
    let mut at = 40_000;
    for n in 10..18u32 {
        at += 20_000;
        let from = home(&table, 100 + n as u16);
        let out = redial_round_from(&mut table, n, from, at, Seen::default());
        assert!(
            swapped_for_redial(&out) && !looped(&out),
            "defect: swap {n} on the held transport from a new address ran: {out:?}"
        );
        assert!(
            table.gates().flipping(&large()).is_none(),
            "defect: swap {n} on the held transport counted as alternating"
        );
    }
}

#[test]
fn a_redial_swap_on_the_held_transport_between_alternating_ones_restarts_the_count() {
    let mut table = held_heard();
    let mut at = five_alternating_swaps(&mut table);
    at += 20_000;
    let from = home(&table, 150);
    let out = redial_round_from(&mut table, 50, from, at, Seen::default());
    assert!(
        swapped_for_redial(&out),
        "precondition: the swap on the held transport ran: {out:?}"
    );
    assert!(
        table.gates().flipping(&large()).is_none(),
        "defect: a swap on the held transport ends the alternating chain"
    );
    for n in 60..65u32 {
        at += 20_000;
        let out = alternating_round(&mut table, n, at);
        assert!(
            swapped_for_redial(&out) && !looped(&out),
            "defect: alternating swap {n} after the restart barred the peer: {out:?}"
        );
    }
    assert_eq!(
        table.gates().flipping(&large()).map(|l| l.swaps),
        Some(5),
        "defect: five alternating swaps after the restart make five"
    );
}

#[test]
fn an_adoption_between_alternating_redial_swaps_ends_the_chain_so_five_more_do_not_bar() {
    let mut table = held_heard();
    let mut at = five_alternating_swaps(&mut table);
    // A redial from the transport the peer is not held on, proven at the
    // pair it is held at: adopted onto the held link.
    at += 20_000;
    let held = table
        .held(&large())
        .map(|h| h.current.clone())
        .expect("held");
    let from = away(&table, 150);
    let leg = redialed_from(&mut table, 50, from, at);
    let out = go(
        &mut table,
        Input::LegHeard {
            link: leg,
            from: held,
            seen: Seen::default(),
        },
        at + 100,
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Reset {
                transition: Transition::Move,
                ..
            }
        )) && !looped(&out),
        "precondition: the redial was adopted onto the held link: {out:?}"
    );
    assert!(
        table.gates().flipping(&large()).is_none(),
        "defect: the adoption left the alternating chain in place"
    );
    for n in 60..65u32 {
        at += 20_000;
        let out = alternating_round(&mut table, n, at);
        assert!(
            !looped(&out) && swapped_for_redial(&out),
            "defect: alternating swap {n} after the adoption barred the peer: {out:?}"
        );
    }
    assert_eq!(table.gates().flipping(&large()).map(|l| l.swaps), Some(5));
    assert!(table.gates().barred(&large(), t(at + 100)).is_none());
}

#[test]
fn a_proof_that_trips_both_rules_is_refused_as_a_split_loop_and_one_bar_clears_both_chains() {
    let mut table = held_heard();
    let mut at = 40_000;
    let seen = [
        Seen::default(),
        Seen::default(),
        Seen::default(),
        split_seen(),
        split_seen(),
    ];
    for (n, seen) in (10..15u32).zip(seen) {
        at += 20_000;
        let from = away(&table, 100 + n as u16);
        let out = redial_round_from(&mut table, n, from, at, seen);
        assert!(
            swapped_for_redial(&out) && !looped(&out),
            "precondition: swap {n} ran: {out:?}"
        );
    }
    assert_eq!(
        (
            table.gates().looping(&large()).map(|l| l.swaps),
            table.gates().flipping(&large()).map(|l| l.swaps),
        ),
        (Some(3), Some(5)),
        "precondition: three split swaps and five alternating ones in a row"
    );
    at += 20_000;
    let from = away(&table, 120);
    let out = redial_round_from(&mut table, 20, from, at, split_seen());
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Reject {
                why: Denial::Gate(Refusal::Looped(Loop::Split)),
                ..
            }
        )) && !flipped_out(&out),
        "defect: a proof both chains trip is refused once, as a split loop: {out:?}"
    );
    let rejects = out
        .iter()
        .filter(|o| matches!(o, Output::Reject { .. }))
        .count();
    assert_eq!(rejects, 1, "one refusal: {out:?}");
    assert!(table.gates().looping(&large()).is_none());
    assert!(table.gates().flipping(&large()).is_none());
    let b = table.gates().barred(&large(), t(at + 100)).expect("barred");
    assert_eq!(b.trips, 1, "one bar");
}

#[test]
fn restart_leg_swaps_never_extend_an_alternating_chain() {
    let mut table = held_heard();
    let at = five_alternating_swaps(&mut table);
    // The peer restarts from the transport it is not held on: its msg1 at a
    // new epoch is held as a leg, and the leg's first frame swaps it in as
    // a restart.
    let mut read = read(large(), 30, 0, E2);
    read.from = away(&table, 130);
    let from = read.from.clone();
    let out = greet(
        &mut table,
        Input::Msg1 {
            read,
            reachable: true,
        },
        30,
        at + 20_000,
    );
    let link = answered(&out);
    go(&mut table, Input::Sent { link }, at + 20_000);
    let out = go(
        &mut table,
        Input::LegHeard {
            link,
            from,
            seen: Seen::default(),
        },
        at + 20_100,
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Remove {
                why: Why::Restart,
                ..
            }
        )) && !looped(&out),
        "precondition: the restart's leg is swapped in: {out:?}"
    );
    assert_eq!(
        table.gates().flipping(&large()).map(|l| l.swaps),
        Some(5),
        "defect: a restart's swap is never counted in the alternating chain"
    );
}

/// This node's own dial of the larger node to `to`, answered from there at
/// epoch 1 at `at` and moved onto, then the peer heard there.
fn moved_onto_own_dial(table: &mut Table<TestInstant>, n: u32, to: Pair, at: u64) {
    let mut d = dial(large(), n, 0);
    d.to = to.clone();
    let link = opened(&go(table, Input::Dial(d), at));
    go(
        table,
        Input::Msg2 {
            link,
            epoch: E1,
            from: to.clone(),
        },
        at,
    );
    assert_eq!(
        table.held(&large()).map(|h| h.link),
        Some(link),
        "precondition: the peering moved onto this node's own dial"
    );
    go(
        table,
        Input::Heard {
            peer: large(),
            from: to,
            kind: heartbeat(),
        },
        at,
    );
}

/// This node's own dial moving the peering onto the second transport
/// changes the link the next redial swap replaces, so a peer whose every
/// redial comes from the first transport alternates at each swap: the
/// peering moves between transports at every swap (a reading of the
/// alternating-transport rule).
#[test]
fn an_own_dial_move_between_redial_swaps_from_one_transport_makes_each_swap_alternate_and_the_sixth_bars()
 {
    let mut table = held_heard();
    let mut at = 40_000;
    for n in 10..16u32 {
        at += 20_000;
        moved_onto_own_dial(&mut table, 100 + n, other(200 + n as u16), at);
        let out = redial_round_from(
            &mut table,
            n,
            pair(100 + n as u16),
            at + 5_000,
            Seen::default(),
        );
        if n < 15 {
            assert!(
                swapped_for_redial(&out) && !looped(&out),
                "precondition: swap {n} ran: {out:?}"
            );
        } else {
            assert!(
                flipped_out(&out),
                "defect: the sixth swap off this node's own dial on the other transport bars: {out:?}"
            );
        }
    }
}

#[test]
fn a_removal_and_reinstall_between_alternating_redial_swaps_does_not_restart_the_count() {
    let mut table = held_heard();
    let mut at = 40_000;
    for n in 10..13u32 {
        at += 20_000;
        let out = alternating_round(&mut table, n, at);
        assert!(
            swapped_for_redial(&out),
            "precondition: swap {n} ran: {out:?}"
        );
    }
    at += 20_000;
    go(&mut table, Input::Dead { peer: large() }, at);
    assert!(table.held(&large()).is_none(), "precondition: removed");
    let mut read = read(large(), 40, 0, E1);
    read.from = pair(140);
    let out = greet(
        &mut table,
        Input::Msg1 {
            read,
            reachable: true,
        },
        40,
        at + 1_000,
    );
    let link = answered(&out);
    go(&mut table, Input::Sent { link }, at + 1_000);
    go(
        &mut table,
        Input::Heard {
            peer: large(),
            from: pair(140),
            kind: heartbeat(),
        },
        at + 1_000,
    );
    assert!(
        table.held(&large()).is_some(),
        "precondition: reinstalled from a msg1"
    );
    for n in 20..22u32 {
        at += 20_000;
        let out = alternating_round(&mut table, n, at);
        assert!(
            swapped_for_redial(&out) && !looped(&out),
            "precondition: swap {n} ran: {out:?}"
        );
    }
    at += 20_000;
    let out = alternating_round(&mut table, 22, at);
    assert!(
        flipped_out(&out),
        "defect: the sixth alternating swap counting across the removal bars: {out:?}"
    );
}

/// The held link given Live paths at `pair(port)` on the first transport and
/// `other(port)` on the second, and switched to the second.
fn both_transports_switched_away(table: &mut Table<TestInstant>, port: u16, at: u64) {
    let link = table.held(&large()).map(|h| h.link).expect("held");
    for p in [pair(port), other(port)] {
        go(
            table,
            Input::State {
                link,
                pair: p,
                proven: Proven::Live,
            },
            at,
        );
    }
    go(
        table,
        Input::Switched {
            link,
            to: other(port),
            proven: Proven::Live,
        },
        at,
    );
}

/// A multipath peer whose held link keeps a Live path on the first
/// transport while its bundle switched to the second: a redial from a new
/// pair on the first transport leaves no transport the link is on, so it
/// never alternates, though the peer is held at the second.
#[test]
fn redial_swaps_from_a_transport_the_held_link_keeps_a_live_path_on_never_alternate_after_a_switch_away_from_it()
 {
    let mut table = held_heard();
    let mut at = 40_000;
    for n in 10..17u32 {
        at += 20_000;
        both_transports_switched_away(&mut table, 300 + n as u16, at);
        if n == 10 {
            assert_eq!(
                table.held(&large()).map(|h| h.current.transport),
                Some(TransportId::new(2)),
                "precondition: the switch moved the peer to the second transport"
            );
        }
        let out = redial_round_from(
            &mut table,
            n,
            pair(100 + n as u16),
            at + 5_000,
            Seen::default(),
        );
        assert!(
            swapped_for_redial(&out) && !looped(&out),
            "defect: swap {n} from a transport the link keeps a Live path on ran: {out:?}"
        );
        assert!(
            table.gates().flipping(&large()).is_none(),
            "defect: swap {n} from a transport the link keeps a Live path on alternated"
        );
    }
}

#[test]
fn a_redial_from_a_transport_the_held_link_holds_only_a_probing_path_on_alternates() {
    let mut table = held_heard();
    let link = table.held(&large()).map(|h| h.link).expect("held");
    go(
        &mut table,
        Input::State {
            link,
            pair: pair(9),
            proven: Proven::Live,
        },
        50_000,
    );
    go(
        &mut table,
        Input::State {
            link,
            pair: other(50),
            proven: Proven::Probing,
        },
        50_000,
    );
    let out = redial_round_from(&mut table, 10, other(110), 60_000, Seen::default());
    assert!(
        swapped_for_redial(&out),
        "precondition: the swap ran: {out:?}"
    );
    assert_eq!(
        table.gates().flipping(&large()).map(|l| l.swaps),
        Some(1),
        "defect: a probing path does not put the link on its transport"
    );
}

/// Six alternating swaps whose gaps are 60, 421, 81, 80 and 420 s, the shape
/// of a slower looper seen in the field: every gap is inside the window, so
/// the sixth proof is refused.
#[test]
fn alternating_redial_swaps_with_gaps_up_to_seven_minutes_bar_at_the_sixth() {
    let mut table = held_heard();
    let mut at = 60_000;
    let gaps = [60_000, 421_000, 81_000, 80_000, 420_000];
    let out = alternating_round(&mut table, 10, at);
    assert!(
        swapped_for_redial(&out),
        "precondition: swap 10 ran: {out:?}"
    );
    for (n, gap) in (11..16u32).zip(gaps) {
        at += gap;
        let out = alternating_round(&mut table, n, at);
        if n < 15 {
            assert!(
                swapped_for_redial(&out) && !looped(&out),
                "precondition: swap {n} ran: {out:?}"
            );
        } else {
            assert!(
                flipped_out(&out),
                "defect: the sixth alternating swap, {gap} ms after the fifth, bars: {out:?}"
            );
        }
    }
}

/// Msg1 `n` of `large()` from `port` at `at`, with the part its young
/// link's rekey machine plays: a msg1 in `record` is a copy unless the gates
/// judge it again, and any other asks the gates to replace the peering and
/// joins `record`. Whether the msg1 was answered, and its answer sent.
fn played(
    table: &mut Table<TestInstant>,
    record: &mut Vec<u32>,
    n: u32,
    port: u16,
    at: u64,
) -> bool {
    let mut out = hi(table, large(), n, port, at);
    let arrival = out.iter().find_map(|o| {
        if let Output::Rekey { arrival, .. } = o {
            Some(*arrival)
        } else {
            None
        }
    });
    if let Some(arrival) = arrival {
        if record.contains(&n) && !arrival.again {
            return false;
        }
        assert!(!arrival.heard, "precondition: no frame has come");
        out = greet(table, Input::Replace(read(large(), n, port, E1)), n, at);
    }
    if !record.contains(&n) {
        record.push(n);
    }
    let link = out.iter().find_map(|o| {
        if let Output::Answer {
            link,
            stored: false,
            ..
        } = o
        {
            Some(*link)
        } else {
            None
        }
    });
    if let Some(link) = link {
        go(table, Input::Sent { link }, at);
    }
    link.is_some()
}

/// A peer dials three addresses together, the first two of which carry
/// nothing back. The second msg1 replaces the first's peering at its resend
/// about 3 s in, and the third the second's at its resend about 7 s in;
/// every other resend, the first msg1's among them, is a copy; and the dial
/// leaves no silent session behind it but the one it ends on.
#[test]
fn the_second_and_third_msg1_of_a_dial_replace_in_turn_and_count_no_silent_session() {
    let mut table = Table::new(small(), Params::default());
    let mut record = Vec::new();
    let mut answers = Vec::new();
    for (resend, base) in [40_000u64, 41_500, 43_500, 47_500].into_iter().enumerate() {
        for n in 1..=3u32 {
            let port = u16::try_from(n).expect("a small port");
            let at = base + u64::from(n) * 20;
            if played(&mut table, &mut record, n, port, at) {
                answers.push((resend, n));
            }
        }
    }
    assert_eq!(
        answers,
        [(0, 1), (2, 2), (3, 3)],
        "defect: not the msg1s of the dial in turn, each at its resend after the wait (resend, msg1)"
    );
    assert_eq!(
        table.gates().silent(&large()),
        None,
        "defect: a peering another msg1 of its dial replaced counts as a silent session"
    );
    go(&mut table, Input::Dead { peer: large() }, 80_000);
    assert_eq!(
        table.gates().silent(&large()),
        Some(1),
        "the dial leaves one silent session, the one it ended on"
    );
}

/// Every answer to a peer's dials of two addresses is lost for two rounds,
/// each ended by the link-dead timeout. Each round leaves one silent
/// session, however many of its msg1s were answered, so the back-off has not
/// begun and the round after is answered.
#[test]
fn rounds_of_a_two_address_dial_with_every_answer_lost_leave_one_silent_session_each() {
    let mut table = Table::new(small(), Params::default());
    for round in 0..3u32 {
        let start = 40_000 + u64::from(round) * 35_000;
        let mut record = Vec::new();
        let (first, second) = (10 * round + 1, 10 * round + 2);
        assert!(
            played(&mut table, &mut record, first, 1, start),
            "defect: round {round} finds its first msg1 refused"
        );
        assert!(!played(&mut table, &mut record, second, 2, start + 20));
        assert!(!played(&mut table, &mut record, second, 2, start + 1_520));
        assert!(
            played(&mut table, &mut record, second, 2, start + 3_520),
            "defect: the second msg1's resend after the wait is not answered"
        );
        if round < 2 {
            go(&mut table, Input::Dead { peer: large() }, start + 34_000);
            assert_eq!(
                table.gates().silent(&large()),
                Some(round + 1),
                "defect: a round of one dial counts as more than one silent session"
            );
        }
    }
}

/// Msg1 `n` of `large()`, from port `n`, first arrives at `at` beside its
/// unheard peering, and the gates refuse it for `why`: it joins `record`, as
/// the rekey machine records every msg1 it asks the gates about.
fn refused_for(
    table: &mut Table<TestInstant>,
    record: &mut Vec<u32>,
    n: u32,
    at: u64,
    why: Refusal,
) {
    let port = u16::try_from(n).expect("a small port");
    let out = go(table, Input::Replace(read(large(), n, port, E1)), at);
    assert!(
        out.contains(&Output::Reject {
            peer: Some(large()),
            source: Some(Source::Replacement),
            why: Denial::Gate(why),
        }),
        "precondition: the msg1 is refused for {why:?}: {out:?}"
    );
    record.push(n);
}

/// A replacement of a heard peering stamps the dampener, and its own peering
/// is not heard from. A msg1 that arrives beside it 1.5 s in meets the
/// dampener and not the unheard floor, so it is refused for good: every
/// resend of its dial is a copy, the one at 16.6 s among them, after the
/// dampener has lapsed. A fresh msg1 is answered then.
#[test]
fn a_msg1_the_dampener_refused_beside_an_unheard_peering_is_a_copy_at_every_resend() {
    let mut table = held_heard();
    let start = 60_000;
    let out = greet(
        &mut table,
        Input::Replace(read(large(), 2, 8, E1)),
        2,
        start,
    );
    let link = answered(&out);
    go(&mut table, Input::Sent { link }, start);
    assert_eq!(
        table.gates().stamp(&large()),
        Some(t(start)),
        "precondition: the replacement stamps the dampener"
    );
    let mut record = alloc::vec![2];
    refused_for(&mut table, &mut record, 3, start + 1_500, Refusal::Dampened);
    let answers: Vec<u64> = [2_600, 4_600, 8_600, 16_600]
        .into_iter()
        .filter(|at| played(&mut table, &mut record, 3, 3, start + at))
        .collect();
    assert!(
        answers.is_empty(),
        "defect: a msg1 the dampener refused is answered at a later resend (ms in): {answers:?}"
    );
    assert!(
        played(&mut table, &mut record, 4, 4, start + 16_700),
        "precondition: nothing but the record refuses a msg1 by then"
    );
}

/// Three silent sessions start a back-off, and the peering that replaced the
/// third is held and not heard from. A msg1 that arrives beside it 16 s into
/// the back-off is refused for good, so its resend 15 s later is a copy,
/// though the back-off has ended. A fresh msg1 is answered then.
#[test]
fn a_msg1_the_silent_session_back_off_refused_is_a_copy_at_a_resend_past_the_back_off() {
    let mut table = Table::new(small(), Params::default());
    let mut record = Vec::new();
    for (n, at) in [(1, 40_000), (2, 42_000)] {
        assert!(played(&mut table, &mut record, n, 1, at));
        go(&mut table, Input::Dead { peer: large() }, at + 1_000);
    }
    let start = 46_000;
    assert!(played(&mut table, &mut record, 3, 1, start - 2_000));
    assert!(
        played(&mut table, &mut record, 4, 2, start),
        "precondition: a msg1 of another dial replaces the third session"
    );
    assert_eq!(
        table.gates().silent(&large()),
        Some(3),
        "precondition: three silent sessions start the back-off"
    );
    refused_for(&mut table, &mut record, 5, start + 16_000, Refusal::Silent);
    let answers: Vec<u64> = [17_000, 19_000, 23_000, 31_000]
        .into_iter()
        .filter(|at| played(&mut table, &mut record, 5, 5, start + at))
        .collect();
    assert!(
        answers.is_empty(),
        "defect: a msg1 the back-off refused is answered at a later resend (ms into the back-off): {answers:?}"
    );
    assert!(
        played(&mut table, &mut record, 6, 6, start + 31_100),
        "precondition: nothing but the record refuses a msg1 by then"
    );
}

/// Whether redial `n` from `port` is answered at `at`, giving the answer the
/// core asks for.
fn slots_in(table: &mut Table<TestInstant>, n: u32, port: u16, at: u64) -> bool {
    let out = greet(table, Input::Redial(read(large(), n, port, E1)), n, at);
    out.iter()
        .any(|o| matches!(o, Output::Answer { stored: false, .. }))
}

/// The slot rule's edges. A redial that first arrives once the pending leg
/// is 2.5 s old is answered at once; one whose own wait has passed is still
/// held back by a leg under a second old; a msg1's wait lapses with its dial;
/// and the ninth msg1 kept waiting is judged by the leg's age alone.
#[test]
fn the_slot_rules_wait_ends_with_the_legs_age_the_legs_first_second_or_the_dial() {
    let mut table = held_heard();
    redialed(&mut table, 2, 8, 40_100);
    assert!(!slots_in(&mut table, 3, 7, 42_599), "a young leg holds it");
    assert!(
        slots_in(&mut table, 4, 6, 42_600),
        "defect: a redial that first arrives beside a leg 2.5 s old is held back"
    );
    // Msg1 3's own wait ends at 45,099; the leg armed at 45,000 is younger
    // than a second then.
    assert!(
        slots_in(&mut table, 5, 5, 45_100),
        "precondition: a new leg"
    );
    assert!(
        !slots_in(&mut table, 3, 7, 46_099),
        "defect: a leg under a second old does not hold back a msg1 that has waited"
    );
    assert!(
        slots_in(&mut table, 3, 7, 46_100),
        "defect: a msg1 that has waited is held past the leg's first second"
    );
    // A msg1 kept waiting lapses a handshake timeout after its first refusal,
    // and is then a msg1 that first arrives.
    let mut table = held_heard();
    redialed(&mut table, 2, 8, 40_100);
    assert!(!slots_in(&mut table, 3, 7, 40_200));
    redialed(&mut table, 4, 6, 70_000);
    assert!(
        !slots_in(&mut table, 3, 7, 71_500),
        "defect: a msg1 kept waiting outlives its dial"
    );
    // Eight msg1s are kept waiting; the ninth is judged by the leg's age.
    let mut table = held_heard();
    redialed(&mut table, 2, 8, 40_100);
    for n in 10..18u32 {
        assert!(!slots_in(&mut table, n, 7, 40_200));
    }
    assert!(!slots_in(&mut table, 18, 7, 40_200));
    assert!(
        slots_in(&mut table, 18, 7, 42_600),
        "defect: a ninth msg1 is kept waiting past the leg's own 2.5 s"
    );
}

/// A party arms legs of the identity from captures, each as soon as the
/// last one's 2.5 s allow a msg1 that first arrives: a second ahead of the
/// peer's genuine msg1, and 1.5 s ahead of its resend 3 s in. The genuine
/// msg1's wait runs from its own first refusal, so that resend is answered,
/// for a redial and for a restart.
#[test]
fn a_genuine_msg1_behind_legs_armed_from_captures_is_answered_at_its_second_resend() {
    for epoch in [E1, E2] {
        let mut table = held_heard();
        // Past the heard floor, which a restart is judged by.
        let start = 60_000;
        let mut play = |n: u32, port: u16, epoch: Epoch, at: u64| {
            let mut read = read(large(), n, port, epoch);
            read.from = other(port);
            let input = if epoch == E1 {
                Input::Redial(read)
            } else {
                Input::Msg1 {
                    read,
                    reachable: true,
                }
            };
            greet(&mut table, input, n, at)
                .iter()
                .any(|o| matches!(o, Output::Answer { stored: false, .. }))
        };
        assert!(play(2, 2, epoch, start), "precondition: a capture's leg");
        let genuine: Vec<bool> = [1_000, 2_000]
            .iter()
            .map(|at| play(3, 3, epoch, start + at))
            .collect();
        assert!(
            play(4, 4, epoch, start + 2_500),
            "precondition: another capture's leg"
        );
        let third = play(3, 3, epoch, start + 4_000);
        assert!(
            genuine == [false, false] && third,
            "defect: epoch {epoch:?}: legs armed from captures held the peer's own msg1 off at its resend 3 s in: {genuine:?}, {third}"
        );
    }
}

/// The larger node's msg1 `n` at `epoch`, its header rewritten and sent
/// from another address than the one it was first sent from: a copy that is
/// no byte-for-byte resend.
fn copy_of(n: u32, epoch: Epoch) -> Read {
    let mut copy = read(large(), n, 0, epoch);
    copy.bytes = alloc::vec![9, 9, 9, 9];
    copy.from = other(8);
    copy
}

/// Whether `out` refuses a msg1, taken as `source`, silently as a copy of
/// a pending leg's: no answer asked for and none resent.
fn refused_as_copy(out: &[Output], source: Source) -> bool {
    asked(out).is_none()
        && !out.iter().any(|o| matches!(o, Output::Answer { .. }))
        && out.iter().any(|o| {
            matches!(
                o,
                Output::Reject {
                    source: Some(s),
                    why: Denial::Gate(Refusal::Redialed),
                    ..
                } if *s == source
            )
        })
}

/// Whether the byte-for-byte resend of msg1 `n` at `epoch` from `from`, the
/// address of the leg on `leg`, still draws the leg's stored msg2 at `at`.
fn resend_answered(
    table: &mut Table<TestInstant>,
    leg: LinkNo,
    n: u32,
    epoch: Epoch,
    from: Pair,
    at: u64,
) -> bool {
    let mut resend = read(large(), n, 0, epoch);
    resend.from = from;
    let out = go(
        table,
        Input::Msg1 {
            read: resend,
            reachable: true,
        },
        at,
    );
    out == [Output::Answer {
        link: leg,
        msg2: answer(n),
        stored: true,
    }]
}

/// A copy of the msg1 that set up a held restart, its header rewritten and
/// sent from another address, is refused silently for as long as the
/// restart is held (FRC-1201 Section 5.7), past the redial memory's 15 s
/// as within it, and the held restart stays; its resend from its own
/// address is still answered with its stored msg2.
#[test]
fn a_copy_of_a_held_restarts_msg1_from_another_address_is_refused_for_as_long_as_the_restart_is_held()
 {
    for gap in [2_000u64, 16_000, 29_000] {
        let mut table = held_heard();
        let leg = restart_leg(&mut table, 30, other(7), 56_000);
        let copy = Input::Msg1 {
            read: copy_of(30, E2),
            reachable: true,
        };
        let out = greet(&mut table, copy, 30, 56_000 + gap);
        assert!(
            refused_as_copy(&out, Source::Restart) && table.redialing(&large()) == Some(leg),
            "defect: a copy of a held restart's msg1 {gap} ms on was answered: {out:?}"
        );
        assert!(
            resend_answered(&mut table, leg, 30, E2, other(7), 56_000 + gap),
            "defect: the held restart's resend {gap} ms on was not answered"
        );
    }
}

/// Lose the peer `table` holds beside the leg on `leg`, which msg1 `n` at
/// `epoch` from `own` set up at `at`, and check a copy of that msg1 from
/// another address: refused silently for as long as the leg is held
/// (FRC-1201 Section 5.7), the leg left, and its resend from its own
/// address still answered with its stored msg2.
fn copies_after_loss(
    build: impl Fn(&mut Table<TestInstant>) -> LinkNo,
    n: u32,
    epoch: Epoch,
    own: Pair,
    at: u64,
) {
    for gap in [100u64, 16_000, 29_000] {
        let mut table = held_heard();
        let leg = build(&mut table);
        go(&mut table, Input::Dead { peer: large() }, at + 50);
        assert!(
            table.held(&large()).is_none() && table.redialing(&large()) == Some(leg),
            "precondition: the peering is lost and the leg still held"
        );
        let copy = Input::Msg1 {
            read: copy_of(n, epoch),
            reachable: true,
        };
        let out = greet(&mut table, copy, n, at + gap);
        assert!(
            refused_as_copy(&out, Source::NotHeld) && table.redialing(&large()) == Some(leg),
            "defect: a copy of the held leg's msg1 {gap} ms on, the peering lost, was answered: {out:?}"
        );
        assert!(
            resend_answered(&mut table, leg, n, epoch, own.clone(), at + gap),
            "defect: the leg's resend {gap} ms on, the peering lost, was not answered"
        );
    }
}

#[test]
fn a_copy_of_a_held_redials_msg1_from_another_address_is_refused_after_the_held_peer_is_lost() {
    let build = |table: &mut Table<TestInstant>| redialed(table, 2, 8, 40_100);
    copies_after_loss(build, 2, E1, pair(8), 40_100);
}

#[test]
fn a_copy_of_a_held_restarts_msg1_from_another_address_is_refused_after_the_held_peer_is_lost() {
    let build = |table: &mut Table<TestInstant>| restart_leg(table, 30, other(7), 56_000);
    copies_after_loss(build, 30, E2, other(7), 56_000);
}

/// A table whose restart leg, msg1 30 answered at 56 s, is still pending
/// beside a new peering of the restarted run: the old peering was lost, and
/// another msg1 of the new epoch installed the peer, unheard, at 57 s. The
/// leg's link.
fn restart_beside_new_peering() -> (Table<TestInstant>, LinkNo) {
    let mut table = held_heard();
    let leg = restart_leg(&mut table, 30, other(7), 56_000);
    go(&mut table, Input::Dead { peer: large() }, 56_050);
    let fresh = Input::Msg1 {
        read: read(large(), 31, 5, E2),
        reachable: true,
    };
    let link = answered(&greet(&mut table, fresh, 31, 57_000));
    go(&mut table, Input::Sent { link }, 57_000);
    assert!(
        table
            .held(&large())
            .is_some_and(|h| h.link == link && h.epoch == E2)
            && table.redialing(&large()) == Some(leg),
        "precondition: the new run is held beside the pending restart leg"
    );
    (table, leg)
}

/// A pending restart's msg1 is of the held run once another msg1 of that
/// run has replaced the lost peering, so a copy of it from another address
/// comes back from the link machine as a redial: refused silently, past the
/// redial memory's 15 s too, for as long as the leg is held (FRC-1201
/// Section 5.7).
#[test]
fn a_copy_of_a_held_restarts_msg1_is_refused_as_a_redial_of_the_peering_that_replaced_the_lost_one()
{
    for at in [72_000u64, 85_000] {
        let (mut table, leg) = restart_beside_new_peering();
        let heard = Input::Heard {
            peer: large(),
            from: pair(5),
            kind: heartbeat(),
        };
        go(&mut table, heard, 57_100);
        let out = greet(&mut table, Input::Redial(copy_of(30, E2)), 30, at);
        assert!(
            refused_as_copy(&out, Source::Redial) && table.redialing(&large()) == Some(leg),
            "defect: a copy of the pending restart's msg1 at {at} ms was answered as a redial: {out:?}"
        );
        assert!(
            resend_answered(&mut table, leg, 30, E2, other(7), at),
            "defect: the pending restart's resend at {at} ms was not answered"
        );
    }
}

/// The same copy while the new peering is unheard comes back as a
/// replacement of it: refused silently, and the peering left as it is.
#[test]
fn a_copy_of_a_held_restarts_msg1_does_not_replace_the_unheard_peering_that_replaced_the_lost_one()
{
    for at in [59_000u64, 72_000, 85_000] {
        let (mut table, leg) = restart_beside_new_peering();
        let before = table.held(&large()).map(|h| h.link);
        let out = greet(&mut table, Input::Replace(copy_of(30, E2)), 30, at);
        assert!(
            refused_as_copy(&out, Source::Replacement)
                && table.redialing(&large()) == Some(leg)
                && table.held(&large()).map(|h| h.link) == before,
            "defect: a copy of the pending restart's msg1 at {at} ms replaced the unheard peering: {out:?}"
        );
        assert!(
            resend_answered(&mut table, leg, 30, E2, other(7), at),
            "defect: the pending restart's resend at {at} ms was not answered"
        );
    }
}

/// The same copy once the new peering has been heard and has then been quiet
/// for 15 s: refused silently, and it leaves no mark of a replacement, so
/// the peer's genuine redial or restart a second later is asked for its
/// answer.
#[test]
fn a_copy_of_a_held_restarts_msg1_refused_as_a_replacement_of_a_heard_peering_does_not_stamp_the_dampener()
 {
    const E3: Epoch = [3; 8];
    let redial = Input::Redial(read(large(), 32, 6, E2));
    let restart = Input::Msg1 {
        read: read(large(), 32, 6, E3),
        reachable: true,
    };
    for (what, genuine) in [("redial", redial), ("restart", restart)] {
        let (mut table, leg) = restart_beside_new_peering();
        let heard = Input::Heard {
            peer: large(),
            from: pair(5),
            kind: heartbeat(),
        };
        go(&mut table, heard, 57_100);
        let before = table.held(&large()).map(|h| h.link);
        let out = greet(&mut table, Input::Replace(copy_of(30, E2)), 30, 73_000);
        assert!(
            refused_as_copy(&out, Source::Replacement)
                && table.redialing(&large()) == Some(leg)
                && table.held(&large()).map(|h| h.link) == before,
            "defect: a copy of the pending restart's msg1 replaced the heard peering: {out:?}"
        );
        assert_eq!(
            table.gates().stamp(&large()),
            None,
            "defect: the refused copy stamped the dampener"
        );
        let out = go(&mut table, genuine, 74_000);
        assert!(
            asked(&out).is_some(),
            "defect: the genuine {what} after the refused copy was not asked for its answer: {out:?}"
        );
    }
}
