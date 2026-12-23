//! The core, through the one-node driver, against the reference model on
//! the model's own table histories.
//!
//! Each history of `model/tests/` is restated here (those tests' functions
//! are private to the model), with the own-msg2 history of the gates'
//! tests one second after a frame, and two histories the model's tests
//! lack, in which a move's new address and a roamed address matter. Each
//! is run event by event through a model `Judge` and a
//! [`Drive`]. At each step the class, refusal, reply, peer change and
//! closes are compared, except on a step the model leaves open. The named
//! differences of `shadow.rs` are applied the same way here:
//!
//! - at a late second dial's move, the core is expected to close what
//!   [`resync_close`] computes, and the judge's fallback is cleared;
//! - where the core's replay memory or silent-session back-off refuses a
//!   msg1 the model accepts, the history's comparison stops;
//! - where the model discards a copy of a held candidate's msg1 (FRC-1201
//!   Section 5.7) and the core's memory of the candidate's ephemeral
//!   refuses it, both silent, the class, reply, change and closes are
//!   compared and the comparison goes on;
//! - where the rekey machine names a msg1 a copy or recorded and leaves it
//!   silent, since its record holds the ephemeral, and the model names it
//!   otherwise, the comparison goes on if the model stays silent too and
//!   stops if it answers. No history of the model's tables meets this one.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::proto::settle::model::history::{
    Addr, Binding, Bytes, Epoch, Event, Hs, LinkId, Ms, Node,
};
use crate::proto::settle::model::judge::{Class, Judge, LocalRule, Params, Reply, Transition};

use super::drive::Drive;
use super::joint::Mode;
use super::shadow::{Named, Refusal, resync_close};

const SMALL: Node = Node(1);
const LARGE: Node = Node(2);
const E1: Epoch = Epoch(1);
const E2: Epoch = Epoch(2);
const CL: Binding = Binding::Connectionless;
const CO: Binding = Binding::Connected;
/// Long enough for the link and its session to be eligible to rekey.
const AGED: Ms = 30_000;
/// Long enough for the node to start its own rekey as well: the machine's
/// start floors stand one check past the ages a msg1 is judged by.
const STARTABLE: Ms = 31_000;

fn at(port: u16) -> Addr {
    Addr {
        transport: 1,
        at: port,
    }
}

fn dial(hs: u32, link: u32, to: Addr, binding: Binding) -> Event {
    Event::Dial {
        hs: Hs(hs),
        link: LinkId(link),
        to,
        binding,
    }
}

fn msg1(hs: u32, bytes: u32, epoch: Epoch, link: u32, from: Addr, binding: Binding) -> Event {
    Event::Msg1 {
        hs: Hs(hs),
        bytes: Bytes(bytes),
        epoch,
        link: LinkId(link),
        from,
        binding,
        sent: true,
    }
}

fn unsent(hs: u32, bytes: u32, link: u32, from: Addr) -> Event {
    Event::Msg1 {
        hs: Hs(hs),
        bytes: Bytes(bytes),
        epoch: E1,
        link: LinkId(link),
        from,
        binding: CO,
        sent: false,
    }
}

fn msg2(hs: u32, epoch: Epoch, from: Addr) -> Event {
    Event::Msg2 {
        hs: Hs(hs),
        epoch,
        from,
    }
}

fn frame(hs: u32, from: Addr) -> Event {
    Event::frame(Hs(hs), from)
}

fn wait(ms: Ms) -> Event {
    Event::Advance(ms)
}

/// The model tests' responder: installed from msg1 10 at `at(9)`, one
/// frame heard at once.
fn responder() -> Vec<Event> {
    alloc::vec![msg1(10, 100, E1, 1, at(9), CL), frame(10, at(9))]
}

/// The model gate tests' unheard peering.
fn unheard() -> Vec<Event> {
    alloc::vec![msg1(10, 100, E1, 1, at(9), CL)]
}

fn replacement(hs: u32) -> Event {
    msg1(hs, hs * 10, E1, hs, at(8), CL)
}

/// One end of a crossing: dial, the peer's msg1, then the msg2.
fn crossed(me: Node, peer: Node, binding: Binding) -> Vec<Event> {
    let (mine, theirs, peer_at, peer_src) = if me < peer {
        (1, 2, 2, 12)
    } else {
        (2, 1, 1, 11)
    };
    alloc::vec![
        dial(mine, 1, at(peer_at), binding),
        msg1(theirs, theirs * 100, E1, 2, at(peer_src), binding),
        msg2(mine, E1, at(peer_at)),
    ]
}

fn with(mut a: Vec<Event>, b: &[Event]) -> Vec<Event> {
    a.extend_from_slice(b);
    a
}

/// A named history: its name, the node, the peer and the events.
type History = (&'static str, Node, Node, Vec<Event>);

/// The late second dial of the model's crossing tests, on connections.
fn late_dial() -> Vec<Event> {
    alloc::vec![
        dial(1, 1, at(1), CO),
        msg2(1, E1, at(1)),
        wait(2_000),
        dial(2, 2, at(5), CO),
        msg2(2, E1, at(5)),
    ]
}

/// The restart crossing of the model's crossing tests: a restart candidate
/// at `E2`, sent if `sent`, then this node's own dial, whose msg2 carries
/// `epoch`.
fn restart_crossing(sent: bool, epoch: Epoch) -> Vec<Event> {
    alloc::vec![
        msg1(10, 100, E1, 1, at(9), CO),
        frame(10, at(9)),
        wait(20_000),
        Event::Msg1 {
            hs: Hs(11),
            bytes: Bytes(110),
            epoch: E2,
            link: LinkId(2),
            from: at(8),
            binding: CO,
            sent,
        },
        dial(1, 3, at(5), CO),
        msg2(1, epoch, at(5)),
    ]
}

/// An address on a second transport.
fn second(port: u16) -> Addr {
    Addr {
        transport: 2,
        at: port,
    }
}

/// The larger node holds the smaller on a link it dialed to `at(1)`; 31 s
/// on, `then` runs, and its own later dial to `at(5)` completes.
fn dialed_then(binding: Binding, then: &[Event]) -> Vec<Event> {
    let mut h = alloc::vec![
        dial(1, 1, at(1), binding),
        msg2(1, E1, at(1)),
        wait(STARTABLE),
    ];
    h.extend_from_slice(then);
    h.push(dial(2, 3, at(5), binding));
    h.push(msg2(2, E1, at(5)));
    h
}

/// The peer's redial of the model's crossing tests, on a connection from
/// `at(13)`.
fn crossing_redial() -> Event {
    msg1(11, 110, E1, 4, at(13), CO)
}

/// The smaller node holds the larger from its msg1 on a connection from
/// `at(12)`, heard; its own dial to `at(2)` opens, `before` runs, the
/// dial's msg2 moves the peer onto it, and `after` runs.
fn smaller_moved(before: &[Event], after: &[Event]) -> Vec<Event> {
    let mut h = alloc::vec![
        msg1(10, 100, E1, 1, at(12), CO),
        frame(10, at(12)),
        wait(1_000),
        dial(1, 2, at(2), CO),
    ];
    h.extend_from_slice(before);
    h.push(msg2(1, E1, at(2)));
    h.extend_from_slice(after);
    h
}

/// Every history of the model's table tests, and the gates' own-msg2
/// histories.
fn histories() -> Vec<History> {
    let r = responder;
    let u = unheard;
    alloc::vec![
        // model/tests/classify.rs
        (
            "rule 1",
            SMALL,
            LARGE,
            alloc::vec![msg1(10, 100, E1, 1, at(9), CL)]
        ),
        (
            "rule 1 with an own dial",
            SMALL,
            LARGE,
            alloc::vec![dial(1, 7, at(9), CL), msg1(10, 100, E1, 1, at(9), CL)],
        ),
        (
            "rule 2",
            SMALL,
            LARGE,
            with(r(), &[wait(20_000), msg1(11, 110, E2, 2, at(8), CL)]),
        ),
        (
            "rule 3.1",
            SMALL,
            LARGE,
            with(r(), &[wait(500), msg1(10, 100, E1, 1, at(9), CL)]),
        ),
        (
            "rule 3.2",
            SMALL,
            LARGE,
            with(r(), &[wait(500), msg1(10, 101, E1, 1, at(9), CL)]),
        ),
        (
            "rule 3.3",
            SMALL,
            LARGE,
            with(r(), &[wait(15_000), msg1(11, 110, E1, 2, at(8), CL)]),
        ),
        (
            "rule 3.3 refused, then its resend",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(500),
                    msg1(11, 110, E1, 2, at(8), CL),
                    wait(20_000),
                    msg1(11, 110, E1, 2, at(8), CL),
                ],
            ),
        ),
        (
            "rule 4.1 reachable",
            SMALL,
            LARGE,
            with(r(), &[wait(AGED), msg1(11, 110, E1, 2, at(8), CL)]),
        ),
        (
            "rule 4.1 unreachable",
            SMALL,
            LARGE,
            alloc::vec![
                msg1(10, 100, E1, 1, at(9), CO),
                frame(10, at(9)),
                wait(AGED),
                Event::Close { at: at(9) },
                msg1(11, 110, E1, 2, at(8), CO),
            ],
        ),
        (
            "rule 4.2",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(9), CL),
                    msg1(11, 110, E1, 1, at(9), CL),
                    msg1(12, 120, E1, 1, at(9), CL),
                ],
            ),
        ),
        (
            "rule 4.3",
            SMALL,
            LARGE,
            with(r(), &[wait(AGED), msg1(10, 101, E1, 1, at(9), CL)]),
        ),
        (
            "rule 4.4, the smaller node",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    msg1(11, 110, E1, 1, at(9), CL),
                ],
            ),
        ),
        (
            "rule 4.4, the larger node",
            LARGE,
            SMALL,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    msg1(11, 110, E1, 1, at(9), CL),
                ],
            ),
        ),
        (
            "rule 4.4, the larger node, then the abandoned cycle's msg2",
            LARGE,
            SMALL,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    msg1(11, 110, E1, 1, at(9), CL),
                    Event::RekeyMsg2 {
                        hs: Hs(20),
                        epoch: E1
                    },
                    Event::RekeyCutover,
                    frame(11, at(9)),
                ],
            ),
        ),
        (
            "rule 4.4, the smaller node, then a copy after its cutover",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    msg1(12, 120, E1, 1, at(9), CL),
                    Event::RekeyMsg2 {
                        hs: Hs(20),
                        epoch: E1
                    },
                    Event::RekeyCutover,
                    wait(10_000),
                    msg1(12, 121, E1, 1, at(9), CL),
                ],
            ),
        ),
        (
            "rule 4.5 and its frame",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(9), CL),
                    frame(11, at(9))
                ],
            ),
        ),
        // model/tests/close.rs and crossing.rs
        (
            "crossing, smaller, connected",
            SMALL,
            LARGE,
            crossed(SMALL, LARGE, CO)
        ),
        (
            "crossing, larger, connected",
            LARGE,
            SMALL,
            crossed(LARGE, SMALL, CO)
        ),
        ("crossing, smaller", SMALL, LARGE, crossed(SMALL, LARGE, CL)),
        ("crossing, larger", LARGE, SMALL, crossed(LARGE, SMALL, CL)),
        (
            "crossing, 9 against 3",
            Node(9),
            Node(3),
            crossed(Node(9), Node(3), CL)
        ),
        (
            "crossing, 3 against 9",
            Node(3),
            Node(9),
            crossed(Node(3), Node(9), CL)
        ),
        (
            "a connection a remaining link needs",
            SMALL,
            LARGE,
            alloc::vec![
                dial(1, 1, at(2), CO),
                dial(3, 3, at(2), CO),
                msg1(2, 200, E1, 2, at(2), CO),
                msg2(1, E1, at(2)),
            ],
        ),
        (
            "a reaped attempt",
            SMALL,
            LARGE,
            alloc::vec![
                msg1(2, 200, E1, 2, at(12), CO),
                dial(1, 1, at(2), CO),
                dial(3, 3, at(12), CO),
                Event::Timeout { hs: Hs(1) },
                Event::Timeout { hs: Hs(3) },
            ],
        ),
        (
            "an own later dial",
            LARGE,
            SMALL,
            alloc::vec![
                dial(1, 1, at(1), CL),
                msg2(1, E1, at(1)),
                wait(2_000),
                dial(2, 2, at(5), CL),
                msg2(2, E1, at(5)),
            ],
        ),
        (
            "a msg2 with a changed epoch",
            LARGE,
            SMALL,
            alloc::vec![
                dial(2, 1, at(1), CL),
                msg1(1, 100, E1, 2, at(11), CL),
                msg2(2, E2, at(1)),
            ],
        ),
        (
            "a msg1 after the peer is held",
            LARGE,
            SMALL,
            alloc::vec![
                dial(2, 1, at(1), CL),
                msg2(2, E1, at(1)),
                msg1(1, 100, E1, 2, at(11), CL),
            ],
        ),
        (
            "a late second dial, then a frame under the old session",
            LARGE,
            SMALL,
            with(late_dial(), &[frame(1, at(1))]),
        ),
        (
            "a late second dial, then a frame under the new session",
            LARGE,
            SMALL,
            with(late_dial(), &[frame(2, at(5))]),
        ),
        (
            "a stored msg2 sent late",
            LARGE,
            SMALL,
            alloc::vec![
                dial(2, 1, at(1), CO),
                unsent(1, 100, 2, at(11)),
                msg2(2, E1, at(1)),
                Event::Msg2Sent { hs: Hs(1) },
            ],
        ),
        (
            "a stored msg2 sent with no peer held",
            SMALL,
            LARGE,
            alloc::vec![unsent(2, 200, 1, at(12)), Event::Msg2Sent { hs: Hs(2) }],
        ),
        (
            "a dial on the peer's aged link",
            LARGE,
            SMALL,
            alloc::vec![
                msg1(1, 100, E1, 1, at(11), CL),
                frame(1, at(11)),
                wait(30_000),
                dial(2, 2, at(11), CL),
                msg2(2, E1, at(11)),
            ],
        ),
        // model/tests/gates.rs
        (
            "unheard floor, early",
            SMALL,
            LARGE,
            with(u(), &[wait(999), replacement(11)])
        ),
        // model/tests/classify.rs, the unheard floor's put-off msg1
        (
            "unheard floor, put off, a copy, then judged again",
            SMALL,
            LARGE,
            with(
                u(),
                &[
                    wait(100),
                    replacement(11),
                    wait(1_000),
                    replacement(11),
                    wait(1_499),
                    replacement(11),
                    wait(1),
                    replacement(11),
                ],
            ),
        ),
        (
            "unheard floor, put off, then a copy once the peering is heard",
            SMALL,
            LARGE,
            with(
                u(),
                &[
                    wait(100),
                    replacement(11),
                    frame(10, at(9)),
                    wait(3_000),
                    replacement(11),
                ],
            ),
        ),
        (
            "unheard floor, two put off, the second's wait kept past a replacement by the first",
            SMALL,
            LARGE,
            with(
                u(),
                &[
                    wait(100),
                    replacement(11),
                    msg1(12, 120, E1, 12, at(7), CL),
                    wait(2_500),
                    replacement(11),
                    wait(500),
                    msg1(12, 120, E1, 12, at(7), CL),
                    wait(600),
                    msg1(12, 120, E1, 12, at(7), CL),
                ],
            ),
        ),
        (
            "unheard floor, put off late, a copy under the next peering until its own wait ends",
            SMALL,
            LARGE,
            with(
                u(),
                &[
                    wait(900),
                    msg1(12, 120, E1, 12, at(7), CL),
                    wait(100),
                    replacement(11),
                    wait(1_100),
                    msg1(12, 120, E1, 12, at(7), CL),
                    wait(1_300),
                    msg1(12, 120, E1, 12, at(7), CL),
                ],
            ),
        ),
        (
            "unheard floor, put off, then a copy under the next peering once its dial has ended",
            SMALL,
            LARGE,
            with(
                u(),
                &[
                    wait(100),
                    replacement(11),
                    msg1(12, 120, E1, 12, at(7), CL),
                    wait(2_500),
                    replacement(11),
                    wait(27_500),
                    msg1(12, 120, E1, 12, at(7), CL),
                ],
            ),
        ),
        // model/tests/redial.rs, a second redial or restart beside a young
        // one
        (
            "a second redial beside a young one, held to its own wait",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 2, at(8), CL),
                    wait(999),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(2_499),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(1),
                    msg1(12, 120, E1, 3, at(7), CL),
                    frame(12, at(7)),
                ],
            ),
        ),
        (
            "a second restart beside a young one, held to its own wait",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(20_000),
                    msg1(11, 110, E2, 2, at(8), CL),
                    wait(999),
                    msg1(12, 120, E2, 3, at(7), CL),
                    wait(2_499),
                    msg1(12, 120, E2, 3, at(7), CL),
                    wait(1),
                    msg1(12, 120, E2, 3, at(7), CL),
                    frame(12, at(7)),
                ],
            ),
        ),
        (
            "unheard floor, at it",
            SMALL,
            LARGE,
            with(u(), &[wait(1_000), replacement(11)])
        ),
        (
            "heard floor from the last frame",
            SMALL,
            LARGE,
            with(
                u(),
                &[
                    wait(5_000),
                    frame(10, at(9)),
                    wait(14_999),
                    replacement(11),
                    wait(1),
                    replacement(12),
                ],
            ),
        ),
        (
            "heard floor from installation",
            SMALL,
            LARGE,
            alloc::vec![
                dial(1, 1, at(9), CL),
                wait(2_000),
                msg2(1, E1, at(9)),
                wait(14_999),
                replacement(11),
                wait(1),
                replacement(12),
            ],
        ),
        (
            "heard from the first frame, before",
            SMALL,
            LARGE,
            with(u(), &[wait(1_500), replacement(11)])
        ),
        (
            "heard from the first frame, after",
            SMALL,
            LARGE,
            with(
                u(),
                &[wait(1_000), frame(10, at(9)), wait(500), replacement(11)]
            ),
        ),
        (
            "the dampener",
            SMALL,
            LARGE,
            with(
                u(),
                &[
                    frame(10, at(9)),
                    wait(15_000),
                    msg1(11, 110, E2, 2, at(8), CL),
                    wait(14_999),
                    msg1(12, 120, Epoch(3), 3, at(7), CL),
                    wait(1),
                    msg1(12, 120, Epoch(3), 3, at(7), CL),
                ],
            ),
        ),
        (
            "between the floors",
            SMALL,
            LARGE,
            with(u(), &[wait(2_000), replacement(11)])
        ),
        (
            "a heard replacement stamps",
            SMALL,
            LARGE,
            with(u(), &[frame(10, at(9)), wait(15_000), replacement(11)]),
        ),
        (
            "an own msg2 restart, 20 s after the last frame",
            SMALL,
            LARGE,
            alloc::vec![
                msg1(10, 100, E1, 1, at(9), CL),
                frame(10, at(9)),
                wait(20_000),
                dial(1, 2, at(8), CL),
                msg2(1, E2, at(8)),
            ],
        ),
        (
            "an own msg2 restart, 1 s after the last frame",
            SMALL,
            LARGE,
            alloc::vec![
                msg1(10, 100, E1, 1, at(9), CL),
                frame(10, at(9)),
                wait(1_000),
                dial(1, 2, at(8), CL),
                msg2(1, E2, at(8)),
            ],
        ),
        (
            "a restart candidate no frame proves",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(20_000),
                    msg1(11, 110, E2, 2, at(8), CL),
                    wait(10_000),
                    Event::Timeout { hs: Hs(11) },
                ],
            ),
        ),
        (
            "a restart installed past a frame on the held peering",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(20_000),
                    msg1(11, 110, E2, 2, at(8), CL),
                    wait(500),
                    frame(10, at(9)),
                    wait(500),
                    frame(11, at(8)),
                ],
            ),
        ),
        // model/tests/crossing.rs, a restart that crosses an own dial
        (
            "a restart crossing, larger",
            LARGE,
            SMALL,
            restart_crossing(true, E2)
        ),
        (
            "a restart crossing, smaller, then the candidate's frame",
            SMALL,
            LARGE,
            with(restart_crossing(true, E2), &[frame(11, at(8))]),
        ),
        (
            "a restart crossing at another epoch",
            LARGE,
            SMALL,
            restart_crossing(true, Epoch(3)),
        ),
        (
            "an unsent restart candidate at a msg2",
            LARGE,
            SMALL,
            restart_crossing(false, E2),
        ),
        // model/tests/crossing.rs, what a move discards
        (
            "a move after the peer's rekey armed a pending, then a frame under it",
            SMALL,
            LARGE,
            alloc::vec![
                msg1(10, 100, E1, 1, at(12), CL),
                frame(10, at(12)),
                wait(STARTABLE),
                msg1(11, 110, E1, 1, at(12), CL),
                dial(1, 2, at(2), CL),
                msg2(1, E1, at(2)),
                frame(11, at(12)),
            ],
        ),
        (
            "a move during an own rekey, then its msg2",
            SMALL,
            LARGE,
            alloc::vec![
                msg1(10, 100, E1, 1, at(12), CL),
                frame(10, at(12)),
                wait(STARTABLE),
                Event::RekeyStart { hs: Hs(20) },
                dial(1, 2, at(2), CL),
                msg2(1, E1, at(2)),
                Event::RekeyMsg2 {
                    hs: Hs(20),
                    epoch: E1
                },
                Event::RekeyCutover,
            ],
        ),
        // model/tests/classify.rs and redial.rs, an own rekey ended with
        // its peering
        (
            "an own rekey, the peer lost, a new peer, then the rekey's msg2",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    Event::Lost,
                    msg1(30, 300, E1, 2, at(8), CL),
                    Event::RekeyMsg2 {
                        hs: Hs(20),
                        epoch: E1
                    },
                    Event::RekeyCutover,
                ],
            ),
        ),
        (
            "an own rekey, a redial installed, then the rekey's msg2",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    msg1(11, 110, E1, 11, at(8), CL),
                    frame(11, at(8)),
                    Event::RekeyMsg2 {
                        hs: Hs(20),
                        epoch: E1
                    },
                    Event::RekeyCutover,
                ],
            ),
        ),
        // model/tests/crossing.rs, rekeys that leave a held link one this
        // node dialed
        (
            "a rekey answered from another transport, then a later dial",
            LARGE,
            SMALL,
            dialed_then(
                CO,
                &[
                    Event::Close { at: at(1) },
                    msg1(11, 110, E1, 2, second(7), CO),
                    frame(11, second(7)),
                ],
            ),
        ),
        (
            "a rekey answered on the link, then a later dial",
            LARGE,
            SMALL,
            dialed_then(CL, &[msg1(11, 110, E1, 1, at(1), CL), frame(11, at(1))],),
        ),
        // model/tests/crossing.rs, a redial that crosses an own dial
        (
            "a redial held at the smaller node's move, then its frame",
            SMALL,
            LARGE,
            smaller_moved(&[crossing_redial()], &[frame(11, at(13))]),
        ),
        (
            "a redial held at the smaller node's move, the peer lost, then its frame",
            SMALL,
            LARGE,
            smaller_moved(&[crossing_redial()], &[Event::Lost, frame(11, at(13))]),
        ),
        (
            "a redial held at the larger node's move, then its frame",
            LARGE,
            SMALL,
            alloc::vec![
                dial(1, 1, at(1), CO),
                msg2(1, E1, at(1)),
                wait(2_000),
                dial(2, 3, at(5), CO),
                crossing_redial(),
                msg2(2, E1, at(5)),
                frame(11, at(13)),
            ],
        ),
        (
            "a redial answered inside the window after the smaller node's move",
            SMALL,
            LARGE,
            smaller_moved(&[], &[wait(29_999), crossing_redial(), frame(11, at(13))]),
        ),
        (
            "a redial answered after a frame under the moved-to session",
            SMALL,
            LARGE,
            smaller_moved(
                &[],
                &[
                    wait(500),
                    frame(1, at(2)),
                    wait(500),
                    crossing_redial(),
                    frame(11, at(13)),
                ],
            ),
        ),
        // The same past the rekey floors, so the core starts the rekey too.
        (
            "a redial answered after this node's own rekey cut over on the moved-to dial",
            SMALL,
            LARGE,
            alloc::vec![
                msg1(10, 100, E1, 1, at(12), CO),
                frame(10, at(12)),
                wait(STARTABLE),
                dial(1, 2, at(2), CO),
                msg2(1, E1, at(2)),
                wait(1_000),
                Event::RekeyStart { hs: Hs(20) },
                Event::RekeyMsg2 {
                    hs: Hs(20),
                    epoch: E1
                },
                Event::RekeyCutover,
                wait(1_000),
                crossing_redial(),
                frame(11, at(13)),
            ],
        ),
        (
            "a redial answered at the handshake timeout after the move",
            SMALL,
            LARGE,
            smaller_moved(&[], &[wait(30_000), crossing_redial(), frame(11, at(13))]),
        ),
        // model/tests/gates.rs, a copy of a restart candidate's msg1
        (
            "a replayed ephemeral",
            SMALL,
            LARGE,
            // The restart's msg1, held as a candidate, sent again from
            // another address once the slot rule no longer holds it.
            alloc::vec![
                msg1(10, 100, E1, 1, at(9), CL),
                wait(1_000),
                msg1(11, 110, E2, 2, at(8), CL),
                wait(1_000),
                msg1(11, 110, E2, 3, at(7), CL),
            ],
        ),
        (
            "a copy of a restart candidate's msg1, then its resend",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(20_000),
                    msg1(11, 110, E2, 2, at(8), CL),
                    wait(1_500),
                    msg1(11, 110, E2, 3, at(7), CL),
                    msg1(11, 111, E2, 2, at(8), CL),
                    msg1(11, 110, E2, 2, at(8), CL),
                ],
            ),
        ),
        // model/tests/gates.rs and roam.rs, frames under the previous
        // session
        (
            "frames under the previous session, then a restart",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    Event::RekeyMsg2 {
                        hs: Hs(20),
                        epoch: E1
                    },
                    Event::RekeyCutover,
                    wait(5_000),
                    frame(10, at(9)),
                    wait(5_000),
                    frame(10, at(9)),
                    wait(5_000),
                    frame(10, at(9)),
                    wait(5_000),
                    msg1(40, 400, E2, 3, at(8), CL),
                ],
            ),
        ),
        (
            "a frame under the previous session from a new address",
            LARGE,
            SMALL,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    Event::RekeyMsg2 {
                        hs: Hs(20),
                        epoch: E1
                    },
                    Event::RekeyCutover,
                    frame(10, at(7)),
                    wait(AGED),
                    msg1(12, 120, E1, 1, at(7), CL),
                ],
            ),
        ),
        // model/tests/gates.rs, the previous session discarded at a cutover
        // that a restart revealed
        (
            "a frame under the previous session after a restart cutover",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    Event::RekeyMsg2 {
                        hs: Hs(20),
                        epoch: E2
                    },
                    Event::RekeyCutover,
                    frame(10, at(7)),
                    wait(AGED),
                    msg1(12, 120, E2, 1, at(7), CL),
                ],
            ),
        ),
        // model/tests/redial.rs, a redial beside an answered rekey, and a
        // rekey or a replacement beside an answered redial
        (
            "a redial beside an answered rekey, put off and then answered",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(100),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(1_000),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(2_000),
                    msg1(12, 120, E1, 3, at(7), CL),
                    frame(12, at(7)),
                ],
            ),
        ),
        (
            "a redial beside an answered rekey, a copy once the rekey is adopted",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(100),
                    msg1(12, 120, E1, 3, at(7), CL),
                    frame(11, at(9)),
                    wait(15_000),
                    msg1(12, 120, E1, 3, at(7), CL),
                ],
            ),
        ),
        (
            "a rekey beside an answered redial, put off and then answered",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(100),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(1_000),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(2_000),
                    msg1(11, 110, E1, 1, at(9), CL),
                    frame(11, at(9)),
                ],
            ),
        ),
        (
            "a replacement beside an answered redial on a young link",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(17_000),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(100),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(1_000),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(2_000),
                    msg1(11, 110, E1, 1, at(9), CL),
                ],
            ),
        ),
        // The same put-off msg1s at a resend their rival is old by and their
        // own wait is not over at, and then past it.
        (
            "a redial beside an answered rekey, held past the rekey's answer to its own wait",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(1_000),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(1_600),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(900),
                    msg1(12, 120, E1, 3, at(7), CL),
                ],
            ),
        ),
        (
            "a rekey beside an answered redial, held past the redial's answer to its own wait",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(1_000),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(1_600),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(900),
                    msg1(11, 110, E1, 1, at(9), CL),
                ],
            ),
        ),
        (
            "a replacement beside an answered redial, held past the redial's answer to its own wait",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(17_000),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(1_000),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(1_600),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(900),
                    msg1(11, 110, E1, 1, at(9), CL),
                ],
            ),
        ),
        // A msg1 put off and the peering that replaces the one it met.
        (
            "a rekey beside an answered redial, a copy once the redial is installed",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(100),
                    msg1(11, 110, E1, 1, at(9), CL),
                    frame(12, at(7)),
                    wait(1_000),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(14_000),
                    msg1(11, 110, E1, 1, at(9), CL),
                ],
            ),
        ),
        (
            "a replacement beside an answered redial, a copy once the redial is installed",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(17_000),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(100),
                    msg1(11, 110, E1, 1, at(9), CL),
                    frame(12, at(7)),
                    wait(1_000),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(14_000),
                    msg1(11, 110, E1, 1, at(9), CL),
                ],
            ),
        ),
        // A msg1 put off when the peer is lost, on the peering that comes
        // next.
        (
            "a redial beside an answered rekey, still put off when the peer is lost",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(100),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(1_000),
                    Event::Lost,
                    wait(1_900),
                    msg1(11, 110, E1, 4, at(9), CL),
                    msg1(12, 120, E1, 5, at(7), CL),
                    wait(4_000),
                    msg1(12, 120, E1, 5, at(7), CL),
                    frame(12, at(7)),
                ],
            ),
        ),
        (
            "a redial still put off when the peer is lost, a copy once the next peering is heard",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(100),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(1_000),
                    Event::Lost,
                    wait(1_900),
                    msg1(11, 110, E1, 4, at(9), CL),
                    frame(11, at(9)),
                    msg1(12, 120, E1, 5, at(7), CL),
                    wait(4_000),
                    msg1(12, 120, E1, 5, at(7), CL),
                ],
            ),
        ),
        (
            "a redial still put off when the peer is lost, held to its own wait on the next peering",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(9), CL),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(500),
                    Event::Lost,
                    msg1(11, 110, E1, 4, at(9), CL),
                    wait(1_999),
                    msg1(12, 120, E1, 5, at(7), CL),
                    wait(1),
                    msg1(12, 120, E1, 5, at(7), CL),
                    frame(12, at(7)),
                ],
            ),
        ),
        (
            "a rekey beside an answered redial, still put off when the peer is lost",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(100),
                    msg1(11, 110, E1, 1, at(9), CL),
                    wait(1_000),
                    Event::Lost,
                    wait(1_900),
                    msg1(13, 130, E1, 4, at(8), CL),
                    msg1(11, 110, E1, 5, at(9), CL),
                    wait(4_000),
                    msg1(11, 110, E1, 5, at(9), CL),
                    frame(11, at(9)),
                ],
            ),
        ),
        (
            "a redial put off beside a rekey, lapsed when the peer is lost",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(9), CL),
                    msg1(12, 120, E1, 3, at(7), CL),
                    wait(30_000),
                    Event::Lost,
                    msg1(13, 130, E1, 4, at(9), CL),
                    wait(1_000),
                    msg1(12, 120, E1, 5, at(7), CL),
                ],
            ),
        ),
        // Beyond the model's tests: a move's new address, and a msg1 from
        // the address a frame roamed to.
        (
            "a crossing, then the first frame from the moved-to address",
            SMALL,
            LARGE,
            with(crossed(SMALL, LARGE, CL), &[frame(1, at(2))]),
        ),
        (
            "a msg1 from the address the peer roamed to",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    frame(10, at(7)),
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(7), CL)
                ],
            ),
        ),
        // model/tests/classify.rs, gates.rs and roam.rs, cutovers at the
        // peer's frame, the first from a new address with a rekey msg1
        // from there after it, and a restart revealed in a rekey msg2
        (
            "a cutover frame from a new address, then a rekey msg1 from there",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(AGED),
                    msg1(11, 110, E1, 1, at(9), CL),
                    frame(11, at(7)),
                    wait(AGED),
                    msg1(12, 120, E1, 1, at(7), CL),
                ],
            ),
        ),
        (
            "an own rekey cut over at the peer's frame",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    Event::RekeyMsg2 {
                        hs: Hs(20),
                        epoch: E1
                    },
                    wait(200),
                    frame(20, at(9)),
                    Event::RekeyCutover,
                ],
            ),
        ),
        (
            "a restart revealed in a rekey msg2, cut over at the peer's frame",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    Event::RekeyMsg2 {
                        hs: Hs(20),
                        epoch: E2
                    },
                    wait(200),
                    frame(20, at(9)),
                    Event::RekeyCutover,
                ],
            ),
        ),
        (
            "a restart revealed in a rekey msg2",
            SMALL,
            LARGE,
            with(
                r(),
                &[
                    wait(STARTABLE),
                    Event::RekeyStart { hs: Hs(20) },
                    Event::RekeyMsg2 {
                        hs: Hs(20),
                        epoch: E2
                    },
                    Event::RekeyCutover,
                ],
            ),
        ),
    ]
}

/// What one history's comparison found.
#[derive(Debug, Default)]
struct Ran {
    /// Each step where the core and the model differ.
    diffs: Vec<String>,
    /// Each named difference met, at the event index it was met.
    named: Vec<(usize, Named)>,
}

/// Run `history` through a judge and a driver at `mode` side by side.
fn run(mode: Mode, me: Node, peer: Node, history: &[Event]) -> Ran {
    let mut j = Judge::new(me, peer, Params::default());
    let mut d = Drive::new(me, peer, mode);
    let mut ran = Ran::default();
    let mut now: Ms = 0;
    for (i, ev) in history.iter().enumerate() {
        if let Event::Advance(ms) = ev {
            now += ms;
        }
        let s = j.step(*ev);
        if *ev == Event::Restart {
            j.step(Event::Advance(now));
        }
        let did = d.step(*ev);
        if s.open {
            continue;
        }
        let mut expect = s.closes.clone();
        if s.rule == Some(LocalRule::LateSecondDial)
            && s.change == Some(Transition::Move)
            && did.change == s.change
            && j.peering.as_ref().is_some_and(|p| p.fallback.is_some())
        {
            expect = resync_close(&j);
            if let Some(p) = j.peering.as_mut() {
                p.fallback = None;
            }
            ran.named.push((i, Named::LateSecondDial));
        }
        if matches!(did.class, Some(Class::Copy | Class::Recorded))
            && did.refused.is_none()
            && did.change.is_none()
            && s.class != did.class
        {
            ran.named.push((i, Named::RecordedRefusal));
            if s.reply != Some(Reply::Silent) || s.change.is_some() {
                break;
            }
            continue;
        }
        if s.refused.is_none()
            && s.reply == Some(Reply::Silent)
            && s.change.is_none()
            && did.refused == Some(Refusal::Replay)
            && did.reply == Some(Reply::Silent)
            && did.change.is_none()
        {
            // The model discards a copy of a held candidate's msg1 (FRC-1201
            // Section 5.7) where the core's memory of the candidate's
            // ephemeral refuses it: both silent, the same class and closes.
            let model = (s.class, s.reply, s.change, &s.closes);
            let core = (did.class, did.reply, did.change, &did.closes);
            if model != core {
                ran.diffs.push(format!(
                    "event {i} {ev:?}: the model's {model:?}, the core's {core:?}"
                ));
                break;
            }
            continue;
        }
        if s.refused.is_none() {
            let named = match did.refused {
                Some(Refusal::Replay) => Some(Named::Replay),
                Some(Refusal::Silent) => Some(Named::Silent),
                Some(Refusal::Gate(_) | Refusal::Full | Refusal::Cap) | None => None,
            };
            if let Some(n) = named {
                ran.named.push((i, n));
                break;
            }
        }
        let model = (
            s.class,
            s.refused.map(Refusal::Gate),
            s.reply,
            s.change,
            expect,
        );
        let core = (did.class, did.refused, did.reply, did.change, did.closes);
        if model != core {
            ran.diffs.push(format!(
                "event {i} {ev:?}: the model's {model:?}, the core's {core:?}"
            ));
            break;
        }
    }
    ran
}

#[test]
fn the_core_agrees_with_the_model_on_every_model_table_history() {
    let mut failed = Vec::new();
    let all = histories();
    for mode in [Mode::Off, Mode::On] {
        for (name, me, peer, history) in &all {
            let ran = run(mode, *me, *peer, history);
            for diff in ran.diffs {
                failed.push(format!("{name} ({}): {diff}", mode.name()));
            }
            // Every named difference but the late second dial's leaves the
            // step it is met at, or the rest of the history, uncompared.
            for (i, n) in ran
                .named
                .iter()
                .filter(|(_, n)| *n != Named::LateSecondDial)
            {
                failed.push(format!(
                    "{name} ({}): event {i} met the named difference {n:?}",
                    mode.name()
                ));
            }
        }
    }
    assert!(all.len() >= 40, "precondition: every history is restated");
    assert!(
        failed.is_empty(),
        "{} differ:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

#[test]
fn a_held_peers_reachability_reads_the_bundles_active_path_not_the_cores_record() {
    // A frame from another transport moves the core's record of the peer and
    // leaves the link's one path where it was; then that path's connection
    // closes. A rekey msg1 from elsewhere is answered, since the link cannot
    // be reached, as the node reads it from the active path. The model reads
    // its record of the peer here, so this is the driver's alone.
    let other = Addr {
        transport: 2,
        at: 7,
    };
    let history = [
        msg1(10, 100, E1, 1, at(9), CO),
        frame(10, at(9)),
        frame(10, other),
        wait(AGED),
        Event::Close { at: at(9) },
        msg1(11, 110, E1, 1, at(8), CO),
    ];
    for mode in [Mode::Off, Mode::On] {
        let mut d = Drive::new(SMALL, LARGE, mode);
        let did = history.iter().map(|ev| d.step(*ev)).last();
        assert_eq!(
            did.and_then(|did| did.class),
            Some(Class::Rekey),
            "{}: the link is unreachable, so the msg1 is the peer's rekey",
            mode.name()
        );
    }
}

/// A named difference's history, where it must be met, and what it is.
fn named() -> Vec<(History, usize, Named)> {
    // Each restart is held as a leg beside the unheard peering, replacing
    // the leg before it, and its ephemeral joins the redial memory, which
    // the ninth finds full. The eight after the first are put off beside its
    // leg, and then resent a second apart, each past its own wait.
    let restart = |n: u32| {
        let port = u16::try_from(20 + n).expect("a small port");
        msg1(10 + n, (10 + n) * 10, Epoch(1 + n), 1 + n, at(port), CL)
    };
    let mut restarts = alloc::vec![
        msg1(10, 100, E1, 1, at(9), CL),
        wait(1_000),
        restart(1),
        wait(100),
    ];
    restarts.extend((2..=9).map(restart));
    restarts.push(wait(1_500));
    for n in 2..=9u32 {
        restarts.push(wait(1_000));
        restarts.push(restart(n));
    }
    let full = restarts.len() - 1;
    // Each a fresh dial on the link, which replaces the unheard peering;
    // from another address it would be a redial, which replaces nothing
    // until a frame proves it.
    let mut silent = alloc::vec![msg1(10, 100, E1, 1, at(9), CL)];
    for n in 1..=4u32 {
        silent.push(wait(1_000));
        silent.push(msg1(10 + n, (10 + n) * 10, E1, 1 + n, at(9), CL));
    }
    alloc::vec![
        (
            ("late second dial", LARGE, SMALL, late_dial()),
            4,
            Named::LateSecondDial
        ),
        (
            (
                "an ephemeral a replaced peering's record holds",
                SMALL,
                LARGE,
                alloc::vec![
                    msg1(10, 100, E1, 1, at(9), CL),
                    wait(1_000),
                    msg1(11, 110, E1, 2, at(9), CL),
                    wait(1_000),
                    msg1(10, 100, E1, 1, at(9), CL),
                ],
            ),
            4,
            Named::RecordedRefusal,
        ),
        (
            ("the replay memory full", SMALL, LARGE, restarts),
            full,
            Named::Replay
        ),
        (("silent sessions", SMALL, LARGE, silent), 8, Named::Silent),
    ]
}

#[test]
fn every_named_difference_from_the_model_still_differs() {
    let mut failed = Vec::new();
    for mode in [Mode::Off, Mode::On] {
        for ((name, me, peer, history), index, expect) in named() {
            let ran = run(mode, me, peer, &history);
            if !ran.diffs.is_empty() {
                failed.push(format!(
                    "{name} ({}): precondition: {:?}",
                    mode.name(),
                    ran.diffs
                ));
            }
            if !ran.named.contains(&(index, expect)) {
                failed.push(format!(
                    "{name} ({}): {expect:?} not met at event {index}; met {:?}",
                    mode.name(),
                    ran.named
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
