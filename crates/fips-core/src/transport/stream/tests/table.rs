use super::*;
use crate::proto::fmp::wire::{FMP_VERSION, PHASE_MSG2};
use crate::testutil::{FixedEntropy, TestInstant};
use alloc::vec;
use core::net::SocketAddr;

/// No test here depends on the order addresses are stored in.
type Zero = FixedEntropy<0>;

/// This end's address, for the accepted connections of a test.
const HERE: &str = "192.0.2.1:443";

/// How long an accepted connection may take over a frame.
const DEADLINE: InboundDeadline = InboundDeadline {
    first_frame: Duration::from_secs(30),
    idle: Duration::from_secs(64),
};

/// How long what a dial came to is kept while nobody asks.
const UNASKED: Duration = Duration::from_secs(40);

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("an address")
}

fn remote(s: &str) -> TransportAddr {
    TransportAddr::from_string(s)
}

/// A table that lets in `inbound` connections, `per_source` of one source, or as
/// many of one as of all for `None`.
fn table(inbound: usize, per_source: impl Into<Option<usize>>) -> Table<TestInstant> {
    let mut table = Table::new::<Zero>();
    table.set_limits(Limits {
        inbound,
        per_source: per_source.into(),
        deadline: DEADLINE,
        unasked: UNASKED,
    });
    table
}

impl Table<TestInstant> {
    /// Enter a connection accepted from `peer` on this end's address `local`:
    /// its id, and the one it replaced.
    fn accept_on(&mut self, peer: &str, local: &str) -> (ConnId, Option<ConnId>) {
        let key = PoolKey::inbound(remote(peer), addr(local));
        let id = self.next_id();
        let replaced = self.joined(id, key, Some(addr(peer).ip()), TestInstant(0));
        (id, replaced.map(|(old, _)| old))
    }

    fn accept(&mut self, peer: &str) -> ConnId {
        self.accept_on(peer, HERE).0
    }

    /// Enter a connection this end opened.
    fn dial_and_join(&mut self, to: &str) -> ConnId {
        let id = self.next_id();
        self.joined(id, PoolKey::outbound(remote(to)), None, TestInstant(0));
        id
    }

    /// Whether a peer at `ip` may join.
    fn asks(&self, ip: &str) -> Result<(), Refused> {
        self.may_accept(ip.parse().expect("an address"))
    }

    /// Start a dial, without asking whether it may.
    fn starts(&mut self, to: &str) -> ConnId {
        let id = self.next_id();
        assert_eq!(self.dialling(id, remote(to)), None, "precondition");
        id
    }

    fn counts(&self) -> (usize, usize) {
        (self.inbound(), self.outbound())
    }
}

#[test]
fn nobody_may_join_a_table_that_was_given_no_limits() {
    let table = Table::<TestInstant>::new::<Zero>();
    assert_eq!(table.asks("10.0.0.1"), Err(Refused::Full { max: 0 }));
}

/// Both limits are met at once here, and the answer names the first. Each is
/// counted in its own way, so an operator reads which setting to raise.
#[test]
fn a_full_table_is_named_before_a_source_that_has_its_share() {
    let mut table = table(3, 2);
    table.accept("10.0.0.1:5000");
    assert_eq!(table.asks("10.0.0.1"), Ok(()));
    table.accept("10.0.0.1:5001");
    let share = Refused::SourceFull { open: 2, max: 2 };
    assert_eq!(
        (table.asks("10.0.0.1"), table.asks("10.0.0.2")),
        (Err(share), Ok(())),
        "defect: a source at its limit, and another"
    );
    table.accept("10.0.0.2:5000");
    assert_eq!(
        table.asks("10.0.0.1"),
        Err(Refused::Full { max: 3 }),
        "defect: the limit named when both are met"
    );
}

/// Where every peer comes from one address, that address says nothing about them,
/// and the limit in all is the only one: it is met at its number and no sooner,
/// and named as what it is.
#[test]
fn with_no_limit_for_a_source_one_may_take_every_place_there_is() {
    let mut table = table(12, None);
    for n in 0..12 {
        assert_eq!(table.asks("127.0.0.1"), Ok(()), "defect: with {n} open");
        table.accept(&alloc::format!("127.0.0.1:{}", 5000 + n));
    }
    assert_eq!(table.asks("127.0.0.1"), Err(Refused::Full { max: 12 }));
    assert_eq!(table.asks("10.0.0.1"), Err(Refused::Full { max: 12 }));
}

/// A place is free again once its connection has left, however it left.
#[test]
fn a_connection_that_has_left_leaves_its_place() {
    let mut table = table(1, 1);
    let id = table.accept("10.0.0.1:5000");
    assert!(table.asks("10.0.0.1").is_err(), "precondition: full");
    assert!(table.ended(id, End::Local).is_some());
    assert_eq!(table.asks("10.0.0.1"), Ok(()), "defect: after its end");

    table.accept("10.0.0.1:5001");
    assert!(table.begin_close(&remote("10.0.0.1:5001")).is_some());
    assert_eq!(table.asks("10.0.0.1"), Ok(()), "defect: after a close");
}

/// The accept loop asks before it knows that the peer is one it has.
#[test]
fn a_peer_that_would_replace_its_own_connection_is_refused_by_a_full_table_too() {
    let mut table = table(1, 8);
    table.accept("10.0.0.1:5000");
    assert_eq!(table.asks("10.0.0.1"), Err(Refused::Full { max: 1 }));
}

/// Connections this end opened take no accepted connection's place, neither in
/// all nor under a source, although they are in the same table.
#[test]
fn a_dialled_connection_takes_no_inbound_place() {
    let mut table = table(1, 1);
    table.dial_and_join("10.0.0.1:443");
    table.dial_and_join("10.0.0.2:443");
    assert_eq!(table.asks("10.0.0.1"), Ok(()));
    table.accept("10.0.0.1:5000");
    assert_eq!(table.counts(), (1, 2), "defect: (accepted, dialled)");
}

/// Only what the listener accepted counts, whatever its port and whichever of
/// this node's addresses it came in on.
#[test]
fn a_source_is_charged_for_its_accepted_connections_and_for_no_others() {
    let mut table = table(256, 8);
    table.accept("10.0.0.1:5000");
    table.accept_on("10.0.0.1:5001", "192.0.2.2:443");
    table.accept("[::ffff:10.0.0.1]:5002");
    table.accept("10.0.0.2:5000");
    table.dial_and_join("10.0.0.1:443");
    assert_eq!(
        ["10.0.0.1", "10.0.0.2", "10.0.0.3"].map(|ip| table.open_from(ip.parse().unwrap())),
        [3, 1, 0],
        "defect: the accepted connections counted for each source"
    );
}

/// The per-source count groups IPv6 addresses by /64, and counts only inbound
/// connections.
#[test]
fn inbound_from_source_counts_inbound_ipv6_entries_by_slash_64() {
    let mut table = table(256, 8);
    for peer in [
        "[2001:db8:1:2::1]:5000",
        "[2001:db8:1:2::abcd]:5001",
        "[2001:db8:1:3::1]:5000",
    ] {
        table.accept_on(peer, "[2001:db8:ffff::1]:443");
    }
    table.dial_and_join("[2001:db8:1:2::2]:8443");

    let count = |ip: &str| table.open_from(ip.parse().unwrap());
    assert_eq!(count("2001:db8:1:2::ffff"), 2);
    assert_eq!(count("2001:db8:1:3::9"), 1);
    assert_eq!(count("2001:db8:1:4::1"), 0);
}

/// Of several connections to one address, the one this end opened is used, and
/// without it the accepted one that joined last, on whichever local address.
#[test]
fn an_address_stands_for_the_dialled_connection_and_then_for_the_newest_accepted_one() {
    let peer = "10.0.0.1:5000";
    let mut table = table(256, 8);
    assert_eq!(table.find(&remote(peer)), None);

    let first = table.accept_on(peer, "192.0.2.1:443").0;
    let dialled = table.dial_and_join(peer);
    let last = table.accept_on(peer, "192.0.2.2:443").0;
    table.accept("10.0.0.2:5000");
    let mut found = Vec::new();
    while let Some((id, ..)) = table.begin_close(&remote(peer)) {
        found.push(id);
    }
    assert_eq!(
        found,
        [dialled, last, first],
        "defect: the order in which an address stands for its connections"
    );
    assert_eq!(table.find(&remote(peer)), None);
    assert_eq!(
        table.total(),
        1,
        "defect: a connection elsewhere left as well"
    );
}

/// A client back on the same address and port takes the place of its last
/// connection, which the table names so that its tasks can be stopped. When
/// that one's end is reported late, the new one is left alone.
#[test]
fn a_connection_with_the_same_name_replaces_the_one_before() {
    let peer = "10.0.0.1:5000";
    let mut table = table(256, 8);
    let old = table.accept(peer);
    let (new, replaced) = table.accept_on(peer, HERE);
    assert_eq!(replaced, Some(old), "defect: the one replaced");
    assert_ne!(new, old, "defect: two connections with one id");
    assert_eq!(table.counts(), (1, 0), "defect: both are counted");

    assert!(
        table.ended(old, End::Local).is_none(),
        "defect: the old one was still in"
    );
    assert_eq!(
        table.find(&remote(peer)),
        Some(new),
        "defect: the old one's end took the new one out"
    );
    assert!(table.ended(new, End::Local).is_some());
    assert_eq!((table.counts(), table.at.len()), ((0, 0), 0));
}

/// A listener on every address can accept one remote address and port twice,
/// on two of its own.
#[test]
fn connections_from_one_address_to_two_of_this_ends_do_not_replace_each_other() {
    let peer = "10.0.0.1:5000";
    let mut table = table(256, 8);
    table.accept_on(peer, "192.0.2.1:443");
    let (_, replaced) = table.accept_on(peer, "192.0.2.2:443");
    assert_eq!(replaced, None);
    assert_eq!(table.counts(), (2, 0));
}

/// Emptying the table takes everything out once, and a report that comes later
/// finds nothing: no id is given out a second time.
#[test]
fn an_emptied_table_knows_none_of_its_old_connections() {
    let mut table = table(256, 8);
    let accepted = table.accept("10.0.0.1:5000");
    let dialled = table.dial_and_join("10.0.0.2:443");
    let out: Vec<ConnId> = table.drain().into_iter().map(|(id, _)| id).collect();
    assert_eq!(out, [accepted, dialled], "defect: what was taken out");
    assert_eq!((table.counts(), table.at.len()), ((0, 0), 0));

    let again = table.accept("10.0.0.1:5000");
    assert!(
        table.ended(accepted, End::Local).is_none() && table.ended(dialled, End::Local).is_none(),
        "defect: an end from before was taken for a new connection's"
    );
    assert_eq!(table.find(&remote("10.0.0.1:5000")), Some(again));
}

/// Two dials to one address would open two connections, of which one is of no
/// use, and so would a dial to a peer that has dialled in.
#[test]
fn an_address_is_dialled_only_while_nothing_leads_or_is_on_its_way_there() {
    let peer = remote("10.0.0.1:443");
    let mut table = table(256, 8);
    assert!(table.may_dial(&peer));
    let id = table.starts("10.0.0.1:443");
    assert!(!table.may_dial(&peer), "defect: while a dial runs");
    assert!(
        table.may_dial(&remote("10.0.0.2:443")),
        "defect: a dial elsewhere"
    );
    assert!(table.dialled(id, &peer));
    assert!(table.may_dial(&peer), "defect: after it ended");

    table.dial_and_join("10.0.0.1:443");
    assert!(!table.may_dial(&peer), "defect: over a dialled connection");
    assert!(table.begin_close(&peer).is_some());
    table.accept("10.0.0.1:443");
    assert!(!table.may_dial(&peer), "defect: over an accepted one");
}

/// A failure is told once, after its dial has ended, and is no connection.
#[test]
fn a_failed_dial_is_told_once_and_only_after_its_end() {
    let peer = remote("10.0.0.1:443");
    let mut table = table(256, 8);
    let id = table.starts("10.0.0.1:443");
    assert_eq!(table.ask(&peer), Stands::Dialling);
    assert_eq!(table.dial(&peer), Some(id));

    assert!(table.failed(id, &peer, TestInstant(0)));
    assert_eq!(
        (table.find(&peer), table.dial(&peer), table.counts()),
        (None, None, (0, 0)),
        "defect: a dial that failed runs, or is a connection"
    );
    assert_eq!(table.ask(&peer), Stands::Failed(id));
    assert_eq!(table.ask(&peer), Stands::Nothing, "defect: told twice");
}

/// A failure nobody asked about does not stand in the way of the next dial, and
/// is not told as that one's.
#[test]
fn a_new_dial_replaces_the_failure_of_the_last() {
    let peer = remote("10.0.0.1:443");
    let mut table = table(256, 8);
    let old = table.starts("10.0.0.1:443");
    assert!(table.failed(old, &peer, TestInstant(0)));
    assert!(table.may_dial(&peer), "defect: the failure is in the way");
    let new = table.next_id();
    assert_eq!(table.dialling(new, peer.clone()), Some(old));
    assert_eq!(
        table.ask(&peer),
        Stands::Dialling,
        "defect: the old failure"
    );
    assert!(table.all_asked(), "defect: the old failure was kept");
}

/// Whoever wanted a connection may have given up when it opens. It is kept for a
/// while, and so is the reason if none opened, and then taken out. What someone
/// has asked about, or sent on, stays.
#[test]
fn what_a_dial_came_to_is_taken_out_if_nobody_asks_in_time() {
    let peers = [
        "10.0.0.1:443",
        "10.0.0.2:443",
        "10.0.0.3:443",
        "10.0.0.4:443",
    ];
    let mut table = table(256, 8);
    let [unasked, asked, sent] = [0, 1, 2].map(|n| table.dial_and_join(peers[n]));
    let failed = table.starts(peers[3]);
    assert!(table.failed(failed, &remote(peers[3]), TestInstant(0)));
    let accepted = table.accept("10.0.0.5:5000");
    assert_eq!(table.ask(&remote(peers[1])), Stands::Open);
    sends(&mut table, peers[2], Lane::Data, 1).unwrap();

    let limit = UNASKED.as_millis() as u64;
    assert!(table.overdue(TestInstant(limit - 1)).is_empty());
    let mut out = table.overdue(TestInstant(limit));
    out.sort_by_key(|(id, _)| *id);
    let out: Vec<_> = out
        .iter()
        .map(|(id, closed)| (*id, closed.as_ref().map(|c| c.end)))
        .collect();
    assert_eq!(
        out,
        [(unasked, Some(End::Local)), (failed, None)],
        "defect: what was taken out, and how it ended"
    );
    assert!(table.all_asked());
    let left: Vec<_> = table.open.keys().copied().collect();
    assert_eq!(left, [asked, sent, accepted], "defect: what stayed");
    assert_eq!(table.ask(&remote(peers[0])), Stands::Nothing);
    assert_eq!(table.ask(&remote(peers[3])), Stands::Nothing);
}

/// Someone who wants a connection that is there but was not asked about has as
/// long to ask as after a dial of its own.
#[test]
fn a_connection_wanted_again_is_kept_as_long_as_a_new_one() {
    let peer = remote("10.0.0.1:443");
    let mut table = table(256, 8);
    table.dial_and_join("10.0.0.1:443");
    let at = |s: u64| TestInstant(s * 1000);
    table.wanted(&peer, at(39));
    assert!(table.overdue(at(78)).is_empty(), "defect: taken out early");
    assert_eq!(table.overdue(at(79)).len(), 1, "defect: kept");
}

/// A connection that the far end has closed before anyone asked is no longer
/// there to use, and whoever asks is told how it ended, once. One that this node
/// ended is not told.
#[test]
fn a_connection_that_ended_unasked_is_told_with_its_end() {
    let peer = remote("10.0.0.1:443");
    let mut table = table(256, 8);
    let id = table.dial_and_join("10.0.0.1:443");
    assert!(table.ended(id, End::RemoteClosed).is_some());
    assert!(table.may_dial(&peer), "defect: it is in the way of a dial");
    assert_eq!(table.ask(&peer), Stands::Over(End::RemoteClosed));
    assert_eq!(table.ask(&peer), Stands::Nothing, "defect: told twice");

    table.dial_and_join("10.0.0.1:443");
    assert!(table.begin_close(&peer).is_some());
    assert_eq!(table.ask(&peer), Stands::Nothing);
}

/// The end of a dial that a stop took out comes late, and must not end the one
/// that has been started to the same address since.
#[test]
fn a_late_end_of_a_dial_leaves_the_next_one_alone() {
    let peer = remote("10.0.0.1:443");
    let mut table = table(256, 8);
    let old = table.starts("10.0.0.1:443");
    let out: Vec<_> = table.drain_dials().into_iter().map(|(_, id)| id).collect();
    assert_eq!(out, [old], "defect: what a stop takes out");
    assert!(!table.dialled(old, &peer), "defect: it was still in");

    let new = table.starts("10.0.0.1:443");
    assert!(!table.dialled(old, &peer), "defect: the old end was taken");
    assert_eq!(table.dial(&peer), Some(new));
}

/// An accepted connection has one time for its first frame and another for each
/// later one. One that this end dialled holds no place, and has none.
#[test]
fn an_accepted_connection_may_take_so_long_over_its_first_frame_and_each_later_one() {
    let mut table = table(256, 8);
    let accepted = table.accept("10.0.0.1:5000");
    let dialled = table.dial_and_join("10.0.0.2:443");
    let both = [accepted, dialled];
    let reads = [
        both.map(|id| table.first_read(id)),
        both.map(|id| table.frame(id)),
        both.map(|id| table.frame(id)),
    ];
    assert_eq!(
        reads.map(|both| both.map(|read| read.expect("the connection is in").within)),
        [
            [Some(DEADLINE.first_frame), None],
            [Some(DEADLINE.idle), None],
            [Some(DEADLINE.idle), None]
        ],
        "defect: the limit of the (accepted, dialled) connection after 0, 1 and 2 frames"
    );
}

/// A connection that was silent for too long leaves with the deadline it
/// missed, and one that ended otherwise with that reason; both with the frames
/// they brought and the time they joined at.
#[test]
fn a_connection_leaves_with_what_it_was_and_why() {
    let mut table = table(256, 8);
    let silent = table.accept("10.0.0.1:5000");
    let idle = table.accept("10.0.0.1:5001");
    let broken = table.next_id();
    let key = PoolKey::inbound(remote("10.0.0.1:5002"), addr(HERE));
    table.joined(broken, key, None, TestInstant(7));
    for id in [idle, idle, broken] {
        assert!(table.frame(id).is_some());
    }

    let left = [
        table.expired(silent),
        table.expired(idle),
        table.ended(broken, End::Framing),
    ];
    let told = left.map(|left| {
        let left = left.expect("defect: it was not in the table");
        (left.end, left.end.reason(), left.entry.frames)
    });
    let missed = |first, limit| End::Silent { first, limit };
    assert_eq!(
        told,
        [
            (missed(true, DEADLINE.first_frame), "first-frame", 0),
            (missed(false, DEADLINE.idle), "idle", 2),
            (End::Framing, "framing", 1),
        ],
        "defect: how each ended, the word for it, and its frames"
    );
    assert_eq!(table.counts(), (0, 0));
}

/// Whoever takes a connection out is given it, and nobody after: each has one
/// end. Its reader is told that it has gone, and a frame it read is nobody's.
#[test]
fn a_connection_that_has_left_ends_once_and_is_read_no_further() {
    let peer = remote("10.0.0.1:5000");
    let mut table = table(256, 8);
    let id = table.accept("10.0.0.1:5000");
    let (taken, left, _) = table.begin_close(&peer).expect("precondition: it is in");
    assert_eq!((taken, left.end), (id, End::Local));
    assert!(table.expired(id).is_none(), "defect: it ended twice");
    assert!(table.ended(id, End::RemoteClosed).is_none());
    assert_eq!(table.first_read(id), None, "defect: it is read");
    assert_eq!(table.frame(id), None, "defect: a frame of it was taken");

    let since = |left: Closed<TestInstant>| left.entry.since;
    let key = || PoolKey::inbound(peer.clone(), addr(HERE));
    let old = table.next_id();
    table.joined(old, key(), None, TestInstant(3));
    let new = table.next_id();
    let replaced = table.joined(new, key(), None, TestInstant(9));
    let (was, left) = replaced.expect("defect: the old one was not given out");
    assert_eq!((was, left.end), (old, End::Local));
    assert_eq!(since(left), TestInstant(3), "defect: when it joined");
    let mut all = table.drain();
    let (was, left) = all.pop().expect("the new one");
    assert_eq!((was, left.end, all.len()), (new, End::Local, 0));
}

/// A closed connection holds nothing back while its writer goes on: neither its
/// place nor its address. It is closing until that writer has ended, for 5 s at
/// most, and nothing else that is reported of it changes anything.
#[test]
fn a_closed_connection_is_closing_until_its_writer_has_ended() {
    let peer = remote("10.0.0.1:5000");
    let mut table = table(1, 1);
    let id = table.accept("10.0.0.1:5000");
    let (_, _, within) = table.begin_close(&peer).expect("precondition: it is in");
    assert_eq!(within, Duration::from_secs(5), "defect: its writer's time");
    assert_eq!(
        (table.find(&peer), table.counts(), table.closing()),
        (None, (0, 0), 1),
        "defect: what its address leads to, the open ones, the closing ones"
    );
    assert_eq!(table.asks("10.0.0.1"), Ok(()), "defect: it holds its place");

    let next = table.accept("10.0.0.1:5000");
    assert!(
        table.ended(id, End::Local).is_none(),
        "defect: a write that failed after the close ended it again"
    );
    assert_eq!(table.closing(), 1, "defect: its writer is lost sight of");
    table.drained(id);
    assert_eq!(table.closing(), 0, "defect: closing after its writer's end");
    assert_eq!(
        table.find(&peer),
        Some(next),
        "defect: the writer's end took the next connection out"
    );
}

/// A stop takes the closing connections out apart from the open ones, and the
/// ends of their writers, which come later, find nothing.
#[test]
fn an_emptied_table_has_given_out_its_closing_connections_once() {
    let mut table = table(256, 8);
    let ids = ["10.0.0.1:5000", "10.0.0.2:5000", "10.0.0.3:5000"].map(|peer| table.accept(peer));
    for peer in ["10.0.0.1:5000", "10.0.0.2:5000"] {
        assert!(table.begin_close(&remote(peer)).is_some());
    }
    table.drained(ids[0]);
    let open: Vec<ConnId> = table.drain().into_iter().map(|(id, _)| id).collect();
    let closing: Vec<ConnId> = table.drain_closing().into_iter().collect();
    assert_eq!(
        (open, closing),
        (vec![ids[2]], vec![ids[1]]),
        "defect: the open and the closing ones that a stop is given"
    );
    table.drained(ids[1]);
    assert_eq!((table.closing(), table.drain_closing().len()), (0, 0));
}

/// Give frame `n` to `peer`'s connection: the one whose writer has to be woken.
fn sends(
    table: &mut Table<TestInstant>,
    peer: &str,
    lane: Lane,
    n: u8,
) -> Result<Option<ConnId>, Unsent> {
    table.send(&remote(peer), lane, vec![n; 3])
}

/// The writer of `id` asks until it is given no more: the first byte of each
/// frame, and what it was told last.
fn writes(table: &mut Table<TestInstant>, id: ConnId) -> (Vec<u8>, Next) {
    let mut written = Vec::new();
    loop {
        match table.next_frame(id) {
            Next::Write(frame) => written.push(frame[0]),
            last => return (written, last),
        }
    }
}

/// Each lane has places of its own, and a refusal says how many. A frame leaves
/// its place when the writer takes it, before it is written.
#[test]
fn sixty_four_data_frames_and_eight_path_messages_may_wait() {
    let peer = "10.0.0.1:443";
    let mut table = table(256, 8);
    let id = table.dial_and_join(peer);
    for (lane, depth) in [(Lane::Data, 64), (Lane::Path, 8)] {
        for n in 0..depth as u8 {
            assert!(sends(&mut table, peer, lane, n).is_ok(), "defect: {lane:?}");
        }
        let full = Err(Unsent::Full { depth });
        assert_eq!(sends(&mut table, peer, lane, 99), full, "defect: {lane:?}");
    }

    assert_eq!(table.next_frame(id), Next::Write(vec![0; 3]));
    let after = [Lane::Path, Lane::Path, Lane::Data].map(|l| sends(&mut table, peer, l, 99));
    assert_eq!(
        after,
        [
            Ok(None),
            Err(Unsent::Full { depth: 8 }),
            Err(Unsent::Full { depth: 64 })
        ],
        "defect: once the writer has taken one path message"
    );
}

/// Path messages go first, whenever they came, and each lane keeps its order.
#[test]
fn the_writer_is_given_path_messages_first_and_each_lane_in_its_order() {
    let peer = "10.0.0.1:443";
    let mut table = table(256, 8);
    let id = table.dial_and_join(peer);
    let path = |n| if n < 100 { Lane::Data } else { Lane::Path };
    for n in [1, 101, 2, 102, 3] {
        sends(&mut table, peer, path(n), n).unwrap();
    }
    assert_eq!(table.next_frame(id), Next::Write(vec![101; 3]));
    sends(&mut table, peer, Lane::Path, 103).unwrap();
    assert_eq!(
        writes(&mut table, id),
        (vec![102, 103, 1, 2, 3], Next::Wait)
    );
}

/// Without a connection a frame is nobody's. A dial is none before it joins.
#[test]
fn no_frame_is_taken_in_for_an_address_without_a_connection() {
    let peer = "10.0.0.1:443";
    let mut table = table(256, 8);
    let refused = Err(Unsent::NotConnected);
    assert_eq!(sends(&mut table, peer, Lane::Data, 1), refused);
    table.starts(peer);
    assert_eq!(sends(&mut table, peer, Lane::Data, 1), refused);
}

/// Only a writer that was told to wait is woken, and once: more frames find it
/// on its way already. One that has not asked yet, or is writing, asks by itself.
#[test]
fn a_writer_is_woken_only_when_it_waits() {
    let peer = "10.0.0.1:443";
    let mut table = table(256, 8);
    let id = table.dial_and_join(peer);
    let two = |table: &mut _| [1, 2].map(|n| sends(table, peer, Lane::Data, n).unwrap());
    assert_eq!(two(&mut table), [None, None], "defect: before it asked");
    assert!(matches!(table.next_frame(id), Next::Write(_)));
    assert_eq!(two(&mut table), [None, None], "defect: while it writes");
    assert_eq!(writes(&mut table, id), (vec![2, 1, 2], Next::Wait));
    assert_eq!(two(&mut table), [Some(id), None], "defect: while it waits");
}

/// The writer of a closed connection gets what was queued before the close and
/// is then told to end. What is sent to the address from then on is the next
/// connection's.
#[test]
fn the_writer_of_a_closed_connection_is_given_its_queue_and_then_told_to_stop() {
    let peer = "10.0.0.1:443";
    let mut table = table(256, 8);
    let old = table.dial_and_join(peer);
    sends(&mut table, peer, Lane::Data, 1).unwrap();
    sends(&mut table, peer, Lane::Path, 2).unwrap();
    assert!(table.begin_close(&remote(peer)).is_some());
    let gone = Err(Unsent::NotConnected);
    assert_eq!(sends(&mut table, peer, Lane::Data, 3), gone);
    let new = table.dial_and_join(peer);
    sends(&mut table, peer, Lane::Data, 4).unwrap();

    assert_eq!(writes(&mut table, old), (vec![2, 1], Next::Stop));
    assert_eq!(writes(&mut table, new), (vec![4], Next::Wait));
}

/// What is queued on a connection that ends otherwise is not worth writing, and
/// neither is what a stop finds.
#[test]
fn the_writer_of_a_connection_that_has_ended_is_told_to_stop_at_once() {
    let mut table = table(256, 8);
    let peers = ["10.0.0.1:443", "10.0.0.2:443", "10.0.0.3:443"];
    let ids = peers.map(|peer| table.dial_and_join(peer));
    for peer in peers {
        sends(&mut table, peer, Lane::Data, 1).unwrap();
    }
    assert!(table.ended(ids[0], End::RemoteClosed).is_some());
    assert!(table.begin_close(&remote(peers[1])).is_some());
    table.drain_closing();
    table.drain();
    assert_eq!(
        ids.map(|id| table.next_frame(id)),
        [Next::Stop, Next::Stop, Next::Stop],
        "defect: after (its end, a close and a stop, a stop)"
    );
}

/// The close line tells whether a msg2 went out. One that is queued, or in its
/// writer's hand, still goes out after a close, and is lost at any other end.
#[test]
fn a_connection_leaves_with_whether_its_peer_was_sent_a_msg2() {
    let peer = "10.0.0.1:443";
    let msg2 = vec![FMP_VERSION << 4 | PHASE_MSG2, 0, 0, 0];
    assert!(is_msg2(&msg2), "precondition");
    // Asked so often after it was queued, the writer has it still to come, in
    // hand, or written.
    let told = [None, Some(0), Some(1), Some(2)].map(|asked| {
        [true, false].map(|closes| {
            let mut table = table(256, 8);
            let id = table.dial_and_join(peer);
            if let Some(asked) = asked {
                let sent = table.send(&remote(peer), Lane::Data, msg2.clone());
                assert!(sent.is_ok());
                sends(&mut table, peer, Lane::Data, 1).unwrap();
                (0..asked).for_each(|_| drop(table.next_frame(id)));
            }
            let closed = match closes {
                true => table
                    .begin_close(&remote(peer))
                    .map(|(_, closed, _)| closed),
                false => table.ended(id, End::RemoteClosed),
            };
            closed.expect("precondition: it was in").msg2
        })
    });
    assert_eq!(
        told,
        [[false, false], [true, false], [true, false], [true, true]],
        "defect: told at (a close, another end) for none, queued, in hand, written"
    );
}
