//! The table as a host drives it. [`Host`] is a transport without its sockets: it
//! asks the table and does what it is told, on a clock that only the test moves.
//! Each script is one rule, as what happens and what the host then does; and
//! random sequences of the same events hold the table to what must always be so.

use super::*;
use crate::testutil::{FixedEntropy, SplitMix64, TestClock, TestInstant};
use crate::time::Clock;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use std::collections::HashMap;
use std::net::SocketAddr;

/// What happens. An address is a peer's, and a number is that of a connection or
/// a dial, in the order in which the table gave them out.
#[derive(Clone, Copy, Debug)]
enum Event {
    /// The peer dials in, on this one of this end's addresses.
    DialsIn(&'static str, u8),
    /// The node wants a connection.
    Connect(&'static str),
    /// The dial has opened a connection.
    Opens(u64),
    /// The dial has failed.
    Fails(u64),
    /// The node asks how the connection stands.
    Asks(&'static str),
    /// A whole frame comes, and the node takes it at once.
    Frame(u64),
    /// A whole frame comes, and the node does not take it yet.
    FrameWaits(u64),
    /// The node takes the frame that waited.
    Taken(u64),
    /// The peer closes the connection.
    Gone(u64),
    /// The node sends a frame that begins with this byte.
    Send(&'static str, Lane, u8),
    /// The frame that was being written is.
    Wrote(u64),
    /// It cannot be written.
    WriteFails(u64),
    /// The node closes the connection.
    Close(&'static str),
    /// So many seconds pass.
    Seconds(u64),
    /// The transport stops.
    Stop,
}
use Event::*;

/// What the host does about it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Effect {
    Refuses(Refused),
    Dials(u64),
    Joined(u64),
    Tells(&'static str),
    NotSent(Unsent),
    /// Starts to write the frame that begins with this byte.
    Writes(u64, u8),
    /// The connection is over for the node: why, and after how many frames.
    Ended(u64, &'static str, u64),
    /// Its writer has written everything and ends.
    Written(u64),
    /// Its writer, or the dial, is stopped where it is.
    Aborts(u64),
    /// Nobody asked in time why the dial failed, or a new one was started.
    Forgets(u64),
}
use Effect::*;

/// Where a connection or a dial is. It is in one place at a time, and from `Over`
/// there is no way back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Life {
    Dialling,
    /// It has failed, and nobody has asked.
    Failed,
    Open,
    Closing,
    Over,
}

/// The tasks of one connection.
#[derive(Default)]
struct Tasks {
    /// When its reader gives up, or once it is closing, when its writer is
    /// stopped. None while the node keeps the reader waiting.
    due: Option<TestInstant>,
    /// What the reader does once the node has taken the frame it holds.
    held: Option<Read>,
    /// The writer has a frame in hand. Without one it waits to be woken.
    writing: bool,
    /// The first bytes of what was taken in and not given to the writer yet.
    paths: VecDeque<u8>,
    data: VecDeque<u8>,
}

struct Host {
    table: Table<TestInstant>,
    limits: Limits,
    clock: TestClock,
    /// Every number the table has given out, and the address it was for.
    lives: BTreeMap<u64, (Life, &'static str)>,
    tasks: BTreeMap<u64, Tasks>,
    /// What the last dial to an address came to that nobody has asked about: the
    /// number of the connection or the dial, and since when.
    unasked: BTreeMap<&'static str, (u64, TestInstant)>,
    /// What it did about the event at hand.
    does: Vec<Effect>,
    /// Where a run is, for the message if it fails.
    at: (u64, usize, Event),
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("an address")
}

fn remote(s: &str) -> TransportAddr {
    TransportAddr::from_string(s)
}

impl Host {
    /// A host that lets in `inbound` connections, `per_source` from one source if
    /// there is a limit for that.
    fn new(inbound: usize, per_source: impl Into<Option<usize>>) -> Self {
        let mut table = Table::new::<FixedEntropy<0>>();
        let limits = Limits {
            inbound,
            per_source: per_source.into(),
            deadline: InboundDeadline::default(),
            unasked: UNASKED,
        };
        table.set_limits(limits);
        Self {
            table,
            limits,
            clock: TestClock::default(),
            lives: BTreeMap::new(),
            tasks: BTreeMap::new(),
            unasked: BTreeMap::new(),
            does: Vec::new(),
            at: (0, 0, Stop),
        }
    }

    /// What the host does when `event` happens. A report on a connection or a dial
    /// that is over, or never was, is made all the same, as a task may that ends
    /// late, and the table must have nothing to say to it.
    fn when(&mut self, event: Event) -> Vec<Effect> {
        self.at.2 = event;
        if matches!(event, Connect(_) | Asks(_) | Send(..) | Close(_)) {
            self.looks();
        }
        match event {
            DialsIn(peer, here) => self.dials_in(peer, here),
            Connect(to) => {
                if self.table.may_dial(&remote(to)) {
                    let id = self.table.next_id();
                    self.unasked.remove(to);
                    if let Some(failed) = self.table.dialling(id, remote(to)) {
                        self.leaves(failed.0, Life::Failed, Life::Over);
                        self.does.push(Forgets(failed.0));
                    }
                    self.enters(id, Life::Dialling, to);
                    self.does.push(Dials(id.0));
                } else {
                    self.table.wanted(&remote(to), self.clock.now());
                    if let Some((n, since)) = self.unasked.get_mut(to)
                        && self.lives[n].0 == Life::Open
                    {
                        *since = self.clock.now();
                    }
                }
            }
            Opens(n) => self.dialled(n, true),
            Fails(n) => self.dialled(n, false),
            Asks(of) => self.asks(of),
            Frame(n) => {
                self.reads(n);
                self.takes(n);
            }
            FrameWaits(n) => self.reads(n),
            Taken(n) => self.takes(n),
            Gone(n) => {
                // A reader that waits for the node does not see it.
                if self.tasks.get(&n).is_none_or(|t| t.held.is_none()) {
                    let closed = self.table.ended(ConnId(n), End::RemoteClosed);
                    self.over(n, closed);
                }
            }
            Send(to, lane, byte) => self.sends(to, lane, byte),
            Wrote(n) => {
                if self.tasks.get(&n).is_none_or(|t| t.writing) {
                    self.writer_asks(n);
                }
            }
            WriteFails(n) => {
                if self.tasks.get(&n).is_none_or(|t| t.writing) {
                    let closed = self.table.ended(ConnId(n), End::Local);
                    self.over(n, closed);
                    self.writer_ends(n);
                }
            }
            Close(to) => {
                if let Some((id, closed, within)) = self.table.begin_close(&remote(to)) {
                    self.leaves(id.0, Life::Open, Life::Closing);
                    self.uses(to, id);
                    let tasks = self.tasks.get_mut(&id.0).expect("it was open");
                    tasks.due = self.clock.now().checked_add(within);
                    tasks.held = None;
                    let woken = !tasks.writing;
                    self.tells_end(id.0, &closed);
                    if woken {
                        self.writer_asks(id.0);
                    }
                }
            }
            Seconds(n) => self.waits(n),
            Stop => self.stops(),
        }
        core::mem::take(&mut self.does)
    }

    fn dials_in(&mut self, peer: &'static str, here: u8) {
        let from = addr(peer).ip();
        if let Err(refused) = self.table.may_accept(from) {
            let (open, max) = match refused {
                Refused::Full { max } => (self.table.inbound(), max),
                Refused::SourceFull { max, .. } => (self.table.open_from(from), max),
            };
            assert_eq!(open, max, "defect: {refused:?} with room, {:?}", self.at);
            self.does.push(Refuses(refused));
            return;
        }
        let local = SocketAddr::from(([192, 0, 2, here], 443));
        self.joins(peer, PoolKey::inbound(remote(peer), local), Some(from));
    }

    fn joins(&mut self, peer: &'static str, key: PoolKey, from: Option<IpAddr>) {
        let id = self.table.next_id();
        let replaced = self.table.joined(id, key, from, self.clock.now());
        self.enters(id, Life::Open, peer);
        self.does.push(Joined(id.0));
        if from.is_none() {
            self.unasked.insert(peer, (id.0, self.clock.now()));
        }
        if let Some((old, closed)) = replaced {
            self.over(old.0, Some(closed));
        }
        let read = self.table.first_read(id).expect("it has just joined");
        let due = read.within.and_then(|d| self.clock.now().checked_add(d));
        let tasks = Tasks {
            due,
            ..Tasks::default()
        };
        self.tasks.insert(id.0, tasks);
        self.writer_asks(id.0);
    }

    fn dialled(&mut self, n: u64, opened: bool) {
        let (life, to) = self.lives.get(&n).copied().unwrap_or((Life::Over, "none"));
        let now = self.clock.now();
        let known = if opened {
            self.table.dialled(ConnId(n), &remote(to))
        } else {
            self.table.failed(ConnId(n), &remote(to), now)
        };
        assert_eq!(
            known,
            life == Life::Dialling,
            "defect: a dial's end is known, {:?}",
            self.at
        );
        if !known {
            return;
        }
        if opened {
            self.leaves(n, Life::Dialling, Life::Over);
            self.joins(to, PoolKey::outbound(remote(to)), None);
        } else {
            self.leaves(n, Life::Dialling, Life::Failed);
            self.unasked.insert(to, (n, now));
        }
    }

    /// The node asks. It is told what is so, and a dial's end once.
    fn asks(&mut self, of: &'static str) {
        let to = remote(of);
        let told = match self.table.ask(&to) {
            Stands::Open => {
                let used = self.table.find(&to).expect("defect: open, and nowhere");
                self.uses(of, used);
                "connected"
            }
            Stands::Dialling => {
                assert!(self.table.dial(&to).is_some(), "defect: {:?}", self.at);
                "connecting"
            }
            Stands::Failed(id) => {
                let left = self.unasked.remove(of).map(|(n, _)| n);
                assert_eq!(left, Some(id.0), "defect: whose failure, {:?}", self.at);
                self.leaves(id.0, Life::Failed, Life::Over);
                "failed"
            }
            Stands::Over(_) => {
                let left = self.unasked.remove(of).map(|(n, _)| n);
                let over = left.is_some_and(|n| self.is(n, Life::Over));
                assert!(over, "defect: whose end, {:?}", self.at);
                "gone"
            }
            Stands::Nothing => "none",
        };
        self.does.push(Tells(told));
    }

    /// The node uses connection `id` to `peer`, so that is not unasked for.
    fn uses(&mut self, peer: &'static str, id: ConnId) {
        if self.unasked.get(peer).is_some_and(|(n, _)| *n == id.0) {
            self.unasked.remove(peer);
        }
    }

    /// The host takes out what nobody asked for in time, as at every call of the
    /// node's.
    fn looks(&mut self) {
        let now = self.clock.now();
        let mut late = self.table.overdue(now);
        late.sort_by_key(|(id, _)| *id);
        let old = |since: TestInstant| now.0 - since.0 >= UNASKED.as_millis() as u64;
        let due = self.unasked.values().filter(|(_, since)| old(*since));
        let mut due: Vec<u64> = due.map(|(n, _)| *n).collect();
        due.sort();
        let ids: Vec<u64> = late.iter().map(|(id, _)| id.0).collect();
        assert_eq!(ids, due, "defect: what is overdue, {:?}", self.at);
        self.unasked.retain(|_, (_, since)| !old(*since));
        for (id, closed) in late {
            if closed.is_some() || self.is(id.0, Life::Open) {
                self.over(id.0, closed);
            } else if self.is(id.0, Life::Failed) {
                self.leaves(id.0, Life::Failed, Life::Over);
                self.does.push(Forgets(id.0));
            }
        }
    }

    /// The reader has a whole frame. It gives up on nothing while it holds one.
    fn reads(&mut self, n: u64) {
        if self.tasks.get(&n).is_some_and(|t| t.held.is_some()) {
            return;
        }
        let next = self.table.frame(ConnId(n));
        assert_eq!(
            next.is_some(),
            self.is(n, Life::Open),
            "defect: a frame is somebody's, {:?}",
            self.at
        );
        if let (Some(next), Some(tasks)) = (next, self.tasks.get_mut(&n)) {
            (tasks.due, tasks.held) = (None, Some(next));
        }
    }

    fn takes(&mut self, n: u64) {
        let now = self.clock.now();
        if let Some(tasks) = self.tasks.get_mut(&n)
            && let Some(next) = tasks.held.take()
        {
            tasks.due = next.within.and_then(|d| now.checked_add(d));
        }
    }

    fn sends(&mut self, to: &'static str, lane: Lane, byte: u8) {
        let used = self.table.find(&remote(to));
        match self.table.send(&remote(to), lane, vec![byte; 3]) {
            Err(unsent) => {
                if let Some(used) = used {
                    self.uses(to, used);
                }
                self.does.push(NotSent(unsent));
            }
            Ok(woken) => {
                let used = used.expect("defect: a frame was taken in for nobody");
                self.uses(to, used);
                let n = used.0;
                let tasks = self.tasks.get_mut(&n).expect("it is open");
                match lane {
                    Lane::Path => tasks.paths.push_back(byte),
                    Lane::Data => tasks.data.push_back(byte),
                }
                if let Some(id) = woken {
                    self.writer_asks(id.0);
                }
            }
        }
    }

    /// The writer of `n` runs until it has a frame in hand, waits or ends.
    fn writer_asks(&mut self, n: u64) {
        let next = self.table.next_frame(ConnId(n));
        let Some(tasks) = self.tasks.get_mut(&n) else {
            assert_eq!(next, Next::Stop, "defect: its writer, {:?}", self.at);
            return;
        };
        let want = tasks.paths.pop_front().or_else(|| tasks.data.pop_front());
        tasks.writing = want.is_some();
        match next {
            Next::Write(frame) => {
                assert_eq!(Some(frame[0]), want, "defect: the order, {:?}", self.at);
                self.does.push(Writes(n, frame[0]));
            }
            Next::Wait | Next::Stop => {
                assert_eq!(want, None, "defect: a frame is lost, {:?}", self.at);
                let closing = self.is(n, Life::Closing);
                assert_eq!(next == Next::Stop, closing, "defect: {:?}", self.at);
                if closing {
                    self.does.push(Written(n));
                    self.writer_ends(n);
                }
            }
        }
    }

    /// The writer of `n` has ended. If the node had closed `n`, that is its end.
    fn writer_ends(&mut self, n: u64) {
        if self.is(n, Life::Closing) {
            self.leaves(n, Life::Closing, Life::Over);
            self.tasks.remove(&n);
        }
        self.table.drained(ConnId(n));
    }

    /// `seconds` pass, and whatever falls due on the way happens in its turn.
    fn waits(&mut self, seconds: u64) {
        let end = TestInstant(self.clock.now().0 + seconds * 1000);
        loop {
            let due = self.tasks.iter().filter_map(|(&n, t)| Some((t.due?, n)));
            let Some((due, n)) = due.min().filter(|(due, _)| *due <= end) else {
                break;
            };
            self.clock.advance(due.0 - self.clock.now().0);
            if self.is(n, Life::Closing) {
                self.does.push(Aborts(n));
                self.writer_ends(n);
            } else {
                let closed = self.table.expired(ConnId(n));
                assert!(closed.is_some(), "defect: it does not end, {:?}", self.at);
                self.over(n, closed);
            }
        }
        self.clock.advance(end.0 - self.clock.now().0);
    }

    fn stops(&mut self) {
        for (_, id) in self.table.drain_dials() {
            self.leaves(id.0, Life::Dialling, Life::Over);
            self.does.push(Aborts(id.0));
        }
        for (n, _) in core::mem::take(&mut self.unasked).into_values() {
            if self.is(n, Life::Failed) {
                self.leaves(n, Life::Failed, Life::Over);
            }
        }
        for (id, closed) in self.table.drain() {
            self.over(id.0, Some(closed));
        }
        for id in self.table.drain_closing() {
            self.leaves(id.0, Life::Closing, Life::Over);
            self.tasks.remove(&id.0);
            self.does.push(Aborts(id.0));
        }
    }

    /// The table was told that open connection `n` has ended. It gives the
    /// connection out if that was news, and it was if `n` was open.
    fn over(&mut self, n: u64, closed: Option<Closed<TestInstant>>) {
        assert_eq!(
            closed.is_some(),
            self.is(n, Life::Open),
            "defect: a connection's end is told, {:?}",
            self.at
        );
        if let Some(closed) = closed {
            self.leaves(n, Life::Open, Life::Over);
            self.tasks.remove(&n);
            if closed.end == End::Local {
                self.unasked.retain(|_, (unasked, _)| *unasked != n);
            }
            self.tells_end(n, &closed);
        }
    }

    fn tells_end(&mut self, n: u64, closed: &Closed<TestInstant>) {
        let end = Ended(n, closed.end.reason(), closed.entry.frames);
        self.does.push(end);
    }

    fn is(&self, n: u64, life: Life) -> bool {
        self.lives.get(&n).is_some_and(|(at, _)| *at == life)
    }

    fn enters(&mut self, id: ConnId, life: Life, peer: &'static str) {
        let before = self.lives.insert(id.0, (life, peer));
        assert_eq!(before, None, "defect: an id came twice, {:?}", self.at);
    }

    fn leaves(&mut self, n: u64, from: Life, to: Life) {
        let life = &mut self.lives.get_mut(&n).expect("it entered").0;
        assert_eq!(*life, from, "defect: where {n} was, {:?}", self.at);
        *life = to;
    }

    /// What is so after every event.
    fn holds(&self) {
        let at = self.at;
        // Each number is where its life says, and in no second place.
        let table = &self.table;
        let mut held: Vec<(u64, Life)> = Vec::new();
        held.extend(table.open.keys().map(|id| (id.0, Life::Open)));
        held.extend(table.closing.keys().map(|id| (id.0, Life::Closing)));
        held.extend(table.dials.values().map(|id| (id.0, Life::Dialling)));
        let failed = table.unasked.values().filter(|u| u.came == Came::Failed);
        held.extend(failed.map(|u| (u.id.0, Life::Failed)));
        held.sort_by_key(|(n, _)| *n);
        let lives = self.lives.iter().map(|(&n, &(life, _))| (n, life));
        let lives: Vec<_> = lives.filter(|(_, life)| *life != Life::Over).collect();
        assert_eq!(held, lives, "defect: what the table holds, {at:?}");

        // What nobody has asked about is what the host knows of, since when it does.
        let left = table.unasked.iter();
        let left: HashMap<_, _> = left
            .map(|(to, u)| (to.clone(), (u.id.0, u.since)))
            .collect();
        let knows = self.unasked.iter().map(|(to, &of)| (remote(to), of));
        assert_eq!(left, knows.collect(), "defect: what is unasked, {at:?}");

        // Every address leads to its connections, oldest first, and to no other.
        let mut led: Vec<ConnId> = Vec::new();
        for (to, ids) in &table.at {
            assert!(!ids.is_empty() && ids.is_sorted(), "defect: {ids:?} {at:?}");
            let its = ids.iter().all(|id| table.open[id].key.remote == *to);
            assert!(its, "defect: {to} leads elsewhere, {at:?}");
            let named = |key: &PoolKey| ids.iter().filter(|id| table.open[*id].key == *key).count();
            let once = ids.iter().all(|id| named(&table.open[id].key) == 1);
            assert!(once, "defect: two of one name to {to}, {at:?}");
            led.extend(ids);
        }
        led.sort();
        assert!(led.iter().eq(table.open.keys()), "defect: {led:?}, {at:?}");

        // The counts are the entries', and no limit is passed.
        let from = |entry: &Entry<_>| entry.key.local.map(|_| entry.source);
        let sources: Vec<_> = table.open.values().filter_map(from).collect();
        let counts = (table.inbound(), table.outbound());
        let entries = (sources.len(), table.open.len() - sources.len());
        assert_eq!(counts, entries, "defect: (accepted, dialled), {at:?}");
        assert!(counts.0 <= self.limits.inbound, "defect: {counts:?} {at:?}");
        for source in &sources {
            let open = sources.iter().filter(|s| *s == source).count();
            let ip = source.expect("an accepted one has a source");
            assert_eq!(table.open_from(ip), open, "defect: of {ip}, {at:?}");
            let max = self.limits.per_source.unwrap_or(self.limits.inbound);
            assert!(open <= max, "defect: of {ip}, {at:?}");
        }

        // A writer that waits has nothing to write: whoever queued it woke it.
        for (n, tasks) in &self.tasks {
            let left = tasks.paths.len() + tasks.data.len();
            assert!(tasks.writing || left == 0, "defect: {n} sleeps, {at:?}");
        }
    }
}

/// Play `script`, the events in turn, each with all that the host does about it.
fn plays(mut host: Host, script: &[(Event, &[Effect])]) {
    for (step, (event, does)) in script.iter().enumerate() {
        host.at.1 = step;
        let did = host.when(*event);
        assert_eq!(did, *does, "defect: step {step}, {event:?}");
        host.holds();
    }
}

/// How long what a dial came to is kept while nobody asks.
const UNASKED: Duration = Duration::from_secs(40);

const A: &str = "10.0.0.1:5000";
const A2: &str = "10.0.0.1:5001";
const B: &str = "10.0.0.2:5000";

#[test]
fn an_accepted_peer_has_30_s_for_its_first_frame_and_64_s_for_each_later_one() {
    plays(
        Host::new(9, 9),
        &[
            (DialsIn(A, 1), &[Joined(1)]),
            (DialsIn(B, 1), &[Joined(2)]),
            (Seconds(29), &[]),
            (Frame(2), &[]),
            (Seconds(1), &[Ended(1, "first-frame", 0)]),
            (Seconds(62), &[]),
            (Frame(2), &[]),
            (Seconds(63), &[]),
            (Seconds(1), &[Ended(2, "idle", 2)]),
        ],
    );
}

#[test]
fn the_time_for_a_frame_runs_from_when_the_node_took_the_last() {
    plays(
        Host::new(9, 9),
        &[
            (DialsIn(A, 1), &[Joined(1)]),
            (FrameWaits(1), &[]),
            (Seconds(1000), &[]),
            (Taken(1), &[]),
            (Seconds(63), &[]),
            (Seconds(1), &[Ended(1, "idle", 1)]),
        ],
    );
}

#[test]
fn a_connection_this_end_opened_may_stay_silent() {
    plays(
        Host::new(0, 0),
        &[
            (Connect(A), &[Dials(1)]),
            (Opens(1), &[Joined(2)]),
            (Asks(A), &[Tells("connected")]),
            (Seconds(100_000), &[]),
            (Frame(2), &[]),
            (Seconds(100_000), &[]),
            (Gone(2), &[Ended(2, "remote-closed", 1)]),
            (Asks(A), &[Tells("none")]),
        ],
    );
}

#[test]
fn a_place_is_free_again_as_soon_as_its_connection_is_over_or_closing() {
    let full = Refuses(Refused::Full { max: 2 });
    let share = Refuses(Refused::SourceFull { open: 1, max: 1 });
    plays(
        Host::new(2, 1),
        &[
            (DialsIn(A, 1), &[Joined(1)]),
            (DialsIn(A2, 1), core::slice::from_ref(&share)),
            (DialsIn(B, 1), &[Joined(2)]),
            (DialsIn(A2, 1), core::slice::from_ref(&full)),
            (
                Seconds(30),
                &[Ended(1, "first-frame", 0), Ended(2, "first-frame", 0)],
            ),
            (DialsIn(A2, 1), &[Joined(3)]),
            (Send(A2, Lane::Data, 7), &[Writes(3, 7)]),
            (Close(A2), &[Ended(3, "local", 0)]),
            (DialsIn(A, 1), &[Joined(4)]),
            (DialsIn(A2, 1), core::slice::from_ref(&share)),
        ],
    );
}

/// A host behind a proxy: all come from one address, and may.
#[test]
fn with_no_limit_for_a_source_only_the_limit_in_all_refuses_a_peer() {
    const LIMIT: Effect = Refuses(Refused::Full { max: 3 });
    plays(
        Host::new(3, None),
        &[
            (DialsIn(A, 1), &[Joined(1)]),
            (DialsIn(A2, 1), &[Joined(2)]),
            (DialsIn(A, 1), &[Joined(3), Ended(1, "local", 0)]),
            (DialsIn("10.0.0.1:5002", 1), &[Joined(4)]),
            (DialsIn(A2, 1), &[LIMIT]),
            (Gone(3), &[Ended(3, "remote-closed", 0)]),
            (DialsIn(A, 1), &[Joined(5)]),
            (DialsIn(B, 1), &[LIMIT]),
        ],
    );
}

#[test]
fn a_peer_back_on_the_same_port_takes_its_old_connections_place() {
    plays(
        Host::new(9, 9),
        &[
            (DialsIn(A, 1), &[Joined(1)]),
            (Send(A, Lane::Data, 1), &[Writes(1, 1)]),
            (Send(A, Lane::Data, 2), &[]),
            (DialsIn(A, 1), &[Joined(2), Ended(1, "local", 0)]),
            (Gone(1), &[]),
            (WriteFails(1), &[]),
            (Send(A, Lane::Data, 3), &[Writes(2, 3)]),
            (DialsIn(A, 2), &[Joined(3)]),
            (Send(A, Lane::Data, 4), &[Writes(3, 4)]),
            (Gone(3), &[Ended(3, "remote-closed", 0)]),
            (Asks(A), &[Tells("connected")]),
        ],
    );
}

/// A peer dials in while this end's dial to it is out.
#[test]
fn a_frame_goes_to_the_connection_this_end_opened_and_else_to_the_newest() {
    plays(
        Host::new(9, 9),
        &[
            (Connect(A), &[Dials(1)]),
            (Send(A, Lane::Data, 1), &[NotSent(Unsent::NotConnected)]),
            (DialsIn(A, 1), &[Joined(2)]),
            (Send(A, Lane::Data, 2), &[Writes(2, 2)]),
            (Opens(1), &[Joined(3)]),
            (Gone(2), &[Ended(2, "remote-closed", 0)]),
            (DialsIn(A, 1), &[Joined(4)]),
            (DialsIn(A, 2), &[Joined(5)]),
            (Send(A, Lane::Data, 3), &[Writes(3, 3)]),
            (Gone(3), &[Ended(3, "remote-closed", 0)]),
            (Send(A, Lane::Data, 4), &[Writes(5, 4)]),
        ],
    );
}

#[test]
fn an_address_is_dialled_once_at_a_time() {
    plays(
        Host::new(9, 9),
        &[
            (Connect(A), &[Dials(1)]),
            (Connect(A), &[]),
            (Close(A), &[]),
            (Asks(A), &[Tells("connecting")]),
            (Fails(1), &[]),
            (Asks(A), &[Tells("failed")]),
            (Asks(A), &[Tells("none")]),
            (Connect(A), &[Dials(2)]),
            (Stop, &[Aborts(2)]),
            (Connect(A), &[Dials(3)]),
            (Opens(2), &[]),
            (Asks(A), &[Tells("connecting")]),
            (Opens(3), &[Joined(4)]),
            (Connect(A), &[]),
        ],
    );
}

/// The first frame finds the connection, whether or not anyone knows of it, and
/// so does a close.
#[test]
fn a_connection_is_there_to_use_from_when_it_opens() {
    plays(
        Host::new(9, 9),
        &[
            (Connect(A), &[Dials(1)]),
            (Opens(1), &[Joined(2)]),
            (Send(A, Lane::Data, 1), &[Writes(2, 1)]),
            (Seconds(1000), &[]),
            (Send(A, Lane::Data, 2), &[]),
            (Connect(B), &[Dials(3)]),
            (Opens(3), &[Joined(4)]),
            (Close(B), &[Ended(4, "local", 0), Written(4)]),
            (Asks(B), &[Tells("none")]),
        ],
    );
}

/// Nothing happens at the time itself, only when the node next wants something.
#[test]
fn a_connection_nobody_asks_for_is_ended_after_its_time_at_the_next_call() {
    plays(
        Host::new(9, 9),
        &[
            (Connect(A), &[Dials(1)]),
            (Opens(1), &[Joined(2)]),
            (Seconds(39), &[]),
            (Close(B), &[]),
            (Seconds(1000), &[]),
            (DialsIn(B, 1), &[Joined(3)]),
            (
                Send(B, Lane::Data, 1),
                &[Ended(2, "local", 0), Writes(3, 1)],
            ),
            (Asks(A), &[Tells("none")]),
            (Connect(A), &[Dials(4)]),
            (Opens(4), &[Joined(5)]),
            (Seconds(39), &[Ended(3, "first-frame", 0)]),
            (Connect(A), &[]),
            (Seconds(39), &[]),
            (Asks(A), &[Tells("connected")]),
            (Seconds(1000), &[]),
            (Asks(A), &[Tells("connected")]),
        ],
    );
}

#[test]
fn why_there_is_no_connection_is_kept_as_long_and_gives_way_to_a_new_dial() {
    plays(
        Host::new(9, 9),
        &[
            (Connect(A), &[Dials(1)]),
            (Connect(B), &[Dials(2)]),
            (Fails(1), &[]),
            (Opens(2), &[Joined(3)]),
            (Gone(3), &[Ended(3, "remote-closed", 0)]),
            (Seconds(39), &[]),
            (Asks(B), &[Tells("gone")]),
            (Asks(B), &[Tells("none")]),
            (Connect(A), &[Forgets(1), Dials(4)]),
            (Fails(4), &[]),
            (Seconds(40), &[]),
            (Asks(A), &[Forgets(4), Tells("none")]),
        ],
    );
}

#[test]
fn a_path_message_waits_only_for_the_frame_being_written() {
    let (data, path) = (Lane::Data, Lane::Path);
    plays(
        Host::new(9, 9),
        &[
            (DialsIn(A, 1), &[Joined(1)]),
            (Send(A, data, 1), &[Writes(1, 1)]),
            (Send(A, data, 2), &[]),
            (Send(A, path, 101), &[]),
            (Send(A, path, 102), &[]),
            (Wrote(1), &[Writes(1, 101)]),
            (Wrote(1), &[Writes(1, 102)]),
            (Wrote(1), &[Writes(1, 2)]),
            (Wrote(1), &[]),
            (Send(A, path, 103), &[Writes(1, 103)]),
            (WriteFails(1), &[Ended(1, "local", 0)]),
            (Send(A, path, 104), &[NotSent(Unsent::NotConnected)]),
        ],
    );
}

/// The next connection to the address has nothing to do with it.
#[test]
fn a_closed_connections_writer_has_5_s_for_what_was_queued() {
    plays(
        Host::new(9, 9),
        &[
            (DialsIn(A, 1), &[Joined(1)]),
            (Send(A, Lane::Data, 1), &[Writes(1, 1)]),
            (Send(A, Lane::Data, 2), &[]),
            (Close(A), &[Ended(1, "local", 0)]),
            (Close(A), &[]),
            (DialsIn(A, 1), &[Joined(2)]),
            (Send(A, Lane::Data, 3), &[Writes(2, 3)]),
            (Seconds(4), &[]),
            (Wrote(1), &[Writes(1, 2)]),
            (Seconds(1), &[Aborts(1)]),
            (Wrote(1), &[]),
            (Close(A), &[Ended(2, "local", 0)]),
            (Wrote(2), &[Written(2)]),
            (DialsIn(B, 1), &[Joined(3)]),
            (Close(B), &[Ended(3, "local", 0), Written(3)]),
            (Seconds(1000), &[]),
        ],
    );
}

#[test]
fn a_stop_ends_everything_and_leaves_nothing_to_come() {
    plays(
        Host::new(9, 9),
        &[
            (Connect(A), &[Dials(1)]),
            (Connect(B), &[Dials(2)]),
            (Asks(B), &[Tells("connecting")]),
            (Stop, &[Aborts(1), Aborts(2)]),
            (Opens(1), &[]),
            (DialsIn(A, 1), &[Joined(3)]),
            (DialsIn(B, 1), &[Joined(4)]),
            (Send(A, Lane::Data, 1), &[Writes(3, 1)]),
            (Close(A), &[Ended(3, "local", 0)]),
            (Stop, &[Ended(4, "local", 0), Aborts(3)]),
            (Frame(4), &[]),
            (Wrote(3), &[]),
            (Gone(4), &[]),
            (Seconds(1000), &[]),
            (Asks(A), &[Tells("none")]),
            (Stop, &[]),
        ],
    );
}

/// One of the events, on one of a few addresses or of the numbers so far, so that
/// they meet often.
fn any(draw: &mut SplitMix64, last: u64) -> Event {
    const PEERS: [&str; 7] = [
        A,
        A2,
        "10.0.0.1:5002",
        B,
        "[2001:db8::1]:5000",
        "[2001:db8::2]:5000",
        "[2001:db8:0:1::1]:5000",
    ];
    let peer = PEERS[draw.below(PEERS.len() as u64) as usize];
    // Mostly one of the newest, the others being over.
    let back = if draw.chance(100) { last } else { last.min(12) };
    let n = last - draw.below(back.max(1));
    match draw.below(100) {
        0..12 => DialsIn(peer, 1 + draw.below(2) as u8),
        12..18 => Connect(peer),
        18..22 => Opens(n),
        22..24 => Fails(n),
        24..28 => Asks(peer),
        28..34 => Frame(n),
        34..37 => FrameWaits(n),
        37..41 => Taken(n),
        41..43 => Gone(n),
        43..75 => {
            let path = draw.chance(150);
            let lane = if path { Lane::Path } else { Lane::Data };
            // To one peer much more often, so that its queues fill up.
            let to = if draw.chance(600) { A } else { peer };
            Send(to, lane, draw.below(256) as u8)
        }
        75..90 => Wrote(n),
        90..92 => WriteFails(n),
        92..95 => Close(peer),
        95..99 => Seconds(draw.below(8)),
        _ if draw.chance(100) => Stop,
        _ => Seconds(draw.below(80)),
    }
}

/// Whatever happens in whatever order, with a limit for each source and, from seed
/// 500 on, without: each connection and dial is in one place,
/// the counts are those of the entries, no limit is passed, every address leads to
/// its own connections, each queue keeps its order, no writer sleeps over a
/// frame, and what nobody has asked about is dropped in time. And each connection that joined is told to have ended once.
#[test]
fn any_order_of_events_keeps_the_table_whole_and_ends_every_connection_once() {
    let mut seen = BTreeSet::new();
    for seed in 0..750 {
        let mut draw = SplitMix64::new(seed);
        let mut host = Host::new(4, (seed < 500).then_some(2));
        let (mut joined, mut ended) = (Vec::new(), Vec::new());
        for step in 0..1000 {
            let last = host.lives.last_key_value().map_or(0, |(&n, _)| n);
            let event = match step {
                999 => Stop,
                _ => any(&mut draw, last),
            };
            host.at = (seed, step, event);
            for effect in host.when(event) {
                let said = alloc::format!("{effect:?}");
                let kind = said.split(|c: char| c.is_ascii_digit() || c == ',');
                seen.insert(String::from(kind.into_iter().next().unwrap_or("")));
                match effect {
                    Joined(n) => joined.push(n),
                    Ended(n, ..) => ended.push(n),
                    _ => {}
                }
            }
            host.holds();
        }
        ended.sort();
        assert_eq!(ended, joined, "defect: which ended, seed {seed}");
        let lives = host.lives.values();
        let left = lives.filter(|(life, _)| *life != Life::Over).count();
        assert_eq!(left, 0, "defect: left after a stop, seed {seed}");
        assert_eq!(host.when(Seconds(1000)), [], "defect: due, seed {seed}");
    }
    // The run is worth nothing if some of this never came about.
    let kinds = [
        "Aborts(",
        "Dials(",
        "Ended(",
        "Forgets(",
        "Joined(",
        "NotSent(Full { depth: ",
        "NotSent(NotConnected)",
        "Refuses(Full { max: ",
        "Refuses(SourceFull { open: ",
        "Tells(\"connected\")",
        "Tells(\"connecting\")",
        "Tells(\"failed\")",
        "Tells(\"gone\")",
        "Tells(\"none\")",
        "Writes(",
        "Written(",
    ];
    assert!(seen.iter().eq(kinds.iter()), "precondition: {seen:?}");
}
