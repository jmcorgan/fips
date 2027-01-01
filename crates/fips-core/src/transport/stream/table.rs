//! Which connections a stream transport has and which it is opening, and what
//! follows from that: whether another may join or be dialled, which one a peer's
//! address stands for, how many there are, how long each may stay silent, how long
//! one that nobody uses is kept, and which frame each writes next.
//!
//! It holds the frames that wait for a connection's writer and decides which are
//! taken in and in what order they go out. It holds no socket or task and is
//! handed the time. What a connection's id stands for, and the lock around both,
//! are the host's.

use super::{
    Direction, InboundDeadline, PATH_QUEUE_DEPTH, PoolKey, SEND_QUEUE_DEPTH, WRITER_DRAIN_TIMEOUT,
    is_msg2, source_of,
};
use crate::entropy::EntropySource;
use crate::time::Instant;
use crate::transport::{Lane, TransportAddr};
use crate::utils::hash::{HashMap, KeyedHasher};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::net::IpAddr;
use core::time::Duration;

/// One connection of a table, or one dial. No later one ever has the same id,
/// not even one with the same addresses and ports, so whoever acts on one that
/// has gone finds nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConnId(u64);

/// What bounds the accepted connections, and how long a result nobody asks for
/// is kept. A connection this end opened and uses has no bound.
#[derive(Clone, Copy, Debug, Default)]
pub struct Limits {
    /// In all.
    pub inbound: usize,
    /// From one source, an IPv4 address or an IPv6 /64. `None` where the source
    /// tells nothing about the peer, as behind a local proxy that every connection
    /// comes from: there only the number in all is limited.
    pub per_source: Option<usize>,
    /// How long one may take over each frame.
    pub deadline: InboundDeadline,
    /// How long what a dial came to is kept while nobody asks, which is for the
    /// host to take from [`unasked_timeout`](super::unasked_timeout).
    pub unasked: Duration,
}

/// Why a peer that dialled in may not join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// There are `max` accepted connections already.
    Full { max: usize },
    /// Its source has `open` of the `max` it may have.
    SourceFull { open: usize, max: usize },
}

/// A connection in the table.
#[derive(Debug)]
pub struct Entry<I> {
    pub key: PoolKey,
    /// The source an accepted one is counted under.
    source: Option<IpAddr>,
    /// When it joined.
    pub since: I,
    /// Complete frames read from it.
    pub frames: u64,
    /// The frames it has yet to write.
    out: Outbox,
}

impl<I> Entry<I> {
    /// What its reader does next. Only an accepted connection has a limit, since
    /// only that holds a place others may want.
    fn next_read(&self, deadline: &InboundDeadline) -> Read {
        let within = match self.key.direction() {
            Direction::Inbound => Some(deadline.for_read(self.frames == 0)),
            Direction::Outbound => None,
        };
        Read { within }
    }
}

/// Why a frame was not taken in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsent {
    /// There is no connection to its address.
    NotConnected,
    /// `depth` frames of its lane wait already, all that may. The peer has
    /// stopped reading, or its writer has not had its turn yet.
    Full { depth: usize },
}

/// What the writer of a connection does next.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Write this frame, whole, and ask again. Asking again says that it was
    /// written: a writer that could not write one ends.
    Write(Vec<u8>),
    /// Wait to be woken, then ask again.
    Wait,
    /// End: the connection was closed and all is written, or it has left.
    Stop,
}

/// How far a msg2 has come on a connection, the furthest one if there were
/// several.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Msg2 {
    #[default]
    None,
    Queued,
    /// The writer has it in hand.
    Taken,
    Written,
}

/// The frames that wait for the writer of one connection.
///
/// Path messages wait apart from everything else and go first, so a queue full
/// of data neither refuses a probe nor holds it back. Both queues are bounded,
/// so a peer that has stopped reading costs a few frames and no more, and every
/// frame beyond is refused there and then.
#[derive(Debug, Default)]
struct Outbox {
    data: VecDeque<Vec<u8>>,
    paths: VecDeque<Vec<u8>>,
    /// The writer was told to wait and has not been woken since.
    idle: bool,
    msg2: Msg2,
}

impl Outbox {
    /// Queue `frame` in `lane`. True if the writer has to be woken for it.
    #[inline]
    fn put(&mut self, lane: Lane, frame: Vec<u8>) -> Result<bool, Unsent> {
        let msg2 = is_msg2(&frame);
        let (queue, depth) = match lane {
            Lane::Data => (&mut self.data, SEND_QUEUE_DEPTH),
            Lane::Path => (&mut self.paths, PATH_QUEUE_DEPTH),
        };
        if queue.len() >= depth {
            return Err(Unsent::Full { depth });
        }
        queue.push_back(frame);
        if msg2 {
            self.msg2 = self.msg2.max(Msg2::Queued);
        }
        Ok(core::mem::take(&mut self.idle))
    }

    /// The frame to write next, which leaves its place to another at once, not
    /// when it is written. The writer has written the one before.
    #[inline]
    fn take(&mut self) -> Option<Vec<u8>> {
        if self.msg2 == Msg2::Taken {
            self.msg2 = Msg2::Written;
        }
        let next = self.paths.pop_front().or_else(|| self.data.pop_front());
        match &next {
            Some(frame) if is_msg2(frame) => self.msg2 = self.msg2.max(Msg2::Taken),
            Some(_) => {}
            None => self.idle = true,
        }
        next
    }
}

/// Why a connection has left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// This node ended it: it closed it, failed to write on it, stopped, or let
    /// the same peer's next connection take its place. The last is also how one
    /// ends that the peer closed, if this end had not read that far yet.
    Local,
    /// The peer closed or reset it.
    RemoteClosed,
    /// It could not be read for another reason.
    ReadError,
    /// What came on it was no frame.
    Framing,
    /// The node takes no more frames.
    ChannelClosed,
    /// No complete frame came within `limit`, the `first` one or a later one.
    Silent { first: bool, limit: Duration },
}

impl End {
    /// The word for it in the log.
    pub fn reason(self) -> &'static str {
        match self {
            End::Local => "local",
            End::RemoteClosed => "remote-closed",
            End::ReadError => "read-error",
            End::Framing => "framing",
            End::ChannelClosed => "channel-closed",
            End::Silent { first, .. } => InboundDeadline::phase(first),
        }
    }
}

/// A connection that has left the table: what it was, and why. Each is given
/// out once, to whoever took it out.
#[derive(Debug)]
pub struct Closed<I> {
    pub entry: Entry<I>,
    pub end: End,
    /// Whether the peer was sent a msg2 on it: one was written or, if its writer
    /// goes on with what is queued, was at least queued.
    pub msg2: bool,
}

impl<I> Closed<I> {
    /// `entry`, whose writer is stopped where it is.
    fn new(entry: Entry<I>, end: End) -> Self {
        let msg2 = entry.out.msg2 == Msg2::Written;
        Self { entry, end, msg2 }
    }
}

/// What the reader of a connection does next: read one frame, `within` this
/// time if there is a limit.
///
/// The time runs from when it is ready to read, which after a frame is when the
/// node has taken that frame: a node slow to take one must not use up the time
/// for the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Read {
    pub within: Option<Duration>,
}

/// How it stands with the connection to an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stands {
    /// There is one to use.
    Open,
    /// It is being opened.
    Dialling,
    /// This dial to it has failed. Told once.
    Failed(ConnId),
    /// It was opened, and ended like this before anyone had asked. Told once.
    Over(End),
    /// There is none, and nothing to tell.
    Nothing,
}

/// What a dial came to, from when it is known until someone has asked. Whoever
/// wanted the connection may be gone, and would never close it.
#[derive(Debug)]
struct Unasked<I> {
    /// The connection it opened, or the dial if it failed.
    id: ConnId,
    came: Came,
    since: I,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Came {
    Opened,
    Failed,
    /// It opened a connection that has ended since, not by this node.
    Over(End),
}

/// The connections and the dials of one transport.
#[derive(Debug)]
pub struct Table<I> {
    limits: Limits,
    /// The id given last.
    last: u64,
    open: BTreeMap<ConnId, Entry<I>>,
    /// The connections to each remote address, oldest first. No list is empty.
    at: HashMap<TransportAddr, Vec<ConnId>>,
    /// The dial that runs to each remote address.
    dials: HashMap<TransportAddr, ConnId>,
    /// What the last dial to each remote address came to, if nobody has asked
    /// yet. Mostly empty.
    unasked: HashMap<TransportAddr, Unasked<I>>,
    /// The connections this node has closed whose writer has not ended yet, each
    /// with what it has still to write.
    closing: BTreeMap<ConnId, Outbox>,
}

impl<I: Instant> Table<I> {
    /// A table with nothing in it, which lets nobody in until it has
    /// [limits](Self::set_limits). Peers choose the addresses it is searched
    /// by, so the order they are stored in is drawn from `E`.
    pub fn new<E: EntropySource>() -> Self {
        Self {
            limits: Limits::default(),
            last: 0,
            open: BTreeMap::new(),
            at: HashMap::with_hasher(KeyedHasher::new::<E>()),
            dials: HashMap::with_hasher(KeyedHasher::new::<E>()),
            unasked: HashMap::with_hasher(KeyedHasher::new::<E>()),
            closing: BTreeMap::new(),
        }
    }

    /// Set what holds from now on. Nobody is put out.
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// Whether a peer that dialled in from `ip` may join.
    ///
    /// A refusal says which limit it met, the one on all accepted connections
    /// first. A peer that would only take the place of its own last connection
    /// is refused as well: it cannot be told from a new one before it joins.
    pub fn may_accept(&self, ip: IpAddr) -> Result<(), Refused> {
        let Limits {
            inbound,
            per_source,
            ..
        } = self.limits;
        if self.inbound() >= inbound {
            return Err(Refused::Full { max: inbound });
        }
        let Some(max) = per_source else {
            return Ok(());
        };
        let open = self.open_from(ip);
        if open >= max {
            return Err(Refused::SourceFull { open, max });
        }
        Ok(())
    }

    /// The id for a connection that is about to join, or a dial about to start. A
    /// connection that a dial opened gets one of its own.
    pub fn next_id(&mut self) -> ConnId {
        self.last += 1;
        ConnId(self.last)
    }

    /// Enter connection `id`, just opened or accepted, which `key` names, at
    /// the time `now`. `from` is the address an accepted one came from, by which
    /// it is counted. One this end opened is kept only if someone
    /// [asks](Self::ask) about it or [sends](Self::send) on it in time.
    ///
    /// A key names one connection, so a peer that is back on the same addresses
    /// and ports before its last connection was seen to end takes its place. The
    /// one that had it is returned, and is no longer in the table.
    pub fn joined(
        &mut self,
        id: ConnId,
        key: PoolKey,
        from: Option<IpAddr>,
        now: I,
    ) -> Option<(ConnId, Closed<I>)> {
        let replaced = self
            .at
            .get(&key.remote)
            .and_then(|ids| ids.iter().copied().find(|id| self.open[id].key == key));
        let replaced = replaced.and_then(|old| Some((old, self.ended(old, End::Local)?)));
        self.at.entry(key.remote.clone()).or_default().push(id);
        if key.direction() == Direction::Outbound {
            self.leave(key.remote.clone(), id, Came::Opened, now);
        }
        let source = from.map(source_of);
        let entry = Entry {
            key,
            source,
            since: now,
            frames: 0,
            out: Outbox::default(),
        };
        self.open.insert(id, entry);
        replaced
    }

    /// The connection to use for `remote`: the one this end opened, else the
    /// accepted one that joined last, which is the one a peer that dialled in
    /// again is using.
    pub fn find(&self, remote: &TransportAddr) -> Option<ConnId> {
        let ids = self.at.get(remote)?;
        let dialled = |id: &&ConnId| self.open[*id].key.direction() == Direction::Outbound;
        ids.iter().find(dialled).or(ids.last()).copied()
    }

    /// Queue `frame` in `lane` for the writer of the connection to use for
    /// `remote`, and name that connection if its writer waits and has to be woken.
    ///
    /// The answer is final: a frame that was taken in is written unless its
    /// connection ends first, and one that was not is dropped here.
    pub fn send(
        &mut self,
        remote: &TransportAddr,
        lane: Lane,
        frame: Vec<u8>,
    ) -> Result<Option<ConnId>, Unsent> {
        let id = self.find(remote).ok_or(Unsent::NotConnected)?;
        self.claim(remote, id);
        let entry = self.open.get_mut(&id).ok_or(Unsent::NotConnected)?;
        Ok(entry.out.put(lane, frame)?.then_some(id))
    }

    /// What the writer of connection `id` does next, now that it has written the
    /// frame it was given last.
    ///
    /// The writer asks for each frame rather than being handed it, so that no
    /// more than the queues hold is ever on its way to it.
    pub fn next_frame(&mut self, id: ConnId) -> Next {
        if let Some(entry) = self.open.get_mut(&id) {
            return entry.out.take().map_or(Next::Wait, Next::Write);
        }
        let rest = self.closing.get_mut(&id).and_then(Outbox::take);
        rest.map_or(Next::Stop, Next::Write)
    }

    /// Take out the connection to use for `remote`, which this node closes, and
    /// say how long its writer may go on with what is queued. The caller wakes
    /// that writer, which may be waiting for a frame that never comes now.
    ///
    /// Its place and its address are free from now on. Until its writer has
    /// [ended](Self::drained) it is among the closing ones, where only a stop
    /// still finds it.
    pub fn begin_close(&mut self, remote: &TransportAddr) -> Option<(ConnId, Closed<I>, Duration)> {
        let id = self.find(remote)?;
        let mut closed = self.ended(id, End::Local)?;
        let out = core::mem::take(&mut closed.entry.out);
        closed.msg2 = out.msg2 >= Msg2::Queued;
        self.closing.insert(id, out);
        Some((id, closed, WRITER_DRAIN_TIMEOUT))
    }

    /// Note that the writer of connection `id`, which was closed, has ended:
    /// everything was written, a write failed, or its time was over.
    pub fn drained(&mut self, id: ConnId) {
        self.closing.remove(&id);
    }

    /// What the reader of connection `id` does first. `None` if the connection
    /// has left.
    pub fn first_read(&self, id: ConnId) -> Option<Read> {
        Some(self.open.get(&id)?.next_read(&self.limits.deadline))
    }

    /// Note that a whole frame was read from connection `id`: what its reader
    /// does once the node has taken it. `None` if the connection has left, and
    /// the frame is nobody's.
    pub fn frame(&mut self, id: ConnId) -> Option<Read> {
        let entry = self.open.get_mut(&id)?;
        entry.frames += 1;
        Some(entry.next_read(&self.limits.deadline))
    }

    /// Take out connection `id`, from which no frame came in the time that
    /// its last [`Read`] gave. `None` if it had left already.
    pub fn expired(&mut self, id: ConnId) -> Option<Closed<I>> {
        let first = self.open.get(&id)?.frames == 0;
        let limit = self.limits.deadline.for_read(first);
        self.ended(id, End::Silent { first, limit })
    }

    /// Take out connection `id`, which has ended as `end` says. `None` if it
    /// had left already, by a close or because another took its place.
    pub fn ended(&mut self, id: ConnId, end: End) -> Option<Closed<I>> {
        let entry = self.open.remove(&id)?;
        let ids = self.at.get_mut(&entry.key.remote)?;
        ids.retain(|&other| other != id);
        if ids.is_empty() {
            self.at.remove(&entry.key.remote);
        }
        // Whoever asks about one that is gone already is told why. If this node
        // ended it, nobody wants to know.
        let unasked = self.unasked.get_mut(&entry.key.remote);
        match unasked.filter(|unasked| unasked.id == id) {
            Some(unasked) if end != End::Local => unasked.came = Came::Over(end),
            Some(_) => drop(self.unasked.remove(&entry.key.remote)),
            None => {}
        }
        Some(Closed::new(entry, end))
    }

    /// Whether a dial to `remote` may start: there is no connection to it,
    /// whichever end opened that, and no dial.
    pub fn may_dial(&self, remote: &TransportAddr) -> bool {
        let dialled = self.dials.contains_key(remote) && !node_fault!(SecondDialStarts);
        self.find(remote).is_none() && !dialled
    }

    /// Enter dial `id` to `remote`, which has started. It is no connection, and
    /// counts as none. If the dial before it failed and nobody asked, that failure
    /// is forgotten, and that dial is returned.
    pub fn dialling(&mut self, id: ConnId, remote: TransportAddr) -> Option<ConnId> {
        let before = self.unasked.remove(&remote);
        self.dials.insert(remote, id);
        let failed = before.filter(|unasked| unasked.came == Came::Failed);
        failed.map(|unasked| unasked.id)
    }

    /// Note at the time `now` that someone wants a connection to `remote` again
    /// and no dial had to start. One that was opened and not asked about is theirs
    /// now, and they have as long to ask as if it had just been opened.
    pub fn wanted(&mut self, remote: &TransportAddr, now: I) {
        let unasked = self.unasked.get_mut(remote);
        if let Some(unasked) = unasked.filter(|unasked| unasked.came == Came::Opened) {
            unasked.since = now;
        }
    }

    /// Take out dial `id` to `remote`, which has ended. False if it had left
    /// already, with a stop, so that what it opened belongs to nobody. Otherwise
    /// that [joins](Self::joined) at once.
    pub fn dialled(&mut self, id: ConnId, remote: &TransportAddr) -> bool {
        let known = self.dials.get(remote) == Some(&id);
        if known {
            self.dials.remove(remote);
        }
        known
    }

    /// The same for a dial that has failed, at the time `now`. If it was still in,
    /// its failure is kept for whoever asks.
    pub fn failed(&mut self, id: ConnId, remote: &TransportAddr, now: I) -> bool {
        let known = self.dialled(id, remote);
        if known {
            self.leave(remote.clone(), id, Came::Failed, now);
        }
        known
    }

    /// The dial that runs to `remote`.
    pub fn dial(&self, remote: &TransportAddr) -> Option<ConnId> {
        self.dials.get(remote).copied()
    }

    /// Say how it stands with the connection to `remote`, to someone who wants it.
    /// What the last dial there came to is told with that: a connection it opened
    /// is theirs to close from now on, and a failure is forgotten.
    pub fn ask(&mut self, remote: &TransportAddr) -> Stands {
        if let Some(id) = self.find(remote) {
            self.claim(remote, id);
            return Stands::Open;
        }
        if self.dials.contains_key(remote) {
            return Stands::Dialling;
        }
        match self.unasked.remove(remote) {
            Some(Unasked {
                id,
                came: Came::Failed,
                ..
            }) => Stands::Failed(id),
            Some(Unasked {
                came: Came::Over(end),
                ..
            }) => Stands::Over(end),
            // One that is open was found above.
            Some(_) | None => Stands::Nothing,
        }
    }

    /// Keep what a dial to `remote` came to for whoever asks.
    fn leave(&mut self, remote: TransportAddr, id: ConnId, came: Came, since: I) {
        self.unasked.insert(remote, Unasked { id, came, since });
    }

    /// Someone uses connection `id` to `remote`.
    #[inline]
    fn claim(&mut self, remote: &TransportAddr, id: ConnId) {
        if !self.unasked.is_empty() && self.unasked.get(remote).is_some_and(|u| u.id == id) {
            self.unasked.remove(remote);
        }
    }

    /// Whether everything the dials came to has been asked about, so that nothing
    /// can be [overdue](Self::overdue).
    #[inline]
    pub fn all_asked(&self) -> bool {
        self.unasked.is_empty()
    }

    /// Take out what the dials came to that nobody has asked about in all the time
    /// there was for it, which at the time `now` is over: each connection opened,
    /// and the id alone where there is none any more, or never was.
    ///
    /// The host has no timer for this. It looks whenever it is called for
    /// something else.
    pub fn overdue(&mut self, now: I) -> Vec<(ConnId, Option<Closed<I>>)> {
        let limit = self.limits.unasked;
        let mut late = Vec::new();
        self.unasked.retain(|_, unasked| {
            let keep = now.saturating_duration_since(unasked.since) < limit;
            if !keep {
                late.push(unasked.id);
            }
            keep
        });
        let late = late.into_iter();
        late.map(|id| (id, self.ended(id, End::Local))).collect()
    }

    /// Take out every dial that runs, and forget those that failed.
    pub fn drain_dials(&mut self) -> Vec<(TransportAddr, ConnId)> {
        self.unasked
            .retain(|_, unasked| unasked.came == Came::Opened);
        self.dials.drain().collect()
    }

    /// Take out every closed connection whose writer has not ended.
    pub fn drain_closing(&mut self) -> Vec<ConnId> {
        core::mem::take(&mut self.closing).into_keys().collect()
    }

    /// Take out every open connection.
    pub fn drain(&mut self) -> Vec<(ConnId, Closed<I>)> {
        self.at.clear();
        self.unasked.clear();
        let end = End::Local;
        let all = core::mem::take(&mut self.open).into_iter();
        all.map(|(id, entry)| (id, Closed::new(entry, end)))
            .collect()
    }

    /// How many accepted connections there are.
    pub fn inbound(&self) -> usize {
        self.open
            .values()
            .filter(|entry| entry.key.direction() == Direction::Inbound)
            .count()
    }

    /// How many connections this end opened.
    pub fn outbound(&self) -> usize {
        self.open.len() - self.inbound()
    }

    /// How many accepted connections come from the source `ip` belongs to.
    pub fn open_from(&self, ip: IpAddr) -> usize {
        let source = Some(source_of(ip));
        self.open
            .values()
            .filter(|entry| entry.source == source)
            .count()
    }

    /// The names of the connections, oldest first.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn keys(&self) -> impl Iterator<Item = &PoolKey> {
        self.open.values().map(|entry| &entry.key)
    }

    /// How many connections there are.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn total(&self) -> usize {
        self.open.len()
    }

    /// Whether nobody has asked yet what the last dial to `remote` came to.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn unasked(&self, remote: &TransportAddr) -> bool {
        self.unasked.contains_key(remote)
    }

    /// How many more frames of `lane` the connection to use for `remote` takes.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn room(&self, remote: &TransportAddr, lane: Lane) -> Option<usize> {
        let out = &self.open[&self.find(remote)?].out;
        Some(match lane {
            Lane::Data => SEND_QUEUE_DEPTH - out.data.len(),
            Lane::Path => PATH_QUEUE_DEPTH - out.paths.len(),
        })
    }

    /// How many closed connections have a writer that has not ended.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn closing(&self) -> usize {
        self.closing.len()
    }

    /// Every id a host keeps something for, in order: those of the open
    /// connections, of the dials that run or whose failure nobody has asked about,
    /// and of the closed connections whose writer has not ended.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn ids(&self) -> [Vec<ConnId>; 3] {
        let results = self.unasked.values();
        let failed = results.filter(|unasked| unasked.came == Came::Failed);
        let mut dials: Vec<_> = self.dials.values().copied().collect();
        dials.extend(failed.map(|unasked| unasked.id));
        dials.sort_unstable();
        let open = self.open.keys().copied().collect();
        [open, dials, self.closing.keys().copied().collect()]
    }
}

#[cfg(test)]
#[path = "tests/table.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/script.rs"]
mod script_tests;
