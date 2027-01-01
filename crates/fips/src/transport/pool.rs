//! What a stream transport holds for its connections and its dials, beside the
//! table that decides about them, and the one lock around all of it.
//!
//! What is the same for each transport that uses it is done here, and nothing is
//! logged: a line names the transport it comes from by its target, so whoever
//! calls logs what it is told.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::{AbortHandle, JoinHandle};

use crate::identity::OsEntropy;
use crate::time::TimerInstant;
use crate::transport::framing::StreamError;
use crate::transport::stream::finished_connect;
use crate::transport::{ConnectionState, TransportError};
use fips_core::transport::stream::PoolKey;
use fips_core::transport::stream::table::{
    Closed, ConnId, End, Limits, Next, Read, Stands, Table, Unsent,
};
use fips_core::transport::{Lane, TransportAddr};

/// The tasks of one connection.
pub(crate) struct Connection {
    /// Wakes the writer when the table says that it waits. A wake-up that comes
    /// before the writer has begun to wait is kept for it.
    pub(crate) wake: Arc<Notify>,
    /// Writer task for this connection. Owns the write half of the split
    /// stream, so the only code that can ever await `write_all` is this task.
    pub(crate) send_task: JoinHandle<()>,
    /// Receive task for this connection.
    pub(crate) recv_task: JoinHandle<()>,
    /// The `mtu` of the connection as its transport reckons it. It bounds
    /// nothing outside a planted defect.
    #[allow(dead_code)]
    pub(crate) mtu: u16,
}

/// A connection that has left the pool, with the tasks it had, which
/// whoever took it out stops and then logs as closed.
pub(crate) struct Left {
    pub(crate) closed: Closed<TimerInstant>,
    pub(crate) conn: Connection,
}

impl Left {
    /// Stop both loops where they are.
    pub(crate) fn abort(&self) {
        self.conn.recv_task.abort();
        self.conn.send_task.abort();
    }
}

/// A connection that this node has closed, for whoever closed it to stop its
/// reader and log it. Its writer goes on without it.
pub(crate) struct Closing {
    pub(crate) closed: Closed<TimerInstant>,
    pub(crate) recv_task: JoinHandle<()>,
}

/// The writer of a closed connection, which still writes what was queued.
pub(crate) struct Draining {
    /// Stops the writer before its time is over.
    pub(crate) writer: AbortHandle,
    /// The task that waits for the writer. It ends when the writer has.
    pub(crate) wait: JoinHandle<()>,
}

/// A dial that runs, or has failed and nobody has asked yet.
enum Dial {
    /// The task that opens the connection. It reports what came of it as the
    /// last thing it does.
    Runs(JoinHandle<()>),
    Failed(TransportError),
}

/// Where a transport reports how many connections it holds.
pub(crate) trait PoolCounts: Send + Sync {
    /// It holds `inbound` accepted connections and `outbound` that it opened.
    /// Called whenever one has joined or left, with the pool's lock held.
    fn hold(&self, inbound: u64, outbound: u64);
}

/// The connections and the dials of one transport, behind one lock, so that no
/// two of them can disagree.
///
/// The lock is an ordinary one: whoever finds it taken blocks for the moment it
/// is held. It is never held across an `.await`, and a task started under it
/// must not hold anything that takes the lock when dropped before the task has
/// run, because a runtime that is shutting down drops a new task on the spot.
pub(crate) struct Pool(Mutex<Shared>);

impl Pool {
    /// An empty pool, which keeps the pool counts of `stats`.
    pub(crate) fn new(stats: Arc<dyn PoolCounts>) -> Self {
        Self(Mutex::new(Shared {
            table: Table::new::<OsEntropy>(),
            conns: BTreeMap::new(),
            dials: BTreeMap::new(),
            closing: BTreeMap::new(),
            stats,
        }))
    }

    /// Take the lock. A panic elsewhere while it was held does not close the
    /// transport to everyone else.
    pub(crate) fn lock(&self) -> MutexGuard<'_, Shared> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take the lock for something the node wants, after closing the connections
    /// a dial opened that nobody has asked about for too long. Each of those is
    /// given to `told`, for the log, with the lock free.
    ///
    /// No timer does that: a connection may stay open until the next call.
    pub(crate) fn tidied(&self, told: impl Fn(&Left)) -> MutexGuard<'_, Shared> {
        let mut shared = self.lock();
        // Every send comes by here, and has nothing to look at the clock for.
        if shared.table.all_asked() {
            return shared;
        }
        let overdue = shared.overdue();
        if overdue.is_empty() {
            return shared;
        }
        drop(shared);
        for left in overdue {
            left.abort();
            told(&left);
        }
        self.lock()
    }

    /// What takes connection `id` out when one of its loops ends without having
    /// said why, and then gives it to `told`, for the log.
    pub(crate) fn takes_out<F: Fn(&Left)>(&self, id: ConnId, told: F) -> TakesOut<'_, F> {
        TakesOut {
            pool: self,
            id,
            told,
        }
    }
}

/// Held by both loops of a connection: however one of them ends, by a failed
/// write, a panic or the end of its runtime, the connection leaves the pool and
/// the other loop stops. It does nothing for a connection that has left already,
/// which is so when the loop was stopped from outside or gave its own reason.
///
/// Without it a queue that nobody empties would go on taking frames. It takes
/// the pool's lock when dropped, so a loop makes it in its own body: see
/// [`Pool`].
pub(crate) struct TakesOut<'a, F: Fn(&Left)> {
    pool: &'a Pool,
    id: ConnId,
    told: F,
}

impl<F: Fn(&Left)> Drop for TakesOut<'_, F> {
    fn drop(&mut self) {
        let left = self.pool.lock().ended(self.id, End::Local);
        if let Some(left) = left {
            left.abort();
            (self.told)(&left);
        }
    }
}

/// How a connection ended whose read failed with `e`.
pub(crate) fn read_end(e: &StreamError) -> End {
    match e {
        StreamError::Io(io) => match io.kind() {
            std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted => End::RemoteClosed,
            _ => End::ReadError,
        },
        StreamError::Frame(_) => End::Framing,
    }
}

/// Wait for `writer`, whose connection `id` was closed, to write what was
/// queued, stop it if that takes longer than `within`, and take it off the pool
/// once it has ended.
///
/// `writer` ends by itself once the table has no more frames for it. It reaches
/// the end of its time only behind a peer that has stopped reading.
async fn wait_drained(pool: Arc<Pool>, id: ConnId, mut writer: JoinHandle<()>, within: Duration) {
    if tokio::time::timeout(within, &mut writer).await.is_err() {
        writer.abort();
        let _ = writer.await;
    }
    pool.lock().drained(id);
}

/// Stop the writers of connections closed before a stop, and return once each has
/// ended. All are aborted before any is awaited, so the wait is one for all of
/// them.
pub(crate) async fn stop_writers(closing: Vec<Draining>) {
    if node_fault!(DrainStopLeavesWriters) {
        return;
    }
    for draining in &closing {
        draining.writer.abort();
    }
    for draining in closing {
        let _ = draining.wait.await;
    }
}

/// What a [`Pool`]'s lock covers. A connection is in the table exactly while
/// its tasks are here, a closed one while its writer is, and a dial
/// while its task or its error is, under the id the table gave it.
pub(crate) struct Shared {
    table: Table<TimerInstant>,
    conns: BTreeMap<ConnId, Connection>,
    dials: BTreeMap<ConnId, Dial>,
    closing: BTreeMap<ConnId, Draining>,
    /// Told the table's two counts at each change. Nothing else sets them.
    stats: Arc<dyn PoolCounts>,
}

impl Shared {
    /// The rules, to ask. What changes them goes through the methods below,
    /// which keep the other half in step.
    pub(crate) fn table(&self) -> &Table<TimerInstant> {
        &self.table
    }

    /// Set what bounds the accepted connections.
    pub(crate) fn set_limits(&mut self, limits: Limits) {
        self.table.set_limits(limits);
    }

    /// Enter the connection `key` names and keep what `start` makes for its
    /// id. Returns the one whose place it took, which the caller stops. For
    /// `from`, see [`Table::joined`].
    ///
    /// `start` runs first. On a thread that is in no runtime it panics, and then
    /// nothing has joined.
    pub(crate) fn join(
        &mut self,
        key: PoolKey,
        from: Option<std::net::IpAddr>,
        start: impl FnOnce(ConnId) -> Connection,
    ) -> Option<Left> {
        let id = self.table.next_id();
        let conn = start(id);
        let replaced = self.table.joined(id, key, from, TimerInstant::now());
        self.conns.insert(id, conn);
        let Some((old, closed)) = replaced else {
            self.count();
            return None;
        };
        self.left(old, closed)
    }

    /// The connection to use for `remote`.
    #[cfg(test)]
    pub(crate) fn find(&self, remote: &TransportAddr) -> Option<&Connection> {
        self.conns.get(&self.table.find(remote)?)
    }

    /// Take out the connection to use for `remote`, which this node closes. `pool`
    /// is the one this is the inside of.
    ///
    /// Its writer is woken and ends once it has written what was queued. A task of
    /// its own waits for that writer, for no longer than the table says.
    pub(crate) fn begin_close(
        &mut self,
        pool: &Arc<Pool>,
        remote: &TransportAddr,
    ) -> Option<Closing> {
        let (id, closed, within) = self.table.begin_close(remote)?;
        self.count();
        let Connection {
            wake,
            send_task,
            recv_task,
            ..
        } = self.conns.remove(&id)?;
        wake.notify_one();
        let writer = send_task.abort_handle();
        if node_fault!(DrainAbortsAtOnce) {
            writer.abort();
        }
        let wait = tokio::spawn(wait_drained(pool.clone(), id, send_task, within));
        self.closing.insert(id, Draining { writer, wait });
        Some(Closing { closed, recv_task })
    }

    /// Queue `frame` for the connection to use for `remote`. See
    /// [`Table::send`]. If its writer waits, what wakes it is returned, for the
    /// caller to use once it has let go of the lock, which the writer needs next.
    pub(crate) fn send(
        &mut self,
        remote: &TransportAddr,
        lane: Lane,
        frame: Vec<u8>,
    ) -> Result<Option<Arc<Notify>>, Unsent> {
        let waits = self.table.send(remote, lane, frame)?;
        Ok(waits.and_then(|id| Some(self.conns.get(&id)?.wake.clone())))
    }

    /// What the writer of connection `id` does next. See [`Table::next_frame`].
    pub(crate) fn next_frame(&mut self, id: ConnId) -> Next {
        self.table.next_frame(id)
    }

    /// Note that the writer of closed connection `id` has ended.
    fn drained(&mut self, id: ConnId) {
        self.table.drained(id);
        self.closing.remove(&id);
    }

    /// Take out the writer of every closed connection that has not ended.
    pub(crate) fn drain_closing(&mut self) -> Vec<Draining> {
        let ids = self.table.drain_closing().into_iter();
        ids.filter_map(|id| self.closing.remove(&id)).collect()
    }

    /// Note that a whole frame was read from connection `id`. See
    /// [`Table::frame`].
    pub(crate) fn frame(&mut self, id: ConnId) -> Option<Read> {
        self.table.frame(id)
    }

    /// Take out connection `id`, which was silent for too long. `None` if it
    /// had left already.
    pub(crate) fn expired(&mut self, id: ConnId) -> Option<Left> {
        let closed = self.table.expired(id)?;
        self.left(id, closed)
    }

    /// Take out connection `id`, which has ended as `end` says. `None` if it
    /// had left already.
    pub(crate) fn ended(&mut self, id: ConnId, end: End) -> Option<Left> {
        let closed = self.table.ended(id, end)?;
        self.left(id, closed)
    }

    /// Take out every open connection.
    pub(crate) fn drain(&mut self) -> Vec<Left> {
        let all = self.table.drain().into_iter();
        all.filter_map(|(id, closed)| self.left(id, closed))
            .collect()
    }

    /// The other half of connection `id`, which the table has let go.
    fn left(&mut self, id: ConnId, closed: Closed<TimerInstant>) -> Option<Left> {
        self.count();
        let conn = self.conns.remove(&id)?;
        Some(Left { closed, conn })
    }

    /// Connection `id`, whatever its address stands for by now.
    pub(crate) fn conn(&self, id: ConnId) -> Option<&Connection> {
        self.conns.get(&id)
    }

    /// Start a dial to `remote`, unless the table says that none may. `start`
    /// makes the task for its id, and runs first, as in [`join`](Self::join).
    /// The failure of an earlier one that nobody asked about is forgotten.
    pub(crate) fn dial(
        &mut self,
        remote: &TransportAddr,
        start: impl FnOnce(ConnId) -> JoinHandle<()>,
    ) {
        self.lost(remote);
        if !self.table.may_dial(remote) {
            return self.table.wanted(remote, TimerInstant::now());
        }
        let id = self.table.next_id();
        let task = start(id);
        if let Some(failed) = self.table.dialling(id, remote.clone()) {
            self.dials.remove(&failed);
        }
        self.dials.insert(id, Dial::Runs(task));
    }

    /// Take out dial `id` to `remote`, which has opened a connection for the caller
    /// to [`join`](Self::join) now. False if the transport was stopped meanwhile:
    /// the connection is nobody's then.
    pub(crate) fn dialled(&mut self, id: ConnId, remote: &TransportAddr) -> bool {
        self.dials.remove(&id);
        self.table.dialled(id, remote)
    }

    /// Note that dial `id` to `remote` has failed, and keep the reason until
    /// someone asks.
    pub(crate) fn failed(&mut self, id: ConnId, remote: &TransportAddr, error: TransportError) {
        if self.table.failed(id, remote, TimerInstant::now()) {
            self.dials.insert(id, Dial::Failed(error));
        }
    }

    /// Note that the dial to `remote` has failed if its task ended without a word:
    /// it has panicked, or was dropped by a runtime that shut down, which may be
    /// before it ever ran.
    fn lost(&mut self, remote: &TransportAddr) {
        if let Some(id) = self.table.dial(remote)
            && let Some(Dial::Runs(task)) = self.dials.get_mut(&id)
            && let Some(Err(error)) = finished_connect(task)
        {
            self.failed(id, remote, error);
        }
    }

    /// How it stands with the connection to `remote`. See [`Table::ask`].
    pub(crate) fn ask(&mut self, remote: &TransportAddr) -> ConnectionState {
        self.lost(remote);
        match self.table.ask(remote) {
            Stands::Open => ConnectionState::Connected,
            Stands::Dialling => ConnectionState::Connecting,
            Stands::Failed(id) => match self.dials.remove(&id) {
                Some(Dial::Failed(error)) => ConnectionState::Failed(error.to_string()),
                _ => ConnectionState::None,
            },
            Stands::Over(end) => ConnectionState::Failed(format!(
                "connection closed before it was used: {}",
                end.reason()
            )),
            Stands::Nothing => ConnectionState::None,
        }
    }

    /// Take out what the dials came to that nobody asked about in time, and return
    /// the connections among it. See [`Table::overdue`].
    fn overdue(&mut self) -> Vec<Left> {
        let late = self.table.overdue(TimerInstant::now()).into_iter();
        late.filter_map(|(id, closed)| {
            self.dials.remove(&id);
            self.left(id, closed?)
        })
        .collect()
    }

    /// Take out every dial that runs, with the address it is to, and forget those
    /// that failed.
    pub(crate) fn drain_dials(&mut self) -> Vec<(TransportAddr, JoinHandle<()>)> {
        let mut dials = std::mem::take(&mut self.dials);
        let running = self.table.drain_dials().into_iter();
        running
            .filter_map(|(remote, id)| match dials.remove(&id)? {
                Dial::Runs(task) => Some((remote, task)),
                Dial::Failed(_) => None,
            })
            .collect()
    }

    /// Check that there is something here, tasks or an error, for exactly what the
    /// table holds. What is kept beyond that is never looked at again, and stays
    /// until the next stop.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn assert_in_step(&self) {
        let here = [
            self.conns.keys().copied().collect(),
            self.dials.keys().copied().collect(),
            self.closing.keys().copied().collect::<Vec<_>>(),
        ];
        assert_eq!(
            here,
            self.table.ids(),
            "defect: (connections, dials, closed connections) kept here, and in the table"
        );
    }

    fn count(&self) {
        let (inbound, outbound) = (self.table.inbound(), self.table.outbound());
        self.stats.hold(inbound as u64, outbound as u64);
    }
}
