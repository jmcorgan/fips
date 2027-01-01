//! The crypto worker pools, and the channels their workers answer the
//! receive loop on.
//!
//! The start of the pools, their liveness sweep and the lines both log are
//! in `../lifecycle/workers.rs`. The pools run on Unix only; elsewhere this
//! holds nothing but the receiver of reports no worker sends, and hands the
//! receive loop, which reads both channels on every platform, idle ones.

use tokio::sync::mpsc;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

use super::{Kept, or_idle};
#[cfg(unix)]
use crate::node::decrypt_worker::{DecryptWorkerEvent, DecryptWorkerPool};
#[cfg(unix)]
use crate::node::encrypt_worker::EncryptWorkerPool;
use crate::node::handlers::path::SendReport;

/// How many reports of unreachable sends can wait for the receive loop.
#[cfg(unix)]
const REPORTS: usize = 64;

/// The crypto worker pools the node hands frames to, and the receivers of
/// what their workers send back.
///
/// A sent or received frame reads its pool here, so [`Self::encrypt`],
/// [`Self::decrypt`] and [`Self::events_tx`] lend what is held, and the one
/// clone a frame needs is made where it is dispatched.
#[cfg_attr(not(unix), derive(Default))]
pub(in crate::node) struct Pools {
    /// Off-task FMP-encrypt + UDP-send worker pool. Unix-only —
    /// the worker issues direct sendmmsg(2) / sendmsg+UDP_GSO calls
    /// on raw fds via `AsRawFd`. None on Windows or when no worker
    /// thread could be started.
    #[cfg(unix)]
    encrypt: Option<EncryptWorkerPool>,

    /// Off-task FMP decrypt worker pool — receiver-side mirror of
    /// `encrypt`. Workers are shards: each owns its session
    /// state directly in a thread-local `HashMap` (no `RwLock`,
    /// no `Mutex` per packet). Hash-by-cache-key dispatch.
    /// None on Windows, with `FIPS_DECRYPT_WORKERS=0`, or when no worker
    /// thread could be started.
    #[cfg(unix)]
    decrypt: Option<DecryptWorkerPool>,

    /// Decrypt worker fallback channel: workers bounce
    /// authenticated-FMP-plaintext back here for the rx_loop to
    /// finish the per-peer side-effects (stats, MMP, ECN
    /// propagation, dispatch_link_message). `Option` so the receive
    /// end can be `take()`-en by the rx_loop arm, which drops it when the
    /// loop returns; [`Self::build_decrypt`] makes a new channel when it
    /// is gone, so a node started again has one.
    #[cfg(unix)]
    events_rx: Option<UnboundedReceiver<DecryptWorkerEvent>>,
    /// The sender each decrypt job carries a clone of. It is kept for the
    /// jobs to come, so the channel stays open while no job is on a worker.
    #[cfg(unix)]
    events_tx: UnboundedSender<DecryptWorkerEvent>,

    /// The encrypt workers' reports of sends to unreachable addresses,
    /// until the event loop takes the receiver. Each worker holds a sender.
    reports: Option<mpsc::Receiver<SendReport>>,

    /// Pools a test has built for start-up to install in place of spawning
    /// its own.
    #[cfg(all(test, unix))]
    staged: StagedPools,
}

/// Crypto worker pools a test hands to start-up, each taken by the first
/// start of its pool's child.
#[cfg(all(test, unix))]
#[derive(Default)]
pub(in crate::node) struct StagedPools {
    pub encrypt: Option<EncryptWorkerPool>,
    pub decrypt: Option<DecryptWorkerPool>,
    /// Makes the next start run no decrypt workers, as
    /// `FIPS_DECRYPT_WORKERS=0` does, without a change to the environment
    /// every test shares.
    pub no_decrypt: bool,
}

/// What a decrypt worker sends back. Off Unix there is no such worker, and the
/// receive loop, whose select has the arm on every platform, reads a channel
/// of nothing.
#[cfg(unix)]
type Event = DecryptWorkerEvent;
#[cfg(not(unix))]
type Event = ();

/// What [`Pools::take`] hands the receive loop, each receiver idle where there
/// is none.
pub(in crate::node) struct Taken {
    /// The encrypt workers' reports of sends to unreachable addresses; idle
    /// when no start has spawned an encrypt pool since the last take.
    pub(in crate::node) reports: Kept<SendReport>,
    /// What the decrypt workers return.
    pub(in crate::node) events: (UnboundedReceiver<Event>, Option<UnboundedSender<Event>>),
}

#[cfg(unix)]
impl Default for Pools {
    /// No pool, and an open channel for what the decrypt workers will return.
    fn default() -> Self {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        Self {
            encrypt: None,
            decrypt: None,
            events_rx: Some(events_rx),
            events_tx,
            reports: None,
            #[cfg(test)]
            staged: StagedPools::default(),
        }
    }
}

impl Pools {
    /// Take what the workers send back, for a receive loop.
    pub(in crate::node) fn take(&mut self) -> Taken {
        #[cfg(unix)]
        let events = self.events_rx.take();
        #[cfg(not(unix))]
        let events = None;
        Taken {
            reports: or_idle(self.reports.take(), || mpsc::channel(1)),
            events: or_idle(events, mpsc::unbounded_channel),
        }
    }

    /// Hold `rx` as the receiver of the reports, for a test that keeps the
    /// sender.
    #[cfg(test)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(in crate::node) fn stage_reports(&mut self, rx: mpsc::Receiver<SendReport>) {
        self.reports = Some(rx);
    }
}

#[cfg(unix)]
impl Pools {
    /// The encrypt pool, while one is installed.
    pub(in crate::node) fn encrypt(&self) -> Option<&EncryptWorkerPool> {
        self.encrypt.as_ref()
    }

    /// The decrypt pool, while one is installed.
    pub(in crate::node) fn decrypt(&self) -> Option<&DecryptWorkerPool> {
        self.decrypt.as_ref()
    }

    /// Where a decrypt job's worker sends what came of it.
    pub(in crate::node) fn events_tx(&self) -> &UnboundedSender<DecryptWorkerEvent> {
        &self.events_tx
    }

    /// Take the receiver of what the decrypt workers return, for a test that
    /// reads it in place of a receive loop.
    #[cfg(test)]
    pub(in crate::node) fn take_events(&mut self) -> Option<UnboundedReceiver<DecryptWorkerEvent>> {
        self.events_rx.take()
    }

    /// Install `pool` as the encrypt pool in place of the one held, or none.
    pub(in crate::node) fn set_encrypt(&mut self, pool: Option<EncryptWorkerPool>) {
        self.encrypt = pool;
    }

    /// Install `pool` as the decrypt pool in place of the one held, or none.
    pub(in crate::node) fn set_decrypt(&mut self, pool: Option<DecryptWorkerPool>) {
        self.decrypt = pool;
    }

    /// Spawn an encrypt pool of `n` workers and hold the receiver of their
    /// reports. The pool is the caller's to install.
    ///
    /// Under test a staged pool is returned instead, and then no reports
    /// channel is made: its workers have no sender for one.
    pub(in crate::node) fn build_encrypt(&mut self, n: usize) -> EncryptWorkerPool {
        #[cfg(test)]
        if let Some(pool) = self.staged.encrypt.take() {
            return pool;
        }
        // The workers report each send they give up on as unreachable; the
        // event loop takes the receiver and tells the links' path machines.
        let (report, reports) = mpsc::channel(REPORTS);
        self.reports = Some(reports);
        EncryptWorkerPool::spawn_reporting(n, report)
    }

    /// Spawn a decrypt pool of `n` workers, or under test return a staged
    /// one. The pool is the caller's to install.
    ///
    /// The channel the workers answer on is made with the node, and a receive
    /// loop takes its receiver for good. A node started again after a loop has
    /// run gets a new channel here, or its loop would hear nothing from the
    /// workers. Each job carries its own sender, so a job left over from the
    /// earlier run answers on the old channel, never into the new loop.
    pub(in crate::node) fn build_decrypt(&mut self, n: usize) -> DecryptWorkerPool {
        if self.events_rx.is_none() {
            let (events_tx, events_rx) = mpsc::unbounded_channel();
            self.events_tx = events_tx;
            self.events_rx = Some(events_rx);
        }
        #[cfg(test)]
        if let Some(pool) = self.staged.decrypt.take() {
            return pool;
        }
        DecryptWorkerPool::spawn(n)
    }

    /// The pools the next start installs in place of spawning its own.
    #[cfg(test)]
    pub(in crate::node) fn staged(&mut self) -> &mut StagedPools {
        &mut self.staged
    }

    /// The receiver of what the decrypt workers return, left where it is.
    /// `None` once it is taken.
    #[cfg(test)]
    pub(in crate::node) fn events_mut(
        &mut self,
    ) -> Option<&mut UnboundedReceiver<DecryptWorkerEvent>> {
        self.events_rx.as_mut()
    }

    /// Put back the receiver a test took to read what the workers returned.
    #[cfg(test)]
    pub(in crate::node) fn return_events(&mut self, rx: UnboundedReceiver<DecryptWorkerEvent>) {
        self.events_rx = Some(rx);
    }
}

#[cfg(all(test, unix))]
#[path = "tests/pools.rs"]
mod tests;
