//! Interface presence state for interface-bound transports.
//!
//! A transport bound to a network interface is a long-lived object that is
//! *sometimes bound*. The interface it names may not exist when the daemon
//! starts, may appear minutes later, may vanish and return mid-operation, and
//! may never appear at all. This module holds the state that makes that
//! observable. The rules by which a transport binds again are in
//! `fips_core::transport::presence`.
//!
//! ```text
//! Absent ──attach──> Binding ──ok──> Present
//!   ^                   │              │
//!   └──── fail/backoff ─┘              │
//!   └──────────── detach ──────────────┘
//! ```
//!
//! Two invariants do the work:
//!
//! - **The transport object survives detach.** Config, `TransportId`,
//!   statistics, and the neighbor buffer persist; only the file descriptor and
//!   its loops go. A transport is never destroyed because its interface went
//!   away.
//! - **Start-time absence and runtime detach are the same transition.** A node
//!   that boots before wifi and a node whose wifi reloads at 03:00 take one
//!   code path.
//!
//! Presence tracks `IFF_UP` — the interface exists and the operator has
//! enabled it — and deliberately not `IFF_RUNNING`: binding needs no carrier,
//! and a socket outlives a carrier flap. Carrier is reported alongside it
//! rather than steering it. See
//! the ethernet transport's `interface_present` for why.

use fips_core::transport::presence::Presence;
use portable_atomic::AtomicU64;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

/// Read a lock, ignoring poisoning.
///
/// Every value guarded in this module is plain data — an `Instant`, an
/// `Option<[u8; 6]>` — that a panic mid-write cannot leave logically
/// inconsistent, so poisoning carries no information worth propagating.
/// Treating it as a failure is what would hurt: the callers here are on the
/// presence path, and "assume the worst" there means a transport that reports
/// itself bound while every send fails, or a binder that tears down and
/// rebinds every second forever. A stuck state is a worse outcome than
/// reading a byte written by a thread that later panicked.
fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

/// Write a lock, ignoring poisoning. See [`read`].
fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

/// The phase a stored byte stands for.
fn phase_of(v: u8) -> Presence {
    match v {
        1 => Presence::Binding,
        2 => Presence::Present,
        _ => Presence::Absent,
    }
}

/// The byte `phase` is stored as.
fn byte_of(phase: Presence) -> u8 {
    match phase {
        Presence::Absent => 0,
        Presence::Binding => 1,
        Presence::Present => 2,
    }
}

/// Shared, lock-light presence state.
///
/// Written by the transport's binder task, read by `send`, by the control
/// plane, and by tests. Held behind an `Arc` so the binder task can outlive
/// any particular borrow of the transport.
#[derive(Debug)]
pub struct PresenceState {
    phase: AtomicU8,
    /// Successful binds since the transport was created. `1` after a clean
    /// start; every increment past that is a rebind.
    binds: AtomicU64,
    /// Failed bind attempts since the last successful bind. Reset on bind.
    attempts: AtomicU32,
    /// When the current phase was entered.
    since: RwLock<Instant>,
    /// MAC observed at the last successful bind. A name reappearing with a
    /// different MAC is different hardware, not the same device returning.
    last_mac: RwLock<Option<[u8; 6]>>,
}

impl Default for PresenceState {
    fn default() -> Self {
        Self::new()
    }
}

impl PresenceState {
    /// A fresh tracker in [`Presence::Absent`].
    pub fn new() -> Self {
        Self {
            phase: AtomicU8::new(byte_of(Presence::Absent)),
            binds: AtomicU64::new(0),
            attempts: AtomicU32::new(0),
            since: RwLock::new(Instant::now()),
            last_mac: RwLock::new(None),
        }
    }

    /// Current phase.
    pub fn presence(&self) -> Presence {
        phase_of(self.phase.load(Ordering::Acquire))
    }

    /// Whether the transport currently holds a bound socket.
    pub fn is_present(&self) -> bool {
        self.presence() == Presence::Present
    }

    /// How long the current presence *episode* has been held.
    ///
    /// Episode, not phase: `Binding` is part of the absence episode until it
    /// succeeds. An interface that has been gone for a week while a bind is
    /// retried and refused every second must report a week, not one second —
    /// otherwise the ten seconds an absence may last before it is an error is never reached and the
    /// operator-facing `since_secs` reads as a healthy young absence forever.
    pub fn since(&self) -> Duration {
        read(&self.since).elapsed()
    }

    /// Restart the episode clock, for a transport that is about to start.
    ///
    /// `new()` stamps the clock at construction, but construction and
    /// `start_async` need not be adjacent — config load and supervisor staging
    /// sit between them. Left alone, a transport staged for longer than
    /// the ten seconds an absence may last before it is an error logs the sustained-absence error on its very
    /// first binder tick, having given the interface no bring-up window at
    /// all. The window is supposed to absorb exactly that race.
    pub fn mark_starting(&self) {
        *write(&self.since) = Instant::now();
    }

    /// Test-only: age the episode clock, so deadline behaviour can be tested
    /// without sleeping through it.
    ///
    /// The deadline is ten seconds. A test that waited it out would
    /// be ten seconds of nothing, which is how deadline logic ends up
    /// untested.
    #[cfg(test)]
    pub(crate) fn backdate_for_test(&self, by: Duration) {
        let mut since = write(&self.since);
        *since = since.checked_sub(by).unwrap_or_else(|| {
            panic!(
                "cannot backdate the presence stamp by {by:?}: the monotonic clock does not \
                 reach back that far (on Windows it starts at boot)"
            )
        });
    }

    /// Successful binds since creation (`1` after a clean start).
    pub fn binds(&self) -> u64 {
        self.binds.load(Ordering::Relaxed)
    }

    /// Failed bind attempts since the last successful bind.
    pub fn attempts(&self) -> u32 {
        self.attempts.load(Ordering::Relaxed)
    }

    /// MAC observed at the last successful bind, if any.
    pub fn last_mac(&self) -> Option<[u8; 6]> {
        *read(&self.last_mac)
    }

    /// Move to `phase`, returning `true` if this was an actual edge.
    ///
    /// Edge-vs-level is what the logging policy keys on: logged once on
    /// entering absence and once on recovery, never per retry attempt.
    ///
    /// The episode clock ([`Self::since`]) restarts only when *boundness*
    /// changes — Present↔not-Present. A failed bind walks
    /// `Absent → Binding → Absent`, and resetting the clock on those would
    /// hide a permanent absence behind a timer that never gets past one
    /// second.
    pub fn transition(&self, phase: Presence) -> bool {
        let prev = phase_of(self.phase.swap(byte_of(phase), Ordering::AcqRel));
        if prev == phase {
            return false;
        }
        if (prev == Presence::Present) != (phase == Presence::Present) {
            *write(&self.since) = Instant::now();
        }
        true
    }

    /// Record a successful bind at `mac`.
    ///
    /// Returns `true` when the interface came back as *different hardware* —
    /// the name reappeared with a MAC other than the one last bound. The
    /// caller drops cached neighbor state rather than silently resuming onto
    /// a different adapter.
    pub fn record_bind(&self, mac: [u8; 6]) -> bool {
        let changed = match *read(&self.last_mac) {
            Some(prev) => prev != mac,
            None => false,
        };
        *write(&self.last_mac) = Some(mac);
        self.binds.fetch_add(1, Ordering::Relaxed);
        self.attempts.store(0, Ordering::Relaxed);
        self.transition(Presence::Present);
        changed
    }

    /// Record a failed bind attempt, returning the new attempt count.
    pub fn record_attempt(&self) -> u32 {
        self.attempts.fetch_add(1, Ordering::Relaxed) + 1
    }
}

#[cfg(test)]
#[path = "tests/presence.rs"]
mod tests;
