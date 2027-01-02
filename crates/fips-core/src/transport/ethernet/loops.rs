//! When to send a beacon, how long to wait after a read that failed, and when a
//! socket is given up.
//!
//! A binding has a loop that reads and one that sends beacons, and each keeps one
//! of these. A loop that gives its socket up ends, and that is how whoever made
//! the binding learns that the socket is dead and binds again.

use crate::time::{Duration, Instant, deadline};

/// Failed reads in a row after which a socket is given up.
///
/// A socket that errors repeatedly is a socket to rebind, not one to keep
/// reading.
const READ_FAILURES: u32 = 5;

/// Failed beacons in a row after which a socket is given up.
const BEACON_FAILURES: u32 = 3;

/// The wait after a failed read, for each failure in a row so far. Without one, a
/// dead descriptor would keep the loop spinning.
const READ_PAUSE: Duration = Duration::from_millis(100);

/// The reads of one binding, or of a thread that a host has do them.
#[derive(Debug, Default)]
pub struct Reads {
    /// Failures since the last read that gave a frame.
    failed: u32,
}

/// What to do about a read that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadFailed {
    /// How many have failed in a row, this one included.
    pub errors: u32,
    /// How long to wait before the next read, or `None` to give the socket up.
    pub wait: Option<Duration>,
}

impl Reads {
    /// A read gave a frame.
    #[inline]
    pub fn came(&mut self) {
        self.failed = 0;
    }

    /// A read failed.
    pub fn failed(&mut self) -> ReadFailed {
        self.failed += 1;
        ReadFailed {
            errors: self.failed,
            wait: (self.failed < READ_FAILURES).then(|| READ_PAUSE * self.failed),
        }
    }
}

/// The beacons of one binding: one at once, and then one at each interval.
#[derive(Debug)]
pub struct Beacons<I> {
    every: Duration,
    /// When the next one is due, or `None` before the first.
    due: Option<I>,
    /// Failures since the last one that went out, without the first beacon.
    failed: u32,
}

/// What to do about a beacon that could not be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeaconFailed {
    /// It was the first of the binding, which counts neither as a send error nor
    /// toward giving the socket up.
    First,
    /// It was a later one.
    Later {
        /// How many have failed in a row, this one included.
        errors: u32,
        /// Whether to give the socket up.
        give_up: bool,
    },
}

impl<I: Instant> Beacons<I> {
    /// The beacons of a binding just made, sent at this interval.
    pub fn new(every: Duration) -> Self {
        Self {
            every,
            due: None,
            failed: 0,
        }
    }

    /// When to send the next beacon, or `None` to send the first one now.
    pub fn due(&self) -> Option<I> {
        self.due
    }

    /// A beacon went out, and it is `now`. Returns how many failed in a row just
    /// before it, if any did.
    pub fn sent(&mut self, now: I) -> Option<u32> {
        self.next(now);
        let failed = core::mem::take(&mut self.failed);
        (failed > 0).then_some(failed)
    }

    /// A beacon could not be sent, and it is `now`.
    pub fn failed(&mut self, now: I) -> BeaconFailed {
        if self.next(now) {
            return BeaconFailed::First;
        }
        self.failed += 1;
        BeaconFailed::Later {
            errors: self.failed,
            give_up: self.failed >= BEACON_FAILURES,
        }
    }

    /// Set when the next beacon is due, and return whether the last one was the
    /// first.
    ///
    /// The interval is counted from the end of the first and then from each time
    /// one was due, not from when it went out, so that a late one does not put off
    /// those after it.
    fn next(&mut self, now: I) -> bool {
        let first = self.due.is_none();
        self.due = Some(deadline(self.due.unwrap_or(now), self.every));
        first
    }
}

#[cfg(test)]
#[path = "tests/loops.rs"]
mod tests;
