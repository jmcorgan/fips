//! Distinct-link quorum for `PathBroken` signals.
//!
//! A `PathBroken` carries no end-to-end authentication, so one report is not
//! enough evidence to discard coordinates a lookup verified. This module
//! counts, per destination, the distinct links that delivered a report naming
//! it within a window, and says what becomes of the coordinates at each.
//!
//! The vote is keyed on the authenticated link peer the datagram arrived over,
//! not on the reporter the body names: the reporter is plaintext the sender
//! chooses, so a sender on one link could invent as many reporters as the
//! quorum needs. Every datagram from one neighbour, whether its own or relayed
//! through it, arrives over the same link and is one vote.
//!
//! Sans-IO: the caller passes the time in, as an instant of its monotonic
//! clock, and nothing here logs or counts.

use alloc::collections::BTreeMap;
use core::time::Duration;

use crate::identity::NodeAddr;
use crate::time::Instant;
use alloc::vec::Vec;

/// Distinct links that must deliver a report naming a destination within
/// [`QUORUM_WINDOW_MS`] before its verified coordinates are demoted.
///
/// Two is the smallest value that one neighbour cannot reach alone, whether it
/// forges the reports or relays a reflection. No measurement has counted how
/// many links a genuine failure's reports arrive over; a larger value only
/// keeps a genuinely stale verified entry verified for longer, while the
/// lookup every report starts replaces it anyway.
///
/// A node whose reports all arrive over one link, such as a leaf with a
/// single peer, never reaches this. A stale verified entry there lasts until
/// a lookup that a report started answers and replaces it, or at most until
/// its verification ages out after `cache::VERIFIED_TTL_MS`; from
/// then on it no longer refuses a hint, and the next report removes it.
pub const QUORUM_LINKS: usize = 2;

/// Window within which distinct links count toward one quorum, in
/// milliseconds.
///
/// The sum of the default lookup attempt schedule (1 + 2 + 4 + 8 s), so the
/// reports that arrive during one re-validation cycle count together. An
/// anchor, not a measurement.
pub const QUORUM_WINDOW_MS: u64 = 15_000;

/// What becomes of the coordinates a node has cached for a destination when a
/// report says that the path to it is broken. The node looks the destination
/// up again in every case, and an answer replaces the value whatever it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "the caller changes the cached coordinates as this says"]
pub enum Broken {
    /// They go. No lookup vouches for them, and any warm may replace a hint
    /// anyway.
    Forget,
    /// They stay, as a hint a warm may replace: enough links have reported.
    Demote,
    /// They stay verified: only `distinct` links have reported, this one
    /// counted.
    Keep { distinct: usize },
}

/// Distinct links seen per destination, each with the instant it was first
/// seen inside the current window.
#[derive(Debug)]
pub struct LinkQuorum<I> {
    seen: BTreeMap<NodeAddr, Vec<(NodeAddr, I)>>,
    /// When the sweep last ran; `None` until it first runs.
    last_sweep: Option<I>,
}

/// An empty quorum tracker, as `LinkQuorum::new`.
impl<I: Instant> Default for LinkQuorum<I> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I: Instant> LinkQuorum<I> {
    /// An empty quorum tracker.
    pub fn new() -> Self {
        Self {
            seen: BTreeMap::new(),
            last_sweep: None,
        }
    }

    /// Decide what a report about `dest`, which arrived over the link to
    /// `link_peer` at `now`, does to the cached coordinates of `dest`.
    /// `verified` is whether a lookup verified them and that still counts.
    ///
    /// The report is unauthenticated, so it may not take away on its own what
    /// a lookup verified. Only verified coordinates have anything to protect,
    /// so only a report against them is remembered, which also bounds this by
    /// the destinations the node has looked up. The report that completes a
    /// quorum clears the destination's record: the next quorum starts from
    /// nothing.
    ///
    /// A link already counted for `dest` inside the window does not count
    /// again, and its first-seen time is not refreshed, so one neighbour
    /// repeating itself can neither reach the quorum nor keep a record alive.
    pub fn broken(
        &mut self,
        dest: NodeAddr,
        link_peer: NodeAddr,
        verified: bool,
        now: I,
    ) -> Broken {
        if !verified {
            return Broken::Forget;
        }
        self.sweep(now);
        let seen = self.seen.entry(dest).or_default();
        seen.retain(|&(_, at)| live(at, now));
        if !seen.iter().any(|&(l, _)| l == link_peer) {
            seen.push((link_peer, now));
        }
        let distinct = seen.len();
        if distinct >= QUORUM_LINKS {
            self.seen.remove(&dest);
            Broken::Demote
        } else {
            Broken::Keep { distinct }
        }
    }

    /// Forget every report about `dest`.
    ///
    /// Called when a lookup verifies `dest` again: reports about the path the
    /// fresh value replaced are not evidence against it.
    pub fn clear(&mut self, dest: &NodeAddr) {
        self.seen.remove(dest);
    }

    /// Number of destinations with a record.
    #[cfg(test)]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Drop destinations with no live link, at most once per window, so
    /// the map holds only destinations reported within the last window or so.
    fn sweep(&mut self, now: I) {
        if let Some(last) = self.last_sweep
            && now.saturating_duration_since(last) < Duration::from_millis(QUORUM_WINDOW_MS)
        {
            return;
        }
        self.last_sweep = Some(now);
        self.seen.retain(|_, seen| {
            seen.retain(|&(_, at)| live(at, now));
            !seen.is_empty()
        });
    }
}

/// Whether a report first seen at `at` still counts at `now`.
fn live<I: Instant>(at: I, now: I) -> bool {
    now.saturating_duration_since(at) <= Duration::from_millis(QUORUM_WINDOW_MS)
}
