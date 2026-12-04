//! Cache entry with TTL and LRU tracking.
//!
//! An entry holds instants of the host's monotonic clock, which the caller
//! passes in; durations (the TTL, ages) are milliseconds.

use core::time::Duration;

use crate::proto::stp::TreeCoordinate;
use crate::time::{Instant, deadline, millis};

/// How long a verification outranks a hint, in milliseconds.
///
/// Deliberately independent of the entry's own TTL. An entry carrying live
/// traffic is refreshed on every use and so never expires, and if verification
/// rode that same clock a once-verified entry would outrank every hint forever
/// — including the hints that would carry a destination's genuine move. This
/// clock is never refreshed: verification ages out on its own, and the entry
/// stays usable afterwards, it just stops winning.
pub const VERIFIED_TTL_MS: u64 = 300_000;

/// Where a cached coordinate came from, which is what decides whether it may
/// be overwritten.
///
/// The distinction is the whole of the defence: `Verified` values arrive with
/// a proof this node checked, `Hint` values are copied off a passing packet
/// and are attacker-supplied in the general case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoordSource {
    /// Established by a lookup whose response proof this node verified.
    Verified,
    /// Copied from a packet in transit. Unauthenticated.
    Hint,
}

/// A cached coordinate entry, holding instants of type `I`.
#[derive(Clone, Debug)]
pub struct CacheEntry<I> {
    /// The cached coordinates.
    coords: TreeCoordinate,
    /// When this entry was created.
    created_at: I,
    /// When this entry was last used.
    last_used: I,
    /// When this entry expires.
    expires_at: I,
    /// Path MTU discovered during lookup (if available).
    ///
    /// Set from the `LookupResponse.path_mtu` field when a discovery
    /// response is cached. `None` when populated from SessionSetup or
    /// other sources that don't carry path MTU information.
    path_mtu: Option<u16>,
    /// Where the current coordinates came from.
    source: CoordSource,
    /// Until when a `Verified` source outranks a hint.
    ///
    /// `None` for a hint. Never extended by `refresh` or `touch`; see
    /// [`VERIFIED_TTL_MS`].
    verified_until: Option<I>,
}

impl<I: Instant> CacheEntry<I> {
    /// Create a new cache entry, carrying a hint.
    ///
    /// Hint is the safe default: a caller that means to confer trust has to say
    /// so with [`CacheEntry::new_verified`], rather than trust being what you
    /// get by reaching for the obvious constructor.
    pub(crate) fn new(coords: TreeCoordinate, now: I, ttl_ms: u64) -> Self {
        Self {
            coords,
            created_at: now,
            last_used: now,
            expires_at: deadline(now, Duration::from_millis(ttl_ms)),
            path_mtu: None,
            source: CoordSource::Hint,
            verified_until: None,
        }
    }

    /// Create a new cache entry from a verified lookup.
    pub(crate) fn new_verified(coords: TreeCoordinate, now: I, ttl_ms: u64) -> Self {
        let mut entry = Self::new(coords, now, ttl_ms);
        entry.mark_verified(now);
        entry
    }

    /// Where the current coordinates came from.
    pub fn source(&self) -> CoordSource {
        self.source
    }

    /// Whether this entry's verification still outranks a hint at this time.
    ///
    /// A `Verified` entry whose `verified_until` has passed answers `false`:
    /// the coordinates remain usable, they just no longer refuse an update.
    pub fn is_verified(&self, now: I) -> bool {
        self.source == CoordSource::Verified
            && self.verified_until.is_some_and(|until| now <= until)
    }

    /// Until when a verified source outranks a hint (`None` for a hint).
    pub fn verified_until(&self) -> Option<I> {
        self.verified_until
    }

    /// Mark the current coordinates as verified, starting the verification
    /// clock at `now`.
    pub(crate) fn mark_verified(&mut self, now: I) {
        self.source = CoordSource::Verified;
        self.verified_until = Some(deadline(now, Duration::from_millis(VERIFIED_TTL_MS)));
    }

    /// Mark the current coordinates as an unauthenticated hint.
    pub(crate) fn mark_hint(&mut self) {
        self.source = CoordSource::Hint;
        self.verified_until = None;
    }

    /// Get the cached coordinates.
    pub fn coords(&self) -> &TreeCoordinate {
        &self.coords
    }

    /// Get the creation timestamp.
    pub fn created_at(&self) -> I {
        self.created_at
    }

    /// Get the last used timestamp.
    pub fn last_used(&self) -> I {
        self.last_used
    }

    /// Get the expiry timestamp.
    pub fn expires_at(&self) -> I {
        self.expires_at
    }

    /// Get the path MTU discovered during lookup, if available.
    pub fn path_mtu(&self) -> Option<u16> {
        self.path_mtu
    }

    /// Set the path MTU discovered during lookup.
    pub(crate) fn set_path_mtu(&mut self, mtu: u16) {
        self.path_mtu = Some(mtu);
    }

    /// Forget the path MTU, as when the path it described is released.
    pub(crate) fn clear_path_mtu(&mut self) {
        self.path_mtu = None;
    }

    /// Check if this entry has expired.
    pub fn is_expired(&self, now: I) -> bool {
        now > self.expires_at
    }

    /// Touch the entry to update last_used time.
    #[cfg(test)]
    pub(crate) fn touch(&mut self, now: I) {
        self.last_used = now;
    }

    /// Refresh the expiry time.
    pub(crate) fn refresh(&mut self, now: I, ttl_ms: u64) {
        self.expires_at = deadline(now, Duration::from_millis(ttl_ms));
        self.last_used = now;
    }

    /// Update the coordinates and refresh timestamps, as a hint.
    ///
    /// New coordinates are new provenance: whatever the entry held before, the
    /// value now present came from this caller, so an update by the hint path
    /// demotes the entry rather than inheriting the old verification.
    pub(crate) fn update(&mut self, coords: TreeCoordinate, now: I, ttl_ms: u64) {
        self.coords = coords;
        self.last_used = now;
        self.expires_at = deadline(now, Duration::from_millis(ttl_ms));
        self.mark_hint();
    }

    /// Update the coordinates from a verified lookup and restart the
    /// verification clock.
    pub(crate) fn update_verified(&mut self, coords: TreeCoordinate, now: I, ttl_ms: u64) {
        self.update(coords, now, ttl_ms);
        self.mark_verified(now);
    }

    /// Time since last use (for LRU eviction), in milliseconds.
    pub fn idle_time(&self, now: I) -> u64 {
        millis(now.saturating_duration_since(self.last_used))
    }

    /// Age of the entry, in milliseconds.
    pub fn age(&self, now: I) -> u64 {
        millis(now.saturating_duration_since(self.created_at))
    }

    /// Time until expiry in milliseconds (0 if already expired).
    pub fn time_to_expiry(&self, now: I) -> u64 {
        millis(self.expires_at.saturating_duration_since(now))
    }
}

#[cfg(test)]
#[path = "tests/entry.rs"]
mod tests;
