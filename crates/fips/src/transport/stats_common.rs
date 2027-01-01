//! Statistics helpers shared across transports.
//!
//! Counter logic that is identical across multiple transports lives here
//! rather than being copied into each transport's `stats.rs`.

use portable_atomic::{AtomicU64, Ordering};

/// Inbound/outbound connection-pool occupancy counters.
///
/// TCP and Tor each report how many inbound and outbound connections they hold.
/// Their pool sets both numbers from its table of connections after each change.
/// Nothing decides by them: who may join is counted from the table itself.
#[derive(Default)]
pub struct PoolCounters {
    inbound: AtomicU64,
    outbound: AtomicU64,
}

impl PoolCounters {
    /// Create counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Increment the inbound pool count (called on accept).
    pub fn record_inbound_added(&self) {
        self.inbound.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement the inbound pool count (called on inbound receive-loop exit).
    pub fn record_inbound_removed(&self) {
        self.inbound.fetch_sub(1, Ordering::Relaxed);
    }

    /// Increment the outbound pool count (called on promote).
    pub fn record_outbound_added(&self) {
        self.outbound.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement the outbound pool count (called on outbound receive-loop exit).
    pub fn record_outbound_removed(&self) {
        self.outbound.fetch_sub(1, Ordering::Relaxed);
    }

    /// Set both counts to what the pool holds.
    pub(crate) fn set(&self, inbound: u64, outbound: u64) {
        self.inbound.store(inbound, Ordering::Relaxed);
        self.outbound.store(outbound, Ordering::Relaxed);
    }

    /// Load the current inbound pool count.
    pub fn inbound_count(&self) -> u64 {
        self.inbound.load(Ordering::Relaxed)
    }

    /// Load the current outbound pool count.
    pub fn outbound_count(&self) -> u64 {
        self.outbound.load(Ordering::Relaxed)
    }
}
