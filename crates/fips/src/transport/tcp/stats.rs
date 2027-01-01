//! TCP transport statistics.

use portable_atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::transport::PoolCounters;
use crate::transport::pool::PoolCounts;

/// Statistics for a TCP transport instance.
///
/// Uses atomic counters for lock-free updates from per-connection
/// receive loops and the send path concurrently.
pub struct TcpStats {
    pub packets_sent: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub packets_recv: AtomicU64,
    pub bytes_recv: AtomicU64,
    pub send_errors: AtomicU64,
    pub recv_errors: AtomicU64,
    pub mtu_exceeded: AtomicU64,
    pub connections_established: AtomicU64,
    pub connections_accepted: AtomicU64,
    pub connections_rejected: AtomicU64,
    /// Inbound connections refused because their source (one IPv4 address
    /// or one IPv6 /64) already held `max_inbound_per_source` connections.
    /// Each is also counted in `connections_rejected`.
    pub source_rejected: AtomicU64,
    /// Outbound connects, inline or in the background, that did not complete
    /// within `connect_timeout_ms`.
    pub connect_timeouts: AtomicU64,
    /// Outbound connects, inline or in the background, that failed before
    /// the timeout. Despite the name this counts every such failure, not
    /// only `ECONNREFUSED`: an unreachable host or network, a reset or any
    /// other connect error lands here too. The debug log "TCP connect
    /// failed" carries the OS error for each one.
    pub connect_refused: AtomicU64,
    /// Inbound/outbound connection-pool occupancy, as the transport's table
    /// of connections had it after its last change.
    pub pool: PoolCounters,
}

impl TcpStats {
    /// Create a new stats instance with all counters at zero.
    pub fn new() -> Self {
        Self {
            packets_sent: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            packets_recv: AtomicU64::new(0),
            bytes_recv: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
            recv_errors: AtomicU64::new(0),
            mtu_exceeded: AtomicU64::new(0),
            connections_established: AtomicU64::new(0),
            connections_accepted: AtomicU64::new(0),
            connections_rejected: AtomicU64::new(0),
            source_rejected: AtomicU64::new(0),
            connect_timeouts: AtomicU64::new(0),
            connect_refused: AtomicU64::new(0),
            pool: PoolCounters::new(),
        }
    }

    /// Record a successful send.
    pub fn record_send(&self, bytes: usize) {
        self.packets_sent.fetch_add(1, Ordering::Relaxed);
        self.bytes_sent.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Record a successful receive.
    pub fn record_recv(&self, bytes: usize) {
        self.packets_recv.fetch_add(1, Ordering::Relaxed);
        self.bytes_recv.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Record a send error.
    pub fn record_send_error(&self) {
        self.send_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a receive error.
    pub fn record_recv_error(&self) {
        self.recv_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an MTU exceeded rejection.
    pub fn record_mtu_exceeded(&self) {
        self.mtu_exceeded.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a successful outbound connection.
    pub fn record_connection_established(&self) {
        self.connections_established.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a successful inbound connection.
    pub fn record_connection_accepted(&self) {
        self.connections_accepted.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a rejected inbound connection.
    pub fn record_connection_rejected(&self) {
        self.connections_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an inbound connection refused by the per-source limit. The
    /// caller records it in `connections_rejected` as well.
    pub fn record_source_rejected(&self) {
        self.source_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a connect timeout.
    pub fn record_connect_timeout(&self) {
        self.connect_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an outbound connect that failed before its timeout, for any
    /// reason (see `connect_refused`).
    pub fn record_connect_refused(&self) {
        self.connect_refused.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the inbound pool count (called on accept).
    pub fn record_pool_inbound_added(&self) {
        self.pool.record_inbound_added();
    }

    /// Decrement the inbound pool count (called on inbound receive-loop exit).
    pub fn record_pool_inbound_removed(&self) {
        self.pool.record_inbound_removed();
    }

    /// Increment the outbound pool count (called on promote).
    pub fn record_pool_outbound_added(&self) {
        self.pool.record_outbound_added();
    }

    /// Decrement the outbound pool count (called on outbound receive-loop exit).
    pub fn record_pool_outbound_removed(&self) {
        self.pool.record_outbound_removed();
    }

    /// Load the current inbound pool count.
    pub fn pool_inbound_count(&self) -> u64 {
        self.pool.inbound_count()
    }

    /// Take a snapshot of all counters.
    pub fn snapshot(&self) -> TcpStatsSnapshot {
        TcpStatsSnapshot {
            packets_sent: self.packets_sent.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            packets_recv: self.packets_recv.load(Ordering::Relaxed),
            bytes_recv: self.bytes_recv.load(Ordering::Relaxed),
            send_errors: self.send_errors.load(Ordering::Relaxed),
            recv_errors: self.recv_errors.load(Ordering::Relaxed),
            mtu_exceeded: self.mtu_exceeded.load(Ordering::Relaxed),
            connections_established: self.connections_established.load(Ordering::Relaxed),
            connections_accepted: self.connections_accepted.load(Ordering::Relaxed),
            connections_rejected: self.connections_rejected.load(Ordering::Relaxed),
            source_rejected: self.source_rejected.load(Ordering::Relaxed),
            connect_timeouts: self.connect_timeouts.load(Ordering::Relaxed),
            connect_refused: self.connect_refused.load(Ordering::Relaxed),
            pool_inbound: self.pool.inbound_count(),
            pool_outbound: self.pool.outbound_count(),
        }
    }
}

impl PoolCounts for TcpStats {
    fn hold(&self, inbound: u64, outbound: u64) {
        self.pool.set(inbound, outbound);
    }
}

impl Default for TcpStats {
    fn default() -> Self {
        Self::new()
    }
}

/// Point-in-time snapshot of TCP stats (non-atomic, copyable).
#[derive(Clone, Debug, Default, Serialize)]
pub struct TcpStatsSnapshot {
    pub packets_sent: u64,
    pub bytes_sent: u64,
    pub packets_recv: u64,
    pub bytes_recv: u64,
    pub send_errors: u64,
    pub recv_errors: u64,
    pub mtu_exceeded: u64,
    pub connections_established: u64,
    pub connections_accepted: u64,
    pub connections_rejected: u64,
    pub source_rejected: u64,
    pub connect_timeouts: u64,
    pub connect_refused: u64,
    pub pool_inbound: u64,
    pub pool_outbound: u64,
}
