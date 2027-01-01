//! What an accepted connection may hold, and for how long.
//!
//! It takes one of a limited number of places before a byte has been read from
//! it, so these are the limits on what a stranger can use up.

use core::net::IpAddr;
use core::time::Duration;

/// Deadline from accept to the first complete inbound FMP frame.
///
/// An accepted socket takes an inbound pool slot before any byte is read,
/// so without a deadline a remote that connects and stays silent holds
/// that slot for as long as it keeps the socket open. The node-layer
/// reaper cannot see such a socket: no frame means no link and no node
/// state to time out. The value matches the node-layer handshake reaper
/// (`node.rate_limit.handshake_timeout_secs`), so a peer that
/// misses this deadline would have been reaped node-side anyway.
///
/// Deliberately not a config key, so this deadline adds no operator-facing
/// configuration.
pub const INBOUND_FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// Default and least deadline for each complete inbound frame after the first.
///
/// Without it, a remote that sends one well-formed frame and then goes
/// silent holds its inbound slot for as long as it keeps the socket open:
/// a frame that names no session is dropped by the node without closing
/// the transport. The node replaces this with the bound derived from its
/// own liveness timers (`link_silence_ms`) where that is longer; 64 s is that
/// bound at stock settings, and the least time a node may give a peer
/// (FRC-1301). A transport built outside the node keeps it.
pub const INBOUND_IDLE_TIMEOUT: Duration = Duration::from_secs(64);

/// Read deadlines for an inbound connection, which holds a capped pool
/// slot from accept.
///
/// Each deadline covers one complete frame, not a byte: a remote that
/// drips a frame slower than the deadline is dropped. The idle deadline
/// re-arms on every frame, so a connection carrying a live link, which
/// receives at least a heartbeat per interval, is never dropped by it.
#[derive(Clone, Copy, Debug)]
pub struct InboundDeadline {
    /// Deadline from accept to the first complete frame.
    pub first_frame: Duration,
    /// Deadline for each later complete frame, from the end of the last.
    pub idle: Duration,
}

impl Default for InboundDeadline {
    /// What a transport keeps that its host gives no other.
    fn default() -> Self {
        Self {
            first_frame: INBOUND_FIRST_FRAME_TIMEOUT,
            idle: INBOUND_IDLE_TIMEOUT,
        }
    }
}

impl InboundDeadline {
    /// The deadline for the next read: `first` is true until a frame has
    /// been received.
    #[inline]
    pub fn for_read(&self, first: bool) -> Duration {
        if !first {
            return self.idle;
        }
        match (
            node_fault!(FirstFrameDeadlineIgnored),
            node_fault!(FirstFrameAtHalf),
        ) {
            (true, _) => Duration::from_secs(365 * 24 * 3600),
            (false, true) => self.first_frame / 2,
            (false, false) => self.first_frame,
        }
    }

    /// The log word for an expiry of the deadline `for_read(first)` gave.
    pub fn phase(first: bool) -> &'static str {
        if first { "first-frame" } else { "idle" }
    }
}

/// The most inbound connections a transport holds at once: its own setting,
/// else the node's limit on connections, else `default`.
///
/// The transport's own setting wins, so an operator can give one transport less
/// or more than the node's limit. Without it the node's applies, or raising
/// that limit would leave the transport refusing connections below it.
pub fn max_inbound(own: Option<usize>, node: Option<usize>, default: usize) -> usize {
    own.or(node).unwrap_or(default)
}

/// The source an inbound connection is counted under: an IPv4 address as
/// itself, an IPv4-mapped IPv6 address as its IPv4 form, and any other IPv6
/// address as its /64, since one host commonly holds a whole /64.
pub fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let prefix = u128::from(v6) & !((1u128 << 64) - 1);
            IpAddr::V6(prefix.into())
        }
        v4 => v4,
    }
}

#[cfg(test)]
#[path = "tests/inbound.rs"]
mod tests;
