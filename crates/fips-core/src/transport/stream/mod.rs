//! The limits and names a transport over byte streams works by.
//!
//! For a transport that keeps one connection for each peer and gives it a
//! writer and a reader of its own: what names a connection, how many frames may
//! wait for its writer, how many connections an outsider may open, and how long
//! one may stay silent. The sockets and the tasks are the host's.

mod conn;
mod inbound;

pub use conn::{Direction, PoolKey};
pub use inbound::{
    INBOUND_FIRST_FRAME_TIMEOUT, INBOUND_IDLE_TIMEOUT, InboundDeadline, max_inbound, source_of,
};

use crate::proto::fmp::wire::{FMP_VERSION, PHASE_MSG2};
use core::time::Duration;

/// How many frames may be queued for one connection before sends to it start
/// failing.
///
/// The queue exists so the caller never awaits the wire; the bound exists so a
/// peer that has stopped draining cannot turn that into unbounded memory. Deep
/// enough to absorb a burst — a heartbeat sweep plus the forwarding this node
/// does for one peer — and shallow enough that a stranded peer is recognised
/// within a tick or two rather than after megabytes have piled up behind it.
pub const SEND_QUEUE_DEPTH: usize = 64;

/// How many path messages may be queued for one connection, apart from its
/// data, before sends of them fail: the number of probes a path keeps
/// outstanding. Bounded, so a connection that has stopped draining still
/// refuses its probes and the path still fails.
pub const PATH_QUEUE_DEPTH: usize = 8;

/// How long a deliberately closed connection's writer may keep writing the
/// frames already queued before it is stopped.
///
/// It bounds only how long the socket and the writer task outlive the close;
/// no caller waits on it. A peer that is still reading drains a full queue in
/// far less, and one that has not drained it by then has stopped reading.
/// Stopping the transport ends the drain early.
pub const WRITER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether `frame` is a msg2, by its version and phase nibbles.
#[inline]
pub fn is_msg2(frame: &[u8]) -> bool {
    frame
        .first()
        .is_some_and(|b| b >> 4 == FMP_VERSION && b & 0x0F == PHASE_MSG2)
}

#[cfg(test)]
mod tests;
