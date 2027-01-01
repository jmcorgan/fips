//! What names a connection, and which end opened it.

use crate::transport::TransportAddr;
use core::net::SocketAddr;

/// Direction of a pooled connection, used to drive separate
/// `pool_inbound` / `pool_outbound` accounting for the
/// `max_inbound_connections` admission cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Inbound — accepted by the listener.
    Inbound,
    /// Outbound — initiated by a background connect.
    Outbound,
}

/// Key identifying one pooled connection.
///
/// The kernel names a TCP connection by its four-tuple, so a listener on a
/// wildcard address can accept two connections whose peer `ip:port` is the
/// same on two different local addresses. An inbound entry therefore carries
/// the local address its host names it by as well, which is the accepted
/// socket's where those can differ, and two such connections get two entries
/// rather than displacing each other.
///
/// Outbound entries carry no local address: nothing distinguishes two
/// outbound connections to one peer, since the transport keeps at most one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PoolKey {
    /// Remote address, as the peer is named by callers and packets.
    pub remote: TransportAddr,
    /// Local address an accepted connection is named by; `None` for outbound.
    pub local: Option<SocketAddr>,
}

impl PoolKey {
    /// Key for a connection this node opened.
    pub fn outbound(remote: TransportAddr) -> Self {
        Self {
            remote,
            local: None,
        }
    }

    /// Key for a connection the listener accepted on `local`: the local address of
    /// the accepted socket, or the listener's own where it has only one, so that
    /// all of its connections have the same.
    pub fn inbound(remote: TransportAddr, local: SocketAddr) -> Self {
        Self {
            remote,
            local: Some(local),
        }
    }

    /// Which end opened the connection.
    pub fn direction(&self) -> Direction {
        match self.local {
            Some(_) => Direction::Inbound,
            None => Direction::Outbound,
        }
    }
}

#[cfg(test)]
#[path = "tests/conn.rs"]
mod tests;
