//! TCP connection pool types.
//!
//! Holds the per-connection state and the pooled/connecting maps used by the
//! TCP transport.

use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::transport::stream::{ConnId, PooledConn};
use crate::transport::{Lane, TransportError};
use fips_core::transport::TransportAddr;
use fips_core::transport::stream::{Direction, PoolKey};

/// State for a single TCP connection to a peer.
pub(crate) struct TcpConnection {
    /// Frames queued for the writer task. Sending is an enqueue, never a
    /// write: the write half belongs to `send_task` and nothing else can
    /// block on it. A full queue is a peer that has stopped draining, and the
    /// send fails rather than waiting.
    pub(crate) send_tx: mpsc::Sender<Vec<u8>>,
    /// Path messages queued for the writer task, which sends them before
    /// anything in [`Self::send_tx`], so a queue full of data neither
    /// refuses nor holds them back.
    pub(crate) path_tx: mpsc::Sender<Vec<u8>>,
    /// Writer task for this connection. Owns the write half of the split
    /// stream, so the only code that can ever await `write_all` is this task.
    pub(crate) send_task: JoinHandle<()>,
    /// Receive task for this connection.
    pub(crate) recv_task: JoinHandle<()>,
    /// The smaller of `TCP_MAXSEG` and the configured `mtu` at connection
    /// setup on Linux, the configured `mtu` elsewhere. Logged as a diagnostic
    /// only; it bounds nothing.
    #[allow(dead_code)]
    pub(crate) mtu: u16,
    /// When the connection was established. Read by `key_for_remote` to pick
    /// the newest of several inbound entries sharing a peer address.
    pub(crate) established_at: Instant,
    /// Direction of the connection — drives pool-inbound/outbound accounting.
    pub(crate) direction: Direction,
    /// Identity of this connection, shared with its writer and receive loop.
    /// Either loop removes the entry at its address only when the entry
    /// carries this id, so a loop that outlives its connection cannot remove
    /// a newer connection at the same address.
    pub(crate) id: ConnId,
}

impl TcpConnection {
    /// The connection's send queue for `lane`.
    pub(crate) fn queue(&self, lane: Lane) -> &mpsc::Sender<Vec<u8>> {
        match lane {
            Lane::Data => &self.send_tx,
            Lane::Path => &self.path_tx,
        }
    }
}

impl PooledConn for TcpConnection {
    fn conn_id(&self) -> ConnId {
        self.id
    }
}

/// The pooled connections, keyed by [`PoolKey`].
pub(crate) type PoolMap = HashMap<PoolKey, TcpConnection>;

/// Shared connection pool.
pub(crate) type ConnectionPool = Arc<Mutex<PoolMap>>;

/// Resolve a bare remote address to the key of the connection to use for it.
///
/// Callers that send, close or query by peer address know only the remote, so
/// the four-tuple has to be recovered. An outbound entry is tried first, so the
/// common case is one hash probe. Inbound entries also carry a local address,
/// so they are found by scanning for the remote and taking the most recently
/// established, which is the connection a peer that reconnected is using.
pub(crate) fn key_for_remote(pool: &PoolMap, remote: &TransportAddr) -> Option<PoolKey> {
    let outbound = PoolKey::outbound(remote.clone());
    if pool.contains_key(&outbound) {
        return Some(outbound);
    }
    pool.iter()
        .filter(|(key, _)| &key.remote == remote)
        .max_by_key(|(_, conn)| conn.established_at)
        .map(|(key, _)| key.clone())
}

/// A pending background connection attempt.
///
/// Holds the JoinHandle for a spawned TCP connect task. The task
/// produces a configured `TcpStream` and MSS-derived MTU on success.
pub(crate) struct ConnectingEntry {
    /// Background task performing TCP connect + socket configuration.
    pub(crate) task: JoinHandle<Result<(TcpStream, u16), TransportError>>,
}

impl AsMut<JoinHandle<Result<(TcpStream, u16), TransportError>>> for ConnectingEntry {
    /// The background connect task.
    fn as_mut(&mut self) -> &mut JoinHandle<Result<(TcpStream, u16), TransportError>> {
        &mut self.task
    }
}

/// Map of addresses with background connection attempts in progress.
pub(crate) type ConnectingPool = Arc<Mutex<HashMap<TransportAddr, ConnectingEntry>>>;
