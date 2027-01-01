//! TCP Transport Implementation
//!
//! Provides TCP-based transport for FIPS peer communication. TCP enables
//! firewall traversal (many networks allow TCP on port 443 but block UDP)
//! and serves as the foundation for the future Tor transport.
//!
//! FIPS protocols (FMP, FSP, MMP) are all unreliable datagrams. This
//! transport carries those datagrams over TCP — the main pathology is
//! head-of-line blocking, which adds latency jitter that MMP correctly
//! measures and cost-based parent selection correctly penalizes.
//!
//! ## Architecture
//!
//! Unlike UDP (one socket serves all peers), TCP requires one `TcpStream`
//! per peer. The transport maintains a pool of connections, each named by its
//! four-tuple, plus an optional `TcpListener` for inbound connections. Which
//! may join and which one an address stands for is decided in
//! `fips_core::transport::stream::table`; the code in `backend` opens, reads,
//! writes and closes sockets.
//!
//! ## Framing
//!
//! Uses the existing 4-byte FMP common prefix to recover packet boundaries.
//! No additional framing overhead — packets are written directly to the
//! TCP stream and the receiver uses phase-dependent size computation.

mod backend;
pub mod stats;

use super::{
    ConnectionState, DiscoveredPeer, Lane, PacketTx, Transport, TransportError, TransportState,
    TransportType,
};
use crate::config::TcpConfig;
#[cfg(test)]
use crate::transport::pool::Connection as TcpConnection;
use crate::transport::pool::{Closing, Pool, Shared, stop_writers};
use backend::{AcceptConfig, Dialler, accept_loop, log_closed};
pub(crate) use fips_core::transport::stream::INBOUND_IDLE_TIMEOUT;
#[cfg(test)]
use fips_core::transport::stream::PoolKey;
use fips_core::transport::stream::table::{Limits, Unsent};
use fips_core::transport::stream::{InboundDeadline, max_inbound, unasked_timeout};
use fips_core::transport::{TransportAddr, TransportId};
use stats::TcpStats;

use std::net::SocketAddr;
use std::sync::{Arc, MutexGuard};
use std::time::Duration;
use tokio::net::TcpListener;
#[cfg(test)]
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tracing::{debug, info};

// ============================================================================
// TCP Transport
// ============================================================================

/// TCP transport for FIPS.
///
/// Provides connection-oriented, reliable byte stream delivery over TCP/IP.
/// Each peer has its own TCP connection; links are managed per-connection
/// with a connection pool in which `PoolKey`, the four-tuple, names each.
pub struct TcpTransport {
    /// Unique transport identifier.
    transport_id: TransportId,
    /// Optional instance name (for named instances in config).
    name: Option<String>,
    /// Configuration.
    config: TcpConfig,
    /// Current state.
    state: TransportState,
    /// The established connections, the pending connection attempts and the
    /// closed connections whose writer has not ended.
    pool: Arc<Pool>,
    /// Channel for delivering received packets to Node.
    packet_tx: PacketTx,
    /// Accept loop task handle (if listener bound).
    accept_task: Option<JoinHandle<()>>,
    /// Local listener address (after start, if bind_addr configured).
    local_addr: Option<SocketAddr>,
    /// Node-wide `node.limits.max_connections`, used as the inbound cap
    /// fallback when this transport has no explicit `max_inbound_connections`.
    /// `None` means "not provided" — fall through to the built-in default.
    node_max_connections: Option<usize>,
    /// Longest wait for each complete inbound frame. The first one's is
    /// overridable only from tests; the node sets the later ones' from its
    /// liveness timers.
    deadline: InboundDeadline,
    /// Transport statistics.
    stats: Arc<TcpStats>,
}

impl TcpTransport {
    /// Create a new TCP transport.
    pub fn new(
        transport_id: TransportId,
        name: Option<String>,
        config: TcpConfig,
        packet_tx: PacketTx,
    ) -> Self {
        let stats = Arc::new(TcpStats::new());
        Self {
            transport_id,
            name,
            config,
            state: TransportState::Configured,
            pool: Arc::new(Pool::new(stats.clone())),
            packet_tx,
            accept_task: None,
            local_addr: None,
            node_max_connections: None,
            deadline: InboundDeadline::default(),
            stats,
        }
    }

    /// Override the accept-to-first-frame deadline.
    ///
    /// Test-only: the accept loop is reachable from the test module only
    /// through `start_async()`, which reads this field when it sets the
    /// limits of the pool, so there is no other way to drive the deadline at a
    /// duration a unit test can wait for.
    #[cfg(test)]
    pub(crate) fn set_first_frame_timeout(&mut self, d: Duration) {
        self.deadline.first_frame = d;
    }

    /// Set the inbound idle deadline: the longest an accepted connection may
    /// go, after its first frame, without delivering another complete frame.
    ///
    /// The node derives it from its own link-liveness timers, so it never
    /// drops a connection carrying a link the node would keep. Takes effect
    /// at the next `start_async()`.
    pub fn set_inbound_idle_timeout(&mut self, d: Duration) {
        self.deadline.idle = d;
    }

    /// The inbound idle deadline the accept loop will use.
    #[cfg(test)]
    pub(crate) fn inbound_idle_timeout(&self) -> Duration {
        self.deadline.idle
    }

    /// Set the node-wide `node.limits.max_connections` value.
    ///
    /// Used as the inbound-cap fallback when this transport instance has no
    /// explicit `transports.tcp.*.max_inbound_connections` set, so raising
    /// `node.limits.max_connections` actually raises the per-transport TCP
    /// accept ceiling instead of silently capping at the built-in default.
    pub fn set_node_max_connections(&mut self, max: usize) {
        self.node_max_connections = Some(max);
    }

    /// Resolve the effective inbound connection cap for the accept loop.
    ///
    /// Precedence: explicit per-transport `max_inbound_connections` >
    /// node-wide `node.limits.max_connections` > built-in default. This is a
    /// per-transport *raw-accept* ceiling; the true node-wide peer budget is
    /// still enforced downstream by the handshake-phase `max_connections`
    /// admission check, so deriving this ceiling
    /// from `max_connections` does not let multiple transports exceed the
    /// node-wide total — it only stops the transport from rejecting inbound
    /// below the configured node budget.
    fn effective_max_inbound(&self) -> usize {
        max_inbound(
            self.config.max_inbound_connections,
            self.node_max_connections,
            self.config.max_inbound_connections(),
        )
    }

    /// Get the instance name (if configured as a named instance).
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// This transport's configured part in a link's paths.
    pub fn role(&self) -> crate::config::TransportRole {
        self.config.role
    }

    /// The kind configured for this transport's paths, if any.
    pub fn kind(&self) -> Option<crate::config::PathKind> {
        self.config.kind
    }

    /// Get the local listener address (only valid after start with bind_addr).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Get the transport statistics.
    pub fn stats(&self) -> &Arc<TcpStats> {
        &self.stats
    }

    /// Start the transport asynchronously.
    ///
    /// If `bind_addr` is configured, binds a TCP listener and spawns
    /// the accept loop. Otherwise, operates in outbound-only mode.
    pub async fn start_async(&mut self) -> Result<(), TransportError> {
        if !self.state.can_start() {
            return Err(TransportError::AlreadyStarted);
        }

        self.state = TransportState::Starting;

        let connect_timeout = Duration::from_millis(self.config.connect_timeout_ms());
        self.pool.lock().set_limits(Limits {
            inbound: self.effective_max_inbound(),
            per_source: Some(self.config.max_inbound_per_source()),
            deadline: self.deadline,
            unasked: unasked_timeout(connect_timeout),
        });

        // Bind listener if configured
        if let Some(ref bind_addr) = self.config.bind_addr {
            let addr: SocketAddr = bind_addr
                .parse()
                .map_err(|e| TransportError::StartFailed(format!("invalid bind address: {}", e)))?;

            let listener = TcpListener::bind(addr)
                .await
                .map_err(|e| TransportError::StartFailed(format!("bind failed: {}", e)))?;

            self.local_addr = Some(
                listener
                    .local_addr()
                    .map_err(|e| TransportError::StartFailed(format!("get local addr: {}", e)))?,
            );

            // Spawn accept loop
            let transport_id = self.transport_id;
            let packet_tx = self.packet_tx.clone();
            let pool = self.pool.clone();
            let stats = self.stats.clone();
            let cfg = AcceptConfig {
                mtu: self.config.mtu(),
                nodelay: self.config.nodelay(),
                keepalive_secs: self.config.keepalive_secs(),
                recv_buf: self.config.recv_buf_size(),
                send_buf: self.config.send_buf_size(),
            };

            let accept_task = tokio::spawn(async move {
                accept_loop(listener, transport_id, packet_tx, pool, cfg, stats).await;
            });
            self.accept_task = Some(accept_task);
        }

        self.state = TransportState::Up;

        if let Some(ref name) = self.name {
            info!(
                name = %name,
                local_addr = ?self.local_addr,
                mtu = self.config.mtu(),
                "TCP transport started"
            );
        } else {
            info!(
                local_addr = ?self.local_addr,
                mtu = self.config.mtu(),
                "TCP transport started"
            );
        }

        Ok(())
    }

    /// Stop the transport asynchronously.
    pub async fn stop_async(&mut self) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // Abort accept loop
        if let Some(task) = self.accept_task.take() {
            task.abort();
            let _ = task.await;
        }

        // The accept loop has ended, so nothing joins once these are out.
        let (dials, conns, closing) = {
            let mut shared = self.pool.lock();
            (shared.drain_dials(), shared.drain(), shared.drain_closing())
        };

        // Abort pending connection attempts
        for (addr, task) in dials {
            if !node_fault!(StopLeavesDials) {
                task.abort();
            }
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                "TCP connect aborted (transport stopping)"
            );
        }

        // Close all established connections.
        for mut left in conns {
            left.abort();
            let _ = (&mut left.conn.recv_task).await;
            log_closed(self.transport_id, &left.closed);
            let key = &left.closed.entry.key;
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %key.remote,
                direction = ?key.direction(),
                "TCP connection closed (transport stopping)"
            );
        }

        stop_writers(closing).await;

        self.local_addr = None;
        self.state = TransportState::Down;

        info!(
            transport_id = %self.transport_id,
            "TCP transport stopped"
        );

        Ok(())
    }

    /// Send a packet asynchronously, over a connection that already exists.
    ///
    /// Never dials: open the connection with
    /// [`connect_async`](Self::connect_async) and wait until
    /// [`connection_state_sync`](Self::connection_state_sync) answers
    /// `Connected`. The same as [`send_existing`](Self::send_existing).
    pub async fn send_async(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        self.send_existing(addr, data).await
    }

    /// Send a packet only over a connection that already exists.
    ///
    /// Uses the pooled connection for `addr`, which one that a background connect
    /// has opened is from that moment on. Never dials: with none, it fails at once
    /// with [`TransportError::NotConnected`]. It only queues the frame for the
    /// connection's writer task and never awaits the wire.
    pub async fn send_existing(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        self.send_lane(Lane::Data, addr, data).await
    }

    /// [`send_existing`](Self::send_existing) in the connection's queue for
    /// `lane`: path messages go in their own queue, which the writer drains
    /// first, so a queue full of data does not refuse them.
    pub async fn send_lane(
        &self,
        lane: Lane,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }
        self.check_mtu(data)?;
        let lane = if node_fault!(PathLaneShared) {
            Lane::Data
        } else {
            lane
        };
        // Hand the frame to the writer task. The copy buys the caller its
        // freedom from the wire: `write_all` borrows, a queue must own. One
        // memcpy of at most an MTU is a good trade for not stalling the rx
        // loop on a peer that has stopped reading.
        let frame = data.to_vec();
        let (queued, why) = {
            let mut shared = self.pool();
            let queued = shared.send(addr, lane, frame);
            let gone = matches!(queued, Err(Unsent::NotConnected));
            (queued, gone.then(|| shared.ask(addr)))
        };
        if let Some(ConnectionState::Failed(error)) = why {
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                error = %error,
                "Background TCP connect failed, nothing to send on"
            );
        }
        match queued {
            // The byte count is what was queued, not what reached the wire — the
            // same prediction the UDP fast path reports when it dispatches to
            // the encrypt workers. Bytes actually written are recorded by the
            // writer task as they go.
            Ok(wake) => {
                if let Some(wake) = wake {
                    wake.notify_one();
                }
                Ok(data.len())
            }
            Err(Unsent::NotConnected) => Err(TransportError::NotConnected),
            // Waiting for a place would reinstate exactly the block the queue
            // removes, one level up. A full queue means the writer task has not
            // drained a frame in the time it took to fill it, which is a peer
            // that is not receiving, so the send fails and the caller's own
            // retry policy takes over.
            Err(Unsent::Full { depth }) => {
                self.stats.record_send_error();
                debug!(
                    transport_id = %self.transport_id,
                    remote_addr = %addr,
                    lane = ?lane,
                    depth,
                    "TCP outbound queue full; peer is not draining"
                );
                Err(TransportError::SendFailed(
                    "outbound queue full: peer not draining".to_string(),
                ))
            }
        }
    }

    /// Whether the pool holds a connection to `addr`: true exactly when
    /// [`send_existing`](Self::send_existing) finds one there.
    ///
    /// A connection that a background connect has opened is in the pool from then
    /// on, so this reports it before anyone has asked how the connect stands.
    /// Starts nothing, and does not count as asking how a connect stands: like any
    /// call it first drops what nobody has asked about for too long, as
    /// [`connect_async`](Self::connect_async) says, and a connection only this has
    /// seen is among that. A pooled connection whose
    /// queue is full is reported, as `send_existing` would find it and fail on
    /// the enqueue.
    ///
    /// A test hook: the node does not ask.
    #[cfg(test)]
    pub(crate) async fn has_connection(&self, addr: &TransportAddr) -> bool {
        self.pool().find(addr).is_some()
    }

    /// The pool, for anything the node wants of it. First closes the connections
    /// that nobody has asked about for too long.
    fn pool(&self) -> MutexGuard<'_, Shared> {
        self.pool.tidied(|left| {
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %left.closed.entry.key.remote,
                "TCP connection closed (nobody asked for it)"
            );
            log_closed(self.transport_id, &left.closed);
        })
    }

    /// Reject a packet larger than the transport MTU before queueing it.
    ///
    /// The MTU is what this transport reports to the node, so the refusal
    /// is the `MtuExceeded` signal path MTU discovery acts on. Receivers
    /// accept frames up to `RECV_CEILING`, the largest `mtu` any peer can
    /// be configured with, so a frame this check admits is never refused
    /// for its size by a peer with a smaller `mtu`.
    fn check_mtu(&self, data: &[u8]) -> Result<(), TransportError> {
        if data.len() > self.config.mtu() as usize {
            self.stats.record_mtu_exceeded();
            return Err(TransportError::MtuExceeded {
                packet_size: data.len(),
                mtu: self.config.mtu(),
            });
        }
        Ok(())
    }

    /// Close a specific connection asynchronously.
    ///
    /// Removes the connection from the pool and aborts its receive task. The
    /// writer is not aborted: it finishes writing the frames already queued,
    /// such as a Disconnect sent just before this close, and then exits, which
    /// drops the write half and sends FIN. A task of its own aborts it if it is
    /// still writing after the 5 s the table gives it, so this call never waits
    /// on the peer. Stopping the transport, and every teardown after a
    /// connection has failed, abort the writer instead and discard what it had
    /// queued; stopping also ends a writer still draining from an earlier close.
    pub async fn close_connection_async(&self, addr: &TransportAddr) {
        let closing = self.pool().begin_close(&self.pool, addr);
        if let Some(Closing { closed, recv_task }) = closing {
            recv_task.abort();
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                direction = ?closed.entry.key.direction(),
                "TCP connection closed (close_connection)"
            );
            log_closed(self.transport_id, &closed);
        }
    }

    /// Initiate a non-blocking connection to a remote address.
    ///
    /// Spawns a background task that performs TCP connect with timeout,
    /// configures socket options, and reads MSS. The connection is in the pool,
    /// and `send_async()` finds it, as soon as it has opened. Does nothing if there
    /// is a connection to `addr` or one is being opened; an earlier connect that
    /// failed does not stand in the way.
    ///
    /// Poll `connection_state_sync()` to check progress. What came of the connect,
    /// a connection or the reason there is none, is dropped by the next call to the
    /// transport if nobody has asked, or sent on the connection, for 30 s, or for
    /// the connect timeout if that is longer. A connection dropped is closed.
    pub async fn connect_async(&self, addr: &TransportAddr) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // Validate address is UTF-8 before spawning (fail fast on bad input)
        addr.as_str()
            .ok_or_else(|| TransportError::InvalidAddress("not valid UTF-8".into()))?;
        self.pool().dial(addr, |id| {
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                timeout_ms = self.config.connect_timeout_ms(),
                "Initiating background TCP connect"
            );
            tokio::spawn(self.dialler().dial(id, addr.clone()))
        });
        Ok(())
    }

    /// What the task of a dial works with.
    fn dialler(&self) -> Dialler {
        Dialler {
            transport_id: self.transport_id,
            config: self.config.clone(),
            packet_tx: self.packet_tx.clone(),
            pool: self.pool.clone(),
            stats: self.stats.clone(),
        }
    }

    /// Query the state of a connection to a remote address.
    ///
    /// Checks both the established connections and the running connects. If the
    /// last background connect has failed, reports that, once. The same if it
    /// opened a connection that the far end has closed before anyone asked.
    ///
    /// Whoever is told `Connected` has the connection to use and to close: from
    /// then on it stays until one end closes it.
    ///
    /// `ConnectionState::Connecting` always means that a connect is running: a
    /// call that finds the pool in use blocks for the moment it is, which is
    /// never the length of an I/O.
    pub fn connection_state_sync(&self, addr: &TransportAddr) -> ConnectionState {
        self.pool().ask(addr)
    }

    /// Pool an outbound connection to `remote` whose writer never finishes,
    /// and return a receiver whose sender the writer holds, so it sees the
    /// sender dropped only once the writer task has ended.
    ///
    /// Test-only: the conformance suite's stop rule needs a writer still
    /// draining after a close, and cannot reach the private pool.
    #[cfg(test)]
    pub(crate) async fn stuck_writer(
        &self,
        remote: &TransportAddr,
    ) -> tokio::sync::oneshot::Receiver<()> {
        let (guard_tx, guard_rx) = tokio::sync::oneshot::channel::<()>();
        let key = PoolKey::outbound(remote.clone());
        self.pool.lock().join(key, None, |_| TcpConnection {
            wake: Arc::default(),
            send_task: tokio::spawn(async move {
                let _guard = guard_tx;
                std::future::pending::<()>().await
            }),
            recv_task: tokio::spawn(std::future::pending::<()>()),
            mtu: 1400,
        });
        guard_rx
    }
}

impl Transport for TcpTransport {
    fn transport_id(&self) -> TransportId {
        self.transport_id
    }

    fn transport_type(&self) -> &TransportType {
        &TransportType::TCP
    }

    fn state(&self) -> TransportState {
        self.state
    }

    /// Whether the accept loop has ended by itself; a transport with no
    /// `bind_addr` has none.
    fn recv_task_finished(&self) -> Option<bool> {
        self.accept_task.as_ref().map(JoinHandle::is_finished)
    }

    fn mtu(&self) -> u16 {
        self.config.mtu()
    }

    fn link_mtu(&self, _addr: &TransportAddr) -> u16 {
        // Every TCP link uses the configured MTU: the send path checks
        // against it. Receive loops accept frames up to `RECV_CEILING`, so
        // a peer configured with a smaller MTU still takes them.
        self.config.mtu()
    }

    fn start(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use start_async() for TCP transport".into(),
        ))
    }

    fn stop(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use stop_async() for TCP transport".into(),
        ))
    }

    fn send(&self, _addr: &TransportAddr, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use send_async() for TCP transport".into(),
        ))
    }

    fn discover(&self) -> Result<Vec<DiscoveredPeer>, TransportError> {
        // TCP has no discovery mechanism
        Ok(Vec::new())
    }

    fn accept_connections(&self) -> bool {
        // If bind_addr is configured, we accept inbound connections
        self.config.bind_addr.is_some()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/mss.rs"]
mod mss_tests;

#[cfg(test)]
#[path = "tests/lane.rs"]
mod lane_tests;

#[cfg(all(test, unix))]
#[path = "tests/accept.rs"]
mod accept_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/again.rs"]
mod again_tests;

#[cfg(test)]
#[path = "tests/exit.rs"]
mod exit_tests;

#[cfg(test)]
#[path = "tests/common.rs"]
mod test_common;

#[cfg(test)]
#[path = "tests/start.rs"]
mod start_tests;

#[cfg(test)]
#[path = "tests/inbound.rs"]
mod inbound_tests;

#[cfg(test)]
#[path = "tests/connect.rs"]
mod connect_tests;

#[cfg(test)]
#[path = "tests/send.rs"]
mod send_tests;

#[cfg(test)]
#[path = "tests/receive.rs"]
mod receive_tests;

#[cfg(test)]
#[path = "tests/close.rs"]
mod close_tests;

#[cfg(test)]
#[path = "tests/bench.rs"]
mod bench_tests;
