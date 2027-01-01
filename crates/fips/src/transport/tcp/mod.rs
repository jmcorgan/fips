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
//! per peer. The transport maintains a connection pool mapping each
//! connection's four-tuple to its per-connection state, plus an optional
//! `TcpListener` for inbound connections. The code in `backend` accepts, reads,
//! writes and sets sockets up.
//!
//! ## Framing
//!
//! Uses the existing 4-byte FMP common prefix to recover packet boundaries.
//! No additional framing overhead — packets are written directly to the
//! TCP stream and the receiver uses phase-dependent size computation.

mod backend;
mod pool;
pub mod stats;

use super::{
    ConnectionState, DiscoveredPeer, Lane, PacketTx, Transport, TransportError, TransportState,
    TransportType,
};
use super::{resolve_socket_addrs, take_finished_connect};
use crate::config::TcpConfig;
use crate::proto::fmp::wire::{FMP_VERSION, PHASE_MSG2};
use crate::transport::stream::{DrainingWriters, WRITER_DRAIN_TIMEOUT, next_conn_id};
use backend::{
    AcceptConfig, accept_loop, configure_socket, connect_to_any_addr, read_mss_mtu,
    tcp_receive_loop, tcp_send_loop,
};
use fips_core::transport::{TransportAddr, TransportId};
use pool::{
    ConnectingEntry, ConnectingPool, ConnectionPool, Direction, PoolKey, TcpConnection,
    key_for_remote,
};
use stats::TcpStats;

use futures::FutureExt;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

// ============================================================================
// TCP Transport
// ============================================================================

/// TCP transport for FIPS.
///
/// Provides connection-oriented, reliable byte stream delivery over TCP/IP.
/// Each peer has its own TCP connection; links are managed per-connection
/// with a connection pool keyed by `PoolKey`, the connection's four-tuple.
pub struct TcpTransport {
    /// Unique transport identifier.
    transport_id: TransportId,
    /// Optional instance name (for named instances in config).
    name: Option<String>,
    /// Configuration.
    config: TcpConfig,
    /// Current state.
    state: TransportState,
    /// Connection pool: addr -> established connections.
    pool: ConnectionPool,
    /// Pending connection attempts: addr -> background connect task.
    connecting: ConnectingPool,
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
    /// Deadline from accept to the first complete inbound frame. Defaults to
    /// `INBOUND_FIRST_FRAME_TIMEOUT`; overridable only from tests.
    first_frame_timeout: Duration,
    /// Longest wait for each later complete inbound frame. Defaults to
    /// `INBOUND_IDLE_TIMEOUT`; the node sets it from its liveness timers.
    idle_timeout: Duration,
    /// Writers of deliberately closed connections still finishing their
    /// queues, which `stop_async` must also stop.
    draining: DrainingWriters,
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
        Self {
            transport_id,
            name,
            config,
            state: TransportState::Configured,
            pool: Arc::new(Mutex::new(HashMap::new())),
            connecting: Arc::new(Mutex::new(HashMap::new())),
            packet_tx,
            accept_task: None,
            local_addr: None,
            node_max_connections: None,
            first_frame_timeout: INBOUND_FIRST_FRAME_TIMEOUT,
            idle_timeout: INBOUND_IDLE_TIMEOUT,
            draining: DrainingWriters::default(),
            stats: Arc::new(TcpStats::new()),
        }
    }

    /// Override the accept-to-first-frame deadline.
    ///
    /// Test-only: the accept loop is reachable from the test module only
    /// through `start_async()`, which reads this field when it builds the
    /// `AcceptConfig`, so there is no other way to drive the deadline at a
    /// duration a unit test can wait for.
    #[cfg(test)]
    pub(crate) fn set_first_frame_timeout(&mut self, d: Duration) {
        self.first_frame_timeout = d;
    }

    /// Set the inbound idle deadline: the longest an accepted connection may
    /// go, after its first frame, without delivering another complete frame.
    ///
    /// The node derives it from its own link-liveness timers, so it never
    /// drops a connection carrying a link the node would keep. Takes effect
    /// at the next `start_async()`.
    pub fn set_inbound_idle_timeout(&mut self, d: Duration) {
        self.idle_timeout = d;
    }

    /// The inbound idle deadline the accept loop will use.
    #[cfg(test)]
    pub(crate) fn inbound_idle_timeout(&self) -> Duration {
        self.idle_timeout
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
        match (
            self.config.max_inbound_connections,
            self.node_max_connections,
        ) {
            // Explicit per-transport key always wins.
            (Some(explicit), _) => explicit,
            // No per-transport key: fall back to the node-wide budget.
            (None, Some(node_max)) => node_max,
            // Neither set: the transport's built-in default (256).
            (None, None) => self.config.max_inbound_connections(),
        }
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
                max_inbound: self.effective_max_inbound(),
                source_cap: self.config.max_inbound_per_source(),
                nodelay: self.config.nodelay(),
                keepalive_secs: self.config.keepalive_secs(),
                recv_buf: self.config.recv_buf_size(),
                send_buf: self.config.send_buf_size(),
                deadline: InboundDeadline {
                    first_frame: self.first_frame_timeout,
                    idle: self.idle_timeout,
                },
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

        // Abort pending connection attempts
        let mut connecting = self.connecting.lock().await;
        for (addr, entry) in connecting.drain() {
            entry.task.abort();
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                "TCP connect aborted (transport stopping)"
            );
        }
        drop(connecting);

        // Close all established connections. The receive-loop cleanup
        // would normally decrement pool_inbound / pool_outbound, but
        // aborting the task skips that path; decrement explicitly here
        // using the direction we stored on the connection record.
        let mut pool = self.pool.lock().await;
        for (key, conn) in pool.drain() {
            conn.recv_task.abort();
            conn.send_task.abort();
            let _ = conn.recv_task.await;
            match conn.direction {
                Direction::Inbound => self.stats.record_pool_inbound_removed(),
                Direction::Outbound => self.stats.record_pool_outbound_removed(),
            }
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %key.remote,
                direction = ?conn.direction,
                "TCP connection closed (transport stopping)"
            );
        }
        drop(pool);

        // Writers of connections closed before the stop are out of the pool,
        // so the loop above does not reach them.
        self.draining.stop().await;

        self.local_addr = None;
        self.state = TransportState::Down;

        info!(
            transport_id = %self.transport_id,
            "TCP transport stopped"
        );

        Ok(())
    }

    /// Send a packet asynchronously.
    ///
    /// If no connection exists to the given address, performs connect-on-send:
    /// establishes a new TCP connection, configures socket options, splits the
    /// stream, spawns a receive task, and stores the connection in the pool.
    pub async fn send_async(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }
        self.check_mtu(data)?;

        // Get or create connection. What comes back is the queue into the
        // connection's writer task, never the write half itself: this function
        // must not be able to await the wire (see `tcp_send_loop`).
        let send_tx = {
            let pool = self.pool.lock().await;
            key_for_remote(&pool, addr).and_then(|key| pool.get(&key).map(|c| c.send_tx.clone()))
        };

        let send_tx = match send_tx {
            Some(tx) => tx,
            None => {
                // Connect-on-send
                self.connect(addr).await?
            }
        };

        self.enqueue(addr, Lane::Data, &send_tx, data)
    }

    /// Send a packet only over a connection that already exists.
    ///
    /// Uses the pooled connection for `addr`, or one a finished background
    /// connect has produced, which it moves into the pool. Never dials: with
    /// neither, it fails at once with [`TransportError::NotConnected`]. Like
    /// `send_async`, it only queues the frame for the connection's writer
    /// task and never awaits the wire.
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
        let send_tx = self
            .existing_sender(addr, lane)
            .await
            .ok_or(TransportError::NotConnected)?;
        self.enqueue(addr, lane, &send_tx, data)
    }

    /// Whether the pool holds a connection to `addr`: true exactly when
    /// [`send_existing`](Self::send_existing) finds one there without
    /// promoting a finished background connect.
    ///
    /// Reads only: a finished background connect is not moved into the pool,
    /// so for one that is waiting to be taken this reports false although
    /// `send_existing` would promote it and queue the frame. Awaits the pool
    /// lock, so it never reports a connection absent because the lock was
    /// busy. A pooled connection whose queue is full, or whose writer has
    /// exited but not yet removed its entry, is reported, as `send_existing`
    /// would find it and fail on the enqueue.
    pub async fn has_connection(&self, addr: &TransportAddr) -> bool {
        let pool = self.pool.lock().await;
        key_for_remote(&pool, addr).is_some()
    }

    /// The writer queue for `lane` of an established connection to `addr`,
    /// promoting a background connect that has finished since it was
    /// started.
    ///
    /// Holds the pool lock across the promotion, so the connection cannot be
    /// inserted twice. A finished connect that failed is dropped, so the next
    /// `connect_async` starts a new attempt.
    async fn existing_sender(
        &self,
        addr: &TransportAddr,
        lane: Lane,
    ) -> Option<mpsc::Sender<Vec<u8>>> {
        let mut pool = self.pool.lock().await;
        if let Some(conn) = key_for_remote(&pool, addr).and_then(|key| pool.get(&key)) {
            return Some(conn.queue(lane).clone());
        }
        let finished = take_finished_connect(&mut *self.connecting.lock().await, addr)?;
        match finished {
            Ok((stream, mss_mtu)) => {
                let conn = self.outbound_connection(addr, stream, mss_mtu);
                let send_tx = conn.queue(lane).clone();
                pool.insert(PoolKey::outbound(addr.clone()), conn);
                self.record_promoted(addr, mss_mtu);
                Some(send_tx)
            }
            Err(e) => {
                debug!(
                    transport_id = %self.transport_id,
                    remote_addr = %addr,
                    error = %e,
                    "Background TCP connect failed, nothing to send on"
                );
                None
            }
        }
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

    /// Queue one packet for the writer task of the connection to `addr`, in
    /// `send_tx`, its queue for `lane`.
    fn enqueue(
        &self,
        addr: &TransportAddr,
        lane: Lane,
        send_tx: &mpsc::Sender<Vec<u8>>,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        // Hand the frame to the writer task. The copy buys the caller its
        // freedom from the wire: `write_all` borrows, a queue must own. One
        // memcpy of at most an MTU is a good trade for not stalling the rx
        // loop on a peer that has stopped reading.
        //
        // `try_send` rather than `send`: awaiting a full queue would reinstate
        // exactly the block this removes, one level up. A full queue means the
        // writer task has not drained a frame in the time it took to fill 64 of
        // them, which is a peer that is not receiving, so the send fails and
        // the caller's own retry policy takes over.
        //
        // The byte count is what was queued, not what reached the wire — the
        // same prediction the UDP fast path reports when it dispatches to the
        // encrypt workers. Bytes actually written are recorded by the writer
        // task as they go.
        match send_tx.try_send(data.to_vec()) {
            Ok(()) => Ok(data.len()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stats.record_send_error();
                debug!(
                    transport_id = %self.transport_id,
                    remote_addr = %addr,
                    lane = ?lane,
                    depth = send_tx.max_capacity(),
                    "TCP outbound queue full; peer is not draining"
                );
                Err(TransportError::SendFailed(
                    "outbound queue full: peer not draining".to_string(),
                ))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.stats.record_send_error();
                Err(TransportError::SendFailed(
                    "connection writer gone".to_string(),
                ))
            }
        }
    }

    /// Establish a new TCP connection to the given address.
    ///
    /// Configures socket options, reads TCP_MAXSEG for the logs, splits the
    /// stream, spawns a receive task, and stores in the pool.
    async fn connect(&self, addr: &TransportAddr) -> Result<mpsc::Sender<Vec<u8>>, TransportError> {
        let socket_addrs: Vec<_> = resolve_socket_addrs(addr).await?.collect();
        let timeout_ms = self.config.connect_timeout_ms();

        let connected =
            connect_to_any_addr(self.transport_id, addr, &socket_addrs, timeout_ms).await;
        let stream = match connected {
            Ok(stream) => stream,
            Err(error @ TransportError::ConnectionRefused) => {
                self.stats.record_connect_refused();
                return Err(error);
            }
            Err(error @ TransportError::Timeout) => {
                self.stats.record_connect_timeout();
                return Err(error);
            }
            Err(error) => return Err(error),
        };

        // Configure socket options via socket2
        let std_stream = stream
            .into_std()
            .map_err(|e| TransportError::StartFailed(format!("into_std: {}", e)))?;
        configure_socket(&std_stream, &self.config)?;

        // Read TCP_MAXSEG for the logs; it bounds nothing
        let mss_mtu = read_mss_mtu(&std_stream, self.config.mtu());

        // Convert back to tokio
        let stream = TcpStream::from_std(std_stream)
            .map_err(|e| TransportError::StartFailed(format!("from_std: {}", e)))?;

        // Split and spawn receive task
        let (read_half, write_half) = stream.into_split();

        let transport_id = self.transport_id;
        let packet_tx = self.packet_tx.clone();
        let pool = self.pool.clone();
        let recv_stats = self.stats.clone();
        let key = PoolKey::outbound(addr.clone());
        let recv_key = key.clone();
        let send_key = key.clone();
        let id = next_conn_id();
        let msg2_sent = Arc::new(AtomicBool::new(false));
        let recv_msg2_sent = msg2_sent.clone();

        let recv_task = tokio::spawn(async move {
            tcp_receive_loop(
                read_half,
                transport_id,
                recv_key,
                id,
                packet_tx,
                pool,
                recv_stats,
                Direction::Outbound,
                // Outbound connections hold no inbound slot and are not
                // gated on an accept-loop insert.
                None,
                None,
                recv_msg2_sent,
            )
            .await;
        });

        let (send_tx, send_rx) = mpsc::channel(crate::transport::tcp::pool::SEND_QUEUE_DEPTH);
        let (path_tx, path_rx) = mpsc::channel(crate::transport::tcp::pool::PATH_QUEUE_DEPTH);
        let send_task = tokio::spawn(tcp_send_loop(
            write_half,
            path_rx,
            send_rx,
            transport_id,
            send_key,
            id,
            self.pool.clone(),
            self.stats.clone(),
            msg2_sent,
        ));

        let conn = TcpConnection {
            send_tx: send_tx.clone(),
            path_tx,
            send_task,
            recv_task,
            mtu: mss_mtu,
            established_at: Instant::now(),
            direction: Direction::Outbound,
            id,
        };

        let mut pool = self.pool.lock().await;
        pool.insert(key, conn);

        self.stats.record_connection_established();
        self.stats.record_pool_outbound_added();

        debug!(
            transport_id = %self.transport_id,
            remote_addr = %addr,
            mss_mtu,
            "TCP connection established (connect-on-send)"
        );

        Ok(send_tx)
    }

    /// Close a specific connection asynchronously.
    ///
    /// Removes the connection from the pool and aborts its receive task. The
    /// writer is not aborted: dropping the queue lets it finish writing the
    /// frames already queued, such as a Disconnect sent just before this close,
    /// and then exit, which drops the write half and sends FIN. A detached
    /// timer aborts it if it is still writing after [`WRITER_DRAIN_TIMEOUT`],
    /// so this call never waits on the peer. Stopping the transport, and every
    /// teardown after a connection has failed, abort the writer instead and
    /// discard what it had queued; stopping also ends a writer still draining
    /// from an earlier close.
    pub async fn close_connection_async(&self, addr: &TransportAddr) {
        let mut pool = self.pool.lock().await;
        let key = key_for_remote(&pool, addr);
        if let Some(conn) = key.and_then(|key| pool.remove(&key)) {
            let TcpConnection {
                send_tx,
                path_tx,
                send_task,
                recv_task,
                direction,
                ..
            } = conn;
            drop(send_tx);
            drop(path_tx);
            recv_task.abort();
            self.draining.drain(send_task, WRITER_DRAIN_TIMEOUT);
            match direction {
                Direction::Inbound => self.stats.record_pool_inbound_removed(),
                Direction::Outbound => self.stats.record_pool_outbound_removed(),
            }
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                direction = ?direction,
                "TCP connection closed (close_connection)"
            );
        }
    }

    /// Initiate a non-blocking connection to a remote address.
    ///
    /// Spawns a background task that performs TCP connect with timeout,
    /// configures socket options, and reads MSS. The connection becomes
    /// available for `send_async()` once the task completes successfully.
    ///
    /// Poll `connection_state_sync()` to check progress.
    pub async fn connect_async(&self, addr: &TransportAddr) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // Already established?
        {
            let pool = self.pool.lock().await;
            if key_for_remote(&pool, addr).is_some() {
                return Ok(());
            }
        }

        // Already connecting?
        {
            let connecting = self.connecting.lock().await;
            if connecting.contains_key(addr) {
                return Ok(());
            }
        }

        // Validate address is UTF-8 before spawning (fail fast on bad input)
        addr.as_str()
            .ok_or_else(|| TransportError::InvalidAddress("not valid UTF-8".into()))?;
        let timeout_ms = self.config.connect_timeout_ms();
        let config = self.config.clone();
        let transport_id = self.transport_id;
        let remote_addr = addr.clone();
        let stats = self.stats.clone();

        debug!(
            transport_id = %transport_id,
            remote_addr = %remote_addr,
            timeout_ms,
            "Initiating background TCP connect"
        );

        let task = tokio::spawn(async move {
            // Resolve address (may involve DNS for hostnames)
            let socket_addrs: Vec<_> = resolve_socket_addrs(&remote_addr).await?.collect();

            // A refusal is logged with its OS error by connect_to_any_addr.
            // Failures are counted here, where they happen, as connect()
            // counts them; whoever later takes the result does not.
            let connected =
                connect_to_any_addr(transport_id, &remote_addr, &socket_addrs, timeout_ms).await;
            let stream = match connected {
                Ok(stream) => stream,
                Err(error @ TransportError::ConnectionRefused) => {
                    stats.record_connect_refused();
                    return Err(error);
                }
                Err(error @ TransportError::Timeout) => {
                    stats.record_connect_timeout();
                    debug!(
                        transport_id = %transport_id,
                        remote_addr = %remote_addr,
                        "Background TCP connect timed out"
                    );
                    return Err(error);
                }
                Err(error) => return Err(error),
            };

            // Configure socket options via socket2
            let std_stream = stream
                .into_std()
                .map_err(|e| TransportError::StartFailed(format!("into_std: {}", e)))?;
            configure_socket(&std_stream, &config)?;

            // Read TCP_MAXSEG for the logs; it bounds nothing
            let mss_mtu = read_mss_mtu(&std_stream, config.mtu());

            // Convert back to tokio
            let stream = TcpStream::from_std(std_stream)
                .map_err(|e| TransportError::StartFailed(format!("from_std: {}", e)))?;

            Ok((stream, mss_mtu))
        });

        let mut connecting = self.connecting.lock().await;
        connecting.insert(addr.clone(), ConnectingEntry { task });

        Ok(())
    }

    /// Query the state of a connection to a remote address.
    ///
    /// Checks both established and connecting pools. If a background
    /// connect task has completed, promotes it to the established pool
    /// (spawning a receive loop) or reports the failure.
    ///
    /// This method is synchronous but uses `try_lock` internally.
    /// Returns `ConnectionState::Connecting` if locks can't be acquired.
    pub fn connection_state_sync(&self, addr: &TransportAddr) -> ConnectionState {
        // Check established pool first
        if let Ok(pool) = self.pool.try_lock() {
            if key_for_remote(&pool, addr).is_some() {
                return ConnectionState::Connected;
            }
        } else {
            return ConnectionState::Connecting; // can't tell, assume still going
        }

        // Check connecting pool
        let mut connecting = match self.connecting.try_lock() {
            Ok(c) => c,
            Err(_) => return ConnectionState::Connecting,
        };

        let entry = match connecting.get_mut(addr) {
            Some(e) => e,
            None => return ConnectionState::None,
        };

        // Check if the background task has completed
        if !entry.task.is_finished() {
            return ConnectionState::Connecting;
        }

        // Task is done — take the result and remove from connecting pool.
        // We need to poll the finished task. Since it's finished, we use
        // now_or_never to get the result without blocking.
        let addr_clone = addr.clone();
        let task = connecting.remove(&addr_clone).unwrap().task;

        // Use futures::FutureExt::now_or_never or block_on for the finished task.
        // Since the task is finished, we can safely poll it.
        match task.now_or_never() {
            Some(Ok(Ok((stream, mss_mtu)))) => {
                // Promote to established pool
                self.promote_connection(addr, stream, mss_mtu);
                ConnectionState::Connected
            }
            Some(Ok(Err(e))) => ConnectionState::Failed(format!("{}", e)),
            Some(Err(e)) => {
                // JoinError (panic or cancel)
                ConnectionState::Failed(format!("task failed: {}", e))
            }
            None => {
                // Shouldn't happen since is_finished() was true
                ConnectionState::Connecting
            }
        }
    }

    /// Promote a completed background connection to the established pool.
    ///
    /// Splits the stream, spawns a receive loop, and inserts into the pool.
    /// Called from `connection_state_sync()` when a background task completes.
    fn promote_connection(&self, addr: &TransportAddr, stream: TcpStream, mss_mtu: u16) {
        let conn = self.outbound_connection(addr, stream, mss_mtu);

        // Use try_lock since we're in a sync context and the pool
        // should be available (connection_state_sync already checked it)
        if let Ok(mut pool) = self.pool.try_lock() {
            pool.insert(PoolKey::outbound(addr.clone()), conn);
            self.record_promoted(addr, mss_mtu);
        } else {
            // Pool locked — abort the recv task, connection will be retried
            conn.recv_task.abort();
            conn.send_task.abort();
            warn!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                "Failed to promote connection (pool locked)"
            );
        }
    }

    /// Build the pool entry for a finished background connect: split the
    /// stream and spawn its receive loop and writer task.
    fn outbound_connection(
        &self,
        addr: &TransportAddr,
        stream: TcpStream,
        mss_mtu: u16,
    ) -> TcpConnection {
        let (read_half, write_half) = stream.into_split();

        let transport_id = self.transport_id;
        let packet_tx = self.packet_tx.clone();
        let pool = self.pool.clone();
        let recv_stats = self.stats.clone();
        let key = PoolKey::outbound(addr.clone());
        let recv_key = key.clone();
        let send_key = key;
        let id = next_conn_id();
        let msg2_sent = Arc::new(AtomicBool::new(false));
        let recv_msg2_sent = msg2_sent.clone();

        let recv_task = tokio::spawn(async move {
            tcp_receive_loop(
                read_half,
                transport_id,
                recv_key,
                id,
                packet_tx,
                pool,
                recv_stats,
                Direction::Outbound,
                // Outbound connections hold no inbound slot and are not
                // gated on an accept-loop insert.
                None,
                None,
                recv_msg2_sent,
            )
            .await;
        });

        let (send_tx, send_rx) = mpsc::channel(crate::transport::tcp::pool::SEND_QUEUE_DEPTH);
        let (path_tx, path_rx) = mpsc::channel(crate::transport::tcp::pool::PATH_QUEUE_DEPTH);
        let send_task = tokio::spawn(tcp_send_loop(
            write_half,
            path_rx,
            send_rx,
            transport_id,
            send_key,
            id,
            self.pool.clone(),
            self.stats.clone(),
            msg2_sent,
        ));

        TcpConnection {
            send_tx,
            path_tx,
            send_task,
            recv_task,
            mtu: mss_mtu,
            established_at: Instant::now(),
            direction: Direction::Outbound,
            id,
        }
    }

    /// Count and log a background connection that has entered the pool.
    fn record_promoted(&self, addr: &TransportAddr, mss_mtu: u16) {
        self.stats.record_connection_established();
        self.stats.record_pool_outbound_added();
        debug!(
            transport_id = %self.transport_id,
            remote_addr = %addr,
            mss_mtu,
            "TCP connection established (background connect)"
        );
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
        self.pool.lock().await.insert(
            PoolKey::outbound(remote.clone()),
            TcpConnection {
                send_tx: mpsc::channel(1).0,
                path_tx: mpsc::channel(1).0,
                send_task: tokio::spawn(async move {
                    let _guard = guard_tx;
                    std::future::pending::<()>().await
                }),
                recv_task: tokio::spawn(std::future::pending::<()>()),
                mtu: 1400,
                established_at: Instant::now(),
                direction: Direction::Outbound,
                id: next_conn_id(),
            },
        );
        self.stats.record_pool_outbound_added();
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
// Accepted Connections
// ============================================================================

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
pub(crate) const INBOUND_FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// Default and least deadline for each complete inbound frame after the first.
///
/// Without it, a remote that sends one well-formed frame and then goes
/// silent holds its inbound slot for as long as it keeps the socket open:
/// a frame that names no session is dropped by the node without closing
/// the transport. The node replaces this with the bound derived from its
/// own liveness timers (`link_silence_ms`) where that is longer; 64 s is that
/// bound at stock settings, and the least time a node may give a peer
/// (FRC-1301). A transport built outside the node keeps it.
pub(crate) const INBOUND_IDLE_TIMEOUT: Duration = Duration::from_secs(64);

/// Read deadlines for an inbound connection, which holds a capped pool
/// slot from accept.
///
/// Each deadline covers one complete frame, not a byte: a remote that
/// drips a frame slower than the deadline is dropped. The idle deadline
/// re-arms on every frame, so a connection carrying a live link, which
/// receives at least a heartbeat per interval, is never dropped by it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct InboundDeadline {
    /// Deadline from accept to the first complete frame.
    pub(crate) first_frame: Duration,
    /// Deadline for each later complete frame, from the end of the last.
    pub(crate) idle: Duration,
}

impl InboundDeadline {
    /// The deadline for the next read: `first` is true until a frame has
    /// been received.
    pub(crate) fn for_read(&self, first: bool) -> Duration {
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
    pub(crate) fn phase(first: bool) -> &'static str {
        if first { "first-frame" } else { "idle" }
    }
}

/// The source an inbound connection is counted under: an IPv4 address as
/// itself, an IPv4-mapped IPv6 address as its IPv4 form, and any other IPv6
/// address as its /64, since one host commonly holds a whole /64.
fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let prefix = u128::from(v6) & !((1u128 << 64) - 1);
            IpAddr::V6(prefix.into())
        }
        v4 => v4,
    }
}

/// How many pooled inbound connections come from the same source as `ip`.
fn inbound_from_source(pool: &pool::PoolMap, ip: IpAddr) -> usize {
    let source = source_of(ip);
    pool.iter()
        .filter(|(key, conn)| {
            conn.direction == Direction::Inbound
                && key
                    .remote
                    .as_str()
                    .and_then(|a| a.parse::<SocketAddr>().ok())
                    .is_some_and(|a| source_of(a.ip()) == source)
        })
        .count()
}

/// Whether `frame` is a msg2, by its version and phase nibbles.
fn is_msg2(frame: &[u8]) -> bool {
    frame
        .first()
        .is_some_and(|b| b >> 4 == FMP_VERSION && b & 0x0F == PHASE_MSG2)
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
