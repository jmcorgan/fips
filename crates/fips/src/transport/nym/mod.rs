//! Nym Mixnet Transport Implementation
//!
//! Provides Nym-based transport for FIPS peer communication using the
//! "Mixnet-As-Proxy" pattern. Traffic is routed through a local
//! nym-socks5-client SOCKS5 proxy into the Nym mixnet, providing
//! anonymity via Sphinx packet routing and timing obfuscation.
//!
//! ## Architecture
//!
//! Outbound-only: connects to remote TCP peers through the local
//! nym-socks5-client SOCKS5 proxy. Like TCP and Tor, each peer has its own
//! connection, and FMP frames are recovered from the stream with
//! `transport::framing`. Which connections there are, which one an address stands
//! for and how long one that nobody asks for is kept is decided in
//! `fips_core::transport::stream::table`, as for those. No inbound service is
//! supported.

pub mod stats;

use super::{
    ConnectionState, DiscoveredPeer, Lane, PacketTx, Transport, TransportError, TransportState,
    TransportType,
};
use crate::config::NymConfig;
#[cfg(test)]
use crate::transport::pool::Connection;
use crate::transport::pool::{Closing, Pool, Shared, stop_writers};
use crate::transport::socks5::{self, DialError, Proxied, Socks5Auth, Socks5Dialer, SocksTarget};
use fips_core::transport::stream::table::{ConnId, Limits, Unsent};
use fips_core::transport::stream::{PoolKey, unasked_timeout};
use fips_core::transport::{TransportAddr, TransportId};
use stats::NymStats;

use std::net::SocketAddr;
use std::sync::{Arc, MutexGuard};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tracing::{debug, info, warn};

// ============================================================================
// Nym Transport
// ============================================================================

/// Nym mixnet transport for FIPS.
///
/// Provides connection-oriented, reliable byte stream delivery through
/// the Nym mixnet via a local nym-socks5-client SOCKS5 proxy.
/// Outbound-only — no inbound service.
pub struct NymTransport {
    /// Unique transport identifier.
    transport_id: TransportId,
    /// Optional instance name (for named instances in config).
    name: Option<String>,
    /// Configuration.
    config: NymConfig,
    /// Current state.
    state: TransportState,
    /// The established connections, the pending connection attempts and the
    /// closed connections whose writer has not ended.
    pool: Arc<Pool>,
    /// Channel for delivering received packets to Node.
    packet_tx: PacketTx,
    /// Transport statistics.
    stats: Arc<NymStats>,
}

impl NymTransport {
    /// Create a new Nym transport.
    pub fn new(
        transport_id: TransportId,
        name: Option<String>,
        config: NymConfig,
        packet_tx: PacketTx,
    ) -> Self {
        let stats = Arc::new(NymStats::new());
        Self {
            transport_id,
            name,
            config,
            state: TransportState::Configured,
            pool: Arc::new(Pool::new(stats.clone())),
            packet_tx,
            stats,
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

    /// Get the transport statistics.
    pub fn stats(&self) -> &Arc<NymStats> {
        &self.stats
    }

    /// Start the transport asynchronously.
    ///
    /// Validates the SOCKS5 proxy address, waits for the nym-socks5-client to
    /// listen there, and transitions to Up. If the client does not come within the
    /// startup timeout the transport starts without it, with a warning, and
    /// connects fail until it is there.
    pub async fn start_async(&mut self) -> Result<(), TransportError> {
        if !self.state.can_start() {
            return Err(TransportError::AlreadyStarted);
        }

        self.state = TransportState::Starting;

        // Only what a dial came to is bounded. Nobody can dial in, so the table lets
        // nobody join that way. And a connection this end dialled has no read
        // deadline there, which Nym depends on: the mixnet makes a frame
        // legitimately slow.
        let connect_timeout = Duration::from_millis(self.config.connect_timeout_ms());
        self.pool.lock().set_limits(Limits {
            unasked: unasked_timeout(connect_timeout),
            ..Limits::default()
        });

        let socks5_addr = self.config.socks5_addr().to_string();
        validate_host_port(&socks5_addr, "socks5_addr")?;

        // Wait for nym-socks5-client to be ready by probing the SOCKS5 port
        let ready = self.wait_for_socks5_ready(&socks5_addr).await;
        if !ready {
            warn!(
                transport_id = %self.transport_id,
                socks5_addr = %socks5_addr,
                "Nym SOCKS5 client not reachable after waiting — starting anyway \
                 (connections will fail until it becomes available)"
            );
        }

        self.state = TransportState::Up;

        if let Some(ref name) = self.name {
            info!(
                name = %name,
                socks5_addr = %socks5_addr,
                mtu = self.config.mtu(),
                "Nym mixnet transport started"
            );
        } else {
            info!(
                socks5_addr = %socks5_addr,
                mtu = self.config.mtu(),
                "Nym mixnet transport started"
            );
        }

        Ok(())
    }

    /// Wait for the nym-socks5-client SOCKS5 proxy to become reachable.
    ///
    /// Probes the TCP port with exponential backoff. Returns true if the
    /// proxy is reachable within the timeout, false otherwise.
    async fn wait_for_socks5_ready(&self, socks5_addr: &str) -> bool {
        let max_wait = Duration::from_secs(self.config.startup_timeout_secs());
        let start = Instant::now();
        let mut delay = Duration::from_secs(1);

        info!(
            transport_id = %self.transport_id,
            socks5_addr = %socks5_addr,
            timeout_secs = max_wait.as_secs(),
            "Waiting for Nym SOCKS5 client to become ready..."
        );

        loop {
            match TcpStream::connect(socks5_addr).await {
                Ok(_) => {
                    info!(
                        transport_id = %self.transport_id,
                        socks5_addr = %socks5_addr,
                        elapsed_secs = start.elapsed().as_secs(),
                        "Nym SOCKS5 client is ready"
                    );
                    return true;
                }
                Err(e) => {
                    if start.elapsed() >= max_wait {
                        warn!(
                            transport_id = %self.transport_id,
                            socks5_addr = %socks5_addr,
                            error = %e,
                            elapsed_secs = start.elapsed().as_secs(),
                            "Nym SOCKS5 client not ready after timeout"
                        );
                        return false;
                    }
                    debug!(
                        transport_id = %self.transport_id,
                        socks5_addr = %socks5_addr,
                        error = %e,
                        retry_in_secs = delay.as_secs(),
                        "Nym SOCKS5 client not ready yet, retrying..."
                    );
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(10));
                }
            }
        }
    }

    /// Stop the transport asynchronously.
    pub async fn stop_async(&mut self) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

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
                "Nym connect aborted (transport stopping)"
            );
        }

        // Close all connections
        for mut left in conns {
            left.abort();
            let _ = (&mut left.conn.recv_task).await;
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %left.closed.entry.key.remote,
                "Nym connection closed (transport stopping)"
            );
        }

        stop_writers(closing).await;

        self.state = TransportState::Down;

        info!(
            transport_id = %self.transport_id,
            "Nym transport stopped"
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
        let frame = data.to_vec();
        match socks5::send(self.pool(), addr, lane, frame) {
            // The byte count is what was queued; bytes on the wire are recorded
            // by the writer task.
            Ok(()) => Ok(data.len()),
            Err(Unsent::NotConnected) => Err(TransportError::NotConnected),
            // Waiting for a place would block the caller on a peer that has
            // stopped reading.
            Err(Unsent::Full { depth }) => {
                self.stats.record_send_error();
                debug!(
                    transport_id = %self.transport_id,
                    remote_addr = %addr,
                    lane = ?lane,
                    depth,
                    "Nym outbound queue full; peer is not draining"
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
    /// seen is among that.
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
                "Nym connection closed (nobody asked for it)"
            );
        })
    }

    /// What the connections of this transport have in common.
    fn proxied(&self) -> Proxied<NymStats> {
        Proxied {
            label: "Nym",
            transport_id: self.transport_id,
            packet_tx: self.packet_tx.clone(),
            pool: self.pool.clone(),
            stats: self.stats.clone(),
            stopped: receive_loop_stopped,
        }
    }

    /// Reject a packet larger than the transport MTU before queueing it.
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

    /// Initiate a non-blocking connection to a remote address.
    ///
    /// Spawns a background task that performs SOCKS5 connect with timeout and
    /// configures socket options. The connection is in the pool, and
    /// `send_async()` finds it, as soon as it has opened. Does nothing if there is
    /// a connection to `addr` or one is being opened; an earlier connect that
    /// failed does not stand in the way.
    ///
    /// Poll `connection_state_sync()` to check progress. What came of the connect,
    /// a connection or the reason there is none, is dropped by the next call to the
    /// transport if nobody has asked, or sent on the connection, for the connect
    /// timeout, or for 30 s if that is longer. A connection dropped is closed.
    pub async fn connect_async(&self, addr: &TransportAddr) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        let target = parse_target_addr(addr)?;
        self.pool().dial(addr, |id| {
            let timeout_ms = self.config.connect_timeout_ms();
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                timeout_ms,
                "Initiating background Nym SOCKS5 connect"
            );
            let dialer = Socks5Dialer {
                proxy_addr: self.config.socks5_addr().to_string(),
                connect_timeout: Duration::from_millis(timeout_ms),
                auth: Socks5Auth::None,
            };
            let mtu = self.config.mtu();
            tokio::spawn(dial(self.proxied(), id, addr.clone(), dialer, target, mtu))
        });
        Ok(())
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

    /// Close a specific connection asynchronously.
    ///
    /// Aborts the receive task and lets the writer finish the frames already
    /// queued, within the time the table gives it, without waiting for it.
    /// Stopping the transport ends a writer still draining. This mirrors
    /// `TcpTransport::close_connection_async`.
    pub async fn close_connection_async(&self, addr: &TransportAddr) {
        let closing = self.pool().begin_close(&self.pool, addr);
        if let Some(Closing { recv_task, .. }) = closing {
            recv_task.abort();
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                "Nym connection closed"
            );
        }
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
        self.pool.lock().join(key, None, |_| Connection {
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

impl Transport for NymTransport {
    fn transport_id(&self) -> TransportId {
        self.transport_id
    }

    fn transport_type(&self) -> &TransportType {
        &TransportType::NYM
    }

    fn state(&self) -> TransportState {
        self.state
    }

    fn mtu(&self) -> u16 {
        self.config.mtu()
    }

    fn link_mtu(&self, _addr: &TransportAddr) -> u16 {
        self.config.mtu()
    }

    fn start(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use start_async() for Nym transport".into(),
        ))
    }

    fn stop(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use stop_async() for Nym transport".into(),
        ))
    }

    fn send(&self, _addr: &TransportAddr, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use send_async() for Nym transport".into(),
        ))
    }

    fn discover(&self) -> Result<Vec<DiscoveredPeer>, TransportError> {
        Ok(Vec::new())
    }

    fn accept_connections(&self) -> bool {
        false
    }
}

// ============================================================================
// Address Parsing
// ============================================================================

/// Parse a TransportAddr string into a shared SOCKS5 target address.
fn parse_target_addr(addr: &TransportAddr) -> Result<SocksTarget, TransportError> {
    let s = addr.as_str().ok_or_else(|| {
        TransportError::InvalidAddress("Nym address must be a valid UTF-8 string".into())
    })?;

    if let Ok(socket_addr) = s.parse::<SocketAddr>() {
        Ok(SocksTarget::Ip(socket_addr))
    } else {
        let (host, port_str) = s.rsplit_once(':').ok_or_else(|| {
            TransportError::InvalidAddress(format!("invalid address (expected host:port): {}", s))
        })?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| TransportError::InvalidAddress(format!("invalid port: {}", s)))?;
        Ok(SocksTarget::Hostname(host.to_string(), port))
    }
}

// ============================================================================
// Dialling
// ============================================================================

/// The task of dial `id`, which opens a connection to `remote`, that is to
/// `target`, through the proxy, and reports what it came to.
async fn dial(
    of: Proxied<NymStats>,
    id: ConnId,
    remote: TransportAddr,
    dialer: Socks5Dialer,
    target: SocksTarget,
    mtu: u16,
) {
    let opened = open(&of, &remote, &dialer, &target).await;
    if of.dialled(id, &remote, opened.map(|stream| (stream, mtu))) {
        debug!(
            transport_id = %of.transport_id,
            remote_addr = %remote,
            "Nym connection established (background connect)"
        );
    }
}

/// Dial `target`. A failure is counted and logged here, where it happens.
async fn open(
    of: &Proxied<NymStats>,
    remote: &TransportAddr,
    dialer: &Socks5Dialer,
    target: &SocksTarget,
) -> Result<TcpStream, TransportError> {
    let timeout_secs = dialer.connect_timeout.as_secs();
    let connect_start = Instant::now();
    debug!(
        transport_id = %of.transport_id,
        remote_addr = %remote,
        proxy = %dialer.proxy_addr,
        timeout_secs,
        "Nym SOCKS5 CONNECT starting (this may take several minutes through mixnet)"
    );

    match dialer.dial(target).await {
        Ok(stream) => {
            debug!(
                transport_id = %of.transport_id,
                remote_addr = %remote,
                elapsed_secs = connect_start.elapsed().as_secs(),
                "Nym SOCKS5 CONNECT succeeded"
            );
            Ok(stream)
        }
        Err(DialError::Socks(e)) => {
            of.stats.record_socks5_error();
            warn!(
                transport_id = %of.transport_id,
                remote_addr = %remote,
                error = %e,
                elapsed_secs = connect_start.elapsed().as_secs(),
                "Background Nym SOCKS5 connect failed"
            );
            Err(TransportError::ConnectionRefused)
        }
        Err(DialError::Timeout) => {
            of.stats.record_connect_timeout();
            warn!(
                transport_id = %of.transport_id,
                remote_addr = %remote,
                timeout_secs,
                elapsed_secs = connect_start.elapsed().as_secs(),
                "Background Nym SOCKS5 connect timed out after {}s",
                connect_start.elapsed().as_secs()
            );
            Err(TransportError::Timeout)
        }
        Err(DialError::Setup(e)) => Err(e),
    }
}

/// Log that the receive loop of the connection `key` names has stopped. Without a
/// direction, since there is only one.
fn receive_loop_stopped(transport_id: TransportId, key: &PoolKey) {
    debug!(
        transport_id = %transport_id,
        remote_addr = %key.remote,
        "Nym receive loop stopped"
    );
}

// ============================================================================
// Address Validation
// ============================================================================

/// Validate that a string is a valid host:port address.
fn validate_host_port(addr: &str, field: &str) -> Result<(), TransportError> {
    let parts: Vec<&str> = addr.rsplitn(2, ':').collect();
    if parts.len() != 2 {
        return Err(TransportError::InvalidAddress(format!(
            "{} must be host:port, got: {}",
            field, addr
        )));
    }
    let _port: u16 = parts[0].parse().map_err(|_| {
        TransportError::InvalidAddress(format!("{} has invalid port: {}", field, addr))
    })?;
    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[path = "tests/common.rs"]
mod test_common;

#[cfg(test)]
#[path = "tests/addr.rs"]
mod addr_tests;

#[cfg(test)]
#[path = "tests/start.rs"]
mod start_tests;

#[cfg(test)]
#[path = "tests/connect.rs"]
mod connect_tests;

#[cfg(test)]
#[path = "tests/send.rs"]
mod send_tests;

#[cfg(test)]
#[path = "tests/close.rs"]
mod close_tests;
