//! Tor Transport Implementation
//!
//! Provides Tor-based transport for FIPS peer communication. Supports
//! three modes:
//!
//! - **socks5**: Outbound-only connections through a Tor SOCKS5 proxy
//!   to both clearnet peers and .onion hidden services.
//! - **control_port**: Outbound via SOCKS5 plus control port connection
//!   for Tor daemon monitoring (bootstrap status, traffic stats, network liveness).
//! - **directory**: Inbound via a Tor-managed `HiddenServiceDir` onion
//!   service, outbound via SOCKS5. No control port needed; enables
//!   Tor's `Sandbox 1` mode. Reads `.onion` address from hostname file.
//!
//! ## Architecture
//!
//! Like TCP, each peer has its own connection. The transport reuses FMP
//! stream framing from `transport::framing` and follows the same connection
//! pool pattern as the TCP transport. Inbound connections arrive via a local
//! TCP listener that the Tor daemon forwards onion service traffic to.

pub mod control;
pub mod stats;

#[cfg(test)]
mod mock_control;

use super::{
    ConnectionState, DiscoveredPeer, Lane, PacketTx, Transport, TransportError, TransportState,
    TransportType,
};
use crate::config::TorConfig;
use crate::transport::socks5::{
    ConnectingEntry, ConnectingPool, DialError, PATH_QUEUE_DEPTH, ProxiedConnection, ProxiedPool,
    SEND_QUEUE_DEPTH, Socks5Auth, Socks5Dialer, SocksTarget, existing_sender, is_pooled,
    poll_connecting, proxied_receive_loop, proxied_send_loop,
};
use crate::transport::stream::{ConnId, DrainingWriters, WRITER_DRAIN_TIMEOUT, next_conn_id};
use crate::transport::tcp::{INBOUND_FIRST_FRAME_TIMEOUT, INBOUND_IDLE_TIMEOUT, InboundDeadline};
use crate::utils::accept;
use control::{ControlAuth, TorControlClient, TorMonitoringInfo};
use fips_core::transport::{TransportAddr, TransportId};
use stats::TorStats;

use socket2::TcpKeepalive;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

// ============================================================================
// Address Parsing
// ============================================================================

/// Parse a TransportAddr string into a shared SOCKS5 target address.
///
/// If the address contains ".onion:", parse as an onion hostname.
/// If it parses as a numeric IP:port, use an IP target.
/// Otherwise, treat as a clearnet hostname:port for Tor-side DNS resolution.
/// Onion and clearnet hostnames both become `SocksTarget::Hostname` — they
/// were already dialed identically (`connect_with_password` with a domain
/// target) — while the per-transport parse rules (onion detection, the
/// fully-qualified-hostname requirement) are preserved here.
fn parse_tor_addr(addr: &TransportAddr) -> Result<SocksTarget, TransportError> {
    let s = addr.as_str().ok_or_else(|| {
        TransportError::InvalidAddress("Tor address must be a valid UTF-8 string".into())
    })?;

    if s.contains(".onion:") {
        // Parse "hostname.onion:port"
        let (host, port_str) = s.rsplit_once(':').ok_or_else(|| {
            TransportError::InvalidAddress(format!("invalid onion address: {}", s))
        })?;
        let port: u16 = port_str.parse().map_err(|_| {
            TransportError::InvalidAddress(format!("invalid port in onion address: {}", s))
        })?;
        Ok(SocksTarget::Hostname(host.to_string(), port))
    } else if let Ok(socket_addr) = s.parse::<SocketAddr>() {
        // Numeric IP:port
        Ok(SocksTarget::Ip(socket_addr))
    } else {
        // Hostname:port — pass through SOCKS5 for Tor-side DNS resolution
        let (host, port_str) = s.rsplit_once(':').ok_or_else(|| {
            TransportError::InvalidAddress(format!("invalid address (expected host:port): {}", s))
        })?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| TransportError::InvalidAddress(format!("invalid port: {}", s)))?;
        if !host.contains('.') {
            return Err(TransportError::InvalidAddress(format!(
                "hostname must be fully qualified (contain a dot): {}",
                host
            )));
        }
        Ok(SocksTarget::Hostname(host.to_string(), port))
    }
}

// ============================================================================
// Connection Pool
// ============================================================================

/// Direction of a pooled Tor connection, used to drive separate
/// `pool_inbound` / `pool_outbound` accounting for the
/// `max_inbound_connections` admission cap on the onion-service side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    /// Inbound — accepted by the onion service listener.
    Inbound,
    /// Outbound — initiated via SOCKS5 connect to a remote onion.
    Outbound,
}

// ============================================================================
// Tor Transport
// ============================================================================

/// Tor transport for FIPS.
///
/// Provides connection-oriented, reliable byte stream delivery over Tor.
/// In `socks5` mode, outbound-only through a SOCKS5 proxy. In
/// `control_port` mode, outbound via SOCKS5 plus control-port monitoring,
/// with no inbound onion service. In `directory` mode, outbound via SOCKS5
/// plus inbound through a Tor-managed `HiddenServiceDir` onion service.
pub struct TorTransport {
    /// Unique transport identifier.
    transport_id: TransportId,
    /// Optional instance name (for named instances in config).
    name: Option<String>,
    /// Configuration.
    config: TorConfig,
    /// Current state.
    state: TransportState,
    /// Connection pool: addr -> per-connection state.
    pool: ProxiedPool<Direction>,
    /// Pending connection attempts: addr -> background connect task.
    connecting: ConnectingPool,
    /// Channel for delivering received packets to Node.
    packet_tx: PacketTx,
    /// Transport statistics.
    stats: Arc<TorStats>,
    /// Writers of deliberately closed connections still finishing their
    /// queues, which `stop_async` must also stop.
    draining: DrainingWriters,
    /// Accept loop task handle (active when onion service is running).
    accept_task: Option<JoinHandle<()>>,
    /// Onion service hostname (e.g., "abcdef...xyz.onion").
    /// Set in directory mode from the Tor-managed hostname file.
    onion_address: Option<String>,
    /// Control port client (monitoring queries).
    control_client: Option<Arc<Mutex<TorControlClient>>>,
    /// Cached Tor daemon monitoring info, updated by background task.
    cached_monitoring: Arc<std::sync::RwLock<Option<TorMonitoringInfo>>>,
    /// Background monitoring task handle.
    monitoring_task: Option<JoinHandle<()>>,
    /// Longest wait for each complete inbound onion frame after the first.
    /// Defaults to `INBOUND_IDLE_TIMEOUT`; the node sets it from its
    /// liveness timers.
    idle_timeout: Duration,
    /// Deadline from accept to the first complete inbound onion frame.
    /// Defaults to `INBOUND_FIRST_FRAME_TIMEOUT`; overridable only from tests.
    first_frame_timeout: Duration,
}

impl TorTransport {
    /// Create a new Tor transport.
    pub fn new(
        transport_id: TransportId,
        name: Option<String>,
        config: TorConfig,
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
            stats: Arc::new(TorStats::new()),
            draining: DrainingWriters::default(),
            accept_task: None,
            onion_address: None,
            control_client: None,
            cached_monitoring: Arc::new(std::sync::RwLock::new(None)),
            monitoring_task: None,
            idle_timeout: INBOUND_IDLE_TIMEOUT,
            first_frame_timeout: INBOUND_FIRST_FRAME_TIMEOUT,
        }
    }

    /// Set the inbound idle deadline for the onion listener: the longest an
    /// accepted connection may go, after its first frame, without delivering
    /// another complete frame.
    ///
    /// The node derives it from its own link-liveness timers, so it never
    /// drops a connection carrying a link the node would keep. Takes effect
    /// at the next `start_async()`.
    pub fn set_inbound_idle_timeout(&mut self, d: Duration) {
        self.idle_timeout = d;
    }

    /// The inbound idle deadline the onion accept loop will use.
    #[cfg(test)]
    pub(crate) fn inbound_idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Override the onion listener's accept-to-first-frame deadline.
    ///
    /// Test-only, as `TcpTransport::set_first_frame_timeout` is: the accept
    /// loop reads this field when `start_async()` builds its deadline, so
    /// there is no other way to drive the deadline at a duration a unit test
    /// can wait for.
    #[cfg(test)]
    pub(crate) fn set_first_frame_timeout(&mut self, d: Duration) {
        self.first_frame_timeout = d;
    }

    /// Get the instance name (if configured as a named instance).
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// This transport's configured part in a link's paths.
    pub fn role(&self) -> crate::config::TransportRole {
        self.config.role
    }

    /// Get the onion service address (if active).
    pub fn onion_address(&self) -> Option<&str> {
        self.onion_address.as_deref()
    }

    /// Get the transport statistics.
    pub fn stats(&self) -> &Arc<TorStats> {
        &self.stats
    }

    /// Get the cached Tor daemon monitoring info (if available).
    pub fn cached_monitoring(&self) -> Option<TorMonitoringInfo> {
        self.cached_monitoring.read().ok()?.clone()
    }

    /// Get the Tor transport mode.
    pub fn mode(&self) -> &str {
        self.config.mode()
    }

    /// Start the transport asynchronously.
    ///
    /// In `socks5` mode: validates config and transitions to Up.
    /// In `control_port` mode: also connects to the Tor control port
    /// and authenticates for monitoring.
    /// In `directory` mode: reads .onion address from hostname file,
    /// binds a listener, and spawns an accept loop for inbound.
    pub async fn start_async(&mut self) -> Result<(), TransportError> {
        if !self.state.can_start() {
            return Err(TransportError::AlreadyStarted);
        }

        self.state = TransportState::Starting;

        // Validate SOCKS5 address format (all modes need it for outbound)
        let socks5_addr = self.config.socks5_addr().to_string();
        validate_host_port(&socks5_addr, "socks5_addr")?;

        let mode = self.config.mode().to_string();
        match mode.as_str() {
            "socks5" => {
                // Reject inbound service configs in socks5 mode
                if self.config.directory_service.is_some() {
                    return Err(TransportError::StartFailed(
                        "directory_service config requires mode 'directory', not 'socks5'".into(),
                    ));
                }
                self.state = TransportState::Up;
            }
            "control_port" => {
                self.start_control_port_mode().await?;
            }
            "directory" => {
                self.start_directory_mode().await?;
            }
            other => {
                return Err(TransportError::StartFailed(format!(
                    "unsupported Tor mode '{}' (expected 'socks5', 'control_port', or 'directory')",
                    other
                )));
            }
        }

        if let Some(ref name) = self.name {
            info!(
                name = %name,
                mode = %mode,
                socks5_addr = %socks5_addr,
                onion_address = ?self.onion_address,
                mtu = self.config.mtu(),
                "Tor transport started"
            );
        } else {
            info!(
                mode = %mode,
                socks5_addr = %socks5_addr,
                onion_address = ?self.onion_address,
                mtu = self.config.mtu(),
                "Tor transport started"
            );
        }

        Ok(())
    }

    /// Start control_port mode: connect to control port and authenticate
    /// for monitoring queries.
    async fn start_control_port_mode(&mut self) -> Result<(), TransportError> {
        let control_addr = self.config.control_addr().to_string();
        // Unix socket paths start with / or ./ — skip host:port validation
        if !control_addr.starts_with('/') && !control_addr.starts_with("./") {
            validate_host_port(&control_addr, "control_addr")?;
        }

        // Connect to Tor control port
        let mut client = TorControlClient::connect(&control_addr)
            .await
            .map_err(|e| {
                self.stats.record_control_error();
                TransportError::StartFailed(format!("Tor control port: {}", e))
            })?;

        // Authenticate
        let auth = ControlAuth::from_config(self.config.control_auth(), self.config.cookie_path())
            .map_err(|e| TransportError::StartFailed(format!("Tor auth config: {}", e)))?;

        client.authenticate(&auth).await.map_err(|e| {
            self.stats.record_control_error();
            TransportError::StartFailed(format!("Tor authentication: {}", e))
        })?;

        // Store control client (used for monitoring queries)
        self.control_client = Some(Arc::new(Mutex::new(client)));
        self.state = TransportState::Up;
        self.spawn_monitoring_task(control_addr, auth);

        Ok(())
    }

    /// Start directory mode: read .onion address from Tor-managed hostname
    /// file, bind a local listener, and spawn the accept loop.
    ///
    /// In directory mode, Tor manages the onion service via `HiddenServiceDir`
    /// in torrc. No control port connection is needed. This enables Tor's
    /// `Sandbox 1` mode (strongest single hardening option).
    async fn start_directory_mode(&mut self) -> Result<(), TransportError> {
        let dir_config = self.config.directory_service.clone().unwrap_or_default();

        // Read .onion address from Tor-managed hostname file
        let hostname_file = dir_config.hostname_file();
        let onion_addr = std::fs::read_to_string(hostname_file)
            .map_err(|e| {
                TransportError::StartFailed(format!(
                    "failed to read onion hostname from '{}': {} \
                     (ensure HiddenServiceDir is configured in torrc and Tor has started)",
                    hostname_file, e
                ))
            })?
            .trim()
            .to_string();

        if onion_addr.is_empty() || !onion_addr.ends_with(".onion") {
            return Err(TransportError::StartFailed(format!(
                "invalid onion address in '{}': '{}'",
                hostname_file, onion_addr
            )));
        }

        self.onion_address = Some(onion_addr.clone());

        // Bind local listener (must match HiddenServicePort target in torrc)
        let bind_addr = dir_config.bind_addr();
        let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
            TransportError::StartFailed(format!(
                "failed to bind directory-mode listener on {}: {}",
                bind_addr, e
            ))
        })?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| TransportError::StartFailed(format!("failed to get local addr: {}", e)))?;

        info!(
            onion_address = %onion_addr,
            local_addr = %local_addr,
            hostname_file = %hostname_file,
            "Directory-mode onion service active"
        );

        // Spawn accept loop (same as control_port mode)
        let transport_id = self.transport_id;
        let packet_tx = self.packet_tx.clone();
        let pool = self.pool.clone();
        let mtu = self.config.mtu();
        let max_inbound = self.config.max_inbound_connections();
        let stats = self.stats.clone();
        let deadline = InboundDeadline {
            first_frame: self.first_frame_timeout,
            idle: self.idle_timeout,
        };

        let accept_handle = tokio::spawn(async move {
            tor_accept_loop(
                listener,
                transport_id,
                packet_tx,
                pool,
                mtu,
                max_inbound,
                deadline,
                stats,
            )
            .await;
        });

        self.accept_task = Some(accept_handle);
        self.state = TransportState::Up;

        // Optionally connect to control port for monitoring (non-fatal)
        if self.config.control_addr.is_some() {
            self.try_connect_control_port().await;
        }

        Ok(())
    }

    /// Attempt to connect to the Tor control port for monitoring.
    /// Non-fatal: logs a warning on failure and continues without monitoring.
    async fn try_connect_control_port(&mut self) {
        let control_addr = self.config.control_addr().to_string();
        if !control_addr.starts_with('/')
            && !control_addr.starts_with("./")
            && let Err(e) = validate_host_port(&control_addr, "control_addr")
        {
            warn!(
                transport_id = %self.transport_id,
                error = %e,
                "Tor control port address invalid, monitoring disabled"
            );
            return;
        }

        let client = match TorControlClient::connect(&control_addr).await {
            Ok(c) => c,
            Err(e) => {
                warn!(
                    transport_id = %self.transport_id,
                    addr = %control_addr,
                    error = %e,
                    "Tor control port connect failed, monitoring disabled"
                );
                return;
            }
        };

        let auth =
            match ControlAuth::from_config(self.config.control_auth(), self.config.cookie_path()) {
                Ok(a) => a,
                Err(e) => {
                    warn!(
                        transport_id = %self.transport_id,
                        error = %e,
                        "Tor control auth config error, monitoring disabled"
                    );
                    return;
                }
            };

        let mut client = client;
        if let Err(e) = client.authenticate(&auth).await {
            warn!(
                transport_id = %self.transport_id,
                error = %e,
                "Tor control port auth failed, monitoring disabled"
            );
            return;
        }

        info!(
            transport_id = %self.transport_id,
            addr = %control_addr,
            "Tor control port connected (monitoring enabled)"
        );

        self.control_client = Some(Arc::new(Mutex::new(client)));
        self.spawn_monitoring_task(control_addr, auth);
    }

    /// Stop the transport asynchronously.
    ///
    /// Aborts the accept loop (if running), closes all connections,
    /// and transitions to Down.
    pub async fn stop_async(&mut self) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // Abort accept loop (if running)
        if let Some(task) = self.accept_task.take() {
            task.abort();
            let _ = task.await;
            debug!(
                transport_id = %self.transport_id,
                "Onion service accept loop stopped"
            );
        }

        // Abort monitoring task (if running)
        if let Some(task) = self.monitoring_task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Ok(mut w) = self.cached_monitoring.write() {
            *w = None;
        }

        self.control_client = None;
        self.onion_address = None;

        // Abort pending connection attempts
        let mut connecting = self.connecting.lock().await;
        for (addr, entry) in connecting.drain() {
            entry.task.abort();
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                "Tor connect aborted (transport stopping)"
            );
        }
        drop(connecting);

        // Close all connections. The receive-loop cleanup would
        // normally decrement pool_inbound / pool_outbound, but
        // aborting the task skips that path; decrement explicitly
        // here using the direction we stored on the connection record.
        let mut pool = self.pool.lock().await;
        for (addr, conn) in pool.drain() {
            conn.recv_task.abort();
            conn.send_task.abort();
            let _ = conn.recv_task.await;
            match conn.meta {
                Direction::Inbound => self.stats.record_pool_inbound_removed(),
                Direction::Outbound => self.stats.record_pool_outbound_removed(),
            }
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                direction = ?conn.meta,
                "Tor connection closed (transport stopping)"
            );
        }
        drop(pool);

        // Writers of connections closed before the stop are out of the pool,
        // so the loop above does not reach them.
        self.draining.stop().await;

        self.state = TransportState::Down;

        info!(
            transport_id = %self.transport_id,
            "Tor transport stopped"
        );

        Ok(())
    }

    /// Spawn a background task that periodically queries the Tor control
    /// port for daemon status and caches the result.
    ///
    /// When a query leaves the connection out of step, the cached result is
    /// cleared and the next round opens a new connection to `control_addr`
    /// and authenticates with `auth` before querying again.
    fn spawn_monitoring_task(&mut self, control_addr: String, auth: ControlAuth) {
        let Some(client) = self.control_client.clone() else {
            return;
        };
        let cache = self.cached_monitoring.clone();
        let stats = self.stats.clone();
        let transport_id = self.transport_id;

        let handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            let mut last_bootstrap: u8 = 0;
            let mut last_liveness = String::new();
            let mut was_dormant = false;
            let mut stall_warned = false;
            let mut reconnect_warned = false;
            let started_at = Instant::now();

            loop {
                interval.tick().await;
                let mut guard = client.lock().await;
                if guard.is_out_of_step() {
                    match reconnect_control(&control_addr, &auth).await {
                        Ok(fresh) => {
                            *guard = fresh;
                            reconnect_warned = false;
                            info!(
                                transport_id = %transport_id,
                                addr = %control_addr,
                                "Tor control port reconnected"
                            );
                        }
                        Err(e) => {
                            stats.record_control_error();
                            if reconnect_warned {
                                debug!(
                                    transport_id = %transport_id,
                                    error = %e,
                                    "Tor control port reconnect failed again"
                                );
                            } else {
                                warn!(
                                    transport_id = %transport_id,
                                    addr = %control_addr,
                                    error = %e,
                                    "Tor control port reconnect failed, will retry"
                                );
                                reconnect_warned = true;
                            }
                            continue;
                        }
                    }
                }
                match guard.monitoring_snapshot().await {
                    Ok(info) => {
                        // Log bootstrap milestones
                        for &milestone in &[25u8, 50, 75, 100] {
                            if info.bootstrap >= milestone && last_bootstrap < milestone {
                                info!(
                                    transport_id = %transport_id,
                                    bootstrap = info.bootstrap,
                                    "Tor bootstrap {}%",
                                    milestone
                                );
                            }
                        }

                        // Bootstrap stall warning
                        if info.bootstrap < 100
                            && started_at.elapsed() > Duration::from_secs(60)
                            && !stall_warned
                        {
                            warn!(
                                transport_id = %transport_id,
                                bootstrap = info.bootstrap,
                                "Tor bootstrap stalled — not at 100% after 60s"
                            );
                            stall_warned = true;
                        }
                        if info.bootstrap == 100 {
                            stall_warned = false;
                        }

                        last_bootstrap = info.bootstrap;

                        // Network liveness transitions
                        if !last_liveness.is_empty() && info.network_liveness != last_liveness {
                            warn!(
                                transport_id = %transport_id,
                                from = %last_liveness,
                                to = %info.network_liveness,
                                "Tor network liveness changed"
                            );
                        }
                        last_liveness = info.network_liveness.clone();

                        // Dormant mode entry
                        if info.dormant && !was_dormant {
                            warn!(
                                transport_id = %transport_id,
                                "Tor daemon entered dormant mode"
                            );
                        }
                        was_dormant = info.dormant;

                        if let Ok(mut w) = cache.write() {
                            *w = Some(info);
                        }
                    }
                    Err(e) => {
                        stats.record_control_error();
                        warn!(
                            transport_id = %transport_id,
                            error = %e,
                            "Tor monitoring query failed"
                        );
                        if let Ok(mut w) = cache.write() {
                            *w = None;
                        }
                    }
                }
            }
        });

        self.monitoring_task = Some(handle);
    }

    /// Send a packet asynchronously.
    ///
    /// If no connection exists to the given address, performs connect-on-send:
    /// establishes a new connection through the SOCKS5 proxy, configures
    /// socket options, splits the stream, spawns a receive task, and stores
    /// the connection in the pool.
    pub async fn send_async(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }
        self.check_mtu(data)?;

        // Get or create connection
        let send_tx = {
            let pool = self.pool.lock().await;
            pool.get(addr).map(|c| c.send_tx.clone())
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
        let send_tx = existing_sender(&self.pool, &self.connecting, addr, lane, |stream, mtu| {
            let conn = self.outbound_connection(addr, stream, mtu);
            self.record_promoted(addr);
            conn
        })
        .await
        .ok_or(TransportError::NotConnected)?;
        self.enqueue(addr, lane, &send_tx, data)
    }

    /// Whether the pool holds a connection to `addr`: true exactly when
    /// [`send_existing`](Self::send_existing) finds one there without
    /// promoting a finished background connect.
    ///
    /// Reads only: a finished background connect is not moved into the pool,
    /// and the pool lock is awaited rather than tried.
    pub async fn has_connection(&self, addr: &TransportAddr) -> bool {
        is_pooled(&self.pool, addr).await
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

    /// Queue one packet for the writer task of the connection to `addr`, in
    /// `send_tx`, its queue for `lane`.
    fn enqueue(
        &self,
        addr: &TransportAddr,
        lane: Lane,
        send_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        // Queue the frame for the connection's writer task. `try_send`, not
        // `send`: awaiting a full queue would reinstate the block this removes
        // one level up. The byte count is what was queued; bytes on the wire
        // are recorded by the writer task.
        match send_tx.try_send(data.to_vec()) {
            Ok(()) => Ok(data.len()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                self.stats.record_send_error();
                debug!(
                    transport_id = %self.transport_id,
                    remote_addr = %addr,
                    lane = ?lane,
                    depth = send_tx.max_capacity(),
                    "Tor outbound queue full; peer is not draining"
                );
                Err(TransportError::SendFailed(
                    "outbound queue full: peer not draining".to_string(),
                ))
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                self.stats.record_send_error();
                Err(TransportError::SendFailed(
                    "connection writer gone".to_string(),
                ))
            }
        }
    }

    /// Establish a new connection through the SOCKS5 proxy.
    ///
    /// Performs SOCKS5 CONNECT to the target via the proxy, configures
    /// socket options, splits the stream, spawns a receive task, and
    /// stores in the pool.
    async fn connect(
        &self,
        addr: &TransportAddr,
    ) -> Result<tokio::sync::mpsc::Sender<Vec<u8>>, TransportError> {
        let tor_addr = parse_tor_addr(addr)?;
        let proxy_addr = self.config.socks5_addr();
        let timeout_ms = self.config.connect_timeout_ms();

        debug!(
            transport_id = %self.transport_id,
            remote_addr = %addr,
            proxy = %proxy_addr,
            timeout_secs = timeout_ms / 1000,
            "Connecting via Tor SOCKS5"
        );

        // SOCKS5 CONNECT through proxy with timeout.
        // Uses username/password auth for stream isolation: each destination
        // gets its own Tor circuit via IsolateSOCKSAuth. The credentials are
        // not verified by Tor — they serve purely as circuit isolation keys.
        let dialer = Socks5Dialer {
            proxy_addr: proxy_addr.to_string(),
            connect_timeout: Duration::from_millis(timeout_ms),
            auth: Socks5Auth::Password {
                username: "fips".to_string(),
                password: addr.to_string(),
            },
        };

        let connect_start = Instant::now();
        let stream = match dialer.dial(&tor_addr).await {
            Ok(stream) => stream,
            Err(DialError::Socks(e)) => {
                // A SOCKS5 REP=0x05 reply is a genuine connection refusal;
                // every other failure mode (unreachable proxy, ruleset,
                // protocol/parse, I/O) is a generic SOCKS5 error.
                if matches!(e, tokio_socks::Error::ConnectionRefused) {
                    self.stats.record_connect_refused();
                } else {
                    self.stats.record_socks5_error();
                }
                warn!(
                    transport_id = %self.transport_id,
                    remote_addr = %addr,
                    error = %e,
                    elapsed_secs = connect_start.elapsed().as_secs(),
                    "Tor SOCKS5 connection failed"
                );
                return Err(TransportError::ConnectionRefused);
            }
            Err(DialError::Timeout) => {
                self.stats.record_connect_timeout();
                warn!(
                    transport_id = %self.transport_id,
                    remote_addr = %addr,
                    timeout_secs = timeout_ms / 1000,
                    "Tor SOCKS5 connection timed out"
                );
                return Err(TransportError::Timeout);
            }
            Err(DialError::Setup(e)) => return Err(e),
        };

        // Split and spawn receive task
        let (read_half, write_half) = stream.into_split();

        let transport_id = self.transport_id;
        let packet_tx = self.packet_tx.clone();
        let pool = self.pool.clone();
        let recv_stats = self.stats.clone();
        let remote_addr = addr.clone();
        let mtu = self.config.mtu();
        let id = next_conn_id();

        let recv_task = tokio::spawn(async move {
            tor_receive_loop(
                read_half,
                transport_id,
                remote_addr.clone(),
                id,
                packet_tx,
                pool,
                recv_stats,
                Direction::Outbound,
                // An outbound connection holds no capped inbound slot and is
                // not gated on an accept-loop insert.
                None,
                None,
            )
            .await;
        });

        let (send_tx, send_rx) = tokio::sync::mpsc::channel(SEND_QUEUE_DEPTH);
        let (path_tx, path_rx) = tokio::sync::mpsc::channel(PATH_QUEUE_DEPTH);
        let send_task = tokio::spawn(proxied_send_loop(
            write_half,
            path_rx,
            send_rx,
            transport_id,
            addr.clone(),
            id,
            self.pool.clone(),
            self.stats.clone(),
            "Tor",
            |stats: &TorStats, meta: &Direction| match meta {
                Direction::Inbound => stats.record_pool_inbound_removed(),
                Direction::Outbound => stats.record_pool_outbound_removed(),
            },
        ));

        let conn = ProxiedConnection {
            send_tx: send_tx.clone(),
            path_tx,
            send_task,
            recv_task,
            mtu,
            established_at: Instant::now(),
            meta: Direction::Outbound,
            id,
        };

        let mut pool = self.pool.lock().await;
        pool.insert(addr.clone(), conn);

        self.stats.record_connection_established();
        self.stats.record_pool_outbound_added();

        info!(
            transport_id = %self.transport_id,
            remote_addr = %addr,
            elapsed_secs = connect_start.elapsed().as_secs(),
            "Tor circuit established via SOCKS5"
        );

        Ok(send_tx)
    }

    /// Initiate a non-blocking connection to a remote address.
    ///
    /// Spawns a background task that performs SOCKS5 connect with timeout,
    /// configures socket options, and returns the configured stream. The
    /// connection becomes available for `send_async()` once the task
    /// completes successfully.
    ///
    /// Poll `connection_state_sync()` to check progress.
    pub async fn connect_async(&self, addr: &TransportAddr) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // Already established?
        {
            let pool = self.pool.lock().await;
            if pool.contains_key(addr) {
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

        let tor_addr = parse_tor_addr(addr)?;
        let proxy_addr = self.config.socks5_addr().to_string();
        let timeout_ms = self.config.connect_timeout_ms();
        let transport_id = self.transport_id;
        let remote_addr = addr.clone();
        let config = self.config.clone();
        let stats = self.stats.clone();

        debug!(
            transport_id = %transport_id,
            remote_addr = %remote_addr,
            timeout_ms,
            "Initiating background Tor SOCKS5 connect"
        );

        // Stream isolation key for this destination
        let isolation_key = addr.to_string();

        let task = tokio::spawn(async move {
            // SOCKS5 CONNECT through proxy with timeout.
            // Uses username/password auth for stream isolation (see connect()).
            let dialer = Socks5Dialer {
                proxy_addr,
                connect_timeout: Duration::from_millis(timeout_ms),
                auth: Socks5Auth::Password {
                    username: "fips".to_string(),
                    password: isolation_key,
                },
            };

            let stream = match dialer.dial(&tor_addr).await {
                Ok(stream) => stream,
                Err(DialError::Socks(e)) => {
                    // Mirror the synchronous path: count a genuine REP=0x05
                    // refusal precisely, everything else as a SOCKS5 error.
                    if matches!(e, tokio_socks::Error::ConnectionRefused) {
                        stats.record_connect_refused();
                    } else {
                        stats.record_socks5_error();
                    }
                    debug!(
                        transport_id = %transport_id,
                        remote_addr = %remote_addr,
                        error = %e,
                        "Background Tor SOCKS5 connect failed"
                    );
                    return Err(TransportError::ConnectionRefused);
                }
                Err(DialError::Timeout) => {
                    stats.record_connect_timeout();
                    debug!(
                        transport_id = %transport_id,
                        remote_addr = %remote_addr,
                        "Background Tor SOCKS5 connect timed out"
                    );
                    return Err(TransportError::Timeout);
                }
                Err(DialError::Setup(e)) => return Err(e),
            };

            let mtu = config.mtu();

            Ok((stream, mtu))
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
        poll_connecting(&self.pool, &self.connecting, addr, |stream, mtu| {
            self.promote_connection(addr, stream, mtu)
        })
    }

    /// Promote a completed background connection to the established pool.
    ///
    /// Splits the stream, spawns a receive loop, and inserts into the pool.
    /// Called from `connection_state_sync()` when a background task completes.
    fn promote_connection(&self, addr: &TransportAddr, stream: TcpStream, mtu: u16) {
        let conn = self.outbound_connection(addr, stream, mtu);

        // Use try_lock since we're in a sync context and the pool
        // should be available (connection_state_sync already checked it)
        if let Ok(mut pool) = self.pool.try_lock() {
            pool.insert(addr.clone(), conn);
            self.record_promoted(addr);
        } else {
            // Pool locked — abort the recv task, connection will be retried
            conn.recv_task.abort();
            conn.send_task.abort();
            warn!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                "Failed to promote Tor connection (pool locked)"
            );
        }
    }

    /// Build the pool entry for a finished background connect: split the
    /// stream and spawn its receive loop and writer task.
    fn outbound_connection(
        &self,
        addr: &TransportAddr,
        stream: TcpStream,
        mtu: u16,
    ) -> ProxiedConnection<Direction> {
        let (read_half, write_half) = stream.into_split();

        let transport_id = self.transport_id;
        let packet_tx = self.packet_tx.clone();
        let pool = self.pool.clone();
        let recv_stats = self.stats.clone();
        let remote_addr = addr.clone();
        let id = next_conn_id();

        let recv_task = tokio::spawn(async move {
            tor_receive_loop(
                read_half,
                transport_id,
                remote_addr.clone(),
                id,
                packet_tx,
                pool,
                recv_stats,
                Direction::Outbound,
                // An outbound connection holds no capped inbound slot and is
                // not gated on an accept-loop insert.
                None,
                None,
            )
            .await;
        });

        let (send_tx, send_rx) = tokio::sync::mpsc::channel(SEND_QUEUE_DEPTH);
        let (path_tx, path_rx) = tokio::sync::mpsc::channel(PATH_QUEUE_DEPTH);
        let send_task = tokio::spawn(proxied_send_loop(
            write_half,
            path_rx,
            send_rx,
            transport_id,
            addr.clone(),
            id,
            self.pool.clone(),
            self.stats.clone(),
            "Tor",
            |stats: &TorStats, meta: &Direction| match meta {
                Direction::Inbound => stats.record_pool_inbound_removed(),
                Direction::Outbound => stats.record_pool_outbound_removed(),
            },
        ));

        ProxiedConnection {
            send_tx,
            path_tx,
            send_task,
            recv_task,
            mtu,
            established_at: Instant::now(),
            meta: Direction::Outbound,
            id,
        }
    }

    /// Count and log a background connection that has entered the pool.
    fn record_promoted(&self, addr: &TransportAddr) {
        self.stats.record_connection_established();
        self.stats.record_pool_outbound_added();
        debug!(
            transport_id = %self.transport_id,
            remote_addr = %addr,
            "Tor connection established (background connect)"
        );
    }

    /// Close a specific connection asynchronously.
    ///
    /// Aborts the receive task and lets the writer finish the frames already
    /// queued, within [`WRITER_DRAIN_TIMEOUT`], without waiting for it.
    /// Stopping the transport ends a writer still draining. This mirrors
    /// `TcpTransport::close_connection_async`.
    pub async fn close_connection_async(&self, addr: &TransportAddr) {
        let mut pool = self.pool.lock().await;
        if let Some(conn) = pool.remove(addr) {
            let ProxiedConnection {
                send_tx,
                path_tx,
                send_task,
                recv_task,
                meta,
                ..
            } = conn;
            drop(send_tx);
            drop(path_tx);
            recv_task.abort();
            self.draining.drain(send_task, WRITER_DRAIN_TIMEOUT);
            match meta {
                Direction::Inbound => self.stats.record_pool_inbound_removed(),
                Direction::Outbound => self.stats.record_pool_outbound_removed(),
            }
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                "Tor connection closed"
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
        self.pool.lock().await.insert(
            remote.clone(),
            ProxiedConnection {
                send_tx: tokio::sync::mpsc::channel(1).0,
                path_tx: tokio::sync::mpsc::channel(1).0,
                send_task: tokio::spawn(async move {
                    let _guard = guard_tx;
                    std::future::pending::<()>().await
                }),
                recv_task: tokio::spawn(std::future::pending::<()>()),
                mtu: 1400,
                established_at: Instant::now(),
                meta: Direction::Outbound,
                id: next_conn_id(),
            },
        );
        self.stats.record_pool_outbound_added();
        guard_rx
    }
}

impl Transport for TorTransport {
    fn transport_id(&self) -> TransportId {
        self.transport_id
    }

    fn transport_type(&self) -> &TransportType {
        &TransportType::TOR
    }

    fn state(&self) -> TransportState {
        self.state
    }

    /// Whether the accept loop has ended by itself; only `directory` mode has
    /// one.
    fn recv_task_finished(&self) -> Option<bool> {
        self.accept_task.as_ref().map(JoinHandle::is_finished)
    }

    fn mtu(&self) -> u16 {
        self.config.mtu()
    }

    fn link_mtu(&self, _addr: &TransportAddr) -> u16 {
        self.config.mtu()
    }

    fn start(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use start_async() for Tor transport".into(),
        ))
    }

    fn stop(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use stop_async() for Tor transport".into(),
        ))
    }

    fn send(&self, _addr: &TransportAddr, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use send_async() for Tor transport".into(),
        ))
    }

    fn discover(&self) -> Result<Vec<DiscoveredPeer>, TransportError> {
        Ok(Vec::new())
    }

    fn accept_connections(&self) -> bool {
        self.onion_address.is_some()
    }
}

// ============================================================================
// Receive Loop (per-connection)
// ============================================================================

/// Per-connection Tor receive loop.
///
/// Thin wrapper over the shared `proxied_receive_loop`. The teardown hook
/// decrements the direction-specific `pool_inbound` / `pool_outbound` counter
/// using the metadata on the removed pool entry, conditional on this loop
/// actually removing it (so a concurrent close/stop never drives the counter
/// below zero). `direction` is retained for the terminal "receive loop
/// stopped" debug field the shared loop deliberately leaves to each transport.
///
/// `deadline` is `Some` for an inbound connection, which holds a capped pool
/// slot from the moment it is accepted, and `None` for an outbound one,
/// which holds no such slot. `ready_rx`, when present, is the
/// accept loop's readiness barrier: the loop must not run its cleanup before
/// the accept loop has inserted the pool entry and bumped its counter.
#[allow(clippy::too_many_arguments)]
async fn tor_receive_loop(
    reader: tokio::net::tcp::OwnedReadHalf,
    transport_id: TransportId,
    remote_addr: TransportAddr,
    id: ConnId,
    packet_tx: PacketTx,
    pool: ProxiedPool<Direction>,
    stats: Arc<TorStats>,
    direction: Direction,
    deadline: Option<InboundDeadline>,
    ready_rx: Option<tokio::sync::oneshot::Receiver<()>>,
) {
    proxied_receive_loop(
        reader,
        transport_id,
        remote_addr.clone(),
        id,
        packet_tx,
        pool,
        stats,
        "Tor",
        deadline,
        ready_rx,
        |stats, meta| match meta {
            Direction::Inbound => stats.record_pool_inbound_removed(),
            Direction::Outbound => stats.record_pool_outbound_removed(),
        },
    )
    .await;

    debug!(
        transport_id = %transport_id,
        remote_addr = %remote_addr,
        direction = ?direction,
        "Tor receive loop stopped"
    );
}

// ============================================================================
// Accept Loop (onion service inbound)
// ============================================================================

/// Accept loop for inbound onion service connections.
///
/// Mirrors the TCP transport's accept loop. Tor forwards inbound
/// connections to a local TCP listener; we accept them, configure
/// socket options, split the stream, and spawn a per-connection
/// receive task.
///
/// `deadline` holds the first-frame and idle deadlines handed to each spawned
/// receive loop. An accepted socket takes an inbound slot against
/// `max_inbound` before any byte is read, so without them a remote that
/// connects and stays silent, or sends one frame and then goes silent, holds
/// that slot for as long as it keeps the socket open.
#[allow(clippy::too_many_arguments)]
async fn tor_accept_loop(
    listener: TcpListener,
    transport_id: TransportId,
    packet_tx: PacketTx,
    pool: ProxiedPool<Direction>,
    mtu: u16,
    max_inbound: usize,
    deadline: InboundDeadline,
    stats: Arc<TorStats>,
) {
    debug!(
        transport_id = %transport_id,
        "Onion service accept loop starting"
    );

    let what = format!("Onion service {transport_id}");
    loop {
        let (stream, peer_addr) = accept::next(&what, || listener.accept()).await;

        // Check inbound connection cap. Counts only inbound (accepted)
        // connections currently held in the pool; outbound (SOCKS5-connect)
        // connections live in the same pool but are not subject to the
        // operator-facing inbound cap.
        if stats.pool_inbound_count() >= max_inbound as u64 {
            stats.record_connection_rejected();
            debug!(
                transport_id = %transport_id,
                peer_addr = %peer_addr,
                max_inbound,
                "Rejecting inbound onion connection (limit reached)"
            );
            drop(stream);
            continue;
        }

        // Configure socket options on the accepted stream
        let std_stream = match stream.into_std() {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    transport_id = %transport_id,
                    error = %e,
                    "Failed to convert accepted stream to std"
                );
                continue;
            }
        };

        let socket = socket2::SockRef::from(&std_stream);
        let _ = socket.set_tcp_nodelay(true);
        let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(30));
        let _ = socket.set_tcp_keepalive(&keepalive);

        let stream = match TcpStream::from_std(std_stream) {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    transport_id = %transport_id,
                    error = %e,
                    "Failed to convert accepted stream back to tokio"
                );
                continue;
            }
        };

        let remote_addr = TransportAddr::from_string(&peer_addr.to_string());

        // Split stream and spawn receive task
        let (read_half, write_half) = stream.into_split();

        let recv_pool = pool.clone();
        let recv_stats = stats.clone();
        let recv_addr = remote_addr.clone();
        let recv_tx = packet_tx.clone();

        // Readiness barrier: the receive task must not reach its cleanup path
        // before the pool insert and counter bump below, or it would remove
        // nothing and leave an orphaned entry with a permanently incremented
        // inbound counter.
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let id = next_conn_id();

        let recv_task = tokio::spawn(async move {
            tor_receive_loop(
                read_half,
                transport_id,
                recv_addr,
                id,
                recv_tx,
                recv_pool,
                recv_stats,
                Direction::Inbound,
                Some(deadline),
                Some(ready_rx),
            )
            .await;
        });

        let (send_tx, send_rx) = tokio::sync::mpsc::channel(SEND_QUEUE_DEPTH);
        let (path_tx, path_rx) = tokio::sync::mpsc::channel(PATH_QUEUE_DEPTH);
        let send_task = tokio::spawn(proxied_send_loop(
            write_half,
            path_rx,
            send_rx,
            transport_id,
            remote_addr.clone(),
            id,
            pool.clone(),
            stats.clone(),
            "Tor",
            |stats: &TorStats, meta: &Direction| match meta {
                Direction::Inbound => stats.record_pool_inbound_removed(),
                Direction::Outbound => stats.record_pool_outbound_removed(),
            },
        ));

        let conn = ProxiedConnection {
            send_tx,
            path_tx,
            send_task,
            recv_task,
            mtu,
            established_at: Instant::now(),
            meta: Direction::Inbound,
            id,
        };

        let evicted = {
            let mut pool_guard = pool.lock().await;
            pool_guard.insert(remote_addr.clone(), conn)
        };

        if let Some(old) = evicted {
            // A reused ephemeral forward port can collide with an entry whose
            // receive task has not finished cleaning up. Abort it and release
            // its slot here: left alone it would later remove the entry we
            // just inserted and decrement for it, leaking one slot and
            // orphaning a live connection.
            old.recv_task.abort();
            old.send_task.abort();
            match old.meta {
                Direction::Inbound => stats.record_pool_inbound_removed(),
                Direction::Outbound => stats.record_pool_outbound_removed(),
            }
        }

        stats.record_connection_accepted();
        stats.record_pool_inbound_added();

        // Release the receive task now that both the pool entry and the
        // inbound counter are in place.
        let _ = ready_tx.send(());

        debug!(
            transport_id = %transport_id,
            peer_addr = %peer_addr,
            "Accepted inbound onion connection"
        );
    }
}

// ============================================================================
// Helpers
// ============================================================================

/// Validate that a string is in host:port format.
fn validate_host_port(addr: &str, field_name: &str) -> Result<(), TransportError> {
    if addr.parse::<SocketAddr>().is_ok() {
        return Ok(());
    }
    // Not a raw IP:port — check it's at least host:port format
    let parts: Vec<&str> = addr.rsplitn(2, ':').collect();
    if parts.len() != 2 || parts[0].parse::<u16>().is_err() || parts[1].is_empty() {
        return Err(TransportError::StartFailed(format!(
            "invalid {} '{}': expected host:port or IP:port",
            field_name, addr
        )));
    }
    Ok(())
}

/// Open a new control connection for the monitoring task and authenticate it.
async fn reconnect_control(
    addr: &str,
    auth: &ControlAuth,
) -> Result<TorControlClient, control::TorControlError> {
    let mut client = TorControlClient::connect(addr).await?;
    client.authenticate(auth).await?;
    Ok(client)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[path = "tests/monitoring.rs"]
mod monitoring_tests;

#[cfg(all(test, unix))]
#[path = "tests/accept.rs"]
mod accept_tests;

#[cfg(test)]
#[path = "tests/exit.rs"]
mod exit_tests;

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
#[path = "tests/inbound.rs"]
mod inbound_tests;

#[cfg(test)]
#[path = "tests/connect.rs"]
mod connect_tests;

#[cfg(test)]
#[path = "tests/send.rs"]
mod send_tests;

#[cfg(test)]
#[path = "tests/close.rs"]
mod close_tests;
