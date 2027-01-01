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
//! Like TCP, each peer has its own connection, and FMP frames are recovered from
//! the stream with `transport::framing`. Which connections may join, which one an
//! address stands for and how long each is kept is decided in
//! `fips_core::transport::stream::table`, as for TCP. Inbound connections arrive
//! via a local TCP listener that the Tor daemon forwards onion service traffic to.

pub mod control;
pub mod stats;

#[cfg(test)]
mod mock_control;

use super::{
    ConnectionState, DiscoveredPeer, Lane, PacketTx, Transport, TransportError, TransportState,
    TransportType,
};
use crate::config::TorConfig;
#[cfg(test)]
use crate::transport::pool::Connection;
use crate::transport::pool::{Closing, Pool, Shared, stop_writers};
use crate::transport::socks5::{self, DialError, Proxied, Socks5Auth, Socks5Dialer, SocksTarget};
use crate::utils::accept;
use control::{ControlAuth, TorControlClient, TorMonitoringInfo};
use fips_core::transport::stream::table::{ConnId, Limits, Refused, Unsent};
use fips_core::transport::stream::{InboundDeadline, PoolKey, unasked_timeout};
use fips_core::transport::{TransportAddr, TransportId};
use stats::TorStats;

use socket2::TcpKeepalive;
use std::net::SocketAddr;
use std::sync::{Arc, MutexGuard};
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
    /// The established connections, the pending connection attempts and the
    /// closed connections whose writer has not ended.
    pool: Arc<Pool>,
    /// Channel for delivering received packets to Node.
    packet_tx: PacketTx,
    /// Transport statistics.
    stats: Arc<TorStats>,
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
    /// Longest wait for each complete inbound onion frame. The first one's is
    /// overridable only from tests; the node sets the later ones' from its
    /// liveness timers.
    deadline: InboundDeadline,
}

impl TorTransport {
    /// Create a new Tor transport.
    pub fn new(
        transport_id: TransportId,
        name: Option<String>,
        config: TorConfig,
        packet_tx: PacketTx,
    ) -> Self {
        let stats = Arc::new(TorStats::new());
        Self {
            transport_id,
            name,
            config,
            state: TransportState::Configured,
            pool: Arc::new(Pool::new(stats.clone())),
            packet_tx,
            stats,
            accept_task: None,
            onion_address: None,
            control_client: None,
            cached_monitoring: Arc::new(std::sync::RwLock::new(None)),
            monitoring_task: None,
            deadline: InboundDeadline::default(),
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
        self.deadline.idle = d;
    }

    /// The inbound idle deadline the onion accept loop will use.
    #[cfg(test)]
    pub(crate) fn inbound_idle_timeout(&self) -> Duration {
        self.deadline.idle
    }

    /// Override the onion listener's accept-to-first-frame deadline.
    ///
    /// Test-only, as `TcpTransport::set_first_frame_timeout` is:
    /// `start_async()` reads this field when it sets the limits of the pool, so
    /// there is no other way to drive the deadline at a duration a unit test
    /// can wait for.
    #[cfg(test)]
    pub(crate) fn set_first_frame_timeout(&mut self, d: Duration) {
        self.deadline.first_frame = d;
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

        let connect_timeout = Duration::from_millis(self.config.connect_timeout_ms());
        self.pool.lock().set_limits(Limits {
            inbound: self.config.max_inbound_connections(),
            // Every onion connection comes from the Tor daemon, whoever is behind
            // it, so a limit for each source would be one for the whole service.
            per_source: None,
            deadline: self.deadline,
            unasked: unasked_timeout(connect_timeout),
        });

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

        let accept_loop = tor_accept_loop(listener, local_addr, self.config.mtu(), self.proxied());
        self.accept_task = Some(tokio::spawn(accept_loop));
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
                "Tor connect aborted (transport stopping)"
            );
        }

        // Close all established connections.
        for mut left in conns {
            left.abort();
            let _ = (&mut left.conn.recv_task).await;
            let key = &left.closed.entry.key;
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %key.remote,
                direction = ?key.direction(),
                "Tor connection closed (transport stopping)"
            );
        }

        stop_writers(closing).await;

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
                    "Tor outbound queue full; peer is not draining"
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
                "Tor connection closed (nobody asked for it)"
            );
        })
    }

    /// What the connections of this transport have in common.
    fn proxied(&self) -> Proxied<TorStats> {
        Proxied {
            label: "Tor",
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

        let target = parse_tor_addr(addr)?;
        self.pool().dial(addr, |id| {
            let timeout_ms = self.config.connect_timeout_ms();
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                timeout_ms,
                "Initiating background Tor SOCKS5 connect"
            );
            // Username/password auth isolates streams: each destination gets its
            // own Tor circuit via IsolateSOCKSAuth. The credentials are not
            // verified by Tor — they serve purely as circuit isolation keys.
            let dialer = Socks5Dialer {
                proxy_addr: self.config.socks5_addr().to_string(),
                connect_timeout: Duration::from_millis(timeout_ms),
                auth: Socks5Auth::Password {
                    username: "fips".to_string(),
                    password: addr.to_string(),
                },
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
// Dialling
// ============================================================================

/// The task of dial `id`, which opens a connection to `remote`, that is to
/// `target`, through the proxy, and reports what it came to.
async fn dial(
    of: Proxied<TorStats>,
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
            "Tor connection established (background connect)"
        );
    }
}

/// Dial `target`. A failure is counted and logged here, where it happens.
async fn open(
    of: &Proxied<TorStats>,
    remote: &TransportAddr,
    dialer: &Socks5Dialer,
    target: &SocksTarget,
) -> Result<TcpStream, TransportError> {
    match dialer.dial(target).await {
        Ok(stream) => Ok(stream),
        Err(DialError::Socks(e)) => {
            // A SOCKS5 REP=0x05 reply is a genuine connection refusal;
            // every other failure mode (unreachable proxy, ruleset,
            // protocol/parse, I/O) is a generic SOCKS5 error.
            if matches!(e, tokio_socks::Error::ConnectionRefused) {
                of.stats.record_connect_refused();
            } else {
                of.stats.record_socks5_error();
            }
            debug!(
                transport_id = %of.transport_id,
                remote_addr = %remote,
                error = %e,
                "Background Tor SOCKS5 connect failed"
            );
            Err(TransportError::ConnectionRefused)
        }
        Err(DialError::Timeout) => {
            of.stats.record_connect_timeout();
            debug!(
                transport_id = %of.transport_id,
                remote_addr = %remote,
                "Background Tor SOCKS5 connect timed out"
            );
            Err(TransportError::Timeout)
        }
        Err(DialError::Setup(e)) => Err(e),
    }
}

/// Log that the receive loop of the connection `key` names has stopped.
fn receive_loop_stopped(transport_id: TransportId, key: &PoolKey) {
    debug!(
        transport_id = %transport_id,
        remote_addr = %key.remote,
        direction = ?key.direction(),
        "Tor receive loop stopped"
    );
}

// ============================================================================
// Accept Loop (onion service inbound)
// ============================================================================

/// Accept loop for inbound onion service connections.
///
/// Mirrors the TCP transport's accept loop. Tor forwards inbound
/// connections to a local TCP listener; we accept them if the table lets them
/// join, configure socket options, and start their loops.
///
/// `listen` is the address of `listener`, by which every connection it takes in
/// is named beside its own. That is one for all of them, so the peer's address
/// alone tells them apart, and the daemon using a port again replaces the
/// connection that had it.
async fn tor_accept_loop(
    listener: TcpListener,
    listen: SocketAddr,
    mtu: u16,
    of: Proxied<TorStats>,
) {
    let transport_id = of.transport_id;
    debug!(
        transport_id = %transport_id,
        "Onion service accept loop starting"
    );

    let what = format!("Onion service {transport_id}");
    loop {
        let (stream, peer_addr) = accept::next(&what, || listener.accept()).await;

        // This loop is the only one to enter an inbound connection, so
        // between here and the join below the counts can only fall.
        let admitted = of.pool.lock().table().may_accept(peer_addr.ip());
        if let Err(refused) = admitted {
            let (Refused::Full { max } | Refused::SourceFull { max, .. }) = refused;
            of.stats.record_connection_rejected();
            debug!(
                transport_id = %transport_id,
                peer_addr = %peer_addr,
                max_inbound = max,
                "Rejecting inbound onion connection (limit reached)"
            );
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
        let key = PoolKey::inbound(remote_addr, listen);

        // Its receive loop needs the lock before it reads, so nothing is read
        // from a connection that is not in the pool yet or not counted as
        // accepted, and no loop can end before its connection has joined.
        let replaced = {
            let mut shared = of.pool.lock();
            let start = |id| of.start(stream, &key, id, mtu);
            let replaced = shared.join(key.clone(), Some(peer_addr.ip()), start);
            of.stats.record_connection_accepted();
            replaced
        };
        if let Some(old) = replaced {
            // The last connection from this address and port has closed, but
            // its receive loop has not cleaned up yet, and now finds nothing
            // of its own to clean up.
            old.abort();
        }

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
