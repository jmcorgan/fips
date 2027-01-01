//! UDP Transport Implementation
//!
//! Provides UDP-based transport for FIPS peer communication.

use super::{
    DiscoveredPeer, PacketTx, ReceivedPacket, Transport, TransportError, TransportState,
    TransportType,
};
use fips_core::transport::{TransportAddr, TransportId};
pub(crate) mod io;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use io::{ConnectedPeerSocket, PeerRecvDrain, open_connected_fd};
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod binder;
mod binding;
mod classify;
mod dns;
mod stats;
use super::{family_name, resolve_socket_addr_for};
use crate::config::UdpConfig;
use binding::{Binding, Opener};
use classify::classify;
pub use classify::{Classifier, DatagramClass};
#[cfg(test)]
pub(crate) use dns::TestResolver;
use io::{AsyncUdpSocket, UdpRawSocket};
pub(crate) use stats::UdpStats;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

/// DNS cache TTL for hostname resolution (60 seconds).
const DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Avoid spinning on persistent socket errors while still retrying recovery.
const RECV_ERROR_BACKOFF_MIN: Duration = Duration::from_millis(100);
const RECV_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Upper bound on the number of hostnames the DNS cache holds at once.
///
/// The cache is keyed by the address string a dial was asked for, and under a
/// rendezvous policy that accepts advertised endpoints those strings come from
/// remote parties, so without a bound the map grows for the life of the
/// process. 256 sits about two orders of magnitude above the number of
/// distinct hostnames a configured peer list produces, so no ordinary
/// deployment reaches it. Lowering it starts to be reachable by a large peer
/// list, and the only cost of an eviction is one extra DNS lookup on the next
/// dial of that name; raising it buys nothing but resident memory.
const DNS_CACHE_MAX_ENTRIES: usize = 256;

/// UDP transport for FIPS.
///
/// Provides connectionless, unreliable packet delivery over UDP/IP.
/// A single socket serves all peers; links are virtual tuples of
/// (transport_id, remote_addr).
pub struct UdpTransport {
    /// Unique transport identifier.
    transport_id: TransportId,
    /// Optional instance name (for named instances in config).
    name: Option<String>,
    /// Configuration.
    config: UdpConfig,
    /// Current state.
    state: TransportState,
    /// The socket held now, with its receive loop; empty before start, after
    /// stop, and while an interface-bound instance's interface is missing.
    binding: Arc<Binding>,
    /// Channel for delivering received packets to Node.
    packet_tx: PacketTx,
    /// The binder of an interface-bound instance (`binder.rs`).
    binder_task: Option<JoinHandle<()>>,
    /// Set when the instance stops, so its binder holds no socket after.
    shutdown: Arc<AtomicBool>,
    /// Where an interface-bound instance publishes its presence edges.
    presence_tx: Option<crate::transport::PresenceTx>,
    /// Transport statistics.
    stats: Arc<UdpStats>,
    /// DNS resolution cache for hostname addresses, and the lookups in
    /// flight. Shared with the lookup tasks, which store their answers.
    dns_cache: Arc<StdMutex<dns::DnsState>>,
    /// The classifier registered for received datagrams; `None` uses the
    /// default filter.
    classifier: Option<Classifier>,
}

impl UdpTransport {
    /// Create a new UDP transport.
    pub fn new(
        transport_id: TransportId,
        name: Option<String>,
        config: UdpConfig,
        packet_tx: PacketTx,
    ) -> Self {
        Self {
            transport_id,
            name,
            config,
            state: TransportState::Configured,
            binding: Arc::new(Binding::default()),
            packet_tx,
            binder_task: None,
            shutdown: Arc::new(AtomicBool::new(false)),
            presence_tx: None,
            stats: Arc::new(UdpStats::new()),
            dns_cache: Arc::new(StdMutex::new(dns::DnsState::default())),
            classifier: None,
        }
    }

    /// Register the classifier the receive paths apply to every datagram
    /// before FMP sees it. Takes effect at the next start or adopt.
    pub fn set_classifier(&mut self, classifier: Classifier) {
        self.classifier = Some(classifier);
    }

    /// The registered classifier, or `None` when the default filter applies.
    pub fn classifier(&self) -> Option<Classifier> {
        self.classifier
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

    /// Install the channel an interface-bound instance publishes its
    /// presence edges on, so node health tracks its interface. Call before
    /// start.
    pub fn set_presence_tx(&mut self, tx: crate::transport::PresenceTx) {
        self.presence_tx = Some(tx);
    }

    /// Get the local bound address: `None` before start, after stop, and
    /// while an interface-bound instance's interface is missing.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.binding.get().map(|b| b.local_addr)
    }

    /// Whether the bound socket is IPv6 and receives IPv6 only, so a
    /// wildcard `[::]` bind takes no IPv4 (`IPV6_V6ONLY` set, as
    /// `net.ipv6.bindv6only=1` makes the default).
    pub fn only_v6(&self) -> bool {
        self.binding.get().is_some_and(|b| b.only_v6)
    }

    /// Raw file descriptor of the bound listen socket, or `None` before
    /// `start_async` has bound one.
    ///
    /// The socket stays owned by the transport, so the descriptor is a borrow
    /// and not a handover. It is the wildcard listen socket only: the per-peer
    /// `connect()`-ed sockets the fast path opens on Linux and macOS are not
    /// reachable through here.
    ///
    /// What a holder may do with it: read it (`getsockname`, `getsockopt`),
    /// query it (`SIOCGIFINDEX` and friends), and set the host-network options
    /// the seam exists for — binding it to a device (`SO_BINDTODEVICE`),
    /// marking it (`SO_MARK`), or attaching it to a routing table. `dup()` is
    /// fine as long as the duplicate is closed by whoever made it.
    ///
    /// What a holder may not do: `close()` it, adopt it into an owning wrapper
    /// (`OwnedFd::from_raw_fd`, `UdpSocket::from_raw_fd`) whose `Drop` will
    /// close it, `shutdown()` it, re-`bind()` or `connect()` it, or clear
    /// `O_NONBLOCK` on it. The transport registered this descriptor with the
    /// tokio reactor through `AsyncFd`, and reads packets from it on its own
    /// task; any of those actions either stalls the receive loop or, in the
    /// case of a close, frees a number the kernel is free to hand to the next
    /// socket or file this process opens, at which point every later use of it
    /// silently addresses something else.
    ///
    /// The descriptor is invalidated by anything that drops the transport's
    /// socket: `stop_async`, the node stop that calls it, a transport that
    /// fails and is torn down, or dropping the transport itself. **Nothing
    /// notifies the holder when that happens.** A holder that outlives a stop
    /// has to treat the value it kept as stale on its own account — after a
    /// restart the transport binds a fresh socket, and the descriptor names a
    /// different socket even when the kernel hands back the same number.
    /// Fetch it again after each `start_async` rather than caching it
    /// across one; embedders that receive it through
    /// [`Node::enable_app_owned_udp_fd`](crate::Node::enable_app_owned_udp_fd)
    /// get exactly that, one message per successful bind at start. An
    /// instance bound to an interface (`udp.interface`) binds later, and
    /// again, as its interface comes and goes; those sockets are not sent.
    ///
    /// Unix-only: `RawFd` is a unix concept and the Windows backend is built
    /// on `tokio::net::UdpSocket` with no descriptor to hand out.
    #[cfg(unix)]
    pub fn raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd;
        self.binding.get().map(|b| b.socket.as_raw_fd())
    }

    /// The interface this instance is bound to (`udp.interface`), if any.
    /// Per-peer `ConnectedPeerSocket`s bind to it too, or their traffic
    /// would route by the kernel's table and not by the path.
    pub fn interface(&self) -> Option<&str> {
        self.config.interface.as_deref()
    }

    /// Configured recv buffer size — used when opening per-peer
    /// `ConnectedPeerSocket`s so they get the same buffer ceiling as
    /// the wildcard listen socket.
    pub fn recv_buf_size(&self) -> usize {
        self.config.recv_buf_size()
    }

    /// Configured send buffer size — companion to `recv_buf_size`.
    pub fn send_buf_size(&self) -> usize {
        self.config.send_buf_size()
    }

    /// Clone the `PacketTx` end of the packet channel for off-task
    /// receive paths (per-peer connected-socket drains).
    pub fn clone_packet_tx(&self) -> PacketTx {
        self.packet_tx.clone()
    }

    /// Get the transport statistics.
    pub fn stats(&self) -> &Arc<UdpStats> {
        &self.stats
    }

    /// Resolve a transport address (numeric `1.2.3.4:5678` or hostname)
    /// to a `SocketAddr` via the per-transport DNS cache. Public
    /// companion to `async_socket()` for off-task workers.
    ///
    /// Waits on DNS for at most `dns::DNS_COLD_WAIT`. If the name has no
    /// address yet, it returns a "still pending" `SendFailed` and the lookup
    /// carries on in the background; an expired address whose refresh is
    /// still running is returned as it is. Nothing is held for a later send.
    pub async fn resolve_for_off_task(
        &self,
        addr: &TransportAddr,
    ) -> Result<SocketAddr, TransportError> {
        self.resolve_cached(addr).await
    }

    /// Clone the underlying async UDP socket. Returns `None` if the
    /// transport hasn't been started yet. The clone is just an `Arc`
    /// refcount bump on `AsyncFd<UdpRawSocket>`.
    pub fn async_socket(&self) -> Option<AsyncUdpSocket> {
        self.binding.get().map(|b| b.socket.clone())
    }

    /// Resolve a transport address, using cached results for hostnames.
    ///
    /// Numeric IP addresses bypass the cache entirely. Hostnames are cached
    /// for `DNS_CACHE_TTL` to avoid per-packet resolution overhead, and are
    /// looked up off this task (see `dns`), so this waits on DNS for at most
    /// `dns::DNS_COLD_WAIT`. A stale address whose refresh is still running
    /// is returned as it is; a name with no address yet gives a
    /// "still pending" `SendFailed`.
    async fn resolve_cached(&self, addr: &TransportAddr) -> Result<SocketAddr, TransportError> {
        if let Some(sock_addr) = numeric(addr) {
            return Ok(sock_addr);
        }
        match self.resolve_name(addr, Instant::now()).await {
            dns::Resolve::Addr(resolved) | dns::Resolve::Stale(resolved) => Ok(resolved),
            dns::Resolve::Pending => Err(dns::pending_error(addr)),
            dns::Resolve::Failed(e) => Err(e),
        }
    }

    /// Resolve a hostname at `now` through the cache and the lookup task.
    async fn resolve_name(&self, addr: &TransportAddr, now: Instant) -> dns::Resolve {
        #[cfg(test)]
        {
            let hook = dns::lock(&self.dns_cache).test_resolver.clone();
            if let Some(r) = hook {
                return dns::resolve_with(&self.dns_cache, addr, now, move |a| r(a)).await;
            }
        }
        // Prefer this socket's family: the answer order is the resolver's
        // (DNS64 puts a synthesized AAAA first) and a wildcard IPv4 socket
        // cannot send to an IPv6 address.
        let local = self.local_addr();
        dns::resolve_with(&self.dns_cache, addr, now, move |a| async move {
            resolve_socket_addr_for(&a, local).await
        })
        .await
    }

    /// The address a send to `addr` goes to now, or `None` when the datagram
    /// has been held for a lookup that will send it.
    async fn send_target(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<Option<SocketAddr>, TransportError> {
        if let Some(sock_addr) = numeric(addr) {
            return Ok(Some(sock_addr));
        }
        // One instant for both, so the resolve and the hold judge the
        // entry's freshness alike.
        let now = Instant::now();
        match self.resolve_name(addr, now).await {
            dns::Resolve::Addr(resolved) => Ok(Some(resolved)),
            dns::Resolve::Stale(stale) => {
                dns::hold_stale(&self.dns_cache, addr, now, data, self.sink()?, stale).map(Some)
            }
            dns::Resolve::Pending => {
                match dns::hold(&self.dns_cache, addr, now, data, self.sink()?, None) {
                    dns::Hold::Resolved(resolved) => Ok(Some(resolved)),
                    dns::Hold::Held => {
                        debug!(
                            transport_id = %self.transport_id,
                            addr = %addr,
                            "UDP send held until its DNS lookup completes"
                        );
                        Ok(None)
                    }
                    dns::Hold::Duplicate | dns::Hold::Full => Err(dns::pending_error(addr)),
                    dns::Hold::Gone => Err(dns::failed_error(addr)),
                }
            }
            dns::Resolve::Failed(e) => Err(e),
        }
    }

    /// Where a lookup task sends the datagrams held on it.
    fn sink(&self) -> Result<dns::Sink, TransportError> {
        let bound = self.binding.get().ok_or(TransportError::NotStarted)?;
        Ok(dns::Sink::new(bound.socket.clone(), self.stats.clone()))
    }

    /// Query transport-local congestion indicators.
    pub fn congestion(&self) -> super::TransportCongestion {
        super::TransportCongestion {
            recv_drops: Some(
                self.stats
                    .kernel_drops
                    .load(std::sync::atomic::Ordering::Relaxed),
            ),
        }
    }

    /// Start the transport asynchronously.
    ///
    /// Binds the UDP socket and spawns the receive loop.
    pub async fn start_async(&mut self) -> Result<(), TransportError> {
        if !self.state.can_start() {
            return Err(TransportError::AlreadyStarted);
        }

        self.state = TransportState::Starting;

        if self.config.outbound_only() && self.config.bind_addr.is_some() {
            warn!(
                configured_bind_addr = ?self.config.bind_addr,
                "udp.outbound_only = true; configured bind_addr is ignored, binding to 0.0.0.0:0"
            );
        }

        // Parse bind address
        let bind_addr: SocketAddr = self
            .config
            .bind_addr()
            .parse()
            .map_err(|e| TransportError::StartFailed(format!("invalid bind address: {}", e)))?;

        self.shutdown.store(false, Ordering::SeqCst);
        let opener = self.opener();
        let buffers = match self.config.interface.clone() {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Some(interface) => {
                let binder = Arc::new(binder::Binder {
                    opener,
                    bind_addr,
                    interface,
                    presence_tx: self.presence_tx.clone(),
                    shutdown: self.shutdown.clone(),
                });
                // A missing interface is waited for, as an Ethernet
                // transport's is: the instance comes up without a socket and
                // its binder binds one when the interface appears. Any other
                // failure fails the start, as before.
                let buffers = binder::bind_at_start(&binder)?;
                if buffers.is_none() {
                    binder.log_absent();
                }
                let unpublished = binder.publish(buffers.is_some());
                self.binder_task = Some(tokio::spawn(binder::run(binder, unpublished)));
                buffers
            }
            _ => Some(opener.bind(bind_addr)?),
        };
        self.state = TransportState::Up;

        if let Some(buffers) = buffers {
            self.log_started(&buffers, "UDP transport started");
        }

        Ok(())
    }

    /// What a bind of this instance needs.
    fn opener(&self) -> Opener {
        Opener {
            transport_id: self.transport_id,
            config: self.config.clone(),
            packet_tx: self.packet_tx.clone(),
            stats: self.stats.clone(),
            classifier: self.classifier,
            binding: self.binding.clone(),
        }
    }

    /// End the receive loop as a panic would, its handle still held, and
    /// return once it is gone.
    #[cfg(test)]
    pub(crate) async fn end_receive(&self) {
        self.binding.abort_receive();
        assert!(
            crate::testutil::wait_until(
                || self.binding.finished() == Some(true),
                Duration::from_secs(5)
            )
            .await,
            "precondition: the receive loop held ends"
        );
    }

    /// Log a socket just bound at start or adopted, with `message`.
    fn log_started(&self, buffers: &binding::Buffers, message: &str) {
        let local_addr = self
            .local_addr()
            .map_or_else(|| "<unbound>".to_string(), |a| a.to_string());
        if let Some(ref name) = self.name {
            info!(
                name = %name,
                local_addr = %local_addr,
                recv_buf = buffers.recv,
                send_buf = buffers.send,
                "{message}"
            );
        } else {
            info!(
                local_addr = %local_addr,
                recv_buf = buffers.recv,
                send_buf = buffers.send,
                "{message}"
            );
        }
    }

    /// Start the transport using an already-bound UDP socket.
    ///
    /// This preserves an existing NAT mapping established by another
    /// subsystem, such as STUN or UDP hole punching.
    pub async fn adopt_socket_async(
        &mut self,
        socket: std::net::UdpSocket,
    ) -> Result<(), TransportError> {
        if !self.state.can_start() {
            return Err(TransportError::AlreadyStarted);
        }

        self.state = TransportState::Starting;

        let raw_socket = UdpRawSocket::adopt(
            socket,
            self.config.recv_buf_size(),
            self.config.send_buf_size(),
        )?;
        let buffers = self.opener().hold(raw_socket, None)?;
        self.state = TransportState::Up;
        self.log_started(&buffers, "UDP transport adopted existing socket");

        Ok(())
    }

    /// Stop the transport asynchronously.
    pub async fn stop_async(&mut self) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // The flag first, then the binder, so a bind it is making when the
        // stop lands is not left holding a socket.
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(task) = self.binder_task.take() {
            task.abort();
            let _ = task.await;
        }

        // Drop the socket and its receive loop.
        let was_bound = self.binding.get().is_some();
        if let Some(task) = self.binding.clear() {
            let _ = task.await; // Ignore JoinError from abort
        }
        dns::drop_held(&self.dns_cache);
        // Retract a bound interface's presence, as the Ethernet transport
        // does, so health does not go on reading it present.
        if was_bound
            && self.config.interface.is_some()
            && let Some(tx) = &self.presence_tx
        {
            let _ = tx.try_send(crate::transport::TransportPresence {
                transport_id: self.transport_id,
                present: false,
                health_relevant: true,
            });
        }

        self.state = TransportState::Down;

        info!(
            transport_id = %self.transport_id,
            "UDP transport stopped"
        );

        Ok(())
    }

    /// Send a packet asynchronously.
    pub async fn send_async(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        if data.len() > self.config.mtu() as usize {
            self.stats.record_mtu_exceeded();
            return Err(TransportError::MtuExceeded {
                packet_size: data.len(),
                mtu: self.config.mtu(),
            });
        }

        let Some(socket_addr) = self.send_target(addr, data).await? else {
            return Ok(data.len());
        };
        // An IPv4 socket cannot send to an IPv6 address: sendto fails with
        // EAFNOSUPPORT ("Address family not supported by protocol"), which
        // says nothing about which side is wrong. Say it here instead. The
        // other direction is left to the kernel, since a dual-stack IPv6
        // socket can send to an IPv4 address.
        let bound = self.binding.get().ok_or(TransportError::NotStarted)?;
        let local = bound.local_addr;
        if local.is_ipv4() && socket_addr.is_ipv6() {
            self.stats.record_send_error();
            return Err(TransportError::InvalidAddress(format!(
                "{} is {} but this transport is bound to {} ({})",
                socket_addr,
                family_name(socket_addr),
                local,
                family_name(local)
            )));
        }
        match bound.socket.send_to(data, &socket_addr).await {
            Ok(bytes_sent) => {
                self.stats.record_send(bytes_sent);
                trace!(
                    transport_id = %self.transport_id,
                    remote_addr = %socket_addr,
                    bytes = bytes_sent,
                    "UDP packet sent"
                );
                Ok(bytes_sent)
            }
            Err(e) => {
                self.stats.record_send_error();
                Err(e)
            }
        }
    }
}

impl Transport for UdpTransport {
    fn transport_id(&self) -> TransportId {
        self.transport_id
    }

    fn transport_type(&self) -> &TransportType {
        &TransportType::UDP
    }

    fn state(&self) -> TransportState {
        self.state
    }

    /// Whether nothing receives here any more. An instance bound to an
    /// interface has a binder that replaces a socket nothing comes in on, so
    /// there the binder must have ended too. Without it the socket held is
    /// good until the interface goes or the receive loop ends.
    fn recv_task_finished(&self) -> Option<bool> {
        let binding = &self.binding;
        match (&self.binder_task, self.config.interface.as_deref()) {
            (Some(binder), Some(interface)) => Some(
                binder.is_finished()
                    && binding.get().is_none_or(|bound| {
                        binding.detach_reason(interface, bound.if_index).is_some()
                    }),
            ),
            _ => binding.finished(),
        }
    }

    fn mtu(&self) -> u16 {
        self.config.mtu()
    }

    fn start(&mut self) -> Result<(), TransportError> {
        // Synchronous start not supported - use start_async()
        Err(TransportError::NotSupported(
            "use start_async() for UDP transport".into(),
        ))
    }

    fn stop(&mut self) -> Result<(), TransportError> {
        // Synchronous stop not supported - use stop_async()
        Err(TransportError::NotSupported(
            "use stop_async() for UDP transport".into(),
        ))
    }

    fn send(&self, _addr: &TransportAddr, _data: &[u8]) -> Result<(), TransportError> {
        // Synchronous send not supported - use send_async()
        Err(TransportError::NotSupported(
            "use send_async() for UDP transport".into(),
        ))
    }

    fn discover(&self) -> Result<Vec<DiscoveredPeer>, TransportError> {
        // UDP discovery not yet implemented (would use multicast/DNS-SD)
        // Peer configuration is handled at the node level, not transport level
        Ok(Vec::new())
    }

    /// Whether the transport accepts inbound handshake initiations.
    /// `outbound_only` mode forces this to false; otherwise reflects the
    /// `accept_connections` config field (default: true). Note that the
    /// hard gate is at the Node level (in `crates/fips/src/node/handlers/handshake.rs`);
    /// this method is what that gate
    /// consults for transports that lack runtime-state-based filtering.
    fn accept_connections(&self) -> bool {
        if self.config.outbound_only() {
            false
        } else {
            self.config.accept_connections()
        }
    }
}

impl Drop for UdpTransport {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let had_binder = self.binder_task.is_some();
        if let Some(task) = self.binder_task.take() {
            task.abort();
        }
        let had_socket = self.binding.clear().is_some();
        if had_binder || had_socket {
            debug!(
                transport_id = %self.transport_id,
                state = ?self.state,
                had_binder = had_binder,
                had_socket = had_socket,
                "UdpTransport dropped without stop_async(); cleaning up",
            );
        }
    }
}

/// Let isolated errors retry promptly, but bound persistent-error retries.
/// Windows can report an ICMP port-unreachable as a single receive error.
#[derive(Default)]
struct ReceiveErrorBackoff {
    next_delay: Option<Duration>,
}

impl ReceiveErrorBackoff {
    fn reset(&mut self) {
        self.next_delay = None;
    }

    async fn wait_after_error(&mut self) {
        match self.next_delay {
            Some(delay) => {
                self.next_delay = Some((delay * 2).min(RECV_ERROR_BACKOFF_MAX));
                tokio::time::sleep(delay).await;
            }
            None => {
                self.next_delay = Some(RECV_ERROR_BACKOFF_MIN);
                tokio::task::yield_now().await;
            }
        }
    }
}

/// Bytes of receive buffer per datagram on the wildcard listen socket: the
/// local MTU and 100 bytes of headroom for a peer configured a little larger.
pub(crate) fn recv_buffer_len(mtu: u16) -> usize {
    mtu as usize + 100
}

/// Drop a datagram the kernel cut short to fit its receive buffer.
///
/// Its AEAD check would fail, and the decrypt-failure path keeps no trace of
/// why. Counted in `recv_truncated` instead of as a receive. Returns whether
/// the datagram was dropped, so the caller skips it.
pub(crate) fn drop_truncated(
    truncated: bool,
    stats: &UdpStats,
    transport_id: TransportId,
    remote_addr: &dyn std::fmt::Display,
    len: usize,
) -> bool {
    if truncated {
        stats.record_truncated();
        debug!(
            transport_id = %transport_id,
            remote_addr = %remote_addr,
            bytes = len,
            "Dropping a UDP datagram larger than the receive buffer"
        );
    }
    truncated
}

/// UDP receive loop - runs as a spawned task.
///
/// Drains the kernel UDP queue in 32-packet bursts via `recvmmsg` (Linux) or
/// `recvmsg_x` (macOS) to amortise the per-syscall + per-task-wakeup overhead.
/// Other unix targets and Windows fall through to single-packet `recv_from`.
/// Either way every datagram is forwarded to `packet_tx` in arrival order,
/// except one too large for its buffer, which is dropped and counted.
async fn udp_receive_loop(
    socket: AsyncUdpSocket,
    transport_id: TransportId,
    packet_tx: PacketTx,
    mtu: u16,
    stats: Arc<UdpStats>,
    classifier: Option<Classifier>,
) {
    debug!(transport_id = %transport_id, "UDP receive loop starting");
    let mut error_backoff = ReceiveErrorBackoff::default();

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        const BATCH: usize = 32;
        let buf_size = recv_buffer_len(mtu);
        // One Vec per recvmmsg / recvmsg_x slot. When a packet lands, move the
        // filled buffer directly into ReceivedPacket and install a fresh empty
        // buffer for the next syscall, avoiding a per-packet memcpy.
        let mut backing: Vec<Vec<u8>> = (0..BATCH).map(|_| vec![0u8; buf_size]).collect();
        let mut addrs: [Option<std::net::SocketAddr>; BATCH] = std::array::from_fn(|_| None);
        let mut lens: [usize; BATCH] = [0; BATCH];
        let mut truncated: [bool; BATCH] = [false; BATCH];

        loop {
            // Build mutable slice references for the syscall layer.
            // Drawing from a single `iter_mut()` keeps the borrows disjoint
            // without `MaybeUninit`/`transmute`.
            let mut bufs: [&mut [u8]; BATCH] = {
                let mut iter = backing.iter_mut();
                std::array::from_fn(|_| iter.next().unwrap().as_mut_slice())
            };

            match socket
                .recv_batch(&mut bufs, &mut addrs, &mut lens, &mut truncated)
                .await
            {
                Ok((count, kernel_drops)) => {
                    error_backoff.reset();
                    stats.set_kernel_drops(kernel_drops as u64);
                    for i in 0..count {
                        let len = lens[i];
                        let Some(remote_addr) = addrs[i] else {
                            continue;
                        };
                        if drop_truncated(truncated[i], &stats, transport_id, &remote_addr, len) {
                            continue;
                        }
                        stats.record_recv(len);

                        // Peek before swap — punch probes / acks are
                        // discarded without consuming a buffer move.
                        if classify(classifier, &backing[i][..len]) == DatagramClass::Discard {
                            trace!(
                                transport_id = %transport_id,
                                remote_addr = %remote_addr,
                                bytes = len,
                                "Dropping stray punch probe/ack on UDP transport"
                            );
                            continue;
                        }

                        // Move the filled buffer out of the slot and
                        // refill with a fresh one. `mem::replace`
                        // returns the OLD Vec and writes the new one —
                        // single pointer swap, no per-packet memcpy of
                        // the ~MTU-sized payload (previously
                        // `buf.to_vec()` cost ~150 MB/sec of memory
                        // bandwidth on the RX hot path at 100 kpps).
                        let mut data = std::mem::replace(&mut backing[i], vec![0u8; buf_size]);
                        data.truncate(len);
                        let addr = TransportAddr::from_socket_addr(remote_addr);
                        let packet = ReceivedPacket::new(transport_id, addr, data);

                        trace!(
                            transport_id = %transport_id,
                            remote_addr = %remote_addr,
                            bytes = len,
                            "UDP packet received"
                        );

                        if packet_tx.send(packet).await.is_err() {
                            debug!(
                                transport_id = %transport_id,
                                "Packet channel closed, stopping receive loop"
                            );
                            return;
                        }
                    }
                }
                Err(e) => {
                    stats.record_recv_error();
                    warn!(
                        transport_id = %transport_id,
                        error = %e,
                        "UDP receive error"
                    );
                    error_backoff.wait_after_error().await;
                }
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let mut buf = vec![0u8; recv_buffer_len(mtu)];

        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, remote_addr, kernel_drops, truncated)) => {
                    error_backoff.reset();
                    stats.set_kernel_drops(kernel_drops as u64);
                    if drop_truncated(truncated, &stats, transport_id, &remote_addr, len) {
                        continue;
                    }
                    stats.record_recv(len);

                    if classify(classifier, &buf[..len]) == DatagramClass::Discard {
                        trace!(
                            transport_id = %transport_id,
                            remote_addr = %remote_addr,
                            bytes = len,
                            "Dropping stray punch probe/ack on UDP transport"
                        );
                        continue;
                    }

                    let data = buf[..len].to_vec();
                    let addr = TransportAddr::from_socket_addr(remote_addr);
                    let packet = ReceivedPacket::new(transport_id, addr, data);

                    trace!(
                        transport_id = %transport_id,
                        remote_addr = %remote_addr,
                        bytes = len,
                        "UDP packet received"
                    );

                    if packet_tx.send(packet).await.is_err() {
                        debug!(
                            transport_id = %transport_id,
                            "Packet channel closed, stopping receive loop"
                        );
                        break;
                    }
                }
                Err(e) => {
                    stats.record_recv_error();
                    warn!(
                        transport_id = %transport_id,
                        error = %e,
                        "UDP receive error"
                    );
                    error_backoff.wait_after_error().await;
                }
            }
        }
    }
}

/// The address `addr` names when it is a numeric `ip:port`, which needs no
/// cache and no DNS.
fn numeric(addr: &TransportAddr) -> Option<SocketAddr> {
    addr.as_str()?.parse::<SocketAddr>().ok()
}

/// A cached resolution for `key`, if one is present and still inside
/// `DNS_CACHE_TTL` at `now`.
fn cache_lookup(
    cache: &HashMap<TransportAddr, (SocketAddr, Instant)>,
    key: &TransportAddr,
    now: Instant,
) -> Option<SocketAddr> {
    cache
        .get(key)
        .filter(|(_, cached_at)| now.duration_since(*cached_at) < DNS_CACHE_TTL)
        .map(|(resolved, _)| *resolved)
}

/// Record a resolution, keeping the cache at or below `cap` entries.
///
/// Refreshing a name already present never evicts anything. Otherwise every
/// entry past `dns::DNS_CACHE_STALE_LIMIT` is dropped first (an entry past its
/// TTL but inside that limit still serves as its name's fallback address),
/// and only if that leaves the map full is the oldest remaining entry
/// evicted. Eviction is by insertion time rather than by last use: the
/// timestamp is already there as the TTL clock, and tracking last use would
/// mean writing to the map on the read path of every dial. The sweep is
/// linear in `cap` and runs only when a lookup stores a new name.
fn cache_store(
    cache: &mut HashMap<TransportAddr, (SocketAddr, Instant)>,
    key: TransportAddr,
    resolved: SocketAddr,
    now: Instant,
    cap: usize,
) {
    if let Some(entry) = cache.get_mut(&key) {
        *entry = (resolved, now);
        return;
    }

    cache.retain(|_, (_, cached_at)| now.duration_since(*cached_at) < dns::DNS_CACHE_STALE_LIMIT);

    while cache.len() >= cap {
        let Some(oldest) = cache
            .iter()
            .min_by_key(|(_, (_, cached_at))| *cached_at)
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        cache.remove(&oldest);
    }

    cache.insert(key, (resolved, now));
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[path = "tests/exit.rs"]
mod exit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::packet_channel;
    use tokio::time::{Duration, timeout};

    #[tokio::test(start_paused = true)]
    async fn receive_error_backoff_yields_then_sleeps_and_resets() {
        let mut backoff = ReceiveErrorBackoff::default();

        // Check both a new receive loop and one reset by a received datagram.
        for _ in 0..2 {
            let start = tokio::time::Instant::now();
            {
                let mut retry = Box::pin(backoff.wait_after_error());
                assert!(futures::poll!(retry.as_mut()).is_pending());
                assert!(futures::poll!(retry.as_mut()).is_ready());
            }
            assert_eq!(tokio::time::Instant::now(), start);

            for delay_ms in [100, 200, 400, 800, 1000, 1000] {
                let mut retry = Box::pin(backoff.wait_after_error());
                assert!(futures::poll!(retry.as_mut()).is_pending());
                tokio::time::advance(Duration::from_millis(delay_ms - 1)).await;
                assert!(futures::poll!(retry.as_mut()).is_pending());
                tokio::time::advance(Duration::from_millis(1)).await;
                assert!(futures::poll!(retry.as_mut()).is_ready());
            }

            backoff.reset();
        }
    }

    // Return true in the parent after the child passes; false in the child so
    // it runs the test body. Re-exec before opening sockets: other tests can
    // spawn processes whose inherited descriptors keep a dropped socket open
    // until exec. A separate process also bounds executor-starving regressions.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn run_receive_loop_test_in_child(test_name: &str) -> bool {
        const CHILD: &str = "FIPS_TEST_UDP_RECV_LOOP_CHILD";
        if std::env::var(CHILD).is_ok_and(|name| name == test_name) {
            return false;
        }

        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env(CHILD, test_name)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("{test_name} timed out in child process");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{test_name} failed in child process:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "child did not run {test_name}: {}",
            String::from_utf8_lossy(&output.stdout),
        );
        true
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(start_paused = true)]
    async fn receive_loop_backs_off_persistent_errors_and_remains_cancellable() {
        use std::net::{TcpListener, TcpStream, UdpSocket};
        use std::os::fd::OwnedFd;

        if run_receive_loop_test_in_child(
            "transport::udp::tests::receive_loop_backs_off_persistent_errors_and_remains_cancellable",
        ) {
            return;
        }

        // A pending TCP connection keeps the listener readable, but receiving
        // datagrams from it fails. This drives the real receive loop through
        // repeated socket errors without closing a descriptor it still owns.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = UdpRawSocket::adopt(UdpSocket::from(OwnedFd::from(listener)), 65536, 65536)
            .unwrap()
            .into_async()
            .unwrap();
        let stats = Arc::new(UdpStats::new());
        let (tx, _rx) = packet_channel(1);
        let task = tokio::spawn(udp_receive_loop(
            socket,
            TransportId::new(1),
            tx,
            1280,
            stats.clone(),
            None,
        ));

        let deadline = Instant::now() + Duration::from_secs(1);
        while stats.snapshot().recv_errors < 2 {
            assert!(
                Instant::now() < deadline,
                "first receive error did not retry without sleeping",
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(stats.snapshot().recv_errors, 2);

        for (index, delay_ms) in [100, 200, 400, 800, 1000, 1000].into_iter().enumerate() {
            tokio::time::advance(Duration::from_millis(delay_ms - 1)).await;
            tokio::task::yield_now().await;
            assert_eq!(stats.snapshot().recv_errors, index as u64 + 2);
            tokio::time::advance(Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            assert_eq!(stats.snapshot().recv_errors, index as u64 + 3);
        }

        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn receive_loop_resets_backoff_after_a_datagram() {
        use std::net::UdpSocket;

        if run_receive_loop_test_in_child(
            "transport::udp::tests::receive_loop_resets_backoff_after_a_datagram",
        ) {
            return;
        }

        // Sending to a closed loopback port queues ECONNREFUSED. Also queue a
        // datagram: EPOLLERR alone does not satisfy AsyncFd::readable(). The
        // receive syscall reports the error before draining the datagram.
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        receiver.connect(peer_addr).unwrap();
        let probe = receiver.try_clone().unwrap();
        let socket = UdpRawSocket::adopt(receiver, 65536, 65536)
            .unwrap()
            .into_async()
            .unwrap();
        let stats = Arc::new(UdpStats::new());
        let (tx, mut rx) = packet_channel(2);
        let mut receive_loop = Box::pin(udp_receive_loop(
            socket,
            TransportId::new(1),
            tx,
            1280,
            stats.clone(),
            None,
        ));
        drop(peer);

        async fn poll_until_errors(
            mut receive_loop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
            stats: &UdpStats,
            count: u64,
        ) {
            let deadline = Instant::now() + Duration::from_secs(1);
            while stats.snapshot().recv_errors < count {
                assert!(
                    Instant::now() < deadline,
                    "missing ICMP receive error {count} (received {})",
                    stats.snapshot().recv_errors,
                );
                assert!(futures::poll!(receive_loop.as_mut()).is_pending());
                tokio::task::yield_now().await;
            }
            assert_eq!(stats.snapshot().recv_errors, count);
        }

        probe.send(b"probe").unwrap();
        let peer = UdpSocket::bind(peer_addr).unwrap();
        peer.send_to(b"recovered", receiver_addr).unwrap();
        drop(peer);
        poll_until_errors(receive_loop.as_mut(), &stats, 1).await;
        // Poll explicitly so the first error's yield cannot drain the queued
        // datagram before a second error has been injected.
        probe.send(b"probe").unwrap();
        poll_until_errors(receive_loop.as_mut(), &stats, 2).await;
        tokio::time::advance(Duration::from_millis(99)).await;
        assert!(futures::poll!(receive_loop.as_mut()).is_pending());
        assert!(rx.try_recv().is_err());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(futures::poll!(receive_loop.as_mut()).is_pending());
        let packet = rx.try_recv().expect("receive loop did not recover");
        assert_eq!(packet.data, b"recovered");

        let start = tokio::time::Instant::now();
        probe.send(b"probe").unwrap();
        let peer = UdpSocket::bind(peer_addr).unwrap();
        peer.send_to(b"after reset", receiver_addr).unwrap();
        poll_until_errors(receive_loop.as_mut(), &stats, 3).await;
        assert!(rx.try_recv().is_err());
        assert!(futures::poll!(receive_loop.as_mut()).is_pending());
        let packet = rx
            .try_recv()
            .expect("first error after reset did not yield");
        assert_eq!(packet.data, b"after reset");
        assert_eq!(tokio::time::Instant::now(), start);
    }

    /// A distinct hostname key, so each store is a fresh entry.
    fn dns_key(n: usize) -> TransportAddr {
        TransportAddr::from(format!("host{n}.example:2121"))
    }

    fn dns_value() -> SocketAddr {
        "198.51.100.1:2121".parse().unwrap()
    }

    /// The cache is keyed by strings a remote party can choose, so its size
    /// has to be bounded no matter how many distinct names are dialed.
    #[test]
    fn dns_cache_store_refuses_to_exceed_the_cap() {
        const CAP: usize = 8;
        let now = Instant::now();
        let mut cache = HashMap::new();

        for n in 0..CAP + 5 {
            cache_store(&mut cache, dns_key(n), dns_value(), now, CAP);
            assert!(
                cache.len() <= CAP,
                "cache grew to {} entries past a cap of {CAP}",
                cache.len()
            );
        }
    }

    /// A stale entry used to be overwritten on the next dial of the same name
    /// and otherwise never removed, so a name dialed once sat there forever.
    #[test]
    fn dns_cache_store_evicts_entries_past_the_stale_limit() {
        let t0 = Instant::now();
        let later = t0 + dns::DNS_CACHE_STALE_LIMIT + Duration::from_secs(1);
        let mut cache = HashMap::new();
        cache.insert(dns_key(0), (dns_value(), t0));

        cache_store(
            &mut cache,
            dns_key(1),
            dns_value(),
            later,
            DNS_CACHE_MAX_ENTRIES,
        );

        assert!(
            !cache.contains_key(&dns_key(0)),
            "an entry past the stale limit should be swept, not left to accumulate"
        );
        assert!(cache_lookup(&cache, &dns_key(0), later).is_none());
        assert!(cache_lookup(&cache, &dns_key(1), later).is_some());
    }

    /// With nothing expired, the cap is enforced by dropping the oldest entry.
    /// The ages here are all well inside the TTL, so the expiry sweep cannot
    /// be what makes room and the eviction branch is the one under test.
    #[test]
    fn dns_cache_store_evicts_the_oldest_entry_when_every_entry_is_fresh() {
        const CAP: usize = 4;
        let now = Instant::now();
        let mut cache = HashMap::new();
        for n in 0..CAP {
            let age = Duration::from_secs((CAP - n) as u64);
            assert!(age < DNS_CACHE_TTL, "fixture must stay inside the TTL");
            let cached_at = now.checked_sub(age).expect("monotonic clock");
            cache.insert(dns_key(n), (dns_value(), cached_at));
        }
        assert_eq!(cache.len(), CAP, "no entry should be expired going in");

        cache_store(&mut cache, dns_key(CAP), dns_value(), now, CAP);

        assert_eq!(cache.len(), CAP);
        assert!(
            !cache.contains_key(&dns_key(0)),
            "the oldest entry should be the one evicted"
        );
        for n in 1..=CAP {
            assert!(
                cache.contains_key(&dns_key(n)),
                "entry {n} should have survived"
            );
        }
    }

    /// Re-resolving a name already cached is the common case on a live node.
    /// It must not cost another entry its place.
    #[test]
    fn dns_cache_store_refreshing_an_existing_key_evicts_nothing() {
        const CAP: usize = 4;
        let now = Instant::now();
        let mut cache = HashMap::new();
        for n in 0..CAP {
            let cached_at = now
                .checked_sub(Duration::from_secs((CAP - n) as u64))
                .expect("monotonic clock");
            cache.insert(dns_key(n), (dns_value(), cached_at));
        }

        cache_store(&mut cache, dns_key(0), dns_value(), now, CAP);

        assert_eq!(cache.len(), CAP);
        for n in 0..CAP {
            assert!(cache.contains_key(&dns_key(n)), "entry {n} should remain");
        }
        assert_eq!(cache_lookup(&cache, &dns_key(0), now), Some(dns_value()));
    }

    fn make_config(port: u16) -> UdpConfig {
        UdpConfig {
            bind_addr: Some(format!("127.0.0.1:{}", port)),
            mtu: Some(1280),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn test_start_stop() {
        let (tx, _rx) = packet_channel(100);
        let mut transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

        assert_eq!(transport.state(), TransportState::Configured);

        transport.start_async().await.unwrap();
        assert_eq!(transport.state(), TransportState::Up);
        assert!(transport.local_addr().is_some());

        transport.stop_async().await.unwrap();
        assert_eq!(transport.state(), TransportState::Down);
    }

    #[tokio::test]
    async fn test_double_start_fails() {
        let (tx, _rx) = packet_channel(100);
        let mut transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

        transport.start_async().await.unwrap();

        let result = transport.start_async().await;
        assert!(matches!(result, Err(TransportError::AlreadyStarted)));

        transport.stop_async().await.unwrap();
    }

    #[tokio::test]
    async fn test_stop_not_started_fails() {
        let (tx, _rx) = packet_channel(100);
        let mut transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

        let result = transport.stop_async().await;
        assert!(matches!(result, Err(TransportError::NotStarted)));
    }

    #[tokio::test]
    async fn test_send_recv() {
        let (tx1, _rx1) = packet_channel(100);
        let (tx2, mut rx2) = packet_channel(100);

        let mut t1 = UdpTransport::new(TransportId::new(1), None, make_config(0), tx1);
        let mut t2 = UdpTransport::new(TransportId::new(2), None, make_config(0), tx2);

        t1.start_async().await.unwrap();
        t2.start_async().await.unwrap();

        let addr1 = t1.local_addr().unwrap();
        let addr2 = t2.local_addr().unwrap();

        // Send from t1 to t2
        let data = b"hello world";
        let bytes_sent = t1
            .send_async(&TransportAddr::from_string(&addr2.to_string()), data)
            .await
            .unwrap();
        assert_eq!(bytes_sent, data.len());

        // Receive on t2
        let packet = timeout(Duration::from_secs(1), rx2.recv())
            .await
            .expect("timeout")
            .expect("channel closed");

        assert_eq!(packet.data, data);
        assert_eq!(
            packet.remote_addr.as_str(),
            Some(addr1.to_string().as_str())
        );

        t1.stop_async().await.unwrap();
        t2.stop_async().await.unwrap();
    }

    #[tokio::test]
    async fn test_bidirectional() {
        let (tx1, mut rx1) = packet_channel(100);
        let (tx2, mut rx2) = packet_channel(100);

        let mut t1 = UdpTransport::new(TransportId::new(1), None, make_config(0), tx1);
        let mut t2 = UdpTransport::new(TransportId::new(2), None, make_config(0), tx2);

        t1.start_async().await.unwrap();
        t2.start_async().await.unwrap();

        let addr1 = TransportAddr::from_string(&t1.local_addr().unwrap().to_string());
        let addr2 = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

        // Send from t1 to t2
        t1.send_async(&addr2, b"ping").await.unwrap();

        // Receive on t2
        let packet = timeout(Duration::from_secs(1), rx2.recv())
            .await
            .expect("timeout")
            .expect("channel closed");
        assert_eq!(packet.data, b"ping");

        // Send from t2 to t1
        t2.send_async(&addr1, b"pong").await.unwrap();

        // Receive on t1
        let packet = timeout(Duration::from_secs(1), rx1.recv())
            .await
            .expect("timeout")
            .expect("channel closed");
        assert_eq!(packet.data, b"pong");

        t1.stop_async().await.unwrap();
        t2.stop_async().await.unwrap();
    }

    #[tokio::test]
    async fn test_mtu_exceeded() {
        let (tx, _rx) = packet_channel(100);
        let mut transport = UdpTransport::new(
            TransportId::new(1),
            None,
            UdpConfig {
                mtu: Some(100),
                ..make_config(0)
            },
            tx,
        );

        transport.start_async().await.unwrap();

        let oversized = vec![0u8; 200];
        let result = transport
            .send_async(&TransportAddr::from_string("127.0.0.1:9999"), &oversized)
            .await;

        assert!(matches!(result, Err(TransportError::MtuExceeded { .. })));

        transport.stop_async().await.unwrap();
    }

    #[tokio::test]
    async fn test_send_not_started() {
        let (tx, _rx) = packet_channel(100);
        let transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

        let result = transport
            .send_async(&TransportAddr::from_string("127.0.0.1:9999"), b"test")
            .await;

        assert!(matches!(result, Err(TransportError::NotStarted)));
    }

    #[tokio::test]
    async fn test_discover_returns_empty() {
        let (tx, _rx) = packet_channel(100);
        let transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

        // Discovery returns empty until multicast/DNS-SD is implemented
        let peers = transport.discover().unwrap();
        assert!(peers.is_empty());
    }

    #[test]
    fn test_transport_type() {
        let (tx, _rx) = packet_channel(100);
        let transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

        assert_eq!(transport.transport_type().name, "udp");
        assert!(!transport.transport_type().connection_oriented);
        assert!(!transport.transport_type().reliable);
    }

    #[test]
    fn test_sync_methods_return_not_supported() {
        let (tx, _rx) = packet_channel(100);
        let mut transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

        assert!(matches!(
            transport.start(),
            Err(TransportError::NotSupported(_))
        ));
        assert!(matches!(
            transport.stop(),
            Err(TransportError::NotSupported(_))
        ));
        assert!(matches!(
            transport.send(&TransportAddr::from_string("test"), b"data"),
            Err(TransportError::NotSupported(_))
        ));
    }

    #[tokio::test]
    async fn test_resolve_socket_addr_ip() {
        let addr = TransportAddr::from_string("192.168.1.1:2121");
        let result = resolve_socket_addr_for(&addr, None).await.unwrap();
        assert_eq!(result.to_string(), "192.168.1.1:2121");
    }

    #[tokio::test]
    async fn test_resolve_socket_addr_invalid() {
        let invalid = TransportAddr::from_string("nonexistent.invalid.:2121");
        assert!(resolve_socket_addr_for(&invalid, None).await.is_err());

        let binary = TransportAddr::new(vec![0xff, 0x80]);
        assert!(resolve_socket_addr_for(&binary, None).await.is_err());
    }

    #[tokio::test]
    async fn test_resolve_socket_addr_hostname() {
        let addr = TransportAddr::from_string("localhost:2121");
        let result = resolve_socket_addr_for(&addr, None).await.unwrap();
        // localhost should resolve to 127.0.0.1 or [::1]
        assert!(result.ip().is_loopback());
        assert_eq!(result.port(), 2121);
    }

    /// An IPv4-bound transport asked to send to an IPv6 address must fail
    /// with an error that names the family mismatch, not the kernel's
    /// "Address family not supported by protocol".
    #[tokio::test]
    async fn an_ipv4_socket_sending_to_ipv6_is_a_named_error() {
        let (tx, _rx) = packet_channel(100);
        let mut transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);
        transport.start_async().await.unwrap();
        let err = transport
            .send_async(&TransportAddr::from_string("[::1]:9"), b"x")
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("IPv6") && msg.contains("IPv4"), "{msg}");
        assert!(!msg.contains("os error"), "{msg}");
        transport.stop_async().await.unwrap();
    }

    #[tokio::test]
    async fn test_congestion_reports_kernel_drops() {
        let (tx, _rx) = packet_channel(100);
        let transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

        // Before start, congestion should still report (from stats)
        let cong = transport.congestion();
        assert_eq!(cong.recv_drops, Some(0));
    }

    #[test]
    fn test_accept_connections_default_true() {
        let (tx, _rx) = packet_channel(100);
        let transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);
        // Default UdpConfig has accept_connections unset → true.
        assert!(transport.accept_connections());
    }

    #[test]
    fn test_accept_connections_false_when_configured() {
        let (tx, _rx) = packet_channel(100);
        let transport = UdpTransport::new(
            TransportId::new(1),
            None,
            UdpConfig {
                bind_addr: Some("127.0.0.1:0".to_string()),
                accept_connections: Some(false),
                ..Default::default()
            },
            tx,
        );
        assert!(!transport.accept_connections());
    }

    #[test]
    fn test_accept_connections_forced_false_in_outbound_only() {
        let (tx, _rx) = packet_channel(100);
        let transport = UdpTransport::new(
            TransportId::new(1),
            None,
            UdpConfig {
                outbound_only: Some(true),
                accept_connections: Some(true), // explicit true; outbound_only wins
                ..Default::default()
            },
            tx,
        );
        assert!(!transport.accept_connections());
    }

    #[tokio::test]
    async fn test_outbound_only_binds_ephemeral() {
        // outbound_only=true must override bind_addr to 0.0.0.0:0 so the
        // kernel picks a source port and there is no listener on a known
        // port. The runtime should bind successfully even if `bind_addr`
        // is explicitly set in the config (a warn fires; not asserted
        // here).
        let (tx, _rx) = packet_channel(100);
        let mut transport = UdpTransport::new(
            TransportId::new(1),
            None,
            UdpConfig {
                bind_addr: Some("127.0.0.1:65535".to_string()),
                outbound_only: Some(true),
                ..Default::default()
            },
            tx,
        );

        transport.start_async().await.unwrap();
        let local = transport.local_addr().unwrap();
        // Ephemeral port: kernel-assigned, non-zero, never matches the
        // configured 65535 (since outbound_only ignored bind_addr).
        assert_ne!(local.port(), 65535);
        assert!(local.port() > 0);
        // Source IP picked by the kernel; v4 INADDR_ANY before binding,
        // resolves to 0.0.0.0 on the local end.
        assert!(local.ip().is_unspecified());
        transport.stop_async().await.unwrap();
    }

    #[tokio::test]
    async fn test_punch_probe_dropped() {
        let (tx_recv, mut rx_recv) = packet_channel(100);
        let (tx_send, _rx_send) = packet_channel(100);

        let mut t_recv = UdpTransport::new(TransportId::new(1), None, make_config(0), tx_recv);
        let mut t_send = UdpTransport::new(TransportId::new(2), None, make_config(0), tx_send);

        t_recv.start_async().await.unwrap();
        t_send.start_async().await.unwrap();

        let recv_addr = t_recv.local_addr().unwrap();
        let recv_addr_str = TransportAddr::from_string(&recv_addr.to_string());

        // Probe (PUNCH_MAGIC = "NPTC", be) followed by sequence + payload.
        let mut probe = vec![0u8; 16];
        probe[..4].copy_from_slice(&0x4E505443u32.to_be_bytes());
        t_send.send_async(&recv_addr_str, &probe).await.unwrap();

        // Ack (PUNCH_ACK_MAGIC = "NPTA", be).
        let mut ack = vec![0u8; 16];
        ack[..4].copy_from_slice(&0x4E505441u32.to_be_bytes());
        t_send.send_async(&recv_addr_str, &ack).await.unwrap();

        // A real (non-punch) packet must still arrive.
        let real = b"valid-fmp-frame";
        t_send.send_async(&recv_addr_str, real).await.unwrap();

        // First message read should be the real one — punch probe + ack
        // both filtered silently.
        let packet = timeout(Duration::from_secs(1), rx_recv.recv())
            .await
            .expect("timeout waiting for real packet")
            .expect("channel closed");
        assert_eq!(packet.data, real);

        // No further packets should be queued (probe + ack dropped).
        let no_more = timeout(Duration::from_millis(200), rx_recv.recv()).await;
        assert!(no_more.is_err(), "punch probe/ack leaked through filter");

        t_recv.stop_async().await.unwrap();
        t_send.stop_async().await.unwrap();
    }

    #[tokio::test]
    async fn test_send_recv_ip_string() {
        let (tx1, _rx1) = packet_channel(100);
        let (tx2, mut rx2) = packet_channel(100);

        let mut t1 = UdpTransport::new(TransportId::new(1), None, make_config(0), tx1);
        let mut t2 = UdpTransport::new(TransportId::new(2), None, make_config(0), tx2);

        t1.start_async().await.unwrap();
        t2.start_async().await.unwrap();

        let port2 = t2.local_addr().unwrap().port();

        // Send using IP string address
        let data = b"hello via ip string";
        let bytes_sent = t1
            .send_async(
                &TransportAddr::from_string(&format!("127.0.0.1:{}", port2)),
                data,
            )
            .await
            .unwrap();
        assert_eq!(bytes_sent, data.len());

        // Receive on t2
        let packet = timeout(Duration::from_secs(1), rx2.recv())
            .await
            .expect("timeout")
            .expect("channel closed");

        assert_eq!(packet.data, data);

        t1.stop_async().await.unwrap();
        t2.stop_async().await.unwrap();
    }

    /// Burst more than one datagram into the kernel queue before yielding to
    /// the receive loop, then assert all are delivered in arrival order. On
    /// Linux/macOS this exercises the recvmmsg / recvmsg_x batching path
    /// (multiple datagrams reaped per syscall); on other unix targets it
    /// degrades to N single-packet recvmsg calls and still must pass.
    #[tokio::test]
    async fn test_burst_recv_batch() {
        let (tx1, _rx1) = packet_channel(100);
        let (tx2, mut rx2) = packet_channel(100);

        let mut t1 = UdpTransport::new(TransportId::new(1), None, make_config(0), tx1);
        let mut t2 = UdpTransport::new(TransportId::new(2), None, make_config(0), tx2);

        t1.start_async().await.unwrap();
        t2.start_async().await.unwrap();

        let addr2 = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

        // Fire BURST datagrams back-to-back. Each carries its index in the
        // first 4 bytes so we can verify per-datagram boundaries (recvmsg_x
        // must not coalesce them).
        const BURST: u32 = 10;
        for i in 0..BURST {
            let mut payload = vec![0u8; 32];
            payload[..4].copy_from_slice(&i.to_be_bytes());
            payload[4..].fill(b'x');
            t1.send_async(&addr2, &payload).await.unwrap();
        }

        // Drain. Order must match send order (UDP loopback is in-order, and
        // recvmmsg/recvmsg_x preserve it across the batch).
        for expected in 0..BURST {
            let packet = timeout(Duration::from_secs(1), rx2.recv())
                .await
                .expect("timeout draining burst")
                .expect("channel closed");
            assert_eq!(packet.data.len(), 32);
            let got = u32::from_be_bytes(packet.data[..4].try_into().unwrap());
            assert_eq!(got, expected, "datagram out of order");
        }

        t1.stop_async().await.unwrap();
        t2.stop_async().await.unwrap();
    }
}
