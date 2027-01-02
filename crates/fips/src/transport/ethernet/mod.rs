//! Ethernet Transport Implementation
//!
//! Provides raw Ethernet transport for FIPS peer communication. On Linux,
//! uses AF_PACKET/SOCK_DGRAM sockets; on macOS, uses BPF devices (`/dev/bpf*`).
//! Works on wired Ethernet and WiFi interfaces: on Linux the kernel's
//! mac80211 translates 802.11 to 802.3, and on macOS BPF hands the WiFi
//! interface's frames over with Ethernet framing.
//!
//! ## Dynamic interface binding
//!
//! The interface a transport names is not required to exist when the daemon
//! starts. `start_async` binds if it can and otherwise returns `Ok` with the
//! transport [`Absent`](presence::Presence::Absent); a binder task then waits
//! for the interface, binds when it appears, tears down when it goes away, and
//! rebinds when it returns. Start-time absence and runtime detach are the same
//! transition, so a node that boots before wifi and a node whose wifi reloads
//! at 03:00 take one code path. See [`crate::transport::presence`] for the
//! state machine.

pub mod addr;
pub mod io;
pub mod neighbor;
pub mod stats;

pub use crate::transport::presence::{AbsencePolicy, Presence};
pub use addr::parse_mac_string;

use super::{
    DiscoveredPeer, MTU_FLOOR, PacketTx, PresenceTx, ReceivedPacket, Transport, TransportError,
    TransportPresence, TransportState, TransportType,
};
use crate::config::EthernetConfig;
use crate::transport::medium;
use crate::transport::presence::{ABSENCE_ERROR_AFTER, ChurnGuard, PresenceState, bind_backoff};
use crate::transport::watcher::LinkWatcher;
use fips_core::transport::{TransportAddr, TransportId};
use io::{
    AsyncPacketSocket, ETHERNET_BROADCAST, PacketSocket, interface_present, interface_present_probe,
};
use neighbor::{FRAME_TYPE_BEACON, FRAME_TYPE_DATA, NeighborBuffer, build_beacon, parse_beacon};
use stats::EthernetStats;

use fips_core::proto::path::Medium;
use secp256k1::XOnlyPublicKey;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, trace, warn};

/// The header each frame carries inside the interface MTU: 1 byte frame type,
/// 2 bytes LE payload length.
const HEADER_LEN: u16 = 3;

/// Presence poll interval for the fallback watcher.
///
/// Deliberately small. `getifaddrs` plus a flags read is cheap, and letting
/// this drift to tens of seconds reintroduces exactly the boot-race latency
/// the mechanism exists to remove.
const WATCH_INTERVAL: Duration = Duration::from_secs(1);

/// Floor on how often the presence probe may run.
///
/// The Linux event source is bound to `RTNLGRP_LINK` and speaks only when a
/// link changes. `PF_ROUTE` has no group filter, so the macOS source delivers
/// every routing message on the box — route churn, ARP, DHCP renewals, a VPN
/// going up and down — and each one would otherwise wake the binder into a
/// full `getifaddrs` walk. Coalescing to ten probes a second keeps detection
/// sub-second while bounding the work an unrelated chatty network can cause.
const MIN_PROBE_INTERVAL: Duration = Duration::from_millis(100);

/// Consecutive receive errors tolerated before the receive loop gives up and
/// hands the transport back to the binder.
///
/// The loop used to `warn!` every iteration with no backoff, so a dead
/// descriptor was a hot log spin. Exiting is the correct response: a socket
/// that errors repeatedly is a socket to rebind, not one to keep reading.
const RECV_ERROR_EXIT_THRESHOLD: u32 = 5;

/// Consecutive beacon send failures tolerated before the beacon sender exits
/// and lets the binder rebind.
///
/// This replaces the ad-hoc ENXIO socket-reopen that used to live in
/// `beacon_sender_loop` — the only recovery logic in the tree, and in the
/// wrong layer. Recovery is the presence machine's job.
const BEACON_ERROR_EXIT_THRESHOLD: u32 = 3;

/// The mutable half of a bound interface: the socket and everything derived
/// from it.
///
/// Split out of [`EthernetTransport`] so the binder task can replace it
/// wholesale on a rebind while `send`, `mtu()` and the control plane keep
/// reading through a shared `Arc`. `None` in `socket` *is* absence.
struct Binding {
    /// The live socket, or `None` while absent.
    socket: RwLock<Option<Arc<AsyncPacketSocket>>>,
    /// Effective payload MTU of the current binding.
    mtu: AtomicU16,
    /// Local MAC of the current binding.
    local_mac: RwLock<Option<[u8; 6]>>,
    /// The medium of the interface, read when the current binding was made;
    /// unknown while unbound.
    medium: RwLock<Medium>,
    /// Kernel index of the device the current binding was attached to at
    /// bind. `0` when unbound. Both backends bind by device, not by name, so
    /// this is the identity that has to keep matching — see
    /// [`io::interface_index`]. It is not proof the socket is still attached:
    /// a device that leaves the namespace and returns keeps its index, so
    /// [`Binding::device_replaced`] asks the socket.
    bound_index: AtomicU32,
    /// Receive and beacon tasks belonging to the current binding.
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Binding {
    fn new(default_mtu: u16) -> Self {
        Self {
            socket: RwLock::new(None),
            mtu: AtomicU16::new(default_mtu),
            local_mac: RwLock::new(None),
            medium: RwLock::new(Medium::Unknown),
            bound_index: AtomicU32::new(0),
            tasks: Mutex::new(Vec::new()),
        }
    }

    fn socket(&self) -> Option<Arc<AsyncPacketSocket>> {
        self.socket
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn mtu(&self) -> u16 {
        self.mtu.load(Ordering::Relaxed)
    }

    fn local_mac(&self) -> Option<[u8; 6]> {
        *self
            .local_mac
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The medium read when the current binding was made.
    fn medium(&self) -> Medium {
        *self.medium.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `interface` still names the device this binding is attached to.
    ///
    /// A recreated netdev takes a new kernel index, so the old socket is bound
    /// to nothing while the name resolves fine. An interface moved to another
    /// network namespace and back keeps its index, but the kernel unhooked the
    /// socket when it left. Nothing else notices either: the receive loop on
    /// a stale `AF_PACKET` socket never becomes readable, so it never errors
    /// and never exits, and send failures are reported to the caller rather
    /// than to the binder. Without this check a listen-only node — one with
    /// `announce: false`, and so no beacon sender to fail — sits `present`
    /// and deaf indefinitely after a `wifi reload`.
    ///
    /// The current index is therefore compared with the one the socket
    /// reports now ([`PacketSocket::bound_index`]), which is -1 once the
    /// interface was unregistered, whether it came back or not. With no
    /// socket held, the index stored at bind stands in.
    fn device_replaced(&self, interface: &str) -> bool {
        let stored = self.bound_index.load(Ordering::Relaxed);
        if stored == 0 {
            return false;
        }
        match io::interface_index(interface) {
            Some(current) => {
                let bound = self
                    .socket()
                    .map_or(i64::from(stored), |s| i64::from(s.get_ref().bound_index()));
                i64::from(current) != bound
            }
            // The name is gone; the caller's presence probe reports that more
            // precisely, so this is not the check that should claim it.
            None => false,
        }
    }

    /// Whether every task of the current binding is still running.
    ///
    /// A finished task means the socket underneath it died — a recreated veth
    /// handing out ENXIO, a BPF device torn away — even when the interface
    /// name is still present. The binder treats that as a detach.
    fn tasks_alive(&self) -> bool {
        let tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        !tasks.is_empty() && tasks.iter().all(|h| !h.is_finished())
    }

    /// Whether the receive loop of the current binding has ended, or `None`
    /// with no binding. The receive loop is the first task; the beacon, when
    /// there is one, comes after it and is not asked about.
    fn finished(&self) -> Option<bool> {
        self.tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .first()
            .map(JoinHandle::is_finished)
    }

    /// Whether nothing comes in here until the next bind: no receive loop
    /// runs, or the device it reads from is gone or has been replaced. The
    /// loop does not end with its device.
    fn deaf(&self, interface: &str) -> bool {
        self.finished() != Some(false)
            || io::interface_index(interface).is_none()
            || self.device_replaced(interface)
    }

    /// Drop the socket and stop its loops. Idempotent.
    ///
    /// Every lock here ignores poisoning. Declining to abort a task because a
    /// mutex was poisoned would leak a receive loop per rebind while the
    /// binder, seeing no live tasks, rebound once a second forever — a stuck
    /// state strictly worse than touching data a panicking thread had
    /// written.
    fn tear_down(&self) {
        if let Some(socket) = self.socket() {
            // Wakes the macOS reader thread's `select()`; a no-op on Linux,
            // where `AsyncFd` cancellation is enough.
            socket.shutdown();
        }
        for task in self
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            task.abort();
        }
        *self.socket.write().unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .local_mac
            .write()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self.medium.write().unwrap_or_else(PoisonError::into_inner) = Medium::Unknown;
        // A stale index left here would make the next binding look replaced
        // the moment it came up.
        self.bound_index.store(0, Ordering::Relaxed);
    }
}

/// Everything the binder task needs to bind, run, and rebind.
///
/// The transport object survives detach: this context, the neighbor buffer,
/// the statistics and the `TransportId` all persist across an interface going
/// away and coming back. Only the file descriptor and its loops go.
struct BinderContext {
    /// Set when the transport is stopping or being dropped. The binder must
    /// not publish a new binding past this point.
    ///
    /// Teardown aborts the binder, but `bind_now` contains no await points, so
    /// a cancellation issued while it runs takes effect only at the *next*
    /// await — after the socket and task handles have been stored. Without
    /// this flag the sequence "tear_down clears an empty binding, binder
    /// stores a fresh one, binder is cancelled" leaves a live receive loop on
    /// a socket nothing owns. The flag is set before `tear_down`, and checked
    /// by the binder *after* it stores, so whichever order the two interleave
    /// exactly one of them cleans up.
    shutdown: Arc<AtomicBool>,
    transport_id: TransportId,
    name: Option<String>,
    interface: String,
    config: EthernetConfig,
    policy: AbsencePolicy,
    packet_tx: PacketTx,
    neighbor_buffer: Arc<NeighborBuffer>,
    stats: Arc<EthernetStats>,
    binding: Arc<Binding>,
    presence: Arc<PresenceState>,
    local_pubkey: Option<XOnlyPublicKey>,
    presence_tx: Option<PresenceTx>,
}

/// Ethernet transport for FIPS.
///
/// Uses AF_PACKET with SOCK_DGRAM for raw Ethernet frame I/O. A single
/// socket per interface serves all peers; links are virtual tuples of
/// (transport_id, remote_mac).
pub struct EthernetTransport {
    /// Unique transport identifier.
    transport_id: TransportId,
    /// Optional instance name (for named instances in config).
    name: Option<String>,
    /// Configuration.
    config: EthernetConfig,
    /// Current state.
    state: TransportState,
    /// The socket and its derived values, replaced wholesale on each rebind.
    binding: Arc<Binding>,
    /// Interface presence, published to the control plane and the supervisor.
    presence: Arc<PresenceState>,
    /// How absence of this interface is reported.
    policy: AbsencePolicy,
    /// Channel for delivering received packets to Node.
    packet_tx: PacketTx,
    /// Binder task: binds, watches, and rebinds for the transport's lifetime.
    binder_task: Option<JoinHandle<()>>,
    /// Shared stop flag, honoured by the binder. See [`BinderContext`].
    shutdown: Arc<AtomicBool>,
    /// Interface name (from config).
    interface: String,
    /// Neighbor buffer for discovered peers.
    neighbor_buffer: Arc<NeighborBuffer>,
    /// Transport-level statistics.
    stats: Arc<EthernetStats>,
    /// Node's public key for beacon construction.
    local_pubkey: Option<XOnlyPublicKey>,
    /// Presence edges are published here so node health tracks absence in both
    /// directions.
    presence_tx: Option<PresenceTx>,
}

impl EthernetTransport {
    /// Create a new Ethernet transport.
    pub fn new(
        transport_id: TransportId,
        name: Option<String>,
        config: EthernetConfig,
        packet_tx: PacketTx,
    ) -> Self {
        let interface = config.interface.clone();
        let neighbor_buffer = Arc::new(NeighborBuffer::new(transport_id));
        let stats = Arc::new(EthernetStats::new());
        let policy = AbsencePolicy::from_optional(config.optional());

        Self {
            transport_id,
            name,
            config,
            state: TransportState::Configured,
            // The common 1500-byte interface MTU less the frame header;
            // replaced by the real value at the first bind.
            binding: Arc::new(Binding::new(1500 - HEADER_LEN)),
            presence: Arc::new(PresenceState::new()),
            policy,
            packet_tx,
            binder_task: None,
            shutdown: Arc::new(AtomicBool::new(false)),
            interface,
            neighbor_buffer,
            stats,
            local_pubkey: None,
            presence_tx: None,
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

    /// Get the interface name.
    pub fn interface_name(&self) -> &str {
        &self.interface
    }

    /// Get the local MAC address (only valid while bound).
    pub fn local_mac(&self) -> Option<[u8; 6]> {
        self.binding.local_mac()
    }

    /// The medium of the interface, wired or wireless, as the operating
    /// system reported it when the transport last bound the interface:
    /// read at start and again at each rebind after the interface changes,
    /// never on the send path. Unknown while unbound, or where the
    /// operating system's facts do not settle it.
    pub fn medium(&self) -> Medium {
        self.binding.medium()
    }

    /// Current interface presence.
    pub fn presence(&self) -> Presence {
        self.presence.presence()
    }

    /// Whether the interface currently has carrier. Reported, never acted on —
    /// see [`io::interface_present`].
    pub fn has_carrier(&self) -> bool {
        io::interface_carrier(&self.interface)
    }

    /// Shared presence state, for the control plane and for tests.
    pub fn presence_state(&self) -> &Arc<PresenceState> {
        &self.presence
    }

    /// How absence of this interface is reported.
    pub fn absence_policy(&self) -> AbsencePolicy {
        self.policy
    }

    /// Set the node's public key for beacon construction.
    ///
    /// Must be called before start if announce is enabled.
    pub fn set_local_pubkey(&mut self, pubkey: XOnlyPublicKey) {
        self.local_pubkey = Some(pubkey);
    }

    /// Install the channel presence edges are published on.
    ///
    /// Must be called before start. Without it the transport still binds and
    /// rebinds; only the health reporting is lost.
    pub fn set_presence_tx(&mut self, tx: PresenceTx) {
        self.presence_tx = Some(tx);
    }

    /// Get a reference to the statistics.
    pub fn stats(&self) -> &Arc<EthernetStats> {
        &self.stats
    }

    /// Query transport-local congestion indicators.
    ///
    /// On Linux and macOS this is the one reader of the socket's kernel drop
    /// count (`PACKET_STATISTICS`, `BIOCGSTATS`): each call takes the drops
    /// since the last one into the stats total and reports the total. The
    /// node's congestion sample calls it once a second. Drops on a socket
    /// torn down between two calls are not counted. Elsewhere the transport
    /// cannot see the kernel's drops and reports none.
    pub fn congestion(&self) -> super::TransportCongestion {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            if let Some(socket) = self.binding.socket() {
                match socket.get_ref().take_drops() {
                    Ok(drops) => self.stats.record_kernel_drops(drops),
                    Err(e) => trace!(
                        transport_id = %self.transport_id,
                        error = %e,
                        "Could not read the socket's kernel drop count"
                    ),
                }
            }
            super::TransportCongestion {
                recv_drops: Some(self.stats.kernel_drops.load(Ordering::Relaxed)),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            super::TransportCongestion::default()
        }
    }

    /// Start the transport asynchronously.
    ///
    /// Binds the interface if it is present, then hands the transport to a
    /// binder task that owns every later bind and unbind. **Returns `Ok` when
    /// the interface is absent**: absence is a state the transport tracks, not
    /// a start failure. A node that boots before its wifi comes up is degraded
    /// (or, for an `optional` interface, unremarkable) — not permanently deaf.
    pub async fn start_async(&mut self) -> Result<(), TransportError> {
        if !self.state.can_start() {
            return Err(TransportError::AlreadyStarted);
        }

        self.state = TransportState::Starting;

        // A restart reuses the transport object, so clear any stop from the
        // previous run before the binder can observe it.
        self.shutdown.store(false, Ordering::SeqCst);

        // The bring-up window is measured from here, not from whenever this
        // object happened to be constructed.
        self.presence.mark_starting();

        let ctx = Arc::new(BinderContext {
            shutdown: self.shutdown.clone(),
            transport_id: self.transport_id,
            name: self.name.clone(),
            interface: self.interface.clone(),
            config: self.config.clone(),
            policy: self.policy,
            packet_tx: self.packet_tx.clone(),
            neighbor_buffer: self.neighbor_buffer.clone(),
            stats: self.stats.clone(),
            binding: self.binding.clone(),
            presence: self.presence.clone(),
            local_pubkey: self.local_pubkey,
            presence_tx: self.presence_tx.clone(),
        });

        // First attempt inline, so the common case (interface already there)
        // keeps its ordering: the transport is bound and logged before
        // `start_async` returns, exactly as before this mechanism existed.
        // An edge the channel refused here is handed to the binder to retry,
        // rather than dropped: it is the only edge either consumer will ever
        // see for this transport until the interface next changes state.
        let initial_unpublished: Option<bool> = match bind_and_spawn(&ctx).await {
            Ok(()) => publish_presence(&ctx, true),
            Err(TransportError::InterfaceUnavailable { .. }) => {
                // Absence is a state, not a start failure. Come up and wait.
                log_initial_absence(&ctx);
                publish_presence(&ctx, false)
            }
            // Anything else — no CAP_NET_RAW, no free BPF device, a buffer
            // the kernel refused — is a fault, not a state, and it will not
            // resolve on its own. It fails the start exactly as it did before
            // this mechanism existed, so a node deployed without the
            // capability still dies loudly at boot instead of retrying
            // forever behind a `Degraded` nobody is watching.
            Err(e) => {
                self.state = TransportState::Configured;
                return Err(e);
            }
        };

        let watcher_ctx = ctx.clone();
        self.binder_task = Some(tokio::spawn(async move {
            binder_loop(watcher_ctx, initial_unpublished).await;
        }));

        self.state = TransportState::Up;
        Ok(())
    }

    /// Stop the transport asynchronously.
    pub async fn stop_async(&mut self) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // The flag first, then the abort. The binder checks it after storing
        // a binding, so a bind that completes between here and `tear_down`
        // cleans up after itself instead of outliving the transport.
        self.shutdown.store(true, Ordering::SeqCst);

        if let Some(task) = self.binder_task.take() {
            task.abort();
            #[cfg(not(target_os = "macos"))]
            {
                let _ = task.await;
            }
        }

        // `tear_down` shuts the socket down and aborts the loops. On macOS the
        // aborted tasks are deliberately not awaited: on a current_thread
        // runtime an aborted task cannot be polled while we are blocked on its
        // `JoinHandle`, which deadlocks.
        let was_present = self.presence.is_present();
        self.binding.tear_down();
        self.presence.transition(Presence::Absent);

        // Retract the edge the binder left standing. Every other transition
        // pairs its edges; a transport stopped while `Present` would otherwise
        // leave health reading `present: true` for a socket that is gone.
        if was_present && let Some(tx) = &self.presence_tx {
            let _ = tx.try_send(TransportPresence {
                transport_id: self.transport_id,
                present: false,
                health_relevant: !self.policy.is_optional(),
            });
        }

        self.state = TransportState::Down;

        info!(
            transport_id = %self.transport_id,
            interface = %self.interface,
            "Ethernet transport stopped"
        );

        Ok(())
    }

    /// Send a packet asynchronously.
    ///
    /// The data is prepended with a FRAME_TYPE_DATA prefix byte before
    /// transmission.
    pub async fn send_async(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // Absence is reported as absence, not as "not started": the caller can
        // tell an interface that is away from a transport that was never
        // brought up.
        let socket = self
            .binding
            .socket()
            .ok_or_else(|| TransportError::InterfaceUnavailable {
                interface: self.interface.clone(),
            })?;

        let mtu = self.binding.mtu();
        if data.len() > mtu as usize {
            return Err(TransportError::MtuExceeded {
                packet_size: data.len(),
                mtu,
            });
        }

        let dest_mac = parse_mac_addr(addr)?;

        // Prepend frame type prefix and 2-byte LE payload length.
        // The length field lets the receiver trim Ethernet minimum-frame padding
        // (NICs pad frames shorter than 46 bytes payload to 46 bytes with zeros,
        // which would otherwise corrupt AEAD ciphertext verification).
        let mut frame = Vec::with_capacity(3 + data.len());
        frame.push(FRAME_TYPE_DATA);
        frame.extend_from_slice(&(data.len() as u16).to_le_bytes());
        frame.extend_from_slice(data);

        let bytes_sent = socket.send_to(&frame, &dest_mac).await?;
        self.stats.record_send(bytes_sent);

        trace!(
            transport_id = %self.transport_id,
            remote_mac = %format_mac(&dest_mac),
            bytes = bytes_sent,
            "Ethernet frame sent"
        );

        // Return the data bytes sent (excluding frame type prefix and length field)
        Ok(bytes_sent.saturating_sub(3))
    }
}

/// Stop the binder and release the socket when the transport is dropped
/// without `stop_async`.
///
/// A `TransportHandle` can be dropped without ever being stopped — a pending
/// handle the supervisor never spawns, an unwind through `start()`. Without
/// this, the binder outlives the object that owns it: not merely a leaked
/// task, but one that goes on opening raw sockets on an interface nobody is
/// reading, once per attach, for the life of the process.
///
/// `Drop` cannot await, so this does what it can synchronously — raise the
/// stop flag, abort the binder, release the socket and its loops — which is
/// all `stop_async` does beyond awaiting the abort and logging.
impl Drop for EthernetTransport {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(task) = self.binder_task.take() {
            task.abort();
        }
        self.binding.tear_down();
    }
}

impl Transport for EthernetTransport {
    fn transport_id(&self) -> TransportId {
        self.transport_id
    }

    fn transport_type(&self) -> &TransportType {
        &TransportType::ETHERNET
    }

    fn state(&self) -> TransportState {
        self.state
    }

    /// Whether nothing receives here any more: the binder, which binds again
    /// when a receive loop ends or its device goes, has itself ended, and so
    /// has the loop or the device it reads from.
    fn recv_task_finished(&self) -> Option<bool> {
        self.binder_task
            .as_ref()
            .map(|binder| binder.is_finished() && self.binding.deaf(&self.interface))
    }

    fn mtu(&self) -> u16 {
        self.binding.mtu()
    }

    fn start(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use start_async() for Ethernet transport".into(),
        ))
    }

    fn stop(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use stop_async() for Ethernet transport".into(),
        ))
    }

    fn send(&self, _addr: &TransportAddr, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use send_async() for Ethernet transport".into(),
        ))
    }

    fn discover(&self) -> Result<Vec<DiscoveredPeer>, TransportError> {
        Ok(self.neighbor_buffer.take())
    }

    fn auto_connect(&self) -> bool {
        self.config.auto_connect()
    }

    fn accept_connections(&self) -> bool {
        self.config.accept_connections()
    }
}

// ============================================================================
// Binder
// ============================================================================

/// Bind the interface and spawn the receive and beacon loops.
///
/// On success the binding's socket slot, MTU and MAC are published and the
/// presence state moves to [`Presence::Present`]. On failure nothing is
/// published and the presence state is left for the caller to classify.
async fn bind_and_spawn(ctx: &Arc<BinderContext>) -> Result<(), TransportError> {
    // Probe before opening anything. The socket is created before the
    // interface is named on both backends, so without this an unprivileged
    // process would report "permission denied" for an interface that is
    // simply not there — and absence would become indistinguishable from a
    // missing capability, which is exactly the distinction this mechanism
    // needs to make.
    //
    // Deliberately ahead of the `Binding` transition: absence is not an
    // attempt, and announcing one would put a permanently-missing interface
    // into `Binding` on every poll.
    if !interface_present(&ctx.interface) {
        return Err(TransportError::InterfaceUnavailable {
            interface: ctx.interface.clone(),
        });
    }

    // `Binding` is owned here, both edges of it. Leaving the revert to callers
    // meant a caller that returned early on failure — the fail-fast start
    // path — left the transport reporting `binding` for the rest of its life.
    ctx.presence.transition(Presence::Binding);
    let bound = bind_now(ctx);
    if bound.is_err() {
        ctx.presence.transition(Presence::Absent);
        return bound;
    }

    // Checked *after* the store, and set before teardown's own `tear_down`,
    // so a stop that lands anywhere inside `bind_now` is cleaned up by
    // exactly one of the two. Dropping this check is what leaves a receive
    // loop reading a socket belonging to a stopped transport.
    if ctx.shutdown.load(Ordering::SeqCst) {
        ctx.binding.tear_down();
        ctx.presence.transition(Presence::Absent);
        return Err(TransportError::NotStarted);
    }

    bound
}

/// The transport-wide MTU of a binding on `interface`, whose own MTU is
/// `if_mtu`: that less the frame header, or `configured` when it is smaller.
///
/// An interface that leaves less than [`MTU_FLOOR`] is refused. That is a
/// fault and not absence: the interface is there, and stays unusable until
/// its MTU is raised.
fn effective_mtu(
    interface: &str,
    if_mtu: u16,
    configured: Option<u16>,
) -> Result<u16, TransportError> {
    let most = if_mtu.saturating_sub(HEADER_LEN);
    if most < MTU_FLOOR {
        return Err(TransportError::StartFailed(format!(
            "interface {interface} has an MTU of {if_mtu}, below the {} bytes a FIPS link over it needs",
            MTU_FLOOR + HEADER_LEN
        )));
    }
    Ok(configured.map_or(most, |mtu| mtu.min(most)))
}

/// Open the socket and start the loops. Every exit is an error the caller
/// converts back to [`Presence::Absent`]; nothing here is left half-published.
fn bind_now(ctx: &Arc<BinderContext>) -> Result<(), TransportError> {
    let raw_socket = PacketSocket::open(&ctx.interface, ctx.config.ethertype())?;
    let local_mac = raw_socket.local_mac()?;
    let if_mtu = raw_socket.interface_mtu()?;

    let effective_mtu = effective_mtu(&ctx.interface, if_mtu, ctx.config.mtu)?;

    raw_socket.set_recv_buffer_size(ctx.config.recv_buf_size())?;
    raw_socket.set_send_buffer_size(ctx.config.send_buf_size())?;

    // Captured before the socket is wrapped: this is the device identity the
    // binding is attached to, and the thing that has to keep matching.
    let bound_index = raw_socket.if_index() as u32;

    // Read once per binding, so a device recreated under the same name, a
    // USB adapter swapped for a radio say, is read afresh at its rebind.
    let medium = medium::read(&ctx.interface);

    let socket = Arc::new(raw_socket.into_async()?);

    let mut tasks = Vec::new();

    let recv_task = {
        let socket = socket.clone();
        let transport_id = ctx.transport_id;
        let packet_tx = ctx.packet_tx.clone();
        let listen_enabled = ctx.config.listen();
        let neighbor_buffer = ctx.neighbor_buffer.clone();
        let stats = ctx.stats.clone();
        tokio::spawn(async move {
            ethernet_receive_loop(
                socket,
                transport_id,
                packet_tx,
                effective_mtu,
                listen_enabled,
                neighbor_buffer,
                stats,
            )
            .await;
        })
    };
    tasks.push(recv_task);

    if ctx.config.announce() {
        if let Some(pubkey) = ctx.local_pubkey {
            let socket = socket.clone();
            let interval_secs = ctx.config.beacon_interval_secs();
            let stats = ctx.stats.clone();
            let transport_id = ctx.transport_id;
            tasks.push(tokio::spawn(async move {
                beacon_sender_loop(socket, pubkey, interval_secs, stats, transport_id).await;
            }));
        } else {
            warn!(
                transport_id = %ctx.transport_id,
                "Announce enabled but no local pubkey set; beacons disabled"
            );
        }
    }

    *ctx.binding
        .socket
        .write()
        .unwrap_or_else(PoisonError::into_inner) = Some(socket);
    *ctx.binding
        .local_mac
        .write()
        .unwrap_or_else(PoisonError::into_inner) = Some(local_mac);
    *ctx.binding
        .medium
        .write()
        .unwrap_or_else(PoisonError::into_inner) = medium;
    ctx.binding.mtu.store(effective_mtu, Ordering::Relaxed);
    ctx.binding
        .bound_index
        .store(bound_index, Ordering::Relaxed);
    *ctx.binding
        .tasks
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = tasks;

    // Only now does presence read `Present`. Flipping it before the socket
    // slot is filled would let a concurrent send see a bound transport and be
    // told its interface is unavailable.
    //
    // A name is not a device: if the interface reappeared with a MAC other
    // than the one last bound, this is different hardware wearing the same
    // name, so drop the cached neighbors rather than silently resuming onto
    // it.
    let hardware_changed = ctx.presence.record_bind(local_mac);
    if hardware_changed {
        ctx.neighbor_buffer.take();
        warn!(
            transport_id = %ctx.transport_id,
            interface = %ctx.interface,
            mac = %format_mac(&local_mac),
            "Interface reappeared with a different MAC; treating as new hardware \
             and dropping cached neighbors"
        );
    }

    let rebind = ctx.presence.binds() > 1;
    if let Some(ref name) = ctx.name {
        info!(
            name = %name,
            interface = %ctx.interface,
            mac = %format_mac(&local_mac),
            mtu = effective_mtu,
            if_mtu = if_mtu,
            medium = ?medium,
            rebind,
            "Ethernet transport started"
        );
    } else {
        info!(
            interface = %ctx.interface,
            mac = %format_mac(&local_mac),
            mtu = effective_mtu,
            if_mtu = if_mtu,
            medium = ?medium,
            rebind,
            "Ethernet transport started"
        );
    }

    Ok(())
}

/// Log the edge into a *start-time* absence, once.
///
/// At `info`, for both policies. An interface that is not there when the
/// daemon starts and binds a moment later is the ordinary case this whole
/// mechanism exists to absorb — on a router the daemon routinely wins the
/// race against the radio — so it is not an error yet. It becomes one by
/// outlasting the race: [`report_sustained_absence`] says so at `error`, once,
/// after [`ABSENCE_ERROR_AFTER`]. Node health does not wait for that; it reads
/// `Degraded` from the first edge.
///
/// A runtime detach is logged separately, at `warn`, and reaches the same
/// deadline by the same route — start-time absence and runtime detach are one
/// transition here as everywhere else in this module. Nothing reaches `error`
/// for merely happening, only for outlasting the window in which it could
/// still have been a race.
///
/// Never per retry attempt either way. A loop that logs per attempt
/// reproduces the hot log spin this mechanism removed, at 1–30 s intervals
/// forever on any router with an unplugged WAN — and operators learn to
/// filter it, which is how the next real failure gets missed.
fn log_initial_absence(ctx: &Arc<BinderContext>) {
    if ctx.policy.is_optional() {
        info!(
            transport_id = %ctx.transport_id,
            interface = %ctx.interface,
            "Ethernet interface absent; waiting for it to appear (optional)"
        );
    } else {
        info!(
            transport_id = %ctx.transport_id,
            interface = %ctx.interface,
            "Ethernet interface absent; waiting for it to appear"
        );
    }
}

/// Publish a presence edge to node health. Returns the edge health is still
/// owed: `None` when it went out, `Some(present)` when the channel refused it
/// and the caller must retry it on the next tick.
///
/// **The return is the caller's pending slot, not a status.** Health is a
/// level, so an edge that reaches the consumer supersedes whatever earlier
/// edge was still waiting to be retried, and writing this result over the
/// pending slot is what makes that true. Reporting bare success and leaving
/// the slot to the caller let a landed edge sit behind a stale one: a `false`
/// republished over a transport that had since bound, or — the worse
/// direction — a `true` republished for an interface that had since detached.
/// The consumer does not dedup (`node::dataplane::rx_loop`), so that second
/// one leaves node health reading present for an interface that is gone, and
/// no reap running for the peers that can no longer be reached.
///
/// **Never blocks.** This used to `await` the send, which handed a bounded
/// 16-slot channel the power to stop the machine reporting into it: a
/// receiver that is slow, not yet running, or gone leaves the binder parked
/// mid-publish, and an interface frozen in whatever state it happened to
/// hold. A health channel must not be able to deadlock the thing whose health
/// it carries. The caller retries a refused edge on its next tick, so a
/// momentarily full channel costs latency rather than correctness.
///
/// An `optional` interface publishes its edge with `health_relevant: false`.
/// That is the entire health half of the policy: absence of an interface
/// whose absence is normal must not move the node off `Full`.
///
/// It is deliberately *not* silence. The edge still goes out, because the
/// consumer derives two things from it and only one of them is about health:
/// the node's egress MTU floor is a function of the bound set, and an
/// `optional` interface binding or unbinding changes that set exactly as a
/// `required` one does. Filtering the edge here — which is what this used to
/// do — left the TUN MSS clamp stale for every `optional` transport, which on
/// the shipped OpenWrt config is five of seven.
#[must_use]
fn publish_presence(ctx: &Arc<BinderContext>, present: bool) -> Option<bool> {
    let Some(tx) = &ctx.presence_tx else {
        return None;
    };
    match tx.try_send(TransportPresence {
        transport_id: ctx.transport_id,
        present,
        health_relevant: !ctx.policy.is_optional(),
    }) {
        Ok(()) => None,
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            // Nobody is listening and nobody will be. Owing nothing stops the
            // caller retrying an edge that can never land.
            None
        }
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => Some(present),
    }
}

/// The binder: one task per interface-bound transport, alive for the
/// transport's whole lifetime.
///
/// Present → watch for detach; Absent → watch for attach. This is the polling
/// fallback; on platforms with a link-event source the same loop is driven by
/// events instead (see `docs`/the netlink watcher), and the interval below is
/// what "immediate" degrades to without one.
async fn binder_loop(ctx: Arc<BinderContext>, initial_unpublished: Option<bool>) {
    let watcher = LinkWatcher::new();
    let mut ticker = tokio::time::interval(WATCH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick: `start_async` has just probed.
    ticker.tick().await;

    debug!(
        transport_id = %ctx.transport_id,
        interface = %ctx.interface,
        event_driven = watcher.is_event_driven(),
        "Interface binder started"
    );

    // Whether this absence episode has already outlasted the bring-up window
    // and been reported. Reset on every entry into absence, so each outage is
    // judged on its own duration rather than inheriting the last one's.
    let mut absence_reported = false;
    // Damping for bindings that keep succeeding and then dying young.
    let mut churn = ChurnGuard::new();
    // `start_async` binds inline and publishes that edge itself, outside this
    // guard. Seed the guard from that bind, or the guard believes it has
    // announced nothing: `detached` takes `announced` to decide whether an
    // edge is owed, so the first detach after a clean start would retract
    // nothing and health would keep reading `Full` for as long as the
    // interface stayed away. `stabilized` cannot repair it either — it
    // early-returns while `bound_at` is `None`, which it is for a bind this
    // loop did not perform.
    if ctx.presence.is_present() {
        churn.bound(Instant::now());
    }
    // A presence edge the channel refused, to retry on the next tick. Health
    // is a level, so only the most recent value matters — an older pending
    // edge is superseded rather than queued. Supersession is `publish_presence`'s
    // job and not this loop's: every publish below writes its return over this
    // slot, so one that lands clears whatever was waiting in the same
    // statement. Seeded with the start edge if that one was refused.
    let mut unpublished: Option<bool> = initial_unpublished;
    // When the presence probe last ran, for the coalescing floor.
    let mut last_probe = Instant::now();

    loop {
        // Whichever comes first. With an event source the tick is a backstop
        // and detection is sub-second; without one the watcher never fires and
        // the tick is the whole mechanism.
        tokio::select! {
            _ = ticker.tick() => {}
            _ = watcher.changed() => {}
        }

        // Coalesce wake-ups that arrive faster than the probe floor. The tick
        // never trips this; a firehose event source does.
        if let Some(wait) = probe_delay(last_probe.elapsed()) {
            tokio::time::sleep(wait).await;
        }
        last_probe = Instant::now();

        if let Some(pending) = unpublished {
            unpublished = publish_presence(&ctx, pending);
        }

        if ctx.presence.is_present() {
            // Detach is either the interface going away or the socket under it
            // dying while the name stays (a recreated veth, a reloaded phy).
            //
            // A probe that could not run is not an interface that went away.
            // Hold the binding and re-ask next tick, rather than tearing a
            // working socket down because `getifaddrs` hit `ENOBUFS` or the
            // process ran out of descriptors — the latter being a state the
            // rebind could not recover from anyway.
            let gone = match interface_present_probe(&ctx.interface) {
                Some(present) => !present,
                None => {
                    debug!(
                        transport_id = %ctx.transport_id,
                        interface = %ctx.interface,
                        "Interface presence probe failed; holding the binding"
                    );
                    false
                }
            };
            let replaced = !gone && ctx.binding.device_replaced(&ctx.interface);
            let dead = !ctx.binding.tasks_alive();
            let detach = classify_detach(gone, replaced, dead);
            if detach.is_none() {
                // Still bound. A binding held back during a churn streak is
                // announced here, once it has proved it will last.
                if churn.stabilized(Instant::now()) {
                    info!(
                        transport_id = %ctx.transport_id,
                        interface = %ctx.interface,
                        "Ethernet interface stable again"
                    );
                    unpublished = publish_presence(&ctx, true);
                }
                continue;
            }

            ctx.binding.tear_down();
            ctx.presence.transition(Presence::Absent);
            // Beacons heard on the binding just torn down name neighbours
            // reached through it: a dial to one now cannot be sent.
            ctx.neighbor_buffer.take();
            absence_reported = false;

            let outcome = churn.detached(Instant::now());
            if outcome.log_edge {
                let reason = detach
                    .expect("classify_detach returned Some above")
                    .as_str();
                // `warn`, not `error`. A link coming and going is the weather
                // in a mesh daemon, and a cable unplugged for two seconds does
                // not need a human. If it stays away,
                // `report_sustained_absence` says so at `error` once the
                // bring-up window is out. Health is the immediate signal and
                // does not wait — `Degraded` publishes on this edge.
                match ctx.policy {
                    AbsencePolicy::Optional => info!(
                        transport_id = %ctx.transport_id,
                        interface = %ctx.interface,
                        reason,
                        "Ethernet interface detached (optional)"
                    ),
                    AbsencePolicy::Required => warn!(
                        transport_id = %ctx.transport_id,
                        interface = %ctx.interface,
                        reason,
                        "Ethernet interface detached"
                    ),
                }
            }
            if outcome.entered_churn {
                warn!(
                    transport_id = %ctx.transport_id,
                    interface = %ctx.interface,
                    consecutive = churn.streak(),
                    "Ethernet binding keeps dying immediately after binding; \
                     backing off and holding health until one lasts"
                );
            }
            // Only when an edge is actually owed. `retract` is
            // `mem::take(&mut announced)`, so it is false exactly when this
            // binding was never announced as present — there is then nothing
            // for a `false` to supersede, and settling the slot here would
            // drop a refused edge that is still owed rather than clear a
            // stale one.
            if outcome.retract {
                unpublished = publish_presence(&ctx, false);
            }
            if let Some(backoff) = outcome.backoff {
                tokio::time::sleep(backoff).await;
            }
            continue;
        }

        // Absent. Absence itself does not back off — there is nothing to poll
        // but the cheap presence probe. Only a *failed bind* backs off.
        //
        // The deadline check sits ahead of the presence probe so it covers
        // both shapes of absence: an interface that is not there, and one that
        // is there and refuses to bind. The second is the one that will not
        // fix itself, so it is the one that most needs saying out loud.
        if !absence_reported {
            absence_reported = report_sustained_absence(&ctx);
        }

        if !interface_present(&ctx.interface) {
            continue;
        }

        match bind_and_spawn(&ctx).await {
            Ok(()) => {
                if churn.bound(Instant::now()).announce {
                    info!(
                        transport_id = %ctx.transport_id,
                        interface = %ctx.interface,
                        "Ethernet interface recovered"
                    );
                    unpublished = publish_presence(&ctx, true);
                }
            }
            Err(e) => {
                // `bind_and_spawn` has already reverted presence to Absent.
                if matches!(e, TransportError::InterfaceUnavailable { .. }) {
                    // Raced with a detach between the probe and the bind. No
                    // backoff and no log: the next tick re-probes.
                    //
                    // And no `record_attempt` either — the counter below gates
                    // the only log a genuine bind fault ever gets, on
                    // `attempts == 1`. Charging absence races to it means a
                    // flap followed by a real fault (CAP_NET_RAW dropped, no
                    // free BPF device) is never reported at all, and the
                    // operator gets `report_sustained_absence`'s "still
                    // missing" instead — for an interface that is present.
                    continue;
                }
                let attempts = ctx.presence.record_attempt();
                if attempts == 1 {
                    error!(
                        transport_id = %ctx.transport_id,
                        interface = %ctx.interface,
                        error = %e,
                        "Ethernet interface is present but will not bind; retrying"
                    );
                }
                tokio::time::sleep(bind_backoff(attempts)).await;
            }
        }
    }
}

/// How long to wait before the next presence probe, given how long ago the
/// last one ran.
///
/// The floor exists for `PF_ROUTE`, which has no group filter and delivers
/// every routing message on the host: without it a busy machine wakes the
/// binder far faster than the interface can actually change, and each wake-up
/// is a `getifaddrs` walk. It is a coalescing floor, not a delay — an isolated
/// wake-up after a quiet period waits for nothing, which is what keeps
/// event-driven detection sub-second.
fn probe_delay(since_last_probe: Duration) -> Option<Duration> {
    // `filter` rather than bare `checked_sub`: at exact equality the
    // subtraction yields `Some(0)`, and the loop this replaced used a strict
    // `<`, so a zero wait must be "no wait" and not a zero-length sleep.
    MIN_PROBE_INTERVAL
        .checked_sub(since_last_probe)
        .filter(|remaining| !remaining.is_zero())
}

/// Why a bound interface stopped being usable.
///
/// The three probes the binder runs while `Present` are independent, and the
/// operator-facing distinction between them is the whole diagnostic value of
/// the detach line: "the cable is out" and "your netdev was recreated under
/// you" want different responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DetachReason {
    /// The name no longer resolves, or resolves to an interface that is down.
    Gone,
    /// The name still resolves, but to a *different device* than the one bound
    /// — a recreated veth, a reloaded phy. The socket is attached to something
    /// that no longer exists while the name looks fine.
    Replaced,
    /// The socket's loops have exited, so the descriptor under them is dead
    /// even though the interface is present and unchanged.
    SocketDied,
}

impl DetachReason {
    /// The `reason=` field of the detach log line.
    ///
    /// These strings are load-bearing: `testing/iface-binding/test.sh` greps
    /// them, and an operator greps them. Changing one is a change to an
    /// interface, not a wording tweak.
    fn as_str(self) -> &'static str {
        match self {
            Self::Gone => "interface down",
            Self::Replaced => "interface replaced",
            Self::SocketDied => "socket died",
        }
    }
}

/// Classify a bound transport's liveness from the three probe answers, or
/// `None` while it is still bound and healthy.
///
/// Extracted from the binder loop so the decision is testable without a
/// privileged bind. Reaching `Replaced` or `SocketDied` in a live daemon
/// requires a successful bind and then a specific external event — a netdev
/// recreated under the same name, or five consecutive receive errors — which
/// no unit test can arrange and which the integration suite cannot arrange
/// deterministically either (the netlink event from a delete is acted on
/// within microseconds, so `Gone` wins that race in practice). The inputs are
/// each tested on their own; this makes the branch between them total and
/// exhaustively tested, which is the half that was reachable.
///
/// Precedence is `Gone` before `Replaced` before `SocketDied`, and it matters:
/// an interface that has gone away has also, trivially, been "replaced" and
/// its socket is also dead, so the most specific true statement about *why*
/// has to win. Callers pass `replaced` already masked by `!gone`, so the
/// first arm is belt-and-braces rather than load-bearing — but a total
/// function should not depend on its caller having masked correctly.
fn classify_detach(gone: bool, replaced: bool, dead: bool) -> Option<DetachReason> {
    if gone {
        Some(DetachReason::Gone)
    } else if replaced {
        Some(DetachReason::Replaced)
    } else if dead {
        Some(DetachReason::SocketDied)
    } else {
        None
    }
}

/// Report an absence that has outlasted [`ABSENCE_ERROR_AFTER`], once.
///
/// Returns `true` once the report has been made, so the caller stops asking.
///
/// A required interface still missing past the window is no longer a race
/// against a radio or a container: it is a fault an operator has to fix, and
/// it reads as one. Optional interfaces are silent here by definition —
/// `optional` is the statement that this interface's absence is normal.
///
/// Said **once**. This used to be a 1 m / 10 m / 1 h ladder that re-announced
/// the same fact at rising severity and then went permanently quiet, which
/// got both halves wrong: it used the log as a state store for something
/// `show_transports` and node health already publish continuously, and it
/// stopped mentioning a live fault after an hour. Duration belongs in
/// `interface.since_secs`; the log's job is to say the thing once, when it
/// becomes true.
fn report_sustained_absence(ctx: &Arc<BinderContext>) -> bool {
    let absent_for = ctx.presence.since();
    if absent_for < ABSENCE_ERROR_AFTER {
        return false;
    }
    if ctx.policy.is_optional() {
        // The window passed; there is simply nothing to say. Return `true` so
        // the caller stops re-checking the clock for the rest of the episode.
        return true;
    }
    // Deliberately not prefixed "Ethernet interface absent": that is the edge
    // line's opening, and sharing it makes the two indistinguishable to
    // anything grepping the log — an operator, or the suite that asserts the
    // edge is logged once.
    error!(
        transport_id = %ctx.transport_id,
        interface = %ctx.interface,
        absent_secs = absent_for.as_secs(),
        "Ethernet interface still missing past the bring-up window; \
         node is degraded until it returns"
    );
    true
}

// ============================================================================
// Receive Loop
// ============================================================================

/// Why a received data frame was dropped by [`data_payload`].
///
/// Private and only logged at trace, so not a `thiserror` type.
#[derive(Debug, PartialEq, Eq)]
enum DataFrameError {
    /// Fewer bytes than the type byte and the length field.
    TooShort { len: usize },
    /// The length field names more payload than the frame carries.
    LengthExceeds {
        payload_len: usize,
        available: usize,
    },
}

/// Extract the payload of a received data frame.
///
/// `frame` is the received bytes including the type byte, which the caller
/// has already matched as `FRAME_TYPE_DATA`. The layout is
/// `[type:1][length:2 LE][payload:N][padding]`: the length field is what
/// trims Ethernet minimum-frame padding, which would otherwise be handed to
/// AEAD verification as ciphertext.
fn data_payload(frame: &[u8]) -> Result<&[u8], DataFrameError> {
    if frame.len() < 3 {
        return Err(DataFrameError::TooShort { len: frame.len() });
    }
    let payload_len = u16::from_le_bytes([frame[1], frame[2]]) as usize;
    let available = frame.len() - 3;
    if payload_len > available {
        return Err(DataFrameError::LengthExceeds {
            payload_len,
            available,
        });
    }
    Ok(&frame[3..3 + payload_len])
}

/// Ethernet receive loop — runs as a spawned task.
///
/// Returns on a dead socket (see [`RECV_ERROR_EXIT_THRESHOLD`]); the binder
/// notices the finished task, tears the binding down, and rebinds.
async fn ethernet_receive_loop(
    socket: Arc<AsyncPacketSocket>,
    transport_id: TransportId,
    packet_tx: PacketTx,
    mtu: u16,
    listen_enabled: bool,
    neighbor_buffer: Arc<NeighborBuffer>,
    stats: Arc<EthernetStats>,
) {
    // Buffer with headroom: frame type prefix + MTU + some extra
    let mut buf = vec![0u8; mtu as usize + 100];
    let mut consecutive_errors: u32 = 0;

    debug!(transport_id = %transport_id, "Ethernet receive loop starting");

    loop {
        match socket.recv_from(&mut buf).await {
            Ok((len, src_mac)) => {
                consecutive_errors = 0;
                let packet = dispatch_frame(
                    &buf[..len],
                    src_mac,
                    listen_enabled,
                    &neighbor_buffer,
                    &stats,
                    transport_id,
                );
                if let Some(packet) = packet
                    && packet_tx.send(packet).await.is_err()
                {
                    debug!(
                        transport_id = %transport_id,
                        "Packet channel closed, stopping receive loop"
                    );
                    break;
                }
            }
            Err(e) => {
                stats.record_recv_error();
                consecutive_errors += 1;
                // First of a streak only: the rest are the same fact repeated.
                if consecutive_errors == 1 {
                    warn!(
                        transport_id = %transport_id,
                        error = %e,
                        "Ethernet receive error"
                    );
                }
                if consecutive_errors >= RECV_ERROR_EXIT_THRESHOLD {
                    warn!(
                        transport_id = %transport_id,
                        errors = consecutive_errors,
                        "Ethernet receive loop giving up on this socket; \
                         handing back to the interface binder"
                    );
                    break;
                }
                tokio::time::sleep(Duration::from_millis(
                    100 * u64::from(consecutive_errors.min(10)),
                ))
                .await;
            }
        }
    }

    debug!(transport_id = %transport_id, "Ethernet receive loop stopped");
}

/// Decide what one received frame is: a data packet for the node, a beacon for
/// the discovery buffer, or nothing.
///
/// Kept apart from the socket so the per-frame rules can be tested without
/// one: the receive loop reads, calls this, and sends what it returns.
fn dispatch_frame(
    frame: &[u8],
    src_mac: [u8; 6],
    listen_enabled: bool,
    neighbor_buffer: &NeighborBuffer,
    stats: &EthernetStats,
    transport_id: TransportId,
) -> Option<ReceivedPacket> {
    if frame.is_empty() {
        return None;
    }

    stats.record_recv(frame.len());

    // A group address is never a unicast sender. Taking one as a peer's
    // address would buffer it for dialing, or send link traffic back to it,
    // which reaches every host on the segment.
    if is_group(&src_mac) {
        stats.record_group();
        trace!(
            transport_id = %transport_id,
            remote_mac = %format_mac(&src_mac),
            "Frame from a group source address, dropping"
        );
        return None;
    }

    let frame_type = frame[0];
    match frame_type {
        FRAME_TYPE_DATA => {
            let data = match data_payload(frame) {
                Ok(payload) => payload.to_vec(),
                Err(DataFrameError::TooShort { len }) => {
                    trace!("Data frame too short ({len} bytes), ignoring");
                    return None;
                }
                Err(DataFrameError::LengthExceeds {
                    payload_len,
                    available,
                }) => {
                    trace!(
                        "Data frame length field ({payload_len}) exceeds \
                         available bytes ({available}), ignoring"
                    );
                    return None;
                }
            };
            let bytes = data.len();
            let addr = TransportAddr::from_mac(src_mac);
            let packet = ReceivedPacket::new(transport_id, addr, data);

            trace!(
                transport_id = %transport_id,
                remote_mac = %format_mac(&src_mac),
                bytes,
                "Ethernet data frame received"
            );
            Some(packet)
        }
        FRAME_TYPE_BEACON => {
            stats.record_beacon_recv();

            if listen_enabled && let Some(pubkey) = parse_beacon(frame) {
                // `add_peer` reports whether the buffer took the
                // beacon. It refuses once the distinct-MAC cap is
                // reached, which is the bound on an unauthenticated
                // broadcast frame naming a fresh MAC every time.
                if !neighbor_buffer.add_peer(src_mac, pubkey) {
                    stats.record_beacon_dropped();
                }
                trace!(
                    transport_id = %transport_id,
                    remote_mac = %format_mac(&src_mac),
                    "Neighbor beacon received"
                );
            }
            None
        }
        _ => {
            // Unknown frame type, ignore
            trace!(
                transport_id = %transport_id,
                frame_type = frame_type,
                "Unknown frame type, dropping"
            );
            None
        }
    }
}

// ============================================================================
// Beacon Sender
// ============================================================================

/// Periodic beacon sender loop.
///
/// Exits after [`BEACON_ERROR_EXIT_THRESHOLD`] consecutive send failures. The
/// stale-socket reopen this loop used to perform itself (an ENXIO special case
/// for veth pairs destroyed and recreated under a live socket) now belongs to
/// the binder: the loop's exit is the detach signal, and the rebind is one
/// mechanism for every cause rather than one hack per symptom. Beacons pause
/// while the interface is absent because the task simply does not exist then.
async fn beacon_sender_loop(
    socket: Arc<AsyncPacketSocket>,
    pubkey: XOnlyPublicKey,
    interval_secs: u64,
    stats: Arc<EthernetStats>,
    transport_id: TransportId,
) {
    let beacon = build_beacon(&pubkey);
    let interval = tokio::time::Duration::from_secs(interval_secs);

    debug!(
        transport_id = %transport_id,
        interval_secs,
        "Beacon sender starting"
    );

    // Send an initial beacon immediately at startup
    if let Err(e) = socket.send_to(&beacon, &ETHERNET_BROADCAST).await {
        warn!(
            transport_id = %transport_id,
            error = %e,
            "Failed to send initial beacon"
        );
    } else {
        stats.record_beacon_sent();
    }

    let mut interval_timer = tokio::time::interval(interval);
    interval_timer.tick().await; // consume the immediate first tick
    let mut consecutive_errors: u32 = 0;

    loop {
        interval_timer.tick().await;

        match socket.send_to(&beacon, &ETHERNET_BROADCAST).await {
            Ok(_) => {
                if consecutive_errors > 0 {
                    debug!(
                        transport_id = %transport_id,
                        "Beacon send recovered after {} errors", consecutive_errors,
                    );
                }
                consecutive_errors = 0;
                stats.record_beacon_sent();
                trace!(
                    transport_id = %transport_id,
                    "Beacon sent"
                );
            }
            Err(e) => {
                consecutive_errors += 1;
                stats.record_send_error();

                // Log only the first error in a streak to avoid log spam
                if consecutive_errors == 1 {
                    warn!(
                        transport_id = %transport_id,
                        error = %e,
                        "Failed to send beacon"
                    );
                }

                if consecutive_errors >= BEACON_ERROR_EXIT_THRESHOLD {
                    info!(
                        transport_id = %transport_id,
                        consecutive_errors,
                        "Beacon socket looks dead; handing back to the interface binder"
                    );
                    break;
                }
            }
        }
    }

    debug!(transport_id = %transport_id, "Beacon sender stopped");
}

// ============================================================================
// MAC Address Helpers
// ============================================================================

/// Parse a TransportAddr as a 6-byte MAC address.
fn parse_mac_addr(addr: &TransportAddr) -> Result<[u8; 6], TransportError> {
    let bytes = addr.as_bytes();
    if bytes.len() != 6 {
        return Err(TransportError::InvalidAddress(format!(
            "expected 6-byte MAC, got {} bytes",
            bytes.len()
        )));
    }
    if bytes == [0, 0, 0, 0, 0, 0] {
        return Err(TransportError::InvalidAddress(
            "destination MAC is all zeros".into(),
        ));
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(bytes);
    // The beacon is the only frame sent to a group address, and it goes to
    // the broadcast address directly rather than through here.
    if is_group(&mac) {
        return Err(TransportError::InvalidAddress(format!(
            "destination MAC {} is a group address",
            format_mac(&mac)
        )));
    }
    Ok(mac)
}

/// Whether `mac` is a group (multicast or broadcast) address: the low bit of
/// its first octet is set.
fn is_group(mac: &[u8; 6]) -> bool {
    mac[0] & 0x01 != 0
}

/// Format a MAC address as colon-separated hex for display.
pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/rebind.rs"]
mod rebind_tests;

#[cfg(test)]
#[path = "tests/detach.rs"]
mod detach_tests;

#[cfg(test)]
#[path = "tests/congestion.rs"]
mod congestion_tests;

#[cfg(test)]
#[path = "tests/medium.rs"]
mod medium_tests;

#[cfg(test)]
#[path = "tests/frames.rs"]
mod frame_tests;

#[cfg(test)]
#[path = "tests/mtu.rs"]
mod mtu_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/send.rs"]
mod send_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/loops.rs"]
mod loop_tests;

#[cfg(test)]
#[path = "tests/exit.rs"]
mod exit_tests;

#[cfg(test)]
mod tests;
