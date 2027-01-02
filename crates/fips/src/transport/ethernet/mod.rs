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
//! transport [`Absent`](Presence::Absent); a binder task then waits
//! for the interface, binds when it appears, tears down when it goes away, and
//! rebinds when it returns. Start-time absence and runtime detach are the same
//! transition, so a node that boots before wifi and a node whose wifi reloads
//! at 03:00 take one code path. The rules are
//! `fips_core::transport::presence`.

pub mod addr;
pub mod io;
pub mod neighbor;
pub mod stats;

pub use addr::parse_mac_string;
#[doc(inline)]
pub use fips_core::transport::presence::{AbsencePolicy, Presence};

use super::{
    DiscoveredPeer, InterfacePresence, MTU_FLOOR, PacketTx, PresenceTx, ReceivedPacket, Transport,
    TransportError, TransportPresence, TransportState, TransportType,
};
use crate::config::EthernetConfig;
use crate::time::TimerInstant;
use crate::transport::medium;
use crate::transport::watcher::LinkWatcher;
use fips_core::transport::presence::machine::{Effect, Machine, Made, Seen, Tell};
use fips_core::transport::presence::replaced;
use fips_core::transport::{TransportAddr, TransportId};
use io::{AsyncPacketSocket, ETHERNET_BROADCAST, PacketSocket, interface_present_probe};
use neighbor::{FRAME_TYPE_BEACON, FRAME_TYPE_DATA, NeighborBuffer, build_beacon, parse_beacon};
use stats::EthernetStats;

use fips_core::proto::path::Medium;
use fips_core::time::Instant;
use secp256k1::XOnlyPublicKey;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, trace, warn};

/// The header each frame carries inside the interface MTU: 1 byte frame type,
/// 2 bytes LE payload length.
const HEADER_LEN: u16 = 3;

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

    /// The index of the device the binding is attached to, as the socket
    /// reports it now ([`PacketSocket::bound_index`]): -1 once its interface was
    /// unregistered, whether it came back or not. With no socket held, the index
    /// stored at bind stands in. `None` with no binding.
    fn held_index(&self) -> Option<i64> {
        let stored = self.bound_index.load(Ordering::Relaxed);
        (stored != 0).then(|| {
            self.socket()
                .map_or(i64::from(stored), |s| i64::from(s.get_ref().bound_index()))
        })
    }

    /// Whether `interface` names another device by now than the one this
    /// binding is attached to.
    fn device_replaced(&self, interface: &str) -> bool {
        replaced(io::interface_index(interface), self.held_index())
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

    /// Let go of the socket and stop its loops. Idempotent.
    ///
    /// The socket that was held is given back, to be dropped with no lock held:
    /// on macOS the last drop waits for the thread that reads it.
    ///
    /// Every lock here ignores poisoning. Declining to abort a task because a
    /// mutex was poisoned would leak a receive loop per rebind while the
    /// binder, seeing no live tasks, rebound once a second forever — a stuck
    /// state strictly worse than touching data a panicking thread had
    /// written.
    fn tear_down(&self) -> Option<Arc<AsyncPacketSocket>> {
        let held = self.socket();
        if let Some(socket) = &held {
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
        held
    }
}

/// What the transport's one lock covers.
struct Shared {
    /// How the interface stands, and what is to be done about it next.
    presence: Machine<TimerInstant>,
}

/// Take the transport's lock, ignoring poisoning.
///
/// It is an ordinary lock: whoever finds it taken blocks for the moment it is
/// held, and it is never held across a wait. What it covers is plain data that a
/// panic cannot leave half-written, so poisoning carries no information worth
/// propagating. Treating it as a failure is what would hurt: a transport that
/// reports itself bound while nothing can unbind it is a worse outcome than
/// reading a value that a thread wrote before it panicked.
fn locked(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Everything the binder task needs to bind, run, and rebind.
///
/// The transport object survives detach: this context, the neighbor buffer,
/// the statistics and the `TransportId` all persist across an interface going
/// away and coming back. Only the file descriptor and its loops go.
struct BinderContext {
    transport_id: TransportId,
    name: Option<String>,
    interface: String,
    config: EthernetConfig,
    packet_tx: PacketTx,
    neighbor_buffer: Arc<NeighborBuffer>,
    stats: Arc<EthernetStats>,
    binding: Arc<Binding>,
    shared: Arc<Mutex<Shared>>,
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
    /// How the interface stands, shared with the binder.
    shared: Arc<Mutex<Shared>>,
    /// Channel for delivering received packets to Node.
    packet_tx: PacketTx,
    /// Binder task: binds, watches, and rebinds for the transport's lifetime.
    binder_task: Option<JoinHandle<()>>,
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
            shared: Arc::new(Mutex::new(Shared {
                presence: Machine::new(policy, TimerInstant::now()),
            })),
            packet_tx,
            binder_task: None,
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
        locked(&self.shared).presence.presence()
    }

    /// Whether the interface currently has carrier. Reported, never acted on —
    /// see [`io::interface_present`].
    pub fn has_carrier(&self) -> bool {
        io::interface_carrier(&self.interface)
    }

    /// How the interface stands, as an operator is shown it, all of it as of one
    /// moment but the carrier.
    pub(crate) fn interface_presence(&self) -> InterfacePresence {
        let carrier = self.has_carrier();
        let shared = locked(&self.shared);
        let machine = &shared.presence;
        InterfacePresence {
            presence: machine.presence().as_str(),
            carrier,
            policy: machine.absence_policy().as_str(),
            since_secs: machine.since(TimerInstant::now()).as_secs(),
            binds: machine.binds(),
            failed_attempts: machine.attempts(),
        }
    }

    /// How absence of this interface is reported.
    pub fn absence_policy(&self) -> AbsencePolicy {
        locked(&self.shared).presence.absence_policy()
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

    /// What the binder works with.
    fn context(&self) -> BinderContext {
        BinderContext {
            transport_id: self.transport_id,
            name: self.name.clone(),
            interface: self.interface.clone(),
            config: self.config.clone(),
            packet_tx: self.packet_tx.clone(),
            neighbor_buffer: self.neighbor_buffer.clone(),
            stats: self.stats.clone(),
            binding: self.binding.clone(),
            shared: self.shared.clone(),
            local_pubkey: self.local_pubkey,
            presence_tx: self.presence_tx.clone(),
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

        let ctx = Arc::new(self.context());

        // The first look and the first bind are made here, so that in the common
        // case (interface already there) the transport is bound and logged before
        // `start_async` returns. An interface that is missing is waited for. A bind
        // that fails on one that is there — no CAP_NET_RAW, no free BPF device, a
        // buffer the kernel refused — fails the start, so a node deployed without
        // the capability dies loudly at boot instead of retrying forever behind a
        // `Degraded` nobody is watching.
        let wait = match ctx.drive(Event::Start) {
            Ok(wait) => wait,
            Err(e) => {
                self.state = TransportState::Configured;
                return Err(e);
            }
        };
        self.binder_task = Some(tokio::spawn(binder_loop(ctx, wait)));

        self.state = TransportState::Up;
        Ok(())
    }

    /// Stop the transport asynchronously.
    pub async fn stop_async(&mut self) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // The stop first, then the abort: a bind that is under way cannot be
        // called off, and undoes itself when it ends and finds the transport
        // stopped.
        self.context().drive(Event::Stop)?;

        // The loops of the binding are aborted and not awaited. Nor is the binder on
        // macOS: on a current_thread runtime an aborted task cannot be polled while
        // we are blocked on its `JoinHandle`, which deadlocks.
        if let Some(task) = self.binder_task.take() {
            task.abort();
            #[cfg(not(target_os = "macos"))]
            {
                let _ = task.await;
            }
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
/// `Drop` cannot await, so this does what it can synchronously: stop, abort the
/// binder, release the socket and its loops. Whoever dropped the transport has
/// let go of it already, so it is not told that the interface is unbound.
impl Drop for EthernetTransport {
    fn drop(&mut self) {
        locked(&self.shared).presence.stop(TimerInstant::now());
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

/// What has happened, for the presence machine to decide about.
enum Event {
    Start,
    /// The time it asked for has come, or a link has changed.
    Wake,
    /// It asked for a look at the interface.
    Looked(Seen),
    /// It asked for a bind.
    Bound(Result<Bound, TransportError>),
    Stop,
}

/// A binding just made, as the log tells of it.
struct Bound {
    mac: [u8; 6],
    mtu: u16,
    if_mtu: u16,
    medium: Medium,
}

/// When to wake the presence machine.
struct Wait {
    until: TimerInstant,
    /// Whether a link event may come first.
    links: bool,
}

impl BinderContext {
    /// Tell the presence machine of `event` and do what it answers, until it has
    /// nothing to do but wait, and return that wait. `None` is a transport that
    /// has stopped. An error is the one the first bind of a start failed with.
    ///
    /// What the machine answers is done under the lock, so that no two tasks do
    /// their parts in the wrong order. None of it blocks. A look and a bind do
    /// take time: they are made with the lock free, and what they came to is the
    /// next event.
    fn drive(&self, mut event: Event) -> Result<Option<Wait>, TransportError> {
        loop {
            let mut asked = None;
            let mut shared = locked(&self.shared);
            let now = TimerInstant::now();
            let machine = &mut shared.presence;
            let effects = match &event {
                Event::Start => machine.start(now),
                Event::Wake => machine.wake(now),
                Event::Looked(seen) => machine.probed(now, *seen),
                Event::Bound(Ok(bound)) => machine.made(now, Made::At(bound.mac)),
                Event::Bound(Err(TransportError::InterfaceUnavailable { .. })) => {
                    machine.made(now, Made::Absent)
                }
                Event::Bound(Err(_)) => machine.made(now, Made::Failed),
                Event::Stop => machine.stop(now),
            };
            let mut old = None;
            for effect in effects {
                match effect {
                    Effect::TearDown => old = self.binding.tear_down(),
                    Effect::Forget => {
                        self.neighbor_buffer.take();
                    }
                    Effect::Edge { present, health } => {
                        if !self.publish(present, health) {
                            shared.presence.refused(present);
                        }
                    }
                    Effect::Tell(tell) => {
                        self.tell(tell, shared.presence.absence_policy(), &event);
                    }
                    Effect::Probe | Effect::Bind | Effect::Wait { .. } | Effect::FailStart => {
                        asked = Some(effect);
                    }
                }
            }
            drop(shared);
            drop(old);

            event = match (asked, event) {
                (Some(Effect::Probe), _) => Event::Looked(self.look()),
                (Some(Effect::Bind), _) => Event::Bound(bind_now(self)),
                (Some(Effect::Wait { until, links }), _) => return Ok(Some(Wait { until, links })),
                (Some(Effect::FailStart), Event::Bound(Err(e))) => return Err(e),
                _ => return Ok(None),
            };
        }
    }

    /// Look at the interface and at what is bound to it.
    fn look(&self) -> Seen {
        Seen {
            up: interface_present_probe(&self.interface),
            named: io::interface_index(&self.interface),
            held: self.binding.held_index(),
            running: self.binding.tasks_alive(),
        }
    }

    /// Publish a presence edge to the node. Returns `false` if the channel was
    /// full, and the node is still owed it.
    ///
    /// **Never blocks.** A receiver that is slow, not yet running, or gone must
    /// not leave the binder parked mid-publish, and an interface frozen in
    /// whatever state it happened to hold: a health channel must not be able to
    /// deadlock the thing whose health it carries. So a momentarily full channel
    /// costs latency rather than correctness.
    ///
    /// An `optional` interface publishes its edge too, with
    /// `health_relevant: false`. The consumer derives two things from it and only
    /// one of them is about health: the node's egress MTU floor is a function of
    /// the bound set, and an `optional` interface binding or unbinding changes that
    /// set exactly as a `required` one does.
    fn publish(&self, present: bool, health_relevant: bool) -> bool {
        let Some(tx) = &self.presence_tx else {
            return true;
        };
        // With the channel closed nobody is listening and nobody will be, so
        // nothing is owed.
        !matches!(
            tx.try_send(TransportPresence {
                transport_id: self.transport_id,
                present,
                health_relevant,
            }),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_))
        )
    }

    /// Log what the presence machine has to tell, which `event` brought about.
    ///
    /// Nothing is an `error` for merely happening. A link coming and going is the
    /// weather in a mesh daemon, and on a router the daemon routinely wins the race
    /// against its own radio. Health is the immediate signal and does not wait for
    /// the log.
    fn tell(&self, tell: Tell, policy: AbsencePolicy, event: &Event) {
        match (tell, event) {
            (Tell::AbsentAtStart, _) => match policy {
                AbsencePolicy::Optional => info!(
                    transport_id = %self.transport_id,
                    interface = %self.interface,
                    "Ethernet interface absent; waiting for it to appear (optional)"
                ),
                AbsencePolicy::Required => info!(
                    transport_id = %self.transport_id,
                    interface = %self.interface,
                    "Ethernet interface absent; waiting for it to appear"
                ),
            },
            // Deliberately not prefixed "Ethernet interface absent": that is the
            // edge line's opening, and sharing it makes the two indistinguishable to
            // anything grepping the log — an operator, or the suite that asserts the
            // edge is logged once.
            (Tell::StillAbsent { secs }, _) => error!(
                transport_id = %self.transport_id,
                interface = %self.interface,
                absent_secs = secs,
                "Ethernet interface still missing past the bring-up window; \
                 node is degraded until it returns"
            ),
            (Tell::ProbeFailed, _) => debug!(
                transport_id = %self.transport_id,
                interface = %self.interface,
                "Interface presence probe failed; holding the binding"
            ),
            (Tell::Detached(reason), _) => match policy {
                AbsencePolicy::Optional => info!(
                    transport_id = %self.transport_id,
                    interface = %self.interface,
                    reason = reason.as_str(),
                    "Ethernet interface detached (optional)"
                ),
                AbsencePolicy::Required => warn!(
                    transport_id = %self.transport_id,
                    interface = %self.interface,
                    reason = reason.as_str(),
                    "Ethernet interface detached"
                ),
            },
            (Tell::Churning { streak }, _) => warn!(
                transport_id = %self.transport_id,
                interface = %self.interface,
                consecutive = streak,
                "Ethernet binding keeps dying immediately after binding; \
                 backing off and holding health until one lasts"
            ),
            (Tell::Stable, _) => info!(
                transport_id = %self.transport_id,
                interface = %self.interface,
                "Ethernet interface stable again"
            ),
            (Tell::Recovered, _) => info!(
                transport_id = %self.transport_id,
                interface = %self.interface,
                "Ethernet interface recovered"
            ),
            (Tell::NewHardware, Event::Bound(Ok(bound))) => warn!(
                transport_id = %self.transport_id,
                interface = %self.interface,
                mac = %format_mac(&bound.mac),
                "Interface reappeared with a different MAC; treating as new hardware \
                 and dropping cached neighbors"
            ),
            (Tell::Started { rebind }, Event::Bound(Ok(bound))) => self.tell_started(bound, rebind),
            (Tell::WontBind, Event::Bound(Err(e))) => error!(
                transport_id = %self.transport_id,
                interface = %self.interface,
                error = %e,
                "Ethernet interface is present but will not bind; retrying"
            ),
            // Only a bind brings these about.
            (Tell::NewHardware | Tell::Started { .. } | Tell::WontBind, _) => {}
        }
    }

    /// Log a binding.
    fn tell_started(&self, bound: &Bound, rebind: bool) {
        if let Some(ref name) = self.name {
            info!(
                name = %name,
                interface = %self.interface,
                mac = %format_mac(&bound.mac),
                mtu = bound.mtu,
                if_mtu = bound.if_mtu,
                medium = ?bound.medium,
                rebind,
                "Ethernet transport started"
            );
        } else {
            info!(
                interface = %self.interface,
                mac = %format_mac(&bound.mac),
                mtu = bound.mtu,
                if_mtu = bound.if_mtu,
                medium = ?bound.medium,
                rebind,
                "Ethernet transport started"
            );
        }
    }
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

/// Open the socket, start the receive and beacon loops, and put both where the
/// transport finds them. On an error nothing is left behind.
///
/// It has no await points, so an abort takes effect only after it, with the
/// socket stored. The caller then tells the presence machine, which has the
/// binding undone if the transport stopped meanwhile. Until that the transport
/// does not read as bound, so nobody is sent to a socket that is not there yet.
fn bind_now(ctx: &BinderContext) -> Result<Bound, TransportError> {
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

    Ok(Bound {
        mac: local_mac,
        mtu: effective_mtu,
        if_mtu,
        medium,
    })
}

/// The binder: one task per interface-bound transport, alive for the
/// transport's whole lifetime.
///
/// It wakes the presence machine when that asks to be woken. With a link-event
/// source a change is seen at once, and without one at the next look, at most a
/// second later.
async fn binder_loop(ctx: Arc<BinderContext>, mut wait: Option<Wait>) {
    let watcher = LinkWatcher::new();

    debug!(
        transport_id = %ctx.transport_id,
        interface = %ctx.interface,
        event_driven = watcher.is_event_driven(),
        "Interface binder started"
    );

    while let Some(Wait { until, links }) = wait {
        let left = until.saturating_duration_since(TimerInstant::now());
        tokio::select! {
            _ = tokio::time::sleep(left) => {}
            _ = watcher.changed(), if links => {}
        }
        // Only a start can fail, and that is over.
        wait = ctx.drive(Event::Wake).ok().flatten();
    }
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
#[path = "tests/log.rs"]
mod log_tests;

#[cfg(test)]
mod tests;
