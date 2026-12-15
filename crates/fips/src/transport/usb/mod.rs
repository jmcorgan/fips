//! USB Transport Implementation
//!
//! Carries FIPS between two nodes joined by a USB cable, over an Android Open
//! Accessory (AOA) bulk pipe: one side is the USB host and switches the other
//! into accessory mode, and from then on the two exchange bytes over a pair of
//! bulk endpoints. Which side is which does not matter above the backend —
//! the transport sees a [`UsbLink`]: a reliable, ordered byte stream to
//! exactly one other node.
//!
//! ## Discovery is the cable
//!
//! A link has no address either end could dial. It exists because a cable was
//! plugged in, and it is handed to the transport by whatever noticed: the
//! embedder that opened the accessory, or a host backend that switched a
//! device into accessory mode. [`connect_async`](UsbTransport::connect_async)
//! therefore never dials; it reports a link that is already there.
//!
//! ## Identity
//!
//! The node's Noise IK handshake needs the responder's static key before it
//! can send msg1, and nothing on a cable advertises one. So both ends open a
//! link with a hello carrying their key — the same idea as BLE's pre-handshake
//! pubkey exchange, with a magic and a version so that a stale or foreign
//! byte stream is refused rather than misframed. A completed hello publishes
//! the peer as a [`DiscoveredPeer`] with its key as hint, and the node's
//! ordinary discovery path dials it over the link, or adds the link as a path
//! to a peer it already has a session with.
//!
//! ## Throughput
//!
//! A USB transfer costs a few hundred microseconds whatever its size, so one
//! FMP packet per transfer would cap a link at a few MB/s. Each link's writer
//! coalesces the packets queued behind the first into one transfer of up to
//! [`USB_TRANSFER_MAX`]; the reader recovers packet boundaries from the FMP
//! length prefix, so how the bytes were split on the wire does not matter.

/// The USB host role, over `nusb`.
#[cfg(all(
    feature = "usb-host",
    any(target_os = "linux", target_os = "macos", target_os = "android")
))]
pub mod host;
pub mod link;
pub mod stats;

pub use link::{NodeClose, USB_TRANSFER_MAX, UsbAttach, UsbLink, UsbLinkQueue};

use super::framing::{RECV_CEILING, StreamError, read_fmp_packet};
use super::stream::{
    ConnId, DrainingWriters, PooledConn, WRITER_DRAIN_TIMEOUT, next_conn_id, remove_own,
};
use super::{
    ConnectionState, DiscoveredPeer, PacketTx, ReceivedPacket, Transport, TransportAddr,
    TransportError, TransportId, TransportState, TransportType,
};
use crate::config::UsbConfig;
use fips_core::identity::NodeAddr;
use link::LinkRead;
use stats::UsbStats;

use secp256k1::XOnlyPublicKey;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

/// Magic that opens every link's hello.
const HELLO_MAGIC: [u8; 4] = *b"FUSB";

/// The highest hello version this node speaks, sent in its hello.
///
/// Each side sends the highest version it speaks and accepts any of
/// [`HELLO_VERSION_MIN`] or above, and both then use the lower of the two,
/// so a node of a later version still links with one of this version. Every
/// version's hello keeps this layout and size: both ends send theirs before
/// either has read the other's, so anything a later version adds is
/// exchanged after the hello, once both know the version agreed.
const HELLO_VERSION: u8 = 1;

/// The lowest hello version there is. A hello below it is not FIPS.
const HELLO_VERSION_MIN: u8 = 1;

/// Hello size: magic, version, x-only public key.
const HELLO_SIZE: usize = HELLO_MAGIC.len() + 1 + 32;

/// How long either half of the hello may take. A peer answers in well under
/// a millisecond; a link that says nothing for this long is not a FIPS node.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);

/// Packets a link's writer may have queued before sends fail fast.
///
/// Deeper than BLE's: a full queue drops packets, and a dropped packet costs
/// TCP far more than the wait. At USB speed 256 packets of ~1 KB drain in a
/// few milliseconds, so the queue cannot hold traffic back for long.
const SEND_QUEUE_DEPTH: usize = 256;

/// One established link in the pool.
struct UsbConnection {
    id: ConnId,
    send_tx: mpsc::Sender<Vec<u8>>,
    /// The writer, taken out by a deliberate close so it can finish its
    /// queue; aborted with the link otherwise.
    send_task: Option<JoinHandle<()>>,
    recv_task: JoinHandle<()>,
    /// Set when the node closes the link, for the link's backend.
    node_close: NodeClose,
}

impl PooledConn for UsbConnection {
    fn conn_id(&self) -> ConnId {
        self.id
    }
}

impl Drop for UsbConnection {
    fn drop(&mut self) {
        if let Some(task) = &self.send_task {
            task.abort();
        }
        self.recv_task.abort();
    }
}

type Pool = Arc<Mutex<HashMap<TransportAddr, UsbConnection>>>;

/// The peer each pooled link's hello named, by link address.
type Neighbors = Arc<std::sync::Mutex<HashMap<TransportAddr, DiscoveredPeer>>>;

fn lock_neighbors(
    neighbors: &Neighbors,
) -> std::sync::MutexGuard<'_, HashMap<TransportAddr, DiscoveredPeer>> {
    neighbors.lock().unwrap_or_else(|e| e.into_inner())
}

/// USB transport for FIPS.
pub struct UsbTransport {
    transport_id: TransportId,
    name: Option<String>,
    config: UsbConfig,
    state: TransportState,
    /// Where attached links wait to be taken. Shared with whoever attaches
    /// them, and outlives a stop: links queued while the transport is down
    /// are taken when it starts.
    links: Arc<UsbLinkQueue>,
    pool: Pool,
    packet_tx: PacketTx,
    accept_task: Option<JoinHandle<()>>,
    /// The host role's bus watcher, when `host` is configured.
    host_task: Option<JoinHandle<()>>,
    /// The peer of each pooled link, as its hello named it, reported by
    /// every `discover()`. Changed only under the pool's guard, so it holds
    /// exactly the pooled links.
    neighbors: Neighbors,
    /// Links that ended on their own, drained by `take_closed_links()`.
    closed: Arc<std::sync::Mutex<Vec<TransportAddr>>>,
    /// Poked when a link is added to `closed`, so the node reads it at once.
    closed_notify: Arc<tokio::sync::Notify>,
    /// Writers of links the node closed, still finishing their queues.
    draining: DrainingWriters,
    /// The phones asked to become an accessory, shared by the bus watcher
    /// and the embedder's handovers so a phone is asked once per plug.
    #[cfg(all(
        feature = "usb-host",
        any(target_os = "linux", target_os = "macos", target_os = "android")
    ))]
    switches: host::Switches,
    stats: Arc<UsbStats>,
    /// Our public key, sent in every hello. A transport without one cannot
    /// identify itself and refuses links.
    local_pubkey: Option<[u8; 32]>,
}

impl UsbTransport {
    /// Create a USB transport that takes its links from `links`.
    pub fn new(
        transport_id: TransportId,
        name: Option<String>,
        config: UsbConfig,
        links: Arc<UsbLinkQueue>,
        packet_tx: PacketTx,
    ) -> Self {
        Self {
            transport_id,
            name,
            config,
            state: TransportState::Configured,
            links,
            pool: Arc::new(Mutex::new(HashMap::new())),
            packet_tx,
            accept_task: None,
            host_task: None,
            neighbors: Arc::new(std::sync::Mutex::new(HashMap::new())),
            closed: Arc::new(std::sync::Mutex::new(Vec::new())),
            closed_notify: Arc::new(tokio::sync::Notify::new()),
            draining: DrainingWriters::default(),
            #[cfg(all(
                feature = "usb-host",
                any(target_os = "linux", target_os = "macos", target_os = "android")
            ))]
            switches: host::Switches::default(),
            stats: Arc::new(UsbStats::new()),
            local_pubkey: None,
        }
    }

    /// Get the instance name.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Get the transport statistics.
    pub fn stats(&self) -> &Arc<UsbStats> {
        &self.stats
    }

    /// Set the key this node identifies itself with in each link's hello.
    /// Must be called before `start_async()`.
    pub fn set_local_pubkey(&mut self, pubkey: [u8; 32]) {
        self.local_pubkey = Some(pubkey);
    }

    /// Start taking links.
    pub async fn start_async(&mut self) -> Result<(), TransportError> {
        if !self.state.can_start() {
            return Err(TransportError::AlreadyStarted);
        }
        let Some(local_pubkey) = self.local_pubkey else {
            self.state = TransportState::Failed;
            return Err(TransportError::StartFailed(
                "USB transport has no local key for the link hello".into(),
            ));
        };
        let local_node = XOnlyPublicKey::from_slice(&local_pubkey)
            .map(|key| NodeAddr::from_pubkey(&key))
            .map_err(|e| TransportError::StartFailed(format!("invalid local key: {e}")))?;

        self.accept_task = Some(tokio::spawn(accept_loop(
            LinkContext {
                transport_id: self.transport_id,
                local_pubkey,
                local_node,
                pool: Arc::clone(&self.pool),
                packet_tx: self.packet_tx.clone(),
                neighbors: Arc::clone(&self.neighbors),
                closed: Arc::clone(&self.closed),
                closed_notify: Arc::clone(&self.closed_notify),
                stats: Arc::clone(&self.stats),
                #[cfg(unix)]
                uri: self.config.uri().to_string(),
                #[cfg(all(feature = "usb-host", any(target_os = "linux", target_os = "android")))]
                switches: self.switches.clone(),
                #[cfg(all(feature = "usb-host", any(target_os = "linux", target_os = "android")))]
                serials: self.serials(),
            },
            Arc::clone(&self.links),
        )));

        if self.config.host() {
            self.start_host();
        }

        self.state = TransportState::Up;
        info!(name = ?self.name, mtu = self.config.mtu(), host = self.config.host(), "USB transport started");
        Ok(())
    }

    /// Start watching the bus as USB host, feeding accessories it opens into
    /// this transport's own link queue.
    #[cfg(all(feature = "usb-host", any(target_os = "linux", target_os = "macos")))]
    fn start_host(&mut self) {
        self.host_task = Some(tokio::spawn(host::run(
            Arc::clone(&self.links),
            self.config.uri().to_string(),
            self.switches.clone(),
            self.serials(),
        )));
    }

    /// The configured `host_serials`, for the host role.
    #[cfg(all(
        feature = "usb-host",
        any(target_os = "linux", target_os = "macos", target_os = "android")
    ))]
    fn serials(&self) -> host::Serials {
        self.config.host_serials().map(Arc::from)
    }

    /// `host` is configured on a build that cannot watch the bus. On Android
    /// an app cannot enumerate USB devices at all: the host role there is the
    /// embedder's, handing each device over with [`UsbAttach::host_device`].
    #[cfg(not(all(feature = "usb-host", any(target_os = "linux", target_os = "macos"))))]
    fn start_host(&mut self) {
        warn!(
            name = ?self.name,
            "USB host role configured, but this build cannot watch the bus \
             (needs the `usb-host` feature on Linux or macOS); ignoring"
        );
    }

    /// Stop the transport and drop every link.
    ///
    /// A dropped link is gone for good: its cable has to be re-attached for
    /// the backend to hand it over again. Links queued and not yet taken
    /// stay queued for the next start.
    pub async fn stop_async(&mut self) -> Result<(), TransportError> {
        // Aborting the accept loop drops its in-flight hellos with it.
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
        if let Some(task) = self.host_task.take() {
            task.abort();
        }
        {
            let mut pool = self.pool.lock().await;
            pool.clear();
            lock_neighbors(&self.neighbors).clear();
        }
        // Links the node closed are out of the pool; end their writers too.
        self.draining.stop().await;
        self.state = TransportState::Down;
        info!(name = ?self.name, "USB transport stopped");
        Ok(())
    }

    /// Whether a link at `addr` is pooled.
    pub async fn has_connection(&self, addr: &TransportAddr) -> bool {
        self.pool.lock().await.contains_key(addr)
    }

    /// Queue a packet on the link at `addr`. Never waits on the link: a full
    /// queue fails the send, as on BLE.
    pub async fn send_async(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        let send_tx = {
            let pool = self.pool.lock().await;
            match pool.get(addr) {
                Some(conn) => conn.send_tx.clone(),
                None => return Err(TransportError::NotConnected),
            }
        };

        let mtu = self.config.mtu();
        if data.len() > mtu as usize {
            self.stats.record_mtu_exceeded();
            return Err(TransportError::MtuExceeded {
                packet_size: data.len(),
                mtu,
            });
        }

        match send_tx.try_send(data.to_vec()) {
            Ok(()) => Ok(data.len()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stats.record_send_error();
                debug!(addr = %addr, depth = SEND_QUEUE_DEPTH, "USB outbound queue full");
                Err(TransportError::SendFailed(
                    "outbound queue full: peer not draining".into(),
                ))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.stats.record_send_error();
                Err(TransportError::SendFailed("link writer gone".into()))
            }
        }
    }

    /// "Connect" to `addr`: succeeds only if the link is already there.
    ///
    /// A USB link cannot be dialled; it appears when its cable is attached.
    pub async fn connect_async(&self, addr: &TransportAddr) -> Result<(), TransportError> {
        if self.pool.lock().await.contains_key(addr) {
            Ok(())
        } else {
            Err(TransportError::NotConnected)
        }
    }

    /// State of the link at `addr`: connected while pooled, otherwise none.
    pub fn connection_state_sync(&self, addr: &TransportAddr) -> ConnectionState {
        match self.pool.try_lock() {
            Ok(pool) if pool.contains_key(addr) => ConnectionState::Connected,
            _ => ConnectionState::None,
        }
    }

    /// Set what to poke when a link ends on its own: the node's, so its event
    /// loop reads `take_closed_links()` at once. Call before `start`.
    pub fn set_closed_notify(&mut self, notify: Arc<tokio::sync::Notify>) {
        self.closed_notify = notify;
    }

    /// Links that have ended on their own since the last call — the cable
    /// pulled, the far end gone — so the node can act on the loss at once
    /// instead of waiting out its link-dead timeout. A link the node closed,
    /// or one a replug replaced, is not reported.
    pub fn take_closed_links(&self) -> Vec<TransportAddr> {
        std::mem::take(&mut *self.closed.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Close the link at `addr`: abort its reader and let its writer finish
    /// the frames already queued, within [`WRITER_DRAIN_TIMEOUT`], without
    /// waiting for it, as `TcpTransport` and `BleTransport` do. The writer
    /// ends by dropping its side of the link, which ends the link at the far
    /// end. Stopping the transport ends a writer still draining. Every other
    /// teardown (a replug, link loss, the transport stopping) drops the link
    /// with its writer and discards the queue.
    pub async fn close_connection_async(&self, addr: &TransportAddr) {
        let removed = {
            let mut pool = self.pool.lock().await;
            lock_neighbors(&self.neighbors).remove(addr);
            pool.remove(addr)
        };
        if let Some(mut conn) = removed {
            // Before the drop below closes the link's channels, so the
            // backend sees it once they close.
            conn.node_close.set();
            let writer = conn.send_task.take();
            // Aborts the reader and drops the queue's sender, so the writer
            // ends once it has written what was queued.
            drop(conn);
            if let Some(writer) = writer {
                self.draining.drain(writer, WRITER_DRAIN_TIMEOUT);
            }
            debug!(addr = %addr, "USB link closed");
        }
    }

    /// Pool a link at `remote` whose writer never finishes, and return a
    /// receiver whose sender the writer holds, so it sees the sender dropped
    /// only once the writer task has ended.
    ///
    /// Test-only: the conformance suite's stop rule needs a writer still
    /// draining after a close, and cannot reach the private pool.
    #[cfg(test)]
    pub(crate) async fn stuck_writer(
        &self,
        remote: &TransportAddr,
    ) -> tokio::sync::oneshot::Receiver<()> {
        let (guard_tx, guard_rx) = tokio::sync::oneshot::channel::<()>();
        let conn = UsbConnection {
            id: next_conn_id(),
            send_tx: mpsc::channel(1).0,
            send_task: Some(tokio::spawn(async move {
                let _guard = guard_tx;
                std::future::pending::<()>().await
            })),
            recv_task: tokio::spawn(std::future::pending::<()>()),
            node_close: NodeClose::default(),
        };
        self.pool.lock().await.insert(remote.clone(), conn);
        guard_rx
    }
}

impl UsbTransport {
    /// This transport's configured part in a link's paths.
    pub fn role(&self) -> crate::config::TransportRole {
        self.config.role
    }
}

impl Transport for UsbTransport {
    fn transport_id(&self) -> TransportId {
        self.transport_id
    }

    fn transport_type(&self) -> &TransportType {
        &TransportType::USB
    }

    fn state(&self) -> TransportState {
        self.state
    }

    fn mtu(&self) -> u16 {
        self.config.mtu()
    }

    fn start(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use start_async() for USB transport".into(),
        ))
    }

    fn stop(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use stop_async() for USB transport".into(),
        ))
    }

    fn send(&self, _addr: &TransportAddr, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use send_async() for USB transport".into(),
        ))
    }

    /// Every pooled link's peer, at every call: a link stays a candidate
    /// for as long as it is pooled. The node skips one whose peer it holds
    /// live over another link, and the link must still be offered once that
    /// other link ends, since nothing else would bring the peer back over
    /// the cable.
    fn discover(&self) -> Result<Vec<DiscoveredPeer>, TransportError> {
        Ok(lock_neighbors(&self.neighbors).values().cloned().collect())
    }

    /// Always: a completed hello is the only way a USB peer is ever reached,
    /// so it must be dialled.
    fn auto_connect(&self) -> bool {
        true
    }

    fn accept_connections(&self) -> bool {
        true
    }
}

// ============================================================================
// Background tasks
// ============================================================================

/// What the accept loop and each link's tasks share.
#[derive(Clone)]
struct LinkContext {
    transport_id: TransportId,
    local_pubkey: [u8; 32],
    local_node: NodeAddr,
    pool: Pool,
    packet_tx: PacketTx,
    neighbors: Neighbors,
    closed: Arc<std::sync::Mutex<Vec<TransportAddr>>>,
    closed_notify: Arc<tokio::sync::Notify>,
    stats: Arc<UsbStats>,
    /// Announced to devices this node switches into accessory mode. Read
    /// only where a host device can be handed over (Unix).
    #[cfg(unix)]
    uri: String,
    /// See `UsbTransport::switches`.
    #[cfg(all(feature = "usb-host", any(target_os = "linux", target_os = "android")))]
    switches: host::Switches,
    /// The configured `host_serials`, for handed-over host devices.
    #[cfg(all(feature = "usb-host", any(target_os = "linux", target_os = "android")))]
    serials: host::Serials,
}

/// Take attached links as they arrive and admit each on its own task, so a
/// link whose far end never says hello delays nobody else.
///
/// The admissions live in a `JoinSet` owned by this task, so aborting the
/// loop on stop aborts them too and none can insert into a drained pool.
async fn accept_loop(ctx: LinkContext, links: Arc<UsbLinkQueue>) {
    let mut admitting = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            item = links.next() => match item {
                link::Attached::Link(link) => {
                    ctx.stats.record_link_attached();
                    debug!(link = %link.label, "USB link attached");
                    admitting.spawn(admit(ctx.clone(), link));
                }
                #[cfg(unix)]
                link::Attached::HostDevice { fd, label } => {
                    adopt_host_device(&mut admitting, fd, label, &links, &ctx.uri, &ctx);
                }
            },
            Some(_) = admitting.join_next(), if !admitting.is_empty() => {}
        }
    }
}

/// A device the embedder opened as USB host: switch it into accessory mode,
/// or open it as a link if it already is one. The resulting link, if any,
/// comes back through the queue like any other.
#[cfg(all(feature = "usb-host", any(target_os = "linux", target_os = "android")))]
fn adopt_host_device(
    tasks: &mut tokio::task::JoinSet<()>,
    fd: std::os::fd::OwnedFd,
    label: String,
    links: &Arc<UsbLinkQueue>,
    uri: &str,
    ctx: &LinkContext,
) {
    debug!(device = %label, "USB host device handed over");
    tasks.spawn(host::adopt(
        fd,
        label,
        Arc::clone(links),
        uri.to_string(),
        ctx.switches.clone(),
        ctx.serials.clone(),
    ));
}

/// Without host support a handed-over device cannot be used; it is dropped,
/// which closes it.
#[cfg(all(
    unix,
    not(all(feature = "usb-host", any(target_os = "linux", target_os = "android")))
))]
fn adopt_host_device(
    _tasks: &mut tokio::task::JoinSet<()>,
    _fd: std::os::fd::OwnedFd,
    label: String,
    _links: &Arc<UsbLinkQueue>,
    _uri: &str,
    _ctx: &LinkContext,
) {
    warn!(
        device = %label,
        "USB host device handed over, but this build cannot be USB host \
         (needs the `usb-host` feature on Linux or Android); dropping it"
    );
}

/// Run a link's hello and, if it completes, pool the link and publish the
/// peer for the node to dial.
async fn admit(ctx: LinkContext, link: UsbLink) {
    let UsbLink {
        label,
        rx,
        tx,
        node_close,
    } = link;
    let ta = TransportAddr::from_string(&label);
    // One reader across the hello and the receive loop, so bytes the peer
    // sent right behind its hello are kept.
    let mut reader = LinkRead::new(rx);

    let peer_key = match hello(&tx, &mut reader, &ctx.local_pubkey).await {
        Ok(key) => key,
        Err(e) => {
            ctx.stats.record_hello_failure();
            debug!(link = %label, error = %e, "USB link hello failed, dropping link");
            return;
        }
    };
    let peer_node = NodeAddr::from_pubkey(&peer_key);
    if peer_node == ctx.local_node {
        ctx.stats.record_hello_failure();
        warn!(link = %label, "USB link answered with our own key, dropping link");
        return;
    }

    let id = next_conn_id();
    {
        let mut pool = ctx.pool.lock().await;
        // A label in use is a link on the same port or accessory that has
        // not noticed its cable go yet, so the newcomer takes its place. A
        // link to the same node under another label is left alone: the key
        // in a hello is a claim anyone can make before Noise has run, so it
        // must not evict a link that may be carrying an authenticated
        // session. A real replug ends the old link on its own within
        // milliseconds (EIO on the accessory, a failed transfer on the host),
        // and that end is reported to the node as usual.
        if pool.remove(&ta).is_some() {
            ctx.stats.record_link_replaced();
            debug!(link = %label, "USB link replaces an older link at the same label");
        }
        // A closed report names only the address, so one the node has not
        // read yet for an earlier link here would be taken for this one.
        // The address is linked again: withdraw it.
        ctx.closed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|addr| *addr != ta);

        let (send_tx, send_rx) = mpsc::channel(SEND_QUEUE_DEPTH);
        let send_task = tokio::spawn(send_loop(tx, send_rx, ta.clone(), id, ctx.clone()));
        let recv_task = tokio::spawn(receive_loop(reader, ta.clone(), id, ctx.clone()));
        pool.insert(
            ta.clone(),
            UsbConnection {
                id,
                send_tx,
                send_task: Some(send_task),
                recv_task,
                node_close,
            },
        );
        // Under the pool's guard, so a link ending at once cannot leave its
        // peer behind. Replaces the peer of a link this one evicted.
        lock_neighbors(&ctx.neighbors).insert(
            ta.clone(),
            DiscoveredPeer::with_hint(ctx.transport_id, ta, peer_key),
        );
    }

    ctx.stats.record_link_established();
    info!(link = %label, peer = %peer_node, "USB link established");
}

/// The hello a node with `pubkey` sends, for tests that play the far end of a
/// link by hand.
#[cfg(test)]
pub(crate) fn hello_for(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut hello = Vec::with_capacity(HELLO_SIZE);
    hello.extend_from_slice(&HELLO_MAGIC);
    hello.push(HELLO_VERSION);
    hello.extend_from_slice(pubkey);
    hello
}

/// Exchange hellos: send ours, read theirs, and return the key it carries.
async fn hello(
    tx: &mpsc::Sender<Vec<u8>>,
    reader: &mut LinkRead,
    local_pubkey: &[u8; 32],
) -> Result<XOnlyPublicKey, TransportError> {
    let mut ours = Vec::with_capacity(HELLO_SIZE);
    ours.extend_from_slice(&HELLO_MAGIC);
    ours.push(HELLO_VERSION);
    ours.extend_from_slice(local_pubkey);
    match tokio::time::timeout(HELLO_TIMEOUT, tx.send(ours)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Err(TransportError::SendFailed("link closed".into())),
        Err(_) => return Err(TransportError::Timeout),
    }

    let mut theirs = [0u8; HELLO_SIZE];
    match tokio::time::timeout(HELLO_TIMEOUT, reader.read_exact(&mut theirs)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(TransportError::RecvFailed(format!("hello: {e}"))),
        Err(_) => return Err(TransportError::Timeout),
    }
    if theirs[..4] != HELLO_MAGIC {
        return Err(TransportError::RecvFailed("hello: bad magic".into()));
    }
    let Some(version) = agreed_version(theirs[4]) else {
        return Err(TransportError::RecvFailed(format!(
            "hello: unsupported version {}",
            theirs[4]
        )));
    };
    let key = XOnlyPublicKey::from_slice(&theirs[5..])
        .map_err(|e| TransportError::RecvFailed(format!("hello: invalid key: {e}")))?;
    trace!(theirs = theirs[4], agreed = version, "USB hello version");
    Ok(key)
}

/// The hello version two nodes use, given the highest the far end speaks:
/// the lower of its and ours, or `None` for a version below the lowest
/// there is.
fn agreed_version(theirs: u8) -> Option<u8> {
    (theirs >= HELLO_VERSION_MIN).then(|| theirs.min(HELLO_VERSION))
}

/// A link's writer: the only place its bytes are put on the wire.
///
/// Takes the first queued packet and every packet queued behind it that still
/// fits, and writes them as one transfer of at most [`USB_TRANSFER_MAX`]. A
/// packet that would overflow the transfer starts the next one.
async fn send_loop(
    link_tx: mpsc::Sender<Vec<u8>>,
    mut frames: mpsc::Receiver<Vec<u8>>,
    addr: TransportAddr,
    id: ConnId,
    ctx: LinkContext,
) {
    let mut carried: Option<Vec<u8>> = None;
    loop {
        let mut batch = match carried.take() {
            Some(frame) => frame,
            None => match frames.recv().await {
                Some(frame) => frame,
                None => return,
            },
        };
        let mut packets = 1;
        while let Ok(next) = frames.try_recv() {
            if batch.len() + next.len() > USB_TRANSFER_MAX {
                carried = Some(next);
                break;
            }
            batch.extend_from_slice(&next);
            packets += 1;
        }

        let bytes = batch.len();
        if link_tx.send(batch).await.is_err() {
            ctx.stats.record_send_error();
            debug!(addr = %addr, "USB link writer gone, removing link");
            link_ended(&ctx, &addr, id).await;
            return;
        }
        ctx.stats.record_send(packets, bytes);
    }
}

/// A link's reader: pulls whole FMP packets out of the byte stream and hands
/// them to the node. Frames are read up to `RECV_CEILING`, whatever the local
/// `mtu`: nothing tells the peer this end's `mtu`, so it may send any frame
/// up to its own. Ends, and removes its own link, when the link closes or
/// carries something that is not FMP.
async fn receive_loop(mut reader: LinkRead, addr: TransportAddr, id: ConnId, ctx: LinkContext) {
    loop {
        match read_fmp_packet(&mut reader, RECV_CEILING).await {
            Ok(data) => {
                ctx.stats.record_recv(data.len());
                let packet = ReceivedPacket::new(ctx.transport_id, addr.clone(), data);
                if ctx.packet_tx.send(packet).await.is_err() {
                    trace!("USB packet_tx closed, stopping receive loop");
                    break;
                }
            }
            Err(StreamError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                info!(addr = %addr, "USB link closed");
                break;
            }
            Err(e) => {
                ctx.stats.record_recv_error();
                debug!(addr = %addr, error = %e, "USB receive error, dropping link");
                break;
            }
        }
    }
    link_ended(&ctx, &addr, id).await;
}

/// A link's own reader or writer found it gone: take it out of the pool and,
/// if it was still the pooled link at that address, report it closed. A link
/// already replaced or closed by the node is neither.
///
/// The report is pushed under the pool's guard: a replug at the same label
/// pools its link under that guard and withdraws any report at its address,
/// so it cannot slip in between and have a stale report name the new link.
async fn link_ended(ctx: &LinkContext, addr: &TransportAddr, id: ConnId) {
    let mut pool = ctx.pool.lock().await;
    if remove_own(&mut pool, addr, id).is_some() {
        lock_neighbors(&ctx.neighbors).remove(addr);
        ctx.closed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(addr.clone());
        drop(pool);
        ctx.closed_notify.notify_one();
    }
}

#[cfg(test)]
#[path = "tests/transport.rs"]
mod tests;
