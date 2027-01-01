//! Spanning tree convergence integration tests.
//!
//! Tests that multi-node networks converge to a consistent spanning tree
//! with the correct root (smallest NodeAddr). Includes helper infrastructure
//! reused by bloom filter tests.

use super::*;
use crate::node::tree::sign_declaration;
use crate::proto::stp::TreeAnnounce;
use crate::proto::stp::{CoordEntry, ParentDeclaration, TreeCoordinate};
use crate::transport::ConnectionState;
use crate::transport::loopback::{LoopbackRegistry, LoopbackTransport, new_registry};

static LARGE_NETWORK_TEST_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Process-wide shared loopback registry for node-level mesh tests.
///
/// All loopback test nodes register here so they can locate each other by
/// address. Each node gets a unique synthetic address (`loopback:{n}`) from
/// `LOOPBACK_ADDR_COUNTER`, so addresses never collide across concurrently
/// running tests and stale entries from finished tests are harmless.
pub(super) static LOOPBACK_REGISTRY: std::sync::LazyLock<LoopbackRegistry> =
    std::sync::LazyLock::new(new_registry);

static LOOPBACK_ADDR_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Loopback addresses whose delivery [`delay_loopback_delivery`] holds back on
/// tokio time. A drain that steps the test clock rather than sleeping waits
/// for none of those packets, so it refuses a node whose address is here.
/// Addresses are unique per process, so an entry left by a finished test
/// names no other test's node.
static DELAYED_ADDRS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<TransportAddr>>,
> = std::sync::LazyLock::new(Default::default);

/// [`DELAYED_ADDRS`], locked. A test that panicked while holding the lock
/// leaves the set as it was, so a poisoned lock is taken as it stands.
fn delayed_addrs() -> std::sync::MutexGuard<'static, std::collections::HashSet<TransportAddr>> {
    DELAYED_ADDRS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Allocate the next globally-unique loopback address.
fn next_loopback_addr() -> TransportAddr {
    let n = LOOPBACK_ADDR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    TransportAddr::from_string(&format!("loopback:{}", n))
}

/// Bridge a transport's bounded receive channel into the unbounded channel
/// that `TestNode` holds.
///
/// Real transports (TCP, Ethernet, BLE) drain their kernel socket into a
/// bounded `PacketRx` via a background receive task, so a bounded channel
/// does not deadlock for them. `TestNode.packet_rx` is unbounded (required
/// by the loopback path, which has no background reader); this spawns a
/// forwarding task so non-loopback factories can still produce a `TestNode`.
pub(super) fn bridge_to_unbounded(
    mut bounded_rx: PacketRx,
) -> tokio::sync::mpsc::UnboundedReceiver<ReceivedPacket> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(packet) = bounded_rx.recv().await {
            if tx.send(packet).is_err() {
                break;
            }
        }
    });
    rx
}

pub(super) async fn lock_large_network_test() -> tokio::sync::MutexGuard<'static, ()> {
    LARGE_NETWORK_TEST_LOCK.lock().await
}

/// Register a second loopback address that delivers to the node already
/// listening on `existing`, as received on its transport `transport_id`.
///
/// Gives a test node a second reachable path without a second transport:
/// packets sent to the returned address land in the same node's receive
/// channel, stamped with `transport_id`. Used by the alternate-path tests,
/// whose point is that the node dialing it must treat the new address as a
/// different path to the same peer; they pass the transport `existing` is
/// on, and a test that gives the node a second transport passes that one's.
pub(super) fn add_loopback_alias(
    existing: &TransportAddr,
    transport_id: TransportId,
) -> TransportAddr {
    let (_, tx) = LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .get(existing)
        .expect("existing loopback address must be registered")
        .clone();
    let alias = next_loopback_addr();
    LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .insert(alias.clone(), (transport_id, tx));
    alias
}

/// Register a new loopback address whose packets land in the returned
/// channel rather than in any node's, stamped with `transport_id`, the
/// transport of the node the test hands them to.
///
/// A test that hands what arrives there to a node on its own sees which of
/// the node's addresses a peer sent each packet to, which the node's own
/// receive channel does not record.
pub(super) fn loopback_tap(
    transport_id: TransportId,
) -> (
    TransportAddr,
    tokio::sync::mpsc::UnboundedReceiver<ReceivedPacket>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<ReceivedPacket>();
    let addr = next_loopback_addr();
    LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .insert(addr.clone(), (transport_id, tx));
    (addr, rx)
}

/// What the registry holds for one address: the transport the packets sent
/// there are stamped with, and where they go.
pub(super) type Inbox = (
    TransportId,
    tokio::sync::mpsc::UnboundedSender<ReceivedPacket>,
);

/// Take `addr` out of the registry, so a send to it fails, as one to a host
/// that is gone does. [`plug`] puts it back.
pub(super) fn unplug(addr: &TransportAddr) -> Inbox {
    LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .remove(addr)
        .expect("the loopback address must be registered")
}

/// Put `addr` back as [`unplug`] took it.
pub(super) fn plug(addr: &TransportAddr, inbox: Inbox) {
    LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .insert(addr.clone(), inbox);
}

/// Hold back every packet sent to `node` from now on by `delay`, or discard
/// them all when `delay` is `None`. Packets that get through keep the
/// transport id registered for `node.addr`.
///
/// Stands in for a slow receive path (a real socket on a stalled host) on a
/// loopback node: the loopback transport looks its destination up in the
/// registry on every send, so pointing `node.addr` at a forwarder delays
/// every later send to it. Each packet is delayed on its own task, so a
/// hop costs `delay` however many packets are in flight. It sleeps on tokio
/// time, so it must not be used in a test that pauses time, and a node it has
/// delayed must not be drained with [`drain_all_packets`] on an all-loopback
/// set, which steps the test clock rather than sleeping and so would return
/// with packets still held: the drain refuses such a node. Wait on tokio time
/// instead, as the established-wait loop in `session.rs` does. The registry
/// keeps the forwarder's sender alive, so the forwarder ends only when the
/// test's runtime is dropped.
pub(super) fn delay_loopback_delivery(node: &TestNode, delay: Option<Duration>) {
    // A later `None` leaves the address marked: packets already delayed are
    // still in flight.
    if delay.is_some() {
        delayed_addrs().insert(node.addr.clone());
    }
    let (transport_id, inner) = LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .get(&node.addr)
        .expect("node's loopback address must be registered")
        .clone();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ReceivedPacket>();
    tokio::spawn(async move {
        while let Some(packet) = rx.recv().await {
            let Some(delay) = delay else { continue };
            let inner = inner.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = inner.send(packet);
            });
        }
    });
    LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .insert(node.addr.clone(), (transport_id, tx));
}

/// Drop every packet sent between `a` and `b`, both ways, while the returned
/// flag is set; other traffic to either node flows as before.
///
/// Stands in for a link that has gone silent without either end noticing
/// yet. Like [`delay_loopback_delivery`], it points each node's registry
/// entry at a forwarder, so it must not be combined with that helper on the
/// same node. Clearing the flag lets the link carry frames again.
pub(super) fn silence_link(
    a: &TestNode,
    b: &TestNode,
) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    let silent = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    for (dst, src) in [(a, b), (b, a)] {
        let (transport_id, inner) = LOOPBACK_REGISTRY
            .lock()
            .unwrap()
            .get(&dst.addr)
            .expect("node's loopback address must be registered")
            .clone();
        let src_addr = src.addr.clone();
        let silent = silent.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ReceivedPacket>();
        tokio::spawn(async move {
            while let Some(packet) = rx.recv().await {
                if packet.remote_addr == src_addr
                    && silent.load(std::sync::atomic::Ordering::Relaxed)
                {
                    continue;
                }
                let _ = inner.send(packet);
            }
        });
        LOOPBACK_REGISTRY
            .lock()
            .unwrap()
            .insert(dst.addr.clone(), (transport_id, tx));
    }
    silent
}

/// Build a node that stands for `old` after a restart: the same identity
/// and loopback address, a fresh startup epoch and no peers.
///
/// The old node's address is pointed at the new node's receive channel, so
/// packets its peers still send to that address reach the restarted node,
/// undelayed whatever [`delay_loopback_delivery`] did to the old one.
/// The caller drops `old`.
pub(super) fn restarted_node(old: &TestNode, config: crate::config::Config) -> TestNode {
    let mut node = Node::with_identity(old.node.identity().clone(), config).unwrap();
    delayed_addrs().remove(&old.addr);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<ReceivedPacket>();
    LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .insert(old.addr.clone(), (old.transport_id, tx));
    let loopback = LoopbackTransport::new(
        old.transport_id,
        old.addr.clone(),
        LOOPBACK_REGISTRY.clone(),
    );
    node.runtime
        .transports
        .insert(old.transport_id, TransportHandle::Loopback(loopback));
    TestNode {
        node,
        transport_id: old.transport_id,
        packet_rx: rx,
        addr: old.addr.clone(),
    }
}

/// A test node bundling a Node with its transport and packet channel.
pub(super) struct TestNode {
    pub(super) node: Node,
    pub(super) transport_id: TransportId,
    pub(super) packet_rx: tokio::sync::mpsc::UnboundedReceiver<ReceivedPacket>,
    pub(super) addr: TransportAddr,
}

/// Replace node `i`'s loopback transport with one of the same id and address
/// whose MTU is `mtu`, so a test can narrow a link after the mesh has formed
/// over a wider one.
pub(super) fn set_loopback_mtu(nodes: &mut [TestNode], i: usize, mtu: u16) {
    let tid = nodes[i].transport_id;
    let transport =
        LoopbackTransport::with_mtu(tid, nodes[i].addr.clone(), mtu, LOOPBACK_REGISTRY.clone());
    nodes[i]
        .node
        .runtime
        .transports
        .insert(tid, TransportHandle::Loopback(transport));
}

/// Create a test node with an in-process loopback transport.
pub(super) async fn make_test_node() -> TestNode {
    make_test_node_with_mtu(1280).await
}

/// Create a test node with a specific transport MTU.
///
/// Uses the in-process loopback transport (not real UDP): packets are
/// delivered directly to the destination node's unbounded receive channel
/// via the shared registry. This avoids the kernel UDP receive-buffer
/// overflow that drops handshake packets when many tests run in parallel
/// under CPU contention. The `mtu` is enforced on send (MtuExceeded),
/// mirroring UDP, so heterogeneous-MTU / PMTUD tests still exercise the
/// forward-path bottleneck.
pub(super) async fn make_test_node_with_mtu(mtu: u16) -> TestNode {
    make_test_node_inner(Config::new(), mtu).await
}

/// Create a test node with a specific routing profile. Profile is immutable
/// (lives in the shared context), so it is set via the `Config` flags that
/// `Config::node_profile()` reads rather than poked post-construction.
pub(super) async fn make_test_node_with_profile(
    profile: crate::proto::fmp::NodeProfile,
) -> TestNode {
    use crate::proto::fmp::NodeProfile;
    let mut config = Config::new();
    match profile {
        NodeProfile::Leaf => config.node.leaf_only = true,
        NodeProfile::NonRouting => config.node.disable_routing = true,
        NodeProfile::Full => {}
    }
    make_test_node_inner(config, 1280).await
}

/// Create a test node with a specific profile AND a caller-chosen identity, so
/// a test can pin which node holds the smallest NodeAddr (e.g. force a Leaf to
/// be the numerically smallest node and reproduce the root-election partition
/// deterministically).
pub(super) async fn make_test_node_with_profile_and_identity(
    profile: crate::proto::fmp::NodeProfile,
    identity: Identity,
) -> TestNode {
    use crate::proto::fmp::NodeProfile;
    let mut config = Config::new();
    match profile {
        NodeProfile::Leaf => config.node.leaf_only = true,
        NodeProfile::NonRouting => config.node.disable_routing = true,
        NodeProfile::Full => {}
    }
    make_test_node_inner_with_identity(config, 1280, Some(identity)).await
}

/// Shared builder: a test node from an explicit `Config` and transport MTU.
async fn make_test_node_inner(config: Config, mtu: u16) -> TestNode {
    make_test_node_inner_with_identity(config, mtu, None).await
}

/// Shared builder with an optional caller-chosen identity. `None` generates a
/// fresh random identity (the default); `Some` pins it via `Node::with_identity`.
async fn make_test_node_inner_with_identity(
    config: Config,
    mtu: u16,
    identity: Option<Identity>,
) -> TestNode {
    let mut node = match identity {
        Some(id) => Node::with_identity(id, config).expect("build node with identity"),
        None => make_node_with(config),
    };
    let transport_id = TransportId::new(1);

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<ReceivedPacket>();
    let addr = next_loopback_addr();

    LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .insert(addr.clone(), (transport_id, tx));

    let loopback =
        LoopbackTransport::with_mtu(transport_id, addr.clone(), mtu, LOOPBACK_REGISTRY.clone());
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Loopback(loopback));

    TestNode {
        node,
        transport_id,
        packet_rx: rx,
        addr,
    }
}

/// Create a loopback test node from an explicit `Config` and transport MTU,
/// e.g. to set the `node.rekey` thresholds a rekey-behaviour test needs.
///
/// Node configuration is immutable after construction (see `make_node_with`),
/// so a test that needs a non-default setting must supply the `Config` here
/// rather than poking the node afterwards.
pub(super) async fn make_test_node_with_config(config: Config, mtu: u16) -> TestNode {
    make_test_node_inner(config, mtu).await
}

/// As [`make_test_node_with_config`], with the node running as `identity`
/// rather than one the config creates.
pub(super) async fn node_as(identity: Identity, config: Config, mtu: u16) -> TestNode {
    make_test_node_inner_with_identity(config, mtu, Some(identity)).await
}

/// Two identities from `draw`, as (first, second), ordered so that the
/// first's node address is the smaller exactly when `first_smaller`.
///
/// It draws exactly two and swaps them when their order is the wrong one,
/// so the cost does not depend on where an address lands. Redrawing one
/// until the order holds takes about 1/p draws when the kept one sits at
/// fraction p of the address space, which is unbounded. An exact tie
/// between the two addresses (probability 2^-128) satisfies neither order;
/// it is not handled.
pub(super) fn ordered_ids(
    first_smaller: bool,
    mut draw: impl FnMut() -> Identity,
) -> (Identity, Identity) {
    let x = draw();
    let y = draw();
    if (x.node_addr() < y.node_addr()) == first_smaller {
        (x, y)
    } else {
        (y, x)
    }
}

/// Initiate a Noise handshake from nodes[i] to nodes[j].
///
/// Sends msg1 over nodes[i]'s own transport, connected first as [`dial_at`]
/// says. The drain loop will handle msg1 processing, msg2 response, and
/// subsequent TreeAnnounce exchange.
pub(super) async fn initiate_handshake(nodes: &mut [TestNode], i: usize, j: usize) {
    let responder_addr = nodes[j].addr.clone();
    dial_at(nodes, i, j, responder_addr).await;
}

/// Initiate a Noise handshake from nodes[i] to nodes[j] at `responder_addr`,
/// one of nodes[j]'s addresses on nodes[i]'s transport.
///
/// As [`initiate_handshake`], which dials nodes[j]'s own address, for a
/// test whose nodes reach each other at more than one address. It opens the
/// connection, waits for it and only then sends, as the node does. A
/// transport without connections is connected at once.
pub(super) async fn dial_at(
    nodes: &mut [TestNode],
    i: usize,
    j: usize,
    responder_addr: TransportAddr,
) {
    use crate::proto::fmp::wire::build_msg1;

    // Extract responder info before mutably borrowing initiator
    let responder_pubkey_full = nodes[j].node.identity().pubkey_full();
    let peer_identity = PeerIdentity::from_pubkey_full(responder_pubkey_full);

    let initiator = &mut nodes[i];
    let transport_id = initiator.transport_id;

    let link_id = initiator.node.allocate_link_id();

    let our_index_lease =
        fips_core::proto::rekey::allocate(&mut initiator.node.index_allocator).unwrap();
    let our_index = fips_core::utils::index::SessionIndex::new(our_index_lease.index());
    initiator
        .node
        .seed_handshake_machine(
            HandshakeSeed::outbound(link_id, peer_identity, 1000)
                .with_our_index(our_index_lease)
                .with_transport_id(transport_id)
                .with_source_addr(responder_addr.clone()),
        )
        .unwrap();
    let our_keypair = initiator.node.identity().keypair();
    let startup_epoch = initiator.node.startup_epoch();
    let noise_msg1 = initiator
        .node
        .handshakes
        .get_mut(&link_id)
        .unwrap()
        .start_handshake(our_keypair, startup_epoch, LegStamp::at(1000))
        .unwrap();

    let wire_msg1 = build_msg1(our_index, &noise_msg1);

    let link = Link::connectionless(
        link_id,
        transport_id,
        responder_addr.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    initiator
        .node
        .links
        .open(initiator.node.core.parts_mut().0, link);
    initiator
        .node
        .pending_outbound
        .note((transport_id, our_index.as_u32()), link_id);

    let transport = initiator
        .node
        .runtime
        .transports
        .get(&transport_id)
        .unwrap();
    connect_and_wait(transport, &responder_addr).await;
    transport
        .send(&responder_addr, &wire_msg1)
        .await
        .expect("Failed to send msg1");
}

/// Connect `transport` to `addr` and wait until it says the connection is up.
///
/// The limit is real time, and longer than the default connect timeout, so a
/// dial that fails gives its own reason and a paused test clock cannot run
/// out while the sockets are still connecting.
async fn connect_and_wait(transport: &TransportHandle, addr: &TransportAddr) {
    transport
        .connect(addr)
        .await
        .unwrap_or_else(|e| panic!("connect to {addr} refused: {e}"));
    let start = std::time::Instant::now();
    loop {
        match transport.connection_state(addr) {
            ConnectionState::Connected => return,
            ConnectionState::Failed(reason) => panic!("connect to {addr} failed: {reason}"),
            state => assert!(
                start.elapsed() < Duration::from_secs(10),
                "connection to {addr} never came up: {state:?}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Print a snapshot of each node's tree state.
///
/// For small networks (≤20 nodes) prints per-node detail.
/// For larger networks prints a compact summary with depth histogram.
pub(super) fn print_tree_snapshot(label: &str, nodes: &[TestNode]) {
    eprintln!("\n  --- {} ---", label);

    // Find expected root for reference
    let expected_root = nodes.iter().map(|tn| *tn.node.node_addr()).min().unwrap();
    let expected_root_idx = nodes
        .iter()
        .position(|tn| *tn.node.node_addr() == expected_root)
        .unwrap();

    // Count how many nodes agree on the correct root
    let correct_root_count = nodes
        .iter()
        .filter(|tn| *tn.node.tree_state().root() == expected_root)
        .count();
    let total_pending: usize = nodes
        .iter()
        .map(|tn| {
            tn.node
                .peers
                .values()
                .filter(|p| p.has_pending_tree_announce())
                .count()
        })
        .sum();

    // Build depth histogram
    let mut depth_counts = std::collections::BTreeMap::new();
    for tn in nodes {
        *depth_counts
            .entry(tn.node.tree_state().my_coords().depth())
            .or_insert(0usize) += 1;
    }
    let depth_str: Vec<String> = depth_counts
        .iter()
        .map(|(d, c)| format!("d{}={}", d, c))
        .collect();

    // Count distinct roots
    let mut roots = std::collections::BTreeSet::new();
    for tn in nodes {
        roots.insert(*tn.node.tree_state().root());
    }

    eprintln!(
        "  converged={}/{} roots={} depths=[{}] pending={}",
        correct_root_count,
        nodes.len(),
        roots.len(),
        depth_str.join(" "),
        total_pending,
    );

    // Per-node detail for small networks
    if nodes.len() <= 20 {
        for (i, tn) in nodes.iter().enumerate() {
            let ts = tn.node.tree_state();
            let parent_idx = if ts.is_root() {
                "self".to_string()
            } else {
                nodes
                    .iter()
                    .position(|n| n.node.node_addr() == ts.my_declaration().parent_id())
                    .map(|p| format!("{}", p))
                    .unwrap_or_else(|| format!("?{}", ts.my_declaration().parent_id()))
            };
            let root_idx = nodes
                .iter()
                .position(|n| n.node.node_addr() == ts.root())
                .map(|r| format!("{}", r))
                .unwrap_or_else(|| format!("?{}", ts.root()));
            let pending = tn
                .node
                .peers
                .values()
                .filter(|p| p.has_pending_tree_announce())
                .count();
            eprintln!(
                "  node[{}] root=node[{}] depth={} parent=node[{}] peers={} pending={}",
                i,
                root_idx,
                ts.my_coords().depth(),
                parent_idx,
                tn.node.peer_count(),
                pending,
            );
        }
    } else if correct_root_count < nodes.len() {
        // For large networks that haven't converged, show which nodes are wrong
        let wrong: Vec<usize> = nodes
            .iter()
            .enumerate()
            .filter(|(_, tn)| *tn.node.tree_state().root() != expected_root)
            .map(|(i, _)| i)
            .collect();
        if wrong.len() <= 20 {
            eprintln!("  unconverged nodes: {:?}", wrong);
        } else {
            eprintln!("  unconverged nodes: {} remaining", wrong.len());
        }
    }

    let _ = expected_root_idx; // suppress unused
}

/// Process all currently available packets across all nodes.
///
/// Returns the number of packets processed.
pub(super) async fn process_available_packets(nodes: &mut [TestNode]) -> usize {
    use crate::proto::fmp::wire::{
        COMMON_PREFIX_SIZE, CommonPrefix, FMP_VERSION, PHASE_ESTABLISHED, PHASE_MSG1, PHASE_MSG2,
        PHASE_MSG3,
    };

    // Snapshot the number of packets queued at every node at the start of the
    // pass, before processing any node. Loopback delivery is synchronous, so a
    // packet sent during this pass would otherwise land in another node's
    // channel and be drained in the *same* pass. Real UDP defers such packets
    // to the next pass (socket round-trip + recv task), and several tests
    // depend on that one-hop-per-pass cadence. Bounding each node's drain to
    // its start-of-pass count preserves it regardless of iteration order.
    let queued: Vec<usize> = nodes.iter().map(|n| n.packet_rx.len()).collect();

    let mut count = 0;
    for (node, &queued) in nodes.iter_mut().zip(queued.iter()) {
        for _ in 0..queued {
            let Ok(packet) = node.packet_rx.try_recv() else {
                break;
            };
            if packet.data.len() < COMMON_PREFIX_SIZE {
                continue;
            }
            if let Some(prefix) = CommonPrefix::parse(&packet.data) {
                if prefix.version != FMP_VERSION {
                    continue;
                }
                match prefix.phase {
                    PHASE_MSG1 => node.node.handle_msg1(packet).await,
                    PHASE_MSG2 => node.node.handle_msg2(packet).await,
                    PHASE_MSG3 => node.node.handle_msg3(packet).await,
                    PHASE_ESTABLISHED => node.node.handle_encrypted_frame(packet).await,
                    _ => {}
                }
                count += 1;
            }
        }
    }
    count
}

/// Whether [`drain_all_packets`] may step this thread's test clocks in place
/// of sleeping on `nodes`: every node's transports are all loopback, and the
/// test runs on a current-thread runtime.
///
/// Loopback delivery is synchronous (see [`make_test_node_with_mtu`] and the
/// per-pass snapshot in [`process_available_packets`]), so a drain's sleep on
/// such a set waits for no packet; it only lets rate-limit windows and other
/// timers pass, and those read `crate::time`, which the step moves. The
/// clock hooks are thread-local, so a multi-thread runtime, whose workers
/// would not see the step, keeps the real sleep. So does any set with a real
/// transport, whose packets arrive through a receive task in real time.
fn drain_steps(nodes: &[TestNode]) -> bool {
    use tokio::runtime::{Handle, RuntimeFlavor};
    Handle::current().runtime_flavor() == RuntimeFlavor::CurrentThread
        && nodes.iter().all(|tn| {
            tn.node
                .runtime
                .transports
                .values()
                .all(|t| matches!(t, TransportHandle::Loopback(_)))
        })
}

/// Wait `d` between the passes of [`drain_all_packets`].
///
/// On a set [`drain_steps`] allows, move this thread's clocks as a real sleep
/// of `d` would and yield once: the wall clock always, and the monotonic
/// clock unless the test froze it (`crate::time::freeze`), since a frozen
/// clock does not move while a test sleeps either. Otherwise sleep.
///
/// A yield runs this thread's tasks but not a decrypt worker, which is an OS
/// thread of its own, so a step then waits until each node's workers have
/// handled everything they were sent (bounded at 60 s by the pool's
/// barrier), as a real sleep would usually have given them time to. That
/// puts each result on the channel the node's receive loop reads; the drain
/// does not read it, so a frame a worker opened is handled, not processed.
/// Encrypt workers need no such wait: the pipelined send that hands them a
/// frame takes only a UDP transport, so a loopback send never reaches them.
async fn drain_wait(nodes: &[TestNode], d: Duration) {
    if !drain_steps(nodes) {
        tokio::time::sleep(d).await;
        return;
    }
    if !crate::time::is_frozen() {
        crate::time::advance(d);
    }
    crate::time::step_wall(i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    tokio::task::yield_now().await;
    #[cfg(unix)]
    for tn in nodes {
        if let Some(pool) = tn.node.runtime.pools.decrypt()
            && !node_fault!(DrainSkipsWorkerWait)
        {
            pool.barrier();
        }
    }
}

/// Panic if [`drain_all_packets`] is about to step the clock over a node whose
/// loopback delivery [`delay_loopback_delivery`] holds back: the step waits
/// for no packet on tokio time, so the drain would return with packets still
/// in flight.
fn refuse_delayed(nodes: &[TestNode]) {
    // The lock is released before the panic, so the refusal does not poison
    // the set for the other tests of a libtest process.
    let found = {
        let delayed = delayed_addrs();
        nodes.iter().position(|tn| delayed.contains(&tn.addr))
    };
    if let Some(i) = found {
        panic!(
            "a drain that steps the test clock cannot wait for delayed loopback delivery \
             (node {i}); wait on tokio time instead, as the established-wait loop in \
             session.rs does"
        );
    }
}

/// Drain all packet channels across all nodes until quiescence.
///
/// Processes msg1, msg2, and encrypted frames (including TreeAnnounce)
/// through the appropriate handlers. Handles rate-limited TreeAnnounce
/// messages by waiting for the rate limit window to expire and then
/// flushing pending announces. Returns total packets processed. Each wait is
/// [`drain_wait`]: on an all-loopback set it steps the test clocks rather
/// than sleeping.
///
/// If `verbose` is true, prints tree state snapshots after each phase.
pub(super) async fn drain_all_packets(nodes: &mut [TestNode], verbose: bool) -> usize {
    if drain_steps(nodes) {
        refuse_delayed(nodes);
    }
    let mut total = 0;

    // Phase 1: Fast drain — process packets as fast as they arrive.
    // This handles handshakes (msg1/msg2) and the first wave of TreeAnnounce.
    for _round in 0..200 {
        drain_wait(nodes, Duration::from_millis(10)).await;

        let count = process_available_packets(nodes).await;
        total += count;
        if count == 0 {
            break;
        }
    }

    if verbose {
        print_tree_snapshot(
            &format!("After handshakes + initial announces ({} packets)", total),
            nodes,
        );
    }

    // Phase 2: Rate-limit flush cycles. Each cycle waits for rate limits
    // to expire, flushes pending announces, processes resulting packets,
    // and repeats. Each cycle propagates the tree one hop further through
    // rate-limited paths. For a chain of depth D, we need D cycles.
    for flush in 0..20 {
        // Wait for rate limit window (500ms) to fully expire
        drain_wait(nodes, Duration::from_millis(550)).await;

        // Flush pending rate-limited tree and filter announces on all nodes
        for tn in nodes.iter_mut() {
            tn.node.send_pending_tree_announces().await;
            tn.node.send_pending_filter_announces().await;
        }

        // Allow flushed packets to arrive
        drain_wait(nodes, Duration::from_millis(20)).await;

        // Process the resulting packets. Processing may trigger new
        // parent switches → new announces, but those to the same peer
        // will be rate-limited again and caught by the next flush cycle.
        let mut flush_total = process_available_packets(nodes).await;

        // Do a few more quick rounds in case packet processing above
        // triggered non-rate-limited sends (to different peers)
        for _sub in 0..20 {
            drain_wait(nodes, Duration::from_millis(10)).await;
            let count = process_available_packets(nodes).await;
            flush_total += count;
            if count == 0 {
                break;
            }
        }

        total += flush_total;
        if flush_total == 0 {
            break;
        }

        if verbose {
            print_tree_snapshot(
                &format!("After flush cycle {} ({} packets)", flush + 1, flush_total),
                nodes,
            );
        }
    }

    total
}

/// Repair synthetic test edges whose one-shot UDP handshake packet was dropped.
///
/// The large topology tests create 250 links by sending exactly one msg1 per
/// edge, bypassing the normal node reconnect timers. On slower CI runners that
/// burst can still drop a localhost UDP datagram, so retry only edges that did
/// not produce bidirectional peers before asserting tree/session behavior. The
/// retry path drains after each edge instead of sending a second burst, since
/// the repair is meant to remove harness pressure rather than recreate it.
async fn repair_missing_edge_handshakes(
    nodes: &mut [TestNode],
    edges: &[(usize, usize)],
    verbose: bool,
) -> usize {
    let mut retries = 0;

    for attempt in 0..5 {
        let mut missing = Vec::new();
        for &(i, j) in edges {
            let j_addr = *nodes[j].node.node_addr();
            let i_addr = *nodes[i].node.node_addr();
            let i_has_j = nodes[i].node.get_peer(&j_addr).is_some();
            let j_has_i = nodes[j].node.get_peer(&i_addr).is_some();
            if !i_has_j || !j_has_i {
                missing.push((i, j, i_has_j, j_has_i));
            }
        }

        if missing.is_empty() {
            break;
        }

        if verbose {
            eprintln!(
                "  Repairing {} missing synthetic edge handshake(s), attempt {}",
                missing.len(),
                attempt + 1
            );
        }

        for (i, j, i_has_j, j_has_i) in missing {
            if !i_has_j {
                initiate_handshake(nodes, i, j).await;
                retries += 1;
                let _ = drain_all_packets(nodes, false).await;
            }

            let j_addr = *nodes[j].node.node_addr();
            let i_addr = *nodes[i].node.node_addr();
            let j_still_missing_i = nodes[j].node.get_peer(&i_addr).is_none();
            let i_still_missing_j = nodes[i].node.get_peer(&j_addr).is_none();

            if !j_has_i && j_still_missing_i {
                initiate_handshake(nodes, j, i).await;
                retries += 1;
                let _ = drain_all_packets(nodes, false).await;
            } else if i_still_missing_j {
                initiate_handshake(nodes, i, j).await;
                retries += 1;
                let _ = drain_all_packets(nodes, false).await;
            }
        }
    }

    retries
}

/// Generate a connected random graph with deterministic topology.
///
/// First builds a random spanning tree to ensure connectivity,
/// then adds extra edges up to the target count.
pub(super) fn generate_random_edges(
    n: usize,
    target_edges: usize,
    seed: u64,
) -> Vec<(usize, usize)> {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    let mut rng = StdRng::seed_from_u64(seed);
    let mut edges = Vec::new();
    let mut adj = vec![vec![false; n]; n];

    // Build a random spanning tree (ensures connectivity)
    let mut connected = vec![false; n];
    connected[0] = true;
    let mut connected_count = 1;

    while connected_count < n {
        let from = rng.random_range(0..n);
        if !connected[from] {
            continue;
        }
        let to = rng.random_range(0..n);
        if connected[to] || from == to {
            continue;
        }

        edges.push((from, to));
        adj[from][to] = true;
        adj[to][from] = true;
        connected[to] = true;
        connected_count += 1;
    }

    // Add random extra edges up to target
    let mut attempts = 0;
    while edges.len() < target_edges && attempts < target_edges * 10 {
        let a = rng.random_range(0..n);
        let b = rng.random_range(0..n);
        attempts += 1;
        if a == b || adj[a][b] {
            continue;
        }
        edges.push((a, b));
        adj[a][b] = true;
        adj[b][a] = true;
    }

    edges
}

/// Verify that all nodes in a connected component have converged to a
/// consistent spanning tree.
pub(super) fn verify_tree_convergence(nodes: &[TestNode]) {
    let n = nodes.len();
    assert!(n > 0);

    // Find the expected root (smallest NodeAddr across all nodes)
    let expected_root = nodes.iter().map(|tn| *tn.node.node_addr()).min().unwrap();

    // All nodes should agree on the root
    for (i, tn) in nodes.iter().enumerate() {
        let ts = tn.node.tree_state();
        assert_eq!(
            *ts.root(),
            expected_root,
            "Node {} (addr={}) has root {} but expected {}",
            i,
            tn.node.node_addr(),
            ts.root(),
            expected_root
        );
    }

    // Root node should have is_root() == true and depth 0
    let root_node = nodes
        .iter()
        .find(|tn| *tn.node.node_addr() == expected_root)
        .unwrap();
    assert!(
        root_node.node.tree_state().is_root(),
        "Expected root node should have is_root = true"
    );
    assert_eq!(
        root_node.node.tree_state().my_coords().depth(),
        0,
        "Root node should have depth 0"
    );

    // Non-root nodes should have depth > 0
    for (i, tn) in nodes.iter().enumerate() {
        let ts = tn.node.tree_state();
        if *tn.node.node_addr() != expected_root {
            assert!(
                ts.my_coords().depth() > 0,
                "Non-root node {} should have depth > 0, got {}",
                i,
                ts.my_coords().depth()
            );
        }
    }

    // Each non-root node's parent should be one of its peers
    for (i, tn) in nodes.iter().enumerate() {
        let ts = tn.node.tree_state();
        if ts.is_root() {
            continue;
        }

        let parent_id = ts.my_declaration().parent_id();
        assert!(
            tn.node.get_peer(parent_id).is_some(),
            "Node {}'s parent {} should be in its peer list",
            i,
            parent_id
        );
    }

    // Each node's coordinate root should match expected root
    for (i, tn) in nodes.iter().enumerate() {
        let coords = tn.node.tree_state().my_coords();
        assert_eq!(
            *coords.root_id(),
            expected_root,
            "Node {}'s coordinate root {} should match expected root {}",
            i,
            coords.root_id(),
            expected_root
        );
    }

    // Depth consistency: child's depth = parent's depth + 1
    for (i, tn) in nodes.iter().enumerate() {
        let ts = tn.node.tree_state();
        if ts.is_root() {
            continue;
        }

        let my_depth = ts.my_coords().depth();
        let parent_id = ts.my_declaration().parent_id();

        // Find the parent node in our array
        if let Some(parent_node) = nodes.iter().find(|pn| pn.node.node_addr() == parent_id) {
            let parent_depth = parent_node.node.tree_state().my_coords().depth();
            assert_eq!(
                my_depth,
                parent_depth + 1,
                "Node {}'s depth ({}) should be parent's depth ({}) + 1",
                i,
                my_depth,
                parent_depth
            );
        }
    }
}

/// Verify tree convergence for disconnected components.
///
/// Each connected component should converge to its own root (smallest
/// NodeAddr in that component).
pub(super) fn verify_tree_convergence_components(nodes: &[TestNode], components: &[Vec<usize>]) {
    for component in components {
        let component_nodes: Vec<&TestNode> = component.iter().map(|&i| &nodes[i]).collect();

        let expected_root = component_nodes
            .iter()
            .map(|tn| *tn.node.node_addr())
            .min()
            .unwrap();

        for &idx in component {
            let ts = nodes[idx].node.tree_state();
            assert_eq!(
                *ts.root(),
                expected_root,
                "Node {} in component should have root {}",
                idx,
                expected_root
            );
        }
    }
}

/// Run a spanning tree test for a given set of edges.
///
/// Creates nodes, initiates handshakes, drains packets, and verifies convergence.
/// If `verbose` is true, prints topology and convergence progress.
pub(super) async fn run_tree_test(
    num_nodes: usize,
    edges: &[(usize, usize)],
    verbose: bool,
) -> Vec<TestNode> {
    // Create nodes
    let mut nodes = Vec::new();
    for _ in 0..num_nodes {
        nodes.push(make_test_node().await);
    }

    if verbose {
        eprintln!(
            "\n  === Spanning Tree Convergence ({} nodes, {} edges) ===",
            num_nodes,
            edges.len()
        );
        let expected_root = nodes.iter().map(|tn| *tn.node.node_addr()).min().unwrap();
        let root_idx = nodes
            .iter()
            .position(|tn| *tn.node.node_addr() == expected_root)
            .unwrap();
        eprintln!("  Expected root: node[{}] = {}", root_idx, expected_root);

        // Compute average degree
        let mut degree = vec![0usize; num_nodes];
        for &(i, j) in edges {
            degree[i] += 1;
            degree[j] += 1;
        }
        let avg_degree = degree.iter().sum::<usize>() as f64 / num_nodes as f64;
        let max_degree = degree.iter().max().copied().unwrap_or(0);
        let min_degree = degree.iter().min().copied().unwrap_or(0);
        eprintln!(
            "  Degree: min={} max={} avg={:.1}",
            min_degree, max_degree, avg_degree
        );

        // Per-node/edge detail only for small networks
        if num_nodes <= 20 {
            let mut sorted: Vec<(usize, NodeAddr)> = nodes
                .iter()
                .enumerate()
                .map(|(i, tn)| (i, *tn.node.node_addr()))
                .collect();
            sorted.sort_by_key(|(_, addr)| *addr);
            eprintln!("  Node addresses (sorted, smallest = expected root):");
            for (i, addr) in &sorted {
                let marker = if *i == sorted[0].0 { " <-- root" } else { "" };
                eprintln!("    node[{}] = {}{}", i, addr, marker);
            }
            eprintln!("  Edges:");
            for (idx, &(i, j)) in edges.iter().enumerate() {
                eprintln!("    edge[{}]: node[{}] -- node[{}]", idx, i, j);
            }
        }
    }

    // Initiate all handshakes
    for &(i, j) in edges {
        initiate_handshake(&mut nodes, i, j).await;
    }

    // Drain packets until convergence (handles rate-limited announces)
    let total = drain_all_packets(&mut nodes, verbose).await;
    assert!(total > 0, "Should have processed at least some packets");
    let repaired = repair_missing_edge_handshakes(&mut nodes, edges, verbose).await;

    if verbose {
        eprintln!("\n  Total packets processed: {}", total);
        if repaired > 0 {
            eprintln!("  Synthetic handshake retries: {}", repaired);
            print_tree_snapshot("After synthetic handshake repair", &nodes);
        }
    }

    // Verify all edges established bidirectional peers
    for &(i, j) in edges {
        let j_addr = *nodes[j].node.node_addr();
        let i_addr = *nodes[i].node.node_addr();

        assert!(
            nodes[i].node.get_peer(&j_addr).is_some(),
            "Node {} should have peer {} (node {})",
            i,
            j_addr,
            j
        );
        assert!(
            nodes[j].node.get_peer(&i_addr).is_some(),
            "Node {} should have peer {} (node {})",
            j,
            i_addr,
            i
        );
    }

    nodes
}

/// Like `run_tree_test` but with a per-node `NodeProfile`.
///
/// `profiles` must have one entry per node. Builds each node with the
/// matching profile (Full / NonRouting / Leaf) over loopback, wires the
/// edges, drains to convergence and asserts every edge established a
/// bidirectional peer. Used by mixed-profile lifecycle tests where the
/// node roles, not the topology shape, are the subject.
pub(super) async fn run_tree_test_with_profiles(
    profiles: &[crate::proto::fmp::NodeProfile],
    edges: &[(usize, usize)],
    verbose: bool,
) -> Vec<TestNode> {
    let mut nodes = Vec::with_capacity(profiles.len());
    for &profile in profiles {
        nodes.push(make_test_node_with_profile(profile).await);
    }

    for &(i, j) in edges {
        initiate_handshake(&mut nodes, i, j).await;
    }

    let total = drain_all_packets(&mut nodes, verbose).await;
    assert!(total > 0, "Should have processed at least some packets");
    repair_missing_edge_handshakes(&mut nodes, edges, verbose).await;

    for &(i, j) in edges {
        let j_addr = *nodes[j].node.node_addr();
        let i_addr = *nodes[i].node.node_addr();
        assert!(
            nodes[i].node.get_peer(&j_addr).is_some(),
            "Node {i} should have peer {j_addr} (node {j})"
        );
        assert!(
            nodes[j].node.get_peer(&i_addr).is_some(),
            "Node {j} should have peer {i_addr} (node {i})"
        );
    }

    nodes
}

/// Like `run_tree_test_with_profiles`, but pins node identities so the node at
/// `leaf_idx` holds the strictly smallest NodeAddr in the mesh.
///
/// This makes the root-election partition deterministic: a Leaf (or any non-Full
/// node) that holds the smallest NodeAddr is the one that would self-elect as a
/// second root. Without the leaf gate the resulting mesh partitions; with it the
/// Leaf attaches under its Full upstream and the tree stays connected.
pub(super) async fn run_tree_test_with_profiles_leaf_smallest(
    profiles: &[crate::proto::fmp::NodeProfile],
    leaf_idx: usize,
    edges: &[(usize, usize)],
) -> Vec<TestNode> {
    // One identity per node; move the smallest-addr identity into the leaf slot.
    let mut ids: Vec<Identity> = (0..profiles.len()).map(|_| Identity::generate()).collect();
    let smallest = (0..ids.len())
        .min_by(|&a, &b| ids[a].node_addr().cmp(ids[b].node_addr()))
        .expect("non-empty");
    ids.swap(leaf_idx, smallest);
    assert!(
        (0..ids.len()).all(|i| i == leaf_idx || ids[leaf_idx].node_addr() < ids[i].node_addr()),
        "leaf must hold the unique smallest NodeAddr"
    );

    let mut nodes = Vec::with_capacity(profiles.len());
    for (i, &profile) in profiles.iter().enumerate() {
        nodes.push(make_test_node_with_profile_and_identity(profile, ids[i].clone()).await);
    }
    for &(i, j) in edges {
        initiate_handshake(&mut nodes, i, j).await;
    }
    let total = drain_all_packets(&mut nodes, false).await;
    assert!(total > 0, "Should have processed at least some packets");
    repair_missing_edge_handshakes(&mut nodes, edges, false).await;
    nodes
}

/// Like `run_tree_test` but with per-node transport MTUs.
///
/// `mtus` must have one entry per node. Used for heterogeneous-MTU tests
/// where different hops have different link-layer capacities.
pub(super) async fn run_tree_test_with_mtus(
    mtus: &[u16],
    edges: &[(usize, usize)],
) -> Vec<TestNode> {
    let mut nodes = Vec::new();
    for &mtu in mtus {
        nodes.push(make_test_node_with_mtu(mtu).await);
    }

    converge_nodes(nodes, edges).await
}

/// Like `run_tree_test` but with a per-node `Config`.
///
/// `configs` must have one entry per node. Used by tests that need a
/// non-default setting on a node in a routable mesh, which cannot be produced
/// any other way because node config is immutable after construction.
pub(super) async fn run_tree_test_with_configs(
    configs: Vec<Config>,
    edges: &[(usize, usize)],
) -> Vec<TestNode> {
    let mut nodes = Vec::new();
    for config in configs {
        nodes.push(make_test_node_with_config(config, 1280).await);
    }

    converge_nodes(nodes, edges).await
}

/// Like `run_tree_test_with_configs` but with a caller-chosen identity per
/// node.
///
/// Used by tests whose outcome depends on a property of a node's key, such as
/// its parity, which a freshly generated identity leaves to chance.
pub(super) async fn pinned_tree(
    nodes: Vec<(Config, Identity)>,
    edges: &[(usize, usize)],
) -> Vec<TestNode> {
    let mut built = Vec::new();
    for (config, identity) in nodes {
        built.push(make_test_node_inner_with_identity(config, 1280, Some(identity)).await);
    }

    converge_nodes(built, edges).await
}

/// Like `run_tree_test_with_configs` but with a caller-chosen transport MTU
/// per node as well.
///
/// Used by tests that need a non-default setting on a node in a chain whose
/// links differ in MTU.
pub(super) async fn sized_tree(
    nodes: Vec<(Config, u16)>,
    edges: &[(usize, usize)],
) -> Vec<TestNode> {
    let mut built = Vec::new();
    for (config, mtu) in nodes {
        built.push(make_test_node_with_config(config, mtu).await);
    }

    converge_nodes(built, edges).await
}

/// Drive the given nodes to convergence over `edges` and assert every edge
/// established a bidirectional peer.
pub(super) async fn converge_nodes(
    mut nodes: Vec<TestNode>,
    edges: &[(usize, usize)],
) -> Vec<TestNode> {
    for &(i, j) in edges {
        initiate_handshake(&mut nodes, i, j).await;
    }

    let total = drain_all_packets(&mut nodes, false).await;
    assert!(total > 0, "Should have processed at least some packets");
    let _ = repair_missing_edge_handshakes(&mut nodes, edges, false).await;

    for &(i, j) in edges {
        let j_addr = *nodes[j].node.node_addr();
        let i_addr = *nodes[i].node.node_addr();
        assert!(
            nodes[i].node.get_peer(&j_addr).is_some(),
            "Node {} should have peer {} (node {})",
            i,
            j_addr,
            j
        );
        assert!(
            nodes[j].node.get_peer(&i_addr).is_some(),
            "Node {} should have peer {} (node {})",
            j,
            i_addr,
            i
        );
    }

    nodes
}

/// Populate every node's coordinate cache with every other node's coords.
///
/// Routing between non-adjacent nodes needs cached destination coordinates on
/// both the bloom-filter and greedy-tree paths, so tests that skip discovery
/// seed them here.
pub(super) fn populate_all_coord_caches(nodes: &mut [TestNode]) {
    let now = Node::route_now();

    // Collect all coords first to avoid borrow conflicts
    let all_coords: Vec<(NodeAddr, crate::proto::stp::TreeCoordinate)> = nodes
        .iter()
        .map(|tn| {
            (
                *tn.node.node_addr(),
                tn.node.tree_state().my_coords().clone(),
            )
        })
        .collect();

    for tn in nodes.iter_mut() {
        for (addr, coords) in &all_coords {
            if addr != tn.node.node_addr() {
                let _ = tn.node.coord_cache_mut().insert(*addr, coords.clone(), now);
            }
        }
    }
}

/// Clean up transports for all test nodes.
pub(super) async fn cleanup_nodes(nodes: &mut [TestNode]) {
    for tn in nodes.iter_mut() {
        for (_, t) in tn.node.runtime.transports.iter_mut() {
            t.stop().await.ok();
        }
    }
}

// ===== Topology Variant Tests =====

/// Ring topology: 5 nodes in a cycle.
#[tokio::test]
async fn test_spanning_tree_ring() {
    let edges: Vec<(usize, usize)> = vec![(0, 1), (1, 2), (2, 3), (3, 4), (4, 0)];
    let mut nodes = run_tree_test(5, &edges, false).await;
    verify_tree_convergence(&nodes);
    cleanup_nodes(&mut nodes).await;
}

/// Star topology: node 0 connected to all others.
#[tokio::test]
async fn test_spanning_tree_star() {
    let edges: Vec<(usize, usize)> = vec![(0, 1), (0, 2), (0, 3), (0, 4)];
    let mut nodes = run_tree_test(5, &edges, false).await;
    verify_tree_convergence(&nodes);
    cleanup_nodes(&mut nodes).await;
}

/// Linear chain: 0-1-2-3-4.
#[tokio::test]
async fn test_spanning_tree_chain() {
    let edges: Vec<(usize, usize)> = vec![(0, 1), (1, 2), (2, 3), (3, 4)];
    let mut nodes = run_tree_test(5, &edges, false).await;
    verify_tree_convergence(&nodes);
    cleanup_nodes(&mut nodes).await;
}

/// Two disconnected components: nodes 0-2 and nodes 3-5.
#[tokio::test]
async fn test_spanning_tree_disconnected() {
    let edges: Vec<(usize, usize)> = vec![
        (0, 1),
        (1, 2), // component 1
        (3, 4),
        (4, 5), // component 2
    ];
    let mut nodes = run_tree_test(6, &edges, false).await;
    verify_tree_convergence_components(&nodes, &[vec![0, 1, 2], vec![3, 4, 5]]);
    cleanup_nodes(&mut nodes).await;
}

/// Tests that a node ignores a signed TreeAnnounce whose advertised root is not the smallest node_addr in the ancestry.
#[tokio::test]
async fn test_rejects_tree_announce_with_inconsistent_root() {
    // Start from a healthy 2-node tree so node B already has a normal, trusted
    // view of node A's coordinates.
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;

    let a_addr = *nodes[0].node.node_addr();
    let current_root = *nodes[1].node.tree_state().root();
    let current_depth = nodes[1].node.tree_state().my_coords().depth();
    let peer_coords_before = nodes[1]
        .node
        .get_peer(&a_addr)
        .unwrap()
        .coords()
        .unwrap()
        .clone();
    let accepted_before = nodes[1].node.metrics().tree.accepted.get();

    // Use two fixed synthetic ancestors so the forged path is explicit:
    // - fake_parent = 00000000000000000000000000000000
    // - fake_root   = 00000000000000000000000000000001
    //
    // The forged ancestry is therefore:
    //   [A, 000...000, 000...001]
    //
    // That makes 000...001 the advertised root because it is the final entry,
    // even though 000...000 is smaller and appears earlier in the path.
    let fake_parent = NodeAddr::from_bytes([0u8; 16]);
    let mut fake_root_bytes = [0u8; 16];
    fake_root_bytes[15] = 1;
    let fake_root = NodeAddr::from_bytes(fake_root_bytes);

    // Sign a fresh declaration from A. The 99/12345 values are just a newer
    // sequence/timestamp so the announce would be acceptable on freshness
    // grounds if its ancestry semantics were valid.
    let mut declaration = ParentDeclaration::new(a_addr, fake_parent, 99, 12345);
    sign_declaration(&mut declaration, nodes[0].node.identity()).unwrap();

    let announce = TreeAnnounce::new(
        declaration,
        TreeCoordinate::new(vec![
            CoordEntry::new(a_addr, 99, 12345),
            CoordEntry::new(fake_parent, 98, 12344),
            CoordEntry::new(fake_root, 97, 12343),
        ])
        .unwrap(),
    );
    let encoded = announce.encode().unwrap();

    nodes[1]
        .node
        .handle_tree_announce(&a_addr, &encoded[1..])
        .await;

    // B should reject the malformed ancestry before mutating either its local
    // tree state or its cached view of peer A.
    assert_eq!(*nodes[1].node.tree_state().root(), current_root);
    assert_eq!(
        nodes[1].node.tree_state().my_coords().depth(),
        current_depth
    );
    assert_eq!(nodes[1].node.metrics().tree.accepted.get(), accepted_before);
    assert_eq!(
        nodes[1].node.get_peer(&a_addr).unwrap().coords().unwrap(),
        &peer_coords_before
    );

    cleanup_nodes(&mut nodes).await;
}

/// A peer whose TreeAnnounce advertises a root worse (higher NodeAddr) than
/// ours must be answered with our own current TreeAnnounce, so a node that has
/// fallen back to self-root (e.g. because its parent's attaching announce was
/// lost) can re-attach without waiting for the parent's slow periodic
/// re-broadcast.
///
/// This reproduces, at the unit level, the single-uplink-leaf convergence
/// wedge: a node with exactly one peer has its periodic parent re-evaluation
/// disabled, so if it misses its parent's attaching announce it is stranded as
/// a self-root until the parent's next periodic re-broadcast. The receive-path
/// re-push makes recovery event-driven: the stranded node's self-root announce
/// provokes its better-rooted parent to echo its real position straight back.
#[tokio::test]
async fn test_tree_announce_repushed_on_root_disagreement() {
    // Converge a 2-node tree: one node is root, the other its child.
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;

    // Identify which index is the root (smallest NodeAddr) and which is the
    // attached child — the topology is address-order dependent.
    let root_idx = if nodes[0].node.tree_state().is_root() {
        0
    } else {
        1
    };
    let child_idx = 1 - root_idx;

    let root_addr = *nodes[root_idx].node.node_addr();
    let child_addr = *nodes[child_idx].node.node_addr();

    // Sanity: before the disturbance the child is attached to the root.
    assert_eq!(
        nodes[child_idx].node.tree_state().root(),
        &root_addr,
        "child should start attached to the root"
    );
    assert!(
        !nodes[child_idx].node.tree_state().is_root(),
        "child should not start as its own root"
    );

    // Simulate the lost attaching announce: force the child back to self-root
    // AND drop its cached view of the root's tree position, as it would be if
    // it had never processed the root's attaching announce. The child's
    // advertised root is now itself, disagreeing with the root's view, and its
    // own periodic re-evaluation cannot recover it (single peer).
    nodes[child_idx].node.tree_state_mut().become_root(1000);
    nodes[child_idx]
        .node
        .tree_state_mut()
        .remove_peer(&root_addr);
    {
        let identity = nodes[child_idx].node.identity().clone();
        let decl_mut = nodes[child_idx].node.tree_state_mut().my_declaration_mut();
        sign_declaration(decl_mut, &identity).unwrap();
    }
    assert!(nodes[child_idx].node.tree_state().is_root());

    // Drain any packets the disturbance may have queued so the counters below
    // isolate the re-push.
    let _ = drain_all_packets(&mut nodes, false).await;

    // The stranded child announces its (self-root) position to its only peer,
    // the root. The root's advertised root differs from the child's, so the
    // root must re-push its current announce back.
    let root_sent_before = nodes[root_idx].node.metrics().tree.sent.get();
    nodes[child_idx]
        .node
        .send_tree_announce_to_peer(&root_addr)
        .await
        .unwrap();

    // Deliver the child's announce to the root and let the resulting re-push
    // (and the child's processing of it) settle.
    let _ = drain_all_packets(&mut nodes, false).await;

    // The root emitted at least one TreeAnnounce in response to the child's
    // root-disagreeing announce (the receive-path re-push).
    let root_sent_after = nodes[root_idx].node.metrics().tree.sent.get();
    assert!(
        root_sent_after > root_sent_before,
        "root should re-push its TreeAnnounce when a peer advertises a worse root \
         (sent before={}, after={})",
        root_sent_before,
        root_sent_after
    );

    // End state: the child has re-attached to the root rather than remaining a
    // stranded self-root.
    assert!(
        !nodes[child_idx].node.tree_state().is_root(),
        "child should have re-attached, not remained a self-root"
    );
    assert_eq!(
        nodes[child_idx].node.tree_state().root(),
        &root_addr,
        "child should have re-converged to the root"
    );
    let _ = child_addr;

    cleanup_nodes(&mut nodes).await;
}

// ===== Direct handler characterization tests =====
//
// These drive `handle_tree_announce` directly to pin the individual
// classification and validation arms that the aggregate convergence suite
// only exercises indirectly: the four validation rejects (addr-mismatch,
// sig-fail, stale, unknown-peer) and the self-root / loop-drop /
// same-parent ancestry-update transitions. `run_tree_test(2, ..)` supplies
// two handshaked peers (so the sender's pubkey is known); the transition
// tests then force the receiver's local tree state into the precise shape
// each arm requires — the same `tree_state_mut()` seam
// `test_tree_announce_repushed_on_root_disagreement` uses above.
//
// `make_node_addr(0)` is the all-zero address, strictly smaller than every
// randomly-generated real node address, so it is used as a synthetic global
// root that keeps forced ancestries valid (advertised root = path minimum).

/// A TreeAnnounce whose declared `node_addr` does not match the sending peer
/// must be rejected (addr-mismatch) before any state mutation. The addr-match
/// gate precedes signature verification, so a harvested-but-unrelated
/// signature is enough to reach it.
#[tokio::test]
async fn test_tree_announce_rejects_addr_mismatch() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let a_addr = *nodes[0].node.node_addr();

    let sig = nodes[0].node.identity().sign(&[0u8; 48]).to_byte_array();
    let bogus = make_node_addr(200);
    let declaration = ParentDeclaration::with_signature(bogus, bogus, 5, 2000, sig);
    let announce = TreeAnnounce::new(
        declaration,
        TreeCoordinate::from_addrs(vec![bogus]).unwrap(),
    );
    let encoded = announce.encode().unwrap();

    let mismatch_before = nodes[1].node.metrics().tree.addr_mismatch.get();
    let accepted_before = nodes[1].node.metrics().tree.accepted.get();
    let root_before = *nodes[1].node.tree_state().root();

    // Sender is the known peer a_addr, but the declaration claims `bogus`.
    nodes[1]
        .node
        .handle_tree_announce(&a_addr, &encoded[1..])
        .await;

    assert_eq!(
        nodes[1].node.metrics().tree.addr_mismatch.get(),
        mismatch_before + 1
    );
    assert_eq!(nodes[1].node.metrics().tree.accepted.get(), accepted_before);
    assert_eq!(*nodes[1].node.tree_state().root(), root_before);

    cleanup_nodes(&mut nodes).await;
}

/// A TreeAnnounce whose declared node_addr matches the sender but whose
/// signature does not verify under the sender's pubkey must be rejected
/// (sig-fail) without mutating tree state.
#[tokio::test]
async fn test_tree_announce_rejects_bad_signature() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let a_addr = *nodes[0].node.node_addr();

    // A valid A-signature, but over a *different* declaration, so verifying it
    // against the forged declaration's signing bytes fails.
    let mut signed_other = ParentDeclaration::new(a_addr, a_addr, 99, 88);
    sign_declaration(&mut signed_other, nodes[0].node.identity()).unwrap();
    let sig = *signed_other.signature().unwrap();
    let forged = ParentDeclaration::with_signature(a_addr, a_addr, 5, 2000, sig);
    let announce = TreeAnnounce::new(forged, TreeCoordinate::from_addrs(vec![a_addr]).unwrap());
    let encoded = announce.encode().unwrap();

    let sig_failed_before = nodes[1].node.metrics().tree.sig_failed.get();
    let accepted_before = nodes[1].node.metrics().tree.accepted.get();

    nodes[1]
        .node
        .handle_tree_announce(&a_addr, &encoded[1..])
        .await;

    assert_eq!(
        nodes[1].node.metrics().tree.sig_failed.get(),
        sig_failed_before + 1
    );
    assert_eq!(nodes[1].node.metrics().tree.accepted.get(), accepted_before);

    cleanup_nodes(&mut nodes).await;
}

/// Replaying a peer's already-known declaration verbatim (same sequence) is
/// not fresher, so `update_peer` reports no change and the announce is counted
/// stale and ignored rather than accepted.
#[tokio::test]
async fn test_tree_announce_stale_ignored() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let a_addr = *nodes[0].node.node_addr();

    let stored_decl = nodes[1]
        .node
        .tree_state()
        .peer_declaration(&a_addr)
        .expect("node 1 should hold A's declaration after convergence")
        .clone();
    let stored_coords = nodes[1]
        .node
        .tree_state()
        .peer_coords(&a_addr)
        .expect("node 1 should hold A's coordinates after convergence")
        .clone();
    let announce = TreeAnnounce::new(stored_decl, stored_coords);
    let encoded = announce.encode().unwrap();

    let stale_before = nodes[1].node.metrics().tree.stale.get();
    let accepted_before = nodes[1].node.metrics().tree.accepted.get();

    nodes[1]
        .node
        .handle_tree_announce(&a_addr, &encoded[1..])
        .await;

    assert_eq!(nodes[1].node.metrics().tree.stale.get(), stale_before + 1);
    assert_eq!(nodes[1].node.metrics().tree.accepted.get(), accepted_before);

    cleanup_nodes(&mut nodes).await;
}

/// A TreeAnnounce from a node that is not a known peer must be rejected
/// (unknown-peer) at the pubkey-lookup gate.
#[tokio::test]
async fn test_tree_announce_rejects_unknown_peer() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;

    let unknown = make_node_addr(201);
    let sig = nodes[0].node.identity().sign(&[0u8; 48]).to_byte_array();
    let declaration = ParentDeclaration::with_signature(unknown, unknown, 1, 1000, sig);
    let announce = TreeAnnounce::new(
        declaration,
        TreeCoordinate::from_addrs(vec![unknown]).unwrap(),
    );
    let encoded = announce.encode().unwrap();

    let unknown_before = nodes[1].node.metrics().tree.unknown_peer.get();

    nodes[1]
        .node
        .handle_tree_announce(&unknown, &encoded[1..])
        .await;

    assert_eq!(
        nodes[1].node.metrics().tree.unknown_peer.get(),
        unknown_before + 1
    );

    cleanup_nodes(&mut nodes).await;
}

/// A non-root node whose only visible root is larger than its own address must
/// self-promote to root. P (the smaller-addr node) is forced into a child of
/// its larger peer L rooted at a synthetic smaller root; when L then announces
/// itself as its own (larger) root, P's smallest visible root becomes L, so P
/// promotes itself.
#[tokio::test]
async fn test_tree_announce_self_root_promotion() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;

    // P must be the smaller-addr node (the one that should win root); L larger.
    let (p_idx, l_idx) = if nodes[0].node.node_addr() < nodes[1].node.node_addr() {
        (0, 1)
    } else {
        (1, 0)
    };
    let p_addr = *nodes[p_idx].node.node_addr();
    let l_addr = *nodes[l_idx].node.node_addr();
    let fake_root = make_node_addr(0);

    // Force P into a non-root child of L rooted at fake_root: coords
    // [P, L, fake_root]. P > fake_root, so recompute keeps it attached.
    {
        let ts = nodes[p_idx].node.tree_state_mut();
        ts.remove_peer(&l_addr);
        ts.update_peer(
            ParentDeclaration::new(l_addr, fake_root, 1, 1000),
            TreeCoordinate::from_addrs(vec![l_addr, fake_root]).unwrap(),
        );
        ts.set_parent(l_addr, 1, 1000, 1000);
        ts.recompute_coords();
    }
    {
        let identity = nodes[p_idx].node.identity().clone();
        let decl_mut = nodes[p_idx].node.tree_state_mut().my_declaration_mut();
        sign_declaration(decl_mut, &identity).unwrap();
    }
    assert!(!nodes[p_idx].node.tree_state().is_root());
    assert_eq!(*nodes[p_idx].node.tree_state().root(), fake_root);

    // L announces a fresh self-root (root = L > P).
    let mut decl = ParentDeclaration::self_root(l_addr, 5, 2000);
    sign_declaration(&mut decl, nodes[l_idx].node.identity()).unwrap();
    let announce = TreeAnnounce::new(decl, TreeCoordinate::from_addrs(vec![l_addr]).unwrap());
    let encoded = announce.encode().unwrap();

    let switched_before = nodes[p_idx].node.metrics().tree.parent_switches.get();
    nodes[p_idx]
        .node
        .handle_tree_announce(&l_addr, &encoded[1..])
        .await;

    assert!(
        nodes[p_idx].node.tree_state().is_root(),
        "P should self-promote to root when its only visible root is larger"
    );
    assert_eq!(*nodes[p_idx].node.tree_state().root(), p_addr);
    assert_eq!(
        nodes[p_idx].node.metrics().tree.parent_switches.get(),
        switched_before + 1
    );

    cleanup_nodes(&mut nodes).await;
}

/// When our current parent's freshly announced ancestry comes to contain us, a
/// loop has formed and the parent must be dropped. P is forced into a child of
/// Q rooted at a synthetic root; Q then announces an ancestry [Q, P, root] that
/// runs back through P, so P detects the loop and (having no alternative) falls
/// back to self-root.
#[tokio::test]
async fn test_tree_announce_loop_detection_drops_parent() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;

    let (p_idx, q_idx) = (0, 1);
    let p_addr = *nodes[p_idx].node.node_addr();
    let q_addr = *nodes[q_idx].node.node_addr();
    let root = make_node_addr(0);

    // Force P into a child of Q rooted at `root`: coords [P, Q, root].
    {
        let ts = nodes[p_idx].node.tree_state_mut();
        ts.remove_peer(&q_addr);
        ts.update_peer(
            ParentDeclaration::new(q_addr, root, 1, 1000),
            TreeCoordinate::from_addrs(vec![q_addr, root]).unwrap(),
        );
        ts.set_parent(q_addr, 1, 1000, 1000);
        ts.recompute_coords();
    }
    {
        let identity = nodes[p_idx].node.identity().clone();
        let decl_mut = nodes[p_idx].node.tree_state_mut().my_declaration_mut();
        sign_declaration(decl_mut, &identity).unwrap();
    }
    assert!(!nodes[p_idx].node.tree_state().is_root());
    assert_eq!(
        nodes[p_idx].node.tree_state().my_declaration().parent_id(),
        &q_addr
    );

    // Q announces an ancestry that now runs through P (declaring P as its own
    // parent): [Q, P, root]. Adopting it would form a loop.
    let mut decl = ParentDeclaration::new(q_addr, p_addr, 5, 2000);
    sign_declaration(&mut decl, nodes[q_idx].node.identity()).unwrap();
    let announce = TreeAnnounce::new(
        decl,
        TreeCoordinate::from_addrs(vec![q_addr, p_addr, root]).unwrap(),
    );
    let encoded = announce.encode().unwrap();

    let loop_before = nodes[p_idx].node.metrics().tree.loop_detected.get();
    nodes[p_idx]
        .node
        .handle_tree_announce(&q_addr, &encoded[1..])
        .await;

    assert_eq!(
        nodes[p_idx].node.metrics().tree.loop_detected.get(),
        loop_before + 1
    );
    // No alternative parent remains, so P falls back to self-root.
    assert!(nodes[p_idx].node.tree_state().is_root());
    assert_eq!(*nodes[p_idx].node.tree_state().root(), p_addr);

    cleanup_nodes(&mut nodes).await;
}

/// When our parent keeps the same root and depth but swaps a mid-chain
/// ancestor, we keep the parent yet must recompute our coordinates and
/// re-announce (the `old_addrs != new_addrs` gate). P is forced into
/// [P, Q, mid, root]; Q re-announces [Q, new_mid, root], leaving root and depth
/// unchanged while replacing the interior ancestor.
#[tokio::test]
async fn test_tree_announce_same_parent_ancestry_update() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;

    let (p_idx, q_idx) = (0, 1);
    let q_addr = *nodes[q_idx].node.node_addr();
    let root = make_node_addr(0);
    let mid = make_node_addr(1);
    let new_mid = make_node_addr(2);

    // Force P into a child of Q rooted at `root` via `mid`: [P, Q, mid, root].
    {
        let ts = nodes[p_idx].node.tree_state_mut();
        ts.remove_peer(&q_addr);
        ts.update_peer(
            ParentDeclaration::new(q_addr, mid, 1, 1000),
            TreeCoordinate::from_addrs(vec![q_addr, mid, root]).unwrap(),
        );
        ts.set_parent(q_addr, 1, 1000, 1000);
        ts.recompute_coords();
    }
    {
        let identity = nodes[p_idx].node.identity().clone();
        let decl_mut = nodes[p_idx].node.tree_state_mut().my_declaration_mut();
        sign_declaration(decl_mut, &identity).unwrap();
    }
    let depth_before = nodes[p_idx].node.tree_state().my_coords().depth();
    assert_eq!(
        nodes[p_idx].node.tree_state().my_declaration().parent_id(),
        &q_addr
    );

    // Q keeps root and depth but swaps its mid-chain ancestor mid -> new_mid.
    let mut decl = ParentDeclaration::new(q_addr, new_mid, 5, 2000);
    sign_declaration(&mut decl, nodes[q_idx].node.identity()).unwrap();
    let announce = TreeAnnounce::new(
        decl,
        TreeCoordinate::from_addrs(vec![q_addr, new_mid, root]).unwrap(),
    );
    let encoded = announce.encode().unwrap();

    let ancestry_before = nodes[p_idx].node.metrics().tree.ancestry_changed.get();
    nodes[p_idx]
        .node
        .handle_tree_announce(&q_addr, &encoded[1..])
        .await;

    assert_eq!(
        nodes[p_idx].node.metrics().tree.ancestry_changed.get(),
        ancestry_before + 1
    );
    // Same parent, same depth, but the recomputed path now runs through new_mid.
    assert_eq!(
        nodes[p_idx].node.tree_state().my_declaration().parent_id(),
        &q_addr
    );
    assert_eq!(
        nodes[p_idx].node.tree_state().my_coords().depth(),
        depth_before
    );
    let path: Vec<NodeAddr> = nodes[p_idx]
        .node
        .tree_state()
        .my_coords()
        .node_addrs()
        .copied()
        .collect();
    assert!(
        path.contains(&new_mid),
        "recomputed path should include the swapped-in ancestor"
    );
    assert!(
        !path.contains(&mid),
        "old mid-chain ancestor should be gone from the recomputed path"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Put the node at `x` under its peer `p`, both rooted at the synthetic `root`
/// (a smaller address than any real node): X's coordinates become
/// `[X, P, root]`. The parent switch is stamped at the node's own monotonic
/// clock, so the hold-down it arms is active for the rest of the test.
fn place_under(nodes: &mut [TestNode], x: usize, p: usize, root: NodeAddr) {
    let p_addr = *nodes[p].node.node_addr();
    {
        let ts = nodes[x].node.tree_state_mut();
        ts.remove_peer(&p_addr);
        ts.update_peer(
            ParentDeclaration::new(p_addr, root, 1, 1000),
            TreeCoordinate::from_addrs(vec![p_addr, root]).unwrap(),
        );
        ts.set_parent(p_addr, 1, 1000, crate::time::mono_ms());
        ts.recompute_coords();
    }
    let identity = nodes[x].node.identity().clone();
    sign_declaration(
        nodes[x].node.tree_state_mut().my_declaration_mut(),
        &identity,
    )
    .unwrap();
    assert!(!nodes[x].node.tree_state().is_root());
    assert_eq!(
        nodes[x].node.tree_state().my_declaration().parent_id(),
        &p_addr
    );
}

/// Deliver to the node at `to` a TreeAnnounce signed by the node at `from`,
/// declaring `parent` at sequence `seq` with ancestry `path`.
async fn deliver_announce(
    nodes: &mut [TestNode],
    from: usize,
    to: usize,
    parent: NodeAddr,
    path: Vec<NodeAddr>,
    seq: u64,
) {
    let from_addr = *nodes[from].node.node_addr();
    let mut decl = ParentDeclaration::new(from_addr, parent, seq, 2000);
    sign_declaration(&mut decl, nodes[from].node.identity()).unwrap();
    let announce = TreeAnnounce::new(decl, TreeCoordinate::from_addrs(path).unwrap());
    let encoded = announce.encode().unwrap();
    nodes[to]
        .node
        .handle_tree_announce(&from_addr, &encoded[1..])
        .await;
}

/// Build X (Full) with a Full peer P and a NonRouting peer N, put X under P at
/// a synthetic root, and have N announce a loop-free path `[N, root]` to that
/// same root. Returns the nodes, indexed X = 0, P = 1, N = 2, and the root.
async fn x_under_p_with_non_routing_n() -> (Vec<TestNode>, NodeAddr) {
    use crate::proto::fmp::NodeProfile;
    let mut nodes = run_tree_test_with_profiles(
        &[
            NodeProfile::Full,
            NodeProfile::Full,
            NodeProfile::NonRouting,
        ],
        &[(0, 1), (0, 2)],
        false,
    )
    .await;
    let root = make_node_addr(0);
    let n_addr = *nodes[2].node.node_addr();
    place_under(&mut nodes, 0, 1, root);
    deliver_announce(&mut nodes, 2, 0, root, vec![n_addr, root], 1000).await;

    let x = &nodes[0].node;
    let stored: Option<Vec<NodeAddr>> = x
        .tree_state()
        .peer_coords(&n_addr)
        .map(|c| c.node_addrs().copied().collect());
    assert_eq!(
        stored,
        Some(vec![n_addr, root]),
        "precondition: X stores the non-routing peer's announced ancestry"
    );
    assert!(
        x.non_full_peers().contains(&n_addr),
        "precondition: X counts N as a non-transit peer"
    );
    assert_eq!(
        x.tree_state().my_declaration().parent_id(),
        nodes[1].node.node_addr(),
        "precondition: N's announce leaves X under P"
    );
    (nodes, root)
}

/// A NonRouting peer announces, so its ancestry sits in the tree state beside
/// the Full peers'. When the parent goes away, recovery must apply the same
/// skip set the announce path does and leave the non-routing peer out, rather
/// than adopt it as a parent that cannot forward transit.
#[tokio::test]
async fn a_node_whose_parent_is_removed_does_not_adopt_a_non_routing_peer_as_parent() {
    let (mut nodes, _root) = x_under_p_with_non_routing_n().await;
    let p_addr = *nodes[1].node.node_addr();
    let n_addr = *nodes[2].node.node_addr();

    assert!(
        nodes[0].node.remove_active_peer(&p_addr).is_some(),
        "precondition: P was an active peer of X"
    );

    assert_ne!(
        nodes[0].node.tree_state().my_declaration().parent_id(),
        &n_addr,
        "defect: X adopted the non-routing peer N as parent after losing P"
    );

    cleanup_nodes(&mut nodes).await;
}

/// The parent's announce runs back through this node, so the node drops it.
/// The only other path to the root is through a NonRouting peer, which the
/// announce path skips; the recovery that follows must skip it too.
#[tokio::test]
async fn a_loop_drop_does_not_adopt_a_non_routing_peer_as_parent() {
    let (mut nodes, root) = x_under_p_with_non_routing_n().await;
    let x_addr = *nodes[0].node.node_addr();
    let p_addr = *nodes[1].node.node_addr();
    let n_addr = *nodes[2].node.node_addr();

    let loop_before = nodes[0].node.metrics().tree.loop_detected.get();
    deliver_announce(&mut nodes, 1, 0, x_addr, vec![p_addr, x_addr, root], 1000).await;
    assert_eq!(
        nodes[0].node.metrics().tree.loop_detected.get(),
        loop_before + 1,
        "precondition: P's announce took the loop-drop arm"
    );

    assert_ne!(
        nodes[0].node.tree_state().my_declaration().parent_id(),
        &n_addr,
        "defect: X adopted the non-routing peer N as parent after a loop drop"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A loop drop that leaves no loop-free candidate makes the node its own root,
/// which changes its tree peers and so its outgoing filters: every remaining
/// peer must be marked for a filter update, as the switch and self-root paths
/// do. P is forced under Q at a synthetic root, and R's stored path runs
/// through P, so R is no candidate. Q then announces an ancestry through P.
#[tokio::test]
async fn a_loop_drop_to_self_root_marks_every_remaining_peer_for_a_filter_update() {
    let mut nodes = run_tree_test(3, &[(0, 1), (0, 2)], false).await;

    let (p_idx, q_idx, r_idx) = (0, 1, 2);
    let p_addr = *nodes[p_idx].node.node_addr();
    let q_addr = *nodes[q_idx].node.node_addr();
    let r_addr = *nodes[r_idx].node.node_addr();
    let root = make_node_addr(0);

    // Force P into a child of Q rooted at `root`: coords [P, Q, root], with R
    // a child of P: [R, P, Q, root].
    {
        let ts = nodes[p_idx].node.tree_state_mut();
        ts.remove_peer(&q_addr);
        ts.remove_peer(&r_addr);
        ts.update_peer(
            ParentDeclaration::new(q_addr, root, 1, 1000),
            TreeCoordinate::from_addrs(vec![q_addr, root]).unwrap(),
        );
        ts.update_peer(
            ParentDeclaration::new(r_addr, p_addr, 1, 1000),
            TreeCoordinate::from_addrs(vec![r_addr, p_addr, q_addr, root]).unwrap(),
        );
        ts.set_parent(q_addr, 1, 1000, 1000);
        ts.recompute_coords();
    }
    {
        let identity = nodes[p_idx].node.identity().clone();
        let decl_mut = nodes[p_idx].node.tree_state_mut().my_declaration_mut();
        sign_declaration(decl_mut, &identity).unwrap();
    }
    assert_eq!(
        nodes[p_idx].node.tree_state().my_declaration().parent_id(),
        &q_addr
    );

    // Marks left over from convergence are cleared only by the tick's send
    // pass; clear them so only a mark made by the loop drop is observed.
    nodes[p_idx].node.bloom_state_mut().clear_pending_updates();
    assert!(
        !nodes[p_idx].node.bloom_state().needs_update(&r_addr),
        "precondition: R must not be pending a filter update before the announce"
    );

    // Q announces [Q, P, root]: its ancestry now runs back through P.
    let mut decl = ParentDeclaration::new(q_addr, p_addr, 5, 2000);
    sign_declaration(&mut decl, nodes[q_idx].node.identity()).unwrap();
    let announce = TreeAnnounce::new(
        decl,
        TreeCoordinate::from_addrs(vec![q_addr, p_addr, root]).unwrap(),
    );
    let encoded = announce.encode().unwrap();

    let loop_before = nodes[p_idx].node.metrics().tree.loop_detected.get();
    nodes[p_idx]
        .node
        .handle_tree_announce(&q_addr, &encoded[1..])
        .await;

    assert_eq!(
        nodes[p_idx].node.metrics().tree.loop_detected.get(),
        loop_before + 1,
        "precondition: the announce must take the loop-drop path"
    );
    assert!(
        nodes[p_idx].node.tree_state().is_root(),
        "precondition: with no loop-free candidate P must fall back to root"
    );
    assert!(
        nodes[p_idx].node.bloom_state().needs_update(&r_addr),
        "defect: a loop drop to self-root did not mark R for a filter update"
    );

    cleanup_nodes(&mut nodes).await;
}

/// `nodes[i]`'s signed announce at sequence `seq`, with `above` the path over
/// it, as a message body without its type byte.
fn signed_announce(nodes: &[TestNode], i: usize, seq: u64, above: &[NodeAddr]) -> Vec<u8> {
    let sender = *nodes[i].node.node_addr();
    let mut decl = ParentDeclaration::new(sender, above[0], seq, 1000 + seq);
    sign_declaration(&mut decl, nodes[i].node.identity()).unwrap();
    let path = std::iter::once(sender).chain(above.iter().copied());
    let coords = TreeCoordinate::from_addrs(path.collect()).unwrap();
    TreeAnnounce::new(decl, coords).encode().unwrap()[1..].to_vec()
}

/// Deliver [`signed_announce`] of `nodes[from]` to `nodes[to]`'s handler.
async fn announce_to(nodes: &mut [TestNode], to: usize, from: usize, seq: u64, above: &[NodeAddr]) {
    let body = signed_announce(nodes, from, seq, above);
    let sender = *nodes[from].node.node_addr();
    nodes[to].node.handle_tree_announce(&sender, &body).await;
}

/// Cache at `nodes[at]` a destination under `root` by a path that avoids the
/// node, and have the filter from its peer `via` name it. Returns the
/// destination.
fn cache_via(nodes: &mut [TestNode], at: usize, via: usize, root: NodeAddr) -> NodeAddr {
    let dest = make_node_addr(77);
    let via = *nodes[via].node.node_addr();
    let coords = TreeCoordinate::from_addrs(vec![dest, make_node_addr(9), root]).unwrap();
    let node = &mut nodes[at].node;
    let _ = node
        .coord_cache_mut()
        .insert(dest, coords, Node::route_now());
    let mut filter = crate::proto::bloom::BloomFilter::new();
    filter.insert(&dest);
    node.get_peer_mut(&via)
        .unwrap()
        .update_filter(filter, 1000, 50_000);
    dest
}

/// V's parent P moves to the smallest root and then announces a path to it
/// that runs through V. V must drop P and go back to Q, which offers a path
/// to a larger root, rather than stand as its own root for as long as P's
/// path names the smaller one.
#[tokio::test]
async fn a_parent_looping_on_a_smaller_root_sends_the_node_to_its_peer_on_a_larger_one() {
    let mut nodes = run_tree_test(3, &[(0, 1), (0, 2)], false).await;
    let (v, p, q) = (0, 1, 2);
    let addr: Vec<NodeAddr> = nodes.iter().map(|n| *n.node.node_addr()).collect();
    let mut one = [0u8; 16];
    one[15] = 1;
    let (small, large) = (make_node_addr(0), NodeAddr::from_bytes(one));

    announce_to(&mut nodes, v, q, 1000, &[large]).await;
    announce_to(&mut nodes, v, p, 1000, &[small]).await;
    assert_eq!(
        *nodes[v].node.tree_state().my_declaration().parent_id(),
        addr[p],
        "precondition: V moved to P on the smaller root"
    );
    announce_to(&mut nodes, v, p, 1001, &[addr[v], make_node_addr(9), small]).await;

    for round in 0..3 {
        let state = nodes[v].node.tree_state();
        assert!(
            !state.is_root(),
            "defect: round {round}: V is its own root beside Q, which offers a root"
        );
        assert_eq!(*state.my_declaration().parent_id(), addr[q]);
        assert_eq!(*state.root(), large);
        nodes[v].node.last_parent_reeval = None;
        nodes[v].node.check_tree_state().await;
    }
    cleanup_nodes(&mut nodes).await;
}

/// V moves from a smaller root to a larger one while a peer still names the
/// smaller one by a path through V, its filter naming a destination V has
/// cached there. V must not route the destination to that peer, whose only
/// path to the old root is V's, but find no next hop, so that a lookup starts.
/// The peer is the parent P, left because its path came to run through V, or Z
/// below V when P itself moved to a larger root.
#[tokio::test]
async fn a_move_to_a_larger_root_drops_the_coordinates_under_the_one_it_leaves() {
    for looping in [true, false] {
        let mut nodes = run_tree_test(4, &[(0, 1), (0, 2), (0, 3)], false).await;
        let (v, p, q, z) = (0, 1, 2, 3);
        let addr: Vec<NodeAddr> = nodes.iter().map(|n| *n.node.node_addr()).collect();
        let low = |n: u8| NodeAddr::from_bytes(std::array::from_fn(|i| (i == 15) as u8 * n));
        let (small, large, larger) = (low(0), low(1), low(2));

        announce_to(&mut nodes, v, q, 1000, &[large]).await;
        announce_to(&mut nodes, v, p, 1000, &[small]).await;
        announce_to(&mut nodes, v, z, 1000, &[addr[v], addr[p], small]).await;
        let via = if looping { p } else { z };
        let dest = cache_via(&mut nodes, v, via, small);
        assert_eq!(
            *nodes[v].node.tree_state().root(),
            small,
            "precondition: V is on the smaller root"
        );

        let above = if looping {
            vec![addr[v], make_node_addr(9), small]
        } else {
            vec![larger]
        };
        announce_to(&mut nodes, v, p, 1001, &above).await;
        assert_eq!(
            *nodes[v].node.tree_state().my_declaration().parent_id(),
            addr[q],
            "precondition: looping {looping}: V moved to Q on the larger root"
        );

        let hop = nodes[v].node.find_next_hop(&dest).map(|x| *x.node_addr());
        assert!(
            hop.is_none(),
            "defect: looping {looping}: V routes by the root it left, to the peer naming it through V"
        );
        cleanup_nodes(&mut nodes).await;
    }
}

/// V moves to a smaller root that P offers. Its old parent Q may still be on
/// the old root and reach what is there, so V keeps the coordinates cached
/// under it and goes on routing to Q until lookups replace them.
#[tokio::test]
async fn a_move_to_a_smaller_root_keeps_the_route_through_the_old_parent() {
    let mut nodes = run_tree_test(3, &[(0, 1), (0, 2)], false).await;
    let (v, p, q) = (0, 1, 2);
    let addr: Vec<NodeAddr> = nodes.iter().map(|n| *n.node.node_addr()).collect();
    let low = |n: u8| NodeAddr::from_bytes(std::array::from_fn(|i| (i == 15) as u8 * n));
    let (small, large) = (low(0), low(1));

    announce_to(&mut nodes, v, q, 1000, &[large]).await;
    let dest = cache_via(&mut nodes, v, q, large);
    assert_eq!(*nodes[v].node.tree_state().root(), large);
    announce_to(&mut nodes, v, p, 1000, &[small]).await;
    assert_eq!(
        *nodes[v].node.tree_state().root(),
        small,
        "precondition: V moved to P on the smaller root"
    );

    let hop = nodes[v].node.find_next_hop(&dest).map(|x| *x.node_addr());
    assert_eq!(
        hop,
        Some(addr[q]),
        "V dropped a route its old parent still offers"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A hub loses the root while one of its leaves is out of reach and so still
/// names that root through the hub. The hub must take the root another leaf
/// offers now, not when the silent leaf's link is declared dead.
#[tokio::test]
async fn a_hub_that_loses_the_root_joins_the_next_one_while_a_silent_child_still_names_the_lost_one()
 {
    let mut config = crate::config::Config::new();
    // The test's steps run tens of milliseconds apart.
    config.node.tree.announce_min_interval_ms = 0;
    let mut nodes = Vec::new();
    for _ in 0..4 {
        nodes.push(make_test_node_with_config(config.clone(), 1280).await);
    }
    nodes.sort_by_key(|n| *n.node.node_addr());
    let (r, next, hub, child) = (0, 1, 2, 3);
    let mut nodes = converge_nodes(nodes, &[(hub, r), (hub, next), (hub, child)]).await;
    assert!(tree_reaches(&nodes, r), "precondition: converged on R");
    let addr: Vec<NodeAddr> = nodes.iter().map(|n| *n.node.node_addr()).collect();

    let _silent = silence_link(&nodes[hub], &nodes[child]);
    nodes[hub].node.remove_active_peer(&addr[r]);
    nodes[hub].node.check_tree_state().await;
    settle_mesh(&mut nodes).await;

    let state = nodes[hub].node.tree_state();
    assert_eq!(
        state.peer_coords(&addr[child]).map(|c| *c.root_id()),
        Some(addr[r]),
        "precondition: the hub still holds the child's path to the lost root"
    );
    assert!(
        nodes[next].node.tree_state().is_root(),
        "precondition: the next-smallest node made itself root"
    );
    assert!(
        *state.root() == addr[next],
        "defect: the hub did not join the next root"
    );
    cleanup_nodes(&mut nodes).await;
}

// ===== The drain's own guards =====

/// A drain that steps the test clock waits for no packet held back on tokio
/// time, so it refuses a node whose loopback delivery is delayed rather than
/// returning with the handshake still in flight.
#[tokio::test]
#[should_panic(expected = "cannot wait for delayed loopback delivery")]
async fn a_stepped_drain_refuses_a_node_whose_loopback_delivery_is_delayed() {
    let mut nodes = vec![make_test_node().await, make_test_node().await];
    delay_loopback_delivery(&nodes[1], Some(Duration::from_millis(100)));
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    let a = *nodes[0].node.node_addr();
    let b = *nodes[1].node.node_addr();
    assert!(
        nodes[0].node.get_peer(&b).is_some() && nodes[1].node.get_peer(&a).is_some(),
        "the drain returned before the delayed handshake completed"
    );
}

/// A drain that steps the test clock waits for each node's decrypt workers
/// to handle what they were sent. The worker here handles nothing until it
/// is sent a barrier, so a drain that did not wait would return with every
/// frame it dispatched still unhandled, however fast or slow the host.
#[cfg(unix)]
#[tokio::test]
async fn a_stepped_drain_returns_only_after_the_decrypt_workers_handled_what_they_were_sent() {
    use crate::node::decrypt_worker::DecryptWorkerPool;
    let mut nodes = vec![make_test_node().await, make_test_node().await];
    nodes[1]
        .node
        .runtime
        .pools
        .set_decrypt(Some(DecryptWorkerPool::deferred()));
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    assert!(
        !nodes[1].node.decrypt_registered_sessions.is_empty(),
        "precondition: node 1 handed its session to the worker"
    );
    let mut events = nodes[1]
        .node
        .runtime
        .pools
        .take_events()
        .expect("precondition: the worker event receiver");
    let handled = std::iter::from_fn(|| events.try_recv().ok()).count();
    cleanup_nodes(&mut nodes).await;
    assert!(
        handled > 0,
        "defect: the drain returned before the decrypt worker handled any frame it was sent"
    );
}

// ===== Two nodes picking each other as parent across a silent link =====
//
// Four nodes in a ring R-X-B-Y-R, R the smallest address. After convergence
// B sits under one neighbour, C; the other neighbour is A. The link A-B then
// carries nothing while both ends still hold the other's coordinate at a
// cheap cost from before, and the links B-C and A-R have degraded. B moves
// under A, then A moves under B on B's old coordinate: each is the other's
// parent, and no announce crosses the silent link to show either the loop.

/// Set the measured cost of `node`'s link to `peer` from an SRTT sample.
fn set_link_srtt(node: &mut TestNode, peer: NodeAddr, srtt_us: i64) {
    let mmp = node
        .node
        .get_peer_mut(&peer)
        .expect("peer")
        .mmp_mut()
        .expect("mmp");
    mmp.metrics.etx = 1.0;
    mmp.metrics.srtt = Default::default();
    mmp.metrics.srtt.update(srtt_us);
}

/// Deliver whatever is in flight until the mesh goes quiet.
async fn settle_mesh(nodes: &mut [TestNode]) {
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        if process_available_packets(nodes).await == 0 {
            break;
        }
    }
}

fn parent_index(nodes: &[TestNode], i: usize) -> Option<usize> {
    let state = nodes[i].node.tree_state();
    if state.is_root() {
        return None;
    }
    let parent = *state.my_declaration().parent_id();
    nodes.iter().position(|n| *n.node.node_addr() == parent)
}

/// Whether following parents from every node reaches `root` without a cycle.
fn tree_reaches(nodes: &[TestNode], root: usize) -> bool {
    (0..nodes.len()).all(|start| {
        let mut at = start;
        for _ in 0..nodes.len() {
            if at == root {
                return true;
            }
            match parent_index(nodes, at) {
                Some(next) => at = next,
                None => return false,
            }
        }
        false
    })
}

/// The ring, its roles, and the silenced A-B link.
struct SilentRing {
    nodes: Vec<TestNode>,
    r: usize,
    a: usize,
    b: usize,
    c: usize,
    silent: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl SilentRing {
    /// Converge the ring, then silence A-B and set the costs the outage left.
    async fn new() -> Self {
        let mut config = crate::config::Config::new();
        // Hold-down cannot then mask a re-switch.
        config.node.tree.hold_down_secs = 0;
        // The test's ticks run tens of milliseconds apart; the announce rate
        // limit would hold every announce after the first for the length of
        // the test, and no heartbeat runs, so nothing would cross a restored
        // link.
        config.node.tree.announce_min_interval_ms = 0;
        let mut nodes = Vec::new();
        for _ in 0..4 {
            nodes.push(make_test_node_with_config(config.clone(), 1280).await);
        }
        let mut order: Vec<usize> = (0..4).collect();
        order.sort_by_key(|&i| *nodes[i].node.node_addr());
        let (r, x, y, b) = (order[0], order[1], order[2], order[3]);
        for (i, j) in [(r, x), (x, b), (b, y), (y, r)] {
            initiate_handshake(&mut nodes, i, j).await;
        }
        drain_all_packets(&mut nodes, false).await;
        assert!(
            tree_reaches(&nodes, r),
            "precondition: the ring converged on R"
        );
        let c = parent_index(&nodes, b).expect("B has a parent");
        let a = if c == x { y } else { x };
        let silent = silence_link(&nodes[a], &nodes[b]);
        let mut ring = Self {
            nodes,
            r,
            a,
            b,
            c,
            silent,
        };
        ring.hold_outage_costs();
        ring
    }

    fn addr(&self, i: usize) -> NodeAddr {
        *self.nodes[i].node.node_addr()
    }

    /// B-C at cost 3.0 and A-R at 5.0, degraded and still measured; A-B at
    /// about 1.0 both ways, frozen when the link went silent.
    fn hold_outage_costs(&mut self) {
        let (r, a, b, c) = (
            self.addr(self.r),
            self.addr(self.a),
            self.addr(self.b),
            self.addr(self.c),
        );
        set_link_srtt(&mut self.nodes[self.b], c, 200_000);
        set_link_srtt(&mut self.nodes[self.b], a, 1);
        set_link_srtt(&mut self.nodes[self.a], r, 400_000);
        set_link_srtt(&mut self.nodes[self.a], b, 1);
    }

    /// Run a node's tick with its periodic re-evaluation due.
    async fn tick(&mut self, i: usize) {
        self.nodes[i].node.last_parent_reeval = None;
        self.nodes[i].node.check_tree_state().await;
        settle_mesh(&mut self.nodes).await;
    }

    fn looped(&self) -> bool {
        parent_index(&self.nodes, self.a) == Some(self.b)
            && parent_index(&self.nodes, self.b) == Some(self.a)
    }

    /// B's periodic tick, then A's: the two become each other's parent.
    async fn form_loop(&mut self) {
        self.tick(self.b).await;
        assert_eq!(
            parent_index(&self.nodes, self.b),
            Some(self.a),
            "precondition: B moved under A"
        );
        self.tick(self.a).await;
        assert!(
            self.looped(),
            "precondition: A and B are each other's parent"
        );
    }

    /// Run the confirmation check on A and B as if `D` and a millisecond had
    /// passed since the switches.
    async fn pass_deadline(&mut self) {
        for i in [self.b, self.a] {
            let now = crate::time::mono_ms() + self.nodes[i].node.parent_confirm_ms() + 1;
            self.nodes[i].node.check_parent_confirmation(now).await;
            settle_mesh(&mut self.nodes).await;
        }
    }
}

#[tokio::test]
async fn two_nodes_that_pick_each_other_across_a_silent_link_stay_apart_after_the_confirmation_deadline()
 {
    let mut ring = SilentRing::new().await;
    ring.form_loop().await;
    ring.pass_deadline().await;
    assert!(
        !ring.looped(),
        "the loop stands after the confirmation deadline"
    );
    assert_eq!(parent_index(&ring.nodes, ring.a), Some(ring.r));
    assert!(
        ring.nodes[ring.a]
            .node
            .tree_state()
            .is_shunned(&ring.addr(ring.b))
    );

    for round in 0..10 {
        ring.hold_outage_costs();
        for i in [ring.a, ring.b] {
            ring.tick(i).await;
        }
        assert!(
            !ring.looped(),
            "round {round}: the loop re-formed across the silent link"
        );
        assert_eq!(
            parent_index(&ring.nodes, ring.a),
            Some(ring.r),
            "round {round}: A left R"
        );
        assert!(
            tree_reaches(&ring.nodes, ring.r),
            "round {round}: a node does not reach R"
        );
    }
    cleanup_nodes(&mut ring.nodes).await;
}

#[tokio::test]
async fn a_shunned_peer_is_taken_back_into_candidacy_once_the_link_carries_frames() {
    let mut ring = SilentRing::new().await;
    ring.form_loop().await;
    ring.pass_deadline().await;
    let (a_addr, b_addr) = (ring.addr(ring.a), ring.addr(ring.b));
    assert!(ring.nodes[ring.a].node.tree_state().is_shunned(&b_addr));

    ring.silent
        .store(false, std::sync::atomic::Ordering::Relaxed);
    for _ in 0..5 {
        for i in [ring.a, ring.b] {
            ring.tick(i).await;
        }
    }
    assert!(!ring.nodes[ring.a].node.tree_state().is_shunned(&b_addr));
    assert!(!ring.nodes[ring.b].node.tree_state().is_shunned(&a_addr));
    assert!(!ring.looped());
    assert!(
        tree_reaches(&ring.nodes, ring.r),
        "the tree did not converge on R"
    );
    // With the link back, A-B is the cheapest link either has, so the tree
    // uses it again, one way or the other.
    assert!(
        parent_index(&ring.nodes, ring.a) == Some(ring.b)
            || parent_index(&ring.nodes, ring.b) == Some(ring.a),
        "the tree no longer uses the restored link"
    );
    cleanup_nodes(&mut ring.nodes).await;
}

#[tokio::test]
async fn a_new_parent_heard_from_after_the_switch_is_kept() {
    let mut ring = SilentRing::new().await;
    ring.silent
        .store(false, std::sync::atomic::Ordering::Relaxed);
    ring.tick(ring.b).await;
    assert_eq!(
        parent_index(&ring.nodes, ring.b),
        Some(ring.a),
        "precondition: B moved under A"
    );
    // A's periodic re-broadcast is a frame from the new parent.
    ring.tick(ring.a).await;
    let now = crate::time::mono_ms() + ring.nodes[ring.b].node.parent_confirm_ms() + 1;
    ring.nodes[ring.b].node.check_parent_confirmation(now).await;
    assert_eq!(parent_index(&ring.nodes, ring.b), Some(ring.a));
    assert!(
        ring.nodes[ring.b]
            .node
            .tree_state()
            .unconfirmed_parent()
            .is_none()
    );
    cleanup_nodes(&mut ring.nodes).await;
}

#[tokio::test]
async fn a_silent_new_parent_is_kept_until_fifteen_seconds_after_the_switch_at_default_settings() {
    let mut ring = SilentRing::new().await;
    assert_eq!(ring.nodes[ring.a].node.parent_confirm_ms(), 15_000);
    ring.form_loop().await;
    let (parent, since) = ring.nodes[ring.a]
        .node
        .tree_state()
        .unconfirmed_parent()
        .expect("A's new parent is unconfirmed");
    assert_eq!(parent, ring.addr(ring.b));

    ring.nodes[ring.a]
        .node
        .check_parent_confirmation(since + 15_000 - 1)
        .await;
    settle_mesh(&mut ring.nodes).await;
    assert_eq!(
        parent_index(&ring.nodes, ring.a),
        Some(ring.b),
        "A dropped its parent before the deadline"
    );

    ring.nodes[ring.a]
        .node
        .check_parent_confirmation(since + 15_000)
        .await;
    settle_mesh(&mut ring.nodes).await;
    assert_eq!(
        parent_index(&ring.nodes, ring.a),
        Some(ring.r),
        "A kept its silent parent past the deadline"
    );
    cleanup_nodes(&mut ring.nodes).await;
}

#[tokio::test]
async fn the_tree_tick_breaks_the_silent_link_loop_once_the_deadline_has_passed_on_the_clock() {
    let mut ring = SilentRing::new().await;
    // With no heartbeat interval the deadline is the longest MMP report
    // interval alone, short enough for the test to wait out.
    for i in [ring.a, ring.b] {
        super::heartbeat::set_heartbeat_interval(&mut ring.nodes[i].node, 0);
    }
    let deadline = ring.nodes[ring.a].node.parent_confirm_ms();
    assert_eq!(deadline, crate::proto::mmp::MAX_REPORT_INTERVAL_MS);
    ring.form_loop().await;

    ring.hold_outage_costs();
    for i in [ring.b, ring.a] {
        ring.tick(i).await;
    }
    assert!(ring.looped(), "the loop broke before the deadline");

    tokio::time::sleep(Duration::from_millis(deadline + 200)).await;
    ring.hold_outage_costs();
    for i in [ring.b, ring.a] {
        ring.tick(i).await;
    }
    assert!(
        !ring.looped(),
        "the tick left the loop standing after the deadline"
    );
    assert_eq!(parent_index(&ring.nodes, ring.a), Some(ring.r));
    assert!(tree_reaches(&ring.nodes, ring.r), "a node does not reach R");
    cleanup_nodes(&mut ring.nodes).await;
}

#[tokio::test]
async fn an_announce_from_a_shunned_peer_lets_it_compete_again_before_the_next_tick() {
    let mut ring = SilentRing::new().await;
    ring.form_loop().await;
    ring.pass_deadline().await;
    let b_addr = ring.addr(ring.b);
    assert!(ring.nodes[ring.a].node.tree_state().is_shunned(&b_addr));

    ring.silent
        .store(false, std::sync::atomic::Ordering::Relaxed);
    // B's tick sends its periodic announce; A runs no tick of its own.
    ring.tick(ring.b).await;
    assert!(
        !ring.nodes[ring.a].node.tree_state().is_shunned(&b_addr),
        "B's announce did not lift A's shun on B"
    );
    cleanup_nodes(&mut ring.nodes).await;
}

/// X dropping a silent parent P, with a Leaf peer L and a Full peer Q both on
/// the root P was on, and L the cheaper of the two. X holds the smallest
/// address of the four, so it is root after the handshakes and taking P is a
/// parent change, which leaves P unconfirmed. Returns the nodes, indexed
/// X = 0, P = 1, Q = 2, L = 3.
async fn x_silent_parent_with_leaf_and_full_candidates() -> Vec<TestNode> {
    use crate::proto::fmp::NodeProfile;
    let mut ids: Vec<Identity> = (0..4).map(|_| Identity::generate()).collect();
    ids.sort_by(|a, b| a.node_addr().cmp(b.node_addr()));
    let profiles = [
        NodeProfile::Full,
        NodeProfile::Full,
        NodeProfile::Full,
        NodeProfile::Leaf,
    ];
    let mut nodes = Vec::with_capacity(4);
    for (profile, id) in profiles.into_iter().zip(ids) {
        nodes.push(make_test_node_with_profile_and_identity(profile, id).await);
    }
    for j in 1..4 {
        initiate_handshake(&mut nodes, 0, j).await;
    }
    drain_all_packets(&mut nodes, false).await;
    assert!(
        nodes[0].node.tree_state().is_root(),
        "precondition: X, the smallest node, is root"
    );

    let root = make_node_addr(0);
    let (p, q, l) = (
        *nodes[1].node.node_addr(),
        *nodes[2].node.node_addr(),
        *nodes[3].node.node_addr(),
    );
    // Every frame from P so far predates the switch below.
    tokio::time::sleep(Duration::from_millis(5)).await;
    place_under(&mut nodes, 0, 1, root);
    deliver_announce(&mut nodes, 2, 0, root, vec![q, root], 1000).await;
    deliver_announce(&mut nodes, 3, 0, root, vec![l, root], 1000).await;
    set_link_srtt(&mut nodes[0], p, 50_000);
    set_link_srtt(&mut nodes[0], q, 200_000);
    set_link_srtt(&mut nodes[0], l, 1);

    let x = &nodes[0].node;
    assert_eq!(
        x.tree_state()
            .unconfirmed_parent()
            .map(|(parent, _)| parent),
        Some(p),
        "precondition: P is X's unconfirmed parent"
    );
    for (peer, name) in [(q, "Q"), (l, "L")] {
        assert_eq!(
            x.tree_state().peer_coords(&peer).map(|c| *c.root_id()),
            Some(root),
            "precondition: X holds {name}'s announced path to the root"
        );
    }
    assert!(
        x.non_full_peers().contains(&l) && !x.non_full_peers().contains(&q),
        "precondition: X counts L, and not Q, as a non-transit peer"
    );
    nodes
}

/// The replacement for a silent parent is chosen with the skip set the
/// announce and periodic paths use. A Leaf has one upstream and forwards no
/// transit, so X must move to the Full peer Q, though the Leaf is cheaper.
#[tokio::test]
async fn a_node_dropping_a_silent_parent_does_not_take_a_leaf_peer_as_its_new_parent() {
    let mut nodes = x_silent_parent_with_leaf_and_full_candidates().await;
    let q = *nodes[2].node.node_addr();
    let l = *nodes[3].node.node_addr();

    let now = crate::time::mono_ms() + nodes[0].node.parent_confirm_ms() + 1;
    nodes[0].node.check_parent_confirmation(now).await;

    let parent = *nodes[0].node.tree_state().my_declaration().parent_id();
    assert_ne!(
        parent, l,
        "defect: X took the Leaf peer L as parent after dropping its silent parent"
    );
    assert_eq!(parent, q, "X did not move to the Full peer Q");
    cleanup_nodes(&mut nodes).await;
}

#[test]
fn ordered_ids_takes_exactly_two_draws_and_gives_the_requested_order_whichever_comes_first() {
    let mut ids: Vec<Identity> = (0..8).map(|_| Identity::generate()).collect();
    ids.sort_by(|x, y| x.node_addr().cmp(y.node_addr()));
    let lo = ids[0].clone();
    let hi = ids[ids.len() - 1].clone();
    for first_smaller in [true, false] {
        for order in [[&lo, &hi], [&hi, &lo]] {
            let mut draws = 0;
            let (first, second) = ordered_ids(first_smaller, || {
                assert!(
                    draws < 2,
                    "ordered_ids drew a third identity: it sought the order by redrawing"
                );
                draws += 1;
                order[draws - 1].clone()
            });
            assert_eq!(draws, 2, "ordered_ids drew {draws} identities, not two");
            assert_eq!(
                first.node_addr() < second.node_addr(),
                first_smaller,
                "first_smaller {first_smaller}, drawn low first: {}",
                order[0].node_addr() == lo.node_addr()
            );
        }
    }
}
