//! What one frame costs the node's loop to send, to receive and to forward:
//! user-space instructions and time per frame, printed for each case. A
//! measurement run by hand, in a release build:
//!
//! `cargo test --release -p fips-mesh --lib node::tests::link_bench -- --ignored --nocapture`
//!
//! Only the work the loop does is measured. Setting the nodes up, making the
//! frames a receive case takes in, the crypto workers' own work and the wait
//! for delivery all fall outside the marks. Every batch checks that all of
//! its frames arrived, since a batch that lost some would read as a fast one.
//!
//! The figure is the 10th percentile over the batches, which other work on
//! the host moves least. Compare runs of two builds only when both ran on
//! the same host with this file the same in each: what the compiler inlines
//! depends on the callers too, and a change here alone has moved a case by 2%.
//!
//! Environment:
//! - `FIPS_LINKBENCH_CASE`: run one case of [`CASES`] only, in this process;
//! - `FIPS_LINKBENCH_BATCHES`: batches measured per case (default 2000; the
//!   cases over UDP take a quarter of it);
//! - `FIPS_LINKBENCH_CLONES`: clones of a shared handle added to each frame
//!   ([`added_clones`]), to see what the bench can notice.

use super::paths::loopback as loopback_of;
use super::session::{build_ipv6_packet, establish_pair_session, make_test_node_udp};
use super::spanning_tree::*;
use super::*;
use crate::proto::link::LinkMessageType;
use std::fs::File;
use std::io::Read;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

/// Frames per batch.
const BATCH: usize = 256;

/// Frames sent over UDP before the receiver is let run. The two ends share a
/// thread, so what is sent meanwhile waits in the socket's receive buffer,
/// and the default one on Linux drops part of a batch of 1200-byte frames.
const UDP_PART: usize = 128;

/// The cases, in the order they run.
const CASES: [&str; 12] = [
    "send/inline",
    "send/worker",
    "originate/inline",
    "originate/worker",
    "native/worker",
    "host/inline",
    "host/worker",
    "host/refused",
    "deliver/inline",
    "recv/inline",
    "recv/worker",
    "forward",
];

/// The MTU of every transport: room for a 1200-byte body with both layers'
/// headers around it.
const MTU: u16 = 1472;

/// How long [`UDP_PART`] frames may take to arrive.
const ARRIVAL_BOUND: Duration = Duration::from_secs(5);

/// The number in the environment variable `name`, or `default` when it is
/// not set.
fn number(name: &str, default: usize) -> usize {
    std::env::var(name).map_or(default, |v| {
        v.parse()
            .unwrap_or_else(|e| panic!("{name}={v} is not a number: {e}"))
    })
}

/// Clone `handle` as many times as `FIPS_LINKBENCH_CLONES` says, by default
/// not at all. The node's two sends and its receive call this once per
/// frame in a test build, so a run can show how a clone added there reads.
pub(in crate::node) fn added_clones<T>(handle: &Arc<T>) {
    static CLONES: LazyLock<usize> = LazyLock::new(|| number("FIPS_LINKBENCH_CLONES", 0));
    for _ in 0..*CLONES {
        std::hint::black_box(Arc::clone(handle));
    }
}

/// A count of the user-space instructions the calling thread retires.
struct Counter(File);

impl Counter {
    /// Open the counter on the calling thread, counting from now.
    #[cfg(target_os = "linux")]
    fn open() -> std::io::Result<Self> {
        use std::os::fd::FromRawFd;

        /// The first published layout of the kernel's `perf_event_attr`.
        #[repr(C)]
        struct Attr {
            kind: u32,
            size: u32,
            config: u64,
            sample: [u64; 3],
            flags: u64,
            wakeup: u32,
            bp_type: u32,
            bp_addr: u64,
        }
        // Pinned: the count is refused rather than kept for part of the time
        // when the processor has no counter free. Kernel and hypervisor
        // instructions are left out.
        const PINNED: u64 = 1 << 2;
        const EXCLUDE_KERNEL: u64 = 1 << 5;
        const EXCLUDE_HV: u64 = 1 << 6;
        let attr = Attr {
            kind: 0, // PERF_TYPE_HARDWARE
            size: std::mem::size_of::<Attr>() as u32,
            config: 1, // PERF_COUNT_HW_INSTRUCTIONS
            sample: [0; 3],
            flags: PINNED | EXCLUDE_KERNEL | EXCLUDE_HV,
            wakeup: 0,
            bp_type: 0,
            bp_addr: 0,
        };
        // This thread, on any processor, in no group, with no flags.
        let (pid, cpu, group, flags) = (0, -1, -1, 0 as libc::c_ulong);
        // SAFETY: the call reads `attr`, which outlives it and states its
        // own size, and the other arguments are plain numbers.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &raw const attr,
                pid,
                cpu,
                group,
                flags,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the call above returned this descriptor, and nothing else
        // owns it.
        let counter = Self(unsafe { File::from_raw_fd(fd as i32) });
        // A pinned count the processor cannot keep reads as end of file.
        counter.count()?;
        Ok(counter)
    }

    /// There is no such counter here.
    #[cfg(not(target_os = "linux"))]
    fn open() -> std::io::Result<Self> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    /// The instructions counted so far.
    fn count(&self) -> std::io::Result<u64> {
        let mut count = [0u8; 8];
        (&self.0).read_exact(&mut count)?;
        Ok(u64::from_ne_bytes(count))
    }
}

/// What a batch cost the loop.
#[derive(Clone, Copy, Default)]
struct Cost {
    ns: u64,
    instructions: u64,
}

/// Where a measured stretch began.
struct Mark {
    at: Instant,
    count: u64,
}

/// Measures stretches of the loop's work on this thread.
struct Meter(Option<Counter>);

impl Meter {
    /// A meter for the calling thread, which says so when it can only time.
    fn new() -> Self {
        Self(
            Counter::open()
                .inspect_err(|e| println!("LINKBENCH no instruction counter: {e}"))
                .ok(),
        )
    }

    /// The instructions counted so far, 0 without a counter.
    fn count(&self) -> u64 {
        self.0
            .as_ref()
            .map_or(0, |c| c.count().expect("the instruction counter reads"))
    }

    /// Begin a stretch.
    fn begin(&self) -> Mark {
        let count = self.count();
        let at = Instant::now();
        Mark { at, count }
    }

    /// End the stretch begun at `mark` and add it to `cost`.
    fn end(&self, mark: Mark, cost: &mut Cost) {
        cost.ns += mark.at.elapsed().as_nanos() as u64;
        cost.instructions += self.count() - mark.count;
    }

    /// Print the 10th percentile of `costs`, per frame.
    fn report(&self, case: &str, size: usize, costs: &[Cost]) {
        let tenth = |of: fn(&Cost) -> u64| {
            let mut all: Vec<u64> = costs.iter().map(of).collect();
            all.sort_unstable();
            all[(all.len() - 1) / 10] as f64 / BATCH as f64
        };
        let instructions = match self.0 {
            Some(_) => format!("{:.1}", tenth(|c| c.instructions)),
            None => "none".to_string(),
        };
        println!(
            "LINKBENCH case={case} size={size} batches={} clones={} instructions={instructions} ns={:.1}",
            costs.len(),
            number("FIPS_LINKBENCH_CLONES", 0),
            tenth(|c| c.ns),
        );
    }
}

/// A link message of `size` bytes that the receiver accounts for and hands
/// to no handler, so only the link layer's work is seen.
fn message(size: usize) -> Vec<u8> {
    let mut message = vec![0xa5; size];
    message[0] = LinkMessageType::Heartbeat.to_byte();
    message
}

/// `N` loopback nodes, the same identities each time. Which node comes first
/// in the tree and what the addresses are changes the forwarding node's work
/// by more than a clone does.
async fn loopback<const N: usize>() -> Vec<TestNode> {
    let mut nodes = Vec::with_capacity(N);
    for secret in (1u8..).take(N) {
        let identity = Identity::from_secret_bytes(&[secret; 32]).expect("a valid secret");
        nodes.push(node_as(identity, Config::new(), MTU).await);
    }
    nodes
}

/// Two loopback nodes with a converged link and no worker pools.
async fn inline_pair() -> Vec<TestNode> {
    let mut nodes = loopback::<2>().await;
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    verify_tree_convergence(&nodes);
    nodes
}

/// As [`inline_pair`], with a decrypt worker at nodes[1] holding the link's
/// session. The shared drain does not read what a worker opened, so the pair
/// converges by a drain of its own that does.
async fn decrypt_pair() -> Vec<TestNode> {
    let mut nodes = loopback::<2>().await;
    assert!(nodes[1].node.start_decrypt_workers(1).up);
    initiate_handshake(&mut nodes, 0, 1).await;
    for _ in 0..60 {
        process_available_packets(&mut nodes).await;
        for opened in opened(&mut nodes[1].node) {
            nodes[1].node.process_decrypt_worker_event(opened).await;
        }
        // Past the announces' rate limits.
        crate::time::advance(Duration::from_millis(100));
        crate::time::step_wall(100);
        for tn in nodes.iter_mut() {
            tn.node.send_pending_tree_announces().await;
            tn.node.send_pending_filter_announces().await;
        }
    }
    verify_tree_convergence(&nodes);
    nodes
}

/// Two nodes over UDP with a session from nodes[0] to nodes[1] and an
/// encrypt worker at nodes[0].
async fn encrypt_pair() -> Vec<TestNode> {
    let mut nodes = vec![make_test_node_udp(MTU).await, make_test_node_udp(MTU).await];
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;
    drain_all_packets(&mut nodes, false).await;
    assert!(nodes[0].node.start_encrypt_workers(1).up);
    nodes
}

/// Three loopback nodes in a line with a session from nodes[0] to nodes[1],
/// which nodes[2], in the middle, forwards.
async fn line() -> Vec<TestNode> {
    let mut nodes = converge_nodes(loopback::<3>().await, &[(0, 2), (2, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;
    drain_all_packets(&mut nodes, false).await;
    nodes
}

/// Everything `node`'s decrypt workers opened of what they were sent, once
/// they have handled all of it.
fn opened(node: &mut Node) -> Vec<crate::node::decrypt_worker::DecryptWorkerEvent> {
    node.wait_for_decrypts();
    std::iter::from_fn(|| node.next_opened()).collect()
}

/// Take what is queued at `node`, and count it.
fn take_queued(node: &mut TestNode) -> usize {
    std::iter::from_fn(|| node.packet_rx.try_recv().ok()).count()
}

/// Take [`UDP_PART`] frames sent to `node` over UDP as they arrive, for up to
/// [`ARRIVAL_BOUND`], and count them.
async fn take_arrivals(node: &mut TestNode) -> usize {
    let deadline = Instant::now() + ARRIVAL_BOUND;
    let mut taken = 0;
    while taken < UDP_PART && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(1)).await;
        taken += take_queued(node);
    }
    taken
}

/// A batch of link messages from nodes[0], as nodes[1] received them.
async fn link_batch(nodes: &mut [TestNode], message: &[u8]) -> Vec<ReceivedPacket> {
    let to = *nodes[1].node.node_addr();
    let mut batch = Vec::with_capacity(BATCH);
    for _ in 0..BATCH {
        nodes[0]
            .node
            .send_encrypted_link_message(&to, message)
            .await
            .expect("send a link message");
        batch.push(nodes[1].packet_rx.try_recv().expect("the frame sent"));
    }
    batch
}

/// The frames nodes[1] has accounted to its link with nodes[0].
fn accounted(nodes: &[TestNode]) -> u64 {
    nodes[1]
        .node
        .get_peer(nodes[0].node.node_addr())
        .expect("the link")
        .link_stats()
        .packets_recv
}

/// Seal on the loop and hand to the transport.
async fn send_inline(meter: &Meter, size: usize, batches: usize) -> Vec<Cost> {
    let mut nodes = inline_pair().await;
    let to = *nodes[1].node.node_addr();
    let message = message(size);
    let mut costs = Vec::with_capacity(batches);
    for _ in 0..batches {
        let mut cost = Cost::default();
        let mark = meter.begin();
        for _ in 0..BATCH {
            nodes[0]
                .node
                .send_encrypted_link_message(&to, &message)
                .await
                .expect("send a link message");
        }
        meter.end(mark, &mut cost);
        assert_eq!(take_queued(&mut nodes[1]), BATCH, "frames delivered");
        costs.push(cost);
    }
    costs
}

/// Build the encrypt job and queue it; the worker seals and sends. For a
/// link message, or with `session` for this node's own session data, which
/// takes a path of its own to the worker. A frame sealed on the loop would
/// arrive all the same, so each batch checks that the worker took them all.
async fn send_worker(meter: &Meter, size: usize, batches: usize, session: bool) -> Vec<Cost> {
    let mut nodes = encrypt_pair().await;
    let to = *nodes[1].node.node_addr();
    let message = message(size);
    let mut costs = Vec::with_capacity(batches);
    for _ in 0..batches {
        let mut cost = Cost::default();
        let before = nodes[0].node.frames_to_encrypt();
        for _ in 0..BATCH / UDP_PART {
            let mark = meter.begin();
            for _ in 0..UDP_PART {
                let node = &mut nodes[0].node;
                let sent = if session {
                    node.send_session_data(&to, 0, 0, &message).await
                } else {
                    node.send_encrypted_link_message(&to, &message).await
                };
                sent.expect("send to the worker");
            }
            meter.end(mark, &mut cost);
            let taken = take_arrivals(&mut nodes[1]).await;
            assert_eq!(taken, UDP_PART, "frames delivered");
        }
        assert_eq!(
            nodes[0].node.frames_to_encrypt() - before,
            BATCH as u64,
            "frames the encrypt worker took"
        );
        costs.push(cost);
    }
    costs
}

/// Look the link up, open on the loop, account and dispatch.
async fn recv_inline(meter: &Meter, size: usize, batches: usize) -> Vec<Cost> {
    let mut nodes = inline_pair().await;
    let message = message(size);
    let mut costs = Vec::with_capacity(batches);
    for _ in 0..batches {
        let batch = link_batch(&mut nodes, &message).await;
        let before = accounted(&nodes);
        let mut cost = Cost::default();
        let mark = meter.begin();
        for packet in batch {
            nodes[1].node.process_packet(packet).await;
        }
        meter.end(mark, &mut cost);
        assert_eq!(
            accounted(&nodes) - before,
            BATCH as u64,
            "frames accounted to the link"
        );
        costs.push(cost);
    }
    costs
}

/// Hand each frame to the decrypt worker, then account for and dispatch
/// what it opened. The wait for the worker, and taking its results off the
/// channel, fall between the two and are not measured.
async fn recv_worker(meter: &Meter, size: usize, batches: usize) -> Vec<Cost> {
    let mut nodes = decrypt_pair().await;
    let message = message(size);
    let mut costs = Vec::with_capacity(batches);
    for _ in 0..batches {
        let batch = link_batch(&mut nodes, &message).await;
        let before = accounted(&nodes);
        let mut cost = Cost::default();
        let mark = meter.begin();
        for packet in batch {
            nodes[1].node.process_packet(packet).await;
        }
        meter.end(mark, &mut cost);
        let opened = opened(&mut nodes[1].node);
        assert_eq!(opened.len(), BATCH, "frames the worker opened");
        let mark = meter.begin();
        for event in opened {
            nodes[1].node.process_decrypt_worker_event(event).await;
        }
        meter.end(mark, &mut cost);
        assert_eq!(
            accounted(&nodes) - before,
            BATCH as u64,
            "frames accounted to the link"
        );
        costs.push(cost);
    }
    costs
}

/// Receive session data for another node and send it on: the receive and
/// the send of the inline cases, with the choice of next hop between them.
async fn forward(meter: &Meter, size: usize, batches: usize) -> Vec<Cost> {
    let mut nodes = line().await;
    let to = *nodes[1].node.node_addr();
    let body = vec![0xa5; size];
    let mut costs = Vec::with_capacity(batches);
    for _ in 0..batches {
        let mut batch = Vec::with_capacity(BATCH);
        for _ in 0..BATCH {
            nodes[0]
                .node
                .send_session_data(&to, 0, 0, &body)
                .await
                .expect("send session data");
            batch.push(nodes[2].packet_rx.try_recv().expect("the frame sent"));
        }
        let mut cost = Cost::default();
        let mark = meter.begin();
        for packet in batch {
            nodes[2].node.process_packet(packet).await;
        }
        meter.end(mark, &mut cost);
        assert_eq!(take_queued(&mut nodes[1]), BATCH, "frames forwarded");
        costs.push(cost);
    }
    costs
}

/// Which door a session's data comes in by.
#[derive(Clone, Copy)]
enum Door {
    /// The send itself, as the node's own code calls it.
    Session,
    /// A native application's datagram.
    Native,
    /// The IPv6 adapter's datagram.
    Host,
}

/// Loopback nodes with a session from nodes[0] to nodes[1] and no workers.
async fn session_pair() -> Vec<TestNode> {
    let mut nodes = inline_pair().await;
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;
    drain_all_packets(&mut nodes, false).await;
    nodes
}

/// Send session data that came in by `door`, sealed on the loop or, with
/// `worker`, by an encrypt worker, which must have taken every frame. Each
/// door's datagrams are made before the marks, since who sends one hands it
/// over.
async fn originate(
    meter: &Meter,
    size: usize,
    batches: usize,
    door: Door,
    worker: bool,
) -> Vec<Cost> {
    let mut nodes = if worker {
        encrypt_pair().await
    } else {
        session_pair().await
    };
    let to = *nodes[1].node.node_addr();
    let key = nodes[1].node.identity().pubkey();
    let peer = crate::ipv6tun::link::PeerKey::from_xonly(&key);
    let flow = crate::native::registry::FlowKey {
        peer: to,
        remote: 7,
        local: 9,
    };
    let message = message(size);
    let part = if worker { UDP_PART } else { BATCH };
    let mut costs = Vec::with_capacity(batches);
    for _ in 0..batches {
        let mut cost = Cost::default();
        let before = nodes[0].node.frames_to_encrypt();
        for _ in 0..BATCH / part {
            let datagrams = vec![message.clone(); part];
            let mark = meter.begin();
            for payload in datagrams {
                let node = &mut nodes[0].node;
                match door {
                    Door::Session => {
                        let sent = node.send_session_data(&to, 0, 0, &payload).await;
                        sent.expect("send session data");
                    }
                    Door::Native => node.handle_native_outbound(flow, key, payload).await,
                    Door::Host => {
                        let datagram = crate::ipv6tun::link::Datagram { peer, payload };
                        node.handle_datagram(datagram).await;
                    }
                }
            }
            meter.end(mark, &mut cost);
            let taken = if worker {
                take_arrivals(&mut nodes[1]).await
            } else {
                take_queued(&mut nodes[1])
            };
            assert_eq!(taken, part, "frames delivered");
        }
        assert_eq!(
            nodes[0].node.frames_to_encrypt() - before,
            if worker { BATCH as u64 } else { 0 },
            "frames the encrypt worker took"
        );
        costs.push(cost);
    }
    costs
}

/// Send the IPv6 adapter's datagrams while the transport refuses two sends of
/// every three, as a stream transport does whose send queue is full. From the
/// first refusal on there is always one held, so each datagram goes behind
/// those held, and what is held is sent until a send is refused: a frame here
/// is one datagram from the host, held, one refused send and half an accepted
/// one. The host sends two for each that is taken, so the hold is full and
/// drops its oldest for every second one, as it does for a host that does not
/// slow down.
///
/// The datagram is an IPv6 packet, unlike in the other cases, because a packet
/// that is sent from the hold is read again.
async fn host_refused(meter: &Meter, size: usize, batches: usize) -> Vec<Cost> {
    let mut nodes = session_pair().await;
    let ends = [0, 1].map(|n: usize| {
        let addr = nodes[n].node.node_addr();
        fips_core::identity::Ipv6Address::from_node_addr(addr)
    });
    let of = |body: &[u8]| {
        let packet = build_ipv6_packet(&ends[0], &ends[1], body);
        crate::ipv6tun::ipv6_shim::compress_ipv6(&packet).expect("an IPv6 packet")
    };
    let payload = of(&vec![0xa5; size - of(&[]).len()]);
    assert_eq!(payload.len(), size, "the datagram's size");
    let peer = crate::ipv6tun::link::PeerKey::from_xonly(&nodes[1].node.identity().pubkey());
    loopback_of(&nodes[0], nodes[0].transport_id).set_taking(3);
    // The first is not sent from the hold, and with the second refused each
    // batch begins at the same place.
    for _ in 0..2 {
        let payload = payload.clone();
        let datagram = crate::ipv6tun::link::Datagram { peer, payload };
        nodes[0].node.handle_datagram(datagram).await;
    }
    assert_eq!(take_queued(&mut nodes[1]), 0, "setup: both are held");
    let mut costs = Vec::with_capacity(batches);
    for _ in 0..batches {
        let mut cost = Cost::default();
        let datagrams = vec![payload.clone(); BATCH];
        let mark = meter.begin();
        for payload in datagrams {
            let datagram = crate::ipv6tun::link::Datagram { peer, payload };
            nodes[0].node.handle_datagram(datagram).await;
        }
        meter.end(mark, &mut cost);
        assert_eq!(take_queued(&mut nodes[1]), BATCH / 2, "frames taken");
        costs.push(cost);
    }
    let held = nodes[0].node.pending_tun_total_packets();
    let most = nodes[0].node.config().node.session.pending_packets_per_dest;
    assert_eq!(held, most, "the hold is full");
    costs
}

/// Receive session data addressed to this node: the receive of
/// `recv/inline`, then the session's open, its accounting and its delivery
/// to the IPv6 adapter's port.
async fn deliver_inline(meter: &Meter, size: usize, batches: usize) -> Vec<Cost> {
    use crate::proto::fsp::wire::FSP_PORT_IPV6_SHIM;
    let mut nodes = session_pair().await;
    let to = *nodes[1].node.node_addr();
    let from = *nodes[0].node.node_addr();
    let message = message(size);
    let received = |nodes: &[TestNode]| {
        let entry = nodes[1].node.get_session(&from).expect("the session");
        entry.traffic_counters().1
    };
    let port = FSP_PORT_IPV6_SHIM;
    let mut costs = Vec::with_capacity(batches);
    for _ in 0..batches {
        let mut batch = Vec::with_capacity(BATCH);
        for _ in 0..BATCH {
            let sent = nodes[0].node.send_session_data(&to, port, port, &message);
            sent.await.expect("send session data");
            batch.push(nodes[1].packet_rx.try_recv().expect("the frame sent"));
        }
        let before = received(&nodes);
        let mut cost = Cost::default();
        let mark = meter.begin();
        for packet in batch {
            nodes[1].node.process_packet(packet).await;
        }
        meter.end(mark, &mut cost);
        assert_eq!(
            received(&nodes) - before,
            BATCH as u64,
            "frames accounted to the session"
        );
        costs.push(cost);
    }
    costs
}

/// Measure `case` for frames of 64 and of 1200 bytes.
async fn measure(case: &str) {
    let batches = number("FIPS_LINKBENCH_BATCHES", 2000);
    let measured = match case {
        "send/worker" | "originate/worker" | "native/worker" | "host/worker" => batches.div_ceil(4),
        _ => batches,
    };
    // A fifth more, run first and thrown away: the first frames of a session
    // carry coordinates, and the caches are cold.
    let warmup = measured.div_ceil(5);
    let run = warmup + measured;
    let meter = Meter::new();
    for size in [64, 1200] {
        let costs = match case {
            "send/inline" => send_inline(&meter, size, run).await,
            "send/worker" => send_worker(&meter, size, run, false).await,
            "originate/inline" => originate(&meter, size, run, Door::Session, false).await,
            "originate/worker" => send_worker(&meter, size, run, true).await,
            "native/worker" => originate(&meter, size, run, Door::Native, true).await,
            "host/inline" => originate(&meter, size, run, Door::Host, false).await,
            "host/worker" => originate(&meter, size, run, Door::Host, true).await,
            "host/refused" => host_refused(&meter, size, run).await,
            "deliver/inline" => deliver_inline(&meter, size, run).await,
            "recv/inline" => recv_inline(&meter, size, run).await,
            "recv/worker" => recv_worker(&meter, size, run).await,
            "forward" => forward(&meter, size, run).await,
            _ => panic!("no case is named {case}: {CASES:?}"),
        };
        meter.report(case, size, &costs[warmup..]);
    }
}

/// Print what one frame costs the loop in each case. Each case runs in a
/// process of its own, a child running this test for that case alone: what
/// an earlier case leaves in the allocator changes a later one's count.
#[tokio::test]
#[ignore = "a measurement, run by hand"]
async fn link_bench() {
    if let Ok(case) = std::env::var("FIPS_LINKBENCH_CASE") {
        return measure(&case).await;
    }
    let bench = std::env::current_exe().expect("this test's binary");
    // This test's name as libtest has it, which leaves the crate's out.
    let (_, module) = module_path!().split_once("::").expect("a module path");
    let name = format!("{module}::link_bench");
    for case in CASES {
        let status = std::process::Command::new(&bench)
            .args([&name, "--exact", "--ignored", "--nocapture"])
            .env("FIPS_LINKBENCH_CASE", case)
            .status()
            .expect("run the case");
        assert!(status.success(), "{case} failed: {status}");
    }
}
