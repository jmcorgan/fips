//! What one frame costs the TCP transport to send and to receive: user-space
//! instructions and time per frame, printed for each case. A measurement run
//! by hand, in a release build with one codegen unit:
//!
//! `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 cargo test --release -p fips-mesh --lib tcp::bench_tests -- --ignored --nocapture`
//!
//! With the release profile's several units, which functions are inlined depends
//! on how the compiler splits the crate, and an edit anywhere in it, this file
//! included, can move a figure: one here moved `tcp/send-accepted` by a tenth
//! and more.
//!
//! The cases, each with frames of 64 and of 1200 bytes:
//! - `tcp/send`: a frame queued, and written by the connection's writer, on a
//!   connection this end dialled;
//! - `tcp/send-accepted`: the same to a peer that dialled in, among 256
//!   connections that did;
//! - `tcp/recv`: a frame read by the receive loop and taken from the packet
//!   channel, on an accepted connection;
//! - `tcp/both-32`: 32 accepted connections whose far ends send each part back
//!   once they have all of it, on four worker threads. Time only: the counter
//!   sees one thread.
//!
//! In the first three the transport and the caller share one thread, which is
//! the one measured. The far end is always a plain socket on a thread of its
//! own, and making the frames, waiting for the far end and setting the
//! connections up fall outside the marks. No more than 64 frames are ever
//! queued on a connection, so none is refused, and every batch checks that all
//! of its bytes or frames arrived.
//!
//! On Linux every peer has an address of its own, so that finding one among
//! them costs the same in every run: compared with its own, each other address
//! differs at the same character. Elsewhere only 127.0.0.1 can be used, and
//! `tcp/send-accepted` varies with the ports the peers happen to get.
//!
//! The figure is the 10th percentile over the batches, which other work on the
//! host moves least. Compare runs of two builds only when both ran on the same
//! host with this file the same in each. For that reason it uses only what a
//! caller of the transport uses, and no private item of it.
//!
//! Environment:
//! - `FIPS_TCPBENCH_CASE`: run one case of [`CASES`] only, in this process;
//! - `FIPS_TCPBENCH_BATCHES`: batches measured for each case and size (default
//!   2000; `tcp/both-32` takes a quarter of it). The peers of
//!   `tcp/send-accepted` send nothing after their first frame, so the transport
//!   closes them as idle after 64 s: a count that needs longer for one size
//!   fails there.

use super::TcpTransport;
use crate::config::TcpConfig;
use crate::transport::{ConnectionState, Lane, PacketRx, packet_channel};
use fips_core::transport::{TransportAddr, TransportId};
use socket2::{Domain, Socket, Type};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Frames per batch, in the cases that run on one thread.
const BATCH: usize = 256;

/// Frames handed over before the other side is let run: what a connection's
/// send queue holds.
const PART: usize = 64;

/// The cases, in the order they run.
const CASES: [&str; 4] = ["tcp/send", "tcp/send-accepted", "tcp/recv", "tcp/both-32"];

/// Connections in the pool for `tcp/send-accepted`.
const CROWD: usize = 256;

/// Connections of `tcp/both-32`, and the tasks that send on them.
const PEERS: usize = 32;
const SENDERS: usize = 4;

/// Inbound slots, and how many one source may take: outside Linux the far ends
/// all come from 127.0.0.1, which is one source.
const SLOTS: usize = 512;

/// How long anything here may take before the run is given up.
const LIMIT: Duration = Duration::from_secs(20);

/// Batches to measure for each case and size.
fn batches() -> usize {
    std::env::var("FIPS_TCPBENCH_BATCHES").map_or(2000, |v| {
        v.parse()
            .unwrap_or_else(|e| panic!("FIPS_TCPBENCH_BATCHES={v} is not a number: {e}"))
    })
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

/// What a batch cost.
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

/// Measures stretches of work on this thread.
struct Meter(Option<Counter>);

impl Meter {
    /// A meter for the calling thread, which says so when it can only time.
    fn new() -> Self {
        Self(
            Counter::open()
                .inspect_err(|e| println!("TCPBENCH no instruction counter: {e}"))
                .ok(),
        )
    }

    /// A meter that only times, for work spread over several threads.
    fn clock() -> Self {
        Self(None)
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

    /// Print the 10th percentile of `costs`, each of `frames` frames, per
    /// frame.
    fn report(&self, case: &str, size: usize, frames: usize, costs: &[Cost]) {
        let tenth = |of: fn(&Cost) -> u64| {
            let mut all: Vec<u64> = costs.iter().map(of).collect();
            all.sort_unstable();
            all[(all.len() - 1) / 10] as f64 / frames as f64
        };
        let instructions = match self.0 {
            Some(_) => format!("{:.1}", tenth(|c| c.instructions)),
            None => "none".to_string(),
        };
        println!(
            "TCPBENCH case={case} size={size} batches={} instructions={instructions} ns={:.1}",
            costs.len(),
            tenth(|c| c.ns),
        );
    }
}

/// An established frame of `size` bytes in all: the 4-byte prefix, whose
/// length counts neither the 16-byte header nor the 16-byte tag, and filler.
fn frame(size: usize) -> Vec<u8> {
    let mut frame = vec![0xa5; size];
    frame[..2].fill(0);
    frame[2..4].copy_from_slice(&((size - 32) as u16).to_le_bytes());
    frame
}

/// A started transport, listening on loopback, and where it delivers.
async fn listening() -> (TcpTransport, SocketAddr, PacketRx) {
    // Room for everything a batch can bring in, so delivery never waits.
    let (tx, rx) = packet_channel(4 * PEERS * PART);
    let config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        max_inbound_connections: Some(SLOTS),
        max_inbound_per_source: Some(SLOTS),
        ..Default::default()
    };
    let mut t = TcpTransport::new(TransportId::new(1), None, config, tx);
    t.start_async().await.expect("the transport starts");
    let at = t.local_addr().expect("a listen address");
    (t, at, rx)
}

/// Dial `at` as peer `i`. The first is the one a case sends to: its address
/// differs from every other one's at the same character, and all are as long.
fn dial_in(at: SocketAddr, i: usize) -> TcpStream {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).expect("a socket");
    if cfg!(target_os = "linux") {
        let host = match i {
            0 => [127, 1, 200, 200],
            _ => [127, 1, 100 + (i / 100) as u8, 100 + (i % 100) as u8],
        };
        let from = SocketAddr::from((host, 0));
        socket.bind(&from.into()).expect("an address of its own");
    }
    socket.connect(&at.into()).expect("dial in");
    let stream = TcpStream::from(socket);
    stream.set_nodelay(true).expect("no delay");
    stream
}

/// `n` far ends, dialled in to `t` and accepted by it, each of which has sent
/// one frame, so none is under the first frame's shorter deadline.
async fn crowd(t: &TcpTransport, at: SocketAddr, rx: &mut PacketRx, n: usize) -> Vec<TcpStream> {
    #[cfg(unix)]
    {
        // Two descriptors for each connection, and what the process has open.
        let need = 2 * n as libc::rlim_t + 64;
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the call fills in `limit`, which outlives it.
        let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
        assert_eq!(read, 0, "the open-file limit reads");
        assert!(
            limit.rlim_cur >= need,
            "{n} connections need an open-file limit of {need}, and it is {}",
            limit.rlim_cur
        );
    }
    let mut far = Vec::with_capacity(n);
    for i in 0..n {
        let mut stream = dial_in(at, i);
        stream.write_all(&frame(64)).expect("the first frame");
        far.push(stream);
        let taken = tokio::time::timeout(LIMIT, rx.recv()).await;
        taken
            .unwrap_or_else(|_| panic!("far end {i} was not accepted"))
            .expect("the packet channel is open");
    }
    held(t, n);
    far
}

/// The transport holds `n` accepted connections. One refused or closed on the
/// way would change what a case measures.
fn held(t: &TcpTransport, n: usize) {
    assert_eq!(t.stats().pool_inbound_count(), n as u64, "connections held");
}

/// The address a far end has at the transport.
fn name(far: &TcpStream) -> TransportAddr {
    TransportAddr::from_socket_addr(far.local_addr().expect("a far address"))
}

/// Reads what reaches a far end on a thread of its own, and counts the bytes.
struct Reader {
    bytes: Arc<AtomicU64>,
    thread: JoinHandle<()>,
}

impl Reader {
    fn new(mut far: TcpStream) -> Self {
        let bytes = Arc::new(AtomicU64::new(0));
        let count = bytes.clone();
        let thread = std::thread::spawn(move || {
            let mut buf = vec![0; 256 * 1024];
            while let Ok(n @ 1..) = far.read(&mut buf) {
                count.fetch_add(n as u64, Ordering::Release);
            }
        });
        Self { bytes, thread }
    }

    /// Wait, without letting the runtime run, until `total` bytes have come.
    fn wait(&self, total: u64) {
        let start = Instant::now();
        while self.bytes.load(Ordering::Acquire) < total {
            assert!(start.elapsed() < LIMIT, "bytes were lost on the way");
            std::thread::sleep(Duration::from_micros(20));
        }
        assert_eq!(self.bytes.load(Ordering::Acquire), total, "bytes received");
    }
}

/// Send batches to `to` and measure them: `PART` frames queued, then written.
async fn send_batches(
    meter: &Meter,
    t: &TcpTransport,
    to: &TransportAddr,
    reader: &Reader,
    size: usize,
    batches: usize,
) -> Vec<Cost> {
    let frame = frame(size);
    let mut costs = Vec::with_capacity(batches);
    let mut sent = t.stats().snapshot().packets_sent;
    let mut total = 0;
    for _ in 0..batches {
        let mut cost = Cost::default();
        for _ in 0..BATCH / PART {
            sent += PART as u64;
            let mark = meter.begin();
            for _ in 0..PART {
                t.send_lane(Lane::Data, to, &frame)
                    .await
                    .expect("queue a frame");
            }
            while t.stats().snapshot().packets_sent < sent {
                assert!(
                    mark.at.elapsed() < LIMIT,
                    "frames were never written, with {} accepted connections held",
                    t.stats().pool_inbound_count()
                );
                tokio::task::yield_now().await;
            }
            meter.end(mark, &mut cost);
        }
        total += (BATCH * size) as u64;
        reader.wait(total);
        costs.push(cost);
    }
    costs
}

/// Send on the one connection there is, which this end dialled.
async fn send(meter: &Meter, size: usize, batches: usize) -> Vec<Cost> {
    let far = TcpListener::bind("127.0.0.1:0").expect("the far end listens");
    let to = TransportAddr::from_socket_addr(far.local_addr().expect("a far address"));
    let (tx, _rx) = packet_channel(1);
    let mut t = TcpTransport::new(TransportId::new(1), None, TcpConfig::default(), tx);
    t.start_async().await.expect("the transport starts");
    t.connect_async(&to).await.expect("a connect starts");
    let start = Instant::now();
    while t.connection_state_sync(&to) != ConnectionState::Connected {
        assert!(start.elapsed() < LIMIT, "the connect did not finish");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let reader = Reader::new(far.accept().expect("the far end accepts").0);
    let costs = send_batches(meter, &t, &to, &reader, size, batches).await;
    t.stop_async().await.expect("the transport stops");
    reader.thread.join().expect("the far end ends");
    costs
}

/// Send to one accepted peer among [`CROWD`].
async fn send_accepted(meter: &Meter, size: usize, batches: usize) -> Vec<Cost> {
    let (mut t, at, mut rx) = listening().await;
    let mut far = crowd(&t, at, &mut rx, CROWD).await;
    let peer = far.swap_remove(0);
    let to = name(&peer);
    let reader = Reader::new(peer);
    let costs = send_batches(meter, &t, &to, &reader, size, batches).await;
    held(&t, CROWD);
    t.stop_async().await.expect("the transport stops");
    reader.thread.join().expect("the far end ends");
    costs
}

/// Take frames from the packet channel that are waiting in the socket. The far
/// end writes them while this thread waits outside the runtime, so the receive
/// loop reads none before the mark.
async fn recv(meter: &Meter, size: usize, batches: usize) -> Vec<Cost> {
    let (mut t, at, mut rx) = listening().await;
    let mut far = crowd(&t, at, &mut rx, 1).await.remove(0);
    let part = frame(size).repeat(PART);
    let (go, begun) = mpsc::channel::<()>();
    let (written, done) = mpsc::channel();
    let writer = std::thread::spawn(move || {
        while begun.recv().is_ok() {
            far.write_all(&part).expect("the far end writes");
            written.send(()).expect("the bench waits");
        }
    });
    let mut costs = Vec::with_capacity(batches);
    for _ in 0..batches {
        let mut cost = Cost::default();
        for _ in 0..BATCH / PART {
            go.send(()).expect("the far end runs");
            done.recv_timeout(LIMIT).expect("a part was written");
            let mark = meter.begin();
            let taken = tokio::time::timeout(LIMIT, async {
                for _ in 0..PART {
                    let packet = rx.recv().await.expect("a packet");
                    assert_eq!(std::hint::black_box(packet).data.len(), size);
                }
            });
            taken.await.expect("frames were lost on the way");
            meter.end(mark, &mut cost);
        }
        costs.push(cost);
    }
    held(&t, 1);
    drop(go);
    writer.join().expect("the far end ends");
    t.stop_async().await.expect("the transport stops");
    costs
}

/// Send [`PART`] frames on each of [`PEERS`] connections, from [`SENDERS`]
/// tasks, and take back what the far ends return. Each frame is sent and
/// received once.
async fn both(meter: &Meter, size: usize, batches: usize) -> Vec<Cost> {
    let (t, at, mut rx) = listening().await;
    let far = crowd(&t, at, &mut rx, PEERS).await;
    let peers: Vec<TransportAddr> = far.iter().map(name).collect();
    let part = PART * size;
    let echoes: Vec<JoinHandle<()>> = far
        .into_iter()
        .map(|mut far| {
            std::thread::spawn(move || {
                let mut buf = vec![0; part];
                while far.read_exact(&mut buf).is_ok() && far.write_all(&buf).is_ok() {}
            })
        })
        .collect();
    let t = Arc::new(t);
    let frame = Arc::new(frame(size));
    let mut costs = Vec::with_capacity(batches);
    for _ in 0..batches {
        let mut cost = Cost::default();
        let mark = meter.begin();
        let senders: Vec<_> = peers
            .chunks(PEERS / SENDERS)
            .map(|peers| {
                let (t, frame, peers) = (t.clone(), frame.clone(), peers.to_vec());
                tokio::spawn(async move {
                    for _ in 0..PART {
                        for to in &peers {
                            t.send_lane(Lane::Data, to, &frame)
                                .await
                                .expect("queue a frame");
                        }
                    }
                })
            })
            .collect();
        for _ in 0..PEERS * PART {
            let packet = tokio::time::timeout(LIMIT, rx.recv()).await;
            let packet = packet.expect("frames were lost on the way");
            assert_eq!(packet.expect("a packet").data.len(), size);
        }
        meter.end(mark, &mut cost);
        for sender in senders {
            sender.await.expect("the sender ends");
        }
        costs.push(cost);
    }
    held(&t, PEERS);
    let mut t = Arc::into_inner(t).expect("the senders have ended");
    t.stop_async().await.expect("the transport stops");
    for echo in echoes {
        echo.join().expect("the far end ends");
    }
    costs
}

/// Measure `case` for frames of 64 and of 1200 bytes.
fn measure(case: &str) {
    let one = matches!(case, "tcp/send" | "tcp/send-accepted" | "tcp/recv");
    let runtime = if one {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
    }
    .expect("a runtime");
    let measured = if one {
        batches()
    } else {
        batches().div_ceil(4)
    };
    // A fifth more, run first and thrown away, while the sockets' buffers and
    // windows settle.
    let warmup = measured.div_ceil(5);
    let run = warmup + measured;
    let meter = if one { Meter::new() } else { Meter::clock() };
    for size in [64, 1200] {
        let (frames, costs) = runtime.block_on(async {
            match case {
                "tcp/send" => (BATCH, send(&meter, size, run).await),
                "tcp/send-accepted" => (BATCH, send_accepted(&meter, size, run).await),
                "tcp/recv" => (BATCH, recv(&meter, size, run).await),
                "tcp/both-32" => (PEERS * PART, both(&meter, size, run).await),
                _ => panic!("no case is named {case}: {CASES:?}"),
            }
        });
        meter.report(case, size, frames, &costs[warmup..]);
    }
}

/// Print what one frame costs in each case. Each case runs in a process of its
/// own, a child running this test for that case alone: what an earlier case
/// leaves in the allocator changes a later one's count.
#[test]
#[ignore = "a measurement, run by hand"]
fn tcp_bench() {
    if let Ok(case) = std::env::var("FIPS_TCPBENCH_CASE") {
        return measure(&case);
    }
    let bench = std::env::current_exe().expect("this test's binary");
    // This test's name as libtest has it, which leaves the crate's out.
    let (_, module) = module_path!().split_once("::").expect("a module path");
    let name = format!("{module}::tcp_bench");
    for case in CASES {
        let status = std::process::Command::new(&bench)
            .args([&name, "--exact", "--ignored", "--nocapture"])
            .env("FIPS_TCPBENCH_CASE", case)
            .status()
            .expect("run the case");
        assert!(status.success(), "{case} failed: {status}");
    }
}
