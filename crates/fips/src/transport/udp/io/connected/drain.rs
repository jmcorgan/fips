//! Recv-side drain thread for a per-peer connected UDP socket.
//!
//! Once a UDP socket is `connect()`-ed to a peer, Linux and Darwin
//! UDP demux preferentially route inbound packets matching the peer's
//! 5-tuple to that socket (most-specific match wins over the wildcard
//! listen socket under `SO_REUSEPORT`). So a connected socket **must**
//! be drained, or packets pile up in its recv buffer until it overflows
//! and the kernel drops them silently.
//!
//! This module owns the drain side: spawn one OS thread per connected
//! socket, drain into a fixed-size batch (`recvmmsg(2)` on Linux,
//! `recvmsg_x(2)` on Darwin), push each packet into
//! the existing `packet_tx` (the same channel that the wildcard listen
//! socket feeds), and exit cleanly when the parent signals shutdown
//! via a self-pipe. Each datagram is counted in the transport's
//! `UdpStats`, as the wildcard socket counts its own, so the transport's
//! receive counters cover every datagram it receives. Buffers are sized
//! from the transport's MTU, and a datagram the kernel still cut short is
//! dropped and counted in `recv_truncated`, as on the wildcard socket.
//!
//! Future: when the full data-plane shard lands, this per-peer thread
//! becomes a `epoll_wait` arm inside the shard's event loop instead
//! of a dedicated OS thread. The drain *function* `drain_loop` stays
//! useful in either shape; only the wakeup mechanism differs.

use super::socket::ConnectedPeerSocket;
use crate::transport::udp::classify::classify;
use crate::transport::udp::{Classifier, DatagramClass, UdpStats, drop_truncated, recv_buffer_len};
use crate::transport::{PacketTx, ReceivedPacket};
use fips_core::transport::{TransportAddr, TransportId};
use std::io;
use std::net::SocketAddr;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{debug, trace, warn};

/// Handle to a running per-peer drain thread. Drops the thread (and
/// closes its self-pipe) on drop; the thread exits next time it
/// returns from `poll(2)`.
#[derive(Debug)]
pub(crate) struct PeerRecvDrain {
    /// Write end of the shutdown self-pipe. Write a single byte to
    /// wake the drain thread out of `poll(2)` so it sees the stop
    /// flag and exits.
    stop_pipe_tx: RawFd,
    /// Atomic stop signal — primary mechanism for the drain thread
    /// to know it should exit. Set before writing to `stop_pipe_tx`
    /// so the thread observes the flag once woken.
    stop: Arc<AtomicBool>,
    /// Joined on drop; the thread is cheap (just exits after the
    /// next `poll` returns) so the wait is bounded.
    join: Option<std::thread::JoinHandle<()>>,
}

impl PeerRecvDrain {
    /// Spawn a drain thread for the given connected socket.
    ///
    /// The thread holds an `Arc<ConnectedPeerSocket>` to keep the
    /// kernel fd alive while it's running. When this handle drops,
    /// the stop pipe fires; the thread exits; its `Arc` releases.
    /// If the parent also releases its `Arc`, the socket's `Drop`
    /// closes the kernel fd. `stats` is the owning UDP transport's, so
    /// datagrams read here are counted with the rest of its traffic, and
    /// `mtu` is its MTU, which sizes the receive buffers.
    pub fn spawn(
        socket: Arc<ConnectedPeerSocket>,
        transport_id: TransportId,
        peer_addr: SocketAddr,
        mtu: u16,
        packet_tx: PacketTx,
        stats: Arc<UdpStats>,
        classifier: Option<Classifier>,
    ) -> io::Result<Self> {
        // Self-pipe for shutdown signaling. The drain thread polls
        // (socket_fd | pipe_rx) so a write to pipe_tx wakes it.
        let (pipe_rx, pipe_tx) = make_pipe()?;

        let stop = Arc::new(AtomicBool::new(false));

        let stop_clone = stop.clone();
        let socket_clone = socket.clone();
        let thread = std::thread::Builder::new()
            .name(format!("fips-peer-drain-{}", socket.peer_addr()))
            .spawn(move || {
                drain_loop(
                    socket_clone,
                    transport_id,
                    peer_addr,
                    buffer_len(mtu),
                    packet_tx,
                    stats,
                    classifier,
                    StopSignal {
                        pipe_rx,
                        flag: stop_clone,
                    },
                );
                // Drain thread cleans up the read end of the pipe on exit.
                unsafe { libc::close(pipe_rx) };
            });

        match thread {
            Ok(join) => Ok(Self {
                stop_pipe_tx: pipe_tx,
                stop,
                join: Some(join),
            }),
            Err(e) => {
                unsafe {
                    libc::close(pipe_rx);
                    libc::close(pipe_tx);
                }
                Err(io::Error::other(format!(
                    "failed to spawn peer drain thread: {e}"
                )))
            }
        }
    }
}

impl Drop for PeerRecvDrain {
    fn drop(&mut self) {
        // 1. Set the stop flag.
        self.stop.store(true, Ordering::Release);
        // 2. Wake the drain thread by writing to the self-pipe. One
        //    byte is enough; the thread's poll will return on
        //    POLLIN, observe the stop flag, and exit.
        let byte = 1u8;
        let _ = unsafe { libc::write(self.stop_pipe_tx, &byte as *const _ as *const _, 1) };
        // 3. Detach the std::thread (drop the JoinHandle without joining).
        //    The drain loop sends inbound packets via
        //    `packet_tx.blocking_send(...)` on a tokio mpsc Sender, which
        //    internally parks the worker thread in `tokio::block_on` on
        //    the *same* current_thread runtime that drives `rx_loop`.
        //    `rx_loop` is the sole runtime driver. Calling `join()` here
        //    blocks the runtime thread in libc futex — and the worker
        //    being joined can only make progress (to observe the stop
        //    flag + exit its loop) by being polled by that same runtime.
        //    Circular wait; full daemon wedge. Dropping the JoinHandle
        //    detaches the thread; the kernel-level libc::poll() sees the
        //    self-pipe wake, the drain loop checks the stop flag, exits,
        //    and the OS reclaims the thread state independently.
        drop(self.join.take());
        // 4. Close the write end of the pipe.
        unsafe { libc::close(self.stop_pipe_tx) };
    }
}

/// How the owning handle tells the drain thread to exit: the read end of the
/// self-pipe its `poll(2)` watches, and the flag it checks on waking.
struct StopSignal {
    pipe_rx: RawFd,
    flag: Arc<AtomicBool>,
}

/// Bytes of receive buffer per datagram for a transport with this MTU: what
/// the wildcard listen socket allows, and at least 1600, which covers a
/// peer configured somewhat above the 1357-byte default.
fn buffer_len(mtu: u16) -> usize {
    recv_buffer_len(mtu).max(1600)
}

/// The drain thread's main loop. Runs until `stop` is set + the
/// stop-pipe is written to (Drop does both in order).
#[allow(clippy::too_many_arguments)]
fn drain_loop(
    socket: Arc<ConnectedPeerSocket>,
    transport_id: TransportId,
    peer_addr: SocketAddr,
    buf_len: usize,
    packet_tx: PacketTx,
    stats: Arc<UdpStats>,
    classifier: Option<Classifier>,
    stop: StopSignal,
) {
    let StopSignal {
        pipe_rx: stop_pipe_rx,
        flag: stop,
    } = stop;
    let socket_fd = socket.as_raw_fd();
    trace!(
        transport_id = %transport_id,
        peer_addr = %peer_addr,
        "fips-peer-drain: starting"
    );

    const BATCH: usize = 32;
    let mut backing: Vec<Vec<u8>> = (0..BATCH).map(|_| vec![0u8; buf_len]).collect();
    let mut lens: [usize; BATCH] = [0; BATCH];
    let mut truncated: [bool; BATCH] = [false; BATCH];
    let packet_addr = TransportAddr::from_socket_addr(peer_addr);

    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }

        // poll(2) on the socket + stop pipe. -1 timeout = block
        // until at least one is readable; the stop pipe wake-up
        // guarantees forward progress under Drop.
        let mut pfds = [
            libc::pollfd {
                fd: socket_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stop_pipe_rx,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let r = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if r < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            warn!(error = %err, "fips-peer-drain: poll failed; exiting");
            break;
        }
        if pfds[1].revents != 0 {
            // Stop pipe fired. We may or may not also have data on
            // the socket; check the flag and exit if set.
            if stop.load(Ordering::Acquire) {
                break;
            }
        }
        let socket_revents = pfds[0].revents;
        if socket_revents & libc::POLLNVAL != 0 {
            warn!("fips-peer-drain: socket fd became invalid; exiting");
            break;
        }
        if socket_revents & libc::POLLHUP != 0 {
            debug!("fips-peer-drain: socket hung up; exiting");
            break;
        }
        if socket_revents & libc::POLLERR != 0 {
            match take_socket_error(socket_fd) {
                Ok(Some(err)) => {
                    debug!(error = %err, "fips-peer-drain: consumed socket error");
                }
                Ok(None) => {
                    debug!("fips-peer-drain: poll reported socket error with SO_ERROR=0");
                }
                Err(err) => {
                    debug!(error = %err, "fips-peer-drain: failed to read socket error");
                }
            }
        }
        if socket_revents & libc::POLLIN == 0 {
            continue;
        }

        // Drain whatever is currently queued in the kernel.
        let n = drain_packets(socket_fd, &mut backing, &mut lens, &mut truncated);
        let count = match n {
            Ok(c) => c,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => {
                debug!(error = %err, "fips-peer-drain: recv failed; exiting");
                break;
            }
        };

        for i in 0..count {
            let len = lens[i];
            if len == 0 {
                continue;
            }
            if drop_truncated(truncated[i], &stats, transport_id, &peer_addr, len) {
                continue;
            }
            stats.record_recv(len);
            // Punch probes and acks are discarded here as on the shared
            // socket: they are traversal traffic, never FMP.
            if classify(classifier, &backing[i][..len]) == DatagramClass::Discard {
                trace!(
                    transport_id = %transport_id,
                    peer_addr = %peer_addr,
                    bytes = len,
                    "Dropping stray punch probe/ack on UDP transport"
                );
                continue;
            }
            // Move the filled buffer out, refill the slot with a
            // fresh one. Same zero-copy pattern the wildcard listen
            // socket uses (see `transport/udp/mod.rs::run_receive_loop`).
            let mut data = std::mem::replace(&mut backing[i], vec![0u8; buf_len]);
            data.truncate(len);
            let packet = ReceivedPacket::new(transport_id, packet_addr.clone(), data);
            // Drain runs on a std::thread, packet_tx is tokio::mpsc::Sender;
            // `send` returns a Future. `blocking_send` blocks the OS thread
            // until the channel has capacity — exactly what we want here.
            if packet_tx.blocking_send(packet).is_err() {
                trace!("fips-peer-drain: packet channel closed; exiting");
                return;
            }
        }
    }

    trace!(
        transport_id = %transport_id,
        peer_addr = %peer_addr,
        "fips-peer-drain: stopped"
    );
}

fn take_socket_error(fd: RawFd) -> io::Result<Option<io::Error>> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            &mut value as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    if value == 0 {
        Ok(None)
    } else {
        Ok(Some(io::Error::from_raw_os_error(value)))
    }
}

fn make_pipe() -> io::Result<(RawFd, RawFd)> {
    let mut pipe_fds = [0i32; 2];
    #[cfg(target_os = "linux")]
    {
        let r = unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let r = unsafe { libc::pipe(pipe_fds.as_mut_ptr()) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        if let Err(err) = set_nonblocking_cloexec(pipe_fds[0]) {
            unsafe {
                libc::close(pipe_fds[0]);
                libc::close(pipe_fds[1]);
            }
            return Err(err);
        }
        if let Err(err) = set_nonblocking_cloexec(pipe_fds[1]) {
            unsafe {
                libc::close(pipe_fds[0]);
                libc::close(pipe_fds[1]);
            }
            return Err(err);
        }
    }
    Ok((pipe_fds[0], pipe_fds[1]))
}

#[cfg(not(target_os = "linux"))]
fn set_nonblocking_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn drain_packets(
    fd: RawFd,
    backing: &mut [Vec<u8>],
    lens: &mut [usize],
    truncated: &mut [bool],
) -> io::Result<usize> {
    recvmmsg_drain(fd, backing, lens, truncated)
}

#[cfg(target_os = "macos")]
fn drain_packets(
    fd: RawFd,
    backing: &mut [Vec<u8>],
    lens: &mut [usize],
    truncated: &mut [bool],
) -> io::Result<usize> {
    crate::transport::udp::io::recvmsg_x_drain(fd, backing, lens, truncated)
}

/// One-shot `recvmmsg(2)` on a non-blocking fd. Returns the number of
/// datagrams received (0 on no data ready), and sets `truncated` for a slot
/// whose datagram did not fit its buffer. Same minimal-overhead
/// shape as the wildcard listen socket's `recv_batch` helper but
/// without the kernel-drop counter cmsg (the listen socket samples
/// that for the congestion detector; per-peer sockets share the
/// kernel-wide UDP socket-buffer accounting already).
#[cfg(target_os = "linux")]
fn recvmmsg_drain(
    fd: RawFd,
    backing: &mut [Vec<u8>],
    lens: &mut [usize],
    truncated: &mut [bool],
) -> io::Result<usize> {
    const BATCH: usize = 32;
    let n = backing
        .len()
        .min(lens.len())
        .min(truncated.len())
        .min(BATCH);
    if n == 0 {
        return Ok(0);
    }

    let mut iovs: [libc::iovec; BATCH] = unsafe { std::mem::zeroed() };
    let mut storages: [libc::sockaddr_storage; BATCH] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; BATCH] = unsafe { std::mem::zeroed() };
    for i in 0..n {
        iovs[i].iov_base = backing[i].as_mut_ptr() as *mut libc::c_void;
        iovs[i].iov_len = backing[i].len();
        msgs[i].msg_hdr.msg_name = &mut storages[i] as *mut _ as *mut libc::c_void;
        msgs[i].msg_hdr.msg_namelen =
            std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msgs[i].msg_hdr.msg_iov = &mut iovs[i];
        // `msg_iovlen` is `usize` on glibc / `i32` on musl.
        msgs[i].msg_hdr.msg_iovlen = 1 as _;
        msgs[i].msg_len = 0;
    }

    // `MSG_DONTWAIT` is `c_int` (i32) on glibc but `u32` on musl;
    // `as _` resolves to whichever the recvmmsg signature wants.
    let r = unsafe {
        libc::recvmmsg(
            fd,
            msgs.as_mut_ptr(),
            n as libc::c_uint,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let count = r as usize;
    for i in 0..count {
        lens[i] = msgs[i].msg_len as usize;
        truncated[i] = msgs[i].msg_hdr.msg_flags & libc::MSG_TRUNC != 0;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Duration;
    use tokio::sync::mpsc;

    #[cfg(target_os = "macos")]
    #[test]
    fn recvmsg_x_drain_receives_connected_socket_burst() {
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        receiver
            .connect(sender.local_addr().expect("sender address"))
            .expect("connect receiver");
        sender
            .connect(receiver.local_addr().expect("receiver address"))
            .expect("connect sender");
        receiver
            .set_nonblocking(true)
            .expect("set receiver nonblocking");

        const PACKETS: usize = 40;
        for sequence in 0..PACKETS as u8 {
            sender
                .send(&[sequence, 0xAA, 0xBB, 0xCC])
                .expect("send burst packet");
        }

        let mut backing: Vec<Vec<u8>> = (0..PACKETS).map(|_| vec![0u8; 64]).collect();
        let mut lens = [0usize; PACKETS];
        let mut truncated = [false; PACKETS];
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        let mut count = 0;
        while count < PACKETS {
            match crate::transport::udp::io::recvmsg_x_drain(
                receiver.as_raw_fd(),
                &mut backing[count..],
                &mut lens[count..],
                &mut truncated[count..],
            ) {
                Ok(received) => count += received,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::yield_now();
                }
                Err(error) => panic!("recvmsg_x burst failed after {count} packets: {error}"),
            }
            assert!(
                std::time::Instant::now() < deadline || count == PACKETS,
                "timed out after receiving {count} of {PACKETS} packets"
            );
        }

        assert_eq!(count, PACKETS);
        for sequence in 0..PACKETS {
            assert_eq!(lens[sequence], 4);
            assert_eq!(backing[sequence][0], sequence as u8);
        }
    }

    /// The IPv4 address the kernel bound `socket` to, read with
    /// getsockname. The tests bind IPv4 loopback only; the family is checked
    /// before the sockaddr_in cast.
    fn bound_v4_addr(socket: &ConnectedPeerSocket) -> SocketAddr {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let r = unsafe {
            libc::getsockname(
                socket.as_raw_fd(),
                &mut storage as *mut _ as *mut libc::sockaddr,
                &mut len,
            )
        };
        assert!(r >= 0, "getsockname failed");
        assert_eq!(
            storage.ss_family as i32,
            libc::AF_INET,
            "test assumes IPv4 loopback"
        );
        let sin: &libc::sockaddr_in =
            unsafe { &*(&storage as *const _ as *const libc::sockaddr_in) };
        let port = u16::from_be(sin.sin_port);
        let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        SocketAddr::from((ip, port))
    }

    /// End-to-end: open a ConnectedPeerSocket, spawn a drain thread
    /// on it, send packets at it from a remote, verify they land in
    /// the packet_tx mpsc with the correct transport_id + peer_addr,
    /// and that each is counted in the stats the drain was given.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_delivers_packets_to_packet_tx() {
        // Peer (remote) — sends packets at our connected socket.
        let peer = UdpSocket::bind("127.0.0.1:0").expect("bind peer");
        let peer_addr = peer.local_addr().expect("peer local_addr");

        // Our connected socket. Use an ephemeral local port so we
        // don't conflict with anything else on the test host.
        let local_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let owned =
            crate::transport::udp::open_connected_fd(local_addr, peer_addr, 1 << 20, 1 << 20, None)
                .expect("open_connected_fd");
        let socket = Arc::new(ConnectedPeerSocket::from_fd(owned, peer_addr, local_addr));

        // packet_tx for the drain thread to push into.
        let (tx, mut rx) = mpsc::channel::<ReceivedPacket>(64);
        let transport_id = TransportId::new(42);

        // Find out what local_addr the kernel assigned to our socket
        // so the peer can sendto() it.
        let our_local_addr = bound_v4_addr(&socket);

        // Spawn the drain.
        let stats = Arc::new(UdpStats::new());
        let _drain = PeerRecvDrain::spawn(
            socket.clone(),
            transport_id,
            peer_addr,
            1357,
            tx,
            stats.clone(),
            None,
        )
        .expect("PeerRecvDrain::spawn");

        // Send a couple of packets from the peer to our socket.
        for i in 0u8..5 {
            let payload = [i, 0xAA, 0xBB, 0xCC];
            peer.send_to(&payload, our_local_addr).expect("peer sendto");
        }

        // Verify the drain picked them up.
        for i in 0u8..5 {
            let pkt = tokio::time::timeout(Duration::from_millis(500), rx.recv())
                .await
                .unwrap_or_else(|_| panic!("timeout waiting for packet {i}"))
                .expect("packet channel closed");
            assert_eq!(pkt.transport_id, transport_id);
            assert_eq!(pkt.data.len(), 4);
            assert_eq!(pkt.data[0], i, "packet {i} payload mismatch");
        }
        let counted = stats.snapshot();
        assert_eq!(
            counted.packets_recv, 5,
            "the drain did not count what it delivered"
        );
        assert_eq!(counted.bytes_recv, 20);
        // Drop the drain handle — should stop the thread within one
        // poll iteration.
    }

    #[tokio::test]
    async fn the_connected_drain_drops_punch_packets() {
        let peer = UdpSocket::bind("127.0.0.1:0").expect("bind peer");
        let peer_addr = peer.local_addr().expect("peer local_addr");
        let local_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let owned =
            crate::transport::udp::open_connected_fd(local_addr, peer_addr, 1 << 20, 1 << 20, None)
                .expect("open_connected_fd");
        let socket = Arc::new(ConnectedPeerSocket::from_fd(owned, peer_addr, local_addr));
        let our_local_addr = bound_v4_addr(&socket);
        let (tx, mut rx) = mpsc::channel::<ReceivedPacket>(64);
        let stats = Arc::new(UdpStats::new());
        let _drain = PeerRecvDrain::spawn(
            socket.clone(),
            TransportId::new(42),
            peer_addr,
            1357,
            tx,
            stats.clone(),
            None,
        )
        .expect("PeerRecvDrain::spawn");

        let probe = [0x4E, 0x50, 0x54, 0x43, 0, 0, 0, 1, 0xAA, 0xBB];
        peer.send_to(&probe, our_local_addr).expect("send probe");
        peer.send_to(&[0x00, 0x11, 0x22, 0x33], our_local_addr)
            .expect("send packet");

        let first = tokio::time::timeout(Duration::from_millis(500), rx.recv())
            .await
            .expect("timeout waiting for a packet")
            .expect("packet channel closed");
        assert_eq!(first.data, vec![0x00, 0x11, 0x22, 0x33], "probe delivered");
        assert_eq!(
            stats.snapshot().packets_recv,
            2,
            "the drain counts what it drops as well as what it delivers"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn socket_error_is_consumed_so_poll_does_not_spin() {
        let closed_peer = UdpSocket::bind("127.0.0.1:0").expect("bind closed peer");
        let peer_addr = closed_peer.local_addr().expect("closed peer local_addr");
        // Bind before closing the peer, so the kernel cannot hand this socket
        // the port just freed and leave it connected to itself.
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind connected socket");
        drop(closed_peer);
        socket.connect(peer_addr).expect("connect to closed peer");
        socket
            .set_nonblocking(true)
            .expect("set connected socket nonblocking");

        let fd = socket.as_raw_fd();
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // Send on every round, not once. Libtest runs tests as threads of one
        // process, and a sibling test that runs a program forks a child holding
        // a copy of every open descriptor until it execs; while a child holds
        // the dropped peer's port, a datagram to it draws no ICMP port
        // unreachable, so a single send can leave the socket with no error.
        let mut saw_error = false;
        for _ in 0..100 {
            match socket.send(&[0xA5]) {
                Ok(_) => {}
                // The send took the error an earlier round's datagram left
                // after that round's poll gave up; this round draws another.
                Err(e) if e.raw_os_error() == Some(libc::ECONNREFUSED) => continue,
                Err(e) => panic!("send to closed peer: {e}"),
            }
            pfd.revents = 0;
            let r = unsafe { libc::poll(&mut pfd, 1, 10) };
            assert!(r >= 0, "poll failed: {}", io::Error::last_os_error());
            if pfd.revents & libc::POLLERR != 0 {
                saw_error = true;
                break;
            }
        }
        assert!(saw_error, "connected UDP socket should report POLLERR");
        assert_eq!(
            pfd.revents & libc::POLLIN,
            0,
            "regression setup expects socket error without readable data"
        );

        let err = take_socket_error(fd)
            .expect("take socket error")
            .expect("pending socket error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNREFUSED));

        pfd.revents = 0;
        let r = unsafe { libc::poll(&mut pfd, 1, 0) };
        assert!(r >= 0, "poll after SO_ERROR failed");
        assert_eq!(
            pfd.revents & libc::POLLERR,
            0,
            "SO_ERROR must be consumed so poll stops waking in a tight loop"
        );
    }
}
