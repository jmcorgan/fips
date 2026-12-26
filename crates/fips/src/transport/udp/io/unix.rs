//! UDP socket implementation shared by every Unix target.
//!
//! Everything here is platform-independent within Unix: socket creation,
//! adoption, buffer sizing, the synchronous send/receive calls, and the
//! `AsyncFd`-based async wrapper. The three points where behaviour genuinely
//! differs per OS — enabling the kernel drop counter, sizing and parsing the
//! ancillary control buffer, and batched receive — are delegated to the `sys`
//! module selected below.

use crate::transport::TransportError;
use crate::transport::sockbuf::{self, Buffer};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::{Arc, Weak};
use tokio::io::unix::AsyncFd;
use tracing::warn;

#[cfg(target_os = "linux")]
use super::linux as sys;
#[cfg(target_os = "macos")]
use super::macos as sys;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use super::unix_other as sys;

/// Size a listen socket's receive and send buffers, warning when the
/// kernel grants less than asked.
///
/// Forced past the `net.core` ceiling where the process may (Linux, with
/// `CAP_NET_ADMIN`), plain otherwise. Fails the setup only when a buffer
/// could not be sized at all.
fn size_buffers(
    fd: RawFd,
    recv_buf_size: usize,
    send_buf_size: usize,
) -> Result<(), TransportError> {
    let recv = sockbuf::set_buffer(fd, Buffer::Recv, recv_buf_size)
        .map_err(|e| TransportError::StartFailed(format!("set recv buffer: {}", e)))?;
    let send = sockbuf::set_buffer(fd, Buffer::Send, send_buf_size)
        .map_err(|e| TransportError::StartFailed(format!("set send buffer: {}", e)))?;
    if recv.clamped() {
        warn!(
            requested = recv.requested,
            actual = recv.actual,
            "UDP recv buffer clamped by kernel (grant CAP_NET_ADMIN or \
             increase net.core.rmem_max)"
        );
    }
    if send.clamped() {
        warn!(
            requested = send.requested,
            actual = send.actual,
            "UDP send buffer clamped by kernel (grant CAP_NET_ADMIN or \
             increase net.core.wmem_max)"
        );
    }
    Ok(())
}

/// Maximum number of datagrams a single recvmmsg / recvmsg_x / sendmmsg
/// syscall will pull from / push to the kernel. Tuned to amortise syscall +
/// per-task-wakeup overhead across a useful burst without blowing the
/// stack (each slot owns an mmsghdr/msghdr_x + sockaddr_storage + iovec).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) const BATCH_SIZE: usize = 32;

/// Receive buffer aligned for the `cmsghdr` at its start.
#[repr(C)]
pub(super) union CmsgBuf {
    bytes: [u8; sys::CMSG_BUF_SIZE],
    // Do not remove this field, it is there to ensure proper alignment!
    _align: libc::cmsghdr,
}

impl CmsgBuf {
    pub(super) fn new() -> Self {
        Self {
            bytes: [0; sys::CMSG_BUF_SIZE],
        }
    }

    /// Start of the buffer, for `msg_control`.
    pub(super) fn as_mut_ptr(&mut self) -> *mut libc::c_void {
        (self as *mut Self).cast()
    }
}

/// Wrapper around a `socket2::Socket` providing sync send/recv with
/// `SO_RXQ_OVFL` ancillary data parsing.
pub struct UdpRawSocket {
    inner: Socket,
    local_addr: SocketAddr,
    /// Dropped after `inner`, since fields drop in the order written, so an
    /// [`AsyncUdpSocket::watch`] that finds it gone knows the descriptor is
    /// closed.
    open: Arc<()>,
}

impl UdpRawSocket {
    /// Create, bind, and configure a UDP socket.
    ///
    /// Enables `SO_RXQ_OVFL` for kernel drop counting (non-fatal if
    /// unsupported). Sets non-blocking mode for async integration.
    #[cfg(test)]
    pub fn open(
        bind_addr: SocketAddr,
        recv_buf_size: usize,
        send_buf_size: usize,
    ) -> Result<Self, TransportError> {
        Self::open_on_interface(bind_addr, recv_buf_size, send_buf_size, None)
    }

    /// [`open`](Self::open), bound to `interface` if one is named.
    ///
    /// Linux: `SO_BINDTODEVICE`, both directions. macOS: `IP_BOUND_IF` /
    /// `IPV6_BOUND_IF`, egress only. Elsewhere naming an interface is an
    /// error rather than a silent no-op.
    pub fn open_on_interface(
        bind_addr: SocketAddr,
        recv_buf_size: usize,
        send_buf_size: usize,
        interface: Option<&str>,
    ) -> Result<Self, TransportError> {
        let domain = if bind_addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| TransportError::StartFailed(format!("socket create failed: {}", e)))?;

        sock.set_nonblocking(true)
            .map_err(|e| TransportError::StartFailed(format!("set nonblocking failed: {}", e)))?;

        if let Some(name) = interface {
            super::bind_device::bind_to_interface(sock.as_raw_fd(), name, bind_addr.is_ipv4())
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::Unsupported {
                        TransportError::NotSupported(e.to_string())
                    } else {
                        TransportError::StartFailed(e.to_string())
                    }
                })?;
        }

        sock.bind(&bind_addr.into())
            .map_err(|e| TransportError::StartFailed(format!("bind failed: {}", e)))?;

        // SO_REUSEPORT lets per-peer `ConnectedPeerSocket`s bind to the same
        // port this listen socket holds; without it the connected-UDP
        // activation handler fails with EADDRINUSE on Linux and every
        // outbound packet falls back to the wildcard listen socket, losing
        // the kernel 5-tuple cache benefit and most of the multihop
        // forwarding throughput gain.
        //
        // Set AFTER bind, deliberately. The flags mean different things
        // either side of it: before bind, "the kernel may give me a port
        // another socket already holds", which for the `outbound_only`
        // `0.0.0.0:0` bind means duplicate ephemeral ports, and for a
        // configured port means a second daemon silently shares it instead
        // of failing to start; after bind, "another socket may later join my
        // port", which is the only half the fast path needs. A joiner still
        // binds successfully against a holder flagged after its own bind.
        let _ = sock.set_reuse_port(true);
        let _ = sock.set_reuse_address(true);

        size_buffers(sock.as_raw_fd(), recv_buf_size, send_buf_size)?;

        sys::enable_drop_counting(sock.as_raw_fd());

        let local_addr = sock
            .local_addr()
            .map_err(|e| TransportError::StartFailed(format!("get local addr: {}", e)))?
            .as_socket()
            .ok_or_else(|| {
                TransportError::StartFailed("local address is not an IP socket".into())
            })?;

        Ok(Self {
            inner: sock,
            local_addr,
            open: Arc::new(()),
        })
    }

    /// Adopt an existing bound UDP socket.
    ///
    /// This preserves socket identity/NAT mapping created by bootstrap code.
    /// The adopted socket is also made joinable by per-peer connected
    /// sockets, which bind its local address.
    pub fn adopt(
        socket: std::net::UdpSocket,
        recv_buf_size: usize,
        send_buf_size: usize,
    ) -> Result<Self, TransportError> {
        let sock = Socket::from(socket);

        sock.set_nonblocking(true)
            .map_err(|e| TransportError::StartFailed(format!("set nonblocking failed: {}", e)))?;

        // A per-peer connected socket later binds this socket's own address,
        // and the kernel admits that joiner only when the holder carries a
        // reuse flag too. The socket arrives already bound, so setting the
        // flags here cannot change which port it was given, unlike flags set
        // ahead of a port-zero bind; see the comment in `open`. Best-effort,
        // as there: without them only the connected fast path is refused.
        let _ = sock.set_reuse_port(true);
        let _ = sock.set_reuse_address(true);

        size_buffers(sock.as_raw_fd(), recv_buf_size, send_buf_size)?;

        sys::enable_drop_counting(sock.as_raw_fd());

        let local_addr = sock
            .local_addr()
            .map_err(|e| TransportError::StartFailed(format!("get local addr: {}", e)))?
            .as_socket()
            .ok_or_else(|| {
                TransportError::StartFailed("local address is not an IP socket".into())
            })?;

        Ok(Self {
            inner: sock,
            local_addr,
            open: Arc::new(()),
        })
    }

    /// Get the local bound address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Whether an IPv6 socket is restricted to IPv6 (`IPV6_V6ONLY`), so a
    /// wildcard `[::]` bind receives no IPv4. Read from the socket, since the
    /// default follows the host (`net.ipv6.bindv6only`). `false` for an IPv4
    /// socket, and when the option cannot be read.
    pub fn only_v6(&self) -> bool {
        self.local_addr.is_ipv6() && self.inner.only_v6().unwrap_or(false)
    }

    /// Get the actual receive buffer size granted by the kernel.
    pub fn recv_buffer_size(&self) -> Result<usize, TransportError> {
        self.inner
            .recv_buffer_size()
            .map_err(|e| TransportError::StartFailed(format!("get recv buffer: {}", e)))
    }

    /// Get the actual send buffer size granted by the kernel.
    pub fn send_buffer_size(&self) -> Result<usize, TransportError> {
        self.inner
            .send_buffer_size()
            .map_err(|e| TransportError::StartFailed(format!("get send buffer: {}", e)))
    }

    /// Synchronous send to a destination address.
    ///
    /// Returns the number of bytes sent, or an `io::Error`.
    pub fn send_to(&self, data: &[u8], dest: &SocketAddr) -> std::io::Result<usize> {
        let dest: socket2::SockAddr = (*dest).into();
        self.inner.send_to(data, &dest)
    }

    /// Synchronous receive with `SO_RXQ_OVFL` ancillary data parsing.
    ///
    /// Returns `(bytes_read, source_addr, kernel_drops, truncated)`. The
    /// `kernel_drops` value is a cumulative counter since socket creation; it
    /// is 0 if `SO_RXQ_OVFL` is not supported. `truncated` is set when the
    /// datagram did not fit `buf`, whose bytes are then only the part that
    /// fit.
    ///
    /// The production receive path on Linux/macOS uses `recv_batch`
    /// (recvmmsg / recvmsg_x); this single-packet variant remains for
    /// other unix targets and for the local `tests` module.
    #[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
    pub fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr, u32, bool)> {
        let fd = self.inner.as_raw_fd();

        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };

        let mut cmsg_buf = CmsgBuf::new();

        let mut src_addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = &mut src_addr as *mut _ as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = cmsg_buf.as_mut_ptr();
        msg.msg_controllen = sys::CMSG_BUF_SIZE as _;

        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Parse source address from sockaddr_storage
        let addr = sockaddr_to_socket_addr(&src_addr)?;

        let drops = sys::parse_drops(&msg);
        let truncated = msg.msg_flags & libc::MSG_TRUNC != 0;

        Ok((n as usize, addr, drops, truncated))
    }

    /// Receive up to `BATCH_SIZE` datagrams in a single syscall —
    /// `recvmmsg` on Linux, `recvmsg_x` on macOS. See the per-platform
    /// implementations for the full `(count, drops)` and `truncated`
    /// contract.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn recv_batch(
        &self,
        bufs: &mut [&mut [u8]],
        addrs: &mut [Option<SocketAddr>],
        lens: &mut [usize],
        truncated: &mut [bool],
    ) -> std::io::Result<(usize, u32)> {
        sys::recv_batch(self.inner.as_raw_fd(), bufs, addrs, lens, truncated)
    }

    /// Wrap this socket in a tokio `AsyncFd` for async I/O.
    pub fn into_async(self) -> Result<AsyncUdpSocket, TransportError> {
        // SAFETY: the `socket2::Socket` inside owns its descriptor and closes
        // it only on drop, and `AsyncUdpSocket` never reaches it mutably, so
        // the descriptor stays open and unchanged for the life of the `AsyncFd`.
        let async_fd = unsafe { AsyncFd::register(self) }
            .map_err(|e| TransportError::StartFailed(format!("AsyncFd::register failed: {}", e)))?;
        Ok(AsyncUdpSocket {
            inner: Arc::new(async_fd),
        })
    }
}

impl AsRawFd for UdpRawSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }
}

/// Async wrapper around `UdpRawSocket` using tokio's `AsyncFd`.
///
/// `Arc`-shareable between send and receive tasks. `AsyncFd<T>` is
/// `Sync` when `T: Send`, which `socket2::Socket` satisfies.
#[derive(Clone)]
pub struct AsyncUdpSocket {
    inner: Arc<AsyncFd<UdpRawSocket>>,
}

impl AsRawFd for AsyncUdpSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.get_ref().as_raw_fd()
    }
}

impl AsyncUdpSocket {
    /// A handle that does not keep the socket open and tells whether it
    /// still is: its strong count is 0 once the descriptor is closed.
    pub(crate) fn watch(&self) -> Weak<()> {
        Arc::downgrade(&self.inner.get_ref().open)
    }

    /// Send a payload to a destination address.
    pub async fn send_to(&self, data: &[u8], dest: &SocketAddr) -> Result<usize, TransportError> {
        loop {
            let mut guard = self
                .inner
                .writable()
                .await
                .map_err(|e| TransportError::SendFailed(format!("writable wait: {}", e)))?;

            match guard.try_io(|inner| inner.get_ref().send_to(data, dest)) {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(e)) => return Err(crate::transport::send_error(e)),
                Err(_would_block) => continue,
            }
        }
    }

    /// Receive a payload, source address, kernel drop counter, and whether
    /// the datagram was cut to fit `buf`.
    ///
    /// Returns `(bytes_read, source_addr, kernel_drops, truncated)`. On
    /// Linux/macOS the production receive path uses `recv_batch`; this
    /// single-packet variant remains for other unix targets and for the local
    /// `tests` module.
    #[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
    pub async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, SocketAddr, u32, bool), TransportError> {
        loop {
            let mut guard = self
                .inner
                .readable()
                .await
                .map_err(|e| TransportError::RecvFailed(format!("readable wait: {}", e)))?;

            match guard.try_io(|inner| inner.get_ref().recv_from(buf)) {
                Ok(Ok(result)) => return Ok(result),
                Ok(Err(e)) => return Err(TransportError::RecvFailed(format!("{}", e))),
                Err(_would_block) => continue,
            }
        }
    }

    /// Drain up to `BATCH_SIZE` datagrams from the kernel via
    /// `recvmmsg` (Linux) or `recvmsg_x` (macOS). Returns
    /// `(count, kernel_drops)`; same buffer / addr / len / truncated
    /// contract as `UdpRawSocket::recv_batch`. `kernel_drops` is always 0 on
    /// macOS.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub async fn recv_batch(
        &self,
        bufs: &mut [&mut [u8]],
        addrs: &mut [Option<SocketAddr>],
        lens: &mut [usize],
        truncated: &mut [bool],
    ) -> Result<(usize, u32), TransportError> {
        loop {
            let mut guard = self
                .inner
                .readable()
                .await
                .map_err(|e| TransportError::RecvFailed(format!("readable wait: {}", e)))?;

            match guard.try_io(|inner| inner.get_ref().recv_batch(bufs, addrs, lens, truncated)) {
                Ok(Ok((0, _))) => {
                    // Spurious wakeup or no datagrams ready — yield
                    // back to the reactor instead of busy-looping.
                    guard.clear_ready();
                    continue;
                }
                Ok(Ok(result)) => return Ok(result),
                Ok(Err(e)) => return Err(TransportError::RecvFailed(format!("{}", e))),
                Err(_would_block) => continue,
            }
        }
    }
}

/// Convert a `libc::sockaddr_storage` to `std::net::SocketAddr`.
pub(super) fn sockaddr_to_socket_addr(
    storage: &libc::sockaddr_storage,
) -> std::io::Result<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let addr: &libc::sockaddr_in =
                unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let port = u16::from_be(addr.sin_port);
            Ok(SocketAddr::from((ip, port)))
        }
        libc::AF_INET6 => {
            let addr: &libc::sockaddr_in6 =
                unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
            let port = u16::from_be(addr.sin6_port);
            // Carry `sin6_scope_id` through. A link-local source (fe80::/10)
            // identifies a host only together with its interface scope — the
            // same address can be present on several interfaces — so an
            // address parsed without it cannot be replied to. Sources outside
            // the link-local range carry scope 0, for which this is identical
            // to the unscoped form.
            Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                port,
                0,
                addr.sin6_scope_id,
            )))
        }
        family => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsupported address family: {}", family),
        )),
    }
}

#[cfg(test)]
#[path = "tests/unix.rs"]
mod truncation_tests;

#[cfg(test)]
mod tests {
    use super::sockaddr_to_socket_addr;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    /// Build an `AF_INET6` `sockaddr_storage` the way the kernel fills one in
    /// on receive: network-order port, raw address bytes, host-order scope.
    fn sockaddr_v6(ip: Ipv6Addr, port: u16, scope_id: u32) -> libc::sockaddr_storage {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        // SAFETY: `sockaddr_storage` is defined to be large enough for, and
        // aligned for, every concrete `sockaddr_*`; we write the `AF_INET6`
        // variant and then tag `ss_family` to match.
        let addr = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = port.to_be();
        addr.sin6_addr = libc::in6_addr {
            s6_addr: ip.octets(),
        };
        addr.sin6_scope_id = scope_id;
        storage
    }

    fn sockaddr_v4(ip: Ipv4Addr, port: u16) -> libc::sockaddr_storage {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        // SAFETY: as above, for the `AF_INET` variant.
        let addr = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = port.to_be();
        addr.sin_addr = libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        };
        storage
    }

    /// The regression this function exists to prevent: a link-local source is
    /// routable only with its interface scope, so dropping `sin6_scope_id`
    /// leaves an address that cannot be replied to. Every address on a Wi-Fi
    /// Aware NDP interface is link-local, so losing it there stalls the Noise
    /// handshake — msg1 arrives, msg2 has nowhere to go.
    #[test]
    fn link_local_source_keeps_its_scope_id() {
        let ip: Ipv6Addr = "fe80::1".parse().unwrap();
        let storage = sockaddr_v6(ip, 4871, 42);

        match sockaddr_to_socket_addr(&storage).expect("AF_INET6 converts") {
            SocketAddr::V6(addr) => {
                assert_eq!(*addr.ip(), ip);
                assert_eq!(addr.port(), 4871);
                assert_eq!(addr.scope_id(), 42, "scope id must survive conversion");
            }
            other => panic!("expected V6, got {other:?}"),
        }
    }

    /// A scoped address is not equal to its unscoped twin, which is precisely
    /// why the bug was silent: both parse, both look right in a log line, and
    /// only the reply fails.
    #[test]
    fn scoped_and_unscoped_addresses_are_distinct() {
        let ip: Ipv6Addr = "fe80::1".parse().unwrap();
        let scoped = sockaddr_to_socket_addr(&sockaddr_v6(ip, 4871, 42)).unwrap();
        let unscoped = sockaddr_to_socket_addr(&sockaddr_v6(ip, 4871, 0)).unwrap();
        assert_ne!(scoped, unscoped);
    }

    /// Sources outside the link-local range carry scope 0, and must convert
    /// exactly as they did before.
    #[test]
    fn global_v6_source_is_unchanged() {
        let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let addr = sockaddr_to_socket_addr(&sockaddr_v6(ip, 4871, 0)).unwrap();
        assert_eq!(addr, SocketAddr::from((ip, 4871)));
    }

    #[test]
    fn v4_source_is_unchanged() {
        let ip = Ipv4Addr::new(192, 168, 8, 238);
        let addr = sockaddr_to_socket_addr(&sockaddr_v4(ip, 2121)).unwrap();
        assert_eq!(addr, SocketAddr::from((ip, 2121)));
    }

    #[test]
    fn unsupported_family_is_an_error() {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        storage.ss_family = libc::AF_UNIX as libc::sa_family_t;
        assert!(sockaddr_to_socket_addr(&storage).is_err());
    }
}
