//! UDP socket implementation for Windows.
//!
//! Uses `socket2::Socket` for configuration and `tokio::net::UdpSocket`
//! for async I/O. Neither kernel drop counting nor receive batching is
//! available, so this backend shares no code with the Unix one beyond the
//! type names it exports.

use crate::transport::TransportError;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::os::windows::io::AsRawSocket;
use std::sync::Arc;
use tracing::warn;
use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, SOCKET, SOCKET_ERROR, WSAIoctl};

/// UDP socket wrapper (Windows).
///
/// Uses `socket2::Socket` for configuration and `tokio::net::UdpSocket`
/// for async I/O. Kernel drop counting is not available on Windows;
/// the drops field always returns 0.
pub struct UdpRawSocket {
    inner: Socket,
    local_addr: SocketAddr,
}

impl UdpRawSocket {
    /// [`open`](Self::open); naming an interface is not supported here.
    pub fn open_on_interface(
        bind_addr: SocketAddr,
        recv_buf_size: usize,
        send_buf_size: usize,
        interface: Option<&str>,
    ) -> Result<Self, TransportError> {
        if let Some(name) = interface {
            return Err(TransportError::NotSupported(format!(
                "udp.interface ({name}) is supported on Linux and macOS only"
            )));
        }
        Self::open(bind_addr, recv_buf_size, send_buf_size)
    }

    /// Create, bind, and configure a UDP socket.
    ///
    /// Sets non-blocking mode and configures buffer sizes. The socket
    /// is bound immediately so `local_addr()` returns the actual
    /// assigned address (important when binding to port 0).
    pub fn open(
        bind_addr: SocketAddr,
        recv_buf_size: usize,
        send_buf_size: usize,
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

        sock.bind(&bind_addr.into())
            .map_err(|e| TransportError::StartFailed(format!("bind failed: {}", e)))?;
        ignore_port_unreachable(&sock);

        // Set socket buffer sizes
        sock.set_recv_buffer_size(recv_buf_size)
            .map_err(|e| TransportError::StartFailed(format!("set recv buffer: {}", e)))?;
        sock.set_send_buffer_size(send_buf_size)
            .map_err(|e| TransportError::StartFailed(format!("set send buffer: {}", e)))?;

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
        })
    }

    /// Adopt an existing bound UDP socket.
    pub fn adopt(
        socket: std::net::UdpSocket,
        recv_buf_size: usize,
        send_buf_size: usize,
    ) -> Result<Self, TransportError> {
        let sock = Socket::from(socket);

        sock.set_nonblocking(true)
            .map_err(|e| TransportError::StartFailed(format!("set nonblocking failed: {}", e)))?;
        ignore_port_unreachable(&sock);

        sock.set_recv_buffer_size(recv_buf_size)
            .map_err(|e| TransportError::StartFailed(format!("set recv buffer: {}", e)))?;
        sock.set_send_buffer_size(send_buf_size)
            .map_err(|e| TransportError::StartFailed(format!("set send buffer: {}", e)))?;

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

    /// Get the actual receive buffer size.
    pub fn recv_buffer_size(&self) -> Result<usize, TransportError> {
        self.inner
            .recv_buffer_size()
            .map_err(|e| TransportError::StartFailed(format!("get recv buffer: {}", e)))
    }

    /// Get the actual send buffer size.
    pub fn send_buffer_size(&self) -> Result<usize, TransportError> {
        self.inner
            .send_buffer_size()
            .map_err(|e| TransportError::StartFailed(format!("get send buffer: {}", e)))
    }

    /// Wrap this socket in an async wrapper for tokio I/O.
    pub fn into_async(self) -> Result<AsyncUdpSocket, TransportError> {
        let std_socket: std::net::UdpSocket = self.inner.into();
        let tokio_socket = tokio::net::UdpSocket::from_std(std_socket)
            .map_err(|e| TransportError::StartFailed(format!("tokio socket failed: {}", e)))?;

        Ok(AsyncUdpSocket {
            inner: Arc::new(tokio_socket),
        })
    }
}

/// Stop an ICMP port-unreachable from failing the socket's next receive.
///
/// By default Windows reports a port-unreachable answering any datagram the
/// socket sent as `WSAECONNRESET` on its next `recv_from`. The transport's
/// socket is shared by every peer, so one unreachable address would put errors
/// into the receive loop that all the other peers' traffic arrives through; the
/// Nostr traversal socket probes several candidate addresses, so one closed
/// target would fail the receives the peer's probe arrives on.
/// `SIO_UDP_CONNRESET` set to false turns the report off. A socket that refuses
/// it still works and still sees the errors, so a failure is logged rather than
/// returned.
pub(crate) fn ignore_port_unreachable(sock: &impl AsRawSocket) {
    let report: u32 = 0;
    let mut returned: u32 = 0;
    // SAFETY: the socket is open for the duration of the call, the input
    // buffer is a live u32 of the stated size, no output buffer is passed, and
    // the call is synchronous (no OVERLAPPED, no completion routine).
    let rc = unsafe {
        WSAIoctl(
            sock.as_raw_socket() as SOCKET,
            SIO_UDP_CONNRESET,
            (&report as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if rc == SOCKET_ERROR {
        // Read before `warn!`, whose level and dispatcher checks run first and
        // could replace the error code WSAIoctl left.
        let err = std::io::Error::last_os_error();
        warn!(
            error = %err,
            "Could not turn off ICMP port-unreachable reports on the UDP socket"
        );
    }
}

/// Async UDP socket wrapper (Windows).
///
/// Uses `tokio::net::UdpSocket` directly. Kernel drop counting
/// is not available; the drops field always returns 0.
#[derive(Clone)]
pub struct AsyncUdpSocket {
    inner: Arc<tokio::net::UdpSocket>,
}

impl AsyncUdpSocket {
    /// Send a payload to a destination address.
    pub async fn send_to(&self, data: &[u8], dest: &SocketAddr) -> Result<usize, TransportError> {
        self.inner
            .send_to(data, dest)
            .await
            .map_err(crate::transport::send_error)
    }

    /// Receive a payload, source address, kernel drop counter, and whether
    /// the datagram was cut to fit `buf`.
    ///
    /// Returns `(bytes_read, source_addr, 0, false)`. The drops field is
    /// always 0 on Windows since kernel drop counting is not available. The
    /// truncated field is always false: Winsock reports a datagram larger
    /// than `buf` as a `WSAEMSGSIZE` error rather than as a short read, so
    /// it surfaces here as `Err` and is never delivered cut short.
    pub async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, SocketAddr, u32, bool), TransportError> {
        let (n, addr) = self
            .inner
            .recv_from(buf)
            .await
            .map_err(|e| TransportError::RecvFailed(format!("{}", e)))?;
        Ok((n, addr, 0, false))
    }
}
