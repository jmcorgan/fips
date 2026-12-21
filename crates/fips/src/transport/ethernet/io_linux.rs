//! AF_PACKET socket creation, binding, and ioctl helpers (Linux).

use crate::transport::TransportError;
use crate::transport::sockbuf::{self, Buffer};
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use tracing::warn;

/// Wrapper around an AF_PACKET SOCK_DGRAM file descriptor.
///
/// Owns the fd and closes it on drop. Provides synchronous send/recv
/// methods used by the async wrappers via `AsyncFd`.
pub struct PacketSocket {
    fd: RawFd,
    if_index: i32,
    ethertype: u16,
}

impl PacketSocket {
    /// Create and bind an AF_PACKET SOCK_DGRAM socket.
    ///
    /// Returns an error with a clear message if CAP_NET_RAW is missing.
    pub fn open(interface: &str, ethertype: u16) -> Result<Self, TransportError> {
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM,
                (ethertype).to_be() as i32,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EPERM) {
                return Err(TransportError::StartFailed(
                    "AF_PACKET requires CAP_NET_RAW capability \
                     (run as root or use: setcap cap_net_raw=ep <binary>)"
                        .into(),
                ));
            }
            return Err(TransportError::StartFailed(format!(
                "socket(AF_PACKET) failed: {}",
                err
            )));
        }
        // SAFETY: socket returned a new descriptor, owned only by this guard
        // until construction succeeds. Every setup error closes it on drop.
        let owned_fd = unsafe { OwnedFd::from_raw_fd(fd) };

        // Look up interface index
        let if_index = get_if_index(fd, interface)?;

        // Bind to the interface
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = ethertype.to_be();
        sll.sll_ifindex = if_index;

        let ret = unsafe {
            libc::bind(
                fd,
                &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            // The interface can disappear between the index lookup and the
            // bind. That is absence arriving a few microseconds late, not a
            // configuration fault, so it reports as absence.
            if matches!(err.raw_os_error(), Some(libc::ENODEV) | Some(libc::ENXIO)) {
                return Err(TransportError::InterfaceUnavailable {
                    interface: interface.to_string(),
                });
            }
            return Err(TransportError::StartFailed(format!(
                "bind(AF_PACKET, {}) failed: {}",
                interface, err
            )));
        }

        // Set non-blocking for async integration
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            let err = std::io::Error::last_os_error();
            return Err(TransportError::StartFailed(format!(
                "fcntl(F_GETFL) failed: {}",
                err
            )));
        }
        let ret = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            return Err(TransportError::StartFailed(format!(
                "fcntl(F_SETFL, O_NONBLOCK) failed: {}",
                err
            )));
        }

        Ok(Self {
            fd: owned_fd.into_raw_fd(),
            if_index,
            ethertype,
        })
    }

    /// Get the interface index.
    pub fn if_index(&self) -> i32 {
        self.if_index
    }

    /// The index the kernel has the socket bound to now. It is the index
    /// given at bind until the interface is unregistered, by a delete or a
    /// move to another network namespace; the kernel then unhooks the socket
    /// and reports -1, even after the interface returns with the same index.
    /// Falls back to the bind-time index if the kernel cannot be asked.
    pub fn bound_index(&self) -> i32 {
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        // SAFETY: `sll` and `len` describe a writable sockaddr_ll buffer.
        let ret = unsafe {
            libc::getsockname(
                self.fd,
                &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                &mut len,
            )
        };
        if ret < 0 {
            return self.if_index;
        }
        sll.sll_ifindex
    }

    /// Get the local MAC address of the bound interface.
    pub fn local_mac(&self) -> Result<[u8; 6], TransportError> {
        get_mac_addr(self.fd, self.if_index)
    }

    /// Get the interface MTU.
    pub fn interface_mtu(&self) -> Result<u16, TransportError> {
        get_if_mtu(self.fd, self.if_index)
    }

    /// Set the socket receive buffer size.
    ///
    /// Forced past `net.core.rmem_max` where the process may: the kernel's
    /// default ceiling holds a few milliseconds of frames at the rates a
    /// cable carries, and a full buffer drops the rest before the node reads
    /// them. Warns when the kernel grants less than asked, and fails only
    /// when no size could be set at all.
    pub fn set_recv_buffer_size(&self, size: usize) -> Result<(), TransportError> {
        self.set_buffer(Buffer::Recv, size, "net.core.rmem_max")
    }

    /// Set the socket send buffer size, as [`Self::set_recv_buffer_size`]
    /// does the receive buffer.
    pub fn set_send_buffer_size(&self, size: usize) -> Result<(), TransportError> {
        self.set_buffer(Buffer::Send, size, "net.core.wmem_max")
    }

    /// Size one buffer through the shared helper and warn when clamped.
    fn set_buffer(&self, which: Buffer, size: usize, ceiling: &str) -> Result<(), TransportError> {
        let granted = sockbuf::set_buffer(self.fd, which, size).map_err(|e| {
            TransportError::StartFailed(format!("setsockopt({which:?} buffer) failed: {e}"))
        })?;
        if granted.clamped() {
            warn!(
                buffer = ?which,
                requested = granted.requested,
                actual = granted.actual,
                "Ethernet socket buffer clamped by kernel (grant CAP_NET_ADMIN \
                 or increase {ceiling})"
            );
        }
        Ok(())
    }

    /// Take the count of frames the kernel dropped at this socket since the
    /// previous call, because its receive buffer was full.
    ///
    /// `PACKET_STATISTICS` resets the kernel's counters on every read, so the
    /// count belongs to whoever reads it. The transport reads it once per
    /// congestion sample and adds it to its running total; a second reader
    /// would take drops the first one never sees.
    pub fn take_drops(&self) -> std::io::Result<u64> {
        let mut stats: libc::tpacket_stats = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::tpacket_stats>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                self.fd,
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                &mut stats as *mut libc::tpacket_stats as *mut libc::c_void,
                &mut len,
            )
        };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(u64::from(stats.tp_drops))
    }

    /// Send a payload to a destination MAC address.
    ///
    /// Returns the number of bytes sent, or an io::Error.
    pub fn send_to(&self, data: &[u8], dest_mac: &[u8; 6]) -> std::io::Result<usize> {
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = self.ethertype.to_be();
        sll.sll_ifindex = self.if_index;
        sll.sll_halen = 6;
        sll.sll_addr[..6].copy_from_slice(dest_mac);

        let ret = unsafe {
            libc::sendto(
                self.fd,
                data.as_ptr() as *const libc::c_void,
                data.len(),
                0,
                &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }

    /// Receive a payload and source MAC address.
    ///
    /// Returns (bytes_read, source_mac), or an io::Error.
    pub fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, [u8; 6])> {
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut sll_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;

        let ret = unsafe {
            libc::recvfrom(
                self.fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                &mut sll_len,
            )
        };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let mut src_mac = [0u8; 6];
        src_mac.copy_from_slice(&sll.sll_addr[..6]);

        Ok((ret as usize, src_mac))
    }
}

impl AsRawFd for PacketSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for PacketSocket {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

// ============================================================================
// ioctl helpers
// ============================================================================

/// Get the interface index by name.
fn get_if_index(_fd: RawFd, interface: &str) -> Result<i32, TransportError> {
    let c_name = std::ffi::CString::new(interface).map_err(|_| {
        TransportError::StartFailed(format!("invalid interface name: {}", interface))
    })?;

    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        // Absence, not a fault: the caller's presence watcher rebinds when the
        // interface shows up. See `TransportError::InterfaceUnavailable`.
        return Err(TransportError::InterfaceUnavailable {
            interface: interface.to_string(),
        });
    }
    Ok(idx as i32)
}

/// Get the MAC address of an interface by its index.
fn get_mac_addr(fd: RawFd, if_index: i32) -> Result<[u8; 6], TransportError> {
    // First get the interface name from the index
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };

    // Use if_indextoname to get the name
    let mut name_buf = [0u8; libc::IFNAMSIZ];
    let ret = unsafe {
        libc::if_indextoname(
            if_index as libc::c_uint,
            name_buf.as_mut_ptr() as *mut libc::c_char,
        )
    };
    if ret.is_null() {
        return Err(TransportError::StartFailed(format!(
            "if_indextoname({}) failed: {}",
            if_index,
            std::io::Error::last_os_error()
        )));
    }

    // Copy name into ifreq
    let name_len = name_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_buf.len());
    let copy_len = name_len.min(libc::IFNAMSIZ - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_buf.as_ptr(),
            ifr.ifr_name.as_mut_ptr() as *mut u8,
            copy_len,
        );
    }

    #[cfg(target_env = "musl")]
    let ioctl_req = libc::SIOCGIFHWADDR as libc::c_int;
    #[cfg(not(target_env = "musl"))]
    let ioctl_req = libc::SIOCGIFHWADDR as libc::c_ulong;
    let ret = unsafe { libc::ioctl(fd, ioctl_req, &mut ifr) };
    if ret < 0 {
        return Err(TransportError::StartFailed(format!(
            "ioctl(SIOCGIFHWADDR) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut mac = [0u8; 6];
    unsafe {
        let sa_data = ifr.ifr_ifru.ifru_hwaddr.sa_data;
        for (i, byte) in mac.iter_mut().enumerate() {
            *byte = sa_data[i] as u8;
        }
    }

    Ok(mac)
}

/// Get the MTU of an interface by its index.
fn get_if_mtu(fd: RawFd, if_index: i32) -> Result<u16, TransportError> {
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };

    // Get the interface name from index
    let mut name_buf = [0u8; libc::IFNAMSIZ];
    let ret = unsafe {
        libc::if_indextoname(
            if_index as libc::c_uint,
            name_buf.as_mut_ptr() as *mut libc::c_char,
        )
    };
    if ret.is_null() {
        return Err(TransportError::StartFailed(format!(
            "if_indextoname({}) failed: {}",
            if_index,
            std::io::Error::last_os_error()
        )));
    }

    let name_len = name_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_buf.len());
    let copy_len = name_len.min(libc::IFNAMSIZ - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_buf.as_ptr(),
            ifr.ifr_name.as_mut_ptr() as *mut u8,
            copy_len,
        );
    }

    #[cfg(target_env = "musl")]
    let ioctl_req = libc::SIOCGIFMTU as libc::c_int;
    #[cfg(not(target_env = "musl"))]
    let ioctl_req = libc::SIOCGIFMTU as libc::c_ulong;
    let ret = unsafe { libc::ioctl(fd, ioctl_req, &mut ifr) };
    if ret < 0 {
        return Err(TransportError::StartFailed(format!(
            "ioctl(SIOCGIFMTU) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mtu = unsafe { ifr.ifr_ifru.ifru_mtu } as u16;
    Ok(mtu)
}

#[cfg(test)]
#[path = "tests/io_linux.rs"]
mod drop_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_interface_does_not_leak_socket() {
        const CHILD: &str = "FIPS_TEST_PACKET_SOCKET_CHILD";
        if std::env::var_os(CHILD).is_none() {
            if PacketSocket::open("lo", 0x88b5).is_err() {
                // Unprivileged: every open fails at socket() before the paths
                // under test. Loud on a runner that claims privilege, so this
                // cannot go quiet.
                assert!(
                    std::env::var_os("FIPS_TEST_PRIVILEGED").is_none(),
                    "this runner declares FIPS_TEST_PRIVILEGED but cannot open a \
                     raw socket on lo: the descriptor leak check went unexercised"
                );
                return;
            }
            // Count descriptors in a separate process so concurrently running
            // tests cannot affect the result.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "transport::ethernet::io::platform::tests::invalid_interface_does_not_leak_socket",
                    "--include-ignored",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}\n{stderr}");
            // libtest exits 0 when the filter selects nothing, so require
            // that the child actually ran this test.
            assert!(
                stdout.contains("1 passed"),
                "child did not run the test:\n{stdout}\n{stderr}"
            );
            return;
        }

        let open_fds = || std::fs::read_dir("/proc/self/fd").unwrap().count();
        let before = open_fds();
        for interface in ["fips-missing-interface", "invalid\0interface"] {
            for _ in 0..8 {
                let result = PacketSocket::open(interface, 0x88b5);
                let expected = match &result {
                    Err(TransportError::InterfaceUnavailable { .. }) => true,
                    Err(TransportError::StartFailed(message)) => {
                        message.starts_with("invalid interface name:")
                    }
                    _ => false,
                };
                assert!(
                    expected,
                    "unexpected result for {interface:?}: {:?}",
                    result.as_ref().map(|_| "PacketSocket")
                );
            }
        }
        assert_eq!(open_fds(), before, "failed setup leaked a socket");
    }
}
