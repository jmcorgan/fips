//! The raw Ethernet socket, and what can be asked of an interface without one.
//!
//! The sockets themselves, `AF_PACKET` and BPF, are in `backend/`.

pub use super::backend::{AsyncPacketSocket, PacketSocket};
use crate::transport::TransportError;

/// Broadcast MAC address.
pub const ETHERNET_BROADCAST: [u8; 6] = [0xff; 6];

/// Whether the named interface exists and is administratively up.
///
/// Presence is `IFF_UP` — the interface exists and the operator has enabled
/// it — and deliberately **not** `IFF_RUNNING`.
///
/// Carrier is a different question from bindability, and only the second one
/// belongs in a bind gate. An `AF_PACKET` socket on a carrier-less bridge is
/// perfectly valid and starts carrying traffic the instant a member port comes
/// up, with no rebind: the socket outlives the carrier. Gating on `IFF_RUNNING`
/// bought nothing and cost three things —
///
/// - `br-lan` on a router with nothing plugged into its LAN ports is `UP` with
///   `NO-CARRIER`, so a perfectly healthy wifi-only router reported `Degraded`
///   forever;
/// - every carrier flap the socket would have survived became an unbind /
///   rebind cycle, which is churn the presence machine then has to damp;
/// - an 802.11s mesh interface that reports `RUNNING` only once it has peered
///   cannot peer, because peering needs beacons, which need a bound socket,
///   which the gate refuses. A deadlock reachable on shipped hardware.
///
/// The signal `IFF_RUNNING` does carry — "is anything plugged in" — is not
/// lost; it is reported alongside presence by [`interface_carrier`] and
/// surfaced in `show_transports`, where an operator can read it without it
/// steering the daemon.
///
/// `getifaddrs` rather than an `SIOCGIFFLAGS` ioctl: it needs no socket, so
/// the presence watcher can poll before any file descriptor exists, and it is
/// spelled the same on Linux and the BSDs.
pub fn interface_present(interface: &str) -> bool {
    interface_present_probe(interface).unwrap_or(false)
}

/// [`interface_present`], keeping "the probe failed" distinct from "absent".
///
/// `None` means the kernel would not answer. A caller deciding whether to
/// *bind* can treat that as absence and retry on the next tick, which is what
/// [`interface_present`] does. A caller deciding whether to *unbind* must not:
/// see [`interface_has_flags`].
pub fn interface_present_probe(interface: &str) -> Option<bool> {
    interface_has_flags(interface, libc::IFF_UP as u32)
}

/// The kernel's index for the named interface, or `None` if it does not exist.
///
/// A name is not a device, and neither is a name that is still there. Both
/// backends bind by index — `AF_PACKET` stores `sll_ifindex`, and a BPF
/// descriptor follows the device it was attached to — so an interface deleted
/// and recreated under the same name leaves the socket attached to a device
/// that no longer exists while the *name* resolves perfectly well. Comparing
/// the live index against the one captured at bind is what tells those apart.
pub fn interface_index(interface: &str) -> Option<u32> {
    let c_name = std::ffi::CString::new(interface).ok()?;
    // Cheaper than `getifaddrs`: one syscall, no allocation, no walk.
    match unsafe { libc::if_nametoindex(c_name.as_ptr()) } {
        0 => None,
        idx => Some(idx),
    }
}

/// Whether the named interface currently has carrier (`IFF_RUNNING`).
///
/// Reported, never acted on — see [`interface_present`]. `false` for an
/// interface that does not exist, which keeps "no carrier" and "no interface"
/// from being told apart here; presence answers that.
pub fn interface_carrier(interface: &str) -> bool {
    // Report-only, so a probe failure reads the same as no carrier.
    interface_has_flags(interface, (libc::IFF_UP | libc::IFF_RUNNING) as u32).unwrap_or(false)
}

/// Whether the named interface exists and has every flag in `wanted` set, or
/// `None` if the question could not be asked.
///
/// The `None` matters. `getifaddrs` is a netlink dump on Linux and it does
/// fail for reasons that have nothing to do with the interface — `ENOBUFS`
/// under memory pressure or a busy netlink socket, `EMFILE`/`ENFILE` under fd
/// exhaustion, since it opens a socket of its own. Answering `false` there
/// reports a present interface as gone, and a caller holding a live binding
/// would tear a working socket down over a transient syscall failure. Callers
/// that can tell the two apart should.
fn interface_has_flags(interface: &str, wanted: u32) -> Option<bool> {
    let Ok(c_name) = std::ffi::CString::new(interface) else {
        // An interior NUL is not a probe failure — no such interface can
        // exist, and no retry will change that.
        return Some(false);
    };

    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
        return None;
    }

    let mut matched = false;
    let mut cur = addrs;
    while !cur.is_null() {
        let entry = unsafe { &*cur };
        if !entry.ifa_name.is_null()
            && unsafe { libc::strcmp(entry.ifa_name, c_name.as_ptr()) } == 0
            && entry.ifa_flags & wanted == wanted
        {
            matched = true;
            break;
        }
        cur = entry.ifa_next;
    }

    unsafe { libc::freeifaddrs(addrs) };
    Some(matched)
}

/// The error for a failed call on the named interface, or on its index.
///
/// The interface can disappear at any point between the first lookup and the
/// last read of a start, and the kernel answers `ENODEV` or `ENXIO` from then
/// on. That is absence arriving late, not a fault, so it reports as absence
/// and the binder waits for the interface to return.
pub(super) fn interface_error(interface: &str, call: &str, err: std::io::Error) -> TransportError {
    match err.raw_os_error() {
        Some(libc::ENODEV | libc::ENXIO) => TransportError::InterfaceUnavailable {
            interface: interface.to_string(),
        },
        _ => TransportError::StartFailed(format!("{call} failed: {err}")),
    }
}

/// An interface MTU as the kernel reports it, held to what a `u16` can carry.
///
/// Linux gives loopback an MTU of 65536. Truncated, that reads as 0, and a
/// transport with an MTU of 0 refuses every frame. The kernel's value is
/// unsigned, though `ifreq` declares it signed.
pub(super) fn saturate_mtu(mtu: libc::c_int) -> u16 {
    u16::try_from(mtu as u32).unwrap_or(u16::MAX)
}

/// Outcome of `send_frame`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) enum SendOutcome {
    Sent,
    Stop,
}

/// Retry iterations spent yielding before the send loop starts sleeping.
///
/// A transiently full channel drains in microseconds, so yielding keeps the
/// saturated-path handoff rate uncapped, which is the whole reason this
/// module has a dedicated reader thread. Raising it burns more CPU against a
/// genuinely stuck consumer; lowering it puts a sleep in the common case.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const SEND_YIELD_SPINS: u32 = 64;

/// Longest the send loop sleeps between attempts on a full channel.
///
/// This bounds only how quickly a parked send notices a shutdown request that
/// closing the receiver has not already covered. Raising it delays that
/// notice; lowering it costs more wakeups under sustained backpressure.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const SEND_RETRY_MAX: std::time::Duration = std::time::Duration::from_millis(1);

/// Send one item, waiting out a full channel but waking on `shutdown_fd`.
///
/// Returns `Stop` when the receiver is gone or shutdown has been requested,
/// which is the reader thread's cue to exit. Unlike `blocking_send` this
/// cannot park past a shutdown request, so the `join()` in `Drop` always
/// returns. The caller must keep the socket owning `shutdown_fd` alive across
/// the call; `poll` on a closed fd reports `POLLNVAL` rather than `POLLIN`, so
/// even a lifetime mistake degrades to waiting rather than to a false stop.
///
/// Compiled on every unix so Linux CI exercises the tests below; only the
/// macOS reader thread calls it.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn send_frame<T>(
    tx: &tokio::sync::mpsc::Sender<T>,
    item: T,
    shutdown_fd: std::os::unix::io::RawFd,
) -> SendOutcome {
    use tokio::sync::mpsc::error::TrySendError;

    let mut item = item;
    let mut spins = 0u32;
    let mut backoff = std::time::Duration::from_micros(50);
    loop {
        match tx.try_send(item) {
            Ok(()) => return SendOutcome::Sent,
            Err(TrySendError::Closed(_)) => return SendOutcome::Stop,
            Err(TrySendError::Full(returned)) => {
                if fd_is_readable(shutdown_fd) {
                    return SendOutcome::Stop;
                }
                item = returned;
                if spins < SEND_YIELD_SPINS {
                    spins += 1;
                    std::thread::yield_now();
                } else {
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(SEND_RETRY_MAX);
                }
            }
        }
    }
}

/// True if `fd` has data ready, tested without blocking.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn fd_is_readable(fd: std::os::unix::io::RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
    ret > 0 && (pfd.revents & libc::POLLIN) != 0
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
#[path = "tests/io.rs"]
mod interface_tests;

#[cfg(test)]
#[path = "tests/send_frame.rs"]
mod tests;
