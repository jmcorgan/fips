//! UDP socket wrapper with platform-specific receive implementations.
//!
//! The public surface is two types, `UdpRawSocket` and `AsyncUdpSocket`,
//! supplied by whichever backend this target compiles:
//!
//! - `unix` is shared by every Unix target and holds the socket
//!   lifecycle, the synchronous calls and the `AsyncFd` wrapper. Where
//!   behaviour genuinely differs per OS it defers to `linux`, `macos`
//!   or `unix_other`: `SO_RXQ_OVFL` drop counting on Linux, `recvmsg_x`
//!   batching on Darwin, neither elsewhere.
//! - `windows` is a separate backend over `tokio::net::UdpSocket`. It
//!   shares no implementation with the Unix side — there is no fd, no
//!   `AsyncFd`, no drop counting and no batching — only the type names.
//!   It also exports `ignore_port_unreachable`, which the Nostr traversal
//!   socket uses before the transport adopts it.
//!
//! `connected` holds the per-peer connected-socket fast path — the fd
//! construction, the owning handle and its drain thread — which exists on
//! Linux and macOS only, and `macos_sockopts` the Darwin service-type
//! tuning it applies. `spill` gives each Darwin `recvmsg_x` buffer a
//! one-byte spill iovec, so a datagram cut to fit is told apart from one
//! that fits exactly; Darwin does not report `MSG_TRUNC` per datagram
//! there. Module names are written plainly rather than as
//! intra-doc links because each one is `cfg`-gated out on some target, so
//! no single configuration can resolve them all.
//!
//! Follows the pattern established by `transport/ethernet/backend/mod.rs`.

#[cfg(unix)]
mod bind_device;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod macos_sockopts;
#[cfg(any(target_os = "macos", all(test, unix)))]
mod spill;
#[cfg(unix)]
mod unix;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
mod unix_other;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod connected;

#[cfg(unix)]
pub use unix::{AsyncUdpSocket, UdpRawSocket};
#[cfg(windows)]
pub(crate) use windows::ignore_port_unreachable;
#[cfg(windows)]
pub use windows::{AsyncUdpSocket, UdpRawSocket};

#[cfg(target_os = "macos")]
pub(crate) use macos::recvmsg_x_drain;

#[cfg(all(test, target_os = "linux"))]
pub(crate) use bind_device::bound_interface;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use bind_device::interface_index;

/// The index of the interface named `name`: never known on a platform
/// without `udp.interface`, where naming one fails the bind instead.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn interface_index(_name: &str) -> Option<u32> {
    None
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use connected::{ConnectedPeerSocket, PeerRecvDrain, open_connected_fd};

#[cfg(test)]
mod tests;
