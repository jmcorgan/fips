//! The raw sockets, one for each platform, with one surface.
//!
//! What a frame is, whom to keep and when to give a socket up is not decided
//! here; a backend opens, sends, reads and counts drops. Where two of them differ
//! in what they can do, each says so in its [`Can`], and the transport asks that
//! instead of the platform.

#[cfg(target_os = "linux")]
mod af_packet;
#[cfg(target_os = "macos")]
mod bpf;
#[cfg(any(target_os = "macos", test))]
mod bpf_frame;
#[cfg(target_os = "macos")]
mod bpf_reader;

#[cfg(target_os = "linux")]
pub(super) use af_packet::CAN;
#[cfg(target_os = "linux")]
pub use af_packet::{AsyncPacketSocket, PacketSocket};
#[cfg(target_os = "macos")]
pub(super) use bpf::CAN;
#[cfg(target_os = "macos")]
pub use bpf::PacketSocket;
#[cfg(target_os = "macos")]
pub use bpf_reader::AsyncPacketSocket;

use crate::transport::TransportError;

/// What a backend can do that another cannot.
pub(super) struct Can {
    /// Its socket says when the interface it is bound to was unregistered, even
    /// if that interface is back under the same name and index.
    pub sees_unregister: bool,
    /// A stop may wait for a task it aborted.
    pub waits_on_stop: bool,
}

impl PacketSocket {
    /// Wrap this socket in an async wrapper for tokio integration.
    pub fn into_async(self) -> Result<AsyncPacketSocket, TransportError> {
        AsyncPacketSocket::new(self)
    }
}
