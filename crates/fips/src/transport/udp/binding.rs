//! The socket a UDP instance holds now, and the one routine that makes it.
//!
//! An instance's socket is not fixed for its life: an instance bound to an
//! interface (`udp.interface`) has none while the interface is missing, and
//! a new one each time the interface returns. [`Binding`] is the slot the
//! socket lives in, shared between the transport and, for such an instance,
//! its binder (`binder.rs`), which fills and empties it as the interface
//! comes and goes. Every reader takes the socket from the slot when it needs
//! it, so a sender never holds one past a rebind for longer than one send.

use super::io::{AsyncUdpSocket, UdpRawSocket};
use super::{Classifier, UdpStats, udp_receive_loop};
use crate::config::UdpConfig;
use crate::transport::{PacketTx, TransportError};
use arc_swap::ArcSwapOption;
use fips_core::transport::TransportId;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::task::JoinHandle;

/// A bound socket and what was read from it when it was bound.
pub(super) struct Bound {
    /// The socket.
    pub(super) socket: AsyncUdpSocket,
    /// The address it is bound to.
    pub(super) local_addr: SocketAddr,
    /// Whether it is IPv6 and receives IPv6 only.
    pub(super) only_v6: bool,
    /// The index of the interface it is bound to, read when it was bound;
    /// `None` for a socket bound to no interface.
    pub(super) if_index: Option<u32>,
}

/// The kernel's buffer sizes for a socket just bound, for the start log.
pub(super) struct Buffers {
    /// The receive buffer the kernel granted.
    pub(super) recv: usize,
    /// The send buffer the kernel granted.
    pub(super) send: usize,
}

/// The slot an instance's socket lives in, with its receive loop.
#[derive(Default)]
pub(super) struct Binding {
    /// The socket, when there is one.
    bound: ArcSwapOption<Bound>,
    /// The receive loop reading it.
    recv_task: Mutex<Option<JoinHandle<()>>>,
}

impl Binding {
    /// The socket held now, if any.
    pub(super) fn get(&self) -> Option<Arc<Bound>> {
        self.bound.load_full()
    }

    /// Whether the receive loop held now has ended, or `None` when none is
    /// held.
    pub(super) fn finished(&self) -> Option<bool> {
        self.recv_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(JoinHandle::is_finished)
    }

    /// Why nothing more comes in on the socket bound to `interface` when its
    /// index was `bound_index`, or `None` while it is good: the interface is
    /// gone, it is replaced by another of the same name, or the receive loop
    /// has ended. The loop does not end with the interface.
    pub(super) fn detach_reason(
        &self,
        interface: &str,
        bound_index: Option<u32>,
    ) -> Option<&'static str> {
        match super::io::interface_index(interface) {
            None => Some("interface gone"),
            Some(now) if bound_index != Some(now) => Some("interface replaced"),
            Some(_) if self.finished() != Some(false) => Some("socket died"),
            Some(_) => None,
        }
    }

    /// Hold `bound`, read by `recv_task`, in place of whatever was held.
    fn set(&self, bound: Bound, recv_task: JoinHandle<()>) {
        let old = self
            .recv_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(recv_task);
        if let Some(old) = old {
            old.abort();
        }
        self.bound.store(Some(Arc::new(bound)));
    }

    /// Empty the slot, returning the receive loop that was reading it,
    /// aborted, for the caller to await if it can.
    pub(super) fn clear(&self) -> Option<JoinHandle<()>> {
        self.bound.store(None);
        let task = self
            .recv_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(task) = &task {
            task.abort();
        }
        task
    }

    /// Abort the receive loop held now, leaving it held as one that ended by
    /// itself is.
    #[cfg(test)]
    pub(super) fn abort_receive(&self) {
        if let Some(task) = &*self
            .recv_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            task.abort();
        }
    }
}

/// What a bind needs: the instance's identity, configuration and the
/// handles its receive loop delivers through.
pub(super) struct Opener {
    /// The instance's id, which its receive loop stamps on each datagram.
    pub(super) transport_id: TransportId,
    /// The instance's configuration.
    pub(super) config: UdpConfig,
    /// Where the receive loop delivers datagrams.
    pub(super) packet_tx: PacketTx,
    /// The instance's statistics, which outlive each socket.
    pub(super) stats: Arc<UdpStats>,
    /// The classifier the receive loop applies.
    pub(super) classifier: Option<Classifier>,
    /// The slot the socket is held in.
    pub(super) binding: Arc<Binding>,
}

impl Opener {
    /// Open a socket as the configuration says, on its interface if it names
    /// one, start its receive loop and hold it in the binding.
    pub(super) fn bind(&self, bind_addr: SocketAddr) -> Result<Buffers, TransportError> {
        let interface = self.config.interface.as_deref();
        let if_index = interface.and_then(super::io::interface_index);
        let raw = UdpRawSocket::open_on_interface(
            bind_addr,
            self.config.recv_buf_size(),
            self.config.send_buf_size(),
            interface,
        )?;
        self.hold(raw, if_index)
    }

    /// Hold `raw`, already bound, and start its receive loop.
    pub(super) fn hold(
        &self,
        raw: UdpRawSocket,
        if_index: Option<u32>,
    ) -> Result<Buffers, TransportError> {
        let buffers = Buffers {
            recv: raw.recv_buffer_size()?,
            send: raw.send_buffer_size()?,
        };
        let local_addr = raw.local_addr();
        let only_v6 = raw.only_v6();
        let socket = raw.into_async()?;
        let recv_task = tokio::spawn(udp_receive_loop(
            socket.clone(),
            self.transport_id,
            self.packet_tx.clone(),
            self.config.mtu(),
            self.stats.clone(),
            self.classifier,
        ));
        self.binding.set(
            Bound {
                socket,
                local_addr,
                only_v6,
                if_index,
            },
            recv_task,
        );
        Ok(buffers)
    }
}
