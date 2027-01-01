//! The channels the receive loop reads, from the start that opens them to the
//! loop that takes their receivers.

use tokio::sync::mpsc;

use super::{Kept, or_idle};
use crate::ipv6tun::lifecycle::{Exit, ExitRx};
use crate::node::lifecycle::supervisor::Child;
use crate::node::netmon::{NetChange, NetChangeRx};
use crate::transport::{
    PacketRx, PacketTx, PresenceRx, PresenceTx, TransportPresence, packet_channel,
};

/// How many children's exits can wait for the receive loop.
const EXITS: usize = 16;

/// How many interface-presence edges can wait for the receive loop.
const EDGES: usize = 16;

/// The ends the node holds of the channels its receive loop reads.
///
/// A start opens a channel or is handed its receiver, and the loop takes them
/// all at once ([`Self::take`]). Where a sender is held here too, it is the keep-alive: the
/// loop takes only the receiver, so the channel never closes while the node
/// runs.
#[derive(Default)]
pub(in crate::node) struct Inlets {
    // === Packet Channel ===
    /// Packet sender for transports.
    packet_tx: Option<PacketTx>,
    /// Packet receiver (for event loop).
    packet_rx: Option<PacketRx>,

    // === Child Exit Channel ===
    /// Sender half of the runtime child-liveness channel. Cloned into the
    /// mDNS/Nostr liveness monitor so it self-reports its [`Child`] when it
    /// exits; the IPv6 adapter's TUN threads and DNS task report on the
    /// adapter's own exit channel instead. Held for the rx_loop's lifetime as
    /// the keep-alive sender so the receiver never observes a
    /// spuriously-closed channel.
    child_exit_tx: Option<mpsc::Sender<Child>>,
    /// Receiver half of the runtime child-liveness channel, taken by the
    /// rx_loop select arm that feeds `Event::ChildExited` to the supervisor FSM.
    child_exit_rx: Option<mpsc::Receiver<Child>>,

    // === Interface Presence Channel ===
    /// Sender half of the interface-presence channel, cloned into every
    /// interface-bound transport so its binder task can report attach and
    /// detach. Held for the rx_loop's lifetime as the keep-alive sender,
    /// exactly like [`Self::child_exit_tx`].
    ///
    /// Separate from the child-exit channel because presence is *reversible*:
    /// an exit is one-way, an interface comes back.
    presence_tx: Option<PresenceTx>,
    /// Receiver half of the interface-presence channel, taken by the rx_loop
    /// select arm that feeds `Event::ChildAbsent` / `Event::ChildPresent` to
    /// the supervisor FSM.
    presence_rx: Option<PresenceRx>,

    /// The receiver of the IPv6 adapter's children's exits: `Some` from the
    /// start that opened it until the receive loop takes it. The adapter
    /// holds the sender.
    exit_rx: Option<ExitRx>,

    /// The receiver of the changes the network detector reports: `Some` from
    /// the start that spawned the detector until the receive loop takes it, or
    /// teardown drops it. The detector's task holds the sender.
    netmon_rx: Option<NetChangeRx>,
}

/// What [`Inlets::take`] hands the receive loop: the packets of the node's
/// transports, and four receivers that may be idle.
pub(in crate::node) struct Taken {
    /// The packets of every transport.
    pub(in crate::node) packets: PacketRx,
    /// The children that ended on their own.
    pub(in crate::node) exits: Kept<Child>,
    /// The IPv6 adapter's children that ended on their own.
    pub(in crate::node) adapter_exits: Kept<Exit>,
    /// The interfaces that came or went.
    pub(in crate::node) presence: Kept<TransportPresence>,
    /// The changes of network.
    pub(in crate::node) netmon: Kept<NetChange>,
}

impl Inlets {
    /// Open the channel transports deliver packets on, which holds `size` of
    /// them, and return a sender for the transports of this start.
    ///
    /// A transport's receive loop returns without a fault only when this
    /// channel is closed, which it is once its receiver is gone. The node's
    /// loop holds the receiver for as long as it runs, and the sender kept here
    /// keeps that loop from ending while the node runs.
    /// `Node::poll_transport_exits` relies on both when it takes an ended
    /// receive loop for a fault.
    pub(in crate::node) fn open_packets(&mut self, size: usize) -> PacketTx {
        let (tx, rx) = packet_channel(size);
        self.packet_tx = Some(tx.clone());
        self.packet_rx = Some(rx);
        tx
    }

    /// Open the channel the children's exits are reported on.
    pub(in crate::node) fn open_exits(&mut self) {
        let (tx, rx) = mpsc::channel(EXITS);
        self.child_exit_tx = Some(tx);
        self.child_exit_rx = Some(rx);
    }

    /// Open the channel interface-bound transports report their presence on.
    pub(in crate::node) fn open_presence(&mut self) {
        let (tx, rx) = mpsc::channel(EDGES);
        #[cfg(test)]
        crate::node::order::lend_presence(&tx);
        self.presence_tx = Some(tx);
        self.presence_rx = Some(rx);
    }

    /// Hold the receiver of this start's exits of the IPv6 adapter's
    /// children.
    pub(in crate::node) fn set_adapter_exits(&mut self, rx: ExitRx) {
        self.exit_rx = Some(rx);
    }

    /// Hold the receiver of the network detector's changes.
    pub(in crate::node) fn set_netmon(&mut self, rx: NetChangeRx) {
        self.netmon_rx = Some(rx);
    }

    /// Drop the receiver of the network detector's changes, if the receive
    /// loop has not taken it.
    pub(in crate::node) fn drop_netmon(&mut self) {
        self.netmon_rx = None;
    }

    /// Drop the node's ends of the packet channel, the sender first. The
    /// channel closes with this unless the receive loop has the receiver.
    pub(in crate::node) fn drop_packets(&mut self) {
        self.packet_tx = None;
        self.packet_rx = None;
    }

    /// A sender for a transport made while the node runs, or `None` when no
    /// start has opened the packet channel or a stop has dropped it.
    pub(in crate::node) fn packet_tx(&self) -> Option<PacketTx> {
        self.packet_tx.clone()
    }

    /// The packet receiver, left where it is. `None` once the receive loop has
    /// taken it.
    pub(in crate::node) fn packets(&mut self) -> Option<&mut PacketRx> {
        self.packet_rx.as_mut()
    }

    /// A sender on which a child's exit is reported, once a start has opened
    /// the channel.
    pub(in crate::node) fn exit_tx(&self) -> Option<mpsc::Sender<Child>> {
        self.child_exit_tx.clone()
    }

    /// A sender for an interface-bound transport's presence, once a start has
    /// opened the channel.
    pub(in crate::node) fn presence_tx(&self) -> Option<PresenceTx> {
        self.presence_tx.clone()
    }

    /// The presence edges queued by now, oldest first, without waiting for
    /// more. None once the receive loop has taken the receiver.
    pub(in crate::node) fn edges(&mut self) -> Vec<TransportPresence> {
        let mut edges = Vec::new();
        if let Some(rx) = self.presence_rx.as_mut() {
            while let Ok(edge) = rx.try_recv() {
                edges.push(edge);
            }
        }
        edges
    }

    /// Take the receivers for a receive loop, each that is not there as an
    /// idle one. `None`, with nothing taken, when there is no packet receiver:
    /// no start has opened the channel, a stop has dropped it, or a loop has
    /// taken it.
    pub(in crate::node) fn take(&mut self) -> Option<Taken> {
        // The packets come first, so that a node with none keeps the rest.
        let packets = self.packet_rx.take()?;
        Some(Taken {
            packets,
            exits: or_idle(self.child_exit_rx.take(), || mpsc::channel(1)),
            adapter_exits: or_idle(self.exit_rx.take(), || mpsc::channel(1)),
            presence: or_idle(self.presence_rx.take(), || mpsc::channel(1)),
            netmon: or_idle(self.netmon_rx.take(), || mpsc::channel(1)),
        })
    }

    /// Take the packet receiver alone, for a test that reads it in place of a
    /// receive loop.
    #[cfg(test)]
    pub(in crate::node) fn take_packets(&mut self) -> Option<PacketRx> {
        self.packet_rx.take()
    }

    /// Whether the node holds neither end of the packet channel.
    #[cfg(test)]
    pub(in crate::node) fn packets_gone(&self) -> bool {
        self.packet_tx.is_none() && self.packet_rx.is_none()
    }

    /// Hold the ends of a packet channel a test has made; with no sender, only
    /// the receiver, as for a node whose transports the test makes itself.
    #[cfg(test)]
    pub(in crate::node) fn stage_packets(&mut self, tx: impl Into<Option<PacketTx>>, rx: PacketRx) {
        self.packet_tx = tx.into();
        self.packet_rx = Some(rx);
    }

    /// Hold `rx` as the receiver of the children's exits, for a test that
    /// keeps the sender.
    #[cfg(test)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(in crate::node) fn stage_exits(&mut self, rx: mpsc::Receiver<Child>) {
        self.child_exit_rx = Some(rx);
    }

    /// Hold the ends of a presence channel a test has made; with no sender,
    /// only the receiver.
    #[cfg(test)]
    pub(in crate::node) fn stage_presence(
        &mut self,
        tx: impl Into<Option<PresenceTx>>,
        rx: PresenceRx,
    ) {
        self.presence_tx = tx.into();
        self.presence_rx = Some(rx);
    }
}

#[cfg(test)]
#[path = "tests/inlets.rs"]
mod tests;
