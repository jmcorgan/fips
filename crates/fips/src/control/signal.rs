//! The signals the tick sends once it has published the snapshot cells, which
//! `subscribe` streams wait on instead of a timer.
//!
//! There is one signal per cell, bumped only when the cell changed in
//! something a stream counts as a change ([`super::steady`]), and one bumped
//! on every publish. A stream waits on the cells its topics read, so an idle
//! node wakes none of them; only a stream that selected a field that changes
//! on its own (a counter, say) waits on every publish.
//!
//! Each signal is a `tokio::sync::watch` channel carrying a generation count.
//! Bumping one takes its lock for the increment and wakes the streams waiting
//! on it, without running any of them; with none waiting it wakes nothing.

use tokio::sync::watch;

/// A snapshot cell the tick publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cell {
    /// `StatsSnapshot`: status gauges, ACL status, stats-history peers.
    Stats,
    /// `RoutingSnapshot`: tree, bloom, caches, routing state.
    Routing,
    /// `EntitySnapshot`: peers, sessions, links, connections, transports, MMP.
    Entities,
    /// `NativeSnapshot`: native datagram flows and listeners.
    Native,
}

impl Cell {
    /// Every cell, in index order.
    pub(crate) const ALL: [Cell; 4] = [Cell::Stats, Cell::Routing, Cell::Entities, Cell::Native];

    fn index(self) -> usize {
        self as usize
    }
}

/// The node's side: owned by the node, bumped from the tick.
pub(crate) struct Publisher {
    /// Bumped on every publish.
    every: watch::Sender<u64>,
    /// Bumped when the cell at that index changed.
    changed: [watch::Sender<u64>; 4],
}

impl Publisher {
    /// Signals no stream waits on yet.
    pub(crate) fn new() -> Self {
        Self {
            every: watch::Sender::new(0),
            changed: std::array::from_fn(|_| watch::Sender::new(0)),
        }
    }

    /// The receivers a read handle carries.
    pub(crate) fn subscribe(&self) -> Published {
        Published {
            every: self.every.subscribe(),
            changed: std::array::from_fn(|i| self.changed[i].subscribe()),
        }
    }

    /// Signal a publish, in which the cells `changed` names changed.
    pub(crate) fn publish(&self, changed: impl IntoIterator<Item = Cell>) {
        for cell in changed {
            bump(&self.changed[cell.index()]);
        }
        bump(&self.every);
    }
}

impl Default for Publisher {
    fn default() -> Self {
        Self::new()
    }
}

/// Bump a generation count. `send_modify` succeeds with no receiver.
fn bump(signal: &watch::Sender<u64>) {
    signal.send_modify(|generation| *generation = generation.wrapping_add(1));
}

/// The streams' side, carried by the read handle and cloned per stream.
#[derive(Clone)]
pub(crate) struct Published {
    every: watch::Receiver<u64>,
    changed: [watch::Receiver<u64>; 4],
}

impl Published {
    /// A receiver that sees every publish.
    pub(crate) fn every(&self) -> watch::Receiver<u64> {
        self.every.clone()
    }

    /// A receiver that sees a publish in which `cell` changed.
    pub(crate) fn changed(&self, cell: Cell) -> watch::Receiver<u64> {
        self.changed[cell.index()].clone()
    }
}
