//! What the node last published of itself: the snapshots the control
//! socket's queries answer from without waiting for the receive loop.
//!
//! The tick is the one publisher. The `publish_*` methods of `Node` build each
//! snapshot, since that reads every part of the node, and store it here whole;
//! a reader holds a clone of the cell and loads what was stored last. Each
//! snapshot is empty until the first tick.

use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::control::snapshot::{EntitySnapshot, NativeSnapshot, RoutingSnapshot, StatsSnapshot};

/// The snapshot cells, each shared with whoever reads it off the loop.
pub(in crate::node) struct Published {
    /// Read-side snapshot of `stats_history` plus the scalar gauges/counts
    /// `show_status` reports, published from the tick (the natural mutator)
    /// so those queries serve off the rx_loop. The dual-ring read copy: the
    /// live mutable `stats_history`, a field of `Node`, stays on the tick.
    stats: Arc<ArcSwap<StatsSnapshot>>,

    /// Read-side snapshot of the derived/routing/cache subsystems
    /// (tree / bloom / coord cache / identity cache + F-queue scalars) that the
    /// `show_tree` / `show_bloom` / `show_cache` / `show_routing` /
    /// `show_identity_cache` queries render off the rx_loop. Published from the
    /// tick (see `Node::publish_routing_snapshot` for the rationale).
    routing: Arc<ArcSwap<RoutingSnapshot>>,

    /// Read-side snapshot of the per-entity tables (peers / sessions
    /// / links / connections / transports + mmp) that the `show_peers` /
    /// `show_sessions` / `show_links` / `show_connections` / `show_transports`
    /// / `show_mmp` queries render off the rx_loop, and that the network
    /// detector takes its probe targets from. Published from the tick with
    /// `Vec<Arc<Row>>` structural sharing (unchanged rows reused by pointer);
    /// see `Node::publish_entities_snapshot` for the rationale.
    entities: Arc<ArcSwap<EntitySnapshot>>,

    /// Read-side snapshot of the native datagram API registry (flows
    /// / listeners) that the `show_native_flows` query renders off the rx_loop.
    /// Published from the tick; see `Node::publish_native_snapshot` for why
    /// the registry itself cannot be shared instead.
    native: Arc<ArcSwap<NativeSnapshot>>,
}

impl Published {
    /// The cells of a node that has not ticked, each holding an empty
    /// snapshot.
    pub(in crate::node) fn new() -> Self {
        Self {
            stats: Arc::new(ArcSwap::from_pointee(StatsSnapshot::empty())),
            routing: Arc::new(ArcSwap::from_pointee(RoutingSnapshot::empty())),
            entities: Arc::new(ArcSwap::from_pointee(EntitySnapshot::empty())),
            native: Arc::new(ArcSwap::from_pointee(NativeSnapshot::empty())),
        }
    }

    /// The statistics snapshot's cell.
    pub(in crate::node) fn stats(&self) -> &Arc<ArcSwap<StatsSnapshot>> {
        &self.stats
    }

    /// The routing snapshot's cell.
    pub(in crate::node) fn routing(&self) -> &Arc<ArcSwap<RoutingSnapshot>> {
        &self.routing
    }

    /// The cell of the snapshot of peers, sessions, links, handshakes and
    /// transports.
    pub(in crate::node) fn entities(&self) -> &Arc<ArcSwap<EntitySnapshot>> {
        &self.entities
    }

    /// The native datagram API snapshot's cell.
    pub(in crate::node) fn native(&self) -> &Arc<ArcSwap<NativeSnapshot>> {
        &self.native
    }
}
