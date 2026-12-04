//! Whether a freshly published snapshot cell differs from the last one in
//! anything a `subscribe` stream counts as a change.
//!
//! The tick publishes every cell each second, and much of what a cell holds
//! drifts on its own: traffic counters, last-heard times, round trips and
//! loss rates. [`Steady::steady_eq`] compares two copies of a cell leaving
//! those out, so the tick wakes the streams that read a cell only when
//! something else in it changed (see [`super::signal`]).
//!
//! What is left out must be volatile in every topic that reads the cell (the
//! `volatile` paths in [`super::subscribe::TOPICS`]); leaving out less only
//! costs a stream a render that sends nothing, leaving out more would lose an
//! update. Most types with fields left out are destructured whole, without
//! `..`, so a field added to one fails to compile here until it is placed;
//! the MMP rows of `show_mmp`, nearly all measurement, name the few fields
//! they keep instead.
//!
//! The cost is linear in the rows, as the projection that built them is; an
//! entity row the publish kept by pointer compares in one step.

use std::sync::Arc;

use arc_swap::ArcSwap;

use super::snapshot::{
    CacheEntryRow, CacheView, ConnectionRow, EntityMmp, EntitySnapshot, IdentityRow, IdentityView,
    InterfaceRow, LinkRow, MmpPeerRow, MmpSessionRow, NativeSnapshot, PeerPathRow, PeerRow,
    RoutingSnapshot, RoutingView, SessionEstablished, SessionRow, StatsSnapshot, TransportRow,
};

/// Publish `next` into `cell` and return whether it changed in something a
/// subscriber counts as a change from the copy it replaced.
pub(crate) fn store<T: Steady>(cell: &ArcSwap<T>, next: T) -> bool {
    let next = Arc::new(next);
    let prev = cell.swap(Arc::clone(&next));
    !prev.steady_eq(&next)
}

/// Equality over what a subscriber counts as a change.
pub(crate) trait Steady {
    /// Whether `self` and `other` differ in nothing but fields that change
    /// on their own.
    fn steady_eq(&self, other: &Self) -> bool;
}

impl<T: Steady> Steady for Arc<T> {
    fn steady_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(self, other) || T::steady_eq(self, other)
    }
}

impl<T: Steady> Steady for Option<T> {
    fn steady_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Some(a), Some(b)) => a.steady_eq(b),
            (None, None) => true,
            _ => false,
        }
    }
}

impl<T: Steady> Steady for Vec<T> {
    fn steady_eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().zip(other).all(|(a, b)| a.steady_eq(b))
    }
}

/// The stats cell. The history rings advance every tick and feed only
/// volatile fields (`sparklines`, the `*_secs_ago` of `stats_peers`), and the
/// reject counters feed only `metrics`; the set of peers the rings track is
/// the key set of `peer_meta`, which is compared.
impl Steady for StatsSnapshot {
    fn steady_eq(&self, other: &Self) -> bool {
        let StatsSnapshot {
            history: _,
            estimated_mesh_size,
            state,
            connection_count,
            peer_count,
            link_count,
            transport_count,
            session_count,
            root,
            is_root,
            transport_peer_counts,
            peer_aliases,
            acl_status,
            peer_meta,
            handshake: _,
            session: _,
            mmp: _,
            transport: _,
        } = self;
        *estimated_mesh_size == other.estimated_mesh_size
            && *state == other.state
            && *connection_count == other.connection_count
            && *peer_count == other.peer_count
            && *link_count == other.link_count
            && *transport_count == other.transport_count
            && *session_count == other.session_count
            && *root == other.root
            && *is_root == other.is_root
            && *transport_peer_counts == other.transport_peer_counts
            && (Arc::ptr_eq(peer_aliases, &other.peer_aliases)
                || **peer_aliases == *other.peer_aliases)
            && *acl_status == other.acl_status
            && (Arc::ptr_eq(peer_meta, &other.peer_meta) || **peer_meta == *other.peer_meta)
    }
}

/// The routing cell: tree and bloom compare whole; the caches and the
/// routing view leave out their ages, last-use times and request rate.
impl Steady for RoutingSnapshot {
    fn steady_eq(&self, other: &Self) -> bool {
        self.tree == other.tree
            && self.bloom == other.bloom
            && self.cache.steady_eq(&other.cache)
            && self.routing.steady_eq(&other.routing)
            && self.identity.steady_eq(&other.identity)
    }
}

impl Steady for CacheView {
    fn steady_eq(&self, other: &Self) -> bool {
        let CacheView {
            count,
            max_entries,
            fill_ratio,
            default_ttl_ms,
            expired,
            avg_age_ms: _,
            entries,
        } = self;
        *count == other.count
            && *max_entries == other.max_entries
            && *fill_ratio == other.fill_ratio
            && *default_ttl_ms == other.default_ttl_ms
            && *expired == other.expired
            && entries.steady_eq(&other.entries)
    }
}

impl Steady for CacheEntryRow {
    fn steady_eq(&self, other: &Self) -> bool {
        let CacheEntryRow {
            node_addr,
            display_name,
            depth,
            coord_path,
            created_at,
            last_used_ms: _,
            path_mtu,
        } = self;
        *node_addr == other.node_addr
            && *display_name == other.display_name
            && *depth == other.depth
            && *coord_path == other.coord_path
            && *created_at == other.created_at
            && *path_mtu == other.path_mtu
    }
}

impl Steady for RoutingView {
    fn steady_eq(&self, other: &Self) -> bool {
        let RoutingView {
            pending_lookups,
            pending_native_destinations,
            pending_native_datagrams,
            pending_tun_destinations,
            pending_tun_packets,
            recent_requests: _,
            retries,
        } = self;
        *pending_lookups == other.pending_lookups
            && *pending_native_destinations == other.pending_native_destinations
            && *pending_native_datagrams == other.pending_native_datagrams
            && *pending_tun_destinations == other.pending_tun_destinations
            && *pending_tun_packets == other.pending_tun_packets
            && *retries == other.retries
    }
}

impl Steady for IdentityView {
    fn steady_eq(&self, other: &Self) -> bool {
        self.max_entries == other.max_entries && self.entries.steady_eq(&other.entries)
    }
}

impl Steady for IdentityRow {
    fn steady_eq(&self, other: &Self) -> bool {
        let IdentityRow {
            node_addr,
            npub,
            display_name,
            ipv6_addr,
            last_seen_ms: _,
        } = self;
        *node_addr == other.node_addr
            && *npub == other.npub
            && *display_name == other.display_name
            && *ipv6_addr == other.ipv6_addr
    }
}

/// The native cell holds no field that changes on its own.
impl Steady for NativeSnapshot {
    fn steady_eq(&self, other: &Self) -> bool {
        self == other
    }
}

/// The entity cell, table by table.
impl Steady for EntitySnapshot {
    fn steady_eq(&self, other: &Self) -> bool {
        let EntitySnapshot {
            peers,
            sessions,
            links,
            connections,
            transports,
            mmp_peers,
            mmp_sessions,
        } = self;
        peers.steady_eq(&other.peers)
            && sessions.steady_eq(&other.sessions)
            && links.steady_eq(&other.links)
            && connections.steady_eq(&other.connections)
            && transports.steady_eq(&other.transports)
            && mmp_peers.steady_eq(&other.mmp_peers)
            && mmp_sessions.steady_eq(&other.mmp_sessions)
    }
}

impl Steady for PeerRow {
    fn steady_eq(&self, other: &Self) -> bool {
        let PeerRow {
            node_addr,
            npub,
            display_name,
            ipv6_addr,
            connectivity,
            link_id,
            authenticated_at_ms,
            last_seen_ms: _,
            has_tree_position,
            has_bloom_filter,
            filter_sequence,
            is_parent,
            is_child,
            transport_addr,
            probe_target,
            bound_source,
            probe_bind,
            link_info,
            tree_depth,
            effective_depth: _,
            stats: _,
            replay_suppressed: _,
            replay_suppressed_total: _,
            consecutive_decrypt_failures: _,
            nostr_traversal,
            noise: _,
            our_session_index,
            their_session_index,
            rekey_in_progress,
            rekey_draining,
            current_k_bit,
            mmp,
            paths,
        } = self;
        *node_addr == other.node_addr
            && *npub == other.npub
            && *display_name == other.display_name
            && *ipv6_addr == other.ipv6_addr
            && *connectivity == other.connectivity
            && *link_id == other.link_id
            && *authenticated_at_ms == other.authenticated_at_ms
            && *has_tree_position == other.has_tree_position
            && *has_bloom_filter == other.has_bloom_filter
            && *filter_sequence == other.filter_sequence
            && *is_parent == other.is_parent
            && *is_child == other.is_child
            && *transport_addr == other.transport_addr
            && *probe_target == other.probe_target
            && *bound_source == other.bound_source
            && *probe_bind == other.probe_bind
            && *link_info == other.link_info
            && *tree_depth == other.tree_depth
            && nostr_traversal.consecutive_failures == other.nostr_traversal.consecutive_failures
            && nostr_traversal.cooldown_until_ms == other.nostr_traversal.cooldown_until_ms
            && *our_session_index == other.our_session_index
            && *their_session_index == other.their_session_index
            && *rekey_in_progress == other.rekey_in_progress
            && *rekey_draining == other.rekey_draining
            && *current_k_bit == other.current_k_bit
            && mmp.steady_eq(&other.mmp)
            && paths.steady_eq(&other.paths)
    }
}

/// An MMP block keeps its mode and path MTU; the rest is measurement.
impl Steady for EntityMmp {
    fn steady_eq(&self, other: &Self) -> bool {
        self.mode == other.mode && self.path_mtu == other.path_mtu
    }
}

impl Steady for PeerPathRow {
    fn steady_eq(&self, other: &Self) -> bool {
        let PeerPathRow {
            transport_id,
            transport,
            transport_type,
            addr,
            state,
            active,
            remote_active,
            role,
            pinned,
            last: _,
            least: _,
            samples: _,
            etx: _,
            score: _,
        } = self;
        *transport_id == other.transport_id
            && *transport == other.transport
            && *transport_type == other.transport_type
            && *addr == other.addr
            && *state == other.state
            && *active == other.active
            && *remote_active == other.remote_active
            && *role == other.role
            && *pinned == other.pinned
    }
}

impl Steady for SessionRow {
    fn steady_eq(&self, other: &Self) -> bool {
        let SessionRow {
            remote_addr,
            display_name,
            state,
            is_initiator,
            last_activity_ms: _,
            npub,
            identity,
            stats: _,
            resend_count,
            established,
            mmp,
        } = self;
        *remote_addr == other.remote_addr
            && *display_name == other.display_name
            && *state == other.state
            && *is_initiator == other.is_initiator
            && *npub == other.npub
            && *identity == other.identity
            && *resend_count == other.resend_count
            && established.steady_eq(&other.established)
            && mmp.steady_eq(&other.mmp)
    }
}

impl Steady for SessionEstablished {
    fn steady_eq(&self, other: &Self) -> bool {
        let SessionEstablished {
            session_start_ms,
            current_k_bit,
            coords_warmup_remaining: _,
            is_draining,
        } = self;
        *session_start_ms == other.session_start_ms
            && *current_k_bit == other.current_k_bit
            && *is_draining == other.is_draining
    }
}

impl Steady for LinkRow {
    fn steady_eq(&self, other: &Self) -> bool {
        let LinkRow {
            link_id,
            transport_id,
            remote_addr,
            direction,
            state,
            created_at_ms,
            stats: _,
        } = self;
        *link_id == other.link_id
            && *transport_id == other.transport_id
            && *remote_addr == other.remote_addr
            && *direction == other.direction
            && *state == other.state
            && *created_at_ms == other.created_at_ms
    }
}

impl Steady for ConnectionRow {
    fn steady_eq(&self, other: &Self) -> bool {
        let ConnectionRow {
            link_id,
            direction,
            handshake_state,
            started_at_ms,
            last_activity_ms: _,
            resend_count,
            expected_peer,
        } = self;
        *link_id == other.link_id
            && *direction == other.direction
            && *handshake_state == other.handshake_state
            && *started_at_ms == other.started_at_ms
            && *resend_count == other.resend_count
            && *expected_peer == other.expected_peer
    }
}

impl Steady for TransportRow {
    fn steady_eq(&self, other: &Self) -> bool {
        let TransportRow {
            transport_id,
            transport_type,
            state,
            mtu,
            name,
            local_addr,
            tor_mode,
            onion_address,
            tor_monitoring,
            stats: _,
            interface,
        } = self;
        *transport_id == other.transport_id
            && *transport_type == other.transport_type
            && *state == other.state
            && *mtu == other.mtu
            && *name == other.name
            && *local_addr == other.local_addr
            && *tor_mode == other.tor_mode
            && *onion_address == other.onion_address
            && *tor_monitoring == other.tor_monitoring
            && interface.steady_eq(&other.interface)
    }
}

impl Steady for InterfaceRow {
    fn steady_eq(&self, other: &Self) -> bool {
        let InterfaceRow {
            name,
            presence,
            carrier,
            policy,
            since_secs: _,
            binds,
            failed_attempts,
        } = self;
        *name == other.name
            && *presence == other.presence
            && *carrier == other.carrier
            && *policy == other.policy
            && *binds == other.binds
            && *failed_attempts == other.failed_attempts
    }
}

/// An MMP row of `show_mmp` keeps who it is for, its mode, its spin bit
/// role and, for a session, its path MTU; the rest is measurement.
impl Steady for MmpPeerRow {
    fn steady_eq(&self, other: &Self) -> bool {
        self.peer == other.peer
            && self.display_name == other.display_name
            && self.mode == other.mode
            && self.spin_bit_initiator == other.spin_bit_initiator
    }
}

impl Steady for MmpSessionRow {
    fn steady_eq(&self, other: &Self) -> bool {
        self.remote == other.remote
            && self.display_name == other.display_name
            && self.mode == other.mode
            && self.path_mtu == other.path_mtu
    }
}

#[cfg(test)]
#[path = "tests/steady.rs"]
mod tests;
