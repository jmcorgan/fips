//! Tests for `steady_eq` and `store`: a cell republished with only its
//! volatile fields moved counts as unchanged, and any other change counts.

use super::*;
use crate::Identity;
use crate::control::snapshot::{LinkStats, NativeFlowRow};
use fips_core::identity::NodeAddr;

fn link(state: &str, bytes: u64) -> LinkRow {
    LinkRow {
        link_id: 1,
        transport_id: 1,
        remote_addr: "192.0.2.1:2121".into(),
        direction: "outbound".into(),
        state: state.into(),
        created_at_ms: 10,
        stats: LinkStats {
            packets_sent: bytes,
            packets_recv: bytes,
            bytes_sent: bytes,
            bytes_recv: bytes,
            last_recv_ms: bytes,
        },
    }
}

fn entities(links: Vec<LinkRow>) -> EntitySnapshot {
    EntitySnapshot {
        links: links.into_iter().map(Arc::new).collect(),
        ..EntitySnapshot::empty()
    }
}

#[test]
fn an_entity_cell_with_only_counters_moved_is_unchanged_and_a_state_change_is_not() {
    let cell = ArcSwap::from_pointee(entities(vec![link("connected", 1)]));
    assert!(!store(&cell, entities(vec![link("connected", 2)])));
    assert!(store(&cell, entities(vec![link("disconnected", 2)])));
    assert!(store(&cell, entities(vec![])));
    assert!(!store(&cell, entities(vec![])));
}

#[test]
fn a_stats_cell_with_only_its_history_and_counters_moved_is_unchanged() {
    let cell = ArcSwap::from_pointee(StatsSnapshot::empty());
    let mut next = StatsSnapshot::empty();
    next.handshake = Default::default();
    assert!(!store(&cell, next));

    let mut next = StatsSnapshot::empty();
    next.peer_count = 1;
    assert!(store(&cell, next));

    let mut next = StatsSnapshot::empty();
    next.peer_count = 1;
    next.state = crate::node::NodeState::Running;
    assert!(store(&cell, next));
}

#[test]
fn a_routing_cell_with_only_ages_and_last_use_moved_is_unchanged() {
    let addr = NodeAddr::from_bytes([1; 16]);
    let routing = |last_used_ms: u64, avg_age_ms: u64, depth: usize| {
        let mut snapshot = RoutingSnapshot::empty();
        snapshot.cache.avg_age_ms = avg_age_ms;
        snapshot.cache.entries = vec![CacheEntryRow {
            node_addr: addr,
            display_name: "a".into(),
            depth,
            coord_path: vec![addr],
            created_at: 5,
            last_used_ms,
            path_mtu: None,
        }];
        snapshot.routing.recent_requests = last_used_ms as usize;
        snapshot.identity.entries = vec![IdentityRow {
            node_addr: addr,
            npub: "npub".into(),
            display_name: "a".into(),
            ipv6_addr: "fd00::1".into(),
            last_seen_ms: last_used_ms,
        }];
        snapshot
    };
    let cell = ArcSwap::from_pointee(routing(1, 1, 1));
    assert!(!store(&cell, routing(2, 7, 1)));
    assert!(store(&cell, routing(2, 7, 2)));
}

#[test]
fn a_native_cell_compares_whole() {
    let flow = |queued: usize| NativeSnapshot {
        flows: vec![NativeFlowRow {
            flow: 1,
            peer: NodeAddr::from_bytes([2; 16]),
            peer_key: Identity::generate().pubkey(),
            local_port: 1,
            remote_port: 2,
            established: true,
            queued,
            since_ms: 3,
        }],
        listeners: Vec::new(),
    };
    let first = flow(0);
    let cell = ArcSwap::from_pointee(first.clone());
    assert!(!store(&cell, first.clone()));
    let mut queued = first;
    queued.flows[0].queued = 1;
    assert!(store(&cell, queued));
}
