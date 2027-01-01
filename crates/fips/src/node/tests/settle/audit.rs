//! The shell audit: whether a set of real nodes holds one coherent
//! settlement, checked from the node's own maps after a test has driven it.
//!
//! [`audit`] reports every breach of four properties; [`assert_coherent`]
//! fails the test on any. The properties, by name:
//!
//! - `OneSession`, two clauses, each its own [`Breach`] variant. First
//!   ([`Breach::Split`]): two nodes that hold each other are on one session,
//!   each end's local index the other's remote index, and a heartbeat sent
//!   now authenticates each way. Counters already recorded do not count, so a
//!   pair whose ends hold different sessions is seen even after frames once
//!   flowed. Second ([`Breach::Unadoptable`]): neither end holds a pending
//!   session that the other end has no handshake able to adopt. Tests call
//!   the audit once both ends are quiet, so a rekey in flight is not caught
//!   halfway.
//! - `RightLink` ([`Breach::RightLink`]): the peer's link record exists, and
//!   is at the peer's transport and current address or is a link this node
//!   dialed. A move holds the dialed link, whose address is the one dialed,
//!   and a peer that answered from another form of it or from another pair
//!   is held at the msg2's pair (FRC-1201), so an outbound
//!   record off the peer's pair is right. A node does not record which side
//!   of its current session's handshake it was, so an outbound record kept
//!   across a move is not seen here; the crossing tests assert the link id
//!   and address for that. An inbound record off the pair, the state a
//!   crossing left before the move held the dialed link, is seen. A stale
//!   inbound record at the same pair is the case it cannot see.
//! - `MapsAgree` ([`Breach::MapsAgree`]): the link map against peers and
//!   handshake legs, and the `(transport, address)` index against the link
//!   map. The session-index map, the allocator and the decrypt workers are
//!   checked by `link_index_audit::audit`, which runs first for every node
//!   and panics with its own `{step}:` message rather than reporting. A
//!   `peers_by_index` or lease clause here would be unreachable behind it.
//! - `ConnectionsInUse`, two clauses, each its own [`Breach`] variant.
//!   First ([`Breach::ConnectionsInUse`]): every open TCP connection is
//!   accounted for, at the setup address of a link no peer holds, at any
//!   path of a held peer's bundle in any state (a probing path's connection
//!   is open on purpose), or at a connect or a close the path driver is
//!   waiting on. The TCP pool exposes only its counts outside the transport,
//!   so this compares the count of open connections with the count of
//!   distinct such addresses at which the transport holds one; it cannot
//!   name the connection left over. Second ([`Breach::Unconnected`]): no
//!   connection in use is closed, so each held peer's active path on TCP has
//!   one. It is read before the audit's own heartbeats, which could dial the
//!   path again.
//!
//! The audit takes no exemption: a test that holds a state the audit reds
//! has found something to report. The last two exemptions waived the
//! inbound link record a crossing or a node's own later dial left the mover
//! on, and a move now holds the link it dialed. One healthy state it cannot
//! tell from a leak is kept out by the tests instead: an accepted TCP
//! connection awaiting its msg1, inside the handshake timeout, which the
//! TCP pool cannot name or age from outside the transport. Every audited
//! test delivers until the nodes are idle first, so none holds one. A
//! candidate path of a bundle, whose connection is open before the path is
//! in use, needs nothing: `ConnectionsInUse` counts every path of a held
//! peer's bundle.
//!
//! The audit's own tests run with multipath off under their plain names and
//! on as their `_with_multipath_on` siblings; each case's body is a helper
//! taking the setting.

use super::super::link_index_audit;
use super::super::spanning_tree::{TestNode, cleanup_nodes, initiate_handshake};
use super::super::*;
use super::{
    bind_index, crossed_tcp, heartbeat_reaches, loopback_node, pump, resolve_connect, tcp_dial,
    tcp_pair, with_path,
};
use crate::node::settle::audit as settle;
use crate::transport::TransportHandle;
use fips_core::proto::rekey::Role;
use fips_core::transport::TransportId;
use std::collections::HashSet;
use std::fmt;

/// One breach of a property, naming the node (by index in the test's
/// slice) whose maps show it.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::node::tests) enum Breach {
    /// `OneSession`, first clause: `node` and `peer` hold each other, but
    /// not on one session, or a heartbeat sent now does not authenticate.
    Split {
        node: usize,
        peer: usize,
        /// Each end's (local, remote) index, `node`'s first.
        indices: [(Option<SessionIndex>, Option<SessionIndex>); 2],
        /// Whether a heartbeat sent now authenticated, `node` to `peer` and
        /// back.
        fresh: [bool; 2],
    },
    /// `OneSession`, first clause: `node` holds `peer`, which does not hold
    /// it.
    OneSided { node: usize, peer: usize },
    /// `OneSession`, second clause: `node` holds a pending session for
    /// `peer`, from the `role` side of a rekey, that `peer` has no pending,
    /// current or in-flight handshake able to adopt.
    Unadoptable {
        node: usize,
        peer: usize,
        role: Role,
        /// The pending session's (local, remote) index.
        pending: (Option<SessionIndex>, Option<SessionIndex>),
    },
    /// `RightLink`: `node`'s link record for `peer` is missing, or is an
    /// inbound link not at the peer's transport and current address.
    RightLink {
        node: usize,
        peer: usize,
        /// The record: direction, transport, remote address.
        record: Option<(LinkDirection, TransportId, TransportAddr)>,
        /// Where `node` holds `peer`: transport and current address.
        pair: (Option<TransportId>, Option<TransportAddr>),
    },
    /// `MapsAgree`: `node`'s link map or `(transport, address)` index
    /// disagrees with its peers and handshake legs at `link`.
    MapsAgree {
        node: usize,
        link: LinkId,
        what: &'static str,
    },
    /// `ConnectionsInUse`, first clause: `node`'s TCP transport `transport`
    /// holds `open` connections, (inbound, outbound), but only `used`
    /// distinct addresses its links, paths, connects and closes account for
    /// with a connection.
    ConnectionsInUse {
        node: usize,
        transport: TransportId,
        open: (u64, u64),
        used: u64,
    },
    /// `ConnectionsInUse`, second clause: `node` holds `peer` on its TCP
    /// transport `transport` at `addr`, its active path, where the transport
    /// holds no connection.
    Unconnected {
        node: usize,
        peer: usize,
        transport: TransportId,
        addr: TransportAddr,
    },
}

impl Breach {
    /// The node whose maps show the breach.
    pub(super) fn node(&self) -> usize {
        match self {
            Breach::Split { node, .. }
            | Breach::OneSided { node, .. }
            | Breach::Unadoptable { node, .. }
            | Breach::RightLink { node, .. }
            | Breach::MapsAgree { node, .. }
            | Breach::ConnectionsInUse { node, .. }
            | Breach::Unconnected { node, .. } => *node,
        }
    }
}

/// Written out rather than derived, so every field is read: a derived
/// `Debug` does not count as a read, and a field read by nothing else would
/// fail the dead-code lint.
impl fmt::Debug for Breach {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Breach::Split {
                node,
                peer,
                indices,
                fresh,
            } => f
                .debug_struct("Split")
                .field("node", node)
                .field("peer", peer)
                .field("indices", indices)
                .field("fresh", fresh)
                .finish(),
            Breach::OneSided { node, peer } => f
                .debug_struct("OneSided")
                .field("node", node)
                .field("peer", peer)
                .finish(),
            Breach::Unadoptable {
                node,
                peer,
                role,
                pending,
            } => f
                .debug_struct("Unadoptable")
                .field("node", node)
                .field("peer", peer)
                .field("role", role)
                .field("pending", pending)
                .finish(),
            Breach::RightLink {
                node,
                peer,
                record,
                pair,
            } => f
                .debug_struct("RightLink")
                .field("node", node)
                .field("peer", peer)
                .field("record", record)
                .field("pair", pair)
                .finish(),
            Breach::MapsAgree { node, link, what } => f
                .debug_struct("MapsAgree")
                .field("node", node)
                .field("link", link)
                .field("what", what)
                .finish(),
            Breach::ConnectionsInUse {
                node,
                transport,
                open,
                used,
            } => f
                .debug_struct("ConnectionsInUse")
                .field("node", node)
                .field("transport", transport)
                .field("open", open)
                .field("used", used)
                .finish(),
            Breach::Unconnected {
                node,
                peer,
                transport,
                addr,
            } => f
                .debug_struct("Unconnected")
                .field("node", node)
                .field("peer", peer)
                .field("transport", transport)
                .field("addr", addr)
                .finish(),
        }
    }
}

/// Check every node and report each breach, after running
/// `link_index_audit::audit` on each node (which panics on its own). Sends
/// one heartbeat each way between every pair that holds each other, and
/// delivers until idle, so it changes link counters but no settlement.
pub(super) async fn audit(nodes: &mut [TestNode]) -> Vec<Breach> {
    for (i, tn) in nodes.iter().enumerate() {
        link_index_audit::audit(&tn.node, &format!("node {i}"));
    }
    let mut breaches = Vec::new();
    for i in 0..nodes.len() {
        unconnected(nodes, i, &mut breaches).await;
    }
    one_session(nodes, &mut breaches).await;
    for i in 0..nodes.len() {
        right_link(nodes, i, &mut breaches);
        maps_agree(nodes, i, &mut breaches);
        connections_in_use(nodes, i, &mut breaches).await;
    }
    breaches
}

/// Fail the test, marked as the defect, if [`audit`] reports any breach at
/// `step`.
pub(in crate::node::tests) async fn assert_coherent(nodes: &mut [TestNode], step: &str) {
    assert_coherent_but(nodes, step, |_| false).await;
}

/// [`assert_coherent`], passing only the breaches `known` matches: a test
/// that reaches a defect outside its subject names that defect's breach
/// here, narrowly, and any other breach at `step` still fails it.
pub(in crate::node::tests) async fn assert_coherent_but(
    nodes: &mut [TestNode],
    step: &str,
    known: impl Fn(&Breach) -> bool,
) {
    let breaches: Vec<Breach> = audit(nodes)
        .await
        .into_iter()
        .filter(|breach| !known(breach))
        .collect();
    assert!(
        breaches.is_empty(),
        "defect: incoherent at {step}: {breaches:#?}"
    );
}

/// The index in `nodes` of the node whose address is `addr`.
fn index_of(nodes: &[TestNode], addr: &NodeAddr) -> Option<usize> {
    nodes.iter().position(|tn| tn.node.node_addr() == addr)
}

/// `OneSession`, both clauses, over every pair of nodes.
async fn one_session(nodes: &mut [TestNode], breaches: &mut Vec<Breach>) {
    for a in 0..nodes.len() {
        for b in a + 1..nodes.len() {
            let a_addr = *nodes[a].node.node_addr();
            let b_addr = *nodes[b].node.node_addr();
            let at_a = nodes[a].node.get_peer(&b_addr).is_some();
            let at_b = nodes[b].node.get_peer(&a_addr).is_some();
            match (at_a, at_b) {
                (false, false) => continue,
                (true, false) => {
                    breaches.push(Breach::OneSided { node: a, peer: b });
                    continue;
                }
                (false, true) => {
                    breaches.push(Breach::OneSided { node: b, peer: a });
                    continue;
                }
                (true, true) => {}
            }
            // The second clause first, before the audit's own heartbeats
            // can step either end's rekey.
            unadoptable(nodes, a, b, breaches);
            unadoptable(nodes, b, a, breaches);
            let indices = [indices_of(nodes, a, b), indices_of(nodes, b, a)];
            let complementary = indices[0].0.is_some()
                && indices[0].0 == indices[1].1
                && indices[0].1 == indices[1].0;
            let fresh = [
                heartbeat_reaches(nodes, a, b).await.is_ok(),
                heartbeat_reaches(nodes, b, a).await.is_ok(),
            ];
            if !complementary || !fresh[0] || !fresh[1] {
                breaches.push(Breach::Split {
                    node: a,
                    peer: b,
                    indices,
                    fresh,
                });
            }
        }
    }
}

/// `nodes[at]`'s (local, remote) index on its current session with
/// `nodes[peer]`.
fn indices_of(
    nodes: &[TestNode],
    at: usize,
    peer: usize,
) -> (Option<SessionIndex>, Option<SessionIndex>) {
    let peer_addr = *nodes[peer].node.node_addr();
    nodes[at]
        .node
        .get_peer(&peer_addr)
        .map(|p| (p.our_index(), p.their_index()))
        .unwrap_or((None, None))
}

/// `OneSession`, second clause, for `nodes[at]`'s pending session with
/// `nodes[peer]`: the peer must hold a pending session complementing it,
/// be on it already, or have a rekey in flight whose local index is the
/// pending's remote one.
fn unadoptable(nodes: &[TestNode], at: usize, peer: usize, breaches: &mut Vec<Breach>) {
    let at_addr = *nodes[at].node.node_addr();
    let peer_addr = *nodes[peer].node.node_addr();
    let Some(mine) = nodes[at].node.get_peer(&peer_addr) else {
        return;
    };
    let Some(role) = mine.pending_role() else {
        return;
    };
    let pending = (mine.pending_our_index(), mine.pending_their_index());
    let Some(theirs) = nodes[peer].node.get_peer(&at_addr) else {
        return;
    };
    let matches = |ours: Option<SessionIndex>, their: Option<SessionIndex>| {
        ours.is_some() && ours == pending.1 && their == pending.0
    };
    let adoptable = matches(theirs.pending_our_index(), theirs.pending_their_index())
        || matches(theirs.our_index(), theirs.their_index())
        || (theirs.rekey_in_progress()
            && theirs.rekey_our_index().is_some()
            && theirs.rekey_our_index() == pending.1);
    if !adoptable {
        breaches.push(Breach::Unadoptable {
            node: at,
            peer,
            role,
            pending,
        });
    }
}

/// `RightLink` for every peer `nodes[i]` holds among the test's nodes.
fn right_link(nodes: &[TestNode], i: usize, breaches: &mut Vec<Breach>) {
    let node = &nodes[i].node;
    for (addr, peer) in node.peers.iter() {
        let Some(p) = index_of(nodes, addr) else {
            continue;
        };
        let record = node
            .links
            .get(&peer.link_id())
            .map(|k| (k.direction(), k.transport_id(), k.remote_addr().clone()));
        let pair = (peer.transport_id(), peer.current_addr().cloned());
        let at_pair = matches!(
            (&record, &pair),
            (Some((_, tid, remote)), (Some(t), Some(a))) if tid == t && remote == a
        );
        let dialed = matches!(&record, Some((LinkDirection::Outbound, _, _)));
        if !at_pair && !dialed {
            breaches.push(Breach::RightLink {
                node: i,
                peer: p,
                record,
                pair,
            });
        }
    }
}

/// `MapsAgree` for `node`: every link is named by a peer or a handshake
/// leg; every peer's and leg's link is in the link map; and the
/// `(transport, address)` index names each live link at its own pair,
/// unless its bundle released the path there, and names a link nowhere but
/// at its own pair or at a path its peer's bundle holds. The first two are
/// the node's `link-named` and `dial-link` clauses; the index checks are
/// stricter than the node's live ones on purpose, since a quiet node's
/// index has no handshake in flight to shadow an entry. The one shadow
/// allowed is a pending redial leg of a held peer set up at the held
/// link's own pair: the leg's newer link names the pair until it is swapped
/// in or reaped, and a msg1 from the pair is still judged on the held link,
/// by the path the held link holds there, not by the index.
fn maps_agree(nodes: &[TestNode], i: usize, breaches: &mut Vec<Breach>) {
    let node = &nodes[i].node;
    for link in settle::link_named(node) {
        breaches.push(Breach::MapsAgree {
            node: i,
            link,
            what: "a link no peer or handshake leg names",
        });
    }
    for link in settle::dial_link(node) {
        breaches.push(Breach::MapsAgree {
            node: i,
            link,
            what: "a pending dial whose link is not in the link map",
        });
    }
    for ((tid, remote), link) in node.links.index().iter() {
        let setup = node
            .links
            .get(link)
            .is_some_and(|k| k.transport_id() == *tid && k.remote_addr() == remote);
        let path = node.peers.values().any(|p| {
            p.link_id() == *link
                && p.bundle()
                    .is_some_and(|b| b.paths().find(*tid, remote).is_some())
        });
        if !setup && !path {
            breaches.push(Breach::MapsAgree {
                node: i,
                link: *link,
                what: "an index entry naming a link off its pair and its paths",
            });
        }
    }
    for (link, k) in node.links.iter() {
        let key = (k.transport_id(), k.remote_addr().clone());
        let released = node
            .links
            .no(link)
            .and_then(|no| node.core.links().get(no))
            .is_some_and(|r| r.released);
        let named = node.links.index().get(&key);
        let shadowed = named.is_some_and(|leg| {
            node.core.redials().any(|(peer, no)| {
                node.peers.get(peer).is_some_and(|p| p.link_id() == *link)
                    && node.links.no(leg) == Some(no)
            })
        });
        if named != Some(link) && !released && !shadowed {
            breaches.push(Breach::MapsAgree {
                node: i,
                link: *link,
                what: "a live link with no index entry at its pair",
            });
        }
    }
}

/// `ConnectionsInUse`, first clause, for each TCP transport of `nodes[i]`.
async fn connections_in_use(nodes: &[TestNode], i: usize, breaches: &mut Vec<Breach>) {
    let node = &nodes[i].node;
    let held: HashSet<LinkId> = node.peers.values().map(|p| p.link_id()).collect();
    for (tid, handle) in node.runtime.transports.iter() {
        let TransportHandle::Tcp(tcp) = handle else {
            continue;
        };
        let s = tcp.stats().snapshot();
        let open = (s.pool_inbound, s.pool_outbound);
        let mut addrs: HashSet<TransportAddr> = node
            .links
            .iter()
            .filter(|(id, k)| k.transport_id() == *tid && !held.contains(id))
            .map(|(_, k)| k.remote_addr().clone())
            .collect();
        for p in node.peers.values() {
            for path in p.paths() {
                if path.transport_id() == *tid {
                    addrs.insert(path.addr().clone());
                }
            }
        }
        addrs.extend(node.paths.waiting(*tid));
        let mut used = 0;
        for addr in &addrs {
            if handle.has_connection(addr).await {
                used += 1;
            }
        }
        if open.0 + open.1 > used {
            breaches.push(Breach::ConnectionsInUse {
                node: i,
                transport: *tid,
                open,
                used,
            });
        }
    }
}

/// `ConnectionsInUse`, second clause, for each peer `nodes[i]` holds among
/// the test's nodes on a TCP transport.
async fn unconnected(nodes: &[TestNode], i: usize, breaches: &mut Vec<Breach>) {
    let node = &nodes[i].node;
    for (addr, peer) in node.peers.iter() {
        let Some(p) = index_of(nodes, addr) else {
            continue;
        };
        let (Some(tid), Some(at)) = (peer.transport_id(), peer.current_addr()) else {
            continue;
        };
        let Some(handle @ TransportHandle::Tcp(_)) = node.runtime.transports.get(&tid) else {
            continue;
        };
        if !handle.has_connection(at).await {
            breaches.push(Breach::Unconnected {
                node: i,
                peer: p,
                transport: tid,
                addr: at.clone(),
            });
        }
    }
}

/// A single loopback dial, delivered until idle, is coherent.
async fn loopback_passes(on: bool) {
    let mut nodes = vec![loopback_node(on).await, loopback_node(on).await];
    initiate_handshake(&mut nodes, 0, 1).await;
    pump(&mut nodes).await;
    let a1 = *nodes[1].node.node_addr();
    assert!(
        nodes[0].node.get_peer(&a1).is_some(),
        "precondition: the dial promoted the peer"
    );
    assert_coherent(&mut nodes, "a single loopback dial").await;
    cleanup_nodes(&mut nodes).await;
}

/// [`loopback_passes`] with multipath off.
#[tokio::test]
async fn the_audit_passes_a_single_loopback_dial() {
    loopback_passes(false).await;
}

/// [`loopback_passes`] with multipath on.
#[tokio::test]
async fn the_audit_passes_a_single_loopback_dial_with_multipath_on() {
    loopback_passes(true).await;
}

/// One TCP dial from `nodes[d]`, delivered until idle.
async fn single_tcp_dial(on: bool, zero_smaller: bool, d: usize) -> Vec<TestNode> {
    let mut nodes = tcp_pair(on, zero_smaller).await;
    tcp_dial(&mut nodes, d, 1 - d).await;
    resolve_connect(&mut nodes[d]).await;
    pump(&mut nodes).await;
    let r = *nodes[1 - d].node.node_addr();
    assert!(
        nodes[d].node.get_peer(&r).is_some(),
        "precondition: the dial promoted the peer"
    );
    nodes
}

/// A single TCP dial from the larger node is coherent.
async fn larger_passes(on: bool) {
    let mut nodes = single_tcp_dial(on, true, 1).await;
    assert_coherent(&mut nodes, "a TCP dial from the larger node").await;
    cleanup_nodes(&mut nodes).await;
}

/// [`larger_passes`] with multipath off.
#[tokio::test]
async fn the_audit_passes_a_single_tcp_dial_from_the_larger_node() {
    larger_passes(false).await;
}

/// [`larger_passes`] with multipath on.
#[tokio::test]
async fn the_audit_passes_a_single_tcp_dial_from_the_larger_node_with_multipath_on() {
    larger_passes(true).await;
}

/// A single TCP dial from the smaller node is coherent.
async fn smaller_passes(on: bool) {
    let mut nodes = single_tcp_dial(on, true, 0).await;
    assert_coherent(&mut nodes, "a TCP dial from the smaller node").await;
    cleanup_nodes(&mut nodes).await;
}

/// [`smaller_passes`] with multipath off.
#[tokio::test]
async fn the_audit_passes_a_single_tcp_dial_from_the_smaller_node() {
    smaller_passes(false).await;
}

/// [`smaller_passes`] with multipath on.
#[tokio::test]
async fn the_audit_passes_a_single_tcp_dial_from_the_smaller_node_with_multipath_on() {
    smaller_passes(true).await;
}

/// The breaches in `breaches` that `node`'s maps show.
fn at_node(breaches: &[Breach], node: usize) -> Vec<&Breach> {
    breaches.iter().filter(|b| b.node() == node).collect()
}

/// After crossed TCP dials, the audit finds no breach at the smaller
/// node: it holds the larger node on the link it
/// dialed, an outbound record, and its connection to the peer is the
/// peer's active path, which the audit counts. Before a move held the
/// dialed link, the record was the inbound link it was promoted on, at
/// another pair, which the audit flags. On this line these crossings settle
/// at the peer's msg3 at both ends: the larger node moves onto the leg, the
/// link the smaller node dialed, and closes its own dial's connection, and
/// the smaller node keeps its dial and closes the leg's, so neither keeps a
/// connection no link uses.
async fn crossing_clean(on: bool) {
    let (mut nodes, s, _) = crossed_tcp(on, true).await;
    let breaches = audit(&mut nodes).await;
    let at_s = at_node(&breaches, s);
    assert!(
        at_s.is_empty(),
        "defect: the audit flags the smaller node after crossed dials: {breaches:#?}"
    );
    cleanup_nodes(&mut nodes).await;
}

/// [`crossing_clean`] with multipath off.
#[tokio::test]
async fn the_audit_finds_no_breach_at_the_smaller_node_after_crossed_tcp_dials() {
    crossing_clean(false).await;
}

/// [`crossing_clean`] with multipath on.
#[tokio::test]
async fn the_audit_finds_no_breach_at_the_smaller_node_after_crossed_tcp_dials_with_multipath_on() {
    crossing_clean(true).await;
}

/// A link left in the link map with no peer or handshake leg naming it, the
/// shape of a stale link-map entry after a rekey, is flagged by the audit's
/// own clause (the index audit does not read the link map, so it does not
/// panic first).
async fn stale_flagged(on: bool) {
    let mut nodes = vec![loopback_node(on).await, loopback_node(on).await];
    initiate_handshake(&mut nodes, 0, 1).await;
    pump(&mut nodes).await;
    let stale = nodes[0].node.allocate_link_id();
    let remote = nodes[1].addr.clone();
    let tid = nodes[0].transport_id;
    nodes[0].node.links.raw().insert(
        stale,
        Link::connectionless(
            stale,
            tid,
            remote,
            LinkDirection::Outbound,
            Duration::from_millis(100),
        ),
    );
    let breaches = audit(&mut nodes).await;
    assert!(
        breaches.iter().any(|b| matches!(
            b,
            Breach::MapsAgree { node: 0, link, what } if *link == stale && what.starts_with("a link no peer")
        )),
        "defect: the stale link-map entry is not flagged: {breaches:#?}"
    );
    cleanup_nodes(&mut nodes).await;
}

/// [`stale_flagged`] with multipath off.
#[tokio::test]
async fn the_audit_flags_a_link_map_entry_no_peer_or_leg_uses() {
    stale_flagged(false).await;
}

/// [`stale_flagged`] with multipath on.
#[tokio::test]
async fn the_audit_flags_a_link_map_entry_no_peer_or_leg_uses_with_multipath_on() {
    stale_flagged(true).await;
}

/// A held link whose pair the index names for a newer link that is not a
/// pending redial leg of the held peer, the shape of a link that took the
/// pair's entry from the link a peer is held on, is flagged: the shadow
/// `maps_agree` allows is a pending redial leg's alone.
async fn shadow_flagged(on: bool) {
    let mut nodes = vec![loopback_node(on).await, loopback_node(on).await];
    initiate_handshake(&mut nodes, 0, 1).await;
    pump(&mut nodes).await;
    let peer = *nodes[1].node.node_addr();
    let held = nodes[0]
        .node
        .get_peer(&peer)
        .map(|p| p.link_id())
        .expect("precondition: node 0 holds node 1");
    assert!(
        nodes[0].node.core.redials().all(|(p, _)| *p != peer),
        "precondition: node 0 has no pending redial of node 1"
    );
    let newer = nodes[0].node.allocate_link_id();
    let remote = nodes[1].addr.clone();
    let tid = nodes[0].transport_id;
    nodes[0].node.links.raw().insert(
        newer,
        Link::connectionless(
            newer,
            tid,
            remote.clone(),
            LinkDirection::Inbound,
            Duration::from_millis(100),
        ),
    );
    nodes[0].node.links.plant_entry((tid, remote), newer);
    let breaches = audit(&mut nodes).await;
    assert!(
        breaches.iter().any(|b| matches!(
            b,
            Breach::MapsAgree { node: 0, link, what } if *link == held && what.starts_with("a live link with no index entry")
        )),
        "defect: the held link whose pair the index gives to another link is not flagged: {breaches:#?}"
    );
    cleanup_nodes(&mut nodes).await;
}

/// [`shadow_flagged`] with multipath off.
#[tokio::test]
async fn the_audit_flags_a_held_link_whose_pair_the_index_gives_to_a_link_that_is_no_redial_leg() {
    shadow_flagged(false).await;
}

/// [`shadow_flagged`] with multipath on.
#[tokio::test]
async fn the_audit_flags_a_held_link_whose_pair_the_index_gives_to_a_link_that_is_no_redial_leg_with_multipath_on()
 {
    shadow_flagged(true).await;
}

/// An index-map entry for an index no link machine binds panics inside the
/// audit, through the index audit it runs first.
async fn unbound_panics(on: bool) {
    let mut nodes = vec![loopback_node(on).await, loopback_node(on).await];
    initiate_handshake(&mut nodes, 0, 1).await;
    pump(&mut nodes).await;
    let peer = *nodes[1].node.node_addr();
    let tid = nodes[0].transport_id;
    bind_index(&mut nodes[0].node, tid, 0x7fff_fff0, peer);
    let _ = audit(&mut nodes).await;
}

/// [`unbound_panics`] with multipath off.
#[tokio::test]
#[should_panic(expected = "peers_by_index must map exactly")]
async fn the_index_audit_inside_the_audit_panics_on_an_unbound_index() {
    unbound_panics(false).await;
}

/// [`unbound_panics`] with multipath on.
#[tokio::test]
#[should_panic(expected = "peers_by_index must map exactly")]
async fn the_index_audit_inside_the_audit_panics_on_an_unbound_index_with_multipath_on() {
    unbound_panics(true).await;
}

/// A TCP connection opened with no handshake on it, which no link uses, is
/// flagged at the node that opened it.
async fn open_flagged(on: bool) {
    let mut nodes = tcp_pair(on, true).await;
    let at = nodes[1].addr.clone();
    let tid = nodes[0].transport_id;
    let Some(TransportHandle::Tcp(tcp)) = nodes[0].node.runtime.transports.get(&tid) else {
        panic!("precondition: node 0 has its TCP transport");
    };
    tcp.connect_async(&at)
        .await
        .expect("precondition: the connect starts");
    let mut connected = false;
    for _ in 0..200 {
        if tcp.has_connection(&at).await
            || matches!(
                tcp.connection_state_sync(&at),
                crate::transport::ConnectionState::Connected
            )
        {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(connected, "precondition: the connection opened within 2 s");
    let breaches = audit(&mut nodes).await;
    assert!(
        breaches.iter().any(|b| matches!(
            b,
            Breach::ConnectionsInUse { node: 0, transport, open: (0, 1), used: 0 } if *transport == tid
        )),
        "defect: the unused connection is not flagged: {breaches:#?}"
    );
    cleanup_nodes(&mut nodes).await;
}

/// [`open_flagged`] with multipath off.
#[tokio::test]
async fn the_audit_flags_an_open_connection_no_link_uses() {
    open_flagged(false).await;
}

/// [`open_flagged`] with multipath on.
#[tokio::test]
async fn the_audit_flags_an_open_connection_no_link_uses_with_multipath_on() {
    open_flagged(true).await;
}

/// A held peer's active path on TCP whose connection the node closed by
/// hand is flagged at that node, before the audit's own heartbeats can dial
/// it again.
async fn path_unconnected(on: bool) {
    let mut nodes = single_tcp_dial(on, true, 0).await;
    let b = *nodes[1].node.node_addr();
    let tid = nodes[0].transport_id;
    let at = nodes[0]
        .node
        .get_peer(&b)
        .and_then(|p| p.current_addr().cloned())
        .expect("precondition: node 0 holds node 1 at an address");
    let Some(TransportHandle::Tcp(tcp)) = nodes[0].node.runtime.transports.get(&tid) else {
        panic!("precondition: node 0 has its TCP transport");
    };
    assert!(
        tcp.has_connection(&at).await,
        "precondition: the active path has its connection"
    );
    tcp.close_connection_async(&at).await;
    assert!(
        !tcp.has_connection(&at).await,
        "precondition: the connection is closed"
    );
    let breaches = audit(&mut nodes).await;
    assert!(
        breaches.iter().any(|x| matches!(
            x,
            Breach::Unconnected { node: 0, peer: 1, transport, addr } if *transport == tid && *addr == at
        )),
        "defect: the held peer's path with no connection is not flagged: {breaches:#?}"
    );
    cleanup_nodes(&mut nodes).await;
}

/// [`path_unconnected`] with multipath off.
#[tokio::test]
async fn the_audit_flags_a_held_peers_path_with_no_connection() {
    path_unconnected(false).await;
}

/// [`path_unconnected`] with multipath on.
#[tokio::test]
async fn the_audit_flags_a_held_peers_path_with_no_connection_with_multipath_on() {
    path_unconnected(true).await;
}

/// A rekey stopped with both ends pending, the initiator on its pending
/// and the responder on its own, is not flagged by `OneSession`'s second
/// clause: each end's pending has a complement at the other.
async fn pending_passes(on: bool) {
    use super::super::rekey_parity::{
        age_link, linked_pair, rekey_config, rekey_to_pending, trigger_age,
    };
    let config = with_path(rekey_config(60), on);
    let mut nodes = linked_pair(config.clone(), config).await;
    age_link(&mut nodes, 0, 1, trigger_age());
    rekey_to_pending(&mut nodes, 0, 1).await;
    let a1 = *nodes[1].node.node_addr();
    assert_eq!(
        nodes[0].node.get_peer(&a1).and_then(|p| p.pending_role()),
        Some(Role::Initiator),
        "precondition: node 0 holds an initiator pending"
    );
    let breaches = audit(&mut nodes).await;
    let unadoptable: Vec<_> = breaches
        .iter()
        .filter(|b| matches!(b, Breach::Unadoptable { .. }))
        .collect();
    assert!(
        unadoptable.is_empty(),
        "defect: a two-way pending is flagged as unadoptable: {unadoptable:#?}"
    );
    cleanup_nodes(&mut nodes).await;
}

/// [`pending_passes`] with multipath off.
#[tokio::test]
async fn the_audit_passes_a_rekey_left_at_both_ends_pending() {
    pending_passes(false).await;
}

/// [`pending_passes`] with multipath on.
#[tokio::test]
async fn the_audit_passes_a_rekey_left_at_both_ends_pending_with_multipath_on() {
    pending_passes(true).await;
}

/// After a healthy loopback dial, one end drops the other's peer: the audit
/// reports `OneSession`'s one-sided breach at the end that still holds the
/// peer, for each end in turn.
async fn one_sided_flagged(on: bool) {
    for dropped in [0, 1] {
        let kept = 1 - dropped;
        let mut nodes = vec![loopback_node(on).await, loopback_node(on).await];
        initiate_handshake(&mut nodes, 0, 1).await;
        pump(&mut nodes).await;
        let kept_addr = *nodes[kept].node.node_addr();
        let dropped_addr = *nodes[dropped].node.node_addr();
        assert!(
            nodes[kept].node.get_peer(&dropped_addr).is_some(),
            "precondition: the dial promoted the peer at node {kept}"
        );
        assert!(
            nodes[dropped].node.remove_active_peer(&kept_addr).is_some(),
            "precondition: node {dropped} held node {kept} and dropped it"
        );
        let breaches = audit(&mut nodes).await;
        assert!(
            breaches.iter().any(|b| matches!(
                b,
                Breach::OneSided { node, peer } if *node == kept && *peer == dropped
            )),
            "defect: the peer node {kept} holds alone is not flagged: {breaches:#?}"
        );
        cleanup_nodes(&mut nodes).await;
    }
}

/// [`one_sided_flagged`] with multipath off.
#[tokio::test]
async fn the_audit_flags_a_peer_that_only_one_end_holds() {
    one_sided_flagged(false).await;
}

/// [`one_sided_flagged`] with multipath on.
#[tokio::test]
async fn the_audit_flags_a_peer_that_only_one_end_holds_with_multipath_on() {
    one_sided_flagged(true).await;
}

/// Replace `nodes[at]`'s peer for `nodes[peer]` with one on the same link,
/// indices, transport and address whose session keys come from another
/// handshake between the two identities. The indices still complement the
/// other end's; no frame either end sends authenticates at the other.
/// Returns the peer it replaced. No writer builds this state, so it is
/// planted through `raw`, which turns off `nodes[at]`'s live audit.
fn rekeyed_apart(nodes: &mut [TestNode], at: usize, peer: usize) -> ActivePeer {
    let peer_addr = *nodes[peer].node.node_addr();
    let remote = nodes[peer].node.identity().clone();
    let mut initiator =
        crate::noise::HandshakeState::new_initiator(nodes[at].node.identity().keypair());
    initiator.set_local_epoch(nodes[at].node.startup_epoch());
    let mut responder = crate::noise::HandshakeState::new_responder(remote.keypair());
    responder.set_local_epoch(nodes[peer].node.startup_epoch());
    // next's link handshake is Noise XX: three messages.
    let msg1 = initiator.write_message_1().unwrap();
    responder.read_message_1(&msg1).unwrap();
    let msg2 = responder.write_message_2().unwrap();
    initiator.read_message_2(&msg2).unwrap();
    let msg3 = initiator.write_message_3().unwrap();
    responder.read_message_3(&msg3).unwrap();
    let old = nodes[at]
        .node
        .peers
        .raw()
        .remove(&peer_addr)
        .expect("precondition: the end holds the peer");
    let new = ActivePeer::with_test_session(
        *old.identity(),
        old.link_id(),
        old.authenticated_at(),
        initiator.into_session().unwrap(),
        old.our_index()
            .expect("precondition: the peer has a session"),
        old.their_index()
            .expect("precondition: the peer has a session"),
        old.transport_id()
            .expect("precondition: the peer has a transport"),
        old.current_addr()
            .cloned()
            .expect("precondition: the peer has an address"),
        fips_core::transport::LinkStats::new(),
        true,
        &crate::config::MmpConfig::default(),
        old.remote_epoch(),
    );
    nodes[at].node.peers.raw().insert(peer_addr, new);
    old
}

/// Two ends whose indices complement each other but whose session keys
/// differ, after one end's keys are replaced: the audit reports
/// `OneSession`'s split on the heartbeat half alone, with the indices
/// complementary and neither heartbeat authenticating.
async fn stale_keys_flagged(on: bool) {
    let mut nodes = vec![loopback_node(on).await, loopback_node(on).await];
    initiate_handshake(&mut nodes, 0, 1).await;
    pump(&mut nodes).await;
    let a1 = *nodes[1].node.node_addr();
    assert!(
        nodes[0].node.get_peer(&a1).is_some(),
        "precondition: the dial promoted the peer"
    );
    let old = rekeyed_apart(&mut nodes, 0, 1);
    let breaches = audit(&mut nodes).await;
    let planted = heartbeat_reaches(&mut nodes, 0, 1).await;
    nodes[0].node.peers.raw().insert(a1, old);
    assert!(
        planted.is_err(),
        "precondition: node 0's heartbeat to node 1 does not authenticate"
    );
    assert!(
        breaches.iter().any(|b| matches!(
            b,
            Breach::Split { node: 0, peer: 1, indices, fresh }
                if indices[0].0.is_some()
                    && indices[0].0 == indices[1].1
                    && indices[0].1 == indices[1].0
                    && *fresh == [false, false]
        )),
        "defect: a split with complementary indices and no fresh heartbeat is not flagged: {breaches:#?}"
    );
    cleanup_nodes(&mut nodes).await;
}

/// [`stale_keys_flagged`] with multipath off.
#[tokio::test]
async fn the_audit_flags_complementary_indices_on_which_no_heartbeat_authenticates() {
    stale_keys_flagged(false).await;
}

/// [`stale_keys_flagged`] with multipath on.
#[tokio::test]
async fn the_audit_flags_complementary_indices_on_which_no_heartbeat_authenticates_with_multipath_on()
 {
    stale_keys_flagged(true).await;
}
