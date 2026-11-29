//! Sans-IO routing decision core.
//!
//! Pure, runtime-agnostic transit-forward decision for SessionDatagrams. The
//! async I/O adapter in `node::dataplane::forwarding` decodes the wire bytes,
//! pre-resolves the next hop, builds a [`RoutingView`] over live node state,
//! calls [`Router::route`], and drives the returned [`RouteOutcome`] (the
//! actual encrypted sends, metrics, and logging). No I/O, no clock, no
//! metrics, no logging here.
//!
//! This module also holds the pure hop-selection / route-classification helpers
//! ([`select_best_candidate`], [`classify_forward`]). Selection enumerates
//! borrowed peers through the [`RoutingView`] seam, applies the bloom
//! `may_reach` and send/progress filters, and tracks the winner inline. The
//! shell hands over only raw per-peer reads; all routing narrowing and decision
//! logic lives here.

use super::limits::LimitVerdict;
use super::state::Router;
use super::wire::{CoordsRequired, MtuExceeded, PathBroken};
use crate::identity::NodeAddr;
use crate::proto::coord::TreeCoordinate;
use crate::proto::link::{SessionDatagram, SessionDatagramRef, ttl_after_hop};
use crate::time::Instant;
use alloc::vec::Vec;

/// Read-only view of routing state the routing core needs.
///
/// The core defines this interface; the async shell (`node`) implements it
/// over the live peer/coord/congestion state. Keeping it a trait keeps
/// `proto` free of any dependency on `node` and lets the core be unit-tested
/// with a mock.
pub trait RoutingView {
    /// Borrowed peer handle exposed while enumerating this view. The concrete
    /// shell type stays opaque to the routing core.
    type Peer<'a>: Copy
    where
        Self: 'a;

    /// The instant type of the clock cached coordinates are judged on.
    type Instant: Instant;

    /// Is the outgoing link toward `next_hop` congested (ECN local signal)?
    fn is_congested(&self, next_hop: &NodeAddr) -> bool;
    /// Cached destination coordinates for `dest`, if any (read-only lookup).
    ///
    /// Drives the PathBroken-vs-CoordsRequired choice in
    /// [`Router::synth_routing_error`].
    fn cached_coords(&self, dest: &NodeAddr, now: Self::Instant) -> Option<TreeCoordinate>;

    /// Visit every currently-active peer without filtering or ordering.
    fn for_each_peer<'a>(&'a self, visitor: impl FnMut(Self::Peer<'a>));
    /// Node address of a borrowed peer.
    fn peer_addr<'a>(&'a self, peer: Self::Peer<'a>) -> NodeAddr;
    /// Does `peer`'s bloom filter indicate it may reach `dest`? The raw
    /// per-peer predicate the core filters candidates on.
    fn peer_may_reach<'a>(&'a self, peer: Self::Peer<'a>, dest: &NodeAddr) -> bool;
    /// `peer`'s outgoing link cost (lower is preferred).
    fn peer_link_cost<'a>(&'a self, peer: Self::Peer<'a>) -> f64;
    /// `peer`'s tree coordinates, if known.
    fn peer_coords<'a>(&'a self, peer: Self::Peer<'a>) -> Option<&'a TreeCoordinate>;
    /// Does `peer` advertise the Full node profile? Only Full peers carry
    /// transit bloom filters, so routing narrows to them alongside the
    /// `may_reach` filter.
    fn peer_is_full<'a>(&'a self, peer: Self::Peer<'a>) -> bool;
}

/// A next hop the shell resolved for a transit forward: the peer address and
/// the outgoing link's transport MTU (already narrowed to the specific link).
pub struct NextHop {
    pub addr: NodeAddr,
    pub link_mtu: u16,
}

/// Why a datagram was dropped without forwarding or delivering.
pub enum DropReason {
    /// The datagram would leave this node with a TTL of zero, so it is not
    /// transmittable. Covers both the already-exhausted arrival (ttl=0) and
    /// the last-hop arrival (ttl=1). Transit only: delivery to the addressed
    /// node is never TTL-gated.
    TtlExhausted,
}

/// Outcome of routing an inbound SessionDatagram.
pub enum RouteOutcome {
    /// Drop the datagram; the shell records the reason-specific metric + log.
    Drop { reason: DropReason },
    /// Deliver to the local session layer. Carries no bytes — the shell
    /// services delivery from the borrowed datagram ref, avoiding a copy.
    DeliverLocal,
    /// Forward toward `next_hop`. `bytes` is the fully re-encoded datagram
    /// (TTL decremented, path MTU min-folded), the single copy the shell would
    /// have produced itself. `outgoing_ce` is the CE flag to set on the send.
    Forward {
        next_hop: NodeAddr,
        bytes: Vec<u8>,
        outgoing_ce: bool,
    },
    /// No route to the destination. The shell synthesizes a routing error
    /// signal back toward the source.
    NoRoute,
}

/// An I/O action the async shell performs on the core's behalf.
pub enum RouteAction {
    /// Route the encoded error datagram in `bytes` toward `toward` (the failed
    /// datagram's source). The shell resolves the outgoing link hop for
    /// `toward` and performs the encrypted send. `toward` is the routing
    /// target, not a pre-resolved link hop: the reverse hop is resolved
    /// shell-side *after* the rate-limit gate so `find_next_hop`'s cache touch
    /// keeps the same post-gate scope it had inline.
    SendError { toward: NodeAddr, bytes: Vec<u8> },
}

impl<I: Instant> Router<I> {
    /// Decide the fate of an inbound SessionDatagram: local delivery, drop
    /// (TTL), transit forward, or no-route. Pure over the datagram, the
    /// shell-resolved next hop, and the [`RoutingView`] reads.
    ///
    /// Follows IP hop-limit semantics: the TTL governs forwarding, not
    /// delivery to the addressed host, so the local-delivery test precedes
    /// the TTL gate; and the decrement precedes the drop decision, so a
    /// datagram that would leave with a TTL of zero is not transmitted.
    ///
    /// The shell pre-resolves `next_hop` only for datagrams this can actually
    /// forward (dest not local, and `SessionDatagramRef::can_forward`, which
    /// applies the same [`ttl_after_hop`] rule this drops on), so
    /// `find_next_hop`'s LRU-touch side effect stays scoped to genuine
    /// forwards. `route` still re-checks local delivery and the TTL
    /// authoritatively.
    pub fn route(
        &mut self,
        dg: &SessionDatagramRef<'_>,
        my_addr: &NodeAddr,
        incoming_ce: bool,
        next_hop: Option<NextHop>,
        rv: &impl RoutingView,
    ) -> RouteOutcome {
        // Delivery to the addressed node is *not* TTL-gated — under IP
        // semantics the TTL governs forwarding, not delivery to the addressed
        // host — so this test precedes the TTL gate below.
        if dg.dest_addr == *my_addr {
            return RouteOutcome::DeliverLocal;
        }

        // TTL enforcement on the transit path: decrement first, then drop if
        // the datagram would leave with a TTL of zero. The already-exhausted
        // arrival (ttl=0) and the last-hop arrival (ttl=1) are both dropped;
        // neither is transmitted.
        let Some(forwarded_ttl) = ttl_after_hop(dg.ttl) else {
            return RouteOutcome::Drop {
                reason: DropReason::TtlExhausted,
            };
        };

        let nh = match next_hop {
            Some(nh) => nh,
            None => return RouteOutcome::NoRoute,
        };

        // Re-encode with decremented TTL and the path MTU min-folded against
        // the outgoing link. This is the single owned copy + encode the shell
        // performed inline today.
        let mut datagram = SessionDatagram::new(dg.src_addr, dg.dest_addr, dg.payload.to_vec());
        datagram.ttl = forwarded_ttl;
        datagram.path_mtu = dg.path_mtu.min(nh.link_mtu);
        let outgoing_ce = incoming_ce || rv.is_congested(&nh.addr);
        let bytes = datagram.encode();
        RouteOutcome::Forward {
            next_hop: nh.addr,
            bytes,
            outgoing_ce,
        }
    }

    /// Synthesize a routing error signal for an undeliverable transit datagram.
    ///
    /// Applies the per-destination rate-limit gate, then chooses the error PDU
    /// from cached coordinate state: PathBroken (with last-known coords) when
    /// `dest` is cached — we know where it is but cannot reach it — otherwise
    /// CoordsRequired. The chosen PDU is wrapped in a fresh SessionDatagram
    /// addressed back to `toward` (the failed datagram's source) and encoded.
    ///
    /// The returned `ErrorSynth` carries the gate's verdict alongside the
    /// action, rather than collapsing it to a bool. The shell counts the three
    /// verdicts separately: suppression and a full destination map say
    /// different things about the node, and an operator cannot tell a genuine
    /// outage from a limiter that has stopped limiting without the split.
    ///
    /// `action` is `None` exactly when the verdict is `Suppress` (the shell
    /// drops silently). Otherwise the shell resolves the reverse link hop for
    /// `toward` and sends — resolving the hop only after this gate preserves
    /// the pre-refactor ordering (rate-limit before `find_next_hop`'s cache
    /// touch) and lets the shell distinguish suppression from no-reverse-route
    /// for logging.
    pub fn synth_routing_error(
        &mut self,
        dest: &NodeAddr,
        toward: &NodeAddr,
        my_addr: &NodeAddr,
        rv: &impl RoutingView<Instant = I>,
        now: I,
        default_ttl: u8,
    ) -> ErrorSynth {
        let verdict = self.error_limiter.check(dest, now);
        if verdict == LimitVerdict::Suppress {
            return ErrorSynth {
                verdict,
                action: None,
            };
        }
        // Which of the two signals is emitted still discloses whether this
        // node holds coords for the destination, but the coordinates
        // themselves are not attached: the error is returned to the datagram's
        // own src_addr, which nothing binds to the peer that sent it, so
        // attaching them would answer a coordinate-cache read to whoever names
        // an address, one entry per packet. The field is optional on the wire
        // and no receiver reads it, so this is an emission change only.
        let error_payload = if rv.cached_coords(dest, now).is_some() {
            PathBroken::new(*dest, *my_addr).encode()
        } else {
            CoordsRequired::new(*dest, *my_addr).encode()
        };
        let error_dg = SessionDatagram::new(*my_addr, *toward, error_payload).with_ttl(default_ttl);
        ErrorSynth {
            verdict,
            action: Some(RouteAction::SendError {
                toward: *toward,
                bytes: error_dg.encode(),
            }),
        }
    }

    /// Synthesize an MtuExceeded error signal after a forward send failed with
    /// a bottleneck MTU. Applies the per-destination rate-limit gate (the same
    /// limiter as [`Self::synth_routing_error`]), then builds the MtuExceeded PDU
    /// carrying `bottleneck_mtu`, wraps it in a fresh SessionDatagram addressed
    /// back to `toward` (the failed datagram's source), and encodes it.
    ///
    /// The returned `ErrorSynth`'s `action` is `None` exactly when the
    /// verdict is `Suppress`. Otherwise the shell resolves the reverse link hop
    /// for `toward` and sends — resolving the hop only after this gate
    /// preserves the pre-refactor ordering (rate-limit before
    /// `find_next_hop`'s cache touch). No coordinate read is involved; unlike
    /// routing errors, the PDU is unconditional once the gate passes.
    pub fn synth_mtu_exceeded(
        &mut self,
        dest: &NodeAddr,
        toward: &NodeAddr,
        my_addr: &NodeAddr,
        bottleneck_mtu: u16,
        now: I,
        default_ttl: u8,
    ) -> ErrorSynth {
        let verdict = self.error_limiter.check(dest, now);
        if verdict == LimitVerdict::Suppress {
            return ErrorSynth {
                verdict,
                action: None,
            };
        }
        let error_payload = MtuExceeded::new(*dest, *my_addr, bottleneck_mtu).encode();
        let error_dg = SessionDatagram::new(*my_addr, *toward, error_payload).with_ttl(default_ttl);
        ErrorSynth {
            verdict,
            action: Some(RouteAction::SendError {
                toward: *toward,
                bytes: error_dg.encode(),
            }),
        }
    }
}

/// One candidate error signal, as decided by the per-destination gate.
///
/// The verdict travels with the action so the shell can count `Suppress` and
/// `AdmitAtCapacity` separately; a bool return collapsed the two admits
/// together and left both counters with no writer.
pub struct ErrorSynth {
    /// What the per-destination interval gate decided.
    pub verdict: LimitVerdict,
    /// The signal to send. `None` exactly when `verdict` is `Suppress`.
    pub action: Option<RouteAction>,
}

/// Route class of a transit-forwarded packet, classified from tree
/// coordinates at the forwarding decision point. The six variants
/// partition `forwarded_packets` exactly.
///
/// Two variants are up-and-over forwards (destination not in the chosen
/// peer's subtree); they differ in whether they depend on a child
/// advertising cross-link reach *upward* to its parent:
/// - `TreeDownCross`: the chosen peer is our tree descendant, but the
///   destination is *not* in that child's subtree. The forward only fired
///   because the child advertised cross-link reach upward to us, beyond its
///   own subtree. If children advertised only their subtree upward, this
///   forward would route up instead, so its count measures how much
///   forwarding depends on the upward cross-link advertisement — the
///   dive-to-tree-child cut-through.
/// - `CrosslinkAscend`: the chosen peer is lateral (neither ancestor nor
///   descendant) and the destination is not in its subtree. This is a node
///   using its *own* cross-link, learned via the peer's split-horizon
///   advertisement to its neighbors, so it does not depend on any upward
///   advertisement. Tracked alongside `TreeDownCross` as the lateral
///   up-and-over contrast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteClass {
    /// Chosen peer is our ancestor (tree-up).
    TreeUp,
    /// Chosen peer is our descendant and dest is in its subtree (canonical
    /// tree-down).
    TreeDown,
    /// Chosen peer is our descendant but dest is *not* in its subtree: the
    /// dive-to-tree-child cut-through enabled by upward cross-link
    /// advertisement.
    TreeDownCross,
    /// Chosen peer is lateral and dest is in its subtree (subtree entry).
    CrosslinkDescend,
    /// Chosen peer is lateral and dest is not in its subtree (up-and-over).
    CrosslinkAscend,
    /// Chosen peer is the destination itself (degenerate direct hop).
    DirectPeer,
}

impl RouteClass {
    /// The stable string form, for diagnostics that publish the class.
    pub const fn name(self) -> &'static str {
        match self {
            RouteClass::TreeUp => "tree_up",
            RouteClass::TreeDown => "tree_down",
            RouteClass::TreeDownCross => "tree_down_cross",
            RouteClass::CrosslinkDescend => "crosslink_descend",
            RouteClass::CrosslinkAscend => "crosslink_ascend",
            RouteClass::DirectPeer => "direct_peer",
        }
    }
}

/// Select the best next hop from the active peers that may reach `dest`.
///
/// Enumerates borrowed peers through [`RoutingView`], applies the bloom filter,
/// and tracks the best hop inline without allocating candidate vectors or
/// cloning coordinates. Only peers strictly closer to the destination than we
/// are (`my_coords`) are eligible — the self-distance check: strict progress by
/// this node's view of `dest_coords`. It does not guarantee loop freedom when
/// hops hold different cached coordinates for the destination; the TTL bounds
/// any loop.
///
/// Ordering: `(link_cost, distance_to_dest, node_addr)`. Returns the winning
/// peer's address, or `None` when no candidate is strictly closer to the
/// destination than us.
pub fn select_best_candidate(
    rv: &impl RoutingView,
    dest: &NodeAddr,
    dest_coords: &TreeCoordinate,
    my_coords: &TreeCoordinate,
) -> Option<NodeAddr> {
    let my_distance = my_coords.distance_to(dest_coords);

    let mut best: Option<(NodeAddr, f64, usize)> = None;

    rv.for_each_peer(|peer| {
        if !rv.peer_may_reach(peer, dest) || !rv.peer_is_full(peer) {
            return;
        }

        let addr = rv.peer_addr(peer);
        let cost = rv.peer_link_cost(peer);

        let dist = rv
            .peer_coords(peer)
            .map(|pc| pc.distance_to(dest_coords))
            .unwrap_or(usize::MAX);

        // Self-distance check: only consider peers strictly closer
        // to the destination than we are (strict progress by this node's view)
        if dist >= my_distance {
            return;
        }

        let dominated = match &best {
            None => true,
            Some((best_addr, best_cost, best_dist)) => {
                cost < *best_cost
                    || (cost == *best_cost && dist < *best_dist)
                    || (cost == *best_cost && dist == *best_dist && addr < *best_addr)
            }
        };

        if dominated {
            best = Some((addr, cost, dist));
        }
    });

    best.map(|(addr, _, _)| addr)
}

/// Classify a transit forward by route class from tree coordinates.
///
/// Pure re-expression of the node-shell classifier. The shell pre-resolves
/// the destination coordinates from its cache (the sole impurity — a
/// read-only cache lookup) and reads `my_coords` / `peer_coords` from tree
/// state, then calls this. Called at the transit chokepoint after
/// `find_next_hop` returns a peer, so the six classes partition
/// `forwarded_packets` exactly. The branch that `find_next_hop` took (bloom
/// vs greedy-tree) is *not* the route class: a peer can be selected by
/// either, so the cut-through splits (`TreeDownCross`, `CrosslinkAscend`) are
/// decided here from coordinates, not from which branch fired.
///
/// Both the tree-down and cross-link branches split on whether the
/// destination is in the chosen peer's subtree; when `dest_coords` is
/// unavailable that test defaults to "not in subtree", i.e. the up-and-over
/// variant (`TreeDownCross` for a descendant peer, `CrosslinkAscend` for a
/// lateral one).
pub fn classify_forward(
    dest: &NodeAddr,
    chosen_peer: &NodeAddr,
    my_addr: &NodeAddr,
    my_coords: &TreeCoordinate,
    dest_coords: Option<&TreeCoordinate>,
    peer_coords: Option<&TreeCoordinate>,
) -> RouteClass {
    // Degenerate: the next hop is the destination itself (Branch 2).
    if chosen_peer == dest {
        return RouteClass::DirectPeer;
    }

    // Tree-up: the chosen peer is our ancestor.
    if my_coords.has_ancestor(chosen_peer) {
        return RouteClass::TreeUp;
    }

    // Whether the destination is in the chosen peer's subtree. Both the
    // tree-down and cross-link splits below turn on this same test, so it
    // is computed once. On the live transit path the dest coords are
    // always present here: `find_next_hop` looks them up with an early
    // return, so a coord-cache miss yields no next hop to classify (the
    // caller signals `CoordsRequired` instead of forwarding). The miss
    // branch below is therefore defensive — reachable only by direct
    // unit-test calls — and defaults the test to "not in subtree", i.e.
    // the up-and-over variant of whichever branch fires (TreeDownCross for
    // a descendant peer, CrosslinkAscend for a lateral one), matching the
    // original cross-link default-to-ascend.
    let dest_in_peer_subtree =
        dest_coords.is_some_and(|dest_coords| dest_coords.has_ancestor(chosen_peer));

    // Tree-down: the chosen peer is our descendant (we are its ancestor).
    // Split by subtree membership: a dest genuinely below the child is the
    // canonical tree-down; a dest *not* below it means we only forwarded
    // down because the child advertised cross-link reach upward, beyond its
    // own subtree — the dive-to-tree-child cut-through (TreeDownCross).
    if let Some(peer_coords) = peer_coords
        && peer_coords.has_ancestor(my_addr)
    {
        return if dest_in_peer_subtree {
            RouteClass::TreeDown
        } else {
            RouteClass::TreeDownCross
        };
    }

    // Cross-link (lateral): split by whether the destination is in the
    // chosen peer's subtree. Descend = subtree entry; ascend = up-and-over
    // via the node's own cross-link (learned from the peer's split-horizon
    // advertisement, independent of any upward advertisement).
    if dest_in_peer_subtree {
        return RouteClass::CrosslinkDescend;
    }

    RouteClass::CrosslinkAscend
}
