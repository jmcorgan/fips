//! Local spanning tree state for a node.

use alloc::collections::{BTreeMap, BTreeSet};
use core::fmt;

use super::core::ParentEval;
use super::limits::FlapDampener;
use super::{CoordEntry, ParentDeclaration, TreeCoordinate};
use crate::identity::NodeAddr;
use crate::proto::mmp::delivery::{Acks, LinkEvidence, ResendReason};
use alloc::vec;

/// What a parent-loss recovery did: whether the tree state changed, and
/// whether the recovery switch was the one that armed a dampening episode.
///
/// Returned by [`TreeState::recover`] and [`TreeState::abandon_unconfirmed`],
/// which a caller counting dampening episodes uses.
/// `TreeState::handle_parent_lost`, which only the unit tests call, keeps
/// its `bool` return, which this type must not displace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentLoss {
    /// Whether the tree state changed and the caller should re-announce.
    pub changed: bool,
    /// Whether the recovery switch armed a flap dampening episode.
    pub dampened: bool,
}

/// Local spanning tree state for a node.
///
/// Contains this node's declaration, coordinates, and view of peers'
/// tree positions. State is bounded by O(P × D) where P is peer count
/// and D is tree depth.
pub struct TreeState {
    /// This node's NodeAddr.
    my_node_addr: NodeAddr,
    /// This node's current parent declaration.
    my_declaration: ParentDeclaration,
    /// This node's current coordinates (computed from declaration chain).
    pub(super) my_coords: TreeCoordinate,
    /// The current elected root (smallest reachable node_addr).
    pub(super) root: NodeAddr,
    /// Each peer's most recent parent declaration.
    peer_declarations: BTreeMap<NodeAddr, ParentDeclaration>,
    /// Each peer's full ancestry to root.
    peer_ancestry: BTreeMap<NodeAddr, TreeCoordinate>,
    /// Per-peer delivery tracking for sent TreeAnnounces.
    acks: Acks,
    /// The declaration sequence last recorded as sent to each peer.
    announced: BTreeMap<NodeAddr, u64>,
    /// Hysteresis factor for cost-based parent re-selection (0.0-1.0).
    parent_hysteresis: f64,
    /// Flap-dampening / hold-down state machine.
    flap: FlapDampener,
    /// Whether this node is a Leaf-profile node.
    ///
    /// A Leaf holds a single upstream Full peer, sends no tree announces, and
    /// must never self-elect as tree root: peers refuse a non-Full node as a
    /// parent (`non_full_peers()` skip), so a Leaf that self-elected would form
    /// an isolated second root and partition the mesh. When `true`, the node is
    /// excluded from root self-election and attaches under its upstream instead,
    /// holding that subtree's coordinate for its own routing (never announced, so
    /// the coordinate's `self < root` is safe). Defaults to `false`
    /// (tree-participating); the shell sets it from the node profile. NonRouting
    /// nodes keep `false` — they announce, so the same relaxation would emit a
    /// wire-invalid coordinate; a global-min NonRouting node is a separate open
    /// problem for the leaf/non-routing tree-participation model.
    self_is_leaf: bool,
    /// The parent taken at the last parent change, with the monotonic ms of
    /// the change, until a frame from it arrives after that moment.
    ///
    /// A switch decided on a coordinate held from before a link went silent
    /// can make two nodes each other's parent across that link, and nothing
    /// that crosses the link can correct the stale coordinate. A frame from
    /// the new parent shows its traffic reaches us, so its next announce
    /// would too.
    unconfirmed: Option<(NodeAddr, u64)>,
    /// Peers dropped as an unconfirmed parent, with the monotonic ms they were
    /// taken as parent, kept out of parent candidacy until a later frame
    /// arrives from them or they are removed. Nothing arrived between that
    /// moment and the drop, or the parent would not have been dropped.
    /// Bounded by the peer table.
    shunned: BTreeMap<NodeAddr, u64>,
    /// Peers already warned about a TreeAnnounce their link refused as too
    /// large, until the peering ends. Bounded by the peer table.
    mtu_warned: BTreeSet<NodeAddr>,
}

impl TreeState {
    /// Create initial tree state for a node (as root candidate).
    ///
    /// The node starts as its own root until it learns of a smaller node_addr.
    /// Initial sequence is 1 per protocol spec; `now_secs` is the injected
    /// wall-clock Unix time in seconds stamped onto the initial declaration.
    pub fn new(my_node_addr: NodeAddr, now_secs: u64) -> Self {
        let timestamp = now_secs;
        let my_declaration = ParentDeclaration::self_root(my_node_addr, 1, timestamp);
        let my_coords = TreeCoordinate::root_with_meta(my_node_addr, 1, timestamp);

        Self {
            my_node_addr,
            my_declaration,
            my_coords,
            root: my_node_addr,
            peer_declarations: BTreeMap::new(),
            peer_ancestry: BTreeMap::new(),
            acks: Acks::new(),
            announced: BTreeMap::new(),
            parent_hysteresis: 0.0,
            flap: FlapDampener::new(),
            self_is_leaf: false,
            unconfirmed: None,
            shunned: BTreeMap::new(),
            mtu_warned: BTreeSet::new(),
        }
    }

    /// Get this node's NodeAddr.
    pub fn my_node_addr(&self) -> &NodeAddr {
        &self.my_node_addr
    }

    /// Get this node's current declaration.
    pub fn my_declaration(&self) -> &ParentDeclaration {
        &self.my_declaration
    }

    /// Get this node's current coordinates.
    pub fn my_coords(&self) -> &TreeCoordinate {
        &self.my_coords
    }

    /// Test-only override of this node's coordinates, bypassing the
    /// parent/declaration state machine. Lets routing tests place the node at
    /// an arbitrary tree position to exercise coordinate-based classification.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_my_coords_for_test(&mut self, coords: TreeCoordinate) {
        self.root = *coords.root_id();
        self.my_coords = coords;
    }

    /// Get the current root.
    pub fn root(&self) -> &NodeAddr {
        &self.root
    }

    /// Check if this node is currently the root.
    pub fn is_root(&self) -> bool {
        self.root == self.my_node_addr
    }

    /// Get coordinates for a peer, if known.
    pub fn peer_coords(&self, peer_id: &NodeAddr) -> Option<&TreeCoordinate> {
        self.peer_ancestry.get(peer_id)
    }

    /// Get declaration for a peer, if known.
    pub fn peer_declaration(&self, peer_id: &NodeAddr) -> Option<&ParentDeclaration> {
        self.peer_declarations.get(peer_id)
    }

    /// Number of known peers.
    pub fn peer_count(&self) -> usize {
        self.peer_declarations.len()
    }

    /// Iterate over all peer node IDs.
    pub fn peer_ids(&self) -> impl Iterator<Item = &NodeAddr> {
        self.peer_declarations.keys()
    }

    /// Add or update a peer's tree state.
    ///
    /// Returns true if the state was updated (new or fresher declaration).
    pub fn update_peer(
        &mut self,
        declaration: ParentDeclaration,
        ancestry: TreeCoordinate,
    ) -> bool {
        let peer_id = *declaration.node_addr();

        // Check if this is a fresh update
        if let Some(existing) = self.peer_declarations.get(&peer_id)
            && !declaration.is_fresher_than(existing)
        {
            return false;
        }

        self.peer_declarations.insert(peer_id, declaration);
        self.peer_ancestry.insert(peer_id, ancestry);
        true
    }

    /// Remove a peer from the tree state.
    pub fn remove_peer(&mut self, peer_id: &NodeAddr) {
        self.peer_declarations.remove(peer_id);
        self.peer_ancestry.remove(peer_id);
        self.acks.remove(peer_id);
        self.announced.remove(peer_id);
        self.shunned.remove(peer_id);
        self.mtu_warned.remove(peer_id);
        if self.unconfirmed.is_some_and(|(p, _)| p == *peer_id) {
            self.unconfirmed = None;
        }
    }

    /// Whether a refused-as-too-large TreeAnnounce to `peer` should be
    /// warned about: true the first time for a peering, false after that
    /// until `remove_peer` drops the peer. A refused send stays pending and
    /// is retried every tick, so without this the warning would repeat every
    /// tick.
    pub fn warn_mtu(&mut self, peer: &NodeAddr) -> bool {
        self.mtu_warned.insert(*peer)
    }

    /// The current parent, with the monotonic ms it was taken, while nothing
    /// has arrived from it since. `None` when the parent is confirmed or this
    /// node is root.
    pub fn unconfirmed_parent(&self) -> Option<(NodeAddr, u64)> {
        self.unconfirmed
            .filter(|(p, _)| !self.is_root() && self.my_declaration.parent_id() == p)
    }

    /// The peers whose next frame matters to parent selection: the
    /// unconfirmed parent and every peer kept out of candidacy.
    pub fn awaiting_frames(&self) -> impl Iterator<Item = NodeAddr> + '_ {
        self.unconfirmed_parent()
            .map(|(p, _)| p)
            .into_iter()
            .chain(self.shunned.keys().copied())
    }

    /// Whether `peer` is kept out of parent candidacy until heard from.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn is_shunned(&self, peer: &NodeAddr) -> bool {
        self.shunned.contains_key(peer)
    }

    /// Record that the latest frame from `peer` arrived at monotonic ms
    /// `last_heard_ms`.
    ///
    /// A frame later than the parent change confirms `peer` as parent, and
    /// lets a `peer` dropped for its silence compete for parent again.
    /// Clock-free: the shell reads the receive time and passes it in.
    pub fn heard_from(&mut self, peer: &NodeAddr, last_heard_ms: u64) {
        if self
            .unconfirmed
            .is_some_and(|(p, at)| p == *peer && last_heard_ms > at)
        {
            self.unconfirmed = None;
        }
        if self.shunned.get(peer).is_some_and(|&at| last_heard_ms > at) {
            self.shunned.remove(peer);
        }
    }

    /// Record a TreeAnnounce the transport accepted for `peer`, carrying our
    /// declaration sequence `seq` and sent with link counter `counter`, so it
    /// stays outstanding until the peer's receiver reports show it arrived.
    ///
    /// The transport accepting a frame is not delivery. A lost announce would
    /// leave the peer on our old tree position until the next announce, which
    /// on a node with one peer may never come. The announce's content changes
    /// only with the declaration sequence, so a sequence other than the one
    /// last recorded for `peer` starts a new lineage with fresh resend
    /// budgets, and a resend or periodic re-broadcast of the same declaration
    /// spends from its lineage's budget.
    pub fn record_announce(
        &mut self,
        peer: NodeAddr,
        seq: u64,
        counter: u64,
        link: &LinkEvidence,
        now_ms: u64,
    ) {
        let fresh = self.announced.insert(peer, seq) != Some(seq);
        self.acks.record(peer, fresh, counter, link, now_ms);
    }

    /// Decide whether the outstanding TreeAnnounce to `peer` must be resent,
    /// by the shared receiver-report rule ([`Acks::check`]).
    ///
    /// Marks nothing: on `Some`, the caller marks the peer's announce pending
    /// so the ordinary send path delivers the current declaration.
    pub fn check_announce(
        &mut self,
        peer: &NodeAddr,
        link: &LinkEvidence,
        now_ms: u64,
    ) -> Option<ResendReason> {
        self.acks.check(peer, link, now_ms)
    }

    /// Record that the link frame with counter `counter` of session `epoch`
    /// to `peer` never left this node. When it carried the outstanding
    /// TreeAnnounce, that announce is lost and the next check resends it.
    pub fn record_unsent(&mut self, peer: &NodeAddr, epoch: u64, counter: u64) {
        self.acks.record_unsent(peer, epoch, counter);
    }

    /// Whether a TreeAnnounce to `peer` is still awaiting confirmation.
    pub fn announce_outstanding(&self, peer: &NodeAddr) -> bool {
        self.outstanding_counter(peer).is_some()
    }

    /// The link counter of the TreeAnnounce to `peer` awaiting confirmation.
    pub fn outstanding_counter(&self, peer: &NodeAddr) -> Option<u64> {
        self.acks.outstanding(peer)
    }

    /// The declaration sequence of the TreeAnnounce to `peer` awaiting
    /// confirmation.
    pub fn outstanding_seq(&self, peer: &NodeAddr) -> Option<u64> {
        self.outstanding_counter(peer)?;
        self.announced.get(peer).copied()
    }

    /// Set how long a TreeAnnounce the receiver reports cannot check waits
    /// before its fallback resend. Defaults to
    /// [`FALLBACK_MS`](crate::proto::mmp::delivery::FALLBACK_MS).
    pub fn set_fallback(&mut self, ms: u64) {
        self.acks.set_fallback(ms);
    }

    /// Update this node's parent selection.
    ///
    /// Call this when switching parents. Updates the declaration and coordinates.
    /// Returns true if flap dampening was just engaged due to this switch.
    /// Only records a flap when the parent actually changes.
    ///
    /// `timestamp` is the escaping wall-clock Unix seconds stamped onto the new
    /// declaration; `now_ms` is the monotonic milliseconds driving the
    /// flap-dampening timers (the two clock bases must not be crossed).
    pub fn set_parent(
        &mut self,
        parent_id: NodeAddr,
        sequence: u64,
        timestamp: u64,
        now_ms: u64,
    ) -> bool {
        let parent_changed = self.is_root() || *self.my_declaration.parent_id() != parent_id;
        self.shunned.remove(&parent_id);
        self.my_declaration =
            ParentDeclaration::new(self.my_node_addr, parent_id, sequence, timestamp);
        // The hold-down and flap detection run from a change of parent only;
        // a same-parent re-declaration (an ancestry update) restarts neither.
        // Coordinates are recomputed by the caller once ancestry is available.
        if parent_changed {
            self.unconfirmed = Some((parent_id, now_ms));
            self.flap.mark_switch(now_ms);
            self.flap.record_parent_switch(now_ms)
        } else {
            false
        }
    }

    /// Update this node's coordinates based on current parent's ancestry.
    ///
    /// Defensive: if extending the parent's ancestry would put `self` at the
    /// minimum (because `self` is smaller than the parent's root), the
    /// declaration is demoted to self-root in place. The caller is responsible
    /// for re-signing the declaration after this call (do `set_parent → recompute_coords → sign_declaration`,
    /// not `set_parent → sign_declaration → recompute_coords`).
    pub fn recompute_coords(&mut self) {
        if self.my_declaration.is_root() {
            self.my_coords = TreeCoordinate::root_with_meta(
                self.my_node_addr,
                self.my_declaration.sequence(),
                self.my_declaration.timestamp(),
            );
            self.root = self.my_node_addr;
            return;
        }

        let parent_id = self.my_declaration.parent_id();
        if let Some(parent_coords) = self.peer_ancestry.get(parent_id) {
            let parent_root = *parent_coords.root_id();
            if !self.self_is_leaf && self.my_node_addr <= parent_root {
                // Prepending self would put a smaller-or-equal node at depth 0,
                // breaking the "advertised root = min path entry" invariant.
                // Demote to self-root rather than emit a path peers will reject.
                //
                // A Leaf is exempt: it keeps the `[self, parent, …, root]`
                // coordinate even when `self <= parent_root`, so it lives as a
                // depth-N member of its upstream's tree rather than demoting to
                // an isolated self-root (which would partition the mesh). Safe
                // because a Leaf never announces this coordinate; it reaches
                // peers only via session-carried coords, which are not subject
                // to the root-min `validate_semantics`.
                let seq = self.my_declaration.sequence();
                let ts = self.my_declaration.timestamp();
                self.my_declaration = ParentDeclaration::self_root(self.my_node_addr, seq, ts);
                self.my_coords = TreeCoordinate::root_with_meta(self.my_node_addr, seq, ts);
                self.root = self.my_node_addr;
                return;
            }
            // Our coords = [self_entry] ++ parent_coords entries
            let self_entry = CoordEntry::new(
                self.my_node_addr,
                self.my_declaration.sequence(),
                self.my_declaration.timestamp(),
            );
            let mut entries = vec![self_entry];
            entries.extend_from_slice(parent_coords.entries());
            self.my_coords = TreeCoordinate::new(entries).expect("non-empty path");
            self.root = *self.my_coords.root_id();
        }
    }

    /// The smallest root a peer offers this node: the smallest among the peers
    /// whose stored path does not contain it.
    ///
    /// A path that contains this node ends at a root this node would have to
    /// reach through itself, so it offers nothing. Counted, it can name a
    /// root that no peer offers, and the node then passes over the roots its
    /// peers do offer.
    ///
    /// `without` names a peer left out of the count, as if it were gone.
    fn offered_root(&self, without: Option<&NodeAddr>) -> Option<NodeAddr> {
        self.peer_ancestry
            .iter()
            .filter(|(peer, _)| without != Some(*peer))
            .filter(|(_, c)| node_fault!(LoopingRootCounted) || !c.contains(&self.my_node_addr))
            .map(|(_, c)| *c.root_id())
            .min()
    }

    /// Smallest root_id visible across known peers, a peer whose path
    /// contains this node included.
    ///
    /// Only `should_be_root` asks for it, once `evaluate_parent` has found no
    /// parent to take. Counting the looping paths there never leaves a node
    /// attached that should be root: with no peer to take instead, a parent
    /// whose path contains this node is dropped as a loop, and a parent that
    /// moves to a root larger than this node demotes it to root in
    /// `recompute_coords`.
    pub fn smallest_visible_root(&self) -> Option<NodeAddr> {
        self.peer_ancestry.values().map(|c| *c.root_id()).min()
    }

    /// Whether this node should be the tree root: either there are no peers,
    /// or our NodeAddr is `<=` every visible root.
    ///
    /// A Leaf never self-elects as root while it has a peer to attach under: it
    /// cannot forward transit, peers refuse it as a parent, and a Leaf-root
    /// would partition the mesh. An isolated Leaf (no visible root) is still its
    /// own root, which is harmless.
    pub fn should_be_root(&self) -> bool {
        match self.smallest_visible_root() {
            Some(sr) => !self.self_is_leaf && self.my_node_addr <= sr,
            None => true,
        }
    }

    /// Promote self to root with an incremented sequence number.
    ///
    /// `now_secs` is the injected wall-clock Unix time in seconds stamped onto
    /// the new self-root declaration. Caller must `sign_declaration` afterwards
    /// before sending the result.
    pub fn become_root(&mut self, now_secs: u64) {
        let new_seq = self.my_declaration.sequence() + 1;
        let timestamp = now_secs;
        self.my_declaration = ParentDeclaration::self_root(self.my_node_addr, new_seq, timestamp);
        self.recompute_coords();
    }

    /// Calculate tree distance to a peer.
    pub fn distance_to_peer(&self, peer_id: &NodeAddr) -> Option<usize> {
        self.peer_ancestry
            .get(peer_id)
            .map(|coords| self.my_coords.distance_to(coords))
    }

    /// Find the best next hop toward a destination using greedy tree routing.
    ///
    /// Returns the peer that minimizes tree distance to the destination,
    /// but only if that peer is strictly closer than we are (prevents
    /// routing loops at local minima). Tie-breaks equal distance by
    /// smallest node_addr.
    ///
    /// Returns `None` if:
    /// - No peers have coordinates
    /// - Destination is in a different tree (different root)
    /// - No peer is closer to the destination than we are
    ///
    /// `skip_peers` contains peers that should not be used as transit
    /// (e.g., non-routing and leaf nodes).
    pub fn find_next_hop(
        &self,
        dest_coords: &TreeCoordinate,
        skip_peers: &BTreeSet<NodeAddr>,
    ) -> Option<NodeAddr> {
        if self.my_coords.root_id() != dest_coords.root_id() {
            return None;
        }

        let my_distance = self.my_coords.distance_to(dest_coords);

        let mut best: Option<(NodeAddr, usize)> = None;

        for (peer_id, peer_coords) in &self.peer_ancestry {
            if skip_peers.contains(peer_id) {
                continue;
            }
            let distance = peer_coords.distance_to(dest_coords);

            let dominated = match &best {
                None => true,
                Some((best_id, best_dist)) => {
                    distance < *best_dist || (distance == *best_dist && peer_id < best_id)
                }
            };

            if dominated {
                best = Some((*peer_id, distance));
            }
        }

        match best {
            Some((peer_id, distance)) if distance < my_distance => Some(peer_id),
            _ => None,
        }
    }

    /// Mark this node as a Leaf (or not), gating it out of root self-election.
    ///
    /// A Leaf attaches under its upstream Full peer and never becomes root; see
    /// the `self_is_leaf` field docs. Set from the node profile at construction.
    pub fn set_self_is_leaf(&mut self, is_leaf: bool) {
        self.self_is_leaf = is_leaf;
    }

    /// Set the parent hysteresis factor (0.0-1.0).
    pub fn set_parent_hysteresis(&mut self, hysteresis: f64) {
        self.parent_hysteresis = hysteresis.clamp(0.0, 1.0);
    }

    /// Set the hold-down duration after parent switches.
    pub fn set_hold_down(&mut self, secs: u64) {
        self.flap.set_hold_down(secs);
    }

    /// Configure flap dampening parameters.
    pub fn set_flap_dampening(&mut self, threshold: u32, window_secs: u64, dampening_secs: u64) {
        self.flap
            .set_flap_dampening(threshold, window_secs, dampening_secs);
    }

    /// How long a dampening episode suppresses discretionary parent switching,
    /// after the configured value is clamped.
    ///
    /// Crate-internal: it feeds a log field on the engagement warning.
    pub fn dampening_secs(&self) -> u64 {
        self.flap.dampening_secs()
    }

    /// Check if flap dampening is currently active. `now_ms` is the injected
    /// monotonic time in milliseconds.
    pub fn is_flap_dampened(&self, now_ms: u64) -> bool {
        self.flap.is_flap_dampened(now_ms)
    }

    /// Whether a *discretionary* parent switch should currently be suppressed by the
    /// flap-dampening / hold-down veto. `now_ms` is the injected monotonic time.
    /// Mandatory switches ignore this. Read at the shell edge; the classify core is
    /// clock-free and takes the resulting bool.
    pub fn is_switch_suppressed(&self, now_ms: u64) -> bool {
        self.flap.is_hold_down_active(now_ms) || self.flap.is_flap_dampened(now_ms)
    }

    /// Evaluate whether to switch parents based on current peer tree state.
    ///
    /// Looks for the smallest root among the peers whose stored path does not
    /// contain this node, and for the best of those peers that reach it. A
    /// path that contains this node can never be taken, so the root it ends
    /// at is not looked for either.
    ///
    /// Uses effective_depth (depth + link_cost) for parent comparison.
    /// `peer_costs` maps each peer's NodeAddr to its link cost (from local
    /// MMP measurements). Missing entries default to 1.0 (optimistic).
    ///
    /// Returns a `ParentEval` describing whether a parent switch is warranted:
    /// `Mandatory` (path-breaking / root-correcting — always taken), `Discretionary`
    /// (an improvement the caller applies only if its veto is inactive), or `None`.
    /// The path-breaking case fires when our parent is gone from the peer table
    /// or its stored path contains this node (a loop), and a loop-free candidate
    /// exists; with no candidate the result is `None` and the caller falls back
    /// to root. The root-correcting case fires when the best candidate advertises
    /// a smaller root than ours, or a smaller root than the one our parent now
    /// advertises by a path that does not run through our parent.
    ///
    /// This core is clock-free: it no longer applies the flap-dampening / hold-down
    /// veto. The caller reads the clock, computes the veto verdict via
    /// [`is_switch_suppressed`](Self::is_switch_suppressed), and suppresses the
    /// `Discretionary` arm at the edge; `Mandatory` switches bypass the veto.
    ///
    /// `skip_peers` contains peers that should not be considered as parent
    /// candidates (e.g., non-routing and leaf nodes that don't forward transit).
    /// Peers dropped as an unconfirmed parent
    /// ([`abandon_unconfirmed`](Self::abandon_unconfirmed)) are left out the
    /// same way, unless no other candidate reaches the smallest root.
    ///
    /// Once any peer is measured (`peer_costs` non-empty), only measured peers
    /// compete, so a fresh peer at the neutral cost cannot look artificially
    /// cheap. When no measured peer reaches the smallest root, the unmeasured
    /// peers on it are ranked at 1.0 and may still be taken to correct the
    /// root (a `Mandatory` result), but never to win a cost-based switch.
    pub fn evaluate_parent(
        &self,
        peer_costs: &BTreeMap<NodeAddr, f64>,
        skip_peers: &BTreeSet<NodeAddr>,
    ) -> ParentEval {
        // The smallest root a peer offers us. None when no peer has a path
        // that avoids us, so there is no candidate.
        let Some(smallest_root) = self.offered_root(None) else {
            return ParentEval::None;
        };

        // If our own NodeAddr is smaller than (or equal to) the smallest offered
        // root, we are the network's smallest node and must be root. Returning
        // `None` lets the caller promote us via `become_root` / `should_be_root`.
        // Picking any peer here would produce an invalid path, since prepending
        // `self` to that peer's ancestry would put `self` at depth 0 and the
        // peer's larger root at the tail — violating "advertised root = min path
        // entry" and getting rejected by recipients' `validate_semantics`.
        //
        // A Leaf is exempt: it must not self-elect as root (peers refuse it as a
        // parent, so it would partition the mesh). It falls through to select its
        // upstream Full peer as parent. The resulting
        // `self < root` coordinate is invalid on the wire, but a Leaf never
        // announces it (`send_tree_announce_to_peer` is Leaf-gated); it is used
        // only for the Leaf's own routing and propagates to peers via the
        // coords carried on its session frames, which are not root-validated.
        if !self.self_is_leaf && self.my_node_addr <= smallest_root {
            return ParentEval::None;
        }

        // Among peers that reach the smallest root, find the lowest effective
        // depth. Peers abandoned as an unconfirmed parent stay out unless no
        // other candidate reaches the smallest root: a node never becomes root,
        // or keeps a broken path, because of them.
        let shunning = (!self.shunned.is_empty())
            .then(|| self.pick(smallest_root, peer_costs, &self.with_shunned(skip_peers)))
            .flatten();
        let Some(((best_peer_id, best_eff_depth), fallback)) =
            shunning.or_else(|| self.pick(smallest_root, peer_costs, skip_peers))
        else {
            return ParentEval::None;
        };

        // If already using this peer as parent, no switch needed
        if *self.my_declaration.parent_id() == best_peer_id && !self.is_root() {
            return ParentEval::None;
        }

        // --- Mandatory switches (bypass the shell's hold-down / flap veto) ---

        // If our current parent is gone from peer_ancestry, our path is broken — always switch.
        // A parent whose stored path now contains us is lost the same way: it
        // can no longer be our parent, so a loop-free candidate is taken now,
        // regardless of the veto or the hysteresis margin.
        if !self.is_root()
            && self
                .peer_ancestry
                .get(self.my_declaration.parent_id())
                .is_none_or(|c| c.contains(&self.my_node_addr))
        {
            return ParentEval::Mandatory(best_peer_id);
        }

        // Switching roots (smaller root found) → always switch.
        //
        // On an announce from our parent, `self.root` still holds the root from
        // the parent's previous ancestry, while staying put would adopt the
        // parent's newly advertised root. Compare against that too, so a parent
        // that has just moved to a worse root loses to a peer still on a better
        // one now, not at the next periodic re-evaluation. A candidate whose
        // stored path runs through our parent is excluded from this comparison:
        // that path is stale (its root would match the parent's otherwise), and
        // the candidate's own update follows.
        let parent_root = if self.is_root() {
            None
        } else {
            self.peer_ancestry
                .get(self.my_declaration.parent_id())
                .map(|c| *c.root_id())
        };
        let via_parent = self
            .peer_ancestry
            .get(&best_peer_id)
            .is_some_and(|c| c.contains(self.my_declaration.parent_id()));
        if smallest_root < self.root
            || (!via_parent && parent_root.is_some_and(|r| smallest_root < r))
            || (self.is_root() && smallest_root < self.my_node_addr)
        {
            return ParentEval::Mandatory(best_peer_id);
        }

        // We're root but shouldn't be (peers have a smaller root) — always switch
        if self.is_root() {
            return ParentEval::Mandatory(best_peer_id);
        }

        // An unmeasured candidate may correct the root, never win on cost.
        if fallback {
            return ParentEval::None;
        }

        // --- Discretionary switches (the caller applies the veto before taking) ---
        //
        // Same root, cost-aware comparison with hysteresis. Everything below is
        // veto-gated at the edge: the shell suppresses these `Discretionary` results
        // while hold-down / flap-dampening is active.

        // Current parent's effective_depth.
        // If peer_costs is non-empty but current parent has no entry,
        // treat as maximally expensive so any measured candidate can win.
        // If peer_costs is empty (cold start), use default cost 1.0.
        let current_parent_cost = peer_costs
            .get(self.my_declaration.parent_id())
            .copied()
            .unwrap_or(if peer_costs.is_empty() {
                1.0
            } else {
                f64::INFINITY
            });
        let current_parent_coords = self.peer_ancestry.get(self.my_declaration.parent_id());
        let current_parent_eff = match current_parent_coords {
            Some(coords) => coords.depth() as f64 + current_parent_cost,
            // Parent has no coords — treat as lost. This sat BELOW the veto, so it
            // is veto-gated: Discretionary, not Mandatory.
            None => return ParentEval::Discretionary(best_peer_id),
        };

        // Apply hysteresis: only switch if candidate is significantly better
        if best_eff_depth < current_parent_eff * (1.0 - self.parent_hysteresis) {
            return ParentEval::Discretionary(best_peer_id);
        }

        ParentEval::None
    }

    /// The best candidate on `root`, and whether it was found only among
    /// unmeasured peers.
    ///
    /// Once any peer is measured, only measured peers compete. If none of them
    /// reaches `root`, the unmeasured ones are ranked at 1.0 so the root can
    /// still be corrected (the caller allows that fallback no cost-based
    /// switch).
    fn pick(
        &self,
        root: NodeAddr,
        peer_costs: &BTreeMap<NodeAddr, f64>,
        skip: &BTreeSet<NodeAddr>,
    ) -> Option<((NodeAddr, f64), bool)> {
        let measured_only = !peer_costs.is_empty();
        if let Some(best) = self.best_candidate(root, peer_costs, skip, measured_only) {
            return Some((best, false));
        }
        if measured_only {
            return self
                .best_candidate(root, peer_costs, skip, false)
                .map(|best| (best, true));
        }
        None
    }

    /// `skip_peers` with every shunned peer added.
    fn with_shunned(&self, skip_peers: &BTreeSet<NodeAddr>) -> BTreeSet<NodeAddr> {
        skip_peers
            .iter()
            .chain(self.shunned.keys())
            .copied()
            .collect()
    }

    /// The lowest effective-depth candidate on `root`, ties going to the
    /// smaller address. Skipped peers and peers whose path contains us are
    /// never candidates. With `measured_only`, a peer missing from
    /// `peer_costs` is not a candidate; otherwise it is costed at 1.0.
    fn best_candidate(
        &self,
        root: NodeAddr,
        peer_costs: &BTreeMap<NodeAddr, f64>,
        skip_peers: &BTreeSet<NodeAddr>,
        measured_only: bool,
    ) -> Option<(NodeAddr, f64)> {
        let mut best: Option<(NodeAddr, f64)> = None;
        for (peer_id, coords) in &self.peer_ancestry {
            if *coords.root_id() != root
                || skip_peers.contains(peer_id)
                || coords.contains(&self.my_node_addr)
            {
                continue;
            }
            let cost = match peer_costs.get(peer_id) {
                Some(&c) => c,
                None if !measured_only => 1.0,
                None => continue,
            };
            let eff = coords.depth() as f64 + cost;
            if best.is_none_or(|(id, b)| eff < b || (eff == b && *peer_id < id)) {
                best = Some((*peer_id, eff));
            }
        }
        best
    }

    /// Handle loss of current parent.
    ///
    /// Tries to find an alternative parent among remaining peers.
    /// If none available, becomes its own root (increments sequence).
    ///
    /// Returns `true` if the tree state changed (caller should re-announce).
    ///
    /// `now_secs` is the injected wall-clock Unix seconds stamped onto the new
    /// declaration; `now_ms` is the monotonic milliseconds driving the parent
    /// re-evaluation's flap timers (the two clock bases must not be crossed).
    ///
    /// No peer is skipped: this recovers with an empty skip set. A caller
    /// that skips non-transit peers when classifying calls
    /// [`TreeState::recover`] with that skip set instead.
    #[cfg(test)]
    pub(crate) fn handle_parent_lost(
        &mut self,
        peer_costs: &BTreeMap<NodeAddr, f64>,
        now_secs: u64,
        now_ms: u64,
    ) -> bool {
        self.recover(peer_costs, &BTreeSet::new(), now_secs, now_ms)
            .changed
    }

    /// Handle loss of current parent, reporting whether the recovery switch
    /// itself armed a flap dampening episode.
    ///
    /// Same recovery as [`TreeState::handle_parent_lost`], which delegates
    /// here. A caller holding a metrics handle uses this one so the
    /// engagement can be counted and logged; the published signature stays
    /// `bool`.
    ///
    /// `skip_peers` is the skip set the caller gives `classify_announce`
    /// (the non-transit peers), so recovery never adopts a parent the
    /// classification would skip. When every candidate is skipped the node
    /// becomes its own root.
    pub fn recover(
        &mut self,
        peer_costs: &BTreeMap<NodeAddr, f64>,
        skip_peers: &BTreeSet<NodeAddr>,
        now_secs: u64,
        now_ms: u64,
    ) -> ParentLoss {
        // Try to find an alternative parent. The veto is computed at the edge and
        // applied only to a discretionary result; a mandatory switch bypasses it.
        let suppressed = self.is_switch_suppressed(now_ms);
        let alt = match self.evaluate_parent(peer_costs, skip_peers) {
            ParentEval::Mandatory(p) => Some(p),
            ParentEval::Discretionary(p) if !suppressed => Some(p),
            ParentEval::Discretionary(_) | ParentEval::None => None,
        };
        if let Some(new_parent) = alt {
            let new_seq = self.my_declaration.sequence() + 1;
            let dampened = self.set_parent(new_parent, new_seq, now_secs, now_ms);
            self.recompute_coords();
            return ParentLoss {
                changed: true,
                dampened,
            };
        }

        // No alternative: become own root. This branch never calls
        // `set_parent`, so it cannot arm a dampening episode.
        let new_seq = self.my_declaration.sequence() + 1;
        self.my_declaration = ParentDeclaration::self_root(self.my_node_addr, new_seq, now_secs);
        self.recompute_coords();
        ParentLoss {
            changed: true,
            dampened: false,
        }
    }

    /// Drop a parent that has sent nothing since it was taken, if another
    /// candidate exists.
    ///
    /// The caller decides when the parent has been silent too long. The
    /// candidate is chosen as on parent loss, with the parent's coordinate
    /// counting for nothing, and is taken as a mandatory switch: hold-down and
    /// flap dampening do not delay it. The dropped parent is then kept out of
    /// candidacy until a later frame arrives from it, so the coordinate that
    /// made it look like a parent cannot pick it again while the link carries
    /// nothing. The exception is [`evaluate_parent`](Self::evaluate_parent)'s:
    /// a dropped parent that is the only candidate on the smallest root
    /// offered is still taken, so a replacement on a larger root lasts until
    /// the next evaluation.
    ///
    /// With no other candidate, peers already kept out included, the parent is
    /// kept, still unconfirmed, and `None` is returned: changing to another
    /// peer nothing has been heard from gains nothing, and becoming root would
    /// cut this node off while a peer could still be its parent.
    ///
    /// `now_secs` is the wall-clock Unix seconds stamped onto a new
    /// declaration; `now_ms` is the monotonic milliseconds for the flap timers
    /// and the confirmation state.
    pub fn abandon_unconfirmed(
        &mut self,
        peer_costs: &BTreeMap<NodeAddr, f64>,
        skip_peers: &BTreeSet<NodeAddr>,
        now_secs: u64,
        now_ms: u64,
    ) -> Option<ParentLoss> {
        let (parent, since) = self.unconfirmed_parent()?;
        let root = self.offered_root(Some(&parent))?;
        if self.my_node_addr <= root {
            return None;
        }
        let mut skip = self.with_shunned(skip_peers);
        skip.insert(parent);
        let ((alt, _), _) = self.pick(root, peer_costs, &skip)?;
        let new_seq = self.my_declaration.sequence() + 1;
        let dampened = self.set_parent(alt, new_seq, now_secs, now_ms);
        self.recompute_coords();
        self.shunned.insert(parent, since);
        Some(ParentLoss {
            changed: true,
            dampened,
        })
    }

    /// Mutable access to this node's declaration.
    ///
    /// Exposed so the shell can write back a signature after signing: the
    /// declaration data + `signing_bytes()` live in-core, but the key-crypto
    /// (the schnorr sign) is a shell-driven boundary (§6), mirroring discovery.
    pub fn my_declaration_mut(&mut self) -> &mut ParentDeclaration {
        &mut self.my_declaration
    }
}

impl fmt::Debug for TreeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TreeState")
            .field("my_node_addr", &self.my_node_addr)
            .field("root", &self.root)
            .field("is_root", &self.is_root())
            .field("depth", &self.my_coords.depth())
            .field("peers", &self.peer_count())
            .finish()
    }
}
