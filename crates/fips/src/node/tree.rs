//! Spanning Tree Announce send/receive logic.
//!
//! Handles building, sending, and receiving TreeAnnounce messages,
//! including periodic root refresh and rate-limited propagation.

use std::collections::BTreeMap;

use secp256k1::XOnlyPublicKey;
use secp256k1::schnorr::Signature;

use crate::Identity;
use crate::proto::stp::{ParentDeclaration, Stp, TreeAnnounce, TreeDecision, TreeError};
use fips_core::identity::NodeAddr;

use super::diag::TreeRole;
use super::reject::TreeReject;
use super::{Node, NodeError};
use tracing::{debug, info, trace, warn};

impl Node {
    /// Report a flap-dampening engagement: one counter tick and one warning
    /// naming which path armed the episode and how long discretionary parent
    /// switching stays suppressed.
    pub(super) fn note_flap(&self, trigger: &str) {
        self.metrics().tree.flap_dampened.inc();
        warn!(
            trigger = trigger,
            dampening_secs = self.tree_state.dampening_secs(),
            "Flap dampening engaged, discretionary parent switching suppressed"
        );
    }
}

/// Sign a node's own tree declaration, writing the 64-byte signature back into
/// it. The key-crypto boundary (§6): `proto::stp` owns the declaration data and
/// the pure `signing_bytes()` serialization; the shell owns the `secp256k1`
/// sign (`Identity::sign` hashes with SHA-256 internally). Mirrors discovery's
/// shell-side proof signing.
pub(super) fn sign_declaration(
    decl: &mut ParentDeclaration,
    identity: &Identity,
) -> Result<(), TreeError> {
    if identity.node_addr() != decl.node_addr() {
        return Err(TreeError::InvalidSignature(*decl.node_addr()));
    }
    let signature = identity.sign(&decl.signing_bytes());
    decl.set_signature(signature.to_byte_array());
    Ok(())
}

/// Verify a peer's tree declaration signature against their pubkey. The shell
/// side of the key-crypto boundary (§6): runs the `sha2` hash + `secp256k1`
/// schnorr verification over the in-core declaration's `signing_bytes()`.
pub(super) fn verify_declaration(
    decl: &ParentDeclaration,
    pubkey: &XOnlyPublicKey,
) -> Result<(), TreeError> {
    let sig_bytes = decl
        .signature()
        .ok_or(TreeError::InvalidSignature(*decl.node_addr()))?;
    let signature = Signature::from_slice(sig_bytes)
        .map_err(|_| TreeError::InvalidSignature(*decl.node_addr()))?;

    let secp = fips_core::identity::secp();
    let hash = signing_hash(decl);

    secp.verify_schnorr(&signature, &hash, pubkey)
        .map_err(|_| TreeError::InvalidSignature(*decl.node_addr()))
}

/// Compute the SHA-256 hash of a declaration's signing bytes (shell side, §6).
fn signing_hash(decl: &ParentDeclaration) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(decl.signing_bytes());
    hasher.finalize().into()
}

impl Node {
    /// Build a TreeAnnounce from our current tree state.
    fn build_tree_announce(&self) -> Result<TreeAnnounce, NodeError> {
        let decl = self.tree_state.my_declaration().clone();
        let ancestry = self.tree_state.my_coords().clone();

        if !decl.is_signed() {
            return Err(NodeError::SendFailed {
                node_addr: *self.identity().node_addr(),
                reason: "declaration not signed".into(),
            });
        }

        Ok(TreeAnnounce::new(decl, ancestry))
    }

    /// Send a TreeAnnounce to a specific peer, respecting rate limits.
    ///
    /// If the peer is rate-limited, or the link send fails, the announce is
    /// marked pending for delivery on the next tick cycle. Leaf nodes do not
    /// send tree announces (they don't participate in the spanning tree).
    pub(super) async fn send_tree_announce_to_peer(
        &mut self,
        peer_addr: &NodeAddr,
    ) -> Result<(), NodeError> {
        if self.node_profile() == crate::proto::fmp::NodeProfile::Leaf {
            return Ok(());
        }
        let now_ms = if node_fault!(TreeOnWall) {
            crate::time::wall_ms()
        } else {
            crate::time::mono_ms()
        };

        // Check rate limit
        let peer = match self.peers.get_mut(peer_addr) {
            Some(p) => p,
            None => return Err(NodeError::PeerNotFound(*peer_addr)),
        };

        if !peer.can_send_tree_announce(now_ms) {
            peer.mark_tree_announce_pending();
            self.metrics().tree.rate_limited.inc();
            debug!(
                peer = %self.peer_display_name(peer_addr),
                "TreeAnnounce rate-limited, marking pending"
            );
            return Ok(());
        }

        // Build and encode
        let announce = self.build_tree_announce()?;
        let encoded = announce.encode().map_err(|e| NodeError::SendFailed {
            node_addr: *peer_addr,
            reason: format!("encode failed: {}", e),
        })?;

        // Send. A failed send leaves the announce pending, as a rate-limited
        // one is, so the next tick tries it again; the send time is not
        // recorded, so the retry is not held back by the rate limit.
        if let Err(e) = self.send_encrypted_link_message(peer_addr, &encoded).await {
            self.metrics().tree.send_failed.inc();
            if let Some(peer) = self.peers.get_mut(peer_addr) {
                peer.mark_tree_announce_pending();
            }
            // On this link every retry is refused too, so say so once.
            if let NodeError::MtuExceeded {
                packet_size, mtu, ..
            } = &e
                && self.tree_state.warn_mtu(peer_addr)
            {
                warn!(
                    peer = %self.peer_display_name(peer_addr),
                    mtu = *mtu,
                    packet_size = *packet_size,
                    "TreeAnnounce refused by the link as too large; the peer will not \
                     learn this node's tree position while the link MTU stays below the \
                     frame size"
                );
            }
            return Err(e);
        }

        self.metrics().tree.sent.inc();

        // Record send time
        if let Some(peer) = self.peers.get_mut(peer_addr) {
            peer.record_tree_announce_sent(now_ms);
        }

        // Keep the announce outstanding until the receiver reports confirm
        // it. Read after the send: anything else taking a counter in between
        // only makes the recorded counter higher, which delays confirmation
        // rather than confirming a frame that was never covered.
        let seq = announce.declaration.sequence();
        if let Some(link) = self.link_evidence(peer_addr) {
            self.tree_state.record_announce(
                *peer_addr,
                seq,
                link.next_counter.saturating_sub(1),
                &link,
                crate::time::mono_ms(),
            );
        }

        trace!(
            peer = %self.peer_display_name(peer_addr),
            seq = seq,
            "Sent TreeAnnounce"
        );
        Ok(())
    }

    /// Send a TreeAnnounce to all active peers.
    pub(super) async fn send_tree_announce_to_all(&mut self) {
        let peer_addrs: Vec<NodeAddr> = self.peers.keys().copied().collect();

        for peer_addr in peer_addrs {
            if let Err(e) = self.send_tree_announce_to_peer(&peer_addr).await {
                debug!(
                    peer = %self.peer_display_name(&peer_addr),
                    error = %e,
                    "Failed to send TreeAnnounce"
                );
            }
        }
    }

    /// Send pending tree announces (rate-limited or failed) whose cooldown
    /// has expired.
    pub(super) async fn send_pending_tree_announces(&mut self) {
        let now_ms = if node_fault!(TreeOnWall) {
            crate::time::wall_ms()
        } else {
            crate::time::mono_ms()
        };

        let ready: Vec<NodeAddr> = self
            .peers
            .iter()
            .filter(|(_, peer)| {
                peer.has_pending_tree_announce() && peer.can_send_tree_announce(now_ms)
            })
            .map(|(addr, _)| *addr)
            .collect();

        for peer_addr in ready {
            if let Err(e) = self.send_tree_announce_to_peer(&peer_addr).await {
                debug!(
                    peer = %self.peer_display_name(&peer_addr),
                    error = %e,
                    "Failed to send pending TreeAnnounce"
                );
            }
        }
    }

    /// Handle an inbound TreeAnnounce from an authenticated peer.
    ///
    /// 1. Decode the message
    /// 2. Verify the sender's declaration signature (pubkey from handshake)
    /// 3. Update the peer's tree state
    /// 4. Re-evaluate parent selection
    /// 5. If parent changed: increment seq, sign, recompute coords, announce to all
    pub(super) async fn handle_tree_announce(&mut self, from: &NodeAddr, payload: &[u8]) {
        self.metrics().tree.received.inc();

        let announce = match TreeAnnounce::decode(payload) {
            Ok(a) => a,
            Err(e) => {
                self.metrics().tree.decode_error.inc();
                debug!(from = %self.peer_display_name(from), error = %e, "Malformed TreeAnnounce");
                return;
            }
        };

        // Verify sender's declaration signature using their known pubkey
        let pubkey = match self.peers.get(from) {
            Some(peer) => peer.pubkey(),
            None => {
                self.metrics().tree.unknown_peer.inc();
                debug!(from = %self.peer_display_name(from), "TreeAnnounce from unknown peer");
                return;
            }
        };

        // The declaring node_addr in the announce should match the sender
        if announce.declaration.node_addr() != from {
            self.metrics().tree.addr_mismatch.inc();
            debug!(
                from = %self.peer_display_name(from),
                declared = %announce.declaration.node_addr(),
                "TreeAnnounce node_addr mismatch"
            );
            return;
        }

        if let Err(e) = verify_declaration(&announce.declaration, &pubkey) {
            self.metrics().tree.sig_failed.inc();
            warn!(
                from = %self.peer_display_name(from),
                error = %e,
                "TreeAnnounce signature verification failed"
            );
            return;
        }

        if let Err(e) = announce.validate_semantics() {
            self.metrics()
                .tree
                .record_reject(TreeReject::AncestryInvalid);
            warn!(
                from = %self.peer_display_name(from),
                error = %e,
                "Rejected TreeAnnounce with invalid ancestry"
            );
            return;
        }

        let now_ms = Self::now_ms();

        // Sample before the TreeState write below: is_tree_peer reads the
        // declaration that write stores, so sampling after it would always
        // see the new value and never detect a flip.
        let was_tree = self.is_tree_peer(from);
        let was_child = self.tree_role(from) == TreeRole::Child;

        // Update in TreeState
        let updated = self
            .tree_state
            .update_peer(announce.declaration.clone(), announce.ancestry.clone());

        // The declaration we hold, sent again, says no less than a fresh one
        // that the peer is still where it was.
        let repeated = !updated
            && self.tree_state.peer_declaration(from).is_some_and(|held| {
                held.sequence() == announce.declaration.sequence()
                    && held.parent_id() == announce.declaration.parent_id()
            });
        if updated || repeated {
            let is_child = self.tree_role(from) == TreeRole::Child;
            let standing = self.bloom_state.child_standing(from);
            self.bloom_state.note_declared(
                from,
                was_child,
                is_child,
                repeated,
                crate::time::mono_ms(),
            );
            if let Some(was) = standing
                && self.bloom_state.child_standing(from).is_none()
            {
                self.log_forgotten(from, was);
            }
        }

        if !updated {
            self.metrics().tree.stale.inc();
            debug!(from = %self.peer_display_name(from), "TreeAnnounce not fresher than existing, ignored");
            return;
        }

        // The ActivePeer copy, which the operator views read, changes only
        // when TreeState accepts the announce, so the two never disagree.
        if let Some(peer) = self.peers.get_mut(from) {
            peer.update_tree_position(
                announce.declaration.clone(),
                announce.ancestry.clone(),
                now_ms,
            );
        }

        self.metrics().tree.accepted.inc();

        // A peer that starts or stops naming us as parent joins or leaves the
        // set of filters merged into our outgoing filters, so every other
        // peer's outgoing filter may have changed. Mark only the peers whose
        // filter actually differs from what was last sent. This runs before
        // the parent re-evaluation below so no early return there can skip it.
        if self.is_tree_peer(from) != was_tree {
            let peer_addrs: Vec<NodeAddr> = self.peers.keys().copied().collect();
            let peer_filters = self.peer_inbound_filters();
            self.bloom_state.mark_changed(&peer_addrs, &peer_filters);
        }

        debug!(
            from = %self.peer_display_name(from),
            seq = announce.declaration.sequence(),
            depth = announce.ancestry.depth(),
            root = %announce.ancestry.root_id(),
            "Processed TreeAnnounce"
        );

        // Re-push our current position when the announcing peer advertises a
        // strictly worse (higher NodeAddr) root than ours. Root election is
        // smallest-NodeAddr-wins, so a peer on a higher root has a stale or
        // pre-attachment view and can attach to (or re-attach through) us;
        // reply with our current declaration so it does so without waiting
        // for the next periodic re-broadcast cadence.
        //
        // Only the better-rooted side echoes. If the peer's root is lower
        // (better) than ours, WE are the stale side: the peer would ignore
        // our worse root anyway, and we converge via the parent re-evaluation
        // below, so echoing back is pure waste — and during a root change or
        // partition merge it would double announce traffic in the learning
        // direction. Equal roots are already converged. Restricting to `>`
        // keeps the echo to the one direction that helps.
        //
        // This closes a convergence wedge on a single-uplink node: its only
        // peer pushes the attaching announce once at promotion time, and if
        // that datagram is lost the single-uplink node cannot self-correct
        // (its own periodic parent re-evaluation is disabled below two peers)
        // and is stranded as a self-root until the parent's next periodic
        // re-broadcast (~reeval_interval_secs later). Echoing on root
        // disagreement makes tree-position exchange self-healing on the
        // receive path and is naturally bounded by the per-peer 500 ms
        // tree-announce rate limiter, so it does not storm during normal
        // convergence (it stops as soon as the peer adopts our root).
        if Stp::should_echo(announce.ancestry.root_id(), self.tree_state.root())
            && let Err(e) = self.send_tree_announce_to_peer(from).await
        {
            debug!(
                peer = %self.peer_display_name(from),
                error = %e,
                "Failed to re-push TreeAnnounce on root disagreement"
            );
        }

        // Bloom filter exchange initiation is handled at handshake completion
        // ([handshake.rs] mark_update_needed on the new peer), on actual
        // content changes noted by [bloom.rs::handle_filter_announce] and
        // marked on the next send pass, and above when this peer starts or stops
        // naming us as parent (marked by content change only, and only on
        // the flip). Marking the peer on every received TreeAnnounce
        // is redundant — and under high TreeAnnounce churn (rapid mid-chain
        // swap propagation) it amplifies bloom traffic proportionally with
        // the tree announce rate, even when the local outgoing filter
        // content has not changed.

        // Re-evaluate parent selection with current link costs.
        // Peers without MMP RTT data are left out of the cost map, so they
        // cannot win a cost-based switch on an optimistic default; they are
        // still taken to correct the root when no measured peer reaches it.
        let peer_costs: BTreeMap<NodeAddr, f64> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.has_srtt())
            .map(|(addr, peer)| (*addr, peer.link_cost()))
            .collect();
        let skip = self.non_full_peers();

        // Monotonic ms for the flap-dampening / hold-down timers (distinct from
        // the wall-clock `now_ms` above used for the peer's tree position). Read
        // once and threaded into classify + the state mutators.
        let mono_now_ms = crate::time::mono_ms();
        // This announce is a frame from the peer: it confirms the peer as our
        // parent, or lets it compete again, now rather than at the next tick.
        self.tree_state.heard_from(from, mono_now_ms);
        // Compute the flap-dampening / hold-down veto at the edge; the classify core
        // is clock-free and consumes only this pre-computed verdict.
        let switch_suppressed = self.tree_state.is_switch_suppressed(mono_now_ms);

        match Stp::classify_announce(
            &self.tree_state,
            *from,
            &peer_costs,
            &skip,
            switch_suppressed,
        ) {
            TreeDecision::Switch {
                new_parent,
                new_seq,
            } => {
                let timestamp = Self::now_ms() / 1000;

                // Clone identity up front to avoid a split borrow against the
                // &mut self.tree_state / &mut self.coord_cache calls below (cold path).
                let our_identity = self.identity().clone();
                let old_root = *self.tree_state.root();
                let flap_dampened =
                    self.tree_state
                        .set_parent(new_parent, new_seq, timestamp, mono_now_ms);
                // recompute_coords may demote to self_root if the new path would be
                // invalid; sign AFTER recompute so the signature covers the final
                // declaration.
                self.tree_state.recompute_coords();
                if let Err(e) =
                    sign_declaration(self.tree_state.my_declaration_mut(), &our_identity)
                {
                    warn!(error = %e, "Failed to sign declaration after parent switch");
                    self.metrics()
                        .tree
                        .record_reject(TreeReject::OutboundSignFailed);
                    return;
                }
                // Surgical invalidation — see CoordCache::invalidate_via_node doc.
                self.coord_cache
                    .invalidate_via_node(our_identity.node_addr());
                // A move to a larger root is made only when every peer still
                // naming the old one names it by a path through this node.
                // Such a peer, a parent left for looping among them, passes
                // for closer to an entry under the old root and would draw its
                // traffic, with no lookup to replace it. A move to a smaller
                // root keeps the entries: the old parent may still reach them.
                if *self.tree_state.root() > old_root && !node_fault!(OldRootKept) {
                    self.coord_cache
                        .invalidate_other_roots(self.tree_state.root());
                }
                self.reset_lookup_backoff();

                self.metrics().tree.parent_switches.inc();

                info!(
                    new_parent = %self.peer_display_name(&new_parent),
                    new_seq = new_seq,
                    new_root = %self.tree_state.root(),
                    depth = self.tree_state.my_coords().depth(),
                    "Parent switched, invalidated downstream coord cache entries, announcing to all peers"
                );
                if flap_dampened {
                    self.note_flap("announce");
                }

                self.send_tree_announce_to_all().await;

                // Tree structure changed — trigger bloom filter exchange with all peers
                let all_peers: Vec<NodeAddr> = self.peers.keys().copied().collect();
                self.bloom_state.mark_all_updates_needed(all_peers);
            }
            TreeDecision::SelfRoot => {
                // Self is the smallest visible NodeAddr — promote to root rather
                // than continuing to advertise a stale ancestry rooted elsewhere.
                let timestamp = Self::now_ms() / 1000;
                // Clone identity up front to avoid a split borrow against the
                // &mut self.tree_state / &mut self.coord_cache calls below (cold path).
                let our_identity = self.identity().clone();
                self.tree_state.become_root(timestamp);
                if let Err(e) =
                    sign_declaration(self.tree_state.my_declaration_mut(), &our_identity)
                {
                    warn!(error = %e, "Failed to sign self-root declaration");
                    self.metrics()
                        .tree
                        .record_reject(TreeReject::OutboundSignFailed);
                    return;
                }
                // Surgical invalidation — see CoordCache::invalidate_other_roots doc.
                self.coord_cache
                    .invalidate_other_roots(our_identity.node_addr());
                self.reset_lookup_backoff();
                self.metrics().tree.parent_switches.inc();
                info!(
                    new_root = %self.tree_state.root(),
                    "Self-promoted to root: smallest visible NodeAddr"
                );
                self.send_tree_announce_to_all().await;
                let all_peers: Vec<NodeAddr> = self.peers.keys().copied().collect();
                self.bloom_state.mark_all_updates_needed(all_peers);
            }
            TreeDecision::LoopDrop => {
                self.metrics().tree.loop_detected.inc();
                warn!(
                    parent = %self.peer_display_name(from),
                    "Parent ancestry contains us — loop detected, dropping parent"
                );
                let timestamp = Self::now_ms() / 1000;
                let outcome = self
                    .tree_state
                    .recover(&peer_costs, &skip, timestamp, mono_now_ms);
                if outcome.changed {
                    // Clone identity up front to avoid a split borrow against the
                    // &mut self.tree_state / &mut self.coord_cache calls below (cold path).
                    let our_identity = self.identity().clone();
                    if let Err(e) =
                        sign_declaration(self.tree_state.my_declaration_mut(), &our_identity)
                    {
                        warn!(error = %e, "Failed to sign declaration after loop detection");
                        self.metrics()
                            .tree
                            .record_reject(TreeReject::OutboundSignFailed);
                        return;
                    }
                    // handle_parent_lost may promote to root OR find new parent;
                    // cover both invalidation classes.
                    self.coord_cache
                        .invalidate_via_node(our_identity.node_addr());
                    self.coord_cache
                        .invalidate_other_roots(self.tree_state.root());
                    self.reset_lookup_backoff();
                    self.send_tree_announce_to_all().await;
                    if outcome.dampened {
                        self.note_flap("loop-detected");
                    }

                    // Tree structure changed — trigger bloom filter exchange with all peers
                    let all_peers: Vec<NodeAddr> = self.peers.keys().copied().collect();
                    self.bloom_state.mark_all_updates_needed(all_peers);
                }
            }
            TreeDecision::AncestryUpdate { parent, new_seq } => {
                // Our parent's ancestry changed but we're keeping the same parent.
                // Recompute our own coordinates (which derive from parent's ancestry)
                // and re-announce so downstream nodes stay current.
                //
                // Compare the full address path (not just root + depth) so that a
                // mid-chain ancestor swap also triggers re-announce. A reroute that
                // replaces an interior ancestor without changing the root or the
                // path length leaves both `root` and `depth` unchanged but still
                // alters our coords; downstream peers must learn the new path or
                // they will route into a phantom intermediate that no longer
                // exists on our parent's tree.
                let old_root = *self.tree_state.root();
                let old_depth = self.tree_state.my_coords().depth();
                let old_addrs: Vec<NodeAddr> =
                    self.tree_state.my_coords().node_addrs().copied().collect();

                let timestamp = Self::now_ms() / 1000;

                // Clone identity up front to avoid a split borrow against the
                // &mut self.tree_state / &mut self.coord_cache calls below (cold path).
                let our_identity = self.identity().clone();
                let flap_dampened =
                    self.tree_state
                        .set_parent(parent, new_seq, timestamp, mono_now_ms);
                // Defensive rather than reachable: this arm is selected only
                // when the declared parent is unchanged, so `set_parent`'s
                // `parent_changed` is false and no episode can be armed here.
                // Kept so the reporting stays complete if the classify core's
                // guard ever admits a different parent on this path.
                if flap_dampened {
                    self.note_flap("ancestry-update");
                }
                self.tree_state.recompute_coords();
                if let Err(e) =
                    sign_declaration(self.tree_state.my_declaration_mut(), &our_identity)
                {
                    warn!(error = %e, "Failed to sign declaration after parent update");
                    self.metrics()
                        .tree
                        .record_reject(TreeReject::OutboundSignFailed);
                    return;
                }
                let new_addrs: Vec<NodeAddr> =
                    self.tree_state.my_coords().node_addrs().copied().collect();

                // A parent update that changes only its sequence leaves our
                // path, and so every cached descendant entry, still correct.
                if old_addrs != new_addrs {
                    // Surgical invalidation — see CoordCache::invalidate_via_node doc.
                    self.coord_cache
                        .invalidate_via_node(our_identity.node_addr());
                    self.reset_lookup_backoff();
                    self.metrics().tree.ancestry_changed.inc();
                    info!(
                        parent = %self.peer_display_name(from),
                        old_root = %old_root,
                        new_root = %self.tree_state.root(),
                        old_depth = old_depth,
                        new_depth = self.tree_state.my_coords().depth(),
                        "Parent ancestry changed, re-announcing"
                    );
                    self.send_tree_announce_to_all().await;

                    // Bloom contents do not depend on path structure, only on
                    // identity sets. Our parent_id is unchanged in this branch,
                    // so our tree-peer set is unchanged and our outgoing filter
                    // content is unchanged. Use mark_changed_peers, which
                    // checks for actual content delta against the last sent filter,
                    // instead of mark_all_updates_needed, which marks
                    // unconditionally regardless of whether content changed.
                    let peer_addrs: Vec<NodeAddr> = self.peers.keys().copied().collect();
                    let peer_filters = self.peer_inbound_filters();
                    self.bloom_state
                        .mark_changed_peers(from, &peer_addrs, &peer_filters);
                }
            }
            TreeDecision::NoChange => {}
            // classify_announce never yields PeriodicRebroadcast (the periodic
            // path's no-change tail) nor ParentLost (the removal drive's outcome).
            TreeDecision::PeriodicRebroadcast | TreeDecision::ParentLost => {
                unreachable!("classify_announce yields neither PeriodicRebroadcast nor ParentLost")
            }
        }
    }

    /// Periodic tree maintenance, called from the tick handler.
    ///
    /// Marks peers whose last announce was not confirmed delivered, sends
    /// pending rate-limited announces (so a resend goes out in the same tick
    /// through the ordinary send path), drops a new parent that has sent
    /// nothing in time, and checks for periodic parent re-evaluation based on
    /// current MMP link costs.
    pub(super) async fn check_tree_state(&mut self) {
        self.tree_resend();
        self.send_pending_tree_announces().await;
        self.check_parent_confirmation(crate::time::mono_ms()).await;
        self.check_periodic_parent_reeval().await;
    }

    /// How long a new parent has to send a frame before it is dropped: one
    /// heartbeat interval and the longest MMP report interval.
    ///
    /// A live parent's heartbeat lands within the first, and the receiver
    /// report our post-switch announce asks for within the second, so a live
    /// parent is dropped only when both are lost. Then it costs one extra
    /// switch, since its next frame lets it compete again.
    pub(super) fn parent_confirm_ms(&self) -> u64 {
        self.config()
            .node
            .heartbeat_interval_secs
            .saturating_mul(1000)
            .saturating_add(crate::proto::mmp::MAX_REPORT_INTERVAL_MS)
    }

    /// Confirm a new parent once a frame from it arrives, and drop it for
    /// another candidate if none has arrived [`parent_confirm_ms`] after the
    /// switch.
    ///
    /// Two nodes can pick each other as parent across a link that has gone
    /// silent, each on the other's coordinate from before the silence; no
    /// announce crosses the link to correct either view, so the loop would
    /// hold until the link carries frames again or is declared dead. The
    /// dropped parent stays out of candidacy until a frame from it arrives.
    ///
    /// `now_ms` is the monotonic clock the MMP receiver stamps frames with.
    ///
    /// [`parent_confirm_ms`]: Self::parent_confirm_ms
    pub(super) async fn check_parent_confirmation(&mut self, now_ms: u64) {
        let watched: Vec<NodeAddr> = self.tree_state.awaiting_frames().collect();
        for addr in watched {
            let Some(peer) = self.peers.get(&addr) else {
                continue;
            };
            // A peer with no MMP state cannot be judged silent, as the
            // link-dead check also treats it.
            let last = match peer.mmp() {
                Some(mmp) => mmp.receiver.last_recv_ms(),
                None => Some(u64::MAX),
            };
            if let Some(last) = last {
                self.tree_state.heard_from(&addr, last);
            }
        }

        let Some((parent, since)) = self.tree_state.unconfirmed_parent() else {
            return;
        };
        if now_ms.saturating_sub(since) < self.parent_confirm_ms() {
            return;
        }

        let peer_costs: BTreeMap<NodeAddr, f64> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.has_srtt())
            .map(|(addr, peer)| (*addr, peer.link_cost()))
            .collect();
        // The replacement is chosen with the skip set the announce and
        // periodic paths classify with, so a non-full peer, a Leaf included,
        // is never taken in the silent parent's place.
        let skip = self.non_full_peers();
        let timestamp = Self::now_ms() / 1000;
        let old_root = *self.tree_state.root();
        let Some(outcome) =
            self.tree_state
                .abandon_unconfirmed(&peer_costs, &skip, timestamp, now_ms)
        else {
            return;
        };

        // Clone identity up front to avoid a split borrow against the
        // &mut self.tree_state / &mut self.coord_cache calls below (cold path).
        let our_identity = self.identity().clone();
        if let Err(e) = sign_declaration(self.tree_state.my_declaration_mut(), &our_identity) {
            warn!(error = %e, "Failed to sign declaration after dropping a silent parent");
            self.metrics()
                .tree
                .record_reject(TreeReject::OutboundSignFailed);
            return;
        }
        // Surgical invalidation — see CoordCache::invalidate_via_node doc. The
        // replacement is chosen as on parent loss, so it may sit under another
        // root; cover that class too, as the parent-loss path does.
        self.coord_cache
            .invalidate_via_node(our_identity.node_addr());
        if *self.tree_state.root() != old_root {
            self.coord_cache
                .invalidate_other_roots(self.tree_state.root());
        }
        self.reset_lookup_backoff();
        self.metrics().tree.parent_switches.inc();

        let new_parent = *self.tree_state.my_declaration().parent_id();
        info!(
            dropped = %self.peer_display_name(&parent),
            new_parent = %self.peer_display_name(&new_parent),
            new_seq = self.tree_state.my_declaration().sequence(),
            new_root = %self.tree_state.root(),
            depth = self.tree_state.my_coords().depth(),
            trigger = "unconfirmed",
            "Parent sent nothing since the switch, switched to another candidate"
        );
        if outcome.dampened {
            self.note_flap("unconfirmed");
        }

        self.send_tree_announce_to_all().await;

        let all_peers: Vec<NodeAddr> = self.peers.keys().copied().collect();
        self.bloom_state.mark_all_updates_needed(all_peers);
    }

    /// Mark for resend every peer whose outstanding TreeAnnounce the receiver
    /// reports show was lost, or could not confirm in time.
    ///
    /// The resend is an ordinary announce built from the current declaration,
    /// so if our position moved on since the lost one, the peer gets the
    /// newer position.
    fn tree_resend(&mut self) {
        let now_ms = crate::time::mono_ms();
        let waiting: Vec<NodeAddr> = self
            .peers
            .keys()
            .filter(|addr| self.tree_state.announce_outstanding(addr))
            .copied()
            .collect();
        for addr in waiting {
            let Some(link) = self.link_evidence(&addr) else {
                continue;
            };
            let counter = self.tree_state.outstanding_counter(&addr);
            let seq = self.tree_state.outstanding_seq(&addr);
            let Some(reason) = self.tree_state.check_announce(&addr, &link, now_ms) else {
                continue;
            };
            if let Some(peer) = self.peers.get_mut(&addr) {
                peer.mark_tree_announce_pending();
            }
            debug!(
                peer = %self.peer_display_name(&addr),
                reason = ?reason,
                counter = ?counter,
                seq = ?seq,
                "Resending unconfirmed TreeAnnounce"
            );
        }
    }

    /// Periodic parent re-evaluation based on current MMP link costs.
    ///
    /// Self-paces using `last_parent_reeval` and the configured
    /// `reeval_interval_secs`. When a better parent is found, follows
    /// the same switch flow as TreeAnnounce-triggered switches.
    async fn check_periodic_parent_reeval(&mut self) {
        let interval_secs = self.config().node.tree.reeval_interval_secs;
        if interval_secs == 0 {
            return;
        }

        // Need at least 2 peers for a meaningful comparison
        if self.peers.len() < 2 {
            return;
        }

        let now = crate::time::mono_now();
        let interval = std::time::Duration::from_secs(interval_secs);

        if let Some(last) = self.last_parent_reeval
            && now.duration_since(last) < interval
        {
            return;
        }

        self.last_parent_reeval = Some(now);

        let peer_costs: BTreeMap<NodeAddr, f64> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.has_srtt())
            .map(|(addr, peer)| (*addr, peer.link_cost()))
            .collect();
        let skip = self.non_full_peers();

        // Monotonic ms for the flap-dampening / hold-down timers, read once and
        // threaded into classify + the state mutators.
        let mono_now_ms = crate::time::mono_ms();
        // Compute the flap-dampening / hold-down veto at the edge; the classify core
        // is clock-free and consumes only this pre-computed verdict.
        let switch_suppressed = self.tree_state.is_switch_suppressed(mono_now_ms);

        match Stp::classify_periodic(&self.tree_state, &peer_costs, &skip, switch_suppressed) {
            TreeDecision::Switch {
                new_parent,
                new_seq,
            } => {
                let timestamp = Self::now_ms() / 1000;

                // Clone identity up front to avoid a split borrow against the
                // &mut self.tree_state / &mut self.coord_cache calls below (cold path).
                let our_identity = self.identity().clone();
                let flap_dampened =
                    self.tree_state
                        .set_parent(new_parent, new_seq, timestamp, mono_now_ms);
                self.tree_state.recompute_coords();
                if let Err(e) =
                    sign_declaration(self.tree_state.my_declaration_mut(), &our_identity)
                {
                    warn!(error = %e, "Failed to sign declaration after periodic parent re-eval");
                    self.metrics()
                        .tree
                        .record_reject(TreeReject::OutboundSignFailed);
                    return;
                }
                // Surgical invalidation — see CoordCache::invalidate_via_node doc.
                self.coord_cache
                    .invalidate_via_node(our_identity.node_addr());
                self.reset_lookup_backoff();

                self.metrics().tree.parent_switches.inc();

                info!(
                    new_parent = %self.peer_display_name(&new_parent),
                    new_seq = new_seq,
                    new_root = %self.tree_state.root(),
                    depth = self.tree_state.my_coords().depth(),
                    trigger = "periodic",
                    "Parent switched via periodic cost re-evaluation"
                );
                if flap_dampened {
                    self.note_flap("periodic");
                }

                self.send_tree_announce_to_all().await;

                let all_peers: Vec<NodeAddr> = self.peers.keys().copied().collect();
                self.bloom_state.mark_all_updates_needed(all_peers);
            }
            TreeDecision::SelfRoot => {
                let timestamp = Self::now_ms() / 1000;
                // Clone identity up front to avoid a split borrow against the
                // &mut self.tree_state / &mut self.coord_cache calls below (cold path).
                let our_identity = self.identity().clone();
                self.tree_state.become_root(timestamp);
                if let Err(e) =
                    sign_declaration(self.tree_state.my_declaration_mut(), &our_identity)
                {
                    warn!(error = %e, "Failed to sign self-root declaration in periodic reeval");
                    self.metrics()
                        .tree
                        .record_reject(TreeReject::OutboundSignFailed);
                    return;
                }
                // Surgical invalidation — see CoordCache::invalidate_other_roots doc.
                self.coord_cache
                    .invalidate_other_roots(our_identity.node_addr());
                self.reset_lookup_backoff();
                self.metrics().tree.parent_switches.inc();
                info!(
                    new_root = %self.tree_state.root(),
                    trigger = "periodic",
                    "Self-promoted to root in periodic reeval: smallest visible NodeAddr"
                );
                self.send_tree_announce_to_all().await;
                let all_peers: Vec<NodeAddr> = self.peers.keys().copied().collect();
                self.bloom_state.mark_all_updates_needed(all_peers);
            }
            TreeDecision::PeriodicRebroadcast => {
                // Periodic re-broadcast on no-change: makes TreeAnnounce
                // distribution eventually-consistent. Receivers coalesce
                // by sequence via ParentDeclaration::is_fresher_than and
                // short-circuit at the `if !updated` gate in
                // handle_tree_announce; the per-peer 500 ms rate-limiter
                // never blocks at this 60 s cadence. Closes the cross-init
                // in-flight loss recovery gap where the swap window can
                // strand one side's announce on a session-index the other
                // side cannot decrypt.
                trace!(
                    seq = self.tree_state.my_declaration().sequence(),
                    root = %self.tree_state.root(),
                    "Periodic TreeAnnounce re-broadcast (no state change)"
                );
                self.send_tree_announce_to_all().await;
            }
            // classify_periodic never yields these: a periodic tick has no
            // announcing peer, so the same-parent loop-drop / ancestry-update
            // arms cannot arise, the no-change tail is PeriodicRebroadcast, and
            // ParentLost is the removal drive's outcome.
            TreeDecision::LoopDrop
            | TreeDecision::AncestryUpdate { .. }
            | TreeDecision::ParentLost
            | TreeDecision::NoChange => {
                unreachable!(
                    "classify_periodic yields only Switch / SelfRoot / PeriodicRebroadcast"
                )
            }
        }
    }

    /// Handle tree state cleanup when a peer is removed.
    ///
    /// Called from a peer's removal. If the removed peer was our parent,
    /// attempts to find an alternative or becomes root.
    ///
    /// Returns `true` if our tree state changed (caller should announce).
    pub(super) fn handle_peer_removal_tree_cleanup(&mut self, node_addr: &NodeAddr) -> bool {
        let was_parent =
            !self.tree_state.is_root() && self.tree_state.my_declaration().parent_id() == node_addr;

        self.tree_state.remove_peer(node_addr);

        if !was_parent {
            return false;
        }

        // The removed peer was our parent. `parent_losses` counts the loss
        // itself (independent of whether we recover), so it is stamped here —
        // before the recovery mutation — exactly as before.
        self.metrics().tree.parent_losses.inc();

        let peer_costs: BTreeMap<NodeAddr, f64> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.has_srtt())
            .map(|(addr, peer)| (*addr, peer.link_cost()))
            .collect();

        // Wall-clock seconds stamped onto the new declaration; monotonic ms for
        // the parent re-evaluation's flap timers.
        let now_secs = Self::now_ms() / 1000;
        let mono_now_ms = crate::time::mono_ms();

        // Removal is not a pure classify: `handle_parent_lost` is a &mut mutator
        // whose returned `changed` bool IS the decision. Drive it and map the
        // outcome onto the TreeDecision vocabulary.
        // Recover with the skip set the announce path classifies with, so a
        // non-transit peer is never taken as the new parent.
        let skip = self.non_full_peers();
        let outcome = self
            .tree_state
            .recover(&peer_costs, &skip, now_secs, mono_now_ms);
        let decision = if outcome.changed {
            TreeDecision::ParentLost
        } else {
            TreeDecision::NoChange
        };

        match decision {
            TreeDecision::ParentLost => {
                // Re-sign the new declaration. Clone identity to avoid a split
                // borrow against the &mut self.tree_state receiver (cold path).
                let our_identity = self.identity().clone();
                if let Err(e) =
                    sign_declaration(self.tree_state.my_declaration_mut(), &our_identity)
                {
                    warn!(error = %e, "Failed to sign declaration after parent loss");
                    self.metrics()
                        .tree
                        .record_reject(TreeReject::OutboundSignFailed);
                }
                // handle_parent_lost may promote to root OR find new parent;
                // cover both invalidation classes (same as the loop-detection
                // branch above). Without this, cached downstream entries keep
                // our now-stale coordinate prefix until TTL — and get_and_touch
                // refreshes the TTL on every routing access, so an actively
                // routed stale entry never self-expires.
                self.coord_cache
                    .invalidate_via_node(our_identity.node_addr());
                self.coord_cache
                    .invalidate_other_roots(self.tree_state.root());
                info!(
                    new_root = %self.tree_state.root(),
                    is_root = self.tree_state.is_root(),
                    "Tree state updated after parent loss"
                );
                if outcome.dampened {
                    self.note_flap("parent-loss");
                }
                true
            }
            TreeDecision::NoChange => false,
            // The removal drive constructs only ParentLost / NoChange above.
            _ => unreachable!("removal drive yields only ParentLost / NoChange"),
        }
    }
}
