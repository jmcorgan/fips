//! Bloom filter announce send/receive logic.
//!
//! Handles building, sending, and receiving FilterAnnounce messages,
//! including debounced propagation to peers.

use crate::peer::ActivePeer;
use crate::proto::Error as ProtoError;
use crate::proto::bloom::{
    Around, BloomFilter, BloomState, ChildView, FilterAnnounce, Standing, Turn,
};
use crate::proto::mmp::delivery::{LinkEvidence, RrCounters};
use crate::proto::stp::TreeState;
use fips_core::identity::NodeAddr;
use fips_core::noise::NoiseSession;

use super::reject::BloomReject;
use super::{Node, NodeError, diag, tree_role_of};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use tracing::{debug, warn};

/// What is merged into the filters we send for `peer`, whose stored filter is
/// `latest`. `None` when it counts as a peer outside the tree. Lookups use the
/// latest filter whatever is merged.
fn tree_filter<'a>(
    tree_state: &TreeState,
    bloom_state: &'a BloomState,
    peer: &NodeAddr,
    latest: &'a BloomFilter,
) -> Option<Cow<'a, BloomFilter>> {
    match tree_role_of(tree_state, bloom_state.own_node_addr(), peer) {
        diag::TreeRole::None => None,
        diag::TreeRole::Parent => Some(Cow::Borrowed(latest)),
        diag::TreeRole::Child => match bloom_state.child_view(peer) {
            ChildView::Latest => Some(Cow::Borrowed(latest)),
            ChildView::Kept(kept) => Some(Cow::Borrowed(kept)),
            ChildView::Alone => {
                let mut alone = BloomFilter::new();
                alone.insert(peer);
                Some(Cow::Owned(alone))
            }
            ChildView::Nothing => None,
        },
    }
}

/// This node's tree neighbours, for judging its children.
fn around<'a>(peers: &'a HashMap<NodeAddr, ActivePeer>, tree_state: &TreeState) -> Around<'a> {
    let us = tree_state.my_node_addr();
    let mut around = Around {
        ancestors: tree_state
            .my_coords()
            .node_addrs()
            .filter(|addr| *addr != us)
            .copied()
            .collect(),
        ..Default::default()
    };
    for (addr, peer) in peers {
        match tree_role_of(tree_state, us, addr) {
            diag::TreeRole::Parent => around.parent = Some(*addr),
            diag::TreeRole::Child => around.children.push(*addr),
            diag::TreeRole::None => continue,
        }
        if let Some(filter) = peer.inbound_filter() {
            around.filters.insert(*addr, filter);
        }
    }
    // The peer table has no order of its own.
    around.children.sort_unstable();
    around
}

/// Draw the origin of this node's FilterAnnounce sequence floor: a random
/// offset in `[1, 2^62)` and the instant it was drawn.
///
/// The offset hides the node's uptime, which a peer's first sequence would
/// otherwise reveal.
///
/// The origin, and [`Node::seq_floor`]'s elapsed time from it, stay on the
/// raw `std::time::Instant` on purpose. The floor must rise in real time: a
/// test that froze `crate::time` would otherwise hold it still, and a peer
/// re-established in that test could be seeded at or below a sequence it was
/// already sent. Under a test's clock step the floor only rises more slowly
/// than the hooked clocks, and stays monotonic, so no outcome changes.
pub(super) fn new_seq_origin() -> (u64, std::time::Instant) {
    use rand::RngExt;
    (
        rand::rng().random_range(1..1u64 << 62),
        std::time::Instant::now(),
    )
}

/// The identity of link session `session` that announce delivery tracking
/// compares counters within: the first eight bytes of its handshake hash.
pub(super) fn link_epoch(session: &NoiseSession) -> u64 {
    let mut epoch = [0u8; 8];
    epoch.copy_from_slice(&session.handshake_hash()[..8]);
    u64::from_le_bytes(epoch)
}

/// A child whose filter is a return: its standing, and why its address alone is
/// merged, if so.
type ReturnState = (Standing, Option<&'static str>);

impl Node {
    /// The sequence a peer with no sequence entry starts from: the origin's
    /// offset plus 256 per microsecond since the origin.
    ///
    /// One peer's sequence grows by one per announce, and announces to a
    /// peer go out at most once per tick, so a peer that is removed and
    /// re-established (which takes a full handshake) is seeded above every
    /// value it was sent before. 2^62 plus a century of microseconds times
    /// 256 stays below 2^63.
    pub(super) fn seq_floor(&self) -> u64 {
        let (offset, start) = self.seq_origin;
        let micros = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        offset.saturating_add(micros.saturating_mul(256))
    }

    /// Collect inbound filters from all peers for outgoing filter computation.
    ///
    /// Returns a map of (peer_node_addr -> filter) for tree peers that
    /// have sent us a FilterAnnounce, with what [`tree_filter`] makes of it.
    pub(super) fn peer_inbound_filters(&self) -> BTreeMap<NodeAddr, BloomFilter> {
        let mut filters = BTreeMap::new();
        for (addr, peer) in &self.peers {
            if let Some(latest) = peer.inbound_filter()
                && let Some(filter) = tree_filter(&self.tree_state, &self.bloom_state, addr, latest)
            {
                filters.insert(*addr, filter.into_owned());
            }
        }
        filters
    }

    /// Send a FilterAnnounce to a specific peer, respecting debounce.
    ///
    /// `filter` is the outgoing filter for this peer, already computed
    /// with the destination peer's own contribution excluded to prevent
    /// routing loops (don't tell a peer about destinations reachable
    /// only through them).
    ///
    /// If the peer is rate-limited, the update stays pending for
    /// delivery on the next tick cycle.
    ///
    /// The filter is sent whatever its false-positive rate: the receiver's
    /// own cap decides whether it is kept.
    pub(super) async fn send_filter_announce_to_peer(
        &mut self,
        peer_addr: &NodeAddr,
        filter: BloomFilter,
    ) -> Result<(), NodeError> {
        // Monotonic: the debounce compares two reads, and a wall-clock step
        // back would hold announces for the size of the step.
        let now_ms = crate::time::mono_ms();

        // Check debounce
        if !self.bloom_state.should_send_update(peer_addr, now_ms) {
            self.metrics().bloom.debounce_suppressed.inc();
            // Either not pending or rate-limited; will retry on tick
            return Ok(());
        }

        // Build and encode
        let floor = self.seq_floor();
        let seq = self.bloom_state.next_sequence(peer_addr, floor);
        let announce = FilterAnnounce::new(filter, seq);
        let sent_filter = announce.filter.clone();
        let encoded = announce.encode().map_err(|e| NodeError::SendFailed {
            node_addr: *peer_addr,
            reason: format!("FilterAnnounce encode failed: {}", e),
        })?;

        // Send
        if let Err(e) = self.send_encrypted_link_message(peer_addr, &encoded).await {
            self.metrics().bloom.send_failed.inc();
            // The send is retried every tick (FRC-1402), and on
            // this link every retry is refused too, so say so once.
            if let NodeError::MtuExceeded {
                packet_size, mtu, ..
            } = &e
                && self.bloom_state.warn_mtu(peer_addr)
            {
                warn!(
                    peer = %self.peer_display_name(peer_addr),
                    mtu = *mtu,
                    packet_size = *packet_size,
                    "FilterAnnounce refused by the link as too large; the peer will not \
                     hold this node's filter while the link MTU stays below the frame size"
                );
            }
            return Err(e);
        }

        self.metrics().bloom.sent.inc();

        // Read after the send: anything else taking a counter in between only
        // makes the recorded counter higher, which delays confirmation rather
        // than confirming a frame that was never covered.
        if let Some(link) = self.link_evidence(peer_addr) {
            let counter = link.next_counter.saturating_sub(1);
            self.bloom_state.record_announce(
                *peer_addr,
                &sent_filter,
                counter,
                &link,
                crate::time::mono_ms(),
            );
        }

        // Record send and store the filter for change detection
        debug!(
            peer = %self.peer_display_name(peer_addr),
            seq = announce.sequence,
            est_entries = match sent_filter.estimated_count(self.config().node.bloom.max_inbound_fpr) {
                Some(n) => format!("{:.0}", n),
                None => "—".to_string(),
            },
            set_bits = sent_filter.count_ones(),
            fill = format_args!("{:.1}%", sent_filter.fill_ratio() * 100.0),
            tree_peer = self.is_tree_peer(peer_addr),
            digest = %diag::filter_tag(&sent_filter),
            "Sent FilterAnnounce"
        );
        self.bloom_state.record_update_sent(*peer_addr, now_ms);
        self.bloom_state.record_sent_filter(*peer_addr, sent_filter);

        Ok(())
    }

    /// Mark every peer whose outgoing filter changed because of inbound
    /// filters accepted since the last pass.
    ///
    /// Inbound announces only note the change, so a burst from one peer costs
    /// one recompute here rather than one per announce. Several peers may have
    /// announced, so every peer is a target; a peer is still marked only when
    /// its outgoing filter differs from what was last sent to it.
    pub(super) fn flush_inbound_changes(&mut self) {
        if !self.bloom_state.take_inbound_change() {
            return;
        }
        let peer_addrs: Vec<NodeAddr> = self.peers.keys().copied().collect();
        let peer_filters = self.peer_inbound_filters();
        self.bloom_state.mark_changed(&peer_addrs, &peer_filters);
    }

    /// Send pending rate-limited filter announces whose debounce has expired.
    ///
    /// A peer that has not sent an authenticated frame since it was promoted
    /// is skipped, and its update stays pending for the first tick after that
    /// frame. A peer that completes a handshake and then sends nothing would
    /// otherwise draw an announce, and its resends, on every promotion. A
    /// working peer sends its TreeAnnounce as soon as it promotes, so its
    /// filter waits about one round trip.
    pub(super) async fn send_pending_filter_announces(&mut self) {
        self.judge_children();
        self.flush_inbound_changes();

        // Monotonic: the debounce compares two reads, and a wall-clock step
        // back would hold announces for the size of the step.
        let now_ms = crate::time::mono_ms();

        let ready: Vec<NodeAddr> = self
            .peers
            .iter()
            .filter(|(addr, peer)| {
                peer.heard() && self.bloom_state.should_send_update(addr, now_ms)
            })
            .map(|(addr, _)| *addr)
            .collect();

        if ready.is_empty() {
            return;
        }

        // One snapshot and one union pass for the whole ready set. The
        // send path never mutates peer inbound filters or the tree state,
        // and the rx loop holds `&mut self` across the awaits, so the
        // snapshot cannot go stale mid-loop.
        let peer_filters = self.peer_inbound_filters();
        let mut outgoing = self
            .bloom_state
            .compute_outgoing_filters(&ready, &peer_filters);

        for peer_addr in ready {
            let Some(filter) = outgoing.remove(&peer_addr) else {
                continue;
            };
            if let Err(e) = self.send_filter_announce_to_peer(&peer_addr, filter).await {
                debug!(
                    peer = %self.peer_display_name(&peer_addr),
                    error = %e,
                    "Failed to send pending FilterAnnounce"
                );
            }
        }
    }

    /// Handle an inbound FilterAnnounce from an authenticated peer.
    ///
    /// 1. Decode and validate the message
    /// 2. Check sequence freshness (reject stale/replay)
    /// 3. Store the filter on the peer
    /// 4. Note the change; the next send pass marks the peers whose outgoing
    ///    filter it changed
    pub(super) async fn handle_filter_announce(&mut self, from: &NodeAddr, payload: &[u8]) {
        self.metrics().bloom.received.inc();

        // Decode refuses a size class other than v1's, so that refusal is
        // counted as non-v1 rather than malformed. A decoded announce's
        // filter always matches its size class and hash count; only the hash
        // count can still be other than v1's.
        let announce = match FilterAnnounce::decode(payload) {
            Ok(a) => a,
            Err(e) => {
                let reason = match e {
                    ProtoError::BadSizeClass { .. } => BloomReject::NonV1,
                    _ => BloomReject::DecodeError,
                };
                self.metrics().bloom.record_reject(reason);
                debug!(from = %self.peer_display_name(from), error = %e, "Malformed FilterAnnounce");
                return;
            }
        };

        if !announce.is_v1_compliant() {
            self.metrics().bloom.record_reject(BloomReject::NonV1);
            debug!(
                from = %self.peer_display_name(from),
                size_class = announce.size_class,
                hash_count = announce.hash_count,
                "Non-v1 FilterAnnounce rejected"
            );
            return;
        }

        // Check peer exists
        let current_seq = match self.peers.get(from) {
            Some(peer) => peer.filter_sequence(),
            None => {
                self.metrics().bloom.record_reject(BloomReject::UnknownPeer);
                debug!(from = %self.peer_display_name(from), "FilterAnnounce from unknown peer");
                return;
            }
        };

        // Reject stale/replay
        if announce.sequence <= current_seq {
            self.metrics().bloom.record_reject(BloomReject::Stale);
            debug!(
                from = %self.peer_display_name(from),
                received_seq = announce.sequence,
                current_seq = current_seq,
                "Stale FilterAnnounce rejected"
            );
            return;
        }

        // Antipoison FPR cap. Reject announces whose FPR exceeds
        // node.bloom.max_inbound_fpr. Silent on the wire (no NACK) —
        // the peer's prior accepted filter and filter_sequence stay
        // untouched so the peer is not permanently silenced and an
        // on-path attacker cannot weaponize a single corrupted frame
        // to wipe a victim's contribution to aggregation.
        let max_fpr = self.config().node.bloom.max_inbound_fpr;
        let fill = announce.filter.fill_ratio();
        let fpr = announce.filter.fpr();
        if fpr > max_fpr {
            self.metrics()
                .bloom
                .record_reject(BloomReject::FillExceeded);
            warn!(
                from = %self.peer_display_name(from),
                seq = announce.sequence,
                fill = format_args!("{:.3}", fill),
                fpr = format_args!("{:.4}", fpr),
                cap = format_args!("{:.4}", max_fpr),
                "FilterAnnounce above FPR cap — rejected"
            );
            return;
        }

        self.metrics().bloom.accepted.inc();

        debug!(
            from = %self.peer_display_name(from),
            seq = announce.sequence,
            est_entries = match announce.filter.estimated_count(max_fpr) {
                Some(n) => format!("{:.0}", n),
                None => "—".to_string(),
            },
            set_bits = announce.filter.count_ones(),
            fill = format_args!("{:.1}%", announce.filter.fill_ratio() * 100.0),
            tree_peer = self.is_tree_peer(from),
            digest = %diag::filter_tag(&announce.filter),
            tree_role = %self.tree_role(from),
            overlap = %self.overlap_with_sent(from, &announce.filter),
            "Received FilterAnnounce"
        );

        self.store_filter(from, announce.filter, announce.sequence);

        // Which peers' outgoing filters changed is decided once per send
        // pass (`flush_inbound_changes`), not per announce, so a peer cannot
        // force a full recompute with every announce it sends.
        self.bloom_state.note_inbound_change();
    }

    /// Whether the guard against children that give our filter back is on.
    fn guards_returns(&self) -> bool {
        self.config().node.bloom.child_echo_threshold < 1.0
    }

    /// Store the announced filter of `from`, and judge it when `from` is a
    /// tree child: one that gives back what we sent it is stored like any
    /// other, but not merged like any other.
    fn store_filter(&mut self, from: &NodeAddr, filter: BloomFilter, seq: u64) {
        let guard = self.guards_returns() && self.tree_role(from) == diag::TreeRole::Child;
        let Some(peer) = self.peers.get_mut(from) else {
            return;
        };
        let replaced = peer.update_filter(filter, seq, Self::now_ms());
        if !guard {
            return;
        }
        let Some(got) = self.peers.get(from).and_then(|peer| peer.inbound_filter()) else {
            return;
        };
        let now = crate::time::mono_ms();
        let (returned, turn) = self
            .bloom_state
            .judge_announce(from, got, replaced, now, || {
                around(&self.peers, &self.tree_state)
            });
        if let Some(returned) = returned {
            self.metrics().bloom.child_returns.inc();
            debug!(
                from = %self.peer_display_name(from),
                seq,
                overlap = format_args!("{:.3}", returned.overlap),
                bound = format_args!("{:.3}", returned.bound),
                sends_ago = returned.sends_ago,
                "FilterAnnounce from a tree child returns the filter we sent it"
            );
        }
        if let Some(turn) = turn {
            self.log_turn(&turn);
        }
    }

    /// Judge every tree child by what is held now.
    fn judge_children(&mut self) {
        if !self.guards_returns() {
            self.bloom_state.forget_returns();
            return;
        }
        let before = self.return_states();
        let max_fpr = self.config().node.bloom.max_inbound_fpr;
        let around = around(&self.peers, &self.tree_state);
        let now = crate::time::mono_ms();
        let (turns, paused) = self.bloom_state.judge_children(&around, max_fpr, now);
        if paused {
            self.metrics().bloom.child_pauses.inc();
        }
        for turn in &turns {
            self.log_turn(turn);
        }
        let after = self.return_states();
        for (child, (standing, _)) in &before {
            if !after.contains_key(child) && !turns.iter().any(|turn| turn.child == *child) {
                self.log_forgotten(child, *standing);
            }
        }
        for (child, (standing, alone)) in &after {
            if *alone != before.get(child).and_then(|(_, was)| *was) {
                self.log_merged(child, *standing, *alone);
            }
        }
    }

    /// Every child whose filter is a return.
    fn return_states(&self) -> BTreeMap<NodeAddr, ReturnState> {
        let bloom = &self.bloom_state;
        let why = if bloom.pausing() { "pause" } else { "limit" };
        let state = |peer: &NodeAddr| {
            let alone = bloom.child_view(peer) == ChildView::Alone;
            Some((*peer, (bloom.child_standing(peer)?, alone.then_some(why))))
        };
        self.peers.keys().filter_map(state).collect()
    }

    /// Log that what is merged for a looped child changed: from now on its
    /// address alone, for the reason `alone`, or its whole filter again. Nodes
    /// below it cannot be looked up from elsewhere in between. Of a child whose
    /// standing changed as well, [`Self::log_turn`] has told it.
    fn log_merged(&self, child: &NodeAddr, standing: Standing, alone: Option<&'static str>) {
        let child = self.peer_display_name(child);
        if let Some(why) = alone {
            debug!(%child, why, "Merging only the address of a looped tree child");
        } else if standing == Standing::Tainted {
            debug!(%child, "Merging the whole filter of a looped tree child again");
        }
    }

    /// Log that what was concluded about a child went with its place below us,
    /// and not because its filter became an honest one.
    pub(super) fn log_forgotten(&self, child: &NodeAddr, was: Standing) {
        debug!(
            child = %self.peer_display_name(child),
            %was,
            "A tree child that returned the filter we sent it left or restarted"
        );
    }

    /// Log what is concluded about a child: at WARN the first time in each
    /// interval that it is found to have a loop below it or another parent.
    /// The words are those of `show_bloom`. Monotonic: the interval compares
    /// two reads.
    fn log_turn(&mut self, turn: &Turn) {
        let name = |standing: Option<Standing>| {
            standing.map_or_else(|| "honest".to_string(), |standing| standing.to_string())
        };
        if turn.to.is_none() {
            debug!(
                child = %self.peer_display_name(&turn.child),
                was = %name(turn.from),
                "A tree child no longer returns the filter we sent it"
            );
            return;
        }
        macro_rules! log_turn {
            ($level:ident) => {
                $level!(
                    child = %self.peer_display_name(&turn.child),
                    was = %name(turn.from),
                    now = %name(turn.to),
                    "A tree child returns the filter we sent it"
                )
            };
        }
        let found = matches!(turn.to, Some(Standing::Tainted | Standing::Elsewhere));
        if found
            && self
                .bloom_state
                .warn_echo(&turn.child, crate::time::mono_ms())
        {
            log_turn!(warn);
        } else {
            log_turn!(debug);
        }
    }

    /// How much of the filter last sent to `from` the filter it announced
    /// contains, for a tree peer; `none` for a non-tree peer, or before
    /// anything was sent to it.
    fn overlap_with_sent(&self, from: &NodeAddr, got: &BloomFilter) -> diag::OrNone<diag::Ratio> {
        if self.tree_role(from) == diag::TreeRole::None {
            return diag::OrNone(None);
        }
        let sent = self.bloom_state.last_sent_filter(from);
        diag::OrNone(sent.and_then(|s| got.overlap(s)).map(diag::Ratio))
    }

    /// Read what `peer_addr`'s link shows about delivery of our frames: the
    /// session's identity and next send counter, and the last ReceiverReport
    /// accepted on it. `None` when the peer has no session. Both the filter
    /// and the tree announce resends read it.
    pub(super) fn link_evidence(&self, peer_addr: &NodeAddr) -> Option<LinkEvidence> {
        let peer = self.peers.get(peer_addr)?;
        let session = peer.noise_session()?;
        let rr = peer.mmp().and_then(|mmp| {
            let unsent = mmp.metrics.rr_unsent();
            mmp.metrics
                .rr_counters()
                .map(|(highest, received, reordered)| RrCounters {
                    highest,
                    received,
                    reordered,
                    unsent,
                })
        });
        Some(LinkEvidence {
            epoch: link_epoch(session),
            next_counter: session.current_send_counter(),
            rr,
        })
    }

    /// Mark for resend every peer whose outstanding announce the receiver
    /// reports show was lost, or could not confirm in time.
    fn check_announces(&mut self) {
        let now_ms = crate::time::mono_ms();
        let waiting: Vec<NodeAddr> = self
            .peers
            .keys()
            .filter(|addr| self.bloom_state.announce_outstanding(addr))
            .copied()
            .collect();
        for addr in waiting {
            let Some(link) = self.link_evidence(&addr) else {
                continue;
            };
            let counter = self.bloom_state.outstanding_counter(&addr);
            if let Some(reason) = self.bloom_state.check_announce(&addr, &link, now_ms) {
                debug!(
                    peer = %self.peer_display_name(&addr),
                    reason = ?reason,
                    counter = ?counter,
                    "Resending unconfirmed FilterAnnounce"
                );
            }
        }
    }

    /// Check bloom filter state on tick (called from event loop).
    ///
    /// Marks peers whose last announce was not confirmed delivered, then sends
    /// any pending debounced filter announces, so a resend goes out in the
    /// same tick through the ordinary send path.
    pub(super) async fn check_bloom_state(&mut self) {
        self.check_announces();
        self.send_pending_filter_announces().await;
    }
}
