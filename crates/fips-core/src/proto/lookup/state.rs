//! The entries `core.rs` keeps for the lookups in flight and for the requests
//! of others, and the table of the latter with its bound.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use super::effect::{Eviction, Seen};
use super::limits::MAX_RECENT_LOOKUP_REQUESTS;
use crate::identity::NodeAddr;
use crate::time::{Instant, millis};
use core::time::Duration;

/// How many distinct responses one recent request remembers having relayed.
///
/// This is a duplicate filter, not a ceiling: a response whose proof digest
/// is not in the memory is relayed however many have gone before, because a
/// ceiling of N lets a forger who answers first N times block the genuine
/// response again. What it bounds is a copy of one response coming round a
/// reverse-path cycle: that copy is relayed once while its digest is
/// remembered, so it can come round again only after this many other
/// distinct responses for the same request have passed this node. The honest
/// load is one response per request, plus the duplicates a flood that
/// reached the target by several paths sends back; no measured basis beyond
/// that. Each slot costs eight bytes in every entry of the dedup cache that
/// has relayed that many responses; lowering it lets fewer distinct responses
/// push a looping copy out of the memory.
pub(crate) const MAX_RELAYED_DIGESTS: usize = 8;

/// Recent request tracking for dedup and reverse-path forwarding.
///
/// When a LookupRequest is forwarded through a node, the node stores the
/// request_id, which peer sent it, and which peers it was sent on to. When a
/// LookupResponse for it arrives from one of those peers naming the same
/// target, it is forwarded back to the sender (reverse-path forwarding). The
/// `relayed` memory keeps one response from being relayed twice, which is
/// what stops a response routing loop.
#[derive(Clone, Debug)]
pub struct RecentRequest<I> {
    /// The peer who sent this request to us.
    pub from_peer: NodeAddr,
    /// The target the request names. A response naming another is not an
    /// answer to it.
    pub target: NodeAddr,
    /// When we received this request.
    pub timestamp: I,
    /// The link peers this node sent the request on to, fixed when it was
    /// forwarded and empty if it was not. Only these can answer it: the set
    /// is recorded rather than read from the live filters when a response
    /// arrives, because a filter announced after the forward is a claim made
    /// by a node that already knows the request id and target.
    pub forwarded_to: Vec<NodeAddr>,
    /// Proof digests of the responses relayed for this request, oldest
    /// first, at most `MAX_RELAYED_DIGESTS`, eight.
    pub relayed: VecDeque<[u8; 8]>,
}

impl<I: Instant> RecentRequest<I> {
    pub fn new(from_peer: NodeAddr, target: NodeAddr, timestamp: I) -> Self {
        Self {
            from_peer,
            target,
            timestamp,
            forwarded_to: Vec::new(),
            relayed: VecDeque::new(),
        }
    }

    /// Check if this entry has expired (older than expiry_ms).
    pub(crate) fn is_expired(&self, now: I, expiry_ms: u64) -> bool {
        now.saturating_duration_since(self.timestamp) > Duration::from_millis(expiry_ms)
    }

    /// Remember that a response with `digest` was relayed for this request.
    /// Returns false, and changes nothing, when one already was.
    pub(crate) fn note_relayed(&mut self, digest: [u8; 8]) -> bool {
        if self.relayed.contains(&digest) {
            return false;
        }
        if self.relayed.len() >= MAX_RELAYED_DIGESTS {
            self.relayed.pop_front();
        }
        self.relayed.push_back(digest);
        true
    }
}

/// How many outstanding `request_id`s one pending lookup remembers.
///
/// Bounds the per-target correlator at eight u64s. The retry ladder
/// (`node.lookup.attempt_timeouts_secs`) is operator configuration and can
/// be longer than this, so the recorder evicts the oldest id rather than
/// refusing the newest: dropping the newest would discard the id most likely
/// to be answered and fail a healthy lookup. Raising this costs eight bytes
/// per extra attempt on every pending target and widens the set of ids a late
/// response may still match; lowering it means a reply to an early attempt on
/// a long ladder is dropped as unsolicited.
const MAX_RECORDED_IDS: usize = 8;

/// Tracks a pending lookup with retry state, on instants of type `I`.
pub struct PendingLookup<I> {
    /// When the lookup was first initiated.
    pub initiated: I,
    /// When the last attempt was sent.
    pub last_sent: I,
    /// Current attempt number (1 = initial, 2 = first retry, ...).
    pub attempt: u8,
    /// `request_id`s issued for this target, oldest first, capped at
    /// `MAX_RECORDED_IDS`. A response is only acted on when it carries one
    /// of these, which is what makes the accept path solicited. The entry
    /// itself is dropped at ladder timeout, so this set needs no expiry.
    pub ids: Vec<u64>,
}

impl<I: Instant> PendingLookup<I> {
    pub fn new(now: I) -> Self {
        Self {
            initiated: now,
            last_sent: now,
            attempt: 1,
            ids: Vec::new(),
        }
    }

    /// Remember a `request_id` just put on the wire for this target.
    pub fn record(&mut self, request_id: u64) {
        if self.ids.contains(&request_id) {
            return;
        }
        if self.ids.len() >= MAX_RECORDED_IDS {
            self.ids.remove(0);
        }
        self.ids.push(request_id);
    }

    /// Whether `request_id` is one this node issued for this target.
    pub fn matches(&self, request_id: u64) -> bool {
        self.ids.contains(&request_id)
    }
}

/// Floor under one link peer's share of the dedup cache.
///
/// A peer's share is the cache size divided by the current link-peer count,
/// and this is what stops that share collapsing to nothing on a node with
/// very many links. It is a cap and not a reservation: shares can sum past
/// the cache size, in which case the peer holding the most entries pays for
/// the next admission. Raising it lets one busy neighbour hold more of the
/// cache; lowering it clips a genuine transit burst.
pub const MIN_RECENT_PER_PEER: usize = 64;

/// How many evicted request ids [`RecentRequests::was_evicted`] remembers.
///
/// A fixed ring, 8 KiB, so its memory does not grow with the eviction rate,
/// which a flooding peer chooses. A response arriving after more evictions
/// than this since its own is not recognised as one lost to eviction, so the
/// diagnostic undercounts under heavy eviction.
pub(crate) const EVICTED_KEPT: usize = 1024;

/// The requests lately taken from others, on instants of type `I`: the dedup
/// cache, which is also the reverse path of their answers.
pub struct RecentRequests<I> {
    /// The requests, by `request_id`.
    pub requests: BTreeMap<u64, RecentRequest<I>>,
    /// Arrival-order index over `requests`, partitioned by the link peer each
    /// request arrived from. The cache is full-then-evict rather than
    /// full-then-refuse, and this is what lets an eviction be charged to the
    /// peer that filled the cache instead of to whoever happens to be oldest.
    /// `now` is nondecreasing across inserts, so each deque is in arrival
    /// order and its front is that peer's oldest entry.
    ///
    /// The index and the cache are two containers where there was one, so they
    /// must be maintained together: every entry comes and goes through
    /// `record`, `evict_oldest_from` or [`Self::purge`], which keep the two
    /// level. A drifted index evicts the wrong entry, or none at all.
    pub by_peer: BTreeMap<NodeAddr, VecDeque<u64>>,
    /// The most recently evicted request ids, oldest first, at most
    /// [`EVICTED_KEPT`]. Read only by diagnostics.
    evicted: VecDeque<u64>,
}

impl<I: Instant> RecentRequests<I> {
    pub(super) fn new() -> Self {
        Self {
            requests: BTreeMap::new(),
            by_peer: BTreeMap::new(),
            evicted: VecDeque::new(),
        }
    }

    /// Evict an entry if admitting one more request would put the peer `from`
    /// over its share, or the cache over its capacity, and tell which.
    ///
    /// Who pays is the whole point. Over its own share a peer pays for itself,
    /// and at global capacity the peer holding the most entries pays, so a
    /// light peer's reverse path is never taken to admit a heavy one and extra
    /// identities buy a flooder proportionally less. Nothing is evicted while
    /// the peer is under its share and the cache is under capacity.
    pub(super) fn make_room(
        &mut self,
        from: &NodeAddr,
        peer_count: usize,
        now: I,
    ) -> Option<Eviction> {
        let share = Self::peer_share(peer_count);
        let victim = if self.peer_entries(from) >= share {
            *from
        } else if self.requests.len() >= MAX_RECENT_LOOKUP_REQUESTS {
            // Never charge the arriving peer when it is under its share: charge
            // whoever is holding the most.
            self.heaviest_peer()?
        } else {
            return None;
        };
        let (request_id, entry) = self.evict_oldest_from(&victim)?;
        Some(Eviction {
            request_id,
            peer: victim,
            share,
            age_ms: entry
                .as_ref()
                .map(|e| millis(now.saturating_duration_since(e.timestamp))),
            answered: entry.map(|e| !e.relayed.is_empty()),
        })
    }

    /// One link peer's share of the dedup cache at the current peer count.
    ///
    /// The share tracks the peer count rather than being pinned to a number
    /// a many-peer node outgrows, with `MIN_RECENT_PER_PEER` as its floor.
    /// `peer_count` is supplied by the caller: the cache knows only the peers
    /// it has requests from.
    pub(crate) fn peer_share(peer_count: usize) -> usize {
        (MAX_RECENT_LOOKUP_REQUESTS / peer_count.max(1)).max(MIN_RECENT_PER_PEER)
    }

    /// How many cached entries `peer` currently holds.
    pub fn peer_entries(&self, peer: &NodeAddr) -> usize {
        self.by_peer.get(peer).map_or(0, VecDeque::len)
    }

    /// The link peer holding the most cached entries, if any.
    ///
    /// Ties resolve to the highest `NodeAddr`, because `max_by_key` keeps the
    /// last maximum and the index is ordered. Arbitrary but deterministic:
    /// nothing about the policy depends on which of two equally heavy peers
    /// pays, only that the choice does not vary run to run.
    fn heaviest_peer(&self) -> Option<NodeAddr> {
        self.by_peer
            .iter()
            .max_by_key(|(_, ids)| ids.len())
            .map(|(peer, _)| *peer)
    }

    /// Record a request for dedup and reverse-path forwarding, indexing it
    /// under the link peer it arrived from.
    ///
    /// The caller has already established that `request_id` is not cached; a
    /// duplicate must not reach here, or the index would hold it twice.
    pub(crate) fn record(&mut self, seen: Seen, now: I) {
        let Seen {
            request_id,
            from,
            target,
        } = seen;
        self.requests
            .insert(request_id, RecentRequest::new(from, target, now));
        self.by_peer.entry(from).or_default().push_back(request_id);
    }

    /// Drop `peer`'s oldest cached entry, returning the evicted `request_id`
    /// and the entry, and remember the id for [`Self::was_evicted`]. The
    /// entry is `None` only if the index has drifted from the cache.
    ///
    /// Returns `None` when the peer holds nothing, which the eviction policy
    /// treats as "no room could be made" rather than as an error.
    fn evict_oldest_from(&mut self, peer: &NodeAddr) -> Option<(u64, Option<RecentRequest<I>>)> {
        let ids = self.by_peer.get_mut(peer)?;
        let evicted = ids.pop_front()?;
        if ids.is_empty() {
            self.by_peer.remove(peer);
        }
        let entry = self.requests.remove(&evicted);
        if self.evicted.len() == EVICTED_KEPT {
            self.evicted.pop_front();
        }
        self.evicted.push_back(evicted);
        Some((evicted, entry))
    }

    /// Whether `request_id` is among the last `EVICTED_KEPT` ids evicted
    /// to make room. Expiry purges are not evictions and are not counted.
    pub fn was_evicted(&self, request_id: u64) -> bool {
        self.evicted.contains(&request_id)
    }

    /// Purge expired dedup entries, from the cache and the index together.
    ///
    /// The index is rebuilt from what survived rather than aged on its own
    /// clock, so the two cannot drift apart: an id is indexed if and only if
    /// the cache still holds it, and a peer disappears from the index when
    /// its last entry does.
    pub fn purge(&mut self, now: I, expiry_ms: u64) {
        self.requests
            .retain(|_, entry| !entry.is_expired(now, expiry_ms));
        let recent = &self.requests;
        self.by_peer.retain(|_, ids| {
            ids.retain(|id| recent.contains_key(id));
            !ids.is_empty()
        });
    }
}
