//! v1 bloom filter sizing constants and the child echo check's limits (the
//! tunables).

use crate::proto::mmp::delivery::FALLBACK_MS;

/// Default filter size in bits (1KB = 8,192 bits).
///
/// Sized for ~800-1,600 entries. FPR ~0.05% at 400 entries, ~0.9% at 800.
/// This is v1 protocol default (size_class=1).
pub const DEFAULT_FILTER_SIZE_BITS: usize = 8192;

/// Default number of hash functions.
///
/// k=5 is optimal at ~1,200 entries and a good compromise for 800-1,600.
/// At 400 entries: FPR ~0.05%. At 800 entries: FPR ~0.9%.
pub const DEFAULT_HASH_COUNT: u8 = 5;

/// The v1 acceptance cap on a filter's false-positive rate.
///
/// The default for `node.bloom.max_inbound_fpr`. Only a receiver applies a
/// cap: a sender sends its outgoing filter whatever its fill. 0.20 is fill
/// 0.7248 at k=5, about 2,114 entries.
pub const ACCEPT_FPR_CAP: f64 = 0.20;

/// Size class for v1 protocol (1 KB filters).
pub const V1_SIZE_CLASS: u8 = 1;

/// Fewest set bits a filter we sent a tree child must have before that
/// child's announce is checked for echoing it back
/// ([`BloomFilter::echoes`](super::BloomFilter::echoes)).
///
/// About 26 entries at k=5. Below it an honest child can contain every sent
/// bit by chance: a 5-bit filter (one address) is fully covered at the cap's
/// fill 0.7248 with probability 0.2. At 128 bits, with the default threshold
/// 0.8, an honest filter at cap fill crosses the bound (121 of 128 bits) with
/// probability about 1.6e-10 per announce. A returned filter below the floor
/// adds at most about 26 entries upward, which is bounded.
#[doc(hidden)]
pub const ECHO_MIN_BITS: usize = 128;

/// How many distinct filters sent to each peer are kept for the child echo
/// check.
///
/// A tree child whose view lags can return an earlier filter we sent it
/// rather than the latest, so an announce is tested against each kept filter
/// with the same bound. Each comparison keeps its own false-cross chance, so
/// across the history the chance is at most this many times one comparison's
/// (`crates/fips-core/src/proto/bloom/README.md` gives the figures). An echo
/// of a filter older than the history, or replaced [`ECHOAGE_MS`] ago, still
/// passes. Costs one filter (1 KB) per kept filter per peer.
pub const SENT_HISTORY: usize = 4;

/// How long after a filter sent to a peer was replaced the child echo check
/// still tests against it, and how long a filter it refused is held before it
/// can be accepted, in milliseconds: 99 s.
///
/// An honest child whose subtree this node used to reach another way returns
/// most of what it was sent, exactly as an echo does. Time tells them apart:
/// an echo follows the filters it is built from, so a real one soon returns
/// the newest instead. The age runs from when the filter was replaced and not
/// from when it was sent, because a child builds on it for as long as it is
/// the newest.
///
/// A filter reaches a child's own announce over at least three crossings:
/// this node to the child, the child to another node, and that node back to
/// the child. One crossing takes at most about 33 s when its announce is lost
/// once: [`FALLBACK_MS`] until the resend falls due, a tick (1 s) to send it,
/// a tick and the 500 ms debounce before the receiver sends on, and 500 ms of
/// link delay.
pub const ECHOAGE_MS: u64 = 3 * (FALLBACK_MS + 3_000);

/// How long after a child echo refusal from a peer is logged at WARN the
/// later refusals from that peer are logged at DEBUG, in milliseconds.
///
/// Most peers that trip the guard do so transiently: a child that changed
/// parent sends its next filter, the one it sends a non-parent, before its
/// TreeAnnounce reaches us, and the burst ends when the announce lands,
/// usually within a minute. A lasting one can refuse hundreds an hour. A
/// refusal cannot tell the two apart when it happens, so the first refusal
/// in each interval is a warning and the rest are not.
/// The `bloom.child_role_rejected` counter counts every refusal.
#[doc(hidden)]
pub const ECHO_WARN_MS: u64 = 300_000;
