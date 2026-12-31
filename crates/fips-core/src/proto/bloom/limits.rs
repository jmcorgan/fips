//! v1 bloom filter sizing constants (the tunables).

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
/// child's filter is tested for giving it back
/// ([`BloomFilter::echoes`](super::BloomFilter::echoes)).
///
/// About 26 entries at k=5. Below it an honest child can contain every sent
/// bit by chance: a 5-bit filter (one address) is fully covered at the cap's
/// fill 0.7248 with probability 0.2. A returned filter below the floor adds
/// at most about 26 entries upward, which is bounded.
#[doc(hidden)]
pub const ECHO_MIN_BITS: usize = 128;

/// How many distinct filters sent to each peer are kept to find returns.
///
/// A tree child whose view lags can return an earlier filter we sent it
/// rather than the latest. A return of a filter older than the history is
/// not found. Costs one filter (1 KB) per kept filter per peer.
pub const SENT_HISTORY: usize = 4;

/// How long after a finding about a child that gives our filter back is
/// logged at WARN the later ones about that child are logged at DEBUG, in
/// milliseconds. The `bloom.child_returns` counter counts every return.
#[doc(hidden)]
pub const ECHO_WARN_MS: u64 = 300_000;

/// How much of a filter we sent a child's filter must hold to be a return, as
/// a share of what the fill of the child's filter does not explain by chance.
///
/// Half: a return can lack this node's own branch for some seconds after the
/// node changed its parent, or another region that is moving. A chance match
/// costs a real child [`DOUBT_MS`] with its earlier filter, not a refusal.
pub(super) const RETURN_SHARE: f64 = 0.5;

/// How long a child whose filter is a return is doubted: longer than a move
/// takes to settle over several hops at one tick each.
pub(super) const DOUBT_MS: u64 = 10_000;

/// How long another peer's claim of a child must be missing before the child
/// is taken for ours again: longer than a short loss of the link to our
/// parent.
pub(super) const UNSEEN_MS: u64 = 30_000;

/// How long after a return began a declaration naming us as parent counts:
/// it then came after the return on a link that reorders.
pub(super) const CONFIRM_AFTER_MS: u64 = 2_000;

/// How long such a declaration counts. A node with at least two peers repeats
/// its declaration at each re-evaluation of its parent, every 60 s by default:
/// two and a half times that, so one may be lost.
pub(super) const CONFIRM_FOR_MS: u64 = 150_000;

/// How many bits a tainted child alone must have added since the last pause
/// for the next: about 110 entries in a filter that holds 500, 155 in one
/// that holds 1,000.
pub(super) const PAUSE_ADDED_BITS: usize = 400;

/// How close to what it added before a tainted child must come for a pause to
/// have gone round the loop: half of [`PAUSE_ADDED_BITS`].
pub(super) const PAUSE_CLEARED_BITS: usize = PAUSE_ADDED_BITS / 2;

/// How long after that the pause still runs, for a second and slightly longer
/// way round, or an announce that comes late.
pub(super) const PAUSE_CLEARED_MS: u64 = 1_000;

/// The least time from the end of a pause to the start of the next. In a mesh
/// of 1,000 nodes of which three are replaced each second, a loop brings the
/// filter to 1.3 times its proper size about 85 to 100 s after a pause, and
/// each pause costs lookups.
pub(super) const PAUSE_GAP_MS: u64 = 90_000;

/// How long a pause lasts when the child does not show that it went round:
/// less than the time over which a lookup makes its attempts.
pub(super) const PAUSE_MS: u64 = 8_000;

/// How long a pause is watched, and lasts at most when an earlier one was
/// seen to take longer than [`PAUSE_MS`] to go round.
pub(super) const PAUSE_LONGEST_MS: u64 = 16_000;

/// How far under our own acceptance limit the filters we send are kept: about
/// 27 entries that a neighbour may know before we do.
pub(super) const LIMIT_SPARE_BITS: usize = 37;
