//! What goes into the node's lookups and what comes out: the view they read
//! the node by, their settings, the effects and steps they ask for, the lines
//! they have logged and what they count. All of it is plain data but the view,
//! which the host implements.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::identity::{NodeAddr, PeerKey};
use crate::proto::probe::LookupOutcomeKind;
use crate::proto::stp::TreeCoordinate;
use secp256k1::schnorr::Signature;

/// What the lookups read of the rest of the node.
///
/// The host implements it over its live tables, so the lookups name none of
/// them and are tested with a view made up for the test. Reading it changes
/// nothing.
pub trait LookupView {
    /// This node's address.
    fn addr(&self) -> NodeAddr;
    /// This node's place in the tree.
    fn coords(&self) -> &TreeCoordinate;
    /// How many peers the node has.
    fn peer_count(&self) -> usize;
    /// Is `addr` a spanning-tree peer (parent or child)?
    fn is_tree_peer(&self, addr: &NodeAddr) -> bool;
    /// Peers whose bloom filter may reach `target` (i.e. `may_reach(target)`).
    /// Read one by one, so that to ask whether there is any makes no list.
    fn peers_reaching(&self, target: &NodeAddr) -> impl Iterator<Item = NodeAddr>;
    /// Is this node a Leaf? A Leaf passes no request on.
    fn is_leaf(&self) -> bool;
    /// Does `peer` advertise the Full profile? A request goes to no other.
    fn is_full(&self, peer: &NodeAddr) -> bool;
    /// Does the link to `peer` carry frames of `min_mtu`? 0 asks for nothing,
    /// and a peer whose link is not known is not left out.
    fn meets_mtu(&self, peer: &NodeAddr, min_mtu: u16) -> bool;
    /// The largest frame the link to `peer` carries, if both are known.
    fn next_mtu(&self, peer: &NodeAddr) -> Option<u16>;
    /// This node's signature over `data`.
    fn sign(&self, data: &[u8]) -> Signature;
}

/// What the lookups count, in counters the host keeps
/// ([`Counts`](crate::utils::counts::Counts)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupCount {
    /// A request came.
    RequestReceived,
    /// One was forgotten to make room for another.
    RequestEvicted,
    /// One was for this node, and is answered.
    RequestForUs,
    /// One was to be passed on and not too soon, whether or not a peer could
    /// take it.
    RequestForwarded,
    /// No peer could take it.
    RequestNoPeer,
    /// It went outside the tree.
    RequestFallback,
    /// Its peer asked for the same target a moment ago.
    RequestTooSoon,
    /// A request of this node's was made.
    LookupInitiated,
    /// A lookup did not start, since one was pending for its target.
    LookupDeduplicated,
    /// One did not start, since its target failed too recently.
    LookupSuppressed,
    /// One did not start, since no peer may reach its target.
    LookupUnclaimed,
    /// One ended unanswered.
    LookupTimedOut,
    /// A response came.
    ResponseReceived,
    /// One was passed back.
    ResponseForwarded,
    /// One answered a request of this node's.
    ResponseAccepted,
    /// The path MTU of one was too small to be one.
    ResponseMtuBelowFloor,
    /// A request or a response was refused.
    Refused(LookupReject),
}

/// Why a lookup did not start, and its line.
pub type LookupRefusal = (LookupOutcomeKind, LookupNote);

/// Why a request or a response is refused.
///
/// Each has a counter of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LookupReject {
    /// `LookupRequest::decode` returned an error.
    ReqDecodeError,
    /// Request `request_id` already seen: dedup and loop protection.
    ReqDuplicate,
    /// A request this node originated, flooded to its bloom-matching tree
    /// peers and circulated back to it by one of them. Dropped without being
    /// recorded, so the answer is accepted here rather than reverse-path
    /// forwarded to the peer that looped it.
    ///
    /// **This can occur in healthy operation**: a bloom false positive is
    /// enough to send a copy back, so the rate rises with the bloom fill
    /// ratio. It is counted apart from [`Self::ReqDuplicate`] by cause: this
    /// is the node's own fan-out returning, while `ReqDuplicate` is a request
    /// id the node has already recorded, seen again. Neither identifies the
    /// peer that delivered the copy.
    ReqOwnLoopback,
    /// This node is the lookup target, but the link peer the request
    /// arrived from has spent its signing budget. Answering costs a fresh
    /// Schnorr signature per request, so the budget bounds what one
    /// neighbour can make this node sign.
    ReqSignRateLimited,
    /// Request arrived with TTL=0: no more forwarding hops allowed.
    ReqTtlExhausted,
    /// `LookupResponse::decode` returned an error.
    RespDecodeError,
    /// Response arrived for an originated request but the target's
    /// public key was not in the identity cache, so the proof cannot
    /// be verified.
    RespIdentityMiss,
    /// Response proof signature failed verification.
    RespProofFailed,
    /// Response arrived on the originator path but carries no
    /// `request_id` this node has outstanding for the named target, so
    /// it answers no lookup of ours. Expected to be nonzero in healthy
    /// operation: the request is flooded to every qualifying tree peer,
    /// so duplicate replies land here after the first is accepted.
    RespUnsolicited,
}

/// The settings a lookup is decided by, read at each event.
pub struct LookupParams<'a> {
    /// How many hops a request of this node's may go.
    pub ttl: u8,
    /// The smallest link a request of this node's may be passed on over, or 0
    /// for any.
    pub min_mtu: u16,
    /// How long a request taken from another is remembered.
    pub recent_expiry_ms: u64,
    /// How long each attempt waits for its answer, in seconds.
    pub ladder: &'a [u64],
}

/// What the lookups ask the node to do.
#[derive(Clone, Debug, PartialEq)]
pub enum LookupEffect<I> {
    /// Nothing: the lookups go on with this step when the queue reaches it.
    Step(LookupStep<I>),
    /// Send `bytes` to `to` over its link. They are shared, so a request that
    /// goes to several peers is encoded once.
    Send {
        to: NodeAddr,
        bytes: Arc<[u8]>,
        what: LookupSend,
    },
    /// Give up what is held for `target`, whose lookup has ended unanswered,
    /// for the `failures`th time in a row if failures are counted.
    Unreachable {
        target: NodeAddr,
        failures: Option<u32>,
    },
    /// Keep `target`'s place in the tree, which its answer at `now` proved,
    /// and the path MTU that came with it if that is one to go by.
    CacheCoords {
        target: NodeAddr,
        coords: TreeCoordinate,
        path_mtu: Option<u16>,
        now: I,
    },
    /// Hold what is sent to `target`, whose key is `key`, to this path MTU,
    /// learned at `now`, unless it is held to less. `now` is that of the
    /// [`Self::CacheCoords`] before it, because the clamp this feeds must not
    /// outlive the route it was learned with.
    WritePathMtu {
        target: NodeAddr,
        key: PeerKey,
        path_mtu: u16,
        now: I,
    },
    /// Send the coordinates again with the next frames of a session to this
    /// target, if one is established.
    ResetWarmup(NodeAddr),
    /// Send what is held for this target, which has a route now.
    RetryHeld(NodeAddr),
    /// Log this.
    Note(LookupNote),
}

/// A part of a tick that is decided when the queue reaches it, and not when
/// the tick starts, so that it sees what the parts before it did.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LookupStep<I> {
    /// Send the `attempt`th request for `target`.
    Retry { target: NodeAddr, attempt: u8 },
    /// Give the lookup for `target` up. The count of its failures is `None`
    /// while the back-off is off, since none is recorded then.
    GiveUp {
        target: NodeAddr,
        failures: Option<u32>,
    },
    /// See whether a table is full, for a tick that started at `now`.
    Sweep { now: I },
}

/// What a [`LookupEffect::Send`] carries, for the line of one that fails.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LookupSend {
    /// A request of this node's.
    Request,
    /// Another node's request, passed on.
    Forward,
    /// This node's answer to a request for it.
    Answer,
    /// Another node's answer, passed back.
    Relay,
}

/// A request or a response as it came: what most lines about one name.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Seen {
    pub request_id: u64,
    /// The peer it came from.
    pub from: NodeAddr,
    pub target: NodeAddr,
}

/// Why a response to a request this node transited cannot be its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ineligibility {
    /// It names a target other than the request's.
    OtherTarget,
    /// It came from a peer the request was not sent to.
    NotSentTo,
}

impl Ineligibility {
    /// The `reason` value the shell logs for this refusal.
    pub fn token(self) -> &'static str {
        match self {
            Self::OtherTarget => "other-target",
            Self::NotSentTo => "not-sent-to",
        }
    }
}

/// One dedup-cache entry dropped to make room for an arriving request.
///
/// Told to the shell in [`LookupNote::Evicted`], which logs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eviction {
    /// The `request_id` that was dropped. Its reverse path is gone: a
    /// response still in flight for it will be treated as unsolicited.
    pub request_id: u64,
    /// The link peer charged for the eviction — the one whose oldest entry
    /// this was, which is not necessarily the peer being admitted.
    pub peer: NodeAddr,
    /// The per-peer share in force at the time, for the log line.
    pub share: usize,
    /// How long the entry had been cached, on the cache's own clock.
    /// `None`, as is `answered`, only if the cache index had drifted and
    /// held an id the cache did not.
    pub age_ms: Option<u64>,
    /// Whether a response had already gone back on the entry's reverse
    /// path. False with an age inside the dedup window means a response
    /// still in flight has lost its way back.
    pub answered: Option<bool>,
}

/// A line for the log. The shell has the text and level of each.
#[derive(Clone, Debug, PartialEq)]
pub enum LookupNote {
    /// One is already pending for this target.
    Pending(NodeAddr),
    /// This target failed so many times that it is not looked up yet.
    HeldBack(NodeAddr, u32),
    /// No peer may reach this target.
    Unclaimed(NodeAddr),
    /// A request of this node's was made, for `asked` of its `peers`.
    Started {
        request_id: u64,
        target: NodeAddr,
        ttl: u8,
        asked: usize,
        peers: usize,
    },
    /// No peer could be asked for this target, so its lookup has ended.
    NobodyAsked(NodeAddr),
    /// This attempt for this target was sent.
    Retried(NodeAddr, u8),
    /// A request from this peer could not be read, for this reason.
    BadRequest(NodeAddr, String),
    /// This request was forgotten to remember one from this peer.
    Evicted(Eviction, NodeAddr),
    /// This request was taken before.
    Repeated(Seen),
    /// This request is this node's own, sent round to it.
    OwnReturned(Seen),
    /// This request is for this node, and its peer's signing budget is spent.
    BudgetSpent(Seen),
    /// This request is for this node.
    ForUs { request_id: u64, origin: NodeAddr },
    /// The answer to it goes back to `next_hop`.
    Answering {
        request_id: u64,
        origin: NodeAddr,
        next_hop: NodeAddr,
        path_mtu: u16,
    },
    /// This request has no hop left.
    OutOfHops(Seen),
    /// This request's peer asked for the same target a moment ago.
    TooSoon(Seen),
    /// No peer can be passed this request.
    NobodyToPassTo(Seen),
    /// This request goes to these peers, which are outside the tree if it is
    /// by the `fallback`.
    PassedOn {
        seen: Seen,
        origin: NodeAddr,
        ttl: u8,
        to: Vec<NodeAddr>,
        fallback: bool,
    },
    /// The forward limiter evicts entries.
    ForwardsFull,
    /// A response from this peer could not be read, for this reason.
    BadResponse(NodeAddr, String),
    /// This response has been passed back before.
    AlreadyRelayed(Seen),
    /// This response cannot be the answer to the request it names.
    NotAnAnswer(Seen, Ineligibility),
    /// This response goes back to `next_hop`.
    Relayed {
        seen: Seen,
        next_hop: NodeAddr,
        path_mtu: u16,
    },
    /// This response answers nothing asked. Whether its request is one that was
    /// lately forgotten to make room.
    Unsolicited(Seen, bool),
    /// The target's key is not known, so its answer cannot be checked.
    KeyUnknown(Seen),
    /// The target's key did not sign this answer.
    BadProof(Seen),
    /// This answer holds.
    Found {
        seen: Seen,
        depth: usize,
        path_mtu: u16,
    },
    /// This answer's path MTU is too small to be one, so it is left out.
    MtuBelowFloor(Seen, u16),
    /// The failure table evicts entries.
    FailuresFull,
    /// The failure table has room again, after evicting this many.
    FailuresOver(u64),
    /// The forward limiter has room again, after evicting this many.
    ForwardsOver(u64),
}
