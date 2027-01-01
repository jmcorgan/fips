//! Shared test helpers for the lookup subsystem unit tests.

use sha2::Digest;

use crate::identity::{Identity, NodeAddr};
use crate::proto::coord::TreeCoordinate;
use crate::proto::lookup::{
    Eviction, LookupBackoff, LookupCount, LookupEffect, LookupForwardRateLimiter, LookupNote,
    LookupParams, LookupRequest, LookupResponse, LookupView, Lookups,
};
use crate::testutil::{TestEntropy, TestInstant, make_node_addr};
use crate::utils::counts::Counts;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use secp256k1::schnorr::Signature;

/// The settings of a test that is not about them: a ladder of two attempts,
/// three seconds each.
pub(in crate::proto::lookup) const PARAMS: LookupParams<'static> = LookupParams {
    ttl: 9,
    min_mtu: 0,
    recent_expiry_ms: 60_000,
    ladder: &[3, 3],
};

/// A node made up for a test, with these peers: each is `(addr, is_tree,
/// may_reach)`. Each link carries `mtu`. A clone shares the `tally` and what
/// was `placed`, so a test can change the node between two events and still
/// count over both.
#[derive(Clone)]
pub(in crate::proto::lookup) struct MockView {
    pub(in crate::proto::lookup) addr: NodeAddr,
    pub(in crate::proto::lookup) who: Identity<TestEntropy>,
    pub(in crate::proto::lookup) mtu: u16,
    pub(in crate::proto::lookup) coords: TreeCoordinate,
    pub(in crate::proto::lookup) peers: Vec<(NodeAddr, bool, bool)>,
    /// How many peers the node says it has, if not that many.
    pub(in crate::proto::lookup) peer_count: Option<usize>,
    pub(in crate::proto::lookup) tally: Tally,
    /// How often the node's place in the tree was read, as each request and
    /// answer it makes does once.
    pub(in crate::proto::lookup) placed: Rc<Cell<usize>>,
}

/// What the lookups counted, in order.
#[derive(Clone, Default)]
pub(in crate::proto::lookup) struct Tally(Rc<RefCell<Vec<LookupCount>>>);

impl Counts<LookupCount> for Tally {
    fn count(&self, what: LookupCount) {
        self.0.borrow_mut().push(what);
    }
}

impl MockView {
    /// The node at 0x99, the root of its tree.
    pub(in crate::proto::lookup) fn new(peers: Vec<(NodeAddr, bool, bool)>) -> Self {
        let addr = make_node_addr(0x99);
        Self {
            addr,
            who: Identity::generate(),
            mtu: 1400,
            coords: TreeCoordinate::root(addr),
            peers,
            peer_count: None,
            tally: Tally::default(),
            placed: Rc::default(),
        }
    }

    /// The same node with these peers instead.
    pub(in crate::proto::lookup) fn with(&self, peers: Vec<(NodeAddr, bool, bool)>) -> Self {
        Self {
            peers,
            ..self.clone()
        }
    }

    /// How often the lookups counted `what`.
    pub(in crate::proto::lookup) fn counted(&self, what: LookupCount) -> usize {
        self.tally.0.borrow().iter().filter(|w| **w == what).count()
    }
}

impl LookupView for MockView {
    fn addr(&self) -> NodeAddr {
        self.addr
    }

    fn coords(&self) -> &TreeCoordinate {
        self.placed.set(self.placed.get() + 1);
        &self.coords
    }

    fn peer_count(&self) -> usize {
        self.peer_count.unwrap_or(self.peers.len())
    }

    fn is_tree_peer(&self, addr: &NodeAddr) -> bool {
        self.peers
            .iter()
            .any(|(peer, tree, _)| peer == addr && *tree)
    }

    fn peers_reaching(&self, _: &NodeAddr) -> impl Iterator<Item = NodeAddr> {
        let reaching = self.peers.iter().filter(|(_, _, reaches)| *reaches);
        reaching.map(|(peer, ..)| *peer)
    }

    fn next_mtu(&self, peer: &NodeAddr) -> Option<u16> {
        let known = self.peers.iter().any(|(held, ..)| held == peer);
        known.then_some(self.mtu)
    }

    fn sign(&self, data: &[u8]) -> Signature {
        self.who.sign(data)
    }
}

/// A distinct target per `i`, beyond the 256 that `make_node_addr` gives.
pub(in crate::proto::lookup) fn distinct_addr(i: u32) -> NodeAddr {
    let mut bytes = [0u8; 16];
    bytes[..4].copy_from_slice(&i.to_be_bytes());
    NodeAddr::from_bytes(bytes)
}

pub(in crate::proto::lookup) fn make_request(ttl: u8) -> LookupRequest {
    let target = make_node_addr(0xAA);
    let origin = make_node_addr(0xBB);
    let origin_coords = TreeCoordinate::root(origin);
    LookupRequest::new(1, target, origin, origin_coords, ttl, 0)
}

/// Build a request with an explicit request_id and target.
pub(in crate::proto::lookup) fn make_request_id(
    request_id: u64,
    target: NodeAddr,
    ttl: u8,
) -> LookupRequest {
    let origin = make_node_addr(0xBB);
    let origin_coords = TreeCoordinate::root(origin);
    LookupRequest::new(request_id, target, origin, origin_coords, ttl, 0)
}

pub(in crate::proto::lookup) fn make_coords(ids: &[u8]) -> TreeCoordinate {
    TreeCoordinate::from_addrs(ids.iter().map(|&v| make_node_addr(v)).collect()).unwrap()
}

/// Who `effects` sends to, in order.
pub(in crate::proto::lookup) fn sent_to(effects: &[LookupEffect<TestInstant>]) -> Vec<NodeAddr> {
    let to = |effect: &LookupEffect<TestInstant>| match effect {
        LookupEffect::Send { to, .. } => Some(*to),
        _ => None,
    };
    effects.iter().filter_map(to).collect()
}

/// The notes among `effects`, in order.
pub(in crate::proto::lookup) fn notes(effects: &[LookupEffect<TestInstant>]) -> Vec<LookupNote> {
    let note = |effect: &LookupEffect<TestInstant>| match effect {
        LookupEffect::Note(note) => Some(note.clone()),
        _ => None,
    };
    effects.iter().filter_map(note).collect()
}

/// What became of a request that was handled with `effects`: its last note.
pub(in crate::proto::lookup) fn outcome(effects: &[LookupEffect<TestInstant>]) -> LookupNote {
    notes(effects).pop().expect("a request leaves a line")
}

/// The entry `effects` say was dropped to make room, if one was.
pub(in crate::proto::lookup) fn evicted(effects: &[LookupEffect<TestInstant>]) -> Option<Eviction> {
    let evicted = |note| match note {
        LookupNote::Evicted(evicted, _) => Some(evicted),
        _ => None,
    };
    notes(effects).into_iter().find_map(evicted)
}

/// Give `lookups` a request that came from `from` at `now`.
pub(in crate::proto::lookup) fn take(
    lookups: &mut Lookups<TestInstant>,
    request: &LookupRequest,
    from: &NodeAddr,
    view: &MockView,
    now: u64,
) -> Vec<LookupEffect<TestInstant>> {
    let payload = &request.encode()[1..];
    let counts = &view.tally;
    lookups.request(from, payload, &PARAMS, view, counts, TestInstant(now))
}

pub(in crate::proto::lookup) fn empty_lookups() -> Lookups<TestInstant> {
    Lookups::new(
        LookupBackoff::default(),
        LookupForwardRateLimiter::default(),
    )
}

/// Lookups whose backoff is armed (non-zero base/cap) so that a single
/// recorded failure suppresses the target: the default backoff is inert.
pub(in crate::proto::lookup) fn suppressing_lookups() -> Lookups<TestInstant> {
    Lookups::new(
        LookupBackoff::with_params(30, 300),
        LookupForwardRateLimiter::default(),
    )
}

/// Build a `LookupResponse` carrying a valid schnorr proof over its own
/// `proof_bytes`, factoring out the secp/sha256/sign_schnorr setup shared by
/// the wire response roundtrip tests. `path_mtu` is the default `u16::MAX`.
pub(in crate::proto::lookup) fn signed_response(
    request_id: u64,
    target: &NodeAddr,
    coords: &TreeCoordinate,
) -> LookupResponse {
    use secp256k1::Secp256k1;

    let secp = Secp256k1::new();
    let mut secret_bytes = [0u8; 32];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut secret_bytes);
    let secret_key = secp256k1::SecretKey::from_slice(&secret_bytes)
        .expect("32 random bytes is a valid secret key");
    let keypair = secp256k1::Keypair::from_secret_key(&secp, &secret_key);
    let proof_data = LookupResponse::proof_bytes(request_id, target, coords);
    let digest: [u8; 32] = sha2::Sha256::digest(&proof_data).into();
    let sig = secp.sign_schnorr(&digest, &keypair);
    LookupResponse::new(request_id, *target, coords.clone(), sig)
}
