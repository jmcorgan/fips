//! What passes between the rendezvous machine and its shell: the inputs it
//! takes, the actions it asks for, the answers to the node's requests, and
//! the ids that tie a result to the action that asked for it.
//!
//! Every id is an opaque counter the machine or the shell assigns and never
//! reuses: a `oneshot` sender, a socket or a relay subscription in the
//! machine's types would break its fence, so the shell keeps the map from
//! each id to the thing it names.

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use fips_core::utils::onlink::OnLinkPrefixes;

use nostr::event::Event;
use nostr::filter::Filter;
use nostr::key::PublicKey;
use nostr::types::RelayUrl;

use super::super::adverts::assemble::AdvertTransportSnapshot;
use super::super::error::Error;
use super::super::stun::candidates::InterfaceAddr;
#[cfg(test)]
use super::super::types::CachedOverlayAdvert;
use super::super::types::{FailureReply, NostrRefetchOutcome, OverlayEndpointAdvert};
use super::log::Log;

/// A relay operation, or a public-address observation, the machine started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReqId(pub u64);

/// A request from the node (or the relay client's authenticator) whose
/// answer someone is awaiting. The shell assigns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReplyId(pub u64);

/// A long-lived relay subscription. A retried subscribe names the same one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubId(pub u64);

/// A UDP socket the machine asked the shell to bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketId(pub u64);

/// A connect the node asked for. The shell assigns it and keeps the peer's
/// configuration under it, for the failure event the connect may end with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectId(pub u64);

/// What of the host a traversal reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// The candidates for this host's own addresses on a socket bound to
    /// `port`: the interface list, and the local address of each probe and
    /// of each wildcard bind on `port` (`stun::candidates`).
    Candidates { port: u16 },
    /// The on-link prefixes of this host's interfaces.
    OnLink,
}

/// What the shell read of the host, raw; the machine selects from it.
#[derive(Debug, Clone)]
pub enum Interfaces {
    /// The interface addresses in listing order, and each probe's and
    /// wildcard bind's local address, `None` where the read failed.
    Candidates {
        entries: Vec<InterfaceAddr>,
        observed: Vec<Option<IpAddr>>,
    },
    /// The on-link prefixes.
    OnLink(OnLinkPrefixes),
}

/// Which step of making a socket failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindStage {
    /// Binding `0.0.0.0:0`.
    Bind,
    /// Making it non-blocking.
    NonBlocking,
    /// Reading its local address.
    LocalAddr,
}

/// A peer's key and its canonical npub, the text the advert cache and the
/// failure state key it by. The shell derives both from the npub the node
/// gave, refusing a spelling that is not a NIP-19 npub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerKey {
    pub pubkey: PublicKey,
    pub npub: String,
}

/// How a relay operation with a deadline ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The client accepted it; `reached` relays took it, possibly none.
    Ok { reached: usize },
    /// The client refused it as a whole; the text is the client's error.
    Err(String),
    /// The deadline passed first.
    TimedOut,
}

/// What a fetch found: the events that match its filter, the newest few of
/// each relay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fetched {
    pub events: Vec<Event>,
    /// Whether a relay sent an event the filter does not match, which was
    /// left out of `events`.
    pub unmatched: bool,
    /// Whether a relay said it had sent every event it holds. Without that
    /// word, finding nothing is no sign that the relays hold nothing.
    pub answered: bool,
}

/// What the shell hands the machine.
#[derive(Debug)]
pub enum Input {
    /// Begin: subscribe, publish the inbox relay list, then the advert.
    Start,
    /// Stop. The machine asks for nothing more.
    Shutdown,
    /// An event a relay delivered: an advert, or a traversal signal.
    RelayEvent { relay: RelayUrl, event: Box<Event> },
    /// The subscribe `req` ended.
    SubscribeDone { req: ReqId, outcome: Outcome },
    /// `relay` ended our subscription `sub` with CLOSED, giving `reason`.
    SubscriptionClosed {
        relay: RelayUrl,
        sub: SubId,
        reason: String,
    },
    /// `relay` has sent every event it stored for `sub`, so it holds the
    /// subscription.
    SubscriptionHeld { relay: RelayUrl, sub: SubId },
    /// The reopening `req` ended.
    ReopenDone { req: ReqId, outcome: Outcome },
    /// The publish `req` ended.
    PublishDone { req: ReqId, outcome: Outcome },
    /// The fetch `req` ended: what the relays returned, or the client's
    /// error.
    FetchDone {
        req: ReqId,
        outcome: Result<Fetched, String>,
    },
    /// A relay asked for NIP-42 authentication.
    AuthChallenge {
        relay: RelayUrl,
        challenge: String,
        reply: ReplyId,
    },
    /// `socket` is bound at `local`, and its datagrams are being read.
    SocketBound { socket: SocketId, local: SocketAddr },
    /// Making `socket` failed at `stage`; the text is the I/O error's.
    BindFailed {
        socket: SocketId,
        stage: BindStage,
        error: String,
    },
    /// The lookup `req` gave `addrs`.
    Resolved { req: ReqId, addrs: Vec<SocketAddr> },
    /// The lookup `req` failed; the text is the I/O error's.
    ResolveFailed { req: ReqId, error: String },
    /// A datagram from `src` arrived on `socket`.
    Datagram {
        socket: SocketId,
        src: SocketAddr,
        bytes: Vec<u8>,
    },
    /// Receiving on `socket` failed; the text is the I/O error's, as its
    /// `Debug` prints it.
    RecvError { socket: SocketId, error: String },
    /// A send on `socket` to `dst` failed; the text is the I/O error's.
    SendFailed {
        socket: SocketId,
        dst: SocketAddr,
        error: String,
    },
    /// The node's advertisable transports. With a reply, the shell is
    /// waiting for the advert to be assembled from them.
    Transports {
        snapshot: Vec<AdvertTransportSnapshot>,
        reply: Option<ReplyId>,
    },
    /// The authors whose cached adverts survive a full cache.
    Protection(BTreeSet<String>),
    /// The canonical npubs of the configured peers that use Nostr
    /// traversal, whose offers are answered under [`Offers::Configured`].
    /// Replaces the set the machine held; until the first one arrives it
    /// holds none.
    ///
    /// [`Offers::Configured`]: super::super::params::Offers::Configured
    OfferPeers(BTreeSet<String>),
    /// A peer's advert endpoints, from the cache or else the relays.
    Endpoints { key: PeerKey, reply: ReplyId },
    /// A peer's advert endpoints from the cache alone. `npub` is canonical.
    CachedEndpoints { npub: String, reply: ReplyId },
    /// The cached adverts open discovery should consider.
    OpenDiscovery {
        max: usize,
        skip: BTreeSet<String>,
        reply: ReplyId,
    },
    /// Check a peer's advert on the relays again.
    Refetch { key: PeerKey, reply: ReplyId },
    /// Traverse to the peer the node configured as `npub`, in any spelling.
    Connect { npub: String, connect: ConnectId },
    /// Whether the node has room for another peer.
    Capacity(bool),
    /// A traversal to `npub` failed; answer with the decision.
    RecordFailure { npub: String, reply: ReplyId },
    /// A datagram from the address a traversal adopted for `npub` carried
    /// FMP version `peer_version`, not ours.
    VersionMismatch {
        npub: String,
        transport_id: String,
        remote_addr: String,
        peer_version: u8,
        our_version: u8,
    },
    /// What the read `req` found.
    Interfaces { req: ReqId, read: Interfaces },
    /// Answer when an answer whose `inReplyTo` is `nonce` is routed.
    #[cfg(test)]
    AwaitAnswer { nonce: String, reply: ReplyId },
    /// Answer once every earlier input has been handled.
    #[cfg(test)]
    Settle { reply: ReplyId },
    /// What the cache holds for `npub`, and the protected authors.
    #[cfg(test)]
    Inspect { npub: String, reply: ReplyId },
    /// Cache `advert` under `npub` as a fetched advert.
    #[cfg(test)]
    InsertAdvert {
        npub: String,
        advert: CachedOverlayAdvert,
        reply: ReplyId,
    },
    /// Use `relays` as the advert relays from now on.
    #[cfg(test)]
    SetAdvertRelays(Vec<String>),
}

/// What the machine asks the shell to do.
#[derive(Debug)]
pub enum Action {
    /// Open each subscription in order, under one deadline, and report one
    /// `SubscribeDone`: the first whole-call error, or `Ok`.
    Subscribe {
        req: ReqId,
        subs: Vec<(SubId, Vec<String>, Filter)>,
        timeout: Duration,
    },
    /// Drop each of `subs` on `relay` if the client still holds it there,
    /// and open it on that relay again, under one deadline; report
    /// `ReopenDone`: the first error, or `Ok`.
    Reopen {
        req: ReqId,
        relay: RelayUrl,
        subs: Vec<(SubId, Filter)>,
        timeout: Duration,
    },
    /// Send `event` to `relays`, within `timeout` if there is one, and
    /// report `PublishDone`.
    Publish {
        req: ReqId,
        relays: Vec<String>,
        event: Event,
        timeout: Option<Duration>,
    },
    /// Fetch the newest few events each of `relays` holds that match
    /// `filter`, waiting at most `timeout`, and report `FetchDone`.
    Fetch {
        req: ReqId,
        relays: Vec<String>,
        filter: Filter,
        timeout: Duration,
    },
    /// Bind a UDP socket on `0.0.0.0:0`, non-blocking, read its datagrams,
    /// and report `SocketBound` or `BindFailed`.
    Bind { socket: SocketId },
    /// Look `host` up, and report `Resolved` or `ResolveFailed`.
    Resolve { req: ReqId, host: String, port: u16 },
    /// Send `bytes` to `dst` on `socket`; report a failure as `SendFailed`.
    Send {
        socket: SocketId,
        dst: SocketAddr,
        bytes: Vec<u8>,
    },
    /// Stop reading `socket` and drop it.
    Close { socket: SocketId },
    /// Read what `read` names of the host, off the pump's task, and report
    /// `Interfaces`.
    ReadInterfaces { req: ReqId, read: Read },
    /// Stop reading `socket` and hand it to the node as a punched link to
    /// `peer_npub` at `remote`, for `session`. A connect's configuration
    /// is no longer needed.
    Adopt {
        socket: SocketId,
        session: String,
        peer_npub: String,
        remote: SocketAddr,
        connect: Option<ConnectId>,
    },
    /// The connect `connect` failed with `reason`; tell the node.
    Failed { connect: ConnectId, reason: String },
    /// The connect `connect` ended with nothing to tell the node: a
    /// traversal to the peer was already running.
    Release { connect: ConnectId },
    /// Complete a request.
    Reply { reply: ReplyId, payload: Reply },
    /// Log a line.
    Log(Log),
}

/// What the cache holds for one author, and the protected authors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(test)]
pub struct Inspection {
    pub created_at: Option<u64>,
    pub protected: BTreeSet<String>,
    /// The npubs whose offers are answered under a gating policy.
    pub offers: BTreeSet<String>,
    /// How many `Transports` inputs the machine has taken.
    pub transports: u64,
    /// How many `Capacity` inputs the machine has taken.
    pub capacity: u64,
}

/// The answer to a request.
#[derive(Debug)]
pub enum Reply {
    /// The NIP-42 authentication event, or why none was made.
    Auth(Result<Event, Error>),
    /// The advert has been assembled from the snapshot that asked.
    Assembled,
    /// A peer's advert endpoints.
    Endpoints(Result<Vec<OverlayEndpointAdvert>, Error>),
    /// A peer's cached advert endpoints, if any.
    CachedEndpoints(Option<Vec<OverlayEndpointAdvert>>),
    /// Open discovery's candidates: author, endpoints, `created_at`.
    OpenDiscovery(Vec<(String, Vec<OverlayEndpointAdvert>, u64)>),
    /// The refetch's outcome.
    Refetch(NostrRefetchOutcome),
    /// The failure decision.
    Failure(FailureReply),
    /// An answer was routed.
    #[cfg(test)]
    AnswerRouted,
    /// Every earlier input has been handled.
    #[cfg(test)]
    Settled,
    /// See [`Inspection`].
    #[cfg(test)]
    Inspected(Inspection),
}
