//! Typed rejection reasons for silent-rejection sites across the node.
//!
//! Every rejection-and-return path in the node should classify its
//! reason with these types and record it, so operators can see *what*
//! is being rejected via stats counters rather than via log scraping.
//! Where a reason is recorded depends on its family:
//!
//! - Session, handshake, MMP and transport reasons are wrapped in a
//!   [`RejectReason`] and passed to
//!   [`NodeStats::record_reject`](crate::node::stats::NodeStats::record_reject),
//!   which dispatches into the matching `NodeStats` sub-structure.
//! - Tree, bloom, discovery and forwarding reasons go straight to the
//!   matching family on the
//!   [`MetricsRegistry`](crate::node::metrics::MetricsRegistry)
//!   (`record_reject`, or `record_reject_bytes` for forwarding).
//!
//! The top-level variant set follows the protocol-layer / subsystem
//! split, one variant per family.
//!
//! The second-level enums are marked `#[non_exhaustive]` to keep the
//! door open for additions without semver concerns from any future
//! external crates.

/// Typed rejection reason for any silent-rejection site in the node.
///
/// Each top-level variant maps to a protocol layer or major subsystem;
/// the nested second-level enum classifies the specific reason within
/// that layer. The whole type is `Copy` so it can be passed through
/// match arms cheaply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use = "RejectReason values must be passed to NodeStats::record_reject"]
pub enum RejectReason {
    /// Spanning-tree TreeAnnounce processing rejection.
    Tree(TreeReject),
    /// Bloom-filter FilterAnnounce processing rejection.
    Bloom(BloomReject),
    /// Discovery request / response processing rejection.
    Discovery(DiscoveryReject),
    /// Noise handshake state-machine rejection.
    Handshake(HandshakeReject),
    /// FSP session state-machine rejection.
    Session(SessionReject),
    /// MMP link-layer rejection.
    Mmp(MmpReject),
    /// Forwarding-path rejection (no-route, TTL, MTU).
    Forwarding(ForwardingReject),
    /// Transport-layer rejection (admission caps, framing, etc.).
    Transport(TransportReject),
}

/// Spanning-tree rejection reasons.
///
/// `AncestryInvalid` covers the `validate_semantics` ancestry-structure
/// rejection; `OutboundSignFailed` covers the Tree and MMP
/// sign-failure cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TreeReject {
    /// `TreeAnnounce::validate_semantics` returned an error — the
    /// advertised ancestry is structurally invalid (advertised root
    /// must equal min path entry, parent-link consistency along the
    /// chain). Tracked via
    /// [`TreeMetrics::ancestry_invalid`](crate::node::metrics::TreeMetrics).
    AncestryInvalid,
    /// Local outbound `ParentDeclaration` signing failed — the node's
    /// identity returned an error from `sign_declaration`. Tracked via
    /// [`TreeMetrics::outbound_sign_failed`](crate::node::metrics::TreeMetrics).
    /// Fires on parent switch, self-root promotion, loop-detection
    /// recovery, parent update from inbound TreeAnnounce, periodic
    /// re-eval, parent-loss recovery, and first-RTT MMP parent eval.
    OutboundSignFailed,
}

/// Bloom-filter rejection reasons.
///
/// Each variant corresponds to a silent-rejection path in
/// `src/node/bloom.rs::handle_filter_announce`. The matching counters
/// already exist as direct fields on `BloomMetrics`; `record_reject`
/// dispatches into them so the typed enum stays the canonical entry
/// point for new rejection paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BloomReject {
    /// `FilterAnnounce::decode` returned an error. Tracked via
    /// [`BloomMetrics::decode_error`](crate::node::metrics::BloomMetrics).
    DecodeError,
    /// Announce passed decode but the filter/size_class pair is
    /// internally inconsistent (`is_valid()` returned false). Tracked
    /// via [`BloomMetrics::invalid`](crate::node::metrics::BloomMetrics).
    Invalid,
    /// Announce advertises a non-v1-compliant size class or hash count.
    /// Tracked via
    /// [`BloomMetrics::non_v1`](crate::node::metrics::BloomMetrics).
    NonV1,
    /// Announce arrived from a peer with no `ActivePeer` record on
    /// this node. Tracked via
    /// [`BloomMetrics::unknown_peer`](crate::node::metrics::BloomMetrics).
    UnknownPeer,
    /// Announce sequence number is not strictly greater than the
    /// peer's current stored sequence (replay or stale). Tracked via
    /// [`BloomMetrics::stale`](crate::node::metrics::BloomMetrics).
    Stale,
    /// Announce filter's false-positive rate exceeds the configured
    /// `max_inbound_fpr` antipoison cap. Tracked via
    /// [`BloomMetrics::fill_exceeded`](crate::node::metrics::BloomMetrics).
    FillExceeded,
}

/// Discovery rejection reasons.
///
/// Each variant corresponds to a silent-rejection path in
/// `src/node/handlers/lookup.rs` across request and response
/// processing. Matching counters already exist on `LookupMetrics`;
/// `record_reject` dispatches into them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiscoveryReject {
    /// `LookupRequest::decode` returned an error. Tracked via
    /// [`LookupMetrics::req_decode_error`](crate::node::metrics::LookupMetrics).
    ReqDecodeError,
    /// Request `request_id` already seen — dedup / loop protection.
    /// Tracked via
    /// [`LookupMetrics::req_duplicate`](crate::node::metrics::LookupMetrics).
    ReqDuplicate,
    /// A request this node originated, flooded to its bloom-matching tree
    /// peers and circulated back to it by one of them. Dropped without being
    /// recorded, so the answer is accepted here rather than reverse-path
    /// forwarded to the peer that looped it. Tracked via
    /// [`LookupMetrics::req_own_loopback`](crate::node::metrics::LookupMetrics).
    ///
    /// **This can occur in healthy operation**: a bloom false positive is
    /// enough to send a copy back, so the rate rises with the bloom fill
    /// ratio. It is counted apart from [`Self::ReqDuplicate`] by cause: this
    /// is the node's own fan-out returning, while `ReqDuplicate` is a request
    /// id the node has already recorded, seen again. Neither identifies the
    /// peer that delivered the copy.
    ReqOwnLoopback,
    /// Request dedup cache (`recent_requests`) is at capacity, so the
    /// `LookupRequest` is dropped without being forwarded. Tracked via
    /// [`LookupMetrics::req_dedup_cache_full`](crate::node::metrics::LookupMetrics).
    ///
    /// Frozen at zero: a full cache now evicts its oldest entry and admits
    /// the request, counted as
    /// [`LookupMetrics::req_dedup_evicted`](crate::node::metrics::LookupMetrics).
    /// The variant and its counter stay so an operator reading a dashboard
    /// across versions does not find the series missing.
    ReqDedupCacheFull,
    /// This node is the lookup target, but the link peer the request
    /// arrived from has spent its signing budget. Answering costs a fresh
    /// Schnorr signature per request, so the budget bounds what one
    /// neighbour can make this node sign. Tracked via
    /// [`LookupMetrics::req_sign_rate_limited`](crate::node::metrics::LookupMetrics).
    ReqSignRateLimited,
    /// Request arrived with TTL=0 — no more forwarding hops allowed.
    /// Tracked via
    /// [`LookupMetrics::req_ttl_exhausted`](crate::node::metrics::LookupMetrics).
    ReqTtlExhausted,
    /// `LookupResponse::decode` returned an error. Tracked via
    /// [`LookupMetrics::resp_decode_error`](crate::node::metrics::LookupMetrics).
    RespDecodeError,
    /// Response arrived for an originated request but the target's
    /// public key was not in the identity cache, so the proof cannot
    /// be verified. Tracked via
    /// [`LookupMetrics::resp_identity_miss`](crate::node::metrics::LookupMetrics).
    RespIdentityMiss,
    /// Response proof signature failed verification. Tracked via
    /// [`LookupMetrics::resp_proof_failed`](crate::node::metrics::LookupMetrics).
    RespProofFailed,
    /// Response arrived on the originator path but carries no
    /// `request_id` this node has outstanding for the named target, so
    /// it answers no lookup of ours. Expected to be nonzero in healthy
    /// operation: the request is flooded to every qualifying tree peer,
    /// so duplicate replies land here after the first is accepted.
    /// Tracked via
    /// [`LookupMetrics::resp_unsolicited`](crate::node::metrics::LookupMetrics).
    RespUnsolicited,
    /// Response could not be routed toward the origin. Tracked via
    /// [`LookupMetrics::resp_no_route`](crate::node::metrics::LookupMetrics).
    ///
    /// Frozen at zero: the target answers along the reverse path the
    /// request has just recorded, so there is no routing decision left to
    /// fail, and nothing records this reason any more. The variant and its
    /// counter stay so an operator reading a dashboard across versions does
    /// not find the series missing.
    RespNoRoute,
}

/// Noise-handshake rejection reasons.
///
/// Variants cover the state-machine cluster in
/// `handlers/handshake.rs` (msg1, msg2, and, on the next-side XX
/// handshake, msg3). `BadState` covers the bulk of the cluster: header
/// parse failures, crypto-step failures, identity not learned, index
/// allocator exhaustion, wire send failures, promotion failures, ACL
/// rejections, and admission-gate drops at max_peers / accept_connections.
/// `UnknownConnection` covers lookup-miss sites where an inbound message
/// arrived for a connection identifier we don't recognise (no pending
/// outbound for the receiver_idx in msg2; duplicate msg1 with no stored
/// msg2 to resend).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HandshakeReject {
    /// Handshake state-machine rejection: header parse failed, crypto step
    /// failed, identity could not be learned, index allocator returned an
    /// error, msg2/msg3 send failed, promote_connection returned an error,
    /// ACL gate rejected the peer, or the admission gate fired
    /// (max_peers / accept_connections). Tracked via
    /// [`HandshakeStats::bad_state`](crate::node::stats::HandshakeStats).
    BadState,
    /// Inbound handshake message arrived but the connection identifier
    /// has no matching entry: msg2 for an unknown receiver_idx (no
    /// pending outbound handshake), duplicate msg1 with no stored msg2
    /// to resend, msg3 for an unknown receiver_idx (no pending inbound,
    /// no rekey-responder state). Tracked via
    /// [`HandshakeStats::unknown_connection`](crate::node::stats::HandshakeStats).
    UnknownConnection,
}

/// FSP session rejection reasons.
///
/// `UnknownSession` and `BadState` cover the session unknown-session
/// and state-machine cluster. `AddrMismatch` and `RekeyKeyMismatch`
/// cover the peer-identity binding checks on the XK msg3 receive path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SessionReject {
    /// Inbound session-layer message arrived for a remote address that
    /// has no corresponding `SessionEntry` — the session was never
    /// established, was torn down, or the peer is talking to a stale
    /// destination. Tracked via
    /// [`SessionStats::unknown_session`](crate::node::stats::SessionStats).
    /// Fires on encrypted data, SessionAck, SessionMsg3, SessionReceiverReport,
    /// and PathMtuNotification when the lookup returns `None`.
    UnknownSession,
    /// Inbound session-layer message arrived for a `SessionEntry` whose
    /// state is incompatible with the message type: encrypted data while
    /// the session is not yet `Established`, a SessionAck when the
    /// session holds no initiator leg, or a SessionMsg3 when it holds no
    /// responder candidate. Tracked via
    /// [`SessionStats::bad_state`](crate::node::stats::SessionStats).
    BadState,
    /// Inbound XK msg3 completed the handshake, but the initiator's
    /// static key does not derive the source address the datagram
    /// claimed — the peer is opening a session under another node's
    /// address. Tracked via
    /// [`SessionStats::addr_mismatch`](crate::node::stats::SessionStats).
    AddrMismatch,
    /// Inbound XK msg3 completed a responder-side rekey, but the
    /// initiator's static key differs from the key the session was
    /// established with — the rekey is not from the established peer.
    /// Tracked via
    /// [`SessionStats::rekey_key_mismatch`](crate::node::stats::SessionStats).
    RekeyKeyMismatch,
    /// A setup message named an established peer while our own rekey of
    /// that session was in flight, and our address sorted smaller, so the
    /// tie-break kept us as initiator and their msg1 was dropped. Tracked
    /// via [`SessionStats::rekey_tiebreak`](crate::node::stats::SessionStats).
    RekeyTiebreak,
    /// A setup message named an established peer while our own rekey of
    /// that session was in flight, and our address sorted larger, so we
    /// abandoned our rekey and answered as responder. The message carries
    /// no authenticator, so a sustained rate here means local key rotation
    /// is being suppressed. Tracked via
    /// [`SessionStats::rekey_yielded`](crate::node::stats::SessionStats).
    RekeyYielded,
    /// A setup message named an established peer while a handshake that
    /// peer armed was still waiting for its msg3, so the message was dropped
    /// and the handshake kept. Tracked via
    /// [`SessionStats::rekey_held`](crate::node::stats::SessionStats).
    RekeyHeld,
    /// A setup message named an established peer that already holds a
    /// completed rekey awaiting cut-over, so the message was dropped
    /// rather than arming a second handshake. Tracked via
    /// [`SessionStats::rekey_pending`](crate::node::stats::SessionStats).
    RekeyPending,
    /// An inbound SessionAck naming a session we are initiating failed the
    /// XK msg2 read. The message carries no authenticator tying it to the
    /// initiation, so the entry is kept and the handshake rolled back
    /// rather than discarded; a sustained rate here is either a broken path
    /// to the responder or somebody spraying forged acks to hold
    /// establishment down. Tracked via
    /// [`SessionStats::ack_handshake_failed`](crate::node::stats::SessionStats).
    AckHandshakeFailed,
    /// A setup message was refused by the per-link-peer setup limiter
    /// before any handshake state was created or any ack sent. Tracked via
    /// [`SessionStats::setup_rate_limited`](crate::node::stats::SessionStats).
    SetupRateLimited,
    /// A session would have been created but the table is at
    /// `node.limits.max_sessions`. Refused rather than evicted: the
    /// deciding message is unauthenticated at this point, so evicting
    /// would hand a stranger a way to tear down established sessions.
    /// Tracked via
    /// [`SessionStats::table_full`](crate::node::stats::SessionStats).
    TableFull,
    /// A session would have been created but unauthenticated half-open
    /// entries already hold their share of the table. Bounds what a
    /// handshake flood can deny an established peer. Tracked via
    /// [`SessionStats::half_open_full`](crate::node::stats::SessionStats).
    HalfOpenFull,
    /// A TUN packet to a new destination was dropped because
    /// `node.session.pending_max_destinations` destinations already have
    /// packets held. Tracked via
    /// [`SessionStats::pending_destinations_full`](crate::node::stats::SessionStats).
    PendingDestinationsFull,
}

/// MMP rejection reasons.
///
/// The outbound sign-failure sites in `handlers/mmp.rs` use
/// `RejectReason::Tree(TreeReject::OutboundSignFailed)` rather than
/// `RejectReason::Mmp(...)` because the outcome they represent
/// (tree-state side effect failed) is tree-classified. This enum
/// covers the receive-path silent-rejection sites in the same file:
/// `SenderReport` / `ReceiverReport` decode and unknown-peer drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MmpReject {
    /// `SenderReport::decode` or `ReceiverReport::decode` returned an
    /// error. Tracked via
    /// [`MmpStats::decode_error`](crate::node::stats::MmpStats).
    DecodeError,
    /// Report arrived from a peer with no `ActivePeer` record on this
    /// node. Tracked via
    /// [`MmpStats::unknown_peer`](crate::node::stats::MmpStats).
    UnknownPeer,
}

/// Forwarding-path rejection reasons.
///
/// Each variant corresponds to a silent-rejection path in
/// `src/node/dataplane/forwarding.rs::handle_session_datagram`. Matching
/// `ForwardingMetrics` counters track packets and bytes for each outcome;
/// `ForwardingMetrics::record_reject_bytes` bumps both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ForwardingReject {
    /// `SessionDatagramRef::decode` returned an error. Tracked via
    /// [`ForwardingMetrics::decode_error_packets`](crate::node::metrics::ForwardingMetrics).
    DecodeError,
    /// Transit datagram whose TTL would reach zero on this hop, so it is
    /// dropped rather than forwarded. Charged for an arrival at TTL 1 as
    /// well as an already-exhausted arrival at TTL 0. Never charged for a
    /// datagram addressed to this node, whose delivery is not TTL-gated and
    /// is decided ahead of this test.
    /// Tracked via
    /// [`ForwardingMetrics::ttl_exhausted_packets`](crate::node::metrics::ForwardingMetrics).
    TtlExhausted,
    /// `find_next_hop` returned None for the destination — no route.
    /// Tracked via
    /// [`ForwardingMetrics::drop_no_route_packets`](crate::node::metrics::ForwardingMetrics).
    NoRoute,
    /// Outgoing link rejected the encoded datagram as larger than the
    /// link MTU. Tracked via
    /// [`ForwardingMetrics::drop_mtu_exceeded_packets`](crate::node::metrics::ForwardingMetrics).
    MtuExceeded,
    /// Send call returned a non-MTU error (transport send failure,
    /// channel closed, etc.). Tracked via
    /// [`ForwardingMetrics::drop_send_error_packets`](crate::node::metrics::ForwardingMetrics).
    SendError,
}

/// Transport-layer rejection reasons.
///
/// Covers the admission cap-hit path at the TCP and Tor accept loops
/// and the frame-length check at the receive dispatch point. Additional
/// transport-side rejection variants (connection failures wired through
/// to the node stats path) can be added incrementally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportReject {
    /// Inbound TCP or Tor onion connection rejected because the
    /// per-transport inbound connection cap
    /// (`max_inbound_connections`) was already reached. Tracked via
    /// [`TransportStats::inbound_cap_exceeded`](crate::node::stats::TransportStats).
    InboundCapExceeded,
    /// Inbound FMP frame dropped because the payload length its header
    /// declares does not match the frame the transport delivered. This
    /// is a framing rejection, not an admission one: it applies to
    /// established data frames as well as to handshake frames, and it
    /// is decided before the phase dispatch. Tracked via
    /// [`TransportStats::payload_len_mismatch`](crate::node::stats::TransportStats).
    PayloadLenMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_reason_is_copy_and_eq() {
        fn requires_copy_eq_hash<T: Copy + Eq + std::hash::Hash>() {}
        requires_copy_eq_hash::<RejectReason>();
        requires_copy_eq_hash::<TreeReject>();
    }

    #[test]
    fn tree_ancestry_invalid_round_trips_through_match() {
        let r = RejectReason::Tree(TreeReject::AncestryInvalid);
        let matched = matches!(r, RejectReason::Tree(TreeReject::AncestryInvalid));
        assert!(matched);
    }

    #[test]
    fn reject_reason_equality_is_structural() {
        assert_eq!(
            RejectReason::Tree(TreeReject::AncestryInvalid),
            RejectReason::Tree(TreeReject::AncestryInvalid),
        );
    }

    #[test]
    fn bloom_reject_variants_round_trip() {
        let variants = [
            BloomReject::DecodeError,
            BloomReject::Invalid,
            BloomReject::NonV1,
            BloomReject::UnknownPeer,
            BloomReject::Stale,
            BloomReject::FillExceeded,
        ];
        for v in variants {
            let r = RejectReason::Bloom(v);
            assert!(matches!(r, RejectReason::Bloom(_)));
        }
    }

    #[test]
    fn discovery_reject_variants_round_trip() {
        let variants = [
            DiscoveryReject::ReqDecodeError,
            DiscoveryReject::ReqDuplicate,
            DiscoveryReject::ReqOwnLoopback,
            DiscoveryReject::ReqDedupCacheFull,
            DiscoveryReject::ReqTtlExhausted,
            DiscoveryReject::ReqSignRateLimited,
            DiscoveryReject::RespDecodeError,
            DiscoveryReject::RespIdentityMiss,
            DiscoveryReject::RespProofFailed,
            DiscoveryReject::RespUnsolicited,
        ];
        for v in variants {
            let r = RejectReason::Discovery(v);
            assert!(matches!(r, RejectReason::Discovery(_)));
        }
    }

    #[test]
    fn forwarding_reject_variants_round_trip() {
        let variants = [
            ForwardingReject::DecodeError,
            ForwardingReject::TtlExhausted,
            ForwardingReject::NoRoute,
            ForwardingReject::MtuExceeded,
            ForwardingReject::SendError,
        ];
        for v in variants {
            let r = RejectReason::Forwarding(v);
            assert!(matches!(r, RejectReason::Forwarding(_)));
        }
    }

    #[test]
    fn mmp_reject_variants_round_trip() {
        let variants = [MmpReject::DecodeError, MmpReject::UnknownPeer];
        for v in variants {
            let r = RejectReason::Mmp(v);
            assert!(matches!(r, RejectReason::Mmp(_)));
        }
    }

    #[test]
    fn transport_reject_inbound_cap_exceeded_round_trips() {
        let r = RejectReason::Transport(TransportReject::InboundCapExceeded);
        assert!(matches!(
            r,
            RejectReason::Transport(TransportReject::InboundCapExceeded)
        ));
    }

    #[test]
    fn transport_reject_payload_len_mismatch_round_trips() {
        let r = RejectReason::Transport(TransportReject::PayloadLenMismatch);
        assert!(matches!(
            r,
            RejectReason::Transport(TransportReject::PayloadLenMismatch)
        ));
        assert_ne!(
            r,
            RejectReason::Transport(TransportReject::InboundCapExceeded),
            "a framing drop must not compare equal to an admission rejection"
        );
    }
}
