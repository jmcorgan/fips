//! End-to-end session state.
//!
//! Tracks Noise XK sessions between this node and remote endpoints.
//! Sessions are established via a three-message XK handshake
//! (SessionSetup/SessionAck/SessionMsg3) carried inside SessionDatagram
//! envelopes through the mesh.

use crate::NodeAddr;
use crate::config::SessionMmpConfig;
use crate::node::REKEY_JITTER_SECS;
use crate::noise::{HandshakeState, NoiseSession};
use crate::proto::mmp::MmpSessionState;
use rand::RngExt;
use secp256k1::PublicKey;

/// Draw a fresh per-session rekey jitter from `[-REKEY_JITTER_SECS, +REKEY_JITTER_SECS]`.
fn draw_rekey_jitter() -> i64 {
    rand::rng().random_range(-REKEY_JITTER_SECS..=REKEY_JITTER_SECS)
}

/// State machine for an end-to-end session.
///
/// `Established` is intentionally larger than the handshake variants:
/// `NoiseSession` carries ring's `LessSafeKey` (×2, send + recv), each of
/// which embeds the precomputed Poly1305 key + per-implementation AEAD
/// state. That precomputation is exactly the win — it lets the per-packet
/// AEAD skip key derivation and dispatch straight to NEON / AVX. Boxing
/// the variant would add an allocation per session and double-indirection
/// on every encrypt/decrypt, working against that win.
#[allow(clippy::large_enum_variant)]
pub(crate) enum EndToEndState {
    /// We initiated: sent SessionSetup with Noise XK msg1, awaiting SessionAck.
    /// The entry may also hold responder candidates beside this leg.
    Initiating(HandshakeState),
    /// XK responder: processed msg1, sent msg2, awaiting msg3.
    ///
    /// The form a responder handshake is handed to `SessionEntry::new` in,
    /// which tests use to install a half-open entry directly. The entry
    /// keeps the handshake as a responder candidate and records its state
    /// as `Responding`.
    #[cfg_attr(not(test), allow(dead_code))]
    AwaitingMsg3(HandshakeState),
    /// Responder candidates only, held in the entry's candidate list, each
    /// awaiting its msg3. Transitions to Established when one completes.
    Responding,
    /// Handshake complete, NoiseSession available for encrypt/decrypt.
    Established(NoiseSession),
}

/// Most responder candidates one session entry holds.
///
/// A SessionSetup is unauthenticated: its msg1 is a bare ephemeral and the
/// source address is an envelope field, so anyone can open a half-open
/// handshake under another node's address. Holding one candidate per
/// distinct msg1 lets the address's owner be answered beside a forger. An
/// honest address needs one (two in a simultaneous initiation with a lost
/// first ack). To keep the owner's setups refused a forger has to keep every
/// slot younger than `HALF_OPEN_MIN_AGE`, about this many forged setups per
/// minimum age per address. Candidates count individually toward the
/// half-open share of the session table, which bounds their memory. No
/// measured basis.
pub(crate) const MAX_HALF_OPEN_RESPONDERS: usize = 4;

/// How long a responder candidate is protected from eviction, and how long
/// an entry holding only responder candidates holds this node's own traffic
/// before this node initiates itself.
///
/// Sized above the initiator's first msg3 resend (`handshake_resend_interval_ms`
/// 1 s with backoff 2.0 at the defaults), so a genuine msg3 or its first resend
/// lands inside it, and well above one honest round trip, so an honest
/// simultaneous initiation completes inside it. A forger holds this node's
/// own traffic to an address for this long per hold it opens there, and a
/// hold lasts at least a handshake timeout from its first setup; to keep the
/// owner's own setups refused it must refresh every candidate slot within
/// this age. No measured basis.
pub(crate) const HALF_OPEN_MIN_AGE: std::time::Duration = std::time::Duration::from_secs(5);

/// `HALF_OPEN_MIN_AGE` in the session table's millisecond clock.
pub(crate) const HALF_OPEN_MIN_AGE_MS: u64 = HALF_OPEN_MIN_AGE.as_millis() as u64;

/// One responder handshake held for a SessionSetup naming the entry's
/// address, awaiting the msg3 that would prove who sent it.
pub(crate) struct ResponderCandidate {
    /// The responder handshake, having read the setup's msg1.
    handshake: HandshakeState,
    /// The setup's msg1 (the initiator's ephemeral), so an identical resent
    /// setup draws this candidate's own ack. Empty when unknown.
    msg1: Vec<u8>,
    /// The encoded SessionAck this candidate answered with.
    ack: Option<Vec<u8>>,
    /// The link peer the setup arrived over, if known.
    link_peer: Option<NodeAddr>,
    /// When the setup was admitted (Unix ms).
    received_at: u64,
}

impl ResponderCandidate {
    /// A candidate for a setup admitted at `received_at` over `link_peer`.
    pub(crate) fn new(
        handshake: HandshakeState,
        msg1: Vec<u8>,
        ack: Vec<u8>,
        link_peer: NodeAddr,
        received_at: u64,
    ) -> Self {
        Self {
            handshake,
            msg1,
            ack: Some(ack),
            link_peer: Some(link_peer),
            received_at,
        }
    }

    /// The responder handshake, to try a msg3 against.
    pub(crate) fn handshake_mut(&mut self) -> &mut HandshakeState {
        &mut self.handshake
    }

    /// Give up the handshake, for a completed msg3.
    pub(crate) fn into_handshake(self) -> HandshakeState {
        self.handshake
    }
}

/// Where a new responder candidate goes in an entry's candidate list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CandidateAdmission {
    /// Below the bound: added beside the others.
    Room,
    /// At the bound: replaces the candidate at this index, the oldest one at
    /// least `HALF_OPEN_MIN_AGE` old, preferring one from the newcomer's own
    /// link peer.
    Evict(usize),
    /// At the bound with every candidate younger than the minimum age.
    Refuse,
}

/// Decide where a candidate arriving over `link_peer` at `now_ms` goes.
pub(crate) fn admit_candidate(
    candidates: &[ResponderCandidate],
    link_peer: &NodeAddr,
    now_ms: u64,
) -> CandidateAdmission {
    if candidates.len() < MAX_HALF_OPEN_RESPONDERS {
        return CandidateAdmission::Room;
    }
    let aged =
        |c: &&ResponderCandidate| now_ms.saturating_sub(c.received_at) >= HALF_OPEN_MIN_AGE_MS;
    let oldest = |same_link: bool| {
        candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| aged(c))
            .filter(|(_, c)| !same_link || c.link_peer.as_ref() == Some(link_peer))
            .min_by_key(|(i, c)| (c.received_at, *i))
            .map(|(i, _)| i)
    };
    match oldest(true).or_else(|| oldest(false)) {
        Some(i) => CandidateAdmission::Evict(i),
        None => CandidateAdmission::Refuse,
    }
}

/// Which key epoch a frame decrypted against in the trial-decrypt
/// cascade. Reported by [`SessionEntry::fsp_trial_decrypt`] so the
/// receive path can react to a non-`Current` epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EpochSlot {
    /// The current (active) session — steady-state traffic.
    Current,
    /// The pending (new, not yet promoted) session — the peer cut over
    /// before this endpoint did.
    Pending,
    /// The previous (draining) session — old-epoch stragglers.
    Previous,
}

impl EndToEndState {
    /// Check if the session is established and ready for data.
    pub(crate) fn is_established(&self) -> bool {
        matches!(self, EndToEndState::Established(_))
    }

    /// Check if we are the initiator (waiting for ack).
    pub(crate) fn is_initiating(&self) -> bool {
        matches!(self, EndToEndState::Initiating(_))
    }

    /// Check if we are an XK responder awaiting msg3, with no initiator leg.
    pub(crate) fn is_awaiting_msg3(&self) -> bool {
        matches!(
            self,
            EndToEndState::AwaitingMsg3(_) | EndToEndState::Responding
        )
    }
}

/// A single end-to-end session with a remote node.
///
/// The state is wrapped in `Option` to allow taking ownership of the
/// handshake state during transitions without placeholder values.
/// The state is `None` only transiently during handler processing.
pub(crate) struct SessionEntry {
    /// Remote node's address (session table key).
    #[allow(dead_code)]
    remote_addr: NodeAddr,
    /// Remote node's static public key.
    remote_pubkey: PublicKey,
    /// Current session state. `None` only during state transitions.
    state: Option<EndToEndState>,
    /// Responder candidates, one per distinct setup naming this address, each
    /// awaiting its msg3. Held beside an initiator leg too, so neither blocks
    /// the other: the first leg to complete establishes the session. On a
    /// node that lost the initiation tie-break they are also kept beside the
    /// session its own leg established, and one completing replaces it.
    candidates: Vec<ResponderCandidate>,
    /// When this entry first held a responder candidate (Unix ms). Never
    /// refreshed by later candidates, so a forger cannot hold this node's own
    /// initiation back by forging again. Kept when a msg3 drops the last
    /// candidate, so the hold outlives the candidates a forger can remove at
    /// will; cleared once no candidate is left and it is a handshake timeout
    /// old, or when a leg completes.
    opened_at: Option<u64>,
    /// This node's initiator leg lost a simultaneous-initiation tie-break and
    /// its setup resends are paused: the winner dropped our setup, and a
    /// resend reaching it after it established would arm a spurious rekey.
    initiator_paused: bool,
    /// When the session was created (Unix milliseconds).
    #[cfg_attr(not(test), allow(dead_code))]
    created_at: u64,
    /// Last application data activity timestamp (Unix milliseconds).
    /// Only updated for DataPacket send/receive and session establishment.
    /// MMP reports do not update this field. One of the two inputs to the
    /// idle session timeout; the other is `rekeyed_ms`.
    last_activity: u64,
    /// When this side last completed an authenticated rekey handshake (Unix
    /// milliseconds; 0 = never): the initiator on the peer's msg2, the
    /// responder on the peer's msg3. The idle session timeout runs from the
    /// later of this and `last_activity`, so a session the peer has just set
    /// up again, which this node takes as a rekey, is not removed as idle.
    /// Unlike `rekey_completed_ms`, cutover and abandon leave it in place.
    rekeyed_ms: u64,
    /// When the session transitioned to Established (Unix milliseconds).
    /// Used to compute session-relative timestamps for the FSP inner header.
    /// Set to 0 until the session is established.
    session_start_ms: u64,
    /// Remaining data packets that should include COORDS_PRESENT.
    /// Initialized from config when session becomes Established;
    /// reset on CoordsRequired receipt.
    coords_warmup_remaining: u8,
    /// Whether this node initiated the Noise handshake.
    /// Used for spin bit role assignment in session-layer MMP.
    is_initiator: bool,
    /// Largest on-the-wire frame this node has sent toward the remote since
    /// the last accepted path-MTU decrease or release, in bytes.
    ///
    /// Corroborates a reactive `MtuExceeded`, which is unauthenticated: an
    /// honest report exists only because a frame this node emitted did not
    /// fit some hop, so an honest report always names a value below this.
    /// Reset on each accepted decrease and on release so one historical
    /// large send cannot vouch for a session's whole lifetime.
    max_sent_wire_len: u16,
    /// Session-layer MMP state. Initialized on Established transition.
    mmp: Option<MmpSessionState>,

    // === Traffic Counters ===
    /// Total data packets sent on this session.
    packets_sent: u64,
    /// Total data packets received on this session.
    packets_recv: u64,
    /// Total data bytes sent on this session (FSP payload).
    bytes_sent: u64,
    /// Total data bytes received on this session (FSP payload).
    bytes_recv: u64,

    // === Handshake Resend ===
    /// The last initial-handshake message this side sent and has no proof the
    /// peer received: SessionSetup while initiating, and on an established
    /// initiator its SessionMsg3 until an inbound frame authenticates on the
    /// session or the resend budget is spent. The state says which one it is,
    /// and which sweep resends it. A responder candidate keeps its own
    /// SessionAck, which is resent only in answer to a resent setup.
    handshake_payload: Option<Vec<u8>>,
    /// Number of resends performed.
    resend_count: u32,
    /// When the next resend should fire (Unix ms). 0 = no resend scheduled.
    next_resend_at_ms: u64,

    // === Rekey (Key Rotation) ===
    /// Current K-bit epoch value (alternates each rekey).
    current_k_bit: bool,
    /// Previous NoiseSession during drain window after cutover.
    previous_noise_session: Option<NoiseSession>,
    /// When drain window started (Unix ms). 0 = no drain.
    drain_started_ms: u64,
    /// Last time an inbound frame authenticated against the `previous`
    /// slot (Unix ms). 0 = the `previous` slot has not been used since
    /// the drain began.
    ///
    /// Drives peer-progress-aware retirement of the old epoch: the drain
    /// window does not expire until `DRAIN_WINDOW_SECS` have elapsed
    /// since the LATER of the cutover and the last `previous`-slot
    /// decrypt. The old epoch therefore lives as long as the peer is
    /// still transmitting on it — closing the rep-003 gap where the
    /// initiator erased the `previous` slot on a fixed wall-clock timer
    /// while the peer (having never received msg3) was still sealing
    /// every frame in the old epoch, leaving the trial-decrypt cascade
    /// with no slot that could decrypt them.
    previous_last_used_ms: u64,
    /// In-progress rekey state (runs alongside Established session).
    rekey_state: Option<HandshakeState>,
    /// Pending completed session awaiting K-bit cutover.
    pending_new_session: Option<NoiseSession>,
    /// Whether we initiated the current rekey.
    rekey_initiator: bool,
    /// Dampening: last time peer sent us a rekey msg1 (Unix ms).
    last_peer_rekey_ms: u64,
    /// When this node armed its current rekey handshake as initiator (Unix
    /// ms), which bounds how long that handshake waits for a SessionAck.
    ///
    /// Written only by `begin_rekey`, so putting the handshake back after
    /// an unreadable SessionAck does not move it. Read only while a
    /// handshake is armed and `rekey_initiator` is set, which is why it is
    /// never cleared.
    initiated_ms: u64,
    /// When this side's FSP rekey handshake completed and produced the
    /// `pending` session (Unix ms): the initiator sending msg3, or the
    /// responder accepting it. Cleared on cutover.
    ///
    /// On the initiator it drives the liveness-bound cutover timer, which
    /// is no longer safety-critical: overlapping-epoch trial-decrypt covers
    /// any cutover skew, so it only bounds how long the initiator
    /// advertises the old K-bit. On the responder it dates the wait for the
    /// peer's cut-over (`pending_stale`) and never expires the keys.
    rekey_completed_ms: u64,
    /// Encoded SessionMsg3 payload retained for retransmission (initiator).
    /// Set when the rekey initiator sends msg3; cleared once the responder
    /// is confirmed on the new epoch (an authenticated peer frame against
    /// `pending` or new `current`) or the rekey cycle is abandoned.
    /// Retransmission lifetime is tied to responder reception of msg3,
    /// decoupled from the initiator's own cutover.
    rekey_msg3_payload: Option<Vec<u8>>,
    /// When the next rekey msg3 retransmission should fire (Unix ms).
    /// 0 = no retransmission scheduled.
    rekey_msg3_next_resend_ms: u64,
    /// Number of rekey msg3 retransmissions performed so far.
    rekey_msg3_resend_count: u32,
    /// Whether the rekey peer has been observed on the new epoch — set
    /// when an inbound frame authenticates against `pending` or against
    /// the post-cutover `current`. Stops msg3 retransmission.
    peer_new_epoch_confirmed: bool,
    /// Per-session symmetric jitter applied to the rekey timer trigger.
    /// Drawn once at construction (and at each cutover) uniformly from
    /// `[-REKEY_JITTER_SECS, +REKEY_JITTER_SECS]`. Desynchronizes
    /// dual-initiation in symmetric-start meshes; mean interval is
    /// preserved.
    rekey_jitter_secs: i64,
}

impl SessionEntry {
    /// Create a new session entry.
    pub(crate) fn new(
        remote_addr: NodeAddr,
        remote_pubkey: PublicKey,
        state: EndToEndState,
        now_ms: u64,
        is_initiator: bool,
    ) -> Self {
        let (state, candidates, opened_at) = match state {
            EndToEndState::AwaitingMsg3(handshake) => (
                EndToEndState::Responding,
                vec![ResponderCandidate {
                    handshake,
                    msg1: Vec::new(),
                    ack: None,
                    link_peer: None,
                    received_at: now_ms,
                }],
                Some(now_ms),
            ),
            other => (other, Vec::new(), None),
        };
        Self {
            remote_addr,
            remote_pubkey,
            state: Some(state),
            candidates,
            opened_at,
            initiator_paused: false,
            created_at: now_ms,
            last_activity: now_ms,
            rekeyed_ms: 0,
            session_start_ms: 0,
            coords_warmup_remaining: 0,
            is_initiator,
            max_sent_wire_len: 0,
            mmp: None,
            packets_sent: 0,
            packets_recv: 0,
            bytes_sent: 0,
            bytes_recv: 0,
            handshake_payload: None,
            resend_count: 0,
            next_resend_at_ms: 0,
            current_k_bit: false,
            previous_noise_session: None,
            drain_started_ms: 0,
            previous_last_used_ms: 0,
            rekey_state: None,
            pending_new_session: None,
            rekey_initiator: false,
            last_peer_rekey_ms: 0,
            initiated_ms: 0,
            rekey_completed_ms: 0,
            rekey_msg3_payload: None,
            rekey_msg3_next_resend_ms: 0,
            rekey_msg3_resend_count: 0,
            peer_new_epoch_confirmed: false,
            rekey_jitter_secs: draw_rekey_jitter(),
        }
    }

    /// Get the remote node's public key.
    pub(crate) fn remote_pubkey(&self) -> &PublicKey {
        &self.remote_pubkey
    }

    /// The remote node's public key, if the handshake has proven it.
    ///
    /// Only an established session's key is proven: the initiator's by msg2,
    /// the responder's by msg3 with its address check. Before that, the key is
    /// one we chose to dial or one a setup merely claimed.
    pub(crate) fn proven_pubkey(&self) -> Option<PublicKey> {
        self.is_established().then_some(self.remote_pubkey)
    }

    /// Get the current session state.
    #[cfg(test)]
    pub(crate) fn state(&self) -> &EndToEndState {
        self.state
            .as_ref()
            .expect("session state taken but not restored")
    }

    /// Get mutable access to the session state.
    pub(crate) fn state_mut(&mut self) -> &mut EndToEndState {
        self.state
            .as_mut()
            .expect("session state taken but not restored")
    }

    /// Replace the session state. Establishing drops every responder
    /// candidate: the session is decided. A tie-break loser whose own leg
    /// completes takes its candidates out first and puts them back after.
    pub(crate) fn set_state(&mut self, state: EndToEndState) {
        if state.is_established() {
            self.candidates.clear();
            self.opened_at = None;
            self.initiator_paused = false;
        }
        self.state = Some(state);
    }

    /// Take the state out, leaving `None`.
    ///
    /// The caller must call `set_state()` to restore a valid state,
    /// or discard the entry entirely.
    pub(crate) fn take_state(&mut self) -> Option<EndToEndState> {
        self.state.take()
    }

    /// Update the last application data activity timestamp.
    ///
    /// Only call for DataPacket send/receive and session establishment,
    /// not for MMP reports, and not for a completed rekey, which
    /// `mark_rekeyed` records instead. Used by the idle session timeout.
    pub(crate) fn touch(&mut self, now_ms: u64) {
        self.last_activity = now_ms;
    }

    /// Record that this side completed an authenticated rekey handshake.
    ///
    /// Restarts the idle session timeout without counting as application
    /// data, so `last_activity` keeps its meaning for the displays and the
    /// probe.
    pub(crate) fn mark_rekeyed(&mut self, now_ms: u64) {
        self.rekeyed_ms = now_ms;
    }

    /// Check if the session is established.
    pub(crate) fn is_established(&self) -> bool {
        self.state.as_ref().is_some_and(|s| s.is_established())
    }

    /// Check if we are the initiator (waiting for ack). For display; the
    /// protocol paths use `has_initiator_leg`.
    pub(crate) fn is_initiating(&self) -> bool {
        self.has_initiator_leg()
    }

    /// Check if we are an XK responder awaiting msg3 with no initiator leg.
    /// For display; the protocol paths use `has_candidates`.
    pub(crate) fn is_awaiting_msg3(&self) -> bool {
        self.state.as_ref().is_some_and(|s| s.is_awaiting_msg3())
    }

    // === Handshake legs ===

    /// Whether this node's own initiator handshake is in flight here.
    pub(crate) fn has_initiator_leg(&self) -> bool {
        self.state.as_ref().is_some_and(|s| s.is_initiating())
    }

    /// Whether any responder candidate awaits its msg3 here.
    pub(crate) fn has_candidates(&self) -> bool {
        !self.candidates.is_empty()
    }

    /// How many responder candidates await their msg3 here.
    #[cfg(test)]
    pub(crate) fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    /// Whether a received setup opened a hold on this entry at least
    /// `HALF_OPEN_MIN_AGE` ago, by `opened_at`, with no leg completed. The
    /// hold's age counts whether or not its candidates are still here: a
    /// forger can drop its own candidate with a msg3 whenever it likes.
    pub(crate) fn responder_hold_aged(&self, now_ms: u64) -> bool {
        self.opened_at
            .is_some_and(|t| now_ms.saturating_sub(t) >= HALF_OPEN_MIN_AGE_MS)
    }

    /// Whether a received setup opened a hold on this entry less than
    /// `timeout_ms` ago. Such an entry is kept even with no leg left in it,
    /// so the next setup for the address joins the same hold instead of
    /// opening a fresh one.
    pub(crate) fn responder_hold_open(&self, now_ms: u64, timeout_ms: u64) -> bool {
        self.opened_at
            .is_some_and(|t| now_ms.saturating_sub(t) <= timeout_ms)
    }

    /// How much of the half-open share this entry takes: one per responder
    /// candidate, and one for an open hold whose candidates are gone, since
    /// that entry is kept on the strength of unproven setups too.
    pub(crate) fn half_open_count(&self) -> usize {
        self.candidates
            .len()
            .max(usize::from(self.opened_at.is_some()))
    }

    /// Whether the entry has no initiator leg and a hold at least
    /// `HALF_OPEN_MIN_AGE` old, so this node should stop waiting for the
    /// responder candidates and initiate itself.
    pub(crate) fn responder_hold_expired(&self, now_ms: u64) -> bool {
        !self.has_initiator_leg() && self.responder_hold_aged(now_ms)
    }

    /// The stored ack of the candidate whose setup carried `msg1`, if any.
    pub(crate) fn candidate_ack(&self, msg1: &[u8]) -> Option<&[u8]> {
        self.candidates
            .iter()
            .find(|c| !c.msg1.is_empty() && c.msg1 == msg1)
            .and_then(|c| c.ack.as_deref())
    }

    /// Where a candidate arriving over `link_peer` at `now_ms` would go.
    pub(crate) fn candidate_admission(
        &self,
        link_peer: &NodeAddr,
        now_ms: u64,
    ) -> CandidateAdmission {
        admit_candidate(&self.candidates, link_peer, now_ms)
    }

    /// Hold `candidate`, placed as `admission` decided. The entry's
    /// `opened_at` is set by its first candidate only.
    pub(crate) fn add_candidate(
        &mut self,
        candidate: ResponderCandidate,
        admission: CandidateAdmission,
    ) {
        self.opened_at.get_or_insert(candidate.received_at);
        match admission {
            CandidateAdmission::Room => self.candidates.push(candidate),
            CandidateAdmission::Evict(i) => self.candidates[i] = candidate,
            CandidateAdmission::Refuse => {}
        }
        if self.state.is_none() {
            self.state = Some(EndToEndState::Responding);
        }
    }

    /// Take every candidate out, to try a msg3 against each.
    pub(crate) fn take_candidates(&mut self) -> Vec<ResponderCandidate> {
        std::mem::take(&mut self.candidates)
    }

    /// Put candidates back after a msg3 was tried against them.
    pub(crate) fn restore_candidates(&mut self, candidates: Vec<ResponderCandidate>) {
        self.candidates = candidates;
    }

    /// Drop candidates whose setup was admitted more than `timeout_ms`
    /// before `now_ms`. Returns how many went.
    pub(crate) fn expire_candidates(&mut self, now_ms: u64, timeout_ms: u64) -> usize {
        let before = self.candidates.len();
        self.candidates
            .retain(|c| now_ms.saturating_sub(c.received_at) <= timeout_ms);
        self.settle_opened(now_ms, timeout_ms);
        before - self.candidates.len()
    }

    /// Forget `opened_at` once no candidate is left and the hold is a
    /// handshake timeout old, so a setup arriving later opens the hold
    /// afresh. Otherwise it would inherit the age of candidates that no
    /// longer exist, and a leg it paused would resume at once. Only time
    /// clears it: a forger cannot hasten that, while dropping its own
    /// candidate with a msg3 is something it can do as often as it likes,
    /// and must not restart the hold.
    fn settle_opened(&mut self, now_ms: u64, timeout_ms: u64) {
        if self.candidates.is_empty() && !self.responder_hold_open(now_ms, timeout_ms) {
            self.opened_at = None;
        }
    }

    /// Attach this node's own initiator leg to an entry that holds only
    /// responder candidates, keeping them for a late msg3.
    ///
    /// The entry now names the key this node was given, counts as initiated
    /// by this node, and dates from now, as an entry `initiate_session`
    /// inserts would.
    pub(crate) fn attach_initiator(
        &mut self,
        handshake: HandshakeState,
        remote_pubkey: PublicKey,
        setup_payload: Vec<u8>,
        now_ms: u64,
        next_resend_at_ms: u64,
    ) {
        self.state = Some(EndToEndState::Initiating(handshake));
        self.remote_pubkey = remote_pubkey;
        self.is_initiator = true;
        self.created_at = now_ms;
        self.last_activity = now_ms;
        self.initiator_paused = false;
        self.set_handshake_payload(setup_payload, next_resend_at_ms);
    }

    /// Pause this node's own setup resends: it lost the simultaneous
    /// initiation tie-break and is answering the peer's setup instead.
    pub(crate) fn pause_initiator(&mut self) {
        self.initiator_paused = true;
    }

    /// Whether this node's own setup resends are paused.
    pub(crate) fn initiator_paused(&self) -> bool {
        self.initiator_paused
    }

    /// Resume this node's own setup resends, due at `next_resend_at_ms`.
    pub(crate) fn resume_initiator(&mut self, next_resend_at_ms: u64) {
        self.initiator_paused = false;
        self.next_resend_at_ms = next_resend_at_ms;
    }

    /// Drop this node's initiator leg (including one already taken out of
    /// the state), leaving the responder candidates: the entry is again one
    /// a received setup opened.
    pub(crate) fn drop_initiator_leg(&mut self) {
        self.state = Some(EndToEndState::Responding);
        self.is_initiator = false;
        self.initiator_paused = false;
        self.clear_handshake_payload();
    }

    /// Move every timestamp the handshake legs are aged by `by_ms` into the
    /// past. Test-only: stands for that much time passing.
    #[cfg(test)]
    pub(crate) fn backdate_handshake(&mut self, by_ms: u64) {
        for c in &mut self.candidates {
            c.received_at = c.received_at.saturating_sub(by_ms);
        }
        if let Some(t) = self.opened_at.as_mut() {
            *t = t.saturating_sub(by_ms);
        }
        self.created_at = self.created_at.saturating_sub(by_ms);
        self.last_activity = self.last_activity.saturating_sub(by_ms);
    }

    /// Get creation time. Used as the probe's session-identity check: an
    /// entry with a different creation stamp is a replacement, not ours.
    pub(crate) fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Get last activity time.
    pub(crate) fn last_activity(&self) -> u64 {
        self.last_activity
    }

    /// When this side last completed an authenticated rekey handshake
    /// (Unix ms; 0 = never).
    pub(crate) fn rekeyed_ms(&self) -> u64 {
        self.rekeyed_ms
    }

    /// Remaining DataPackets that should include COORDS_PRESENT.
    pub(crate) fn coords_warmup_remaining(&self) -> u8 {
        self.coords_warmup_remaining
    }

    /// Set the coords warmup counter (used on Established transition
    /// and CoordsRequired reset).
    pub(crate) fn set_coords_warmup_remaining(&mut self, value: u8) {
        self.coords_warmup_remaining = value;
    }

    /// Largest wire frame sent toward the remote since the last accepted
    /// path-MTU decrease or release.
    pub(crate) fn max_sent_wire_len(&self) -> u16 {
        self.max_sent_wire_len
    }

    /// Note a frame of `wire_len` bytes sent toward the remote, keeping the
    /// largest. Frames beyond `u16::MAX` saturate, which only ever makes the
    /// corroboration more permissive and cannot exceed what a path MTU can
    /// name.
    pub(crate) fn record_sent_wire_len(&mut self, wire_len: usize) {
        let wire_len = u16::try_from(wire_len).unwrap_or(u16::MAX);
        self.max_sent_wire_len = self.max_sent_wire_len.max(wire_len);
    }

    /// Forget what has been sent, so the next reactive report needs fresh
    /// evidence of its own.
    pub(crate) fn clear_sent_wire_len(&mut self) {
        self.max_sent_wire_len = 0;
    }

    /// Mark the session as started (transition to Established).
    ///
    /// Records the current time as the session start for computing
    /// session-relative timestamps in the FSP inner header.
    pub(crate) fn mark_established(&mut self, now_ms: u64) {
        self.session_start_ms = now_ms;
    }

    /// Compute a session-relative timestamp for the FSP inner header.
    ///
    /// Returns `(now_ms - session_start_ms)` truncated to u32.
    /// Wraps naturally at ~49.7 days, which is fine for relative timing.
    pub(crate) fn session_timestamp(&self, now_ms: u64) -> u32 {
        now_ms.wrapping_sub(self.session_start_ms) as u32
    }

    /// Whether this node initiated the Noise handshake.
    pub(crate) fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// Get a reference to the session-layer MMP state, if initialized.
    pub(crate) fn mmp(&self) -> Option<&MmpSessionState> {
        self.mmp.as_ref()
    }

    /// Get a mutable reference to the session-layer MMP state, if initialized.
    pub(crate) fn mmp_mut(&mut self) -> Option<&mut MmpSessionState> {
        self.mmp.as_mut()
    }

    /// Initialize session-layer MMP state (called on Established transition).
    pub(crate) fn init_mmp(&mut self, config: &SessionMmpConfig) {
        self.mmp = Some(MmpSessionState::new(
            config.mode,
            config.log_interval_secs,
            config.owd_window_size,
            self.is_initiator,
        ));
    }

    // === Traffic Counters ===

    /// Record a sent data packet.
    pub(crate) fn record_sent(&mut self, bytes: usize) {
        self.packets_sent += 1;
        self.bytes_sent += bytes as u64;
    }

    /// Record a received data packet.
    pub(crate) fn record_recv(&mut self, bytes: usize) {
        self.packets_recv += 1;
        self.bytes_recv += bytes as u64;
    }

    /// Get traffic counters: (packets_sent, packets_recv, bytes_sent, bytes_recv).
    pub(crate) fn traffic_counters(&self) -> (u64, u64, u64, u64) {
        (
            self.packets_sent,
            self.packets_recv,
            self.bytes_sent,
            self.bytes_recv,
        )
    }

    // === Handshake Resend ===

    /// Store the encoded session-layer payload for potential resend.
    ///
    /// For initiators, this is the SessionSetup payload bytes.
    /// For an initiator that has just become established, this is its
    /// SessionMsg3 payload bytes, held until the responder is heard from.
    /// The payload is re-wrapped in a fresh SessionDatagram on each resend
    /// so routing can adapt to topology changes.
    pub(crate) fn set_handshake_payload(&mut self, payload: Vec<u8>, next_resend_at_ms: u64) {
        self.handshake_payload = Some(payload);
        self.resend_count = 0;
        self.next_resend_at_ms = next_resend_at_ms;
    }

    /// Get the stored handshake payload for resend.
    pub(crate) fn handshake_payload(&self) -> Option<&[u8]> {
        self.handshake_payload.as_deref()
    }

    /// Clear the stored handshake payload (an inbound frame authenticated on
    /// the session, or the msg3 resend budget is spent).
    pub(crate) fn clear_handshake_payload(&mut self) {
        self.handshake_payload = None;
        self.next_resend_at_ms = 0;
    }

    /// Number of resends performed so far.
    pub(crate) fn resend_count(&self) -> u32 {
        self.resend_count
    }

    /// When the next resend should fire (Unix ms). 0 = no resend scheduled.
    pub(crate) fn next_resend_at_ms(&self) -> u64 {
        self.next_resend_at_ms
    }

    /// Record a resend and schedule the next one.
    pub(crate) fn record_resend(&mut self, next_resend_at_ms: u64) {
        self.resend_count += 1;
        self.next_resend_at_ms = next_resend_at_ms;
    }

    // === Rekey (Key Rotation) ===

    /// Current K-bit epoch value.
    pub(crate) fn current_k_bit(&self) -> bool {
        self.current_k_bit
    }

    /// Whether a rekey is currently in progress.
    pub(crate) fn has_rekey_in_progress(&self) -> bool {
        self.rekey_state.is_some()
    }

    /// Get the pending new session (completed rekey, not yet cut over).
    pub(crate) fn pending_new_session(&self) -> Option<&NoiseSession> {
        self.pending_new_session.as_ref()
    }

    /// Whether we initiated the current rekey.
    pub(crate) fn is_rekey_initiator(&self) -> bool {
        self.rekey_initiator
    }

    /// Check if rekey initiation is dampened.
    pub(crate) fn is_rekey_dampened(&self, now_ms: u64, dampening_ms: u64) -> bool {
        if self.last_peer_rekey_ms == 0 {
            return false;
        }
        now_ms.saturating_sub(self.last_peer_rekey_ms) < dampening_ms
    }

    /// When the peer last initiated a rekey, or 0 if it never has.
    ///
    /// Bounds the age of any rekey state armed by the peer's setup message,
    /// including a pending session derived from it.
    pub(crate) fn last_peer_rekey_ms(&self) -> u64 {
        self.last_peer_rekey_ms
    }

    /// When this node armed its current rekey handshake as initiator, or 0
    /// if it never has.
    ///
    /// Bounds the age of a handshake this node armed, independently of any
    /// rekey the peer started.
    pub(crate) fn initiated_ms(&self) -> u64 {
        self.initiated_ms
    }

    /// Record that the peer initiated a rekey (for dampening).
    pub(crate) fn record_peer_rekey(&mut self, now_ms: u64) {
        self.last_peer_rekey_ms = now_ms;
    }

    /// When the session transitioned to Established (for rekey timer).
    pub(crate) fn session_start_ms(&self) -> u64 {
        self.session_start_ms
    }

    /// Get the current send counter from the established NoiseSession.
    pub(crate) fn send_counter(&self) -> u64 {
        match self.state.as_ref() {
            Some(EndToEndState::Established(s)) => s.current_send_counter(),
            _ => 0,
        }
    }

    /// When this side's FSP rekey handshake completed: the initiator
    /// sending msg3, or the responder accepting it.
    pub(crate) fn rekey_completed_ms(&self) -> u64 {
        self.rekey_completed_ms
    }

    /// Per-session symmetric rekey-timer jitter offset (seconds).
    ///
    /// Drawn at session construction and at each rekey cutover; uniform
    /// over `[-REKEY_JITTER_SECS, +REKEY_JITTER_SECS]`. Callers add this
    /// to the configured `node.rekey.after_secs` to obtain the effective
    /// trigger interval for this session.
    pub(crate) fn rekey_jitter_secs(&self) -> i64 {
        self.rekey_jitter_secs
    }

    /// Record when this side's FSP rekey handshake completed and the
    /// `pending` session appeared.
    pub(crate) fn set_rekey_completed_ms(&mut self, ms: u64) {
        self.rekey_completed_ms = ms;
    }

    // === Rekey msg3 Retransmission (Initiator, liveness-only) ===

    /// Retain the encoded SessionMsg3 payload for retransmission and
    /// schedule the first resend. Called by the rekey initiator after
    /// sending msg3.
    ///
    /// Retransmission is a liveness mechanism: the responder must
    /// eventually receive msg3 to derive the new session. It runs until
    /// the peer is confirmed on the new epoch, independent of the
    /// initiator's own cutover.
    pub(crate) fn set_rekey_msg3_payload(&mut self, payload: Vec<u8>, next_resend_at_ms: u64) {
        self.rekey_msg3_payload = Some(payload);
        self.rekey_msg3_next_resend_ms = next_resend_at_ms;
        self.rekey_msg3_resend_count = 0;
        self.peer_new_epoch_confirmed = false;
    }

    /// Get the retained rekey msg3 payload for retransmission.
    pub(crate) fn rekey_msg3_payload(&self) -> Option<&[u8]> {
        self.rekey_msg3_payload.as_deref()
    }

    /// When the next rekey msg3 retransmission should fire (Unix ms).
    pub(crate) fn rekey_msg3_next_resend_ms(&self) -> u64 {
        self.rekey_msg3_next_resend_ms
    }

    /// Number of rekey msg3 retransmissions performed so far.
    pub(crate) fn rekey_msg3_resend_count(&self) -> u32 {
        self.rekey_msg3_resend_count
    }

    /// Record a rekey msg3 retransmission and schedule the next one.
    pub(crate) fn record_rekey_msg3_resend(&mut self, next_resend_at_ms: u64) {
        self.rekey_msg3_resend_count += 1;
        self.rekey_msg3_next_resend_ms = next_resend_at_ms;
    }

    /// Clear the retained rekey msg3 payload (responder confirmed on the
    /// new epoch, or the cycle abandoned).
    pub(crate) fn clear_rekey_msg3_payload(&mut self) {
        self.rekey_msg3_payload = None;
        self.rekey_msg3_next_resend_ms = 0;
        self.rekey_msg3_resend_count = 0;
    }

    /// Whether the rekey peer has been observed on the new epoch.
    #[cfg(test)]
    pub(crate) fn peer_new_epoch_confirmed(&self) -> bool {
        self.peer_new_epoch_confirmed
    }

    /// Mark the rekey peer as confirmed on the new epoch and stop msg3
    /// retransmission. Called when an inbound frame authenticates against
    /// the `pending` or post-cutover `current` session.
    pub(crate) fn confirm_peer_new_epoch(&mut self) {
        self.peer_new_epoch_confirmed = true;
        self.clear_rekey_msg3_payload();
    }

    // === Overlapping-epoch trial-decrypt slots ===

    /// Mutable access to the current (active) `NoiseSession`, if established.
    pub(crate) fn current_noise_session_mut(&mut self) -> Option<&mut NoiseSession> {
        match self.state.as_mut() {
            Some(EndToEndState::Established(s)) => Some(s),
            _ => None,
        }
    }

    /// Trial-decrypt an encrypted FSP frame against every live key epoch.
    ///
    /// During a rekey window an endpoint may legitimately receive frames
    /// sealed in up to three epochs: `current` (steady state), `pending`
    /// (the peer cut over before this endpoint did), and `previous`
    /// (drain-window stragglers sealed in the old epoch). This cascade
    /// makes the receive path able to decrypt any of them, so no cutover
    /// ordering and no packet reordering can cause a decrypt failure.
    ///
    /// The received K-bit is an ordering hint only — it selects which
    /// slot to try first to save one cheap `check()` rejection on the
    /// common cut-over-in-progress packet. Correctness never depends on
    /// it.
    ///
    /// Continues the cascade on **any** error, including
    /// `ReplayDetected`: a replay rejection from a non-matching slot is
    /// just "wrong key, try the next one." This is replay-safe by
    /// construction — `decrypt_with_replay_check_and_aad` only mutates a
    /// slot's `ReplayWindow` after a successful decrypt, so a failed
    /// trial against the wrong slot leaves that slot untouched. Only the
    /// slot that authenticates the packet advances its window.
    ///
    /// A successful decrypt against the `previous` slot refreshes the
    /// drain deadline (`refresh_previous_use`): the old epoch must stay
    /// retained as long as the peer is still sealing frames in it. See
    /// [`SessionEntry::drain_expired`] for why.
    ///
    /// Returns the plaintext plus the slot it decrypted against, or
    /// `None` if every live slot failed (a genuine drop).
    pub(crate) fn fsp_trial_decrypt(
        &mut self,
        ciphertext: &[u8],
        counter: u64,
        aad: &[u8],
        received_k_bit: bool,
        now_ms: u64,
    ) -> Option<(Vec<u8>, EpochSlot)> {
        // Hint: if the received K-bit differs from our current epoch and
        // we hold a pending session, the peer has likely cut over — try
        // `pending` first. Pure optimisation; the cascade still tries
        // every slot regardless.
        let pending_first =
            received_k_bit != self.current_k_bit && self.pending_new_session.is_some();

        let order: [EpochSlot; 3] = if pending_first {
            [EpochSlot::Pending, EpochSlot::Current, EpochSlot::Previous]
        } else {
            [EpochSlot::Current, EpochSlot::Pending, EpochSlot::Previous]
        };

        for slot in order {
            let session = match slot {
                EpochSlot::Current => self.current_noise_session_mut(),
                EpochSlot::Pending => self.pending_new_session.as_mut(),
                EpochSlot::Previous => self.previous_noise_session.as_mut(),
            };
            if let Some(session) = session
                && let Ok(pt) = session.decrypt_with_replay_check_and_aad(ciphertext, counter, aad)
            {
                // The peer is still transmitting on the old epoch:
                // push the drain deadline out so the `previous` slot
                // is not retired out from under a peer still using it.
                if slot == EpochSlot::Previous {
                    self.refresh_previous_use(now_ms);
                }
                return Some((pt, slot));
            }
        }
        None
    }

    /// Store a completed rekey session.
    pub(crate) fn set_pending_session(&mut self, session: NoiseSession) {
        self.pending_new_session = Some(session);
        self.rekey_state = None;
    }

    /// Set the rekey handshake state (in-progress XK handshake).
    pub(crate) fn set_rekey_state(&mut self, state: HandshakeState, is_initiator: bool) {
        self.rekey_state = Some(state);
        self.rekey_initiator = is_initiator;
    }

    /// Arm a rekey handshake this node initiated, and stamp its deadline.
    ///
    /// The only writer of `initiated_ms`. The restore after an unreadable
    /// SessionAck goes through `set_rekey_state` instead and must stay
    /// there: a restamping restore would let a stream of forged acks hold
    /// the rekey open for good.
    pub(crate) fn begin_rekey(&mut self, state: HandshakeState, now_ms: u64) {
        self.rekey_state = Some(state);
        self.rekey_initiator = true;
        self.initiated_ms = now_ms;
    }

    /// Take the rekey state for processing.
    pub(crate) fn take_rekey_state(&mut self) -> Option<HandshakeState> {
        self.rekey_state.take()
    }

    /// Promote the pending session to current (the cutover).
    ///
    /// Moves the current session to `previous` (for drain), promotes
    /// `pending` to `current`, flips the K-bit, stamps the drain window.
    /// Shared by both cutover triggers: the initiator's liveness timer
    /// (`cutover_to_new_session`) and a successful `pending` trial-decrypt
    /// (`handle_peer_kbit_flip`).
    fn promote_pending(&mut self, now_ms: u64) -> bool {
        let new_session = match self.pending_new_session.take() {
            Some(s) => s,
            None => return false,
        };

        // Demote current to previous for drain
        if let Some(EndToEndState::Established(old)) = self.state.take() {
            self.previous_noise_session = Some(old);
        }
        self.drain_started_ms = now_ms;
        // Fresh drain: no `previous`-slot use observed yet. The drain
        // deadline starts from the cutover and is pushed out by any
        // subsequent `previous`-slot decrypt.
        self.previous_last_used_ms = 0;

        // Promote pending to current
        self.state = Some(EndToEndState::Established(new_session));
        self.current_k_bit = !self.current_k_bit;
        self.session_start_ms = now_ms;
        self.rekey_state = None;
        self.rekey_initiator = false;
        self.rekey_completed_ms = 0;
        self.rekey_jitter_secs = draw_rekey_jitter();

        // Reset MMP counters to avoid metric discontinuity
        let now_ms = crate::time::mono_ms();
        if let Some(mmp) = &mut self.mmp {
            mmp.reset_for_rekey(now_ms);
        }
        true
    }

    /// Cut over to the pending new session on the initiator's liveness
    /// timer.
    ///
    /// This is the unconditional timer-driven cutover (option A). It is
    /// safe on any schedule: overlapping-epoch trial-decrypt covers the
    /// skew between the two endpoints' cutovers. It does NOT confirm the
    /// peer is on the new epoch — the responder may still be awaiting
    /// msg3 — so msg3 retransmission must continue past this cutover.
    pub(crate) fn cutover_to_new_session(&mut self, now_ms: u64) -> bool {
        self.promote_pending(now_ms)
    }

    /// Promote the pending session because a peer frame authenticated
    /// against it.
    ///
    /// A frame that decrypts against `pending` is itself the cutover
    /// signal — proof the peer derived the new session and moved to it.
    /// This unifies the trigger: the header K-bit is only a hint, the
    /// authenticated decrypt is the actual proof. Used by the
    /// trial-decrypt cascade on a successful `pending` decrypt.
    pub(crate) fn handle_peer_kbit_flip(&mut self, now_ms: u64) -> bool {
        self.promote_pending(now_ms)
    }

    /// Check if the drain window has expired.
    ///
    /// Peer-progress-aware: the deadline is `drain_ms` after the LATER
    /// of the cutover (`drain_started_ms`) and the last inbound frame
    /// that authenticated against the `previous` slot
    /// (`previous_last_used_ms`). The old epoch is therefore retired
    /// only once the peer has been silent on it for a full drain
    /// window — never while the peer is still transmitting on it.
    ///
    /// This closes the rep-003 gap: a fixed wall-clock drain timer,
    /// started unilaterally at the initiator's Option-A cutover, would
    /// erase the `previous` slot 10 s later even if the peer (having
    /// lost msg3) was still sealing every frame in the old epoch — the
    /// trial-decrypt cascade then had no slot to decrypt them, a
    /// permanent silent decrypt failure. A peer that never catches up
    /// is instead handled by the FSP session liveness path (fresh
    /// handshake / teardown of a genuinely dead link).
    ///
    /// `max_drain_ms` is an absolute ceiling measured from the cutover
    /// alone, so the sliding deadline delays erasure by a bounded amount
    /// rather than preventing it: the only party that can push the
    /// deadline out is the authenticated peer holding the old key, and
    /// without a ceiling it holds that key for as long as it keeps using
    /// it. What the ceiling costs is that a peer which has still not
    /// recovered by then is cut off deliberately, and its frames are
    /// undecryptable until its own rekey retry re-converges the epochs.
    /// It must therefore stay above the worst-case legitimate recovery;
    /// see `DRAIN_MAX_RETENTION_SECS`.
    pub(crate) fn drain_expired(&self, now_ms: u64, drain_ms: u64, max_drain_ms: u64) -> bool {
        if self.drain_started_ms == 0 {
            return false;
        }
        if now_ms.saturating_sub(self.drain_started_ms) >= max_drain_ms {
            return true;
        }
        let deadline_anchor = self.drain_started_ms.max(self.previous_last_used_ms);
        now_ms.saturating_sub(deadline_anchor) >= drain_ms
    }

    /// Whether a drain is in progress.
    pub(crate) fn is_draining(&self) -> bool {
        self.drain_started_ms > 0
    }

    /// Refresh the drain deadline because an inbound frame authenticated
    /// against the `previous` slot — the peer is still using the old
    /// epoch, so it must stay retained. No-op if no drain is in
    /// progress (a `previous` slot installed only for test purposes).
    pub(crate) fn refresh_previous_use(&mut self, now_ms: u64) {
        if self.drain_started_ms > 0 {
            self.previous_last_used_ms = now_ms;
        }
    }

    /// Complete the drain: drop previous session.
    pub(crate) fn complete_drain(&mut self) {
        self.previous_noise_session = None;
        self.drain_started_ms = 0;
        self.previous_last_used_ms = 0;
    }

    /// Whether a completed rekey session has waited longer than `stale_ms`
    /// for the cut-over that would consume it.
    ///
    /// This is a staleness question about the *wait*, never a licence to
    /// drop the keys: the peer may be on this epoch and simply silent, so
    /// the pending slot is retained regardless. It answers only whether a
    /// fresh setup message from that peer still has to yield to the
    /// cut-over that has not arrived.
    ///
    /// False when no pending session is held, and false while the entry
    /// carries no completion stamp, so an unstamped pending is treated as
    /// freshly completed.
    pub(crate) fn pending_stale(&self, now_ms: u64, stale_ms: u64) -> bool {
        self.pending_new_session.is_some()
            && self.rekey_completed_ms != 0
            && now_ms.saturating_sub(self.rekey_completed_ms) > stale_ms
    }

    /// Abandon an in-progress rekey handshake, keeping any completed
    /// session already waiting for cut-over.
    ///
    /// Used when an armed handshake times out: one the peer armed without
    /// its msg3, or one this node armed without a SessionAck. The handshake
    /// holds no key material either endpoint can be using, so dropping it
    /// costs nothing; a `pending` session alongside it is the epoch the
    /// peer may already have moved to and must survive.
    ///
    /// `rekey_initiator` is deliberately left alone: it describes whichever
    /// rekey artefact the entry still holds, and every reader gates on a
    /// live handshake or a pending session first.
    pub(crate) fn abandon_handshake(&mut self) {
        self.rekey_state = None;
    }

    /// Abandon an in-progress rekey.
    ///
    /// Drops the in-flight handshake state, the pending session, and any
    /// retained msg3 retransmission payload, returning the entry to a
    /// clean `Established` state. Safe under overlapping-epoch decrypt:
    /// an abandoned cycle never leaves a divergent unsafe state — the
    /// endpoints simply stay on `current` until a later cycle completes.
    pub(crate) fn abandon_rekey(&mut self) {
        self.rekey_state = None;
        self.pending_new_session = None;
        self.rekey_initiator = false;
        self.rekey_completed_ms = 0;
        self.clear_rekey_msg3_payload();
        self.peer_new_epoch_confirmed = false;
    }

    // === Test-only helpers ===

    /// Install a session directly in the `previous` (draining) slot.
    #[cfg(test)]
    pub(crate) fn set_previous_session_for_test(&mut self, session: NoiseSession, now_ms: u64) {
        self.previous_noise_session = Some(session);
        self.drain_started_ms = now_ms;
    }

    /// Read the highest received counter of the `previous` slot, if any.
    #[cfg(test)]
    pub(crate) fn previous_highest_counter(&self) -> Option<u64> {
        self.previous_noise_session
            .as_ref()
            .map(|s| s.highest_received_counter())
    }

    /// Read the highest received counter of the `pending` slot, if any.
    #[cfg(test)]
    pub(crate) fn pending_highest_counter(&self) -> Option<u64> {
        self.pending_new_session
            .as_ref()
            .map(|s| s.highest_received_counter())
    }

    /// Read the highest received counter of the `current` slot, if
    /// established.
    #[cfg(test)]
    pub(crate) fn current_highest_counter(&self) -> Option<u64> {
        match self.state.as_ref() {
            Some(EndToEndState::Established(s)) => Some(s.highest_received_counter()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod overlapping_epoch_tests {
    use super::*;
    use crate::noise::HandshakeState;
    use crate::proto::fsp::wire::{FSP_FLAG_K, build_fsp_header};
    use secp256k1::{Keypair, Secp256k1, SecretKey};

    /// Deterministic keypair from a single seed byte.
    fn keypair(seed: u8) -> Keypair {
        let secp = Secp256k1::new();
        let mut bytes = [1u8; 32];
        bytes[0] = seed;
        let sk = SecretKey::from_slice(&bytes).expect("valid secret key");
        Keypair::from_secret_key(&secp, &sk)
    }

    /// Run a full XK handshake and return `(initiator_session,
    /// responder_session)` — a paired sender/receiver.
    fn xk_pair(init_seed: u8, resp_seed: u8) -> (NoiseSession, NoiseSession) {
        let init_kp = keypair(init_seed);
        let resp_kp = keypair(resp_seed);
        let mut initiator = HandshakeState::new_xk_initiator(init_kp, resp_kp.public_key());
        initiator.set_local_epoch([0xA1, 0xB2, 0xC3, 0xD4, 0x11, 0x22, 0x33, 0x44]);
        let mut responder = HandshakeState::new_xk_responder(resp_kp);
        responder.set_local_epoch([0xD4, 0xC3, 0xB2, 0xA1, 0x44, 0x33, 0x22, 0x11]);

        let msg1 = initiator.write_xk_message_1().unwrap();
        responder.read_xk_message_1(&msg1).unwrap();
        let msg2 = responder.write_xk_message_2().unwrap();
        initiator.read_xk_message_2(&msg2).unwrap();
        let msg3 = initiator.write_xk_message_3().unwrap();
        responder.read_xk_message_3(&msg3).unwrap();

        (
            initiator.into_session().unwrap(),
            responder.into_session().unwrap(),
        )
    }

    /// Seal an FSP frame: returns `(ciphertext, counter, header_bytes,
    /// k_bit)` exactly as the send path produces them.
    fn seal(sender: &mut NoiseSession, plaintext: &[u8], k_bit: bool) -> (Vec<u8>, u64, [u8; 12]) {
        let counter = sender.current_send_counter();
        let flags = if k_bit { FSP_FLAG_K } else { 0 };
        let header = build_fsp_header(counter, flags, plaintext.len() as u16);
        let ciphertext = sender.encrypt_with_aad(plaintext, &header).unwrap();
        (ciphertext, counter, header)
    }

    /// Build a `SessionEntry` whose `current` slot is `session`.
    fn entry_with_current(session: NoiseSession) -> SessionEntry {
        let addr = NodeAddr::from_bytes([7u8; 16]);
        let pubkey = keypair(99).public_key();
        let mut entry = SessionEntry::new(
            addr,
            pubkey,
            EndToEndState::Established(session),
            1_000,
            true,
        );
        entry.mark_established(1_000);
        entry
    }

    // 1. A frame sealed in `current` decrypts against `current`; the
    //    `pending` and `previous` windows are left untouched.
    #[test]
    fn trial_decrypt_picks_current() {
        let (mut cur_send, cur_recv) = xk_pair(1, 2);
        let (_p_send, p_recv) = xk_pair(3, 4);
        let (_o_send, o_recv) = xk_pair(5, 6);

        let mut entry = entry_with_current(cur_recv);
        entry.set_pending_session(p_recv);
        entry.set_previous_session_for_test(o_recv, 1_000);

        let (ct, counter, hdr) = seal(&mut cur_send, b"steady-state", false);
        let (pt, slot) = entry
            .fsp_trial_decrypt(&ct, counter, &hdr, false, 2_000)
            .expect("current frame must decrypt");

        assert_eq!(pt, b"steady-state");
        assert_eq!(slot, EpochSlot::Current);
        assert_eq!(entry.pending_highest_counter(), Some(0));
        assert_eq!(entry.previous_highest_counter(), Some(0));
    }

    // 2. A frame sealed in `pending` decrypts via the cascade and the
    //    entry promotes pending -> current, current -> previous, K-bit
    //    flips.
    #[test]
    fn trial_decrypt_picks_pending_and_promotes() {
        let (_cur_send, cur_recv) = xk_pair(1, 2);
        let (mut p_send, p_recv) = xk_pair(3, 4);

        let mut entry = entry_with_current(cur_recv);
        let k_before = entry.current_k_bit();
        entry.set_pending_session(p_recv);

        // Peer sealed in the new epoch with the flipped K-bit.
        let (ct, counter, hdr) = seal(&mut p_send, b"new-epoch", !k_before);
        let (pt, slot) = entry
            .fsp_trial_decrypt(&ct, counter, &hdr, !k_before, 2_000)
            .expect("pending frame must decrypt");
        assert_eq!(pt, b"new-epoch");
        assert_eq!(slot, EpochSlot::Pending);

        // Receive path promotes on a pending hit.
        entry.handle_peer_kbit_flip(2_000);
        assert!(entry.pending_new_session().is_none());
        assert!(entry.previous_highest_counter().is_some());
        assert_ne!(entry.current_k_bit(), k_before);
    }

    // 3. After cutover, an old-epoch frame decrypts against `previous`
    //    with no state change.
    #[test]
    fn trial_decrypt_picks_previous_during_drain() {
        let (mut old_send, old_recv) = xk_pair(1, 2);
        let (_new_send, new_recv) = xk_pair(3, 4);

        // Start with the old session, install the new as pending, cut over.
        let mut entry = entry_with_current(new_recv);
        entry.set_previous_session_for_test(old_recv, 1_500);
        let k_after = entry.current_k_bit();

        // Old-epoch straggler still in flight after our cutover.
        let (ct, counter, hdr) = seal(&mut old_send, b"old-straggler", !k_after);
        let (pt, slot) = entry
            .fsp_trial_decrypt(&ct, counter, &hdr, !k_after, 3_000)
            .expect("previous frame must decrypt");

        assert_eq!(pt, b"old-straggler");
        assert_eq!(slot, EpochSlot::Previous);
        // No promotion, no K-bit change.
        assert_eq!(entry.current_k_bit(), k_after);
        assert!(entry.is_draining());
    }

    // 4. After a pending-driven promotion, an old-epoch straggler still
    //    decrypts (against the now-`previous` slot) — the reordering
    //    case that broke attempt 1.
    #[test]
    fn trial_decrypt_reordered_old_after_cutover() {
        let (mut cur_send, cur_recv) = xk_pair(1, 2);
        let (mut p_send, p_recv) = xk_pair(3, 4);

        let mut entry = entry_with_current(cur_recv);
        let k_before = entry.current_k_bit();
        entry.set_pending_session(p_recv);

        // New-epoch frame promotes the entry.
        let (ct_new, c_new, hdr_new) = seal(&mut p_send, b"after-cutover", !k_before);
        let (_pt, slot) = entry
            .fsp_trial_decrypt(&ct_new, c_new, &hdr_new, !k_before, 2_000)
            .unwrap();
        assert_eq!(slot, EpochSlot::Pending);
        entry.handle_peer_kbit_flip(2_000);

        // Now an OLD-epoch straggler arrives reordered after cutover.
        let (ct_old, c_old, hdr_old) = seal(&mut cur_send, b"reordered-old", k_before);
        let (pt, slot) = entry
            .fsp_trial_decrypt(&ct_old, c_old, &hdr_old, k_before, 2_500)
            .expect("reordered old-epoch frame must still decrypt");
        assert_eq!(pt, b"reordered-old");
        assert_eq!(slot, EpochSlot::Previous);
    }

    // 5. A genuine replay of a `current`-epoch counter is rejected (all
    //    slots fail) and does not corrupt the other windows; a `current`
    //    replay while `pending` holds the real key still authenticates
    //    against `pending`.
    #[test]
    fn trial_decrypt_replay_is_per_slot() {
        let (mut cur_send, cur_recv) = xk_pair(1, 2);
        let (mut p_send, p_recv) = xk_pair(3, 4);

        let mut entry = entry_with_current(cur_recv);
        let k_before = entry.current_k_bit();
        entry.set_pending_session(p_recv);

        // First delivery on `current`.
        let (ct, counter, hdr) = seal(&mut cur_send, b"first", k_before);
        let (_pt, slot) = entry
            .fsp_trial_decrypt(&ct, counter, &hdr, k_before, 2_000)
            .unwrap();
        assert_eq!(slot, EpochSlot::Current);

        // Replaying the exact same `current` frame: all slots fail.
        assert!(
            entry
                .fsp_trial_decrypt(&ct, counter, &hdr, k_before, 2_100)
                .is_none(),
            "a genuine replay must be rejected by every slot"
        );
        // The pending window must not have been corrupted by the failed
        // trials.
        assert_eq!(entry.pending_highest_counter(), Some(0));

        // A pending-epoch frame sharing counter 0 with `current` (whose
        // counter 0 is already consumed) still authenticates against
        // `pending`.
        let (ct_p, c_p, hdr_p) = seal(&mut p_send, b"pending-c0", !k_before);
        assert_eq!(c_p, 0);
        let (pt, slot) = entry
            .fsp_trial_decrypt(&ct_p, c_p, &hdr_p, !k_before, 2_200)
            .expect("pending frame must decrypt despite current replay overlap");
        assert_eq!(pt, b"pending-c0");
        assert_eq!(slot, EpochSlot::Pending);
    }

    // 6. A failed trial against a non-winning slot leaves that slot's
    //    ReplayWindow::highest() unchanged (the section-4 invariant).
    #[test]
    fn trial_decrypt_failed_slot_leaves_replay_window_intact() {
        let (_cur_send, cur_recv) = xk_pair(1, 2);
        let (mut p_send, p_recv) = xk_pair(3, 4);
        let (_o_send, o_recv) = xk_pair(5, 6);

        let mut entry = entry_with_current(cur_recv);
        let k_before = entry.current_k_bit();
        entry.set_pending_session(p_recv);
        entry.set_previous_session_for_test(o_recv, 1_000);

        // Advance the pending sender so its frame carries a non-zero
        // counter — the cascade will still try (and fail) `current` and
        // `previous` first.
        for _ in 0..4 {
            let _ = seal(&mut p_send, b"warmup", !k_before);
        }
        let (ct, counter, hdr) = seal(&mut p_send, b"pending-hit", !k_before);
        assert_eq!(counter, 4);

        let (_pt, slot) = entry
            .fsp_trial_decrypt(&ct, counter, &hdr, false, 2_000) // hint says "current first"
            .expect("pending frame must decrypt");
        assert_eq!(slot, EpochSlot::Pending);

        // current and previous were tried and failed: their windows must
        // be untouched (highest still 0).
        assert_eq!(entry.current_highest_counter(), Some(0));
        assert_eq!(entry.previous_highest_counter(), Some(0));
        // Only the winning slot advanced.
        assert_eq!(entry.pending_highest_counter(), Some(4));
    }

    // 7. The retained msg3 payload is cleared once a peer frame
    //    authenticates against `pending`/new-`current`, not at the
    //    initiator's own cutover.
    #[test]
    fn msg3_retransmit_stops_on_peer_new_epoch_confirmed() {
        let (_cur_send, cur_recv) = xk_pair(1, 2);
        let (mut p_send, p_recv) = xk_pair(3, 4);

        let mut entry = entry_with_current(cur_recv);
        entry.set_pending_session(p_recv);
        entry.set_rekey_completed_ms(1_000);
        entry.set_rekey_msg3_payload(vec![0xAB; 73], 1_500);

        // The initiator's own liveness-timer cutover must NOT clear the
        // retained msg3 payload — the responder may not have it yet.
        assert!(entry.cutover_to_new_session(2_000));
        assert!(
            entry.rekey_msg3_payload().is_some(),
            "cutover alone must not stop msg3 retransmission"
        );
        assert!(!entry.peer_new_epoch_confirmed());

        // A peer frame authenticated against the post-cutover `current`
        // (new epoch) confirms the responder and clears the payload.
        let (ct, counter, hdr) = seal(&mut p_send, b"peer-on-new-epoch", entry.current_k_bit());
        let k_now = entry.current_k_bit();
        let (_pt, slot) = entry
            .fsp_trial_decrypt(&ct, counter, &hdr, k_now, 2_500)
            .unwrap();
        assert_eq!(slot, EpochSlot::Current);
        // Receive-path logic: current hit + retained payload + no pending
        // => responder confirmed.
        assert!(entry.rekey_msg3_payload().is_some() && entry.pending_new_session().is_none());
        entry.confirm_peer_new_epoch();
        assert!(entry.peer_new_epoch_confirmed());
        assert!(entry.rekey_msg3_payload().is_none());
    }

    // 8. After exhausting the retransmission budget, abandon_rekey runs
    //    and the entry is a clean Established with no pending.
    #[test]
    fn msg3_retransmit_budget_exhaustion_abandons_cleanly() {
        let (_cur_send, cur_recv) = xk_pair(1, 2);
        let (_p_send, p_recv) = xk_pair(3, 4);

        let mut entry = entry_with_current(cur_recv);
        entry.set_pending_session(p_recv);
        entry.set_rekey_completed_ms(1_000);
        entry.set_rekey_msg3_payload(vec![0xCD; 73], 1_500);

        // Simulate the resend driver exhausting its budget.
        let max_resends = 8;
        for i in 0..max_resends {
            entry.record_rekey_msg3_resend(2_000 + i as u64 * 100);
        }
        assert_eq!(entry.rekey_msg3_resend_count(), max_resends);

        // Budget exhausted -> abandon.
        entry.abandon_rekey();
        assert!(entry.rekey_msg3_payload().is_none());
        assert!(entry.pending_new_session().is_none());
        assert!(!entry.has_rekey_in_progress());
        assert!(entry.is_established());
        assert!(!entry.peer_new_epoch_confirmed());
    }

    // 9. The initiator cuts over on its timer while the responder has
    //    not; both directions still decrypt (overlapping epochs).
    //
    // Naming: in each `xk_pair` the `.0` session is node A's view and
    // `.1` is node B's view; they seal frames the other one decrypts. A
    // is the rekey initiator, B the responder.
    #[test]
    fn initiator_cutover_safe_before_responder() {
        // Pre-rekey ("old") epoch and post-rekey ("new") epoch pairs.
        let (old_a, old_b) = xk_pair(1, 2);
        let (new_a, mut new_b) = xk_pair(3, 4);

        // Node A (initiator): current = old_a, pending = new_a, retains a
        // msg3 payload, then cuts over on its own liveness timer before
        // the responder has received msg3.
        let mut a = entry_with_current(old_a);
        a.set_rekey_completed_ms(1_000);
        a.set_rekey_msg3_payload(vec![0xEE; 73], 1_500);
        a.set_pending_session(new_a);
        assert!(a.cutover_to_new_session(2_000));
        // A now: current = new_a, previous = old_a, K-bit flipped, msg3
        // payload still retained (responder not yet confirmed).
        assert!(a.rekey_msg3_payload().is_some());

        // Node B (responder): still entirely on the old epoch — no
        // pending, msg3 not yet received. B's `current` slot is `old_b`.
        let mut b = entry_with_current(old_b);

        // A -> B sealed in the NEW epoch (B has no pending slot yet).
        // This is the one residual liveness-bounded drop, closed by msg3
        // retransmission. Confirm it is a clean drop, not a panic.
        let (ct_new, c_new, hdr_new) = seal(&mut new_b, b"new-from-a", true);
        assert!(
            b.fsp_trial_decrypt(&ct_new, c_new, &hdr_new, true, 2_100)
                .is_none(),
            "responder without msg3 drops the new-epoch frame cleanly"
        );

        // B -> A still sealed in the OLD epoch (B seals from its own
        // `current` slot). A kept the old session as `previous`, so it
        // decrypts fine despite the cutover skew.
        let (ct_old, c_old, hdr_old) = {
            let b_old = b.current_noise_session_mut().unwrap();
            seal(b_old, b"old-from-b", false)
        };
        let (pt, slot) = a
            .fsp_trial_decrypt(&ct_old, c_old, &hdr_old, false, 2_200)
            .expect("initiator must still decrypt the responder's old-epoch frame");
        assert_eq!(pt, b"old-from-b");
        assert_eq!(slot, EpochSlot::Previous);

        // Once B receives msg3 it derives the new session as pending; A's
        // new-epoch frames then decrypt and drive B's promotion.
        let (new_a2, mut new_b2) = xk_pair(3, 4);
        b.set_pending_session(new_a2);
        let (ct_new2, c_new2, hdr_new2) = seal(&mut new_b2, b"new-from-a-2", true);
        let (pt, slot) = b
            .fsp_trial_decrypt(&ct_new2, c_new2, &hdr_new2, true, 2_300)
            .expect("responder must decrypt new-epoch frame once pending is installed");
        assert_eq!(pt, b"new-from-a-2");
        assert_eq!(slot, EpochSlot::Pending);
    }

    // 10. Drain-window expiry is peer-progress-aware (the rep-003
    //     scenario). After the initiator cuts over, a responder that
    //     never received msg3 keeps transmitting on the OLD epoch. The
    //     `previous` slot must NOT be retired while those old-epoch
    //     frames keep decrypting — even well past the 10 s fixed
    //     window — and must be retired once the peer finally goes
    //     silent on the old epoch.
    #[test]
    fn drain_expiry_is_peer_progress_aware() {
        const DRAIN_MS: u64 = 10_000;
        // Well clear of the shipped ceiling, so this case still exercises
        // the sliding deadline and nothing else.
        const MAX_MS: u64 = 120_000;
        let cutover_ms = 1_000;

        // Build the post-cutover state via the production cutover path:
        // start with the old session as `current`, the new session as
        // `pending`, then cut over so `current` = new epoch, `previous`
        // = old epoch, and the drain clock is stamped at the cutover.
        let (mut old_send, old_recv) = xk_pair(1, 2);
        let (_new_send, new_recv) = xk_pair(3, 4);
        let mut entry = entry_with_current(old_recv);
        entry.set_pending_session(new_recv);
        assert!(entry.cutover_to_new_session(cutover_ms));
        assert!(entry.is_draining());

        // The peer (responder) is still on the OLD epoch — it never
        // received msg3. Each old-epoch frame must decrypt against
        // `previous` and push the drain deadline out. Deliver frames at
        // t = 5s, 15s, 25s — the latter two are well past the fixed
        // 10 s window measured from the cutover at t=1s.
        let k_old = !entry.current_k_bit();
        for &t in &[5_000u64, 15_000, 25_000] {
            let (ct, counter, hdr) = seal(&mut old_send, b"still-old-epoch", k_old);
            let (_pt, slot) = entry
                .fsp_trial_decrypt(&ct, counter, &hdr, k_old, t)
                .expect("old-epoch frame must still decrypt while peer uses it");
            assert_eq!(slot, EpochSlot::Previous);
            // Even though `now - drain_started_ms` exceeds DRAIN_MS, the
            // window is NOT expired: the peer just used `previous`.
            assert!(
                !entry.drain_expired(t, DRAIN_MS, MAX_MS),
                "previous slot must not be retired while peer keeps using it (t={t})"
            );
            assert!(
                entry.previous_highest_counter().is_some(),
                "previous slot must remain live (t={t})"
            );
        }

        // The peer cuts over (or dies): no more old-epoch frames. The
        // last `previous`-slot use was at t=25_000; the window now
        // elapses DRAIN_MS after that, NOT DRAIN_MS after the cutover.
        assert!(
            !entry.drain_expired(34_999, DRAIN_MS, MAX_MS),
            "window must not expire before DRAIN_MS past the last previous use"
        );
        assert!(
            entry.drain_expired(35_000, DRAIN_MS, MAX_MS),
            "window must expire DRAIN_MS after the last previous-slot decrypt"
        );

        // Once expired, complete_drain retires the previous slot.
        entry.complete_drain();
        assert!(entry.previous_highest_counter().is_none());
        assert!(!entry.is_draining());
    }

    // 11. Absent any peer traffic on the old epoch, drain expiry still
    //     fires on the plain wall-clock window measured from the
    //     cutover — the peer-progress refinement must not delay
    //     retirement when the peer cut over cleanly (no `previous`-slot
    //     use at all).
    #[test]
    fn drain_expiry_unaffected_when_peer_off_old_epoch() {
        const DRAIN_MS: u64 = 10_000;
        const MAX_MS: u64 = 120_000;
        let cutover_ms = 1_000;

        let (_old_send, old_recv) = xk_pair(1, 2);
        let (_new_send, new_recv) = xk_pair(3, 4);
        let mut entry = entry_with_current(old_recv);
        entry.set_pending_session(new_recv);
        assert!(entry.cutover_to_new_session(cutover_ms));

        // No old-epoch frames ever arrive: `previous_last_used_ms` stays
        // 0, the deadline anchor is the cutover time.
        assert!(
            !entry.drain_expired(cutover_ms + DRAIN_MS - 1, DRAIN_MS, MAX_MS),
            "window must not expire early"
        );
        assert!(
            entry.drain_expired(cutover_ms + DRAIN_MS, DRAIN_MS, MAX_MS),
            "window must expire on the plain wall-clock timer when peer is off the old epoch"
        );
    }

    // The retention ceiling the drain cap added. The five rekey-policy
    // characterization tests that sat here on `maint` are not carried: they
    // pinned `check_session_rekey`'s boundaries before the `Fsp::poll_rekey`
    // hoist, and the hoisted predicate has its own tests in
    // `src/proto/fsp/tests/core.rs`.

    // 12. A peer that keeps exercising the old epoch delays erasure by a
    //     bounded amount rather than preventing it. The refreshes must
    //     continue past the ceiling: a case that stops refreshing at the
    //     boundary passes without the ceiling and proves nothing.
    #[test]
    fn drain_retention_is_capped_against_a_peer_pinning_the_old_epoch() {
        const DRAIN_MS: u64 = 10_000;
        const MAX_MS: u64 = 120_000;

        let (_old_send, old_recv) = xk_pair(1, 2);
        let (_new_send, new_recv) = xk_pair(3, 4);
        let mut entry = entry_with_current(old_recv);
        entry.set_pending_session(new_recv);
        assert!(entry.cutover_to_new_session(1));

        // One old-epoch frame every half window, which is what a peer
        // pinning the drain deadline actually does.
        let mut t = 1u64;
        while t < MAX_MS {
            entry.refresh_previous_use(t);
            assert!(
                !entry.drain_expired(t, DRAIN_MS, MAX_MS),
                "ceiling fired before the peer's grace ran out (t={t})"
            );
            t += DRAIN_MS / 2;
        }

        // Still refreshing, so the sliding deadline is nowhere near due.
        entry.refresh_previous_use(MAX_MS + 1);
        assert!(
            entry.drain_expired(MAX_MS + 1, DRAIN_MS, MAX_MS),
            "a peer pinning the old epoch retained the retired key past the ceiling"
        );
    }

    // 13. The ceiling must not shorten the grace the sliding deadline
    //     exists to give a peer that lost msg3 and is still catching up.
    #[test]
    fn drain_retention_cap_does_not_shorten_the_ordinary_grace() {
        const DRAIN_MS: u64 = 10_000;
        const MAX_MS: u64 = 120_000;
        const CUTOVER_MS: u64 = 1_000;

        let (_old_send, old_recv) = xk_pair(1, 2);
        let (_new_send, new_recv) = xk_pair(3, 4);
        let mut entry = entry_with_current(old_recv);
        entry.set_pending_session(new_recv);
        assert!(entry.cutover_to_new_session(CUTOVER_MS));
        assert!(entry.is_draining());

        // A peer that lost msg3 and is still catching up sends one
        // old-epoch frame part-way through the window.
        let last_use = CUTOVER_MS + DRAIN_MS / 2;
        entry.refresh_previous_use(last_use);
        assert!(!entry.drain_expired(CUTOVER_MS + DRAIN_MS, DRAIN_MS, MAX_MS));
        assert!(!entry.drain_expired(last_use + DRAIN_MS - 1, DRAIN_MS, MAX_MS));
        assert!(entry.drain_expired(last_use + DRAIN_MS, DRAIN_MS, MAX_MS));
    }

    // 14. The shipped ceiling has to clear the worst-case legitimate
    //     recovery of a peer that lost msg3: the msg3 resend ladder, the
    //     responder's handshake timeout, and the rekey dampening window
    //     before it may re-initiate. A later tightening of the ceiling
    //     reds this rather than silently amputating that recovery.
    #[test]
    fn drain_retention_cap_clears_the_msg3_recovery_budget() {
        const DRAIN_MS: u64 = 10_000;
        // 31 s resend ladder + 30 s handshake timeout + 30 s dampening.
        const RECOVERY_MS: u64 = 91_000;
        const CUTOVER_MS: u64 = 1_000;
        let max_ms = crate::node::handlers::rekey::drain_max_retention_ms(
            &crate::config::RateLimitConfig::default(),
        );

        let (_old_send, old_recv) = xk_pair(1, 2);
        let (_new_send, new_recv) = xk_pair(3, 4);
        let mut entry = entry_with_current(old_recv);
        entry.set_pending_session(new_recv);
        assert!(entry.cutover_to_new_session(CUTOVER_MS));
        assert!(entry.is_draining());

        entry.refresh_previous_use(CUTOVER_MS + RECOVERY_MS);
        assert!(
            !entry.drain_expired(CUTOVER_MS + RECOVERY_MS, DRAIN_MS, max_ms),
            "ceiling fires inside the msg3 recovery budget"
        );
    }
}
