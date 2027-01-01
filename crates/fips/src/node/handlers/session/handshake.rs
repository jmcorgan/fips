//! The end-to-end handshake as it arrives: SessionSetup, SessionAck and
//! SessionMsg3, and the coordinates the peer states in them.

use crate::node::Node;
use crate::node::reject::{RejectReason, SessionReject};
use crate::node::session::{SessionEntry, SessionInstant};
use crate::proto::fsp::{SessionAck, SessionMsg3, SessionSetup};
use crate::proto::stp::TreeCoordinate;
use fips_core::identity::NodeAddr;
use fips_core::node::rate_limit::Msg1Class;
use fips_core::noise::{XK_HANDSHAKE_MSG1_SIZE, XK_HANDSHAKE_MSG2_SIZE, XK_HANDSHAKE_MSG3_SIZE};
use fips_core::proto::rekey::{NodeKeys, Output, Reason, Role};

impl Node {
    /// Handle an incoming SessionSetup (Noise XK msg1).
    ///
    /// The remote node wants to establish an end-to-end session with us.
    /// We create an XK responder handshake, process msg1, send SessionAck with msg2,
    /// and hold the handshake as a responder candidate awaiting its msg3.
    pub(super) async fn handle_session_setup(
        &mut self,
        src_addr: &NodeAddr,
        link_peer: &NodeAddr,
        inner: &[u8],
    ) {
        let setup = match SessionSetup::decode_strict(inner) {
            Ok(s) => s,
            Err(e) => {
                debug!(
                    src = %self.peer_display_name(src_addr),
                    link_peer = %self.peer_display_name(link_peer),
                    error = %e,
                    "Malformed SessionSetup"
                );
                return;
            }
        };

        if setup.handshake_payload.len() != XK_HANDSHAKE_MSG1_SIZE {
            debug!(
                src = %self.peer_display_name(src_addr),
                link_peer = %self.peer_display_name(link_peer),
                len = setup.handshake_payload.len(),
                expected = XK_HANDSHAKE_MSG1_SIZE,
                "Invalid handshake payload size in SessionSetup"
            );
            return;
        }

        // Catch the named session's machine up first. The 1 s tick can
        // process a deadline or start instant up to a second late, and a
        // setup admitted or judged in that second meets a table and a state
        // the overdue poll is about to change: the poll can end the session,
        // so the setup would open a new entry the admission below never
        // charged, and it can end a completed rekey of this node's, which the
        // smaller node would otherwise keep by refusing the setup. Start
        // instants are polled too, so the setup can meet a rekey of this
        // node's that the poll has just started; a shell that polls at the
        // machine's next wake starts it at that instant, before the setup
        // arrives, so this is the order the machine is built for. The poll
        // runs ahead of the limiter because it is no step of the setup: it
        // does only work already due, sends nothing for the setup, and leaves
        // nothing due until the machine's next instant, so a flood of setups
        // naming the address polls it no more often than a timer would.
        let now = Self::session_now();
        self.poll_overdue(src_addr, now).await;

        // Meter the setup before anything is spent on it. This sits ahead of
        // every step of the setup into a session machine, so of every ack it
        // asks for (the stored ack a resent setup draws, and a new
        // candidate's alike): a refused msg1 emits nothing at all, which is
        // what bounds the ack amplification. It also precedes every responder
        // handshake construction, so a refusal costs no crypto. Moving it
        // below the existing-entry lookup would leave the stored-ack resend
        // unmetered.
        //
        // The class is read from the session table but the *key* is the link
        // peer: `src_addr` is chosen by the sender, so keying on it would be
        // no limit at all. A setup naming an established peer cannot grow the
        // table and is metered separately, so that a stranger flood over a
        // shared link cannot stop that peer's rekey from arming.
        // Population cap, ahead of the limiter so a full table costs no
        // token, no responder handshake and no ack. The predicate is "would
        // admitting this grow the table", not "is this a stranger": `class`
        // is Stranger for an existing entry still being set up too, and
        // refusing those would break in-flight legitimate handshakes and
        // the duplicate-ack resend. A setup joining such an entry as a new
        // candidate is checked against the half-open share below, once its
        // machine has said it would hold it, so that refusal comes after the
        // limiter and costs the link peer a token. Same shape as the pending-destination cap
        // in `queue_pending_packet`. Refuse rather than evict: msg1 is
        // unauthenticated here, so evicting would hand a stranger a teardown
        // primitive it does not have.
        if !self.admit_inbound_session(src_addr) {
            return;
        }

        let class = if self
            .sessions
            .get(src_addr)
            .is_some_and(|e| e.is_established())
        {
            Msg1Class::EstablishedLink
        } else {
            Msg1Class::Stranger
        };
        if !self
            .setup_rate_limiter
            .try_admit(link_peer, class, self.setup_now())
        {
            debug!(
                link_peer = %self.peer_display_name(link_peer),
                src = %self.peer_display_name(src_addr),
                ?class,
                "SessionSetup rate limited"
            );
            self.stats_mut()
                .record_reject(RejectReason::Session(SessionReject::SetupRateLimited));
            return;
        }

        // Every setup naming the address is its session machine's: one
        // naming an established peer is a rekey setup, any other a first
        // handshake's, and either way the machine holds it as a candidate
        // and asks for its SessionAck, answers a resent setup with the ack it
        // already sent, or refuses it. It changes nothing else: a setup,
        // forged or genuine, never holds back or cancels this node's own
        // attempt, and only an authenticated msg3 completes a candidate. No
        // setup is ever answered with a msg3 this node retains: while its
        // first msg3 waits for the peer, the smaller node refuses the setup
        // and the larger holds it as a candidate.
        let local = self.session_node_keys();
        let Some(entry) = self.sessions.get(src_addr) else {
            self.open_inbound_session(src_addr, link_peer, &setup, &local, now)
                .await;
            return;
        };
        let established = entry.is_established();
        // A setup that would add a candidate to a session still being set
        // up takes one more place of the half-open share; a copy of a held
        // setup, a refused one and one replacing an evicted candidate take
        // none.
        if !established
            && entry.grows(now, &setup.handshake_payload, *link_peer)
            && !self.admit_half_open_candidate(src_addr)
        {
            return;
        }
        let entry = self.sessions.get_mut(src_addr).unwrap();
        let held = entry.candidate_count();
        let out = entry.step_setup(
            &setup.handshake_payload,
            *link_peer,
            setup.src_coords.clone(),
            now,
            &local,
        );
        let armed = entry.candidate_count() > held;
        let refused = out
            .iter()
            .any(|o| matches!(o, Output::Reject(Reason::TieBreakKept)));
        if established {
            if armed {
                self.stats_mut().session.rekey_armed += 1;
                debug!(
                    src = %self.peer_display_name(src_addr),
                    "FSP rekey: answered the peer's setup, awaiting msg3"
                );
            }
            if refused {
                // The smaller node's own rekey has completed, or its msg3
                // is still resent, and waits for the peer under its keys: a
                // deployed peer commits on an ack, so the setup is refused
                // rather than answered.
                debug!(
                    src = %self.peer_display_name(src_addr),
                    "FSP setup refused: our own completed handshake waits for the peer"
                );
                self.stats_mut()
                    .record_reject(RejectReason::Session(SessionReject::RekeyPending));
            }
        } else if refused {
            debug!(
                src = %self.peer_display_name(src_addr),
                reason = "tie-break-won",
                "Simultaneous session initiation: our setup is young and the smaller, refusing theirs"
            );
        } else if armed {
            debug!(src = %self.peer_display_name(src_addr), "SessionSetup held, SessionAck sent, awaiting msg3");
        }
        self.run_session_outputs_answering(src_addr, out, !established, Some(&setup.src_coords))
            .await;
    }

    /// Open a session for the first setup naming `src_addr`, which arrived
    /// over `link_peer`: the machine holds it as a candidate and asks for its
    /// SessionAck. The admission caps were checked before. Nothing the setup
    /// says is proven, so the session names only the claimed address until
    /// a msg3 completes the candidate.
    async fn open_inbound_session(
        &mut self,
        src_addr: &NodeAddr,
        link_peer: &NodeAddr,
        setup: &SessionSetup,
        local: &NodeKeys,
        now: SessionInstant,
    ) {
        let (entry, out) = SessionEntry::answering(
            *src_addr,
            &setup.handshake_payload,
            *link_peer,
            setup.src_coords.clone(),
            self.session_params(),
            local,
            *self.node_addr(),
            now,
        );
        if entry.candidate_count() == 0 {
            // The machine refused the setup and asked for its own teardown:
            // there is no session to keep.
            debug!(src = %self.peer_display_name(src_addr), ?out, "SessionSetup refused, no session opened");
            return;
        }
        self.sessions.insert(*src_addr, entry);
        debug!(src = %self.peer_display_name(src_addr), "SessionSetup opened a session, SessionAck sent, awaiting msg3");
        self.run_session_outputs_answering(src_addr, out, true, Some(&setup.src_coords))
            .await;
    }

    /// Handle an incoming SessionAck (Noise XK msg2).
    ///
    /// Processes msg2, generates and sends msg3, then transitions to Established.
    pub(super) async fn handle_session_ack(&mut self, src_addr: &NodeAddr, inner: &[u8]) {
        let ack = match SessionAck::decode_strict(inner) {
            Ok(a) => a,
            Err(e) => {
                debug!(error = %e, "Malformed SessionAck");
                return;
            }
        };

        if ack.handshake_payload.len() != XK_HANDSHAKE_MSG2_SIZE {
            debug!(
                len = ack.handshake_payload.len(),
                expected = XK_HANDSHAKE_MSG2_SIZE,
                "Invalid handshake payload size in SessionAck"
            );
            return;
        }

        // The reply to this node's own attempt, first handshake or rekey, is
        // the session machine's. Nothing in it is authenticated until it
        // reads on a fork of the attempt's handshake and bonds to the key
        // this node dialed, so a forged or corrupt ack changes nothing: the
        // attempt keeps its handshake, its schedule and its deadline, which
        // runs from the setup this node sent.
        let local = self.session_node_keys();
        let now = Self::session_now();
        let Some(entry) = self.sessions.get_mut(src_addr) else {
            debug!(src = %self.peer_display_name(src_addr), "SessionAck for unknown session");
            self.stats_mut()
                .record_reject(RejectReason::Session(SessionReject::UnknownSession));
            return;
        };
        let opening = !entry.is_established();
        let out = entry.step_reply(&ack.handshake_payload, ack.src_coords.clone(), now, &local);
        let established = opening && entry.is_established();
        if established {
            let warmup = self.config().node.session.coords_warmup_packets;
            let mmp = self.config().node.session_mmp.clone();
            if let Some(entry) = self.sessions.get_mut(src_addr) {
                entry.establish(warmup, &mmp, now);
            }
        }
        // msg2 has authenticated and completed the first handshake, so the
        // peer's statement of its own coordinates is written once per
        // session, replacing a verified entry that differs. It goes in before
        // the msg3 goes out, so that the msg3 and what follows are routed by
        // it rather than by a position the peer has left.
        if established {
            self.write_stated(src_addr, ack.src_coords.clone());
        }
        // The msg3 goes out before the packets held for the session: the
        // machine retains it and resends it until any frame from the peer
        // authenticates, since the responder is established only once it
        // arrives.
        self.run_session_outputs(src_addr, out, opening).await;
        if !established {
            return;
        }
        self.flush_pending_packets(src_addr).await;
        self.flush_pending_native(src_addr).await;
        info!(src = %self.peer_display_name(src_addr), "Session established (initiator, XK)");
    }

    /// Write the coordinates the session peer `peer` states for itself in a
    /// message of the session that has authenticated, under its address
    /// ([`Node::insert_stated`]), logging a foreign-root refusal.
    pub(super) fn write_stated(&mut self, peer: &NodeAddr, coords: TreeCoordinate) {
        if self
            .insert_stated(*peer, coords, Self::route_now())
            .is_none()
        {
            debug!(
                src = %self.peer_display_name(peer),
                reason = "foreign-root",
                "Session peer's coordinate hint refused"
            );
        }
    }

    /// Handle an incoming SessionMsg3 (Noise XK msg3).
    ///
    /// The initiator reveals their encrypted static key. The responder
    /// processes msg3, learns the initiator's identity, and transitions
    /// to Established.
    pub(super) async fn handle_session_msg3(&mut self, src_addr: &NodeAddr, inner: &[u8]) {
        let msg3 = match SessionMsg3::decode_strict(inner) {
            Ok(m) => m,
            Err(e) => {
                debug!(error = %e, "Malformed SessionMsg3");
                return;
            }
        };

        if msg3.handshake_payload.len() != XK_HANDSHAKE_MSG3_SIZE {
            debug!(
                len = msg3.handshake_payload.len(),
                expected = XK_HANDSHAKE_MSG3_SIZE,
                "Invalid handshake payload size in SessionMsg3"
            );
            return;
        }

        // Every candidate, first-handshake or rekey, is the session
        // machine's: one dispatcher tries the msg3 against each, newest
        // first, and the first that reads it and bonds completes it. Nothing
        // here has been authenticated until a read succeeds, so a msg3 none
        // of them reads changes nothing, and `touch()` is deliberately not
        // called, so a spray cannot push the session's deadlines out.
        let local = self.session_node_keys();
        let now = Self::session_now();
        let Some(entry) = self.sessions.get_mut(src_addr) else {
            debug!(src = %self.peer_display_name(src_addr), "SessionMsg3 for unknown session");
            self.stats_mut()
                .record_reject(RejectReason::Session(SessionReject::UnknownSession));
            return;
        };
        let opening = !entry.is_established();
        let completed = entry.has_pending();
        let out = entry.step_final(&msg3.handshake_payload, now, &local);
        let established = opening && entry.is_established();
        let peer_key = entry.peer_key();
        let answered = out.iter().any(|o| {
            matches!(
                o,
                Output::Installed {
                    role: Role::Responder,
                    ..
                }
            )
        });
        if completed && answered {
            // A completed rekey of this node's own, still waiting for the
            // peer, gave way to the peer's: only a msg3 carrying the
            // session's own peer key does this, and the keys it displaced
            // may have been in use.
            self.stats_mut().session.pending_replaced += 1;
            warn!(
                src = %self.peer_display_name(src_addr),
                "FSP rekey: newly completed session replaced one still awaiting cutover"
            );
        }
        for o in &out {
            match o {
                Output::Reject(Reason::TieBreakKept) if !opening => {
                    self.stats_mut()
                        .record_reject(RejectReason::Session(SessionReject::RekeyTiebreak));
                }
                Output::Reject(Reason::FinalNoAttempt) => {
                    debug!(
                        src = %self.peer_display_name(src_addr),
                        reason = "no-candidate",
                        "SessionMsg3 but session holds no candidate"
                    );
                    self.stats_mut()
                        .record_reject(RejectReason::Session(SessionReject::BadState));
                }
                Output::Reject(Reason::FinalUnauthenticated) => {
                    debug!(
                        src = %self.peer_display_name(src_addr),
                        reason = "no-candidate-matched",
                        "Failed to process Noise XK msg3 against any candidate, keeping them"
                    );
                }
                _ => {}
            }
        }
        if established {
            // The claimed address was checked against the key the msg3
            // authenticated: the machine's bond for a session a setup opened
            // is that address, so a msg3 under another node's key completes
            // nothing.
            if let Some(key) = peer_key {
                self.register_identity(*src_addr, key.public_key(secp256k1::Parity::Even));
            }
            let warmup = self.config().node.session.coords_warmup_packets;
            let mmp = self.config().node.session_mmp.clone();
            if let Some(entry) = self.sessions.get_mut(src_addr) {
                entry.establish(warmup, &mmp, now);
            }
        }
        self.run_session_outputs(src_addr, out, opening).await;
        if !established {
            return;
        }
        self.flush_pending_packets(src_addr).await;
        self.flush_pending_native(src_addr).await;
        info!(src = %self.peer_display_name(src_addr), "Session established (responder, XK)");
    }
}
