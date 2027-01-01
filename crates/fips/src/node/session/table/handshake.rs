//! The sessions' handshakes: what a setup, an ack and a msg3 come to, and what
//! a session's machine asks for.
//!
//! A machine is told of a message and returns its outputs. They are made into
//! effects as soon as it has, since they are not plain data, and counted then.

use super::Sessions;
use crate::node::reject::SessionReject;
use crate::node::session::effect::{
    Ask, Call, RekeyNote, SessionEffect, SessionNote, SessionView, Setup, SetupCame,
};
use crate::node::session::{Replied, SessionEntry, SessionInstant, SessionOutputs};
use crate::proto::stp::TreeCoordinate;
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::{Abandon, EvidenceKind, MsgKind, Output, Reason, Role};
use fips_core::utils::verdict::Cause;
use secp256k1::{PublicKey, XOnlyPublicKey};

impl Sessions {
    /// Start this node's own attempt at a session to `dest`, whose key is
    /// `key`, at `now`. [`Self::opened`] says what came of it once the effects
    /// have been carried out.
    ///
    /// A session that the peer's setups opened gets the attempt beside its
    /// candidates and keeps those, and its setup being refused is loss, which
    /// the machine's resends recover. A new session is in the table while its
    /// setup is sent, and stays only if that leaves ([`Self::sent`]).
    #[must_use]
    pub(super) fn open(
        &mut self,
        dest: NodeAddr,
        key: &PublicKey,
        now: SessionInstant,
        call: &Call<'_>,
        view: &impl SessionView,
    ) -> Vec<SessionEffect> {
        self.unopened = None;
        let entry = self.table.get_mut(&dest);
        let new = entry.is_none();
        let out = match entry {
            Some(entry) => entry.open(key, now, call.keys),
            None => {
                let (me, params) = (view.addr(), call.params());
                let (entry, out) = SessionEntry::opened(dest, key, params, call.keys, me, now);
                self.table.insert(dest, entry);
                out
            }
        };
        let mut effects = self.outputs(dest, out, true, None);
        for effect in &mut effects {
            if let SessionEffect::Send(Ask::Handshake { first, .. }) = effect {
                *first = new;
            }
        }
        effects
    }

    /// Whether the attempt that [`Self::open`] started last goes on, or else
    /// why its session is not opened. That is said once.
    pub(in crate::node) fn opened(&mut self) -> Result<(), Cause> {
        self.unopened.take().map_or(Ok(()), Err)
    }

    /// Take `setup`, which has just come: at once ([`Self::setup`]), or after
    /// the machine of the session it names has been polled, if that is overdue.
    ///
    /// The tick can poll a machine up to a second late, and a setup that is
    /// admitted and judged in that second meets a table and a state the poll is
    /// about to change. The poll can end the session, so that the setup would
    /// open one that was never charged for. It can end a completed rekey of
    /// this node's, which the smaller node would otherwise keep by refusing the
    /// setup, and a deployed peer sends its rekey setup once, so that costs the
    /// rekey. A poll that is due starts this node's own rekey too, before the
    /// setup is judged, as polling at the machine's next wake would have: it is
    /// all of the work that is due or none of it.
    ///
    /// The poll comes before the budgets because it is no part of the setup. It
    /// does only what is due, sends nothing for the setup, and leaves nothing
    /// due until the machine's next wake, so a flood of setups that name one
    /// address polls it no more often than a timer would.
    #[must_use]
    pub(super) fn setup_came(
        &mut self,
        setup: Setup,
        charged_at: SessionInstant,
        call: &Call<'_>,
        view: &impl SessionView,
    ) -> Vec<SessionEffect> {
        let (dest, now) = (setup.src, setup.now);
        let entry = self.table.get(&dest);
        if entry.is_some_and(|entry| entry.wake_due(now)) {
            let poll = SessionEffect::Poll { dest, now };
            return vec![poll, SessionEffect::Setup(Box::new(setup))];
        }
        self.setup(setup, charged_at, call, view)
    }

    /// Poll the machine of every session at `now`, each when the queue reaches
    /// it. The shell is asked for a next hop also toward one whose session is
    /// gone by then.
    #[must_use]
    pub(super) fn polls(&self, now: SessionInstant) -> Vec<SessionEffect> {
        let dests = self.table.keys().copied();
        dests
            .map(|dest| SessionEffect::Poll { dest, now })
            .collect()
    }

    /// Take `setup`, if it is admitted ([`Self::admit_setup`]), which is asked
    /// before anything is spent on it: one that is refused emits nothing.
    /// `charged_at` is the time its link peer's budget goes by.
    ///
    /// Every setup that names an address is for the machine of its session: one
    /// that names an established peer is a rekey's, any other a first
    /// handshake's. Either way the machine holds it as a candidate and asks for
    /// its ack, answers one sent again with the ack it has, or refuses it. It
    /// changes nothing else, since a setup proves nothing: it never holds back
    /// or cancels this node's own attempt, and only a msg3 completes a
    /// candidate. No setup is answered with a msg3 this node retains: while its
    /// first msg3 waits for the peer, the smaller node refuses the setup and
    /// the larger holds it.
    #[must_use]
    pub(super) fn setup(
        &mut self,
        setup: Setup,
        charged_at: SessionInstant,
        call: &Call<'_>,
        view: &impl SessionView,
    ) -> Vec<SessionEffect> {
        let Setup {
            src,
            link_peer,
            msg1,
            coords,
            now,
        } = setup;
        let max = call.node.limits.max_sessions;
        if let Err(why) = self.admit_setup(&src, &link_peer, &msg1, max, now, charged_at) {
            return vec![SessionEffect::Note(SessionNote::SetupRefused {
                src,
                link_peer,
                max,
                why,
            })];
        }
        let note = |came| SessionEffect::Note(SessionNote::SetupCame(src, came));
        let Some(entry) = self.table.get_mut(&src) else {
            // Nothing the setup says is proven, so the session is only for the
            // address it claims until a msg3 completes it.
            let (entry, out) = SessionEntry::answering(
                src,
                &msg1,
                link_peer,
                coords.clone(),
                call.params(),
                call.keys,
                view.addr(),
                now,
            );
            if entry.candidate_count() == 0 {
                // The machine refused the setup and asked for its own end.
                return vec![note(SetupCame::NotOpened(format!("{out:?}")))];
            }
            self.table.insert(src, entry);
            let mut effects = vec![note(SetupCame::Opened)];
            effects.extend(self.outputs(src, out, true, Some(&coords)));
            return effects;
        };
        let opening = !entry.is_established();
        let held = entry.candidate_count();
        let out = entry.step_setup(&msg1, link_peer, coords.clone(), now, call.keys);
        let armed = entry.candidate_count() > held;
        let refused = out
            .iter()
            .any(|o| matches!(o, Output::Reject(Reason::TieBreakKept)));
        let mut effects = Vec::new();
        if opening {
            if refused {
                effects.push(note(SetupCame::Outranked));
            } else if armed {
                effects.push(note(SetupCame::Held));
            }
        } else {
            if armed {
                self.stats.rekey_armed += 1;
                effects.push(note(SetupCame::RekeyAnswered));
            }
            if refused {
                // The smaller node's own rekey has completed, or its msg3 is
                // still resent, and waits for the peer under its keys. A
                // deployed peer commits on an ack, so it gets none.
                self.stats.record_reject(SessionReject::RekeyPending);
                effects.push(note(SetupCame::RekeyRefused));
            }
        }
        effects.extend(self.outputs(src, out, opening, Some(&coords)));
        effects
    }

    /// Take the ack of `src`, whose handshake message is `msg2` and which
    /// states its own place in the tree as `coords`, at `now`.
    ///
    /// It is for this node's own attempt, first handshake or rekey. Nothing in
    /// it is proven until it reads on a copy of the attempt's handshake and
    /// bonds to the key this node dialled, so a forged or damaged one changes
    /// nothing: the attempt keeps its handshake, its resends and its deadline.
    ///
    /// One that reads and bonds to another key is counted apart from one that
    /// does not read: either a stale address of the peer's is being retried or
    /// somebody answers this node's handshakes under a key of their own. The
    /// address it came from is a field of its envelope, so the attempt is kept
    /// for the peer's own ack either way.
    ///
    /// One that completes the first handshake has proven `coords`, which are
    /// kept once for each session, before the msg3 goes out: the msg3 and what
    /// follows are routed by them, and not by a place the peer has left.
    #[must_use]
    pub(super) fn ack(
        &mut self,
        src: NodeAddr,
        msg2: &[u8],
        coords: TreeCoordinate,
        now: SessionInstant,
        call: &Call<'_>,
    ) -> Vec<SessionEffect> {
        let Some(entry) = self.table.get_mut(&src) else {
            return self.unknown(SessionNote::AckUnknown(src));
        };
        let opening = !entry.is_established();
        let Replied { mut out, mismatch } = entry.step_reply(msg2, coords.clone(), now, call.keys);
        let up = up(opening, entry);
        let mut effects = Vec::new();
        if mismatch {
            out.retain(|o| !matches!(o, Output::Reject(Reason::ReplyUnauthenticated)));
            self.stats.record_reject(if opening {
                SessionReject::AckIdentityMismatch
            } else {
                SessionReject::RekeyKeyMismatch
            });
            let note = SessionNote::AckMismatch { src, opening };
            effects.push(SessionEffect::Note(note));
        }
        if up.is_some() {
            entry.establish(
                call.node.session.coords_warmup_packets,
                &call.node.session_mmp,
                now,
            );
            effects.push(SessionEffect::StateCoords { dest: src, coords });
        }
        // The msg3 goes out before the packets held for the session: the machine
        // retains it and resends it until any frame from the peer
        // authenticates, since the responder is established only once it
        // arrives.
        effects.extend(self.outputs(src, out, opening, None));
        let (dest, role) = (src, Role::Initiator);
        effects.extend(up.map(|key| SessionEffect::Up { dest, key, role }));
        effects
    }

    /// Take the msg3 of `src`, whose handshake message is `msg3`, at `now`.
    ///
    /// The machine tries it against every candidate it holds, the newest first,
    /// and the first that reads it and bonds completes it. Nothing is proven
    /// until then, so one that none of them reads changes nothing, the
    /// session's idle timer and deadlines included: a spray of them cannot keep
    /// a session.
    ///
    /// The key it proves is known to be the claimed address's: that address is
    /// what the machine of a session opened by a setup is bonded to.
    #[must_use]
    pub(super) fn msg3(
        &mut self,
        src: NodeAddr,
        msg3: &[u8],
        now: SessionInstant,
        call: &Call<'_>,
    ) -> Vec<SessionEffect> {
        let Some(entry) = self.table.get_mut(&src) else {
            return self.unknown(SessionNote::Msg3Unknown(src));
        };
        let opening = !entry.is_established();
        let waiting = entry.has_pending();
        let out = entry.step_final(msg3, now, call.keys);
        let up = up(opening, entry);
        let answered = out.iter().any(|o| {
            matches!(
                o,
                Output::Installed {
                    role: Role::Responder,
                    ..
                }
            )
        });
        let mut effects = Vec::new();
        let mut note = |note| effects.push(SessionEffect::Note(note));
        if waiting && answered {
            // This node's own completed rekey gave way to the peer's. Only a
            // msg3 with the peer's own key does this, and the keys it displaced
            // may have been in use.
            self.stats.pending_replaced += 1;
            note(SessionNote::PendingReplaced(src));
        }
        for o in &out {
            match o {
                Output::Reject(Reason::TieBreakKept) if !opening => {
                    self.stats.record_reject(SessionReject::RekeyTiebreak);
                }
                Output::Reject(Reason::FinalNoAttempt) => {
                    self.stats.record_reject(SessionReject::BadState);
                    note(SessionNote::NoCandidate(src));
                }
                Output::Reject(Reason::FinalUnauthenticated) => {
                    note(SessionNote::NoneCompleted(src));
                }
                _ => {}
            }
        }
        if let Some(key) = up {
            effects.push(SessionEffect::KeyProven(src, key));
            entry.establish(
                call.node.session.coords_warmup_packets,
                &call.node.session_mmp,
                now,
            );
        }
        effects.extend(self.outputs(src, out, opening, None));
        let (dest, role) = (src, Role::Responder);
        effects.extend(up.map(|key| SessionEffect::Up { dest, key, role }));
        effects
    }

    /// Poll the machine of the session to `dest` at `now`: its resends and
    /// deadlines, and the rekey it may start, which it does not unless `dest`
    /// is `reachable`.
    #[must_use]
    pub(super) fn polled(
        &mut self,
        dest: NodeAddr,
        now: SessionInstant,
        reachable: bool,
        call: &Call<'_>,
    ) -> Vec<SessionEffect> {
        let Some(entry) = self.table.get_mut(&dest) else {
            return Vec::new();
        };
        let opening = !entry.is_established();
        let out = entry.poll_rekey(now, reachable, call.keys);
        self.outputs(dest, out, opening, None)
    }

    /// Count a message of a node there is no session with, and say so by
    /// `line`.
    fn unknown(&mut self, line: SessionNote) -> Vec<SessionEffect> {
        self.stats.record_reject(SessionReject::UnknownSession);
        vec![SessionEffect::Note(line)]
    }

    /// What the outputs `out` of the machine of the session to `dest` ask of
    /// the node, in order. `opening` says that its first handshake was open
    /// when the call that gave them began, and an ack among them answers a
    /// setup that stated `answering`.
    ///
    /// A send that is refused is loss: the machine is never told, and its
    /// resends and deadlines bound what the loss costs.
    #[must_use]
    pub(super) fn outputs(
        &mut self,
        dest: NodeAddr,
        out: SessionOutputs,
        opening: bool,
        answering: Option<&TreeCoordinate>,
    ) -> Vec<SessionEffect> {
        let mut effects = Vec::with_capacity(out.len());
        for output in out {
            let note = match output {
                Output::Send { msg, kind, .. } => {
                    let answering = answering.filter(|_| kind == MsgKind::Ack).cloned();
                    effects.push(SessionEffect::Send(Ask::Handshake {
                        dest,
                        msg,
                        kind,
                        opening,
                        first: false,
                        answering,
                    }));
                    continue;
                }
                Output::Prompt { tag } => {
                    effects.push(SessionEffect::Send(Ask::Prompt { dest, tag }));
                    continue;
                }
                Output::Teardown(why) => {
                    effects.push(SessionEffect::Close { dest, why, opening });
                    continue;
                }
                // The line for a session that is up comes after what was held
                // for it is sent.
                Output::Installed {
                    evidence: EvidenceKind::First,
                    ..
                } => continue,
                Output::Installed {
                    tag,
                    role,
                    evidence,
                } => RekeyNote::Moved {
                    tag,
                    role,
                    evidence,
                },
                Output::Retired { tag } => RekeyNote::Retired(tag),
                Output::Reverted { tag } => RekeyNote::Reverted(tag),
                Output::Abandoned(why) => {
                    match why {
                        Abandon::Unanswered if !opening => self.stats.rekey_unanswered += 1,
                        Abandon::Yielded if !opening => {
                            self.stats.record_reject(SessionReject::RekeyYielded);
                        }
                        _ => {}
                    }
                    RekeyNote::Abandoned { why, opening }
                }
                Output::Reject(Reason::CandidateExpired) => {
                    if !opening {
                        self.stats.rekey_expired += 1;
                    }
                    RekeyNote::CandidateExpired { opening }
                }
                // The session is bonded to the address the setups claimed, so a
                // msg3 with a key that address does not belong to proves only
                // that its candidate was forged, and only that one goes.
                Output::Reject(Reason::KeyMismatch) if opening => {
                    self.stats.record_reject(SessionReject::AddrMismatch);
                    RekeyNote::AddrMismatch
                }
                // A frame that no key reads, or that was read before, is dropped
                // where it came in, with a line of its own.
                Output::Reject(Reason::FrameUnauthenticated | Reason::Replay) => continue,
                Output::Reject(why) => {
                    if let Some(counted) = refusal(why, opening) {
                        self.stats.record_reject(counted);
                    }
                    if why == Reason::KeyMismatch {
                        let note = SessionNote::Rekey(dest, RekeyNote::KeyMismatch);
                        effects.push(SessionEffect::Note(note));
                    }
                    RekeyNote::Refused(why)
                }
                // The rekey that showed the restart has repaired the session:
                // the old keys are gone, and what it measures is per epoch.
                Output::PeerRestarted { epoch, .. } => {
                    self.stats.peer_restarted += 1;
                    RekeyNote::PeerRestarted(epoch)
                }
                // A cutover of a session has nothing that other layers send
                // again, the receive path delivers what a frame carries, and a
                // session's machine holds no index, worker copy or link msg1.
                Output::Rekeyed { .. }
                | Output::Deliver { .. }
                | Output::Bind { .. }
                | Output::Unbind { .. }
                | Output::Delegate { .. }
                | Output::Revoke { .. }
                | Output::Release(_)
                | Output::ReplaceRequested { .. }
                | Output::RedialRequested { .. } => continue,
            };
            effects.push(SessionEffect::Note(SessionNote::Rekey(dest, note)));
        }
        effects
    }
}

/// The key of the peer of `entry`, if the step just taken has brought the
/// session up: its first handshake was `opening` when the step began, and has
/// completed.
fn up(opening: bool, entry: &SessionEntry) -> Option<XOnlyPublicKey> {
    let up = opening && entry.is_established();
    up.then(|| entry.peer_key()).flatten()
}

/// The count a machine's refusal has, for those that one input alone can
/// produce, from a call that began with the first handshake open when
/// `opening`. A tie-break is counted where it is known which message met it,
/// and what a first handshake refuses of setups counts nothing, as the
/// candidates that expire there do not.
fn refusal(why: Reason, opening: bool) -> Option<SessionReject> {
    match why {
        Reason::CandidatesFull if !opening => Some(SessionReject::RekeyHeld),
        Reason::ReplyUnauthenticated => Some(SessionReject::AckHandshakeFailed),
        Reason::UnknownAttempt | Reason::LateReply => Some(SessionReject::BadState),
        Reason::KeyMismatch if !opening => Some(SessionReject::RekeyKeyMismatch),
        _ => None,
    }
}
