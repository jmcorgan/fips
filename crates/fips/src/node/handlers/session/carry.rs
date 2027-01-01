//! What the sessions ask for, carried out through the work queue, and the
//! lines about it. What is asked for is decided by `Sessions`
//! (`crate::node::session`).

use crate::Identity;
use crate::cache::CoordCache;
use crate::node::effects::NodeEffect;
use crate::node::handlers::mmp::format_throughput;
use crate::node::session::effect::{
    Ask, Call, Frame, Metrics, Sent, SessionAnswer, SessionAsked, SessionEffect, SessionNote,
    SessionView, SetupCame, Unmade, WarmupFor, What,
};
use crate::node::session::{Ended, SessionEvent, Sessions};
use crate::node::unsent::Unsent;
use crate::node::work::run;
use crate::node::{Node, NodeError};
use crate::proto::link::SessionDatagram;
use crate::proto::stp::{TreeCoordinate, TreeState};
use fips_core::identity::{NodeAddr, PeerIdentity};
use fips_core::proto::rekey::Role;
use fips_core::utils::verdict::{Cause, Verdict};
use secp256k1::Parity;

use super::send::seal_error;

/// The view the sessions decide by. It borrows the parts of the node it reads,
/// not the whole node, so the sessions can be changed beside it.
pub(in crate::node) struct View<'a> {
    identity: &'a Identity,
    coord_cache: &'a CoordCache,
    tree_state: &'a TreeState,
}

impl SessionView for View<'_> {
    fn addr(&self) -> NodeAddr {
        *self.identity.node_addr()
    }

    fn coords(&self) -> &TreeCoordinate {
        self.tree_state.my_coords()
    }

    fn cached(&self, dest: &NodeAddr) -> Option<TreeCoordinate> {
        self.coord_cache.get(dest, Node::route_now()).cloned()
    }

    fn announced(&self, peer: &NodeAddr) -> Option<TreeCoordinate> {
        self.tree_state.peer_coords(peer).cloned()
    }
}

impl Node {
    /// The sessions, and what they are given: the view, and what is the node's
    /// own.
    fn session_parts(&mut self) -> (&mut Sessions, View<'_>, Call<'_>) {
        let call = Call {
            node: &self.context.config.node,
            keys: &self.context.keys,
        };
        let view = View {
            identity: &self.context.identity,
            coord_cache: &self.coord_cache,
            tree_state: &self.tree_state,
        };
        (&mut self.sessions, view, call)
    }

    /// Tell the sessions of `event`, and carry out what they ask for.
    pub(in crate::node) async fn tell_sessions(&mut self, event: SessionEvent) {
        let (sessions, view, call) = self.session_parts();
        let effects = sessions.handle(event, &call, &view);
        self.run_sessions(effects).await;
    }

    /// Carry out what the sessions asked for at an event.
    pub(in crate::node) async fn run_sessions(&mut self, effects: Vec<SessionEffect>) {
        if effects.is_empty() {
            return;
        }
        run(self, effects.into_iter().map(NodeEffect::Session).collect()).await;
    }

    /// Carry out one effect of the sessions and say what came of it.
    pub(in crate::node) async fn carry_session(&mut self, effect: SessionEffect) -> SessionAnswer {
        match effect {
            SessionEffect::Step(_) => {}
            SessionEffect::Setup(_) => return SessionAnswer::Now(self.setup_now()),
            // Asked when the queue comes to it, since it marks the cached place
            // of the destination as used.
            SessionEffect::Poll { dest, .. } => {
                return SessionAnswer::Reachable(self.find_next_hop(&dest).is_some());
            }
            SessionEffect::Send(ask) => return self.send_asked(ask).await,
            SessionEffect::Close { dest, why, opening } => self.end_session(&dest, why, opening),
            SessionEffect::StateCoords { dest, coords } => self.write_stated(&dest, coords),
            SessionEffect::KeyProven(dest, key) => {
                self.register_identity(dest, key.public_key(Parity::Even));
            }
            SessionEffect::Lookup(dest) => {
                self.maybe_initiate_lookup(&dest).await;
            }
            SessionEffect::Up { dest, role, .. } => self.session_up(&dest, role).await,
            SessionEffect::Note(note) => self.log_session(note),
        }
        SessionAnswer::Done
    }

    /// Hand the sessions the `answer` to what they `asked`.
    pub(in crate::node) fn answer_session(
        &mut self,
        asked: SessionAsked,
        answer: SessionAnswer,
    ) -> Vec<NodeEffect> {
        let (sessions, view, call) = self.session_parts();
        let effects = sessions.handle(SessionEvent::Answer(asked, answer), &call, &view);
        effects.into_iter().map(NodeEffect::Session).collect()
    }

    /// Send what is held for the session to `dest`, which is up, a host's packets
    /// before the native API's datagrams, and then say that it is. `role` is
    /// which side of its first handshake this node was.
    async fn session_up(&mut self, dest: &NodeAddr, role: Role) {
        self.flush_pending_packets(dest).await;
        self.flush_pending_native(dest).await;
        let src = self.peer_display_name(dest);
        match role {
            Role::Initiator => info!(src = %src, "Session established (initiator, XX)"),
            Role::Responder => info!(src = %src, "Session established (responder, XX)"),
        }
    }

    /// Take what a session that has ended leaves: log what it measured, if it was
    /// up. Every end of a session comes here once, whatever ended it, for
    /// whoever has to know of it. A session that its peer's removal leaves in
    /// place has not ended.
    ///
    /// `name` is what the line calls the destination, from before the end.
    /// Without one, it is the name that is left after it.
    pub(in crate::node) fn session_gone(&mut self, ended: Ended, name: Option<&str>) {
        let Ended { gone, mmp } = ended;
        if let Some(mmp) = &mmp {
            let left = || self.peer_display_name(&gone.dest);
            let name = name.map_or_else(left, str::to_string);
            Self::log_session_mmp_teardown(&name, mmp);
        }
        #[cfg(test)]
        self.runtime.seams.session_gone(gone);
    }

    /// Have the message `ask` asks for made, send it, log the line every send of
    /// its kind has, and say what came of it.
    async fn send_asked(&mut self, ask: Ask) -> SessionAnswer {
        let now = Self::session_now();
        let (sessions, view, _) = self.session_parts();
        let (mut sent, came) = match sessions.build(ask, now, &view) {
            Ok(message) => {
                let dest = message.sent.dest;
                let unsent = message.sent.frame.map(|frame| unsent(dest, frame));
                let came = self.originate(&dest, message.payload, unsent).await;
                (message.sent, came)
            }
            Err(Unmade::Nothing(line)) => {
                line.into_iter().for_each(|line| self.log_session(line));
                return SessionAnswer::Done;
            }
            Err(Unmade::Lost { dest, frame, line }) => {
                self.runtime.unsent.push(unsent(dest, frame));
                self.log_session(line);
                return SessionAnswer::Done;
            }
            Err(Unmade::Unsealed(sent, why)) => {
                let error = seal_error(sent.dest, why);
                (sent, Err(error))
            }
        };
        let came = came.map(|wire| sent.wire = wire);
        self.log_sent(&sent, &came);
        let verdict = match came {
            Ok(()) => Verdict::Accepted,
            Err(error) => Verdict::Refused(Cause::new(error)),
        };
        SessionAnswer::Sent(sent, verdict)
    }

    /// Send `payload` to `dest` in a datagram of this node's, and return the
    /// size of its frame on the first link. If that fails and it was sealed on a
    /// counter, `unsent` records that the counter was used for a message that
    /// never left.
    pub(super) async fn originate(
        &mut self,
        dest: &NodeAddr,
        payload: Vec<u8>,
        unsent: Option<Unsent>,
    ) -> Result<usize, NodeError> {
        let ttl = self.config().node.session.default_ttl;
        let mut datagram = SessionDatagram::new(*self.node_addr(), *dest, payload).with_ttl(ttl);
        let came = self.send_session_datagram(&mut datagram).await;
        if came.is_err()
            && let Some(unsent) = unsent
        {
            self.runtime.unsent.push(unsent);
        }
        came
    }

    /// Log the line that every send of its kind has when it `came` to that.
    fn log_sent(&self, sent: &Sent, came: &Result<(), NodeError>) {
        let dest = &sent.dest;
        match (sent.what, came) {
            // Its line goes by how many failed before it, which the sessions
            // know.
            (What::Report(_), _) => {}
            (What::Handshake { kind, .. }, came) => self.log_handshake_sent(dest, kind, came),
            (What::Prompt, came) => self.log_prompt_sent(dest, came),
            (What::Warmup(_), Ok(())) => {
                debug!(dest = %self.peer_display_name(dest), "Sent standalone CoordsWarmup");
            }
            (What::Warmup(why), Err(error)) => match why {
                WarmupFor::Signal(signal) => debug!(dest = %dest, error = %error,
                    "Failed to send CoordsWarmup in response to {}", signal.name()),
                WarmupFor::Probe(id) => Self::log_probe_unwarmed(id, error),
                WarmupFor::Data => {
                    debug!(dest = %self.peer_display_name(dest), error = %error,
                        "Failed to send standalone CoordsWarmup before data packet");
                }
            },
        }
    }

    /// Log the line `note` stands for.
    fn log_session(&self, note: SessionNote) {
        let name = |addr: &NodeAddr| self.peer_display_name(addr);
        match note {
            SessionNote::SetupRefused {
                src,
                link_peer,
                max,
                why,
            } => self.log_setup_refused(&src, &link_peer, max, why),
            SessionNote::SetupCame(src, came) => self.log_setup(&src, came),
            SessionNote::AckUnknown(src) => {
                debug!(src = %name(&src), "SessionAck for unknown session");
            }
            SessionNote::AckMismatch { src, opening: true } => debug!(
                src = %name(&src),
                "Responder identity mismatch in SessionAck, keeping the initiation"
            ),
            SessionNote::AckMismatch {
                src,
                opening: false,
            } => warn!(
                src = %name(&src),
                "FSP rekey: responder static key differs from the established peer key, keeping the rekey"
            ),
            SessionNote::Msg3Unknown(src) => {
                debug!(src = %name(&src), "SessionMsg3 for unknown session");
            }
            SessionNote::PendingReplaced(src) => warn!(
                src = %name(&src),
                "FSP rekey: newly completed session replaced one still awaiting cutover"
            ),
            SessionNote::NoCandidate(src) => debug!(
                src = %name(&src),
                reason = "no-candidate",
                "SessionMsg3 but session holds no candidate"
            ),
            SessionNote::NoneCompleted(src) => debug!(
                src = %name(&src),
                reason = "no-candidate-matched",
                "Failed to process Noise XX msg3 against any candidate, keeping them"
            ),
            SessionNote::Rekey(dest, note) => self.log_session_rekey(&dest, note),
            SessionNote::Metrics(metrics) => self.log_session_metrics(&metrics),
            SessionNote::ReportFailed(dest, msg_type, error) => debug!(
                dest = %name(&dest),
                msg_type,
                error = %error,
                "Failed to send session MMP report"
            ),
            SessionNote::ReportsSuppressed(dest) => debug!(
                dest = %name(&dest),
                "Suppressing further session MMP send failure logs"
            ),
            SessionNote::ReportsResumed(dest, failures) => debug!(
                dest = %name(&dest),
                consecutive_failures = failures,
                "Resumed session MMP reporting"
            ),
            SessionNote::PlaceUnknown(dest) => trace!(
                dest = %name(&dest),
                "No cached coordinates for destination, skipping CoordsWarmup"
            ),
            SessionNote::Paced(signal, dest) => trace!(dest = %dest,
                "{} response rate-limited, skipping standalone CoordsWarmup", signal.name()),
            SessionNote::KeyUnknown(dest) => debug!(dest = %dest,
                "Skipping discovery after CoordsRequired: no cached identity for target"),
            SessionNote::Refilled(signal, dest, packets) => debug!(
                dest = %dest,
                warmup_packets = packets,
                "Reset coords warmup counter after {}", signal.name()
            ),
        }
    }

    /// Log what the setup that names `src` came to.
    fn log_setup(&self, src: &NodeAddr, came: SetupCame) {
        let src = self.peer_display_name(src);
        match came {
            SetupCame::Opened => {
                debug!(src = %src, "SessionSetup opened a session, SessionAck sent, awaiting msg3");
            }
            SetupCame::NotOpened(out) => {
                debug!(src = %src, out = %out, "SessionSetup refused, no session opened");
            }
            SetupCame::Held => {
                debug!(src = %src, "SessionSetup held, SessionAck sent, awaiting msg3");
            }
            SetupCame::Outranked => debug!(
                src = %src,
                reason = "tie-break-won",
                "Simultaneous session initiation: our setup is young and the smaller, refusing theirs"
            ),
            SetupCame::RekeyAnswered => {
                debug!(src = %src, "FSP rekey: answered the peer's setup, awaiting msg3");
            }
            SetupCame::RekeyRefused => debug!(
                src = %src,
                "FSP setup refused: our own completed handshake waits for the peer"
            ),
        }
    }

    /// Log what a session measures. It is named by its alias, or else by its
    /// key, and not by the host map, as a link is in its own such line.
    fn log_session_metrics(&self, metrics: &Metrics) {
        let alias = self.names.alias(&metrics.dest).cloned();
        let session = alias.unwrap_or_else(|| {
            let key = self.sessions.peer_key(&metrics.dest);
            key.map(|key| PeerIdentity::from_pubkey(key).short_npub())
                .unwrap_or_default()
        });
        let none = || "n/a".to_string();
        let rtt = metrics.rtt_ms.map_or_else(none, |ms| format!("{ms:.1}ms"));
        let loss = metrics.loss.map(|loss| format!("{:.1}%", loss * 100.0));
        debug!(
            session = %session,
            rtt = %rtt,
            loss = %loss.unwrap_or_else(none),
            jitter = format_args!("{:.1}ms", metrics.jitter_ms),
            goodput = %format_throughput(metrics.goodput),
            mtu = metrics.mtu,
            tx_pkts = metrics.sent,
            rx_pkts = metrics.received,
            "MMP session metrics"
        );
    }
}

/// What is recorded of a message to `dest`, sealed as `frame`, that never left:
/// its counter, so that the peer's report of it is not read as loss.
pub(super) fn unsent(dest: NodeAddr, frame: Frame) -> Unsent {
    Unsent::Session {
        dest,
        tag: frame.tag,
        counter: frame.counter,
    }
}
