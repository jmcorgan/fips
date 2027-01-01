//! What the sessions ask for, carried out through the work queue, and the
//! lines about it. What is asked for is decided by `Sessions`
//! (`crate::node::session`).

use crate::cache::CoordCache;
use crate::node::effects::NodeEffect;
use crate::node::handlers::mmp::format_throughput;
use crate::node::session::effect::{
    Ask, Call, Metrics, Sent, SessionAnswer, SessionAsked, SessionEffect, SessionNote, SessionView,
    Unmade, WarmupFor, What,
};
use crate::node::session::{SessionEvent, Sessions};
use crate::node::unsent::Unsent;
use crate::node::work::run;
use crate::node::{Node, NodeError};
use crate::proto::link::SessionDatagram;
use crate::proto::stp::{TreeCoordinate, TreeState};
use fips_core::identity::{NodeAddr, PeerIdentity};
use fips_core::utils::verdict::{Cause, Verdict};

use super::send::seal_error;

/// The view the sessions decide by. It borrows the parts of the node it reads,
/// not the whole node, so the sessions can be changed beside it.
pub(super) struct View<'a> {
    coord_cache: &'a CoordCache,
    tree_state: &'a TreeState,
}

impl SessionView for View<'_> {
    fn coords(&self) -> &TreeCoordinate {
        self.tree_state.my_coords()
    }

    fn cached(&self, dest: &NodeAddr) -> Option<TreeCoordinate> {
        self.coord_cache.get(dest, Node::route_now()).cloned()
    }
}

impl Node {
    /// The sessions, and what they are given: the view, and what is the node's
    /// own.
    fn session_parts(&mut self) -> (&mut Sessions, View<'_>, Call<'_>) {
        let call = Call {
            node: &self.context.config.node,
        };
        let view = View {
            coord_cache: &self.coord_cache,
            tree_state: &self.tree_state,
        };
        (&mut self.sessions, view, call)
    }

    /// Tell the sessions of `event`, and carry out what they ask for.
    pub(in crate::node) async fn tell_sessions(&mut self, event: SessionEvent) {
        let (sessions, _, call) = self.session_parts();
        let effects = sessions.handle(event, &call);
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
            SessionEffect::Send(ask) => return self.send_asked(ask).await,
            SessionEffect::Lookup(dest) => {
                self.maybe_initiate_lookup(&dest).await;
            }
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
        let (sessions, _, call) = self.session_parts();
        let effects = sessions.handle(SessionEvent::Answer(asked, answer), &call);
        effects.into_iter().map(NodeEffect::Session).collect()
    }

    /// Have the message `ask` asks for made, and send it.
    async fn send_asked(&mut self, ask: Ask) -> SessionAnswer {
        let now = Self::session_now();
        let (sessions, view, _) = self.session_parts();
        let (sent, came) = match sessions.build(ask, now, &view) {
            Ok(message) => {
                let unsent = message.sent.frame.map(|frame| Unsent::Session {
                    dest: message.sent.dest,
                    tag: frame.tag,
                    counter: frame.counter,
                });
                let came = self
                    .originate(&message.sent.dest, message.payload, unsent)
                    .await;
                (message.sent, came)
            }
            Err(Unmade::Nothing(line)) => {
                line.into_iter().for_each(|line| self.log_session(line));
                return SessionAnswer::Done;
            }
            Err(Unmade::Unsealed(sent, why)) => {
                let error = seal_error(sent.dest, why);
                (sent, Err(error))
            }
        };
        self.log_sent(&sent, &came);
        let verdict = match came {
            Ok(()) => Verdict::Accepted,
            Err(error) => Verdict::Refused(Cause::new(error)),
        };
        SessionAnswer::Sent(sent, verdict)
    }

    /// Send `payload` to `dest` in a datagram of this node's. If that fails
    /// and it was sealed on a counter, `unsent` records that the counter was
    /// used for a message that never left.
    async fn originate(
        &mut self,
        dest: &NodeAddr,
        payload: Vec<u8>,
        unsent: Option<Unsent>,
    ) -> Result<(), NodeError> {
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
