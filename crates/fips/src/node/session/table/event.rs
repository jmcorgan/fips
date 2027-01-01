//! What the sessions are told, and the one way in for it.
//!
//! An event is what leads to effects: each comes to [`Sessions::handle`], and so
//! does the answer to each effect. Three kinds of call are not events. The
//! application's packets have calls of their own (`packets.rs`), as every packet
//! would pay for the way through here. A question that is answered at once,
//! such as whether a signal is believed, is a method that says so. So is what
//! ends a session from outside, since code that cannot wait does that.

use super::Sessions;
use crate::node::session::SessionInstant;
use crate::node::session::effect::{
    Call, SessionAnswer, SessionAsked, SessionEffect, SessionStep, SessionView, Setup, Signal,
};
use crate::proto::stp::TreeCoordinate;
use fips_core::identity::NodeAddr;
use secp256k1::PublicKey;

/// Something that happened, for the sessions to say what is to be done.
pub(in crate::node) enum SessionEvent {
    /// This node wants a session to `dest`, to which there is a next hop, and
    /// none is up or being opened by it. [`Sessions::opened`] says afterwards
    /// what came of it.
    Open {
        /// The destination.
        dest: NodeAddr,
        /// Its key.
        key: PublicKey,
        /// When.
        now: SessionInstant,
    },
    /// A setup came.
    Setup {
        /// The setup.
        setup: Setup,
        /// The time that its link peer's budget goes by.
        charged_at: SessionInstant,
    },
    /// An ack came.
    Ack {
        /// The node it names as its sender.
        src: NodeAddr,
        /// Its handshake message, of the right length.
        msg2: Vec<u8>,
        /// The place in the tree its sender states of itself.
        coords: TreeCoordinate,
        /// When it came.
        now: SessionInstant,
    },
    /// A msg3 came.
    Msg3 {
        /// The node it names as its sender.
        src: NodeAddr,
        /// Its handshake message, of the right length.
        msg3: Vec<u8>,
        /// When it came.
        now: SessionInstant,
    },
    /// A CoordsRequired about `dest` came, and is believed.
    CoordsRequired {
        /// The destination.
        dest: NodeAddr,
        /// Whether its key is known, without which it cannot be looked up.
        key_known: bool,
        /// When it came.
        now: SessionInstant,
    },
    /// A PathBroken about `dest` came, and is believed. What it leads to beside
    /// its warmup is of more than the sessions, so the shell goes through it, and
    /// comes back with [`Self::Step`].
    PathBroken {
        /// The destination.
        dest: NodeAddr,
        /// When it came.
        now: SessionInstant,
    },
    /// The shell has come to this step of an event it goes through itself.
    Step(SessionStep),
    /// The reports of a tick that begins at `now_ms` may be due.
    Reports {
        /// When the tick begins.
        now_ms: u64,
    },
    /// The machine of every session is to be polled.
    Polls {
        /// The time each is polled at.
        now: SessionInstant,
    },
    /// This came of an effect, whose asker says what it was.
    Answer(SessionAsked, SessionAnswer),
}

impl Sessions {
    /// Take `event`, and return what is to be done, in order.
    #[must_use]
    pub(in crate::node) fn handle(
        &mut self,
        event: SessionEvent,
        call: &Call<'_>,
        view: &impl SessionView,
    ) -> Vec<SessionEffect> {
        match event {
            SessionEvent::Open { dest, key, now } => self.open(dest, &key, now, call, view),
            SessionEvent::Setup { setup, charged_at } => {
                self.setup_came(setup, charged_at, call, view)
            }
            SessionEvent::Ack {
                src,
                msg2,
                coords,
                now,
            } => self.ack(src, &msg2, coords, now, call),
            SessionEvent::Msg3 { src, msg3, now } => self.msg3(src, &msg3, now, call),
            SessionEvent::CoordsRequired {
                dest,
                key_known,
                now,
            } => {
                let packets = call.node.session.coords_warmup_packets;
                self.coords_wanted(dest, key_known, packets, now)
            }
            SessionEvent::PathBroken { dest, now } => {
                let warmup = self.warm(Signal::PathBroken, dest, now);
                warmup.into_iter().collect()
            }
            SessionEvent::Step(step) => self.step(step),
            SessionEvent::Reports { now_ms } => self.reports(now_ms),
            SessionEvent::Polls { now } => self.polls(now),
            SessionEvent::Answer(asked, answer) => self.answered(asked, answer, call, view),
        }
    }

    /// Go on by the `answer` to what was `asked`.
    fn answered(
        &mut self,
        asked: SessionAsked,
        answer: SessionAnswer,
        call: &Call<'_>,
        view: &impl SessionView,
    ) -> Vec<SessionEffect> {
        match (asked, answer) {
            (SessionAsked::Nothing, SessionAnswer::Done) => Vec::new(),
            (SessionAsked::Nothing, SessionAnswer::Sent(sent, verdict)) => self.sent(sent, verdict),
            (SessionAsked::Step(step), SessionAnswer::Done) => self.step(step),
            (SessionAsked::Poll { dest, now }, SessionAnswer::Reachable(reachable)) => {
                self.polled(dest, now, reachable, call)
            }
            (SessionAsked::Setup(setup), SessionAnswer::Now(charged_at)) => {
                self.setup(*setup, charged_at, call, view)
            }
            (asked, _) => {
                unreachable!("carrying an effect out answers what it asks, not {asked:?}")
            }
        }
    }
}
