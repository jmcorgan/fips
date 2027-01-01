//! What the sessions are told, and the one way in for it.
//!
//! An event is what leads to effects: a tick whose reports may be due, a routing
//! signal that is believed, and the answer to each effect come to
//! [`Sessions::handle`]. A question that is answered at once, such as whether a
//! signal is believed, is a method that says so. So is what ends a session from
//! outside, since code that cannot wait does that.

use super::Sessions;
use crate::node::session::SessionInstant;
use crate::node::session::effect::{
    Call, SessionAnswer, SessionAsked, SessionEffect, SessionStep, Signal,
};
use fips_core::identity::NodeAddr;

/// Something that happened, for the sessions to say what is to be done.
pub(in crate::node) enum SessionEvent {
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
    ) -> Vec<SessionEffect> {
        match event {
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
            SessionEvent::Answer(asked, answer) => self.answered(asked, answer),
        }
    }

    /// Go on by the `answer` to what was `asked`.
    fn answered(&mut self, asked: SessionAsked, answer: SessionAnswer) -> Vec<SessionEffect> {
        match (asked, answer) {
            (SessionAsked::Nothing, SessionAnswer::Done) => Vec::new(),
            (_, SessionAnswer::Sent(sent, verdict)) => self.sent(sent, verdict),
            (SessionAsked::Step(step), SessionAnswer::Done) => self.step(step),
        }
    }
}
