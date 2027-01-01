//! What the node's owners ask it to do: the effects its work queue
//! (`work.rs`) holds, and which owner the answer of each goes to.
//!
//! An owner's effects and how it goes on are in its own module, which for the
//! lookups and the native hold is in `fips-core`, and carrying them out is in the
//! handler file beside the events they come from. Here each is only passed on.

use super::Node;
use super::probes::{ProbeAnswer, ProbeEffect};
use super::session::effect::{SessionAnswer, SessionAsked, SessionEffect};
use super::work::{Effect, Plain, Shell, Work};
use crate::proto::lookup;
use crate::time::HostInstant;
use fips_core::node::hold::native::{NativeEffect, NativeSent};
use fips_core::node::hold::tun::{Flush, Left};
use fips_core::node::identities::KeyNews;
use fips_core::node::path_mtus::Publish;
use fips_core::utils::verdict::Verdict;

/// What the lookups ask the node to do, on the host's clock.
pub(in crate::node) type LookupEffect = lookup::LookupEffect<HostInstant>;
/// The step they go on with when the queue reaches it.
pub(in crate::node) type LookupStep = lookup::LookupStep<HostInstant>;

/// Every effect an owner asks the node for.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum NodeEffect {
    /// The lookups', carried out in `handlers/lookup.rs`.
    Lookup(LookupEffect),
    /// The probes', carried out in `handlers/probe.rs`.
    Probe(ProbeEffect),
    /// The native hold's, carried out in `handlers/native.rs`.
    Native(NativeEffect),
    /// The sessions', carried out in `handlers/session/carry.rs`.
    Session(SessionEffect),
}

/// The owner that asked, with what it goes on by.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum Asker {
    /// The lookups, with the step to go on with. They decide nothing by the
    /// answer to any other effect, a send that failed included.
    Lookup(Option<LookupStep>),
    /// The probes.
    Probe(ProbeEffect),
    /// The native hold, with the datagram whose send it asked for.
    Native(Option<NativeSent>),
    /// The sessions, with what they go on by beside the answer.
    Session(SessionAsked),
}

/// What came of an effect.
pub(in crate::node) enum Answer {
    /// It is done, which is all its owner goes by.
    Done,
    /// What the probes asked for came to this.
    Probe(ProbeAnswer),
    /// What became of a send, for an owner that goes on by it.
    Sent(Verdict),
    /// What the sessions asked for came to this.
    Session(SessionAnswer),
}

// What an owner has the adapter told, and a flush of the IPv6 adapter's
// datagrams, are carried out in place, not through the queue, and are plain data
// all the same.
const _: () = {
    const fn plain<T: Plain>() {}
    plain::<KeyNews>();
    plain::<Publish>();
    plain::<Flush>();
    plain::<Left>();
};

impl Effect for NodeEffect {
    type Asker = Asker;

    fn asker(&self) -> Asker {
        match self {
            Self::Lookup(LookupEffect::Step(step)) => Asker::Lookup(Some(*step)),
            Self::Lookup(_) => Asker::Lookup(None),
            Self::Probe(effect) => Asker::Probe(effect.asker()),
            Self::Native(effect) => Asker::Native(effect.sent()),
            Self::Session(effect) => Asker::Session(effect.asker()),
        }
    }
}

impl Shell for Node {
    type Effect = NodeEffect;
    type Answer = Answer;

    fn work(&mut self) -> &mut Work<NodeEffect> {
        &mut self.work
    }

    async fn carry_out(&mut self, effect: NodeEffect) -> Answer {
        match effect {
            NodeEffect::Lookup(effect) => {
                self.carry_lookup(effect).await;
                Answer::Done
            }
            NodeEffect::Probe(effect) => Answer::Probe(self.carry_probe(effect).await),
            NodeEffect::Native(effect) => self.carry_native(effect).await,
            NodeEffect::Session(effect) => Answer::Session(self.carry_session(effect).await),
        }
    }

    fn answered(&mut self, asker: Asker, answer: Answer) -> Vec<NodeEffect> {
        match (asker, answer) {
            (Asker::Lookup(None), Answer::Done) => Vec::new(),
            (Asker::Lookup(Some(step)), Answer::Done) => self.step_lookup(step),
            (Asker::Probe(asked), Answer::Probe(answer)) => self.answer_probe(asked, answer),
            (Asker::Native(None), Answer::Done) => Vec::new(),
            (Asker::Native(Some(sent)), Answer::Sent(verdict)) => self.native_sent(sent, verdict),
            (Asker::Session(asked), Answer::Session(answer)) => self.answer_session(asked, answer),
            (asker, _) => {
                unreachable!("carrying an effect out answers in its owner's kind, not {asker:?}")
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/effects.rs"]
mod tests;
