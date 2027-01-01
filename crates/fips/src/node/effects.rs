//! What the node's owners ask it to do: the effects its work queue
//! (`work.rs`) holds, and which owner the answer of each goes to.
//!
//! An owner's effects and how it goes on are in its own module, which for the
//! lookups is in `fips-core`, and carrying them out is in the handler file
//! beside the events they come from. Here each is only passed on.

use super::Node;
use super::work::{Effect, Shell, Work};
use crate::proto::lookup;
use crate::time::HostInstant;

/// What the lookups ask the node to do, on the host's clock.
pub(in crate::node) type LookupEffect = lookup::LookupEffect<HostInstant>;
/// The step they go on with when the queue reaches it.
pub(in crate::node) type LookupStep = lookup::LookupStep<HostInstant>;

/// Every effect an owner asks the node for.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum NodeEffect {
    /// The lookups', carried out in `handlers/lookup.rs`.
    Lookup(LookupEffect),
}

/// The owner that asked, with what it goes on by.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum Asker {
    /// The lookups, with the step to go on with. They decide nothing by the
    /// answer to any other effect, a send that failed included.
    Lookup(Option<LookupStep>),
}

impl Effect for NodeEffect {
    type Asker = Asker;

    fn asker(&self) -> Asker {
        match self {
            Self::Lookup(LookupEffect::Step(step)) => Asker::Lookup(Some(*step)),
            Self::Lookup(_) => Asker::Lookup(None),
        }
    }
}

impl Shell for Node {
    type Effect = NodeEffect;
    /// That it is done. No owner decides by more.
    type Answer = ();

    fn work(&mut self) -> &mut Work<NodeEffect> {
        &mut self.work
    }

    async fn carry_out(&mut self, effect: NodeEffect) {
        match effect {
            NodeEffect::Lookup(effect) => self.carry_lookup(effect).await,
        }
    }

    fn answered(&mut self, asker: Asker, (): ()) -> Vec<NodeEffect> {
        match asker {
            Asker::Lookup(None) => Vec::new(),
            Asker::Lookup(Some(step)) => self.step_lookup(step),
        }
    }
}

#[cfg(test)]
#[path = "tests/effects.rs"]
mod tests;
