//! The task that watches for a change in the host's network attachment, and
//! the handle that wakes it.

use tokio::task::JoinHandle;

use crate::node::netmon::NetmonTrigger;
#[cfg(test)]
use crate::node::order::Mark;

/// Transport-medium change detection: the detector task and what wakes it.
/// The receiver the rx loop drains is one of the node's
/// [`Inlets`](super::inlets::Inlets).
///
/// Deliberately **not** a [`Child`](crate::node::lifecycle::supervisor::Child).
/// The FSM's children are the substrate the node's health is defined against:
/// a detector that dies makes recovery slower, not the node unhealthy, and
/// giving it a `Child` would put it in the start plan, the teardown order and
/// the N-of-M health policy for no gain. It is spawned after bring-up and
/// aborted in teardown, like the runtime child-liveness monitor.
pub(in crate::node) struct Watch {
    /// Handle for the detector task, aborted at teardown.
    task: Option<JoinHandle<()>>,
    /// The embedder's wake-up for the medium-change detector, handed out by
    /// [`Node::netmon_trigger`](crate::Node::netmon_trigger) and into the
    /// detector at `start()`. Always allocated so the trigger works whenever
    /// it is fetched.
    trigger: NetmonTrigger,
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            task: None,
            trigger: NetmonTrigger::new(),
        }
    }
}

impl Watch {
    /// Hold the detector's task until teardown.
    pub(in crate::node) fn set(&mut self, task: JoinHandle<()>) {
        self.task = Some(task);
    }

    /// A handle that wakes the detector: the same one on every call and for
    /// every start.
    pub(in crate::node) fn trigger(&self) -> NetmonTrigger {
        self.trigger.clone()
    }

    /// Abort the detector's task, if one is held.
    ///
    /// The detector is a bare task with no teardown protocol of its own: it
    /// holds no node state and owns nothing but a timer, so aborting it is the
    /// whole shutdown. Dropping the receiver would also end it at its next
    /// send, but only after one more poll interval, and a stopped node should
    /// not still be sampling the network.
    pub(in crate::node) fn end(&mut self) {
        if let Some(task) = self.task.take() {
            ordered!(Mark::WatchEnd, task.abort());
        }
    }
}

#[cfg(test)]
#[path = "tests/watch.rs"]
mod tests;
