//! The work queue: what is left to do of the event the node is handling.
//!
//! An owner is a part of the node that only decides. It is given an event and
//! returns the effects it asks for, in order: a frame to send, a table of
//! another part to write, a line to log. [`run`] carries that list out:
//!
//! - One effect at a time. Each is answered, and the answer goes back to the
//!   owner that asked, before anything else runs.
//! - Depth first. What an answer leads the owner to ask for runs before the
//!   effects that were already waiting.
//! - Carrying an effect out can raise another event: a send that fails can
//!   move the link to another path, and a packet sent on can start a lookup.
//!   The code it is raised in calls [`run`] again, and that event is finished
//!   before the effect it was raised in is answered.
//!
//! Code that is not `async` cannot call [`run`], so it cannot raise an event
//! that asks for effects. It returns them to its caller, which runs them.
//!
//! What is left is a stack on the node ([`Work`]) and not a local variable,
//! so that a nested event's effects go on top of the event it is nested in.
//! The queue decides nothing, sends nothing and reads no clock, and it knows
//! no kind of effect or answer: those are the types a [`Shell`] names.
//!
//! **The queue is empty between events.** An event leaves the queue as it
//! found it however it ends: its effects have all run, there were none, or
//! its future was dropped at an await or unwound by a panic, when what is left
//! of it is discarded unrun, as the rest of any dropped handler is. The one
//! exception is a future that is leaked (`std::mem::forget`) while an effect
//! is out. Its list stays below, never runs, and does not touch the events
//! after it.

use std::fmt::Debug;

/// Plain data: values that can be copied, compared and moved to another task.
///
/// The bounds are the check. A channel's end, a closure, a lock, an atomic
/// and a transport or task handle have no `PartialEq`, so an effect that
/// holds one does not compile. Some things that are not data do have it, for
/// example a bare `fn` pointer and a `tracing::Span`: keep those out by hand.
pub(in crate::node) trait Plain:
    Clone + Debug + PartialEq + Send + Sync + 'static
{
}

impl<T: Clone + Debug + PartialEq + Send + Sync + 'static> Plain for T {}

/// Something an owner asks the shell to do.
pub(in crate::node) trait Effect: Plain {
    /// Which owner asked, with whatever it needs to read the answer by.
    type Asker: Plain;

    /// Where this effect's answer goes.
    fn asker(&self) -> Self::Asker;
}

/// One entry of the queue.
enum Item<E: Effect> {
    /// An effect still to be carried out.
    Todo(E),
    /// An effect that is being carried out: where its answer goes. What is
    /// above it belongs to an event raised meanwhile.
    Out(E::Asker),
}

/// What is left of one event, as a stack: the last item runs next.
pub(in crate::node) struct Work<E: Effect> {
    items: Vec<Item<E>>,
}

impl<E: Effect> Work<E> {
    pub(in crate::node) fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Put `effects` before everything waiting, the first of them first.
    fn push(&mut self, effects: Vec<E>) {
        self.items.extend(effects.into_iter().rev().map(Item::Todo));
    }

    /// The effect to carry out now, leaving the place its answer goes to.
    /// `None` when the event has none left: the queue is empty, or the next
    /// item is the effect this event was raised in.
    fn take(&mut self) -> Option<E> {
        match self.items.pop()? {
            Item::Todo(effect) => {
                self.items.push(Item::Out(effect.asker()));
                Some(effect)
            }
            out => {
                self.items.push(out);
                None
            }
        }
    }

    /// Where the answer of the effect taken last goes.
    fn finish(&mut self) -> E::Asker {
        match self.items.pop() {
            Some(Item::Out(asker)) => asker,
            _ => unreachable!("an effect is finished once, after it is taken"),
        }
    }
}

/// What carries effects out: it does the I/O and owns the owners.
pub(in crate::node) trait Shell {
    /// Every effect any of its owners asks for.
    type Effect: Effect;
    /// Every answer an effect can have.
    type Answer;

    /// The shell's queue.
    fn work(&mut self) -> &mut Work<Self::Effect>;

    /// Do what `effect` asks and say how it went. The only place that waits.
    async fn carry_out(&mut self, effect: Self::Effect) -> Self::Answer;

    /// Hand `answer` to the owner that asked, and return what it asks for
    /// next. Not `async`: no event can be raised between an answer and what
    /// follows from it.
    fn answered(
        &mut self,
        asker: <Self::Effect as Effect>::Asker,
        answer: Self::Answer,
    ) -> Vec<Self::Effect>;
}

/// One event being run. However it ends, dropping this puts the queue back to
/// what it held before.
struct Event<'a, S: Shell> {
    shell: &'a mut S,
    /// How many items were in the queue when the event was raised.
    below: usize,
}

impl<S: Shell> Drop for Event<'_, S> {
    fn drop(&mut self) {
        self.shell.work().items.truncate(self.below);
    }
}

/// Carry out `effects`, what an owner asked for at an event, and everything
/// their answers lead to.
pub(in crate::node) async fn run<S: Shell>(shell: &mut S, effects: Vec<S::Effect>) {
    // Boxed here, so that carrying out an effect can run another event.
    Box::pin(async move {
        let below = shell.work().items.len();
        let event = Event { shell, below };
        event.shell.work().push(effects);
        while let Some(effect) = event.shell.work().take() {
            let answer = event.shell.carry_out(effect).await;
            let asker = event.shell.work().finish();
            let next = event.shell.answered(asker, answer);
            event.shell.work().push(next);
        }
    })
    .await;
}

#[cfg(test)]
#[path = "tests/work.rs"]
mod tests;
