//! The order the node does things in, written down as it happens, for tests.
//!
//! The steps of the tick, of the receive loop's `select!`, and of a start and
//! a stop run in a fixed order that ordinary code holds and no type does.
//! Each step carries a [`mark!`] or is wrapped in [`ordered!`]; under test
//! the marks go to a list a test arms, reads and compares with the written
//! order (`tests/order.rs`). Outside test builds both macros leave nothing
//! behind: [`mark!`] is empty and [`ordered!`] is its expression, so only the
//! macros exist and the rest of this file does not.
//!
//! A mark stays with what it marks: at the entry of the method that does the
//! step, or around the expression that does it. A mark beside a call would
//! stay put if only the call moved, and the test would stay green.
//! The supervisor records its own: the event its state machine takes, the
//! machine's rebuild and the write of the published state.
//! A step of the tick is recorded by the name `instr_step!` or [`ordered!`]
//! is given beside the call, so another test in `tests/order.rs` reads the
//! tick's source and holds each name to the method it is around.
//!
//! The list is a thread-local. A `#[tokio::test]` runs its test on one
//! thread, so tests running side by side do not see each other's marks, and
//! `Node` needs no field for them. What a worker or TUN thread does is not
//! recorded. With two nodes in one test, arm the list around one call.

#[cfg(test)]
use crate::control::ControlMessage;
#[cfg(test)]
use crate::native::link::{NativeMessage, Outbound};
#[cfg(test)]
use crate::node::NodeState;
#[cfg(test)]
use crate::node::lifecycle::supervisor::Child;
#[cfg(test)]
use crate::transport::PresenceTx;
#[cfg(test)]
use std::cell::{Cell, RefCell};
#[cfg(test)]
use tokio::sync::mpsc::Sender;

/// Record a [`Mark`] in a test build. Nothing in any other.
#[cfg(test)]
macro_rules! mark {
    ($m:expr) => {
        $crate::node::order::record($m)
    };
}
#[cfg(not(test))]
macro_rules! mark {
    ($m:expr) => {};
}

/// Record a [`Mark`], then evaluate the expression it wraps. The expression
/// alone outside test builds.
#[cfg(test)]
macro_rules! ordered {
    ($m:expr, $e:expr) => {{
        $crate::node::order::record($m);
        $e
    }};
}
#[cfg(not(test))]
macro_rules! ordered {
    ($m:expr, $e:expr) => {
        $e
    };
}

/// One step, as a trace names it.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    /// The published state is written.
    State(NodeState),
    /// The configured transports are created, not yet started.
    Transports,
    /// The supervisor's state machine takes the event of this name.
    Fsm(&'static str),
    /// The state machine is rebuilt from the children seen up.
    Seeded,
    /// A child is started.
    Start(Child),
    /// Queued interface-presence edges are drained.
    Presence {
        /// How many transports are in the node's table, which is what the
        /// drain works the node's MTU out from.
        transports: usize,
    },
    /// The state machine is told how a child's start went.
    Fed {
        /// The child.
        child: Child,
        /// Whether it came up.
        up: bool,
    },
    /// The configured peers are dialled.
    Connect,
    /// The IPv6 adapter's request is checked against the grants.
    CheckAttach,
    /// The IPv6 adapter is attached.
    Attach,
    /// The adapter's link task takes over the node's messages.
    RunLink,
    /// The network change detector is spawned.
    Watch,
    /// The warning about the IPv6 minimum stops being judged.
    Idle,
    /// Every peer is sent a Disconnect.
    Disconnects {
        /// How many transports there still are to send it on.
        transports: usize,
    },
    /// The IPv6 adapter is detached.
    Detach {
        /// Whether both ends of the packet channel are gone already.
        packets_gone: bool,
    },
    /// A child is stopped.
    Stop(Child),
    /// The state machine is told a child has stopped.
    Stopped(Child),
    /// The peers' UDP sockets are closed, and every UDP socket the node had
    /// is waited for.
    #[cfg(unix)]
    CloseUdp,
    /// The network change detector is aborted.
    WatchEnd,
    /// An arm of the receive loop runs.
    Arm(Arm),
    /// A step of the tick runs.
    Step(&'static str),
    /// A step inside one of the others.
    Part(&'static str),
}

/// The arms of the receive loop's `select!`.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arm {
    /// A frame a decrypt worker hands back.
    Fallback,
    /// A packet from a transport.
    Packets,
    /// A child that ended on its own.
    ChildExit,
    /// A child of the IPv6 adapter that ended on its own.
    AdapterExit,
    /// An interface that came or went.
    Presence,
    /// A datagram from the IPv6 adapter.
    Datagrams,
    /// A packet from a TUN the embedder owns.
    AppTun,
    /// A key the adapter's DNS responder learned.
    Learned,
    /// A change of network.
    NetChange,
    /// A datagram from a native API client.
    NativeOut,
    /// A request from a native API client.
    NativeRequest,
    /// A control socket request.
    Control,
    /// The path machines' timer.
    PathTick,
    /// A kernel link event.
    Carrier,
    /// A send an encrypt worker found unreachable.
    Reports,
    /// The maintenance tick.
    Tick,
    /// The shutdown signal.
    Shutdown,
    /// The end of the drain window.
    Deadline,
}

/// The senders the receive loop makes for itself, lent to a test through
/// [`on_lend`]. Only the test of the arms uses it, and that runs on Unix.
#[cfg(test)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Lent {
    /// Toward the control arm.
    pub(crate) control: Sender<ControlMessage>,
    /// Toward the native datagram arm.
    pub(crate) out: Sender<Outbound>,
    /// Toward the native request arm; `None` when a native socket is bound
    /// and its accept loop owns the only sender.
    pub(crate) native: Option<Sender<NativeMessage>>,
}

/// What a test asked to be handed the loop's senders with.
#[cfg(test)]
type Lender = Box<dyn FnOnce(Lent)>;

/// What a test asked to be handed the presence channel's sender with.
#[cfg(test)]
type Binder = Box<dyn FnOnce(PresenceTx)>;

/// A step a test waits for, and what it asked to run right before it.
#[cfg(test)]
type Awaited = (Mark, Box<dyn FnOnce()>);

#[cfg(test)]
thread_local! {
    /// The marks since [`arm`], or `None` while nothing is armed.
    static TRACE: RefCell<Option<Vec<Mark>>> = const { RefCell::new(None) };
    /// The closure [`on_lend`] installed, until a loop takes it.
    static LENDER: RefCell<Option<Lender>> = const { RefCell::new(None) };
    /// The closure [`on_presence`] installed, until a start takes it.
    static BINDER: RefCell<Option<Binder>> = const { RefCell::new(None) };
    /// The step [`before`] waits for, and what runs there.
    static BEFORE: RefCell<Option<Awaited>> = const { RefCell::new(None) };
    /// Whether the next wait for a kernel link event ends at once.
    static CARRIER: Cell<bool> = const { Cell::new(false) };
}

/// Start recording, dropping whatever was recorded before.
#[cfg(test)]
pub(crate) fn arm() {
    TRACE.set(Some(Vec::new()));
}

/// Stop recording and return the marks since [`arm`], which a test must have
/// called: a trace nobody armed would read as a node that did nothing.
#[cfg(test)]
pub(crate) fn take() -> Vec<Mark> {
    TRACE.take().expect("precondition: the trace is armed")
}

/// Add `mark` to the trace, if one is armed, and run what a test put before
/// the step.
#[cfg(test)]
pub(crate) fn record(mark: Mark) {
    let due = BEFORE.with_borrow_mut(|before| before.take_if(|(at, _)| *at == mark));
    if let Some((_, f)) = due {
        f();
    }
    TRACE.with_borrow_mut(|trace| {
        if let Some(trace) = trace {
            trace.push(mark);
        }
    });
}

/// Record a step of the tick by the path `instr_step!` was given for it: the
/// part after the last `::`.
#[cfg(test)]
pub(crate) fn step(path: &'static str) {
    record(Mark::Step(path.rsplit("::").next().unwrap_or(path).trim()));
}

/// Call `f` with the senders the next receive loop on this thread makes for
/// itself, before its first round.
#[cfg(test)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn on_lend(f: impl FnOnce(Lent) + 'static) {
    LENDER.set(Some(Box::new(f)));
}

/// Hand `lent` to the closure a test installed, or drop it.
#[cfg(test)]
pub(crate) fn lend(lent: Lent) {
    if let Some(f) = LENDER.take() {
        f(lent);
    }
}

/// Call `f` with a sender of the presence channel the next start on this
/// thread opens.
#[cfg(test)]
pub(crate) fn on_presence(f: impl FnOnce(PresenceTx) + 'static) {
    BINDER.set(Some(Box::new(f)));
}

/// Hand a clone of `tx` to the closure a test installed, if there is one.
#[cfg(test)]
pub(crate) fn lend_presence(tx: &PresenceTx) {
    if let Some(f) = BINDER.take() {
        f(tx.clone());
    }
}

/// Call `f` right before the step `mark` names next runs on this thread.
#[cfg(test)]
pub(crate) fn before(mark: Mark, f: impl FnOnce() + 'static) {
    BEFORE.set(Some((mark, Box::new(f))));
}

/// Make the next wait for a kernel link event on this thread end at once.
#[cfg(test)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn plug() {
    CARRIER.set(true);
}

/// Whether [`plug`] was called since this was last asked.
#[cfg(test)]
pub(crate) fn plugged() -> bool {
    CARRIER.take()
}
