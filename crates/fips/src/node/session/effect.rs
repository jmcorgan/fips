//! What the sessions ask the node to do, and what they are told of it.
//!
//! All of it is plain data. `handlers/session/carry.rs` carries each effect
//! out, and has the text of the lines.

use crate::config::NodeConfig;
use crate::node::work::Effect;
use crate::proto::stp::TreeCoordinate;
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::EpochTag;
use fips_core::utils::verdict::{Cause, Verdict};

/// What of the node's own every event is given.
pub(in crate::node) struct Call<'a> {
    /// The node's settings.
    pub(in crate::node) node: &'a NodeConfig,
}

/// What the sessions read of the rest of the node. Reading it changes nothing.
pub(in crate::node) trait SessionView {
    /// This node's place in the tree.
    fn coords(&self) -> &TreeCoordinate;
    /// The place of `dest` in the tree as the node has it cached, with nothing
    /// in its stead on a miss: where it goes on the wire as the destination's
    /// own, every receiver files it under the destination's address.
    fn cached(&self, dest: &NodeAddr) -> Option<TreeCoordinate>;
}

/// What the sessions count in counters the node keeps, beside their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum SessionCount {
    /// A routing signal was not believed.
    Disbelieved(Signal, Disbelief),
    /// The path MTU a peer reported on its session is too small to be one.
    ReportedMtuBelowFloor,
    /// The path MTU an MtuExceeded names is too small to be one.
    ExceededMtuBelowFloor,
    /// An MtuExceeded names a path MTU that nothing this node sent is over.
    ExceededMtuUnproven,
}

/// A routing signal that a transit sends about a destination, in the clear and
/// with nothing that proves who sent it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Signal {
    /// It has no coordinates for the destination.
    CoordsRequired,
    /// It has them and no way on to the destination.
    PathBroken,
    /// A datagram did not fit the next link.
    MtuExceeded,
}

impl Signal {
    /// Its name in the lines about it.
    pub(in crate::node) fn name(self) -> &'static str {
        match self {
            Self::CoordsRequired => "CoordsRequired",
            Self::PathBroken => "PathBroken",
            Self::MtuExceeded => "MtuExceeded",
        }
    }
}

/// Why a routing signal is not believed.
///
/// The two mean different things to an operator. `Unbound` fits a benign race,
/// a signal that comes just after a session here has ended. `Forged` fits no
/// honest sender, so it is the sharper sign and has a count of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Disbelief {
    /// No legitimate sender pairs that source and that destination.
    Forged,
    /// This node has bound no session to the destination.
    Unbound,
}

impl Disbelief {
    /// The `verdict` its line has.
    pub(in crate::node) fn label(self) -> &'static str {
        match self {
            Self::Forged => "forged",
            Self::Unbound => "unbound",
        }
    }
}

/// What the sessions ask the node to do.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum SessionEffect {
    /// Nothing: the sessions go on with this step when the queue reaches it.
    Step(SessionStep),
    /// Send the message this asks for, which `Sessions::build` makes.
    Send(Ask),
    /// Look this destination up, if nothing holds that back.
    Lookup(NodeAddr),
    /// Log this.
    Note(SessionNote),
}

impl Effect for SessionEffect {
    type Asker = SessionAsked;

    fn asker(&self) -> SessionAsked {
        match self {
            Self::Step(step) => SessionAsked::Step(*step),
            Self::Send(_) | Self::Lookup(_) | Self::Note(_) => SessionAsked::Nothing,
        }
    }
}

/// A part of an event that is decided when the queue reaches it, so that it
/// goes by what the parts before it came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum SessionStep {
    /// The reports of this tick are out: count it, for each destination of
    /// one, as a good tick or a failed one.
    Settle,
    /// Have the next `packets` data packets to `dest` carry the coordinates
    /// again, after what else `signal` led to.
    Refill {
        /// The destination.
        dest: NodeAddr,
        /// How many packets.
        packets: u8,
        /// The routing signal that asks for it.
        signal: Signal,
    },
}

/// What the answer to an effect is read by, beside what the answer says.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum SessionAsked {
    /// Nothing.
    Nothing,
    /// The step the sessions go on with.
    Step(SessionStep),
}

/// What came of an effect.
pub(in crate::node) enum SessionAnswer {
    /// It is done, or there was nothing to do.
    Done,
    /// This message was sent, or could not be.
    Sent(Sent, Verdict),
}

/// A message that is to be sent. It is made when the queue reaches it and not
/// before, so that it has the counter, the time and the measurements of the
/// moment it leaves, after the sends before it.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum Ask {
    /// A report of what a session measures, due at a tick that began at
    /// `now_ms`.
    Report {
        /// Whom it goes to.
        dest: NodeAddr,
        /// Which report.
        kind: ReportKind,
        /// When the tick began.
        now_ms: u64,
    },
    /// The coordinates of both ends and nothing else, for the transits on the
    /// way to cache.
    Warmup {
        /// Whom it goes to.
        dest: NodeAddr,
        /// What it is sent for.
        why: WarmupFor,
    },
}

/// What a warmup is sent for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum WarmupFor {
    /// A routing signal asks for it.
    Signal(Signal),
    /// This probe has a session to its target.
    Probe(u64),
    /// The data packet behind it has no room for the coordinates.
    Data,
}

/// What a session's report is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum ReportKind {
    /// What this node sent: a SenderReport.
    OurSends,
    /// What the peer sent, as it arrived: a ReceiverReport.
    TheirSends,
    /// The path MTU the peer's messages came by: a PathMtuNotification.
    PathMtu,
}

/// A message made for an [`Ask`].
pub(in crate::node) struct Message {
    /// What its datagram carries.
    pub(in crate::node) payload: Vec<u8>,
    /// What its answer is read by.
    pub(in crate::node) sent: Sent,
}

/// Why there is no message to send.
pub(in crate::node) enum Unmade {
    /// There is nothing to send, and nobody waits to hear. A line may say why.
    Nothing(Option<SessionNote>),
    /// This one could not be sealed, which its owner takes for a failed send.
    Unsealed(Sent, super::SealFailure),
}

/// Which message a send was of.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) struct Sent {
    /// Whom it was for.
    pub(in crate::node) dest: NodeAddr,
    /// What it was.
    pub(in crate::node) what: What,
    /// What it was sealed as, if it was.
    pub(in crate::node) frame: Option<Frame>,
}

/// What a message was, for the owner to go on by and for the line of one that
/// was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum What {
    /// A report, by its message type.
    Report(u8),
    /// The coordinates, sent for this.
    Warmup(WarmupFor),
}

/// What of a sealed message is counted once it is sent, or if it is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) struct Frame {
    /// The epoch it was sealed under.
    pub(in crate::node) tag: EpochTag,
    /// The counter it was sealed on.
    pub(in crate::node) counter: u64,
    /// The timestamp in its inner header.
    pub(in crate::node) timestamp: u32,
    /// The length of what was sealed, with its tag.
    pub(in crate::node) len: usize,
}

/// A line for the log.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum SessionNote {
    /// What the session measures, once each interval.
    Metrics(Box<Metrics>),
    /// A report to this destination, of this message type, was not sent.
    ReportFailed(NodeAddr, u8, Cause),
    /// The reports to this destination have failed for so long that no more
    /// lines say so.
    ReportsSuppressed(NodeAddr),
    /// A report to this destination was sent after this many failed ticks.
    ReportsResumed(NodeAddr, u32),
    /// No warmup is sent to this destination, whose place is not known.
    PlaceUnknown(NodeAddr),
    /// No warmup is sent for this signal, since one was asked for about the
    /// destination too short a time ago.
    Paced(Signal, NodeAddr),
    /// This destination is not looked up for a CoordsRequired, since its key
    /// is not known.
    KeyUnknown(NodeAddr),
    /// This many of the next data packets to the destination carry the
    /// coordinates, for this signal.
    Refilled(Signal, NodeAddr, u8),
}

/// What a session measures, for its periodic line.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) struct Metrics {
    /// The destination.
    pub(in crate::node) dest: NodeAddr,
    /// The round trip in milliseconds, once there is one.
    pub(in crate::node) rtt_ms: Option<f64>,
    /// The share of this node's messages lost, once the peer has reported.
    pub(in crate::node) loss: Option<f64>,
    /// The jitter of the peer's messages, in milliseconds.
    pub(in crate::node) jitter_ms: f64,
    /// What the peer received, in bytes per second.
    pub(in crate::node) goodput: f64,
    /// The path MTU the peer's messages came by.
    pub(in crate::node) mtu: u16,
    /// Messages sent.
    pub(in crate::node) sent: u64,
    /// Messages received.
    pub(in crate::node) received: u64,
}
