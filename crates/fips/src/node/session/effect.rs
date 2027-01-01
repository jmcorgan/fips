//! What the sessions ask the node to do, and what they are told of it.
//!
//! All of it is plain data. `handlers/session/carry.rs` carries each effect
//! out, and has the text of the lines.

use super::table::Refused;
use super::{SessionInstant, session_params};
use crate::config::NodeConfig;
use crate::node::work::Effect;
use crate::proto::stp::TreeCoordinate;
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::{
    Abandon, EpochTag, EvidenceKind, MsgKind, NodeKeys, Params, Reason, Role, Teardown,
};
use fips_core::utils::verdict::{Cause, Verdict};
use secp256k1::XOnlyPublicKey;

/// What of the node's own every event that steps a session is given.
pub(in crate::node) struct Call<'a> {
    /// The node's settings.
    pub(in crate::node) node: &'a NodeConfig,
    /// The node's key pair and startup epoch.
    pub(in crate::node) keys: &'a NodeKeys,
}

impl Call<'_> {
    /// The parameters of a new session's machine. They are made only when a
    /// session is opened: settings that do not fit have a line, the first time.
    pub(super) fn params(&self) -> Params {
        session_params(self.node)
    }
}

/// What the sessions read of the rest of the node. Reading it changes nothing.
pub(in crate::node) trait SessionView {
    /// This node's address.
    fn addr(&self) -> NodeAddr;
    /// This node's place in the tree.
    fn coords(&self) -> &TreeCoordinate;
    /// The place of `dest` in the tree as the node has it cached, with nothing
    /// in its stead on a miss: where it goes on the wire as the destination's
    /// own, every receiver files it under the destination's address.
    fn cached(&self, dest: &NodeAddr) -> Option<TreeCoordinate>;
    /// The place of `peer` in the tree as it announces it itself, if it is a
    /// peer that does.
    fn announced(&self, peer: &NodeAddr) -> Option<TreeCoordinate>;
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
    /// Say whether there is a next hop toward `dest` now: the answer polls its
    /// session's machine, at `now`.
    Poll {
        /// The destination.
        dest: NodeAddr,
        /// The time the machine is polled at.
        now: SessionInstant,
    },
    /// Say what time it is for the budget of setups: this one, which waited for
    /// a poll that was overdue, is taken when the queue reaches it.
    Setup(Box<Setup>),
    /// Send the message this asks for, which `Sessions::build` makes.
    Send(Ask),
    /// End the session to `dest`, whose machine is done with it, with the path
    /// MTU it learned, and answer what is held for it.
    ///
    /// The table drops it when the queue comes to this, since what is asked
    /// for before still goes by it, a line's name for `dest` included.
    Close {
        /// The destination.
        dest: NodeAddr,
        /// Why.
        why: Teardown,
        /// Whether its first handshake was still open.
        opening: bool,
    },
    /// Keep the place in the tree that `dest` states of itself, in a message
    /// that its session has authenticated.
    StateCoords {
        /// The destination.
        dest: NodeAddr,
        /// Its place.
        coords: TreeCoordinate,
    },
    /// Keep this key, which a handshake has proven to be that address's.
    KeyProven(NodeAddr, XOnlyPublicKey),
    /// Look this destination up, if nothing holds that back.
    Lookup(NodeAddr),
    /// The session to `dest` is up: its first handshake has completed, and what
    /// that asks for comes before this. What is held for it can be sent, and
    /// whoever waits for it be told. There is one for each session, and none for
    /// a rekey.
    Up {
        /// The destination.
        dest: NodeAddr,
        /// The key it has proven.
        key: XOnlyPublicKey,
        /// Which side of the handshake this node was.
        role: Role,
    },
    /// Log this.
    Note(SessionNote),
}

impl Effect for SessionEffect {
    type Asker = SessionAsked;

    fn asker(&self) -> SessionAsked {
        match self {
            Self::Step(step) => SessionAsked::Step(*step),
            Self::Poll { dest, now } => SessionAsked::Poll {
                dest: *dest,
                now: *now,
            },
            Self::Setup(setup) => SessionAsked::Setup(setup.clone()),
            Self::Send(_)
            | Self::Close { .. }
            | Self::StateCoords { .. }
            | Self::KeyProven(..)
            | Self::Lookup(_)
            | Self::Up { .. }
            | Self::Note(_) => SessionAsked::Nothing,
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
    /// The destination whose machine is polled, and the time.
    Poll {
        /// The destination.
        dest: NodeAddr,
        /// The time.
        now: SessionInstant,
    },
    /// The setup that is taken now.
    Setup(Box<Setup>),
}

/// What came of an effect.
pub(in crate::node) enum SessionAnswer {
    /// It is done, or there was nothing to do.
    Done,
    /// Whether there is a next hop toward the destination asked about.
    Reachable(bool),
    /// The time that the budget of a setup's link peer goes by.
    Now(SessionInstant),
    /// This message was sent, or could not be.
    Sent(Sent, Verdict),
}

/// A setup as it came, whose handshake message has the right length.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) struct Setup {
    /// The node it names as its sender. Nothing proves that.
    pub(in crate::node) src: NodeAddr,
    /// The peer it came from.
    pub(in crate::node) link_peer: NodeAddr,
    /// Its handshake message.
    pub(in crate::node) msg1: Vec<u8>,
    /// The place in the tree its sender states of itself.
    pub(in crate::node) coords: TreeCoordinate,
    /// When it came.
    pub(in crate::node) now: SessionInstant,
}

/// A message that is to be sent. It is made when the queue reaches it and not
/// before, so that it has the counter, the coordinates and the measurements of
/// the moment it leaves, after the sends before it.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum Ask {
    /// A message of a session's handshake.
    Handshake {
        /// Whom it goes to.
        dest: NodeAddr,
        /// The Noise message.
        msg: Vec<u8>,
        /// Which one it is.
        kind: MsgKind,
        /// Whether it is of the session's first handshake.
        opening: bool,
        /// Whether it is the first setup of a session just opened for it, which
        /// ends if this is refused.
        first: bool,
        /// The place in the tree stated in the setup that an ack answers.
        answering: Option<TreeCoordinate>,
    },
    /// A warmup that a session's machine asks for, under this epoch, for the
    /// peer to hear it by.
    Prompt {
        /// Whom it goes to.
        dest: NodeAddr,
        /// The epoch.
        tag: EpochTag,
    },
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
    /// It was sealed as `frame` for `dest`, and there is nothing to send it by.
    /// Its counter never leaves.
    Lost {
        /// Whom it was for.
        dest: NodeAddr,
        /// What it was sealed as.
        frame: Frame,
        /// The line that says why.
        line: SessionNote,
    },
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
    /// The size of its frame on the first link, once it is sent.
    pub(in crate::node) wire: usize,
}

/// What a message was, for the owner to go on by and for the line of one that
/// was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum What {
    /// A message of a handshake.
    Handshake {
        /// Which one.
        kind: MsgKind,
        /// Whether its session was just opened for it, see
        /// [`Ask::Handshake`].
        first: bool,
    },
    /// A prompt.
    Prompt,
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
    /// Whether the session measures that epoch.
    pub(in crate::node) measured: bool,
}

/// A line for the log.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum SessionNote {
    /// A setup was refused before any session's machine was given it.
    SetupRefused {
        /// The node it names.
        src: NodeAddr,
        /// The peer it came from.
        link_peer: NodeAddr,
        /// How many sessions there may be.
        max: usize,
        /// Why.
        why: Refused,
    },
    /// The setup that names this address as its sender came to this.
    SetupCame(NodeAddr, SetupCame),
    /// An ack came from this address, to which there is no session.
    AckUnknown(NodeAddr),
    /// The ack from this address read, and proved another key than the one the
    /// session is bonded to, which is kept waiting for the peer's own ack.
    AckMismatch {
        /// The address.
        src: NodeAddr,
        /// Whether that was of the first handshake.
        opening: bool,
    },
    /// A msg3 came from this address, to which there is no session.
    Msg3Unknown(NodeAddr),
    /// The msg3 of this peer completed a rekey, in place of one of this node's
    /// own that waited for it.
    PendingReplaced(NodeAddr),
    /// The session to this address holds no setup that its msg3 could complete.
    NoCandidate(NodeAddr),
    /// The msg3 from this address completes none of the setups its session holds.
    NoneCompleted(NodeAddr),
    /// The machine of the session to this address did this.
    Rekey(NodeAddr, RekeyNote),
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

/// What an admitted setup came to.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum SetupCame {
    /// It opened a session and is answered.
    Opened,
    /// The new session's machine refused it, by these outputs, so none is
    /// opened.
    NotOpened(String),
    /// A session being opened holds it beside others, and answers it.
    Held,
    /// This node's own attempt came first and goes on.
    Outranked,
    /// The peer rekeys, and is answered.
    RekeyAnswered,
    /// This node's own completed rekey waits for the peer.
    RekeyRefused,
}

/// What a session's machine did, for the line about it.
///
/// `handlers/rekey.rs` has the text of each, and logs it under the name of that
/// module, by which operators and the rekey and interop suites find it.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::node) enum RekeyNote {
    /// It moved to the keys of this epoch.
    Moved {
        /// The epoch.
        tag: EpochTag,
        /// Which side of its handshake this node was.
        role: Role,
        /// What justified it.
        evidence: EvidenceKind,
    },
    /// It erased the keys of this epoch.
    Retired(EpochTag),
    /// It took this epoch back out of use, having heard the peer under the one
    /// before.
    Reverted(EpochTag),
    /// It gave up its own attempt, or an epoch it held.
    Abandoned {
        /// Why.
        why: Abandon,
        /// Whether that was of the first handshake.
        opening: bool,
    },
    /// The setup it had answered was not completed in time.
    CandidateExpired {
        /// Whether that was of the first handshake.
        opening: bool,
    },
    /// A msg3 proved another key than the address it came from belongs to.
    AddrMismatch,
    /// A msg3 proved another key than the peer's.
    KeyMismatch,
    /// It refused what it was given, for this reason.
    Refused(Reason),
    /// The peer has restarted, with this startup epoch.
    PeerRestarted([u8; 8]),
    /// It asked for an ack to no setup.
    AckOfNothing,
    /// It asked for this message, which only a link's handshake has.
    NotASessions(MsgKind),
    /// Its prompt could not be sealed, for this reason.
    PromptUnsealed(String),
    /// Its prompt has no coordinates to go by.
    PromptUnplaced,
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
