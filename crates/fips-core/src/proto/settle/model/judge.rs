//! The model's judgements: what one node does with each event of a
//! [`history`](super::history), by FRC-1201 Sections 5.5 to 5.8, with
//! Sections 3.3, 5.3, 6.4, 7.3, 7.4 and 7.5, and the local rules.
//!
//! [`Judge`] holds one node's view of one peer identity. [`Judge::step`]
//! takes one event and returns a [`Step`]: the msg1's class, a restart gate
//! that refused it, the reply, the peer change, the connections the change
//! closes, and the local rule that decided it where the FRC is silent.
//! [`Judge::settled`] and [`Judge::needs`] read the state a history leaves.
//!
//! Each FRC rule's outcome is written once, on its own line, with the rule
//! named beside it, so a table test that cites the rule reds when that line
//! changes.

use alloc::vec::Vec;

use super::history::{Addr, Binding, Bytes, Epoch, Event, Hs, LinkId, Ms, Node};

/// The FRC-1201 intervals the judgements read, in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// `UNHEARD_PEERING_MIN_AGE`, the first restart-gate floor (1 s).
    pub unheard: Ms,
    /// How long after the first floor first refused a msg1 a resend of it
    /// is judged again ([`LocalRule::FloorPutsOff`]), and how long one that
    /// meets a rival answer waits ([`LocalRule::CandidateFirst`],
    /// [`LocalRule::DeferredRedial`]): 2.5 s.
    pub putoff: Ms,
    /// `EPOCH_RESTART_MIN_INTERVAL`, the second floor and the ceiling (15 s).
    pub interval: Ms,
    /// `REKEY_MIN_LINK_AGE` (30 s).
    pub linkage: Ms,
    /// `HANDSHAKE_TIMEOUT` (30 s), which bounds the window after a move in
    /// which an answered redial crosses the moved-to dial (FRC-1201 Section
    /// 5.6).
    pub handshake: Ms,
    /// `REKEY_MIN_SESSION_AGE`, which a node chooses between 10 s and 30 s;
    /// the model's default is 10 s ([`LocalRule::SessionAge`]).
    pub sessionage: Ms,
    /// The split redial swaps in a row whose next one is refused
    /// ([`LocalRule::RedialLoop`]): 4.
    pub loops: usize,
    /// The redial swaps in a row, each onto another transport than the one
    /// the peer was held on, whose next one is refused
    /// ([`LocalRule::RedialLoop`]): 6.
    pub flips: usize,
    /// The longest gap between two swaps of one chain, split or
    /// alternating: 600 s.
    pub loopwindow: Ms,
    /// How long after a peering's install an unreadable frame still counts
    /// as sealed under the peer's old keys: 5 s.
    pub splitgrace: Ms,
    /// How long a bar runs: 30 min.
    pub barbase: Ms,
}

impl Default for Params {
    /// The FRC's values, and 10 s for the session age.
    fn default() -> Self {
        Self {
            unheard: 1_000,
            putoff: 2_500,
            interval: 15_000,
            linkage: 30_000,
            handshake: 30_000,
            sessionage: 10_000,
            loops: 4,
            flips: 6,
            loopwindow: 600_000,
            splitgrace: 5_000,
            barbase: 1_800_000,
        }
    }
}

/// A msg1's class from a held identity, FRC-1201 Section 5.7, in the order
/// the rules are applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Rule 1: no peer of that identity is held.
    NotHeld,
    /// Rule 2: the epoch differs from the one on record; a restart.
    Restart,
    /// Rule 3.1: not eligible as a rekey, and a byte-for-byte resend of the
    /// msg1 the link was set up from.
    Resend,
    /// Rule 3.2: not eligible, and a copy the record holds.
    Copy,
    /// Rule 3.3: not eligible, any other msg1: a replacement.
    Replacement,
    /// Rule 4.1: eligible, off the established link while it is reachable.
    OffLink,
    /// Rule 4.2: eligible, while a pending session is held; and a msg1 put
    /// off beside an answer to another of the peer's msg1s, whatever the
    /// link's age ([`LocalRule::CandidateFirst`],
    /// [`LocalRule::DeferredRedial`]).
    Pending,
    /// Rule 4.3: eligible, a copy the record holds.
    Recorded,
    /// Rule 4.4: eligible, while this node's own rekey is in flight.
    Simultaneous,
    /// Rule 4.5: eligible, the peer's rekey.
    Rekey,
    /// A redial (FRC-1201 Section 5.7, "A redial"): a fresh msg1 for a
    /// peering heard from, off the established link of a link too young to
    /// rekey (rule 3.3) or of one that is reachable (rule 4.1), answered
    /// as one into a candidate peering, which replaces the peering only at
    /// the peer's first frame under the candidate's session.
    Redial,
}

/// A restart gate that refused a restart or replacement, FRC-1201 Section
/// 5.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// The first floor: the peering is unheard and younger than
    /// [`Params::unheard`].
    Unheard,
    /// The second floor: the peering is heard and a frame of it (or its
    /// installation) is within [`Params::interval`].
    Heard,
    /// The ceiling not yet reached: a restart or replacement of the
    /// identity was accepted within [`Params::interval`].
    Dampened,
    /// Another candidate of the identity is held and young: a decline of a
    /// redial or a restart (FRC-1201 Section 5.7, "A node MAY decline a
    /// redial or a restart"). How young is a local choice
    /// ([`LocalRule::DeferredRedial`]).
    Slot,
    /// The redial's proof would make [`Params::loops`] split swaps or
    /// [`Params::flips`] alternating swaps in a row: the identity is barred
    /// ([`LocalRule::RedialLoop`]).
    Looped,
    /// The identity is barred after a redial loop
    /// ([`LocalRule::RedialLoop`]).
    Barred,
}

/// What the node sends in answer to an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Nothing: the input is discarded silently, or needs no answer.
    Silent,
    /// A fresh msg2.
    Msg2,
    /// The msg2 already sent (or stored) for this msg1, byte for byte.
    Stored,
    /// A msg2 built but not yet sent, stored on a responder leg.
    Deferred,
}

/// The eight ways a peer's link, session or existence changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transition {
    /// A peer installed for an identity not held.
    Promote,
    /// The held peer torn down and a new one installed: a replacement at a
    /// msg1 (FRC-1201 Section 5.7, rule 3.3); a restart or redial candidate
    /// installed at its first frame (Sections 5.5 and 5.7), a redial's
    /// install reported as crossed dials resolved (Section 3.3); or a
    /// restart at this node's own msg2, the larger node's install of a
    /// crossing restart candidate there included (Section 5.6).
    Replace,
    /// The peer moved onto this node's outbound handshake (the smaller
    /// node of a crossing, or a node whose own later dial was answered).
    Move,
    /// The larger node of a crossing keeps its inbound handshake.
    Keep,
    /// A rekey cutover. Not named `Cutover`: the core's scan for the
    /// deployed rekey code bans that identifier.
    RekeyCutover,
    /// A restart revealed in a rekey msg2, the link kept.
    Restarted,
    /// An authenticated frame roamed the one path of the peer's link to a
    /// new address on its transport, and the peer with it.
    Roam,
    /// The peer removed.
    Remove,
}

/// The model's choices where FRC-1201 is silent or leaves the choice to the
/// node. Each is named by what it decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalRule {
    /// A node whose own later dial is answered while it holds the peer on a
    /// link it dialed moves onto the new session but keeps the session it
    /// moved off until the peer's first authenticated frame shows which
    /// one the peer holds. FRC-1201 Section 5.6 ("A held link this node
    /// dialed") moves the peer as the node that keeps its outbound
    /// handshake does, discarding the session it moved off; the model
    /// departs from this by keeping a fallback.
    LateSecondDial,
    /// A responder leg whose stored msg2 is sent after the peer is already
    /// held through another link resends that msg2 and installs nothing.
    /// The FRC says to install once a send succeeds, and is silent on a
    /// peer already held by then.
    StoredLate,
    /// The restart dampener's stamp, which the gates' ceiling counts from.
    /// FRC-1201 Sections 5.5, 5.6 and 5.7 count each of these as accepted
    /// for the ceiling: a restart candidate's install, a replacement, a
    /// redial's replacement, an adoption, and the larger node's install of
    /// a crossing restart candidate at its msg2. The model stamps every
    /// adoption, which keeps a heard peering, and each of the others only
    /// where it ends a heard peering, a local choice of when to refuse
    /// between the floors and the ceiling (Section 5.5). The FRC is silent
    /// on a restart found at this node's own msg2 or in a rekey msg2, and
    /// the model stamps neither.
    DampenerStamp,
    /// This node's own dial, sent on the peer's established link once that
    /// link was old enough to rekey, completes while the peer is held: the
    /// peer will have read the msg1 as a rekey, not a dial. Left
    /// undecided; the model answers [`Step::open`].
    AgedLink,
    /// Between the gates' floors and their ceiling the FRC lets a node
    /// refuse or accept; the model refuses there only while dampened.
    BetweenFloors,
    /// The msg1 record (rules 3.2 and 4.3) holds the setup msg1's ephemeral
    /// and every msg1 of the epoch on record answered or refused under
    /// rules 3 and 4, for the life of the peering; a new peering starts a
    /// new record, which holds besides every msg1 put off at its epoch
    /// before ([`Judge::deferred`]).
    RecordScope,
    /// `REKEY_MIN_SESSION_AGE` is 10 s by default ([`Params::sessionage`]).
    SessionAge,
    /// The choices FRC-1201 Section 5.7 leaves to the node for a redial and
    /// a candidate peering: a redial or a restart is declined while another
    /// candidate of the identity younger than [`Params::unheard`] is held,
    /// and one that first arrives beside a candidate younger than
    /// [`Params::putoff`] until that long after it was first declined (the
    /// `Slot` refusal, one form of Section 5.7's decline), since the peer
    /// may hold the candidate's answer; a redial that meets a responder
    /// pending under [`Params::putoff`] old is declined until that long after
    /// it was first declined, and is a copy once the pending is cut over,
    /// since the peer may hold the pending's answer and the candidate's
    /// install would discard it; a redial is declined while the dampener
    /// holds (Section 5.5, "A redial is not
    /// held by the floors"); an answered redial's msg1 joins the record
    /// ([`LocalRule::RecordScope`]) and a declined one's does not; and a
    /// candidate no frame proves is dropped at its timeout.
    DeferredRedial,
    /// A fresh msg1 read while this node holds a responder pending is
    /// discarded and joins the record; the pending is kept. FRC-1201
    /// Section 5.7, rule 4.2, answers it as the peer's rekey, its pending
    /// displacing the one held. The model departs from this because the
    /// responder cannot tell whether the peer has read the msg2 already
    /// sent: one that has cuts over to the pending this node would have
    /// given up.
    PendingRefuses,
    /// A msg1 that only the first floor refused, the peering unheard and
    /// younger than [`Params::unheard`], is put off: a resend of it from the
    /// same transport and address is judged again by rule 3.3 and every
    /// gate once [`Params::putoff`] has passed since that first refusal,
    /// while the peering is still not heard from, another msg1 having
    /// replaced the one it met or not. Before that, once the peering is
    /// heard, and from [`Params::handshake`] after that first refusal, it is
    /// a copy (rule 3.2). FRC-1201 Section 5.7, rule
    /// 3.3, makes every resend of a refused replacement a copy. The model
    /// departs from this because the peer may never have read the answer
    /// that set the peering up, and its msg1 on another path is then its
    /// only way in.
    FloorPutsOff,
    /// A msg1 that would be answered as the peer's rekey (rules 4.4 and 4.5)
    /// or as a replacement (rule 3.3), read while the candidate peering of a
    /// redial or a restart answered under [`Params::putoff`] ago is held, is
    /// put off: it joins the record, and a resend is judged again once that
    /// long has passed since it was first put off, whatever candidate is
    /// held then, and not before; it is a copy once the candidate is
    /// installed, in the new peering's record too. If the link is declared
    /// dead while it waits, it waits on under the next peering until that one
    /// is heard, and is a copy from then on ([`Judge::handed`]). FRC-1201
    /// Section 5.7 answers it. The model departs from this because the peer
    /// may have read the candidate's answer, and the first frame under either
    /// answer discards the other.
    CandidateFirst,
    /// A redial swap whose interval since the peering's install showed a
    /// split session (no session frame of the peer readable, and one over
    /// its own link unreadable later than [`Params::splitgrace`] after the
    /// install) extends the identity's chain of swaps at one epoch, when
    /// the chain's last swap is within [`Params::loopwindow`]; any other
    /// redial swap starts the chain with itself, and an adoption ends it.
    /// The proof that would make the chain [`Params::loops`] long is
    /// refused: the peer is removed, its link closed, a `Disconnect` sent,
    /// and the identity barred for [`Params::barbase`]: its msg1s, this
    /// node's dials to it and their msg2s are refused.
    ///
    /// A second chain counts the redial swaps that alternate: each proven
    /// from another transport than the one the peer is held on, whatever
    /// its session frames show. Such a swap extends the identity's
    /// alternating chain at one epoch when the chain's last swap is within
    /// [`Params::loopwindow`], and starts it otherwise; a redial swap from
    /// the transport the peer is held on, an adoption or a bar ends it, and
    /// neither a frame, a move nor a removal does. The proof that would make
    /// it [`Params::flips`] long is refused as the split one is, and
    /// either chain's trip is the one bar (a local rule).
    /// The model holds one path per link, so the transport the
    /// peer is held on is its current address's. FRC-1201 Section 5.7 lets
    /// a node decline redials to bound how often one identity's peering
    /// moves (with Section 5.5's last paragraph), and Section 5.2 lets it
    /// end a link whose peer it no longer accepts; the counts, the window
    /// and the bar are the model's.
    RedialLoop,
}

/// What one event did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// The msg1's class, for a msg1 from the peer that reached Section 5.7.
    pub class: Option<Class>,
    /// The restart gate that refused a restart or replacement.
    pub refused: Option<Gate>,
    /// What the node sends.
    pub reply: Option<Reply>,
    /// The peer change, if any.
    pub change: Option<Transition>,
    /// The connections this step closes, by the close rule.
    pub closes: Vec<Addr>,
    /// Whether the node sends a `Disconnect`.
    pub disconnect: bool,
    /// The local rule that decided this step, where one did.
    pub rule: Option<LocalRule>,
    /// The model leaves this step's outcome undecided.
    pub open: bool,
}

/// A session the peer may still hold, kept under
/// [`LocalRule::LateSecondDial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fallback {
    /// The handshake of the session moved off.
    pub hs: Hs,
    /// Its link.
    pub link: LinkId,
    /// Its link's binding.
    pub binding: Binding,
    /// Its link's setup address.
    pub setup: Addr,
    /// The peer's current address on it.
    pub current: Addr,
}

/// A pending session from a completed rekey not yet cut over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    /// The rekey handshake.
    pub hs: Hs,
    /// This node started the rekey.
    pub initiator: bool,
    /// As responder: the msg1 that armed it, for rule 4.2.
    pub armed: Option<Bytes>,
    /// As initiator: the changed epoch its msg2 carried.
    pub restarted: Option<Epoch>,
    /// As responder: its msg2 went out on the connection the msg1 arrived
    /// on, off the established link, because the link's own connection had
    /// closed and that connection is on the link's transport (FRC-1201
    /// Section 5.7, "Every answer to a known peer goes on its established
    /// link"). Its cutover makes the held link stop counting as one this
    /// node dialed (Section 5.6).
    pub offlink: bool,
    /// When the pending session was made.
    pub at: Ms,
}

/// The peer this node holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peering {
    /// The handshake whose session is current.
    pub hs: Hs,
    /// The epoch on record.
    pub epoch: Epoch,
    /// The peer's link.
    pub link: LinkId,
    /// The link's binding.
    pub binding: Binding,
    /// The address the link was set up at: the address this node dialed,
    /// or the source of the msg1 it installed the peer from.
    pub setup: Addr,
    /// The link was set up by this node's own dial.
    pub dialed: bool,
    /// The msg1 the peer was installed from as responder, kept for rule 3.1
    /// (and kept across a move, FRC-1201 Section 5.6).
    pub msg1: Option<Bytes>,
    /// The peer's current address.
    pub current: Addr,
    /// When the peering was installed.
    pub installed: Ms,
    /// Where the link's age runs from.
    pub linkborn: Ms,
    /// Where the current session's age runs from.
    pub sessionborn: Ms,
    /// The peering is heard from (FRC-1201 Section 5.5).
    pub heard: bool,
    /// The last authenticated frame of the peering.
    pub last: Option<Ms>,
    /// The pending session, if any.
    pub pending: Option<Pending>,
    /// The previous session a cutover demoted, held for the drain
    /// (FRC-1201 Section 7.5): until the next cutover, a move, an adoption
    /// or the peering's end. The cutover of a rekey whose msg2 revealed a
    /// restart holds none (Section 7.5 allows its discard there).
    pub previous: Option<Hs>,
    /// The session kept under [`LocalRule::LateSecondDial`].
    pub fallback: Option<Fallback>,
    /// The msg1 record, by ephemeral ([`LocalRule::RecordScope`]).
    pub record: Vec<Hs>,
    /// The msg1s put off beside an answer to another of the peer's msg1s,
    /// and when each first was: a redial beside an answered rekey
    /// ([`LocalRule::DeferredRedial`]), a rekey or replacement beside an
    /// answered candidate ([`LocalRule::CandidateFirst`]).
    pub rivals: Vec<(Hs, Ms)>,
}

/// This node's own initial dial in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// The handshake.
    pub hs: Hs,
    /// The link opened for it.
    pub link: LinkId,
    /// The address dialed.
    pub to: Addr,
    /// The link's binding.
    pub binding: Binding,
    /// The dial went on the peer's established link once that link was
    /// old enough to rekey ([`LocalRule::AgedLink`]).
    pub aged: bool,
}

/// A responder leg holding a msg2 it could not send yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leg {
    /// The msg1's handshake.
    pub hs: Hs,
    /// The msg1's bytes.
    pub bytes: Bytes,
    /// The msg1's epoch.
    pub epoch: Epoch,
    /// The link the msg1 arrived on.
    pub link: LinkId,
    /// The msg1's source.
    pub from: Addr,
    /// The link's binding.
    pub binding: Binding,
}

/// A candidate peering held beside the held peering (FRC-1201 Section
/// 5.7): a redial's, or a restart candidate (Section 5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redial {
    /// The msg1 it answered, as a responder leg.
    pub leg: Leg,
    /// When it was answered.
    pub at: Ms,
    /// Its msg2 was sent: from then on only its own msg1, byte for byte,
    /// draws it again.
    pub sent: bool,
    /// It is a restart candidate (rule 2), held until the peer's first
    /// frame under it (Section 5.5).
    pub restart: bool,
    /// A candidate that crosses this node's own dial and loses to it
    /// (Section 5.6): a restart candidate this node's dial won the
    /// tie-break over at its msg2, or, at the smaller node, a redial's
    /// candidate that crosses a dial this node moved the peer onto, for as
    /// long as the peering holds that dial ([`Judge::left`]). Its first
    /// frame retires it and changes nothing.
    pub yields: bool,
}

/// One node's view of one peer identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judge {
    /// This node's address.
    pub me: Node,
    /// The peer's address.
    pub peer: Node,
    /// The intervals.
    pub params: Params,
    /// The clock.
    pub now: Ms,
    /// The peer held, if any.
    pub peering: Option<Peering>,
    /// This node's own initial dials in flight.
    pub attempts: Vec<Attempt>,
    /// Responder legs with a stored msg2.
    pub legs: Vec<Leg>,
    /// The candidate peering held, if any (FRC-1201 Section 5.7).
    pub redial: Option<Redial>,
    /// The redials and restarts declined beside a young candidate, and when
    /// each first was ([`LocalRule::DeferredRedial`]).
    pub slots: Vec<(Hs, Ms)>,
    /// The msg1s the first floor put off, when it first refused each and
    /// where each came from ([`LocalRule::FloorPutsOff`]). It outlives an
    /// unheard peering that is replaced, and goes once a peering is heard.
    pub putoff: Vec<(Hs, Ms, Addr)>,
    /// Every msg1 put off, at the first floor or beside a rival answer, and
    /// its epoch: the record of each later peering at that epoch holds it
    /// too ([`LocalRule::RecordScope`]).
    pub deferred: Vec<(Epoch, Hs)>,
    /// Those of [`Judge::deferred`] that waited beside a rival answer when the
    /// link was declared dead, and when each first was put off: they wait on
    /// while the next peering is unheard, until that one judges them
    /// ([`LocalRule::CandidateFirst`]).
    pub handed: Vec<(Epoch, Hs, Ms)>,
    /// This node's own rekey in flight.
    pub rekey: Option<Hs>,
    /// The dampener: when a restart or replacement of the identity was
    /// last accepted and stamped ([`LocalRule::DampenerStamp`]).
    pub stamp: Option<Ms>,
    /// Connections that have closed.
    pub closed: Vec<Addr>,
    /// The peer's session frames since the install whose instant the
    /// first holds: those readable, and when the last unreadable one came
    /// ([`LocalRule::RedialLoop`]).
    pub seen: (Ms, u32, Option<Ms>),
    /// The split redial swaps in a row and their epoch.
    pub chain: (Vec<Ms>, Option<Epoch>),
    /// The alternating redial swaps in a row and their epoch.
    pub flips: (Vec<Ms>, Option<Epoch>),
    /// Until when the identity is barred.
    pub barred: Option<Ms>,
    /// The dial this node last moved the peer onto in a cross-connection,
    /// and when, while no frame from the peer has authenticated since: a
    /// redial answered then, with the peer still held on that dial's link
    /// and within [`Params::handshake`], crosses it (FRC-1201 Section 5.6,
    /// "A redial that crosses this node's own dial"). A rekey on the link
    /// leaves the peer held there (Section 7.2, "not a new link").
    pub moved: Option<(LinkId, Ms)>,
}

impl Judge {
    /// A node `me` that holds nothing of peer `peer`, at time 0.
    pub fn new(me: Node, peer: Node, params: Params) -> Self {
        Self {
            me,
            peer,
            params,
            now: 0,
            peering: None,
            attempts: Vec::new(),
            legs: Vec::new(),
            redial: None,
            slots: Vec::new(),
            putoff: Vec::new(),
            deferred: Vec::new(),
            handed: Vec::new(),
            rekey: None,
            stamp: None,
            closed: Vec::new(),
            seen: (0, 0, None),
            chain: (Vec::new(), None),
            flips: (Vec::new(), None),
            barred: None,
            moved: None,
        }
    }

    /// Runs a whole history, returning one step per event.
    pub fn run(&mut self, history: &[Event]) -> Vec<Step> {
        history.iter().map(|e| self.step(*e)).collect()
    }

    /// The handshake whose session this node holds, its link, and the
    /// peer's current address on it.
    pub fn settled(&self) -> Option<(Hs, LinkId, Addr)> {
        self.peering.as_ref().map(|p| (p.hs, p.link, p.current))
    }

    /// Each live link and the `(transport, address)` it still needs: its
    /// setup address, while its handshake is in flight or (before links
    /// have bundles) while it lives.
    pub fn needs(&self) -> Vec<(LinkId, Addr)> {
        let mut out = Vec::new();
        if let Some(p) = &self.peering {
            out.push((p.link, p.setup));
            if let Some(f) = &p.fallback {
                out.push((f.link, f.setup));
            }
        }
        out.extend(self.attempts.iter().map(|a| (a.link, a.to)));
        out.extend(self.legs.iter().map(|l| (l.link, l.from)));
        out.extend(self.redial.iter().map(|r| (r.leg.link, r.leg.from)));
        out
    }

    /// Takes one event.
    pub fn step(&mut self, event: Event) -> Step {
        match event {
            Event::Advance(ms) => {
                self.now += ms;
                Step::default()
            }
            Event::Dial {
                hs,
                link,
                to,
                binding,
            } => self.dial(hs, link, to, binding),
            Event::Msg1 {
                hs,
                bytes,
                epoch,
                link,
                from,
                binding,
                sent,
            } => {
                let leg = Leg {
                    hs,
                    bytes,
                    epoch,
                    link,
                    from,
                    binding,
                };
                self.msg1(leg, sent)
            }
            Event::Msg2Sent { hs } => self.sent(hs),
            Event::Msg2 { hs, epoch, from } => self.msg2(hs, epoch, from),
            Event::Timeout { hs } => self.timeout(hs),
            Event::Frame {
                hs,
                from,
                paths,
                message,
            } => self.frame(hs, from, paths, message),
            Event::Switch { to } => self.switch(to),
            Event::Follow { from, to } => self.follow(from, to),
            Event::RekeyStart { hs } => {
                if self.peering.is_some() {
                    self.rekey = Some(hs);
                }
                Step::default()
            }
            Event::RekeyMsg2 { hs, epoch } => self.rekeyed(hs, epoch),
            Event::RekeyCutover => self.cutover(),
            Event::Close { at } => {
                self.closed.push(at);
                Step::default()
            }
            Event::Lost => {
                // Section 6.4: removing the peer discards its handshake
                // state, this node's own rekey of it included.
                self.rekey = None;
                // Section 5.7: a redial's candidate held when the peer is
                // lost replaces nothing and is installed as a new peer at
                // its first frame or at the first successful send of its
                // msg2 after the loss ([`Judge::sent`]).
                self.left();
                let change = self.peering.take().map(|p| {
                    let (now, timeout) = (self.now, self.params.handshake);
                    let waits = p.rivals.iter().filter(|(_, at)| now - at < timeout);
                    self.handed = waits.map(|(hs, at)| (p.epoch, *hs, *at)).collect();
                    Transition::Remove
                });
                Step {
                    change,
                    ..Step::default()
                }
            }
            Event::Restart => {
                *self = Self::new(self.me, self.peer, self.params);
                Step::default()
            }
            Event::Session { readable } => {
                self.session(readable);
                Step::default()
            }
        }
    }

    /// Whether the record of peering `p` holds the msg1 `hs`
    /// ([`LocalRule::RecordScope`]).
    fn recorded(&self, p: &Peering, hs: Hs) -> bool {
        p.record.contains(&hs) || self.deferred.contains(&(p.epoch, hs))
    }

    /// When the msg1 `hs`, still waiting under peering `p` since the link
    /// before it was declared dead, was first put off ([`Judge::handed`]).
    fn waits(&self, p: &Peering, hs: Hs) -> Option<Ms> {
        let mut handed = self.handed.iter().filter(|_| !p.heard);
        handed
            .find(|(e, h, _)| (*e, *h) == (p.epoch, hs))
            .map(|(.., at)| *at)
    }

    /// Whether the identity is barred now ([`LocalRule::RedialLoop`]).
    fn barring(&self) -> bool {
        self.barred.is_some_and(|until| self.now < until)
    }

    /// A refusal of the barred identity.
    fn bar_refusal(class: Option<Class>) -> Step {
        Step {
            class,
            refused: Some(Gate::Barred),
            reply: Some(Reply::Silent),
            rule: Some(LocalRule::RedialLoop),
            ..Step::default()
        }
    }

    /// Count one session frame of the peer against the peering held now.
    fn session(&mut self, readable: bool) {
        let Some(installed) = self.peering.as_ref().map(|p| p.installed) else {
            return;
        };
        if self.seen.0 != installed {
            self.seen = (installed, 0, None);
        }
        if readable {
            self.seen.1 += 1;
        } else {
            self.seen.2 = Some(self.now);
        }
    }

    /// Whether the held peering's interval showed a split session.
    fn split(&self, installed: Ms) -> bool {
        self.seen.0 == installed
            && self.seen.1 == 0
            && self
                .seen
                .2
                .is_some_and(|t| t >= installed + self.params.splitgrace)
    }

    fn dial(&mut self, hs: Hs, link: LinkId, to: Addr, binding: Binding) -> Step {
        if self.barring() {
            return Self::bar_refusal(None); // RedialLoop: no dial opens
        }
        let aged = self
            .peering
            .as_ref()
            .is_some_and(|p| self.onlink(p, to) && self.eligible(p) && self.reachable(p));
        self.attempts.push(Attempt {
            hs,
            link,
            to,
            binding,
            aged,
        });
        Step::default()
    }

    /// FRC-1201 Section 5.7: classify and answer a msg1.
    fn msg1(&mut self, leg: Leg, sent: bool) -> Step {
        // Section 5.8: a msg1 from the address of a leg holding a stored
        // msg2 draws that msg2 alone, before any classification.
        if self.legs.iter().any(|l| l.from == leg.from) {
            return reply(None, Reply::Stored);
        }
        // So does any msg1 from a held candidate's address while its msg2
        // is unsent (Section 5.8); once sent, only a resend, byte for byte,
        // of the msg1 that set it up draws it again (Section 5.7). Any
        // other msg1 from there is classified.
        if self
            .redial
            .is_some_and(|r| r.leg.from == leg.from && (!r.sent || r.leg.bytes == leg.bytes))
        {
            return reply(None, Reply::Stored);
        }
        // Section 5.7: any other copy of a held candidate's msg1 is
        // discarded silently. Where the held peering's record holds its
        // ephemeral at the epoch on record, rules 3.2, 4.1, 4.2 and 4.3
        // discard it silently under their own classes.
        if let Some(r) = self.redial.filter(|r| {
            r.leg.hs == leg.hs
                && !self
                    .peering
                    .as_ref()
                    .is_some_and(|p| leg.epoch == p.epoch && self.recorded(p, leg.hs))
        }) {
            let class = if r.restart {
                Class::Restart
            } else if self.peering.is_some() {
                Class::Redial
            } else {
                Class::NotHeld
            };
            return reply(Some(class), Reply::Silent);
        }
        if self.barring() {
            return Self::bar_refusal(Some(Class::NotHeld)); // RedialLoop
        }
        let Some(p) = self.peering.as_ref() else {
            return self.install(Class::NotHeld, leg, sent); // rule 1 (FRC-1201 Section 5.7)
        };
        if leg.epoch != p.epoch {
            return self.restarted(leg, sent); // rule 2
        }
        // A msg1 put off beside a rival answer is judged as one not seen
        // once its own wait has passed, whatever rival is held then, and not
        // before, whatever has become of the rival.
        let first = p
            .rivals
            .iter()
            .find(|(hs, _)| *hs == leg.hs)
            .map(|(_, at)| *at)
            .or_else(|| self.waits(p, leg.hs))
            .filter(|at| self.now - at < self.params.handshake);
        let wait = self.params.putoff;
        let held = |beside: bool| first.map_or(beside, |at| self.now - at < wait);
        let unseen = !self.recorded(p, leg.hs) || first.is_some();
        let candidate = self
            .redial
            .is_some_and(|r| self.now - r.at < self.params.putoff);
        if !self.eligible(p) {
            if p.msg1 == Some(leg.bytes) {
                return reply(Some(Class::Resend), Reply::Stored); // rule 3.1
            }
            if unseen && (!p.heard || self.onlink(p, leg.from)) {
                if held(candidate) {
                    return self.defer(leg.hs, LocalRule::CandidateFirst); // rule 3.3
                }
                if first.is_some() {
                    let mut step = self.replace(Class::Replacement, leg, sent);
                    step.rule = Some(LocalRule::CandidateFirst); // rule 3.3
                    return step;
                }
            }
            if self.recorded(p, leg.hs) {
                let waited = self.putoff.iter().any(|(hs, at, from)| {
                    let age = self.now - at;
                    let live = age >= self.params.putoff && age < self.params.handshake;
                    *hs == leg.hs && *from == leg.from && live
                });
                if waited && !p.heard {
                    let mut step = self.replace(Class::Replacement, leg, sent);
                    step.rule = Some(LocalRule::FloorPutsOff); // rule 3.3 again
                    return step;
                }
                return reply(Some(Class::Copy), Reply::Silent); // rule 3.2
            }
            if p.heard && !self.onlink(p, leg.from) {
                return self.redialed(leg, sent); // a redial (Section 5.7), answered as one (MAY)
            }
            return self.replace(Class::Replacement, leg, sent); // rule 3.3
        }
        let off = !self.onlink(p, leg.from) && self.reachable(p);
        let beside = match p.pending {
            Some(pd) => off && p.heard && !pd.initiator && self.now - pd.at < wait,
            None => !off && candidate,
        };
        if unseen && held(beside) {
            return self.defer(
                leg.hs,
                if off {
                    LocalRule::DeferredRedial // rule 4.1
                } else {
                    LocalRule::CandidateFirst // rules 4.4 and 4.5
                },
            );
        }
        if off {
            if p.heard && unseen {
                return self.redialed(leg, sent); // a redial (Section 5.7), answered as one (MAY)
            }
            return reply(Some(Class::OffLink), Reply::Silent); // rule 4.1
        }
        if let Some(pd) = p.pending {
            let resend = !pd.initiator && pd.armed == Some(leg.bytes);
            let fresh = !resend && unseen;
            let answer = if resend { Reply::Stored } else { Reply::Silent };
            let mut step = reply(Some(Class::Pending), answer); // rule 4.2
            if fresh {
                if !pd.initiator {
                    step.rule = Some(LocalRule::PendingRefuses);
                }
                self.file(leg.hs); // so its resends are copies (rule 4.3)
            }
            return step;
        }
        if !unseen {
            return reply(Some(Class::Recorded), Reply::Silent); // rule 4.3
        }
        if self.rekey.is_some() {
            // Rule 4.4, resolved by Section 7.3: the smaller node keeps its
            // own rekey and discards the peer's msg1, recording it ("A
            // smaller node that keeps the record ... records the msg1 it
            // discards"); the larger abandons its own cycle and answers.
            if self.me < self.peer {
                self.file(leg.hs);
                return reply(Some(Class::Simultaneous), Reply::Silent);
            }
            self.rekey = None; // Section 7.3: the larger node abandons its own cycle
            let mut step = self.arm(leg);
            step.class = Some(Class::Simultaneous);
            return step;
        }
        let mut step = self.arm(leg);
        step.class = Some(Class::Rekey); // rule 4.5
        step
    }

    /// The msg1 `hs` is put off beside an answer to another of the peer's
    /// msg1s by `rule`: it joins the record, and its wait runs from the first
    /// time it was put off. The node bounds how many it keeps waiting; the
    /// model does not.
    fn defer(&mut self, hs: Hs, rule: LocalRule) -> Step {
        let (now, timeout) = (self.now, self.params.handshake);
        let left = self
            .peering
            .as_ref()
            .is_some_and(|p| self.waits(p, hs).is_some());
        if let Some(p) = self.peering.as_mut().filter(|_| !left) {
            p.rivals.retain(|(_, at)| now - at < timeout);
            if !p.rivals.iter().any(|(h, _)| *h == hs) {
                p.record.push(hs);
                p.rivals.push((hs, now));
                self.deferred.push((p.epoch, hs));
            }
        }
        let mut step = reply(Some(Class::Pending), Reply::Silent);
        step.rule = Some(rule);
        step
    }

    /// The msg1 `hs` is answered, or refused for good: it is in the record,
    /// and put off no longer.
    fn file(&mut self, hs: Hs) {
        self.handed.retain(|(_, h, _)| *h != hs);
        if let Some(p) = self.peering.as_mut() {
            p.rivals.retain(|(h, _)| *h != hs);
            if !p.record.contains(&hs) {
                p.record.push(hs);
            }
        }
    }

    /// Whether the redial or restart `hs` is declined beside the candidate
    /// held: while the candidate is younger than the unheard floor, and, for
    /// one that first arrives while it is younger than [`Params::putoff`],
    /// until that long after it was first declined
    /// ([`LocalRule::DeferredRedial`]).
    fn slot(&mut self, hs: Hs) -> bool {
        let (now, params) = (self.now, self.params);
        self.slots.retain(|(_, at)| now - at < params.handshake);
        let Some(age) = self.redial.map(|r| now - r.at) else {
            return false;
        };
        let first = self.slots.iter().find(|(h, _)| *h == hs).map(|(_, at)| *at);
        let waited = first.map_or(age, |at| now - at);
        let held = age < params.unheard || waited < params.putoff;
        if held && first.is_none() {
            self.slots.push((hs, now));
        }
        held
    }

    /// A redial (FRC-1201 Section 5.7): declined beside a young candidate
    /// ([`Judge::slot`]), or by the dampener ([`LocalRule::DeferredRedial`]);
    /// otherwise answered into a candidate peering that replaces any older
    /// candidate, with its msg1 joining the record.
    fn redialed(&mut self, leg: Leg, sent: bool) -> Step {
        let refused = if self.slot(leg.hs) {
            Some(Gate::Slot)
        } else if self
            .stamp
            .is_some_and(|s| self.now - s < self.params.interval)
        {
            Some(Gate::Dampened)
        } else {
            None
        };
        if let Some(gate) = refused {
            return Step {
                class: Some(Class::Redial),
                refused: Some(gate),
                reply: Some(Reply::Silent),
                rule: Some(LocalRule::DeferredRedial),
                ..Step::default()
            };
        }
        self.slots.retain(|(hs, _)| *hs != leg.hs);
        self.file(leg.hs);
        let p = self.peering.as_ref().expect("a redial meets a held peer");
        // Section 5.6: answered while the peer is still held on a dial this
        // node moved it onto, with no frame since and within the handshake
        // timeout, the candidate crosses that dial, and the smaller node
        // keeps its dial.
        let crosses = self
            .moved
            .is_some_and(|(link, at)| p.link == link && self.now - at < self.params.handshake);
        let mut step = Step {
            class: Some(Class::Redial),
            reply: Some(if sent { Reply::Msg2 } else { Reply::Deferred }),
            ..Step::default()
        };
        if let Some(old) = self.redial.take() {
            step.closes = self.close(old.leg.link, old.leg.from, old.leg.binding);
        }
        self.redial = Some(Redial {
            leg,
            at: self.now,
            sent,
            restart: false,
            yields: crosses && self.me < self.peer,
        });
        step
    }

    /// A restart (rule 2) of a held peering, through the gates and the
    /// slot decline, none of which stamps: answered into a restart
    /// candidate beside the peering (FRC-1201 Section 5.5), which the
    /// peer's first frame under it installs. It replaces any older
    /// candidate (Section 5.7).
    fn restarted(&mut self, leg: Leg, sent: bool) -> Step {
        let refused = if self.slot(leg.hs) {
            Some(Gate::Slot)
        } else {
            let p = self.peering.as_ref().expect("a restart meets a held peer");
            gated(p, self.stamp, self.now, &self.params)
        };
        if let Some(gate) = refused {
            return Step {
                class: Some(Class::Restart),
                refused: Some(gate),
                reply: Some(Reply::Silent),
                ..Step::default()
            };
        }
        self.slots.retain(|(hs, _)| *hs != leg.hs);
        let mut step = Step {
            class: Some(Class::Restart),
            reply: Some(if sent { Reply::Msg2 } else { Reply::Deferred }),
            ..Step::default()
        };
        if let Some(old) = self.redial.take() {
            step.closes = self.close(old.leg.link, old.leg.from, old.leg.binding);
        }
        self.redial = Some(Redial {
            leg,
            at: self.now,
            sent,
            restart: true,
            yields: false,
        });
        step
    }

    /// The held candidate's session is proven by the peer's frame from
    /// `from`, on a link whose bundle held `paths` paths, a path message if
    /// `message` (FRC-1201 Sections 5.5 and 5.7): the candidate replaces
    /// the peering, or installs the peer if none is held by now. A frame on
    /// the established link from another transport than the candidate's
    /// moves the held peering onto a redial's session instead
    /// ([`Judge::adopted`]).
    fn swapped(&mut self, from: Addr, paths: u8, message: bool) -> Step {
        let Some(Redial {
            leg,
            restart,
            yields,
            ..
        }) = self.redial.take()
        else {
            return Step::default();
        };
        if yields {
            return Step {
                closes: self.close(leg.link, leg.from, leg.binding),
                ..Step::default()
            };
        }
        if !restart
            && from.transport != leg.from.transport
            && self.peering.as_ref().is_some_and(|p| self.onlink(p, from))
        {
            return self.adopted(leg);
        }
        let held = self.peering.as_ref().map(|p| p.heard);
        if !restart
            && let Some((installed, current)) =
                self.peering.as_ref().map(|p| (p.installed, p.current))
        {
            // RedialLoop: the swap extends each chain or starts it again.
            let joins = |(chain, epoch): &(Vec<Ms>, Option<Epoch>)| {
                *epoch == Some(leg.epoch)
                    && chain
                        .last()
                        .is_some_and(|t| self.now - t <= self.params.loopwindow)
            };
            let extends = self.split(installed) && joins(&self.chain);
            let alternates = from.transport != current.transport;
            let flips = alternates && joins(&self.flips);
            if (extends && self.chain.0.len() + 1 >= self.params.loops)
                || (flips && self.flips.0.len() + 1 >= self.params.flips)
            {
                return self.bar(leg);
            }
            if extends {
                self.chain.0.push(self.now);
            } else {
                self.chain = (alloc::vec![self.now], Some(leg.epoch));
            }
            if flips {
                self.flips.0.push(self.now);
            } else if alternates {
                self.flips = (alloc::vec![self.now], Some(leg.epoch));
            } else {
                self.flips = (Vec::new(), None);
            }
        }
        if held == Some(true) {
            self.stamp = Some(self.now);
        }
        // A restart candidate's install tears the stale peer down with its
        // handshake state (Section 5.5); a redial candidate's discards this
        // node's own rekey attempt with the session it was made on (Section
        // 7.2).
        self.rekey = None;
        // Section 5.3: the candidate's msg1 sets the installed peer's
        // address; the frame that installs it then moves it only as any
        // frame does (Section 6.4), never from another transport (Section
        // 4.3).
        self.putoff.clear(); // the new peering is heard
        let mut p = self.answered(leg);
        p.heard = true;
        p.last = Some(self.now);
        if roams(leg.from, from, paths, message) {
            p.current = from;
        }
        self.peering = Some(p);
        let mut step = change(if held.is_some() {
            Transition::Replace
        } else {
            Transition::Promote
        });
        step.rule = restart.then_some(LocalRule::DampenerStamp);
        step
    }

    /// The peer proved the redial's candidate `leg` on the held link
    /// (FRC-1201 Section 5.7, "A redial proven at the held link"): it moved
    /// onto the candidate's session without moving address. The peering
    /// keeps its link, the link's addresses and its age, and takes the
    /// candidate's session and epoch, keeping the session's start as a
    /// move does (Section 5.6); the frame hears it, and the held link no
    /// longer counts as one this node dialed (Section 5.6, "A held link
    /// this node dialed"). The candidate's link is
    /// discarded by the close rule, and the adoption counts for the
    /// ceiling as an accepted replacement.
    fn adopted(&mut self, leg: Leg) -> Step {
        let now = self.now;
        self.chain = (Vec::new(), None); // RedialLoop: an adoption ends both chains
        self.flips = (Vec::new(), None);
        let p = self
            .peering
            .as_mut()
            .expect("an adoption keeps a held peer");
        p.hs = leg.hs;
        p.epoch = leg.epoch;
        p.dialed = false; // Section 5.6: no longer a link this node dialed
        p.pending = None; // Sections 7.2 and 7.5, as at a move (Section 5.7)
        p.previous = None;
        p.rivals.clear(); // the peer has shown which answer it read
        p.heard = true;
        p.last = Some(now);
        self.stamp = Some(now);
        // Section 7.2: this node's own rekey attempt still awaiting its
        // msg2 is discarded with the session it was made on, as at a move.
        self.rekey = None;
        let mut step = change(Transition::Move);
        step.closes = self.close(leg.link, leg.from, leg.binding);
        step
    }

    /// The redial `leg`'s proof would make the chain of split swaps, or the
    /// chain of alternating ones, the trip's length: the peer is removed
    /// with a `Disconnect`, the held link and the leg's closed by the close
    /// rule, this node's own dials to it given up, and the identity barred
    /// ([`LocalRule::RedialLoop`]).
    fn bar(&mut self, leg: Leg) -> Step {
        let p = self.peering.take().expect("a bar removes a held peer");
        self.handed.clear();
        self.rekey = None; // removed with the peer (Section 6.4)
        let mut closes = self.close(p.link, p.setup, p.binding);
        closes.extend(self.close(leg.link, leg.from, leg.binding));
        for a in core::mem::take(&mut self.attempts) {
            closes.extend(self.close(a.link, a.to, a.binding));
        }
        self.chain = (Vec::new(), None);
        self.flips = (Vec::new(), None);
        self.putoff.clear();
        self.barred = Some(self.now + self.params.barbase);
        Step {
            refused: Some(Gate::Looped),
            change: Some(Transition::Remove),
            closes,
            disconnect: true,
            rule: Some(LocalRule::RedialLoop),
            ..Step::default()
        }
    }

    /// Answers the peer's rekey msg1 and arms a pending session.
    fn arm(&mut self, leg: Leg) -> Step {
        let offlink = self.peering.as_ref().is_some_and(|p| {
            !self.onlink(p, leg.from)
                && !self.reachable(p)
                && leg.from.transport == p.current.transport
        });
        let p = self
            .peering
            .as_mut()
            .expect("arm runs only for a held peer");
        p.pending = Some(Pending {
            hs: leg.hs,
            initiator: false,
            armed: Some(leg.bytes),
            restarted: None,
            offlink,
            at: self.now,
        });
        self.file(leg.hs);
        Step {
            reply: Some(Reply::Msg2),
            ..Step::default()
        }
    }

    /// A replacement (rule 3.3), through the gates.
    fn replace(&mut self, class: Class, leg: Leg, sent: bool) -> Step {
        let p = self
            .peering
            .as_mut()
            .expect("replace runs only for a held peer");
        let gate = gated(p, self.stamp, self.now, &self.params);
        self.handed.retain(|(_, h, _)| *h != leg.hs); // judged
        let (now, timeout) = (self.now, self.params.handshake);
        self.putoff.retain(|(_, at, _)| now - at < timeout);
        if let Some(gate) = gate {
            if !p.record.contains(&leg.hs) {
                p.record.push(leg.hs); // so its resends are copies (rule 3.3)
            }
            let floored = gate == Gate::Unheard;
            if floored && !self.putoff.iter().any(|(hs, ..)| *hs == leg.hs) {
                self.putoff.push((leg.hs, now, leg.from)); // FloorPutsOff
                self.deferred.push((p.epoch, leg.hs));
            }
            return Step {
                class: Some(class),
                refused: Some(gate),
                reply: Some(Reply::Silent),
                rule: floored.then_some(LocalRule::FloorPutsOff),
                ..Step::default()
            };
        }
        if p.heard {
            self.stamp = Some(self.now); // stamped: the old peering was heard
        }
        self.putoff.retain(|(hs, ..)| *hs != leg.hs); // answered
        self.peering = None;
        self.handed.clear();
        self.rekey = None; // rule 3.3: torn down "as on a restart" (Section 5.5)
        self.left();
        let mut step = self.install(class, leg, sent);
        step.rule = Some(LocalRule::DampenerStamp);
        if step.change == Some(Transition::Promote) {
            step.change = Some(Transition::Replace);
        } else {
            step.change = Some(Transition::Remove);
        }
        step
    }

    /// Answers a msg1 as from an identity not held, and installs the peer
    /// once the msg2 is sent.
    fn install(&mut self, class: Class, leg: Leg, sent: bool) -> Step {
        if !sent {
            self.legs.push(leg);
            return reply(Some(class), Reply::Deferred);
        }
        self.peering = Some(self.answered(leg));
        Step {
            class: Some(class),
            reply: Some(Reply::Msg2),
            change: Some(Transition::Promote),
            ..Step::default()
        }
    }

    /// The peering a responder installs from a msg1.
    fn answered(&self, leg: Leg) -> Peering {
        Peering {
            hs: leg.hs,
            epoch: leg.epoch,
            link: leg.link,
            binding: leg.binding,
            setup: leg.from,
            dialed: false,
            msg1: Some(leg.bytes),
            current: leg.from,
            installed: self.now,
            linkborn: self.now,
            sessionborn: self.now,
            heard: false,
            last: None,
            pending: None,
            previous: None,
            fallback: None,
            record: alloc::vec![leg.hs],
            rivals: Vec::new(),
        }
    }

    /// A stored msg2's send succeeded.
    fn sent(&mut self, hs: Hs) -> Step {
        if let Some(r) = self.redial.as_mut().filter(|r| r.leg.hs == hs) {
            // A candidate's answer installs nothing while the peer is held
            // (Section 5.7); once the peer is lost, the first successful
            // send of its msg2 installs it as a new peer.
            r.sent = true;
            let leg = r.leg;
            if self.peering.is_some() {
                return reply(None, Reply::Stored);
            }
            self.redial = None;
            self.peering = Some(self.answered(leg));
            return Step {
                reply: Some(Reply::Stored),
                change: Some(Transition::Promote),
                ..Step::default()
            };
        }
        let Some(i) = self.legs.iter().position(|l| l.hs == hs) else {
            return Step::default();
        };
        let leg = self.legs.remove(i);
        if self.peering.is_some() {
            return Step {
                reply: Some(Reply::Stored),
                rule: Some(LocalRule::StoredLate),
                ..Step::default()
            };
        }
        self.peering = Some(self.answered(leg));
        Step {
            reply: Some(Reply::Stored),
            change: Some(Transition::Promote),
            ..Step::default()
        }
    }

    /// FRC-1201 Sections 5.5 and 5.6: this node's own initial handshake
    /// completes.
    fn msg2(&mut self, hs: Hs, epoch: Epoch, from: Addr) -> Step {
        let Some(i) = self.attempts.iter().position(|a| a.hs == hs) else {
            return Step::default();
        };
        let a = self.attempts.remove(i);
        let dialed = self.dialed(a, epoch, from);
        if self.peering.is_none() && self.barring() {
            // RedialLoop: a dial to a barred identity installs nothing.
            let mut step = Self::bar_refusal(None);
            step.closes = self.close(a.link, a.to, a.binding);
            return step;
        }
        let Some(p) = self.peering.as_mut() else {
            self.peering = Some(dialed);
            return change(Transition::Promote);
        };
        if epoch != p.epoch {
            // A restart leg of the peer's at this epoch crossed the dial:
            // the tie-break (Section 5.6) decides between them. The peer's
            // leg wins against a larger node: the dial is given up and the
            // leg replaces the peering now, stamping as at its first frame.
            let crossing = self
                .redial
                .filter(|r| r.restart && r.sent && r.leg.epoch == epoch);
            if crossing.is_some() && self.me > self.peer {
                let heard = p.heard;
                let r = self.redial.take().expect("the crossing leg is pending");
                if heard {
                    self.stamp = Some(self.now);
                }
                self.rekey = None; // installed as Section 5.5 states, at the msg2
                let mut step = change(Transition::Replace);
                step.closes = self.close(dialed.link, dialed.setup, dialed.binding);
                self.peering = Some(self.answered(r.leg));
                step.rule = Some(LocalRule::DampenerStamp);
                return step;
            }
            if let Some(r) = self.redial.as_mut().filter(|_| crossing.is_some()) {
                r.yields = true;
            }
            // A restart at this node's own msg2: no tie-break, the stale
            // peer torn down "as on a restart" (Section 5.5), and no
            // dampener stamp.
            self.rekey = None;
            self.left();
            self.peering = Some(dialed);
            let mut step = change(Transition::Replace);
            step.rule = Some(LocalRule::DampenerStamp);
            return step;
        }
        if a.aged {
            return Step {
                rule: Some(LocalRule::AgedLink),
                open: true,
                ..Step::default()
            };
        }
        if p.dialed {
            // A held link this node dialed (Section 5.6): move whatever the
            // ordering, and keep the session moved off.
            p.fallback = Some(Fallback {
                hs: p.hs,
                link: p.link,
                binding: p.binding,
                setup: p.setup,
                current: p.current,
            });
            moveto(p, a, from);
            self.rekey = None; // Section 7.2, as at any move; the fallback keeps none
            self.crossed(a.link);
            let mut step = change(Transition::Move);
            step.rule = Some(LocalRule::LateSecondDial);
            return step;
        }
        if self.me < self.peer {
            // The tie-break (Section 5.6): the smaller node keeps its
            // outbound handshake and tears down the inbound link.
            let (link, setup, binding) = (p.link, p.setup, p.binding);
            moveto(p, a, from);
            self.rekey = None; // Section 7.2: discarded with the session moved off
            let mut step = change(Transition::Move);
            step.closes = self.close(link, setup, binding);
            self.crossed(a.link);
            return step;
        }
        // The larger node keeps its inbound handshake.
        let mut step = change(Transition::Keep);
        step.closes = self.close(a.link, a.to, a.binding);
        step
    }

    /// This node moved the peer onto its dial `link` in a cross-connection:
    /// the window in which an answered redial crosses that dial opens, and
    /// a redial's candidate held now crosses it, so the smaller node keeps
    /// its dial at the candidate's first frame (FRC-1201 Section 5.6).
    fn crossed(&mut self, link: LinkId) {
        self.moved = Some((link, self.now));
        self.putoff.clear(); // the move makes the peering heard
        let smaller = self.me < self.peer;
        if let Some(r) = self.redial.as_mut().filter(|r| !r.restart) {
            r.yields = smaller;
        }
    }

    /// The peering leaves the dial this node moved the peer onto, as when
    /// the peer is lost, replaced (rule 3.3) or restarted at this node's
    /// own msg2: the window after the move closes, and a redial's
    /// candidate no longer crosses that dial, so Section 5.6 leaves the
    /// smaller node no dial to keep at its first frame.
    fn left(&mut self) {
        self.moved = None;
        if let Some(r) = self.redial.as_mut().filter(|r| !r.restart) {
            r.yields = false;
        }
    }

    /// The peering this node installs from its own completed handshake.
    fn dialed(&self, a: Attempt, epoch: Epoch, from: Addr) -> Peering {
        Peering {
            hs: a.hs,
            epoch,
            link: a.link,
            binding: a.binding,
            setup: a.to,
            dialed: true,
            msg1: None,
            current: from,
            installed: self.now,
            linkborn: self.now,
            sessionborn: self.now,
            heard: true,
            last: None,
            pending: None,
            previous: None,
            fallback: None,
            record: Vec::new(),
            rivals: Vec::new(),
        }
    }

    /// An attempt ends, or a leg is reclaimed: its link is torn down.
    fn timeout(&mut self, hs: Hs) -> Step {
        if let Some(i) = self.attempts.iter().position(|a| a.hs == hs) {
            let a = self.attempts.remove(i);
            return Step {
                closes: self.close(a.link, a.to, a.binding),
                ..Step::default()
            };
        }
        if let Some(i) = self.legs.iter().position(|l| l.hs == hs) {
            let l = self.legs.remove(i);
            return Step {
                closes: self.close(l.link, l.from, l.binding),
                ..Step::default()
            };
        }
        if let Some(r) = self.redial.filter(|r| r.leg.hs == hs) {
            self.redial = None;
            let l = r.leg;
            return Step {
                closes: self.close(l.link, l.from, l.binding),
                rule: Some(LocalRule::DeferredRedial),
                ..Step::default()
            };
        }
        Step::default()
    }

    /// An authenticated frame from the peer, on a link whose bundle held
    /// `paths` paths, a path message if `message`.
    fn frame(&mut self, hs: Hs, from: Addr, paths: u8, message: bool) -> Step {
        if self.redial.is_some_and(|r| r.leg.hs == hs) {
            self.moved = None; // Section 5.6: a frame from the peer ends the window
            return self.swapped(from, paths, message);
        }
        let now = self.now;
        let Some(p) = self.peering.as_mut() else {
            return Step::default();
        };
        let mut step = Step::default();
        if p.fallback.is_some_and(|f| f.hs == hs) {
            // The peer holds the session this node moved off: back onto it.
            let f = p.fallback.take().expect("checked above");
            let (link, setup, binding) = (p.link, p.setup, p.binding);
            p.hs = f.hs;
            p.link = f.link;
            p.binding = f.binding;
            p.setup = f.setup;
            p.current = f.current;
            p.dialed = true;
            step.change = Some(Transition::Move);
            step.rule = Some(LocalRule::LateSecondDial);
            step.closes = self.close(link, setup, binding);
        } else if p.hs == hs {
            if let Some(f) = p.fallback.take() {
                step.rule = Some(LocalRule::LateSecondDial);
                step.closes = self.close(f.link, f.setup, f.binding);
            }
        } else if let Some(pd) = p.pending.filter(|pd| !pd.initiator && pd.hs == hs) {
            p.previous = Some(p.hs);
            p.hs = hs;
            p.sessionborn = now;
            p.pending = None;
            p.rivals.clear(); // the peer held the rekey's answer
            if pd.offlink {
                // Section 5.6: the held link stops counting as one this
                // node dialed once such a rekey is cut over here.
                p.dialed = false;
            }
            step.change = Some(Transition::RekeyCutover);
        } else if let Some(pd) = p.pending.filter(|pd| pd.initiator && pd.hs == hs) {
            // Section 7.4: a frame under this node's own pending session
            // cuts it over before the check would (Section 5.5 for one
            // whose msg2 revealed a restart).
            step = cut(p, pd, now);
        } else if p.previous == Some(hs) {
            // Sections 6.4 and 7.5: a frame under the previous session
            // counts for liveness and moves the address, and neither cuts
            // over nor ends the drain.
        } else {
            return step;
        }
        self.moved = None; // Section 5.6: a frame from the peer ends the window
        self.putoff.clear(); // FloorPutsOff: a copy once the peering is heard
        let p = self.peering.as_mut().expect("held above");
        p.heard = true;
        p.last = Some(now);
        // Section 6.4: every authenticated frame on the link's transport
        // moves the peer's address, the one that cuts a rekey over too; it
        // is reported as a roam only when the frame changes nothing else.
        if p.current != from && roams(p.current, from, paths, message) {
            p.current = from;
            if step.change.is_none() {
                step.change = Some(Transition::Roam);
            }
        }
        step
    }

    /// The bundle of the peer's link switched its active path to `to`: the
    /// peer is there now, where the bundle and the node send to it. The
    /// session and the link stay, so this is no transition.
    fn switch(&mut self, to: Addr) -> Step {
        if let Some(p) = self.peering.as_mut() {
            p.current = to; // where the peer is follows the bundle (README)
        }
        Step::default()
    }

    /// The bundle of the peer's link moved its path at `from` to `to`: if
    /// the peer was there it is at `to` now, where the bundle and the node
    /// send to it. As at a switch the session and the link stay, so this
    /// is no transition.
    fn follow(&mut self, from: Addr, to: Addr) -> Step {
        if let Some(p) = self.peering.as_mut()
            && p.current == from
        {
            p.current = to; // where the peer is follows the bundle (README)
        }
        Step::default()
    }

    /// The msg2 of this node's own rekey.
    fn rekeyed(&mut self, hs: Hs, epoch: Epoch) -> Step {
        if self.rekey != Some(hs) {
            return Step::default();
        }
        self.rekey = None;
        if let Some(p) = self.peering.as_mut() {
            let restarted = (epoch != p.epoch).then_some(epoch);
            p.pending = Some(Pending {
                hs,
                initiator: true,
                armed: None,
                restarted,
                offlink: false,
                at: self.now,
            });
        }
        Step::default()
    }

    /// This node cuts over to its own rekey's pending session at its check
    /// (FRC-1201 Section 7.4).
    fn cutover(&mut self) -> Step {
        let now = self.now;
        let Some(p) = self.peering.as_mut() else {
            return Step::default();
        };
        let Some(pd) = p.pending.filter(|pd| pd.initiator) else {
            return Step::default();
        };
        cut(p, pd, now)
    }

    /// Rule 3's condition: the link and its session are old enough to rekey
    /// (FRC-1201 Section 5.7).
    fn eligible(&self, p: &Peering) -> bool {
        self.now - p.linkborn >= self.params.linkage
            && self.now - p.sessionborn >= self.params.sessionage
    }

    /// Rule 4.1's "on the established link": the peer's transport, from
    /// its current address or the link's setup address.
    fn onlink(&self, p: &Peering, from: Addr) -> bool {
        from.transport == p.setup.transport && (from == p.current || from == p.setup)
    }

    /// Rule 4.1's "reachable": connectionless, or the connection still
    /// held.
    fn reachable(&self, p: &Peering) -> bool {
        p.binding == Binding::Connectionless || !self.closed.contains(&p.current)
    }

    /// The close rule (FRC-1201 Section 5.6): tearing down a link closes
    /// its connection if the binding is connection-oriented and no
    /// remaining link needs that address.
    fn close(&self, link: LinkId, setup: Addr, binding: Binding) -> Vec<Addr> {
        let used = self
            .needs()
            .iter()
            .any(|(l, at)| *l != link && *at == setup);
        if binding == Binding::Connected && !used && !self.closed.contains(&setup) {
            alloc::vec![setup]
        } else {
            Vec::new()
        }
    }
}

/// The peering cuts over to this node's own pending session `pd` at `now`,
/// at its check or at the peer's first frame under it (FRC-1201 Section
/// 7.4).
fn cut(p: &mut Peering, pd: Pending, now: Ms) -> Step {
    p.pending = None;
    p.rivals.clear();
    p.previous = Some(p.hs); // Section 7.5: the drain starts
    p.hs = pd.hs;
    p.sessionborn = now;
    let Some(epoch) = pd.restarted else {
        return change(Transition::RekeyCutover);
    };
    // Section 5.5: record the new epoch, keep the link, restart its age,
    // report at the cutover; no dampener stamp. Section 7.5 lets the node
    // discard the previous session here, as the node does: the restarted
    // peer holds no session it could send under.
    p.epoch = epoch;
    p.linkborn = now;
    p.previous = None;
    let mut step = change(Transition::Restarted);
    step.rule = Some(LocalRule::DampenerStamp);
    step
}

/// Whether an authenticated frame from `from` moves the peer's address off
/// `current`, on a link whose bundle held `paths` paths, a path message if
/// `message`: FRC-1201 Section 6.4 as the bundle holds it (README, "Where
/// the peer is"). A frame roams a link's one path inside that path's
/// transport, a path message on a link that runs multipath roams nothing,
/// and with several paths no frame moves an address by itself (the
/// bundle's own move is a `Follow`). A node with no bundle follows every
/// frame's source.
fn roams(current: Addr, from: Addr, paths: u8, message: bool) -> bool {
    match paths {
        0 => true,
        1 => !message && from.transport == current.transport,
        _ => false,
    }
}

/// The restart gates (FRC-1201 Section 5.5) over a held peering.
fn gated(p: &Peering, stamp: Option<Ms>, now: Ms, params: &Params) -> Option<Gate> {
    if !p.heard && now - p.installed < params.unheard {
        return Some(Gate::Unheard); // first floor
    }
    if p.heard && now - p.last.unwrap_or(p.installed) < params.interval {
        return Some(Gate::Heard); // second floor
    }
    if stamp.is_some_and(|s| now - s < params.interval) {
        return Some(Gate::Dampened); // until the ceiling
    }
    None
}

/// Moves a peering onto this node's completed outbound handshake: the
/// session, its link and the msg2's source; the session's start, the
/// link's age and the setup msg1 are kept, and the left link's pending and
/// previous sessions are discarded (FRC-1201 Section 5.6, "discard the
/// inbound session with any pending session and previous session it holds
/// for that link", with Sections 7.2 and 7.5).
fn moveto(p: &mut Peering, a: Attempt, from: Addr) {
    p.pending = None;
    p.previous = None;
    p.rivals.clear();
    p.hs = a.hs;
    p.link = a.link;
    p.binding = a.binding;
    p.setup = a.to;
    p.dialed = true;
    p.current = from;
    p.heard = true;
}

fn reply(class: Option<Class>, answer: Reply) -> Step {
    Step {
        class,
        reply: Some(answer),
        ..Step::default()
    }
}

fn change(t: Transition) -> Step {
    Step {
        change: Some(t),
        ..Step::default()
    }
}
