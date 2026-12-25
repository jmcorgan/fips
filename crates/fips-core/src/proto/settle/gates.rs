//! The restart and replacement gates (FRC-1201 Section 5.5), as one
//! function every restart source calls, and the memory per peer identity
//! they read.
//!
//! A restart or replacement tears a working peering down, and a captured
//! msg1 stays authentic after capture, so [`Gates::gate`] bounds when one
//! may. The sources are a msg1 from an identity not held (rule 1), a msg1
//! at a new epoch (rule 2), a same-epoch msg1 that would replace the
//! peering (rule 3.3), a new epoch in the msg2 of this node's own dial, and
//! a new epoch revealed in a rekey msg2. They are judged as the current
//! node judges them:
//!
//! - **The silent-session refusal.** A peer whose last sessions at one
//!   epoch, [`Params::silent`] or more in a row, ended without one
//!   authenticated frame has its msg1s at that epoch refused for a back-off
//!   that starts at [`Params::silentbase`] and doubles with each further
//!   silent session up to [`Params::silentcap`]. It is asked only where the
//!   msg1 would promote a new session without a restart: rules 1 and 3.3.
//! - **The replay memory.** A msg1 that would tear down an unheard peering
//!   is refused when its ephemeral already promoted an unheard peering of
//!   that peer within [`Params::interval`], or when the peer has spent
//!   [`Params::replays`] ephemerals within it.
//! - **The floors.** An unheard peering younger than [`Params::unheard`],
//!   or a heard one whose last frame (or, with none, its installation) is
//!   within [`Params::interval`], is not torn down.
//! - **The dampener.** Within [`Params::interval`] of an accepted restart
//!   or replacement that tore down a heard peering, none is accepted. Only
//!   an acceptance stamps it, so a sustained replay cannot keep a genuine
//!   restart out.
//!
//! **A msg1 put off.** A replacement refused only by the unheard floor is
//! not refused for good: this node cannot tell whether the peer read the
//! answer that set the young peering up. The link's record takes the msg1
//! as it takes every msg1 the gates are asked about, so its resends are
//! copies, with one exemption held here ([`Gates::put_off`]): a resend from
//! the same pair is judged again, by every gate, once [`Params::putoff`] has
//! passed since the first refusal, while the peering is still unheard
//! ([`Gates::again`]). The floor is asked before the dampener, so a msg1 it
//! put off may be one the dampener would refuse too; the dampener is asked
//! when the resend comes. A frame, a move that makes the peering heard and a
//! bar end it.
//!
//! Every other refusal of a replacement is final for that msg1, and so costs
//! the peer that dial: the heard floor's, the dampener's, the silent-session
//! refusal, a replay memory that is full and the node's admission cap. The
//! record takes the msg1 before any gate is asked, and no gate but the
//! unheard floor leaves the exemption. A redial the gates refuse is not
//! recorded, so its resend is judged afresh.
//!
//! A peering replaced by a msg1 put off in the first second of the dial that
//! set it up is not counted as a silent session ([`Gates::spares`]), so a
//! dial over several addresses leaves one however many of its msg1s were
//! answered: at most [`Params::replays`] in a row go uncounted.
//!
//! A redial or a restart answered while an earlier one is pending abandons
//! it, so one that meets a younger leg is put off in the same way
//! ([`Gates::slot`]): refused while the leg is under [`Params::unheard`]
//! old, and, if it first arrives while the leg is under [`Params::putoff`]
//! old, until that time has passed since its own first refusal. This wait
//! does not read the pair a msg1 came from, so a party that copies the
//! peer's live msg1 and sends the copy from another address as the wait ends
//! takes the one answer, and the peer loses that dial. It can also cost a
//! restarted peer the last resend of its dial: where the heard floor refused
//! every earlier one and the first address carries nothing back, a second
//! address's last resend that arrives 1 to 2.5 s behind the first's is put
//! off, and no later one comes.
//!
//! A redial (a fresh same-epoch msg1 off the established link of a held
//! peering that has been heard from, FRC-1201 Section 5.7) is judged by
//! the silent-session refusal, its own memory of the ephemerals that armed
//! a redial of the peer within [`Params::interval`] (at most
//! [`Params::replays`] of them; Section 5.7's example of a decline) and the
//! dampener, and not by the heard floor or the replay memory of unheard
//! promotions: it tears nothing down when it is answered, and the peering
//! it would replace is one the peer was heard on. A peering not yet heard
//! from is never redialed, so the unheard floor does not arise. Its
//! acceptance stamps nothing; the swap its first frame proves does
//! ([`Gates::swapped`]), so a replayer, which sends no frame, cannot.
//!
//! The silent-session record also counts the msg1s refused while its
//! refusal runs, which the shell's lines report, so the count lapses with
//! the record.
//!
//! A new epoch in a msg2 is the reply to this node's own handshake, so
//! neither msg2 source is refused or stamps the dampener. A frame that
//! makes the peering heard forgets the peer's replay memory, msg1s put off
//! and silent sessions; the first frame of a peering already heard forgets
//! its silent sessions alone, and a move that makes the peering heard its
//! replay memory and msg1s put off.
//!
//! **The redial-loop bar.** A redial swap whose interval since the one
//! before it showed a split session ([`Gates::split`]: none of the peer's
//! end-to-end frames could be read, and one that could not arrived over the
//! peer's own link later than [`Params::splitgrace`] after the promotion)
//! extends the identity's chain of swaps at one epoch, when the last swap is
//! within [`Params::loopwindow`]; any other redial swap starts a new chain,
//! and an adoption clears it. The proof that would make the chain
//! [`Params::loops`] long is not swapped: the identity is barred instead
//! ([`Gates::bar`]), and every msg1, msg2 and dial of it is refused until
//! the bar ends, after [`Params::barbase`], doubling for each bar within
//! [`Params::barhorizon`] of the last one's end up to [`Params::barcap`],
//! or until the operator clears it ([`Gates::unbar`]). The silent-session
//! record and the bar share one escalating refusal (`Lockout`).
//!
//! A second chain trips the same bar (a local rule): a
//! redial swap that alternates, moving the peer onto a transport the link it
//! replaces is not on, whatever its session traffic showed, extends the
//! identity's alternating chain at one epoch when the last swap is within
//! [`Params::loopwindow`] ([`Gates::flipped`]); a redial swap that does not
//! alternate, an adoption, a bar or an unbar clears it, and no frame, move
//! or removal does. The proof that would make it [`Params::flips`] long is
//! refused ([`Gates::flips`]). Either chain trips the one bar, which clears
//! both, and the refusal names which ([`Loop`]); the split chain is asked
//! first.
//!
//! The memory holds only identities with something live, as the node's
//! replay memory, dampener and silent-session record each do: a question
//! about an identity with no memory inserts none, and every call that
//! takes an instant first drops each identity whose stamp, replays, msg1s
//! put off and silence have all lapsed, and whose chains and bar have too. A
//! lapsed entry decides nothing, so dropping it changes no answer; it bounds
//! the memory by the identities whose state still counts, where a sender
//! minting identities would otherwise grow it by one entry per msg1.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::input::Seen;
use super::links::Pair;
use super::params::{Params, backoff, deadline};
use crate::identity::NodeAddr;
use crate::proto::fmp::EphemeralDigest;
use crate::time::{Duration, Instant};

/// A peer's startup epoch, as a msg1 or msg2 carries it.
pub type Epoch = [u8; 8];

/// What asks the gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A msg1 from an identity not held (rule 1).
    NotHeld,
    /// A msg1 at an epoch other than the one on record (rule 2).
    Restart,
    /// A same-epoch msg1 that would replace the peering (rule 3.3).
    Replacement,
    /// A fresh same-epoch msg1 off the held peer's established link, to be
    /// answered into a redial that replaces the peering only at the peer's
    /// first frame under it (FRC-1201 Section 5.7).
    Redial,
    /// A new epoch in the msg2 of this node's own dial.
    OwnMsg2,
    /// A new epoch revealed in the msg2 of a rekey.
    RekeyMsg2,
    /// This node's own dial, before its msg1.
    Dial,
}

impl Source {
    /// Whether the source is a msg1.
    fn msg1(self) -> bool {
        match self {
            Self::NotHeld | Self::Restart | Self::Replacement | Self::Redial => true,
            Self::OwnMsg2 | Self::RekeyMsg2 | Self::Dial => false,
        }
    }
}

/// Why the gate refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The peering is unheard and younger than [`Params::unheard`].
    Unheard,
    /// The peering is heard and its last frame, or its installation, is
    /// within [`Params::interval`].
    Heard,
    /// A restart or replacement of the identity was accepted within
    /// [`Params::interval`].
    Dampened,
    /// The msg1's ephemeral already promoted an unheard peering of the
    /// identity within [`Params::interval`].
    Replayed,
    /// The identity has spent [`Params::replays`] ephemerals within
    /// [`Params::interval`].
    ReplayFull,
    /// The identity's silent-session back-off is running at this epoch.
    Silent,
    /// The msg1's ephemeral already armed a redial or a restart leg of the
    /// identity within [`Params::interval`], or [`Params::replays`] of them
    /// did; or it armed the leg still pending, which the table refuses from
    /// its own record and not from this memory.
    Redialed,
    /// The redial's proof would have made [`Params::loops`] split redial
    /// swaps, or [`Params::flips`] alternating ones, of the identity in a
    /// row: the identity is barred instead. It names the chain that
    /// tripped.
    Looped(Loop),
    /// The identity is barred after a redial loop.
    Barred,
}

/// Which chain of redial swaps tripped a bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loop {
    /// [`Params::loops`] swaps in a row, each with the peer's end-to-end
    /// traffic split since the one before ([`Gates::split`]).
    Split,
    /// [`Params::flips`] swaps in a row, each onto a transport the link it
    /// replaced was not on.
    Alternating,
}

/// What the gate knows of the peering a source would tear down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Liveness<I> {
    /// The peering is heard from: a frame authenticated on it, or this
    /// node set it up by its own dial.
    pub heard: bool,
    /// When it was installed.
    pub installed: I,
    /// When its last frame authenticated.
    pub last: Option<I>,
}

/// One question to the gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ask<I> {
    /// What asks.
    pub source: Source,
    /// The peering it would tear down, if one is held.
    pub held: Option<Liveness<I>>,
    /// The msg1's ephemeral, for a msg1 source.
    pub ephemeral: Option<EphemeralDigest>,
    /// The epoch the msg1 or msg2 carries.
    pub epoch: Option<Epoch>,
    /// The instant the replay memory is read at, for a shell whose replay
    /// memory is measured on another clock than the one `now` is read on;
    /// `None` reads it at `now`.
    pub memory: Option<I>,
}

/// A silent-session refusal in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Silencing {
    /// The epoch of the sessions counted; a msg1 at another is not refused.
    pub epoch: Option<Epoch>,
    /// Sessions counted in a row at that epoch.
    pub silent: u32,
    /// How long the refusal still has to run.
    pub remaining: Duration,
}

/// A redial-loop bar in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Barring {
    /// How long the bar still has to run.
    pub remaining: Duration,
    /// The bars of the identity counted within the horizon, this one
    /// included.
    pub trips: u32,
    /// The msg1s, msg2s and dials it has refused.
    pub refused: u32,
}

/// What a chain of redial swaps holds, split or alternating, for the
/// shell's line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Looping<I> {
    /// The swaps in the chain.
    pub swaps: u32,
    /// When the first of them ran.
    pub first: I,
    /// The unreadable frames counted over the chain's split intervals; 0
    /// for the alternating chain, which reads no session traffic.
    pub unreadable: u32,
}

/// A refusal that lengthens with each repeat and is forgotten a horizon
/// after it ends: the silent-session record's and the redial-loop bar's.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lockout<I> {
    /// Repeats counted: silent sessions in a row, or bars.
    count: u32,
    /// When the last was counted, or when the refusal was cut short.
    last: I,
    /// When the refusal in force ends.
    until: Option<I>,
    /// Refused since the refusal in force started, for the shell's line
    /// that reports them; it goes with the record.
    refused: u32,
}

impl<I: Instant> Lockout<I> {
    /// Nothing counted yet, at `now`.
    fn new(now: I) -> Self {
        Self {
            count: 0,
            last: now,
            until: None,
            refused: 0,
        }
    }

    /// Whether the refusal runs at `now`.
    fn running(&self, now: I) -> bool {
        self.until.is_some_and(|u| u > now)
    }

    /// How long the refusal in force still runs at `now`.
    fn remaining(&self, now: I) -> Option<Duration> {
        let until = self.until.filter(|u| *u > now)?;
        Some(until.saturating_duration_since(now))
    }

    /// Whether the record has outlived `horizon` at `now`, counted from the
    /// end of its refusal, or from its last repeat when it started none.
    fn expired(&self, now: I, horizon: Duration) -> bool {
        now >= deadline(self.until.unwrap_or(self.last), horizon)
    }

    /// Start a refusal at `now`, `base` doubled `exponent` times up to
    /// `cap`, and return its length.
    fn start(&mut self, exponent: u32, base: Duration, cap: Duration, now: I) -> Duration {
        let length = backoff(exponent, base, cap);
        self.until = Some(deadline(now, length));
        length
    }

    /// Count one refusal, returning how many since the refusal started.
    fn refuse(&mut self) -> u32 {
        self.refused = self.refused.saturating_add(1);
        self.refused
    }
}

/// A silent-session record.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Silence<I> {
    /// The epoch of the sessions counted, if any carried one.
    epoch: Option<Epoch>,
    /// Sessions counted in a row at that epoch, when the last one ended,
    /// the refusal in force and what it refused.
    lock: Lockout<I>,
    /// The setup ephemerals already counted.
    counted: Vec<EphemeralDigest>,
}

/// A run of split, or of alternating, redial swaps of one identity at one
/// epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Chain<I> {
    /// The epoch of the swaps.
    epoch: Epoch,
    /// When each swap ran, oldest first.
    at: Vec<I>,
    /// The unreadable frames counted over its split intervals; 0 in the
    /// alternating chain.
    unreadable: u32,
}

/// What the gates remember of one identity. It outlives the peering, since
/// a restart or replacement destroys that.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Memory<I> {
    /// When a restart or replacement of a heard peering was last accepted.
    stamp: Option<I>,
    /// The ephemerals that promoted an unheard peering, and when.
    replays: Vec<(EphemeralDigest, I)>,
    /// The silent-session record.
    silence: Option<Silence<I>>,
    /// The ephemerals that armed a redial, and when. Kept apart from
    /// `replays`, which a frame forgets: the held peering a redial meets
    /// keeps sending frames.
    redials: Vec<(EphemeralDigest, I)>,
    /// The msg1s the unheard floor put off: when it first refused each, and
    /// the pair it came from. A resend from that pair is judged again
    /// ([`Gates::again`]).
    putoff: Vec<(EphemeralDigest, I, Pair)>,
    /// The msg1s the slot rule put off beside a younger leg, and when it
    /// first refused each ([`Gates::slot`]). Kept apart from `putoff`, so
    /// captures that fill one cannot use up the other.
    slots: Vec<(EphemeralDigest, I)>,
    /// When the dial in progress began here: the install of an unheard
    /// peering by a msg1 the floor had not put off.
    dial: Option<I>,
    /// The split redial swaps in a row. No frame forgets it: the peering a
    /// looping peer holds keeps sending link frames.
    chain: Option<Chain<I>>,
    /// The alternating redial swaps in a row. No frame forgets it either:
    /// it reads no session traffic.
    flips: Option<Chain<I>>,
    /// The redial-loop bar, running or within its horizon.
    bar: Option<Lockout<I>>,
}

impl<I> Default for Memory<I> {
    fn default() -> Self {
        Self {
            stamp: None,
            replays: Vec::new(),
            silence: None,
            redials: Vec::new(),
            putoff: Vec::new(),
            slots: Vec::new(),
            dial: None,
            chain: None,
            flips: None,
            bar: None,
        }
    }
}

/// Whether two epochs name different runs: both present and unequal.
fn differ(a: Option<Epoch>, b: Option<Epoch>) -> bool {
    matches!((a, b), (Some(x), Some(y)) if x != y)
}

/// The restart gates and the memory per identity they read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gates<I> {
    peers: BTreeMap<NodeAddr, Memory<I>>,
}

impl<I> Default for Gates<I> {
    fn default() -> Self {
        Self {
            peers: BTreeMap::new(),
        }
    }
}

impl<I: Instant> Gates<I> {
    /// No memory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Judge `ask` for `peer` at `now`. An acceptance that tears down a
    /// heard peering stamps the dampener.
    pub fn gate(
        &mut self,
        peer: NodeAddr,
        ask: Ask<I>,
        now: I,
        params: &Params,
    ) -> Option<Refusal> {
        let memory = ask.memory.unwrap_or(now);
        self.lapse(now, memory, params);
        if kept() {
            self.peers.entry(peer).or_default();
        }
        if !(fault!(BarredAdmitted) || node_fault!(BarredAdmitted))
            && self.refuse_barred(&peer, now)
        {
            return Some(Refusal::Barred);
        }
        let none = Memory::default();
        let mem = self.peers.get(&peer).unwrap_or(&none);
        let silenced = match ask.source {
            Source::NotHeld | Source::Replacement | Source::Redial => mem.silencing(ask.epoch, now),
            Source::Restart | Source::OwnMsg2 | Source::RekeyMsg2 | Source::Dial => false,
        };
        if silenced {
            return Some(Refusal::Silent);
        }
        let held = match (ask.source, ask.held) {
            (Source::NotHeld, _) | (_, None) => return None,
            (_, Some(held)) => held,
        };
        if ask.source == Source::Redial {
            return mem.redial(&ask, held, now, params);
        }
        let gated = match ask.source {
            Source::Restart | Source::Replacement | Source::Redial => true,
            Source::OwnMsg2 => fault!(OutboundGated) || node_fault!(OutboundGated),
            Source::NotHeld | Source::RekeyMsg2 | Source::Dial => false,
        };
        if !gated {
            if fault!(DampenerAtMsg2) {
                self.peers.entry(peer).or_default().stamp = Some(now);
            }
            return None;
        }
        let refusal = mem.judge(&ask, held, now, memory, params);
        if (refusal.is_none() && held.heard) || (refusal.is_some() && fault!(DampenerFromRefusal)) {
            self.peers.entry(peer).or_default().stamp = Some(now);
        }
        refusal
    }

    /// Judge `ask`, a restart of a held peering that is held beside it as a
    /// leg, for `peer` at `now`: the floors, the replay memory and the
    /// dampener as [`Gates::gate`] judges a restart, then the redial
    /// memory, which the leg's ephemeral joins when it is answered. An
    /// acceptance stamps nothing; the swap that puts the leg in the
    /// peering's place does ([`Gates::swapped`]). The leg's first frame
    /// brings that swap, and a replayer sends none. The one exception needs
    /// no frame under the leg: when this node's own dial completes at the
    /// leg's epoch and this node has the larger address, the leg wins the
    /// dial tie-break (FRC-1201 Section 5.6) and is swapped in at that
    /// dial's msg2.
    pub fn admit_leg(
        &mut self,
        peer: NodeAddr,
        ask: Ask<I>,
        now: I,
        params: &Params,
    ) -> Option<Refusal> {
        let memory = ask.memory.unwrap_or(now);
        self.lapse(now, memory, params);
        if kept() {
            self.peers.entry(peer).or_default();
        }
        if !(fault!(BarredAdmitted) || node_fault!(BarredAdmitted))
            && self.refuse_barred(&peer, now)
        {
            return Some(Refusal::Barred);
        }
        let none = Memory::default();
        let mem = self.peers.get(&peer).unwrap_or(&none);
        let held = ask.held?;
        let refusal = mem
            .judge(&ask, held, now, memory, params)
            .or_else(|| mem.remembered(&ask, now, params));
        let opened = refusal.is_none()
            && held.heard
            && (fault!(RestartStampsAtOpen) || node_fault!(RestartStampsAtOpen));
        if opened || (refusal.is_some() && fault!(DampenerFromRefusal)) {
            self.peers.entry(peer).or_default().stamp = Some(now);
        }
        refusal
    }

    /// Drop every identity whose stamp, replays, msg1s put off, silence,
    /// redial memory, chains and bar have all lapsed at `now`, the replays and
    /// the redial memory read at `memory`, and the lapsed replays of the rest.
    fn lapse(&mut self, now: I, memory: I, params: &Params) {
        if kept() {
            return;
        }
        self.peers.retain(|_, mem| {
            mem.prune(memory, params);
            mem.live(now, memory, params)
        });
    }

    /// An unheard peering of `peer` was promoted from a msg1 with
    /// `ephemeral` at `now`. The replay memory is read and the ephemeral
    /// remembered at `memory`, as for [`Ask::memory`]; `None` uses `now`.
    pub fn promoted(
        &mut self,
        peer: NodeAddr,
        ephemeral: EphemeralDigest,
        now: I,
        memory: Option<I>,
        params: &Params,
    ) {
        let memory = memory.unwrap_or(now);
        self.lapse(now, memory, params);
        let mem = self.peers.entry(peer).or_default();
        mem.prune(memory, params);
        if !mem.replays.iter().any(|(e, _)| *e == ephemeral) {
            mem.replays.push((ephemeral, memory));
        }
        if mem.replays.len() > params.replays && !fault!(ReplayUnbounded) {
            mem.replays.remove(0);
        }
        match mem.putoff.iter().position(|(e, _, _)| *e == ephemeral) {
            Some(i) => {
                mem.putoff.remove(i);
            }
            None => mem.dial = Some(now),
        }
    }

    /// The unheard floor refused a replacement of `peer`'s peering by the
    /// msg1 with `ephemeral` from `from` at `now`: put the msg1 off, so that
    /// a resend of it is judged again ([`Gates::again`]). Only its first
    /// refusal counts. Past [`Params::replays`] of them a msg1 is not put
    /// off, and its resends stay copies.
    pub fn put_off(
        &mut self,
        peer: NodeAddr,
        ephemeral: EphemeralDigest,
        from: Pair,
        now: I,
        params: &Params,
    ) {
        let mem = self.peers.entry(peer).or_default();
        mem.putoff.retain(|(_, at, _)| waiting(*at, now, params));
        let known = mem.putoff.iter().any(|(e, _, _)| *e == ephemeral);
        if !known && mem.putoff.len() < params.replays {
            mem.putoff.push((ephemeral, now, from));
        }
    }

    /// Whether a resend from `from`, at `now`, of the msg1 with `ephemeral`
    /// is judged again by every gate: the unheard floor put that msg1 off,
    /// from the same pair, [`Params::putoff`] ago or more. Asked only while
    /// the peering is unheard; once it is heard the resend is a copy.
    pub fn again(
        &self,
        peer: &NodeAddr,
        ephemeral: &EphemeralDigest,
        from: &Pair,
        now: I,
        params: &Params,
    ) -> bool {
        if fault!(PutOffFinal) || node_fault!(PutOffFinal) {
            return false;
        }
        let wait = if fault!(PutOffEarly) || node_fault!(PutOffEarly) {
            params.unheard
        } else {
            params.putoff
        };
        let any = fault!(PutOffAnyPair) || node_fault!(PutOffAnyPair);
        self.put(peer, ephemeral, now, params)
            .is_some_and(|(at, at_pair)| {
                (any || at_pair == from) && now.saturating_duration_since(at) >= wait
            })
    }

    /// Whether a replacement of `peer`'s unheard peering by the msg1 with
    /// `ephemeral` leaves that peering out of the count of silent sessions:
    /// the msg1 is of the dial that set the peering up, which is so when
    /// the floor first refused it within [`Params::unheard`] of the dial's
    /// first install here. The entries such a dial can leave are bounded by
    /// [`Params::replays`], so at most that many replacements in a row go
    /// uncounted within one dial.
    pub fn spares(
        &self,
        peer: &NodeAddr,
        ephemeral: &EphemeralDigest,
        now: I,
        params: &Params,
    ) -> bool {
        if fault!(PutOffCounts) || node_fault!(PutOffCounts) {
            return false;
        }
        let Some((at, _)) = self.put(peer, ephemeral, now, params) else {
            return false;
        };
        let dial = self.peers.get(peer).and_then(|m| m.dial);
        fault!(SpareUnbounded)
            || node_fault!(SpareUnbounded)
            || dial.is_some_and(|d| at >= d && at.saturating_duration_since(d) < params.unheard)
    }

    /// The slot rule: whether the msg1 of `peer` with `ephemeral`, a redial
    /// or a restart, is held back at `now` beside the leg the identity has
    /// pending, answered `age` ago. This node cannot tell which of the two
    /// answers the peer read, and arming the second abandons the first.
    ///
    /// A leg under [`Params::unheard`] old holds every other msg1 back. One
    /// under [`Params::putoff`] old holds back a msg1 that first arrives
    /// beside it, and that msg1 is let through once the same time has passed
    /// since its own first refusal. The wait is never counted from the leg's
    /// age, which a party that keeps arming legs from captures would renew.
    /// At most [`Params::replays`] msg1s are kept waiting; one past them is
    /// judged by the leg's age alone. A msg1 that armed a leg itself is left
    /// to the redial memory once the leg is past the first floor.
    pub fn slot(
        &mut self,
        peer: NodeAddr,
        ephemeral: EphemeralDigest,
        age: Duration,
        now: I,
        params: &Params,
    ) -> bool {
        if fault!(SlotOneSecond) || node_fault!(SlotOneSecond) {
            return age < params.unheard;
        }
        if fault!(SlotWaitRestarts) || node_fault!(SlotWaitRestarts) {
            return age < params.putoff;
        }
        let mem = self.peers.entry(peer).or_default();
        mem.slots.retain(|(_, at)| waiting(*at, now, params));
        let armed = mem
            .redials
            .iter()
            .any(|(e, at)| *e == ephemeral && recent(*at, now, params));
        if armed && age >= params.unheard {
            return false;
        }
        let first = mem.slots.iter().find(|(e, _)| *e == ephemeral);
        let waits = first.map_or(age, |(_, at)| now.saturating_duration_since(*at));
        let held = age < params.unheard || waits < params.putoff;
        if held && first.is_none() && mem.slots.len() < params.replays {
            mem.slots.push((ephemeral, now));
        }
        held
    }

    /// When the msg1 of `peer` with `ephemeral` was first put off at the
    /// floor, and the pair it came from, if that still counts at `now`.
    fn put(
        &self,
        peer: &NodeAddr,
        ephemeral: &EphemeralDigest,
        now: I,
        params: &Params,
    ) -> Option<(I, &Pair)> {
        self.peers
            .get(peer)?
            .putoff
            .iter()
            .find(|(e, at, _)| e == ephemeral && waiting(*at, now, params))
            .map(|(_, at, from)| (*at, from))
    }

    /// A frame from `peer` that makes its peering heard authenticated:
    /// forget its replay memory, the msg1s put off and its silent sessions.
    pub fn heard(&mut self, peer: &NodeAddr) {
        if fault!(HeardKeepsMemory) {
            return;
        }
        if let Some(mem) = self.peers.get_mut(peer) {
            mem.replays.clear();
            if !(fault!(PutOffOutlivesHeard) || node_fault!(PutOffOutlivesHeard)) {
                mem.resume();
            }
            mem.silence = None;
            if fault!(ChainLostOnHeard) {
                mem.chain = None;
                mem.flips = None;
            }
            if mem.idle() && !kept() {
                self.peers.remove(peer);
            }
        }
    }

    /// The first frame of a session of `peer` that was heard already, by
    /// this node's own dial or a move, authenticated: forget its silent
    /// sessions, and keep its replay memory, which only a frame or a move
    /// that makes the peering heard forgets.
    pub fn framed(&mut self, peer: &NodeAddr) {
        if fault!(HeardKeepsMemory) {
            return;
        }
        if let Some(mem) = self.peers.get_mut(peer) {
            mem.silence = None;
            if mem.idle() && !kept() {
                self.peers.remove(peer);
            }
        }
    }

    /// A move made the peering of `peer` heard: forget its replay memory
    /// and the msg1s put off, as its first authenticated frame would, and
    /// keep its silent sessions, which a frame forgets and a move does not.
    pub fn forget(&mut self, peer: &NodeAddr) {
        if let Some(mem) = self.peers.get_mut(peer) {
            mem.replays.clear();
            mem.resume();
            if mem.idle() && !kept() {
                self.peers.remove(peer);
            }
        }
    }

    /// A session of `peer` at `epoch`, promoted from a msg1 with `setup`
    /// (none for a session this node dialed), ended at `now` without one
    /// authenticated frame. Returns the length of the refusal this starts,
    /// if it starts one. The replay memory is read at `memory`, as for
    /// [`Ask::memory`]; `None` reads it at `now`.
    pub fn ended(
        &mut self,
        peer: NodeAddr,
        epoch: Option<Epoch>,
        setup: Option<EphemeralDigest>,
        now: I,
        memory: Option<I>,
        params: &Params,
    ) -> Option<Duration> {
        self.lapse(now, memory.unwrap_or(now), params);
        let mem = self.peers.entry(peer).or_default();
        let fresh = || Silence {
            epoch,
            lock: Lockout::new(now),
            counted: Vec::new(),
        };
        let rec = match mem.silence.take() {
            Some(r) if !r.lock.expired(now, params.horizon) && !differ(r.epoch, epoch) => r,
            Some(_) | None => fresh(),
        };
        let rec = mem.silence.insert(rec);
        if rec.epoch.is_none() {
            rec.epoch = epoch;
        }
        if let Some(setup) = setup {
            if rec.counted.contains(&setup) {
                return None;
            }
            if rec.counted.len() == params.counted {
                rec.counted.remove(0);
            }
            rec.counted.push(setup);
        }
        rec.lock.count = rec.lock.count.saturating_add(1);
        rec.lock.last = now;
        let limit = if fault!(SilentEarly) {
            params.silent.saturating_sub(1)
        } else {
            params.silent
        };
        if rec.lock.count < limit {
            return None;
        }
        let exponent = if fault!(SilentFlat) {
            0
        } else {
            rec.lock.count - limit
        };
        Some(
            rec.lock
                .start(exponent, params.silentbase, params.silentcap, now),
        )
    }

    /// Whether `peer`'s silent-session back-off refuses a msg1 at `epoch`
    /// at `now`: the gate's first question, asked alone.
    pub fn silenced(&self, peer: &NodeAddr, epoch: Option<Epoch>, now: I) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|m| m.silencing(epoch, now))
    }

    /// A redial of `peer` was armed by a msg1 with `ephemeral` at `now`, an
    /// instant on the clock the redial memory is read on ([`Ask::memory`]).
    pub fn redialed(
        &mut self,
        peer: NodeAddr,
        ephemeral: EphemeralDigest,
        now: I,
        params: &Params,
    ) {
        if fault!(RedialUngated) {
            return;
        }
        let mem = self.peers.entry(peer).or_default();
        mem.slots.retain(|(e, _)| *e != ephemeral);
        mem.redials.retain(|(_, at)| recent(*at, now, params));
        if !mem.redials.iter().any(|(e, _)| *e == ephemeral) {
            mem.redials.push((ephemeral, now));
        }
        if mem.redials.len() > params.replays {
            mem.redials.remove(0);
        }
    }

    /// A redial of `peer` replaced its peering at `now`, proven by the
    /// peer's frame: the dampener is stamped if the peering it replaced was
    /// `heard`, and the redial memory is forgotten.
    pub fn swapped(&mut self, peer: NodeAddr, heard: bool, now: I) {
        if heard {
            self.peers.entry(peer).or_default().stamp = Some(now);
        }
        if let Some(mem) = self.peers.get_mut(&peer) {
            mem.redials.clear();
        }
    }

    /// Whether `seen`, what the shell saw of a peer's end-to-end traffic
    /// since its last promotion, shows a split session: none of its frames
    /// could be read, and one that could not, sent over the peer's own
    /// link, arrived later than [`Params::splitgrace`] after the promotion.
    /// A frame inside the grace may have been sealed under the peer's old
    /// keys before a working session healed.
    pub fn split(seen: &Seen, params: &Params) -> bool {
        let grace = if fault!(SplitGraceIgnored) || node_fault!(SplitGraceIgnored) {
            Duration::ZERO
        } else {
            params.splitgrace
        };
        let unread =
            seen.readable == 0 || fault!(SplitIgnoresReadable) || node_fault!(SplitIgnoresReadable);
        unread && seen.lastbad.is_some_and(|d| d >= grace)
    }

    /// Whether a redial swap of the held `peer` at `epoch`, proven at `now`
    /// with `seen` since its last promotion, would make the chain
    /// [`Params::loops`] long: the swap is refused and the identity barred.
    /// Asking changes nothing.
    pub fn trips(
        &self,
        peer: &NodeAddr,
        epoch: Epoch,
        seen: &Seen,
        now: I,
        params: &Params,
    ) -> bool {
        if fault!(LoopNeverBars) || node_fault!(LoopNeverBars) {
            return false;
        }
        self.peers.get(peer).is_some_and(|m| {
            m.extends(epoch, seen, now, params)
                && m.chain.as_ref().is_some_and(|c| {
                    c.at.len() + 1 + usize::from(fault!(LoopEarly)) >= params.loops as usize
                })
        })
    }

    /// A redial swap of the held `peer` at `epoch` ran at `now`, with
    /// `seen` since its last promotion: it extends the chain if it is
    /// split and joins the last swap at that epoch, and starts a new chain
    /// with itself otherwise.
    pub fn chained(&mut self, peer: NodeAddr, epoch: Epoch, seen: &Seen, now: I, params: &Params) {
        self.lapse(now, now, params);
        let mem = self.peers.entry(peer).or_default();
        if mem.extends(epoch, seen, now, params)
            && let Some(c) = mem.chain.as_mut()
        {
            c.at.push(now);
            c.unreadable = c.unreadable.saturating_add(seen.unreadable);
            // A chain longer than the trip, which only a broken trip makes,
            // is kept to its last swaps.
            while c.at.len() > (params.loops as usize).max(1) {
                c.at.remove(0);
            }
            return;
        }
        mem.chain = Some(Chain {
            epoch,
            at: alloc::vec![now],
            unreadable: 0,
        });
    }

    /// A redial of `peer` was adopted onto its held link: the chain ends.
    pub fn unchain(&mut self, peer: &NodeAddr) {
        if let Some(mem) = self.peers.get_mut(peer) {
            mem.chain = None;
            if mem.idle() && !kept() {
                self.peers.remove(peer);
            }
        }
    }

    /// What `peer`'s chain holds, if it has one.
    pub fn looping(&self, peer: &NodeAddr) -> Option<Looping<I>> {
        let c = self.peers.get(peer)?.chain.as_ref()?;
        Some(Looping {
            swaps: u32::try_from(c.at.len()).unwrap_or(u32::MAX),
            first: *c.at.first()?,
            unreadable: c.unreadable,
        })
    }

    /// Whether a redial swap of the held `peer` at `epoch`, proven at `now`,
    /// that alternates would make the alternating chain [`Params::flips`]
    /// long: the swap is refused and the identity barred. The caller asks
    /// only for a swap that alternates. Asking changes nothing.
    pub fn flips(&self, peer: &NodeAddr, epoch: Epoch, now: I, params: &Params) -> bool {
        if fault!(FlipNeverBars) || node_fault!(FlipNeverBars) {
            return false;
        }
        let early = usize::from(fault!(FlipEarly) || node_fault!(FlipEarly));
        self.peers.get(peer).is_some_and(|m| {
            m.alternates(epoch, now, params)
                && m.flips
                    .as_ref()
                    .is_some_and(|c| c.at.len() + 1 + early >= params.flips as usize)
        })
    }

    /// A redial swap of the held `peer` at `epoch` ran at `now`: one that
    /// `alternates` extends the alternating chain if it joins the last swap
    /// at that epoch, and starts a new chain with itself otherwise; one that
    /// does not clears the chain.
    pub fn flipped(
        &mut self,
        peer: NodeAddr,
        epoch: Epoch,
        alternates: bool,
        now: I,
        params: &Params,
    ) {
        self.lapse(now, now, params);
        let mem = self.peers.entry(peer).or_default();
        if !alternates {
            if !(fault!(FlipSurvivesSameTransport) || node_fault!(FlipSurvivesSameTransport)) {
                mem.flips = None;
            }
            if mem.idle() && !kept() {
                self.peers.remove(&peer);
            }
            return;
        }
        if mem.alternates(epoch, now, params)
            && let Some(c) = mem.flips.as_mut()
        {
            c.at.push(now);
            // A chain longer than the trip, which only a broken trip makes,
            // is kept to its last swaps.
            while c.at.len() > (params.flips as usize).max(1) {
                c.at.remove(0);
            }
            return;
        }
        mem.flips = Some(Chain {
            epoch,
            at: alloc::vec![now],
            unreadable: 0,
        });
    }

    /// A redial of `peer` was adopted onto its held link: the alternating
    /// chain ends.
    pub fn unflip(&mut self, peer: &NodeAddr) {
        if let Some(mem) = self.peers.get_mut(peer) {
            mem.flips = None;
            if mem.idle() && !kept() {
                self.peers.remove(peer);
            }
        }
    }

    /// What `peer`'s alternating chain holds, if it has one.
    pub fn flipping(&self, peer: &NodeAddr) -> Option<Looping<I>> {
        let c = self.peers.get(peer)?.flips.as_ref()?;
        Some(Looping {
            swaps: u32::try_from(c.at.len()).unwrap_or(u32::MAX),
            first: *c.at.first()?,
            unreadable: c.unreadable,
        })
    }

    /// Bar `peer` at `now` after a redial loop: a bar of
    /// [`Params::barbase`], doubled for each earlier bar whose end is
    /// within [`Params::barhorizon`], up to [`Params::barcap`]. Both chains,
    /// the redial memory and the msg1s put off go. Returns the bar's length.
    pub fn bar(&mut self, peer: NodeAddr, now: I, params: &Params) -> Duration {
        self.lapse(now, now, params);
        let mem = self.peers.entry(peer).or_default();
        let mut lock = match mem.bar.take() {
            Some(b) if !b.expired(now, params.barhorizon) => b,
            Some(_) | None => Lockout::new(now),
        };
        lock.count = lock.count.saturating_add(1);
        lock.last = now;
        lock.refused = 0;
        let exponent = if fault!(BarFlat) { 0 } else { lock.count - 1 };
        let length = lock.start(exponent, params.barbase, params.barcap, now);
        mem.bar = Some(lock);
        mem.chain = None;
        mem.flips = None;
        mem.redials.clear();
        mem.resume();
        length
    }

    /// The redial-loop bar refusing `peer` at `now`, if one is.
    pub fn barred(&self, peer: &NodeAddr, now: I) -> Option<Barring> {
        let b = self.peers.get(peer)?.bar.as_ref()?;
        barring(b, now).then(|| Barring {
            remaining: b.remaining(now).unwrap_or(Duration::ZERO),
            trips: b.count,
            refused: b.refused,
        })
    }

    /// Count one msg1, msg2 or dial of `peer` refused at `now` if a bar
    /// refuses it; whether one does.
    pub fn refuse_barred(&mut self, peer: &NodeAddr, now: I) -> bool {
        let Some(b) = self.peers.get_mut(peer).and_then(|m| m.bar.as_mut()) else {
            return false;
        };
        if !barring(b, now) {
            return false;
        }
        b.refuse();
        true
    }

    /// The operator clears `peer`'s bar at `now`: the bar ends now and both
    /// chains go; the count of bars and the end stay, so a loop within the
    /// horizon of this end escalates. Whether a bar was running.
    pub fn unbar(&mut self, peer: &NodeAddr, now: I) -> bool {
        if fault!(UnbarIgnored) || node_fault!(UnbarIgnored) {
            return false;
        }
        let Some(mem) = self.peers.get_mut(peer) else {
            return false;
        };
        mem.chain = None;
        mem.flips = None;
        let Some(b) = mem.bar.as_mut().filter(|b| barring(b, now)) else {
            return false;
        };
        b.until = Some(now);
        b.last = now;
        true
    }

    /// Every bar running at `now`, by identity.
    pub fn bars(&self, now: I) -> impl Iterator<Item = (NodeAddr, Barring)> + '_ {
        self.peers
            .keys()
            .filter_map(move |p| Some((*p, self.barred(p, now)?)))
    }

    /// The identities the gates remember anything of, for a shell's
    /// comparison of its own memory.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn known(&self) -> impl Iterator<Item = &NodeAddr> {
        self.peers.keys()
    }

    /// How many ephemerals that promoted an unheard peering of `peer` the
    /// replay memory holds, lapsed ones not yet pruned included.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn replays(&self, peer: &NodeAddr) -> usize {
        self.peers.get(peer).map_or(0, |m| m.replays.len())
    }

    /// How many ephemerals that armed a redial of `peer` the redial memory
    /// holds, lapsed ones not yet pruned included.
    pub fn redials(&self, peer: &NodeAddr) -> usize {
        self.peers.get(peer).map_or(0, |m| m.redials.len())
    }

    /// The silent sessions counted in a row for `peer`, if it has a record.
    pub fn silent(&self, peer: &NodeAddr) -> Option<u32> {
        self.peers
            .get(peer)
            .and_then(|m| m.silence.as_ref())
            .map(|r| r.lock.count)
    }

    /// When a restart or replacement of `peer` last stamped the dampener.
    pub fn stamp(&self, peer: &NodeAddr) -> Option<I> {
        self.peers.get(peer).and_then(|m| m.stamp)
    }

    /// The silent-session refusal in force for `peer` at `now`, if one is:
    /// what a shell that classifies a msg1 before it asks the gate reads.
    pub fn refusing(&self, peer: &NodeAddr, now: I) -> Option<Silencing> {
        let rec = self.peers.get(peer)?.silence.as_ref()?;
        Some(Silencing {
            epoch: rec.epoch,
            silent: rec.lock.count,
            remaining: rec.lock.remaining(now)?,
        })
    }

    /// Count one msg1 of `peer` refused while its silent-session refusal
    /// runs, returning how many its record has refused since that refusal
    /// started, or `None` when it has no record.
    pub fn count_refused(&mut self, peer: &NodeAddr) -> Option<u32> {
        Some(self.peers.get_mut(peer)?.silence.as_mut()?.lock.refuse())
    }

    /// The msg1s `peer`'s silent-session record has refused since its
    /// refusal started, 0 with no record, and count again from none: for a
    /// refusal a session's end starts, which reports what the previous one
    /// refused, and for a frame about to forget the record.
    pub fn take_refused(&mut self, peer: &NodeAddr) -> u32 {
        self.peers
            .get_mut(peer)
            .and_then(|m| m.silence.as_mut())
            .map_or(0, |r| core::mem::take(&mut r.lock.refused))
    }

    /// Stamp the dampener for `peer` at `at`, as an accepted restart of a
    /// heard peering would, for a test that plants the memory.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn plant(&mut self, peer: NodeAddr, at: I) {
        self.peers.entry(peer).or_default().stamp = Some(at);
    }

    /// Forget the dampener's stamp for `peer`, for a test that wants a
    /// restart judged with none.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn unstamp(&mut self, peer: &NodeAddr) {
        if let Some(mem) = self.peers.get_mut(peer) {
            mem.stamp = None;
        }
    }
}

impl<I: Instant> Memory<I> {
    /// Forget the msg1s put off at the floor and the dial they came in.
    fn resume(&mut self) {
        self.putoff.clear();
        self.dial = None;
    }

    /// The replay memory, floors and dampener, in the current node's order.
    fn judge(
        &self,
        ask: &Ask<I>,
        held: Liveness<I>,
        now: I,
        memory: I,
        params: &Params,
    ) -> Option<Refusal> {
        if ask.source.msg1()
            && !held.heard
            && let Some(e) = ask.ephemeral
        {
            let live = self
                .replays
                .iter()
                .filter(|(_, at)| remembered(*at, memory, params));
            let mut n = 0;
            for (seen, _) in live {
                if *seen == e && !fault!(ReplaySeenIgnored) {
                    return Some(Refusal::Replayed);
                }
                n += 1;
            }
            if n >= params.replays && !fault!(ReplayUnbounded) {
                return Some(Refusal::ReplayFull);
            }
        }
        let young = if held.heard {
            let from = match held.last {
                Some(_) if fault!(HeardFromInstall) => Some(held.installed),
                Some(last) => Some(last),
                None if fault!(HeardNeedsFrame) => None,
                None => Some(held.installed),
            };
            from.is_some_and(|from| now.saturating_duration_since(from) < params.interval)
        } else {
            let age = now.saturating_duration_since(held.installed);
            if fault!(UnheardInclusive) {
                age <= params.unheard
            } else {
                age < params.unheard
            }
        };
        if young {
            return Some(if held.heard {
                Refusal::Heard
            } else {
                Refusal::Unheard
            });
        }
        if self.stamp.is_some_and(|t| recent(t, now, params)) {
            return Some(Refusal::Dampened);
        }
        None
    }

    /// A redial's memory and dampener, in the current node's order. It
    /// stamps nothing.
    fn redial(&self, ask: &Ask<I>, held: Liveness<I>, now: I, params: &Params) -> Option<Refusal> {
        if fault!(RedialUngated) {
            return None;
        }
        if let Some(r) = self.remembered(ask, now, params) {
            return Some(r);
        }
        if fault!(RedialHeardFloored)
            && held.heard
            && recent(held.last.unwrap_or(held.installed), now, params)
        {
            return Some(Refusal::Heard);
        }
        if self.stamp.is_some_and(|t| recent(t, now, params)) {
            return Some(Refusal::Dampened);
        }
        None
    }

    /// The redial memory's refusal of `ask`'s ephemeral: it armed a leg of
    /// the identity within [`Params::interval`], or [`Params::replays`]
    /// ephemerals did.
    fn remembered(&self, ask: &Ask<I>, now: I, params: &Params) -> Option<Refusal> {
        let e = ask.ephemeral?;
        let memory = ask.memory.unwrap_or(now);
        let live: Vec<&EphemeralDigest> = self
            .redials
            .iter()
            .filter(|(_, at)| recent(*at, memory, params))
            .map(|(e, _)| e)
            .collect();
        (live.contains(&&e) || live.len() >= params.replays).then_some(Refusal::Redialed)
    }

    /// Whether the silent-session back-off refuses a msg1 at `epoch` now.
    fn silencing(&self, epoch: Option<Epoch>, now: I) -> bool {
        self.silence
            .as_ref()
            .is_some_and(|r| r.lock.running(now) && !differ(r.epoch, epoch))
    }

    /// Drop the replay entries older than the interval.
    fn prune(&mut self, now: I, params: &Params) {
        self.replays.retain(|(_, at)| remembered(*at, now, params));
    }

    /// Whether anything here still counts at `now`: a stamp within the
    /// interval, a replay or a redial ephemeral within it at `memory`, a
    /// msg1 put off within the handshake timeout, a
    /// silent-session record within its horizon, a chain, split or
    /// alternating, whose last swap is within the loop window, or a bar
    /// running or within its horizon. The chain and the bar are read at
    /// `now`, as the stamp and the silence are, never at `memory`.
    fn live(&self, now: I, memory: I, params: &Params) -> bool {
        self.stamp.is_some_and(|t| recent(t, now, params))
            || self
                .putoff
                .iter()
                .any(|(_, at, _)| waiting(*at, now, params))
            || self.slots.iter().any(|(_, at)| waiting(*at, now, params))
            || self
                .replays
                .iter()
                .any(|(_, at)| remembered(*at, memory, params))
            || (!fault!(RedialMemoryLapses)
                && self
                    .redials
                    .iter()
                    .any(|(_, at)| recent(*at, memory, params)))
            || self
                .silence
                .as_ref()
                .is_some_and(|r| !r.lock.expired(now, params.horizon))
            || self.chain.as_ref().is_some_and(|c| c.joins(now, params))
            || self.flips.as_ref().is_some_and(|c| c.joins(now, params))
            || self
                .bar
                .as_ref()
                .is_some_and(|b| barring(b, now) || !b.expired(now, params.barhorizon))
    }

    /// Whether nothing is held at all, at any age: what a frame or a move
    /// that forgets part of the memory asks before dropping the identity.
    /// The start of a dial counts for nothing without a msg1 put off in it.
    fn idle(&self) -> bool {
        self.stamp.is_none()
            && self.replays.is_empty()
            && self.putoff.is_empty()
            && self.slots.is_empty()
            && self.silence.is_none()
            && (self.redials.is_empty() || fault!(RedialMemoryLapses))
            && self.chain.is_none()
            && self.flips.is_none()
            && self.bar.is_none()
    }

    /// Whether a redial swap at `epoch` proven at `now`, with `seen` since
    /// the last promotion, extends the chain.
    fn extends(&self, epoch: Epoch, seen: &Seen, now: I, params: &Params) -> bool {
        let Some(c) = self.chain.as_ref() else {
            return false;
        };
        let split = Gates::<I>::split(seen, params)
            || fault!(LoopIgnoresSplit)
            || node_fault!(LoopIgnoresSplit);
        let epoch_ok = c.epoch == epoch || fault!(LoopSpansEpochs);
        split && epoch_ok && c.joins(now, params)
    }

    /// Whether an alternating redial swap at `epoch` at `now` extends the
    /// alternating chain: it has one, at that epoch, whose last swap is
    /// within the window.
    fn alternates(&self, epoch: Epoch, now: I, params: &Params) -> bool {
        self.flips
            .as_ref()
            .is_some_and(|c| (c.epoch == epoch || fault!(FlipSpansEpochs)) && c.joins(now, params))
    }
}

impl<I: Instant> Chain<I> {
    /// Whether a swap at `now` is close enough to the last to join it. Both
    /// chains read it, so one switch widens both windows.
    fn joins(&self, now: I, params: &Params) -> bool {
        if fault!(LoopWindowUnbounded) || node_fault!(LoopWindowUnbounded) {
            return true;
        }
        self.at
            .last()
            .is_some_and(|t| now.saturating_duration_since(*t) <= params.loopwindow)
    }
}

/// Whether `bar` refuses at `now`.
fn barring<I: Instant>(bar: &Lockout<I>, now: I) -> bool {
    bar.until.is_some()
        && (bar.running(now) || fault!(BarNeverLapses) || node_fault!(BarNeverLapses))
}

/// Whether the memory keeps every identity that was ever asked about, as
/// it did before it dropped what had lapsed.
fn kept() -> bool {
    fault!(MemoryNeverDropped) || node_fault!(MemoryNeverDropped)
}

/// Whether `at` is within the interval before `now`.
fn recent<I: Instant>(at: I, now: I, params: &Params) -> bool {
    now.saturating_duration_since(at) < params.interval
}

/// Whether a msg1 first put off at `at` is still waiting at `now`: within
/// the handshake timeout, past which its dial has ended.
fn waiting<I: Instant>(at: I, now: I, params: &Params) -> bool {
    now.saturating_duration_since(at) < params.handshake
}

/// Whether the replay memory still holds an entry taken at `at`: within the
/// interval before `now`, or at any age while the replay memory is broken to
/// keep every entry.
fn remembered<I: Instant>(at: I, now: I, params: &Params) -> bool {
    node_fault!(MemoryNeverExpires) || recent(at, now, params)
}

#[cfg(test)]
#[path = "tests/gates.rs"]
mod tests;
