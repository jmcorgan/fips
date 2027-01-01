//! The routing signals: which are believed, and what one that is changes.
//!
//! They come in the clear, and only each link on the way has vouched for the
//! one before it. So a signal is held to what this node knows of itself: whom
//! it has a session with, what it has sent, and how often it has answered.

use super::Sessions;
use crate::node::reject::SessionReject;
use crate::node::session::effect::{
    Ask, Disbelief, SessionCount, SessionEffect, SessionNote, SessionStep, Signal, WarmupFor,
};
use crate::node::session::{SessionEntry, SessionInstant};
use crate::proto::mmp::MIN_REACTIVE_PATH_MTU;
use fips_core::identity::NodeAddr;
use fips_core::utils::counts::Counts;
use secp256k1::XOnlyPublicKey;

/// What an MtuExceeded that is believed comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Exceeded {
    /// Nothing: what it names is too small to be a path MTU.
    BelowFloor,
    /// Nothing: this node has sent nothing larger, only up to `sent` bytes, so
    /// no transit can have refused a datagram of its for that size.
    Unproven {
        /// The largest frame sent since the last decrease.
        sent: u16,
    },
    /// The destination, whose key this is, is held to what it names.
    Holds {
        /// The destination's key.
        key: Option<XOnlyPublicKey>,
        /// What became of the session's own estimate.
        estimate: Estimate,
    },
}

/// What an MtuExceeded does to a session's estimate of its path MTU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Estimate {
    /// The session has none yet.
    Absent,
    /// It was no larger, at this many bytes, and stays.
    Kept(u16),
    /// It went down.
    Lowered {
        /// From this.
        old: u16,
        /// To this.
        new: u16,
    },
}

impl Sessions {
    /// Whether the routing signal `signal` about `dest`, in a datagram that
    /// claims to come from `src`, may be acted on by this node, `me`. One that
    /// may not is counted.
    ///
    /// `src` is a plain field of the datagram: each link has vouched for the
    /// link before and nobody for the sender. What is asked is whether this
    /// node has bound `dest` itself, by opening a session toward it or by a
    /// handshake that proved its key. A session that only the peer's setups
    /// opened does not count. It is for an address the sender claimed, so one
    /// forged setup would let signals about any address in.
    ///
    /// No legitimate sender pairs `src` and `dest` as the first two tests
    /// refuse. A datagram for this node is delivered here and never passed on,
    /// so nobody sends a signal about one, and a signal comes from a transit of
    /// the datagram it is about, which is not where that was going.
    ///
    /// This narrows whom a forged signal can be about. It does not prove who
    /// sent one, which nothing short of a change of the format can do.
    pub(in crate::node) fn believes(
        &mut self,
        signal: Signal,
        src: &NodeAddr,
        dest: &NodeAddr,
        me: &NodeAddr,
        counts: &impl Counts<SessionCount>,
    ) -> Result<(), Disbelief> {
        let bound = |entry: &SessionEntry| entry.is_established() || entry.is_initiator();
        let why = if dest == me || src == dest {
            Disbelief::Forged
        } else if self.table.get(dest).is_some_and(bound) {
            return Ok(());
        } else {
            Disbelief::Unbound
        };
        counts.count(SessionCount::Disbelieved(signal, why));
        self.stats.record_reject(SessionReject::UnknownSession);
        Err(why)
    }

    /// Answer `signal` about `dest`, which is believed, with a warmup at
    /// `now`, if one was not asked for too short a time ago. An answer spends
    /// the interval for `dest` also when no session is up to send it on.
    #[must_use]
    pub(super) fn warm(
        &mut self,
        signal: Signal,
        dest: NodeAddr,
        now: SessionInstant,
    ) -> Option<SessionEffect> {
        if !self.replies.should_send(&dest, now) {
            let line = SessionNote::Paced(signal, dest);
            return Some(SessionEffect::Note(line));
        }
        let entry = self.table.get(&dest);
        let up = entry.is_some_and(SessionEntry::is_established);
        let why = WarmupFor::Signal(signal);
        up.then_some(SessionEffect::Send(Ask::Warmup { dest, why }))
    }

    /// What a CoordsRequired about `dest`, which is believed, leads to at
    /// `now`: the coordinates are sent at once and with each of the next
    /// `packets` data packets, and `dest` is looked up if its key is known
    /// (`key_known`), since the proof in the answer cannot be verified without.
    #[must_use]
    pub(super) fn coords_wanted(
        &mut self,
        dest: NodeAddr,
        key_known: bool,
        packets: u8,
        now: SessionInstant,
    ) -> Vec<SessionEffect> {
        let signal = Signal::CoordsRequired;
        let mut effects = Vec::with_capacity(3);
        effects.extend(self.warm(signal, dest, now));
        effects.push(if key_known {
            SessionEffect::Lookup(dest)
        } else {
            SessionEffect::Note(SessionNote::KeyUnknown(dest))
        });
        let refill = SessionStep::Refill {
            dest,
            packets,
            signal,
        };
        effects.push(SessionEffect::Step(refill));
        effects
    }

    /// Have the next `packets` data packets to `dest` carry the coordinates
    /// again for `signal`, so that the transits on the way cache them anew.
    pub(super) fn refill(
        &mut self,
        dest: NodeAddr,
        packets: u8,
        signal: Signal,
    ) -> Vec<SessionEffect> {
        let Some(entry) = self.table.get_mut(&dest) else {
            return Vec::new();
        };
        entry.set_coords_warmup_remaining(packets);
        let line = SessionNote::Refilled(signal, dest, packets);
        vec![SessionEffect::Note(line)]
    }

    /// Take an MtuExceeded about `dest`, which is believed, that names a path
    /// MTU of `mtu`. It can only lower the session's estimate.
    ///
    /// A value too small for a usable path is refused, as it would drive the
    /// TCP clamp to single digits. Then the claim is held to what this node
    /// sent. That the signal is believed says whom it may be about and not who
    /// sent it, so any other value is as good from anyone. An honest one exists
    /// only because a frame of this node's did not fit some hop, so it names
    /// less than the largest frame sent since the last decrease. Path MTU
    /// discovery meets that as it goes, while a forger has to wait for a frame
    /// larger than what it wants to claim.
    ///
    /// The frame that vouched for a decrease does not vouch for the next one.
    /// A signal that lowers nothing, naming no less than the estimate, leaves
    /// it, for the next honest one to go by, and leaves the steps by which the
    /// destination's own reports raise the estimate.
    pub(in crate::node) fn mtu_exceeded(
        &mut self,
        dest: &NodeAddr,
        mtu: u16,
        counts: &impl Counts<SessionCount>,
    ) -> Exceeded {
        if mtu < MIN_REACTIVE_PATH_MTU {
            counts.count(SessionCount::ExceededMtuBelowFloor);
            return Exceeded::BelowFloor;
        }
        let mut entry = self.table.get_mut(dest);
        let sent = entry.as_ref().map_or(0, |entry| entry.max_sent_wire_len());
        if mtu >= sent {
            counts.count(SessionCount::ExceededMtuUnproven);
            return Exceeded::Unproven { sent };
        }
        let mmp = entry.as_mut().and_then(|entry| entry.mmp_mut());
        let estimate = mmp.map_or(Estimate::Absent, |mmp| {
            let old = mmp.path_mtu.current_mtu();
            if mmp.path_mtu.apply_reactive_decrease(mtu) {
                let new = mmp.path_mtu.current_mtu();
                Estimate::Lowered { old, new }
            } else {
                Estimate::Kept(old)
            }
        });
        if !matches!(estimate, Estimate::Kept(_))
            && let Some(entry) = entry.as_mut()
        {
            entry.clear_sent_wire_len();
        }
        let key = entry.and_then(|entry| entry.key());
        Exceeded::Holds { key, estimate }
    }
}
