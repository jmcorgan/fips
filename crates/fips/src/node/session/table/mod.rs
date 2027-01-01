//! The sessions the node holds, one for each remote node.
//!
//! Code outside the session handlers reads a session or changes one through a
//! method named for what it wants, so what it may do is all here, and who may
//! open or end one is decided in one place.

use super::{MAX_CANDIDATES, SessionEntry, SessionInstant};
use crate::identity::OsEntropy;
use crate::node::rate_limit::SessionSetupRateLimiter;
use crate::node::reject::SessionReject;
use crate::node::stats::SessionStats;
use crate::proto::mmp::MmpSessionState;
use crate::proto::routing::RoutingErrorRateLimiter;
use fips_core::identity::{NodeAddr, NodePrefix};
use fips_core::node::rate_limit::Msg1Class;
use fips_core::proto::fsp::rekey::FspProfile;
use fips_core::proto::rekey::{EpochTag, Framed, NodeKeys};
use fips_core::time::Instant;
use secp256k1::XOnlyPublicKey;
use std::collections::HashMap;
use std::time::Duration;

/// Divisor giving the share of the session table that unauthenticated
/// half-open entries may hold, as `max_sessions / DIVISOR`.
///
/// Two means a reconnect storm, where every peer that had a session
/// initiates at once after a restart or a healed partition, still fits in
/// half the table; a tighter share bites four times sooner and is felt by
/// a hub before it is felt by an attacker. Half-open entries end with their
/// last candidate, 40 s after its setup, while established ones survive
/// `idle_timeout_secs`, so they turn over faster than the share suggests.
/// Lowering the divisor raises the share, which lets a handshake flood
/// crowd out peers that complete; raising it refuses legitimate initiators
/// sooner in a storm.
const HALF_OPEN_SHARE_DIVISOR: usize = 2;

/// Why a received setup was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Refused {
    /// There are as many sessions as there may be.
    TableFull,
    /// Setups that nobody has proven hold all of the table they may.
    HalfOpenFull {
        /// How many they hold.
        half_open: usize,
        /// How many they may.
        share: usize,
    },
    /// Its link peer has sent all the setups of this class that it may for
    /// now.
    RateLimited(Msg1Class),
}

/// Whether a routing signal about a destination is answered with a warmup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Warmup {
    /// It is.
    Due,
    /// No session is established to send one on.
    NoSession,
    /// One was asked for too short a time ago.
    Paced,
}

/// What is done about a transit that has no coordinates for a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) struct Wanted {
    /// Whether they are sent at once.
    pub warmup: Warmup,
    /// Whether the destination is looked up.
    pub lookup: bool,
}

/// What the session to a destination is, for a datagram to be sent there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Toward {
    /// An established session, with the path MTU its MMP has learned, if it
    /// runs MMP.
    Established {
        /// The session's current path MTU.
        path_mtu: Option<u16>,
    },
    /// A session still being set up.
    Opening {
        /// Whether this node initiated it.
        initiating: bool,
    },
    /// No session.
    Absent,
}

/// What a session that ended leaves for whoever ended it.
#[must_use = "a session ended, and what it measured is logged"]
pub(in crate::node) struct Gone {
    /// What it measured, if it was established.
    pub mmp: Option<MmpSessionState>,
}

/// The sessions, with what bounds how many there are, how many setups a link
/// peer may send and how often a routing signal is answered.
pub(in crate::node) struct Sessions {
    /// Each keyed by the remote node's address.
    table: HashMap<NodeAddr, SessionEntry>,
    /// The setups each link peer may still send.
    setups: SessionSetupRateLimiter,
    /// When a routing signal about each destination was last answered with a
    /// warmup. One budget for a CoordsRequired and a PathBroken, which ask for
    /// the same.
    replies: RoutingErrorRateLimiter<SessionInstant>,
    /// The buffer the rekey machines open frames into, kept across frames so
    /// an open reuses its allocation. Its contents mean nothing between calls.
    open_buf: Vec<u8>,
    /// What the sessions count.
    stats: SessionStats,
}

impl Sessions {
    /// No session, setups admitted by `setups`, and the warmups that routing
    /// signals ask for sent `reply_interval_ms` apart for one destination.
    pub(in crate::node) fn new(setups: SessionSetupRateLimiter, reply_interval_ms: u64) -> Self {
        Self {
            table: HashMap::new(),
            setups,
            replies: RoutingErrorRateLimiter::with_interval_ms(reply_interval_ms),
            open_buf: Vec::new(),
            stats: SessionStats::default(),
        }
    }

    // === What there is ===

    /// Every session, in no order.
    pub(in crate::node) fn iter(&self) -> impl Iterator<Item = (&NodeAddr, &SessionEntry)> {
        self.table.iter()
    }

    /// How many there are, in whatever state.
    pub(in crate::node) fn len(&self) -> usize {
        self.table.len()
    }

    /// Whether there is none.
    pub(in crate::node) fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// Whether there is one to `dest`, in whatever state.
    pub(in crate::node) fn contains_key(&self, dest: &NodeAddr) -> bool {
        self.table.contains_key(dest)
    }

    /// The one to `dest`, to be read.
    pub(in crate::node) fn get(&self, dest: &NodeAddr) -> Option<&SessionEntry> {
        self.table.get(dest)
    }

    /// The destination of each, for a caller that asks something of the node
    /// between one and the next.
    pub(in crate::node) fn dests(&self) -> Vec<NodeAddr> {
        self.table.keys().copied().collect()
    }

    /// What the one to `dest` is, for a datagram to be sent there.
    pub(in crate::node) fn toward(&self, dest: &NodeAddr) -> Toward {
        match self.table.get(dest) {
            Some(entry) if entry.is_established() => Toward::Established {
                path_mtu: entry.mmp().map(|mmp| mmp.path_mtu.current_mtu()),
            },
            Some(entry) => Toward::Opening {
                initiating: entry.is_initiating(),
            },
            None => Toward::Absent,
        }
    }

    /// The path MTU the one to `dest` has learned.
    pub(in crate::node) fn path_mtu(&self, dest: &NodeAddr) -> Option<u16> {
        let mmp = self.table.get(dest)?.mmp()?;
        Some(mmp.path_mtu.current_mtu())
    }

    /// What they have counted.
    pub(in crate::node) fn stats(&self) -> &SessionStats {
        &self.stats
    }

    // === Whose they are ===

    /// The key `dest` has proven to its session.
    pub(in crate::node) fn peer_key(&self, dest: &NodeAddr) -> Option<XOnlyPublicKey> {
        self.table.get(dest)?.peer_key()
    }

    /// The key of `dest` as far as its session knows it, see
    /// [`SessionEntry::key`].
    pub(in crate::node) fn key(&self, dest: &NodeAddr) -> Option<XOnlyPublicKey> {
        self.table.get(dest)?.key()
    }

    /// The node whose address has `prefix` and the key it has proven to its
    /// session, if there is one that is past its handshake.
    pub(in crate::node) fn proven(
        &self,
        prefix: &NodePrefix,
    ) -> Option<(NodeAddr, XOnlyPublicKey)> {
        let mut named = self
            .table
            .iter()
            .filter(|(addr, _)| addr.prefix() == *prefix);
        named.find_map(|(addr, entry)| entry.peer_key().map(|key| (*addr, key)))
    }

    /// Each destination whose key its session knows, with [`Self::key`].
    pub(in crate::node) fn known(&self) -> impl Iterator<Item = (NodeAddr, XOnlyPublicKey)> {
        let entries = self.table.iter();
        entries.filter_map(|(addr, entry)| entry.key().map(|key| (*addr, key)))
    }

    // === Who may open one ===

    /// Whether this node may open a session to `dest` when there may be `max`
    /// in all, or any number if that is 0. A refusal is counted as a full
    /// table.
    ///
    /// This is the whole check for a session this node opens itself: the
    /// half-open share bounds what strangers' setups may take, so using it up
    /// must not stop this node from reaching a new destination. One that
    /// exists is always admitted, since it cannot grow the table.
    #[must_use]
    pub(in crate::node) fn admit(&mut self, dest: &NodeAddr, max: usize) -> bool {
        let room = max == 0 || self.table.contains_key(dest) || self.table.len() < max;
        if !room {
            self.stats.record_reject(SessionReject::TableFull);
        }
        room
    }

    /// Whether the setup that names `src`, has the Noise msg1 `msg1` and came
    /// over the link to `link_peer` at `now` may go to a session's machine,
    /// when there may be `max` sessions in all, or any number if that is 0.
    /// `charged_at` is the time the limiter goes by. A refusal is counted by
    /// its reason. A setup refused here costs no ack and no responder
    /// handshake.
    ///
    /// The order is the point of it:
    ///
    /// 1. The table and the half-open share, for a setup that would open an
    ///    entry. A full table costs the link peer no token. The question is
    ///    whether the setup would grow the table, not whether it is a
    ///    stranger's: refusing one for an entry still being set up would break
    ///    a handshake in flight and the resend of its ack. It is refused and
    ///    nothing is evicted, since a msg1 is unauthenticated here, and
    ///    evicting would hand a stranger a way to end a session.
    /// 2. The limiter, before anything is spent on the setup, a stored ack
    ///    sent again included: that is what bounds the acks a link peer can
    ///    have this node send. It is keyed by the link peer, since the sender
    ///    chooses `src`. A setup that names an established peer cannot grow
    ///    the table and has a budget of its own, so that a flood of strangers
    ///    over a shared link cannot stop that peer's rekey.
    /// 3. The half-open share again, for a setup that joins an entry still
    ///    being set up as one more candidate, which only the entry's machine
    ///    can say. A copy of a held setup, one the machine would refuse and
    ///    one that replaces an evicted candidate take no place.
    pub(in crate::node) fn admit_setup(
        &mut self,
        src: &NodeAddr,
        link_peer: &NodeAddr,
        msg1: &[u8],
        max: usize,
        now: SessionInstant,
        charged_at: SessionInstant,
    ) -> Result<(), Refused> {
        if !self.table.contains_key(src) {
            if !self.admit(src, max) {
                return Err(Refused::TableFull);
            }
            self.admit_candidate(max)?;
        }
        let entry = self.table.get(src);
        let class = if entry.is_some_and(SessionEntry::is_established) {
            Msg1Class::EstablishedLink
        } else {
            Msg1Class::Stranger
        };
        if !self.setups.try_admit(link_peer, class, charged_at) {
            self.stats.record_reject(SessionReject::SetupRateLimited);
            return Err(Refused::RateLimited(class));
        }
        let joins =
            |entry: &SessionEntry| !entry.is_established() && entry.grows(now, msg1, *link_peer);
        if entry.is_some_and(joins) {
            self.admit_candidate(max)?;
        }
        Ok(())
    }

    /// Whether one more candidate fits the half-open share of a table of
    /// `max`. Candidates of sessions still being set up count one by one,
    /// whether they open an entry or join one, so the share bounds their
    /// memory.
    ///
    /// They are unauthenticated and expire 40 s after their setup, so they are
    /// the cheap half of the table to fill. Holding them to a share keeps room
    /// for peers that complete.
    fn admit_candidate(&mut self, max: usize) -> Result<(), Refused> {
        // At least one, or a table capped at one would admit no inbound
        // session at all rather than one.
        let share = (max / HALF_OPEN_SHARE_DIVISOR).max(1);
        // An entry holds at most `MAX_CANDIDATES`, so below that many times the
        // share in entries the count cannot reach it.
        if max == 0 || self.table.len() * MAX_CANDIDATES < share {
            return Ok(());
        }
        let half_open = self.table.values().map(SessionEntry::half_open_count).sum();
        if half_open < share {
            return Ok(());
        }
        self.stats.record_reject(SessionReject::HalfOpenFull);
        Err(Refused::HalfOpenFull { half_open, share })
    }

    // === What a routing signal asks for ===

    /// Whether a routing signal about `dest`, which the caller believes, is
    /// answered with a warmup at `now`. An answer spends the interval for
    /// `dest` also when there is no session to send it on.
    pub(in crate::node) fn warmup_due(&mut self, dest: &NodeAddr, now: SessionInstant) -> Warmup {
        if !self.replies.should_send(dest, now) {
            return Warmup::Paced;
        }
        match self.toward(dest) {
            Toward::Established { .. } => Warmup::Due,
            Toward::Opening { .. } | Toward::Absent => Warmup::NoSession,
        }
    }

    /// What is done at `now` about a transit that has no coordinates for
    /// `dest`. It is looked up only if its key is known (`key_known`), since
    /// the proof in the answer cannot be verified without.
    pub(in crate::node) fn coords_wanted(
        &mut self,
        dest: &NodeAddr,
        key_known: bool,
        now: SessionInstant,
    ) -> Wanted {
        Wanted {
            warmup: self.warmup_due(dest, now),
            lookup: key_known,
        }
    }

    // === Their frames ===

    /// Have the session to `src` open `frame` where it lies, see
    /// [`SessionEntry::step_frame`]. `None` if there is no session.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::node) fn open_frame(
        &mut self,
        src: &NodeAddr,
        frame: &mut [u8],
        body: usize,
        counter: u64,
        k: bool,
        now: SessionInstant,
        local: &NodeKeys,
    ) -> Option<Framed<FspProfile<OsEntropy>>> {
        // The entry is stepped where it is in the table: it is large, and
        // moving it out and back would copy it twice.
        let entry = self.table.get_mut(src)?;
        Some(entry.step_frame(frame, body, counter, k, now, local, &mut self.open_buf))
    }

    // === What happened outside them ===

    /// The next hop to `dest` carries frames of up to `mtu`: the session's own
    /// estimate of its path is no larger from now on. It rises again only on
    /// its destination's notifications.
    pub(in crate::node) fn routed(&mut self, dest: &NodeAddr, mtu: u16) {
        if let Some(mmp) = self.table.get_mut(dest).and_then(SessionEntry::mmp_mut) {
            mmp.path_mtu.seed_source_mtu(mtu);
        }
    }

    /// The path to `dest` is gone, see [`SessionEntry::path_gone`].
    pub(in crate::node) fn path_gone(&mut self, dest: &NodeAddr) {
        if let Some(entry) = self.table.get_mut(dest) {
            entry.path_gone();
        }
    }

    /// The message sealed on `counter` under the epoch `tag` of the session to
    /// `dest` never left, so that the peer's report of it is no loss. Nothing
    /// is noted for an epoch the session no longer measures.
    pub(in crate::node) fn unsent(&mut self, dest: &NodeAddr, tag: EpochTag, counter: u64) {
        let entry = self.table.get_mut(dest);
        if let Some(mmp) = entry.and_then(|entry| entry.epoch_mmp(tag)) {
            mmp.metrics.record_unsent(counter);
        }
    }

    /// Have the next `packets` data packets to `dest` carry the coordinates
    /// again. Says whether there is an established session to carry them.
    pub(in crate::node) fn rewarm(&mut self, dest: &NodeAddr, packets: u8) -> bool {
        let entry = self.table.get_mut(dest);
        let Some(entry) = entry.filter(|entry| entry.is_established()) else {
            return false;
        };
        entry.set_coords_warmup_remaining(packets);
        true
    }

    // === Their end ===

    /// The established ones with no application data for longer than
    /// `timeout` at `now`. One whose first handshake is open is not idle: its
    /// rekey machine ends it.
    pub(in crate::node) fn idle(&self, now: SessionInstant, timeout: Duration) -> Vec<NodeAddr> {
        let idle = |entry: &SessionEntry| {
            entry.is_established() && now.saturating_duration_since(entry.last_activity()) > timeout
        };
        let entries = self.table.iter().filter(|(_, entry)| idle(entry));
        entries.map(|(addr, _)| *addr).collect()
    }

    /// End the one to `dest`, if there is one.
    pub(in crate::node) fn end(&mut self, dest: &NodeAddr) -> Option<Gone> {
        let entry = self.table.remove(dest)?;
        Some(Gone { mmp: entry.mmp })
    }
}

/// What the session handlers still do to an entry in place.
impl Sessions {
    /// The one to `dest`, to be changed.
    pub(in crate::node) fn get_mut(&mut self, dest: &NodeAddr) -> Option<&mut SessionEntry> {
        self.table.get_mut(dest)
    }

    /// Hold `entry` as the session to `dest`, in place of one there was.
    pub(in crate::node) fn insert(&mut self, dest: NodeAddr, entry: SessionEntry) {
        self.table.insert(dest, entry);
    }

    /// The counts, for a handler that counts what it decides.
    pub(in crate::node) fn stats_mut(&mut self) -> &mut SessionStats {
        &mut self.stats
    }

    /// Take the one to `dest` out as if it had never been.
    pub(in crate::node) fn remove(&mut self, dest: &NodeAddr) -> Option<SessionEntry> {
        self.table.remove(dest)
    }
}

/// The map's own ways in, for a test that plants or reads what no event gives.
#[cfg(test)]
impl Sessions {
    /// Every session.
    pub(in crate::node) fn values(&self) -> impl Iterator<Item = &SessionEntry> {
        self.table.values()
    }

    /// How many destinations a routing signal was answered for of late.
    pub(in crate::node) fn replies(&self) -> usize {
        self.replies.len()
    }

    /// Every session, to be changed.
    pub(in crate::node) fn values_mut(&mut self) -> impl Iterator<Item = &mut SessionEntry> {
        self.table.values_mut()
    }
}

#[cfg(test)]
impl std::ops::Index<&NodeAddr> for Sessions {
    type Output = SessionEntry;

    fn index(&self, dest: &NodeAddr) -> &SessionEntry {
        &self.table[dest]
    }
}

#[cfg(test)]
mod tests;
