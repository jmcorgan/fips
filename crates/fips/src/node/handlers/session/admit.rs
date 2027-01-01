//! Whether another session may be opened: the cap on the table and the share
//! of it half-open entries may hold.

use crate::node::Node;
use crate::node::reject::{RejectReason, SessionReject};
use crate::node::session::SessionEntry;
use fips_core::identity::NodeAddr;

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

impl Node {
    /// Whether a session for `addr` may be created, given the table cap.
    ///
    /// This is the whole check for a session this node opens itself: the
    /// half-open share bounds what strangers' setups may take, so using it up
    /// must not stop this node from reaching a new destination. A session a
    /// received setup would open goes through `admit_inbound_session`.
    /// Returns true when an entry already exists, since admitting it cannot
    /// grow the table. Counts its own refusals, apart from those for the
    /// half-open share, so the two reasons are distinguishable without
    /// turning on debug logging.
    pub(in crate::node) fn admit_new_session(&mut self, addr: &NodeAddr) -> bool {
        let max_sessions = self.config().node.limits.max_sessions;
        if max_sessions == 0 || self.sessions.contains_key(addr) {
            return true;
        }

        if self.sessions.len() >= max_sessions {
            debug!(
                src = %self.peer_display_name(addr),
                sessions = self.sessions.len(),
                max_sessions = max_sessions,
                "Session table full, refusing to create a session"
            );
            self.stats_mut()
                .record_reject(RejectReason::Session(SessionReject::TableFull));
            return false;
        }
        true
    }

    /// Whether a received setup naming `addr` may open a session: the table
    /// cap and the half-open share, since the entry opens with one candidate.
    ///
    /// Returns true when an entry already exists; a candidate joining it is
    /// checked against the share by the setup handler.
    pub(super) fn admit_inbound_session(&mut self, addr: &NodeAddr) -> bool {
        self.sessions.contains_key(addr)
            || (self.admit_new_session(addr) && self.admit_half_open_candidate(addr))
    }

    /// Whether one more candidate fits the half-open share of the session
    /// table. Candidates of sessions still being set up count individually,
    /// whether they open an entry or join one, so the share bounds their
    /// memory.
    pub(super) fn admit_half_open_candidate(&mut self, addr: &NodeAddr) -> bool {
        let max_sessions = self.config().node.limits.max_sessions;
        if max_sessions == 0 {
            return true;
        }
        // Half-open candidates are unauthenticated and expire 40 s after
        // their setup, so they are the cheap half of the table to fill.
        // Holding them to a share keeps room for peers that complete. An
        // entry holds at most `MAX_CANDIDATES`, so below that many times the
        // share in entries the scan cannot reach it. At least one, or a table
        // capped at one would admit no inbound session at all rather than
        // one.
        let half_open_share = (max_sessions / HALF_OPEN_SHARE_DIVISOR).max(1);
        if self.sessions.len() * crate::node::session::MAX_CANDIDATES < half_open_share {
            return true;
        }
        let half_open: usize = self
            .sessions
            .values()
            .map(SessionEntry::half_open_count)
            .sum();
        if half_open >= half_open_share {
            debug!(
                src = %self.peer_display_name(addr),
                half_open = half_open,
                half_open_share = half_open_share,
                reason = "half-open-full",
                "Half-open session share exhausted, refusing a candidate"
            );
            self.stats_mut()
                .record_reject(RejectReason::Session(SessionReject::HalfOpenFull));
            return false;
        }
        true
    }
}
