//! The session table's word on who may open a session, and the line for one it
//! refuses. What the word is, and in which order the bounds are asked, is
//! decided by `Sessions` (`crate::node::session`).

use crate::node::Node;
use crate::node::session::Refused;
use fips_core::identity::NodeAddr;

impl Node {
    /// Whether this node may open a session to `addr`, given the cap on the
    /// table (see [`Sessions::admit`](crate::node::session::Sessions::admit)).
    pub(in crate::node) fn admit_new_session(&mut self, addr: &NodeAddr) -> bool {
        let max_sessions = self.config().node.limits.max_sessions;
        let admitted = self.sessions.admit(addr, max_sessions);
        if !admitted {
            self.log_table_full(addr, max_sessions);
        }
        admitted
    }

    /// Log that the table, which holds `max_sessions`, has no room for a
    /// session with `addr`.
    fn log_table_full(&self, addr: &NodeAddr, max_sessions: usize) {
        debug!(
            src = %self.peer_display_name(addr),
            sessions = self.sessions.len(),
            max_sessions = max_sessions,
            "Session table full, refusing to create a session"
        );
    }

    /// Log that the setup naming `addr`, which came over the link to
    /// `link_peer`, was `refused` by a table that holds `max_sessions`.
    pub(super) fn log_setup_refused(
        &self,
        addr: &NodeAddr,
        link_peer: &NodeAddr,
        max_sessions: usize,
        refused: Refused,
    ) {
        match refused {
            Refused::TableFull => self.log_table_full(addr, max_sessions),
            Refused::HalfOpenFull { half_open, share } => debug!(
                src = %self.peer_display_name(addr),
                half_open = half_open,
                half_open_share = share,
                reason = "half-open-full",
                "Half-open session share exhausted, refusing a candidate"
            ),
            Refused::RateLimited(class) => debug!(
                link_peer = %self.peer_display_name(link_peer),
                src = %self.peer_display_name(addr),
                ?class,
                "SessionSetup rate limited"
            ),
        }
    }
}
