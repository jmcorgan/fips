//! Opening a session from this end, now or once a lookup has found the route.

use super::hold::Restamp;
use crate::node::session::SessionEntry;
use crate::node::{Node, NodeError};
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::Output;
use secp256k1::PublicKey;

impl Node {
    /// Open an end-to-end session with `dest_addr`, whose static key is
    /// `dest_pubkey`.
    ///
    /// The session's machine starts this node's first attempt at once: a
    /// Noise XK msg1 in a SessionSetup, routed toward the destination and
    /// resent on the machine's ladder. A session the peer's setups opened
    /// gets this node's attempt beside its candidates, so a setup that
    /// arrived first, forged or genuine, never holds this node's own
    /// handshake back. Nothing is done for a session already established or
    /// with this node's attempt in flight. With no route to the destination,
    /// or when the first setup of a new session fails to send, nothing is
    /// kept and the caller is told, so it can ask discovery for a route; a
    /// later send the transport refuses is loss, which the machine's resends
    /// recover.
    pub(in crate::node) async fn initiate_session(
        &mut self,
        dest_addr: NodeAddr,
        dest_pubkey: PublicKey,
    ) -> Result<(), NodeError> {
        if let Some(existing) = self.sessions.get(&dest_addr)
            && (existing.is_established() || existing.is_initiating())
        {
            return Ok(());
        }
        if self.find_next_hop(&dest_addr).is_none() {
            return Err(NodeError::SendFailed {
                node_addr: dest_addr,
                reason: "no route to destination".into(),
            });
        }

        // Register destination identity for TUN → session routing
        self.register_identity(dest_addr, dest_pubkey);

        let now = Self::session_now();
        let local = self.session_node_keys();
        if let Some(entry) = self.sessions.get_mut(&dest_addr) {
            let out = entry.open(&dest_pubkey, now, &local);
            self.run_session_outputs(&dest_addr, out, true).await;
        } else {
            let (entry, out) = SessionEntry::opened(
                dest_addr,
                &dest_pubkey,
                self.session_params(),
                &local,
                *self.node_addr(),
                now,
            );
            self.sessions.insert(dest_addr, entry);
            // A session is kept only if its first setup left: one that never
            // did is not opened, as when no route is known, so the caller
            // can ask discovery and a retransmit tries again.
            for output in out {
                if let Output::Send { msg, kind, .. } = output {
                    if let Some(entry) = self.sessions.get_mut(&dest_addr) {
                        entry.note_setup_sent();
                    }
                    if let Err(e) = self.send_rekey_message(&dest_addr, msg, kind, None).await {
                        self.sessions.remove(&dest_addr);
                        return Err(e);
                    }
                } else {
                    self.run_session_outputs(&dest_addr, vec![output], true)
                        .await;
                }
            }
        }
        debug!(dest = %self.peer_display_name(&dest_addr), "Session initiation started");
        Ok(())
    }

    /// Start this node's own attempt toward `dest_addr` beside the
    /// candidates a session the peer's setups opened holds, keeping them for
    /// a late msg3.
    ///
    /// With no route to the destination the initiation fails, and discovery
    /// is asked for one, as when no entry exists: otherwise every packet
    /// would retry the initiation and nothing would look for a route until
    /// the entry was reaped. The packets stay held behind the entry, whose
    /// establishment or reap settles them.
    pub(in crate::node) async fn initiate_behind_candidates(
        &mut self,
        dest_addr: NodeAddr,
        dest_pubkey: PublicKey,
    ) {
        debug!(
            dest = %self.peer_display_name(&dest_addr),
            "Session holds only the peer's setups, initiating our own beside them"
        );
        if let Err(e) = self.initiate_session(dest_addr, dest_pubkey).await {
            debug!(dest = %self.peer_display_name(&dest_addr), error = %e, "Failed to initiate a session beside the peer's setups, trying discovery");
            self.maybe_initiate_lookup(&dest_addr).await;
        }
    }

    /// Retry session initiation after discovery provided coordinates.
    ///
    /// Called when a LookupResponse arrives and we have pending TUN packets
    /// or native datagrams for the discovered target. The coord_cache now
    /// has coords, so `find_next_hop()` should succeed and the SessionSetup
    /// can be sent.
    pub(in crate::node) async fn retry_session_after_discovery(&mut self, dest_addr: NodeAddr) {
        // Look up the destination's public key from the identity cache
        let prefix = dest_addr.prefix();
        // The lookup has ended, so where the retry below starts no session
        // and finds no session entry, nothing is working on the held TUN
        // packets: they are answered now rather than left for the tick.
        let dest_pubkey = match self.lookup_by_fips_prefix(&prefix) {
            Some((_, pk)) => pk,
            None => {
                // A session entry can exist without a cached identity.
                let released = self.release_orphans(&dest_addr);
                debug!(
                    dest = %self.peer_display_name(&dest_addr),
                    released,
                    reason = "no-identity",
                    "Discovery complete but no identity for session retry"
                );
                return;
            }
        };

        // An established session whose send failed holds its datagrams
        // behind this lookup: send them now the route is back. The lookup
        // has ended, so what still cannot be sent is answered.
        if self
            .sessions
            .get(&dest_addr)
            .is_some_and(|existing| existing.is_established())
        {
            if let Some(unsent) = self.send_held(&dest_addr).await {
                self.pending_tun_since.remove(&dest_addr);
                debug!(
                    dest = %self.peer_display_name(&dest_addr),
                    released = unsent.len(),
                    reason = "send-failed-after-lookup",
                    "Held TUN packets still unsent after discovery, answering no route"
                );
                self.refuse(unsent.no_route());
            }
            return;
        }

        // Skip if this node is already initiating a session; its
        // establishment or timeout settles the held packets. The peer's
        // setups alone do not count, as in `initiate_session`.
        if self
            .sessions
            .get(&dest_addr)
            .is_some_and(|existing| existing.is_initiating())
        {
            return;
        }

        if !self.admit_new_session(&dest_addr) {
            let released = self.release_held_tun(&dest_addr);
            debug!(
                dest = %self.peer_display_name(&dest_addr),
                released,
                reason = "admission-refused",
                "Session retry after discovery not admitted"
            );
            return;
        }

        match self.initiate_session(dest_addr, dest_pubkey).await {
            Ok(()) => {
                self.restamp_held(&dest_addr, Restamp::SessionStarted);
                debug!(dest = %self.peer_display_name(&dest_addr), "Session initiated after discovery");
            }
            Err(e) => {
                // A responder handshake survives a failed initiation.
                let released = self.release_orphans(&dest_addr);
                debug!(
                    dest = %self.peer_display_name(&dest_addr),
                    error = %e,
                    released,
                    reason = "initiate-failed",
                    "Session retry after discovery failed"
                );
            }
        }
    }
}
