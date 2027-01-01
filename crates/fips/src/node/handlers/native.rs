//! Serve the native API registry from inside the `rx_loop`.
//!
//! The registry lives in `Node`, so every client request arrives here and is
//! answered on the `oneshot` it carried. Nothing else touches the registry,
//! which is why the receive path takes no lock.
//!
//! The work itself is in [`crate::native::link`], as a free function over the
//! registry, so the logic the daemon runs is the same logic a test drives
//! without building a node. A datagram that a client sends goes out on its
//! destination's session here, and the core's `NativeHold`
//! (`fips_core::node::hold::native`) has those that wait for one: it decides
//! what a flush sends, one datagram at a time through the work queue, by what
//! became of the one before.

use crate::native::link::{self, NativeMessage, Outcome, Served};
use crate::native::registry::FlowKey;
use crate::node::Node;
use crate::node::effects::{Answer, NodeEffect};
use crate::node::session::Toward;
use crate::node::work::run;
use fips_core::identity::NodeAddr;
use fips_core::node::hold::native::{HeldNative, NativeEffect, NativeHold, NativeNote, NativeSent};
use fips_core::utils::verdict::{Cause, Verdict};
use secp256k1::XOnlyPublicKey;
use tracing::debug;

impl Node {
    /// Answer one native API request, and count what it did.
    ///
    /// The counting is here rather than in [`link::serve`] because the core
    /// decides and the shell observes. `serve` reports its outcome and knows
    /// nothing about counters.
    pub(in crate::node) fn handle_native(&mut self, message: NativeMessage) {
        let max = self.native_max_payload();
        let served = link::serve(&mut self.native, message, Self::route_now(), max);
        let native = &self.metrics.native;
        match served {
            Served::Opened => native.flows_opened.inc(),
            Served::Accepted => native.flows_accepted.inc(),
            Served::Discarded(reason) => native.record_drop(reason),
            Served::Released(closed) => native.flows_closed.add(closed as u64),
            Served::Delivered(outcome, bytes) => self.count_native_delivery(outcome, bytes),
            Served::Untracked => {}
        }
    }

    /// Count one dispatched inbound datagram.
    ///
    /// Shared by the wire path and the debug arrival command, which run the same
    /// dispatch, so a counter cannot disagree between them.
    fn count_native_delivery(&self, outcome: Outcome, bytes: usize) {
        let native = &self.metrics.native;
        match outcome {
            Outcome::Delivered | Outcome::Announced(_) | Outcome::Held(_) => {
                native.record_received(bytes);
            }
            Outcome::Dropped(reason) => native.record_drop(reason),
        }
    }

    /// Deliver one inbound datagram to whatever owns its destination port.
    ///
    /// `pubkey` is the peer's address, read from the session entry that
    /// authenticated it. It is captured here, at the one call site the wire
    /// has, rather than resolved when a report is rendered: the node address
    /// the wire carries is a truncated hash and does not invert.
    pub(in crate::node) fn native_deliver(
        &mut self,
        peer: fips_core::identity::NodeAddr,
        pubkey: XOnlyPublicKey,
        src: u16,
        dst: u16,
        data: Vec<u8>,
    ) -> Outcome {
        let bytes = data.len();
        let outcome = link::deliver(
            &mut self.native,
            peer,
            pubkey,
            src,
            dst,
            data,
            Self::route_now(),
        );
        self.count_native_delivery(outcome, bytes);
        outcome
    }

    /// The largest payload a native flow may send, in bytes.
    ///
    /// Wire size is `FIPS_OVERHEAD` plus the four-byte port header plus the
    /// payload, so the payload is whatever is left of the transport MTU. This
    /// is 40 bytes more than the same application data gets through the IPv6
    /// shim, which spends them on a header the application never sees.
    pub(in crate::node) fn native_max_payload(&self) -> u16 {
        crate::node::path_mtu::payload_limit(self.transport_mtu())
    }

    /// Send one datagram a native API client wrote to its descriptor.
    ///
    /// Mirrors `handle_tun_outbound` with three differences: the destination
    /// comes from the flow rather than from a parsed IPv6 header; where the TUN
    /// path would answer with ICMPv6, nothing is reported to the client (an
    /// oversize datagram is counted in `drop_oversize` and dropped, one for a
    /// new destination that session admission refuses is counted in
    /// `drop_not_admitted` and dropped, a send or session-initiation failure is
    /// logged at debug, and a datagram beyond the pending-queue bounds is
    /// dropped); and the flow's own ports are used instead of the shim's.
    ///
    /// Oversize is judged by [`Self::dest_limit`], as the TUN path judges
    /// it: the node's own limit, or the session's path MTU once it has
    /// learned a narrower one, so a datagram the path cannot carry is dropped
    /// here rather than at a transit on every send.
    pub(in crate::node) async fn handle_native_outbound(
        &mut self,
        key: FlowKey,
        peer: XOnlyPublicKey,
        payload: Vec<u8>,
    ) {
        if self.refuse_oversize(&key.peer, payload.len()) {
            return;
        }

        match self.sessions.toward(&key.peer) {
            Toward::Established { .. } => {
                let bytes = payload.len();
                if let Err(error) = self
                    .send_session_data(&key.peer, key.local, key.remote, &payload)
                    .await
                {
                    debug!(
                        peer = %self.peer_display_name(&key.peer),
                        error = %error,
                        "Failed to send a native datagram"
                    );
                    self.relookup_lost_route(&key.peer).await;
                } else {
                    self.metrics.native.record_sent(bytes);
                }
                return;
            }
            // As on the TUN path: a session holding only the peer's setups
            // makes this node start its own attempt beside them at once.
            Toward::Opening { initiating } => {
                if !initiating {
                    let pubkey = peer.public_key(secp256k1::Parity::Even);
                    self.cache_flow_key(&key.peer, pubkey);
                    self.initiate_behind_candidates(key.peer, pubkey).await;
                }
                self.queue_native(key, payload);
                return;
            }
            Toward::Absent => {}
        }

        // No session. Start one and hold the datagram; if there is no route,
        // ask discovery for one and hold it anyway, exactly as the TUN path
        // does.
        //
        // Every flow carries its peer's address, whether the client named it or
        // the session authenticated it, so there is no cache lookup here and no
        // datagram dropped for want of a key. `initiate_session` wants a full
        // key, and the parity it is lifted with does not matter: an XX
        // initiator puts no responder key into the handshake, and the session
        // compares the key the responder authenticates by its X coordinate
        // alone, so either parity matches.
        let pubkey = peer.public_key(secp256k1::Parity::Even);

        // A new entry would grow the session table, so it is held to the table
        // cap as the TUN path's is. A refused datagram is dropped rather than
        // held: holding it, or starting a lookup for it, is work on a node
        // already at its limit.
        if !self.admit_new_session(&key.peer) {
            self.metrics.native.drop_not_admitted.inc();
            return;
        }

        self.cache_flow_key(&key.peer, pubkey);

        if let Err(error) = self.initiate_session(key.peer, pubkey).await {
            debug!(
                peer = %self.peer_display_name(&key.peer),
                error = %error,
                "Failed to initiate a session for a native flow, trying discovery"
            );
            self.maybe_initiate_lookup(&key.peer).await;
        }
        self.queue_native(key, payload);
    }

    /// Hold a native datagram until its destination's session establishes.
    ///
    /// Bounded the same way the TUN queue is, and by the same configured
    /// numbers, so one client cannot make the node hold without limit.
    fn queue_native(&mut self, key: FlowKey, payload: Vec<u8>) {
        let held = HeldNative {
            local: key.local,
            remote: key.remote,
            payload,
        };
        self.native_hold.hold(key.peer, held, self.hold_limits());
    }

    /// Whether a native datagram of `len` bytes to `dest` is over
    /// [`Self::dest_limit`]: it is then counted in `drop_oversize` and logged,
    /// for the caller to drop.
    fn refuse_oversize(&self, dest: &NodeAddr, len: usize) -> bool {
        let limit = self.dest_limit(dest);
        let note = NativeHold::too_long(dest, len, limit, &*self.metrics);
        note.inspect(|note| self.log_native(*note)).is_some()
    }

    /// Send the native datagrams held for a destination whose session is up, as
    /// the hold decides ([`NativeHold::flush`]).
    ///
    /// Called beside `flush_pending_packets` at every site that flushes the TUN
    /// queue. A separate queue means a separate flush, and forgetting one would
    /// leave datagrams held until the session went away.
    pub(in crate::node) async fn flush_pending_native(&mut self, dest: &NodeAddr) {
        // Every frame a session receives comes here, most with nothing held.
        if !self.native_hold.holds(dest) {
            return;
        }
        let limit = self.dest_limit(dest);
        let effects = self.native_hold.flush(dest, limit, &*self.metrics);
        run(self, effects.into_iter().map(NodeEffect::Native).collect()).await;
    }

    /// Carry out one effect of the native hold.
    pub(in crate::node) async fn carry_native(&mut self, effect: NativeEffect) -> Answer {
        let (dest, held) = match effect {
            NativeEffect::Send { dest, datagram } => (dest, datagram),
            NativeEffect::Note(note) => {
                self.log_native(note);
                return Answer::Done;
            }
        };
        let sent = self
            .send_session_data(&dest, held.local, held.remote, &held.payload)
            .await;
        let Err(error) = sent else {
            return Answer::Sent(Verdict::Accepted);
        };
        debug!(
            peer = %self.peer_display_name(&dest),
            error = %error,
            "Failed to send a queued native datagram"
        );
        Answer::Sent(Verdict::Refused(Cause::new(error)))
    }

    /// Have the native hold go on with its flush by what became of `sent`, and
    /// the limit as it is now.
    pub(in crate::node) fn native_sent(
        &mut self,
        sent: NativeSent,
        verdict: Verdict,
    ) -> Vec<NodeEffect> {
        let limit = self.dest_limit(&sent.dest);
        let effects = self.native_hold.sent(sent, verdict, limit, &*self.metrics);
        effects.into_iter().map(NodeEffect::Native).collect()
    }

    /// Name what `note` is about and log its line.
    fn log_native(&self, note: NativeNote) {
        match note {
            NativeNote::TooLong { dest, len, max } => debug!(
                peer = %self.peer_display_name(&dest),
                len,
                max,
                "Native API datagram exceeds the payload limit to its destination, dropping"
            ),
            NativeNote::Abandoned {
                destinations,
                datagrams,
            } => debug!(
                destinations,
                datagrams,
                "Released native datagrams held for destinations with no session or lookup"
            ),
        }
    }

    /// The native API's maintenance tick work.
    ///
    /// Two jobs. First, discard pending flows a listener's task never wired.
    /// The window that closes is the hop between the rx_loop announcing an
    /// arrival and the listener's task taking it, so a non-zero count is the
    /// daemon failing to complete an arrival rather than a client failing to
    /// answer for one. It should be zero on a healthy node.
    ///
    /// Second, release held datagrams for destinations with no session and
    /// no lookup (see [`Self::purge_native`]). The purge is called from here
    /// rather than beside this call in the tick so that tests driving this
    /// function also cover the tick's wiring, which no unit test can reach
    /// inside the rx_loop.
    pub(in crate::node) fn native_expire(&mut self) {
        let expired = self.native.expire(Self::route_now());
        self.metrics.native.flows_expired.add(expired.len() as u64);
        if !expired.is_empty() {
            debug!(
                count = expired.len(),
                "Native API pending flows expired without an answer"
            );
        }
        self.purge_native();
    }

    /// Release native datagrams held for a destination nothing of ours is
    /// still trying to reach: one with neither a session, in any state, nor a
    /// pending lookup (see [`NativeHold::purge`]).
    fn purge_native(&mut self) {
        let (sessions, lookups) = (&self.sessions, &self.lookups);
        let live = |dest: &NodeAddr| sessions.contains_key(dest) || lookups.is_pending(dest);
        if let Some(note) = self.native_hold.purge(live) {
            self.log_native(note);
        }
    }
}
