//! The changes of a held peer's record, each named for what happened.
//!
//! A change that needs the whole record, and mixes what it decides with what
//! the node then does, still takes the peer itself
//! ([`PeerTable::get_mut`]); `../tests/writers.rs` lists those places. What
//! the routing parts keep in the record is in `routing.rs`.
//!
//! Each method does nothing for a peer that is not held, and says so where its
//! caller must know.

use std::time::Instant;

use fips_core::identity::NodeAddr;
use fips_core::noise::NoiseSession;
use fips_core::proto::path::Charge;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use fips_core::proto::path::PathRef;
use fips_core::proto::rekey::{
    Digest, EpochTag, Role, SealRefusal, Sealed, SealedPrompt, SendCopy, Slot,
};
use fips_core::transport::{TransportAddr, TransportId};
use fips_core::utils::index::SessionIndex;

use super::PeerTable;
use crate::node::diag::{HsLine, Withheld};
use crate::node::settle::table::Transition;
use crate::peer::{LinkProfile, PeerInstant};
use crate::proto::fmp::EphemeralDigest;

/// What the link to a peer carried.
impl PeerTable {
    /// A frame of `bytes` bytes went to `peer`, under `counter` of its link
    /// session and the inner timestamp `timestamp_ms`.
    pub(in crate::node) fn frame_sent(
        &mut self,
        peer: &NodeAddr,
        counter: u64,
        timestamp_ms: u32,
        bytes: usize,
    ) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.link_stats_mut().record_sent(bytes);
            if let Some(mmp) = held.mmp_mut() {
                mmp.sender.record_sent(counter, timestamp_ms, bytes);
            }
        }
    }

    /// `counter` of `peer`'s link session `tag` was used for a frame that never
    /// left. Returns the session, for the announces sent under it to be told
    /// too, or `None` when it is not the peer's current one: what was measured
    /// under it is gone.
    pub(in crate::node) fn frame_unsent(
        &mut self,
        peer: &NodeAddr,
        tag: EpochTag,
        counter: u64,
    ) -> Option<&NoiseSession> {
        let held = self.peers.get_mut(peer)?;
        if held.epoch_tag(Slot::Current) != Some(tag) {
            return None;
        }
        if let Some(mmp) = held.mmp_mut() {
            mmp.metrics.record_unsent(counter);
        }
        held.noise_session()
    }

    /// What this node sent `peer` since the last report of it, as the sender
    /// report due at `now_ms`, encoded. Starts the interval the next one
    /// covers.
    pub(in crate::node) fn sender_report(
        &mut self,
        peer: &NodeAddr,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let mmp = self.peers.get_mut(peer)?.mmp_mut()?;
        mmp.sender.build_report(now_ms).map(|sr| sr.encode())
    }

    /// What this node received from `peer`, as the receiver report due at
    /// `now_ms`, encoded. Starts the interval the next one covers.
    pub(in crate::node) fn receiver_report(
        &mut self,
        peer: &NodeAddr,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let mmp = self.peers.get_mut(peer)?.mmp_mut()?;
        mmp.receiver.build_report(now_ms).map(|rr| rr.encode())
    }

    /// The metrics of the link to `peer` were logged at `now_ms`.
    pub(in crate::node) fn metrics_logged(&mut self, peer: &NodeAddr, now_ms: u64) {
        if let Some(mmp) = self.peers.get_mut(peer).and_then(|held| held.mmp_mut()) {
            mmp.mark_logged(now_ms);
        }
    }

    /// A heartbeat to `peer` is tried at `now`, whatever comes of it.
    pub(in crate::node) fn heartbeat_tried(&mut self, peer: &NodeAddr, now: Instant) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.mark_heartbeat_attempt(now);
        }
    }

    /// The heartbeat to `peer` tried at `now` went out.
    pub(in crate::node) fn heartbeat_sent(&mut self, peer: &NodeAddr, now: Instant) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.mark_heartbeat_sent(now);
        }
    }

    /// A frame from `peer` at (`transport`, `addr`) authenticated, which ends
    /// the run of failures on its path there.
    pub(in crate::node) fn frame_authentic(
        &mut self,
        peer: &NodeAddr,
        transport: TransportId,
        addr: &TransportAddr,
    ) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.authentic(transport, addr);
        }
    }

    /// A frame naming our `index`, `peer`'s, did not open, as a `replay` of one
    /// already taken or for another cause. Returns how many replays this link
    /// session has had, 0 for another cause, or `None` when no such peer is
    /// held.
    pub(in crate::node) fn frame_failed(
        &mut self,
        peer: &NodeAddr,
        index: SessionIndex,
        replay: bool,
    ) -> Option<u32> {
        let held = self.peers.get_mut(peer)?;
        held.record_failed(index);
        Some(if replay {
            held.increment_replay_suppressed()
        } else {
            0
        })
    }

    /// Count a frame that did not open at `now` against `peer`'s path at
    /// (`transport`, `addr`), and say what the count comes to.
    pub(in crate::node) fn charge_path(
        &mut self,
        peer: &NodeAddr,
        now: PeerInstant,
        transport: TransportId,
        addr: &TransportAddr,
    ) -> Charge {
        let held = self.peers.get_mut(peer);
        held.map_or(Charge::Nothing, |held| held.charge(now, transport, addr))
    }

    /// An end-to-end session frame from `peer` arrived at `now`: `readable` if
    /// it authenticated, and `own` if it came over the peer's own link.
    pub(in crate::node) fn session_frame(
        &mut self,
        peer: &NodeAddr,
        readable: bool,
        own: bool,
        now: PeerInstant,
    ) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.note_session_frame(readable, own, now);
        }
    }

    /// Count a handshake line of `kind` about `peer`. Returns the count in this
    /// link session, and what earlier ones withheld if it was not yet
    /// reported, or `None` when no such peer is held.
    pub(in crate::node) fn count_line(
        &mut self,
        peer: &NodeAddr,
        kind: HsLine,
    ) -> Option<(u32, Option<Withheld>)> {
        let counts = self.peers.get_mut(peer)?.hs_lines_mut();
        let carried = counts.take_carried();
        Some((counts.count(kind), carried))
    }
}

/// The link session of a peer, and what set it up.
impl PeerTable {
    /// Take a counter of `peer`'s link session at `now`, with the key a frame
    /// under it is sealed with. `None` when no such peer is held.
    #[cfg(unix)]
    pub(in crate::node) fn seal(
        &mut self,
        peer: &NodeAddr,
        now: PeerInstant,
    ) -> Option<Result<Sealed<SendCopy>, SealRefusal>> {
        Some(self.peers.get_mut(peer)?.seal(now))
    }

    /// The prompt due under `peer`'s link session `tag` at `now`, with the
    /// counter and the key it is sealed with. `None` when no such peer is held.
    pub(in crate::node) fn seal_prompt(
        &mut self,
        peer: &NodeAddr,
        now: PeerInstant,
        tag: EpochTag,
    ) -> Option<Result<SealedPrompt<LinkProfile>, SealRefusal>> {
        Some(self.peers.get_mut(peer)?.seal_prompt(now, tag))
    }

    /// `peer`'s link cut over to the session it rekeyed to, as `role`: what is
    /// counted per link session starts again. Returns whether that session was
    /// answered off the link ([`PeerTable::answered_off`]), or `None` when no
    /// such peer is held.
    pub(in crate::node) fn cut_over(&mut self, peer: &NodeAddr, role: Role) -> Option<bool> {
        let held = self.peers.get_mut(peer)?;
        held.after_cutover(role);
        Some(role == Role::Responder && held.take_answered_off())
    }

    /// The rekey answer that armed `peer`'s pending session went out on the
    /// connection its msg1 came on, the link's own having gone.
    pub(in crate::node) fn answered_off(&mut self, peer: &NodeAddr) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.mark_answered_off();
        }
    }

    /// The msg1 of `peer` whose ephemeral digests to `ephemeral` is answered as
    /// a redial, so a copy of it is refused as one.
    pub(in crate::node) fn note_redial(&mut self, peer: &NodeAddr, ephemeral: Digest) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.note_redial(ephemeral);
        }
    }

    /// `peer`'s link was set up by `msg1`, of `ephemeral`, and answered with
    /// `msg2`: a copy of the one is answered with the other, and is no rekey.
    pub(in crate::node) fn note_setup(
        &mut self,
        peer: &NodeAddr,
        msg1: &[u8],
        msg2: Vec<u8>,
        ephemeral: Option<EphemeralDigest>,
    ) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.note_setup(msg1, &msg2);
            held.set_handshake_msg2(msg2);
            held.note_setup_ephemeral(ephemeral);
        }
    }

    /// What `change` resets in `peer`'s record is reset.
    pub(in crate::node) fn settle(&mut self, peer: &NodeAddr, change: &Transition) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.settle(change);
        }
    }
}

/// The connected UDP sockets, each in the slot of the path it sends on.
#[cfg(any(target_os = "linux", target_os = "macos"))]
impl PeerTable {
    /// Put `socket`, and the thread `drain` that reads it, on the active path of
    /// `peer`. Returns false, having closed both, when no such peer is held or
    /// its path has a socket.
    pub(in crate::node) fn seat_udp(
        &mut self,
        peer: &NodeAddr,
        socket: std::sync::Arc<crate::transport::udp::ConnectedPeerSocket>,
        drain: crate::transport::udp::PeerRecvDrain,
    ) -> bool {
        let held = self.peers.get_mut(peer);
        let Some(held) = held.filter(|held| held.connected_udp().is_none()) else {
            // The drain first: it holds the socket too.
            drop(drain);
            drop(socket);
            return false;
        };
        held.set_connected_udp(socket, drain);
        true
    }

    /// Close the socket of `peer`'s active path. Returns whether it had one.
    pub(in crate::node) fn clear_udp(&mut self, peer: &NodeAddr) -> bool {
        let held = self.peers.get_mut(peer);
        let Some(held) = held.filter(|held| held.connected_udp().is_some()) else {
            return false;
        };
        held.clear_connected_udp();
        true
    }

    /// Close the socket of `peer`'s path at `at`, active or not.
    pub(in crate::node) fn clear_path_udp(&mut self, peer: &NodeAddr, at: &PathRef) {
        if let Some(bundle) = self.peers.get_mut(peer).and_then(|held| held.bundle_mut())
            && let Some(path) = bundle.paths().find(at.transport, &at.addr)
            && let Some(slot) = bundle.driver_mut(path)
        {
            slot.clear_connected_udp();
        }
    }

    /// Close every path's socket, of every peer.
    pub(in crate::node) fn release_udp(&mut self) {
        for held in self.peers.values_mut() {
            held.release_sockets();
        }
    }
}
