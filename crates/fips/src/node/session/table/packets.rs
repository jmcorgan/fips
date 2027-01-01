//! The application's packets, each way: which keys one goes out under, what a
//! frame that came in reads as, and what is counted of either.
//!
//! Every packet comes through here, so these are calls and nothing goes through
//! the node's work queue, which one packet in thousands needs: the one that has
//! a session move to new keys, say. What that asks for is returned.

use super::Sessions;
use super::send::payload;
use crate::node::reject::SessionReject;
#[cfg(unix)]
use crate::node::session::ReservedFrame;
use crate::node::session::effect::{Frame, SessionEffect};
use crate::node::session::host::millis;
use crate::node::session::{SealFailure, SessionInstant, proven_key};
use crate::proto::fsp::SessionMessageType;
use crate::proto::fsp::wire::{FSP_FLAG_CP, FSP_FLAG_K, FspEncryptedHeader};
use crate::proto::stp::TreeCoordinate;
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::{EpochTag, Framed, NodeKeys, Output, PeerKey, Reason};
use std::ops::Range;

/// What is counted of a data message that was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) struct Booked {
    /// What it was sealed as.
    pub(in crate::node) frame: Frame,
    /// The bytes of the application's it carried.
    pub(in crate::node) bytes: usize,
    /// The size of its frame on the first link.
    pub(in crate::node) wire: usize,
    /// When it was sent.
    pub(in crate::node) now: SessionInstant,
}

/// Why a frame is not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Unreadable {
    /// There is no session with its sender.
    NoSession,
    /// The session is not established. This node's side may still wait for the
    /// msg3, and without that nothing can be read.
    NotUp,
}

/// What a frame came to in its session's machine.
pub(in crate::node) struct Opened {
    /// The frame, with what was read in place of what was sealed.
    pub(in crate::node) frame: Vec<u8>,
    /// Where in it the plaintext is, and the epoch it was sealed under. `None`
    /// for a frame that no key the session holds reads.
    pub(in crate::node) delivered: Option<(Range<usize>, EpochTag)>,
    /// Why that is, if it is for the frame's own sake.
    pub(in crate::node) refused: Option<Reason>,
    /// What the machine asks for, which comes before the delivery.
    pub(in crate::node) effects: Vec<SessionEffect>,
}

/// What is measured of a frame that was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) struct Arrival {
    /// The counter it was sealed on.
    pub(in crate::node) counter: u64,
    /// The timestamp in its inner header.
    pub(in crate::node) timestamp: u32,
    /// The size of its plaintext, inner header included.
    pub(in crate::node) len: usize,
    /// Whether a link on the way marked it as congested.
    pub(in crate::node) ce: bool,
    /// Its spin bit.
    pub(in crate::node) spin: bool,
    /// The path MTU its datagram came by.
    pub(in crate::node) path_mtu: u16,
    /// When it came.
    pub(in crate::node) now: SessionInstant,
}

impl Sessions {
    // === Out ===

    /// Whether the next data message to `dest` is to carry the coordinates of
    /// both ends, if it may be sent at all.
    pub(in crate::node) fn outgoing(&self, dest: &NodeAddr) -> Result<bool, SealFailure> {
        let entry = self.table.get(dest).ok_or(SealFailure::NoSession)?;
        if !entry.is_established() {
            return Err(SealFailure::NotEstablished);
        }
        Ok(entry.coords_warmup_remaining() > 0)
    }

    /// One of the data messages to `dest` that carry the coordinates is spent,
    /// on one that carries them or on a warmup sent ahead of it, whether that
    /// left or not.
    pub(in crate::node) fn spend_warmup(&mut self, dest: &NodeAddr) {
        if let Some(entry) = self.table.get_mut(dest) {
            entry.set_coords_warmup_remaining(entry.coords_warmup_remaining() - 1);
        }
    }

    /// Take a counter at `now` for a data message to `dest` with `body`, whose
    /// ports come first, for a worker to seal with a copy of the key. `coords`
    /// says that the coordinates go with it, and `mtu` is what its next hop
    /// carries. `None` if the keys hand out no copy.
    #[cfg(unix)]
    pub(in crate::node) fn reserve(
        &mut self,
        dest: &NodeAddr,
        coords: bool,
        body: &[u8],
        mtu: u16,
        now: SessionInstant,
        keys: &NodeKeys,
    ) -> Result<Option<ReservedFrame>, SealFailure> {
        let entry = self.table.get_mut(dest).ok_or(SealFailure::NoSession)?;
        if let Some(mmp) = entry.mmp_mut() {
            mmp.path_mtu.seed_source_mtu(mtu);
        }
        let of = SessionMessageType::DataPacket.to_byte();
        let reserved = entry.reserve_send(now, coords_flag(coords), of, body);
        if matches!(reserved, Ok(Some(_))) {
            entry.data_sent(now, keys);
        }
        reserved
    }

    /// The data message to `dest` with `body`, whose ports come first, sealed
    /// at `now` as its datagram carries it, with the coordinates of both ends
    /// if it is to carry those.
    pub(in crate::node) fn seal_data(
        &mut self,
        dest: &NodeAddr,
        coords: Option<&(TreeCoordinate, TreeCoordinate)>,
        body: &[u8],
        now: SessionInstant,
        keys: &NodeKeys,
    ) -> Result<(Vec<u8>, Frame), SealFailure> {
        let entry = self.table.get_mut(dest).ok_or(SealFailure::NoSession)?;
        let of = SessionMessageType::DataPacket.to_byte();
        let sealed = entry.seal_frame(now, coords_flag(coords.is_some()), of, body)?;
        entry.data_sent(now, keys);
        let coords = coords.map(|(ours, theirs)| (ours, theirs));
        let payload = payload(&sealed.header, coords, &sealed.ciphertext);
        Ok((payload, sealed.counted()))
    }

    /// Count a data message that was sent to `dest`. Only these, and those that
    /// come in ([`Self::took_data`]), are use of a session, which its idle
    /// timer goes by.
    pub(in crate::node) fn sent_data(&mut self, dest: &NodeAddr, booked: Booked) {
        let Some(entry) = self.table.get_mut(dest) else {
            return;
        };
        entry.record_sent(booked.bytes);
        entry.left(Some(&booked.frame), booked.wire);
        entry.touch(booked.now);
    }

    // === In ===

    /// Have the session with `src` read `sealed`, a message as its datagram
    /// carries it, at `now`. Its header is `header`, and what was sealed starts
    /// at `body`. One with no session to read it is counted, and not copied.
    ///
    /// The machine tries every key it holds on the frame as it came, runs the
    /// row of the epoch that authenticates it, and writes the plaintext into
    /// the frame's own place. A frame under the pending epoch is the cutover,
    /// one under the current epoch is the peer heard there, and one under the
    /// previous epoch counts for nothing but itself. The K-bit only says which
    /// epoch to try first. In steady state the plaintext is all that comes of
    /// it.
    pub(in crate::node) fn open_frame(
        &mut self,
        src: &NodeAddr,
        header: &FspEncryptedHeader,
        sealed: &[u8],
        body: usize,
        now: SessionInstant,
        keys: &NodeKeys,
    ) -> Result<Opened, Unreadable> {
        // The entry is stepped where it is in the table: it is large, and
        // moving it out and back would copy it twice.
        let Some(entry) = self.table.get_mut(src) else {
            self.stats.record_reject(SessionReject::UnknownSession);
            return Err(Unreadable::NoSession);
        };
        if !entry.is_established() {
            self.stats.record_reject(SessionReject::BadState);
            return Err(Unreadable::NotUp);
        }
        let k = header.flags & FSP_FLAG_K != 0;
        let mut frame = sealed.to_vec();
        let scratch = &mut self.open_buf;
        let framed = entry.step_frame(&mut frame, body, header.counter, k, now, keys, scratch);
        let mut opened = Opened {
            frame,
            delivered: None,
            refused: None,
            effects: Vec::new(),
        };
        match framed {
            Framed::Delivered { range, tag } => opened.delivered = Some((range, tag)),
            Framed::Outputs(out) => {
                for output in &out {
                    match output {
                        Output::Deliver { range, tag, .. } => {
                            opened.delivered = Some((range.clone(), *tag));
                        }
                        Output::Reject(why @ (Reason::FrameUnauthenticated | Reason::Replay)) => {
                            opened.refused = Some(*why);
                        }
                        _ => {}
                    }
                }
                opened.effects = self.outputs(*src, out, false, None);
            }
        }
        Ok(opened)
    }

    /// Measure a frame of `src` that was read under the epoch `tag`. If it
    /// carries `data`, that has a sender: the key that its session has proven.
    ///
    /// The MMP measures one epoch. A frame the peer sealed under the one that a
    /// cutover retired has that epoch's counter and timestamp, by which every
    /// later frame of the new one would seem out of order. The path MTU is of
    /// the path, so each frame shows it, a report too.
    pub(in crate::node) fn arrived(
        &mut self,
        src: &NodeAddr,
        tag: EpochTag,
        arrival: Arrival,
        data: bool,
    ) -> Option<PeerKey> {
        let entry = self.table.get_mut(src)?;
        if let Some(mmp) = entry.epoch_mmp(tag) {
            let now_ms = millis(arrival.now);
            let Arrival {
                counter,
                timestamp,
                len,
                ce,
                spin,
                ..
            } = arrival;
            mmp.receiver
                .record_recv(counter, timestamp, len, ce, now_ms);
            // The spin state goes on so that this node sends the right bit
            // back. The round trip it gives is not used: it includes how long
            // the peer took to have something to send.
            let _ = mmp.spin_bit.rx_observe(spin, counter, now_ms);
        }
        if let Some(mmp) = entry.mmp_mut() {
            mmp.path_mtu.observe_incoming_mtu(arrival.path_mtu);
        }
        if data {
            proven_key(entry.identity())
        } else {
            None
        }
    }

    /// Count a data message of `src` that was handed on, of `bytes` with its
    /// ports, at `now`.
    pub(in crate::node) fn took_data(&mut self, src: &NodeAddr, bytes: usize, now: SessionInstant) {
        if let Some(entry) = self.table.get_mut(src) {
            entry.record_recv(bytes);
            entry.touch(now);
        }
    }
}

/// The header flag of a data message, which `carries` the coordinates or not.
/// What else is in the flags is the epoch's.
fn coords_flag(carries: bool) -> u8 {
    if carries { FSP_FLAG_CP } else { 0 }
}
