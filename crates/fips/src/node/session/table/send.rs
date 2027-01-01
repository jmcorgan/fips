//! What a session sends of its own accord: each message, made as its turn
//! comes, and what is counted once it is sent.

use super::Sessions;
use crate::node::session::effect::{
    Ask, Frame, Message, Sent, SessionEffect, SessionNote, SessionStep, SessionView, Unmade,
    WarmupFor, What,
};
use crate::node::session::{SealFailure, SealedFrame, SessionEntry, SessionInstant};
use crate::proto::fsp::SessionMessageType;
use crate::proto::fsp::wire::{FSP_FLAG_CP, FSP_HEADER_SIZE};
use crate::proto::stp::{TreeCoordinate, coords_wire_size, encode_coords};
use fips_core::identity::NodeAddr;
use fips_core::utils::verdict::Verdict;

impl Sessions {
    /// Make the message that `ask` asks for, at `now`.
    pub(in crate::node) fn build(
        &mut self,
        ask: Ask,
        now: SessionInstant,
        view: &impl SessionView,
    ) -> Result<Message, Unmade> {
        match ask {
            Ask::Report { dest, kind, now_ms } => {
                let report = self.report(&dest, kind, now_ms, now);
                let (of, frame) = report.ok_or(Unmade::Nothing(None))?;
                message(dest, What::Report(of), frame, None)
            }
            Ask::Warmup { dest, why } => {
                // The two places are all that a warmup says, and this node's
                // cannot stand in for the destination's.
                let Some(place) = view.cached(&dest) else {
                    let line = SessionNote::PlaceUnknown(dest);
                    return Err(Unmade::Nothing(Some(line)));
                };
                let of = SessionMessageType::CoordsWarmup.to_byte();
                let frame = match self.table.get_mut(&dest) {
                    Some(entry) => entry.seal_frame(now, FSP_FLAG_CP, of, &[]),
                    None => Err(SealFailure::NoSession),
                };
                let coords = Some((view.coords(), &place));
                message(dest, What::Warmup(why), frame, coords)
            }
        }
    }

    /// Take what became of a send. What a session sends of its own accord does
    /// not count as use of it: only application data moves the idle timer.
    #[must_use]
    pub(super) fn sent(&mut self, sent: Sent, verdict: Verdict) -> Vec<SessionEffect> {
        if verdict == Verdict::Accepted
            && let Some(frame) = sent.frame
            && let Some(mmp) = self
                .table
                .get_mut(&sent.dest)
                .and_then(SessionEntry::mmp_mut)
        {
            mmp.sender
                .record_sent(frame.counter, frame.timestamp, frame.len);
        }
        match sent.what {
            What::Report(of) => self.report_sent(sent.dest, of, verdict),
            What::Warmup(WarmupFor::Data)
                if node_fault!(FailedWarmupUnspent) && verdict != Verdict::Accepted =>
            {
                if let Some(entry) = self.table.get_mut(&sent.dest) {
                    entry.set_coords_warmup_remaining(entry.coords_warmup_remaining() + 1);
                }
                Vec::new()
            }
            What::Warmup(_) => Vec::new(),
        }
    }

    /// Go on with `step`, which the queue has reached.
    #[must_use]
    pub(super) fn step(&mut self, step: SessionStep) -> Vec<SessionEffect> {
        match step {
            SessionStep::Settle => self.settle_reports(),
            SessionStep::Refill {
                dest,
                packets,
                signal,
            } => self.refill(dest, packets, signal),
        }
    }
}

/// The message `what` to `dest`, sealed as `frame`, with the places of this
/// node and of `dest` in the clear if it carries them.
fn message(
    dest: NodeAddr,
    what: What,
    frame: Result<SealedFrame, SealFailure>,
    coords: Option<(&TreeCoordinate, &TreeCoordinate)>,
) -> Result<Message, Unmade> {
    let mut sent = Sent {
        dest,
        what,
        frame: None,
    };
    let frame = match frame {
        Ok(frame) => frame,
        Err(why) => return Err(Unmade::Unsealed(sent, why)),
    };
    let size = |(ours, theirs)| coords_wire_size(ours) + coords_wire_size(theirs);
    let size = coords.map_or(0, size);
    let mut payload = Vec::with_capacity(FSP_HEADER_SIZE + size + frame.ciphertext.len());
    payload.extend_from_slice(&frame.header);
    if let Some((ours, theirs)) = coords {
        encode_coords(ours, &mut payload);
        encode_coords(theirs, &mut payload);
    }
    payload.extend_from_slice(&frame.ciphertext);
    sent.frame = Some(Frame {
        tag: frame.tag,
        counter: frame.counter,
        timestamp: frame.timestamp,
        len: frame.ciphertext.len(),
    });
    Ok(Message { payload, sent })
}
