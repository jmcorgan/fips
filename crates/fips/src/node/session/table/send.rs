//! What a session sends of its own accord: each message, made as its turn
//! comes, and what is counted once it is sent.

use super::Sessions;
use crate::node::session::effect::{
    Ask, Frame, Message, RekeyNote, Sent, SessionEffect, SessionNote, SessionStep, SessionView,
    Unmade, WarmupFor, What,
};
use crate::node::session::{PromptFrame, SealFailure, SealedFrame, SessionEntry, SessionInstant};
use crate::proto::fsp::wire::{FSP_FLAG_CP, FSP_HEADER_SIZE};
use crate::proto::fsp::{SessionAck, SessionMessageType, SessionMsg3, SessionSetup};
use crate::proto::stp::{TreeCoordinate, coords_wire_size, encode_coords};
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::{EpochTag, MsgKind};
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
                sealed(dest, What::Report(of), frame, None)
            }
            Ask::Handshake {
                dest,
                msg,
                kind,
                opening,
                first,
                answering,
            } => {
                if opening
                    && kind == MsgKind::Setup
                    && let Some(entry) = self.table.get_mut(&dest)
                {
                    entry.note_setup_sent();
                }
                handshake(dest, msg, kind, first, answering, view)
            }
            Ask::Prompt { dest, tag } => self.prompt(dest, tag, now, view),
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
                sealed(dest, What::Warmup(why), frame, coords)
            }
        }
    }

    /// The prompt to `dest` that its machine asked for under the epoch `tag`,
    /// sealed at `now`. It goes by the place of `dest` that is cached, or else
    /// by the one in the peer's own handshake message, or else by the one a
    /// peer announces.
    fn prompt(
        &mut self,
        dest: NodeAddr,
        tag: EpochTag,
        now: SessionInstant,
        view: &impl SessionView,
    ) -> Result<Message, Unmade> {
        let entry = self.table.get_mut(&dest).ok_or(Unmade::Nothing(None))?;
        let note = |note| SessionNote::Rekey(dest, note);
        let PromptFrame {
            counter,
            timestamp,
            header,
            ciphertext,
            route,
            measured,
        } = entry.seal_prompt(now, tag).map_err(|why| {
            let line = note(RekeyNote::PromptUnsealed(format!("{why:?}")));
            Unmade::Nothing(Some(line))
        })?;
        let frame = Frame {
            tag,
            counter,
            timestamp,
            len: ciphertext.len(),
            measured,
        };
        let place = view.cached(&dest).or(route);
        let Some(place) = place.or_else(|| view.announced(&dest)) else {
            let line = note(RekeyNote::PromptUnplaced);
            return Err(Unmade::Lost { dest, frame, line });
        };
        let coords = Some((view.coords(), &place));
        Ok(Message {
            payload: payload(&header, coords, &ciphertext),
            sent: Sent {
                dest,
                what: What::Prompt,
                frame: Some(frame),
            },
        })
    }

    /// Take what became of a send. What a session sends of its own accord does
    /// not count as use of it: only application data moves the idle timer.
    #[must_use]
    pub(super) fn sent(&mut self, sent: Sent, verdict: Verdict) -> Vec<SessionEffect> {
        if verdict == Verdict::Accepted
            && let Some(frame) = sent.frame.filter(|frame| frame.measured)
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
            // A session is kept only if its first setup left. With one that
            // never did it is not opened, as when no route is known, so that
            // whoever wanted it can look for a route and try again.
            What::Handshake { first: true, .. } => {
                if let Verdict::Refused(why) = verdict {
                    if !node_fault!(FailedSetupKeepsSession) {
                        self.table.remove(&sent.dest);
                    }
                    self.unopened = Some(why);
                }
                Vec::new()
            }
            // The machine is not told of a send that is refused.
            What::Warmup(_) | What::Handshake { .. } | What::Prompt => Vec::new(),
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

/// The message of a handshake to `dest` that carries the Noise message `msg`,
/// with the places in the tree as they are now: a setup goes toward that of
/// `dest`, an ack toward `answering`, the one its setup stated, and a msg3
/// carries none.
fn handshake(
    dest: NodeAddr,
    msg: Vec<u8>,
    kind: MsgKind,
    first: bool,
    answering: Option<TreeCoordinate>,
    view: &impl SessionView,
) -> Result<Message, Unmade> {
    let ours = || view.coords().clone();
    let unmade = |note| Unmade::Nothing(Some(SessionNote::Rekey(dest, note)));
    let payload = match kind {
        MsgKind::Msg3 => SessionMsg3::new(msg).encode(),
        MsgKind::Setup => {
            // The wire needs a place for the destination, and every node on the
            // way files it under the destination's address. Routing does not
            // refresh a direct peer's cache entry, so the one a peer announces
            // stands in for it. Only a destination that is neither cached nor
            // such a peer gets ours, and answers with its own.
            let place = view.cached(&dest).or_else(|| view.announced(&dest));
            let setup = SessionSetup::new(ours(), place.unwrap_or_else(ours));
            setup.with_handshake(msg).encode()
        }
        MsgKind::Ack => {
            let place = answering.ok_or_else(|| unmade(RekeyNote::AckOfNothing))?;
            SessionAck::new(ours(), place).with_handshake(msg).encode()
        }
        MsgKind::Msg1 | MsgKind::Msg2 => return Err(unmade(RekeyNote::NotASessions(kind))),
    };
    let sent = Sent {
        dest,
        what: What::Handshake { kind, first },
        frame: None,
    };
    Ok(Message { payload, sent })
}

/// The message `what` to `dest`, sealed as `frame` under the current epoch,
/// which the session measures, with the places of this node and of `dest` in
/// the clear if it carries them.
fn sealed(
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
    sent.frame = Some(Frame {
        tag: frame.tag,
        counter: frame.counter,
        timestamp: frame.timestamp,
        len: frame.ciphertext.len(),
        measured: true,
    });
    let payload = payload(&frame.header, coords, &frame.ciphertext);
    Ok(Message { payload, sent })
}

/// A sealed message as its datagram carries it: the header, the places in the
/// tree if it has them, and what was sealed.
fn payload(
    header: &[u8; FSP_HEADER_SIZE],
    coords: Option<(&TreeCoordinate, &TreeCoordinate)>,
    ciphertext: &[u8],
) -> Vec<u8> {
    let size = |(ours, theirs)| coords_wire_size(ours) + coords_wire_size(theirs);
    let size = coords.map_or(0, size);
    let mut payload = Vec::with_capacity(FSP_HEADER_SIZE + size + ciphertext.len());
    payload.extend_from_slice(header);
    if let Some((ours, theirs)) = coords {
        encode_coords(ours, &mut payload);
        encode_coords(theirs, &mut payload);
    }
    payload.extend_from_slice(ciphertext);
    payload
}
