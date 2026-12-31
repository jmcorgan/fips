//! The IK replay record and the answer held for a responder pending.
//!
//! An IK msg1 authenticates the initiator's static key and startup epoch and
//! carries nothing fresh, so a copy taken off the wire still reads as the
//! peer after the cycle it started has ended. The record is how a copy is
//! told from a fresh msg1: it holds the ephemeral of every msg1 this machine
//! answered or refused after authentication, and the ephemeral of the msg1
//! the link was set up from. An ephemeral is held as the digest of its last
//! 32 bytes. A copy can have another header, or the other of the two values
//! the key's first byte may take, and still decrypt; with any other byte of
//! the key changed it does not. So every copy that decrypts matches the
//! record.
//!
//! The record is the final answer: a msg1 in it is a copy. A msg1 put off,
//! refused only because this node cannot yet tell which of its answers the
//! peer read, is in the record too, and a list elsewhere exempts it for a
//! while, so a lapsed or lost exemption falls back to a copy. The restart
//! gates hold the list of msg1s put off at the unheard floor, and say so in
//! the msg1's `Arrival::again`; the machine holds the list of those put off
//! beside an answer to another of the peer's msg1s. Where the link is declared
//! dead, the record itself carries those still waiting to the next link, which
//! lets them wait on until its peering is heard.
//!
//! The record outlives a machine: `close` hands it back in the `Carry`, the
//! shell files its ephemerals under the peer's identity and epoch, and a
//! later machine for the same peer epoch receives them again in its
//! `SetupFacts`. The setup msg1 and its msg2 stay with the link they set
//! up: a later link has its own, and a copy of the earlier one is a msg1
//! answered before, whichever side dialled either link.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use super::{Route, Wire};
use crate::identity::NodeAddr;

/// How many msg1 ephemerals the record keeps, besides the setup msg1's.
pub const RECORD_BOUND: usize = 256;

/// A SHA-256 digest of a message or of the ephemeral it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Digest(pub [u8; 32]);

/// What an IK machine remembers of the msg1s it has seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record<I> {
    /// The whole link-setup msg1, for its byte-identical resends.
    setup: Option<Digest>,
    /// The link-setup msg1's ephemeral, kept outside the bound.
    origin: Option<Digest>,
    /// The msg2 the link was set up with, answered again for a resend of
    /// the setup msg1 while the link is young.
    answer: Option<Wire>,
    /// Ephemerals of the msg1s answered or refused since, oldest first.
    seen: VecDeque<Digest>,
    /// Those of `seen` still put off when the last link was declared dead, and
    /// when each first was: the peer had shown no answer it read, so this
    /// link judges them again, once each, while its peering is unheard.
    waiting: Vec<(Digest, I)>,
}

impl<I> Default for Record<I> {
    fn default() -> Self {
        Self {
            setup: None,
            origin: None,
            answer: None,
            seen: VecDeque::new(),
            waiting: Vec::new(),
        }
    }
}

impl<I: Copy> Record<I> {
    /// An empty record.
    pub fn new() -> Self {
        Self::default()
    }

    /// The record of a link set up from the msg1 with digest `msg1` and
    /// ephemeral digest `ephemeral`, answered with `msg2` when this node
    /// was its responder.
    pub fn setup(msg1: Digest, ephemeral: Digest, msg2: Option<Wire>) -> Self {
        Self {
            setup: Some(msg1),
            origin: Some(ephemeral),
            answer: msg2,
            seen: VecDeque::new(),
            waiting: Vec::new(),
        }
    }

    /// Add the ephemerals of an older record of the same peer epoch, kept
    /// by the node across a re-peering, ahead of this record's own, with the
    /// msg1s it left waiting.
    pub fn absorb(&mut self, older: Record<I>) {
        let mut seen = older.seen;
        if let Some(origin) = older.origin {
            seen.push_back(origin);
        }
        self.waiting.extend(older.waiting);
        seen.extend(self.seen.drain(..));
        while seen.len() > RECORD_BOUND {
            seen.pop_front();
        }
        self.seen = seen;
    }

    /// Remember the ephemeral of a msg1 answered or refused, dropping the
    /// oldest at the bound.
    pub(crate) fn push(&mut self, ephemeral: Digest) {
        if self.seen.len() == RECORD_BOUND && !fault!(RecordUnbounded) {
            self.seen.pop_front();
        }
        self.seen.push_back(ephemeral);
    }

    /// Whether a msg1 with this ephemeral was seen before.
    pub(crate) fn holds(&self, ephemeral: &Digest) -> bool {
        self.origin.as_ref() == Some(ephemeral) || self.seen.contains(ephemeral)
    }

    /// Leave `waiting` to the next link, in place of what the last one left.
    pub(super) fn leave(&mut self, waiting: Vec<(Digest, I)>) {
        if node_fault!(DeadForgetsPutOff) {
            self.seen.retain(|s| waiting.iter().all(|(e, _)| e != s));
        }
        self.waiting = waiting;
    }

    /// When a msg1 the last link left waiting was first put off.
    pub(super) fn left(&self, ephemeral: &Digest) -> Option<I> {
        let mut waiting = self.waiting.iter();
        waiting.find(|(e, _)| e == ephemeral).map(|(_, at)| *at)
    }

    /// This link has judged a msg1 the last one left waiting.
    pub(super) fn judged(&mut self, ephemeral: &Digest) {
        self.waiting.retain(|(e, _)| e != ephemeral);
    }

    /// Whether `msg1` is byte for byte the link-setup msg1.
    pub(crate) fn is_setup(&self, msg1: &Digest) -> bool {
        self.setup.as_ref() == Some(msg1)
    }

    /// The setup msg2 to answer a resend of the setup msg1 with.
    pub(crate) fn setup_answer(&self) -> Option<&Wire> {
        self.answer.as_ref()
    }

    /// The number of ephemerals held, the setup msg1's included.
    pub fn len(&self) -> usize {
        self.seen.len() + usize::from(self.origin.is_some())
    }

    /// Whether the record holds nothing.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The node's store of the records of closed links, each filed under the
/// peer's address and the startup epoch it held, so a later link with the
/// same peer at the same epoch starts with what the closed one had seen.
///
/// An entry is consulted only for its own epoch, and a peer's change of
/// epoch drops nothing: the bound alone ends an entry, the least recently
/// filed going first. An entry evicted before its peer is linked again
/// leaves that peering's msg1s unrecognised by the next link.
#[derive(Clone, Debug, Default)]
pub struct RecordStore<I> {
    /// How many records the store keeps.
    bound: usize,
    /// The records filed, least recently filed first.
    entries: VecDeque<(NodeAddr, [u8; 8], Record<I>)>,
}

impl<I: Copy> RecordStore<I> {
    /// An empty store keeping at most `bound` records.
    pub fn new(bound: usize) -> Self {
        Self {
            bound,
            entries: VecDeque::new(),
        }
    }

    /// File the ephemerals of `record`, closed with the link to `peer` at
    /// its startup `epoch`, replacing any record filed under both, and
    /// dropping the least recently filed record past the bound. The setup
    /// msg1 and the msg2 that answered it are not filed, and a record with
    /// no ephemeral is not filed at all.
    pub fn file(&mut self, peer: NodeAddr, epoch: [u8; 8], record: Record<I>) {
        let mut kept = Record::new();
        kept.absorb(record);
        if kept.is_empty() {
            return;
        }
        self.entries.retain(|(p, e, _)| (p, e) != (&peer, &epoch));
        self.entries.push_back((peer, epoch, kept));
        while self.entries.len() > self.bound {
            self.entries.pop_front();
        }
    }

    /// Take the record filed under `peer` at `epoch`, or an empty one.
    pub fn take(&mut self, peer: &NodeAddr, epoch: [u8; 8]) -> Record<I> {
        self.entries
            .iter()
            .position(|(p, e, _)| p == peer && *e == epoch)
            .and_then(|i| self.entries.remove(i))
            .map(|(_, _, record)| record)
            .unwrap_or_default()
    }

    /// The number of records filed.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the store holds no record.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The answer a responder pending holds: the msg1 that armed it, whole and
/// by ephemeral, the msg2 sent back, which a byte-identical resend of that
/// msg1 draws again, and the route that msg2 took, which the resend takes
/// too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeldAnswer {
    pub(crate) msg1: Digest,
    pub(crate) ephemeral: Digest,
    pub(crate) msg2: Wire,
    /// The route of the first answer. [`Route::Arrival`] names a path by
    /// the msg1 being answered, so a resend on it goes where the copy
    /// arrived; that is where the first answer went while the initiator
    /// resends on one path.
    pub(crate) route: Route,
}

#[cfg(test)]
#[path = "tests/record.rs"]
mod tests;
