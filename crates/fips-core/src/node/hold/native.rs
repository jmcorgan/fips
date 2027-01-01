//! The native datagrams held for a destination while its session opens: how
//! many, what a flush sends of them, and when they are given up.
//!
//! They have a queue of their own because each carries its ports, which the
//! IPv6 adapter's datagrams do not.
//!
//! A flush sends one datagram at a time. The caller answers each send with its
//! [`Verdict`] ([`NativeHold::sent`]) and is then given the next, judged by the
//! limit as it is by then: a send can lower it. What is left stays here
//! meanwhile. The first datagram that is refused ends the flush, and what is
//! behind it is dropped, whatever the refusal changed.
//!
//! This type only decides, and counts what was sent and what was too long.

use alloc::collections::btree_map::Entry;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use super::HoldLimits;
use crate::identity::NodeAddr;
use crate::utils::counts::Counts;
use crate::utils::verdict::Verdict;

/// One datagram held, with the ports of its flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldNative {
    /// The port of this node's application.
    pub local: u16,
    /// The destination's port.
    pub remote: u16,
    /// The payload, without any port header: the send adds that.
    pub payload: Vec<u8>,
}

/// What the hold asks the node to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeEffect {
    /// Send `datagram` on the session to `dest`, and say what came of it.
    Send {
        /// The destination.
        dest: NodeAddr,
        /// The datagram.
        datagram: HeldNative,
    },
    /// Log a line.
    Note(NativeNote),
}

impl NativeEffect {
    /// What a send's verdict is read by, or `None` for an effect that has no
    /// answer.
    pub fn sent(&self) -> Option<NativeSent> {
        match self {
            Self::Send { dest, datagram } => Some(NativeSent {
                dest: *dest,
                bytes: datagram.payload.len(),
            }),
            Self::Note(_) => None,
        }
    }
}

/// A line about native datagrams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeNote {
    /// A datagram was over the limit to its destination and is dropped.
    TooLong {
        /// The destination.
        dest: NodeAddr,
        /// The datagram's length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// What was held for destinations that nothing is working to reach was
    /// dropped.
    Abandoned {
        /// How many destinations.
        destinations: usize,
        /// How many datagrams.
        datagrams: usize,
    },
}

/// The datagram that a send was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeSent {
    /// The destination.
    pub dest: NodeAddr,
    /// The payload's length.
    pub bytes: usize,
}

/// What the hold counts, in the family of the native API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeCount {
    /// A datagram of this many bytes was sent.
    Sent(usize),
    /// A datagram was over the limit to its destination.
    TooLong,
}

/// The native datagrams held for each destination.
#[derive(Default)]
pub struct NativeHold {
    /// Oldest first, and never empty.
    queues: BTreeMap<NodeAddr, VecDeque<HeldNative>>,
}

impl NativeHold {
    /// Nothing held.
    pub fn new() -> Self {
        Self::default()
    }

    /// Hold `datagram` for `dest`. When the destination has all that may be
    /// held for one, the oldest goes; when it is new and as many destinations
    /// as may be have datagrams held, `datagram` is dropped.
    pub fn hold(&mut self, dest: NodeAddr, datagram: HeldNative, limits: HoldLimits) {
        if limits.admit(&self.queues, &dest) {
            limits.push(self.queues.entry(dest).or_default(), datagram);
        }
    }

    /// The note about a datagram of `len` bytes to `dest` that is over `limit`,
    /// for the caller to drop it, or `None` if it may be sent.
    #[must_use]
    pub fn too_long(
        dest: &NodeAddr,
        len: usize,
        limit: u16,
        counts: &impl Counts<NativeCount>,
    ) -> Option<NativeNote> {
        let (dest, max) = (*dest, usize::from(limit));
        if len <= max {
            return None;
        }
        counts.count(NativeCount::TooLong);
        Some(NativeNote::TooLong { dest, len, max })
    }

    /// Send the first datagram held for `dest`, whose session is up, that
    /// `limit` lets through, and drop those before it.
    #[must_use]
    pub fn flush(
        &mut self,
        dest: &NodeAddr,
        limit: u16,
        counts: &impl Counts<NativeCount>,
    ) -> Vec<NativeEffect> {
        let mut effects = Vec::new();
        while let Some(datagram) = self.pop(dest) {
            match Self::too_long(dest, datagram.payload.len(), limit, counts) {
                Some(note) => effects.push(NativeEffect::Note(note)),
                None => {
                    let dest = *dest;
                    effects.push(NativeEffect::Send { dest, datagram });
                    break;
                }
            }
        }
        effects
    }

    /// Go on with the flush after the send of `sent` came to `verdict`: with
    /// the next datagram, or not at all if it was refused. `limit` is the one
    /// to the destination now.
    #[must_use]
    pub fn sent(
        &mut self,
        sent: NativeSent,
        verdict: Verdict,
        limit: u16,
        counts: &impl Counts<NativeCount>,
    ) -> Vec<NativeEffect> {
        match verdict {
            Verdict::Accepted => counts.count(NativeCount::Sent(sent.bytes)),
            Verdict::Refused(_) => {
                if !node_fault!(NativeFlushGoesOn) {
                    self.queues.remove(&sent.dest);
                }
            }
        }
        self.flush(&sent.dest, limit, counts)
    }

    /// Drop what is held for a destination nothing of ours is still trying to
    /// reach, as `live` says.
    ///
    /// A held datagram leaves only when its destination's session comes up. Once
    /// the destination has neither a session, in any state, nor a pending
    /// lookup, nothing of ours is still working to bring one up, so the
    /// datagram could be held for as long as the node runs, and would count
    /// against the bound on destinations until every new one was refused. The
    /// cost is that a session which comes up later for another reason, such as
    /// the peer opening one or a later send of ours, no longer finds the
    /// datagram. One predicate rather than a hook per event, because some ways
    /// of reaching that state have no event: a lookup gated by a bloom miss or
    /// by backoff never creates a session or a pending lookup.
    #[must_use]
    pub fn purge(&mut self, live: impl Fn(&NodeAddr) -> bool) -> Option<NativeNote> {
        let before = self.queues.len();
        let mut datagrams = 0;
        self.queues.retain(|dest, queue| {
            let live = live(dest);
            if !live {
                datagrams += queue.len();
            }
            live
        });
        let destinations = before - self.queues.len();
        (destinations > 0).then_some(NativeNote::Abandoned {
            destinations,
            datagrams,
        })
    }

    /// Whether anything is held for `dest`.
    pub fn holds(&self, dest: &NodeAddr) -> bool {
        self.queues.contains_key(dest)
    }

    /// How many datagrams are held for `dest`, or `None` for none.
    pub fn count(&self, dest: &NodeAddr) -> Option<usize> {
        self.queues.get(dest).map(VecDeque::len)
    }

    /// How many destinations have datagrams held.
    pub fn len(&self) -> usize {
        self.queues.len()
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }

    /// How many datagrams are held in all.
    pub fn total(&self) -> usize {
        self.queues.values().map(VecDeque::len).sum()
    }

    /// Take the oldest datagram held for `dest`.
    fn pop(&mut self, dest: &NodeAddr) -> Option<HeldNative> {
        let Entry::Occupied(mut queue) = self.queues.entry(*dest) else {
            return None;
        };
        let first = queue.get_mut().pop_front();
        if queue.get().is_empty() {
            queue.remove();
        }
        first
    }
}

/// What a test reads that no event gives it.
#[cfg(any(test, feature = "test-hooks"))]
impl NativeHold {
    /// What is held for each destination.
    pub fn iter(&self) -> impl Iterator<Item = (&NodeAddr, &VecDeque<HeldNative>)> {
        self.queues.iter()
    }
}

#[cfg(test)]
#[path = "tests/native.rs"]
mod tests;
