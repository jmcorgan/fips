//! Counters this node used for frames that never left it.
//!
//! A frame's link counter, and a session message's session counter, are
//! reserved before the frame is sent, and neither can be used again: each is
//! an AEAD nonce. When the send then fails, or an encrypt worker gives up on
//! the frame, the peer sees the counter as a gap. MMP would read that gap as
//! path loss, so each such counter is recorded in the MMP state measuring the
//! epoch it belongs to, which takes it out of the next report's span.
//!
//! A failure on the rx loop is recorded at once. An encrypt worker runs off
//! the loop, so it pushes what it gave up on to an [`UnsentQueue`] the node
//! drains before it judges a ReceiverReport. Each record names its epoch by
//! tag, so one that arrives after a cutover is dropped rather than counted
//! against the next epoch's counters.

use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::EpochTag;
use std::sync::{Arc, Mutex, PoisonError};

/// The most records an [`UnsentQueue`] holds between drains. A record past
/// it is dropped, and its counter then reads as loss.
const QUEUE_CAP: usize = 4096;

/// One counter used for a frame that never left this node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unsent {
    /// A link counter toward the peer `peer`, of its epoch `tag`.
    Link {
        peer: NodeAddr,
        tag: EpochTag,
        counter: u64,
    },
    /// A session counter toward the destination `dest`, of its epoch `tag`.
    Session {
        dest: NodeAddr,
        tag: EpochTag,
        counter: u64,
    },
}

/// Records the encrypt workers push for the node to read.
#[derive(Debug, Default)]
pub(crate) struct UnsentQueue(Mutex<Vec<Unsent>>);

impl UnsentQueue {
    /// Add `unsent`, unless the queue is full.
    pub(crate) fn push(&self, unsent: Unsent) {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if held.len() < QUEUE_CAP {
            held.push(unsent);
        }
    }

    /// Take every record pushed since the last take.
    pub(crate) fn take(&self) -> Vec<Unsent> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// What an encrypt worker records when it gives up on one frame: the frame's
/// link counter and, for a frame carrying a session message, that message's
/// session counter. Only Unix runs encrypt workers, so elsewhere nothing
/// makes one.
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct UnsentNote {
    queue: Arc<UnsentQueue>,
    link: Unsent,
    session: Option<Unsent>,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl UnsentNote {
    /// A note that records `link`, and `session` when given, on `queue`.
    pub(crate) fn new(queue: Arc<UnsentQueue>, link: Unsent, session: Option<Unsent>) -> Self {
        Self {
            queue,
            link,
            session,
        }
    }

    /// Record the frame as never sent.
    pub(crate) fn record(self) {
        self.queue.push(self.link);
        if let Some(session) = self.session {
            self.queue.push(session);
        }
    }
}
