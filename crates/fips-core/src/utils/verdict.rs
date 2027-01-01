//! What a part that only decides is told of a send it asked for.

use alloc::boxed::Box;
use alloc::string::ToString;
use core::fmt;

/// Whether a send was taken, as the code that made it says before anything
/// else happens.
///
/// A send that was accepted can still be lost later, without a word: on the
/// way, or before it left this node, as when an encrypt worker does not take the
/// job and the send in its place fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// It was taken.
    Accepted,
    /// It failed, for this reason.
    Refused(Cause),
}

/// Why a send was refused, in the words of the code that made it.
///
/// It is for a line, or for whoever asked for the send: nothing is decided by
/// what it says. A line that is logged of every refused send of a kind is
/// logged by the host as it carries the send out, and needs none of this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cause(Box<str>);

impl Cause {
    /// What `error` says.
    pub fn new(error: impl fmt::Display) -> Self {
        Self(error.to_string().into())
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
