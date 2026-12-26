//! What the node runs on, held apart from what it knows: the channels its
//! receive loop reads and the task that watches the host's network.
//!
//! [`Runtime`] is `Node`'s `runtime` field and is made of parts. Its own
//! fields are visible in the node, so a method can hold one part while it
//! changes another or a field of `Node`; each part keeps its fields private
//! and is used through its methods.
//!
//! Nothing here decides anything or logs. A part keeps what it is given and
//! hands it back, and the code that starts, stops and serves the node says in
//! which order and logs what came of it, so a log line keeps the module it
//! has always named.

mod inlets;
mod watch;

use inlets::Inlets;
use watch::Watch;

/// The parts of the node that are plumbing and not protocol state.
#[derive(Default)]
pub(in crate::node) struct Runtime {
    /// The channels the receive loop takes its work from.
    pub(in crate::node) inlets: Inlets,
    /// The detector of a change in the host's network attachment.
    pub(in crate::node) watch: Watch,
}
