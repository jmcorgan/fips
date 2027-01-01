//! What the node runs on, held apart from what it knows: its transports.
//!
//! [`Runtime`] is `Node`'s `runtime` field and is made of parts.
//! `Runtime`'s own fields are visible in the node, so a method can hold one
//! part while it changes another or a field of `Node`; each part keeps its
//! fields private and is used through its methods.
//!
//! No part decides anything or logs. A part keeps what it is given and
//! hands it back, and the code that starts, stops and serves the node says in
//! which order and logs what came of it, so a log line keeps the module it
//! has always named.

mod adopted;
mod transports;

pub(in crate::node) use adopted::MismatchEvidence;
#[cfg(test)]
pub(in crate::node) use transports::TransportDropState;
pub(in crate::node) use transports::Transports;

/// The parts of the node that are plumbing and not protocol state.
///
/// A node dropped without a stop drops the transports where `Node` declares
/// this field: after the supervisor's handles, the workers', the rendezvous'
/// and the IPv6 adapter's among them, and before the packet receiver.
pub(in crate::node) struct Runtime {
    /// The node's transports, with the allocator of their ids, the record of
    /// those adopted from a NAT traversal, their last drop samples and the UDP
    /// sockets a teardown waits on.
    pub(in crate::node) transports: Transports,
}

impl Runtime {
    /// The runtime of a node that has not started.
    pub(in crate::node) fn new() -> Self {
        Self {
            transports: Transports::new(),
        }
    }
}
