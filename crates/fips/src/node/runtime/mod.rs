//! What the node runs on, held apart from what it knows: the channels its
//! receive loop reads, its crypto workers, the IPv6 adapter's handles and
//! link, the Nostr and mDNS rendezvous, the task that watches the host's
//! network, the seams an embedder arms, the peer access list, the snapshots the
//! control socket's queries answer from, and the transports.
//!
//! [`Runtime`] is `Node`'s `runtime` field and is made of parts.
//! `Runtime`'s own fields are visible in the node, so a method can hold one
//! part while it changes another or a field of `Node`; each part keeps its
//! fields private and is used through its methods.
//!
//! No part decides anything or logs. A part keeps what it is given and
//! hands it back, and the code that starts, stops and serves the node says in
//! which order and logs what came of it, so a log line keeps the module it
//! has always named. The access list is not such a part: it is
//! `PeerAclReloader` in `../acl.rs`, held here as it is.

mod adapter;
mod adopted;
mod features;
mod inlets;
mod pools;
mod published;
mod seams;
mod transports;
mod watch;

use std::sync::Arc;

use tokio::sync::mpsc;

use crate::ipv6tun::lifecycle::Handles;
use crate::node::acl::PeerAclReloader;
use crate::node::unsent::UnsentQueue;
use features::Features;
use inlets::Inlets;
use pools::Pools;
use published::Published;
use seams::Seams;
use watch::Watch;

pub(in crate::node) use adapter::{Adapter, Fitted};
pub(in crate::node) use adopted::MismatchEvidence;
#[cfg(test)]
pub(in crate::node) use transports::TransportDropState;
pub(in crate::node) use transports::Transports;

/// A receiver the receive loop reads, and the sender that keeps it open if
/// nothing else does.
///
/// Whoever reads the receiver holds the sender for as long: with the last
/// sender gone `recv` returns `None` at once, every time. The arms of the
/// loop's `biased` select that take whatever `recv` returns would then run
/// for ever, and no arm after them would.
type Kept<T> = (mpsc::Receiver<T>, Option<mpsc::Sender<T>>);

/// `rx`, or, where the node holds no such receiver, one of a channel made by
/// `open` that nothing sends on, with its sender.
fn or_idle<R, S>(rx: Option<R>, open: impl FnOnce() -> (S, R)) -> (R, Option<S>) {
    match rx {
        Some(rx) => (rx, None),
        None => {
            let (tx, rx) = open();
            (rx, Some(tx))
        }
    }
}

/// The parts of the node that are plumbing and not protocol state.
///
/// A node dropped without a stop drops these in the order they are declared:
/// the seams an embedder armed first; the Nostr and mDNS rendezvous; the
/// workers and the adapter with the receivers of what they send; the
/// transports; and the channels of packets, exits and presence after them. So
/// the transports are dropped after the node lets go of the channel of the UDP
/// seam and those of the adapter. That does not say when their ports are free:
/// a socket its receive task still holds is released later, when the async
/// runtime drops that task. An embedder that waits for either channel to close
/// may find the port free or still bound, and can rely on neither.
///
/// The node's handle of the BLE seam's slot goes with the seams. An embedder
/// that drives a radio holds the slot and the radio itself, so this drop ends
/// neither. One that kept neither has its radio dropped with the last handle of
/// the slot, the node's or a BLE transport's.
///
/// After a start that completed, dropping the rendezvous ends nothing while
/// either runs: the task the start spawned to report their exits holds both
/// too. Where both have ended on their own and that task with them, the drop is
/// the last one, and the Nostr relay client then tells its connections to
/// close, which they do later, on tasks of their own.
///
/// A start refused or cancelled partway has spawned no such task, so these
/// handles are the last even while both run. The Nostr task runs on with a
/// relay client of its own, so no relay connection closes here, and the mDNS
/// task ends later, when it next has a change to hand on and nothing to take
/// it.
///
/// The access list and the published snapshots are plain data. Nothing outside
/// the node can see the first go, and whoever reads a snapshot holds its cell.
///
/// No drop here waits for a transport or logs a line of the node's own, and no
/// transport's drop reads anything here. A thread or a task that ends because
/// its channel closed does so later, on its own.
pub(in crate::node) struct Runtime {
    /// What an embedder, or a test, armed on the node before its start.
    // It has no field, and so no use, in a build with neither seam.
    #[cfg_attr(not(any(unix, test)), allow(dead_code))]
    pub(in crate::node) seams: Seams,
    /// The Nostr and mDNS rendezvous.
    pub(in crate::node) features: Features,
    /// The crypto workers and what they send back to the receive loop.
    pub(in crate::node) pools: Pools,
    /// The IPv6 adapter's handles and the node's side of the link to it.
    pub(in crate::node) adapter: Adapter,
    /// The node's transports, with the allocator of their ids, the record of
    /// those adopted from a NAT traversal, their last drop samples and the UDP
    /// sockets a teardown waits on.
    pub(in crate::node) transports: Transports,
    /// The channels the receive loop takes its work from.
    pub(in crate::node) inlets: Inlets,
    /// The detector of a change in the host's network attachment.
    pub(in crate::node) watch: Watch,
    /// Link and session counters used for frames that never left the node,
    /// waiting to reach the MMP state measuring their epoch. The encrypt
    /// workers hold clones; see `../unsent.rs`.
    pub(in crate::node) unsent: Arc<UnsentQueue>,
    /// Reloadable peer ACL state from standard allow/deny files.
    pub(in crate::node) acl: PeerAclReloader,
    /// The snapshots the tick publishes for readers off the receive loop.
    pub(in crate::node) published: Published,
}

impl Runtime {
    /// The runtime of a node that has not started, over the IPv6 adapter's
    /// handles `ipv6tun` and the access list `acl`.
    pub(in crate::node) fn new(ipv6tun: Handles, acl: PeerAclReloader) -> Self {
        Self {
            seams: Seams::default(),
            features: Features::default(),
            pools: Pools::default(),
            adapter: Adapter::new(ipv6tun),
            transports: Transports::new(),
            inlets: Inlets::default(),
            watch: Watch::default(),
            unsent: Arc::default(),
            acl,
            published: Published::new(),
        }
    }
}
