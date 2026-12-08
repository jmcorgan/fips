//! The settlement core's link records, fed from what a peer's machines
//! report through the core's join, beside the node's own link table.
//!
//! The link table opens a record with each link and retires it with the
//! link; a promotion holds it for the peer it installs and gives the join the
//! link, so the new bundle's original path is recorded Live. Every other
//! change to a record is a core input the join gives: [`pathed`] runs what a
//! step of a link's bundle returned through it, [`Node::roamed`] a one-path
//! roam or a bind, which the bundle reports in no output, and [`Node::feed`]
//! steps the core with each input, so the record and the peer held on it
//! follow. The live audit holds the records to each held link's bundle.

use super::super::links::pair;
use crate::identity::OsEntropy;
use crate::node::{AddrKey, Node};
use crate::peer::{LinkProfile, PeerBundle, PeerClock, PeerInstant, UdpSlot};
use crate::proto::settle::input::Input;
use crate::proto::settle::join::{self, Event, Joined, Step, join};
use crate::proto::settle::links::{LinkNo, Proven};
use fips_core::identity::NodeAddr;
use fips_core::proto::path::{Outputs, PathRef};
use fips_core::transport::LinkId;

/// What the core's join says of one step of a link's bundle: each output,
/// and after it the core input it stands for, if any.
pub(in crate::node) type PathSteps = Joined<LinkProfile, UdpSlot, PeerInstant>;

/// What the step of `peer`'s bundle that returned `out` stands for, read from
/// `bundle` after the step: each output, then the core input it stands for on
/// `link`, the core's number for the peer's link, if the table holds one. A
/// path the step released belongs to `released` where it is given, the link
/// a move left, and to `link` otherwise. A step with no bundle or no link to
/// read tells the core nothing. `None` only if the join refused the step,
/// which it never does.
pub(in crate::node) fn pathed(
    peer: NodeAddr,
    out: Outputs<UdpSlot>,
    bundle: Option<&PeerBundle>,
    link: Option<LinkNo>,
    released: Option<LinkNo>,
) -> Option<PathSteps> {
    let read = |p: &PathRef| bundle.map_or(Proven::Probing, |b| join::proven(b, p));
    let link = link.filter(|_| bundle.is_some());
    let event = Event::Paths {
        out,
        read: &read,
        link,
        released,
    };
    let Ok(steps) = join::<LinkProfile, PeerClock, OsEntropy, UdpSlot>(peer, event) else {
        debug_assert!(false, "the join refused a bundle's step");
        return None;
    };
    Some(steps)
}

impl Node {
    /// Step the core with the core input `input`, so its record of the link
    /// it names follows: a path's state, move, switch or release, or the
    /// link turning capable ([`Node::core_pathed`]). Every other input
    /// changes no record, and the node acts on it, if at all, where the join
    /// gave it.
    pub(in crate::node) fn feed(&mut self, input: &Input) {
        match input {
            // The mutation lane's break: a path's state never reaches the
            // record.
            Input::State { .. } if node_fault!(LinksNotFed) => {}
            // The mutation lane's break: the peer turning capable never
            // reaches the record.
            Input::Capable { .. } if node_fault!(CapableUnmirrored) => {}
            Input::State { .. }
            | Input::Moved { .. }
            | Input::Switched { .. }
            | Input::Released { .. }
            | Input::Capable { .. } => self.core_pathed(input),
            Input::Dial(_)
            | Input::Connecting { .. }
            | Input::Hello(_)
            | Input::Abandon { .. }
            | Input::PeerEpoch { .. }
            | Input::Unsendable { .. }
            | Input::Punched(_)
            | Input::ConnectFailed { .. }
            | Input::Arrived { .. }
            | Input::Msg1 { .. }
            | Input::Replace(_)
            | Input::Redial(_)
            | Input::LegHeard { .. }
            | Input::Msg2 { .. }
            | Input::Restarted { .. }
            | Input::Ended { .. }
            | Input::Orphaned { .. }
            | Input::Heard { .. }
            | Input::Disconnect { .. }
            | Input::Dead { .. }
            | Input::Admin { .. }
            | Input::Unbar { .. }
            | Input::Adopted { .. }
            | Input::Sent { .. }
            | Input::SendFailed { .. } => {}
            Input::Flow(x) => match *x {},
        }
    }

    /// The record the settlement core holds `peer` on where a test planted
    /// the peer on a link the node's map lacks, which no link of the node's
    /// is numbered for, so a roam the peer makes reaches it (test builds
    /// only; `None` otherwise).
    fn planted_record(&self, peer: &NodeAddr) -> Option<LinkNo> {
        #[cfg(test)]
        if self.planted() {
            return self
                .core
                .held(peer)
                .map(|h| h.link)
                .filter(|no| self.links.id(*no).is_none());
        }
        let _ = peer;
        None
    }

    /// The one path of `peer`'s link `link` moved inside its transport from
    /// `from` to `to`, or, with `from` `None`, a bundle holding no path was
    /// bound at `to`: neither is in any output of the bundle, so the join is
    /// told of it, and the core's record of the link follows. `standby`
    /// says the path was not the link's active path; the record ignores it.
    pub(in crate::node) fn roamed(
        &mut self,
        peer: NodeAddr,
        link: LinkId,
        from: Option<AddrKey>,
        to: &AddrKey,
        standby: bool,
    ) {
        let Some(link) = self.links.no(&link).or_else(|| self.planted_record(&peer)) else {
            return;
        };
        // The mutation lane's break: the roam never reaches the record.
        if node_fault!(RoamNotFed) {
            return;
        }
        let event = Event::Roam {
            link,
            from: from.as_ref().map(pair),
            to: pair(to),
            standby,
        };
        let Ok(steps) = join::<LinkProfile, PeerClock, OsEntropy, UdpSlot>(peer, event) else {
            debug_assert!(false, "the join refused a roam");
            return;
        };
        for step in steps {
            match step {
                Step::Core(input) => self.feed(&input),
                Step::Replace(_) | Step::Redial { .. } | Step::Rekey(_) | Step::Path(_) => {
                    debug_assert!(false, "a roam gave the shell a step");
                }
            }
        }
    }
}
