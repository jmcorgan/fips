//! The session indices, the peer each names and the worker that holds its
//! session, and the steps of a peer's machines that draw them or give them back.
//!
//! A peer's rekey machine takes an index for each session it opens, and a
//! handshake takes one for its first. Both draw them from the one allocator
//! held here, which is lent to a machine for the step alone and handed to
//! nothing outside this owner.

#[cfg(all(unix, any(test, debug_assertions)))]
use std::collections::HashSet;

use crate::config::MmpConfig;
#[cfg(test)]
use crate::node::order::{Act, Inner};
use crate::peer::{ActivePeer, LinkCaps, LinkOutputs, LinkProfile, PathCaps, PeerInstant, UdpSlot};
use crate::proto::settle::input::Input as In;
use crate::proto::settle::links::LinkNo;
use fips_core::identity::{NodeAddr, PeerIdentity};
use fips_core::noise::NoiseSession;
use fips_core::proto::path::Outputs;
use fips_core::proto::rekey::{
    FrameHint, Framed, IndexLease, Input, NodeKeys, Params, Record, allocate,
};
use fips_core::transport::{LinkId, LinkStats, TransportAddr, TransportId};
use fips_core::utils::index::SessionIndex;

use super::{BindMap, PeerTable};
use crate::utils::index::IndexAllocator;

/// What a peer's machines are built or moved with, beside the index allocator
/// the table lends them itself: [`LinkCaps`] but for that.
pub(in crate::node) struct Lent<'a> {
    /// The node's static keypair and startup epoch.
    pub(in crate::node) local: &'a NodeKeys,
    /// The node's address.
    pub(in crate::node) me: NodeAddr,
    /// The parameters of the rekey machine.
    pub(in crate::node) params: Params,
    /// The replay record the rekey machine starts from.
    pub(in crate::node) record: Record<PeerInstant>,
    /// Whether a decrypt-worker pool runs.
    pub(in crate::node) workers: bool,
    /// What the path machine is built with.
    pub(in crate::node) path: PathCaps<'a>,
}

impl<'a> Lent<'a> {
    fn caps(self, indices: &'a mut IndexAllocator) -> LinkCaps<'a> {
        LinkCaps {
            indices,
            local: self.local,
            me: self.me,
            params: self.params,
            record: self.record,
            workers: self.workers,
            path: self.path,
        }
    }
}

/// What a move of a peer onto another session did, [`PeerTable::adopt_dial`].
pub(in crate::node) struct Moved {
    /// The rekey machine's outputs, for the caller to carry out.
    pub(in crate::node) out: LinkOutputs,
    /// The path machine's, of its renewal.
    pub(in crate::node) paths: Outputs<UdpSlot>,
    /// Whether the peer's machine was rebuilt, so that it is on the session's
    /// index. A move that was refused or failed leaves the old machine, or
    /// none, and hands the index back in its outputs.
    pub(in crate::node) built: bool,
    /// Whether the peering was first heard by the move.
    pub(in crate::node) first_heard: bool,
    /// The link the peer is now held on.
    pub(in crate::node) link: LinkId,
}

impl PeerTable {
    /// The lease of a fresh session index, or `None` when there is none to
    /// give.
    pub(in crate::node) fn lease(&mut self) -> Option<IndexLease> {
        allocate(&mut self.indices)
    }

    /// Give `lease`'s index back.
    pub(in crate::node) fn free_lease(&mut self, lease: IndexLease) {
        act!(Act::Inner(Inner::Freed(lease.index())));
        let _ = self.indices.free(SessionIndex::new(lease.release()));
    }

    /// The indices that are out, for the audit and for a test.
    #[cfg(any(test, debug_assertions))]
    pub(in crate::node) fn indices(&self) -> &IndexAllocator {
        &self.indices
    }

    /// The allocator itself, for a test that takes an index past the writers
    /// or leaves the node without one.
    #[cfg(test)]
    pub(in crate::node) fn raw_indices(&mut self) -> &mut IndexAllocator {
        &mut self.indices
    }

    /// Our session indices, and the peer whose session uses each, to read. An
    /// index is taken from one allocator, so a frame that names a known one finds
    /// its peer whichever transport delivered it.
    pub(in crate::node) fn by_index(&self) -> &BindMap {
        &self.by_index
    }

    /// `index` names `peer` from here on.
    pub(in crate::node) fn bind(&mut self, index: u32, peer: NodeAddr) {
        self.by_index.bind(index, peer);
    }

    /// `index` names no peer any more.
    pub(in crate::node) fn unbind(&mut self, index: u32) {
        self.by_index.unbind(&index);
    }

    /// The bound indices themselves, for a test that writes them past their
    /// writers.
    #[cfg(test)]
    pub(in crate::node) fn raw_by_index(&mut self) -> &mut BindMap {
        &mut self.by_index
    }

    /// Whether a decrypt worker holds the session of our `index`, and so opens
    /// its frames.
    #[cfg(unix)]
    pub(in crate::node) fn on_worker(&self, index: u32) -> bool {
        self.on_workers.contains(&index)
    }

    /// The indices whose sessions the decrypt workers hold, for the audit and for
    /// a test.
    #[cfg(all(unix, any(test, debug_assertions)))]
    pub(in crate::node) fn on_workers(&self) -> &HashSet<u32> {
        &self.on_workers
    }

    /// A decrypt worker took the session of our `index`.
    #[cfg(unix)]
    pub(in crate::node) fn worker_took(&mut self, index: u32) {
        self.on_workers.insert(index);
    }

    /// The decrypt workers were told to let the session of our `index` go.
    #[cfg(unix)]
    pub(in crate::node) fn worker_dropped(&mut self, index: u32) {
        self.on_workers.remove(&index);
    }

    /// Step `peer`'s link rekey machine with `input` at `now`, lending it the
    /// node's keys `local` and whether a decrypt-worker pool runs. `None` when no such peer is held.
    pub(in crate::node) fn step_link(
        &mut self,
        peer: &NodeAddr,
        now: PeerInstant,
        input: Input<'_, LinkProfile>,
        local: &NodeKeys,
        workers: bool,
    ) -> Option<LinkOutputs> {
        let held = self.peers.get_mut(peer)?;
        let (indices, scratch) = (&mut self.indices, &mut self.open_buf);
        Some(held.step_link(now, input, indices, local, workers, scratch))
    }

    /// Start `peer`'s own rekey at `now` whatever the link's age, as
    /// [`ActivePeer::start_rekey_now`] does (test builds only).
    #[cfg(test)]
    pub(in crate::node) fn start_rekey_now(
        &mut self,
        peer: &NodeAddr,
        now: PeerInstant,
        local: &NodeKeys,
    ) -> Option<LinkOutputs> {
        let held = self.peers.get_mut(peer)?;
        Some(held.start_rekey_now(now, &mut self.indices, local))
    }

    /// Open the link frame `buf`, whose header was read into `hint`, under
    /// `peer`'s link rekey machine, as [`PeerTable::step_link`] steps it.
    /// `None` when no such peer is held.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::node) fn link_frame(
        &mut self,
        peer: &NodeAddr,
        now: PeerInstant,
        buf: &mut [u8],
        hint: FrameHint,
        local: &NodeKeys,
        workers: bool,
    ) -> Option<Framed<LinkProfile>> {
        let held = self.peers.get_mut(peer)?;
        let (indices, scratch) = (&mut self.indices, &mut self.open_buf);
        Some(held.step_frame(now, buf, hint, indices, local, workers, scratch))
    }

    /// The peer a handshake authenticated, for the caller to install, and what
    /// is to be carried out once it is: [`ActivePeer::with_session`]. `None`
    /// when the session authenticated another key than `identity`'s, its index
    /// then given back.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::node) fn with_session(
        &mut self,
        identity: PeerIdentity,
        link_id: LinkId,
        authenticated_at: u64,
        session: NoiseSession,
        ours: IndexLease,
        theirs: SessionIndex,
        at: (TransportId, TransportAddr),
        link_stats: LinkStats,
        is_initiator: bool,
        mmp: &MmpConfig,
        epoch: Option<[u8; 8]>,
        link: Option<LinkNo>,
        lent: Lent<'_>,
    ) -> Option<(ActivePeer, (LinkOutputs, Vec<In>))> {
        let built = ActivePeer::with_session(
            identity,
            link_id,
            authenticated_at,
            session,
            ours,
            theirs,
            at.0,
            at.1,
            link_stats,
            is_initiator,
            mmp,
            epoch,
            link,
            &mut lent.caps(&mut self.indices),
        );
        built.map_err(|lease| self.free_lease(lease)).ok()
    }

    /// Move `peer` onto `session`, the one of this node's dial or of a redial
    /// it answered, under our index `ours` and the peer's `theirs`, at the pair
    /// `to`, its link then `dial`: [`ActivePeer::adopt_dial`]. Hands `ours`
    /// back when no such peer is held.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::node) fn adopt_dial(
        &mut self,
        peer: &NodeAddr,
        session: NoiseSession,
        ours: IndexLease,
        theirs: SessionIndex,
        to: (TransportId, TransportAddr),
        dial: LinkId,
        own: bool,
        lent: Lent<'_>,
    ) -> Result<Moved, IndexLease> {
        let index = SessionIndex::new(ours.index());
        let Some(held) = self.peers.get_mut(peer) else {
            return Err(ours);
        };
        // Read before the move, which may make the peering heard.
        let unheard = !held.is_heard();
        let mut caps = lent.caps(&mut self.indices);
        let (out, paths) = held.adopt_dial(session, ours, theirs, to, dial, own, &mut caps);
        Ok(Moved {
            out,
            paths,
            built: held.our_index() == Some(index),
            first_heard: unheard && held.is_heard(),
            link: held.link_id(),
        })
    }
}
