//! The node's transports, with what it keeps beside them: the allocator of
//! their ids, the record of those adopted from a NAT traversal, the last
//! sample of their kernel drops, and a watch on the UDP sockets that can
//! outlive one.
//!
//! The start and stop of a transport, and what either logs, are in
//! `../lifecycle/mod.rs`; the wait for the watched sockets is in
//! `../dataplane/connected_udp.rs`; and the count and the line of a drop first
//! seen are in `../dataplane/forwarding.rs`.

use std::collections::HashMap;
use std::collections::hash_map;
#[cfg(unix)]
use std::sync::Weak;

use super::adopted::Adopted;
use crate::transport::TransportHandle;
use fips_core::transport::TransportId;

/// Per-transport kernel drop tracking for congestion detection.
///
/// Sampled every tick (1s). The `dropping` flag indicates whether new
/// kernel drops were observed since the previous sample.
#[derive(Debug, Default)]
pub(in crate::node) struct TransportDropState {
    /// Previous `recv_drops` sample (cumulative counter).
    pub(in crate::node) prev_drops: u64,
    /// True if drops increased since the last sample.
    pub(in crate::node) dropping: bool,
}

/// The node's transports, by id.
///
/// Every frame sent, received or forwarded looks a transport up here, so the
/// lookups are the map's own: they take `&self` and lend the handle.
pub(in crate::node) struct Transports {
    /// The transports themselves.
    handles: HashMap<TransportId, TransportHandle>,

    /// Per-transport kernel drop tracking for congestion detection.
    drops: HashMap<TransportId, TransportDropState>,

    /// Next transport ID to allocate.
    next_id: u32,

    /// Which of the transports were adopted from a NAT traversal, and the
    /// peer each was adopted for.
    adopted: Adopted,

    /// A watch on each UDP socket that may hold a listen port past the stop
    /// of its transport: every connected socket from when it is opened, so
    /// one whose peer has since been removed is here too, and each listen
    /// socket from when its transport stops. The teardown waits on them. A
    /// strong count of 0 means the socket is closed.
    #[cfg(unix)]
    sockets: Vec<Weak<()>>,
}

impl Transports {
    /// No transport, and 1 as the first id.
    pub(in crate::node) fn new() -> Self {
        Self {
            handles: HashMap::new(),
            drops: HashMap::new(),
            next_id: 1,
            adopted: Adopted::default(),
            #[cfg(unix)]
            sockets: Vec::new(),
        }
    }

    /// Allocate a new transport ID.
    pub(in crate::node) fn next_id(&mut self) -> TransportId {
        let id = TransportId::new(self.next_id);
        self.next_id += 1;
        id
    }

    /// The transport `id`.
    pub(in crate::node) fn get(&self, id: &TransportId) -> Option<&TransportHandle> {
        self.handles.get(id)
    }

    /// The transport `id`, to change it.
    pub(in crate::node) fn get_mut(&mut self, id: &TransportId) -> Option<&mut TransportHandle> {
        self.handles.get_mut(id)
    }

    /// Whether the node has a transport `id`.
    pub(in crate::node) fn contains_key(&self, id: &TransportId) -> bool {
        self.handles.contains_key(id)
    }

    /// Hold `handle` as the transport `id`, and return the one it replaces.
    pub(in crate::node) fn insert(
        &mut self,
        id: TransportId,
        handle: TransportHandle,
    ) -> Option<TransportHandle> {
        self.handles.insert(id, handle)
    }

    /// Take the transport `id` out, and nothing kept beside it: its drop
    /// sample stays until [`Self::forget_drops`], and the record of its
    /// adoption until that is removed.
    pub(in crate::node) fn remove(&mut self, id: &TransportId) -> Option<TransportHandle> {
        self.handles.remove(id)
    }

    /// Each transport with its id.
    pub(in crate::node) fn iter(&self) -> hash_map::Iter<'_, TransportId, TransportHandle> {
        self.handles.iter()
    }

    /// The id of each transport.
    pub(in crate::node) fn keys(&self) -> hash_map::Keys<'_, TransportId, TransportHandle> {
        self.handles.keys()
    }

    /// Each transport.
    pub(in crate::node) fn values(&self) -> hash_map::Values<'_, TransportId, TransportHandle> {
        self.handles.values()
    }

    /// How many transports the node has.
    pub(in crate::node) fn len(&self) -> usize {
        self.handles.len()
    }

    /// Whether the node has no transport.
    pub(in crate::node) fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    /// The transports whose listening task has ended by itself, by ascending
    /// id. A transport with nothing to listen on is not one of them, and one
    /// that is named stays named until it is taken out.
    pub(in crate::node) fn finished(&self) -> Vec<TransportId> {
        let mut ended: Vec<TransportId> = self
            .handles
            .iter()
            .filter(|(_, handle)| handle.recv_task_finished() == Some(true))
            .map(|(id, _)| *id)
            .collect();
        ended.sort_by_key(|id| id.as_u32());
        ended
    }

    /// Whether the last sample of any transport found new kernel drops.
    pub(in crate::node) fn dropping(&self) -> bool {
        self.drops.values().any(|s| s.dropping)
    }

    /// Sample each transport's cumulative count of kernel drops, and return
    /// those that have dropped since the sample before and had not by then.
    pub(in crate::node) fn sample_drops(&mut self) -> Vec<TransportId> {
        let mut new_drop_events = Vec::new();
        for (&tid, transport) in &self.handles {
            let congestion = transport.congestion();
            let state = self.drops.entry(tid).or_default();
            if let Some(current) = congestion.recv_drops {
                let new_drops = current > state.prev_drops;
                if new_drops && !state.dropping {
                    new_drop_events.push(tid);
                }
                state.dropping = new_drops;
                state.prev_drops = current;
            }
        }
        new_drop_events
    }

    /// Forget the last drop sample of the transport `id`.
    pub(in crate::node) fn forget_drops(&mut self, id: &TransportId) {
        self.drops.remove(id);
    }

    /// The record of the transports adopted from NAT traversals.
    pub(in crate::node) fn adopted(&self) -> &Adopted {
        &self.adopted
    }

    /// The record of the adopted transports, to change it.
    pub(in crate::node) fn adopted_mut(&mut self) -> &mut Adopted {
        &mut self.adopted
    }

    /// Have the next teardown wait until `socket` is closed, and forget the
    /// sockets that already are.
    #[cfg(unix)]
    pub(in crate::node) fn watch_socket(&mut self, socket: Weak<()>) {
        self.sockets.retain(|held| held.strong_count() > 0);
        self.sockets.push(socket);
    }

    /// Take the watches of the sockets a teardown waits on.
    #[cfg(unix)]
    pub(in crate::node) fn take_sockets(&mut self) -> Vec<Weak<()>> {
        std::mem::take(&mut self.sockets)
    }

    /// Each transport with its id, to change it.
    #[cfg(test)]
    pub(in crate::node) fn iter_mut(
        &mut self,
    ) -> hash_map::IterMut<'_, TransportId, TransportHandle> {
        self.handles.iter_mut()
    }

    /// Each transport, to change it.
    #[cfg(test)]
    pub(in crate::node) fn values_mut(
        &mut self,
    ) -> hash_map::ValuesMut<'_, TransportId, TransportHandle> {
        self.handles.values_mut()
    }

    /// Drop every transport, and nothing kept beside them.
    #[cfg(test)]
    pub(in crate::node) fn clear(&mut self) {
        self.handles.clear();
    }

    /// The drop samples, for a test that sets or reads one.
    #[cfg(test)]
    pub(in crate::node) fn drops_mut(&mut self) -> &mut HashMap<TransportId, TransportDropState> {
        &mut self.drops
    }
}

impl<'a> IntoIterator for &'a Transports {
    type Item = (&'a TransportId, &'a TransportHandle);
    type IntoIter = hash_map::Iter<'a, TransportId, TransportHandle>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
impl std::ops::Index<&TransportId> for Transports {
    type Output = TransportHandle;

    fn index(&self, id: &TransportId) -> &TransportHandle {
        &self.handles[id]
    }
}

#[cfg(test)]
#[path = "tests/transports.rs"]
mod tests;
