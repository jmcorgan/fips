//! What the node holds for a destination while its session opens or the route
//! to it is looked up.
//!
//! What is held is opaque here: the owner of a queue knows which destination a
//! payload is for and how many there are, and nothing of what is in one.

use alloc::collections::{BTreeMap, VecDeque};

use crate::identity::NodeAddr;

pub mod native;
pub mod tun;

/// How much an owner here may hold.
#[derive(Clone, Copy, Debug)]
pub struct HoldLimits {
    /// Destinations with anything held.
    pub dests: usize,
    /// What is held for one destination.
    pub per_dest: usize,
}

impl HoldLimits {
    /// Whether something may be held for `dest` beside what `held` has: it
    /// already has a queue, or there is room for another destination.
    fn admit<Q>(&self, held: &BTreeMap<NodeAddr, Q>, dest: &NodeAddr) -> bool {
        held.contains_key(dest) || held.len() < self.dests
    }

    /// Put `last` behind what `queue` holds, dropping the oldest when it is
    /// full.
    fn push<T>(&self, queue: &mut VecDeque<T>, last: T) {
        if queue.len() >= self.per_dest {
            queue.pop_front();
        }
        queue.push_back(last);
    }
}

#[cfg(test)]
mod tests;
