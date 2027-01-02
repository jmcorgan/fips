//! The neighbours heard since the node last asked.

use super::wire::Beacon;
use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use alloc::vec::Vec;

/// Maximum distinct MAC addresses held between two looks.
///
/// Beacons are unauthenticated broadcast frames, so anything on the segment
/// can name as many source MACs as it likes; without a bound the table grows
/// with the flood rate, and nobody looks at all while the transport is
/// not operational. This caps it at roughly a thousand small entries, tens of
/// kilobytes. Raising it costs that much more memory per transport; lowering
/// it risks truncating discovery on a very large segment. A thousand distinct
/// beaconing FIPS neighbors within one tick is far outside anything a real
/// deployment produces.
pub const MAX_NEIGHBOURS: usize = 1024;

/// Who was heard, by MAC address, each with its last beacon.
///
/// An ordered map: whoever sends the beacons chooses the addresses, and a hash
/// map would need a random key to keep them from colliding.
#[derive(Debug, Default)]
pub struct Neighbours {
    by_mac: BTreeMap<[u8; 6], (u64, Beacon)>,
    /// Beacons added so far, which orders the entries by their last one.
    seq: u64,
    /// Beacons refused for want of room, cumulative and never reset.
    refused: u64,
    /// The count of refusals that is worth telling next.
    tell_at: u64,
}

/// What a look at the neighbours took out.
#[derive(Debug)]
pub struct Taken {
    /// Each neighbour heard, the one not heard for longest first.
    pub heard: Vec<([u8; 6], Beacon)>,
    /// All beacons ever refused for want of room, if it is time to tell of them.
    ///
    /// That is at the first and then each time there are ten times as many. Who
    /// floods the segment chooses how many are refused, and must not choose how
    /// much is logged too.
    pub refused: Option<u64>,
}

impl Neighbours {
    /// Keep the neighbour at `mac`, which sent `beacon`.
    ///
    /// Returns false when the beacon was refused because there is no room.
    /// A MAC already held is always refreshed, so a flood of new MACs
    /// cannot stop a known neighbor from being seen again.
    pub fn add(&mut self, mac: [u8; 6], beacon: Beacon) -> bool {
        self.seq += 1;
        let full = self.by_mac.len() >= MAX_NEIGHBOURS;
        match self.by_mac.entry(mac) {
            Entry::Occupied(mut held) => {
                held.insert((self.seq, beacon));
                true
            }
            Entry::Vacant(free) if !full => {
                free.insert((self.seq, beacon));
                true
            }
            Entry::Vacant(_) => {
                self.refused += 1;
                false
            }
        }
    }

    /// Take out everyone heard since the last look.
    pub fn take(&mut self) -> Taken {
        let mut by_mac: Vec<_> = core::mem::take(&mut self.by_mac).into_iter().collect();
        // The node dials in this order until it has enough, so a neighbour's
        // place must not depend on its address, which it chooses.
        by_mac.sort_unstable_by_key(|&(_, (seq, _))| seq);
        let due = self.refused >= self.tell_at.max(1);
        if due {
            self.tell_at = next_decade(self.refused);
        }
        Taken {
            heard: by_mac
                .into_iter()
                .map(|(mac, (_, beacon))| (mac, beacon))
                .collect(),
            refused: due.then_some(self.refused),
        }
    }
}

/// Smallest power of ten strictly greater than `n`, saturating at `u64::MAX`.
fn next_decade(n: u64) -> u64 {
    let mut threshold = 1u64;
    while threshold <= n {
        match threshold.checked_mul(10) {
            Some(next) => threshold = next,
            None => return u64::MAX,
        }
    }
    threshold
}

#[cfg(test)]
#[path = "tests/neighbours.rs"]
mod tests;
