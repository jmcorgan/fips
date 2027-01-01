//! The path MTU of each destination, as far as this node knows one: the limit
//! the IPv6 adapter clamps TCP to and the held packets are cut by.
//!
//! Three kinds of evidence write an entry: the size of the link to a direct
//! peer ([`PathMtus::seed`]), an answered lookup ([`PathMtus::learned`]) and
//! what a session heard of its path ([`PathMtus::tighten`]). All go by one
//! rule: the tighter value stays, unless the peer's traffic has moved to
//! another link or path, when the old value describes one it has left.
//!
//! While an adapter takes the limits, every change to an entry whose peer's key
//! is known also gives what the adapter is to be told, as a [`Publish`]. This
//! type only decides, so it sends nothing: whoever calls it tells the adapter
//! at once, and the adapter's copy follows the map without reading it.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::time::Duration;

use crate::identity::{Ipv6Address, NodeAddr, PeerKey};
use crate::proto::framing::payload_limit;
use crate::proto::routing::RoutingErrorRateLimiter;
use crate::time::Instant;
use crate::transport::TransportId;

/// Minimum interval between path-MTU releases driven by `PathBroken` for one
/// destination.
///
/// `PathBroken` is unauthenticated, so a release is a remote party's claim
/// that the path a tightened MTU described is gone. Without an interval the
/// claim can be repeated at line rate, discarding a genuinely learned
/// bottleneck as fast as it is relearned. Raising it defers a legitimate
/// release after a second real break, which costs throughput on the new path
/// but never a blackhole, since the deferred value is the tighter one.
pub const PATH_MTU_RELEASE_MIN_INTERVAL: Duration = Duration::from_millis(1000);

/// One path MTU: the value the TCP MSS clamp goes by, plus how the entry is
/// released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathMtuEntry<I> {
    /// Path MTU in bytes.
    pub mtu: u16,
    /// When a lookup's answer supplied this value, or `None` for an entry that
    /// some event releases instead of a timer.
    ///
    /// The lookup is the carrier with no release path: it writes an entry for
    /// a destination this node may never open a session with, and every
    /// release fires on session or peer state. A link MTU this node derived
    /// from its own transport, and a value learned inside a session, are both
    /// released by an event that says the thing they describe is gone, so they
    /// carry no deadline.
    pub learned: Option<I>,
}

impl<I> PathMtuEntry<I> {
    /// An entry released by an event rather than a timer: a locally derived
    /// link MTU, or a value learned inside a session.
    pub fn held(mtu: u16) -> Self {
        Self { mtu, learned: None }
    }

    /// A remote party's claim stored at `at` for a destination with no
    /// other release path. Expires.
    pub fn learned(mtu: u16, at: I) -> Self {
        Self {
            mtu,
            learned: Some(at),
        }
    }
}

/// What the adapter is to be told of one peer's limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Publish {
    /// The peer the limit applies to.
    pub peer: PeerKey,
    /// The largest payload, in bytes, the path carries, or `None` when the
    /// node has released its limit.
    pub payload_limit: Option<u16>,
}

/// What a value that was offered came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Write<I> {
    /// The value stored, `existing`, is no looser and stays.
    Kept {
        /// The path MTU stored.
        existing: u16,
    },
    /// The new value was stored.
    Wrote {
        /// The entry it replaced.
        prior: Option<PathMtuEntry<I>>,
        /// How many entries there are now.
        len: usize,
    },
}

/// What a link's seed came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seeded<I> {
    /// What became of the value.
    pub write: Write<I>,
    /// The transport that seeded this destination before.
    pub prior_transport: Option<TransportId>,
    /// Whether the peer's traffic has moved, so that the value was written
    /// whatever was stored.
    pub relinked: bool,
}

/// The path MTU of each destination, by the IPv6 form of its node address, on
/// instants of type `I`.
pub struct PathMtus<I> {
    /// The entries themselves.
    entries: BTreeMap<Ipv6Address, PathMtuEntry<I>>,
    /// The key of the peer each entry describes. An entry without one is never
    /// published.
    keys: BTreeMap<Ipv6Address, PeerKey>,
    /// Which transport last seeded each destination.
    ///
    /// An entry is released when the link that seeded it goes away, but two
    /// links to one peer can be up at the same time, a phone on both BLE and
    /// Wi-Fi Aware, say. Then nothing releases the first entry, and the
    /// keep-the-tighter rule would refuse a wider seed from the second
    /// transport forever. The seeding transport tells a value that still
    /// describes the current path from one that describes a path the peer has
    /// left. Absent for destinations reached over multiple hops: those are
    /// never seeded by a link.
    ///
    /// A release drops the record with the entry, and peer removal is one of
    /// its callers, so a peer that never comes back leaves nothing behind. An
    /// entry that expires leaves its record, which says which link a seed
    /// taken before the expiry described.
    seeded_by: BTreeMap<Ipv6Address, TransportId>,
    /// Paces the releases that `PathBroken` asks for, by destination.
    /// Deliberately its own budget: one that another signal can spend is not a
    /// bound on this one, and one `PathBroken` drives a warmup too.
    release_limiter: RoutingErrorRateLimiter<I>,
    /// Whether an adapter takes the limits.
    attached: bool,
}

impl<I: Instant> Default for PathMtus<I> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I: Instant> PathMtus<I> {
    /// No path MTU, and nobody who is told of them.
    pub fn new() -> Self {
        let release_ms = PATH_MTU_RELEASE_MIN_INTERVAL.as_millis() as u64;
        Self {
            entries: BTreeMap::new(),
            keys: BTreeMap::new(),
            seeded_by: BTreeMap::new(),
            release_limiter: RoutingErrorRateLimiter::with_interval_ms(release_ms),
            attached: false,
        }
    }

    /// Take `mtu`, the size of the link on `transport` to the direct peer at
    /// `addr` whose key is `key`. It is held, not expiring: it describes a link
    /// this node can see for itself, and is released when the link goes.
    ///
    /// The tighter value stays within one link. It is evidence about the path
    /// it was measured on, so a seed from another transport than the one that
    /// last seeded this destination replaces it outright: the peer has moved,
    /// and the old value describes a path it no longer uses. Without that, a
    /// peer once reachable only over a low-MTU link would stay clamped to it
    /// for the process lifetime even after moving to a wider one. `relink` says
    /// the same of a move to another path of the same link.
    ///
    /// Only a *prior seed from another transport* proves such a move. With no
    /// prior seed nothing yet says which link the value describes, so one
    /// learned from a lookup or a session is taken to be about the link now
    /// being seeded and is not discarded.
    #[must_use]
    pub fn seed(
        &mut self,
        addr: Ipv6Address,
        key: PeerKey,
        transport: TransportId,
        mtu: u16,
        relink: bool,
    ) -> (Seeded<I>, Option<Publish>) {
        // Recorded whether or not the value changes: the next seed needs to
        // know which link this one described, otherwise a peer whose first
        // seed was declined never registers a link at all and a later move
        // cannot be detected.
        let prior_transport = self.seeded_by.insert(addr, transport);
        let relinked = relink || prior_transport.is_some_and(|prior| prior != transport);
        let (write, news) = self.write(addr, Some(key), PathMtuEntry::held(mtu), relinked);
        let seeded = Seeded {
            write,
            prior_transport,
            relinked,
        };
        (seeded, news)
    }

    /// Take `mtu`, which a lookup answered at `now` gave for the node at `addr`
    /// whose key is `key`. This is the one carrier with no release path, so its
    /// entry is the one that expires.
    ///
    /// An answer that repeats the stored value leaves the entry's time alone,
    /// so it still expires at its first write plus the lifetime rather than
    /// being pushed out again by every answer of the same value. Refreshing it
    /// would read as a tidy-up and would silently restore indefinite pinning.
    #[must_use]
    pub fn learned(
        &mut self,
        addr: Ipv6Address,
        key: PeerKey,
        mtu: u16,
        now: I,
    ) -> (Write<I>, Option<Publish>) {
        self.write(addr, Some(key), PathMtuEntry::learned(mtu, now), false)
    }

    /// Take `mtu`, the path MTU that the session to `addr`, whose peer's key is
    /// `key`, has come down to: by its destination's own notification, or by a
    /// router's report of a packet that did not fit.
    ///
    /// Held, not expiring. A session's teardown or a `PathBroken` naming it
    /// releases the entry. Nothing sends the value again on a stable path or
    /// once traffic is sized to fit, so a deadline would drop a genuine
    /// persistent bottleneck and start the next flow at the conservative
    /// ceiling.
    #[must_use]
    pub fn tighten(
        &mut self,
        addr: Ipv6Address,
        key: Option<PeerKey>,
        mtu: u16,
    ) -> (Write<I>, Option<Publish>) {
        let taken = self.write(addr, key, PathMtuEntry::held(mtu), false);
        debug_assert!(
            key.is_some() || matches!(taken.0, Write::Kept { .. }),
            "a session path MTU with no peer key"
        );
        taken
    }

    /// Whether a `PathBroken` that names `dest` may release its path MTU at
    /// `now`. One that may spends the destination's budget.
    #[must_use]
    pub fn admits_release(&mut self, dest: &NodeAddr, now: I) -> bool {
        self.release_limiter.should_send(dest, now)
    }

    /// Forget the path MTU of `addr`, whose path is gone, and which transport
    /// seeded it, so that a peer whose link is still up is seeded afresh. Also
    /// says whether there was one.
    #[must_use]
    pub fn release(&mut self, addr: &Ipv6Address) -> (bool, Option<Publish>) {
        self.seeded_by.remove(addr);
        self.drop_entry(addr)
    }

    /// Forget each path MTU that a lookup gave `ttl` or longer before `now`:
    /// those that no release will ever reach. The record of the transport that
    /// seeded such a destination stays.
    #[must_use]
    pub fn expire(&mut self, ttl: Duration, now: I) -> Vec<(Ipv6Address, Option<Publish>)> {
        let stale = |entry: &PathMtuEntry<I>| {
            let learned = entry.learned;
            learned.is_some_and(|at| now.saturating_duration_since(at) >= ttl)
        };
        let entries = self.entries.iter().filter(|(_, entry)| stale(entry));
        let gone: Vec<Ipv6Address> = entries.map(|(addr, _)| *addr).collect();
        gone.into_iter()
            .map(|addr| (addr, self.drop_entry(&addr).1))
            .collect()
    }

    /// Start telling an adapter of the limits: the ones there are, to begin
    /// with.
    #[must_use]
    pub fn attach(&mut self) -> Vec<Publish> {
        self.attached = true;
        self.entries
            .iter()
            .filter_map(|(addr, entry)| self.publish(*self.keys.get(addr)?, Some(entry.mtu)))
            .collect()
    }

    /// Stop telling the adapter.
    pub fn detach(&mut self) {
        self.attached = false;
    }

    /// The entry for `addr`.
    pub fn get(&self, addr: &Ipv6Address) -> Option<&PathMtuEntry<I>> {
        self.entries.get(addr)
    }

    /// Store `entry` for `addr`, unless what is there is as tight or tighter
    /// and is not to be replaced outright.
    fn write(
        &mut self,
        addr: Ipv6Address,
        key: Option<PeerKey>,
        entry: PathMtuEntry<I>,
        replace: bool,
    ) -> (Write<I>, Option<Publish>) {
        let prior = self.entries.get(&addr).copied();
        if let Some(PathMtuEntry { mtu: existing, .. }) = prior
            && existing <= entry.mtu
            && !replace
        {
            return (Write::Kept { existing }, None);
        }
        let news = self.store(addr, key, entry);
        let len = self.entries.len();
        (Write::Wrote { prior, len }, news)
    }

    /// Store `entry` for `addr`, the address of the peer whose key is `key`.
    ///
    /// The key is unknown only where a session has none, which the rules for
    /// what a session's signals may write exclude. Such an entry never reaches
    /// the adapter, so one that replaces an entry with a key releases it there.
    fn store(
        &mut self,
        addr: Ipv6Address,
        key: Option<PeerKey>,
        entry: PathMtuEntry<I>,
    ) -> Option<Publish> {
        debug_assert!(
            key.is_none_or(|key| key.address() == addr),
            "a path MTU entry under another peer's key"
        );
        self.entries.insert(addr, entry);
        match key {
            Some(key) => {
                self.keys.insert(addr, key);
                self.publish(key, Some(entry.mtu))
            }
            None => {
                let key = self.keys.remove(&addr)?;
                self.publish(key, None)
            }
        }
    }

    /// Drop the entry for `addr`. Also says whether there was one.
    fn drop_entry(&mut self, addr: &Ipv6Address) -> (bool, Option<Publish>) {
        let held = self.entries.remove(addr).is_some();
        let key = self.keys.remove(addr);
        (held, key.and_then(|key| self.publish(key, None)))
    }

    /// What an adapter that takes the limits is to be told: that the path to
    /// `peer` now carries `mtu`, or that its limit is released.
    fn publish(&self, peer: PeerKey, mtu: Option<u16>) -> Option<Publish> {
        self.attached.then(|| Publish {
            peer,
            payload_limit: mtu.map(payload_limit),
        })
    }
}

/// What a test plants or reads that no event gives it.
#[cfg(any(test, feature = "test-hooks"))]
impl<I: Instant> PathMtus<I> {
    /// Every entry.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&Ipv6Address, &PathMtuEntry<I>)> {
        self.entries.iter()
    }

    /// The transport that last seeded `addr`.
    pub fn seeded_by(&self, addr: &Ipv6Address) -> Option<TransportId> {
        self.seeded_by.get(addr).copied()
    }

    /// Store `entry` for `addr` whatever is there.
    #[must_use]
    pub fn insert(
        &mut self,
        addr: Ipv6Address,
        key: Option<PeerKey>,
        entry: PathMtuEntry<I>,
    ) -> Option<Publish> {
        self.store(addr, key, entry)
    }

    /// Record `transport` as the one that last seeded `addr`.
    pub fn plant_seed(&mut self, addr: Ipv6Address, transport: TransportId) {
        self.seeded_by.insert(addr, transport);
    }
}

#[cfg(test)]
mod tests;
