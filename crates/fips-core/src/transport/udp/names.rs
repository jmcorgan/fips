//! What is known of the names that datagrams are sent to, and the datagrams that
//! wait for one.
//!
//! [`Names`] remembers the last address of each name, says when it has to be looked
//! up again, and holds what is sent to a name while that runs. The host looks a name
//! up, waits for it no longer than [`COLD_WAIT`], and sends what [`Names::answered`]
//! gives back.
//!
//! The course of one send: [`numeric`] first, which needs no name. Else
//! [`Names::ask`], a lookup if it says so, and [`Found::after`] for what came of the
//! wait. With no current address the datagram is given to [`Names::hold`], and
//! [`Hold::target`] says where it goes.

use crate::time::{Duration, Instant};
use crate::transport::TransportAddr;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::net::SocketAddr;

/// How long an address is current. After it, the next send to the name has it looked
/// up again.
pub const TTL: Duration = Duration::from_secs(60);

/// How long an address that is no longer current still serves as its name's, from
/// when it was found.
///
/// It outlasts an ordinary resolver outage. Past it the name counts as unknown
/// again.
pub const STALE_AFTER: Duration = Duration::from_secs(3600);

/// How long the sender that starts a lookup waits for it before carrying on.
///
/// A typical recursive lookup finishes well inside it, so first contact with a
/// healthy resolver behaves as an inline lookup would, and a resolver that fails
/// fast still fails the send at once. Smaller, and more first sends are held until
/// the lookup completes; nothing is lost. Larger, and a host that sends from its
/// receive loop stalls for that long once per lookup or refresh started.
pub const COLD_WAIT: Duration = Duration::from_millis(250);

/// The most datagrams held for one name while its lookup runs.
///
/// A dial needs one; the rest cover a link frame or two sent to the same name
/// meanwhile. Beyond it a send is refused, as a full send buffer would refuse it.
pub const MAX_HELD: usize = 4;

/// The most names whose address is remembered at once.
///
/// Under a rendezvous policy that accepts advertised endpoints the names come from
/// remote parties, so without a bound the map grows for the life of the process. 256
/// sits about two orders of magnitude above the number of distinct names a
/// configured peer list produces, so no ordinary deployment reaches it. Lowering it
/// starts to be reachable by a large peer list, and the only cost of an eviction is
/// one extra lookup on the next dial of that name; raising it buys nothing but
/// resident memory.
const MAX_NAMES: usize = 256;

/// The address `addr` names when it is a numeric `ip:port`, which needs neither a
/// lookup nor anything remembered.
#[inline]
pub fn numeric(addr: &TransportAddr) -> Option<SocketAddr> {
    addr.as_str()?.parse().ok()
}

/// A name as a key, ordered by its bytes. An ordered map needs no random key against
/// names that a stranger chose to collide.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Name(TransportAddr);

impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.as_bytes().cmp(other.0.as_bytes())
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Borrow<[u8]> for Name {
    fn borrow(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// The last address found for a name.
#[derive(Clone, Copy, Debug)]
struct Known<I> {
    addr: SocketAddr,
    /// When it was found.
    since: I,
}

/// A datagram that waits for a lookup.
#[derive(Debug)]
struct Held {
    bytes: Vec<u8>,
    /// `None` for one not yet sent anywhere; for the copy of one that went to the
    /// stale address while the lookup runs, that address.
    sent_to: Option<SocketAddr>,
}

/// A lookup that runs, and what waits for it.
#[derive(Debug)]
struct Lookup<S> {
    held: Vec<Held>,
    /// What the first datagram held was given with.
    by: Option<S>,
}

/// The names one transport has sent to: their addresses, and the lookups that run.
///
/// `I` is an instant of the host's clock. `S` is whatever the host sends a held
/// datagram by, such as its socket; it is handed back with them and never looked at.
#[derive(Debug)]
pub struct Names<I, S> {
    known: BTreeMap<Name, Known<I>>,
    /// The names being looked up. To be in here is to be looked up.
    lookups: BTreeMap<Name, Lookup<S>>,
}

/// What [`Names::ask`] says of a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    /// Its current address.
    Known(SocketAddr),
    /// A lookup for it runs, which someone else started. Do not wait for it.
    Running {
        /// The address to fall back on, if there is one.
        stale: Option<SocketAddr>,
    },
    /// Look it up now: this is the only time it is asked for until
    /// [`Names::answered`] or [`Names::lost`].
    LookUp {
        /// The address to fall back on, if there is one.
        stale: Option<SocketAddr>,
    },
}

/// What a sender has of a name once it waits no longer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found<E> {
    /// An address to use. It is the old one where the lookup failed.
    Addr(SocketAddr),
    /// The old address, while the lookup still runs.
    Stale(SocketAddr),
    /// No address yet; the lookup runs.
    Pending,
    /// The lookup failed, and there is no old address.
    Failed(E),
}

impl<E> Found<E> {
    /// What is found when `answer` came within the wait, or `None` when the wait ran
    /// out or there was none. `stale` is the address to fall back on. A lookup that
    /// failed is no reason to give up an address that worked.
    pub fn after(stale: Option<SocketAddr>, answer: Option<Result<SocketAddr, E>>) -> Self {
        match (answer, stale) {
            (Some(Ok(addr)), _) | (Some(Err(_)), Some(addr)) => Self::Addr(addr),
            (Some(Err(why)), None) => Self::Failed(why),
            (None, Some(addr)) => Self::Stale(addr),
            (None, None) => Self::Pending,
        }
    }
}

/// What [`Names::hold`] did with a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// The lookup has given this address in the meantime, and nothing is held.
    Resolved(SocketAddr),
    /// Held; it is given back when the lookup ends.
    Held,
    /// The same bytes are already held, so nothing changed.
    Duplicate,
    /// The name already has [`MAX_HELD`] datagrams held.
    Full,
    /// No lookup runs any more, and it gave no address.
    Gone,
}

/// Where a datagram goes that had no current address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Send it here now.
    To(SocketAddr),
    /// Nowhere yet: it is held, and counts as taken.
    Held,
    /// It is refused, and its name still has no answer.
    Pending,
    /// It is refused, and the lookup of its name has failed.
    Failed,
}

impl Hold {
    /// Where the datagram goes, when `stale` is the address to fall back on.
    ///
    /// With one, it goes there even when no copy could be left, and a datagram
    /// whose copy is held already is refused, so that a handshake sent again during
    /// the lookup is not counted as sent. Without one, whether its lookup still runs
    /// or has just failed is what the sender is told.
    pub fn target(self, stale: Option<SocketAddr>) -> Target {
        match (self, stale) {
            (Self::Resolved(addr), _) => Target::To(addr),
            (Self::Duplicate, _) | (Self::Full, None) => Target::Pending,
            (Self::Held | Self::Full | Self::Gone, Some(stale)) => Target::To(stale),
            (Self::Held, None) => Target::Held,
            (Self::Gone, None) => Target::Failed,
        }
    }
}

/// What is left to do when a lookup has ended.
#[derive(Debug, PartialEq, Eq)]
pub struct Settled<S> {
    /// What the first datagram held was given with; `None` when nothing was held, or
    /// nothing since [`Names::stop`].
    pub by: Option<S>,
    /// The datagrams to send to the address found, in this order.
    pub send: Vec<Vec<u8>>,
    /// How many datagrams were never sent anywhere and now never will be.
    pub dropped: usize,
}

impl<I, S> Default for Names<I, S> {
    fn default() -> Self {
        Self {
            known: BTreeMap::new(),
            lookups: BTreeMap::new(),
        }
    }
}

impl<I: Instant, S> Names<I, S> {
    /// The address of `name`, if it was found less than `age` before `now`.
    fn within(&self, now: I, name: &TransportAddr, age: Duration) -> Option<SocketAddr> {
        let known = self.known.get(name.as_bytes())?;
        (now.saturating_duration_since(known.since) < age).then_some(known.addr)
    }

    /// What is known of `name`, and whether it has to be looked up now.
    pub fn ask(&mut self, now: I, name: &TransportAddr) -> Asked {
        if let Some(addr) = self.within(now, name, TTL) {
            return Asked::Known(addr);
        }
        let stale = self.within(now, name, STALE_AFTER);
        if self.lookups.contains_key(name.as_bytes()) {
            return Asked::Running { stale };
        }
        let lookup = Lookup {
            held: Vec::new(),
            by: None,
        };
        self.lookups.insert(Name(name.clone()), lookup);
        Asked::LookUp { stale }
    }

    /// Hold `bytes` until the lookup for `name` ends.
    ///
    /// `now` is the instant of the question before it, so that both judge the age of
    /// an address alike. `by` is what to send it by, kept only from the first
    /// datagram held, since all that is held for one name goes out the same way.
    /// `sent_to` is the stale address the datagram goes to now, if it does, which
    /// makes this the copy for an address that has changed.
    pub fn hold(
        &mut self,
        now: I,
        name: &TransportAddr,
        bytes: &[u8],
        by: S,
        sent_to: Option<SocketAddr>,
    ) -> Hold {
        if let Some(addr) = self.within(now, name, TTL) {
            return Hold::Resolved(addr);
        }
        let Some(lookup) = self.lookups.get_mut(name.as_bytes()) else {
            return Hold::Gone;
        };
        // Before the limit, so that a repeat is told from one too many.
        if lookup.held.iter().any(|held| held.bytes == bytes) {
            return Hold::Duplicate;
        }
        if lookup.held.len() >= MAX_HELD {
            return Hold::Full;
        }
        let bytes = bytes.to_vec();
        lookup.held.push(Held { bytes, sent_to });
        lookup.by.get_or_insert(by);
        Hold::Held
    }

    /// The lookup for `name` has ended at `now`, with the address `found` or without
    /// one. Returns what to do with the datagrams held.
    ///
    /// With an address all of them are to be sent, but for the copies of those that
    /// went to the same address. Without one none is, and only those that were never
    /// sent count as lost: a copy's datagram went to the old address, which stays
    /// known as it was.
    pub fn answered(
        &mut self,
        now: I,
        name: &TransportAddr,
        found: Option<SocketAddr>,
    ) -> Settled<S> {
        if let Some(addr) = found {
            store(&mut self.known, Name(name.clone()), addr, now, MAX_NAMES);
        }
        let (held, by) = match self.lookups.remove(name.as_bytes()) {
            Some(lookup) => (lookup.held, lookup.by),
            None => (Vec::new(), None),
        };
        let Some(found) = found else {
            return Settled {
                by,
                send: Vec::new(),
                dropped: held.iter().filter(|held| held.sent_to.is_none()).count(),
            };
        };
        let changed = held.into_iter().filter(|held| held.sent_to != Some(found));
        Settled {
            by,
            send: changed.map(|held| held.bytes).collect(),
            dropped: 0,
        }
    }

    /// The lookup for `name` has ended and will give no answer. What it held is gone
    /// with it, and the next question starts another.
    pub fn lost(&mut self, name: &TransportAddr) {
        self.lookups.remove(name.as_bytes());
    }

    /// The transport has stopped: let go of every datagram held and of what they
    /// were to be sent by. The lookups run on, and hold what is given to them after
    /// this.
    pub fn stop(&mut self) {
        for lookup in self.lookups.values_mut() {
            lookup.held.clear();
            lookup.by = None;
        }
    }

    /// The last address of `name` and when it was found, whatever its age.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn known(&self, name: &TransportAddr) -> Option<(SocketAddr, I)> {
        let known = self.known.get(name.as_bytes())?;
        Some((known.addr, known.since))
    }

    /// How many datagrams are held for `name`, or `None` when no lookup for it runs.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn held(&self, name: &TransportAddr) -> Option<usize> {
        let lookup = self.lookups.get(name.as_bytes())?;
        Some(lookup.held.len())
    }
}

/// Remember `addr` as the address of `name`, found at `now`, with at most `most`
/// names remembered.
///
/// A name already there is brought up to date, and nothing else goes. Else every
/// name past [`STALE_AFTER`] goes first (one past its [`TTL`] but inside that limit
/// still serves as a fallback), and only if that leaves too many, the one whose
/// address is the oldest. Its age counts and not its last use: the instant is
/// already there, and to keep the last use would mean a write at every question. The
/// sweep walks all of them and runs only when a lookup gives a new name.
fn store<I: Instant>(
    known: &mut BTreeMap<Name, Known<I>>,
    name: Name,
    addr: SocketAddr,
    now: I,
    most: usize,
) {
    let found = Known { addr, since: now };
    if let Some(known) = known.get_mut(&name) {
        *known = found;
        return;
    }
    known.retain(|_, known| now.saturating_duration_since(known.since) < STALE_AFTER);
    while known.len() >= most {
        let oldest = known.iter().min_by_key(|(_, known)| known.since);
        let Some(oldest) = oldest.map(|(name, _)| name.clone()) else {
            break;
        };
        known.remove(&oldest);
    }
    known.insert(name, found);
}

#[cfg(test)]
#[path = "tests/names.rs"]
mod tests;
