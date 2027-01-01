//! The IPv6 adapter's datagrams held for a destination: until when, how many,
//! and what becomes of them when nothing will send them.
//!
//! A datagram is held while a session to its destination opens, while a lookup
//! for the route is out, and while routing may still be converging. Each
//! destination has an age, counted from when it was first held or from the last
//! thing started that can settle it. A destination that nothing is working to
//! reach, or that is past its age, is released, and the host is answered.
//!
//! The age may outlive the queue. A lookup's end and the purge of an idle
//! session take the queue and leave the age to the next tick, and so does an
//! answer to datagrams whose send failed. What is held for the destination
//! again before that tick starts a new age, except for datagrams put back
//! after a failed send: those go on with the age they find, so they can be
//! released early.
//!
//! A flush ([`Flush`]) sends what is held once the session is up, one datagram at
//! a time. Over a link whose send queue is full there is a flush, and a refused
//! send in it, for nearly every packet, so its steps are plain calls that
//! allocate nothing, and not effects of the node's work queue. The node asks for
//! the first datagram ([`TunHold::first`]), makes it ready by the limit there was
//! when the flush began, as one piece or several, and gives it back
//! ([`TunHold::ready`]) before it sends any. After each piece it says whether that
//! was taken ([`TunHold::sent`]) and is told whether to go on. The datagram stays
//! first in the queue until all of it has gone, so a flush that is dropped at a
//! send loses nothing, and the next one sends that datagram again from its start.
//! The first piece that is refused ends the flush, and what is left goes on by why
//! it was flushed ([`TunHold::flushed`], [`After`]).
//!
//! This type only decides. The node carries out what it asks for, answers the
//! host for what it is given back, and logs.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::mem::take;
use core::ops::ControlFlow;

use super::HoldLimits;
use crate::identity::{NodeAddr, PeerKey};
use crate::proto::probe::LookupOutcomeKind;
use crate::time::{Duration, Instant};
use crate::utils::bound_log::BoundLog;

/// How long after the node goes from no peers to at least one that a datagram
/// to a destination no lookup is running for (no tree peer's filter reaches
/// it, or its backoff window is open; see [`fate`]) is still held rather than
/// answered as having no route.
///
/// A node's filters reach it only once its links complete their handshakes
/// (resends at 1, 2, 4, 8 and 16 s within the 30 s `handshake_timeout_secs`),
/// and each hop then forwards a changed filter after a 500 ms debounce
/// (`node.bloom.update_debounce_ms`), so 30 s after the first link comes up
/// covers the rest of the first links and a few hops of propagation behind
/// them. The value has no measured basis. The cost: inside the hold a sender
/// behind a gateway can fill the held-destination table, which the age bound
/// then releases.
const BLOOM_CONVERGENCE_HOLD: Duration = Duration::from_secs(30);

/// The datagrams held for one destination, with the key the adapter sent them
/// to: a refusal names it, and the destination's node address does not lead
/// back to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldTun {
    /// The destination's key.
    pub peer: PeerKey,
    /// The datagrams, oldest first.
    pub payloads: VecDeque<Vec<u8>>,
}

impl HeldTun {
    /// Nothing yet, for `peer`.
    fn new(peer: PeerKey) -> Self {
        let payloads = VecDeque::new();
        Self { peer, payloads }
    }
}

/// Why what is held for a destination is sent now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    /// Its session came up, or carries traffic. If a send fails, the route is
    /// looked for and what is left waits for it.
    Up,
    /// The lookup for the route was answered. If a send fails after that, no
    /// other lookup is started: the host is answered.
    Lookup,
}

/// One flush: the node sends what is held for `dest`, in order, for as long as
/// [`TunHold::sent`] says, and then asks [`TunHold::flushed`] what becomes of the
/// rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "what is held is only sent by carrying this out"]
pub struct Flush {
    /// The destination.
    pub dest: NodeAddr,
    /// The longest payload its path carries, as it was when the flush began.
    pub limit: u16,
    /// Why it is flushed.
    pub after: After,
}

/// What becomes of the datagrams that a flush left, the refused one first. They
/// are no longer held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Left {
    /// The route may be lost: look for it, and ask [`TunHold::unsent`] what
    /// becomes of them by what that comes to.
    Seek(HeldTun),
    /// The lookup for the route is over, and they still cannot be sent: the host
    /// is answered.
    Answer(HeldTun),
}

/// The table was full, so nothing was held for a new destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "a datagram was not held; a caller that leaves it dropped says why"]
pub struct Full {
    /// Whether this is the first refusal since the table last had room for a
    /// while, the one to warn of.
    pub first: bool,
}

/// What a lookup for a destination whose session could not be opened came to,
/// and what else the node knows of a way there.
#[derive(Clone, Copy, Debug)]
pub struct Sought {
    /// What asking for the route came to.
    pub lookup: LookupOutcomeKind,
    /// Whether the node has any peer.
    pub has_peers: bool,
    /// Whether the destination is a direct peer or has a next hop, so that the
    /// session's setup failed on its send, not for want of a route.
    pub routed: bool,
}

/// What became of a datagram whose session could not be opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unopened {
    /// Nothing is working to reach the destination. The host is answered for
    /// what was held for it, and then for `payload`.
    Answer {
        /// What was held.
        released: Option<HeldTun>,
        /// The datagram.
        payload: Vec<u8>,
    },
    /// It is dropped unanswered, for a retransmit to try again: there is a
    /// route, and only the setup failed.
    Dropped,
    /// It is held.
    Held,
    /// It is dropped: the table was full.
    Full(Full),
}

/// What became of datagrams whose send on an established session failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unsent {
    /// Nothing is working to find the route again: the host is answered.
    Answer(HeldTun),
    /// They are held again.
    Held,
    /// The table was full: the host is answered.
    Full(HeldTun, Full),
}

/// What a tick released for one destination, for the host to be answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stranded {
    /// The destination.
    pub dest: NodeAddr,
    /// What was held for it.
    pub held: HeldTun,
    /// Whether it was past its age. Otherwise nothing was working to reach it.
    pub aged: bool,
}

/// What to do with a datagram that no session can carry now.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Fate {
    /// Hold it: a lookup is pending, or routing may still be converging.
    Hold,
    /// Answer it as having no route: nothing is working to reach it.
    Answer,
    /// Drop it unanswered: the session's setup failed on the link rather than
    /// for want of a route, and a retransmit retries it.
    Drop,
}

/// Decide a datagram's fate from what a lookup for its route came to.
///
/// `Sent` and `Deduplicated` mean a lookup is pending and its timeout
/// releases what is held. The others mean no lookup is running: it is held
/// only while the routing hold applies, since the filter or tree that would
/// reach the target may still be arriving. `Suppressed` is held inside the
/// hold because, with backoff enabled, the first datagram's bloom miss records
/// a failure and its retransmit is then suppressed.
///
/// `routed` is [`Sought::routed`]. A tree-only lookup cannot vouch for a
/// non-tree neighbour or a destination reached by tree coordinates, so outside
/// the hold such a datagram is dropped rather than answered: the failure may
/// pass, and the next retransmit retries.
fn fate(lookup: LookupOutcomeKind, in_hold: bool, routed: bool) -> Fate {
    match lookup {
        LookupOutcomeKind::Sent | LookupOutcomeKind::Deduplicated => Fate::Hold,
        LookupOutcomeKind::BloomMiss
        | LookupOutcomeKind::ZeroFanout
        | LookupOutcomeKind::Suppressed => {
            if in_hold {
                Fate::Hold
            } else if routed {
                Fate::Drop
            } else {
                Fate::Answer
            }
        }
    }
}

/// Whether routing information may still be arriving: the node has no peers,
/// or gained its first one less than [`BLOOM_CONVERGENCE_HOLD`] ago.
struct RoutingHold<I> {
    /// When the node was first seen with peers after having none.
    peers_since: Option<I>,
}

impl<I: Instant> RoutingHold<I> {
    /// Whether the hold applies at `now`, having noted whether the node has
    /// peers. Going from none to some starts it; having none clears the start,
    /// so the next peer arms it again.
    fn active(&mut self, has_peers: bool, now: I) -> bool {
        if !has_peers {
            self.peers_since = None;
            return true;
        }
        let since = *self.peers_since.get_or_insert(now);
        now.saturating_duration_since(since) < BLOOM_CONVERGENCE_HOLD
    }
}

/// When a destination's age started.
#[derive(Copy, Clone, Debug)]
struct Age<I> {
    /// When the destination was first held, or when the latest lookup or
    /// session that can settle it started.
    since: I,
    /// Whether a lookup has already restarted the age since the destination
    /// was first held.
    looked_up: bool,
}

impl<I: Instant> Age<I> {
    /// The age of a destination first held at `now`.
    fn new(now: I) -> Self {
        Self {
            since: now,
            looked_up: false,
        }
    }

    /// Count from `now` if asking for the route at `now` started work that can
    /// settle the destination.
    ///
    /// Riding a pending lookup does so only once per held destination: the
    /// lookup started before the datagram, so a later one riding it adds no
    /// new work, and restarting on each would let a stream of datagrams hold
    /// the destination for as long as the lookup is stalled.
    fn sought(&mut self, lookup: LookupOutcomeKind, now: I) {
        let started = match lookup {
            LookupOutcomeKind::Sent => true,
            LookupOutcomeKind::Deduplicated => !self.looked_up,
            LookupOutcomeKind::BloomMiss
            | LookupOutcomeKind::ZeroFanout
            | LookupOutcomeKind::Suppressed => false,
        };
        if started {
            self.since = now;
            self.looked_up = true;
        }
    }
}

/// The IPv6 adapter's datagrams held for a destination, on instants of type
/// `I`.
pub struct TunHold<I> {
    /// What is held for each destination. Each has an age, and at least one
    /// datagram, except where none may be held for one ([`HoldLimits::per_dest`] of
    /// 0): those put back after a failed send are then dropped, and the queue stays
    /// empty until the next datagram, flush or release.
    queues: BTreeMap<NodeAddr, HeldTun>,
    /// The age of each. Monotonic, so a step of the wall clock neither
    /// underflows an age nor releases every destination at once.
    ages: BTreeMap<NodeAddr, Age<I>>,
    /// Whether routing information may still be arriving, which keeps
    /// datagrams to destinations no filter reaches held rather than answered.
    routing: RoutingHold<I>,
    /// The log latch of the bound on destinations.
    bound_log: BoundLog<I>,
    /// How often that bound refused a new destination.
    refused: u64,
}

impl<I: Instant> Default for TunHold<I> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I: Instant> TunHold<I> {
    /// Nothing held, on a node that has had no peer.
    pub fn new() -> Self {
        Self {
            queues: BTreeMap::new(),
            ages: BTreeMap::new(),
            routing: RoutingHold { peers_since: None },
            bound_log: BoundLog::default(),
            refused: 0,
        }
    }

    /// Hold `payload` for `dest`, whose key is `peer`, until its session
    /// carries it. When the destination has all that may be held for one, the
    /// oldest goes. When it is new and the table is full, `payload` is dropped.
    pub fn hold(
        &mut self,
        dest: NodeAddr,
        peer: PeerKey,
        payload: Vec<u8>,
        limits: HoldLimits,
        now: I,
    ) -> Result<(), Full> {
        self.admit(&dest, limits)?;
        let queue = self.queues.entry(dest).or_insert_with(|| {
            self.ages.insert(dest, Age::new(now));
            HeldTun::new(peer)
        });
        limits.push(&mut queue.payloads, payload);
        Ok(())
    }

    /// This node has started a session to `dest`: what is held for it is aged
    /// from `now`.
    pub fn session_started(&mut self, dest: &NodeAddr, now: I) {
        if self.queues.contains_key(dest) {
            self.ages.entry(*dest).or_insert(Age::new(now)).since = now;
        }
    }

    /// Decide what becomes of `payload`, whose session to `dest` could not be
    /// opened, by what a lookup for the route came to. What is held behind a
    /// lookup is aged from it, not from a datagram held earlier inside the
    /// routing hold.
    #[must_use]
    pub fn unopened(
        &mut self,
        dest: NodeAddr,
        peer: PeerKey,
        payload: Vec<u8>,
        sought: Sought,
        limits: HoldLimits,
        now: I,
    ) -> Unopened {
        let in_hold = self.routing.active(sought.has_peers, now);
        match fate(sought.lookup, in_hold, sought.routed) {
            Fate::Answer => Unopened::Answer {
                released: self.release(&dest),
                payload,
            },
            Fate::Drop => Unopened::Dropped,
            Fate::Hold => match self.hold(dest, peer, payload, limits, now) {
                Ok(()) => {
                    self.sought(&dest, sought.lookup, now);
                    Unopened::Held
                }
                Err(full) => Unopened::Full(full),
            },
        }
    }

    /// Send what is held for `dest`, if anything is, on its session, which is up.
    /// `limit` is the longest payload the path carries, by which the whole flush
    /// goes.
    pub fn flush(&self, dest: NodeAddr, limit: u16, after: After) -> Option<Flush> {
        self.holds(&dest).then_some(Flush { dest, limit, after })
    }

    /// Take the datagram that a flush sends to `dest` now, with the destination's
    /// key, to make it ready to be sent, or `None` when nothing is left. A queue
    /// that was left empty ends here, with its age. The datagram's place stays
    /// first in the queue and empty until [`Self::ready`] gives it back, so nothing
    /// may wait in between.
    #[must_use]
    pub fn first(&mut self, dest: &NodeAddr) -> Option<(PeerKey, Vec<u8>)> {
        let queue = self.queues.get_mut(dest)?;
        let Some(first) = queue.payloads.front_mut() else {
            self.queues.remove(dest);
            self.ages.remove(dest);
            return None;
        };
        Some((queue.peer, take(first)))
    }

    /// Give back the datagram that [`Self::first`] took for `dest`, as it was made
    /// ready. It is held so until all of it has gone, and if it cannot be sent.
    pub fn ready(&mut self, dest: &NodeAddr, payload: Vec<u8>) {
        let queue = self.queues.get_mut(dest);
        if let Some(first) = queue.and_then(|queue| queue.payloads.front_mut()) {
            *first = payload;
        }
    }

    /// Say whether a flush to `dest` goes on after a piece of the first datagram
    /// was `taken` or refused, where `left` more pieces of that datagram follow:
    /// with the next of them or, after the last, with what is first then. An
    /// answer to the host for the datagram is as good as its last piece taken.
    /// With nothing left the queue and its age end.
    ///
    /// Part of a datagram is no use to the destination, which drops it at its
    /// reassembly timeout, so with a piece that is refused all of its datagram
    /// is left, and what is behind it keeps its order.
    pub fn sent(&mut self, dest: &NodeAddr, left: usize, taken: bool) -> ControlFlow<()> {
        if !taken && !node_fault!(HeldPiecesGoOn) {
            return ControlFlow::Break(());
        }
        if left == 0
            && let Some(queue) = self.queues.get_mut(dest)
        {
            queue.payloads.pop_front();
            if queue.payloads.is_empty() {
                self.queues.remove(dest);
                self.ages.remove(dest);
            }
        }
        ControlFlow::Continue(())
    }

    /// Decide what becomes of what `flush` left: `end` is a break if a send was
    /// refused, and otherwise nothing is left.
    #[must_use]
    pub fn flushed(&mut self, flush: Flush, end: ControlFlow<()>) -> Option<Left> {
        if end.is_continue() {
            return None;
        }
        match flush.after {
            After::Lookup if !node_fault!(AnsweredFlushSeeks) => {
                self.release(&flush.dest).map(Left::Answer)
            }
            After::Lookup | After::Up => self.forget(&flush.dest).map(Left::Seek),
        }
    }

    /// Decide what becomes of `unsent`, whose send on `dest`'s established
    /// session failed. `lookup` is what the lookup that a lost route starts
    /// came to, or `None` when there is still a next hop.
    ///
    /// They are held at the head of the queue behind a lookup, as a datagram to
    /// a destination with no session is. When none will run and routing has
    /// converged, nothing would send them, so they are answered. A send that
    /// failed with a next hop in place was not for want of a route: they are
    /// held for the next send that succeeds, or until their age is up.
    #[must_use]
    pub fn unsent(
        &mut self,
        dest: NodeAddr,
        unsent: HeldTun,
        lookup: Option<LookupOutcomeKind>,
        has_peers: bool,
        limits: HoldLimits,
        now: I,
    ) -> Unsent {
        let in_hold = self.routing.active(has_peers, now);
        if lookup.is_some_and(|lookup| fate(lookup, in_hold, false) == Fate::Answer) {
            return Unsent::Answer(unsent);
        }
        if let Err(full) = self.admit(&dest, limits) {
            return Unsent::Full(unsent, full);
        }
        self.ages.entry(dest).or_insert(Age::new(now));
        let HeldTun { peer, mut payloads } = unsent;
        let queue = self
            .queues
            .entry(dest)
            .or_insert_with(|| HeldTun::new(peer));
        payloads.append(&mut queue.payloads);
        let over = payloads.len().saturating_sub(limits.per_dest);
        payloads.drain(..over);
        queue.payloads = payloads;
        if let Some(lookup) = lookup {
            self.sought(&dest, lookup, now);
        }
        Unsent::Held
    }

    /// Give up what is held for `dest`, and its age: nothing will send it, and
    /// the host is answered.
    #[must_use]
    pub fn release(&mut self, dest: &NodeAddr) -> Option<HeldTun> {
        self.ages.remove(dest);
        self.forget(dest)
    }

    /// Give up what is held for `dest`, for which no session is being opened
    /// after its lookup ended, as [`Self::release`] does, unless there is a
    /// `session` to it in any state: that one's start or end settles it.
    #[must_use]
    pub fn orphaned(&mut self, dest: &NodeAddr, session: bool) -> Option<HeldTun> {
        if session {
            return None;
        }
        self.release(dest)
    }

    /// Give up what is held for `dest`, whose lookup or idle session has ended,
    /// and leave its age to the next tick.
    #[must_use]
    pub fn forget(&mut self, dest: &NodeAddr) -> Option<HeldTun> {
        self.queues.remove(dest)
    }

    /// Release what is held for a destination that nothing is still working to
    /// reach, or that is older than `max_age`. `live` says whether something is
    /// working to reach one. Inside the routing hold no destination is released
    /// for being not live; the age applies always.
    ///
    /// The second value says that the table has had room again for a while, and
    /// how often it was full before that.
    #[must_use]
    pub fn tick(
        &mut self,
        limits: HoldLimits,
        max_age: Duration,
        has_peers: bool,
        now: I,
        live: impl Fn(&NodeAddr) -> bool,
    ) -> (Vec<Stranded>, Option<u64>) {
        let in_hold = self.routing.active(has_peers, now);
        // An age whose queue was given up goes.
        self.ages.retain(|dest, _| self.queues.contains_key(dest));

        let stranded = |(dest, age): (&NodeAddr, &Age<I>)| {
            let aged = now.saturating_duration_since(age.since) > max_age;
            (aged || !live(dest) && !in_hold).then_some((*dest, aged))
        };
        let gone: Vec<(NodeAddr, bool)> = self.ages.iter().filter_map(stranded).collect();
        let released = gone
            .into_iter()
            .filter_map(|(dest, aged)| {
                let held = self.release(&dest)?;
                Some(Stranded { dest, held, aged })
            })
            .collect();
        let at_bound = self.queues.len() >= limits.dests;
        (released, self.bound_log.tick(at_bound, now))
    }

    /// Whether anything is held for `dest`.
    pub fn holds(&self, dest: &NodeAddr) -> bool {
        self.queues.contains_key(dest)
    }

    /// How many datagrams are held for `dest`, or `None` if it has no queue.
    pub fn count(&self, dest: &NodeAddr) -> Option<usize> {
        self.queues.get(dest).map(|queue| queue.payloads.len())
    }

    /// How many destinations have datagrams held.
    pub fn len(&self) -> usize {
        self.queues.len()
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }

    /// How many datagrams are held in all.
    pub fn total(&self) -> usize {
        let queues = self.queues.values();
        queues.map(|queue| queue.payloads.len()).sum()
    }

    /// How often a datagram to a new destination was not held because the
    /// table was full.
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// Whether `dest` may have a queue. A refusal is counted.
    fn admit(&mut self, dest: &NodeAddr, limits: HoldLimits) -> Result<(), Full> {
        if limits.admit(&self.queues, dest) {
            return Ok(());
        }
        self.refused += 1;
        let first = self.bound_log.refused(1);
        Err(Full { first })
    }

    /// Note at `now` what asking for the route to `dest`, which has a queue,
    /// came to.
    fn sought(&mut self, dest: &NodeAddr, lookup: LookupOutcomeKind, now: I) {
        let age = self.ages.entry(*dest).or_insert(Age::new(now));
        age.sought(lookup, now);
    }
}

/// What a test plants or reads that no event gives it.
#[cfg(any(test, feature = "test-hooks"))]
impl<I: Instant> TunHold<I> {
    /// Put `payload` behind what is held for `dest` whatever the limits.
    pub fn plant(&mut self, dest: NodeAddr, peer: PeerKey, payload: Vec<u8>, now: I) {
        self.ages.entry(dest).or_insert(Age::new(now));
        let queue = self
            .queues
            .entry(dest)
            .or_insert_with(|| HeldTun::new(peer));
        queue.payloads.push_back(payload);
    }

    /// What is held for each destination.
    pub fn iter(&self) -> impl Iterator<Item = (&NodeAddr, &HeldTun)> {
        self.queues.iter()
    }

    /// When the age of each destination started, and whether a lookup has
    /// restarted it.
    pub fn ages(&self) -> impl ExactSizeIterator<Item = (&NodeAddr, I, bool)> {
        let ages = self.ages.iter();
        ages.map(|(dest, age)| (dest, age.since, age.looked_up))
    }

    /// When the age of `dest` started.
    pub fn since(&self, dest: &NodeAddr) -> Option<I> {
        self.ages.get(dest).map(|age| age.since)
    }

    /// Move the start of `dest`'s age, if it has one, back by `by`.
    pub fn backdate(&mut self, dest: &NodeAddr, by: Duration) {
        if let Some(age) = self.ages.get_mut(dest) {
            age.since = back(age.since, by);
        }
    }

    /// Whether the routing hold applies at `now`, having noted whether the node
    /// has peers.
    pub fn in_hold(&mut self, has_peers: bool, now: I) -> bool {
        self.routing.active(has_peers, now)
    }

    /// Move the start of the routing hold back by `by`, so that a test can
    /// stand outside it without waiting.
    pub fn backdate_routing(&mut self, by: Duration) {
        self.routing.peers_since = self.routing.peers_since.map(|since| back(since, by));
    }
}

/// `by` before `at`.
#[cfg(any(test, feature = "test-hooks"))]
fn back<I: Instant>(at: I, by: Duration) -> I {
    at.checked_sub(by).expect("the clock has run for longer")
}

#[cfg(test)]
#[path = "tests/tun.rs"]
mod tests;
