//! The node's relay subscriptions: the two it opens at start (traversal
//! signals addressed to it on its DM relays, and every advert on its advert
//! relays), and the retry of a subscribe that failed, after 2 s, doubling
//! to 60 s. The subscription ids are fixed when the book is made, so a
//! retry names the subscriptions the first attempt did.
//!
//! A relay may end a subscription it took, with CLOSED. [`Reopens`] keeps
//! what each relay closed and when to ask that relay for it again, on the
//! same waits, one per relay.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use fips_core::time::{Instant, deadline};
use nostr::types::RelayUrl;

use super::params::{SUBSCRIBE_RETRY_FIRST, SUBSCRIBE_RETRY_MAX};
use super::rendezvous::io::{ReqId, SubId};

/// Where the start-up sequence stands: subscribe, then publish the inbox
/// relay list, then either done or a retry of the whole sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The subscribe `ReqId` is running.
    Subscribing(ReqId),
    /// The subscribe ended, accepted or not, and the inbox relay list is
    /// being published.
    Publishing { subscribed: bool },
    /// The subscribe failed; the sequence runs again at the retry deadline.
    Waiting,
    /// Subscribed; nothing more to do.
    Subscribed,
}

/// The subscriptions and the start-up sequence's state.
#[derive(Debug)]
pub struct Book<I> {
    /// The traversal signals addressed to this node.
    pub signals: SubId,
    /// Every advert.
    pub adverts: SubId,
    phase: Phase,
    retry_delay: Duration,
    retry_at: Option<I>,
}

impl<I: Instant> Book<I> {
    /// The book for the subscriptions `signals` and `adverts`, whose first
    /// subscribe is `req`.
    pub fn new(signals: SubId, adverts: SubId, req: ReqId) -> Self {
        Self {
            signals,
            adverts,
            phase: Phase::Subscribing(req),
            retry_delay: SUBSCRIBE_RETRY_FIRST,
            retry_at: None,
        }
    }

    /// A retry's subscribe, `req`, is running.
    pub fn retrying(&mut self, req: ReqId) {
        self.phase = Phase::Subscribing(req);
    }

    /// The subscribe `req` ended, accepted or not. Returns whether it was
    /// the one running.
    pub fn subscribed(&mut self, req: ReqId, accepted: bool) -> bool {
        if self.phase != Phase::Subscribing(req) {
            return false;
        }
        self.phase = Phase::Publishing {
            subscribed: accepted,
        };
        true
    }

    /// The inbox relay list publish after a subscribe ended at `now`.
    /// Returns whether the subscribe had been accepted; if not, the retry
    /// is set, each one waiting twice as long as the last, up to 60 s.
    pub fn published(&mut self, now: I) -> bool {
        let Phase::Publishing { subscribed } = self.phase else {
            return false;
        };
        if subscribed {
            self.phase = Phase::Subscribed;
            return true;
        }
        self.phase = Phase::Waiting;
        self.retry_at = Some(deadline(now, self.retry_delay));
        self.retry_delay = self.retry_delay.saturating_mul(2).min(SUBSCRIBE_RETRY_MAX);
        false
    }

    /// Whether the retry is due at `now`; if so, it is taken.
    pub fn retry_due(&mut self, now: I) -> bool {
        if self.retry_at.is_some_and(|at| at <= now) {
            self.retry_at = None;
            true
        } else {
            false
        }
    }

    /// The retry deadline, while one is set.
    pub fn deadline(&self) -> Option<I> {
        self.retry_at
    }
}

/// What one relay closed, and its wait.
#[derive(Debug)]
struct Closed<I> {
    /// The subscriptions waiting to be opened again, each with the relay's
    /// reason while it is still to be logged.
    subs: BTreeMap<SubId, Option<String>>,
    /// The wait before they are, or the last one while none is waiting.
    wait: Duration,
    /// When they are.
    at: Option<I>,
    /// The reopening running, and what it opens.
    running: Option<(ReqId, Vec<SubId>)>,
    /// When a subscription this relay took again has stood long enough for
    /// its next CLOSED to start from the first wait.
    steady_at: Option<I>,
}

/// The subscriptions relays closed. A relay waits 2 s, then twice as long
/// each time up to 60 s, and starts from 2 s again once what it took has
/// stood for 60 s: a relay that takes a subscription and closes it at once
/// is not asked every 2 s.
#[derive(Debug)]
pub struct Reopens<I> {
    relays: BTreeMap<RelayUrl, Closed<I>>,
}

impl<I: Instant> Reopens<I> {
    /// Nothing closed.
    pub fn new() -> Self {
        Self {
            relays: BTreeMap::new(),
        }
    }

    /// `relay` closed `sub` at `now`; `unlogged` is its reason, if that is
    /// to be logged only when the wait ends. Returns the wait, or `None`
    /// when `sub` was already waiting on that relay.
    pub fn closed(
        &mut self,
        relay: &RelayUrl,
        sub: SubId,
        unlogged: Option<String>,
        now: I,
    ) -> Option<Duration> {
        let closed = self.relays.entry(relay.clone()).or_insert(Closed {
            subs: BTreeMap::new(),
            wait: Duration::ZERO,
            at: None,
            running: None,
            steady_at: None,
        });
        if closed.subs.contains_key(&sub) {
            return None;
        }
        closed.subs.insert(sub, unlogged);
        Some(closed.wait_from(now))
    }

    /// `relay` holds `sub` again at `now`, because the client asked for it
    /// itself after authenticating.
    pub fn held(&mut self, relay: &RelayUrl, sub: SubId, now: I) {
        let Some(closed) = self.relays.get_mut(relay) else {
            return;
        };
        // Only a CLOSED that asked for authentication is answered by the
        // client. Taking any other back here would let a relay that
        // alternates the two messages have each CLOSED logged.
        if !matches!(closed.subs.get(&sub), Some(Some(_))) {
            return;
        }
        closed.subs.remove(&sub);
        if closed.subs.is_empty() {
            closed.at = None;
            closed.steady_at = Some(deadline(now, SUBSCRIBE_RETRY_MAX));
        }
    }

    /// A relay whose wait is over at `now`.
    pub fn due(&self, now: I) -> Option<RelayUrl> {
        self.relays
            .iter()
            .find(|(_, closed)| closed.deadline().is_some_and(|at| at <= now))
            .map(|(relay, _)| relay.clone())
    }

    /// `req` is opening what `relay` closed again. Returns that, each with
    /// its reason if it is still to be logged.
    pub fn reopening(
        &mut self,
        relay: &RelayUrl,
        req: ReqId,
        now: I,
    ) -> BTreeMap<SubId, Option<String>> {
        let Some(closed) = self.relays.get_mut(relay) else {
            return BTreeMap::new();
        };
        let subs = core::mem::take(&mut closed.subs);
        closed.at = None;
        closed.running = Some((req, subs.keys().copied().collect()));
        closed.steady_at = Some(deadline(now, SUBSCRIBE_RETRY_MAX));
        subs
    }

    /// The reopening `req` was sent to its relay.
    pub fn reopened(&mut self, req: ReqId) {
        let _ = self.ended(req);
    }

    /// The reopening `req` failed at `now`. Returns its relay and the wait
    /// before the next.
    pub fn failed(&mut self, req: ReqId, now: I) -> Option<(RelayUrl, Duration)> {
        let (relay, closed, subs) = self.ended(req)?;
        for sub in subs {
            closed.subs.entry(sub).or_insert(None);
        }
        Some((relay.clone(), closed.wait_from(now)))
    }

    /// Take the reopening `req` off its relay's entry.
    fn ended(&mut self, req: ReqId) -> Option<(&RelayUrl, &mut Closed<I>, Vec<SubId>)> {
        self.relays.iter_mut().find_map(|(relay, closed)| {
            let (_, subs) = closed.running.take_if(|(running, _)| *running == req)?;
            Some((relay, closed, subs))
        })
    }

    /// The next relay's deadline.
    pub fn deadline(&self) -> Option<I> {
        self.relays.values().filter_map(Closed::deadline).min()
    }
}

impl<I: Instant> Closed<I> {
    /// When the wait ends, unless a reopening is still running.
    fn deadline(&self) -> Option<I> {
        self.at.filter(|_| self.running.is_none())
    }

    /// The wait running, or the next one, started at `now`.
    fn wait_from(&mut self, now: I) -> Duration {
        if self.at.is_none() {
            let steady = self.steady_at.take().is_some_and(|at| at <= now);
            self.wait = if steady || self.wait.is_zero() {
                SUBSCRIBE_RETRY_FIRST
            } else {
                self.wait.saturating_mul(2).min(SUBSCRIBE_RETRY_MAX)
            };
            self.at = Some(deadline(now, self.wait));
        }
        self.wait
    }
}
