//! The node's probes: the jobs behind the `probe` diagnostic, and which of
//! them may open a session to its target.
//!
//! [`Probes`] alone changes this state, and only decides, on the stage machine
//! of [`crate::proto::probe`]. It is told what happened and what the shell
//! read of the node, and returns what is to be done, in order, as
//! [`ProbeEffect`]s. It reads no clock and no other part of the node, sends
//! nothing and logs nothing: a line leaves it as a [`ProbeNote`].
//! `handlers/probe.rs` reads the node, has the work queue (`work.rs`) carry
//! the effects out, and logs the notes.
//!
//! A job stays here while its effects are carried out, so one whose event is
//! dropped at an await is stepped again at the next tick.

use std::collections::{BTreeMap, HashSet};

use secp256k1::PublicKey;

use super::session::SessionInstant;
use super::work::Effect;
use crate::proto::probe::{
    Budgets, LeftIntact, LookupOutcomeKind, MAX_CONCURRENT_PROBES, NoHopReason, Observation,
    Preflight, Probe, ProbeAction, REAP_MS,
};
use crate::time::HostInstant;
use fips_core::identity::{NodeAddr, PeerIdentity};

/// What a probe asks the node to do.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(in crate::node) struct ProbeEffect {
    /// The probe that asks.
    pub id: u64,
    pub target: NodeAddr,
    pub ask: ProbeAsk,
}

/// The kinds of [`ProbeEffect`], each done to the probe's target.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(in crate::node) enum ProbeAsk {
    /// Read what the probe goes by, for an event at this time: the answer is
    /// [`ProbeAnswer::Seen`].
    Observe { now_ms: u64, route_now: HostInstant },
    /// Look the target up, if nothing holds that back:
    /// [`ProbeAnswer::LookupStarted`].
    StartLookup,
    /// Open a session to the target, whose key this is, if there is none and
    /// the table has room: one of the `Session` answers.
    OpenSession(PublicKey),
    /// Send the coordinates on the session. That it failed changes nothing.
    SendWarmup,
    /// Remove the session, with the path MTU it learned.
    CloseSession,
    /// Log this.
    Note(ProbeNote),
}

/// A line for the log. `handlers/probe.rs` has the text of each.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(in crate::node) enum ProbeNote {
    /// There was a session where the probe was to open one.
    Declined,
    /// The session the probe opened is left for the idle timeout to close.
    LeftToIdle,
    /// The session the probe opened is left for the target's handshake to
    /// complete.
    LeftToTarget,
    /// The probe is over.
    Finished,
}

/// What came of a [`ProbeEffect`].
pub(in crate::node) enum ProbeAnswer {
    /// It is done, and there is nothing to tell.
    Done,
    /// What there was to see.
    Seen(Box<Seen>),
    /// What the lookup came to, and how many peers were asked if it started.
    LookupStarted(LookupOutcomeKind, Option<usize>),
    /// The session is there, created then.
    SessionOpened(Option<SessionInstant>),
    /// No session could be opened, for this reason.
    SessionRefused(String),
    /// There was a session already.
    SessionPresent,
}

/// What the shell read of the node for a probe.
pub(in crate::node) struct Seen {
    /// What the stage machine is stepped by. The shell leaves out what only
    /// the probe knows: how its lookup and its session went, and whether the
    /// session is its own.
    pub observation: Observation,
    /// The attempt the target's lookup is at, if one is in flight.
    pub attempt: Option<u8>,
    pub session: Option<SessionFacts>,
}

/// What a probe tells its own session from another by, and whether it may
/// remove it.
#[derive(Clone, Copy)]
pub(in crate::node) struct SessionFacts {
    pub created: SessionInstant,
    pub initiator: bool,
    pub established: bool,
    /// How many of the target's own setups the entry holds.
    pub candidates: usize,
    pub usage: Usage,
}

/// When application data last moved on a session, and the packets and bytes
/// that have.
pub(in crate::node) type Usage = (SessionInstant, (u64, u64, u64, u64));

impl Effect for ProbeEffect {
    /// The effect: an answer is read by what was asked.
    type Asker = Self;

    fn asker(&self) -> Self {
        *self
    }
}

/// One probe, with what its stage machine does not hold.
pub(crate) struct ProbeJob {
    id: u64,
    target: NodeAddr,
    pubkey: PublicKey,
    npub: String,
    probe: Probe,
    /// Set only while this job holds the claim to its target.
    holds_claim: bool,
    /// When the session opened for this job was created. That it is still the
    /// same one is an equality with this and not a comparison with the start:
    /// a `>=` would admit an entry that replaced it.
    owned_created_at: Option<SessionInstant>,
    /// The session's use when it was first seen established. Any later use is
    /// real traffic, and the session is then no longer the probe's to remove.
    usage_at_establish: Option<Usage>,
    lookup_outcome: Option<LookupOutcomeKind>,
    lookup_fanout: Option<usize>,
    lookup_attempts: Option<u8>,
    session_error: Option<String>,
    /// Why a session the stage machine had decided to end was left in place.
    /// The report then says that it was.
    teardown_refused: Option<LeftIntact>,
    reap_at_ms: Option<u64>,
}

impl ProbeJob {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn target(&self) -> &NodeAddr {
        &self.target
    }

    pub(crate) fn npub(&self) -> &str {
        &self.npub
    }

    pub(crate) fn probe(&self) -> &Probe {
        &self.probe
    }

    pub(crate) fn lookup_attempts(&self) -> Option<u8> {
        self.lookup_attempts
    }

    pub(crate) fn teardown_refused(&self) -> Option<LeftIntact> {
        self.teardown_refused
    }

    fn effect(&self, ask: ProbeAsk) -> ProbeEffect {
        ProbeEffect {
            id: self.id,
            target: self.target,
            ask,
        }
    }

    /// `session` if it is this probe's to remove: the one opened for it, with
    /// this node still the initiator, and not used since. Otherwise why it is
    /// left in place, or `None` if it is gone. An operator asking why a session
    /// is still there needs to be told which of the causes it was.
    fn own(&self, session: Option<SessionFacts>) -> Result<SessionFacts, Option<LeftIntact>> {
        let created = self.owned_created_at.ok_or(LeftIntact::Preexisting)?;
        let session = session.ok_or(None)?;
        if session.created != created || !session.initiator {
            return Err(Some(LeftIntact::Replaced));
        }
        match self.usage_at_establish {
            Some(usage) if session.usage != usage => Err(Some(LeftIntact::AdoptedByTraffic)),
            _ => Ok(session),
        }
    }

    /// Step the probe by what was `seen` for it.
    fn observed(&mut self, seen: Seen, claims: &mut HashSet<NodeAddr>) -> Vec<ProbeEffect> {
        let mut observation = seen.observation;
        let own = self.own(seen.session);
        if let Ok(own) = own
            && own.established
        {
            self.usage_at_establish.get_or_insert(own.usage);
        }
        self.lookup_attempts = seen.attempt.or(self.lookup_attempts);
        observation.session_is_ours = own.is_ok();
        observation.lookup_outcome = self.lookup_outcome.take();
        observation.lookup_fanout = self.lookup_fanout.take();
        observation.session_error = self.session_error.take();
        if observation.path.as_ref().is_some_and(|p| !p.same_root) {
            observation.no_hop_reason = Some(NoHopReason::DisjointTrees);
        }
        let actions = self.probe.step(&observation);
        self.act(actions, seen.session, observation.now_ms, claims)
    }

    /// What the stage machine's `actions` come to, the target's session being
    /// `session`. A probe that is over gives up its place in `claims`.
    fn act(
        &mut self,
        actions: Vec<ProbeAction>,
        session: Option<SessionFacts>,
        now_ms: u64,
        claims: &mut HashSet<NodeAddr>,
    ) -> Vec<ProbeEffect> {
        let mut effects = Vec::new();
        for action in actions {
            let ask = match action {
                ProbeAction::InitiateLookup => Some(ProbeAsk::StartLookup),
                ProbeAction::OpenSession => Some(ProbeAsk::OpenSession(self.pubkey)),
                ProbeAction::SendWarmup => Some(ProbeAsk::SendWarmup),
                ProbeAction::TeardownSession => self.end_session(session),
                ProbeAction::Finish => {
                    self.reap_at_ms = Some(now_ms + REAP_MS);
                    if std::mem::take(&mut self.holds_claim) {
                        claims.remove(&self.target);
                    }
                    Some(ProbeAsk::Note(ProbeNote::Finished))
                }
            };
            effects.extend(ask.map(|ask| self.effect(ask)));
        }
        effects
    }

    /// End the probe's hold on the session it opened: remove it, or leave it
    /// in place and keep why.
    ///
    /// An established session is left for the idle timeout to close on both
    /// nodes. No message ends the target's end, so removing ours would leave
    /// the target holding a session whose every frame, its own probe's reports
    /// included, this node drops as belonging to an unknown session.
    ///
    /// A session whose handshake never completed is removed, unless it holds
    /// a candidate the target's own setup opened. The target can be
    /// established while this end is not only by having completed its own
    /// setup on this node's answer, and removing the entry would drop the
    /// msg3 that completes it here. The entry is left to its rekey machine,
    /// as at the handshake timeout: the target's msg3 completes the
    /// candidate and this node's unanswered attempt gives way to it, and if
    /// no msg3 comes the machine ends the attempt and the candidate on their
    /// own deadlines and closes the entry.
    fn end_session(&mut self, session: Option<SessionFacts>) -> Option<ProbeAsk> {
        let (left, ask) = match self.own(session) {
            Err(left) => (left, None),
            Ok(own) if own.established => (
                Some(LeftIntact::IdleTimeout),
                Some(ProbeAsk::Note(ProbeNote::LeftToIdle)),
            ),
            Ok(own) if own.candidates > 0 => (
                Some(LeftIntact::Replaced),
                Some(ProbeAsk::Note(ProbeNote::LeftToTarget)),
            ),
            Ok(_) => (None, Some(ProbeAsk::CloseSession)),
        };
        self.teardown_refused = left;
        ask
    }
}

/// The node's probes.
pub(in crate::node) struct Probes {
    jobs: BTreeMap<u64, ProbeJob>,
    /// The targets a probe may open a session to, one probe each. It is what
    /// stops two probes started between ticks from both taking ownership of
    /// one target's session: the first holds the claim, and the second goes by
    /// that session as by any other that was there before it.
    claims: HashSet<NodeAddr>,
    next_id: u64,
}

impl Probes {
    pub(in crate::node) fn new() -> Self {
        Self {
            jobs: BTreeMap::new(),
            claims: HashSet::new(),
            next_id: 1,
        }
    }

    /// The probe `id`, until its report has been given or it is forgotten.
    pub(in crate::node) fn job(&self, id: u64) -> Option<&ProbeJob> {
        self.jobs.get(&id)
    }

    /// Whether as many probes are in flight as may be. One that is over does
    /// not count: it is kept for `REAP_MS` so that a late poll still gets its
    /// report, and counting it would keep a caller that never polls from
    /// starting another for that long, by an error that says the opposite of
    /// what is true.
    fn is_full(&self) -> bool {
        let in_flight = self.jobs.values().filter(|job| !job.probe.is_finished());
        in_flight.count() >= MAX_CONCURRENT_PROBES
    }

    /// Start a probe of `target`, called `npub`, on a node that is as `found`
    /// says, or change nothing and give `None` if as many are in flight as may
    /// be. Gives its id, and what to do first: it is stepped at once, and not
    /// at the next tick, which would spend a whole tick of its budget before
    /// anything is sent.
    pub(in crate::node) fn start(
        &mut self,
        npub: &str,
        target: &PeerIdentity,
        budgets: Budgets,
        found: Preflight,
        now_ms: u64,
        route_now: HostInstant,
    ) -> Option<(u64, Vec<ProbeEffect>)> {
        if self.is_full() {
            return None;
        }
        let id = self.next_id;
        self.next_id += 1;
        let holds_claim = self.claims.insert(*target.node_addr());
        let found = Preflight {
            target_claimed: !holds_claim,
            ..found
        };
        let job = ProbeJob {
            id,
            target: *target.node_addr(),
            pubkey: target.pubkey_full(),
            npub: npub.to_string(),
            probe: Probe::new(now_ms, budgets, found),
            holds_claim,
            owned_created_at: None,
            usage_at_establish: None,
            lookup_outcome: None,
            lookup_fanout: None,
            lookup_attempts: None,
            session_error: None,
            teardown_refused: None,
            reap_at_ms: None,
        };
        let first = job.effect(ProbeAsk::Observe { now_ms, route_now });
        self.jobs.insert(id, job);
        Some((id, vec![first]))
    }

    /// Forget the probes that have been over for long enough, and observe each
    /// of the others when the queue reaches it, so that it sees what the
    /// probes before it did.
    pub(in crate::node) fn tick(
        &mut self,
        now_ms: u64,
        route_now: HostInstant,
    ) -> Vec<ProbeEffect> {
        self.jobs
            .retain(|_, job| job.reap_at_ms.is_none_or(|at| now_ms < at));
        let running = self.jobs.values().filter(|job| !job.probe.is_finished());
        let observe = |job: &ProbeJob| job.effect(ProbeAsk::Observe { now_ms, route_now });
        let mut effects: Vec<ProbeEffect> = running.map(observe).collect();
        // The mutation lane's break, with the one in `answered`: every probe
        // is observed before any acts.
        if node_fault!(ProbesObservedFirst) {
            effects.truncate(1);
        }
        effects
    }

    /// Take the `answer` to what a probe `asked`.
    pub(in crate::node) fn answered(
        &mut self,
        asked: ProbeEffect,
        answer: ProbeAnswer,
    ) -> Vec<ProbeEffect> {
        let Some(job) = self.jobs.get_mut(&asked.id) else {
            return Vec::new();
        };
        match answer {
            ProbeAnswer::Done => {}
            ProbeAnswer::Seen(seen) => {
                let mut effects = job.observed(*seen, &mut self.claims);
                if node_fault!(ProbesObservedFirst) {
                    let mut later = self.jobs.range(asked.id + 1..).map(|(_, job)| job);
                    let next = later.find(|job| !job.probe.is_finished());
                    effects.splice(0..0, next.map(|job| job.effect(asked.ask)));
                }
                return effects;
            }
            ProbeAnswer::LookupStarted(outcome, fanout) => {
                job.lookup_outcome = Some(outcome);
                job.lookup_fanout = fanout;
                // Count the first attempt here rather than waiting to see it
                // in the pending table. A lookup answered inside one tick
                // never appears there, so the observation path alone reports
                // no attempts at all for the fastest case there is.
                if fanout.is_some_and(|asked| asked > 0) {
                    job.lookup_attempts = Some(1);
                }
            }
            ProbeAnswer::SessionOpened(created) => job.owned_created_at = created,
            ProbeAnswer::SessionRefused(why) => job.session_error = Some(why),
            ProbeAnswer::SessionPresent => {
                return vec![job.effect(ProbeAsk::Note(ProbeNote::Declined))];
            }
        }
        Vec::new()
    }

    /// Cancel the probe `id`, whose target's session is `session`: it ends
    /// now, without the tick it would leave for a last report to arrive.
    pub(in crate::node) fn cancel(
        &mut self,
        id: u64,
        session: Option<SessionFacts>,
        now_ms: u64,
    ) -> Vec<ProbeEffect> {
        let Some(job) = self.jobs.get_mut(&id) else {
            return Vec::new();
        };
        let actions = job.probe.cancel(now_ms);
        job.act(actions, session, now_ms, &mut self.claims)
    }

    /// The report of the probe `id` has been given. That of one that is over
    /// is given once.
    pub(in crate::node) fn reported(&mut self, id: u64) {
        if self
            .jobs
            .get(&id)
            .is_some_and(|job| job.probe.is_finished())
        {
            self.jobs.remove(&id);
        }
    }
}

#[cfg(test)]
#[path = "tests/probes.rs"]
mod tests;
