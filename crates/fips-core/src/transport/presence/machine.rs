//! When a transport looks for its interface, binds it and lets it go.
//!
//! [`Machine`] is handed what happened and the time, and answers with what to
//! do about it. It waits for nothing, and it never looks at the interface
//! itself.

use super::churn::ChurnGuard;
use super::{
    ABSENCE_ERROR_AFTER, AbsencePolicy, DetachReason, PROBE_EVERY, PROBE_GAP, Presence,
    bind_backoff, classify, replaced,
};
use crate::time::{Duration, Instant, deadline};
use alloc::vec;
use alloc::vec::Vec;

/// What a look at the interface showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    /// Whether the interface is there and up, or `None` when the system would
    /// not say.
    pub up: Option<bool>,
    /// The index its name has now.
    pub named: Option<u32>,
    /// The index the socket is bound to, -1 once its interface was
    /// unregistered; `None` with no binding.
    pub held: Option<i64>,
    /// Whether every loop of the binding runs.
    pub running: bool,
}

/// What a bind came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Made {
    /// The transport is bound, at this MAC address.
    At([u8; 6]),
    /// The interface went away before the bind was done.
    Absent,
    /// The interface is there and cannot be bound.
    Failed,
}

/// What to do, in the order given.
///
/// The last four are what the machine waits for next. An event is answered with
/// at most one of them, always as the last effect, and with none only once the
/// transport has stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect<I> {
    /// Release the socket and stop its loops. There may be none.
    TearDown,
    /// Drop the neighbours heard so far: the binding they were reached through
    /// is gone.
    Forget,
    /// Tell the node whether the interface is usable. If that cannot be done
    /// now, say so with [`Machine::refused`].
    Edge {
        present: bool,
        /// Whether absence of this interface counts against node health.
        health: bool,
    },
    /// Write this to the log.
    Tell(Tell),
    /// Look at the interface, and answer with [`Machine::probed`].
    Probe,
    /// Bind the interface, and answer with [`Machine::made`].
    Bind,
    /// Call [`Machine::wake`] at `until`, or as soon as a link changes, if
    /// `links` allows it.
    Wait { until: I, links: bool },
    /// The start has failed, for the reason the bind gave.
    FailStart,
}

/// What there is to log. Edges are, and never a retry: a loop that logs every
/// attempt fills the log of any router with an unplugged port, and teaches its
/// operator to filter the line that matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tell {
    /// The start did not find the interface. Not an error yet: on a router the
    /// daemon routinely wins the race against the radio.
    AbsentAtStart,
    /// A required interface has been away for longer than a race explains. Said
    /// once for each absence.
    StillAbsent { secs: u64 },
    /// The system would not say whether the interface is there, so the binding
    /// is kept.
    ProbeFailed,
    /// The binding is over.
    Detached(DetachReason),
    /// So many bindings in a row have died young. Said once, in place of
    /// `Detached`.
    Churning { streak: u32 },
    /// A binding has lasted again after such a series.
    Stable,
    /// The name has come back on other hardware.
    NewHardware,
    /// The interface is bound, and had been before if `rebind`.
    Started { rebind: bool },
    /// The interface is usable again.
    Recovered,
    /// The interface is there and will not be bound. Said for the first of a
    /// series of failures.
    WontBind,
}

/// One transport's interface: whether it is bound, and what comes next.
///
/// A host steps it with [`start`](Self::start), [`wake`](Self::wake),
/// [`probed`](Self::probed), [`made`](Self::made) and [`stop`](Self::stop), one
/// at a time, and carries out the answer of each before the next. The machine
/// outlives every binding, a stop and a restart.
#[derive(Debug)]
pub struct Machine<I> {
    absence_policy: AbsencePolicy,
    phase: Presence,
    /// Successful binds since the transport was created.
    binds: u64,
    /// Failed binds since the last successful one.
    attempts: u32,
    /// Since when the interface has been bound, or not. A failed bind does not
    /// move it: an interface that has been unusable for a week while each bind
    /// is refused must read as a week, not as one second.
    since: I,
    /// The MAC address of the last bind. The same name at another one is other
    /// hardware.
    last_mac: Option<[u8; 6]>,
    churn: ChurnGuard<I>,
    /// Whether this absence has been judged against [`ABSENCE_ERROR_AFTER`].
    told_absent: bool,
    /// What the node could not be told yet. Health is a level, so the next edge
    /// takes its place.
    owed: Option<bool>,
    last_probe: I,
    /// When to look next if nothing calls for it sooner.
    next_tick: I,
    /// Whether the first bind of a start is still to be settled.
    starting: bool,
    /// Whether the transport has stopped. A bind that was in flight then undoes
    /// itself.
    stopped: bool,
}

impl<I: Instant> Machine<I> {
    /// An interface not looked at yet.
    pub fn new(absence_policy: AbsencePolicy, now: I) -> Self {
        Self {
            absence_policy,
            phase: Presence::Absent,
            binds: 0,
            attempts: 0,
            since: now,
            last_mac: None,
            churn: ChurnGuard::default(),
            told_absent: false,
            owed: None,
            last_probe: now,
            next_tick: now,
            starting: false,
            stopped: false,
        }
    }

    /// The transport starts, for the first time or again.
    ///
    /// The time an interface has to come up runs from here, not from when the
    /// transport was made.
    pub fn start(&mut self, now: I) -> Vec<Effect<I>> {
        self.stopped = false;
        self.starting = true;
        self.since = now;
        self.churn = ChurnGuard::default();
        self.told_absent = false;
        vec![Effect::Probe]
    }

    /// The time of a [`Effect::Wait`] has come, or a link has changed.
    pub fn wake(&mut self, now: I) -> Vec<Effect<I>> {
        if self.stopped {
            return Vec::new();
        }
        if now >= self.next_tick {
            self.next_tick = deadline(now, PROBE_EVERY);
        }
        // A wake-up long after the last look waits for nothing, which is what
        // keeps a detection that a link event drives under a second.
        if now.saturating_duration_since(self.last_probe) < PROBE_GAP {
            return vec![Effect::Wait {
                until: deadline(self.last_probe, PROBE_GAP),
                links: false,
            }];
        }
        self.last_probe = now;

        let mut effects = Vec::new();
        if let Some(present) = self.owed {
            effects.push(self.edge(present));
        }
        // Ahead of the look, so that it covers both an interface that is not
        // there and one that refuses to be bound. The second will not mend
        // itself, so it is the one that most needs saying.
        if self.phase != Presence::Present && !self.told_absent {
            let away = self.since(now);
            if away >= ABSENCE_ERROR_AFTER {
                self.told_absent = true;
                if !self.absence_policy.is_optional() {
                    let secs = away.as_secs();
                    effects.push(Effect::Tell(Tell::StillAbsent { secs }));
                }
            }
        }
        effects.push(Effect::Probe);
        effects
    }

    /// What the look asked for by [`Effect::Probe`] showed.
    pub fn probed(&mut self, now: I, seen: Seen) -> Vec<Effect<I>> {
        if self.stopped {
            return Vec::new();
        }
        if self.phase == Presence::Present {
            return self.judge(now, seen);
        }
        if seen.up == Some(true) {
            self.phase = Presence::Binding;
            return vec![Effect::Bind];
        }
        self.absent(now)
    }

    /// What the bind asked for by [`Effect::Bind`] came to.
    pub fn made(&mut self, now: I, made: Made) -> Vec<Effect<I>> {
        let mac = match made {
            Made::At(mac) => mac,
            _ if self.stopped => return Vec::new(),
            Made::Absent => {
                // Not a failed bind: counting it would take the first place in
                // the series from a real fault that follows, and only the first
                // is logged.
                self.phase = Presence::Absent;
                return self.absent(now);
            }
            Made::Failed => {
                self.phase = Presence::Absent;
                return self.failed(now);
            }
        };

        let mut effects = Vec::new();
        if self.last_mac.replace(mac).is_some_and(|last| last != mac) {
            effects.push(Effect::Forget);
            effects.push(Effect::Tell(Tell::NewHardware));
        }
        self.binds += 1;
        self.attempts = 0;
        self.since = now;
        let rebind = self.binds > 1;
        effects.push(Effect::Tell(Tell::Started { rebind }));
        if self.stopped {
            effects.push(Effect::TearDown);
            return effects;
        }

        self.phase = Presence::Present;
        let starting = self.starting;
        if self.churn.bound(now) {
            if !starting {
                effects.push(Effect::Tell(Tell::Recovered));
            }
            effects.push(self.edge(true));
        }
        if starting {
            self.started(now);
        }
        effects.push(self.wait());
        effects
    }

    /// The transport stops. Nothing more comes of a look or a bind that is under
    /// way.
    pub fn stop(&mut self, now: I) -> Vec<Effect<I>> {
        if self.stopped {
            return Vec::new();
        }
        self.stopped = true;
        let mut effects = vec![Effect::TearDown];
        if self.phase == Presence::Present {
            self.since = now;
            effects.push(self.edge(false));
        }
        self.phase = Presence::Absent;
        effects
    }

    /// The node could not be told `present` just now. It is told at the next
    /// wake, unless another edge has taken its place by then.
    pub fn refused(&mut self, present: bool) {
        self.owed = Some(present);
    }

    /// Where the interface stands.
    pub fn presence(&self) -> Presence {
        self.phase
    }

    /// How long the interface has been bound, or not. A bind in flight is part
    /// of the absence until it succeeds.
    pub fn since(&self, now: I) -> Duration {
        now.saturating_duration_since(self.since)
    }

    /// Successful binds since the transport was created.
    pub fn binds(&self) -> u64 {
        self.binds
    }

    /// Failed binds since the last successful one.
    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// How absence of this interface is reported.
    pub fn absence_policy(&self) -> AbsencePolicy {
        self.absence_policy
    }

    /// Decide whether the binding still holds.
    fn judge(&mut self, now: I, seen: Seen) -> Vec<Effect<I>> {
        let mut effects = Vec::new();
        // A look that failed is not an interface that went away. Tearing a
        // working socket down because the process ran out of descriptors would
        // leave it without one, since a new bind needs them as well.
        if seen.up.is_none() {
            effects.push(Effect::Tell(Tell::ProbeFailed));
        }
        let gone = seen.up == Some(false);
        let replaced = replaced(seen.named, seen.held);
        let Some(reason) = classify(gone, replaced, !seen.running) else {
            if self.churn.stabilized(now) {
                effects.push(Effect::Tell(Tell::Stable));
                effects.push(self.edge(true));
            }
            effects.push(self.wait());
            return effects;
        };

        self.phase = Presence::Absent;
        self.since = now;
        self.told_absent = false;
        effects.push(Effect::TearDown);
        effects.push(Effect::Forget);
        let outcome = self.churn.detached(now);
        if outcome.log_edge {
            effects.push(Effect::Tell(Tell::Detached(reason)));
        }
        if outcome.entered_churn {
            let streak = self.churn.streak();
            effects.push(Effect::Tell(Tell::Churning { streak }));
        }
        // Only what was announced is taken back. For a binding that never was,
        // an edge would also take the place of one the node is still owed.
        if outcome.retract {
            effects.push(self.edge(false));
        }
        effects.push(match outcome.backoff {
            Some(pause) => Self::pause(now, pause),
            None => self.wait(),
        });
        effects
    }

    /// The interface is not there. That is no error and has no back-off: the
    /// next look is as cheap as this one.
    fn absent(&mut self, now: I) -> Vec<Effect<I>> {
        let mut effects = Vec::new();
        if self.starting {
            self.started(now);
            effects.push(Effect::Tell(Tell::AbsentAtStart));
            effects.push(self.edge(false));
        }
        effects.push(self.wait());
        effects
    }

    /// The interface is there and cannot be bound: a missing capability, say,
    /// or a buffer the kernel refuses. Nothing mends that by itself, so at the
    /// start it is the operator's to see at once.
    fn failed(&mut self, now: I) -> Vec<Effect<I>> {
        if self.starting {
            self.starting = false;
            return vec![Effect::FailStart];
        }
        self.attempts = self.attempts.saturating_add(1);
        let mut effects = Vec::new();
        if self.attempts == 1 {
            effects.push(Effect::Tell(Tell::WontBind));
        }
        effects.push(Self::pause(now, bind_backoff(self.attempts)));
        effects
    }

    /// The start is over, bound or not: its look was the first of the series.
    fn started(&mut self, now: I) {
        self.starting = false;
        self.last_probe = now;
        self.next_tick = deadline(now, PROBE_EVERY);
    }

    /// What the node is to be told now, which settles whatever it was owed.
    fn edge(&mut self, present: bool) -> Effect<I> {
        self.owed = None;
        Effect::Edge {
            present,
            health: !self.absence_policy.is_optional(),
        }
    }

    /// Until the next look is due or a link changes.
    fn wait(&self) -> Effect<I> {
        Effect::Wait {
            until: self.next_tick,
            links: true,
        }
    }

    /// A back-off, which no link event cuts short.
    fn pause(now: I, pause: Duration) -> Effect<I> {
        Effect::Wait {
            until: deadline(now, pause),
            links: false,
        }
    }
}

#[cfg(test)]
#[path = "tests/machine.rs"]
mod tests;
