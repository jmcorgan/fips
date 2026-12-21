//! The intervals and bounds the settlement core reads, and the two pieces
//! of time arithmetic its timers share.
//!
//! [`Params::default`] holds FRC-1201 Section 5.5's intervals, and the
//! node's own bounds and handshake timers as the current node has them.
//! The restart gates' intervals and bounds are the node's own: its restart
//! gates are these ([`super::gates::Gates`]). The handshake timers and the
//! admission cap are configuration defaults, each repeated here with the
//! line it comes from, which the node passes in from its own configuration
//! (`crates/fips/src/node/settle/params.rs`).

use crate::time::{Duration, Instant};

/// The settlement core's intervals and bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// The first restart-gate floor, the age an unheard peering must reach
    /// before a restart or replacement may tear it down (1 s).
    ///
    /// An unheard responder peering may have come from a captured msg1, so
    /// the genuine peer's own msg1 has to be able to replace it, but not at
    /// once. A dialer that opens two paths to this node in one tick sends
    /// two fresh msg1s, and the second reaches this node before the
    /// dialer's first frame on the session the first one opened. Replacing
    /// on it would tear down the session the dialer may keep when it
    /// resolves its two completions by address order, and neither end could
    /// then read the other. The second msg1 of such a dial arrives within
    /// about one round trip of the first.
    ///
    /// A genuine msg1 that meets a phantom promoted inside this age is
    /// refused, and put off: a resend of it from the same pair is judged
    /// again once [`Params::putoff`] has passed, by every gate, so the
    /// peer's resend about three seconds into its dial replaces the phantom.
    /// Until then, and once the peering is heard, its resends are copies.
    /// A parallel dial over a path whose first frame takes longer than this
    /// can still be split.
    ///
    /// What a party replaying captures of a peer's current epoch gains, the
    /// longest found in simulation with the captures timed at will: one
    /// capture keeps a connecting peer out for 4 s, two for 8 s, three for
    /// 16 s, four for 165 s, eight for 19 minutes, and 24 for as long as they
    /// were played in one run of eight. Each replaced unheard peering ends a
    /// session that never authenticated a frame, which the silent-session
    /// record counts unless a msg1 of the same dial replaced it
    /// ([`super::gates::Gates::spares`]), so captures can also start that
    /// back-off of the peer's same-epoch msg1s. A capture refused inside this
    /// age is not spent by it: until it lapses, [`Params::handshake`] after
    /// that refusal, it can replace an unheard peering, whose session the
    /// record may count, so the same captures start the back-off at more
    /// timings than if the refusal had made them copies. The fewest that
    /// start it is the same. A peer that has itself just
    /// restarted, against captures of its earlier run, was kept out for 43 s
    /// at the longest, and for 17 s before msg1s of one dial went uncounted.
    /// A party that can also copy the peer's live msg1 and deliver the copy
    /// ahead of the genuine one costs the peer that dial. No measured basis.
    pub unheard: Duration,
    /// How long after the unheard floor first refused a msg1 a resend of it
    /// is judged again (2.5 s). The slot rule reads it too, for a redial or
    /// a restart that meets a pending one, and the rekey machine holds the
    /// same value for a rekey or a replacement that meets a pending redial,
    /// and for a redial that meets an answered rekey
    /// ([`Arrival::rival`](crate::proto::rekey::Arrival::rival)).
    ///
    /// When two msg1s of a peer arrive close together, this node cannot
    /// tell which answer the peer read, or whether it read either. The
    /// first floor keeps the first answer and puts the second msg1 off; if
    /// no frame has come under the first answer by now, the peer may never
    /// have read it, as when its path carries nothing back, and the second
    /// msg1 is the peer's way in.
    ///
    /// The value lies between a dialer's first and second resends. A dialer
    /// at the default settings resends at 1, 3, 7 and 15 s on a 1 s tick, so
    /// its first resend leaves 1 to 2 s after the msg1 and its second 3 to
    /// 4 s after. Counted from the msg1's own first refusal the path's delay
    /// cancels out, so the first resend never qualifies and the second
    /// always does, and a newer peering does not start the wait again.
    ///
    /// A peer that did read the first answer is heard within a round trip,
    /// and from then on the resend is a copy. So the rule does no harm while
    /// the round trip is under 3 s, for a second msg1 that first arrives
    /// inside [`Params::unheard`]. One that first arrives later replaces an
    /// unheard peering at once, and can part a pair whose second path is
    /// much the slower. Over 3 s, or when two answers in a row on a healthy
    /// first address are lost, or one is late by more than about 3 s, the
    /// resend can part the pair, until the link-dead timeout: a dialer that
    /// reads the late answer after the resend's moves back to a session this
    /// node has dropped. In one dial the resends at 3, 7 and 15 s reach the
    /// second, third and fourth address tried, so a peer whose first four
    /// addresses all carry nothing back is not reached; nor is one whose
    /// source address changes between a msg1 and its resend, in that dial.
    /// A msg1 whose first copy was lost waits for the resend at 7 s. A peer
    /// with a longer resend interval waits for whichever resend falls past
    /// this. The value comes from the default schedule and simulation; it
    /// has no field measurement.
    pub putoff: Duration,
    /// The second floor, counted from a heard peering's last frame, and the
    /// dampener's ceiling, the least time between accepted restarts or
    /// replacements of one identity (15 s). It is also the replay memory's
    /// window.
    ///
    /// A restart or replacement msg1 is authentic but replayable: a captured
    /// one stays valid indefinitely, and accepting it tears down a working
    /// peering. Both conditions are receiver-local. The liveness half is the
    /// one that closes the replay, since a peering under attack is by
    /// construction still heartbeating; the interval half bounds the churn a
    /// peer can drive on its own.
    ///
    /// Sized against the peer's own recovery rather than against a round
    /// number: a genuinely restarting peer's msg1 resends fire at roughly
    /// t+1, t+3, t+7 and t+15 seconds and its attempt is reaped at the
    /// handshake timeout (30 s), so 15 is the largest value at which a real
    /// restart still re-peers inside its first handshake window with no
    /// reconnect backoff. It also sits below the link-dead timeout (30 s),
    /// so the liveness gate can never outlive the reaper that would have
    /// removed the peering anyway. Raising it lengthens the outage an
    /// attacker's accepted replay causes, because the genuine peer's
    /// recovery msg1 hits the same gate. Lowering it weakens both halves
    /// and, below the resend ladder, buys nothing. The dampener is per
    /// identity and shared by restarts and replacements, so one of each
    /// inside the interval count as two teardowns.
    pub interval: Duration,
    /// The most msg1 ephemerals per peer whose promotion of an unheard
    /// peering is remembered (8).
    ///
    /// A msg1 carries nothing fresh, so a captured one promotes a peering
    /// that nothing proves is live, and the genuine peer's own msg1 must be
    /// able to replace it. Each distinct capture can then replace the one
    /// before, and every replacement costs the node a DH, a teardown, and a
    /// msg2 and initial TreeAnnounce sent to the msg1's source address,
    /// which the replayer chose. Remembering the ephemerals already used
    /// stops a capture from being spent twice inside [`Params::interval`];
    /// at this bound a further replacement of an unheard peering is refused,
    /// as the dampener refuses. This is the most replay-driven msg2s per
    /// peer per interval (one without the memory). It does not bound what
    /// blocking the genuine peer's reconnect costs: the silent-session
    /// back-off starts after fewer captures (see [`Params::unheard`]). A
    /// genuine peer uses one or two (its first msg1 and, if that peering was
    /// replaced before its first frame, its next). It also bounds the msg1s
    /// put off per peer at the unheard floor, and apart from them the redials
    /// and restarts kept waiting beside a pending leg
    /// ([`super::gates::Gates::slot`]): the next past the first is not put
    /// off, and its resends stay copies, and the next past the second is
    /// judged by the leg's age alone. No measured basis.
    pub replays: usize,
    /// Silent sessions in a row at one epoch before the peer's msg1s at
    /// that epoch are refused (3). An unheard peering replaced by a msg1 of
    /// the dial that set it up is not counted, at most [`Params::replays`]
    /// of them in a row within one dial; the last peering of a dial is. The
    /// refusal does not bound a replayer in general: one that plays again a
    /// msg1 already counted is not counted again, and so avoids it.
    pub silent: u32,
    /// The first silent-session refusal's length (30 s).
    pub silentbase: Duration,
    /// The longest silent-session refusal (600 s).
    pub silentcap: Duration,
    /// How long a silent-session record outlives its refusal, or its last
    /// session when it started none (600 s).
    pub horizon: Duration,
    /// Setup ephemerals a silent-session record remembers, so a replayed
    /// msg1's session is counted once (8).
    pub counted: usize,
    /// How long a handshake leg may take before it is reaped (30 s;
    /// `crates/fips/src/config/node.rs:147`). A msg1 put off lapses at the
    /// same age from its first refusal, its dial having ended by then.
    pub handshake: Duration,
    /// The first msg1 resend's delay, counted from the dial's msg1: one
    /// second whatever the configured resend interval, as the node has sent
    /// its first resend since version 0.5.0, when its handshake code
    /// stopped reading the configured interval for it. The configuration
    /// has no key for it, so the node takes this default.
    pub first: Duration,
    /// The configured msg1 resend interval (1 s; `node.rs:148`), the base of
    /// every resend wait after the first: after `n` resends the wait is
    /// this times [`Params::backoff`] to the power of `n` ([`Params::wait`]).
    pub resend: Duration,
    /// The resend wait's multiplier, as the bits of an `f64`
    /// (`f64::to_bits`), so that the parameters stay `Eq` (2.0;
    /// `node.rs:149`). [`Params::multiplier`] reads it.
    pub backoff: u64,
    /// The most msg1 resends of one dial (5; `node.rs:150`). A dial may
    /// carry a lower cap of its own (`legs::Start::resends`), as the node
    /// caps an mDNS-directed dial.
    pub resends: u32,
    /// The node's timer cadence, one tick (1 s; `TICK`,
    /// `crates/fips/src/node/mod.rs:66`). A dial resend whose send failed is tried
    /// again at the next poll, as the node re-arms one for its next tick,
    /// and this is how far on the wake the core reports for it lies.
    pub retry: Duration,
    /// The most answers in flight to msg1s not yet installed, the
    /// admission cap (1000, `max_pending_inbound`; `node.rs:54`).
    pub pending: usize,
    /// The most peers held at once, the max-peers cap; 0 holds any number
    /// (128, `max_peers`; `node.rs:52`).
    pub peers: usize,
    /// The redial swaps in a row, each with the peer's end-to-end traffic
    /// unreadable since the one before ([`super::gates::Gates::split`]),
    /// at which the next would be the last: the proof that would make a
    /// chain this long is refused and the identity barred (4). Three swaps
    /// run and the fourth is refused, so it takes three intervals in a row
    /// in which the peer sent session frames over its own link and none of
    /// them could be read. A real roam or a failover heals within one of
    /// them, and any interval that does not split starts the count again.
    /// [`Params::flips`] is the second trigger of the same bar.
    pub loops: u32,
    /// The redial swaps in a row that alternate, at which the next would be
    /// the last, whatever the peer's end-to-end traffic shows: the proof
    /// that would make a chain this long is refused and the identity barred
    /// (6, a local rule). A swap alternates when
    /// the pair its proof came from is on a transport the link it replaces
    /// is not on: the transport of any path of that link's bundle that
    /// counts as in use, its setup transport when it has none, and the
    /// transport the peer is held at. On a link with one path all three
    /// name one transport, so a swap alternates when it moves the peer to
    /// another transport than the one it was held on; the address does not
    /// count, since a peer's source port changes with each redial. This
    /// node's own dial moving the peering counts, since it changes the link;
    /// a switch or move among the link's own paths cannot make a swap
    /// alternate. Five swaps run and the sixth is refused. A redial swap
    /// that does not alternate or an adoption starts the count again; a
    /// frame, a move or the peer's removal does not. A peer whose link
    /// really flaps between two transports this fast is barred too, by
    /// design.
    pub flips: u32,
    /// The longest gap between two swaps that still joins them in one
    /// chain, split or alternating (600 s), measured from each swap to the
    /// next, so a chain may span more than the window in all. The window
    /// only keeps swaps far apart from being joined: a loop trips whatever
    /// its rate while every gap is within it.
    pub loopwindow: Duration,
    /// How long after a promotion an unreadable frame from the peer still
    /// counts as sent under its old keys (5 s): a peer whose session heals
    /// sends such frames until the session handshake the swap starts
    /// completes, one round trip and a little more, so only an unreadable
    /// frame later than this shows a split.
    pub splitgrace: Duration,
    /// The first redial-loop bar's length (30 min): long enough that a
    /// looping peer's re-probes stop costing a full peering replacement
    /// every 20 s, and short enough that a peer fixed meanwhile is not kept
    /// out for long.
    pub barbase: Duration,
    /// The longest redial-loop bar (8 h): each bar of an identity within
    /// [`Params::barhorizon`] of the last one's end doubles, up to this.
    pub barcap: Duration,
    /// How long after a bar ends a further trip still doubles the next bar
    /// (24 h); a trip later than this starts again at [`Params::barbase`].
    pub barhorizon: Duration,
}

impl Default for Params {
    /// FRC-1201's intervals and the current node's bounds.
    fn default() -> Self {
        let interval = if fault!(IntervalTen) || node_fault!(IntervalTen) {
            10
        } else {
            15
        };
        Self {
            unheard: Duration::from_secs(1),
            putoff: Duration::from_millis(2_500),
            interval: Duration::from_secs(interval),
            replays: 8,
            silent: 3,
            silentbase: Duration::from_secs(30),
            silentcap: Duration::from_secs(600),
            horizon: Duration::from_secs(600),
            counted: 8,
            handshake: Duration::from_secs(30),
            first: Duration::from_secs(1),
            resend: Duration::from_secs(1),
            backoff: 2.0_f64.to_bits(),
            resends: 5,
            retry: Duration::from_secs(1),
            pending: 1000,
            peers: 128,
            loops: 4,
            flips: 6,
            loopwindow: Duration::from_secs(600),
            splitgrace: Duration::from_secs(5),
            barbase: Duration::from_secs(30 * 60),
            barcap: Duration::from_secs(8 * 60 * 60),
            barhorizon: Duration::from_secs(24 * 60 * 60),
        }
    }
}

impl Params {
    /// The resend wait's multiplier, [`Params::backoff`] read back.
    pub fn multiplier(&self) -> f64 {
        f64::from_bits(self.backoff)
    }

    /// The wait before a dial's next msg1 resend once it has made `sent`
    /// resends, one or more: the resend interval times the multiplier to the
    /// power of `sent`, truncated to the millisecond, as the node computed
    /// it before its dials' resends were the legs'.
    pub fn wait(&self, sent: u32) -> Duration {
        if fault!(BackoffDoubles) || node_fault!(BackoffDoubles) {
            return backoff(sent, self.resend, Duration::MAX);
        }
        let base = u64::try_from(self.resend.as_millis()).unwrap_or(u64::MAX);
        let factor = crate::proto::math::powi(self.multiplier(), sent);
        Duration::from_millis((base as f64 * factor) as u64)
    }
}

/// The furthest a [`deadline`] reaches: 100 years. No host instant type
/// overflows that far from a current reading.
const CEILING: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// `now + d`, with `d` capped at [`CEILING`]. An instant type whose range
/// ends sooner gets a deadline at or before that end, never a panic: the
/// step is halved until it fits.
///
/// `crate::time::deadline` is the same function without this copy's
/// `DeadlineWraps` fault switch.
pub(super) fn deadline<I: Instant>(now: I, d: Duration) -> I {
    if fault!(DeadlineWraps) {
        return now.checked_add(d).expect("an unchecked deadline fits");
    }
    let mut step = d.min(CEILING);
    loop {
        if let Some(at) = now.checked_add(step) {
            return at;
        }
        if step.is_zero() {
            return now;
        }
        step /= 2;
    }
}

/// `base` doubled `exponent` times, capped at `cap`; the doubling and the
/// product saturate, so a large exponent gives the cap.
///
/// The same function as `crate::time::backoff`.
pub(super) fn backoff(exponent: u32, base: Duration, cap: Duration) -> Duration {
    let factor = 1u32.checked_shl(exponent).unwrap_or(u32::MAX);
    base.saturating_mul(factor).min(cap)
}
