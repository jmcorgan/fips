# crates/fips-core/src/transport/presence

What a transport bound to an interface decides about that interface: when to
look for it, when to bind it and how long to wait after a failure, when a
binding is over, and what the node and the log are told. The interface may be
missing when the daemon starts, come later, and go and come back at any time.
Looking at it, binding it, waiting and watching for link events are the host's,
which this asks for and is then told the outcome of.

Hidden from the docs, and outside the crate's semver promise. fips-mesh re-exports
`Presence` and `AbsencePolicy` in `transport::ethernet`, and there they are part
of the library.

## Files

- `mod.rs`: the words and the rules that need no state. `Presence` (`Absent`,
  `Binding`, `Present`); `AbsencePolicy` (`Required`, `Optional`); `DetachReason`,
  why a binding is over, and `classify`, which reason wins; `replaced`, whether a
  socket's device still carries the interface's name; `bind_backoff`, 1 s doubling
  to 30 s; and the times `ABSENCE_ERROR_AFTER` (10 s), `PROBE_EVERY` (1 s) and
  `PROBE_GAP` (100 ms). A UDP socket bound to an interface takes its back-off from
  here and nothing else: its own binder has other rules.
- `machine.rs`: `Machine`, the state of one transport's interface. It is handed an
  event and the time, and answers with `Effect`s, in order.
  - Events: `start`, `wake` (the time it asked for has come, or a link has
    changed), `probed` with what the host has `Seen`, `made` with what a bind came
    to (`Made`), `stop`, and `refused` when the node could not be told an edge.
  - Effects to carry out at once: `TearDown`, `Forget` the neighbours heard,
    `Edge` for the node, `Tell` for the log.
  - Effects that are the next question: `Probe`, `Bind`, `Wait`, and `FailStart`
    when the first bind of a start has failed. There is at most one and it is the
    last; none means that the transport has stopped.
  - Reads: `presence`, `since`, `binds`, `attempts` and `absence_policy`, for what an
    operator is shown.
- `churn.rs`: `ChurnGuard`, for bindings that succeed and die within 10 s. It backs
  off after each one, and from the third on the node is told of a new binding only
  once it has lasted 10 s.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **The time is handed in.** The machine reads no clock, draws no random number
  and waits for nothing itself.
- **An absence is no fault.** Only a bind that fails on an interface that is there
  counts as an attempt and backs off. At a start it fails the start.
- **Each edge is told once, and the last one wins.** An edge the node could not be
  told is told again at the next wake, unless a newer one has taken its place. Only
  what was told is taken back when a binding ends; a stop tells of every binding it
  ends.
- **The log gets edges, never retries.** What is logged is a `Tell`; the words and
  the level are the host's.
- **A bind that ends after a stop is undone** with a `TearDown`, so each `Made::At`
  is followed by exactly one.
- **The time of an absence runs on through failed binds**, so that an interface
  which refuses each of them is reported after 10 s like a missing one.
