# crates/fips-core/src/proto

The FIPS protocol, sans-IO: the wire codecs and the state machines that
decide what a node does with each frame, timer and event. Each
subdirectory is one protocol layer or subsystem; the files at this level
are the primitives they share.

The fips-mesh crate drives all of it. Its node, peer and transport code owns
the sockets, the clock, the Noise sessions and the logging, calls into
this module with what arrived and the current time, and carries out the
actions it returns. The fips-mesh crate reaches this module as `crate::proto`
through `pub(crate) use fips_core::proto;`, so its code names the same
paths as before the module moved here. It does not re-export the public
protocol types (`TreeState`, `TreeCoordinate`, `BloomFilter` and the
rest); a library user names them as `fips_core::proto::...`.

## Files

- `mod.rs`: declares the submodules and re-exports `Error`.
- `error.rs`: `Error`, the decode and validation error every codec
  returns.
- `codec.rs`: `Reader` and `Writer`, the bounds-checked byte cursor the
  wire codecs share. Crate-private: each codec's public API is its
  message types' `encode` and `decode`.
- `coord.rs`: `TreeCoordinate` and `CoordEntry`, a node's path from the
  spanning-tree root, and their wire encoding. `stp` re-exports them.
- `link.rs`: the link-layer message type catalog (`LinkMessageType`)
  and the session datagram that carries end-to-end traffic.
- `framing.rs`: the encapsulation overhead of a session datagram, which
  spans the FMP and FSP layers and is summed from their wire sizes, and
  the largest FSP payload a path MTU admits once that overhead and the
  port header are paid.
- `math.rs`: `powi`, an integer power that gives the same bits on every
  platform, for the protocol arithmetic `core` has no float method for.
  The module is public only under `test-hooks`, for fips-mesh's settle
  tests, and crate-private otherwise.
- `rate_limit.rs`: a per-address minimum-interval limiter and an
  exponential backoff helper, shared by the subsystems' `limits.rs`.
  The module is public and `#[doc(hidden)]`; its backoff helper is
  crate-private, and reaches drivers as `fmp::backoff_ms`.
- `tests/`: unit tests for `framing.rs`, `link.rs` and `math.rs`.
- `bloom/`: reachability bloom filters and their announcements.
- `fmp/`: the link layer: connection lifecycle and link framing.
- `fsp/`: the end-to-end session layer.
- `lookup/`: mesh lookups for a destination's coordinates.
- `mmp/`: link and session metrics and their reports.
- `path/`: the paths a node holds to one peer and the rules for holding
  them, generic over the host's instant type and a per-path driver slot,
  the codec of the path messages, `PathProbe`, `PathAck` and `PathClose`
  (link types `0x52` to `0x54`), in `path/wire.rs`, and `Bundle`, the
  machine of one link's paths, which each of fips-mesh's active
  peers may hold.
- `probe/`: the diagnostic path probe.
- `rekey/`: the key-rotation state machine one link peer or one session
  runs, shared by the link and session layers. Each layer binds it to its
  handshake pattern in a `rekey/` subdirectory of its own (`fmp/rekey/`,
  `fsp/rekey/`). Hidden from the docs. The fips-mesh crate's session table
  holds each session in one, from its first handshake on, and each active
  link peer holds its link's keys, indices and drain in one, which
  decides every link rekey; see its README.
- `routing/`: next-hop selection and routing error signals.
- `settle/`: peer settlement, how crossed dials, restarts and rekeys
  settle on one session on one link. Its core is compiled in every build
  and driven by fips-mesh's node, which holds its table as
  `node::settle::Core` and joins each peer's rekey machine and path
  bundle to it through `join`. Its reference model is compiled for tests
  alone, and `parity`, the schedules a real node and the joint world
  both run, for tests and `test-hooks`. Hidden from the docs.
- `stp/`: the spanning tree.

Each subdirectory has its own README.

## Invariants

- **Sans-IO.** Inputs in, actions out. No sockets, no clock reads (time
  is a `u64` millisecond argument), no randomness of its own, no logging
  and no async. A decision that used to log returns a value the caller
  logs. `rekey/`, `path/` and `settle/` take time as instants of a host
  clock instead of milliseconds (`rekey/`, `path/`'s machine and
  `settle/`'s `join` take the clock, `C: time::Clock`; `path/`'s set and
  `settle/`'s core types only its instant type, `I: time::Instant`), and
  `rekey/` is the only module that holds keys: it owns its handshake
  states and transport sessions, so that a read is a transaction and an
  epoch exists only for the bonded peer.
- **Wire formats are protocol.** Every codec here encodes what other
  nodes decode. A change to one changes the protocol and does not happen
  on the deployed lines.
- **Two tiers.** The wire codecs, the coordinates, routing and bloom
  filters are documented and stable. Mechanism a driver steps but whose
  shape may still change is public and `#[doc(hidden)]`, outside the
  crate's semver promise: `rekey`, `settle`, `probe` and `rate_limit`
  whole; in `lookup`, `mmp` and `path` everything but their wire
  messages and body sizes, `mmp::MmpMode` and the multipath draft's
  named constants in `path`; the FMP and FSP lifecycle cores; the
  spanning tree's state; and `bloom::BloomState`. Peer input is
  untrusted all the same: a malformed frame returns an error, never a
  panic.
- **Test hooks.** Some items are gated `#[cfg(any(test, feature =
  "test-hooks"))]`: methods and re-exports that only tests use to set up
  or inspect state. The fips-mesh crate's tests reach them through the
  `test-hooks` feature, which fips-mesh enables from its
  `[dev-dependencies]`, so they reach a build that compiles tests,
  examples or benches, and from its own `test-hooks` feature, for the
  chaos break image alone; a plain `cargo build`, release or not, leaves
  them out. Among them are `set_interval_ms` on the lookup forward
  limiter, `len` on the routing error limiter,
  `BloomState::last_update_sent`, `TreeState::set_my_coords_for_test`,
  `SilentSessions::count`, `Msg2Header::noise_msg2`, and the
  `lookup::MIN_RECENT_PER_PEER` re-export.
- **Every public type has a public path.** A public type that a public
  function or field hands out is re-exported from its subsystem's
  `mod.rs`, even where only fips-mesh names it, so a caller can name what
  it is given: `routing::ErrorSynth`, `stp::ParentLoss`, lookup's
  `Classification`, `PollOutcome`, `Ineligibility`, `BackoffEntry` and
  `RecentRequest`, mmp's `ReceiverState`, `SenderState`,
  `PathMtuState` and `SrttEstimator`, and probe's
  `PathFacts`, `FailKind`, `Overall`, `ResolveSource` and
  `StageVerdict`.
- **Shared code lives at this level.** A primitive two subsystems need
  goes here, not in one of them, and subsystems import it downward from
  `crate::proto`.
