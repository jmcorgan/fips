# crates/fips-core/src

The source of the `fips-core` crate. The crate's purpose and the rules
its code follows are in `crates/fips-core/README.md`, one level up; read that before
changing anything here.

## What is here

- `lib.rs`: the crate root. It declares `#![no_std]`, brings in `alloc`,
  brings in `std` for tests and the `test-hooks` feature, defines
  `node_fault!`, and lists the crate's modules.
- `cache/`: the coordinate cache, which maps node addresses to tree
  coordinates for routing. Its own README describes it.
- `entropy.rs`: the `EntropySource` trait, through which the host supplies
  random bytes. A type that needs them takes the source as a type
  parameter; the core never reads a random source of its own.
- `faults.rs`: the mutation lane's switches, one list for both crates
  (`testing/mutations/`). Each puts back one break behind a
  `node_fault!(Name)` condition, read once per process from
  `FIPS_NODE_FAULTS`. Compiled for tests and under the `test-hooks`
  feature only, and hidden from the documentation. Outside the crate
  only `Fault`, `VAR` and `on` are public; the parsing behind them is
  crate-private. The fips-mesh crate turns
  that feature on from its dev-dependencies and from its own `test-hooks`
  feature, which builds the chaos break image: the one binary whose
  switches, fips-mesh's sites included, can be set, and which logs
  `Test hooks compiled in` when its node starts.
- `identity/`: node and peer identity types and their encodings. Its own
  README describes it.
- `node/`: node-level bookkeeping that is not a protocol layer: the
  identity cache, the path MTU of each destination, what is held for a
  destination until its session opens, the handshake and session-setup
  rate limiters, and the stats history. Its own README
  describes it.
- `noise/`: the Noise handshakes, the transport sessions, the replay
  window, the cipher state and the AEAD under it, and the fixed sizes of
  the handshake messages. Its own README describes it.
- `proto/`: the protocol: wire codecs and sans-IO state machines for
  every layer. The fips-mesh crate reaches it as `crate::proto`. Its own
  README describes it.
- `scan.rs`: the reading of Rust source that both crates' tests hold code
  by: its tokens, a struct's fields against a list of them
  (`assert_listed`), and whether an owner, a part of the node that only
  decides, does more than that (`assert_decides`). Each crate scans its own
  sources, since a packaged crate has no other's beside it. `OWNERS` lists
  the owners of this crate with their fields; a new one goes there.
  Compiled for tests and under the `test-hooks` feature only, and hidden
  from the documentation.
- `time/`: the `Clock` and `Instant` traits, through which the host
  supplies the time. The core takes instants as arguments and never
  reads a clock. Its own README describes it.
- `transport/`: the transport value types (identifiers, address,
  statistics) that transports and the protocol cores both name, and what the
  transports decide without a socket. The rest of the crate uses the types
  only. Its own README describes it.
- `utils/`: small shared value types: the session index and its
  allocator, which draws from the host's entropy source, the hash
  map for keys a peer can choose, keyed from that source, the set of
  this node's interface prefixes, the latch that holds the log of a full
  table to two lines, the trait by which an owner adds to counters the
  host keeps, and what an owner is told of a send.
  Its own README describes it.
- `tests/`: the unit tests of the files at this level, attached from
  each file by `#[path]`. Its own README describes it.
- `testutil.rs`: fixtures shared by the crate's unit tests
  (`make_node_addr`, `make_keypair`; `TestEntropy`, the random source
  tests build randomized types with; and `FixedEntropy`, a source that
  fills every byte with one value; `TestClock` and `TestInstant`, a
  clock of whole milliseconds from 0 that moves only when a test
  advances it; `SplitMix64`, the seeded generator the rekey simulator
  draws from, so a run replays byte for byte from its seed;
  `SeededEntropy`, an entropy source on a per-thread `SplitMix64` that
  `seed_entropy` reseeds, and `seeded_keypair`, so a simulation with real
  Noise handshakes replays too; and the test binary's global allocator,
  the system's with a per-thread count of allocations that
  `allocations()` reads, so a test can show a call allocates nothing;
  and `bounded`, which runs jobs each on a thread of its own, at most
  `WORKERS` at once, for the rekey explorer, whose nextest
  `threads-required` in `.config/nextest.toml` counts that many; and,
  under `slow-tests`, `compiled_tests`, the test binary's own list of its
  tests, for the guard-switch meta-tests).
  Compiled for tests only.

## Rules for this level

- `lib.rs` stays `#![no_std]`. The `extern crate std;` line stays behind
  `#[cfg(any(test, feature = "test-hooks"))]`, so only the host-run
  builds, this crate's tests, fips-mesh's tests and fips-mesh's chaos
  break image, see `std`.
- Each module moved in from fips-mesh gets a `pub mod` line here,
  and its directory gets a README of its own.
- Keep this README's list in step with the directory: a module added,
  removed or renamed here updates it in the same change.
