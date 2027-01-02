# fips-core

The protocol core of FIPS: the code that decides what a node does, kept
free of everything that ties it to an operating system or a runtime.
The goal is one implementation of the protocol that runs unchanged on a
Linux daemon, an Android app and a microcontroller, with each host
supplying its own I/O around it.

The crate is a workspace member next to the fips-mesh package (library `fips`). Code
moves in from fips-mesh one module at a time. The fips-mesh crate
re-exports this crate whole, as `pub use fips_core;`, and no item of it at
any other path: each type below has one public home, its path here, which
a user of the `fips` library names as `fips_core::...` or
`fips::fips_core::...`. So far it holds:

- the identity types: `Identity`, which holds the node's keypair and
  signs, `NodeAddr`, `Ipv6Address`, `PeerIdentity`, the npub and nsec
  encodings and `IdentityError`; fips-mesh's `fips::Identity` is an
  alias over its `OsEntropy`;
- the coordinate cache, `CoordCache`, with an alias over `OsEntropy` as
  `fips::cache::CoordCache`;
- `EntropySource`, the trait through which the host supplies random
  bytes;
- `time::Clock` and `time::Instant`, the traits through which the host
  supplies the time, with `Duration` from `core::time` and two helpers
  over them, `time::deadline` and `time::backoff`;
- the transport value types: `TransportId`, `LinkId`, `LinkDirection`,
  `TransportAddr`, `LinkStats` and `Lane`. The transports themselves stay
  in fips-mesh;
- `transport::framing` and `transport::stream`, what the stream transports
  share that needs no socket: where a frame ends and which bytes start none;
  what names a connection, how many frames may wait on one, the caps and
  deadlines of an accepted one, and the table of a transport's connections and
  dials, which applies them. Both are hidden from the docs, and only the
  transports use them, never the protocol;
- `transport::presence`, what a transport bound to an interface decides about
  it: when to look for it and bind it, how long to back off, when a binding is
  over, and what the node is told. Hidden and for the transports only, like the
  two above;
- `transport::ethernet` and `transport::mtu`, what a transport of raw Ethernet
  frames decides about them: the bytes of a data frame and of a beacon, what a
  received frame is, where one may be sent, which neighbours are kept, when to
  beacon and when to give up a socket that keeps failing; and, for any transport,
  the least MTU and whether a packet is too large for it. Hidden and for the
  transports only too;
- `transport::udp`, what a transport over UDP decides about its datagrams: what a
  received one is, how long to wait after a failed read, which address families a
  socket can send to, and, for a name, which of its addresses is taken, how long that
  one is used and what waits for a new one. Hidden and for the transports only too,
  but for two types of the classifier, which fips-mesh re-exports;
- `SessionIndex`, its random allocator `IndexAllocator` and
  `IndexError`; fips-mesh's `utils::index::IndexAllocator` is an
  alias over `OsEntropy`;
- `utils::onlink::OnLinkPrefixes`, the set of this node's interface
  prefixes, and `read_suspect`. Reading the set from the system stays in
  fips-mesh, as `fips::utils::onlink::read_system`;
- `utils::punch`, the two prefixes reserved for punch packets and the
  test for them, which the UDP transport and the Nostr rendezvous share;
- `utils::routable`, the address ranges a direct dial or a punch packet
  must not be sent to, which the Nostr rendezvous and the node's
  dial-time check share;
- `utils::bound_log`, the latch that holds the log of a full table to two
  lines, which the lookups and the node's held packets share;
- `utils::counts`, the trait by which a part that only decides adds to
  counters the host keeps, which fips-mesh implements on its registry;
- `utils::verdict`, what such a part is told of a send it asked for;
- the identity cache (`node::identities`), the keys the node can name its
  destinations by and what the IPv6 adapter is told of them;
- the path MTU of each destination (`node::path_mtus`), generic over the
  instant type: which of the values the node learns stays, and when it goes;
- what the node holds for a destination until its session opens
  (`node::hold`), generic over the instant type: how much, for how long, and
  whether the host is answered;
- the rate limiters (`node::rate_limit`) and the stats history
  (`node::stats_history`), generic over `time::Clock`, with crate-private
  aliases over fips-mesh's `HostClock` in its `node::rate_limit` and
  `node::stats_history`;
- Noise: the IK and XK handshakes, the transport sessions, the replay
  window, the cipher state and the AEAD under it, with the handshake
  message sizes. The fips-mesh crate's `fips::noise::HandshakeState` is an
  alias over `OsEntropy`; that crate meets `AeadKey` only as the type the
  sessions' key hand-outs return, and in the compile-time tie that pins
  that type to `ring`;
- the multipath path set, `proto::path::PathSet`, generic over the
  instant type and over a driver slot each path carries;
  fips-mesh's aliases fix them over `HostClock`'s instant and its UDP slot.
  Beside it, `proto::path::Bundle`, the machine of one link's paths,
  generic over the clock, the entropy source and the driver slot, which
  holds the candidates the host reports for the peer, learns whether
  the peer implements multipath by capability probes, chooses the
  link's active path, and holds the link's cost across a change of it.
  Each active peer in fips-mesh may hold one, as `peer::PeerBundle`,
  fixed over its `HostClock`, `OsEntropy` and UDP slot;
- the protocol itself, `proto`: the wire codecs and sans-IO state
  machines of every layer (link, session, spanning tree, bloom filters,
  routing, lookups, metrics, probes). The fips-mesh crate reaches it as
  `crate::proto`, a crate-private name; its public types are named by
  their `fips_core::proto` paths.
  `proto::rekey`, the key-rotation machine both layers share, and its
  two production profiles, `proto::fmp::rekey` (Noise IK) and
  `proto::fsp::rekey` (Noise XK), are hidden from the docs.
  fips-mesh's session table holds every session in a machine on the session
  profile, from its first handshake on, and each active link peer holds
  its link in one on the link (Noise IK) profile, as `peer::LinkRekey`;
- peer settlement, `proto::settle`: the link records, restart gates and
  handshake legs, the table of judgements over them that decides how
  crossed dials, restarts and rekeys settle on one session on one link,
  and `join`, which joins a peer's rekey machine and path bundle to it.
  It is hidden from the docs and compiled in every build;
  fips-mesh's node holds the table as `node::settle::Core`;
- `faults`, the mutation switches read from the `FIPS_NODE_FAULTS`
  environment variable, compiled only for tests and under the
  `test-hooks` feature and hidden from the docs.

## What belongs here

Code whose behaviour is the same on every target:

- identity types and their encodings (node addresses, npub and nsec);
- wire formats: parsing and serializing frames and messages;
- protocol state machines: handshakes, sessions, the spanning tree,
  bloom filters, routing decisions, lookups;
- policy and bookkeeping that is pure computation: rate limits, caches,
  statistics;
- the traits that describe what the core needs from its host, such as a
  transport to send on.

What does not belong here: sockets, TUN devices, files, configuration
parsing, logging, signal handling, threads, timers and anything that
waits. Those stay in fips-mesh, which drives the core.

## The rules

These are enforced by the compiler where it can, and by review where it
cannot.

**`no_std` with `alloc`.** The crate is `#![no_std]` and uses
`extern crate alloc`. Use `core::` and `alloc::` paths (`core::fmt`,
`core::net::Ipv6Addr`, `alloc::vec::Vec`, `alloc::string::String`).
`std::collections::HashMap` and `HashSet` are not available. For a map
whose keys a peer can choose and that is looked up on a hot path, use
`utils::hash::HashMap`, keyed from the host's entropy source; otherwise
use `alloc::collections::BTreeMap` and `BTreeSet`.

**Sans-IO.** The core never performs I/O. It takes inputs (bytes that
arrived, the current time, an event) and returns values that describe
what the caller must do: bytes to send, a timer to arm, a link to close,
an event to report. The caller owns the socket, the clock and the
scheduler, and carries out what the core returned. A typical shape is a
method that takes `&mut self` plus the input and returns an action enum
or a small list of actions.

**No async.** No `async fn`, no futures, no `.await`, and no dependency
on tokio or any other runtime. The core is synchronous, and every call
returns promptly. Waiting is expressed as an action ("call me back at
time T"), not as a suspended task.

**Time is an argument.** Never read a clock. Functions that need the
time take it as a parameter, and timeouts are deadlines the caller
schedules. A type that measures time takes the host's clock as a type
parameter bounded by `time::Clock` and takes its instants as arguments;
it never calls `Clock::now`, which is for the host. A type that only
holds the instants it is handed may take the instant type
(`I: time::Instant`) as its parameter instead of the clock, as rekey's
`Ladder`, `SetupFacts` and `Carry` and `proto::path::PathSet` do. The
host fixes the parameter in a type alias, as it does for the entropy
source below: fips-mesh's is `HostClock`, its monotonic clock. This
is what makes the state machines testable with synthetic timestamps, and
what lets an embedded host supply its own timer.

**Randomness is an argument.** Never reach for a thread-local or OS
random source. Code that needs random bytes or a nonce takes them from
its caller, or takes the host's source as a type parameter bounded by
`entropy::EntropySource`, as `Identity<E>`, `CoordCache<E>`,
`HandshakeState<E>` and `IndexAllocator<E>` do. The host fixes the
parameter once, in a type alias: fips-mesh's `fips::identity::Identity`,
for example, is `Identity<OsEntropy>`, and `OsEntropy` is `rand`'s
thread-local generator. The source must be cryptographically secure;
keys derived from predictable bytes are predictable. The shared
secp256k1 context in `identity` follows this too: the host blinds it by
calling `identity::init_secp(seed)` at start-up with 32 bytes from its
own random source, as the daemon does.

**No OS calls and no target `cfg`.** No `cfg(target_os = ...)`,
`cfg(unix)`, `cfg(windows)` or similar. If behaviour differs by
platform, the difference lives in the host crate and reaches the core
through a parameter or a trait.

**No logging.** No `tracing`, `log` or `println!`. Report what happened
in the return value (an event, an error, a counter in a stats struct)
and let the caller decide what to log. Decisions belong to the core;
observability and I/O belong to the host.

**Avoid global state.** `std::sync::LazyLock`, `Mutex` and
`thread_local!` do not exist here. Prefer passing state in. Where a
shared, lazily built value is unavoidable, `once_cell::race::OnceBox`
works without `std`. Test builds are the exception, where `std` is
linked (see Tests): code compiled only for tests keeps such state in
several places, with `thread_local!` and `std::sync::OnceLock`. Two such
globals are also compiled under `feature = "test-hooks"`, so
fips-mesh's tests can reach them. `noise/handshake.rs` keeps a
`thread_local!` DH counter that tests read through `noise::dh_ops`; it
is per thread so that tests running in parallel do not count each
other's DHs. `faults.rs` keeps the process-wide set of mutation switches
in a `OnceLock`, read once from the `FIPS_NODE_FAULTS` environment
variable. One process-wide counter is compiled into every non-test
build: `proto/rekey/lease.rs` counts leases dropped without being
released in a `static` `AtomicUsize`, which test builds replace with a
per-thread counter.

**No 64-bit std atomics.** `AtomicU64` and `AtomicI64` from
`core::sync::atomic` do not exist on the 32-bit MIPS targets the
OpenWrt packages cover. Use `portable_atomic::AtomicU64`.
`testing/check-portable-atomics.py` checks this crate along with every
other crate under `crates/`.

**Peer input is untrusted.** Bytes from the network never cause a
panic: no `unwrap`, indexing or arithmetic that a malformed or hostile
frame can make fail. Return an error. Bound every allocation by a limit
the core controls, not by a length field the peer chose.

## Dependencies

Add a dependency with `default-features = false`, then enable `alloc`
(or the crate's equivalent) and nothing else it does not need. A new
dependency must build without `std`.

`libm` is the one dependency left on its default features, and it is
not a precedent: its only default is `arch`, kept so the bloom
false-positive estimate uses the implementation fips-mesh used
before the move.

`ring` is optional, behind this crate's `ring` feature, and is the one
dependency that must never be enabled for a bare-metal build: it does
not build for those targets. The fips-mesh crate enables the feature, so
hosted builds seal and open with `ring`'s assembly; a build of this
crate alone uses the RustCrypto AEAD instead. The bare-metal script
builds `-p fips-core` alone and never enables it.

The workspace build unifies features across members, so a feature
fips-mesh turns on for its own use also applies to the core in a
normal `cargo build`. That can hide a feature the core needs but never
asked for. Check what the core gets on its own:

```bash
cargo tree -p fips-core -e features
```

Never enable a dependency's `std` feature under `[dependencies]`: the
crate builds for targets that have no `std` (see Checks), and that
build fails on any dependency that links it. When a dependency
implements a trait only with `std`, as `secp256k1`, `bech32` and `hex`
do for the error trait, write the code so it does not need the impl;
`IdentityError`'s hand-written `From` impls are the example.
`[dev-dependencies]` may enable `std` features, since tests run on the
host only; the core's `secp256k1` dev-dependency does, for the
`sign_schnorr` the test fixtures call. A dev-dependency's features
also reach the library in any build that includes the crate's tests:
`cargo test`, and `cargo clippy` or `cargo check` with
`--all-targets`. That is why the Checks below lint the library on its
own with `--lib`.

## Tests

Tests run on the host and may use `std`: `lib.rs` declares
`#[cfg(any(test, feature = "test-hooks"))] extern crate std;`. The
`test-hooks` half covers the builds that enable that feature,
fips-mesh's tests and its chaos break image, both on the host; the
bare-metal build never does, so it still links no `std`. Code under that
gate may name `std::` paths, and nothing outside it may. Declaring the
crate does not bring `std`'s prelude macros into scope, so a test module
that uses `format!` or `vec!` needs `use alloc::format;` or
`use alloc::vec;`.

Unit tests go in their own file, never in an inline `mod tests { ... }`
block, and they are kept per directory: a directory's tests are in its
`tests.rs` or its `tests/` directory, never both, declared from
`mod.rs` with `#[cfg(test)] mod tests;`. A file module's tests are
`tests/<file>.rs` in the same directory, attached from the source file
with `#[cfg(test)] #[path = "tests/<file>.rs"] mod tests;`, so they stay
a child module of that file, see its private items and keep their test
names. A single file's tests never get a directory of their own. If
`tests/<file>.rs` is already taken by the directory's own test module,
use another name, such as `tests/<file>_private.rs`.

`testutil.rs` holds fixtures several test modules share, and is compiled
for tests only. Dev-dependencies in `crates/fips-core/Cargo.toml` are built only for
the tests, which run on the host, so they may use `std`.

Test the state machines the way the host drives them: build the state,
feed it inputs with synthetic timestamps and fixed random bytes, and
assert on the actions it returns. No sockets, no sleeps and no real
clock.

## Moving code in from fips-mesh

- Move whole files with `git mv` so history follows them. When only
  part of a file belongs here, cut it in a commit of its own, as
  `SessionIndex` and the Noise sizes were, and keep the file moves pure
  renames.
- Move fips-mesh's callers to the `fips_core::...` path in the same
  change, and leave no public re-export at the old path: each core type
  has one public home, reached by library users through fips-mesh's
  `pub use fips_core;`. A move that changes a public path is a library
  break and goes in the embedder migration guide for its release.
- An item's role, not who calls it today, decides whether it is public
  and in which tier (see Stability). Protocol-defined state, wire
  formats, codecs, constants and decision logic a driver calls are plain
  `pub` and documented, whether or not anything outside the crate uses
  them yet. Mechanism a driver may need but whose shape may still change
  is `pub` and marked `#[doc(hidden)]` in place: a whole module where
  nothing in it is stable, as `proto::probe` is, otherwise the
  re-exports and items concerned, as in `proto::lookup`, whose wire
  messages stay documented. The core's own bookkeeping is
  crate-private.
- An item that exists only for tests, and that fips-mesh's tests reach,
  is gated `#[cfg(any(test, feature = "test-hooks"))]`, because
  `cfg(test)` does not cross crates. fips-mesh enables `test-hooks` from its
  `[dev-dependencies]`, so hooks reach a build that compiles tests,
  examples or benches, and from its own `test-hooks` feature, which only
  the chaos break image's build turns on; a plain `cargo build`, release
  or not, leaves them out. Make the `cfg` change while the item is still in
  fips-mesh, so the move stays a pure rename.
- An inherent `impl` must live in the type's crate. Methods
  fips-mesh adds to a moved type move with it, or become a free function or
  an extension trait.
- Check `super::` imports as well as `crate::` ones when working out
  what a module depends on; both have to be satisfied inside the core.
- An intra-doc link to an item that stays in fips-mesh will not
  resolve from here. Write the name as plain text.
- Split the tests the same way: tests that use only moved items move
  with them, and the rest stay. Compare the test names before and after
  so none is lost.
- A module whose tests are inline has them extracted to their own file,
  as described under Tests, in a commit before the move.
- Every directory in this crate has a `README.md`: what the directory is
  for, what each file or subdirectory holds, how it relates to the
  levels above and below, and the rules or invariants someone changing
  it must know. Write it for a human reader and a coding agent alike.
  When code moves into a new directory, or a directory's contents
  change, add or update its README in the same change.
- A move changes no behaviour. Code that needs changing to meet the
  rules above (a clock read, a log line, a target `cfg`) is changed in a
  separate commit first, while it is still in fips-mesh.

## Checks

Both local CI (`testing/ci-local.sh`) and GitHub CI build, lint and
test this crate along with fips-mesh, because the workspace lists it in
`default-members`. They also build it on its own, under its own feature
resolution:

```bash
cargo clippy -p fips-core --lib -- -D warnings
cargo clippy -p fips-core --all-targets -- -D warnings
cargo clippy -p fips-core --all-targets --features slow-tests -- -D warnings
cargo test -p fips-core --features slow-tests
RUSTDOCFLAGS='-D warnings' cargo doc -p fips-core --no-deps
```

The first lints the library with only the features its
`[dependencies]` ask for. The second also type-checks the tests, and
in doing so gives the library the dev-dependencies' features, so code
that needs `secp256k1`'s `rand` or `std` passes it; the first does
not. The third lints the slow test suites the `slow-tests` feature
gates; the comment on that feature in `crates/fips-core/Cargo.toml` lists them.
Every platform's ordinary test run skips them; GitHub CI's Linux job
runs them on every push, and local CI with `--slow-tests` or at tiers
2 and 3 (but not in a single `--part` of tier 3). The fifth builds the docs with warnings denied, so a broken
intra-doc link fails it. Run all five before sending a change here. The
repository guards in `testing/` (atomics, comment references, log
strings) scan `crates/fips-core/src/` as well as `crates/fips/src/`.

Settlement's explorer runs only short searches, for its replay and
digest checks: its exhaustive searches of the named starts were
retired, and no test, here or in fips-mesh, runs one. Whether such
a search returns is an open decision.

These checks run on the host, where `std` exists, so they cannot catch
a dependency that links it. A separate build of the library for two
targets with no `std` at all, `thumbv7em-none-eabihf` (Cortex-M4F) and
`riscv32imac-unknown-none-elf`, fails on any such dependency with
"can't find crate for `std`":

```bash
testing/build-core-baremetal.sh
```

GitHub CI runs it on every push. Local CI runs it in every `--tier`
run except a single `--part` of tier 3, and otherwise only when asked
for, with
`testing/ci-local.sh --baremetal` or `FIPS_CI_BAREMETAL=1` in the
environment, because of the prerequisites below; a landing or merge-up
on a trunk path runs it explicitly.

It needs the two targets (`rustup target add thumbv7em-none-eabihf
riscv32imac-unknown-none-elf`), `clang` and `llvm-ar`, which compile
and archive the C in `secp256k1-sys`. The targets are not in
`rust-toolchain.toml`, so not every rustup user fetches them; they
belong to one toolchain, so they have to be added again when
`rust-toolchain.toml` moves to a new release. The Nix dev shell
provides neither target. Run the script after any change to this crate
if you have them; without them, the `--lib` lint above still catches
code that needs a `std` feature, but not a dependency that links
`std`. It builds `-p fips-core` only: fips-mesh needs `std`, and
building it alongside would turn `std` back on for the shared
dependencies.

## Stability

The public items fall in two tiers.

The stable tier is the items the crate's documentation shows: the
protocol's identifiers, wire formats and their codecs, its constants,
and the state and decision logic a driver of the core reads and calls.
They are plain `pub` and documented, and the crate's semver promise
covers them.

Two kinds of public item are outside that promise, and may change or go
in any release:

- Items marked `#[doc(hidden)]`, on the item or on its re-export:
  mechanism a driver may need, but whose shape may still change. That
  covers the lifecycle and state machines a driver steps
  (`proto::rekey`, `proto::settle` and `proto::probe`, the non-wire
  parts of `proto::lookup`, `proto::mmp` and `proto::path` other than
  the `PATH_` constants the docs show, the FMP and FSP lifecycle cores,
  the spanning tree's state and `proto::bloom::BloomState`), the
  node's identity cache, path MTUs, rate limiters and statistics history
  (`node`), the per-address limiter (`proto::rate_limit`),
  `transport::ethernet`, `transport::framing`, `transport::mtu`,
  `transport::presence`, `transport::stream`, `transport::udp`,
  `utils::bound_log`, `utils::counts`, `utils::hash`, `utils::onlink`,
  `utils::punch` and `utils::routable`, and single items elsewhere, such as the Noise
  session's worker hand-outs. `#[doc(hidden)]` is a convention: the
  compiler still lets any crate use such an item, and a crate that does
  takes on the risk of it changing.
- Items compiled only with the `test-hooks` feature, which exists for
  fips-mesh's tests and its chaos break image. No package build enables
  it.

`noise::aead::AeadKey` is an alias whose type depends on the `ring`
feature: `ring::aead::LessSafeKey` with it, and
`chacha20poly1305::ChaCha20Poly1305` without it. Both crates are
therefore public dependencies, and a major release of either is a
breaking release of this one.

## Versioning

The crate is published on crates.io together with fips-mesh, from one
tag, at the workspace's version (`version.workspace = true`). fips-mesh
requires exactly that version of it: the `fips-core` entry in the
top-level `Cargo.toml`'s `[workspace.dependencies]` is pinned with `=`,
because fips-mesh uses items outside the semver promise above, so a
later fips-core must not satisfy an earlier fips-mesh. A release's
version change therefore edits two lines of the top-level `Cargo.toml`,
the workspace version and that pin; cargo refuses to resolve the
workspace when they differ. Each trunk carries its own dev version in
both. The first published version is 0.6.0; versions of `fips-core`
below 0.6.0 on crates.io were published from a separate code base and
are not compatible with this crate.

`testing/check-crate.sh` checks both crates before publication: their
metadata, the exact pin, that `test-hooks` is not reachable from
fips-mesh's normal dependency or its default features, a dry-run
publish of the workspace, and the unit tests from each unpacked
`.crate`. `.github/workflows/crate.yml` runs it and publishes both
crates at a release tag.

## Files at this level

- `Cargo.toml`: the crate's manifest. Its `include` list decides what the
  published crate carries: `src/`, `CRATE.md` and `LICENSE`.
- `CRATE.md`: the crate's page on crates.io (`readme` in the manifest),
  written for someone adding the dependency. This README is for
  developers of the crate and is not packaged.
- `LICENSE`: a link to the top-level `LICENSE`, packaged as its contents.
- `README.md`: this file.
- `src/`: the crate's source; each directory under it has its own README.
