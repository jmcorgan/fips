# src

The source of fips-mesh, published as `fips-mesh`: the `fips`
library (`lib.rs`) and the four binaries built on it (`bin/`). The
library is the host side of FIPS. It owns the sockets, the TUN device,
the clocks, the threads and the logging, and drives the sans-IO protocol
cores of the `fips-core` crate (`crates/fips-core/`, whose README states
its rules)
with what arrives and the current time, carrying out the actions they
return.

Code moves from here into `fips-core` one module at a time. A moved type
has one public home, its `fips_core` path: this crate imports it from
there, and a library user reaches it as `fips::fips_core::...` through the
`pub use fips_core;` in `lib.rs`. Where a moved type takes host parameters
(an entropy source, a clock), the file here binds them in an alias such as
`CoordCache` or `Identity`. `crate::proto` is `fips_core::proto`, brought
in by `pub(crate) use` in `lib.rs`.

## Module map

The node is the center: `node/` holds the running node and its event
loop, and most other modules exist to be driven by it.

- `node/`: `Node`, its rx loop, handlers, sessions, settlement,
  lifecycle and network monitoring.
- `peer/`: what the node holds about each peer and each handshake in
  flight.
- `transport/`: the transports the node sends and receives frames over
  (UDP, TCP, Ethernet, Tor and Nym, which share a SOCKS5 layer, BLE and
  an in-process loopback).
- `ipv6tun/`: the IPv6 adapter: the TUN device, the `.fips` DNS
  responder, header compression on the mesh's IPv6 port and the
  adapter's status socket.
- `nostr/`: Nostr rendezvous: relay adverts, traversal offers, STUN and
  hole punching.
- `mdns/`: LAN discovery over mDNS.
- `native/`: the experimental native datagram API socket and its client
  library.
- `control/`: the control socket `fipsctl` and `fipstop` talk to.
- `config/`: the YAML configuration, identity key files and default
  socket paths.
- `gateway/`: the outbound LAN gateway, run by `bin/fips-gateway.rs`
  rather than the daemon. Linux only.
- `identity/`, `utils/`, `time/`: host bindings of core types
  (`OsEntropy`, `HostClock`), the session index allocator, the log file,
  interface reads and the Unix socket policy.
- `instr/`: the tick-body profiler. Only its no-op surface is compiled
  without the `profiling` feature.
- `bin/`: the daemon `fips`, `fipsctl`, `fipstop` and `fips-gateway`.

Each directory has its own README.

## Files at this level

- `lib.rs`: the crate root. Declares the modules, re-exports `fips_core`
  itself and the types this crate defines that a library user names at
  the crate root (the identity aliases, config, transport, peer and node
  types), and defines the
  `node_fault!` macro before every module so all of them see it. Outside
  test builds and the `test-hooks` feature `node_fault!` expands to the
  literal `false`, so production code has no fault switch to turn.
- `cache.rs`: `CoordCache`, the core's coordinate cache keyed from
  `OsEntropy`.
- `noise.rs`: `HandshakeState`, the core's Noise handshake drawing from
  `OsEntropy`, and a compile-time tie that fails the build if the core's
  AEAD is not `ring`'s.
- `dnsmsg.rs`: DNS message screening (`screen`) and reply building
  (`reply`) shared by the daemon's `.fips` responder (`ipv6tun/dns.rs`)
  and the gateway's forwarder (`gateway/dns.rs`). Pure: a reply carries
  a fresh header, the query's question byte for byte and only the
  records the responder produced, never anything else the sender put in
  its datagram.
- `hosts.rs`: `HostMap`, host names mapped to npubs from peer `alias`
  fields and the operator's hosts file (`/etc/fips/hosts`). Read by the
  DNS responder, the peer ACL, the node's reloader and `fipsctl`.
- `perf_profile.rs`: a runtime profiler of the FMP and FSP hot path,
  per-stage nanosecond counters printed by a background task when
  `FIPS_PERF=1` or `FIPS_PIPELINE_TRACE=1` is set. Unlike `instr/` it is
  always compiled; enabling it at run time adds a clock read and a few
  atomics per measured stage.
- `version.rs`: the version strings the binaries print, from the package
  version and the git hash and target `build.rs` sets.
- `testutil.rs` (tests only): crate-wide test helpers: node addresses
  from one byte, log capture (`capture_logs`, `LogCapture`), a TCP
  address whose SYNs go unanswered, the network namespace helpers
  (`run_ok`, `in_netns`) the root-only tests use, `shortage`, which runs a
  test in a child process that has no file descriptor left, and `write_script`,
  which writes a stand-in for a system program from a child process so
  that no fork in the test process can hold it open for writing. It also
  sets the test binary's allocator, which counts each thread's allocations
  (`allocations`).

## Rules for this level

- **Decisions belong in `fips-core`, I/O here.** New protocol logic goes
  into the core's sans-IO modules; this crate reads sockets and clocks,
  holds state and acts on what the core returns. A type moved to the core
  is named by its `fips_core` path, here and by library users; no public
  re-export is left at its old path.
- **Randomness and time come from the host bindings.** Core types that
  need them take `OsEntropy` (`identity/`) and `HostClock` (`time/`)
  through aliases defined here, not sources of their own.
- **`node_fault!` sites cost nothing in production.** The macro is
  defined in `lib.rs` before the modules, and outside test builds and the
  `test-hooks` feature the branch it guards compiles away. The feature is
  for the chaos break image alone; no package build enables it.
- **Tests live in their own files.** A directory's unit tests sit in its
  `tests.rs` or `tests/`, declared from the source file with
  `#[cfg(test)]` and, for a file module, `#[path = "tests/<file>.rs"]`.
  Older inline `mod tests` blocks remain in many files and are not
  converted in passing.
- **Keep each directory's README in step** with the files it describes.
