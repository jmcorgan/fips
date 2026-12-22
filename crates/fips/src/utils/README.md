# crates/fips/src/utils

Shared infrastructure that belongs to no protocol layer: the session
index allocator, the size-rolling log file, the system read of this
node's interface prefixes, and the Unix socket code every FIPS socket
and control client goes through. The module is `crate::utils`, declared
`pub` in `../lib.rs`.

It mirrors `fips-core`'s `utils` module (`crates/fips-core/src/utils/`), which holds
the pure value types. Where an item moved there, callers name it by its
`fips_core::utils` path, and the file here adds only what needs the
operating system: entropy, `getifaddrs`, logging or a socket.

## Files

- `mod.rs`: declares the submodules. `sockpeer` and `sockperm` are
  compiled on Unix only; `sockbind` compiles everywhere, but every item
  in it is `cfg(unix)`.
- `accept.rs`: what every accept loop in the daemon and the gateway does
  after a failed accept: an error that belongs to the one connection being
  accepted is retried at once, any other after `ACCEPT_PAUSE` (1 s), so a
  descriptor shortage costs one warning a second rather than a busy loop.
  The control, native API, IPv6 adapter status and gateway control sockets
  and the TCP and Tor transports call `next`; the BLE transport, whose
  accept borrows its acceptor mutably, calls `failed`; the macOS BLE agent
  server, which accepts on a thread, asks `pauses`. Crate-private.
- `index.rs`: defines `IndexAllocator` as the core allocator drawing
  from `crate::identity::OsEntropy`. `SessionIndex` and `IndexError` are
  named by their `fips_core::utils::index` paths.
- `logfile.rs`: `RollingFile`, a log file rolled by size (`ROLL_BYTES`,
  10 MiB, and `ROLL_KEEP`, 4 old files, by default), and `SharedLog`, the
  locked handle the daemon's tracing writer and its own direct lines go
  through. It exists for supervisors that cannot rotate the daemon's
  output: a process started by the Windows service control manager has
  no standard handles, and launchd holds a plain stdout file open and
  never truncates it. The live file keeps its name across a roll, so
  `tail -F` follows it. Used by `../bin/fips.rs`; the limits come from
  the node configuration (`../config/node.rs`).
- `onlink.rs`: `read_system`, which reads this node's interface prefixes
  with `if_addrs`, skipping loopback and interfaces reported down, into
  the core's `OnLinkPrefixes` (checked with its `read_suspect`). A
  failed or unusable read logs one warning per process and returns a set
  that refuses every candidate. Callers are LAN discovery (the read is in
  `../node/lifecycle/mod.rs`, which hands it to `../node/peering/lan.rs`),
  the Nostr traversal code and the IPv6 adapter's DNS responder.
- `sockbind.rs`: `bind`, the one place the FIPS Unix socket access
  policy lives, and `cleanup`, which removes a socket file at teardown.
  `bind` creates a missing parent at 0750, removes a stale socket file
  that no one is listening on (a live listener yields `AddrInUse`),
  binds through `sockperm`, gives the socket to group `fips` with mode
  0770, and applies the same group and 0750 to a parent it owns. When there
  is no `fips` group, or the change fails, the socket stays 0700, for the
  daemon's own user and root alone. All the FIPS sockets use it: the
  control socket (`../control/mod.rs`), the IPv6 adapter's status socket,
  the gateway control socket (`../gateway/control.rs`), the native datagram
  API socket (`../native/mod.rs`) and the macOS BLE agent server. It also
  holds `fips_user_id`, the `fips` account lookup `sockpeer` uses.
- `sockpeer.rs`: the control clients' check of who serves a socket.
  `peer_ids` reads the uid and gid of the process at the other end of a
  connected Unix socket (`SO_PEERCRED` on Linux and Android, `getpeereid`
  on the BSDs and macOS, an error elsewhere); `trusted`, `check_server`
  and `check_stream` accept only root, the client's own uid, or the
  `fips` account. `fipsctl` (`../bin/fipsctl.rs`) and `fipstop`
  (`../bin/fipstop/client.rs`) call it before sending anything.
- `sockperm.rs`: the permission-safe primitives under `sockbind`:
  `bind`, which holds the process umask at 0077 across `bind(2)` so only
  the owner can open the socket until `sockbind` has set its group, and
  `make_parent`, which creates a socket directory and its ancestors at
  0750. Only `sockbind` calls `bind`; `make_parent` has no caller outside
  this file's tests.
- `tests/`: unit tests for `accept.rs`, `onlink.rs`, `sockbind.rs` and
  `sockpeer.rs`; its README describes each.

## Rules for this level

- **Every accept loop goes through `accept.rs`.** One that only logs and
  retries takes a core while a connection waits and no descriptor is free.
  Give a new loop a test beside it that runs it out of descriptors
  (`crate::testutil::shortage::starve`).
- **Nothing in `logfile.rs` may emit a tracing event.** Its writer runs
  inside the subscriber with the `SharedLog` lock held, so an event from
  there re-enters that lock on the same thread and deadlocks. A failed
  roll is silent by design.
- **Every FIPS Unix socket binds through `sockbind::bind`.** The policy
  is kept in one place so a change reaches every socket; a socket that
  bound with its own copy would drift, as the gateway's once did.
- **User and group lookups use the reentrant calls.** `fips_group_id`
  and `fips_user_id` call `getgrnam_r` and `getpwnam_r` into their own
  buffers. Binds run on as many threads as there are nodes in a process,
  and musl's non-reentrant lookups corrupt the heap under that load;
  `tests/sockbind.rs` exercises it.
- **Group membership is not trust.** `sockpeer` checks the server's uid,
  never its groups: a member of group `fips` can bind a socket in a
  `root:fips 0770` directory under its own uid.
- **The interface read is never cached.** `read_system` is called at
  each use because interfaces change under DHCP and VPNs.
- New unit tests go in `tests/`, not in a source file. `logfile.rs`,
  `sockbind.rs` and `sockperm.rs` still carry older inline `mod tests`
  blocks.
