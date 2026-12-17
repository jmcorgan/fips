# crates/fips/src/gateway

The outbound LAN gateway: the library half of the `fips-gateway` binary
(`../bin/fips-gateway.rs`), which lets unmodified LAN hosts reach mesh
nodes. A LAN host asks the gateway's DNS listener for a `.fips` name; the
gateway forwards the query to the FIPS daemon's resolver, allocates a
virtual IPv6 address for the answer from a configured pool, installs
nftables DNAT and SNAT rules between that address and the node's mesh
address on the daemon's TUN, and answers with the virtual address. The
module is `crate::gateway`, declared `pub` in `../lib.rs` and compiled on
Linux only. It runs as root, beside the daemon, not inside it.

The binary wires the files together. At start it checks IPv6 forwarding
and proxy NDP, waits for the daemon's TUN, probes the daemon's resolver
(`[::1]:5354` by default), binds the DNS listener, starts the pool from
the previous run's state, builds the NAT table and the pool route, and
then runs the resolver, a pool tick every 10 seconds and the control
socket as tasks feeding one bounded event channel. The main loop turns
each pool event into a NAT command and a proxy NDP change. The
configuration is the `gateway` section, `../config/gateway.rs`.

## Files

- `mod.rs`: declares the submodules, all `pub` for the binary except
  `nft`.
- `dns.rs`: the resolver. `bind_listener` binds the LAN listener with
  arrival-interface reporting on; `probe_upstream` checks the daemon's
  resolver at start; `serve` and `run_dns_resolver` answer queries. Only
  names whose last label is `fips` are forwarded; a query that arrived on
  the mesh interface (the daemon's TUN) is dropped, so the listener never
  answers into the mesh. The daemon's resolver fills its identity cache
  as a side effect of answering, which routing through the TUN needs.
  Its inline `tests` module exposes query and pool helpers as
  `pub(in crate::gateway)` for the other test files here.
- `pool.rs`: `VirtualIpPool`, the allocation, lifetime and reclamation of
  virtual addresses from the pool's CIDR. A mapping is `Allocated` when
  created, `Active` while conntrack shows sessions on it, and `Draining`
  after its TTL while sessions remain. The pool is capped at
  `MAPPING_CEILING` (1000) mappings and admits new ones at `MAPPING_RATE`
  per second after a `MAPPING_BURST`. Session counts come from conntrack,
  read through `/proc/net/nf_conntrack` or, failing that, netlink
  (`SystemConntrack`, `probe_conntrack`). It also holds the durable mark,
  how far ahead of the issued addresses the saved state covers.
- `conntrack.rs`: `NetlinkConntrack`, the conntrack dump over
  `NETLINK_NETFILTER`, for kernels built without the proc file.
- `nat.rs`: `NatManager`, which rebuilds the whole nftables table
  atomically on every change (masquerades into the TUN, three rules per
  mapping, the port forwards, and the filter rules that drop forged mesh
  sources and reject unmapped pool traffic), and `NatDriver`, which runs
  rebuilds on a thread of its own, coalesces queued commands, retries a
  refused rebuild every 10 seconds and reports applied removals back.
  Rules name the TUN by the daemon's `tun.name`, not a fixed `fips0`.
- `net.rs`: `NetSetup`, the proxy NDP entries and the route for the pool
  range on the LAN interface, removed at shutdown; and the start-up
  checks of IPv6 forwarding, proxy NDP and the LAN interface.
- `state.rs`: the pool state kept across a restart, a file under
  `/var/run/fips-gateway` on tmpfs recording which addresses a client may
  still hold a cached answer for and how far the pool may issue. The next
  run holds those addresses until the answers expire, so a cached address
  is never handed to a different node.
- `control.rs`: `GatewayControlSocket` at `/run/fips/gateway.sock`,
  answering `show_gateway` and `show_mappings` from a `GatewaySnapshot`
  the pool tick publishes. It uses the daemon control socket's protocol
  and `serve` (`../control/`) and binds through `../utils/sockbind.rs`.
  `fipstop`'s gateway tab reads it.
- `events.rs`: `apply`, which turns one pool event into a command for the
  NAT worker and a proxy NDP change and queues both without waiting, so
  the main loop drains the event channel as fast as events arrive.
- `nft/`: the nftables netlink encoder `nat.rs` builds its batches with,
  private to this module. Its own README describes it.
- `shutdown.rs`: `stop_tasks`, which stops the resolver, tick and control
  tasks in an order that lets each end, and abandons any that does not end
  within `STOP_TIMEOUT`, so the route, proxy NDP and NAT cleanup after it
  is always reached. `EVENT_CAPACITY` sizes the event channel.
- `tests/`: unit tests kept outside their source files, including root
  network-namespace tests run by `testing/root-tests.sh`; its README
  names each.

## Rules for this level

- **Nothing blocks the runtime thread.** The gateway's runtime is
  current-thread, and the DNS resolver runs on it. A conntrack read, a
  state write and an nftables rebuild each run off it (a blocking thread
  or the NAT worker), and the conntrack read happens before the pool
  lock is taken, never under it.
- **An address is not reissued while a client may still hold it.** The
  saved state, the durable mark, the hold on the previous run's
  addresses and the `MAX_ABSENT_READS` wait before reusing a removed
  address all serve this. A state file is trusted for one start only:
  loading it removes it, and a failed write removes it too.
- **An unreadable conntrack source reads as no sessions.** Treating
  unknown as in use would pin every mapping forever; the cost accepted is
  that a live mapping can be reclaimed early while the source is
  unreadable. Mappings created while evidence is untrusted never count
  as used.
- **The mesh side is not a client.** Queries arriving on the TUN are
  dropped and replies to a forged mesh source are not sent into the
  mesh; the NAT table's filter rules drop forged mesh sources from the
  LAN.
- **Cleanup must be reachable.** Every task the main loop owns can be
  abandoned at its stop bound, so a stuck task cannot leave routes, proxy
  NDP entries or the NAT table behind.
- `testing/static/scripts/gateway-test.sh` reads `MAPPING_CEILING`,
  `MAPPING_BURST` and `MAPPING_RATE` out of `pool.rs` with `sed`,
  matching `pub const NAME: type = N;`; renaming or reformatting them
  breaks that test.
- New unit tests go in `tests/`. Most files here still carry older inline
  `mod tests` blocks.
