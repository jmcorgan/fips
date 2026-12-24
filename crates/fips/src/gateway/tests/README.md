# `crates/fips/src/gateway/tests/`

Unit tests for files in `crates/fips/src/gateway/` that keep their tests outside the
source file. Each file here is a child module of the source file it tests,
declared from that file as `#[cfg(test)] #[path = "tests/<file>.rs"] mod
<name>;`, so it can reach the source file's private items.

- `conntrack.rs` tests `../conntrack.rs` as module `conntrack_tests`: a
  netlink conntrack dump read into a snapshot limited to the pool prefix
  counts and binds no address outside it, and gives the pool the same
  sessions, bindings and replies for pool addresses as a whole-table read,
  including a pool address seen only as an entry's reply destination. It
  uses the dump-building helpers of `../conntrack.rs`'s inline `tests`
  module and `assert_view` from `pool.rs` here. `NetlinkConntrack`'s own
  prefix read is not covered: it needs a netlink socket and
  `CAP_NET_ADMIN`, so a revert of it to a whole-table read passes every
  test and loses only the memory saving.
- `control.rs` tests `../control.rs` as module `bound_tests`: the gateway
  control socket's connection handler stops reading a request at its 4 KB
  cap, which `crate::control::serve` takes for every control-style socket.
  A client on a Unix socket pair sends a request with no newline and keeps
  its write half open, so the handler never sees end of file. A request of
  exactly one byte over the cap gets `request too large`, which pins the
  bound: a handler that allowed more would wait for more bytes and answer
  `read timeout`. A 16 MiB request gets `request too large` at once rather
  than after the handler drains it. The client reads one reply line only: a
  read past it fails with a connection reset once the handler has closed
  with request bytes unread. It also checks that `show_mappings`, given a
  mapping keyed as a `.fips` answer keys it, carries no `node_addr`, and
  never the padded pool key: a mesh address carries only 15 bytes of the
  node address, so the reply names the node by `mesh_addr`. The accept loop,
  in a process with no descriptor left (`crate::testutil::shortage`), waits
  between attempts and answers once one is free. Runs without root.
- `dns.rs` tests `../dns.rs` as module `mesh_tests`: the gateway forwards
  only names whose last wire label is `fips` and refuses the rest, a single
  label holding a dot among them; and the gateway DNS
  listener does not answer, forward or map a query that arrived on the mesh
  interface, the daemon's TUN, whose name `serve` is given (`fips0` in these
  tests). It covers the drop rule (`mesh_arrival`), that
  `bind_listener` turns on arrival-interface reporting, `serve_excluding`
  with loopback standing in for the mesh, and, in root network-namespace
  tests, the listener on a wildcard bind with a veth named `fips0`, including
  a `fips0` recreated under the running listener. The root tests also check
  that the listener does not send its reply to a LAN query from a forged mesh
  source (`fd00::/8`) into the mesh, on a wildcard bind and on a bind to one
  LAN address, while LAN clients with a global or an on-link ULA address are
  still answered: an nftables counter in the gateway namespace counts UDP
  leaving by `fips0` from the listener's port
  (`GatewayNetns::forge_source`, `mesh_replies`). The reply-path
  decision is the daemon responder's (`reply_path` in `crates/fips/src/ipv6tun/dns.rs`),
  whose tables are tested in that file's own tests (with a strict pin, as on
  Linux) and in `crates/fips/src/ipv6tun/tests/dns.rs` (without one). It also covers the
  gateway's startup probe of the daemon's resolver (`probe_upstream`): it
  passes on the daemon's own answer, ignores a datagram from another source
  or one that does not answer its question, and waits out its time on a
  closed upstream port. It covers how the listener runs queries side by
  side: while a `.fips` query waits on an upstream that never answers it,
  another client's `.fips` query and a non-`.fips` query are answered at
  once, and while as many `.fips` queries as the listener works on at once
  (`MAX_QUERIES`) are waiting, one more gets `SERVFAIL` at once and is not
  forwarded. It covers the wait for a new mapping's rules: a query for a
  new name is not answered while the main loop holds the mapping's event
  unconfirmed, and gets `SERVFAIL` once the wait runs out; a repeat query
  for the name waits on the same mapping and both get the address once it
  is confirmed; and a new name whose event cannot be sent gets `SERVFAIL`.
  It also checks the pool key `node_addr_from_mesh` derives from a mesh
  address: the node's first 15 bytes and a zero, shared by two nodes that
  differ only in the last byte, so it is not the node's address.
  Tests that expect an address use `confirmed_events` (in `../dns.rs`'s
  inline `tests` module), a channel whose new mappings are confirmed as
  they are sent. These run without root, on loopback.
- `events.rs` tests `../events.rs` as module `tests`: applying pool events
  never waits on a proxy NDP change. With a shell script in a temporary
  directory standing for `ip` and sleeping 100 ms per add, 100 new-mapping
  events sent through a channel of the gateway's capacity are all taken off
  it within a second, and every add still lands. An add, a removal and a
  second add of one address apply in that order even when an add takes
  longer than a removal, while another address's change does not wait for
  them; and a stop abandons changes still running at its bound. A new
  mapping is confirmed to the resolver only once the NAT worker has its
  rules in the table and its proxy entry has been added; one whose rebuild
  the kernel refuses is confirmed only after a later rebuild succeeds; and
  one removed before its rules are in place is never confirmed and gets no
  proxy entry. Runs without root; the script touches no interface.
- `nat.rs` tests `../nat.rs` as module `tun_tests`: every rule that matches
  the TUN by interface name uses the name the manager is given, the daemon's
  `tun.name`, so with a TUN named `fipsx` no rule names `fips0` and as many
  rules name `fipsx` as name `fips0` under the default name. Runs without
  root; it builds the rules and opens no netlink socket. It also holds the
  golden tests: each of a fixed set of manager states encodes to exactly the
  batch recorded for it in `fixtures/`
  (`encoded_batches_match_the_recorded_bytes`, which on a difference decodes
  the first differing message from the netlink layout alone), and a root
  network-namespace test sends each recorded
  rebuild to a kernel and compares `nft -j list ruleset` with the listing
  recorded beside it, then checks the cleanup leaves no table
  (`golden_batches_install_the_recorded_ruleset`). With
  `FIPS_NFT_FIXTURE_DIR` set, both record instead of comparing, then fail.
  `the_recorded_cases_use_every_expression_kind` checks that the recorded
  rebuilds between them use every expression the table builds in every
  variant it builds (each meta key, compare operator, payload field,
  verdict, data register and NAT form), so the byte comparison covers the
  whole encoder in `../nft/`.
  `a_rebuild_past_one_element_message_carries_every_mesh_address` checks
  that a rebuild with more distinct mesh addresses than one element message
  carries (2340) sends them in as many messages as they need, each once and
  in order, still asking an acknowledgement of the last object only, and a
  root network-namespace test sends a rebuild with 5000 and checks the
  kernel's `fips_mesh_sources` set holds all of them
  (`a_rebuild_past_one_element_message_installs_every_mesh_address`).
- `fixtures/` holds those recorded batches and listings; its `README.md` says
  how they were made and how to record them again.
- `net.rs` tests `../net.rs` as module `proxy_tests`: how the gateway reads
  the proxy NDP sysctls for its start-up warning (`proxy_on`). Proxy NDP
  counts as on when either `all/proxy_ndp` or the LAN interface's own
  `proxy_ndp` is set, off when both read zero, and unknown when neither can
  be read. Runs without root, on a sysctl tree in a temporary directory. It
  also covers how the start-up check of port-forward targets reads the
  outgoing interface from `ip -6 route get` (`route_dev`): the word after
  `dev`, or none when the answer has no `dev`; and how the proxy NDP sweep
  reads `ip -6 neigh show proxy` (`proxy_addrs`) and tests an address
  against the pool prefix (`in_cidr`), and the interface lookup by name
  (`iface_index`): loopback is found, an unknown name fails, and a name
  holding a NUL byte is refused as invalid input. Root network-namespace
  tests, on a dummy `lan0`, stand for a host after an unclean exit: a
  `local` pool route left behind is taken over by the next start and
  removed by its clean stop;
  proxy NDP entries inside the pool are removed by the start's sweep and by
  the clean stop, and entries outside the pool are kept. With `ip` slowed by
  a script, a proxy add still running at the stop bound, or an earlier
  change queued ahead of the one abandoned there, is stopped with it and
  does not land after the cleanup sweep.
- `pool.rs` tests `../pool.rs` as module `pool_tests`: after a crash
  restart on a seven-address pool that holds every offset, a hold that ends
  inside an allocation, with no tick between, frees offsets past the durable
  mark, so that name is refused with `AwaitingMark`; the refusal leaves a
  state write due and signals the writer (`mark_signal`), and once that write
  is confirmed the next name gets its address. A refusal while every offset
  is still held signals nothing. It also covers conntrack reads limited to
  the pool prefix (`snapshot_within`): a proc-format table mixing pool
  entries, routed entries and an entry whose only pool address is its reply
  destination is read with nothing outside the prefix kept, and with the
  same view for pool addresses as a whole-table read, both parsed directly
  and read from a temporary file through `read_within`; `SystemConntrack`
  reads each source through its prefix read; a querier without one has the
  rest dropped by the trait's default; and a prefix of length 0 or past 128
  is well formed. `ProcConntrack`'s prefix read, a call to `read_within`
  with the live `/proc` path, is not itself covered: a revert of it to a
  whole-table read passes every test and loses only the memory saving.
- `shutdown.rs` tests `../shutdown.rs` as module `tests`: stopping the
  gateway's tasks returns, so the cleanup after it is reached, with the real
  resolver or a stand-in with the tick's shape parked in `send` on a full
  pool-event channel of the gateway's capacity, the real resolver's client
  then getting `SERVFAIL` since no rules will come for its mapping; and that
  a task which does not end on the signal (the real resolver waiting on a
  silent upstream, a tick waiting on a lock) is abandoned at the stop bound.
  Runs without root, on an IPv4 loopback listener with a fake upstream.

## Rules

- Older tests in `crates/fips/src/gateway/` stay in their source files' inline
  `mod tests` blocks; new tests go here. A file that already has an inline
  `tests` module declares its file here under a different module name. The
  inline `tests` module in `../dns.rs` exposes the query, answer, pool and
  confirmed event channel helpers these tests share as
  `pub(in crate::gateway)`, so the tests of other files in
  `crates/fips/src/gateway/` can use them too; `confirmed_events` is
  `pub(crate)`, since the daemon resolver's interop tests in
  `crates/fips/src/ipv6tun/dns.rs` drive the gateway too.
- The network-namespace tests need root. They are `#[ignore]`d, so the
  normal test run skips them. `testing/root-tests.sh` runs them as root:
  GitHub CI's `test-root` job runs it under `sudo`, and local CI runs it
  at every tier, in a container, or under `sudo` with `--root-tests`. By
  hand,
  build with `cargo test --lib --no-run` and run the test binary under
  `sudo` with `--ignored`. They use the crate-wide namespace helpers in
  `crates/fips/src/testutil.rs` (`run_ok`, `in_netns`).
- A script that stands for `ip` is written with `testutil::write_script`,
  not `std::fs::write`. A script written from the test process can fail to
  run with `ETXTBSY` when another test forks while it is being written; see
  that function.
- The listener resolves the mesh interface's index, and on a specific bind
  probes the reply's route, in the calling thread's network namespace for
  every query, so a namespace test runs `serve` on a thread inside the
  gateway namespace, not on the test's own runtime.
