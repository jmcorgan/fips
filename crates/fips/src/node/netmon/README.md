# crates/fips/src/node/netmon

Detection of a change in the host's network attachment, such as a laptop
moving from WLAN to LAN. The module is `node::netmon`, declared
`pub(crate)` in `../mod.rs`, which re-exports `NetmonTrigger` as part of
the crate's public API. This level only detects: it publishes a
`NetChange` on a channel the receive loop drains, and everything the node
does about one (dropping the connected UDP sockets of the peers that moved
and sending a heartbeat to those on connectionless transports) lives in
`../handlers/netmon.rs`.

The detector is a detached task that holds no node state and takes no node
lock. `../lifecycle/mod.rs` spawns it with `spawn_detector` after the
transports are up, when `node.netmon.enabled` is set, outside the
supervisor's child set: a detector that dies costs recovery latency, not
node health. It reads the peer list from the node's published entity
snapshot (`crate::control::snapshot::EntitySnapshot`), which is at most one
tick stale.

## How a change is detected

- **What is sampled.** `NetFingerprint` holds one local source address per
  peer whose transport address is a numeric IP endpoint
  (`PeerRow::probe_target` in the snapshot): the address the kernel would
  pick to reach that peer, found by connecting a UDP socket that never
  sends. A peer addressed by MAC, `.onion`, Nym recipient, scoped IPv6
  literal or an unresolved hostname contributes nothing, and a node with no
  such peers detects nothing. Probing per peer means an interface the node
  does not peer over (a container bridge, a VPN, a `veth`) cannot cause a
  change, and an on-link peer reached by its subnet route is seen.
- **When it is sampled.** `WakeSource` decides only when sampling is worth
  doing: a `LinkWatcher` (`crate::transport::watcher`) on `NETLINK_ROUTE`
  (Linux, Android, subscribed to `groups::EGRESS_PATH`) or `PF_ROUTE`
  (macOS, FreeBSD, and iOS, which takes the same `cfg` branch; checked on
  a real iPhone (TestFlight build) inside a packet tunnel extension, no
  fallback warning), a timer at `node.netmon.poll_interval_secs` on every
  platform as the only source or as a backstop, and pushes from an
  embedder through `NetmonTrigger::poke` (the Android path, where the
  netlink bind is refused, and the path an iOS embedder should use from
  `NWPathMonitor` whatever the routing socket does). A backend that fails to start falls back to the
  timer with one warning.
- **What counts as a change.** Two samples are compared over the peers
  present in both; peers joining or leaving are not a change. A peer whose
  probe stops answering counts as a move. A peer seen for the first time is
  judged against the source its own socket is bound to.
- **Debounce and pacing.** A handover is a burst of kernel events, so the
  detector resamples every `node.netmon.debounce_ms` until two samples
  agree, for at most `MAX_DEBOUNCE_ROUNDS` extra rounds, and reports no two
  changes closer than `MIN_CHANGE_INTERVAL` (1 s). The channel holds one
  change; the baseline advances only on a successful send, so a change that
  could not be queued is derived again from the same baseline and reported
  once the queue drains.

## Files

- `mod.rs`: the module doc, which carries the full reasoning for each
  choice above; `NetFingerprint` and its `sample` and `moved`;
  `ProbeTarget` and `probe_targets`; `NetChange`, `PeerSourceMove` and
  `NetChangeSummary` (the change and its log rendering); `WakeSource` and
  its backends; `NetmonTrigger`; `spawn_detector` and `run_detector`, the
  loop, which takes the sampler as a closure so tests can script it.
  `MAX_DEBOUNCE_ROUNDS` is also read by `crates/fips/src/config/mod.rs`, which refuses
  a `debounce_ms` whose worst case (that many rounds) reaches
  `node.link_dead_timeout_secs`, since the peering would be reaped before
  the change was reported. Changing the constant changes which
  configurations load.
- `tests.rs`: unit tests of the detector, declared from `mod.rs` as
  `mod tests;`. Debounce, coalescing, joins and leaves, wake sources and
  backend fallback run against a scripted sampler on tokio's paused clock;
  the few live-sampling tests assert only what holds on any host, a single
  interface CI container included.

The node's reaction is tested in `../tests/netmon.rs`, which builds
`NetChange` values with the `for_test` constructors here.

## Rules for this level

- Detection reads no node state other than the published snapshot and
  takes no node lock; keep it that way so it can run off the receive loop.
- A backend only wakes the detector. Whether a change happened is decided
  by the shared fingerprint comparison, so a new platform backend adds a
  wake source and no comparison logic of its own.
- No DNS resolution on the sample path.
- Unit tests go in `tests.rs`, not in `mod.rs`.
