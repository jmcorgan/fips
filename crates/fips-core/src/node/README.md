# crates/fips-core/src/node

Node-level bookkeeping that is not a protocol layer: the keys the node
knows, the path MTU of each destination, what is held for a destination
until its session opens, the rate limiters it applies before expensive
work, and the time-series history of its statistics. The name mirrors
fips-mesh's `crates/fips/src/node/`, where these files came from and
where the node state machine still lives; it is the home that state
machine moves into later.

## Files

- `mod.rs`: declares the modules, all `#[doc(hidden)]`: a driver builds
  and feeds them, but their shape may still change, so they are outside
  the crate's semver promise.
- `hold/`: `TunHold` and `NativeHold`, the owners of the datagrams held while
  a session opens or a route is looked up: the IPv6 adapter's and the native
  applications'. Its own README describes them.
- `identities/`: `IdentityCache`, the owner of the keys the node can name
  its destinations by, and of what the IPv6 adapter is told of them. Its
  own README describes it.
- `path_mtus/`: `PathMtus`, the owner of the path MTU of each destination,
  and of what the IPv6 adapter is told of it. Its own README describes it.
- `rate_limit.rs`: `TokenBucket`; `HandshakeRateLimiter`, the msg1
  limiter with a stranger bucket, an established-link bucket and a shared
  pending-handshake count (`PendingHandshake` releases a slot on drop);
  `derive_established_bucket`, which sizes the established-link bucket
  from configuration; and `SessionSetupRateLimiter`, two buckets per FMP
  link peer for inbound FSP SessionSetup. The module doc says why the msg1
  limiter is unkeyed and the setup limiter is keyed on the link peer.
- `stats_history.rs`: `StatsHistory`, a fast ring (1 s x 3600) and a
  slow ring (1 min x 1440) per node-level metric, and the same per
  tracked peer, with NaN for gaps and `Series` serializing NaN as JSON
  `null`. Peers silent for `PEER_EVICTION_SECS` are dropped.
- `tests/`: the unit tests. Its own README describes them.

## How fips-mesh uses it

fips-mesh binds the clock-generic types to its `HostClock` with
crate-private type aliases in `crates/fips/src/node/rate_limit.rs` and
`crates/fips/src/node/stats_history.rs`, and names the rest by their `fips_core::node`
paths. The callers read the host clock and pass the instant in.
`crates/fips/src/node/identities.rs` calls the identity cache, and
`crates/fips/src/node/path_mtu.rs` and the handlers the path MTUs, and
the handlers what is held.

## Invariants

- **Time is an argument.** The limiters and the history are generic over
  `C: time::Clock` and take `now: C::Instant`; the path MTUs and the held
  datagrams over its instants, and the identity cache takes milliseconds.
  Nothing here reads a clock, and every instant one value is given must come
  from the same clock.
- **Elapsed times saturate.** An instant earlier than the stored one
  counts as no time passed, as `saturating_duration_since` gives.
- **Per-peer maps are `BTreeMap`.** Their keys are link peers or tracked
  peers, bounded by the peer table and touched per handshake, per setup
  message or per tick, not per data packet. Iteration is sorted by
  `NodeAddr`.
- **Test-only accessors fips-mesh's tests use** are gated
  `#[cfg(any(test, feature = "test-hooks"))]`; the rest stay
  `#[cfg(test)]`.
