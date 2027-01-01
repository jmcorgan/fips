# crates/fips-core/src/proto/lookup

Mesh lookups: how a node finds a destination's tree coordinates by
asking its tree peers, and how it forwards, answers and rate-limits the
requests it receives. The fips-mesh crate's lookup handlers decode requests,
call the planners here through the `RoutingView` trait, and send what
they return.

## Files

- `mod.rs`: declares the files and re-exports their public items.
  Every re-export but `wire`'s is `#[doc(hidden)]`: fips-mesh drives
  the lookup machinery, which is outside the crate's semver promise,
  while `LookupRequest` and `LookupResponse` are wire vocabulary and
  stay documented, with `LookupRequest::forward` and `can_forward`, the
  per-hop TTL rule any forwarder applies. The bookkeeping that must stay
  level with the rest of the state is crate-private: the backoff's
  `prune` and `reset_all`, which `poll_pending` and
  `Lookup::reset_backoff` run, and the dedup cache's `record_recent`,
  `evict_oldest_from`, `heaviest_peer` and `peer_share`, which only the
  eviction policy inside `classify_request` calls.
- `core.rs`: the `RoutingView` trait through which fips-mesh shows
  its peers and tree, the `plan_forward` and `plan_initiate` planners,
  `plan_transit_forward` (which runs `plan_forward` through the forward
  rate limiter and records which link peers the request went to), their
  `LookupAction` and `ForwardOutcome` results; `classify_request`, which
  checks an arriving request against the dedup cache, records it and
  decides its route (`RequestOutcome`, `Classification`), evicting an
  entry, reported as an `Eviction`, when the arriving peer is over its
  share (it pays itself) or the cache is full (the peer holding the most
  entries pays);
  `classify_response`, which relays a transit response only
  from a peer the request went to, naming the request's target, and only
  once per proof digest (`ResponseRoute`, `Ineligibility`);
  `on_response_accepted`, the effects of a verified response to this
  node's own lookup; and the originator's decisions: `initiate_gate`
  (pending dedup, backoff suppression and bloom reachability,
  `InitiateDecision`), `initiate_failed` for a first attempt that reached
  no tree peer, and `poll_pending`, the retry and timeout ladder of the
  lookups in flight (`PollOutcome`).
- `state.rs`: `Lookup`, which groups the recent-request dedup cache with
  its per-peer arrival index (`recent_by_peer`), the ring of recently
  evicted request ids, the lookups in flight, the originator's backoff
  and the transit forward rate limiter; `RecentRequest`, one cached
  request with its target, the peers it was forwarded to and the proof
  digests of the responses relayed for it.
- `limits.rs`: `LookupBackoff`, the forward rate limiter (keyed on the
  link peer a request came from and its target), the signing budget (a
  token bucket per link peer), and the caps on the dedup cache, the
  backoff table and the forward limiter.
- `wire.rs`: `LookupRequest` and `LookupResponse` and their codecs.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **Tables a remote party fills are bounded.** The dedup cache, the
  backoff table, the forward rate limiter, each cached request's memory
  of relayed responses and the ring of evicted request ids have fixed
  caps (`MAX_RECENT_LOOKUP_REQUESTS`, `MAX_BACKOFF_ENTRIES`,
  `MAX_FORWARD_ENTRIES`, `MAX_RELAYED_DIGESTS`, `EVICTED_KEPT`) that
  requests cannot raise.
- **The request and response formats are wire format** and do not
  change on the deployed lines.
- **Time is an argument.** `Lookup<I>`, `RecentRequest<I>`,
  `PendingLookup<I>`, `LookupBackoff<I>` and the forward rate limiter
  hold instants of the caller's monotonic clock, and the functions that
  need the time take `now: I`; intervals and timeouts are milliseconds
  or seconds, and a window's end is built with `time::deadline`. The
  actions carry no time: the shell stamps the cache and path MTU writes
  of an accepted response with the one instant it read for it.
