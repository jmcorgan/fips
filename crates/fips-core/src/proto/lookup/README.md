# crates/fips-core/src/proto/lookup

Mesh lookups: how a node finds a destination's tree coordinates by
asking its tree peers, and how it forwards, answers and rate-limits the
requests it receives. `Lookups` is the owner of all of it: it alone
holds and changes this state, and it only decides. It is given each
event with a view of the node, which it only reads, and the counters it
adds to, and returns what is to be done as effects, in order. In the
fips-mesh crate, `node/handlers/lookup.rs` builds the view, has the
node's work queue carry the effects out, and has the text of every line.

## Files

- `mod.rs`: declares the files and re-exports their public items.
  Every re-export but `wire`'s is `#[doc(hidden)]`: fips-mesh drives
  the lookups, which are outside the crate's semver promise, while
  `LookupRequest` and `LookupResponse` are wire vocabulary and stay
  documented, with `LookupRequest::forward` and `can_forward`, the
  per-hop TTL rule any forwarder applies. The tables and their bounds
  are named outside this directory only by tests.
- `core.rs`: `Lookups`. Its entry points are its events: `start` (look a
  target up, unless one is pending, held back after a failure or claimed
  by no peer), `tick` and `step` (the retry and timeout ladder, and the
  sweep of the full tables' log latches),
  `request` (a request from a peer: refused, answered or passed on),
  `response` (a response from a peer: passed back, or checked and acted
  on) and `topology_changed`. A tick returns steps, each decided when the
  queue reaches it, so that a retry sees what the one before it did.
  A request goes only to Full peers whose link meets its `min_mtu`, and a
  Leaf node passes none on, silently.
  Under `test-hooks` it lends its tables to tests, and makes a request
  with none of the checks of `start`.
- `effect.rs`: what goes in and comes out. `LookupView`, through which
  the host shows its peers, its tree and the node profiles (`is_leaf`,
  `is_full`, and `meets_mtu` for a request's `min_mtu`), and signs;
  `LookupParams`, the settings; `LookupCount`, what is counted, with `LookupReject` for what
  is refused, through `utils::counts::Counts`, since these counters are
  read while the lookups run; `LookupEffect` and `LookupStep`; and
  `LookupNote`, one variant for each line of the log.
- `state.rs`: `PendingLookup`, one lookup in flight; `RecentRequests`,
  the dedup cache with its per-peer arrival index and the ring of
  recently evicted request ids, which evicts when the arriving peer is
  over its share (it pays itself) or the cache is full (the peer holding
  the most entries pays); and `RecentRequest`, one cached request with
  its target, the peers it was forwarded to and the proof digests of the
  responses relayed for it.
- `limits.rs`: `LookupBackoff`, the forward rate limiter (keyed on the
  link peer a request came from and its target), the signing budget (a
  token bucket per link peer), and the caps on the dedup cache, the
  backoff table and the forward limiter.
- `wire.rs`: `LookupRequest` and `LookupResponse` and their codecs. On
  this line the request carries no origin coordinates (44 bytes with its
  type byte), and both messages end in zero or more TLV entries
  (`TlvEntry` from `proto::fmp`, `[field_num:2][length:2][value]`, little
  endian), added with `with_tlv` and decoded into `tlv_entries`.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **Tables a remote party fills are bounded.** The dedup cache, the
  backoff table, the forward rate limiter, each cached request's memory
  of relayed responses and the ring of evicted request ids have fixed
  caps (`MAX_RECENT_LOOKUP_REQUESTS`, `MAX_BACKOFF_ENTRIES`,
  `MAX_FORWARD_ENTRIES`, `MAX_RELAYED_DIGESTS`, `EVICTED_KEPT`) that
  requests cannot raise.
- **The request and response formats are wire format.** A change to
  either, including the TLV entries both end in, is a wire change.
- **Time is an argument.** Every type here that holds a time is generic
  over `I`, an instant of the caller's monotonic clock, and the functions
  that need the time take `now: I`; intervals and timeouts are
  milliseconds or seconds, and a window's end is built with
  `time::deadline`. The effects of an accepted response carry the one
  instant it was given for it, so that the route and the path MTU it
  brings age together.
- **An owner only decides.** No line, clock, channel or `async` here, and
  the fields of `Lookups` are private and listed in `scan::OWNERS` with
  what holds each when a peer changes. The tests of `../../scan.rs` read
  every source of this directory and below it for it, but for `tests/`.
