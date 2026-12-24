# crates/fips-core/src/proto/bloom

Reachability bloom filters. Each node keeps a filter per peer saying
which destinations are reachable through that peer, merges them into
the filter it announces, and routes with them before it knows a
destination's coordinates. The fips-mesh crate's tree and bloom handlers
decode announcements, call `BloomState`, and send what it returns.

## Files

- `mod.rs`: declares the files and re-exports their public items.
  `BloomFilter`, `FilterAnnounce`, the filter size, hash count, v1 size
  class and acceptance cap are documented and stable. The `BloomState`
  re-export and the echo-check constants (`ECHO_MIN_BITS`,
  `ECHO_WARN_MS`, `ECHOAGE_MS` and `SENT_HISTORY`) are `#[doc(hidden)]`: a driver
  needs them, but their shape may still change, so they are outside the
  crate's semver promise.
- `core.rs`: `BloomFilter`, the bit array with its insert, merge and
  query operations and its fill ratio and false-positive estimate.
- `state.rs`: `BloomState`, the per-peer inbound filters, the outgoing
  filter computation, the decision of when to send an update, the
  history of filters sent to each peer, and the filter the echo check
  holds from each.
- `limits.rs`: the filter size, the v1 size class, the hash count and the
  child echo check's limits.
- `wire.rs`: `FilterAnnounce` and its codec.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **Identical arithmetic everywhere.** The false-positive estimate uses
  `crate::proto::math::powi` and `libm::log` rather than `f64` methods,
  so every platform computes the same bits. The estimate feeds a reject
  comparison that nodes must agree on.
- **The filter size, hash count and hashing are wire format.** Nodes
  test each other's filters, so all three must match across the mesh.
- **Received filters are untrusted.** `FilterAnnounce::decode` rejects
  any size class but the v1 one, so a peer cannot choose the size of the
  filter this node stores for it.
- **Test hooks.** `BloomState::last_update_sent` and
  `inbound_recomputes`, which exist only for fips-mesh's tests, are
  gated on `test-hooks`. Every other `BloomState` method is public in
  every build, and `BloomFilter::contains_bytes`, whose untyped byte form
  may change, is `#[doc(hidden)]`.
- **The wire vocabulary stays public.** `FilterAnnounce` keeps
  `with_size_class`, `filter_size_bytes` and `is_valid`, which state the
  size-class rule of the wire format, although nothing outside the core
  calls them.

## The sent-filter history and the child echo check

`BloomState` keeps the last `SENT_HISTORY` (four) distinct filters sent
to each peer, oldest dropped first; sending a kept filter again moves it
to the newest place rather than keeping it twice. `last_sent_filter`
returns the newest, and every reader that wants "what the peer was last
sent" (change detection, the announce delivery record, the control API
and the status snapshot) reads only that. `sent_history` returns them
newest first, without those replaced `ECHOAGE_MS` (99 s) ago or longer,
and only fips-mesh's child echo check reads it. `forget_sent` (the peer
restarted) and `remove_peer_state` (the peer was removed) clear the whole
record, history and held filter together, so both are cleared wherever the
newest filter is. A redial's swap, which keeps the peer's identity, clears
neither.

The child echo check refuses a tree child's announce that returns a
filter this node sent it (`BloomFilter::echoes`, at
`node.bloom.child_echo_threshold`). It tests the announce against each
kept filter with the same bound, because a child whose view lags can
return an earlier filter, which may overlap the latest by less than the
bound. An echo of a filter older than the history still passes and is
stored, and it is kept until the child's next accepted filter.

An honest child can look the same. When a region this node reached another
way moves under the child, the child's filter returns most of what it was
sent, and a child with nothing new to say announces that only once. Two
things keep that refusal from lasting:

- **The age limit.** A filter that was replaced `ECHOAGE_MS` ago is no
  longer tested against. The age runs from the replacement and not from the
  send, because a child builds on a filter for as long as it is the newest;
  the newest therefore never ages. `limits.rs` derives the 99 s from the
  longest a real echo is expected to lag.
- **The held filter.** A refused filter is kept, one per peer
  (`hold_filter`), whichever sent filter it matched, and fips-mesh tests it
  again on every tick. It is stored once it has waited `ECHOAGE_MS` and
  matches no earlier filter in the history. The wait runs from the refusal,
  and starts over (`renew_held`) while the filter still matches the newest
  one sent, so a run of quick sends that pushes the match out of the history
  does not release a fresh echo early. That ends `ECHOAGE_MS` after the
  refusal, when a filter that still matches the newest is stored. A fresher
  announce from the peer that is accepted, or refused as an echo, replaces
  the held filter; one refused for another reason leaves it. One with a
  lower sequence than the held filter's is stale. When the held filter and
  the one replacing it both match the newest sent, the `ECHOAGE_MS` limit
  runs on from the earlier refusal, or from when that newest filter was sent
  if that came later, so a child that goes on announcing small changes does
  not put its own acceptance off. Once a different filter is sent, the limit
  runs from the last refusal.

The end to starting over matters because a refusal keeps the child's old
filter in what this node sends on. When two regions trade places between two
children and the far ends of the lost links notice first, each child's new
filter matches the newest one it was sent, and only accepting the other
child's would replace that one. The two children can hang off different
nodes, where neither node can see the other's refusal, so only time ends it.

A region is therefore missing upward for about 99 s after the filter it
matched was replaced or its last announce was refused, whichever is later;
up to about 200 s when that filter is replaced late in the wait or the child
announces again during it, and longer where nodes on the way up refuse it
one after another.

A filter that keeps matching the newest one sent is thus stored once 99 s
pass in which its child is not refused again, or in which the child is
refused but sent nothing different. An echo and a moved region cannot be
told apart there, which leaves one case on each side:

- A real echo is stored after 99 s when it is the child's last word, or when
  the child repeats it while the filter it returns stands. A lasting echo of
  filters that change more often than that is not stored, as long as it
  follows them as often.
- Two regions that trade places stay refused for as long as the filter sent
  to each child and the one each announces both change more often than every
  99 s. The refusals end when one of these four pauses for that long.

An independent filter crosses one comparison by chance with some
probability `p`; across the history the chance is at most `4p` (union
bound). Exact hypergeometric tails at the default threshold 0.8, for
the 8192-bit filter:

- At the fills of fips-mesh's healthy-path test (a child's honest
  subtree of 650 entries, 2696 set bits, fill 0.329, bound 0.866): against
  a sent filter of 4479 set bits the bound needs 3879 shared bits, more
  than the child's filter has, so `p` is 0; against one of 2700 set bits
  `p` is about 1e-1218.
- At the worst case the `ECHO_MIN_BITS` floor allows (a sent filter of 128
  set bits, a child's filter at the FPR cap's fill 0.7248): `p` is about
  1.3e-10, so across the history at most about 5e-10 per announce.

A refusal is counted every time, but logged at WARN only for the first
from a peer in each `ECHO_WARN_MS` (five minutes); the rest go to DEBUG.
`BloomState::warn_echo` decides, from a per-peer stamp the caller reads
on its monotonic clock; `remove_peer_state` clears the stamp.

A FilterAnnounce the link refuses as larger than its MTU is retried every
tick and refused every time, so it is logged at WARN once per peering:
`BloomState::warn_mtu` is true the first time for a peer, and
`remove_peer_state` clears it. `forget_sent`, which handles a peer
restart, leaves it, because the link and its MTU outlive the restart.
