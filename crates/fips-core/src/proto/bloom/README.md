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
  re-export, the types for judging a child's returns (`Around`,
  `ChildView`, `Returned`, `Standing`, `Turn`) and the constants
  `ECHO_MIN_BITS`, `ECHO_WARN_MS` and `SENT_HISTORY` are
  `#[doc(hidden)]`: a driver needs them, but their shape may still
  change, so they are outside the crate's semver promise.
- `core.rs`: `BloomFilter`, the bit array with its insert, merge and
  query operations and its fill ratio and false-positive estimate.
- `state.rs`: `BloomState`, the per-peer inbound filters, the outgoing
  filter computation, the decision of when to send an update, and the
  history of filters sent to each peer.
- `returns.rs`: what is concluded about a tree child whose filter gives
  this node's own filter back, and what is merged for it.
- `limits.rs`: the filter size, the v1 size class and the hash count,
  and the times and sizes `returns.rs` works with.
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
  every build. `BloomFilter::contains_bytes`, whose untyped byte form may
  change, is `#[doc(hidden)]`, and so are `addr_hash` and `holds`, which test
  many filters for one address while hashing it once.
- **The wire vocabulary stays public.** `FilterAnnounce` keeps
  `with_size_class`, `filter_size_bytes` and `is_valid`, which state the
  size-class rule of the wire format, although nothing outside the core
  calls them.

## The sent-filter history

`BloomState` keeps the last `SENT_HISTORY` (four) distinct filters sent
to each peer, oldest dropped first; sending a kept filter again moves it
to the newest place rather than keeping it twice. `last_sent_filter`
returns the newest, and every reader that wants "what the peer was last
sent" (change detection, the announce delivery record, the control API
and the status snapshot) reads only that. `sent_history` returns all of
them, newest first, for finding returns: a child whose view lags can
return an earlier one. `forget_sent` (the peer restarted) and
`remove_peer_state` (the peer was removed) clear the whole history, so
it is cleared wherever the newest filter is, and by no other path.

## A child that gives our filter back

What we send a child leaves out what the child sent us. So a child's
filter that holds most of what we sent it, and claims our ancestors or
us and our other children, is no honest filter of a child: either the
child has another parent and we do not know it, or a node below it does.
Entries that left the mesh would go round that loop for ever.

Such a filter is a **return**. It is stored like any other, never
refused. What changes is what we merge for the child into the filters we
send, which `BloomState::child_view` says. `Tainted` is shown and logged as
`looped`:

| Standing | Merged | Why |
| --- | --- | --- |
| no record | the latest filter | no return |
| `Doubted` | the last filter that was no return, or the latest | for 10 s it is not clear where the child is; a later doubt, when another peer claims a `Tainted` child, merges the latest |
| `Tainted` | the latest filter | nobody else claims the child: it is ours |
| `Tainted`, in a pause | the child's address | what only goes round is gone after one trip |
| `Elsewhere` | nothing | another tree peer claims the child and what is below it |

- A child has a record exactly as long as its latest filter is a return.
  One honest filter ends every standing at once. For a child with a record
  the claims alone make a return: a node below it that refuses returns
  keeps an old one, which holds less and less of what we send, and the
  record must not end while it stays. An honest filter claims neither
  group, but for chance. That matters for a node with one child or one
  ancestor when a region moves under the child: the region's filter holds
  most of what was sent, and one of 1,000 entries claims a given address in
  one of 50 cases. What moved is then merged after one doubt and one pause.
  For a peer that was connected before it became our child the chance claim
  alone is enough, because its filter from before has made the record.
- A witness that the child is elsewhere is another child without a record,
  or our parent if its filter does not claim our side too. It must claim
  the child's address and most of the child's last filter that was no
  return: at the fills of a mesh of 1,600 nodes another filter holds one
  given address by chance in one of a hundred cases or more, and goes on
  doing so, and a real child taken for elsewhere costs the lookups of all
  below it. Once the child is elsewhere the address is enough, because what
  we know to be below it only gets older, and it stays enough when the
  claim was gone for a while.
- A declaration of the child that names us, two seconds or more after the
  return began, ends the doubt and outweighs a witness. One that repeats
  what we hold does so for `CONFIRM_FOR_MS` whenever it came: a child that
  repeats tells us within a minute when it has left, and a child whose
  returns alternate with honest filters begins a new record each time.
- A pause starts when a tainted child alone holds `PAUSE_ADDED_BITS` more
  than the least it held in the last one, at most every `PAUSE_GAP_MS`. It
  is over `PAUSE_CLEARED_MS` after every tainted child came down to within
  `PAUSE_CLEARED_BITS` of that, or after `PAUSE_MS`. It is watched until
  `PAUSE_LONGEST_MS` after its start: a child that comes down only after
  the end is on a longer loop, and the next ones may last as long as this
  trip took.
- The least of the whole time counts, and not what the child holds at the
  end: an announce lost on the loop, or a loop longer than the pause, would
  pass for what the child honestly adds. Before the first pause, what the
  child added before its first return stands in for it. That is only a
  guess, because it is often read just after a move.
- A node below the child that refuses returns keeps its old one through a
  pause, and the child then holds no less than before. The next pause waits
  for twice `PAUSE_ADDED_BITS` on top of that, and they end when nothing
  more comes.
- A node whose parent is on the same loop starts no pause, so that one node
  on a loop does.
- If all we merge comes within `LIMIT_SPARE_BITS` of our own acceptance
  limit, `Tainted` children are left at their address, the one that adds
  most first. A child whose loop is over is merged whole at once, and a
  short doubt does not count: honest children have one after a move. When
  leaving all of them out is not enough, nobody is.

Lookups are matched against the latest filter whatever is merged; only an
`Elsewhere` child counts as a peer outside the tree there. In honest meshes
most doubts end within three seconds, and lookups that used the older
filter meanwhile were lost.

The two groups a return can claim are counted apart: a node below the root
with many children has one ancestor, which the children would outvote.

All of it is one decision without I/O. The caller passes in the time and
the node's place in the tree, and calls `judge_announce` when a child's
filter is stored, `judge_children` once a tick and `note_declared` for
each tree declaration. `child_standing` and `pausing` tell for display and
the log what was concluded, and `kept_filter` gives the last filter of such a
child that was no return. It is merged only in the first doubt, and held after
that until the record ends or it is too old to tell where the child is. There
is none when the return was found by `judge_children` and not as it came, since
the filter it replaced is gone by then.

A FilterAnnounce the link refuses as larger than its MTU is retried every
tick and refused every time, so it is logged at WARN once per peering:
`BloomState::warn_mtu` is true the first time for a peer, and
`remove_peer_state` clears it. `forget_sent`, which handles a peer
restart, leaves it, because the link and its MTU outlive the restart.
