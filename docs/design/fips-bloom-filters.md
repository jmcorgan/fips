# FIPS Bloom Filters

> **Status (2026-07-12):** This document still describes the **abandoned v1.5**
> bloom design. The code on `next` is presently plain **v1** — the v1.5
> implementation was removed during the sans-IO refactor and replaced with the
> v1 filter. The target design is **v2** (per the settled v2 bloom protocol
> specification), which is **pending implementation**. Until v2 lands, treat any
> "Implemented" wording below as the retired v1.5 work, not the shipped code.

This document describes the bloom filter data structures, parameters, and
mathematical properties used by FIPS for reachability-based candidate
selection. It is a supporting reference — for how bloom filters fit into
the overall routing system, see
[fips-mesh-operation.md](fips-mesh-operation.md).

## What Is a Bloom Filter?

A bloom filter is a space-efficient probabilistic data structure that
tests whether an element is a member of a set. It uses a bit array and
multiple hash functions to represent a set compactly, with one key
tradeoff:

- **No false negatives** — if the filter says "not present," the
  element is definitely not in the set
- **Possible false positives** — if the filter says "present," the
  element is *probably* in the set, but might not be

This makes bloom filters well-suited for routing: a definitive "no"
eliminates a peer from consideration, while a "maybe" simply means the
peer is worth checking. The false positive rate is controlled by the
filter size and number of hash functions relative to the number of
entries.

## Purpose

Each node maintains bloom filters summarizing which destinations are
reachable through each of its peers. When forwarding a packet, a node
checks its peers' filters to identify potential routing paths — typically
up or down the spanning tree, unless a mesh peer provides a shortcut
directly to the destination. The actual forwarding decision is made by
tree coordinate distance ranking.

Bloom filters answer a single question: "can peer P possibly reach
destination D?" The answer is either "no" (definitive) or "maybe"
(probabilistic — false positives are possible, false negatives are not).

## Filter Parameters

| Parameter | Value | Rationale |
| --------- | ----- | --------- |
| Size | 1 KB (8,192 bits) | Balance between accuracy and bandwidth |
| Hash functions (k) | 5 | Optimal at ~1,200 entries; good compromise for 800–1,600 range |
| Size class | 1 (v1 mandated) | `512 << 1 = 1024` bytes |

### Why k = 5

The optimal number of hash functions is k_opt = (m/n) × ln(2). For
m = 8,192 bits:

| n (entries) | k_opt | Rounded |
| ----------- | ----- | ------- |
| 800 | 7.1 | 7 |
| 1,200 | 4.7 | **5** |
| 1,600 | 3.5 | 4 |

k = 5 is optimal at n ≈ 1,200 and a practical compromise across the
800–1,600 range. The FPR penalty versus the per-n optimal k is under
1 percentage point throughout this range.

## False Positive Rate (FPR) Analysis

The false positive rate for a bloom filter with m bits, k hash functions,
and n entries is:

```text
FPR = (1 - e^(-kn/m))^k
```

With m = 8,192 bits and k = 5:

| n (entries) | Fill % | FPR | Impact |
| ----------- | ------ | --- | ------ |
| 200 | 11.5% | 0.002% | Negligible |
| 400 | 21.7% | 0.048% | Negligible |
| 800 | 38.6% | 0.86% | Negligible |
| 1,200 | 51.9% | 3.8% | Minor — occasional unnecessary candidate |
| 1,600 | 62.3% | 9.4% | Elevated |
| 2,400 | 76.9% | 27% | Poor — filter losing discrimination |
| 3,350 | 87% | 50% | Useless for candidate selection |

### Filter Occupancy Model

Filter entries are determined by **network size and tree position**, not
node degree. Under tree-only merge with split-horizon:

- **Upward filter** (to parent): contains the node's subtree — small
  for deep nodes, at most N for the root
- **Downward filter** (to a child): contains the complement of the
  child's subtree — approximately N × (b-1)/b entries for branching
  factor b

The worst-case filter is the downward direction from the root's child,
containing roughly N × (b-1)/b entries. Upward filters remain compact
even in large networks.

For a tree with branching factor b ≈ 5:

| Network size (N) | Worst-case n | FPR | Assessment |
| ----------------- | ------------ | --- | ---------- |
| 500 | 400 | 0.048% | Negligible |
| 1,000 | 800 | 0.86% | Good |
| 2,000 | 1,600 | 9.4% | Acceptable |
| 3,000 | 2,400 | 27% | Poor |
| 5,000 | 4,000 | 63% | Filter nearly useless |

Upward filters remain excellent: a depth-2 node in a 10,000-node tree
has a subtree of ~400 entries (FPR 0.048%).

### Saturation Behavior

At 50% FPR (n ≈ 3,350), the filter provides no better than coin-flip
discrimination and is effectively useless for candidate selection.
Full saturation (FPR > 99%) occurs around n ≈ 10,000.

Tree-only merge propagation mitigates saturation by limiting each filter's
content to tree-relevant entries. A node's outgoing filter to its parent
contains only its subtree; its outgoing filter to a child contains the
complement. Neither filter contains entries from mesh shortcuts' transitive
information. This keeps upward filters compact regardless of network size,
but downward filters grow proportionally with N.

## Per-Peer Filter Model

Each node maintains a separate outbound filter for each peer. The filter
for peer Q answers: "which destinations are reachable through me (but not
through Q itself)?"

### Filter Computation

The outbound filter for peer Q is computed by merging:

1. **This node's own identity** (node_addr)
2. **Leaf-only dependents** (if any — future direction)
3. **Tree peers' inbound filters except Q's** (tree-only merge with
   split-horizon exclusion)

Only filters from **tree peers** (parent and children in the spanning tree)
are merged into outgoing filter computation. Filters from non-tree mesh
peers are stored locally for routing queries but are not propagated
transitively. This prevents bloom filter saturation where mesh shortcuts
cause every node's filter to converge toward the full network.

### Split-Horizon Exclusion

The exclusion of Q's own inbound filter prevents echo loops. Without it,
a node would advertise back to Q the destinations it learned from Q,
creating a routing loop where Q thinks it can reach a destination through
this node, and this node thinks it can reach the same destination through Q.

Split-horizon is computed per-peer: the outbound filter for peer Q merges
all tree peer inbound filters except Q's.

### Filter Propagation Diagram

![Bloom filter propagation on a spanning tree](diagrams/fips-bloom-propagation.svg)

The outbound filter for peer Q merges this node's identity with tree
peer inbound filters except Q's (split-horizon exclusion). Upward
filters (child → parent) contain the child's subtree, while downward
filters (parent → child) contain the complement.

### Directional Asymmetry

Because merge is restricted to tree peers, outgoing filters exhibit
directional asymmetry along tree edges:

- **Upward (child → parent)**: Contains the child's subtree — the child's
  own identity plus all entries merged from its children's filters
- **Downward (parent → child)**: Contains the complement — the parent's
  own identity plus entries from all other tree peers (siblings' subtrees
  and the parent's own parent direction)

Together, the upward and downward filters for a tree edge cover the entire
network with no overlap (excluding the node itself at the split point).

### Mesh Peer Filters

All peers — including non-tree mesh shortcuts — still **receive**
FilterAnnounce messages and **store** received filters locally. These
stored filters are consulted during routing (step 4 of `find_next_hop()`)
for single-hop shortcut discovery. However, mesh peer filters contain
only the mesh peer's own tree-propagated information, not transitive
entries from the broader network.

For a node with tree peers A, B and mesh peer C:

| Outbound to | Includes entries from |
| ----------- | -------------------- |
| A | Self + B's filter (tree-only merge, excluding A) |
| B | Self + A's filter (tree-only merge, excluding B) |
| C | Self + A's filter + B's filter (tree-only merge, C excluded as non-tree) |

## Filter Propagation

Filters propagate via **FilterAnnounce** messages exchanged between direct
peers. Each FilterAnnounce replaces the previous filter for that peer —
there is no incremental update.

### Update Triggers

New filter content is sent only on these events, never periodically:

- Peer connects (new filter includes the new peer's reachability)
- Peer disconnects (filter must exclude the departed peer's entries)
- A peer's inbound filter changes (outbound filters to other peers must
  be recomputed)
- The tree changes around this node: it switches parent or becomes
  root, or a peer starts or stops naming it as parent, which changes
  the set of tree peers whose filters are merged
- Local state changes (leaf-only dependent changes)
- A link rekey this node began completes, or this node moves its link to
  the peer onto a dial of the peer's, at that dial's msg3. The peer may
  have dropped the old peering, and this node's filter with it, without
  this node noticing: a peer that dropped this node takes a rekey this node
  starts as a new peer's dial, and its own new dial reads here as a crossed
  one. So the filter is sent again even when it has not changed, to that
  peer only. The peer is sent this node's TreeAnnounce again for the same
  reason. Each is sent once, and may be resent once more when no receiver
  report of the new session has arrived before it, which draws the
  unchecked resend below. A rekey the peer began sends nothing: its msg3
  names the session both nodes hold, so the peer had dropped nothing

An announce to a newly promoted peer waits until that peer's first
authenticated frame arrives. A peer that completes a handshake and then
sends nothing gets no filter and no resends. A working peer sends its
TreeAnnounce as soon as it promotes, so the wait is about one round trip;
tree announces are never held, so two nodes that both hold cannot wait on
each other.

The one timed send is the resend of an announce that was not confirmed
delivered. The transport accepting a FilterAnnounce does not mean the peer
received it: a datagram can be lost, or a link can go down for less than
the dead timeout without the peer being removed. Each announce therefore
stays outstanding until the link's ordinary MMP ReceiverReports show that
every link frame up to and including the announce's counter arrived. No
new message or field is involved.

A report covering the announce is compared with the report the announce
was sent after, its base. Between them the peer counted `got` frames, of
which `sure` arrived in counter order. A frame that arrived after a higher
counter is a reorder, and it can be one of the window's frames or a late
frame from before the base, so the frames of the window number between
`sure` and `got`. The announce is lost when `got` is below the number of
counters the window holds, and delivered when `sure` equals it, or when
`got` equals it and the base has no holes. A base has no holes when
nothing had been reported yet in the peer's first session, or when it is a
first-session report that counted exactly its highest counter plus one
frame. After a rekey the peer's cumulative count includes earlier
sessions, so no base can be shown to have no holes. Any other pair is no
evidence, and the 30 s fallback below covers the announce.

An unconfirmed announce is resent:

- on a report that covers it and shows fewer frames arrived than were
  sent;
- once, when the reports cannot check it (sent before the session's first
  usable report, carried over a rekey, or a report left over from the
  previous session), as soon as a usable report arrives, or after 30 s if
  none does. A usable report that does not yet cover an announce sent in
  the current session becomes the base it is checked against instead.

A report whose highest counter is at or above the next counter the current
session will use describes another session and is ignored. Each announce
gets at most one unchecked resend and three loss resends per session, and
a per-peer backoff spaces resends 1, 2, 4 ... s apart up to 60 s until
120 s pass with none, so a peer connection sees at most six resends in a
minute and one a minute while losses persist. A resend of content the
peer already holds changes nothing there, so it propagates no further.

### Merging Once per Tick

An accepted filter does not trigger a merge by itself. It only marks that
outgoing filters may have changed. The node merges once, on its next
maintenance tick, for every filter accepted since the last one, so a burst of
announces costs one merge rather than one each. A peer is then sent an update
only if its outgoing filter differs from the one it was last sent.

### Sequence Numbers

The node keeps a separate FilterAnnounce sequence for each peer. With one
shared sequence, the gaps a peer saw would tell it how many announces went to
others. The first number sent to a peer starts from a random offset, chosen
when the node starts, and rises with time. The offset keeps the number from
showing how long the node has been running. The rise means a peer that is
removed and comes back starts above every number it was sent before, so it does
not take new filters for old ones. The receiver's rule is in
[../reference/wire-formats.md](../reference/wire-formats.md#filterannounce-0x20).

### Rate Limiting

Updates are rate-limited at a 500ms minimum interval per peer
(`node.bloom.update_debounce_ms`) to prevent storms during topology
changes. Multiple pending changes within the cooldown period are
coalesced into a single announcement.

### Propagation Scope

Filters propagate transitively through tree edges only. Since the spanning
tree is a connected subgraph covering all nodes, every reachable
destination still appears in at least one tree peer's filter at steady
state. New nodes propagate through the tree within
O(depth) ticks, about 1 s per hop,
where depth is the tree depth: announces leave only on the node's
maintenance tick, so the 500 ms debounce is a floor and the tick sets the
cadence.

Mesh shortcuts provide single-hop filter visibility (the mesh peer's own
filter) but do not contribute to transitive propagation. This bounds the
information in each filter to tree-relevant entries rather than the full
network.

## Filter Expiration

Bloom filters cannot remove individual entries (this is a fundamental
property of the data structure). Entries are expired through:

- **Peer disconnect**: The entire inbound filter for the departed peer is
  removed, and outbound filters are recomputed
- **Filter replacement**: Each FilterAnnounce completely replaces the
  previous filter for that peer
- **Implicit timeout**: If a peer becomes unresponsive, the MMP link
  liveness detector eventually declares the link dead and removes the
  peer, which triggers filter cleanup as a side effect of peer removal.
  There is no independent filter staleness timer; the only timer is the
  30 s fallback that resends an announce the receiver reports cannot
  confirm (see Update Triggers).

## Membership Test

To test whether a node_addr is in a bloom filter:

```text
h1, h2 = first two little-endian u64s of SHA-256(node_addr)
for i in 0..hash_count:
    bit_index = (h1 + i * h2) % filter_bits
    if not bits[bit_index]:
        return false    // Definitely not present
return true             // Maybe present (possible false positive)
```

Where `filter_bits = 8 × (512 << size_class)` — 8,192 for size_class 1 (default).

The `hash_count` indices come from the two base hashes by double hashing,
as in Kirsch and Mitzenmacher, "Building a Better Bloom Filter", which shows
that two hash functions are enough without an increase in the asymptotic
false positive rate. The FPR figures in this document use the formula for
independent hash functions, so for this construction they are estimates.

## Wire Format

The FilterAnnounce byte layout (`msg_type 0x20`, flags, sequence,
base_seq, size_class, compressed payload) lives in
[../reference/wire-formats.md](../reference/wire-formats.md). The
v2 payload uses RLE-compressed full filters and XOR deltas
(`[count:2 LE][word:8 LE]` runs) so steady-state announcements are
typically a few dozen bytes; a `FilterNack` (msg_type 0x21) requests
full retransmission when a sequence gap is detected. Link encryption
adds 36 bytes of FMP framing (16-byte outer header + 4-byte inner
timestamp + 16-byte AEAD tag) on top of the compressed payload.

## Scale and Size Classes

### Scale Limits

Coordinate-based tree distance checking ensures correct routing decisions
at all network sizes — bloom filters are an optimization that narrows the
set of peers considered, not a correctness requirement. As filters
saturate, routing still works; it just evaluates more candidates per hop.

With the default 1 KB filter (size_class 1):

- **Small networks (< 1,000 nodes)**: Both upward and downward filters
  are highly accurate (worst-case FPR < 1%). Filters effectively narrow
  candidates to the correct forwarding peer on the first try.

- **Medium networks (1,000–2,000 nodes)**: Upward filters remain
  excellent. Downward filters approach 10% FPR at the worst case
  (near-root nodes). The additional false positives add minor overhead
  to candidate evaluation but do not affect routing correctness.

- **Large networks (> 2,000 nodes)**: Downward filters lose most of
  their discrimination value. At N ≈ 5,000, downward filters for
  near-root nodes have ~63% FPR, providing little benefit over evaluating
  all peers. Upward filters remain compact and accurate at any scale.
  Routing correctness is unaffected — greedy tree distance still selects
  the right next hop — but the efficiency gain from bloom filter
  pre-selection diminishes.

### Size Class Table

| size_class | Bytes | Bits | Notes |
| ---------- | ----- | ---- | ----- |
| 0 | 512 | 4,096 | Minimum |
| 1 | 1,024 | 8,192 | Default |
| 2 | 2,048 | 16,384 | |
| 3 | 4,096 | 32,768 | |
| 4 | 8,192 | 65,536 | |
| 5 | 16,384 | 131,072 | |
| 6 | 32,768 | 262,144 | Maximum |

The code accepts one size class and one hash count: a FilterAnnounce whose
`size_class` is not 1, or whose `hash_count` is not 5, is refused. The false
positive rate the receiver checks against its
[cap](#antipoison-inbound-fpr-cap) is the fill ratio raised to the hash count,
so only a fixed count makes the cap stand for one fill, about 72% at the
default.

### Adaptive Sizing

Filter size is a node property, not a link property. Each node selects
its own size class based on outgoing filter fill ratio: step up above
~20%, step down below ~5%, with hysteresis to prevent oscillation.
Nodes near the root of the spanning tree — which carry larger combined
filters — naturally upsize, while leaf and edge nodes stay small.

When a node receives a filter at a different size class than its own,
it converts on receipt: larger filters are folded down, smaller filters
are expanded via bit duplication. Routing queries use the peer's filter
at its native (advertised) size for full resolution; conversion happens
only when building the node's own outgoing filter.

### Folding

Larger filters can be **folded** to smaller sizes by OR-ing the two halves
together. A 2 KB filter folds to 1 KB by OR-ing the upper and lower
halves. This preserves the "maybe present" property (no false negatives
introduced) but increases the false positive rate.

The hash function design supports folding: membership tests at a smaller
size use `hash(item, i) % smaller_bit_count`, which maps to the same bit
positions that folding produces.

## Mesh Size Estimation

A filter's saturation can be inverted into an estimated entry count
via the standard formula `n ≈ -(m/k) · ln(1 − X/m)`, where `m` is the
filter size in bits, `k` is the hash count, and `X` is the population
count. Rather than estimate per-filter and sum, the node first builds
an **OR-union of every connected peer's inbound filter** — all routing
peers, including cross-links, not just the tree parent and children —
inserts its own address into the union, and inverts the cardinality
**once on the resulting union**. Because filter propagation is
split-horizon (each outgoing filter excludes the peer it routes back
to), every routing peer advertises a near-complete "whole mesh minus
my subtree" view, so the union covers the network. OR-ing is
idempotent, so overlapping bits deduplicate instead of over-counting,
and folding in all peers rather than only the tree neighborhood damps
the count flap on a parent switch (the cross-links still carry the
upward coverage) and removes any dependence on tree-declaration cache
freshness. The result is cached on the node and exposed through the
control socket and `fipstop` dashboard. (See `compute_mesh_size()` in
`crates/fips/src/node/mod.rs`.)

The estimator refuses to produce a value when any contributing filter
is above the antipoison FPR cap (`node.bloom.max_inbound_fpr`,
default `0.20`); a partial aggregate would silently underestimate.
Consumers handle the resulting `None` by displaying an "unknown"
state rather than a misleading number.

## Antipoison: Inbound FPR Cap

Inbound `FilterAnnounce` payloads are checked against
`node.bloom.max_inbound_fpr` (default `0.20`). Filters whose
estimated false positive rate exceeds the cap are dropped silently
(no NACK on the wire) — they would otherwise inflate downstream
candidate evaluation cost without contributing useful discrimination.
The cap also gates filters from feeding into mesh size estimation,
as described above.

Only the receiver applies a cap. A node sends its outgoing filter whatever
its false positive rate, since each receiver has its own setting and the
sender cannot know it. A receiver that refuses the filter keeps the last one
it accepted from that peer. A setting below `0.20` is raised to `0.20`, so a
filter within that rate passes the cap of every node that runs v0.5.4 or
later.

## Child Echo Guard

A tree child's inbound filter is merged into every outgoing filter,
including the one sent to the parent. A child that returns the filter
it was sent would make that upward filter claim everything the node
already knows. Each `FilterAnnounce` from a tree child is therefore
compared with the latest filter sent to that child and with each of the
three distinct filters before it that was replaced less than 99 seconds
ago, since a child whose view lags can return an earlier filter rather
than the latest. Against each, the overlap is the share of the sent
filter's set bits that the announced filter also sets. An unrelated
filter overlaps at about its own fill ratio, and a returned one at 1.0.
The announce is rejected when its overlap with any of them exceeds
`fill + δ × (1 − fill)`, with δ = `node.bloom.child_echo_threshold`
(default and least `0.8`, `1.0` disables it). The scaled form rejects a full
return at any fill below the FPR cap while still merging a subtree that
holds no more than the bound's share of any of those filters, as
happens when a peer with descendants becomes a child. An echo of a
filter older than those still passes.

An honest child can also announce more than that share. When a link
near the root is lost and most of the mesh moves under another child,
that child's new subtree is most of what the node had been sending it.
Nothing in the filter tells this from an echo, but time does: a real
echo follows the filters it is built from, and the 99 seconds are three
hops with an announce lost and resent on each. A rejected filter is
therefore held, one per child, and tested again on every tick. It is
accepted once it has waited 99 seconds, counted from the rejection or
from when the filter it matched was replaced, whichever is later. A
fresher announce from the child replaces it.

A rejected filter that still matches the latest filter sent is accepted
99 seconds after the rejection too, because the rejections themselves
can keep that match standing. When two regions trade places between two
children, each child's old filter stays in what the other one is sent
for as long as its new one is rejected, at one node or at two different
ones. Neither rejection would then end on its own. If the child announces
again during that wait and its filter still matches the same latest
filter, the 99 seconds keep running from the first of these rejections.
Once a different filter is sent to the child, they run from the last
rejection instead, because an echo that lasts follows each filter it is
sent and has to stay rejected.

The moved region is missing from this node's other filters until the
filter is accepted: about 99 seconds, or up to about 200 when the filter
it matched is replaced late in the wait or the child announces again
during it, and longer where nodes on the way up refuse it one after
another. There is no limit in one case: two regions have traded places,
and the filter sent to each child and the filter each announces all keep
changing, each more often than every 99 seconds. The rejections then
last until one of them has not changed for 99 seconds. In exchange, a
real echo that is the last thing a child announces, or that it repeats
while the filter it returns is still the latest, is accepted after the
same wait.

A sent filter is tested only when it has at least 128 set bits (below
that an honest child can match it by chance), and the guard applies
only when the child already has a stored filter. Like the FPR cap, a
rejection is silent on the wire and leaves the stored filter and its
sequence untouched, so the previous filter stays in use until the held
one is accepted or a later announce is. Every rejection is counted in
`bloom.child_role_rejected` and logged with the overlap, the bound, and
the digests of both filters: the first from a peer in each five minutes
at WARN, the rest at DEBUG. A held filter that is accepted is also
counted in `bloom.accepted`. Parents and non-tree peers are not
checked.

## Implementation Status

| Feature | Status |
| ------- | ------ |
| Variable-size bloom filters (512 B – 32 KB) | **Implemented** |
| 5 hash functions | **Implemented** |
| Split-horizon filter computation | **Implemented** |
| Tree-only merge propagation | **Implemented** |
| Directional asymmetry (subtree/complement) | **Implemented** |
| Per-peer filter maintenance | **Implemented** |
| Event-driven updates | **Implemented** |
| 500ms rate limiting | **Implemented** |
| Delta compression (XOR diff + RLE) | **Implemented** |
| FilterNack sequence recovery | **Implemented** |
| Adaptive sizing (fill-ratio heuristic) | **Implemented** |
| Fold/duplicate size conversion | **Implemented** |
| FilterAnnounce gossip (all peers) | **Implemented** |
| Filter cardinality logging | **Implemented** |
| Mesh size estimation (OR-union of peer filters) | **Implemented** |
| Inbound FPR cap (antipoison) | **Implemented** |
| Child echo guard | **Implemented** |
| Size class negotiation | Future direction |
| Folding support | Future direction |
| Adaptive filter sizing | Future direction |

## References

- [fips-mesh-operation.md](fips-mesh-operation.md) — How bloom filters fit
  into routing
- [../reference/wire-formats.md](../reference/wire-formats.md) —
  FilterAnnounce wire format
- [fips-spanning-tree.md](fips-spanning-tree.md) — The coordinate system
  that bloom filter candidates are ranked by
