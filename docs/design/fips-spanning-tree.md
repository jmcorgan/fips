# FIPS Spanning Tree

This document describes the spanning tree algorithms and data structures
used by FIPS for coordinate-based routing. It is a supporting reference
for readers who want to understand the tree internals — for how the
spanning tree fits into the overall mesh operation, see
[fips-mesh-operation.md](fips-mesh-operation.md).

## What Is a Spanning Tree?

A spanning tree is a subset of the links in a mesh network that:

- **Reaches every node** — no node is disconnected
- **Contains no cycles** — there is exactly one path between any two nodes
- **Has a single root** — one distinguished node from which all paths descend
- **Assigns every non-root node exactly one parent** — creating a
  hierarchy from leaves to root

Because a tree has no cycles, any node's position can be described by
its path to the root. This path serves as a coordinate in a virtual
address space, enabling distance calculations and routing decisions
without global topology knowledge.

There is nothing special about the root node other than providing the
center of the coordinate system. Being root implies no additional
processing, routing, or operational burden — the root runs the same
protocol as every other node.

## Purpose

The FIPS spanning tree gives every node in the mesh a **coordinate** — its
ancestry path from itself to the root. These coordinates enable:

- Distance calculation between any two nodes without global topology
  knowledge
- Greedy routing where each hop reduces distance to the destination
- Strict-progress forwarding: each hop forwards only to a peer closer to
  the destination by its own view of the destination's coordinates (when
  hops hold different coordinates this does not rule out a loop; the TTL
  bounds it)

## Root Discovery

The root is the node with the **lexicographically smallest node_addr** among
all reachable nodes. There is no election protocol, no voting, no
negotiation — each node independently discovers the same root by
evaluating the TreeAnnounce messages from its peers and selecting the
minimum root.

When a node first joins the network with no peers, it is its own root. As
it connects to peers and receives their TreeAnnounce messages, it discovers
smaller node_addrs and converges to the global root.

If the network partitions, each segment independently discovers its own root
(the smallest node_addr in that segment). When segments rejoin, all nodes
discover the globally-smallest root through TreeAnnounce exchange and
reconverge to a single tree.

## Parent Selection

Parent selection and reselection is the primary means by which the mesh
self-organizes into an efficient routing structure. By having each node
choose the parent with the best measured link performance, packet
routing up and down the tree follows the best available path that
reduces distance to the destination.

Each node selects a single parent from among its direct peers. Parent
selection uses cost-weighted depth to balance tree depth against link
quality.

### Selection Criteria

1. **Find the smallest root** among the peers whose advertised path does not
   contain the local node. A path that does, as a child's, offers no way to
   the root it ends at, so that root is not looked for on its account
2. Compute **effective depth** for each candidate peer:
   `effective_depth = peer.depth + link_cost`, where
   `link_cost = etx * (1.0 + srtt_ms / 100.0)` using locally measured MMP
   metrics. During cold start (no peer has MMP data yet), candidates without
   measurements default to `link_cost = 1.0`, preserving pure depth-based
   behavior. Once any peer has MMP data, unmeasured candidates are excluded
   so that a freshly connected peer cannot win parent selection on the
   default cost alone. An unmeasured peer is still taken to correct the
   root when no measured peer reaches the smallest root, but never to win
   a cost-based switch.
3. Apply **hysteresis**: switch parents only when the best candidate's
   effective depth is significantly better than the current parent's:
   `best_eff_depth < current_eff_depth * (1.0 - parent_hysteresis)`
   (default `parent_hysteresis = 0.2`, requiring 20% improvement)

### Mandatory Switch Triggers

Four conditions bypass both hysteresis and the hold-down timer, triggering
immediate parent reselection:

1. **Parent loss**: Current parent is no longer in the peer set (link
   broken, peer disconnected)
2. **Better root**: A peer advertises a smaller root than the current
   tree's root — always switch regardless of effective depth
3. **Loop**: The parent announces a path that contains this node, so it can
   no longer lead to the root. The node moves at once to the best peer whose
   path does not contain it, normally on the same root
4. **Silent new parent**: Nothing arrives from a new parent in time, and
   another candidate exists (see [After Parent Change](#after-parent-change))

A move to another parent out of a loop is an ordinary parent switch and is
counted in `parent_switches`. If no peer can take the parent's place, the node
becomes its own root, which `loop_detected` counts (with one exception, under
[Tree counters](../reference/control-socket.md#tree-counters)).

### Stability Mechanisms

- **Hold-down timer** (`hold_down_secs`, default 30s): After any parent
  switch, non-mandatory re-evaluation is suppressed to allow MMP metrics
  to stabilize on the new link.
  [Mandatory switches](#mandatory-switch-triggers) bypass the hold-down.
- **Periodic re-evaluation** (`reeval_interval_secs`, default 60s):
  Re-evaluates parent selection using current MMP link costs, independent
  of TreeAnnounce traffic. This catches link degradation after the tree
  has stabilized and change-driven TreeAnnounce gossip has stopped. It
  runs only on a node with two or more peers, and when it finds no
  reason to switch parent or become root it re-broadcasts the unchanged
  declaration.
- **Flap dampening** (`flap_threshold` / `flap_window_secs` /
  `flap_dampening_secs`): If a node's parent switches reach
  `flap_threshold` (default 4) within a fixed window of
  `flap_window_secs` (default 60s) opened by the first switch, an
  extended hold-down of `flap_dampening_secs` (default 120s) is
  imposed. This reduces TreeAnnounce storms from link flapping without
  delaying legitimate reconvergence.
  [Mandatory switches](#mandatory-switch-triggers) bypass dampening.
- **Local-only metrics**: Link costs use only locally measured MMP data
  (ETX and SRTT). No cumulative path costs are propagated, avoiding
  the trust problems inherent in self-reported cost metrics in a
  permissionless network.
- **Loop rejection**: Candidates whose advertised ancestry already contains
  the local node are skipped, preventing two nodes from selecting each
  other as parent and entering an alternating coordinate loop. They do not
  count toward the smallest root either, so a node beside a peer on a
  larger root takes that peer rather than standing as its own root while a
  looping path names a smaller one.

### After Parent Change

When a node changes its parent:

1. Increment its own sequence number
2. Recompute its coordinates from the new ancestry path
3. Sign a new TreeAnnounce declaration
4. Announce to all peers
5. Drop cached coordinates that route through this node (parent switch
   or ancestry change) or sit under another root (becoming root); both on
   parent loss, on loop detection, and on a switch that an announce makes to
   a larger root. Other cached entries are kept.

A new parent then stays unconfirmed until a frame from it arrives. A
switch made on a peer's coordinate from before its link went silent can
leave two nodes each other's parent across that link, and no announce
crosses the link to show either of them the loop. If nothing arrives from
the new parent within one heartbeat interval plus the longest MMP report
interval (15s at defaults), the node switches to another candidate,
chosen as on parent loss and taken as a mandatory switch, and keeps the
silent peer out of parent candidacy until a frame from it arrives or the
peer is removed. With no other candidate the node keeps the parent. A
peer kept out is still taken when no other candidate reaches the smallest
root offered to the node, so a node never becomes root because of it. If the
silent peer is the only way to that root, the drop moves the node to a
larger root and its next evaluation takes the peer back, once per
deadline, until the peer is heard from or removed.

## Coordinate Computation

A node's coordinate is its full ancestry path from itself to the root:

```text
coords(N) = [N, Parent(N), Parent(Parent(N)), ..., Root]
```

Coordinates are ordered self-to-root. For a node D at depth 4:

```text
coords(D) = [D, P1, P2, P3, Root]
```

The root's coordinate is simply `[Root]` (depth 0).

## Tree Distance

Tree distance between two nodes is the number of hops through their lowest
common ancestor (LCA). Because coordinates are ordered self-to-root, common
ancestry appears as a common suffix.

```text
tree_distance(a, b):
    lca_depth = longest_common_suffix_length(a.coords, b.coords)
    a_to_lca = len(a.coords) - lca_depth
    b_to_lca = len(b.coords) - lca_depth
    return a_to_lca + b_to_lca
```

Example: If A has coordinates `[A, X, Y, Root]` and B has coordinates
`[B, Z, Y, Root]`, the common suffix is `[Y, Root]` (length 2). Distance =
(4 - 2) + (4 - 2) = 4 hops.

The self-distance check in greedy routing uses this calculation: a packet is
forwarded to a peer only if the peer is strictly closer to the destination
than the current node.

## TreeAnnounce Processing

When a node receives a TreeAnnounce from peer P:

1. **Validate version**: Reject if version ≠ 0x01
2. **Verify signature**: Check P's declaration signature using P's known
   public key (established during Noise XX handshake)
3. **Verify identity**: Confirm the declaration's node_addr matches the
   sender's known identity
4. **Check freshness**: If `sequence ≤ stored sequence for P`, discard
   (stale or duplicate)
5. **Update peer state**: Store P's tree declaration and ancestry
6. **Evaluate parent selection**: Re-run parent selection with the updated
   peer state

### Propagation Rules

A node re-announces (propagates) only when its own state changes:

- **Root changed**: Always propagate — this is a significant topology event
- **Depth changed**: Always propagate — affects routing distance calculations
- **Mid-chain ancestor swap**: A reroute that replaces an interior ancestor
  without changing the root or the path length still alters the node's
  coordinate path, so it propagates. Without this, downstream peers would
  route into a phantom intermediate that no longer appears on the parent's
  tree.
- **Sequence-only refresh**: Does NOT propagate beyond depth 1 — peers that
  receive a sequence-only update do not re-announce, because their own root,
  depth, and address path have not changed

This means TreeAnnounce cascades through the tree proportional to depth,
not network size. A change at depth D affects at most D nodes along the
branch, and each only re-announces to its peers.

The rules above are about changes. A node also sends its unchanged
declaration to one peer again when a link rekey it began with that peer
completes, and when it moves the link onto a dial of the peer's at that
dial's msg3. The peer may have dropped the link and forgotten the declaration
without this node noticing, and its own announce, if unchanged, draws no
answer. A peer that still holds the declaration ignores the copy as not
fresher. A rekey the peer began needs no copy, since its msg3 names the
session both nodes hold. Like any announce, the copy is resent once when the
receiver reports cannot check it.

### Rate Limiting

- **Minimum interval**: 500ms between announcements to the same peer
- **Coalescing**: If changes occur during cooldown, they are coalesced and
  sent as a single announcement after the cooldown expires
- **Convergence time**: A tree of depth D reconverges in roughly D × 0.5s
  to D × 1.0s

The transport accepting a TreeAnnounce is not delivery. Each announce stays
outstanding until the link's receiver reports confirm it, by the same rule
as a FilterAnnounce (see "Update Triggers" in
[fips-bloom-filters.md](fips-bloom-filters.md)). It is resent when the
reports show a loss, and once when they cannot check it, as soon as a
usable report arrives or after 30 s if none does, with the same budgets and
backoff: per declaration sequence per session, one unchecked resend and
three on loss, spaced by a per-peer backoff of 1, 2, 4 ... up to 60 s. A
resend carries the current declaration, so a peer that missed an older one
gets the newer position, and one that already holds it ignores it as not
fresher. The periodic re-evaluation under Stability
Mechanisms, which re-broadcasts an unchanged declaration, stays as the
backstop on a node with two or more peers.

### Announces Too Large for a Link

A TreeAnnounce carries the sender's whole path to the root, so it grows by 32
bytes for each level of depth. A link whose MTU is smaller than the frame
refuses it. The peer then does not learn the node's position, or keeps an older
one, so it cannot choose the node as parent on its current path or use it as a
next hop by tree distance. The node logs a warning that starts
`TreeAnnounce refused by the link as too large` and gives the MTU and the frame
size, once for each peering. It tries again on every tick, so the announce goes
out once the path is short enough or the MTU large enough.
[Filters](fips-bloom-filters.md#wire-format) are refused in the same way on a
link whose MTU is below their fixed size.

### Transitive Trust (v1)

In the v1 protocol, only the sender's outer signature on the TreeAnnounce
is verified. Ancestry entries beyond the direct peer (the sender's parent,
grandparent, etc.) are accepted on transitive trust through the
authenticated sender. The sender is a known, authenticated peer — if it
claims a particular ancestry, v1 trusts that claim.

Future protocol versions may add per-entry signatures in the ancestry chain
for stronger verification.

## Sequence Numbers and Timestamps

### Sequence Number

- Type: u64, monotonically increasing
- Incremented on each parent change
- Used for freshness: incoming TreeAnnounce with sequence ≤ stored sequence
  for that peer is discarded
- Higher sequence numbers always supersede lower ones

### Timestamp

- Type: u64, Unix seconds
- Advisory only — not used in any decision logic, as there is no way to
  verify its accuracy from peers

## Reconvergence

### Single Node Failure

When a node fails (link timeout or disconnect):

1. Nodes that had the failed node as their parent lose their parent
2. Parent loss triggers immediate reselection from remaining peers
3. Each affected node recomputes coordinates and announces
4. Changes cascade down the subtree proportional to depth

### Partition

When the network partitions:

1. Nodes in each segment lose peers across the partition boundary
2. If the root was in the other segment, affected nodes discover a new segment
   root (smallest node_addr in their segment)
3. Each segment reconverges independently

### Partition Merge

When two partitions rejoin:

1. Nodes at the boundary exchange TreeAnnounce messages with new peers
2. Both segments discover each other's root
3. The globally-smaller root wins; the other segment's nodes switch parents
4. Switching nodes drop cached coordinates that route through them. They
   keep the others under the losing root, since the old parent may still
   reach those destinations
5. Bloom filters update within about one tick, 1 s, per hop (the 500 ms
   debounce is a floor, the tick sets the cadence), restoring reachability
   information

## Bounded State

Each node's spanning tree state is O(P × D), where P is the number of
direct peers and D is the tree depth. This is NOT O(N) where N is the
network size.

What a node stores:

- Its own declaration (coordinates, sequence, timestamp, signature)
- Each peer's declaration and ancestry chain (P entries, each with D
  ancestry entries)

What a node does NOT know:

- Other subtrees branching off its ancestors
- Siblings of ancestors
- Nodes in distant parts of the network

Example: In a 1000-node network with depth 10 and 5 peers, a node stores
~50 ancestry entries — not 1000 routing table entries.

## Timing Parameters

| Parameter | Default | Description |
| --------- | ------- | ----------- |
| PARENT_HYSTERESIS | 0.2 (20%) | Fractional improvement in effective depth required for same-root switch |
| HOLD_DOWN_SECS | 30s | Suppress non-mandatory re-evaluation after parent switch |
| REEVAL_INTERVAL_SECS | 60s | Periodic cost-based parent re-evaluation interval |
| FLAP_THRESHOLD | 4 | Parent switches in window before dampening engages |
| FLAP_WINDOW_SECS | 60s | Fixed window, opened by the first switch, for counting parent switches |
| FLAP_DAMPENING_SECS | 120s | Extended hold-down duration once the flap threshold is reached |
| ANNOUNCE_MIN_INTERVAL | 500ms | Minimum between announcements to same peer |

## Implementation Status

| Feature | Status |
| ------- | ------ |
| Root discovery (smallest node_addr) | **Implemented** |
| Cost-based parent selection with hysteresis | **Implemented** |
| Hold-down timer after parent change | **Implemented** |
| Periodic cost-based parent re-evaluation | **Implemented** |
| Coordinate computation | **Implemented** |
| TreeAnnounce gossip | **Implemented** |
| Signature verification (outer) | **Implemented** |
| Sequence-based freshness | **Implemented** |
| Rate limiting (500ms per peer) | **Implemented** |
| Selective coord cache invalidation on parent change | **Implemented** |
| Flap dampening (extended hold-down on rapid switches) | **Implemented** |
| Loop rejection (ancestry self-check in `evaluate_parent`) | **Implemented** |
| Mid-chain ancestor swap propagation | **Implemented** |
| Per-ancestry-entry signatures | Future direction |

## References

- [fips-mesh-operation.md](fips-mesh-operation.md) — How the spanning tree
  fits into mesh routing
- [../reference/wire-formats.md](../reference/wire-formats.md) —
  TreeAnnounce wire format
- [spanning-tree-dynamics.md](spanning-tree-dynamics.md) — Convergence
  scenario walkthroughs
