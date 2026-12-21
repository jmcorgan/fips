# crates/fips-core/src/proto/stp

The spanning tree: how nodes elect a root, choose parents and derive
the tree coordinates that routing and lookups use. A node announces its
parent declaration and ancestry to its peers; this module ranks and
classifies those announcements and decides when to re-parent, when to
announce and when to hold down a flapping parent. The fips-mesh crate's tree
handlers sign declarations, send announcements and drive this state.

## Files

- `mod.rs`: declares the files, re-exports their public items and
  `TreeCoordinate` and `CoordEntry` from `crate::proto::coord`, and
  defines `TreeError`. The re-exports of the tree state (`TreeState`,
  `Stp`, `TreeDecision`, `ParentEval` and `ParentLoss`) are
  `#[doc(hidden)]`: a driver steps them, but their shape may still
  change, so they are outside the crate's semver promise. The
  coordinates, `ParentDeclaration`, `TreeAnnounce` and `TreeError` are
  documented. `FlapDampener` is crate-private, since `TreeState`'s own
  methods cover it, and `TreeState::handle_parent_lost`, a wrapper of
  `recover`, is compiled only for the unit tests.
- `core.rs`: `Stp`, the classification of received and periodic
  announcements.
- `state.rs`: `TreeState`, with parent evaluation, root election and
  next-hop lookup; recovery from losing the parent (`recover`, which
  takes the caller's skip set of non-Full peers so it never adopts a
  parent the classification would skip, and `handle_parent_lost` in the
  unit tests); the Leaf flag
  (`set_self_is_leaf`, set from the node profile), under which the node
  does not elect itself root while it sees another root and keeps the
  coordinate under its upstream even when its own address is the
  smaller, a coordinate it never announces; a newly taken parent that
  has sent nothing yet and the peers kept out of candidacy until heard
  from (`unconfirmed_parent`, `heard_from`, `abandon_unconfirmed`); and
  delivery tracking for sent
  TreeAnnounces, each outstanding until the peer's receiver reports show
  it arrived, over the receiver-report rule in
  `crate::proto::mmp::delivery` (`record_announce`, `check_announce`).
- `declaration.rs`: `ParentDeclaration`, a node's signed announcement of
  its parent, and the bytes its signature covers.
- `limits.rs`: the flap-dampening and hold-down state machine.
- `wire.rs`: `TreeAnnounce` and `validate_semantics`.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **No signing here.** Declarations carry a signature this module
  treats as bytes; fips-mesh signs with the node's key and checks
  signatures (`node::tree`).
- **A path through this node offers no root.** The smallest root a
  parent is sought on is taken over the peers whose stored path does
  not contain this node (`offered_root`). `should_be_root` alone also
  counts the others, once no parent was found.
- **Ranking and the announcement format are protocol.** Every node must
  rank parents the same way and decode the same bytes, so neither
  changes on the deployed lines.
