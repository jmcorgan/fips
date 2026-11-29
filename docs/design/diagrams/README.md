# docs/design/diagrams

The figures the design documents in `../` embed, as SVG. Each is written by
hand as SVG source: no generator, script or source drawing for them is in the
tree, so a figure is changed by editing its SVG. They use monospace text, and
most draw on the same dark background (`#1a1a2e`) as the wire-format figures
in `docs/reference/diagrams/`.

Each file is embedded by a relative Markdown image link from the document
listed below. Nothing else reads them: no build step, test or package
reads these figures. (The `.deb` and `.rpm` ship
`docs/design/fips-security.md`, which embeds none of them.)

## Files

Spanning-tree behaviour, all in `../spanning-tree-dynamics.md`:

- `dynamics-node-join.svg`, `dynamics-node-join-steps.svg`: node B joining
  through D, and the state progression as it does.
- `dynamics-convergence.svg`: three nodes converging.
- `dynamics-link-addition.svg`: a new link making D re-parent to A.
- `dynamics-link-removal.svg`: the B to C link failing.
- `dynamics-partition.svg`: the C to D link failing and splitting the tree.
- `dynamics-ex1-physical.svg`, `dynamics-ex1-tree.svg`: the office network
  example, physical topology and converged tree.
- `dynamics-ex2-physical.svg`, `dynamics-ex2-tree.svg`: the mixed network
  example and its cost-weighted tree.
- `dynamics-ex3-topology.svg`, `dynamics-ex3-partition.svg`: the two-site
  example and the independent trees after a partition.

Architecture, in `../fips-architecture.md`:

- `fips-protocol-stack.svg`, `fips-osi-mapping.svg`: the protocol layers and
  how they map onto the OSI model.
- `fips-node-architecture.svg`, `fips-architecture-overview.svg`,
  `fips-mesh-topology.svg`: a node's internals and the mesh around it.
- `fips-identity-derivation.svg`: from a Nostr keypair to the identifiers
  the protocol uses.

Elsewhere in the design documents:

- `fips-bloom-propagation.svg`: bloom filter propagation on a spanning tree,
  in `../fips-bloom-filters.md`.
- `fips-routing-decision.svg`, `fips-coordinate-discovery.svg`: the per-hop
  routing decision and the coordinate discovery and cache warming sequence,
  in `../fips-mesh-operation.md`.
- `session-warmup-fsm.svg`: the coordinate warmup state machine, in
  `../fips-session-layer.md`.
- `fips-native-api-stack-comparison.svg`: the TUN path beside the native
  datagram API, in `../fips-concepts.md`, `../fips-ipv6-adapter.md` and
  `../fips-native-api.md`.
- `fips-probe-stages.svg`: `fipsctl probe`'s five stages, their failure
  reasons and the bypass that skips both lookup stages, embedded by a
  reference page, `docs/reference/cli-fipsctl.md`, through
  `../design/diagrams/`.

## Rules for changing it

- Search `docs/` for a file's name before renaming or removing it: the links
  are relative and nothing checks that they resolve.
- A figure shows what its document describes. When the document's text
  changes what a figure depicts, change the figure in the same commit.
- Plain SVG with no external fonts, images or scripts, so it renders on
  GitHub and in any viewer as it does here.
