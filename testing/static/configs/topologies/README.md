# testing/static/configs/topologies

One file per static-harness topology. `../../scripts/generate-configs.sh
<name> [mesh-name]` reads `<name>.yaml` from here, fills
`../node.template.yaml` once per node, and writes the node configs under
`../../generated-configs<suffix>/<name>/` and the node npubs to
`npubs.env` in the directory above them. The parent
README says which suite runs each topology; `testing/static/README.md`
describes the harness as a whole.

## Files

- `mesh.yaml`: five nodes, `a` to `e`, joined by six links. Not every pair
  is a direct peer, so some pings need multi-hop routing. Its closing
  comment gives the spanning tree, rooted at `a`.
- `chain.yaml`: the same five identities in a line, `a` to `e`, each peered
  only with its neighbours, so `a` to `e` is four hops.
- `gateway.yaml`: three nodes with no keys and a `docker_host` on each,
  because these compose services are not named `node-<id>`. It is always
  generated with the mesh name `gateway-test`.
- `rekey.yaml`, `rekey-accept-off.yaml`, `rekey-outbound-only.yaml`: the
  `mesh.yaml` graph and identities again. The node blocks are identical;
  the variants are told apart by `rekey-test.sh`, which edits the
  generated configs, and each file's header says what that edit is and
  which regression it pins.
- `mixed-profile.yaml`: four nodes, `a` and `b` full, `c` non-routing and
  `d` a leaf peered with `a` alone. The `profile:` lines on `c` and `d`
  are notes for a reader: the generator reads no such attribute, so the
  file generates ordinary configs, and `mixed-profile-test.sh
  inject-config` sets `node.disable_routing` on `c` and `node.leaf_only`
  on `d` in them. Its compose services are named `mixed-<id>` with
  hostnames `node-<id>`. Its suite is run by hand only.

## Format

The generator does not use a YAML parser. It reads these files with `grep`,
`sed` and `awk`, so the layout is part of the format:

- Node ids sit under a top-level `nodes:` key, indented exactly two spaces,
  and match `[a-z][a-z0-9_-]*`. Any other two-space-indented lowercase key
  would be taken for a node.
- A node's attributes (`nsec`, `npub`, `docker_ip`, `external_ip`,
  `docker_host`) are read from that node's block only, up to the next node
  key, one `key: "value"` per line.
- `peers:` is a one-line flow list, such as `peers: [a, c]`, and must fall
  within ten lines of the node key: unlike the other attributes, it is
  found with `grep -A 10`.
- A node with `docker_ip` is internal: it gets a generated config and is
  dialed by its Docker hostname (`docker_host`, else `node-<id>`), never by
  the address. A node without `docker_ip` is external: it gets no config,
  and its peers dial its `external_ip` as given.
- An optional top-level `default_transport: tcp` switches the peer
  addresses to TCP port 443; the default is UDP port 2121. The generator's
  `DEFAULT_TRANSPORT` overrides it for one run.
- With a mesh name, every internal node's keys are derived from the mesh
  name and node id by `testing/lib/derive_keys.py`, and the file's `nsec`
  and `npub` are ignored. Without one, the file's keys are used, so a
  topology with no keys must always be generated with a mesh name.

## Rules for changing it

- Every `.yaml` file here is offered as a topology, and the generator's
  error message lists them all; keep anything else out of the list by
  giving it another extension.
- A new topology needs compose services of the same profile name in
  `../../docker-compose.yml`, with hostnames that match `node-<id>` or
  its `docker_host` entries.
- The fixed keys in `mesh.yaml`, `chain.yaml` and the three rekey files
  are the same five test identities; `mixed-profile.yaml` uses the first
  four of them for `a` to `d`. The ping, iperf and rekey scripts
  read the npubs back from the generated `npubs.env`, not from these
  files.
