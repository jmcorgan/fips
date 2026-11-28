# testing/chaos/configs

The one file the chaos simulator renders every node's daemon configuration
from.

## Files

- `node.template.yaml`: a `fips.yaml` with four placeholders, replaced as
  plain text by `generate_node_config` in `../sim/config_gen.py`:
  `{{NODE_NAME}}` (the node id in capitals), `{{TOPOLOGY}}` (always `sim`),
  `{{NPUB}}` (the node's identity, which `../sim/topology.py` derives from
  the mesh name), and `{{PEERS}}` (the YAML list of static peers this node
  dials, or `[]`). It sets `node.identity.persistent: true` and carries no
  key. It enables the TUN device (`fips0`, MTU 1280), DNS, and one UDP
  transport on `0.0.0.0:2121`.

## How the template becomes a node's config

`sim/config_gen.py` reads the template by a path fixed relative to its own
file (`../configs/node.template.yaml`). After the text replacement it
parses the result and edits it when the topology or scenario asks: it adds
Ethernet, TCP or interface-bound UDP transports, removes the UDP transport
from a node with no UDP edge, deep-merges the scenario's `fips_overrides`
and applies its `transport_overrides`, and drops `persistent` from an
ephemeral node so the daemon makes a new identity at each restart. The
rendered files are written to `../generated-configs/sim<suffix>/`, one
`<node>.yaml` per node, a `<node>.key` (mode 0600, the node's secret key)
for each node that is not ephemeral, and `npubs.env`; that directory is
git-ignored. `../sim/compose.py` mounts each key file as its node's
`/etc/fips/fips.key`, and gives an ephemeral node none.

## Rules for changing it

- The placeholders are matched literally, so renaming one means changing
  `config_gen.py` in the same change.
- The rendered text must still parse as YAML once `{{PEERS}}` is replaced,
  since most scenarios take the parse-and-edit path. `{{PEERS}}` sits
  under `peers:` with the two-space indentation `generate_peers_block`
  writes.
- The UDP port 2121 here and the port the generator writes into each
  peer's address (`_TRANSPORT_PORTS` in `config_gen.py`) must agree, or
  every static UDP dial goes to a port nothing listens on.
- Every scenario in `../scenarios/` starts from this file, so a default
  changed here changes all of them. A setting one scenario needs belongs in
  that scenario's `fips_overrides`.
