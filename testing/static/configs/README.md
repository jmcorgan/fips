# testing/static/configs

The inputs from which the static harness's node configs are made, and the
resolver files its gateway topology mounts. `../scripts/generate-configs.sh`
reads the template and a topology and writes one config per Docker node
under `../generated-configs<suffix>/<topology>/`, which is not committed;
the compose file mounts those. `testing/static/README.md` describes the
topology file format and how identities are derived.

## Files

- `node.template.yaml`: the config every static node starts from. The
  generator replaces `{{NODE_NAME}}` (the node id, upper-cased),
  `{{TOPOLOGY}}`, `{{NPUB}}` and `{{PEERS}}`, the last with one
  `auto_connect` peer block per peer the topology lists. The template sets
  `node.identity.persistent: true` and carries no key: the generator writes
  the node's secret key to `node-<id>.key` beside its config, mode 0600, and
  the compose file mounts it as the node's `/etc/fips/fips.key`. It enables the TUN
  (`fips0`, MTU 1280) and the DNS responder and binds UDP on `0.0.0.0:2121`
  with a 1472-byte MTU, which the 1500-byte Docker bridge carries; the
  daemon's own default is 1357. It also sets two node timings below the
  daemon's defaults: `node.rate_limit.handshake_timeout_secs: 10` (default
  30) and a lookup backoff base of 3 s, written as the deprecated
  `node.discovery.backoff_base_secs`, which the daemon folds into
  `node.lookup.backoff_base_secs` (default 0) with a deprecation warning at
  load. A topology whose `default_transport` is `tcp`
  has the UDP transport replaced with TCP on `0.0.0.0:443` after the
  template is filled, and so has any topology generated with
  `DEFAULT_TRANSPORT=tcp`.
- `gateway-node-resolv.conf`: the gateway topology's gateway node's
  `/etc/resolv.conf`, pointing at Docker's embedded resolver (`127.0.0.11`).
  The other static nodes mount `testing/docker/resolv.conf`, which points at
  `127.0.0.1`; in gateway mode no dnsmasq runs there and port 53 belongs to
  `fips-gateway`, which answers only `.fips` names, while the node dials its
  peers by Docker hostname.
- `gateway-resolv.conf`: not read by anything in the tree. The LAN client's
  resolver file is generated instead, as
  `../generated-configs<suffix>/gateway/resolv.conf`, because its nameserver
  is the gateway's LAN address, which depends on the run's claimed prefix.
- `topologies/`: one YAML file per topology, naming each node's identity
  (or none, for a topology whose identities are always derived), its
  `docker_ip` or `external_ip`, its peers and, where the compose hostname is
  not `node-<id>`, its `docker_host`. The generator accepts any file here by
  name: `generate-configs.sh <name>` reads `topologies/<name>.yaml`.

## Topologies

- `mesh.yaml` and `chain.yaml`: five nodes as a sparse mesh and as a chain.
  Both run in CI as `static-mesh` and `static-chain` through
  `../scripts/ping-test.sh`.
- `gateway.yaml`: a gateway node and two mesh destinations, with
  `docker_host` names and no fixed keys; it is always generated with the mesh
  name `gateway-test`. The `gateway` suite in both CI runners uses it.
- `rekey.yaml`, `rekey-accept-off.yaml` and `rekey-outbound-only.yaml`: the
  mesh again, for `../scripts/rekey-test.sh`. The two variants differ from
  `rekey.yaml` (and from `mesh.yaml`) only in their comments; the test picks
  the file with `REKEY_TOPOLOGY`, and each name is also a compose profile.
  What makes them variants is set when the test injects its config
  (`REKEY_ACCEPT_OFF_NODES`, `REKEY_OUTBOUND_ONLY_NODES`); each file's
  header names the regression it pins and the unit test that covers it.
  These runs were retired from CI and are run by hand or from
  `testing/mesh-lab/run-loop.sh`.
- `mixed-profile.yaml`: full, non-routing and leaf nodes, for
  `../scripts/mixed-profile-test.sh`, which sets the profiles when it
  injects its config. Retired from CI and run by hand.

## Rules for changing it

- `docker_ip` is not what peers dial. Generated peer blocks address internal
  nodes by Docker hostname, so the compose network can take any subnet and
  concurrent runs do not collide; `docker_ip` remains as a record of the
  topology's shape and as the mark of an internal node. An external node's
  `external_ip` is used as given.
- The generator reads a node's attributes only from that node's block, up to
  the next node key, so a node that omits an attribute gets none rather than
  its neighbour's.
- A new topology also needs services in `../docker-compose.yml` under a
  profile of the same name.
