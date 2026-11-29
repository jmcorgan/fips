# testing/medium-change/node

The wrapper both FIPS nodes of the medium-change lab start through. It sets
the node's interfaces and default route, then hands over to the test
image's own entrypoint, which starts the daemon. The lab's topology and
what the suite asserts are in `../README.md`.

## Files

- `entrypoint.sh`: bind-mounted read-only into each node container as
  `/usr/local/bin/mc-node-entrypoint.sh` and set as the entrypoint by
  `../docker-compose.yml`. It brings up `lo`, waits up to
  `WAIT_TIMEOUT_SECS` (30) for an address on each `/24` the node is given
  (`PRIMARY_PREFIX`, `SECONDARY_PREFIX`, `FAR_PREFIX`; node-a has the first
  two, node-b the third) and brings that interface up, replaces the default
  route with one through the router (`<prefix>.<ROUTER_OCTET>`, octet 254)
  on the path `DEFAULT_VIA` names (`primary`, `secondary` or `far`), prints
  the addresses and routes, and execs `/usr/local/bin/entrypoint.sh`, the
  test image's entrypoint (`testing/docker/entrypoint.sh`), in its default
  mode.

## Rules for changing it

- Interfaces are found by the subnet they carry, never by name. Docker does
  not give `eth0` and `eth1` in the order the networks appear in compose, so
  a rule by name binds the wrong path on some hosts, the default route is
  already on the path the suite means to move to, and the suite measures
  nothing.
- The node gets the default route and nothing more specific. A `/24` route
  to the far segment would outrank the default, so moving the default would
  leave the path to node-b where it was; the suite would see a medium
  change, drop the sockets, and assert against a peer that never moved.
- Docker installs a default route of its own per attached bridge, and which
  one wins on a multi-homed container is not fixed, so the route is replaced
  outright rather than adjusted.
- The variables it reads are set per service in `../docker-compose.yml`,
  from the `MC_*_PREFIX` values the suite and `testing/ci-local.sh` export.
  A variable renamed here needs the same rename there.
