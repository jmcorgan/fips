# testing/sidecar/scripts

The integration test for the sidecar deployment in `../`, where the app
container shares the FIPS container's network namespace and the test image's
entrypoint, in its `sidecar` mode, confines it to the mesh with iptables.

## Files

- `test-sidecar.sh`: starts three sidecar pairs as separate compose projects
  (`sidecar-a`, `sidecar-b`, `sidecar-c`, each with the run's suffix) from
  `../docker-compose.yml` and `../docker-compose.external-net.yml`, chained
  A to B to C on one Docker network it creates itself. It then checks:
  - the link counts (B holds two links, A and C one each);
  - pings to `<npub>.fips` from the app containers over `fips0`: B to A
    directly, C to A and A to C across B;
  - on each app container, that the network's IPv4 gateway and a peer's IPv4
    address are unreachable and loopback is reachable.

  Unless given `--skip-build` it first builds `fips-test:latest` and
  `fips-test-app:latest` from `FIPS_BUILD_CONTEXT` or `testing/docker/`, so
  the binaries must already be there (`testing/scripts/build.sh`). It removes
  the three projects and the network on exit. Exit 0 when every check passed,
  1 otherwise.

## Details someone changing it must know

- The node keys are fixed in the script, derived from the mesh name
  `sidecar-test` and node names `node-a`, `node-b` and `node-c`.
- Node A is started with `FIPS_PEER_NPUB` and `FIPS_PEER_ADDR` set empty.
  Without that it would take the external peer from `../.env`, a real public
  mesh node, and the chain would attach under that root.
- The network's /24 is claimed rather than fixed: the script tries
  `10.40.<i>.0/24` for `i` from 0 to 63 and moves on only when Docker reports
  an address-pool conflict, so two concurrent runs cannot overlap. Any other
  `docker network create` failure stops the run. `testing/ci-local.sh` and
  `testing/chaos/sim/netclaim.py` follow the same pattern.
- Each isolation check first confirms the app container exists. The checks
  assert that a ping fails, and a ping into a missing container fails too,
  so without that step a naming mistake would turn them into passes.

## How it is run

By hand only. It was retired from both CI runners as redundant: static-chain
asserts the same multi-hop path, and the isolation rules it checks belong to
the test image's entrypoint (`testing/docker/entrypoint.sh`), which ships
nowhere. The header of `testing/ci-local.sh` records the retirement. It does
not test the shipped `examples/sidecar-*` deployments.
