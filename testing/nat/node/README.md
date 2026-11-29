# testing/nat/node

The wrapper the NAT lab's FIPS nodes behind a router start through. It
waits for the interface the harness moves into the container, routes the
WAN through the router, waits for the relay and STUN server, then hands over
to the test image's own entrypoint, which starts the daemon. The lab and its
start order are described in `../README.md` ("Start order and interface
waits").

## Files

- `entrypoint.sh`: bind-mounted read-only as
  `/usr/local/bin/nat-node-entrypoint.sh` and set as the entrypoint of the
  four NAT node services in `../docker-compose.yml` (`cone-a`, `cone-b`,
  `symmetric-a`, `symmetric-b`). Those containers start with
  `network_mode: none`, so they have no interface of their own until
  `../scripts/setup-topology.sh` moves one end of a veth pair in.

## What it does

1. Waits up to `IFACE_WAIT_SECS` (120 s) for an IPv4 address on `DATA_IF`
   (default `eth0`); on a timeout it prints the interfaces and exits 1.
2. Brings up `lo` and `DATA_IF`, and when `ROUTE_SUBNET` and `ROUTE_VIA`
   are both set adds a route to the WAN subnet through the router's LAN
   address (`172.31.1.254` or `172.31.2.254`).
3. If `RELAY_HOST` is set, waits for a TCP connect to it on `RELAY_PORT`
   (7777); if `STUN_HOST` is set, for a UDP send to it on `STUN_PORT`
   (3478). Each is bounded by `WAIT_TIMEOUT_SECS` (30 s) and exits 1 on a
   timeout.
4. Execs `/usr/local/bin/entrypoint.sh`, the test image's entrypoint
   (`testing/docker/entrypoint.sh`), in its default mode.

## Rules for changing it

- `IFACE_WAIT_SECS` is set here, not in the compose file, and is longer
  than the relay and STUN waits because it covers harness setup:
  container starts on a busy Docker daemon have taken 3 to 15 s each, and
  the interface appears only after `setup-topology.sh` has wired every pair
  before it. The router's entrypoint has its own copy of the same bound.
- A wait that runs out must exit non-zero and say so in the container's
  log: `setup-topology.sh` reports a container that exited before its
  interface was moved, with the end of its log.
- The `lan` and `nostr-open-discovery` nodes are on Docker networks and do
  not use this wrapper; neither do the `stun-faults` nodes.
