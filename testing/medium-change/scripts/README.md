# testing/medium-change/scripts

The two scripts of the medium-change lab: the config generator and the
suite that drives the lab and judges it. What the suite asserts, its phases,
its tuning variables and how to diagnose a failure are in `../README.md`;
this file says what each script does and what the two share.

## Files

- `generate-configs.sh`: `generate-configs.sh [mesh-name]
  [netmon-enabled] [on|off]`. Derives both identities with
  `testing/lib/derive_keys.py` and writes `node-a.yaml`, `node-b.yaml` and
  `npubs.env` (`NPUB_A`, `NPUB_B`) to `../generated-configs<suffix>/`,
  which `../docker-compose.yml` bind-mounts and the suite reads back. Each
  config sets `node.identity.persistent: true`; its secret key is in
  `node-a.key` or `node-b.key` beside it (mode 0600), mounted as the node's
  `/etc/fips/fips.key`. Both
  nodes get a wildcard UDP transport on port 2121 and each other as a
  static peer. node-a dials node-b at the far address (`<far>.20`); node-b
  is given only node-a's primary address (`<primary>.10`), which goes stale
  after a move. The second argument (`true` or `false`) turns node-a's
  network monitor on or off; the third writes `node.path.enabled` at both
  nodes (`off` by default), so the suite always states which it runs.
- `test.sh`: the suite, run as `testing/medium-change/scripts/test.sh` or
  through `testing/ci-local.sh --only medium-change`. Prints a line per
  check and exits 1 if any failed, after dumping node-a's routes and UDP
  socket table, every phase's ping log and both nodes' logs.

## How `test.sh` runs the lab

1. Checks for the test image (`FIPS_TEST_IMAGE`, or `fips-test:latest`).
   With no `FIPS_TEST_IMAGE` and no image, it builds one through
   `testing/scripts/build.sh`; when `FIPS_TEST_IMAGE` names an image that
   is not there it exits 1, since the caller was meant to build it.
2. Renders the configs with the monitor on and multipath off, builds the
   router image with `CI_BUILD_PROXY` when an apt proxy is set
   (`testing/lib/build-proxy.sh`), and starts the lab with
   `docker compose up -d`, adding any overlays `MC_EXTRA_COMPOSE` names.
3. Round 1: Phases 1 and 2 move node-a's default route to the other path
   and back, and Phase 3, the negative control, re-renders node-a with the
   monitor off, restarts it, and requires the outage (`MC_CONTROL_RUNS`
   times).
4. Round 2: re-renders both nodes with multipath on, recreates them, runs
   Phases 1 and 2 again, and Phase 4, which takes down the interface node-b
   sends to and requires node-b's switch within 1300 ms under the same
   session.

A move is made inside node-a with `ip route replace default`, choosing the
interface by subnet as the node entrypoint does. Before each move the suite
waits, with a deadline, until node-a's connected UDP socket to node-b is
sourced from the starting path (read from `/proc/net/udp` in node-a) and the
ping has five replies.

## What the two scripts share

- The output directory: `generate-configs.sh` writes, and `test.sh` reads,
  `../generated-configs${FIPS_CI_NAME_SUFFIX}`; the compose file mounts the
  same path. Change one and the other two must follow.
- The addresses: both read `MC_PRIMARY_PREFIX` and `MC_FAR_PREFIX` (and
  `test.sh` also `MC_SECONDARY_PREFIX`), with the defaults `172.31.60`,
  `172.31.61` and `172.31.62` that `../docker-compose.yml` uses, and both
  assume the host octets the compose file assigns: `.10` for node-a, `.20`
  for node-b, `.254` for the router.
- node-b's address and port (`<far>.20:2121`) are how `test.sh` picks the
  connected socket out of node-a's socket table, so the UDP port written by
  the generator and the one the suite looks for must agree.

`test.sh` sources `testing/lib/wait-converge.sh` for its mesh wait. Its
cleanup runs `docker compose down -v` with the same overlays it started
with, since a `down` without the external-network overlay would try to
delete networks it does not own.
