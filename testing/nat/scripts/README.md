# testing/nat/scripts

The host-side scripts of the NAT lab: one config generator, one script that
wires the routed topology, and the three suites. The lab's services are
defined in `../docker-compose.yml` under compose profiles, one per scenario;
`../README.md` describes the topology, the NAT models and what each scenario
asserts.

## Files

- `generate-configs.sh`: `generate-configs.sh <scenario> [mesh-name]`, for
  `cone`, `symmetric`, `lan`, `stun-faults` or `nostr-open-discovery`.
  Derives two identities with `testing/lib/derive_keys.py` and writes
  `node-a.yaml`, `node-b.yaml` and `npubs.env` to
  `../generated-configs<suffix>/<scenario>/`; for `stun-faults` it also
  writes `stun-fault-node.yaml` and `stun-fault-peer.yaml`. Each config sets
  `node.identity.persistent: true`, and its secret key goes in the `.key`
  file of the same name beside it (mode 0600), which `../docker-compose.yml`
  mounts as the node's `/etc/fips/fips.key`. The relay and
  STUN addresses are the WAN ones (`<wan>.30`, `<wan>.40`) for the routed
  scenarios and the shared-LAN ones for the rest. Every node has UDP (port
  2121, advertised on Nostr) and a TCP transport on port 8443, and lists its
  peer's UDP address as the literal `nat`, so the UDP link can only come
  from the Nostr and STUN bootstrap; the `symmetric` configs also list each
  peer's router-published TCP address (`<wan>.10` or `<wan>.11`, port 8443). The `nostr-open-discovery` node has no
  configured peers and `policy: open`.
- `setup-topology.sh`: `setup-topology.sh <cone|symmetric>`, run after
  `docker compose up`. For each node and its router it waits for both
  containers' PIDs, checks both are still running, runs one privileged
  helper container (the router image, on the host's network and PID
  namespaces) that creates a veth pair and moves one end into each
  namespace, then renames and addresses the ends with `docker exec`: the
  node's as `eth0` (`172.31.1.10/24` or `172.31.2.10/24`), the router's as
  `eth1` (`.254`). That ends both entrypoints' interface waits.
- `nat-test.sh`: `nat-test.sh [all|cone|symmetric|lan]` (default `all`).
  For each scenario: generate configs, build the images with retries, start
  the profile through `relay_lab_start` (for `cone` and `symmetric`, the
  start includes `setup-topology.sh`), wait for each node to have a peer,
  check the peer's transport and remote address and the active link's
  address, ping across, check the relay holds no deletion requests, and end
  with `assert_relay`. `lan` then publishes a malformed overlay advert and
  requires both daemons to survive it and keep their link. Each failure
  dumps scenario diagnostics: the nodes' state, and STUN and UDP probes
  from the nodes and routers.
- `stun-faults-test.sh`: one node and one peer on the shared LAN, with a
  shim container in the node's network namespace (`stun-fault-shim`)
  through which the script adds `tc netem` rules (or `iptables` where netem
  is unavailable). Phase 1 drops all traffic to STUN, Phase 2 delays it about
  5 s and clears the delay mid-phase, Phase 3 stops the STUN container. At
  each the daemon must keep running, log the expected fallback or
  unreachable signal, and not panic, and must recover where the fault is
  lifted.
- `nostr-open-discovery-test.sh`: seeds the relay with adverts from
  `SEED_COUNT` fresh keys (the one-shot `nostr-seed` service, running
  `testing/lib/nostr-publish.py`), then starts one node with `policy: open`
  and no peers, and requires its log to show `advert: peer cached` for every
  seeded key within `WINDOW_SECS` of `nostr notify loop entered`, with no
  panic. It guards the order in which the Nostr rendezvous start takes the
  relay pool's notification receiver before sending the advert request.

## Callers

| Script | Local CI | GitHub CI |
| ------ | -------- | --------- |
| `nat-test.sh` | `nat-cone`, `nat-symmetric`, `nat-lan` | one leg per scenario |
| `stun-faults-test.sh` | `stun-faults`, every run | its own leg |
| `nostr-open-discovery-test.sh` | only with `--only nostr-open-discovery` | not run |

`testing/mesh-lab/run-loop.sh` also runs `nat-test.sh lan` repeatedly, with
a trace overlay. The scripts source `testing/lib/image-build.sh` (labels,
build retries), `testing/lib/relay-verdict.sh` (the relay's start and
verdict), and `nat-test.sh` also `testing/lib/wait-converge.sh`.

## Rules for changing them

- **One output directory, three readers.** `generate-configs.sh` writes
  `../generated-configs${FIPS_CI_NAME_SUFFIX}/<scenario>/`, the compose file
  bind-mounts each node's config from there, and the suites read
  `npubs.env` back after the containers are up. Change one and change the
  others.
- **Addresses come from two variables.** `NAT_WAN_PREFIX` and
  `NAT_LAN_PREFIX` (defaults `198.18.254` and `172.31.10`) are set by
  `testing/ci-local.sh` to the `/24`s it claimed for the run, together with
  `docker-compose.external-net.yml` in `FIPS_NAT_EXTRA_COMPOSE`; unset, the
  base compose file's addresses apply, as on GitHub and in a hand run. The
  WAN default is in `198.18.0.0/15`, not a private range, because it stands
  in for the public internet and the daemon will not punch a private
  reflexive address that none of its interfaces' prefixes holds. The router
  LANs (`172.31.1.0/24`, `172.31.2.0/24`) are fixed: they exist only inside
  container namespaces and cannot collide across runs.
- **Host interface names are shared by every run on the host.**
  `setup-topology.sh` names its veth ends `vna<token>0` and the like, with
  the four-hex token from `python3 -m sim.naming` (the chaos simulator's,
  which `testing/ci-cleanup.sh` also uses to reap them). There is no
  fallback when that fails, since the unscoped names would collide.
- **Every container the scripts start carries the run labels.** The veth
  helper is labelled inline for that reason.
