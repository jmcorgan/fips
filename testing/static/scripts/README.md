# testing/static/scripts

The scripts that drive the static harness in `../`: one generates node
configs, some assert, and some only measure. Each test script expects the
containers of its topology to be up already, started with
`docker compose -f testing/static/docker-compose.yml --profile <topology> up -d`,
and reads node npubs from `../generated-configs<suffix>/npubs.env`. The suffix
is `FIPS_CI_NAME_SUFFIX`, set by `testing/ci-local.sh` so concurrent runs keep
apart and unset in a hand run.

## Files

Config generation:

- `generate-configs.sh <topology> [mesh-name]`: fills
  `../configs/node.template.yaml` from `../configs/topologies/<topology>.yaml`
  and writes one config per Docker node, `npubs.env`, and for the gateway
  topology the LAN client's `resolv.conf`. With a mesh name, Docker nodes'
  keys are derived from it by `testing/lib/derive_keys.py`; without one the
  topology's keys are used. `DEFAULT_TRANSPORT`, `udp` or `tcp`, overrides the
  topology's `default_transport`. Every run of every static suite starts here.

Assertions run by CI:

- `ping-test.sh <mesh|chain>`: pings nodes by `<npub>.fips` over the mesh
  after a convergence wait that cannot itself fail the run: all 20 directed
  pairs on the mesh, and on the chain A to B and B to C, A to C, D and E,
  and E back to A. Any other topology name exits 2 rather
  than passing with no assertion. The `static-mesh` and `static-chain` suites
  of both CI runners.
- `gateway-test.sh`: the `gateway` suite of both CI runners. A LAN client
  that does not run FIPS reaches a mesh HTTP server through `fips-gateway`,
  and the phases after that cover the gateway's DNS, NAT state, refusal of
  forged and non-LAN traffic, port forwards (also under the packaged mesh
  firewall), mapping expiry, shutdown cleanup and pool limits. Subcommands:
  `inject-config` adds the gateway section to the generated configs before
  the containers start, `selftest` checks its output readers against canned
  input (phase 0 of every run does this too), and `collect-logs [dir]` saves
  each container's log and state. Evidence goes under
  `FIPS_GW_EVIDENCE_DIR`, or a new temporary directory whose path it prints.
  Its last phase runs `startup-stop-test.sh` and counts a failure there as
  one failure of its own.
- `startup-stop-test.sh`: a stop sent while `fips` or `fips-gateway` is still
  starting must be acted on. Each case runs one container from the test
  image, waits until the process under test is PID 1 and has logged its
  anchor line, then sends `docker stop` a fixed delay later. Configs are put
  in with `docker cp`, so nothing is bind-mounted. It is not executable and
  is run with `bash`, from `gateway-test.sh` only.

Assertions run by hand (retired from CI as redundant; the header of
`testing/ci-local.sh` names the unit and in-process tests that cover each):

- `rekey-test.sh`: FMP link and FSP session rekeys complete without breaking
  connectivity, under 45 s rekey timers, across several cycles and multi-hop
  sessions. `inject-config` writes the timers, and the `accept_connections`
  or `outbound_only` overrides named in `REKEY_ACCEPT_OFF_NODES` and
  `REKEY_OUTBOUND_ONLY_NODES`, into the generated configs; `REKEY_TOPOLOGY`
  picks the topology (default `rekey`). `testing/mesh-lab/run-loop.sh` runs
  it repeatedly for the three rekey topologies.
- `admission-cap-test.sh`: on the mesh topology, `inject-config` lowers one
  node's `node.limits.max_peers` (node `c` to 1 by default). The test
  restarts the denied peers every 15 s while it captures UDP port 2121 with
  tcpdump for 60 s. Under Noise XX the capped node learns a peer's identity
  only at msg3, so all three messages cross the wire before the cap acts,
  and the test does not judge by message size. It requires inbound packets
  from each denied peer, no denied peer in `fipsctl show peers` at the end,
  the capped node's `peer_count` still at the cap, and at least one
  `Rejecting inbound connection at max_peers cap` line in its log.
- `mixed-profile-test.sh`: full, non-routing and leaf nodes on the
  `mixed-profile` topology reach each other: nine directed pings by
  `<npub>.fips`, the leaf `d` reaching `b` across the full node `a`. It
  first waits up to 30 s for each node's expected peer count, but a node
  that falls short does not fail the run; only the pings are asserted.
  `inject-config` sets `node.disable_routing` on `c` and `node.leaf_only`
  on `d` in the generated configs, which the compose file mounts, so it
  runs after `generate-configs.sh` and before the containers start.

Measurements, which judge no figure:

- `iperf-test.sh <topology> [--live]`: iperf3 over TCP and IPv6 between
  nodes by `<npub>.fips`, reporting each path's aggregate sender bandwidth. A
  path whose bandwidth cannot be read counts as failed.
- `iperf-compare-refs.sh <base-ref> <candidate-ref> [topology]`: builds each
  ref into its own image in its own worktree (through `testing/scripts/build.sh`)
  and runs `iperf-test.sh` against both with the same settings, in an order
  that moves on by one with each run. `FIXED_IMAGE` adds an image built
  earlier, measured twice in every run so that its two arms show the
  session's noise. It prints each path's median with its difference from the
  base ref and from the fixed image. `TRANSPORT=tcp` runs the links between the
  nodes over TCP instead of UDP. It exits 1 when a run has no bandwidth, or a
  bandwidth of zero, for one of the paths it lists in `PATHS`, which are those
  `iperf-test.sh` measures: change the two together. So it does when a node,
  asked at the end of a run, has a link over another transport or none at all.
  `RUNS`, `DURATION`, `PARALLEL`, `SETTLE_SECONDS` and `IPERF_TIMEOUT` tune it.
- `bench-multirun.sh <topology>`: repeats iperf3 and ping per path, reporting
  median, minimum and maximum, flagging outliers, and counting TCP
  retransmits. `FIPS_BENCH_*` variables tune it; `FIPS_BENCH_OUTPUT=json`
  prints NDJSON.
- `netem.sh <topology> <apply|remove|status>`: applies `tc netem` delay,
  jitter, loss, duplication, reordering or corruption to each container's
  `eth0`, or a preset (`lossy`, `congested`, `terrible`).
  `testing/static/README.md` lists the options.

## Rules for changing it

- Run `generate-configs.sh`, then any `inject-config`, then start the
  containers: the inject steps edit the generated configs the compose file
  mounts, so a change after the containers start is not seen until they
  restart.
- Every path to generated configs, container names and `npubs.env` carries
  `FIPS_CI_NAME_SUFFIX`, so two runs on one host do not share them. A new
  script must follow the same rule.
- `testing/check-ci-parity.sh` matches the CI steps that run `ping-test.sh`
  and `gateway-test.sh` by their command text, and
  `testing/check-image-scoping.sh` allows `iperf-compare-refs.sh`'s one
  `fips-test:latest` tag by its exact text; changing those lines means
  updating the checks.
