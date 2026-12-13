# testing/chaos/sim

The chaos simulator: a Python package, run as `python3 -m sim
<scenario.yaml>` from `testing/chaos/`, that builds a Docker mesh from a
scenario, drives its stressors for the scenario's length, then collects the
node logs, scores the scenario's assertions and tears the mesh down.
`../scripts/chaos.sh` is the wrapper every runner calls; `../README.md`
documents the scenario format, the output files and the exit codes. Needs
Python 3 with `pyyaml`, and Docker with the compose plugin.

## Module map

Entry and orchestration:

- `__main__.py`: the command line (`--seed`, `--duration`, `--subnet`,
  `-v`). Loads the scenario, applies the overrides, runs `SimRunner`, and
  maps the outcome to the exit code: 4 when the run aborted, else 2 for
  panics in the node logs, else 3 for a failed assertion, else 0. A
  scenario that does not load exits 1.
- `runner.py`: `SimRunner`, the lifecycle below, and everything that reads
  the mesh during and after the run: snapshots, the delivery probes, the
  `edge_agreement` read and score, the status file and the leak check at
  teardown.
- `scenario.py`: the YAML loader and its validation, one dataclass per
  section and per assertion. It refuses unknown keys and combinations it
  cannot run, so a scenario fails at load rather than running something
  other than what it says.
- `__init__.py`: the package docstring only.

Building the mesh:

- `topology.py`: `SimTopology` and the generators (`random_geometric`,
  `erdos_renyi`, `chain`, `explicit`), edge transports (UDP, TCP, Ethernet,
  `udp-veth`, the two dual transports, laned edges), the dial direction of
  each static edge (`directed_outbound`), and node identities.
- `config_gen.py`: renders each node's `fips.yaml` from
  `../configs/node.template.yaml` and writes them, with `npubs.env`, to
  `../generated-configs/sim<suffix>/`.
- `compose.py`: writes the compose file: one service per node on the
  run's network, `FIPS_TEST_MODE=chaos`, the worker-pool sizes
  (`WORKERS_DEFAULT`, 4), the run labels on the network, and
  `FIPS_START_ON_READY` where a scenario has an edge dialed from both ends.
  The image is `FIPS_TEST_IMAGE`, or `fips-test:latest`.
- `netclaim.py`: claims a free `/24` by creating the Docker network and
  moving to the next candidate on Docker's "Pool overlaps" error.
- `veth.py`: makes, places and removes the veth pairs (and the macvlan
  lanes) of Ethernet and `udp-veth` edges, through a short-lived privileged
  helper container on the host's network and PID namespaces, each command
  bounded at 90 s and checked for effect before a retry. Also tells a node's
  entrypoint it may start the daemon (`mark_ready`).
- `keys.py`: imports `derive` and `derive_full` from
  `testing/lib/derive_keys.py`.
- `naming.py`: the name suffix (`FIPS_CI_NAME_SUFFIX`), the run labels, and
  the four-hex token that keeps host interface names apart across
  concurrent runs. Run as `python3 -m sim.naming <suffix>...` it prints the
  token for each suffix.

Stressors, each with its own seeded random stream:

- `netem.py`: per-link impairment with an HTB class and netem leaf per peer
  on each container's `eth0`, u32 filters by peer address, optional
  bandwidth tiers and ingress policing, the veth edges' qdiscs, and the
  startup hold (`CROSS_HOLD_MS`, 1500 ms) on both-dial edges.
- `links.py`: link flaps as 100% netem loss on one link's classes, with
  connectivity protection; the flap is recorded in the netem state, so a
  re-applied qdisc keeps the link down.
- `link_swap.py`: a deterministic rotation of named netem policies over
  named edges (bloom-storm's parent flap).
- `nodes.py`: node churn by `docker stop` and `start`, re-applying netem
  after a restart. A stop or start that runs past its bound is logged and
  counted (`docker_timeouts`, on the status line and in the teardown log),
  not fatal: the node's modelled state follows what `docker inspect` then
  reports, and stays as it was when docker cannot say.
- `peer_churn.py`: peer churn through the control socket's connect and
  disconnect commands, and ephemeral identities whose npubs it re-reads.
- `traffic.py`: `iperf3` TCP sessions between random pairs, and the
  constant-rate UDP stream beside them (`traffic.udp_mbps`), restarted once
  if it never starts.
- `schedule.py`: timed `schedule:` steps at offsets from the end of warmup
  (`down` by netem, admin or one-way drop, and `load`), with their stamps,
  captures and counters.
- `capture.py`: `tcpdump` in a node's container around a scheduled step,
  read back into one record per frame.

Reading the mesh and scoring it:

- `docker_exec.py`: the `docker exec` and `docker compose` wrappers,
  container presence and forced removal, and `container_state`, which
  tells a container that is not running from one docker cannot report on.
- `control.py`: queries a node's control socket (`/run/fips/control.sock`)
  with a Python one-liner run through `docker exec`, so the image needs no
  `fipsctl` for it.
- `logs.py`: collects each container's log and writes `metadata.txt`;
  the analysis itself is `testing/lib/log_analysis.py`.
- `paths.py`: rebuilds each path's timeline from the path machine's log
  lines (state changes, messages sent and answered, switches), and the
  figures and bounds the multipath assertions read.
- `assertions.py`: every assertion the scenarios declare (baseline, tree
  parents, delivery, error and replay ceilings, congestion signals, the
  path-switch, stall, dial, promotion and rescue checks, `edge_agreement`),
  each giving a pass or fail line.

## The lifecycle

`SimRunner.run` is `_setup`, `_warmup`, `_simulation_loop`, then
`_teardown` in a `finally`, so a run that raises still collects what it
can.

1. **Setup.** Claim the network range, then generate the topology (node
   addresses come from the claimed subnet, so the claim must come first),
   write the configs and the compose file, check that `FIPS_TEST_IMAGE`
   exists or build `fips-test:latest` from the build context, `up -d` the
   containers, make the veths, apply the initial netem, start the daemons
   that wait for the runner's word, and build the stressor managers.
2. **Warmup.** Sleep about a second per node (at least 10 s), release the
   both-dial holds, take the warmup snapshot, start the lanes and the link
   swap.
3. **Loop.** Until the duration is up, fire each manager's next event at
   times drawn from its own stream, run the schedule's steps, and sample
   the bloom-rate window when a scenario asks for it.
4. **Teardown.** Score the assertions while the control sockets still
   answer, settle and snapshot the tree, collect and analyse the logs,
   score `edge_agreement` from them, write the results, stop the mesh,
   check that nothing of the run's is left, and release the network. A run
   whose setup raised after its containers started skips the assertions and
   writes one `NOT SCORED` line in their place.

## Rules for changing it

- **Draws are per consumer and must not follow set order.** `_stream`
  gives each manager a `random.Random` seeded from `<seed>:<name>`, so one
  manager's draws do not shift another's. Iterating a set of strings where
  the order decides a draw makes the schedule follow Python's per-process
  hash seed instead of the scenario's seed; sort first.
  `testing/check-chaos-schedule.py` runs the draws under several hash seeds
  and fails on a difference.
- **That check replaces private methods by name.** It stubs
  `NetemManager._update_link`, `LinkManager._link_down`,
  `NodeManager._stop_node` and `PeerChurnManager._disconnect_edge` and
  `_connect_edge` (its `STUBS`). Renaming one of these makes it exit 2 until
  the same rename is made there.
- **Globally named things carry the suffix.** Container names, the
  generated-config directory and the network name take
  `FIPS_CI_NAME_SUFFIX`; host interface names take the token from
  `naming.py`. `testing/ci-cleanup.sh` and `testing/nat/scripts/setup-topology.sh`
  get the token by running `python3 -m sim.naming`, so its width can change
  here alone.
- **Every docker object the run creates carries `run_labels()`.**
  `testing/check-ci-labels.py` reads the docker commands built here as
  Python lists and fails one that creates a container, network or volume
  without the run label. Keep a command's labels in the list literal it
  builds; labels appended later are not followed.
- **Host commands go through the helper.** Nothing here runs `ip` on the
  host directly; `veth.py` runs it in the helper container, which also
  reaches the right namespaces on macOS, where the containers live in
  Docker's Linux VM.
- **A new assertion is registered twice** in `scenario.py`, in
  `_SECTION_KEYS["assertions"]` and in `_ASSERTION_KEYS`; the comment above
  them says why.
- **Imports from `testing/lib`.** `keys.py` and `logs.py` put `testing/`
  on `sys.path` by a path relative to this directory, so the package must
  stay at `testing/chaos/sim`.

## Tests

The package's tests live one level up and import it from there:
`../sim-assert-test.py` (assertions, scenario loading, the runner's reads
and the entrypoint wait), `../sim-links-test.py` (link flaps),
`../sim-allowance-test.py` (the switch-latency allowance) and
`../sim-compose-test.py` (the compose file for every scenario), with
`testing/check-chaos-schedule.py` for the seeded draws. Both CI runners run
them among their guards. `../veth-host-test.sh` drives `veth.py` and the
whole runner against a stand-in docker (`../veth-host-test/`), with no
containers.
