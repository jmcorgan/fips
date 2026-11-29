# testing/chaos/scenarios

The chaos scenarios: one YAML file each, which `../sim/scenario.py` loads
and `../scripts/chaos.sh` runs by name (the file's stem). A scenario names
its topology, the stressors to run over it (netem, link flaps, traffic,
node and peer churn, timed `schedule:` steps), overrides to the daemon
configuration, and the assertions scored at the end. `../README.md` documents
the format ("Scenario YAML Format") and describes each scenario; this file
says which runner takes which, and what holds the files to the loader.

## Files

| Scenario | Nodes | Length | Run by |
| -------- | ----- | ------ | ------ |
| `steady-dual-path` | 2 | 300 s | both CI runners |
| `ethernet-churn` | 4 | 240 s | both CI runners |
| `dual-path-flap` | 2 | 180 s | both CI runners |
| `dual-path-carrier` | 2 | 180 s | both CI runners |
| `forward-only` | 2 | 160 s | both CI runners |
| `two-bound-udp` | 2 | 120 s | both CI runners |
| `ethernet-mesh` | 6 | 120 s | both CI runners |
| `tcp-mesh` | 6 | 120 s | both CI runners; also the agreement break lane's default |
| `loaded-standby` | 2 | 105 s | both CI runners |
| `dual-udp-flap` | 2 | 180 s | nightly batch only |
| `two-bound-udp-bulk` | 2 | 120 s | nightly batch only |
| `churn-mixed` | 20 | 600 s | nightly batch only, as `--nodes 10 --duration 120` |
| `congestion-stress` | 10 | 120 s | nightly batch only |
| `dead-grace-long` | 2 | 780 s | nightly long scenarios |
| `maelstrom` | 20 | 600 s | nightly long scenarios |
| `maelstrom-sparse` | 50 | 600 s | nightly long scenarios |
| `ethernet-only` | 4 | 30 s | no CI suite; `../veth-host-test.sh` runs the simulator on it |
| `bloom-storm` | 6 | 180 s | by hand only |
| `ecn-ab-on`, `ecn-ab-off` | 6 | 120 s | by hand, through `../ecn-ab-compare.sh` |

Nodes and length are the files' `num_nodes` and `duration_secs`. "Both CI
runners" means the `CHAOS_SUITES` list in `testing/ci-local.sh` (tier 2 and
up) and the chaos legs of the integration matrix in
`.github/workflows/ci.yml`. The nightly batch (`NIGHTLY_CHAOS`) and the long
scenarios (`NIGHTLY_LONG`) are tier 3 only, and GitHub CI has no nightly
run. `ci-local.sh`'s header gives the reason each of the rest is out of CI.
`dead-grace-long`'s own header still says it is not run in CI; it was
written before tier 3 took it.

- `bloom-storm.README.md`: the bloom-storm scenario's topology, the bug
  class it was written for, how its thresholds were derived, and why its
  power to catch that bug was never established. The comment at the top of
  `bloom-storm.yaml` calls it "README.md alongside this file"; it means
  `bloom-storm.README.md`, not this file.

Most files open with a comment block giving the topology and the mechanism
under test, and for the dual-path scenarios the arithmetic behind each
bound. That block is the place to look before changing a threshold.

## What checks these files

- The loader refuses an unknown key at the top level and in each section
  with a fixed schema, and refuses a combination it cannot run (for example
  `{dial: both}` with node churn). A typo there fails at load, with exit 1,
  not as a setting silently ignored. Two sub-trees pass through unchecked:
  `fips_overrides`, which reaches the daemon's own config parser, and
  `topology.params` (`../sim/scenario.py` lists the mappings it does not
  check, and why).
- `../sim-compose-test.py` renders the compose file for every `*.yaml`
  here and fails when a node lacks either worker-pool count; both CI
  runners run it as a guard. A new scenario is covered by it with no edit.
- `../sim-allowance-test.py` loads `dual-path-flap` and `dual-udp-flap`
  and pins their switch-latency bound at 1300 ms with the timeout
  allowance. `../sim-assert-test.py` loads `forward-only` and others by
  name. `testing/check-chaos-schedule.py` loads `churn-mixed` and checks
  that its seeded draws do not depend on Python's hash seed.
- `testing/check-ci-parity.sh` compares the chaos legs of the two CI
  runners by scenario name and flags, not this directory, so adding a file
  here runs it nowhere until it is added to `CHAOS_SUITES` and the GitHub
  matrix together, or to `NIGHTLY_CHAOS` with a reason in that script.

## Rules for changing them

- `chaos.sh --nodes N` rewrites the line matching `^  num_nodes:` in a
  copy of the file. Keep `num_nodes` on its own line, indented two spaces
  under `topology:`, or the override is ignored without a warning.
- The `scenario.name` field names the results directory
  (`<time>-<name>`); the file's stem is what `chaos.sh`, the CI lists and
  the tests use. Every file keeps the two the same.
- The node ids `n01`, `n02`, ... are assigned identities in node address
  order, so `n01` is the root unless the topology sets `pin_root: false`
  (`../sim/topology.py`). Explicit topologies and `tree_parents`
  assertions rely on that.
