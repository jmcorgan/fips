# testing/chaos/scripts

The command-line entry point for one chaos scenario. The simulator itself
is the Python package in `../sim/`; this directory holds only the wrapper
every runner calls.

## Files

- `chaos.sh`: resolves a scenario, checks the host, and runs
  `python3 -m sim <scenario.yaml>` from `testing/chaos/`, which is the
  directory the package's relative paths assume. Options are `-v` /
  `--verbose`, `--seed`, `--duration`, `--nodes`, `--subnet` and `--list`
  (see `../README.md`, "CLI Options").

## What it does before the simulator runs

- **Scenario lookup.** The argument is taken as a file path if one exists,
  and otherwise as a name, `../scenarios/<name>.yaml`. `--list` prints the
  stem of every `*.yaml` in `../scenarios/`, which is what a name may be.
  A name that resolves to nothing prints the same list and exits 1. The
  usage examples in its header name `churn-10`, a scenario that no longer
  exists; `churn-mixed` with `--nodes 10` is today's equivalent.
- **Host checks.** It exits 1 when `python3` or `docker` is missing, the
  Docker daemon does not answer, or there is no `fips` binary in the build
  context: `$FIPS_BUILD_CONTEXT` when a harness sets it (local CI passes its
  per-run context), otherwise `testing/docker/`, which
  `testing/scripts/build.sh` fills. The check reads only that file; the
  simulator then uses the image `FIPS_TEST_IMAGE` names, or builds
  `fips-test:latest` from the same context when it is unset.
- **`--nodes`.** The simulator has no node-count option, so the script
  writes a copy of the scenario to a temporary file with the line matching
  `^  num_nodes:` replaced, runs that copy, and removes it on exit. A
  scenario whose `num_nodes` is written any other way (different
  indentation, an inline mapping) is run at its own size with no warning.
- **Interrupts.** A Ctrl-C prints `Simulation interrupted` and exits 130.

Otherwise it exits with the simulator's own code: 0 clean, 1 the scenario
did not load, 2 panics in the node logs, 3 an assertion failed, 4 the run
did not complete (`../README.md`, "Output").

## Callers

GitHub CI's chaos legs run
`bash testing/chaos/scripts/chaos.sh <scenario> <flags>` (in
`.github/workflows/ci.yml`), and `testing/check-ci-parity.sh` matches that
command text. `testing/ci-local.sh` runs the same script for each chaos
suite, with a compose project, `FIPS_CI_NAME_SUFFIX` and results directory
(`FIPS_SIM_OUTPUT`) of the scenario's own; the simulator claims a free
network range itself (`../sim/netclaim.py`), so no `--subnet` is passed.
`testing/chaos/agreement-break.sh` runs it twice at once for its two runs,
and a scenario run by hand goes through it too.
