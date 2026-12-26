# testing/lib

Code the test suites share, and the hermetic tests of that code and of
`ci-local.sh` itself. The shell files are libraries, sourced rather than
run; each `*-test.sh` beside them is a test that is run. Nothing here starts
a container on its own except through a suite that calls it. The parent
`testing/README.md` ("Shared helpers") describes a few of these in the
context of the CI pipeline.

## Shell libraries

- `image-build.sh`: the one most suites source. `CI_LABELS`, the generic
  and run labels every container, network, volume and per-run image must
  carry; `dump_output` and `run_quiet`, which keep a command quiet on
  success and print everything it said on failure; `build_inline`, a build
  from a Dockerfile on stdin; `retry_build`, which runs a whole image build
  again after a registry or mirror failure; `pull_pinned`, which
  pulls a digest-pinned image on a miss, retried and with each attempt
  bounded by `FIPS_PULL_TIMEOUT` (180 s by default), and gives it the fixed
  local tag `fips-ci-pinned/<name>:<tag>-<digest prefix>` so a prune of
  dangling images does not remove it; `shared_tmpdir`, the
  temporary directory a `docker run -v` source must be made with (under a
  private `/tmp` the Docker daemon cannot see a `mktemp -d` path); and
  `CI_BUILD_PROXY`, by sourcing `build-proxy.sh`.
- `build-proxy.sh`: `CI_BUILD_PROXY`, an array of `docker build`
  arguments carrying `FIPS_CI_APT_PROXY` as the `http_proxy` build
  argument, or empty. Never exported and never given to `docker run`.
- `docker-run.sh`: `run_container`, a detached `docker run` with
  `CI_LABELS` that retries a start the daemon refuses (three attempts, 2 s
  apart) and reports a start that never succeeds as an `INFRASTRUCTURE:`
  line. Source `image-build.sh` first.
- `systemd-container.sh`: `SYSTEMD_CAPS`, the flags that let a systemd
  container boot without `--privileged` (its header gives the reason for
  each), `systemd_state`, and `check_isolation`, which reports through the
  calling suite's own `pass` and `fail`.
- `systemd-scenario.sh`: the container plumbing of the two package install
  suites, `deb-install` and `rpm-install`: `build_image`,
  `start_systemd_container_with_tun`, `wait_for_systemd`, `start_unit`,
  `start_unit_queued`, `wait_for_service_active`, `cexec` and others, each
  bounded by a timeout the suite defines (`BOOT_TIMEOUT`,
  `UNIT_START_TIMEOUT`, `EXEC_TIMEOUT` and so on).
- `wait-converge.sh`: `wait_for_peers` (a floor on a container's peer
  count; a floor of 0 is refused) and `wait_until_connected` (polls a
  suite's ping function until it reports full connectivity, stalls, or runs
  out of time, and sets `CONVERGE_OUTCOME` and its companions). It reads the
  clock only through `converge_now` and waits only through
  `converge_sleep`, which is what lets its test run on a fake clock.
- `relay-verdict.sh`: for the NAT lab's strfry relay, which crashes on its
  own when two clients first connect together: `relay_lab_start` (starts
  the lab and retries once if the relay faulted in its start window),
  `relay_start_gate`, `relay_verdict` and `relay_log` for a failure dump,
  and `assert_relay`, the last check of a passing run, which fails it if the
  relay restarted.
- `test-verdict.sh`: `test_bins`, `verdict` and `lane_decision`, which
  classify one library test run in its own process by where it failed
  (`defect:`, `precondition:`, unmarked, timeout, no run). Sourced by
  `../known-defect-lane.sh` and `../mutations/run.sh`.
- `proc-tree.sh`: stopping a cancelled run's background work as a whole.
  `tree_snapshot`, every descendant of a PID from one `ps` listing;
  `tree_kill`, which sends TERM to a snapshot of the tree and to named
  process groups, waits up to 10 s, takes a second snapshot (a suite's TERM
  handler may fork a cleanup child after the first), walking from every PID
  of the first still alive as well as from the root, and sends KILL to both
  snapshots and the groups; `env_sweep`, the backstop for a parent killed
  without running its trap, which kills every process exec'd with this run's
  `FIPS_CI_RUN_ID` in its environment (a forked bash subshell is not one of
  them); `tree_watchdog`, run in the background beside a job that leads a
  process group of its own, which stops the job's tree and group once the
  process that started it is gone without running its trap; `_proc_start`
  and `_proc_is`, which tell a PID from a later process given the same
  number by its start time; and `run_bg`, which runs a
  command in the background and waits on it, so the caller's trap runs at
  once on a signal rather than after a foreground command returns. Linux
  only: it reads `ps` and `/proc`. `../ci-local.sh`'s teardown stops the
  run with `tree_kill` (through `lanes.sh`'s `lanes_teardown`) and runs both
  mutation stages through `run_bg`; `../mutations/pool.sh` stops its jobs
  with `tree_kill`, and gives each a `tree_watchdog`, as `lanes.sh` gives
  each lane.
- `lanes.sh`: `ci-local.sh`'s integration lanes. `lanes_run` starts lane
  functions in the background under job control, each with its output in a
  log of its own and its results in a file, starts the image lanes once the
  `prep` lane (the integration build) has finished, then collects every
  lane, replaying its results into `RESULTS` and `OVERALL` (last line wins
  per result) and printing its log once. A lane that dies, ends without
  finishing or cannot be started records `lane-<name>` red, and a
  `lanes_run` that cannot start (a lane with no function) records
  `lanes-setup` red. Beside each lane
  `start_lane` runs a watchdog (`tree_watchdog`), in a process group of its
  own, that stops
  the lane as the teardown would once the parent is gone without running its
  trap. `lane_step` writes the live `[lane <lane>] begin <suite>` line;
  `lanes_wait_any` waits only on the PIDs it is given, which the chaos
  throttle also uses; `lanes_teardown` runs `tree_kill` over the run, naming
  each lane still running as a process group and leaving the watchdogs
  alone, and prints the logs not yet printed. Needs `proc-tree.sh` and bash
  5.1 (`wait -n -p`); exits 2 under an older bash.
- `steps.sh`: `ci-local.sh`'s build stage steps that run beside each other.
  `step_start` runs a command in the background with its output in a file of
  its own; `step_collect` waits for one, prints its output once between
  `=== step <name> ===` markers and returns its status; `steps_wait`
  collects the steps it names, or every step still outstanding, in start
  order, and records each
  through the caller's `record()`, in the caller's shell, since a record in
  the step's subshell would be lost. Each step leads a process group of its
  own with `proc-tree.sh`'s `tree_watchdog` beside it, as each job of the
  mutation pool does: the self-hosted CI runner's TERM to the run's process group
  does not reach it, so its tree, GNU `timeout`s included, stays whole for
  `lanes_teardown` to stop, and when the run is killed with no trap the
  watchdog stops it. `steps_teardown` then prints the output of each step the
  teardown cut short. Needs `proc-tree.sh`.
- `tool-hint.sh`: `tool_hint <tool>`, one line naming the package that
  provides a tool a guard found missing, on Debian and Ubuntu, Fedora and
  Arch. The guards source it only inside their missing-tool branch and only
  when it is readable.

## Python

- `__init__.py`: empty; it makes `lib` importable as a package by code
  that puts `testing/` on `sys.path` (the chaos simulator does).
- `derive_keys.py`: the deterministic test identity for a mesh name and a
  node name, `nsec = sha256(mesh "|" node)` and its npub, in pure Python.
  Run as a script by the config generators (`static`, `nat`,
  `medium-change`, `interop`, the Tor suites, `mdns`, `native-api`), which
  read its `nsec=` and `npub=` lines; imported by the chaos simulator.
- `log_analysis.py`: parses the daemons' tracing output and counts panics,
  errors, sessions, parent switches and the rest. Imported by
  `../chaos/sim/logs.py`; also a command, `python3 -m lib.log_analysis`
  from `testing/`, that exits 2 when it finds a panic.
- `nostr-publish.py`: signs Nostr events with fresh keys and publishes them
  to one relay, standard library only. The NAT lab feeds it to a container
  on stdin (`nat-test.sh`'s lan scenario, `nostr-open-discovery-test.sh`).
  Exit 0 when every event was accepted, 3 when one was not, 2 when the
  WebSocket handshake failed.
- `load-annotate.py`: reads `ci-local.sh`'s load log and labels each failed
  suite `LOAD-DEGRADED`, `not load-degraded` or `load unknown`. Context for a
  reader of a red; it changes no verdict. A window line written inside an
  integration lane carries `lane=<lane>`, and a suite's window starts at its
  own lane's previous mark; a `runs ?` sample (a failed `docker ps`) is
  unknown, not 0. `--stage3` prints the integration stage's window with its
  least and most foreign runs, its unknown samples and its peak stall.

## Tests

Each is hermetic (stand-ins for `docker`, `sleep`, cargo or the clock, no
containers) and takes seconds or less.

| Test | What it tests | Run by |
| ---- | ------------- | ------ |
| `wait-converge-test.sh` | `wait_until_connected`, on a fake clock, and once on the real one | both CI runners' guards |
| `relay-verdict-test.sh` | `relay_lab_start`, `relay_start_gate` and `assert_relay` | both CI runners' guards |
| `docker-run-test.sh` | `run_container` | both CI runners' guards |
| `retry-build-test.sh` | `retry_build`'s messages, `pull_pinned`'s bound on a stalled pull and its fixed tag, and that the RPM install suite pulls a stalled image once and stops | both CI runners' guards |
| `ci-args-test.sh` | `ci-local.sh`'s options, `--tier`, `--plan` and `--part`, with and without mixed-version scenarios, and how it wires its lanes | both CI runners' guards |
| `ci-plan-test.sh` | `ci-local.sh`'s check that a green tier run records exactly its plan, that the parts of tier 3 add up to it, and what it records from `../interop/compat.sh`'s verdicts | both CI runners' guards |
| `ci-lanes-test.sh` | `lanes.sh`, `steps.sh` and the teardown under them, with planted lanes and steps; `ci-local.sh`'s build stage over a stand-in cargo and package build; `load-annotate.py`'s lane windows | both CI runners' guards |
| `ci-parity-test.sh` | `../check-ci-parity.sh`, by planting each kind of divergence in a scratch copy | both CI runners' guards |
| `test-verdict-test.sh` | `verdict` and `lane_decision` on captured libtest output | `../known-defect-lane.sh`'s self-check |
| `agreement-break-test.sh` | the judge of `../chaos/agreement-break.sh`, on planted result directories | by hand; no CI step runs it |

"Both CI runners" is a guard of `ci-local.sh` and a step of GitHub CI's
ci-parity job. `../check-shellcheck.sh` lints `test-verdict.sh`,
`test-verdict-test.sh`, `agreement-break-test.sh`, `tool-hint.sh`,
`proc-tree.sh`, `lanes.sh`, `steps.sh` and `ci-lanes-test.sh`.

## Rules for changing it

- The suites source these files by a path relative to their own
  directory (`$SCRIPT_DIR/../lib/...`, or deeper), so a library moved or
  renamed breaks every caller; `grep -rn 'lib/<name>' testing packaging
  .github` finds them. `image-build.sh` is also sourced by
  `packaging/debian/build-deb-container.sh` and
  `packaging/rpm/build-rpm-container.sh`.
- `../check-ci-labels.py` resolves `CI_LABELS` and other label variables
  from the `*.sh` files directly in this directory, and fails a docker
  command that creates a container, network or volume without the run
  label. A label defined in a deeper directory here is not found.
- A docker command that `run_container` makes carries its labels itself,
  not from `"$@"`, because the labels check reads only the line holding the
  docker command.
- `systemd-scenario.sh` is kept apart from `systemd-container.sh` on
  purpose: `dns-resolver` and `tarball-install` source the latter and define
  functions of the same names that differ, which these would silently
  shadow.
- `../chaos/veth-host-test.sh` copies this whole directory into its
  scratch tree, so a file here is visible to that test's copy of the
  simulator.
