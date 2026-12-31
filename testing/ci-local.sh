#!/bin/bash
# Run the CI pipeline locally: CI parity check, build, unit tests,
# integration tests.
#
# Usage: ./ci-local.sh [options]
#
# Options:
#   --tier <1|2|3>       Run one CI tier, as the self-hosted CI runner does. Each
#                        tier is a fixed set of stages; --plan prints it.
#                          1  every branch push: the guards, the build stage
#                             (no release build of its own: the .deb is
#                             the release build, at tier 2) with the
#                             bare-metal and cross-target checks, the
#                             unit tests (the core without its slow suites),
#                             the known-defect lane, the profiling rerun, the
#                             release compile and the root tests. No
#                             mutation lane and no integration suites.
#                          2  trunk tips and landing candidates: tier 1, the
#                             .deb built from the start of the build stage,
#                             beside the lints (deb-build, to deploy/), the
#                             workspace build with the profiler
#                             (build-profiling), the core's slow suites, the
#                             mutation lane, the musl unit tests, fips-mesh's
#                             explorers, the real-node walks
#                             (root-explorers), with the mutation lane's
#                             explorer lines (mutations-explorers), on a tree
#                             that builds them, which next does not (see
#                             --explorers), and every integration suite, with
#                             the self-test of the chaos runner's veth setup
#                             (veth-host) run beside the suites it serves.
#                          3  the nightly run of each trunk tip: tier 2, a
#                             chaos batch of each CI scenario and of the
#                             nightly-only ones (NIGHTLY_CHAOS), the long
#                             scenarios no other run takes, and this tree
#                             beside the last two releases (COMPAT_SUITES).
#                             --with-tor adds the Tor suites.
#                        Under a tier the root tests run in a container
#                        (run_root_tests), never under sudo, and the
#                        environment switches below (FIPS_CI_BAREMETAL,
#                        FIPS_CI_SLOW_TESTS, FIPS_CI_ROOT_TESTS) are ignored.
#                        It cannot be combined with an option that changes
#                        what runs: only -j and --plan, and --with-tor at tier
#                        3. FIPS_CI_TIER=<n> in the environment does the same.
#                        Tier 1, which every branch push runs, runs no
#                        explorer: the real-node walks run from tier 2.
#   --part <name>        With --tier 3, run one part of the nightly run, so a
#                        builder can spread it over more than one slot. The
#                        part, with --tier 2, records together exactly what
#                        --tier 3 records (testing/lib/ci-plan-test.sh holds
#                        them to that), and runs alone on a fresh checkout.
#                        The parts:
#                          chaos           the integration build, the chaos
#                                          batch and the long scenarios; with
#                                          --with-tor, the Tor suites too
#                          compat          the integration build and the
#                                          mixed-version scenarios. A tree
#                                          that has none (an empty
#                                          COMPAT_SUITES) refuses the part
#                                          with exit 2, as it does a part it
#                                          does not know
#                        A part runs no guards and no build stage: the
#                        nightly's tier 2 part runs those on the same tree.
#                        --plan prints a part's results. -j and --plan combine
#                        with it, and --with-tor with the chaos part (-j is
#                        the chaos scenarios' and changes nothing in compat).
#                        A part whose plan lists nothing of its own exits 1.
#   --plan               With --tier, print the stages the run would record,
#                        in order, and exit without running anything. A green
#                        tier run fails if what it recorded differs from this
#                        list, so the list is what runs.
#   --build-only         Only run build + clippy (and the cross-target check,
#                        with --cross-check)
#   --test-only          Only run unit tests (skip build, skip integration)
#   --skip-integration   Skip integration tests
#   --skip-chaos         Skip chaos scenarios
#   --baremetal          Also build fips-core for two targets with no standard
#                        library in the build stage
#                        (testing/build-core-baremetal.sh). Off by default: it
#                        needs the two bare-metal rustup targets, clang and
#                        llvm-ar. When asked for, a missing prerequisite fails
#                        the run. FIPS_CI_BAREMETAL=1 in the environment turns
#                        it on too. GitHub CI runs it on every push.
#   --slow-tests         Also run fips-core's slow test suites (the rekey
#                        interleaving explorer and the guard-switch
#                        meta-tests among them) in the core's own test run.
#                        Off by default: they take minutes, and GitHub CI's
#                        Linux job runs them on every push. The real-node
#                        walks are not among them (--explorers).
#                        FIPS_CI_SLOW_TESTS=1 in the environment turns it on
#                        too.
#   --explorers[=root]
#                        Also run the real-node walks, after the unit tests:
#                        the tests fips-mesh compiles only with its
#                        explorers feature (root-explorers), exactly the
#                        tests the feature adds, read from the two builds'
#                        test lists. The mutation lane's lines whose test is
#                        a walk run too, as a stage of their own
#                        (mutations-explorers). =root is the same; any other
#                        value is refused. Off by default; tiers 2 and 3 run
#                        it, and tier 1 does not. Cannot be combined with
#                        --build-only, which skips the unit-test stage. Next
#                        builds no real-node explorer, so here --explorers is
#                        refused and no tier runs it (ROOT_EXPLORER below).
#   --cross-check        Also compile the macOS, Windows and FreeBSD targets in
#                        the build stage (testing/cross-check/check.sh). Off
#                        by default: it needs zig. When asked for, a missing
#                        zig or a Rust target rustup cannot install fails the
#                        run.
#   --root-tests         Also run the root-only namespace tests
#                        (testing/root-tests.sh) in the unit-test stage, under
#                        sudo -n, recorded as root-tests. Off by default: the
#                        self-hosted CI runner runs this script without sudo and is
#                        to run root-tests.sh itself in a container, and
#                        GitHub's Linux job runs it on every push. When asked
#                        for, a run that cannot sudo, or cannot find the test
#                        binary, fails. FIPS_CI_ROOT_TESTS=1 in the
#                        environment turns it on too. Cannot be combined with
#                        --build-only, which skips the unit-test stage.
#   --with-tor           Include Tor harnesses (off by default — needs live Tor)
#   --only <suite>       Run a single integration suite
#   --rerun <suite>      Run one integration suite after only the integration
#                        build: no guards, lints, unit tests or other build
#                        stages. For rerunning a suite on a tree whose full run
#                        already passed them; not a full local CI verdict.
#                        Cannot be combined with --only, --build-only,
#                        --test-only, --skip-integration, --cross-check,
#                        --baremetal (or FIPS_CI_BAREMETAL=1), --slow-tests
#                        (or FIPS_CI_SLOW_TESTS=1), --explorers or
#                        --root-tests (or FIPS_CI_ROOT_TESTS=1).
#   -j, --jobs <N>       Max parallel chaos scenarios (default: 4)
#   --list               List available integration suites
#   --check-parity       Verify this suite set matches ci.yml's integration
#                        matrix (see testing/check-ci-parity.sh), then exit
#   --reap               Force-remove all leftover FIPS CI resources
#                        (containers/networks/volumes carrying the CI label or a
#                        fipsci_ compose project, plus every chaos-simulation
#                        host veth interface), then exit. See ci-cleanup.sh.
#                        Host interfaces carry no label, so they are matched by
#                        name shape: this reaps a bare chaos.sh run's live
#                        interfaces too, though not its containers. Don't run
#                        it while a bare simulation is up.
#   -h, --help           Show this help
#
# Integration suites (default coverage):
#   static-mesh, static-chain, gateway,
#   openwrt-scripts, tarball-install,
#   firewall, nat-cone, nat-symmetric,
#   nat-lan, stun-faults,
#   chaos-ethernet-mesh, chaos-ethernet-churn, chaos-tcp-mesh,
#   chaos-dual-path-flap, chaos-dual-path-carrier, chaos-forward-only,
#   chaos-loaded-standby, chaos-two-bound-udp, chaos-steady-dual-path,
#   iface-binding, native-api, mdns, dns-resolver, deb-install,
#   rpm-install, medium-change
#
# Nightly only (tier 3's chaos batch; known to --only and --rerun):
#   chaos-dual-udp-flap, chaos-two-bound-udp-bulk, chaos-churn-mixed-10,
#   chaos-congestion-stress
#
# Nightly only, long (tier 3 runs each once after its batch; NIGHTLY_LONG):
#   dead-grace-long (780 s), maelstrom and maelstrom-sparse (600 s each)
#
# Nightly only, mixed versions (tier 3 and its compat part; COMPAT_SUITES;
# known to --only and --rerun; none on next, whose link handshake no release
# speaks): this tree beside the last two releases, by
# interop/compat.sh. Pairs of nodes through late, lost and one-way answers,
# and the four-node mesh in two orders:
#   compat-one-way, compat-redial, compat-redial-single,
#   compat-second-transport, compat-restart, compat-mesh, compat-mesh-reversed
#   About 12 minutes. The releases' binaries are built first, about 6 minutes
#   more, unless FIPS_CI_ARTIFACT_DIR is set and has them already. What the
#   failing pairs left is copied to ci-compat-evidence* under
#   FIPS_INTEROP_EVIDENCE_DIR (default /tmp).
#
# Opt-in (require --with-tor; depend on live Tor network):
#   tor-socks5, tor-directory
#
# Opt-in (run only when named with --only or --rerun):
#   nostr-open-discovery  the Nostr open-discovery startup scenario; run by
#                         hand when the Nostr rendezvous code changes
#   agreement-break       the chaos agreement break lane; off on next until
#                         a switch breaks next's crossing in the shape its
#                         judge expects (AGREEMENT_BREAK_SUITES)
#
# Deliberately not run by either runner, with the reason for each. Recorded
# here so that "not in the suite list" stops being indistinguishable from
# "forgotten", which is what it was until 2026-07-23:
#   interop/ stress loop and multipath modes
#                    Manual. interop-stress.sh runs N repetitions serially
#                    under netem and takes far longer than a CI slot, and
#                    interop-test.sh --multipath and --probe-hour are for
#                    work on multipath (FRC-1203). The rest of interop/ runs
#                    in the nightly (COMPAT_SUITES).
#   boringtun/       Comparative benchmark against a non-FIPS implementation.
#                    Measures rather than asserts, and needs a boringtun
#                    build CI does not have.
#   iperf-test.sh    Bandwidth measurement, no pass/fail. Driven manually by
#                    iperf-compare-refs.sh.
#   ecn-ab-compare.sh  Manual A/B comparison, renamed from ecn-ab-test.sh
#                    because it asserts nothing. Making it gateable needs a
#                    calibration corpus that does not exist; see its header.
#   mesh-lab/        Long-running multi-host lab, not a suite.
#   acl-allowlist/   Retired from CI 2026-07-24 as redundant, not unrunnable.
#                    The ACL decision is exhaustively unit-tested per npub over
#                    real loaded allow/deny files (crates/fips/src/node/acl.rs mod tests:
#                    allow-wins, allowlist-miss, deny-only, deny-all,
#                    allow_all-override), and the inbound/outbound handshake-
#                    admission path is covered in-process over loopback
#                    (crates/fips/src/node/tests/acl.rs). The Docker suite's only unique
#                    coverage was real-UDP admission, exercised by every other
#                    real-transport suite. Still runnable by hand:
#                    bash testing/acl-allowlist/test.sh
#   admission-cap    Retired from CI 2026-07-24 as redundant, not unrunnable.
#                    The inbound max_peers cap on the XX FMP handshake is
#                    enforced at msg3 and unit-tested by
#                    handle_msg3_silent_drops_at_cap_for_new_peer in
#                    crates/fips/src/node/tests/unit.rs: it pumps an over-cap handshake
#                    from a fresh identity into a saturated node and asserts
#                    the path-agnostic invariant — no promotion over cap, peer
#                    count unchanged — plus handle_msg3_admits_existing_peer_at_cap
#                    for the known-peer bypass. Still runnable by hand:
#                    bash testing/static/scripts/admission-cap-test.sh
#   rekey, rekey-accept-off, rekey-outbound-only
#                    Retired from CI 2026-07-24 as redundant, not unrunnable.
#                    The rekey timing/choreography decision (trigger, K-bit
#                    cutover, drain, jitter, guards) is covered by the sans-IO
#                    poll_rekey tests (crates/fips-core/src/proto/fsp/tests/core.rs,
#                    crates/fips-core/src/proto/fmp/tests/core.rs); the data-plane continuity
#                    across a real cutover by rekey_cutover_preserves_data_plane
#                    (crates/fips/src/node/tests/session.rs, a real XX rekey over loopback,
#                    the responder classifying it from the msg3 rekey marker);
#                    the accept-off dual-init regression and the
#                    udp.outbound_only rekey loop by the should_admit_msg1 tests
#                    (crates/fips/src/node/tests/handshake.rs) and the establish_inbound /
#                    establish_outbound decision tests (crates/fips-core/src/proto/fmp/tests/core.rs,
#                    crates/fips/src/peer/machine.rs). Still runnable by hand:
#                    bash testing/static/scripts/rekey-test.sh
#   mixed-profile    Retired from CI 2026-07-25 as redundant, not unrunnable.
#                    Mixed Full/NonRouting/Leaf convergence, peer degrees and
#                    every reachability pair it asserted, including the
#                    Leaf-to-Full multi-hop pair through the Full node between
#                    them, are covered in-process over loopback by
#                    mixed_profile_nodes_converge_and_forward
#                    (crates/fips/src/node/tests/session.rs). The in-process test covers a
#                    superset: it asserts the multi-hop path in BOTH directions
#                    where this suite covered one. Retired only after the
#                    multi-hop assertion was shown to discriminate — reverting
#                    the leaf root-election gate reds it in roughly a third of
#                    runs — rather than on a green run alone. Still runnable by
#                    hand: bash testing/static/scripts/mixed-profile-test.sh
#   sidecar/         Retired from CI 2026-11-16 as redundant, not unrunnable.
#                    Its product path, pinging <npub>.fips over fips0 to an
#                    adjacent node and across two hops both ways, is the one
#                    static-chain asserts (static/scripts/ping-test.sh, one
#                    to four hops and back). What it adds is the test image's
#                    own sidecar mode: config generation and IPv4 isolation
#                    rules in docker/entrypoint.sh, which ships nowhere, and
#                    an app container sharing the daemon's network
#                    namespace, which is Docker's feature. Neither suite
#                    tests the shipped examples/sidecar-* deployments. Still
#                    runnable by hand: bash testing/sidecar/scripts/test-sidecar.sh
#   nostr-publish-consume
#                    Folded into nat-lan 2026-11-16. Its advert round trip
#                    (each node publishes, finds the other's advert on the
#                    relay, dials, pings) is the lan scenario's, on the same
#                    lab and config; its malformed-advert check now runs at
#                    the end of nat-test.sh's lan scenario.
#   ethernet-only    Chaos scenario retired from CI 2026-11-16 as redundant:
#                    ethernet-churn runs the same 4-node Ethernet ring with
#                    the same netem, seed and baseline thresholds, for 240 s
#                    with traffic and churn rather than 30 s idle, so only
#                    the check that the ring forms from cold within 30 s is
#                    lost. The yaml stays: veth-host-test.sh runs the chaos
#                    runner on it. Still runnable by hand:
#                    bash testing/chaos/scripts/chaos.sh ethernet-only
#   ecn-ab-on, ecn-ab-off
#                    Chaos scenarios excluded from CHAOS_SUITES: the halves
#                    of the manual comparison above. Both still load-check
#                    and carry the default max_errors ceiling if run by hand.
#
# Exit codes:
#   0   — all stages passed
#   1   — one or more stages failed
#   2   — usage error (unknown option, missing value, unknown --rerun suite,
#         an option --rerun cannot be combined with, --build-only with
#         --root-tests or --explorers, a tier other than 1, 2 or 3, an
#         option --tier cannot be combined with, --plan without --tier, an
#         unknown --part, --part without --tier 3, --part compat on a tree
#         with no mixed-version scenarios, --with-tor with a part other than
#         chaos, or --explorers on a tree with no real-node explorer);
#         nothing ran
#   130 — interrupted by SIGINT  (128 + 2;  run was cancelled, not a failure)
#   143 — terminated by SIGTERM  (128 + 15; run was cancelled, not a failure)
#
# A preempting CI worker maps 130/143 → "cancelled" (discard, do not record a
# failing commit), 0 → green, any other non-zero → red.
#
# Host load annotation: every failed suite in the summary is followed by the
# CPU pressure stall (/proc/pressure/cpu) over that suite's run and the peak
# number of other CI runs' containers, labelled LOAD-DEGRADED at or above
# CI_LOAD_THRESHOLD percent (testing/lib/load-annotate.py). It is context for
# reading a red and changes no verdict or exit code. The samples go to
# $FIPS_CI_LOAD_LOG if set (kept after the run), else to a per-run file that
# teardown removes.
#
# ── CI parity invariant ─────────────────────────────────────────────────────
# This local default suite set and the GitHub integration matrix
# (.github/workflows/ci.yml) MUST run the same integration suites, EXCEPT for
# the deliberate local-only entries below, and tier 2 (--tier 2) MUST run the
# same build, lint, guard and unit-test steps GitHub runs on a push, EXCEPT
# for what one runner cannot do (check-ci-parity.sh's header lists those).
# Adding a suite or a step to one runner without the other means "local green"
# and "GitHub green" stop being equivalent. testing/check-ci-parity.sh
# enforces both and fails on drift; it runs as the first stage of every local
# run, before the build.
#
# Deliberate local-only (NOT on the GitHub gate), with reason:
#   tor-socks5     — requires live Tor network; opt-in via --with-tor,
#                    unreliable on GitHub-hosted runners.
#   tor-directory  — same; live Tor dependency.
#   nostr-open-discovery — not run by default by either runner: it is the
#                    acceptance check for changes to the Nostr rendezvous
#                    code, run by hand with --only when that code changes.
#   agreement-break — the chaos agreement break lane: it builds a second
#                    image per run (the break image's fips, under its own
#                    profile) to show that edge_agreement reds under a node
#                    switch and is green without it. GitHub runs the
#                    assertion itself in tcp-mesh; the lane proves the guard.
#                    On next it is not run by default by either runner
#                    (AGREEMENT_BREAK_SUITES below says why).
#   the nightly-only chaos scenarios and the mixed-version ones
#                  — GitHub has no nightly run; check-ci-parity.sh has the
#                    reason for each.
#
# Deliberate GitHub-only (NOT in this local run), with reason:
#   deb-install ubuntu22 on arm64 — this host is x86_64 and cannot run an
#                    arm64 package. The guard compares it by distro only and
#                    does not let it stand in for the amd64 ubuntu22 leg.
#
# The two runners express the same work in different matrix shapes, and the
# guard compares through that shape rather than around it: chaos legs are
# compared per scenario (and per flag), deb-install legs per distro. The one
# leg still compared at leg granularity is dns-resolver — a single suite on
# both sides that runs all of its scenarios internally. On GitHub it is a job
# of its own, because it runs the package's binaries and so waits for the
# package build.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ ! -f "$PROJECT_ROOT/Cargo.toml" ]]; then
    echo "Error: Cannot find Cargo.toml at $PROJECT_ROOT" >&2
    exit 1
fi

cd "$PROJECT_ROOT" || exit 1

# CI_BUILD_PROXY: the builder's apt proxy (FIPS_CI_APT_PROXY) as build
# arguments for this script's own image builds, and only those.
# shellcheck source=SCRIPTDIR/lib/build-proxy.sh
. "$SCRIPT_DIR/lib/build-proxy.sh"
# tree_kill and env_sweep, with which the teardown stops everything this run
# started, and run_bg, which runs the mutation lane in the background so a
# signal's trap runs at once.
# shellcheck source=SCRIPTDIR/lib/proc-tree.sh
. "$SCRIPT_DIR/lib/proc-tree.sh"
# lanes_run and lanes_teardown: the integration stage's parallel lanes. Exits
# 2 under a bash older than 5.1.
# shellcheck source=SCRIPTDIR/lib/lanes.sh
. "$SCRIPT_DIR/lib/lanes.sh"
# step_start, step_collect and steps_wait: the build stage's steps that run
# beside each other, each with its output in a file of its own, recorded by
# this shell when it collects them.
# shellcheck source=SCRIPTDIR/lib/steps.sh
. "$SCRIPT_DIR/lib/steps.sh"

# ── Configuration ──────────────────────────────────────────────────────────

PARALLEL_JOBS=4
# How many tests the plain mutation lane runs at once (FIPS_MUTATION_JOBS in
# testing/mutations/run.sh), within the nextest test groups. The explorer
# lane stays at 1: every one of its tests is in one serial group.
MUTATION_JOBS=4
BUILD_ONLY=false
TEST_ONLY=false
SKIP_INTEGRATION=false
SKIP_CHAOS=false
BAREMETAL=false
SLOW_TESTS=false
# Whether the real-node walks run: empty for none, or root.
EXPLORERS=""
# Whether this tree builds fips-mesh's real-node explorer. Next does not:
# its handshake is XX and the explorer is written for master's IK, so the
# module is under #[cfg(any())] (crates/fips/src/node/tests/settle/mod.rs) and the
# explorers feature adds no test. Here --explorers is refused and no tier
# runs the walks.
ROOT_EXPLORER=false
CROSS_CHECK=false
# Whether the build stage builds the workspace with the profiling feature
# (build-profiling). On except under tier 1, where clippy --all-features
# type-checks the profiling code and unit-tests-profiling compiles and links
# the library's; what tier 1 leaves out is the non-test build of the feature
# alone, fipsctl's included, which every tier 2 run and GitHub's clippy job
# make.
BUILD_PROFILING=true
ROOT_TESTS=false
# How the root tests run: sudo (--root-tests, by hand) or container (--tier).
ROOT_MODE=sudo
WITH_TOR=false
ONLY_SUITE=""
RERUN=false
ONLY_GIVEN=false
# The tier asked for, if any, and whether only its plan is wanted.
TIER=""
PLAN=false
# The part of tier 3 asked for, if any (--part).
PART=""
# Options given on the command line that choose what runs, which --tier
# refuses; the environment switches are not among them.
GIVEN=()
# Stages a tier adds to what the options above give.
MUTATIONS=true
MUSL=false
NIGHTLY=false
COMPAT=false
# Stages that were due but could not run on this host, each with its reason.
SKIPPED=()
# The image the root tests run in under a tier, built from
# testing/root-tests/Dockerfile when the host lacks it. Tagged by a hash of
# that file, so a changed Dockerfile is a new tag, built once, rather than an
# old image a host keeps using because the tag is present.
ROOT_IMAGE="${FIPS_ROOT_TESTS_IMAGE:-fips-root-tests:$(sha256sum "$SCRIPT_DIR/root-tests/Dockerfile" | cut -c1-12)}"
# How long the root tests' container may run, in seconds.
ROOT_TIMEOUT=1200
# The Rust target of the musl unit tests.
MUSL_TARGET=x86_64-unknown-linux-musl
# Runs of each CI chaos scenario in the nightly batch, and the long
# scenarios only the nightly run takes, each "display-name scenario
# [--flag value ...]" as in CHAOS_SUITES.
NIGHTLY_CHAOS_RUNS=3
# Chaos scenarios run only in the nightly batch, NIGHTLY_CHAOS_RUNS times
# each like the CI scenarios, and in no tier 1 or tier 2 run. Each has a
# weak or calibrated assertion or found its defects in repeated runs rather
# than as a gate, a record of load sensitivity, and its decision logic
# covered in simulated time, so a defect of its kind surfaces at the next
# nightly rather than at the landing. GitHub CI, which has no nightly run,
# does not run them (check-ci-parity.sh lists them as an exception).
NIGHTLY_CHAOS=(
    "dual-udp-flap dual-udp-flap"
    "two-bound-udp-bulk two-bound-udp-bulk"
    "churn-mixed-10 churn-mixed --nodes 10 --duration 120"
    "congestion-stress congestion-stress"
)
NIGHTLY_LONG=(
    "dead-grace-long dead-grace-long"
    "maelstrom maelstrom"
    "maelstrom-sparse maelstrom-sparse"
)
# The mixed-version scenarios (testing/interop/compat.sh): every name
# interop/scenarios.py --names prints, run by tier 3 and its compat part, by
# no other tier and not on GitHub. Empty on next, whose link handshake no
# release speaks, so next has no compat part.
COMPAT_SUITES=()
# How many pairs of nodes those run at once. They mostly wait: the whole set
# keeps less than one core busy.
COMPAT_JOBS=24

# All integration suites matching ci.yml
STATIC_SUITES=(static-mesh static-chain)
# Each entry: "display-name scenario [--flag value ...]". Longest expected
# run first (scenario length plus about 45 s of setup and teardown), so the
# slots, four by default, finish close together rather than one long
# scenario starting last.
CHAOS_SUITES=(
    "steady-dual-path steady-dual-path"
    "ethernet-churn ethernet-churn"
    "dual-path-flap dual-path-flap"
    "dual-path-carrier dual-path-carrier"
    "forward-only forward-only"
    "two-bound-udp two-bound-udp"
    "ethernet-mesh ethernet-mesh"
    "tcp-mesh tcp-mesh"
    "loaded-standby loaded-standby"
)
# Scenarios retired 2026-07-23 because their subject was a pure decision the
# Docker harness could not test reliably, now covered by sans-IO unit tests
# of the parent-selection cost/depth/hysteresis decision and the transport
# drop-detection edge:
#   - cost-reeval, cost-avoidance, cost-stability, depth-vs-cost,
#     mixed-technology, bottleneck-parent (root election, MMP measurement lag
#     and hold-down timing all confounded the Docker assertions).
#   - congestion-drops (never landed): a fresh daemon reader keeps up with
#     container-speed traffic, so SO_RXQ_OVFL could not be provoked.
# congestion-stress stays: it exercises the ECN/MMP congestion signals,
# which do need the real shaped bottleneck queue.
#
# Retired 2026-07-24 for a different reason — redundant, not unreliable:
#   - smoke-10: a no-stressor 10-node tree-convergence sanity check (netem
#     off, no ping). The convergence logic it exercised is covered in-process,
#     faster and deterministically, by the loopback spanning-tree harness
#     (crates/fips/src/node/tests/spanning_tree.rs: ring/star/chain/disconnected;
#     bloom.rs: 100-node convergence) plus end-to-end datagram delivery
#     (crates/fips/src/node/tests/forwarding.rs). Real-
#     UDP convergence smoke still runs via static-mesh and the other chaos
#     scenarios' baseline assertions, so no Docker coverage is lost.
#
# Retired 2026-07-26 for a third reason — the guard's power was never
# established, and unlike the two blocks above this one DOES lose coverage:
#   - bloom-storm: guarded the regression in 0caef2a (fixed by 4cdf382), where
#     a mid-chain tree update changing neither root nor depth leaked downstream
#     as a sustained bloom announce storm. It was never once run against that
#     regressed binary; its ceiling was inferred from a separate post-mortem
#     harness that no longer exists in the tree. On the only regressed
#     measurement that survives, the tail node's rate scales to ~7 sends per
#     30s, well under the scenario's ceiling of 40 — so it is not established
#     that the assertion could ever have fired on its own bug class. The
#     ceiling is also uniform per node, calibrated against the flap target
#     (legitimately ~24) while the storm's actual signature is at the tail,
#     which sits at 0 on fixed code. COVERAGE GAP: nothing now exercises
#     downstream containment of a mid-chain ancestor swap. The scenario, its
#     README, the link_swap sim primitive and the mesh-lab dispatch all stay
#     on disk and it remains runnable by hand via
#     testing/chaos/scripts/chaos.sh bloom-storm.
GATEWAY_SUITES=(gateway)
OPENWRT_SUITES=(openwrt-scripts)
TARBALL_INSTALL_SUITES=(tarball-install)
FIREWALL_SUITES=(firewall)
IFACE_BINDING_SUITES=(iface-binding)
NAT_SUITES=(cone symmetric lan)
# Opt-in: known to --only and --rerun, left out of the default run.
NOSTR_OPEN_DISCOVERY_SUITES=(nostr-open-discovery)
STUN_FAULTS_SUITES=(stun-faults)
DNS_RESOLVER_SUITES=(dns-resolver)
NATIVE_API_SUITES=(native-api)
MEDIUM_CHANGE_SUITES=(medium-change)
MDNS_SUITES=(mdns)
DEB_INSTALL_SUITES=(deb-install)
RPM_INSTALL_SUITES=(rpm-install)
TOR_SUITES=(tor-socks5 tor-directory)
# The chaos agreement break lane (testing/chaos/agreement-break.sh). Not named
# chaos-*, since that prefix means one scenario to run_suite and to the load
# annotation, and this is two scenario runs on a break image the lane builds
# itself.
#
# Off on next: known to --only and --rerun, left out of the default run, the
# plan and the integration lanes. On master it runs beside the chaos
# scenarios, in another lane (lane_L5), and is skipped with them. On next
# tcp-mesh's both-dial edges cross and the healthy run is green, but the
# lane's switch (MoveKeepsInboundLink) acts at the move at a dial's msg2, and
# next's tcp-mesh crossings settle at the peer's msg3: in the runs of
# 2026-11-22 every crossing did, so the switch run stayed green too and the
# lane reported a miss. It returns to the default run, in lane_L5 as on
# master, when it has a switch that breaks next's crossing in the shape its
# judge expects.
AGREEMENT_BREAK_SUITES=(agreement-break)

# ── Colors ─────────────────────────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

# ── Helpers ────────────────────────────────────────────────────────────────

stamp() { date '+%H:%M:%S'; }

info()  { echo -e "${CYAN}[$(stamp)]${RESET} $*"; }
pass()  { echo -e "${GREEN}[$(stamp)] PASS${RESET} $*"; }
fail()  { echo -e "${RED}[$(stamp)] FAIL${RESET} $*"; }
stage() { echo -e "\n${BOLD}${YELLOW}═══ $* ═══${RESET}\n"; }

list_suites() {
    echo "Available integration suites:"
    echo ""
    echo "  Static topologies:"
    for s in "${STATIC_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  Gateway:"
    for s in "${GATEWAY_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  OpenWrt packaging:"
    for s in "${OPENWRT_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  systemd tarball:"
    for s in "${TARBALL_INSTALL_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  Firewall baseline:"
    for s in "${FIREWALL_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  Dynamic interface binding:"
    for s in "${IFACE_BINDING_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  NAT scenarios:"
    for s in "${NAT_SUITES[@]}"; do echo "    nat-$s"; done
    echo ""
    echo "  Nostr open-discovery (opt-in via --only):"
    for s in "${NOSTR_OPEN_DISCOVERY_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  STUN fault-injection:"
    for s in "${STUN_FAULTS_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  Chaos scenarios:"
    for entry in "${CHAOS_SUITES[@]}"; do
        read -ra parts <<< "$entry"
        echo "    chaos-${parts[0]}  (${parts[*]:1})"
    done
    echo ""
    echo "  Chaos scenarios, nightly only (tier 3's chaos batch):"
    for entry in "${NIGHTLY_CHAOS[@]}"; do
        read -ra parts <<< "$entry"
        echo "    chaos-${parts[0]}  (${parts[*]:1})"
    done
    echo ""
    echo "  Mixed versions, nightly only (tier 3 and its compat part):"
    for s in "${COMPAT_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  Chaos agreement break lane (off on next; opt-in via --only):"
    for s in "${AGREEMENT_BREAK_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  Native API:"
    for s in "${NATIVE_API_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  Medium change:"
    for s in "${MEDIUM_CHANGE_SUITES[@]}"; do echo "    $s"; done
    echo "  mDNS LAN discovery:"
    for s in "${MDNS_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  DNS resolver:"
    for s in "${DNS_RESOLVER_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  Deb-install:"
    for s in "${DEB_INSTALL_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  Rpm-install:"
    for s in "${RPM_INSTALL_SUITES[@]}"; do echo "    $s"; done
    echo ""
    echo "  Tor (opt-in via --with-tor):"
    for s in "${TOR_SUITES[@]}"; do echo "    $s"; done
    exit 0
}

# Whether a name is one --list prints. The listing is captured before it is
# matched, so the match never closes a pipe on a writer still running.
known_suite() {
    local names
    names="$(list_suites | awk '/^    /{ print $1 }')"
    grep -qxF -- "$1" <<<"$names" && return 0
    return 1
}

# Print the usage; the caller decides the exit status.
usage() {
    sed -n '2,/^$/{ s/^# \?//; p }' "$0"
    return 0
}

# A bad command line: say what was wrong, show the usage, and exit 2 before
# anything runs, so a mistyped flag is never mistaken for a green run.
usage_error() {
    echo "$1" >&2
    usage >&2
    exit 2
}

# An option that takes a value must be followed by one.
need_value() {
    [[ $# -ge 2 ]] || usage_error "$1 needs a value"
    return 0
}

# ── Stages and plan ────────────────────────────────────────────────────────

# The static guards, in the order run_guards runs them: each entry is the
# function and the result it records.
GUARDS=(
    "run_ci_parity ci-parity"
    "run_log_strings log-strings"
    "run_log_levels log-levels"
    "run_interop_checks interop-checks"
    "run_trailing_log trailing-log"
    "run_chaos_schedule sim-schedule"
    "run_simassert sim-assertions"
    "run_simcompose sim-compose"
    "run_image_scoping image-scoping"
    "run_action_pins action-pins"
    "run_base_pins base-pins"
    "run_comment_refs comment-refs"
    "run_internal_refs internal-refs"
    "run_ignored_tests ignored-tests"
    "run_carried carried"
    "run_portable_atomics portable-atomics"
    "run_nostr_machine nostr-machine"
    "run_mount_tmpdir mount-tmpdir"
    "run_ci_labels ci-labels"
    "run_readmes readmes"
    "run_shellcheck shellcheck"
    "run_wait_converge wait-converge"
    "run_relay_verdict_test relay-verdict"
    "run_dockerrun docker-run"
    "run_retry_build_test retry-build"
    "run_package_versions package-versions"
    "run_nextest_flaky nextest-flaky"
    "run_node_test_groups node-test-groups"
    "run_mutation_pool mutation-pool"
    "run_glibc_floor glibc-floor"
    "run_ciargs ci-args"
    "run_ciplan ci-plan"
    "run_cilanes ci-lanes"
    "run_paritytest ci-parity-test"
    "run_fwtable fw-table"
    "run_release_signing release-signing"
    "run_release_key release-key"
    "run_docker_mirror docker-mirror"
    "run_fmt fmt"
    "run_node_context node-context-guard"
)
# One self-test is not a guard: veth-host runs with the chaos suites (in their
# integration lane, lane_L4), since it tests only the harness of the suites it
# runs beside and takes about a minute.

# The nightly chaos runs, one entry per line in CHAOS_SUITES' form: each CI
# scenario and each nightly-only one NIGHTLY_CHAOS_RUNS times, as
# batch<i>-<name>, then the long scenarios. The teardown derives their host
# interface names from the same list.
nightly_chaos() {
    local entry i parts
    for entry in "${CHAOS_SUITES[@]}" "${NIGHTLY_CHAOS[@]}"; do
        read -ra parts <<< "$entry"
        for (( i = 1; i <= NIGHTLY_CHAOS_RUNS; i++ )); do
            echo "batch$i-${parts[0]} ${parts[*]:1}"
        done
    done
    # Guarded: printf with no arguments still prints one empty line.
    (( ${#NIGHTLY_LONG[@]} )) && printf '%s\n' "${NIGHTLY_LONG[@]}"
    return 0
}

# The results a green run of one part of tier 3 ($PART) records, in the form
# print_plan uses. With --tier 2, the parts record exactly what tier 3
# records, and no two share a result but build-integration, which each part
# builds for itself on a fresh checkout.
print_part_plan() {
    local entry
    echo "# ci-local.sh --tier 3 --part $PART: the results a green run records, in order"
    case "$PART" in
        chaos)
            echo build-integration
            while read -r entry; do echo "chaos-${entry%% *}"; done < <(nightly_chaos)
            [[ "$WITH_TOR" == true ]] && printf '%s\n' "${TOR_SUITES[@]}"
            ;;
        compat)
            echo build-integration
            # Guarded: printf with no arguments still prints one empty line.
            (( ${#COMPAT_SUITES[@]} )) && printf '%s\n' "${COMPAT_SUITES[@]}"
            ;;
    esac
    return 0
}

# Whether the part's plan lists a result of its own, build-integration aside:
# a part that would record only the shared build has nothing to run.
part_has_work() {
    print_part_plan | grep -v '^#' | grep -qvx build-integration
}

# The results a green run with the current options records, one per line,
# after a comment line naming the tier, in the order the run starts them: a
# step that runs in the background is listed where it starts, though it is
# recorded when it ends (deb-build, listed before the lints it runs beside,
# is recorded at the end of the build stage). Lines starting with # are
# notes. It reads the same switches and arrays the run
# does, and a green tier run is held to it (check_plan).
print_plan() {
    local g t entry s
    [[ -n "$PART" ]] && { print_part_plan; return 0; }
    echo "# ci-local.sh --tier $TIER: the results a green run records, in order"
    for g in "${GUARDS[@]}"; do echo "${g#* }"; done
    printf '%s\n' nft-syntax lock-file
    deb_early && echo deb-build
    printf '%s\n' clippy clippy-default-features nostr-ban \
        core-fence-lib core-fence core-fence-slow core-doc member-check release-lint
    [[ "$BAREMETAL" == true ]] && echo core-baremetal
    if [[ "$CROSS_CHECK" == true ]]; then
        for t in $(bash "$SCRIPT_DIR/cross-check/check.sh" --list); do
            echo "cross-check-$t"
        done
    fi
    [[ "$BUILD_PROFILING" == true ]] && echo build-profiling
    printf '%s\n' unit-tests core-fence-tests
    [[ "$SLOW_TESTS" == true ]] && echo "# core-fence-tests runs with fips-core's slow-tests feature"
    echo known-defect
    [[ "$MUTATIONS" == true ]] && echo mutations
    printf '%s\n' unit-tests-profiling audit-reach release-test-compile
    if [[ "$MUSL" == true ]]; then
        echo musl-tests
        echo addrless-iface-musl
        echo "# musl-tests and addrless-iface-musl are skipped, with the reason, on a host without the $MUSL_TARGET target or musl-gcc"
    fi
    if [[ "$EXPLORERS" == root ]]; then
        echo root-explorers
        echo mutations-explorers
    fi
    if [[ "$ROOT_TESTS" == true ]]; then
        echo root-tests
        echo privileged-bind
        [[ "$ROOT_MODE" == container ]] && echo addrless-iface
    fi
    if [[ "$SKIP_INTEGRATION" != true ]]; then
        printf '%s\n' openwrt-scripts tarball-install build-integration "${STATIC_SUITES[@]}" \
            "${GATEWAY_SUITES[@]}" "${FIREWALL_SUITES[@]}" "${IFACE_BINDING_SUITES[@]}"
        for s in "${NAT_SUITES[@]}"; do echo "nat-$s"; done
        printf '%s\n' "${STUN_FAULTS_SUITES[@]}" "${MEDIUM_CHANGE_SUITES[@]}" veth-host
        for entry in "${CHAOS_SUITES[@]}"; do echo "chaos-${entry%% *}"; done
        printf '%s\n' "${NATIVE_API_SUITES[@]}" "${MDNS_SUITES[@]}" \
            "${DNS_RESOLVER_SUITES[@]}" "${DEB_INSTALL_SUITES[@]}" \
            "${RPM_INSTALL_SUITES[@]}"
        [[ "$WITH_TOR" == true ]] && printf '%s\n' "${TOR_SUITES[@]}"
    fi
    if [[ "$NIGHTLY" == true ]]; then
        while read -r entry; do echo "chaos-${entry%% *}"; done < <(nightly_chaos)
    fi
    if [[ "$COMPAT" == true ]] && (( ${#COMPAT_SUITES[@]} )); then
        printf '%s\n' "${COMPAT_SUITES[@]}"
    fi
    return 0
}

# Set the switches for $TIER (see --tier in the usage).
apply_tier() {
    if [[ "${FIPS_CI_BAREMETAL:-}" == 1 || "${FIPS_CI_SLOW_TESTS:-}" == 1 \
            || "${FIPS_CI_ROOT_TESTS:-}" == 1 ]]; then
        echo "ci-local.sh: --tier $TIER decides what runs; the FIPS_CI_* switches in the environment are ignored" >&2
    fi
    BAREMETAL=true
    CROSS_CHECK=true
    BUILD_PROFILING=false
    ROOT_TESTS=true
    ROOT_MODE=container
    SLOW_TESTS=false
    MUTATIONS=false
    MUSL=false
    SKIP_INTEGRATION=true
    EXPLORERS=""
    NIGHTLY=false
    COMPAT=false
    if [[ "$TIER" -ge 2 ]]; then
        BUILD_PROFILING=true
        SLOW_TESTS=true
        MUTATIONS=true
        MUSL=true
        SKIP_INTEGRATION=false
        if [[ "$ROOT_EXPLORER" == true ]]; then EXPLORERS=root; fi
    fi
    if [[ "$TIER" -eq 3 ]]; then
        NIGHTLY=true
        COMPAT=true
    fi
    return 0
}

# Whether this run builds the .deb at the start of the build stage
# (deb-build): wherever an integration suite that uses it will run, so tier 2
# and above, and a run with no tier that runs the integration stage in full or
# one of the package suites alone. The package is the run's release build:
# no plain release build is made beside it.
deb_early() {
    [[ "$SKIP_INTEGRATION" != true && "$BUILD_ONLY" != true && "$TEST_ONLY" != true \
        && "$RERUN" != true ]] || return 1
    case "$ONLY_SUITE" in
        ""|dns-resolver|deb-install|rpm-install) return 0 ;;
    esac
    return 1
}

# Set the switches for one part of tier 3 ($PART), after apply_tier: only
# the part's own stages run. The chaos part keeps NIGHTLY on, which the
# teardown reads to derive the batch's host interface names.
apply_part() {
    BAREMETAL=false
    CROSS_CHECK=false
    ROOT_TESTS=false
    SLOW_TESTS=false
    MUTATIONS=false
    MUSL=false
    SKIP_INTEGRATION=true
    EXPLORERS=""
    NIGHTLY=false
    COMPAT=false
    case "$PART" in
        chaos)          NIGHTLY=true ;;
        compat)         COMPAT=true ;;
    esac
    return 0
}

# ── Parse arguments ────────────────────────────────────────────────────────

# The environment switch is for runners that cannot pass --baremetal, such as
# the self-hosted CI runner, which runs this script unchanged on every trunk.
if [[ "${FIPS_CI_BAREMETAL:-}" == 1 ]]; then
    BAREMETAL=true
fi
if [[ "${FIPS_CI_SLOW_TESTS:-}" == 1 ]]; then
    SLOW_TESTS=true
fi
if [[ "${FIPS_CI_ROOT_TESTS:-}" == 1 ]]; then
    ROOT_TESTS=true
fi
TIER="${FIPS_CI_TIER:-}"

# The arguments as given, for the one restart below (Per-run isolation).
CI_ARGV=("$@")
while [[ $# -gt 0 ]]; do
    case "$1" in
        --build-only)       BUILD_ONLY=true; GIVEN+=("$1"); shift ;;
        --test-only)        TEST_ONLY=true; GIVEN+=("$1"); shift ;;
        --skip-integration) SKIP_INTEGRATION=true; GIVEN+=("$1"); shift ;;
        --skip-chaos)       SKIP_CHAOS=true; GIVEN+=("$1"); shift ;;
        --baremetal)        BAREMETAL=true; GIVEN+=("$1"); shift ;;
        --slow-tests)       SLOW_TESTS=true; GIVEN+=("$1"); shift ;;
        --explorers)        EXPLORERS=root; GIVEN+=("$1"); shift ;;
        --explorers=*)
            EXPLORERS="${1#*=}"
            GIVEN+=(--explorers)
            [[ "$EXPLORERS" == root ]] \
                || usage_error "--explorers takes only root, not: ${EXPLORERS:-nothing}"
            shift ;;
        --cross-check)      CROSS_CHECK=true; GIVEN+=("$1"); shift ;;
        --root-tests)       ROOT_TESTS=true; GIVEN+=("$1"); shift ;;
        --with-tor)         WITH_TOR=true; GIVEN+=("$1"); shift ;;
        --only)             need_value "$@"; ONLY_SUITE="$2"; ONLY_GIVEN=true; GIVEN+=("$1"); shift 2 ;;
        --rerun)            need_value "$@"; ONLY_SUITE="$2"; RERUN=true; GIVEN+=("$1"); shift 2 ;;
        --tier)             need_value "$@"; TIER="$2"; shift 2 ;;
        --part)             need_value "$@"; PART="$2"; shift 2 ;;
        --plan)             PLAN=true; shift ;;
        -j|--jobs)          need_value "$@"; PARALLEL_JOBS="$2"; shift 2 ;;
        --list)             list_suites ;;
        --check-parity)     exec "$SCRIPT_DIR/check-ci-parity.sh" ;;
        --reap)             exec "$SCRIPT_DIR/ci-cleanup.sh" ;;
        -h|--help)          usage; exit 0 ;;
        *)                  usage_error "Unknown option: $1" ;;
    esac
done

# A part is one share of tier 3, so it needs that tier. The Tor suites are the
# chaos part's. A tree without mixed-version scenarios refuses the compat part
# as it would a part it does not know, with exit 2: a caller that asks each
# tree for its parts reads any other failure as a broken tree.
if [[ -n "$PART" ]]; then
    case "$PART" in
        chaos|compat) ;;
        *) usage_error "--part takes chaos or compat, not: $PART" ;;
    esac
    [[ "$TIER" == 3 ]] || usage_error "--part needs --tier 3"
    if [[ "$PART" == compat ]]; then
        (( ${#COMPAT_SUITES[@]} )) \
            || usage_error "--part compat: this tree has no mixed-version scenarios"
        [[ "$WITH_TOR" != true ]] \
            || usage_error "--with-tor goes with --part chaos, not --part compat"
    fi
fi

# A tier is a fixed set of stages, so an option that changes what runs is
# refused rather than quietly dropped or added; the environment switches are
# overridden instead, because the builder exports them for every run.
if [[ -n "$TIER" ]]; then
    [[ "$TIER" == 1 || "$TIER" == 2 || "$TIER" == 3 ]] \
        || usage_error "--tier takes 1, 2 or 3, not: $TIER"
    for _opt in "${GIVEN[@]}"; do
        [[ "$_opt" == --with-tor && "$TIER" == 3 ]] && continue
        usage_error "--tier $TIER cannot be combined with $_opt"
    done
    apply_tier
    if [[ -n "$PART" ]]; then
        apply_part
        # A part with nothing of its own to run would pass on no results.
        if ! part_has_work; then
            echo "ci-local.sh: part $PART lists nothing to run" >&2
            exit 1
        fi
    fi
elif [[ "$PLAN" == true ]]; then
    usage_error "--plan needs --tier"
fi
if [[ "$PLAN" == true ]]; then
    print_plan
    exit 0
fi

# --rerun is checked once the whole line is read, so the option order does not
# matter and nothing is built for a bad request.
if [[ "$RERUN" == true ]]; then
    known_suite "$ONLY_SUITE" || usage_error "Unknown suite: $ONLY_SUITE (see --list)"
    for _opt in only:"$ONLY_GIVEN" build-only:"$BUILD_ONLY" \
            test-only:"$TEST_ONLY" skip-integration:"$SKIP_INTEGRATION" \
            cross-check:"$CROSS_CHECK" baremetal:"$BAREMETAL" \
            slow-tests:"$SLOW_TESTS" root-tests:"$ROOT_TESTS" \
            explorers:"$([[ -n "$EXPLORERS" ]] && echo true)"; do
        [[ "${_opt#*:}" == true ]] \
            && usage_error "--rerun cannot be combined with --${_opt%%:*}"
    done
fi
# The root-only tests run in the unit-test stage, which --build-only skips: a
# run asked for both would otherwise exit 0 without having run them.
if [[ "$BUILD_ONLY" == true && "$ROOT_TESTS" == true ]]; then
    usage_error "--root-tests cannot be combined with --build-only"
fi
# The explorers run after the unit tests, for the same reason.
if [[ "$BUILD_ONLY" == true && -n "$EXPLORERS" ]]; then
    usage_error "--explorers cannot be combined with --build-only"
fi
if [[ "$ROOT_EXPLORER" != true && -n "$EXPLORERS" ]]; then
    usage_error "--explorers: this tree builds no real-node explorer (crates/fips/src/node/tests/settle/mod.rs), so there is nothing to run"
fi

# ── Results tracking ──────────────────────────────────────────────────────

declare -A RESULTS
OVERALL=0

record() {
    local name="$1" rc="$2"
    RESULTS["$name"]=$rc
    # A chaos suite's window is written by run_chaos, which runs once per
    # scenario; record() runs twice for a parallel one (child and parent).
    [[ "$name" == chaos-* ]] || load_mark end "$name"
    if [[ $rc -ne 0 ]]; then
        OVERALL=1
        fail "$name"
    else
        pass "$name"
    fi
}

# ── Per-run isolation + signal-safe teardown ───────────────────────────────
#
# This script may be preempted (a CI worker sends SIGTERM, waits ~30s, then
# SIGKILL) so it can restart on a newer tip. To make that safe:
#   * every docker resource is namespaced to THIS run (compose project prefix,
#     per-run image tags, per-run build context) so a restart never collides
#     with a dying run, and neither does a concurrent one;
#   * a trap tears down everything this run created on signal/exit, bounded by
#     `timeout` so a stuck `down` cannot wedge the trap (SIGKILL is the backstop).

# Derive a run id: honor the worker's $FIPS_CI_RUN_ID, else <short-sha>-<rand>,
# else $$-<timestamp>. Sanitize to a valid compose project / image-tag token.
if [[ -n "${FIPS_CI_RUN_ID:-}" ]]; then
    CI_RUN_ID="$FIPS_CI_RUN_ID"
else
    _ci_sha="$(git -C "$PROJECT_ROOT" rev-parse --short HEAD 2>/dev/null || true)"
    if [[ -n "$_ci_sha" ]]; then
        CI_RUN_ID="${_ci_sha}-${RANDOM}${RANDOM}"
    else
        CI_RUN_ID="$$-$(date +%s)"
    fi
fi
CI_RUN_ID="$(printf '%s' "$CI_RUN_ID" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9_-' '-')"
# A docker image tag and a compose project name must both START with an
# alphanumeric, so strip any leading -/_ left by sanitization.
CI_RUN_ID="$(printf '%s' "$CI_RUN_ID" | sed -E 's/^[^a-z0-9]+//')"
[[ -z "$CI_RUN_ID" ]] && CI_RUN_ID="r$$"

# Start again, once, with the run id in the environment. The integration
# stage's lanes are forked subshells, and a fork carries the environment its
# process was exec'd with, not what bash has exported since, so without this
# a lane's /proc/<pid>/environ would lack FIPS_CI_RUN_ID. That variable is how
# `ci-cleanup.sh --run-id <id> --processes` finds a run's processes after its
# parent was killed without running its trap. Each lane's watchdog (lanes.sh)
# stops the lane first; the sweep is for what the watchdog misses, and a lane
# it missed would go on to start its next suite. A caller that passes a clean
# FIPS_CI_RUN_ID needs no restart.
if [[ "${FIPS_CI_RUN_ID:-}" != "$CI_RUN_ID" ]]; then
    FIPS_CI_RUN_ID="$CI_RUN_ID" exec "$BASH" "$SCRIPT_DIR/ci-local.sh" "${CI_ARGV[@]}"
fi

CI_PROJECT_PREFIX="fipsci_${CI_RUN_ID}"
CI_IMAGE_TEST="fips-test:${CI_RUN_ID}"
CI_IMAGE_APP="fips-test-app:${CI_RUN_ID}"
CI_LABEL="com.corganlabs.fips-ci=1"
# Run-scoped companion to CI_LABEL. The generic label is shared by every run on
# the host, so teardown filters on this one instead — otherwise this run's reap
# would force-remove a concurrent run's containers out from under it.
CI_LABEL_RUN="com.corganlabs.fips-ci.run=${CI_RUN_ID}"

# Exported so child suite scripts + their compose/`docker run` invocations
# inherit the run identity. Compose files read FIPS_TEST_IMAGE/FIPS_TEST_APP_IMAGE
# (default :latest when unset, preserving manual `docker compose` use).
export FIPS_CI_RUN_ID="$CI_RUN_ID"
export FIPS_TEST_IMAGE="$CI_IMAGE_TEST"
export FIPS_TEST_APP_IMAGE="$CI_IMAGE_APP"
# The build context is this run's too. testing/docker/ is a single directory in
# the working tree, so two runs racing on its CONTENTS produce a per-run-tagged
# image built from the other run's binaries — scoping the tag alone does not
# close that. Absolute, and it has to be: compose interpolates this into
# build.context but resolves a relative result against the compose FILE's
# directory, not the working directory.
CI_BUILD_CONTEXT="$SCRIPT_DIR/docker-${CI_RUN_ID}"
export FIPS_BUILD_CONTEXT="$CI_BUILD_CONTEXT"
# Docker container names are GLOBAL — a compose project name does not scope
# them — so the suite compose files append this suffix to every explicit
# container_name, and the suite scripts append it wherever they address a
# container by name. Empty when unset, so a bare `docker compose up` outside
# this harness still produces today's plain names.
export FIPS_CI_NAME_SUFFIX="-${CI_RUN_ID}"
# run_chaos narrows that export to one scenario, and bash scopes a `local`
# dynamically: a function called while run_chaos is on the stack — the signal
# trap, on the `--only chaos-*` path where run_chaos is not a subshell — reads
# the narrowed value, not this one. Snapshot the run-wide value so the rebuild
# below always sees it, and make it readonly so no scope can shadow it either.
CI_RUN_NAME_SUFFIX="$FIPS_CI_NAME_SUFFIX"
readonly CI_RUN_NAME_SUFFIX

# Per-suite compose project name: ${prefix}_<suite-or-compose-basename>. Keeps
# today's intra-run distinctness (one project per compose file / chaos child)
# while adding the cross-run prefix that scopes the reap.
ci_project() { printf '%s_%s' "$CI_PROJECT_PREFIX" "$1"; }

# ── Host load samples ─────────────────────────────────────────────────────
#
# Stall percent at or above which a failed suite is labelled LOAD-DEGRADED.
# Measured 2026-09-19 on a 12-CPU Linux host: green chaos sets with no foreign
# load ran at 4-11% CPU stall, and the one reproduced load-sensitive red
# (churn-mixed-10 answering 9 of 10) ran at 63%, under 24 CPU hogs plus I/O.
CI_LOAD_THRESHOLD=15
if [[ -n "${FIPS_CI_LOAD_LOG:-}" ]]; then
    CI_LOAD_LOG="$FIPS_CI_LOAD_LOG"
    CI_LOAD_LOG_OWNED=0
else
    CI_LOAD_LOG="${TMPDIR:-/tmp}/fips-ci-load-${CI_RUN_ID}.log"
    CI_LOAD_LOG_OWNED=1
fi
CI_LOAD_PID=""

# Append one window line (begin/end <suite>, or barrier) to the load log.
# Inside an integration lane the line carries lane=<name>, so a suite's window
# starts at its own lane's previous mark rather than another lane's.
load_mark() { echo "$(date +%s.%N) $*${CI_LANE:+ lane=$CI_LANE}" >> "$CI_LOAD_LOG" 2>/dev/null || true; }

# The number of other CI runs with a container up, or ? when docker ps fails:
# a failed listing has counted nothing, and reading it as 0 would call a busy
# host idle.
foreign_runs() {
    local out
    if ! out="$(docker ps --filter "label=$CI_LABEL" --format '{{.Label "com.corganlabs.fips-ci.run"}}' 2>/dev/null)"; then
        echo '?'
        return 0
    fi
    printf '%s\n' "$out" | sort -u | grep -cvx -e "$CI_RUN_ID" -e ''
    return 0
}

# Sample CPU pressure and foreign CI runs every 5 s until killed.
load_sampler() {
    local psi runs
    load_mark barrier
    while true; do
        psi="$(awk '/^some/ { for (i = 1; i <= NF; i++) if ($i ~ /^total=/) { sub("total=", "", $i); print $i } }' /proc/pressure/cpu 2>/dev/null)"
        runs="$(foreign_runs)"
        echo "$(date +%s.%N) psi ${psi:-none} runs ${runs:-?} load1 $(cut -d' ' -f1 /proc/loadavg)" >> "$CI_LOAD_LOG"
        sleep 5
    done
}

# The name suffix one chaos scenario runs under. Its container names, its
# generated-config directory and the token in its host veth names all derive
# from this, so teardown recomputes it to know which interfaces are ours. Reads
# the snapshot rather than the export for the reason given above.
ci_chaos_suffix() { printf -- '-%s%s' "$1" "$CI_RUN_NAME_SUFFIX"; }

CI_CLEANED=0
# The mixed-version scenarios' working directory, while they run (run_compat).
CI_COMPAT_DIR=""

# Best-effort, BOUNDED teardown of every docker resource THIS run may have
# created. Idempotent (guarded), so the signal and EXIT paths don't double-run.
# Takes the run's exit status; defaults to non-zero, which is the conservative
# reading for the signal path.
ci_teardown() {
    [[ $CI_CLEANED -eq 1 ]] && return 0
    CI_CLEANED=1
    local run_status="${1:-1}"

    # 0. The load sampler first, so it stops writing before its log goes.
    if [[ -n "$CI_LOAD_PID" ]]; then
        kill "$CI_LOAD_PID" 2>/dev/null || true
        wait "$CI_LOAD_PID" 2>/dev/null || true
    fi
    [[ "$CI_LOAD_LOG_OWNED" -eq 1 ]] && rm -f "$CI_LOAD_LOG"

    # 1. Stop everything this run started, bounded: the integration lanes
    #    and their suites, chaos children inside a lane or in this shell, the
    #    mutation lane and each test it runs, the build stage's concurrent
    #    steps, the GNU timeout processes that move into process groups of
    #    their own, and a child a suite's TERM handler forks while it cleans
    #    up (lanes.sh, steps.sh, proc-tree.sh). The sampler is left out;
    #    step 0 stopped it. Each lane log and step output not yet printed is
    #    printed here.
    lanes_teardown -x "$CI_LOAD_PID"
    steps_teardown
    [[ -n "${CI_DEB_STATE:-}" ]] && rm -f "$CI_DEB_STATE"

    # 2. Remove all compose projects + direct-run resources + per-run images
    #    for this run, plus any host veth interface a chaos scenario was
    #    killed part-way through creating. The images are the two built
    #    above, which --images names, the fipsci_<run>_<suite>-<service>
    #    images compose builds, which the reap finds by run label and project
    #    prefix, and the install suites' per-run images, which carry the run
    #    label (each suite removes its own after a scenario, so the reap finds
    #    only what a killed suite left). They go on a red run too: an image is
    #    reproducible from the commit, so it is never the evidence of a
    #    failure. Host interfaces carry no docker label, so hand over the
    #    suffixes this run's scenarios used and let the reap derive their
    #    names — a blind sweep would take a concurrent run's live interfaces
    #    with it. ci-cleanup.sh wraps each docker op in `timeout`; bound the
    #    whole sweep too so the trap can never wedge. Its stdout is routine
    #    progress and goes nowhere, but
    #    stderr carries only a skipped sweep, an image it failed to remove, or
    #    a bad option, and a sweep that quietly stops reaping is how
    #    interfaces and images would accumulate unnoticed. Let it through.
    local _suffixes=() _entry
    for _entry in "${CHAOS_SUITES[@]}" "${NIGHTLY_CHAOS[@]}"; do
        _suffixes+=("$(ci_chaos_suffix "${_entry%% *}")")
    done
    if [[ "$NIGHTLY" == true ]]; then
        while read -r _entry; do
            _suffixes+=("$(ci_chaos_suffix "${_entry%% *}")")
        done < <(nightly_chaos)
    fi
    #    The NAT lab's host veths (vn{a,b}{token}{0,1}) carry the RUN-wide
    #    suffix, not any chaos scenario's, so its token appears in no suffix
    #    above and the reaper's NAT shape would match nothing at all. This is
    #    the half of that fix that fails silently: widening the regex in
    #    ci-cleanup.sh without this line looks correct and reaps nothing.
    _suffixes+=("$CI_RUN_NAME_SUFFIX")
    #    The agreement break lane runs its two scenario runs under suffixes
    #    of its own, put in front of the run-wide one.
    _suffixes+=("$(ci_chaos_suffix agreement-break-healthy)" \
        "$(ci_chaos_suffix agreement-break-switch)")
    #    A chaos scenario named with --only but declared in no list above
    #    (an ethernet one run by hand, say) runs under its own name as the
    #    scenario, so its interfaces carry that name's suffix.
    if [[ "${ONLY_SUITE:-}" == chaos-* ]]; then
        _suffixes+=("$(ci_chaos_suffix "${ONLY_SUITE#chaos-}")")
    fi
    timeout 150 bash "$SCRIPT_DIR/ci-cleanup.sh" \
        --label "$CI_LABEL" \
        --run-id "$CI_RUN_ID" \
        --project-prefix "$CI_PROJECT_PREFIX" \
        --images "$CI_IMAGE_TEST $CI_IMAGE_APP" \
        --veth-suffixes "${_suffixes[*]}" >/dev/null || true

    # 3. The static, firewall and nat suites' generated configs are per-run (a
    #    shared directory would let concurrent runs overwrite each other's node
    #    configs), so they are this run's to remove. Only on a green run: after
    #    a failure they are the evidence of what the failing nodes were actually
    #    configured with. Guarded on a non-empty suffix too, since without one
    #    the path is the unscoped working directory a developer uses by hand,
    #    which is not ours to delete.
    #
    #    Every suite whose configs become per-run owes a line here. acl-allowlist
    #    also generates per-run now but is not in this runner's suite list, so
    #    this teardown never creates its directory and must not remove one.
    if [[ $run_status -eq 0 && -n "${CI_RUN_NAME_SUFFIX:-}" ]]; then
        rm -rf "$SCRIPT_DIR/static/generated-configs${CI_RUN_NAME_SUFFIX}"
        rm -rf "$SCRIPT_DIR/firewall/generated-configs${CI_RUN_NAME_SUFFIX}"
        rm -rf "$SCRIPT_DIR/nat/generated-configs${CI_RUN_NAME_SUFFIX}"
    fi

    # 4. This run's build context. Unlike the generated configs it is removed
    #    on a red run too: it holds the binaries and the Dockerfiles, both
    #    reproducible from the commit, so it is never the evidence of a
    #    failure. Guarded on the path having been derived at all, so an early
    #    exit cannot turn this into `rm -rf $SCRIPT_DIR/docker-`.
    if [[ -n "${CI_BUILD_CONTEXT:-}" && "$CI_BUILD_CONTEXT" != "$SCRIPT_DIR/docker-" ]]; then
        rm -rf "$CI_BUILD_CONTEXT"
    fi
    #    So is the mixed-version scenarios' directory, which is left only when
    #    a signal ended them.
    [[ -n "$CI_COMPAT_DIR" ]] && rm -rf "$CI_COMPAT_DIR"

    # 5. The live marker goes last, once nothing of this run is left for the
    #    builder to spare.
    [[ -n "${CI_LIVE_MARKER:-}" ]] && rm -f "$CI_LIVE_MARKER"
    return 0
}

on_signal() {
    local sig="$1"
    # Block re-entry and stop the EXIT trap from overriding the signal code.
    trap '' TERM INT EXIT
    echo "" >&2
    fail "Received SIG$sig — cancelling run, tearing down ${CI_PROJECT_PREFIX}"
    ci_teardown
    # 128 + signal number: distinct from 0 (green) / 1 (stage failed).
    if [[ "$sig" == "TERM" ]]; then exit 143; else exit 130; fi
}

on_exit() {
    local code=$?
    trap '' TERM INT EXIT
    ci_teardown "$code"
    exit "$code"
}

trap 'on_signal TERM' TERM
trap 'on_signal INT'  INT
trap 'on_exit'        EXIT

# Announce this run to a self-hosted CI runner on this host, if one runs here.
# The runner's image prune and orphan sweep cannot see a hand-started run
# between two suites, when it has no container up, and would delete its images.
# They spare any run id with a marker in $CI_LIVE_DIR (FIPS_CI_LIVE_DIR, default
# /run/fips-ci, the directory ci-cleanup.sh reads) whose first token is a live
# pid. Written after the traps so teardown always removes it; skipped on a host
# without the directory.
CI_LIVE_DIR="${FIPS_CI_LIVE_DIR:-/run/fips-ci}"
CI_LIVE_MARKER=""
if [[ -d "$CI_LIVE_DIR" && -w "$CI_LIVE_DIR" ]]; then
    CI_LIVE_MARKER="$CI_LIVE_DIR/${CI_RUN_ID}.live"
    echo "$$" > "$CI_LIVE_MARKER" || CI_LIVE_MARKER=""
fi

# ── Stage 1: Build ─────────────────────────────────────────────────────────

# The integration build every integration suite's image is made from: the
# release settings under the `integration` profile with the `test-overrides`
# feature, so the chaos scenarios' test-only configuration keys are honoured.
# It builds in target/integration, so no packaging script, which reads
# target/release, can pick up a test-overrides binary. Mirrors
# testing/scripts/build.sh and GitHub CI's build job.
run_testbuild() {
    info "cargo build --profile integration --features test-overrides --bins --examples"
    if cargo build --profile integration --features test-overrides --bins --examples 2>&1; then
        record "build-integration" 0
        return 0
    fi
    record "build-integration" 1
    return 1
}

# Set to 0 once nft-syntax passes and, where it runs, once deb-build has
# passed, which is known only at the end of the build stage. The stages after
# the build stage run only then.
BUILD_GATE=1

# The build stage. Whichever step build_steps returns at, every step it left
# running in the background is collected and recorded before the stage ends,
# the package build first, so no step is still running, unrecorded, when the
# next stage starts or the summary is printed.
run_build() {
    local rc=0
    stage "Stage 1: Build"
    build_steps || rc=$?
    deb_collect || rc=1
    steps_wait || rc=1
    return "$rc"
}

# The package build, where deb_early holds, runs beside the lints as the step
# deb-build (lib/steps.sh): it builds in the pinned container, from the tree
# mounted read-only, into a target volume of its own, so it waits on no lint's
# target directory. The step is a subshell, so the CI_DEB_DONE, CI_DEB_RC and
# CI_DEB_PATH that build_ci_deb sets would stay in it: the step writes its
# status and the package's path to the file CI_DEB_STATE, and deb_collect
# reads them back into this shell. Without that, every later suite would find
# no package and build it again.
CI_DEB_STATE=""
# Cargo.lock's sha256 when the package build started. An unlocked cargo, such
# as the lints', rewrites a stale lock in place, and the container reads that
# same file, so its --locked build could read the rewritten lock and pass.
# deb_collect reds deb-build when the lock changed while the package built:
# the red the --locked build gave when it ran ahead of the lints.
CI_DEB_LOCK=""

# Start the package build in the background.
deb_start() {
    CI_DEB_LOCK=$(sha256sum Cargo.lock 2>/dev/null | cut -d' ' -f1)
    if ! CI_DEB_STATE=$(mktemp "${TMPDIR:-/tmp}/fips-ci-deb.XXXXXX"); then
        CI_DEB_STATE=""
        fail "no file for the package build's status; deb-build did not run"
        CI_DEB_DONE=1
        CI_DEB_RC=1
        record "deb-build" 1
        return 1
    fi
    info "[deb-build] Building the package in the background, beside the lints"
    if ! step_start deb-build deb_step "$CI_DEB_STATE"; then
        rm -f "$CI_DEB_STATE"
        CI_DEB_STATE=""
        CI_DEB_DONE=1
        CI_DEB_RC=1
        return 1
    fi
    return 0
}

# deb_step <file>: the step. Builds the package and writes its status and the
# package's path to <file>, one per line; exits with that status.
deb_step() {
    local rc=0
    if ! build_ci_deb deb-build; then
        rc=$CI_DEB_RC
        (( rc != 0 )) || rc=1
    fi
    printf '%s\n%s\n' "$rc" "$CI_DEB_PATH" >"$1"
    return "$rc"
}

# Collect the package build, when one was started: read its status and path
# into CI_DEB_*, record deb-build, and open BUILD_GATE when it passed. A step
# that ended without writing its status (killed, say) is red.
deb_collect() {
    [[ -n "$CI_DEB_STATE" ]] || return 0
    local rc=0 status="" path="" lock
    step_collect deb-build || rc=$?
    { read -r status; read -r path; } <"$CI_DEB_STATE" 2>/dev/null
    rm -f "$CI_DEB_STATE"
    CI_DEB_STATE=""
    if [[ "$status" != "$rc" ]]; then
        fail "deb-build exited $rc and wrote status '${status:-none}': it did not finish"
        (( rc != 0 )) || rc=1
    elif (( rc == 0 )) && [[ ! -f "$path" ]]; then
        fail "deb-build passed but named no package file: '$path'"
        rc=1
    fi
    lock=$(sha256sum Cargo.lock 2>/dev/null | cut -d' ' -f1)
    if (( rc == 0 )) && [[ "$lock" != "$CI_DEB_LOCK" ]]; then
        fail "Cargo.lock changed while the package built: a stale lock an unlocked cargo rewrote, which the package's --locked build may not have read"
        rc=1
    fi
    CI_DEB_DONE=1
    CI_DEB_RC=$rc
    CI_DEB_PATH=""
    (( rc == 0 )) && CI_DEB_PATH="$path"
    record "deb-build" "$rc"
    (( rc == 0 )) || return 1
    BUILD_GATE=0
    return 0
}

# The build stage's steps, in order. A red step returns 1 at once; run_build
# then collects what is still running.
build_steps() {
    # Exit 1 is nft refusing the ruleset or a file it includes; exit 2 is a
    # check that could not run (no nft, or neither an unprivileged user
    # namespace nor passwordless sudo to run it as root). Both are red: a check
    # that did not run is not a pass.
    info "check-nft-syntax.sh packaging/common/fips.nft (nftables ruleset syntax check)"
    if bash "$SCRIPT_DIR/check-nft-syntax.sh" packaging/common/fips.nft 2>&1; then
        record "nft-syntax" 0
    else
        record "nft-syntax" 1
        return 1
    fi

    # Before the lints, the first cargo commands that may rewrite Cargo.lock:
    # an unlocked cargo brings a stale one up to date in the checkout, and
    # every --locked build after it then passes on a lock the commit does not
    # hold. cargo tree resolves the whole workspace and compiles nothing.
    # Mirrored in .github/workflows/ci.yml; check-ci-parity.sh holds the two
    # to each other.
    info "cargo tree --workspace --locked (Cargo.lock matches the manifests)"
    if cargo tree --workspace --locked >/dev/null; then
        record "lock-file" 0
    else
        record "lock-file" 1
        return 1
    fi

    # The release build: the .deb, built once here in the pinned container,
    # written to deploy/ and shared by every later stage that needs it
    # (dns-resolver, deb-install, rpm-install, the mutation lane's fence),
    # where GitHub builds it in its deb-package job. It runs in the
    # background beside the lints below, and run_build collects it at the
    # end of the stage (deb_collect), so a red package build is reported
    # then and still stops the stages after this one. A run that uses no
    # package builds none; the integration build is its release-profile
    # build.
    if deb_early; then
        deb_start || return 1
    else
        BUILD_GATE=0
    fi

    # The two workspace lints run beside each other (lib/steps.sh). Two cargo
    # runs in one target directory wait on its lock, so the --all-features
    # pass has a directory of its own, nested in the run's, where the builder
    # keeps it warm: a fresh one would pay a cold check of every dependency,
    # which costs more than the overlap saves.
    local all_dir="${CARGO_TARGET_DIR:-target}/clippy-all-features"
    info "cargo clippy --all-targets --all-features -- -D warnings (target $all_dir)"
    step_start clippy env CARGO_TARGET_DIR="$all_dir" \
        cargo clippy --all-targets --all-features -- -D warnings

    # An optional feature means two source trees, and --all-features lints only
    # one of them. The default build is what ships, so lint it explicitly:
    # without this stage, code that compiles only with `profiling` enabled would
    # pass CI while breaking every release build.
    info "cargo clippy --all-targets -- -D warnings (default features)"
    step_start clippy-default-features cargo clippy --all-targets -- -D warnings
    steps_wait clippy clippy-default-features || return 1

    # The ban in clippy.toml on the nostr items that read the clock or the OS
    # random source, against a fixture that uses each of them: an entry clippy
    # cannot resolve draws only a warning, so the ban could break with clippy
    # still green. Mirrored in .github/workflows/ci.yml; check-ci-parity.sh
    # holds each such step to its counterpart.
    info "testing/nostr-ban/test.sh (the nostr ban in clippy.toml against its fixture)"
    if bash "$SCRIPT_DIR/nostr-ban/test.sh" 2>&1; then
        record "nostr-ban" 0
    else
        record "nostr-ban" 1
        return 1
    fi

    # The no_std core fence. A workspace build unifies dependency features
    # across members, so a feature fips-mesh enables can hide one the core
    # needs and does not ask for. Linting the core alone resolves only its own
    # features. Two passes, because a build that includes the core's tests also
    # gives the library its dev-dependencies' features (secp256k1's rand and
    # std): --lib lints the library with its [dependencies] features alone, and
    # --all-targets type-checks the tests. Mirrored in .github/workflows/ci.yml;
    # check-ci-parity.sh holds each such step to its counterpart.
    info "cargo clippy -p fips-core --lib -- -D warnings"
    if cargo clippy -p fips-core --lib -- -D warnings 2>&1; then
        record "core-fence-lib" 0
    else
        record "core-fence-lib" 1
        return 1
    fi

    # The core's tests and its slow test suites, linted beside each other,
    # the slow suites in a target directory of their own nested in the run's
    # for the reason given above for the workspace lints. The slow suites are
    # linted on every run, though they run only with --slow-tests. Mirrored
    # in .github/workflows/ci.yml.
    local slow_dir="${CARGO_TARGET_DIR:-target}/core-fence-slow"
    info "cargo clippy -p fips-core --all-targets -- -D warnings"
    step_start core-fence cargo clippy -p fips-core --all-targets -- -D warnings
    info "cargo clippy -p fips-core --all-targets --features slow-tests -- -D warnings (target $slow_dir)"
    step_start core-fence-slow env CARGO_TARGET_DIR="$slow_dir" \
        cargo clippy -p fips-core --all-targets --features slow-tests -- -D warnings
    steps_wait core-fence core-fence-slow || return 1

    # The core's API documentation, with rustdoc's warnings denied, so a
    # broken intra-doc link or a malformed doc comment fails the run rather
    # than leaving `cargo doc` to warn. Mirrored in .github/workflows/ci.yml;
    # check-ci-parity.sh holds the two to each other.
    info "RUSTDOCFLAGS='-D warnings' cargo doc -p fips-core --no-deps"
    if RUSTDOCFLAGS='-D warnings' cargo doc -p fips-core --no-deps 2>&1; then
        record "core-doc" 0
    else
        record "core-doc" 1
        return 1
    fi

    # Each workspace member built on its own (testing/check-members.sh). The
    # shared dependencies in the top-level manifest turn their default
    # features off, so a member that needs them must ask; a workspace build
    # hides one that does not, because fips-mesh turns them on for every
    # member. The member list comes from cargo metadata. Mirrored in
    # .github/workflows/ci.yml; check-ci-parity.sh holds the two to each other.
    info "testing/check-members.sh (cargo check -p <member>, each member alone)"
    if bash "$SCRIPT_DIR/check-members.sh" 2>&1; then
        record "member-check" 0
    else
        record "member-check" 1
        return 1
    fi

    # The release profile turns debug assertions off, so code reached only
    # from a debug-assertions or test build is dead there and warns, which
    # the dev-profile lints above cannot see. Every package is a release
    # build of fips-mesh. Mirrored in .github/workflows/ci.yml;
    # check-ci-parity.sh holds the two to each other.
    info "cargo clippy --release -p fips-mesh --lib --bins -- -D warnings"
    if cargo clippy --release -p fips-mesh --lib --bins -- -D warnings 2>&1; then
        record "release-lint" 0
    else
        record "release-lint" 1
        return 1
    fi

    # The no_std core on targets with no standard library. The fence above
    # runs on the host, where std exists, so a dependency that links it
    # passes there; this build fails on it. The script holds the command,
    # the targets and the C toolchain choice, so the GitHub job runs the same
    # thing. Opt-in here (--baremetal or FIPS_CI_BAREMETAL=1), since it needs
    # the two targets, clang and llvm-ar, and nothing is recorded when off; a
    # landing or merge-up on a trunk path runs it explicitly. GitHub CI runs
    # it on every push. check-ci-parity.sh holds the two to each other at
    # tier 2.
    if [[ "$BAREMETAL" == true ]]; then
        info "testing/build-core-baremetal.sh (fips-core for thumbv7em-none-eabihf, riscv32imac-unknown-none-elf)"
        if "$SCRIPT_DIR/build-core-baremetal.sh" 2>&1; then
            record "core-baremetal" 0
        else
            record "core-baremetal" 1
            return 1
        fi
    fi

    # Everything above compiles for this host's target only, so a Unix-only
    # item used without a cfg gate passes here and first fails on GitHub's
    # macOS, Windows or FreeBSD jobs. Run with --cross-check to catch it here.
    if ! run_cross_check; then
        return 1
    fi

    # Tick-body profiler: the feature-on tree must build too. Added alongside
    # the default-feature stages rather than replacing them, and not at tier
    # 1 (BUILD_PROFILING). Mirrored in .github/workflows/ci.yml;
    # check-ci-parity.sh holds the two to each other at tier 2.
    if [[ "$BUILD_PROFILING" == true ]]; then
        info "cargo build --workspace --features profiling"
        if cargo build --workspace --features profiling 2>&1; then
            record "build-profiling" 0
        else
            record "build-profiling" 1
            return 1
        fi
    fi
}

# With --cross-check, compile each target testing/cross-check/check.sh lists,
# recording one result per target. Off by default, since it needs zig, and then
# nothing is recorded. When asked for, a missing zig or a Rust target that
# cannot be installed is a failure: check.sh exits 2 naming what is missing,
# and that is recorded against each target, since none was checked.
# Deliberately local-only: GitHub CI builds and tests on real macOS, Windows
# and FreeBSD runners, and check-ci-parity.sh lists these stages as local-only.
run_cross_check() {
    local check="$SCRIPT_DIR/cross-check/check.sh" targets=() t rc any=0
    if [[ "$CROSS_CHECK" != true ]]; then
        return 0
    fi
    mapfile -t targets < <(bash "$check" --list)
    if [[ ${#targets[@]} -eq 0 ]]; then
        fail "$check --list printed no targets"
        record "cross-check" 1
        return 1
    fi
    for t in "${targets[@]}"; do
        info "cargo check --workspace --all-targets --target $t"
        rc=0
        bash "$check" "$t" || rc=$?
        record "cross-check-$t" "$rc"
        [[ $rc -eq 0 ]] || any=1
    done
    return $any
}

# ── Stage 2: Unit Tests ───────────────────────────────────────────────────

# The open-file soft limit every command in the unit-test stage runs under,
# from testing/unit-fd-limit.sh, which .github/workflows/ci.yml reads too:
# 512, the same on every runner up to 48 test threads, so a leak or a test
# that needs far more descriptors than the rest reds everywhere rather than
# only on the runner whose limit happens to be lowest. fips-mesh's lib suite, the
# heaviest, runs as threads in one process; its settlement explorer holds its
# walks to 16 at once per process (WALKS_AT_ONCE in
# crates/fips/src/node/tests/settle/explore/explore.rs), and the suite's peak was 160
# descriptors at 12 test threads, 252 at 24 and 341 at 48 (2026-11-15).
# testing/README.md has the measurements.
UNIT_FD_LIMIT=$(bash "$SCRIPT_DIR/unit-fd-limit.sh") || UNIT_FD_LIMIT=""

# Run a command in a subshell held to UNIT_FD_LIMIT open files.
with_fd_limit() {
    (
        if [[ -z "$UNIT_FD_LIMIT" ]]; then
            fail "testing/unit-fd-limit.sh gave no open-file limit"
            exit 1
        fi
        if ! ulimit -Sn "$UNIT_FD_LIMIT"; then
            fail "cannot set the open-file soft limit to $UNIT_FD_LIMIT"
            exit 1
        fi
        "$@"
    )
}

run_tests() {
    stage "Stage 2: Unit Tests"

    # fd-peak.py reports the most descriptors each test binary held, so a
    # run that reaches the limit says what filled it.
    local cmd peak="$SCRIPT_DIR/fd-peak.py"
    if command -v cargo-nextest &>/dev/null; then
        cmd=(cargo nextest run --all)
        info "${cmd[*]}"
        if with_fd_limit python3 "$peak" "${cmd[@]}" 2>&1; then
            record "unit-tests" 0
        else
            record "unit-tests" 1
        fi
    else
        cmd=(cargo test --all)
        info "${cmd[*]} (nextest not found, using cargo test)"
        if with_fd_limit python3 "$peak" "${cmd[@]}" 2>&1; then
            record "unit-tests" 0
        else
            record "unit-tests" 1
        fi
    fi

    # The no_std core's tests under the core's own feature resolution, so a
    # test whose result depends on a feature only fips-mesh enables runs
    # at least once without it. Mirrored in .github/workflows/ci.yml, which
    # always runs the slow suites here; locally they need --slow-tests (or
    # FIPS_CI_SLOW_TESTS=1, which the self-hosted CI runner sets); with them they
    # include the rekey explorers.
    local core_test=(cargo test -p fips-core)
    if [[ "$SLOW_TESTS" == true ]]; then
        core_test+=(--features slow-tests)
    fi
    info "${core_test[*]}"
    if with_fd_limit "${core_test[@]}" 2>&1; then
        record "core-fence-tests" 0
    else
        record "core-fence-tests" 1
    fi

    # The known-defect lane: every test the inventory marks known-defect is
    # run and must still fail, so the change that fixes one has to un-ignore
    # it. Also checks the full test path of every ignored test the host
    # compiles. Mirrored in .github/workflows/ci.yml.
    info "testing/known-defect-lane.sh"
    if with_fd_limit bash "$SCRIPT_DIR/known-defect-lane.sh" 2>&1; then
        record "known-defect" 0
    else
        record "known-defect" 1
    fi

    # The mutation lane: each switch in crates/fips-core/src/faults.rs, turned on in a
    # test process of its own, must turn red the tests
    # testing/mutations/manifest.txt names for it, at their assertion of the
    # behaviour it breaks, and every named test must pass with no switch. It
    # also checks that no switch reaches a normal build of fips. Mirrored in
    # .github/workflows/ci.yml. Tier 1 leaves it out: it has found coverage
    # gaps, never a product defect, and tier 2 runs it before a trunk moves.
    # Its lines whose test only fips-mesh's explorers feature compiles
    # are skipped here, and run in a stage of their own with the root
    # explorers (run_lane_explorers), in a build with that feature.
    #
    # Its normal-build fence reads the fips from the .deb the build stage
    # made (deb-build), which is what users install, instead of building a
    # dev fips of its own. The package is unpacked into a private directory,
    # never bind-mounted, and removed after; one that cannot be unpacked reds
    # the stage. A run with no package, or a host without dpkg-deb, leaves the
    # lane to build its own, as GitHub's does.
    #
    # It runs MUTATION_JOBS tests at once, never two that nextest keeps in one
    # serial test group (testing/mutations/README.md); GitHub's job leaves
    # run.sh's default of 1. Both mutation stages run through run_bg, so this
    # script waits in `wait` and a TERM runs its trap at once, which stops the
    # lane and its tests, rather than after the lane has run to its end.
    if [[ "$MUTATIONS" == true ]]; then
        local fence_dir="" fence_bin="" lane_rc=0
        if [[ -n "$CI_DEB_PATH" ]] && command -v dpkg-deb >/dev/null 2>&1; then
            fence_dir=$(mktemp -d "/tmp/ci-mutation-fence.XXXXXX") # mount-tmpdir: dpkg-deb unpacks the package here, never a bind mount
            if dpkg-deb -x "$CI_DEB_PATH" "$fence_dir" && [[ -x "$fence_dir/usr/bin/fips" ]]; then
                fence_bin="$fence_dir/usr/bin/fips"
                info "the mutation lane's fence reads usr/bin/fips from $CI_DEB_PATH"
            else
                fail "could not unpack usr/bin/fips from $CI_DEB_PATH for the mutation lane's fence"
                lane_rc=1
            fi
        else
            info "no package in this run; the mutation lane builds its own fips for its fence"
        fi
        if [[ $lane_rc -eq 0 ]]; then
            info "testing/mutations/run.sh (FIPS_MUTATION_JOBS=$MUTATION_JOBS)"
            FIPS_MUTATION_FENCE_BIN="$fence_bin" FIPS_MUTATION_JOBS="$MUTATION_JOBS" \
                run_bg with_fd_limit bash "$SCRIPT_DIR/mutations/run.sh" 2>&1 \
                || lane_rc=1
        fi
        [[ -n "$fence_dir" ]] && rm -rf "$fence_dir"
        record "mutations" "$lane_rc"
    fi

    # The fips-mesh crate's optional features add code the default-feature run
    # above never compiles: `profiling` a module, a recorder and a writer
    # thread, `test-overrides` the honoured test-only configuration keys and
    # the tests that only a build with it runs. Run the library tests once
    # more with both on so their own tests execute at all. Only
    # fips-mesh has these features: fips-core's lib test binary is the same with
    # or without them, and the run above already ran it. Where that run used
    # nextest, this stage is also the only run of fips-mesh's lib suite as
    # threads in one process, a mode the code relies on, so it keeps the whole
    # root suite. Mirrored in .github/workflows/ci.yml.
    #
    # Being that run, it also records the reach of the node's live map audit:
    # each test thread names its test, so FIPS_AUDIT_REACH's rows say which
    # (test, node) pairs were audited and which a test had written past the
    # map writers. check-audit-reach.py holds them to its floors.
    local reach_rows
    reach_rows=$(mktemp "/tmp/ci-audit-reach.XXXXXX")
    info "cargo test -p fips-mesh --lib --features profiling,test-overrides"
    if FIPS_AUDIT_REACH="$reach_rows" with_fd_limit python3 "$peak" \
        cargo test -p fips-mesh --lib --features profiling,test-overrides 2>&1; then
        record "unit-tests-profiling" 0
    else
        record "unit-tests-profiling" 1
    fi
    info "testing/check-audit-reach.py"
    if python3 "$SCRIPT_DIR/check-audit-reach.py" "$reach_rows" 2>&1; then
        record "audit-reach" 0
    else
        record "audit-reach" 1
    fi
    rm -f "$reach_rows"

    # Debug-only helpers (anything behind #[cfg(debug_assertions)]) vanish in a
    # release build, so a test calling one without the same gate breaks a build
    # nothing here ever performs: every run above compiles the test target in
    # debug. Compile it in release too, under the integration profile, which
    # inherits release unchanged (Cargo.toml) and so shares the integration
    # build's dependencies instead of compiling the release ones again. Of
    # what it builds, run only the leg-slot residue test, which is
    # release-only because only an optimised build leaves the slot in a state
    # worth measuring; the grep fails the stage if that test did not run,
    # since a name filter that matches nothing passes. Mirrored in
    # .github/workflows/ci.yml; check-ci-parity.sh holds each such step to its
    # counterpart.
    local residue_test="peer::handshake::tests::take_leg_leaves_no_session_keys_in_the_slot_it_empties"
    local release_log
    release_log=$(mktemp "/tmp/ci-release-lib-tests.XXXXXX")
    info "cargo test --profile integration --lib -- --exact $residue_test"
    if with_fd_limit cargo test --profile integration --lib -- --exact "$residue_test" 2>&1 | tee "$release_log" \
        && grep -q '^test result: ok\. 1 passed;' "$release_log"; then
        record "release-test-compile" 0
    else
        record "release-test-compile" 1
    fi
    rm -f "$release_log"

    run_musl
    run_explorers
    run_lane_explorers
    run_root_tests
}

# Note a stage that was due but cannot run on this host, with the reason; the
# summary lists it, and check_plan does not count it as missing.
skip_stage() {
    info "SKIP $1: $2"
    SKIPPED+=("$1: $2")
    return 0
}

# The library tests built for musl, as GitHub CI's musl job runs them: the one
# leg on another libc, where getifaddrs implementations differ. Tiers 2 and 3
# only. The test binary links musl statically and runs on this host. A host
# without the Rust target or musl-gcc (the musl-tools package) skips the
# stage with that reason, since installing them is the host's business.
run_musl() {
    local libdir
    [[ "$MUSL" == true ]] || return 0
    libdir=$(rustc --print target-libdir --target "$MUSL_TARGET" 2>/dev/null) || libdir=""
    if [[ -z "$libdir" ]] || ! compgen -G "$libdir/libstd-*.rlib" >/dev/null; then
        skip_stage musl-tests "the $MUSL_TARGET Rust target is not installed (rustup target add $MUSL_TARGET)"
        skip_stage addrless-iface-musl "the $MUSL_TARGET Rust target is not installed"
        return 0
    fi
    if ! command -v musl-gcc >/dev/null 2>&1; then
        skip_stage musl-tests "musl-gcc is not installed (the musl-tools package)"
        skip_stage addrless-iface-musl "musl-gcc is not installed"
        return 0
    fi
    info "cargo test --lib --target $MUSL_TARGET"
    if with_fd_limit cargo test --lib --target "$MUSL_TARGET" 2>&1; then
        record "musl-tests" 0
    else
        record "musl-tests" 1
    fi
    # The address-less interface test against musl's getifaddrs, the reason
    # the musl leg exists, with the fixture GitHub's musl job makes. The
    # static binary runs in the root tests' container, as the glibc one does.
    local bin rc=0
    bin=$(lib_test_exe fips cargo test -p fips-mesh --lib --target "$MUSL_TARGET")
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        fail "could not build or locate the musl fips-mesh library test binary"
        record "addrless-iface-musl" 1
        return 0
    fi
    info "testing/root-tests/addrless-iface.sh $bin in $ROOT_IMAGE"
    root_container "$bin" sh /opt/fips/root-tests/addrless-iface.sh "$bin" 2>&1 || rc=$?
    record "addrless-iface-musl" "$rc"
    return 0
}

# The executable cargo builds for the library target named $1, for the cargo
# test command line that follows (run with --no-run and JSON messages added);
# empty when there is none. Cargo's own output goes to stderr.
lib_test_exe() {
    local target="$1"
    shift
    "$@" --no-run --message-format=json | python3 -c '
import json, sys
exe = ""
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    if msg.get("reason") == "compiler-artifact" and msg.get("executable") \
            and "lib" in msg["target"]["kind"] and msg["target"]["name"] == sys.argv[1]:
        exe = msg["executable"]
print(exe)
' "$target"
    return 0
}

# A package's explorers: run exactly the tests the package's library
# compiles only with the feature $4, returning their status; $1 names the
# run in what it prints, and the caller records it. $2 is the package, $3 its
# library target, $4 the feature and $5 the features of the build it is
# compared with (empty for the default). The names come from the two builds'
# own --list, so no list here follows the gates. An empty difference fails:
# it would mean the feature gates nothing, and a run of no tests passes. So
# does a result line whose passed and ignored counts do not add up to the
# names asked for.
run_explorer_half() {
    local record_name="$1" pkg="$2" target="$3" feature="$4" base="$5"
    local listed
    local base_args=(cargo test -p "$pkg" --lib) exe base_exe names log rc=0
    [[ -n "$base" ]] && base_args+=(--features "$base")
    base_exe=$(lib_test_exe "$target" "${base_args[@]}")
    exe=$(lib_test_exe "$target" cargo test -p "$pkg" --lib --features "$feature")
    if [[ -z "$base_exe" || -z "$exe" ]]; then
        fail "[$record_name] could not build or locate the $pkg library test binaries"
        return 1
    fi
    listed=$("$exe" --list --format terse | sed -n 's/: test$//p' | sort)
    mapfile -t names < <(comm -13 \
        <("$base_exe" --list --format terse | sed -n 's/: test$//p' | sort) \
        <(printf '%s\n' "$listed"))
    if [[ ${#names[@]} -eq 0 ]]; then
        fail "[$record_name] the $feature feature adds no test to $pkg, so there is nothing to run"
        return 1
    fi
    info "[$record_name] cargo test -p $pkg --lib --features $feature -- --exact <the ${#names[@]} tests $feature adds>"
    log=$(mktemp "/tmp/ci-$record_name.XXXXXX")
    with_fd_limit cargo test -p "$pkg" --lib --features "$feature" -- --exact "${names[@]}" 2>&1 \
        | tee "$log"
    rc=${PIPESTATUS[0]}
    if [[ $rc -eq 0 ]] && ! python3 - "${#names[@]}" "$log" <<'PY'
import re, sys
want, path = int(sys.argv[1]), sys.argv[2]
m = None
for line in open(path, errors="replace"):
    m = re.match(r"test result: ok\. (\d+) passed; \d+ failed; (\d+) ignored;", line) or m
sys.exit(0 if m and int(m.group(1)) + int(m.group(2)) == want else 1)
PY
    then
        fail "[$record_name] the run did not report all ${#names[@]} tests it was given"
        rc=1
    fi
    rm -f "$log"
    return "$rc"
}

# With --explorers (and at tiers 2 and 3), the real-node walks:
# fips-mesh's explorers tests against its default build, run in the foreground
# with their output streamed. Off by default, and then nothing is recorded.
# Next builds no real-node explorer (ROOT_EXPLORER), so it never runs here.
run_explorers() {
    local rc=0
    [[ "$EXPLORERS" == root ]] || return 0
    ( run_explorer_half root-explorers fips-mesh fips explorers "" ) || rc=$?
    record root-explorers "$rc"
    return 0
}

# With the root explorers (--explorers, --explorers=root, tier 2 or tier
# 3), the mutation lane's lines whose test only
# fips-mesh's explorers feature compiles, built with that feature, recorded as
# mutations-explorers. The plain lane (mutations) skips those lines and keeps
# the normal-build fence, so the two stages together run every manifest line
# once. The lane fails when no line is an explorer walk, so a renamed module
# cannot turn this stage into a run of nothing. It runs one test at a time,
# run.sh's default: every explorer line is in one serial test group. Next has
# no root half (ROOT_EXPLORER) and its manifest no explorer line, so it never
# runs here.
run_lane_explorers() {
    [[ "$EXPLORERS" == root ]] || return 0
    info "testing/mutations/run.sh (FIPS_MUTATION_EXPLORERS=only)"
    if FIPS_MUTATION_EXPLORERS=only run_bg with_fd_limit bash "$SCRIPT_DIR/mutations/run.sh" 2>&1; then
        record "mutations-explorers" 0
    else
        record "mutations-explorers" 1
    fi
    return 0
}

# With --root-tests or a tier, run the root-only namespace tests through
# testing/root-tests.sh, which holds the filters and counts GitHub's test-root
# job runs too, recorded as root-tests, then the interface-binding tests with
# privilege (testing/root-tests/privileged.sh, privileged-bind), as that job
# does. Under a tier the address-less interface fixture and its test run too
# (testing/root-tests/addrless-iface.sh, addrless-iface), as GitHub's Linux
# unit-test job runs them; they need an interface made as root, which only
# the container gives without sudo. The binary is built and located
# as the runner user. Under a tier the script runs as uid 0 in a container
# (root_container), so the run needs docker but no privilege of its own: the
# self-hosted CI runner runs every pushed branch, and passwordless sudo there would
# make every branch push root on the host. With --root-tests alone it runs
# under sudo -n, as on GitHub, so a run that cannot sudo without a password
# fails with sudo's own message instead of waiting for one. Off by default,
# and then nothing is recorded.
run_root_tests() {
    local bin rc=0
    [[ "$ROOT_TESTS" == true ]] || return 0
    info "cargo test -p fips-mesh --lib --no-run (for testing/root-tests.sh)"
    bin=$(lib_test_exe fips cargo test -p fips-mesh --lib)
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        fail "could not build or locate the fips-mesh library test binary"
        record "root-tests" 1
        return 1
    fi
    if [[ "$ROOT_MODE" == container ]]; then
        info "testing/root-tests.sh $bin in $ROOT_IMAGE"
        root_container "$bin" bash /opt/fips/root-tests.sh "$bin" 2>&1 || rc=$?
        record "root-tests" "$rc"
        rc=0
        info "testing/root-tests/privileged.sh $bin in $ROOT_IMAGE"
        root_container "$bin" sh /opt/fips/root-tests/privileged.sh "$bin" 2>&1 || rc=$?
        record "privileged-bind" "$rc"
        rc=0
        info "testing/root-tests/addrless-iface.sh $bin in $ROOT_IMAGE"
        root_container "$bin" sh /opt/fips/root-tests/addrless-iface.sh "$bin" 2>&1 || rc=$?
        record "addrless-iface" "$rc"
    else
        info "sudo -n bash testing/root-tests.sh $bin"
        sudo -n bash "$SCRIPT_DIR/root-tests.sh" "$bin" 2>&1 || rc=$?
        record "root-tests" "$rc"
        rc=0
        info "sudo -n sh testing/root-tests/privileged.sh $bin"
        sudo -n sh "$SCRIPT_DIR/root-tests/privileged.sh" "$bin" 2>&1 || rc=$?
        record "privileged-bind" "$rc"
    fi
    return 0
}

# Make sure the root tests' image is on this host: the image ROOT_IMAGE names,
# or, when the host lacks it, one built under that name from
# testing/root-tests/Dockerfile, which holds what the tests need besides the
# binary (ip, nft, sysctl). Unlabelled, like the other shared images: the
# teardown keeps it for the next run.
root_image() {
    docker image inspect "$ROOT_IMAGE" >/dev/null 2>&1 && return 0
    info "building $ROOT_IMAGE from testing/root-tests/Dockerfile"
    docker build --quiet "${CI_BUILD_PROXY[@]}" -t "$ROOT_IMAGE" "$SCRIPT_DIR/root-tests" >/dev/null || return 1
    return 0
}

# Run a command as uid 0 in a throwaway container of ROOT_IMAGE with what the
# root tests need, as testing/root-tests.sh's header lists it: NET_ADMIN and
# SYS_ADMIN, /dev/net/tun, AppArmor and the /proc/sys paths unconfined, and no
# network, so nothing the tests do reaches the host's. $1 is the test binary,
# mounted read-only at its own path; testing/root-tests.sh is at
# /opt/fips/root-tests.sh and testing/root-tests/ at /opt/fips/root-tests;
# the rest is the command. Bounded by ROOT_TIMEOUT,
# after which the container is removed; the run labels let the teardown reap
# it if this run is killed first. Returns the command's status, or 2 when the
# image cannot be had.
root_container() {
    local bin="$1" name="fipsci-root-${CI_RUN_ID}" rc=0
    shift
    if ! root_image; then
        fail "the root tests' image $ROOT_IMAGE is not on this host and could not be built"
        return 2
    fi
    timeout --kill-after=30 "$ROOT_TIMEOUT" docker run --rm --name "$name" \
        --label "$CI_LABEL" --label "$CI_LABEL_RUN" \
        --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --device /dev/net/tun \
        --security-opt apparmor=unconfined --security-opt systempaths=unconfined \
        -v "$bin:$bin:ro" -v "$SCRIPT_DIR/root-tests.sh:/opt/fips/root-tests.sh:ro" \
        -v "$SCRIPT_DIR/root-tests:/opt/fips/root-tests:ro" \
        "$ROOT_IMAGE" "$@" || rc=$?
    if [[ $rc -eq 124 || $rc -eq 137 ]]; then
        fail "the root tests' container ran past ${ROOT_TIMEOUT} s and was stopped"
        docker rm -f "$name" >/dev/null 2>&1 || true
    fi
    return "$rc"
}

# ── Stage 3: Integration Tests ─────────────────────────────────────────────

# Copy the integration binaries (run_testbuild) into a testing subdirectory.
# They come from the directory run_testbuild built into: cargo writes under
# $CARGO_TARGET_DIR when it is set, which parallel worktree runs use, and under
# target/ otherwise. No cargo config in the tree sets build.target-dir.
install_binaries() {
    local dest="$1"
    local out="${CARGO_TARGET_DIR:-target}/integration"
    cp "$out/fips" "$dest/fips"
    cp "$out/fipsctl" "$dest/fipsctl"
    [[ -f "$out/fipstop" ]] && cp "$out/fipstop" "$dest/fipstop" || true
    [[ -f "$out/fips-gateway" ]] && cp "$out/fips-gateway" "$dest/fips-gateway" || true
    # Not optional: the native-api harness runs native-echo as one end of its
    # echo check and native-surface as its surface walk, so a missing one must
    # fail the image build rather than fail a check later with the container
    # exiting on a missing entrypoint.
    cp "$out/examples/native-echo" "$dest/native-echo"
    cp "$out/examples/native-surface" "$dest/native-surface"
    chmod +x "$dest/fips" "$dest/fipsctl" "$dest/native-echo" "$dest/native-surface"
    [[ -f "$dest/fipstop" ]] && chmod +x "$dest/fipstop" || true
    [[ -f "$dest/fips-gateway" ]] && chmod +x "$dest/fips-gateway" || true
}

# Run a static topology test (mesh, chain)
run_static() {
    local topology="$1"
    local compose="testing/static/docker-compose.yml"
    local rc=0
    export COMPOSE_PROJECT_NAME="$(ci_project static)"

    info "[$topology] Generating configs"
    bash testing/static/scripts/generate-configs.sh "$topology" || { record "static-$topology" 1; return; }

    info "[$topology] Starting containers"
    docker compose -f "$compose" --profile "$topology" up -d || { record "static-$topology" 1; return; }

    info "[$topology] Running ping test"
    if bash testing/static/scripts/ping-test.sh "$topology"; then
        rc=0
    else
        rc=1
        info "[$topology] Collecting failure logs"
        docker compose -f "$compose" --profile "$topology" logs --no-color 2>&1 | tail -100
    fi

    docker compose -f "$compose" --profile "$topology" down --volumes --remove-orphans 2>/dev/null
    record "static-$topology" $rc
}

# Lines kept from each node's log when a red scenario's results are printed.
CHAOS_DUMP_LINES=300

# Print a red chaos scenario's results into the run log.
#
# A CI worker that runs each job in a worktree it deletes afterwards, under a
# private /tmp, loses the results directory when the run ends, and the log is
# the only record that survives. Without this such a red cannot be traced node
# by node. The runner's own log is not repeated here: it already reached the run
# log as the scenario's output. Each node log is capped, so the total grows with
# node count; the largest CI scenario has ten nodes.
chaos_dump() {
    local name="$1" base="$2" dir f
    dir="$(find "$base" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort | tail -n 1)"
    if [[ -z "$dir" ]]; then
        echo "[chaos/$name] no results directory under $base"
        return 0
    fi
    echo "===== chaos-$name results from $dir ====="
    for f in status.txt assertions.txt; do
        [[ -f "$dir/$f" ]] || continue
        echo "----- $f -----"
        cat "$dir/$f"
    done
    if [[ -f "$dir/tree-snapshot-final.json" ]]; then
        echo "----- final tree: node, root, parent -----"
        python3 -c '
import json, sys
for node, tree in sorted(json.load(open(sys.argv[1])).items()):
    print(node, tree.get("root"), tree.get("parent"))
' "$dir/tree-snapshot-final.json" || true
    fi
    for f in "$dir"/fips-node-*.log; do
        [[ -f "$f" ]] || continue
        echo "----- $(basename "$f"), last $CHAOS_DUMP_LINES lines -----"
        tail -n "$CHAOS_DUMP_LINES" "$f"
    done
    echo "===== end of chaos-$name results ====="
    return 0
}

# Run a chaos scenario
run_chaos() {
    local name="$1"
    shift
    local rc=0
    # Distinct project per scenario (chaos children run in parallel). Scoped to
    # this function so the --only path cannot leak it into a later suite.
    local -x COMPOSE_PROJECT_NAME="$(ci_project "chaos-$name")"

    # Container names and the generated-config directory are GLOBAL and are not
    # scoped by the compose project, so narrow the run-wide suffix to this
    # scenario. Parallel children then cannot claim each other's names or
    # overwrite each other's compose file.
    local suffix
    suffix="$(ci_chaos_suffix "$name")"
    local -x FIPS_CI_NAME_SUFFIX="$suffix"

    # The same scoping for the results, so a red can find the directory this
    # run wrote rather than guess among earlier runs' timestamps.
    local results="$SCRIPT_DIR/chaos/sim-results/ci$suffix"
    local -x FIPS_SIM_OUTPUT="$results"

    load_mark begin "chaos-$name"
    info "[chaos/$name] Running simulation"
    if bash testing/chaos/scripts/chaos.sh "$@" 2>&1; then
        rc=0
    else
        rc=1
        chaos_dump "$name" "$results"
    fi

    load_mark end "chaos-$name"
    record "chaos-$name" $rc

    # record() ends in pass()/fail(), which are echoes, so it returns 0 for any
    # rc — and without this return so does run_chaos. On the parallel path the
    # function's status is the child subshell's status, and that is the only
    # thing the waiting parent can see: the child's own RESULTS entry and its
    # OVERALL=1 die with its process, and its FAIL line goes to a logfile only
    # the unreachable branch reads. So a bare record() left every scenario
    # recorded as a pass whatever the simulation reported. On the --only path
    # record() already wrote the true rc into the parent's own RESULTS, and
    # returning it as well is inert: this script does not set -e.
    return $rc
}

# The chaos agreement break lane (testing/chaos/agreement-break.sh, default
# scenario tcp-mesh, default switch MoveKeepsInboundLink): it builds the break
# image from this run's image and build context, runs the scenario on it with
# the switch and without, and judges the two. Its results go to a directory
# of this run's, and its compose projects carry this run's prefix
# (FIPS_CI_RUN_ID), so teardown reaps them. Exit 2 from the lane (nothing
# established) records as red like a miss: neither is a pass.
run_agreement_break() {
    local rc=0
    local -x FIPS_SIM_OUTPUT
    FIPS_SIM_OUTPUT="$SCRIPT_DIR/chaos/sim-results/ci-agreement-break$CI_RUN_NAME_SUFFIX-$(date +%Y%m%d-%H%M%S)"
    info "[agreement-break] Running the chaos agreement break lane"
    bash "$SCRIPT_DIR/chaos/agreement-break.sh" 2>&1 || rc=$?
    record "agreement-break" "$rc"
    return 0
}

# Claim a free /64 for this run's gateway-lan network (Mechanism B).
#
# gateway-lan cannot float like fips-net: the LAN clients' resolv.conf pins the
# gateway's LAN address as their nameserver, which must be a literal known
# before they start. So instead of a fixed fd02::/64 that two concurrent runs
# both request (the second failing on "Pool overlaps"), claim-and-advance a
# candidate /64 and let docker's create be the atomic arbiter. The claimed
# prefix is threaded — via the exported FIPS_GW_LAN6_PREFIX — into the compose
# ipv6_address pins, the generated resolv.conf, and gateway-test.sh, so every
# LAN address moves with the claim. i=0 renders today's fd02::/64.
#
# Mirrors sidecar/scripts/test-sidecar.sh:alloc_network. Deliberately does NOT
# discard stderr: only an address-pool conflict is worth advancing on; any other
# failure is real and burning through 256 candidates would bury the reason.
claim_gateway_lan6() {
    local net="$1" i err
    for (( i = 0; i < 256; i++ )); do
        if err=$(docker network create --ipv6 \
                --subnet "fd02:0:0:${i}::/64" \
                --label "$CI_LABEL" --label "$CI_LABEL_RUN" \
                "$net" 2>&1); then
            export FIPS_GW_LAN6_PREFIX="fd02:0:0:${i}"
            info "[gateway] Claimed $net on fd02:0:0:${i}::/64"
            return 0
        fi
        case "$err" in
            *"Pool overlaps"*|*"pool overlaps"*) continue ;;
            *) fail "[gateway] docker network create: $err"; return 1 ;;
        esac
    done
    fail "[gateway] no free /64 in fd02:0:0:0-255::/64 after 256 attempts"
    return 1
}

# Run gateway integration test
run_gateway() {
    local compose="testing/static/docker-compose.yml"
    local ext="testing/static/docker-compose.gateway-external-net.yml"
    local rc=0
    export COMPOSE_PROJECT_NAME="$(ci_project static)"
    export FIPS_GW_LAN_NET="fips-gateway-lan${FIPS_CI_NAME_SUFFIX:-}"

    # Claim the LAN /64 first: generate-configs writes resolv.conf from the
    # claimed prefix, and inject-config renders the port-forward targets from
    # it, so both must see FIPS_GW_LAN6_PREFIX before they run.
    info "[gateway] Claiming LAN network"
    if ! claim_gateway_lan6 "$FIPS_GW_LAN_NET"; then
        record "gateway" 1
        return
    fi

    info "[gateway] Generating configs"
    if bash testing/static/scripts/generate-configs.sh gateway gateway-test \
        && bash testing/static/scripts/gateway-test.sh inject-config \
        && { info "[gateway] Starting containers"; \
             docker compose -f "$compose" -f "$ext" --profile gateway up -d; }; then
        # Phase 1's mesh evidence and the containers' whole logs land here.
        # Kept on a failure, since compose down below discards the logs.
        local evidence
        evidence=$(mktemp -d "/tmp/ci-gateway-evidence${FIPS_CI_NAME_SUFFIX:-}.XXXXXX") # mount-tmpdir: gateway-test.sh writes logs into it, never a bind mount
        info "[gateway] Running gateway test"
        if FIPS_GW_EVIDENCE_DIR="$evidence" bash testing/static/scripts/gateway-test.sh; then
            rc=0
            rm -rf "$evidence"
        else
            rc=1
            info "[gateway] Collecting failure logs"
            FIPS_GW_EVIDENCE_DIR="$evidence" bash testing/static/scripts/gateway-test.sh collect-logs 2>&1
            info "[gateway] Evidence kept in $evidence"
        fi
    else
        rc=1
    fi

    # compose down does not remove an external network, so drop it explicitly.
    docker compose -f "$compose" -f "$ext" --profile gateway down --volumes --remove-orphans 2>/dev/null
    docker network rm "$FIPS_GW_LAN_NET" >/dev/null 2>&1 || true
    record "gateway" "$rc"
}

# Run the dynamic interface binding integration test.
#
# Creates a veth pair from the host namespace after the daemons are up, so it
# needs the same privileged ip(8) helper the chaos harness uses. Scoped by
# COMPOSE_PROJECT_NAME like every other suite; the veth names carry the run
# suffix themselves (see testing/iface-binding/test.sh).
run_iface_binding() {
    export COMPOSE_PROJECT_NAME="$(ci_project iface_binding)"
    info "[iface-binding] Running integration test"
    if bash testing/iface-binding/test.sh --skip-build 2>&1; then
        record "iface-binding" 0
    else
        record "iface-binding" 1
    fi
}

# Run firewall baseline integration test
run_firewall() {
    export COMPOSE_PROJECT_NAME="$(ci_project firewall)"
    info "[firewall] Running integration test"
    if bash testing/firewall/test.sh --skip-build 2>&1; then
        record "firewall" 0
    else
        record "firewall" 1
    fi
}

# ── NAT lab: per-run network claim ─────────────────────────────────────────
#
# The lab's two bridges used to pin one fixed /24 each (wan and shared-lan),
# so two concurrent runs asked the daemon for the same address space and the
# second died with `Pool overlaps`. Claim a free /24 for each instead and let
# docker's own create be the atomic arbiter, exactly as claim_gateway_lan6 and
# sidecar's alloc_network do. The run-id-derived offset this task considered
# earlier stays rejected: it makes a collision unlikely rather than
# impossible, and a collision is the failure being removed.
#
# 10.41.0.0/16 is unclaimed in-tree, sits below the 10.128.0.0/9
# default-address-pool a CI host may configure, and is also outside docker's
# stock 172.17-31 / 192.168 default, so the choice holds either way.
#
# The wan network stands in for the public internet, so it is claimed from
# 198.18.0.0/15 (the RFC 2544 benchmarking range) instead: the daemon treats
# an RFC 1918 address reported by STUN as a private one and punches it only
# when one of its own interface prefixes also holds it, which a node behind
# the lab's NAT never has. A reflexive address in 198.18.0.0/15 is public to
# that check, as an internet address is. The shared-lan network stays in
# 10.41.0.0/16, because the lan scenario needs a private shared LAN.
#
# The claim lives here rather than in the suite scripts because
# .github/workflows/ci.yml invokes nat-test.sh and stun-faults-test.sh
# directly and testing/mesh-lab/run-loop.sh invokes
# `nat-test.sh lan`; none of those want a claim, and all tear down with the
# base compose file only.
#
# One claim per SUITE invocation, not per run — matching run_gateway. Both
# labels are stamped so ci-cleanup.sh's label sweep can recover the networks
# when a run is SIGKILLed, which no inline removal can cover.
CI_NAT_NET_BASE="10.41"
CI_NAT_WAN_NET_BASE="198.18"
# 10.42.0.0/16 for the medium-change lab, on the same reasoning as 10.41 above
# and adjacent to it so the two stay legible as a pair. Its three bridges are
# claimed per suite invocation exactly as the nat pair are; before that they
# were three fixed /24s under 172.31.6x, which two concurrent runs both
# requested and the second lost with `Pool overlaps`.
CI_MC_NET_BASE="10.42"
CI_V4_NET_CANDIDATES=256
CI_NAT_CLAIMED_PREFIX=""
CI_CLAIMED_V4_PREFIX=""

# Claim one free /24 for `net` by walking candidates under `base` and letting
# docker's own create be the atomic arbiter. Sets CI_CLAIMED_V4_PREFIX.
#
# Deliberately does NOT discard stderr: only an address-pool conflict is worth
# advancing on. Any other failure is real, and burning through 256 candidates
# would bury the reason.
#
# `tag` is the suite word for the log lines only. Both labels are stamped so
# ci-cleanup.sh's label sweep can recover the network when a run is SIGKILLed,
# which no inline removal can cover.
ci_claim_v4_net() {
    local net="$1" base="$2" tag="$3" i err
    CI_CLAIMED_V4_PREFIX=""
    for (( i = 0; i < CI_V4_NET_CANDIDATES; i++ )); do
        if err=$(docker network create \
                --subnet "${base}.${i}.0/24" \
                --label "$CI_LABEL" --label "$CI_LABEL_RUN" \
                "$net" 2>&1); then
            CI_CLAIMED_V4_PREFIX="${base}.${i}"
            info "[$tag] Claimed $net on ${CI_CLAIMED_V4_PREFIX}.0/24"
            return 0
        fi
        case "$err" in
            *"Pool overlaps"*|*"pool overlaps"*) continue ;;
            *) fail "[$tag] docker network create: $err"; return 1 ;;
        esac
    done
    fail "[$tag] no free /24 in ${base}.0.0/16 after ${CI_V4_NET_CANDIDATES} attempts"
    return 1
}

ci_claim_nat_net() {
    ci_claim_v4_net "$1" "$2" nat || return 1
    CI_NAT_CLAIMED_PREFIX="$CI_CLAIMED_V4_PREFIX"
}

# Claim both lab networks and export the prefixes every lab address derives
# from. A partial claim is rolled back here, because nothing downstream will
# run to release it.
ci_claim_nat_networks() {
    unset NAT_WAN_PREFIX NAT_LAN_PREFIX
    export FIPS_NAT_WAN_NET="fips-nat-wan${FIPS_CI_NAME_SUFFIX:-}"
    export FIPS_NAT_LAN_NET="fips-nat-shared-lan${FIPS_CI_NAME_SUFFIX:-}"

    ci_claim_nat_net "$FIPS_NAT_WAN_NET" "$CI_NAT_WAN_NET_BASE" || return 1
    local wan="$CI_NAT_CLAIMED_PREFIX"
    if ! ci_claim_nat_net "$FIPS_NAT_LAN_NET" "$CI_NAT_NET_BASE"; then
        docker network rm "$FIPS_NAT_WAN_NET" >/dev/null 2>&1 || true
        return 1
    fi

    export NAT_WAN_PREFIX="$wan"
    export NAT_LAN_PREFIX="$CI_NAT_CLAIMED_PREFIX"
}

# Release both claimed networks. A complete claim left behind would not merely
# leak: the next nat-family suite in this run would hit `network with name ...
# already exists`, which is not a pool overlap, so the allocator correctly
# refuses to advance and fails. One suite failure would cascade into four.
#
# Both halves of run_gateway's shape are needed, and the second alone is a trap.
# `docker network rm` refuses a network that still has endpoints attached, and
# the nat suites deliberately leave their containers UP on a failure path so the
# diagnostics they just dumped can be inspected — which is precisely the path
# this release exists for. Without the `down` the removal silently no-ops
# exactly when it matters and reports success. Nothing is lost by tearing down
# here: the diagnostics are already in the run log, and ci_teardown reaps the
# containers at the end of the run regardless.
ci_release_nat_networks() {
    docker compose \
        -f testing/nat/docker-compose.yml \
        -f testing/nat/docker-compose.external-net.yml \
        --profile cone --profile symmetric --profile lan \
        --profile stun-faults \
        --profile nostr-open-discovery --profile nostr-seed \
        down --volumes --remove-orphans >/dev/null 2>&1 || true
    [[ -n "${FIPS_NAT_WAN_NET:-}" ]] && \
        { docker network rm "$FIPS_NAT_WAN_NET" >/dev/null 2>&1 || true; }
    [[ -n "${FIPS_NAT_LAN_NET:-}" ]] && \
        { docker network rm "$FIPS_NAT_LAN_NET" >/dev/null 2>&1 || true; }
    return 0
}

# Claim all three medium-change lab networks and export both the names the
# overlay attaches to and the prefixes every lab address derives from. A
# partial claim is rolled back here, because nothing downstream will run to
# release it.
#
# Three, not two: the lab's whole design rests on node-b being off-link, so the
# route to it follows node-a's default route. A mix of claimed and compose-made
# bridges would still come up, with the wrong topology and no error.
ci_claim_mc_networks() {
    unset MC_PRIMARY_PREFIX MC_SECONDARY_PREFIX MC_FAR_PREFIX
    export FIPS_MC_PRIMARY_NET="fips-mc-primary${FIPS_CI_NAME_SUFFIX:-}"
    export FIPS_MC_SECONDARY_NET="fips-mc-secondary${FIPS_CI_NAME_SUFFIX:-}"
    export FIPS_MC_FAR_NET="fips-mc-far${FIPS_CI_NAME_SUFFIX:-}"

    ci_claim_v4_net "$FIPS_MC_PRIMARY_NET" "$CI_MC_NET_BASE" medium-change || return 1
    local primary="$CI_CLAIMED_V4_PREFIX"

    if ! ci_claim_v4_net "$FIPS_MC_SECONDARY_NET" "$CI_MC_NET_BASE" medium-change; then
        docker network rm "$FIPS_MC_PRIMARY_NET" >/dev/null 2>&1 || true
        return 1
    fi
    local secondary="$CI_CLAIMED_V4_PREFIX"

    if ! ci_claim_v4_net "$FIPS_MC_FAR_NET" "$CI_MC_NET_BASE" medium-change; then
        docker network rm "$FIPS_MC_SECONDARY_NET" >/dev/null 2>&1 || true
        docker network rm "$FIPS_MC_PRIMARY_NET" >/dev/null 2>&1 || true
        return 1
    fi

    export MC_PRIMARY_PREFIX="$primary"
    export MC_SECONDARY_PREFIX="$secondary"
    export MC_FAR_PREFIX="$CI_CLAIMED_V4_PREFIX"
}

# Release all three claimed networks. Left behind they would not merely leak:
# the next medium-change invocation in this run would hit `network with name
# ... already exists`, which is not a pool overlap, so the allocator correctly
# refuses to advance and fails.
#
# The `down` before the removals is load-bearing, not tidiness. `docker network
# rm` silently no-ops on a network that still has endpoints attached and
# reports success, and the suite leaves its containers up on some paths. Without
# the `down` the removal fails to remove exactly when it matters. The overlay is
# included so the `down` addresses the same project the `up` created.
ci_release_mc_networks() {
    docker compose \
        -f testing/medium-change/docker-compose.yml \
        -f testing/medium-change/docker-compose.external-net.yml \
        down --volumes --remove-orphans >/dev/null 2>&1 || true
    local net
    for net in "${FIPS_MC_PRIMARY_NET:-}" "${FIPS_MC_SECONDARY_NET:-}" \
               "${FIPS_MC_FAR_NET:-}"; do
        [[ -n "$net" ]] && { docker network rm "$net" >/dev/null 2>&1 || true; }
    done
    return 0
}

# The overlay pointing compose at the claimed networks. APPENDED to any
# caller-supplied chain rather than replacing it: mesh-lab/run-loop.sh sets
# FIPS_NAT_EXTRA_COMPOSE for its trace overlay, and overwriting would silently
# drop that.
ci_nat_extra_compose() {
    printf '%s' \
        "${FIPS_NAT_EXTRA_COMPOSE:+${FIPS_NAT_EXTRA_COMPOSE}:}testing/nat/docker-compose.external-net.yml"
}

# Run a NAT scenario (cone, symmetric, lan)
run_nat() {
    local scenario="$1"
    local rc=0
    export COMPOSE_PROJECT_NAME="$(ci_project nat)"

    # Early return only BEFORE the claim succeeds, so nothing can leak. Every
    # path after it falls through to the single release below — run_gateway's
    # shape. Not a trap: bash traps are not function-scoped, so a `trap ... EXIT`
    # here would replace the script-level on_exit handler for the rest of the
    # run and disable ci_teardown entirely.
    info "[nat-$scenario] Claiming lab networks"
    if ! ci_claim_nat_networks; then
        record "nat-$scenario" 1
        return
    fi

    local _extra
    _extra="$(ci_nat_extra_compose)"
    local -x FIPS_NAT_EXTRA_COMPOSE="$_extra"

    info "[nat-$scenario] Running NAT lab"
    bash testing/nat/scripts/nat-test.sh "$scenario" 2>&1 || rc=1

    ci_release_nat_networks
    record "nat-$scenario" $rc
}

# Run the Nostr open-discovery startup scenario (opt-in, --only).
# The relay is seeded with adverts from fresh keys, then one FIPS daemon with
# `policy: open` and no configured peers starts and must cache every one of
# them from the relay's replay within a bounded window.
run_nostr_open_discovery() {
    local rc=0
    export COMPOSE_PROJECT_NAME="$(ci_project nat)"

    info "[nostr-open-discovery] Claiming lab networks"
    if ! ci_claim_nat_networks; then
        record "nostr-open-discovery" 1
        return
    fi

    local _extra
    _extra="$(ci_nat_extra_compose)"
    local -x FIPS_NAT_EXTRA_COMPOSE="$_extra"

    info "[nostr-open-discovery] Running Nostr open-discovery startup scenario"
    bash testing/nat/scripts/nostr-open-discovery-test.sh 2>&1 || rc=1

    ci_release_nat_networks
    record "nostr-open-discovery" "$rc"
}

# Run the STUN fault-injection integration test.
# One FIPS daemon + a netns-sharing shim that injects tc/iptables faults
# against UDP egress to the STUN service. Three phases: drop, delay,
# kill. Asserts the daemon detects each fault, recovers from delay, and
# never panics.
run_stun_faults() {
    local rc=0
    export COMPOSE_PROJECT_NAME="$(ci_project nat)"

    info "[stun-faults] Claiming lab networks"
    if ! ci_claim_nat_networks; then
        record "stun-faults" 1
        return
    fi

    local _extra
    _extra="$(ci_nat_extra_compose)"
    local -x FIPS_NAT_EXTRA_COMPOSE="$_extra"

    info "[stun-faults] Running STUN fault-injection test"
    bash testing/nat/scripts/stun-faults-test.sh 2>&1 || rc=1

    ci_release_nat_networks
    record "stun-faults" "$rc"
}

# Run the native datagram API harness.
#
# Reads FIPS_TEST_IMAGE, so it exercises this run's binaries rather than a
# separately built one. Its two-node check creates and removes its own docker
# network, so nothing here has to.
run_native_api() {
    info "[native-api] Running native datagram API test"
    if FIPS_TEST_IMAGE="$CI_IMAGE_TEST" bash testing/native-api/test.sh 2>&1; then
        record "native-api" 0
    else
        record "native-api" 1
    fi
}

# Run the transport-medium change suite.
#
# Owns its own compose project and its own three bridges, so it neither
# shares container names with the NAT lab nor has to run after it.
run_medium_change() {
    # Its own project, like every other suite. Without this the lab inherited
    # whichever COMPOSE_PROJECT_NAME the previous suite exported, so its
    # containers and networks were filed under that suite's project — visible
    # in a failure as `fipsci_<runid>_nat_mc-far`, a medium-change network
    # under the nat project.
    local -x COMPOSE_PROJECT_NAME="$(ci_project medium-change)"

    # Claim before generate-configs: the suite renders every address in the
    # compose file, the node configs and its own assertions from these
    # prefixes, so all of them must see the claimed values.
    info "[medium-change] Claiming lab networks"
    if ! ci_claim_mc_networks; then
        record "medium-change" 1
        return
    fi

    info "[medium-change] Running transport-medium change test"
    if MC_EXTRA_COMPOSE="testing/medium-change/docker-compose.external-net.yml" \
       FIPS_TEST_IMAGE="$CI_IMAGE_TEST" \
       bash testing/medium-change/scripts/test.sh 2>&1; then
        record "medium-change" 0
    else
        record "medium-change" 1
    fi
    ci_release_mc_networks
}

# Run the mDNS LAN discovery harness: two nodes on a user-defined bridge that
# must find and peer with each other by mDNS alone. Reads FIPS_TEST_IMAGE, and
# creates and removes its own network.
run_mdns() {
    info "[mdns] Running mDNS LAN discovery test"
    if FIPS_TEST_IMAGE="$CI_IMAGE_TEST" bash testing/mdns/test.sh 2>&1; then
        record "mdns" 0
    else
        record "mdns" 1
    fi
}

# Run dns-resolver harness (multi-distro + e2e scenarios)
#
# Its e2e scenarios run the fips binaries from the package build_ci_deb
# produces, the same package deb-install installs, as the GitHub job does.
run_dns_resolver() {
    if ! build_ci_deb dns-resolver; then
        record "dns-resolver" "$CI_DEB_RC"
        return
    fi
    info "[dns-resolver] Running multi-distro test against $CI_DEB_PATH (slow — builds per-distro images)"
    if bash testing/dns-resolver/test.sh --deb "$CI_DEB_PATH" 2>&1; then
        record "dns-resolver" 0
    else
        record "dns-resolver" 1
    fi
}

# Run deb-install harness (multi-distro real-package install)
#
# Bounded because this worker is what gates artifact publication: a suite that
# hangs stops every branch publishing, which is worse than a red. The harness
# bounds its own service starts now, so this is the backstop for anything else
# that wedges -- a docker daemon that stops answering, a container that never
# boots. 40 minutes is well above the observed cold-cache cost of a full
# five-distro run and is not a performance budget.
#
# It bounds the container build and the five installs separately rather than
# both together: the budget was sized for the installs, and a cold build that
# ate into it would shrink theirs. Neither phase is left unbounded, which is
# the property this exists for.
DEB_INSTALL_TIMEOUT=${DEB_INSTALL_TIMEOUT:-2400}

# Build the package once per process through the shared container script, for
# every suite that consumes it: deb-install installs it, dns-resolver runs
# its binaries, rpm-install repackages them and the mutation lane's fence
# reads its fips. At tier 2 the first caller is the build stage (deb-build).
# It goes to deploy/ in this checkout, and deploy/ci-deb.txt names it with
# its sha256, so a builder publishing it need not glob a directory that may
# hold an older package too. The GitHub workflow builds it once in its own job and hands the
# artifact to both, so doing the same here keeps the two systems the same work.
# The first caller builds; later callers get the stored result, a failure
# included, so a failed build is not retried and reported twice as two builds.
# Sets CI_DEB_PATH on success and CI_DEB_RC (the value to record) on failure.
CI_DEB_DONE=0
CI_DEB_PATH=""
CI_DEB_RC=0

# Whether the package $2 is a build of commit $1: a -dev version whose git
# hash is a prefix of the commit, with no .dirty. A release version carries no
# hash, so a release tree's package is never kept or reused.
deb_of_commit() {
    local key="$1" deb="$2" ver hash
    ver=$(dpkg-deb -f "$deb" Version 2>/dev/null) || return 1
    [[ "$ver" == *.dirty* ]] && return 1
    [[ "$ver" =~ \+git[0-9]{8}\.([0-9a-f]+)- ]] || return 1
    hash="${BASH_REMATCH[1]}"
    [[ ${#hash} -ge 7 && "$key" == "$hash"* ]]
}

# Reuse commit $1's kept package (FIPS_CI_ARTIFACT_DIR): copy it to deploy/
# and set CI_DEB_PATH. Non-zero when there is none, or it is not a build of
# the commit.
reuse_deb() {
    local key="$1" kept=()
    command -v dpkg-deb >/dev/null 2>&1 || return 1
    shopt -s nullglob
    kept=("$FIPS_CI_ARTIFACT_DIR/$key/deb/"fips_*.deb)
    shopt -u nullglob
    [[ ${#kept[@]} -eq 1 ]] || return 1
    if ! deb_of_commit "$key" "${kept[0]}"; then
        info "the package kept for $key is not a clean build of it; building"
        return 1
    fi
    mkdir -p "$PROJECT_ROOT/deploy" && cp "${kept[0]}" "$PROJECT_ROOT/deploy/" || return 1
    CI_DEB_PATH="$PROJECT_ROOT/deploy/$(basename "${kept[0]}")"
    info "reused the package kept for $key: $CI_DEB_PATH"
    return 0
}

# Keep the package $2 for commit $1, only if it is a clean build of it and the
# commit has none kept yet.
keep_deb() {
    local key="$1" deb="$2" dir="$FIPS_CI_ARTIFACT_DIR/$1" tmp
    command -v dpkg-deb >/dev/null 2>&1 || return 0
    deb_of_commit "$key" "$deb" || { info "not keeping $deb: it is not a clean build of $key"; return 0; }
    [[ -e "$dir/deb" ]] && return 0
    mkdir -p "$dir" || return 0
    tmp=$(mktemp -d "$dir/.deb.XXXXXX") || return 0 # mount-tmpdir: staging for an atomic rename, never mounted
    if cp "$deb" "$tmp/" && mv -T "$tmp" "$dir/deb" 2>/dev/null; then
        info "kept $deb for commit $key in $dir/deb"
    else
        rm -rf "$tmp"
    fi
    return 0
}

build_ci_deb() {
    local suite="$1"
    if [[ $CI_DEB_DONE -eq 1 ]]; then
        if [[ $CI_DEB_RC -ne 0 ]]; then
            echo "  ERROR: the package build this suite shares failed earlier in the run (exit $CI_DEB_RC)." >&2
            return 1
        fi
        info "[$suite] Reusing the package built earlier in this run: $CI_DEB_PATH"
        return 0
    fi
    CI_DEB_DONE=1
    local build_log deb rc=0 key
    key=$(commit_key)
    if [[ -n "$key" ]] && reuse_deb "$key"; then
        write_ci_deb
        return 0
    fi
    info "[$suite] Building the package in the pinned container"
    build_log=$(mktemp "/tmp/ci-deb-install-build.XXXXXX")
    # stdout carries the package path on its last line, so it is captured;
    # stderr stays on the console so build progress is still visible live.
    timeout "$DEB_INSTALL_TIMEOUT" \
        bash packaging/debian/build-deb-container.sh --output-dir "$PROJECT_ROOT/deploy" \
        | tee "$build_log" || rc=$?
    if [[ $rc -ne 0 ]]; then
        if [[ $rc -eq 124 ]]; then
            echo "  ERROR: the container build exceeded ${DEB_INSTALL_TIMEOUT}s and was killed;" >&2
            echo "         no package was produced, so this is not an assertion failure." >&2
        else
            echo "  ERROR: the container build failed (exit $rc); no package for $suite." >&2
        fi
        rm -f "$build_log"
        CI_DEB_RC=$rc
        return 1
    fi
    deb=$(tail -n 1 "$build_log")
    rm -f "$build_log"
    if [[ -z "$deb" || ! -f "$deb" ]]; then
        echo "  ERROR: the container build reported success but its last line of stdout" >&2
        echo "         was not a package path: '${deb}'" >&2
        CI_DEB_RC=1
        return 1
    fi
    CI_DEB_PATH="$deb"
    write_ci_deb
    [[ -n "$key" ]] && keep_deb "$key" "$deb"
    return 0
}

# deploy/ci-deb.txt: the run's package, as its sha256 and path.
write_ci_deb() {
    printf '%s %s\n' "$(sha256sum "$CI_DEB_PATH" | cut -d' ' -f1)" "$CI_DEB_PATH" \
        >"$PROJECT_ROOT/deploy/ci-deb.txt"
    return 0
}

run_deb_install() {
    # Install the one package build_ci_deb built into every distro. The harness
    # would build its own package if handed none, and that fallback goes through
    # the same script -- but the GitHub job builds explicitly and passes
    # `--deb`, so doing it explicitly here too makes the two systems read as the
    # same work rather than leaving a reader to discover that a fallback happens
    # to match. The build is shared with dns-resolver.
    if ! build_ci_deb deb-install; then
        record "deb-install" "$CI_DEB_RC"
        return
    fi
    local deb="$CI_DEB_PATH" rc=0
    info "[deb-install] Running multi-distro install test against $deb"
    timeout "$DEB_INSTALL_TIMEOUT" bash testing/deb-install/test.sh --deb "$deb" 2>&1 || rc=$?
    if [[ $rc -eq 124 ]]; then
        # Say so explicitly. A bare red here reads as a failed assertion, and
        # the difference matters: a timeout means no assertion was reached.
        echo "  ERROR: deb-install exceeded ${DEB_INSTALL_TIMEOUT}s and was killed;" >&2
        echo "         no verdict was reached, so this is not an assertion failure." >&2
    fi
    record "deb-install" "$rc"
}

# Run rpm-install harness (RPM-family install, upgrade and erase)
#
# Packages the binaries from the same .deb build_ci_deb builds for deb-install
# and dns-resolver, with build-rpm-container.sh --no-build -- the path only the
# release workflow takes, and the one a defect once shipped on because nothing
# else reached it. Bounded for the same reason deb-install is.
#
# The suite reaches no mirror: its only network use is pulling five pinned
# images (FIPS_BUILD_IMAGE, the packaging tools image and the el9, el9-bare
# and fedora44 runtime images), each attempt bounded by pull_pinned at
# FIPS_PULL_TIMEOUT (180 s), so one pull stalled on every attempt ends within
# 3 x (180 + 10) + 30 = 600 s and fails inside the harness, naming the image.
# The suite fetches each image once, before its first scenario, and stops at
# the first that fails, so a stall costs that bound once however many
# scenarios share the image.
# RPM_INSTALL_TIMEOUT sits above a healthy run (about 100 s for all four
# scenarios on a Linux host with the images present, 2026-12-03) plus that 600 s,
# with room for the pulls themselves and a loaded host, so a stalled pull is
# reported by the harness rather than killed here with no verdict.
RPM_INSTALL_TIMEOUT=${RPM_INSTALL_TIMEOUT:-1200}
run_rpm_install() {
    if ! build_ci_deb rpm-install; then
        record "rpm-install" "$CI_DEB_RC"
        return
    fi
    local deb="$CI_DEB_PATH" rc=0
    info "[rpm-install] Running RPM install test over the binaries in $deb"
    timeout "$RPM_INSTALL_TIMEOUT" bash testing/rpm-install/test.sh --deb "$deb" 2>&1 || rc=$?
    if [[ $rc -eq 124 ]]; then
        echo "  ERROR: rpm-install exceeded ${RPM_INSTALL_TIMEOUT}s and was killed;" >&2
        echo "         no verdict was reached, so this is not an assertion failure." >&2
    fi
    record "rpm-install" "$rc"
}

# Run Tor SOCKS5 outbound test (live Tor network)
run_tor_socks5() {
    export COMPOSE_PROJECT_NAME="$(ci_project tor-socks5)"
    info "[tor-socks5] Running Tor SOCKS5 outbound test (live Tor)"
    if bash testing/tor/socks5-outbound/scripts/tor-test.sh 2>&1; then
        record "tor-socks5" 0
    else
        record "tor-socks5" 1
    fi
}

# Run Tor directory-mode test (live Tor network)
run_tor_directory() {
    export COMPOSE_PROJECT_NAME="$(ci_project tor-directory)"
    info "[tor-directory] Running Tor directory-mode test (live Tor)"
    if bash testing/tor/directory-mode/scripts/directory-test.sh 2>&1; then
        record "tor-directory" 0
    else
        record "tor-directory" 1
    fi
}

# Run chaos scenarios in parallel, at most PARALLEL_JOBS at once, and record
# each. Each argument is one entry in CHAOS_SUITES' form: "display-name
# scenario [--flag value ...]".
run_chaos_set() {
    info "Running $# chaos scenarios (max $PARALLEL_JOBS parallel)"
    local pids=() entry
    local suite_names=()
    local inflight=()

    for entry in "$@"; do
        # Parse: "display-name scenario [flags...]"
        read -ra parts <<< "$entry"
        local name="${parts[0]}"
        local args=("${parts[@]:1}")

        # No --subnet: the sim claims a free /24 itself (sim/netclaim.py).
        # This used to pass 10.30.${chaos_idx}.0/24, which uniquified the
        # children of ONE run against each other and was byte-identical
        # between runs -- so two concurrent ci-local runs both walked
        # 10.30.0 through 10.30.12 and collided on every one. A claim makes
        # the daemon the arbiter, so an overlap is impossible rather than
        # merely unlikely. The range still sits in 10.30.0.0/16, clear of
        # docker's default pool (172.17-31 / 192.168) and of the
        # fixed-subnet suites in 172.x.

        # Throttle: wait for a slot. Only this set's own children are
        # waited on: a bare `wait -n` reaps any child of the shell, so a lane
        # ending beside the set would free a slot and run one scenario too
        # many (lanes.sh).
        while [[ ${#inflight[@]} -ge $PARALLEL_JOBS ]]; do
            lanes_wait_any inflight
        done

        # Run in background, capture output to temp file
        local logfile
        logfile=$(mktemp "/tmp/ci-chaos-${name}.XXXXXX")
        (
            run_chaos "$name" "${args[@]}" >"$logfile" 2>&1
        ) &
        pids+=($!)
        inflight+=("$!")
        suite_names+=("$name:$logfile")
    done

    # Wait for all and collect results
    for i in "${!pids[@]}"; do
        local pid="${pids[$i]}"
        local entry="${suite_names[$i]}"
        local scenario="${entry%%:*}"
        local logfile="${entry#*:}"

        if wait "$pid" 2>/dev/null; then
            record "chaos-$scenario" 0
        else
            record "chaos-$scenario" 1
            # The whole log, not its tail: the child printed the results
            # directory into it, and this is the only place that reaches
            # the run log. The sed keeps the last frame of each line the
            # progress display redraws with carriage returns.
            echo "--- chaos-$scenario output ---"
            sed 's/.*\r//' "$logfile" 2>/dev/null || true
            echo "---"
        fi
        rm -f "$logfile"
    done
    # The next sequential suite's window starts here, not at the last
    # suite before the chaos block. Inside a lane the barrier carries the
    # lane's tag, so it does not cut another lane's windows.
    load_mark barrier
    return 0
}

# ── A commit's kept artifacts (FIPS_CI_ARTIFACT_DIR) ──────────────────────
#
# With FIPS_CI_ARTIFACT_DIR=<dir>, which the self-hosted CI runner sets, a run of a
# clean tree keeps what its integration stage built under its commit, and a
# later run of the same commit (a re-run, a red retry, --rerun, or a nightly
# chaos part after the commit's tier 2) reuses it instead of building it
# again:
#   - the two test images, tagged fips-test:commit-<sha> and
#     fips-test-app:commit-<sha> and labelled with the commit;
#   - the integration binaries, in <dir>/<sha>/bin, which the build context
#     needs beside the images (the chaos runner reads its fips from there);
#   - the .deb, in <dir>/<sha>/deb.
# Each is created only when absent and never replaced, and only from a build
# of exactly that commit with no uncommitted change; a reuse checks it again
# (the label, the image's fips against the kept one, the package's version
# against the commit) and builds instead on any mismatch. The suites still
# start this run's own per-run images, built FROM the commit tags with this
# run's label, so neither a prune of a commit tag nor the teardown of the run
# that kept it can remove an image from under a running suite. The teardown
# never removes a commit tag (ci-cleanup.sh); the builder's prune owns them
# and <dir>. Unset, nothing is kept or reused.
CI_COMMIT_LABEL_KEY="com.corganlabs.fips-ci.commit"
CI_INTEGRATION_BINS=(fips fipsctl fipstop fips-gateway native-echo native-surface)

# The commit whose artifacts this run keeps and reuses, on stdout: HEAD's full
# sha when FIPS_CI_ARTIFACT_DIR is set and the tree is clean, else nothing,
# with the reason on stderr.
commit_key() {
    [[ -n "${FIPS_CI_ARTIFACT_DIR:-}" ]] || return 0
    if [[ -n "$(git -C "$PROJECT_ROOT" status --porcelain 2>/dev/null)" ]]; then
        info "FIPS_CI_ARTIFACT_DIR is set but the tree has uncommitted changes; nothing is kept or reused" >&2
        return 0
    fi
    git -C "$PROJECT_ROOT" rev-parse HEAD 2>/dev/null
    return 0
}

# Make image $2, this run's own image of the kept image $1, carrying this run's
# label. A plain tag would not do: $1 is the image of the run that kept it and
# carries that run's label, so that run's teardown, which removes every tag of
# an image with its label but the commit tags, would remove this run's tag with
# it while this run's suites still start it. The build is a FROM line and two
# labels on a local image, so it pulls and copies nothing.
run_image() {
    printf 'FROM %s\n' "$1" \
        | docker build -q --label "$CI_LABEL" --label "$CI_LABEL_RUN" -t "$2" - >/dev/null
}

# Reuse commit $1's kept test images and integration binaries: copy the
# binaries into this run's build context and make this run's per-run images
# from the kept ones (run_image). Non-zero, with the reason, when anything is
# missing or does not match.
reuse_images() {
    local key="$1" store="$FIPS_CI_ARTIFACT_DIR/$1/bin" t f want have
    for t in "fips-test:commit-$key" "fips-test-app:commit-$key"; do
        have=$(docker image inspect --format "{{index .Config.Labels \"$CI_COMMIT_LABEL_KEY\"}}" \
            "$t" 2>/dev/null) || have=""
        if [[ "$have" != "$key" ]]; then
            info "no reusable $t (absent, or not labelled with this commit); building"
            return 1
        fi
    done
    for f in "${CI_INTEGRATION_BINS[@]}"; do
        if [[ ! -x "$store/$f" ]]; then
            info "the integration binaries kept in $store lack $f; building"
            return 1
        fi
    done
    want=$(sha256sum "$store/fips" | cut -d' ' -f1)
    have=$(docker run --rm --label "$CI_LABEL" --label "$CI_LABEL_RUN" --entrypoint sha256sum \
        "fips-test:commit-$key" /usr/local/bin/fips 2>/dev/null | cut -d' ' -f1)
    if [[ -z "$want" || "$want" != "$have" ]]; then
        info "fips-test:commit-$key does not hold the kept fips (sha256 ${have:-unread}, kept $want); building"
        return 1
    fi
    for f in "${CI_INTEGRATION_BINS[@]}"; do
        cp "$store/$f" "$CI_BUILD_CONTEXT/$f" || return 1
    done
    run_image "fips-test:commit-$key" "$CI_IMAGE_TEST" || return 1
    run_image "fips-test-app:commit-$key" "$CI_IMAGE_APP" || return 1
    info "reused fips-test:commit-$key, fips-test-app:commit-$key and the integration binaries in $store"
    return 0
}

# Keep this run's test images and integration binaries for commit $1, each
# only if the commit has none kept yet. The binaries go first, so a run that
# finds the tags finds them too. Checked again for a clean tree, since a
# suite may have written to it. Two runs of one commit can race here, and
# their builds need not be byte-identical (they are built in different
# worktrees), so a run tags its images only when the kept fips is its own:
# the binaries' rename picks one run, and only that run's images can join
# them, which a reuse's fips check would otherwise refuse for good.
keep_images() {
    local key="$1" dir="$FIPS_CI_ARTIFACT_DIR/$1" tmp f kept own
    if [[ -n "$(git -C "$PROJECT_ROOT" status --porcelain 2>/dev/null)" ]]; then
        info "the tree is no longer clean; keeping nothing for commit $key"
        return 0
    fi
    mkdir -p "$dir" || return 0
    if [[ ! -e "$dir/bin" ]]; then
        tmp=$(mktemp -d "$dir/.bin.XXXXXX") || return 0 # mount-tmpdir: staging for an atomic rename, never mounted
        for f in "${CI_INTEGRATION_BINS[@]}"; do
            cp "$CI_BUILD_CONTEXT/$f" "$tmp/$f" || { rm -rf "$tmp"; return 0; }
        done
        mv -T "$tmp" "$dir/bin" 2>/dev/null || rm -rf "$tmp"
    fi
    kept=$(sha256sum "$dir/bin/fips" 2>/dev/null | cut -d' ' -f1)
    own=$(sha256sum "$CI_BUILD_CONTEXT/fips" 2>/dev/null | cut -d' ' -f1)
    if [[ -z "$own" || "$kept" != "$own" ]]; then
        info "the fips kept in $dir/bin is another run's build; keeping no images for commit $key"
        return 0
    fi
    docker image inspect "fips-test:commit-$key" >/dev/null 2>&1 \
        || docker tag "$CI_IMAGE_TEST" "fips-test:commit-$key"
    docker image inspect "fips-test-app:commit-$key" >/dev/null 2>&1 \
        || docker tag "$CI_IMAGE_APP" "fips-test-app:commit-$key"
    info "kept fips-test:commit-$key, fips-test-app:commit-$key and the integration binaries in $dir/bin"
    return 0
}

# Make this run's integration build and the two test images every
# integration suite starts (CI_IMAGE_TEST, CI_IMAGE_APP) from it, recording
# build-integration and, on a failed image build, docker-build or
# docker-build-app. Non-zero when either is missing.
prepare_images() {
    # Populate THIS run's build context, then install the binaries into it.
    # Everything but the binaries is copied from the tracked context directory;
    # the binaries are installed fresh, and a previous run's are deliberately
    # not carried over, since inheriting them is the failure this scoping
    # exists to prevent.
    info "Preparing build context $CI_BUILD_CONTEXT"
    rm -rf "$CI_BUILD_CONTEXT"
    mkdir -p "$CI_BUILD_CONTEXT" || { record "docker-build" 1; return 1; }
    local _f
    for _f in "$SCRIPT_DIR"/docker/*; do
        case "$(basename "$_f")" in
            fips|fipsctl|fipstop|fips-gateway|native-echo|native-surface) continue ;;
        esac
        cp -a "$_f" "$CI_BUILD_CONTEXT/" || { record "docker-build" 1; return 1; }
    done

    # A commit's kept images and binaries stand for this build (above).
    local key commit_label=()
    key=$(commit_key)
    if [[ -n "$key" ]]; then
        if reuse_images "$key"; then
            record "build-integration" 0
            return 0
        fi
        commit_label=(--label "$CI_COMMIT_LABEL_KEY=$key")
    fi

    run_testbuild || return 1
    info "Installing integration binaries"
    install_binaries "$CI_BUILD_CONTEXT"

    # Build unified test image once (used by all harnesses). Tag per-run
    # (fips-test:${run}) so a build killed mid-flight never wedges the next
    # run's rebuild, and concurrent runs never clobber each other's image.
    info "Building $CI_IMAGE_TEST Docker image"
    docker build -t "$CI_IMAGE_TEST" --label "$CI_LABEL" --label "$CI_LABEL_RUN" "${commit_label[@]}" \
        "${CI_BUILD_PROXY[@]}" "$CI_BUILD_CONTEXT" --quiet \
        || { record "docker-build" 1; return 1; }
    docker build -t "$CI_IMAGE_APP" --label "$CI_LABEL" --label "$CI_LABEL_RUN" "${commit_label[@]}" \
        "${CI_BUILD_PROXY[@]}" -f "$CI_BUILD_CONTEXT/Dockerfile.app" "$CI_BUILD_CONTEXT" --quiet \
        || { record "docker-build-app" 1; return 1; }
    [[ -n "$key" ]] && keep_images "$key"
    # Deliberately NOT retagged to fips-test:latest. Every consumer reads
    # FIPS_TEST_IMAGE, and a bridge back to the shared mutable name would let a
    # consumer that does not keep working silently — resolving whichever
    # concurrent run wrote the tag last, and recording that run's binaries under
    # this run's commit. Without the bridge a missed consumer fails loudly.
    return 0
}

# Determine which suites to run and execute them. A single suite (--only,
# --rerun) runs here in sequence. Otherwise the suites run in lanes
# (lanes.sh): each lane is a function below, lane_<name>, that runs its
# suites in order, every one through lane_step, and the lanes run beside each
# other. Tor, opt-in, runs last, after every lane has ended.
run_integration() {
    stage "Stage 3: Integration Tests"

    if [[ -n "$ONLY_SUITE" ]]; then
        # The OpenWrt scenarios and the tarball install scenarios need no
        # FIPS binary and no test image, so neither waits for the build.
        case "$ONLY_SUITE" in
            openwrt-scripts) run_openwrt_scripts; return ;;
            tarball-install) run_tarball_install; return ;;
        esac
        prepare_images || return
        run_suite "$ONLY_SUITE"
        return
    fi

    load_mark begin stage3
    lanes_run L1 L2 L3 -- prepare_images -- L4 L5 L6
    # The next sequential suite's window starts here, not inside a lane.
    load_mark barrier

    # Tor (opt-in via --with-tor; depends on live Tor network)
    if [[ "$WITH_TOR" == true ]]; then
        run_tor_socks5
        run_tor_directory
    fi
    load_mark end stage3
}

# The package suites run from the stage's start, in three lanes: none needs
# the test images or the build context, and the three that install the
# package reuse the .deb the build stage made (deb_early). A failed image
# build does not stop them.
lane_L1() {
    # The OpenWrt scenarios need no FIPS binary and no test image, so a
    # packaging regression is reported in seconds.
    lane_step openwrt-scripts run_openwrt_scripts
    # The tarball install scenarios use stub binaries and their own systemd
    # image.
    lane_step tarball-install run_tarball_install
    return 0
}

lane_L2() {
    # Deb-install multi-distro suite (heavy — builds .deb + per-distro install)
    lane_step deb-install run_deb_install
    return 0
}

lane_L3() {
    # DNS resolver multi-distro suite (heavy — per-distro systemd images)
    lane_step dns-resolver run_dns_resolver

    # Rpm-install suite (reuses the .deb's binaries through the release path)
    lane_step rpm-install run_rpm_install
    return 0
}

# The suites on the test images start once the prep lane's integration build
# and images are ready, in three lanes. A suite family that shares a compose
# project, its generated node configs or its claimed networks stays in one
# lane, in order: the static topologies, and the NAT scenarios with the STUN
# faults.

# The chaos scenarios (parallel, throttled), after the self-test of the
# runner's veth setup, which stays just before them.
lane_L4() {
    if [[ "$SKIP_CHAOS" != true ]]; then
        lane_step veth-host run_veth_host
        lane_step chaos run_chaos_set "${CHAOS_SUITES[@]}"
    fi
    return 0
}

lane_L5() {
    # No agreement-break here on next: off by default (AGREEMENT_BREAK_SUITES).
    # On master the lane starts with it, skipped with the chaos scenarios.

    # Firewall baseline
    lane_step firewall run_firewall

    # Dynamic interface binding
    lane_step iface-binding run_iface_binding

    # Transport-medium change (sequential — owns its own compose project)
    local _suite
    for _suite in "${MEDIUM_CHANGE_SUITES[@]}"; do
        lane_step "$_suite" run_medium_change
    done

    # Native datagram API (light — one single-node run plus a two-node pair)
    lane_step native-api run_native_api

    # mDNS LAN discovery (light — one two-node pair, seconds when healthy)
    lane_step mdns run_mdns
    return 0
}

lane_L6() {
    # Static topologies (sequential — profiles share container names)
    local topo
    for topo in "${STATIC_SUITES[@]}"; do
        lane_step "$topo" run_static "${topo#static-}"
    done

    # Gateway
    lane_step gateway run_gateway

    # NAT scenarios (sequential — each owns its compose project)
    local scenario
    for scenario in "${NAT_SUITES[@]}"; do
        lane_step "nat-$scenario" run_nat "$scenario"
    done

    # STUN fault-injection (sequential — shares the NAT compose project)
    local _suite
    for _suite in "${STUN_FAULTS_SUITES[@]}"; do
        lane_step "$_suite" run_stun_faults
    done
    return 0
}

# Run a single named suite
run_suite() {
    local suite="$1"
    case "$suite" in
        static-mesh|static-chain)
            run_static "${suite#static-}" ;;
        gateway)
            run_gateway ;;
        openwrt-scripts)
            run_openwrt_scripts ;;
        tarball-install)
            run_tarball_install ;;
        firewall)
            run_firewall ;;
        iface-binding)
            run_iface_binding ;;
        nat-cone|nat-symmetric|nat-lan)
            run_nat "${suite#nat-}" ;;
        nostr-open-discovery)
            run_nostr_open_discovery ;;
        stun-faults)
            run_stun_faults ;;
        chaos-*)
            local chaos_name="${suite#chaos-}"
            local found=false
            for entry in "${CHAOS_SUITES[@]}" "${NIGHTLY_CHAOS[@]}"; do
                read -ra parts <<< "$entry"
                if [[ "${parts[0]}" == "$chaos_name" ]]; then
                    run_chaos "$chaos_name" "${parts[@]:1}"
                    found=true
                    break
                fi
            done
            if [[ "$found" != true ]]; then
                # Fall back to using the name as the scenario directly, for a
                # scenario run by hand that no list declares. Teardown adds
                # the --only name's suffix to the host-interface reap, so a
                # killed run of one leaves no veth pairs behind.
                run_chaos "$chaos_name" "$chaos_name"
            fi
            ;;
        compat-*)
            if [[ " ${COMPAT_SUITES[*]} " == *" $suite "* ]]; then
                run_compat "$suite"
            else
                fail "Unknown suite: $suite"
                record "$suite" 1
            fi
            ;;
        agreement-break)
            run_agreement_break ;;
        dns-resolver)
            run_dns_resolver ;;
        native-api)
            run_native_api ;;
        medium-change)
            run_medium_change ;;
        mdns)
            run_mdns ;;
        deb-install)
            run_deb_install ;;
        rpm-install)
            run_rpm_install ;;
        tor-socks5)
            run_tor_socks5 ;;
        tor-directory)
            run_tor_directory ;;
        *)
            fail "Unknown suite: $suite"
            record "$suite" 1 ;;
    esac
}

# ── Stage 4: the nightly extras ────────────────────────────────────────────

# Tier 3 only: a batch of every CI chaos scenario and every nightly-only one
# (NIGHTLY_CHAOS), NIGHTLY_CHAOS_RUNS runs of each, then the long scenarios no
# other run takes (NIGHTLY_LONG), through the
# same parallel runner as the integration stage. Repeated runs at one tree are
# where the chaos scenarios have found most of their product defects, and a
# single pass cannot tell an intermittent defect from a fixed one.
run_nightly() {
    local entries=()
    [[ "$NIGHTLY" == true ]] || return 0
    stage "Stage 4: Nightly extras"
    mapfile -t entries < <(nightly_chaos)
    run_chaos_set "${entries[@]}"
    return 0
}

# Run the mixed-version scenarios named, and record each. The version under
# test is this run's integration build. compat.sh ends with a verdict line per
# scenario; one with no line, or with anything but PASS, is red, and so is
# every one when compat.sh reports a failure that no line names.
#
# Its containers, networks and images carry this run's label and project
# prefix, so the teardown finds them, and its working directory is in the
# worktree, where the Docker daemon can see it (shared_tmpdir). With
# FIPS_CI_ARTIFACT_DIR set the releases' binaries are kept there for every
# later run. Run through run_bg, so a signal's trap runs at once.
run_compat() {
    local name rc=0 red=0 project verdicts
    local -A verdict=()
    # Each result covers the same stretch of time, so each gets a load window
    # of its own, under its name in place of a lane's.
    for name in "$@"; do CI_LANE="$name" load_mark barrier; done
    info "[compat] Running this tree beside the last releases: $*"
    project="$(ci_project compat)"
    # shellcheck source=SCRIPTDIR/lib/image-build.sh
    if CI_COMPAT_DIR="$(. "$SCRIPT_DIR/lib/image-build.sh" \
            && shared_tmpdir --sweep "$PROJECT_ROOT/target" interop-compat)"; then
        # COMPOSE_PROJECT_NAME would override the name the meshes give theirs.
        run_bg env -u COMPOSE_PROJECT_NAME FIPS_INTEROP_RUNS_DIR="$CI_COMPAT_DIR" \
            FIPS_INTEROP_NAME="$project" FIPS_INTEROP_IMAGE="$project" \
            bash "$SCRIPT_DIR/interop/compat.sh" --tip-binaries "$CI_BUILD_CONTEXT" \
            --jobs "$COMPAT_JOBS" "$@" 2>&1 || rc=$?
    else
        rc=2
    fi
    verdicts="$CI_COMPAT_DIR/runs/$project/compat/verdicts"
    for name in "$@"; do
        verdict[$name]="$(sed -n "s/^compat: $name //p" "$verdicts" 2>/dev/null)"
        [[ "${verdict[$name]}" == PASS ]] && continue
        red=1
        [[ -n "${verdict[$name]}" ]] || fail "[compat] $name has no verdict (compat.sh ended with status $rc)"
    done
    if [[ $rc -ne 0 && $red -eq 0 ]]; then
        fail "[compat] compat.sh ended with status $rc though every verdict is PASS"
        verdict=()
    fi
    for name in "$@"; do
        if [[ "${verdict[$name]:-}" == PASS ]]; then
            CI_LANE="$name" record "$name" 0
        else
            CI_LANE="$name" record "$name" 1
        fi
    done
    [[ -n "$CI_COMPAT_DIR" ]] && rm -rf "$CI_COMPAT_DIR"
    CI_COMPAT_DIR=""
    return 0
}

# Tier 3 and its compat part only: every mixed-version scenario this tree has.
run_compat_all() {
    [[ "$COMPAT" == true ]] && (( ${#COMPAT_SUITES[@]} )) || return 0
    stage "Mixed versions"
    run_compat "${COMPAT_SUITES[@]}"
    return 0
}

# One part of tier 3 (--part): only that part's stages, with none of the
# guards or the build stage, which the nightly's tier 2 part runs on the same
# tree. Each part makes its own integration build and images first, as a
# fresh checkout has none, and the chaos part fails before that when it has no
# scenario.
run_part() {
    local entries=()
    stage "Tier 3, part $PART"
    case "$PART" in
        chaos)
            mapfile -t entries < <(nightly_chaos)
            if [[ ${#entries[@]} -eq 0 ]]; then
                fail "part chaos has no scenario to run"
                record "part-chaos" 1
                return 1
            fi
            prepare_images || return 1
            run_nightly
            if [[ "$WITH_TOR" == true ]]; then
                run_tor_socks5
                run_tor_directory
            fi
            ;;
        compat)
            prepare_images || return 1
            run_compat_all
            ;;
        *)
            fail "unknown part: $PART"
            record "part" 1
            return 1 ;;
    esac
    return 0
}

# A green tier run must have recorded exactly what --plan lists for it, less
# the stages skipped for want of something on this host; otherwise a stage
# has been added to or dropped from one and not the other, and the plan the
# builder and the parity check read is no longer what runs. Recorded as
# plan-match only when it fails.
check_plan() {
    local planned recorded name diff
    planned=$(print_plan | grep -v '^#' | sort)
    for name in "${SKIPPED[@]}"; do
        planned=$(grep -vxF -- "${name%%:*}" <<<"$planned")
    done
    recorded=$(printf '%s\n' "${!RESULTS[@]}" | sort)
    local what="tier $TIER${PART:+, part $PART}"
    if [[ "$planned" == "$recorded" ]]; then
        info "the run recorded the $(wc -l <<<"$recorded") results --plan lists for $what"
        return 0
    fi
    diff=$(diff <(echo "$planned") <(echo "$recorded") | sed -n 's/^< /  planned, not recorded: /p; s/^> /  recorded, not planned: /p')
    fail "what $what recorded differs from its --plan:"
    echo "$diff"
    record "plan-match" 1
    return 0
}

# ── Summary ────────────────────────────────────────────────────────────────

print_summary() {
    stage "Summary"

    local passed=0 failed=0 total=0
    for name in $(echo "${!RESULTS[@]}" | tr ' ' '\n' | sort); do
        local rc="${RESULTS[$name]}"
        total=$((total + 1))
        if [[ $rc -eq 0 ]]; then
            passed=$((passed + 1))
            echo -e "  ${GREEN}✓${RESET} $name"
        else
            failed=$((failed + 1))
            echo -e "  ${RED}✗${RESET} $name"
            python3 "$SCRIPT_DIR/lib/load-annotate.py" "$CI_LOAD_LOG" \
                --threshold "$CI_LOAD_THRESHOLD" "$name" 2>&1 | sed 's/^/      /'
        fi
    done

    local skipped
    for skipped in "${SKIPPED[@]}"; do
        echo -e "  ${YELLOW}-${RESET} skipped $skipped"
    done

    echo ""
    # The run's load line, and, when the integration lanes ran, the stage's
    # window (UTC epoch seconds) with its foreign runs and peak stall, which
    # a gate run joins with the builder's own record of its slots.
    python3 "$SCRIPT_DIR/lib/load-annotate.py" "$CI_LOAD_LOG" --run --stage3 2>&1 | sed 's/^/  /'
    echo -e "  ${BOLD}Total: $total  Passed: $passed  Failed: $failed${RESET}"
    echo ""

    if [[ $OVERALL -eq 0 ]]; then
        echo -e "  ${GREEN}${BOLD}ALL PASSED${RESET}"
    else
        echo -e "  ${RED}${BOLD}FAILED${RESET}"
    fi
    echo ""
}

# The OpenWrt maintainer scripts and the fips-gateway init script ship to
# routers and run there under ash, never under bash. This runs them under ash
# in a busybox container against stubbed init scripts, so an install, an
# upgrade from either generation of the package, and a removal each assert what
# the package left enabled and running.
run_openwrt_scripts() {
    local rc=0
    info "[openwrt-scripts] Running the OpenWrt maintainer-script scenarios"
    bash "$SCRIPT_DIR/openwrt/maintainer-scripts-test.sh" || rc=$?
    record "openwrt-scripts" "$rc"
    return $rc
}

# The systemd tarball's install.sh, run as an upgrade under real systemd with
# stub binaries: the units that were running before the upgrade must be the
# ones running after it, including fips-dns and fips-gateway, which stop with
# fips through Requires=.
run_tarball_install() {
    local rc=0
    info "[tarball-install] Running the systemd tarball upgrade scenarios"
    bash "$SCRIPT_DIR/tarball-install/test.sh" || rc=$?
    record "tarball-install" "$rc"
    return $rc
}

# Verify the local default suite set and the GitHub matrix still cover the
# same work. Runs first: it takes about a second, and a divergence should be
# reported before a half-hour suite rather than after it.
run_ci_parity() {
    local rc=0
    info "[ci-parity] Comparing the local suite set against the GitHub matrix"
    "$SCRIPT_DIR/check-ci-parity.sh" || rc=$?
    record "ci-parity" "$rc"
}

# Nothing may resolve the shared mutable test image. This run does not write
# fips-test:latest, so a consumer naming it fails loudly here and now — but only
# on a host with no hand-built copy lying around, which is not a property to
# rely on. This is the static half of that.
run_image_scoping() {
    local rc=0
    info "[image-scoping] Checking that nothing names the shared test image"
    "$SCRIPT_DIR/check-image-scoping.sh" || rc=$?
    record "image-scoping" "$rc"
}

# Every third-party action must be referenced by commit SHA. A tag is a mutable
# pointer, and the jobs holding the AUR deploy key and the release signing key
# are exactly the ones worth repointing it for. Static, and it costs nothing.
run_action_pins() {
    local rc=0
    info "[action-pins] Checking that every action is pinned to a commit SHA"
    "$SCRIPT_DIR/check-action-pins.sh" || rc=$?
    record "action-pins" "$rc"
}

# Every base image a CI image builds from, and every third-party image a suite
# runs, must be pinned by digest, so two runs of one tree build on the same
# bases and a result standing for another run of the tree stands on what that
# run would have used. Static, and its fixtures run first; about a second.
# Mirrored in ci.yml's ci-parity job.
run_base_pins() {
    local rc=0
    info "[base-pins] Checking that every CI base image is pinned by digest"
    "$SCRIPT_DIR/check-base-pins.sh" || rc=$?
    record "base-pins" "$rc"
    return 0
}

# Every reference a source comment makes must resolve for a reader who has only
# this repository. A comment naming a private planning artifact is dead text to
# everyone outside the workspace holding it, and publishes that workspace's
# shape to everyone else. A hand-run grep closes the population that exists on
# the day it runs; this closes it for every commit after.
run_comment_refs() {
    local rc=0
    info "[comment-refs] Checking that every source comment resolves in-repo"
    "$SCRIPT_DIR/check-comment-refs.sh" || rc=$?
    record "comment-refs" "$rc"
}

# Committed text names no private host, domain, path or CI system, and
# attributes no rule to a person by date: the tree is public. The generic
# patterns are in the script; FIPS_INTERNAL_NAMES_FILE, when the caller sets
# it, adds private names that must not be committed even as a denylist.
run_internal_refs() {
    local rc=0
    info "[internal-refs] Checking that committed text names no internal infrastructure"
    "$SCRIPT_DIR/check-internal-refs.sh" || rc=$?
    record "internal-refs" "$rc"
}

# Every ignored test must carry a reason and an entry in
# testing/ignored-tests.txt, and every entry must still name an ignored test.
# An ignored test runs nowhere unless something runs it on purpose, so one
# added without a record has silently stopped gating. Static, about a second.
# Mirrored in ci.yml's ci-parity job by hand.
run_ignored_tests() {
    local rc=0
    info "[ignored-tests] Checking every ignored test against its inventory"
    python3 "$SCRIPT_DIR/check-ignored-tests.py" || rc=$?
    record "ignored-tests" "$rc"
    return 0
}

# Every test, mutation-lane switch and known-defect entry of the master commit
# last merged into this line must be here or listed in
# testing/left-off-next.txt with a class, and every entry must still be true. A
# merge can drop a test without anything going red; this is what notices.
# Static, a few seconds. Not mirrored in ci.yml: see its header.
run_carried() {
    local rc=0
    info "[carried] Checking that what the merged master has is here or listed as left off"
    python3 "$SCRIPT_DIR/check-carried.py" || rc=$?
    record "carried" "$rc"
    return 0
}

# No non-test code may use std's 64-bit atomics. They do not exist on 32-bit
# MIPS, so one such use stops the crate building for the OpenWrt MIPS targets,
# and no leg builds for MIPS to notice. Static, and it needs nothing built.
run_portable_atomics() {
    local rc=0
    info "[portable-atomics] Checking that no non-test code uses std 64-bit atomics"
    python3 "$SCRIPT_DIR/check-portable-atomics.py" || rc=$?
    record "portable-atomics" "$rc"
}

# The Nostr machine (crates/fips/src/nostr/machine/) names no std, tokio, tracing or
# nostr_sdk path and nothing in fips-mesh outside itself. Nothing builds it without
# std, so this text check is what holds that fence. Its fixtures run first, so
# a check that stopped seeing a banned path fails here rather than passing the
# tree. Static, about a second, and needs nothing built. Mirrored in ci.yml's
# ci-parity job by hand.
run_nostr_machine() {
    local rc=0
    info "[nostr-machine] Checking that the Nostr machine stays inside its fence"
    bash "$SCRIPT_DIR/nostr-machine/test.sh" || rc=$?
    if [[ $rc -eq 0 ]]; then
        python3 "$SCRIPT_DIR/check-nostr-machine.py" || rc=$?
    fi
    record "nostr-machine" "$rc"
    return 0
}

# No bare mktemp result may become a docker bind-mount source. Under a private
# /tmp, which the builder's CI worker has, the daemon cannot see that path and
# mounts an empty directory instead, which no GitHub runner shows. Static, plus
# a self-test of the shared_tmpdir helper; about a second. Mirrored in ci.yml's
# ci-parity job by hand.
run_mount_tmpdir() {
    local rc=0
    info "[mount-tmpdir] Checking that no bind-mount source comes from a bare mktemp"
    python3 "$SCRIPT_DIR/check-mount-tmpdir.py" || rc=$?
    record "mount-tmpdir" "$rc"
}

# Every container, network and volume a suite creates must carry the run
# label, because the teardown reaps by the run label: a resource with only the
# generic one outlives a killed run and holds off the builder's orphan sweep,
# and one with no label is reaped by nothing. Static, about a second. Mirrored
# in ci.yml's ci-parity job.
run_ci_labels() {
    local rc=0
    info "[ci-labels] Checking that every CI container, network and volume carries the run label"
    python3 "$SCRIPT_DIR/check-ci-labels.py" || rc=$?
    record "ci-labels" "$rc"
}

# Every directory in the committed tree must carry a README.md saying what is
# at that level and the rules for changing it; a directory added without one
# is otherwise noticed by nobody. Exemptions live in the check with their
# reasons, and one naming a directory that is gone fails. Static, about a
# second. Mirrored in ci.yml's ci-parity job by hand.
run_readmes() {
    local rc=0
    info "[readmes] Checking that every directory carries a README.md"
    python3 "$SCRIPT_DIR/check-readmes.py" || rc=$?
    record "readmes" "$rc"
    return 0
}

# The shell scripts the OpenWrt packages ship, and the nak installer. The
# OpenWrt Package workflow lints them on GitHub, but only for trunk pushes,
# tags and pull requests, so this is where a branch first sees a finding.
# Mirrored in ci.yml's ci-parity job by hand. Static, about a second.
#
# It runs the shellcheck version install-shellcheck.sh pins, as the GitHub jobs
# do, not the host's package: versions report the same finding under different
# codes. The verified tarball is kept in the user's cache directory, so only the
# first run on a host downloads it. If the pinned binary cannot be installed the
# stage is red; falling back to the host's shellcheck would lint with a version
# GitHub does not use.
run_shellcheck() {
    local rc=0 dir="${XDG_CACHE_HOME:-$HOME/.cache}/fips-ci/shellcheck"
    info "[shellcheck] Linting the OpenWrt package's shell scripts"
    if bash "$SCRIPT_DIR/install-shellcheck.sh" "$dir"; then
        SHELLCHECK="$dir/shellcheck" bash "$SCRIPT_DIR/check-shellcheck.sh" || rc=$?
    else
        rc=2
        fail "[shellcheck] the pinned shellcheck could not be installed; nothing was linted"
    fi
    record "shellcheck" "$rc"
}

# Every daemon log string a test matches on must still be emitted by crates/fips/src/.
# A stale one does not fail — it stops observing, and an expect-zero assertion
# built on it then passes for the wrong reason.
run_log_strings() {
    local rc=0
    info "[log-strings] Checking test log matchers against the strings the crate sources emit"
    python3 "$SCRIPT_DIR/check-log-strings.py" || rc=$?
    record "log-strings" "$rc"
}

# Every interop Phase 8 zero-check pattern must be logged at a level the
# RUST_LOG generate-configs.sh writes enables, or the check counts lines the
# daemon never writes and passes whatever happened.
run_log_levels() {
    local rc=0
    info "[log-levels] Checking the interop zero checks against the levels their lines are logged at"
    python3 "$SCRIPT_DIR/interop/check-log-levels.py" || rc=$?
    record "log-levels" "$rc"
}

# The mixed-version scenarios only run in the nightly, so what decides their
# verdicts is checked here on every run: that the releases they run beside
# this tree are the two newest in CHANGELOG.md, the pair judge and the mesh's
# rekey check on recorded sound and defective runs with one input at a time
# missing or wrong, and the check that a kept build is the one its manifest
# records. Hermetic, a few seconds. Mirrored in ci.yml's ci-parity job by hand.
run_interop_checks() {
    local rc=0
    info "[interop-checks] Checking the mixed-version scenarios' release list and judge"
    python3 -B "$SCRIPT_DIR/interop/releases.py" --check || rc=1
    python3 -B "$SCRIPT_DIR/interop/releases.py" --self-test || rc=1
    bash "$SCRIPT_DIR/interop/binaries.sh" --self-test || rc=1
    python3 -B "$SCRIPT_DIR/interop/judge.py" --self-test || rc=1
    bash "$SCRIPT_DIR/interop/checks.sh" --rekey-controls || rc=1
    record "interop-checks" "$rc"
    return 0
}

# A shell function's exit status is its last command's. One ending in a log
# call returns 0 whatever it did, so a caller testing that status has a dead
# gate — the run_chaos and build_fips_for_e2e defects, one of which certified
# unbuilt code as green. This enforces an explicit terminal return wherever a
# caller consumes the status, which makes the class unreachable rather than
# repairing instances of it.
run_trailing_log() {
    local rc=0
    info "[trailing-log] Checking for functions whose status is a log call's"
    python3 "$SCRIPT_DIR/check-trailing-log.py" || rc=$?
    record "trailing-log" "$rc"
}

# The chaos simulator's seeded draws must not depend on Python's string hash
# seed, or a scenario seed fixes nothing and a red run cannot be replayed. Runs
# the simulator's own managers under several PYTHONHASHSEED values and compares
# their draws. Static, a few seconds, and needs nothing built. Mirrored in
# ci.yml's ci-parity job by hand. Not named chaos-*, which this script and the
# load annotation read as a scenario suite.
run_chaos_schedule() {
    local rc=0
    info "[sim-schedule] Checking the chaos draws do not depend on the hash seed"
    python3 "$SCRIPT_DIR/check-chaos-schedule.py" || rc=$?
    record "sim-schedule" "$rc"
    return 0
}

# The chaos assertions that read path lines, flap stamps and iperf3 results,
# each fed planted input and checked for its verdict, so every one is shown
# able to fail and to pass without a container; the link manager's down,
# fed a slow stand-in install, checked to cut both directions at once; and the
# switch ceiling's allowance for the probe timeout, fed planted lines.
# Hermetic and a few seconds. Mirrored in ci.yml's ci-parity job by hand. Not
# named chaos-*, which this script and the load annotation read as a
# scenario suite.
run_simassert() {
    local rc=0
    info "[sim-assertions] Checking the chaos path assertions against planted input"
    python3 "$SCRIPT_DIR/chaos/sim-assert-test.py" || rc=$?
    python3 "$SCRIPT_DIR/chaos/sim-links-test.py" || rc=$?
    python3 "$SCRIPT_DIR/chaos/sim-allowance-test.py" || rc=$?
    record "sim-assertions" "$rc"
    return 0
}

# The compose file the chaos simulator writes, rendered for every scenario and
# read back: each node must be given fixed worker-pool sizes, since the node's
# own default follows the host's CPU count and at 20 CPUs held about 1 GiB a
# node, enough for two overlapping nightly chaos parts to run the builder out
# of memory. Hermetic, about ten seconds. Mirrored in ci.yml's ci-parity job
# by hand. Not named chaos-*, as for sim-assertions.
run_simcompose() {
    local rc=0
    info "[sim-compose] Checking the chaos compose file pins each node's worker pools"
    python3 "$SCRIPT_DIR/chaos/sim-compose-test.py" || rc=$?
    record "sim-compose" "$rc"
    return 0
}

# Unit tests for the convergence gate every static suite waits on. Hermetic:
# synthetic ping functions, no containers, and the gate's timeline on a fake
# clock but for one short case on the real one, so it takes a few seconds.
#
# It is a guard rather than in the integration stage because it needs nothing
# built. Note what that buys: wait_until_connected decides whether
# every static suite proceeds or gives up, so a regression in it turns those
# suites' verdicts into noise, and until now nothing ran this at all.
run_wait_converge() {
    local rc=0
    info "[wait-converge] Running convergence-gate unit tests"
    bash "$SCRIPT_DIR/lib/wait-converge-test.sh" || rc=$?
    record "wait-converge" "$rc"
}

# Unit tests for the NAT lab's start retry and relay guard. Hermetic: docker
# and sleep are stubbed, no containers, about a second. The NAT suites decide
# through relay_lab_start whether a relay fault at start is retried, and a
# regression there either hides a relay crash or reds a suite on strfry's own
# start fault, so it is gated here, before anything is built.
run_relay_verdict_test() {
    local rc=0
    info "[relay-verdict] Running the NAT lab relay start and guard unit tests"
    bash "$SCRIPT_DIR/lib/relay-verdict-test.sh" || rc=$?
    record "relay-verdict" "$rc"
    return 0
}

# Unit tests for retry_build's messages and pull_pinned's bound on each pull,
# in testing/lib/image-build.sh. Hermetic: docker and sleep are stubbed, no
# containers, about ten seconds. Every suite's image builds retry through
# retry_build, and the RPM suite and its packaging pull their pinned images
# through pull_pinned, whose bound is all that stops a stalled pull holding a
# run to its job's limit, so it is gated here, before anything is built.
# Mirrored in ci.yml's ci-parity job by hand.
run_retry_build_test() {
    local rc=0
    info "[retry-build] Running the image build retry unit tests"
    bash "$SCRIPT_DIR/lib/retry-build-test.sh" || rc=$?
    record "retry-build" "$rc"
    return 0
}

# Unit tests for run_container, the container start the native API suite uses.
# Hermetic: docker and sleep are stubbed, no containers, well under a second.
# It decides whether a daemon refusal is retried and then reported as
# infrastructure, or reds the suite as a FIPS start failure, so it is gated
# here, before anything is built. Mirrored in ci.yml's ci-parity job by hand.
run_dockerrun() {
    local rc=0
    info "[docker-run] Running the container start retry unit tests"
    bash "$SCRIPT_DIR/lib/docker-run-test.sh" || rc=$?
    record "docker-run" "$rc"
    return 0
}

# The package versions the packaging workflows derive for a release tag, a
# candidate tag and a branch. A candidate must sort below its release under the
# package manager, which the tag's -rcN does not, so the workflows map it to
# ~rcN; this runs the workflows' own step text. Static, a few seconds, and
# needs nothing built.
run_package_versions() {
    local rc=0
    info "[package-versions] Checking the package versions derived for tags and branches"
    bash "$SCRIPT_DIR/check-package-versions.sh" || rc=$?
    record "package-versions" "$rc"
}

# The GitHub unit-test jobs run check-nextest-flaky.sh after nextest to
# surface tests that passed only on retry. Nothing local runs nextest under the
# retrying ci profile, so the checker itself never runs here; its fixture tests
# do, so a checker that stopped seeing flaky tests fails here rather than going
# quiet on GitHub. Static, about a second, and needs nothing built.
run_nextest_flaky() {
    local rc=0
    info "[nextest-flaky] Checking the flaky-test reporter against its fixtures"
    bash "$SCRIPT_DIR/nextest-flaky/test.sh" || rc=$?
    record "nextest-flaky" "$rc"
}

# The node test groups in .config/nextest.toml: every test module that opens a
# real socket must be in node-synthetic (settle and path_control in
# node-settle, held to the sockets it allows) and every
# lock_large_network_test() holder in node-large, or nextest runs them beside
# each other. Local CI runs nextest's default profile when cargo-nextest is
# installed (cargo test otherwise), so a drifted group matters here too, yet a
# run that happens to pass would not show it; the check reads the source and
# the config instead.
# Its fixtures run first, so a check that stopped seeing socket modules fails
# here rather than passing the tree. Static, about a second, and needs nothing
# built. Mirrored in ci.yml's ci-parity job by hand.
run_node_test_groups() {
    local rc=0
    info "[node-test-groups] Checking the node test groups against the source"
    bash "$SCRIPT_DIR/node-test-groups/test.sh" || rc=$?
    if [[ $rc -eq 0 ]]; then
        python3 "$SCRIPT_DIR/check-node-test-groups.py" || rc=$?
    fi
    record "node-test-groups" "$rc"
    return 0
}

# The mutation lane's job pool (testing/mutations/pool.sh) against its cases:
# results come back in submission order and to the right line, a lost result
# is a miss, a nextest test group is honoured, the group lookup reads the
# config's own filters, and a TERM stops every test the lane started. Hermetic
# (fake jobs, no build), about 45 seconds, most of it waiting to see that a
# stopped job never finishes. Mirrored in ci.yml's ci-parity job by hand.
run_mutation_pool() {
    local rc=0
    info "[mutation-pool] Checking the mutation lane's job pool against its cases"
    bash "$SCRIPT_DIR/mutations/pool-test.sh" || rc=$?
    record "mutation-pool" "$rc"
    return 0
}

# check-glibc-floor.sh's cases: an input it cannot examine reports "could not
# check" with exit 2, and only a binary above the floor gets exit 1 and the
# rebuild advice. Static, a few seconds, and builds its inputs from the host's
# own true executable.
run_glibc_floor() {
    local rc=0
    info "[glibc-floor] Checking the glibc floor check against its cases"
    bash "$SCRIPT_DIR/glibc-floor/test.sh" || rc=$?
    record "glibc-floor" "$rc"
}

# The tree is rustfmt-clean (cargo fmt --check). A guard rather than a build
# step, so a formatting slip does not skip the lints after it. Mirrored in
# ci.yml's fmt job.
run_fmt() {
    local rc=0
    info "[fmt] cargo fmt --check"
    cargo fmt --check 2>&1 || rc=$?
    record "fmt" "$rc"
    return 0
}

# The effectively-immutable state lives solely in NodeContext: the Node struct
# re-declares none of its fields (check-node-context.sh). Mirrored in ci.yml's
# ci-parity job.
run_node_context() {
    local rc=0
    info "[node-context-guard] Checking the Node struct declares no NodeContext field"
    bash "$SCRIPT_DIR/check-node-context.sh" 2>&1 || rc=$?
    record "node-context-guard" "$rc"
    return 0
}

# This script's own argument handling: an unknown option or a missing value
# exits 2 before anything runs, and --help exits 0. Each case ends during
# parsing, so it is static and takes a few seconds.
run_ciargs() {
    local rc=0
    info "[ci-args] Checking ci-local.sh's argument handling"
    bash "$SCRIPT_DIR/lib/ci-args-test.sh" || rc=$?
    record "ci-args" "$rc"
    return 0
}

# This script's plan check: a green tier run must record exactly what --plan
# lists for its tier, less the stages it skipped. Hermetic, about two seconds.
# Mirrored in ci.yml's ci-parity job by hand.
run_ciplan() {
    local rc=0
    info "[ci-plan] Checking ci-local.sh's plan check against planted results"
    bash "$SCRIPT_DIR/lib/ci-plan-test.sh" || rc=$?
    record "ci-plan" "$rc"
    return 0
}

# The integration stage's lanes (lib/lanes.sh): planted lanes that red, die
# or lose their results must red the run, a TERM or INT must leave nothing of
# a lane alive, a lane's watchdog must stop it when its parent is killed
# outright, and the backstop must kill what left the lane's tree and group.
# Hermetic, under a minute. Mirrored in ci.yml's ci-parity job by hand.
run_cilanes() {
    local rc=0
    info "[ci-lanes] Checking the integration lanes against planted lanes"
    bash "$SCRIPT_DIR/lib/ci-lanes-test.sh" || rc=$?
    record "ci-lanes" "$rc"
    return 0
}

# The parity check itself, against planted divergences in a scratch copy:
# a step or suite on one runner only, and an exception removed, must each
# fail it. Hermetic, a few seconds. Mirrored in ci.yml's ci-parity job by
# hand.
run_paritytest() {
    local rc=0
    info "[ci-parity-test] Checking the parity check against planted divergences"
    bash "$SCRIPT_DIR/lib/ci-parity-test.sh" || rc=$?
    record "ci-parity-test" "$rc"
    return 0
}

# The firewall suite's table check against a listing still being written when
# its match is found: a present rule must not read as absent. Hermetic (docker
# is a shell function stand-in) and takes about two seconds.
run_fwtable() {
    local rc=0
    info "[fw-table] Checking the firewall suite's table check against its cases"
    bash "$SCRIPT_DIR/firewall/table-check-test.sh" || rc=$?
    record "fw-table" "$rc"
    return 0
}

# The chaos runner's bound on host `ip` commands in veth setup, against a
# stand-in docker: the shipped bound is above a 31 s stall and is the one a
# host command gets, a timed-out helper is removed by name and the command
# retried once unless it took effect, and an aborted setup prints NOT SCORED.
# Hermetic, and takes about a minute, most of it the shortened bound of the
# cases that time a helper out. Run by lane_L4 just before the chaos suites,
# and skipped with them.
run_veth_host() {
    local rc=0
    info "[veth-host] Checking the chaos veth host-command bound against its cases"
    bash "$SCRIPT_DIR/chaos/veth-host-test.sh" || rc=$?
    record "veth-host" "$rc"
    return 0
}

# The release signing scripts, with throwaway keys the test makes: signing,
# verification, the fingerprint pin, refusals of unsafe secrets, expiry and
# revocation, and the provenance, signature-wait and dispatch scripts against
# a stub gh. Needs gpg; about a minute, mostly key generation. Mirrored in
# ci.yml's ci-parity job by hand.
run_release_signing() {
    local rc=0
    info "[release-signing] Checking the release signing scripts with a throwaway key"
    bash "$PROJECT_ROOT/packaging/signing/test-release-signing.sh" || rc=$?
    record "release-signing" "$rc"
    return 0
}

# The helper GitHub-hosted runners use to pull Docker Hub images through
# mirror.gcr.io, against stub sudo, systemctl and docker: it never touches this
# host's daemon. Hermetic, a second or two. Mirrored in ci.yml's ci-parity job
# by hand.
run_docker_mirror() {
    local rc=0
    info "[docker-mirror] Checking the Docker Hub mirror helper"
    bash "$PROJECT_ROOT/.github/scripts/test-docker-mirror.sh" || rc=$?
    record "docker-mirror" "$rc"
    return 0
}

# The published release signing key against its fingerprint file and the
# fingerprint lines in README.md and docs/how-to/verify-downloads.md, and no
# private key committed anywhere. Static, under a second. Mirrored in ci.yml's
# ci-parity job by hand.
run_release_key() {
    local rc=0
    info "[release-key] Checking the release key and its published fingerprint"
    bash "$SCRIPT_DIR/check-release-key.sh" || rc=$?
    record "release-key" "$rc"
    return 0
}

# Every static guard, in order. Each gates every mode except --rerun and
# --part: a divergence invalidates any claim that a local run means what a
# GitHub run means, whichever subset was asked for. --rerun skips them because
# it reruns a suite on a tree whose full run already passed them, and says so
# in its banner. A part of tier 3 skips them because the nightly's tier 2 part
# runs them on the same tree.
run_guards() {
    local g
    for g in "${GUARDS[@]}"; do
        "${g%% *}"
    done
    return 0
}

# --rerun: the one suite, after the integration build run_integration makes
# for it, then a banner saying what did not run. The summary lists only the
# integration build and the suite.
run_rerun() {
    stage "Stage 1: integration build and rerun of $ONLY_SUITE"
    run_integration
    stage "Rerun"
    echo -e "  ${YELLOW}${BOLD}RERUN of $ONLY_SUITE only:${RESET} guards, lints, unit tests and build-stage"
    echo "  extras (cross-check, bare-metal) did not run; this is not a full local CI"
    echo "  verdict."
    return 0
}

# ── Main ───────────────────────────────────────────────────────────────────

main() {
    local start_time=$SECONDS

    stage "FIPS Local CI"
    info "Project root: $PROJECT_ROOT"
    [[ -n "$TIER" ]] && info "Tier $TIER${PART:+, part $PART}"

    load_sampler &
    CI_LOAD_PID=$!

    if [[ "$RERUN" == true ]]; then
        run_rerun
    elif [[ -n "$PART" ]]; then
        run_part
        if [[ $OVERALL -eq 0 ]]; then
            check_plan
        fi
    else
        # Above the mode branches deliberately, so --only, --test-only and
        # --build-only are gated too (see run_guards).
        run_guards

        if [[ "$TEST_ONLY" == true ]]; then
            run_tests
        elif [[ "$BUILD_ONLY" == true ]]; then
            run_build
        else
            run_build
            if [[ "$BUILD_GATE" -ne 0 ]]; then
                fail "Build failed, skipping remaining stages"
            else
                run_tests
                if [[ "$SKIP_INTEGRATION" != true ]]; then
                    run_integration
                fi
                run_nightly
                run_compat_all
            fi
        fi
        if [[ -n "$TIER" && $OVERALL -eq 0 ]]; then
            check_plan
        fi
    fi

    print_summary

    local elapsed=$(( SECONDS - start_time ))
    local mins=$(( elapsed / 60 ))
    local secs=$(( elapsed % 60 ))
    info "Total time: ${mins}m ${secs}s"

    exit $OVERALL
}

main
