#!/bin/bash
# ── CI parity invariant guard ───────────────────────────────────────────────
# The GitHub integration matrices (.github/workflows/ci.yml, swept across every
# job) and the local default suite set (ci-local.sh) MUST run the same
# integration suites, EXCEPT for the deliberate local-only entries listed below.
# Adding a suite to one runner without the other means "local green" and
# "GitHub green" stop being equivalent claims.
#
# Deliberate local-only (NOT on the GitHub gate), with reason:
#   tor-socks5     — requires live Tor network; opt-in via --with-tor,
#                    unreliable on GitHub-hosted runners.
#   tor-directory  — same; live Tor dependency.
#   nostr-open-discovery — opt-in on both runners: the Nostr open-discovery
#                    startup scenario is run by hand with ci-local.sh --only
#                    when the Nostr rendezvous code changes, and is not in
#                    local CI's default run either.
#   agreement-break — the chaos agreement break lane: it builds a second
#                    image per run (the break image's fips, under its own
#                    profile, with the node's test switches compiled in) and
#                    shows that edge_agreement reds under a switch and is
#                    green without it. It proves the guard rather than
#                    running it: GitHub runs the assertion itself in
#                    tcp-mesh, as it runs every chaos scenario. On next
#                    local CI's default run leaves it out too, until it has
#                    a switch that breaks next's crossing in the shape its
#                    judge expects (direction and crossing red together),
#                    so it runs only when named with ci-local.sh --only or
#                    --rerun
#                    (ci-local.sh's AGREEMENT_BREAK_SUITES).
#
# Deliberate nightly-only (in neither runner's push-started set), with reason:
#   dual-udp-flap, two-bound-udp-bulk, churn-mixed-10, congestion-stress —
#                    chaos scenarios ci-local.sh runs only in tier 3's chaos
#                    batch (its NIGHTLY_CHAOS list), the nightly run of each
#                    trunk tip. GitHub CI has no nightly run, so they run on
#                    the self-hosted CI runner alone.
#   dead-grace-long, maelstrom, maelstrom-sparse: the long chaos scenarios
#                    (780 s and 600 s), which tier 3 runs once each after its
#                    batch (ci-local.sh's NIGHTLY_LONG) and no push-started
#                    run takes.
#                    The table NIGHTLY_ONLY below holds the reason for each
#                    scenario of both lists. An entry of either list without
#                    one, a reason for a scenario neither lists, a scenario
#                    also in CHAOS_SUITES or on a GitHub leg, and one tier
#                    3's chaos part does not run each fail.
#   compat-*       — the mixed-version scenarios (ci-local.sh's COMPAT_SUITES,
#                    testing/interop/compat.sh), which tier 3 and its compat
#                    part run. The table NIGHTLY_COMPAT holds the reason for
#                    each, under the same rules: a scenario without a reason,
#                    a reason without a scenario, and one in tier 2's plan, on
#                    a GitHub leg or missing from the compat part's plan each
#                    fail. A tree with an empty COMPAT_SUITES runs none and
#                    has no such part, so there nothing is asked of the table.
#                    What GitHub does run is the check of their judge and
#                    release list (interop-checks), as a mapped step.
#
# Deliberate GitHub-only (NOT in the local run), with reason:
#   deb-install ubuntu22 on arm64 — the local host is x86_64 and cannot run an
#                    arm64 package. The GitHub leg installs the arm64 package
#                    and starts the daemon on an arm runner.
#
# GitHub-only, and outside this comparison altogether:
#   testing/check-pfsense-pkg.sh and testing/pfsense-install-smoke.sh: run
#                    by package-freebsd.yml, on trunk pushes, tags and pull
#                    requests, inside a FreeBSD VM that builds the pfSense
#                    packages. The local host has no FreeBSD VM and builds no
#                    pfSense package, and the step comparison covers ci.yml.
#   testing/windows/ — run by windows-installer-checks.yml, by hand only:
#                    each case installs the Windows service on a fresh Windows
#                    host, which only a GitHub-hosted runner gives. No push,
#                    pull request or tag starts it.
#
# Deliberately local-only, and outside this comparison altogether:
#   cross-check    — with --cross-check, ci-local.sh's build stage compiles
#                    the macOS, Windows and FreeBSD targets with zig as the C
#                    compiler (testing/cross-check/check.sh). GitHub CI has no such
#                    stage because it builds and tests on real macOS, Windows
#                    and FreeBSD runners. It is a build stage, not an
#                    integration suite, so nothing below compares it.
#   carried        — testing/check-carried.py, a static guard on this line,
#                    run by ci-local.sh's run_carried and by no ci.yml step.
#                    It reads the master commit last merged as the second
#                    parent of the newest merge on HEAD's first-parent line;
#                    GitHub's shallow checkout holds no merge, and a
#                    pull_request checkout is a merge with the pull request's
#                    head as its second parent, so it would read the wrong
#                    commit. It is not a suite, so the suite comparison
#                    leaves it out, and the step comparison lists it among
#                    the local-only stages.
#
# What is compared, and at what granularity:
#   chaos          — per scenario, plus its flags. GitHub fans each scenario
#                    into its own matrix leg carrying `scenario:` (and
#                    optionally `chaos_flags:`); local lists the same scenarios
#                    in CHAOS_SUITES as "display scenario flags". The `suite:`
#                    names differ cosmetically between runners and are ignored
#                    — `scenario:` is the identity.
#   deb-install    — per distro. GitHub splits into per-distro legs carrying
#                    `scenario:`, in a job of their own; local runs the same
#                    distro set in one suite, enumerated by ALL_SCENARIOS in
#                    deb-install/test.sh. A leg's `arch:` defaults to amd64,
#                    and only amd64 legs are compared with the local set, so
#                    an arm64 leg cannot stand in for a missing amd64 leg of
#                    the same distro. An arm64 leg must name a distro the
#                    local suite knows; any other arch is unidentifiable.
#   everything else — per suite name.
#
#   dns-resolver is the one leg still compared at leg granularity rather than
#   per scenario: it is a single leg and a single suite on both sides, and it
#   runs all of its scenarios internally. Its scenario list is NOT cross-checked.
#   On GitHub it is the one leg of a job of its own (it waits for the package
#   build), which the sweep across every job below finds like any other leg.
#
# The local suite set is discovered by sweeping ci-local.sh for *_SUITES arrays
# rather than from a hardcoded list of variable names, and every run_suite
# dispatch arm is then checked to have a backing array — a suite dispatched
# without one is invisible to a name-list sweep, which is how a real divergence
# went unnoticed.
#
# ── The steps, per tier ──
# Beyond the suites, every build, lint, guard and unit-test step GitHub runs
# on a push or a pull request must be a stage of `ci-local.sh --tier 2`, and
# every stage of that tier a step here, by the table STEPS below, which maps
# each GitHub job and step to the result ci-local.sh records for it. Tier 2
# is the tier GitHub mirrors: tier 1 runs only on the self-hosted CI runner, for
# branch pushes GitHub never sees, and tier 3 is its nightly run. A job this
# check does not know, a step in a known job that is neither mapped nor
# setup, a mapped step that is gone, a tier 2 stage no step maps to, and a
# mapped stage tier 2 does not run each fail it. So does an exception that
# no longer matches anything, so the lists below cannot outlive their
# reason. The exceptions, each only what one system cannot do:
#   GitHub-only jobs — android-check, test-macos, test-windows, windows-lint:
#                    native Android, macOS and Windows builds and tests. The
#                    build job's macOS, Windows and arm64 legs run its mapped
#                    steps on those platforms, and deb-package's arm64 leg
#                    builds the arm64 package.
#   GitHub-only steps — the test job's retry-flake report: nextest's ci
#                    profile retries a failing test, and the self-hosted CI runner
#                    has no nextest until its host installs it; local CI runs
#                    nextest's default profile, which does not retry.
#                    The build job's Build, the native release build of its
#                    arm64, macOS and Windows legs. It must not run on
#                    ubuntu-latest, which this check enforces: there the .deb
#                    (deb-package, deb-build locally) is the release build.
#                    The ci-parity job's test of
#                    .github/scripts/ensure-ubuntu-archive.sh, the helper the
#                    host apt steps of GitHub runners run; local CI runs no
#                    host apt step.
#   Local-only stages — cross-check-*: zig compiles of the macOS, Windows
#                    and FreeBSD targets, which GitHub builds on their own
#                    runners. carried: the carried-test guard, which needs
#                    the full history GitHub's checkout lacks (above). Next
#                    builds no real-node walks, so its tier 2 has neither
#                    root-explorers nor mutations-explorers, which master
#                    lists here as run at the self-hosted CI runner's tier 2
#                    only.
#
# ── What each step runs ──
# A name says nothing about a command, so each mapped step must also contain
# the command fragments the table CMDS lists for it, each taken from what
# ci-local.sh runs for the step's result (the script, or the cargo command
# line with its features). The suite jobs get the same check through the
# table SUITE_CMDS: each kind of matrix leg has the step that runs its
# suite, under the `if:` that selects that kind, with the fragments of the
# suite's script. Only real command text counts: a fragment holding `=` may
# be in the step's env or its run lines, any other only in its run lines,
# less comments and less echo lines that write no GitHub file. A mapped step
# or leg kind with no entry fails, as does a missing fragment and anything
# that keeps the command from failing the step or from running at all: a
# `||` whose right side is not a test or a failing exit, an `exit 0` or a
# bare `exit`, a command behind `:` or `true`, an `if false`, a pipe after
# the command when the step's shell has no pipefail, `--no-run` or `--list`
# on a test command, a constant-false `if:` (or a conjunction with one) and
# a `continue-on-error:` on the step or its job.
#
# No step of any workflow started by a push or a pull request may run the
# real-node walks: fips-mesh's explorers feature (in any form of
# --features list), a test run with --all-features, or
# FIPS_MUTATION_EXPLORERS. That covers ci.yml and the package workflows; a
# step's matrix values are put in place before the match, so a feature
# supplied from a matrix is caught too. The fips-mesh crate's real-node walks
# and the mutation lane's explorer lines run at the self-hosted CI runner's tier
# 2 only (ci-local.sh --tier 2).
#
# Matching by fragment has limits this check does not close: a command can
# keep every fragment and still be made to run nothing by shell this check
# does not parse (a function, a heredoc, an alias), and a test filter can
# narrow what runs. Review of a CI change still has to read it.
#
# Exit 0 = parity clean. Exit 1 = unexpected divergence. Exit 2 = the guard
# could not run (missing file or missing dependency); never treated as a pass.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CI_LOCAL="$SCRIPT_DIR/ci-local.sh"
CI_YML="$PROJECT_ROOT/.github/workflows/ci.yml"
DEB_TEST="$SCRIPT_DIR/deb-install/test.sh"
RPM_TEST="$SCRIPT_DIR/rpm-install/test.sh"

# Deliberate local-only allowlist (suites intentionally absent from GitHub).
ALLOWLIST="tor-socks5 tor-directory nostr-open-discovery agreement-break"

for f in "$CI_LOCAL" "$CI_YML" "$DEB_TEST" "$RPM_TEST"; do
    if [[ ! -f "$f" ]]; then
        echo "check-ci-parity: missing file: $f" >&2
        exit 2
    fi
done

if ! command -v python3 >/dev/null 2>&1; then
    echo "check-ci-parity: python3 not found; cannot verify CI parity" >&2
    exit 2
fi
if ! python3 -c "import yaml" >/dev/null 2>&1; then
    echo "check-ci-parity: python3 module 'yaml' not found; cannot verify CI parity" >&2
    echo "check-ci-parity: install it with 'pip3 install pyyaml'" >&2
    exit 2
fi

python3 - "$CI_LOCAL" "$CI_YML" "$DEB_TEST" "$RPM_TEST" "$ALLOWLIST" <<'PY'
import re
import sys

import yaml

ci_local_path, ci_yml_path, deb_test_path, rpm_test_path, allowlist_raw = sys.argv[1:6]
allowlist = set(allowlist_raw.split())

with open(ci_local_path, encoding="utf-8") as fh:
    local_src = fh.read()
with open(deb_test_path, encoding="utf-8") as fh:
    deb_src = fh.read()
with open(rpm_test_path, encoding="utf-8") as fh:
    rpm_src = fh.read()


def bash_array_entries(var):
    """Full entries of a bash array, in order, quotes stripped."""
    m = re.search(rf"^{var}=\((.*?)\)", local_src, re.MULTILINE | re.DOTALL)
    if not m:
        return []
    body = m.group(1)
    quoted = re.findall(r'"([^"]*)"', body)
    if quoted:
        return [e.strip() for e in quoted if e.strip()]
    return [tok for tok in body.split() if tok.strip()]


def discovered_arrays():
    """Every *_SUITES array in ci-local.sh, by name.

    Swept rather than hardcoded: a suite whose array is not on a fixed list
    would otherwise be invisible to this guard.
    """
    return {
        name + "_SUITES": bash_array_entries(name + "_SUITES")
        for name in re.findall(r"^([A-Z_]+)_SUITES=\(", local_src, re.MULTILINE)
    }


arrays = discovered_arrays()

# ── Local side ───────────────────────────────────────────────────────────────
# Chaos: "display scenario flags" — compare the scenario and its flags.
local_chaos = {}
for entry in arrays.get("CHAOS_SUITES", []):
    parts = entry.split()
    if len(parts) < 2:
        continue
    local_chaos[parts[1]] = " ".join(parts[2:])

# deb-install: one local suite that runs the distro set enumerated in its script.
m = re.search(r'^ALL_SCENARIOS="([^"]*)"', deb_src, re.MULTILINE)
local_deb = set(m.group(1).split()) if m else set()
# rpm-install: likewise, per scenario, enumerated by ALL_SCENARIOS in its script.
m = re.search(r'^ALL_SCENARIOS="([^"]*)"', rpm_src, re.MULTILINE)
local_rpm = set(m.group(1).split()) if m else set()

# Everything else: suite names, with NAT stored bare and prefixed at use.
local = set()
for name, entries in arrays.items():
    if name in ("CHAOS_SUITES", "DEB_INSTALL_SUITES", "RPM_INSTALL_SUITES",
                "COMPAT_SUITES"):
        continue
    names = [e.split()[0] for e in entries]
    if name == "NAT_SUITES":
        local |= {f"nat-{n}" for n in names}
    else:
        local |= set(names)

# ── GitHub side ──────────────────────────────────────────────────────────────
with open(ci_yml_path, encoding="utf-8") as fh:
    doc = yaml.safe_load(fh)

# Sweep every job's matrix rather than one named job: the install legs live in
# a job of their own so the rest of the integration matrix does not wait on the
# package build, and a guard keyed to a job name reports them as local-only the
# moment they move. Identity comes from the leg's own fields, so where a leg
# lives does not matter; a leg deleted from every job still shows up as
# local-only, because the local side is the reference.
include = []
for job in (doc.get("jobs") or {}).values():
    legs = (((job.get("strategy") or {}).get("matrix") or {}).get("include") or [])
    if isinstance(legs, list):
        include += [leg for leg in legs if isinstance(leg, dict)]
if not include:
    print("check-ci-parity: no matrix include: found in any job of "
          f"{ci_yml_path}; cannot verify CI parity", file=sys.stderr)
    sys.exit(2)
github_chaos, github_deb, github_rpm, github = {}, set(), set(), set()
# Deliberate GitHub-only install legs on another architecture, by distro. Kept
# out of github_deb: were they in it, deleting the amd64 leg of a distro that
# also has an arm64 leg would leave the distro in the set and pass.
github_deb_extra = {}
malformed = []
for leg in include:
    if "suite" not in leg and "scenario" not in leg:
        continue
    kind = str(leg.get("type", ""))
    if kind == "rpm-install":
        if "scenario" not in leg:
            malformed.append(f"{leg.get('suite', '(unnamed leg)')} has type "
                             "rpm-install but no scenario:")
            continue
        github_rpm.add(str(leg["scenario"]))
        continue
    if kind in ("chaos", "deb-install"):
        # scenario: is the identity for these; suite: is cosmetic.
        if "scenario" not in leg:
            malformed.append(f"{leg.get('suite', '(unnamed leg)')} has type "
                             f"{kind} but no scenario:")
            continue
        if kind == "chaos":
            github_chaos[str(leg["scenario"])] = str(leg.get("chaos_flags", ""))
            continue
        arch = str(leg.get("arch", "amd64"))
        if arch == "amd64":
            github_deb.add(str(leg["scenario"]))
        elif arch == "arm64":
            github_deb_extra.setdefault(arch, set()).add(str(leg["scenario"]))
        else:
            malformed.append(f"deb-install leg {leg['scenario']} has arch "
                             f"{arch}, which is neither amd64 nor arm64")
    elif "suite" in leg:
        github.add(str(leg["suite"]))
    else:
        malformed.append(f"leg with scenario {leg['scenario']} has no suite: "
                         f"and no chaos/deb-install type")

# ── Dispatch cross-check: every run_suite arm needs a backing array ──────────
# A suite dispatched without an array is invisible to the sweep above, so the
# guard would report it as GitHub-only forever without ever naming the cause.
body = re.search(r"^run_suite\(\).*?^\}", local_src, re.MULTILINE | re.DOTALL)
dispatch_uncovered = []
if body is None:
    print("check-ci-parity: could not locate run_suite() in ci-local.sh", file=sys.stderr)
    sys.exit(2)

# Arms sit at one fixed indentation inside the case block. Pin to it, taken from
# the first arm rather than assumed, so a body line that happens to end in ')'
# cannot be read as an arm.
arm_re = re.compile(r"^([ \t]+)['\"]?([a-z0-9|*_.-]+)['\"]?\)", re.MULTILINE)
first = arm_re.search(body.group(0))
if first is None:
    print("check-ci-parity: no dispatch arms found in run_suite()", file=sys.stderr)
    sys.exit(2)

indent = first.group(1)
# An arm-shaped line at a different indent is not skipped silently: it would
# make this check quietly stop covering a suite, which is the failure mode the
# check exists to prevent.
odd_arms = [
    m.group(2) for m in arm_re.finditer(body.group(0)) if m.group(1) != indent
]
if odd_arms:
    print("check-ci-parity: run_suite has arm-shaped lines at an unexpected "
          f"indent, so the dispatch check cannot be trusted: {', '.join(odd_arms)}",
          file=sys.stderr)
    sys.exit(2)
known = (set(local) | set(local_chaos) | local_deb | local_rpm
         | {e.split()[0] for e in arrays.get("DEB_INSTALL_SUITES", [])}
         | {e.split()[0] for e in arrays.get("RPM_INSTALL_SUITES", [])})
for m in arm_re.finditer(body.group(0)):
    if m.group(1) != indent:
        continue
    for arm in m.group(2).split("|"):
        if arm == "*":
            continue              # the unknown-suite error arm, not a suite
        if arm == "chaos-*":
            # Dispatches any chaos-<name> through a fallback, so its vocabulary
            # is unbounded; the chaos scenario comparison covers it instead.
            continue
        if arm == "compat-*":
            # Dispatches the names COMPAT_SUITES lists and refuses the rest;
            # the nightly-only comparison below covers those.
            continue
        if arm not in known:
            dispatch_uncovered.append(arm)

# ── Diff ─────────────────────────────────────────────────────────────────────
local_cmp = {n for n in local if n not in allowlist}

local_only = sorted(local_cmp - github)
github_only = sorted(github - local_cmp)
chaos_local_only = sorted(set(local_chaos) - set(github_chaos))
chaos_github_only = sorted(set(github_chaos) - set(local_chaos))
chaos_flag_drift = sorted(
    (s, local_chaos[s], github_chaos[s])
    for s in set(local_chaos) & set(github_chaos)
    if local_chaos[s] != github_chaos[s]
)
deb_local_only = sorted(local_deb - github_deb)
deb_github_only = sorted(github_deb - local_deb)
# An extra-arch leg for a distro the local suite does not know is still drift.
deb_github_only += sorted(
    f"{d} ({arch})"
    for arch, distros in github_deb_extra.items()
    for d in distros - local_deb
)

rpm_local_only = sorted(local_rpm - github_rpm)
rpm_github_only = sorted(github_rpm - local_rpm)

# ── Nightly-only chaos scenarios ─────────────────────────────────────────────
# By display name, each with why it runs only in the nightly run: ci-local.sh's
# NIGHTLY_CHAOS and NIGHTLY_LONG. GitHub CI has no nightly run, so these are the one place the two runners' chaos sets
# differ on purpose.
NIGHTLY_ONLY = {
    "dual-udp-flap": "missed its ceiling by tens of ms under load; its interface "
        "binding is also exercised by forward-only and two-bound-udp",
    "two-bound-udp-bulk": "its finds came from repeated stability runs, not "
        "from a per-push gate",
    "churn-mixed-10": "beyond both ends of each edge agreeing, a pass means "
        "only that the mesh formed and nobody errored, on thresholds "
        "calibrated from 14 runs; its finds came from development runs",
    "congestion-stress": "176 recorded runs met none of its criteria, cause "
        "unknown",
    "dead-grace-long": "780 s, because it holds a path down past the 600 s "
        "grace of a Dead path; the longest scenario a push starts is 300 s",
    "maelstrom": "600 s, twice the longest scenario a push starts, and it "
        "asserts nothing beyond the default error ceiling",
    "maelstrom-sparse": "600 s with 50 nodes, and it asserts nothing beyond "
        "the default error ceiling",
}
nightly_problems = []
local_nightly = {}
for array in ("NIGHTLY_CHAOS", "NIGHTLY_LONG"):
    for entry in bash_array_entries(array):
        parts = entry.split()
        if len(parts) >= 2:
            local_nightly[parts[0]] = (array, parts[1], " ".join(parts[2:]))
chaos_displays = {e.split()[0] for e in arrays.get("CHAOS_SUITES", [])}
for name, (array, scenario, flags) in sorted(local_nightly.items()):
    if name not in NIGHTLY_ONLY:
        nightly_problems.append(f"{name} is in ci-local.sh's {array} but has no "
                                "entry in NIGHTLY_ONLY (add one with its reason)")
    if name in chaos_displays:
        nightly_problems.append(f"{name} is in both {array} and CHAOS_SUITES, so "
                                "tier 2 runs it too")
    if scenario in github_chaos and github_chaos[scenario] == flags:
        nightly_problems.append(f"{name} is nightly-only but a GitHub leg runs scenario "
                                f"{scenario} on every push")
for name in sorted(set(NIGHTLY_ONLY) - set(local_nightly)):
    nightly_problems.append(f"NIGHTLY_ONLY names {name}, which neither NIGHTLY_CHAOS "
                            "nor NIGHTLY_LONG in ci-local.sh lists")

# ── Nightly-only mixed-version scenarios ─────────────────────────────────────
# Each entry of ci-local.sh's COMPAT_SUITES, with why it runs only in the
# nightly run. All of them also need the last two releases' binaries, which
# take about 6 minutes to build where none are kept.
NIGHTLY_COMPAT = {
    "compat-one-way": "42 pairs of daemons at three runs a cell",
    "compat-redial": "42 pairs, each about 137 s, because a link must age past "
        "its first rekey and then be given up",
    "compat-redial-single": "36 pairs, each about 137 s, for the same reason",
    "compat-second-transport": "42 pairs, each watched for 60 s",
    "compat-restart": "15 pairs, each about 95 s",
    "compat-mesh": "a four-node mesh through a rekey of every pair, about 370 s",
    "compat-mesh-reversed": "the same mesh in the other order, about 370 s",
}
compat_problems = []
if "COMPAT_SUITES" not in arrays:
    compat_problems.append("ci-local.sh has no COMPAT_SUITES array; a tree with no "
                           "mixed-version scenarios sets it to ()")
local_compat = arrays.get("COMPAT_SUITES", [])
for name in local_compat:
    if name not in NIGHTLY_COMPAT:
        compat_problems.append(f"{name} is in ci-local.sh's COMPAT_SUITES but has no "
                               "entry in NIGHTLY_COMPAT (add one with its reason)")
    if name in github:
        compat_problems.append(f"{name} is nightly-only but a GitHub leg runs it on "
                               "every push")
if local_compat:
    for name in sorted(set(NIGHTLY_COMPAT) - set(local_compat)):
        compat_problems.append(f"NIGHTLY_COMPAT names {name}, which COMPAT_SUITES in "
                               "ci-local.sh does not list")

# ── Steps, per tier ──────────────────────────────────────────────────────────
import fnmatch
import subprocess

# Per job, each work step (by name, or by its run line when it has none) and
# the result ci-local.sh records for the same work.
STEPS = {
    "ci-parity": {
        "Check local and GitHub runners cover the same work": "ci-parity",
        "Check test log matchers against the strings the crate sources emit": "log-strings",
        "Check the interop zero checks against the levels their lines are logged at": "log-levels",
        "Check the mixed-version scenarios' release list and judge": "interop-checks",
        "Check no tested function's exit status is a log call's": "trailing-log",
        "Check the chaos draws do not depend on Python's hash seed": "sim-schedule",
        "Check the chaos path assertions against planted input": "sim-assertions",
        "Check the chaos compose file pins each node's worker pools": "sim-compose",
        "Check nothing resolves the shared mutable test image": "image-scoping",
        "Check every action is pinned to a commit SHA": "action-pins",
        "Check every CI base image is pinned by digest": "base-pins",
        "Check every source comment resolves in-repo": "comment-refs",
        "Check committed text names no internal infrastructure": "internal-refs",
        "Check every ignored test against its inventory": "ignored-tests",
        "Check no non-test code uses std 64-bit atomics": "portable-atomics",
        "Check the Nostr machine guard against its fixtures": "nostr-machine",
        "Check the Nostr machine names nothing outside its fence": "nostr-machine",
        "Check no bind-mount source comes from a bare mktemp": "mount-tmpdir",
        "Check every CI container, network and volume carries the run label": "ci-labels",
        "Check every directory carries a README.md": "readmes",
        "Check the OpenWrt package's shell scripts with shellcheck": "shellcheck",
        "Check the release signing scripts with a throwaway key": "release-signing",
        "Check the release key and its published fingerprint": "release-key",
        "Check the Docker Hub mirror helper": "docker-mirror",
        "Run convergence-gate unit tests": "wait-converge",
        "Run NAT lab relay start and guard unit tests": "relay-verdict",
        "Run container start retry unit tests": "docker-run",
        "Run image build retry unit tests": "retry-build",
        "Check the package versions derived for tags and branches": "package-versions",
        "Check the flaky-test reporter against its fixtures": "nextest-flaky",
        "Check the node test groups guard against its fixtures": "node-test-groups",
        "Check every socket node test module is in its nextest group": "node-test-groups",
        "Check the mutation lane's job pool against its cases": "mutation-pool",
        "Check the glibc floor check against its cases": "glibc-floor",
        "Check ci-local.sh's argument handling": "ci-args",
        "Check ci-local.sh's plan check against planted results": "ci-plan",
        "Check ci-local.sh's integration lanes against planted lanes": "ci-lanes",
        "Check the parity check against planted divergences": "ci-parity-test",
        "Check the firewall suite's table check against its cases": "fw-table",
        "Check the chaos veth host-command bound against its cases": "veth-host",
        "Check the Node struct declares no NodeContext field": "node-context-guard",
    },
    "fmt": {"cargo fmt --check": "fmt"},
    "clippy": {
        "Check Cargo.lock matches the manifests": "lock-file",
        "cargo clippy --all-targets --all-features -- -D warnings": "clippy",
        "Clippy (default features)": "clippy-default-features",
        "Check the nostr clock and randomness ban against its fixture": "nostr-ban",
        "Clippy the no_std core library on its own": "core-fence-lib",
        "Clippy the no_std core and its tests on their own": "core-fence",
        "Clippy the no_std core's slow test suites": "core-fence-slow",
        "Document the no_std core with rustdoc warnings denied": "core-doc",
        "Check each workspace member builds on its own": "member-check",
        "Clippy the release build": "release-lint",
        "Build with the tick-body profiler enabled": "build-profiling",
    },
    "core-baremetal": {"Build the no_std core for bare-metal targets": "core-baremetal"},
    "build": {
        "Validate fips.nft syntax (Linux only)": "nft-syntax",
        "Build the integration binaries": "build-integration",
        "Build the integration test images": "build-integration",
    },
    "deb-package": {"Build the .deb in the pinned build container": "deb-build"},
    "test": {
        "Create an address-less interface for the presence probe": "addrless-iface",
        "Run unit tests": "unit-tests",
    },
    "test-core": {
        "Run the no_std core's tests on their own, with its slow suites": "core-fence-tests",
        "Run the known-defect lane": "known-defect",
    },
    "test-mutations": {"Run the mutation lane": "mutations"},
    "test-features": {
        "Create an address-less interface for the presence probe": "addrless-iface",
        "Run library tests with the optional root features enabled": "unit-tests-profiling",
        "Check the reach of the live map audit": "audit-reach",
    },
    "test-root": {
        "Run the root-only namespace tests": "root-tests",
        "Run interface-binding tests with privilege": "privileged-bind",
    },
    "test-release": {
        "Compile the library tests in release mode and run the leg-slot residue test":
            "release-test-compile",
    },
    "test-musl": {
        "Create an address-less interface for the presence probe": "addrless-iface-musl",
        "Run library tests": "musl-tests",
    },
}
# Steps that set a job up or report on it, in any job above: no work of their own.
SETUP = {
    "Install Python deps", "Install the pinned shellcheck", "Install system dependencies",
    "Install system dependencies (Linux only)", "Set SOURCE_DATE_EPOCH from git",
    "Set SOURCE_DATE_EPOCH from git (Unix)", "Set SOURCE_DATE_EPOCH from git (Windows)",
    "Install Rust toolchain", "Install Rust toolchain (+ bare-metal targets)",
    "Remove the runner image's own Rust toolchains", "Cache Cargo dependencies",
    "Restore the cargo cache", "Save the cargo cache", "Install llvm-ar", "Install cargo-nextest",
    "Remove a cached nextest report", "SHA-256 hashes (Linux)", "SHA-256 hashes (macOS)",
    "SHA-256 hashes (Windows)", "Stage the native API examples beside the integration binaries",
    "Upload Linux binary", "Publish test report (Checks tab)", "Publish test report (run summary)",
    "Resolve the builder image cache key", "Restore the builder image",
    "Check for a new builder image archive", "Save the builder image", "Upload the .deb",
    "Save the integration test images", "Upload the integration test images",
    "Restore the .deb build's dependency cache", "Make the .deb dependency cache readable",
    "Drop the workspace crates from the .deb dependency cache", "Save the .deb build's dependency cache",
    "Use Google's Docker Hub mirror",
}
# Jobs compared by suite above, and jobs only GitHub can run, with why.
SUITE_JOBS = {"openwrt-scripts", "tarball-install", "integration",
              "dns-resolver", "deb-install", "rpm-install"}
GITHUB_ONLY_JOBS = {
    "android-check": "native Android cross-builds",
    "test-macos": "native macOS unit tests",
    "test-windows": "native Windows unit tests",
    "windows-lint": "PowerShell lint on a Windows runner",
}
GITHUB_ONLY_STEPS = {
    ("test", "Report tests that passed only on retry"):
        "nextest's ci profile retries; the self-hosted CI runner has no nextest yet",
    ("build", "Build"):
        "native release builds on the arm64, macOS and Windows legs; on "
        "ubuntu-latest the .deb build (deb-build) is the release build",
    ("ci-parity", "Check the Ubuntu archive helper on a stripped image"):
        "the helper serves the host apt steps of GitHub runners; local CI "
        "runs no host apt step",
}
LOCAL_ONLY = {
    "cross-check-*": "zig compiles of targets GitHub builds natively",
}
LOCAL_ONLY["carried"] = "reads the merged master from history GitHub's checkout lacks"

# Per job and step, as keyed in STEPS, what the step's command must contain:
# each fragment is taken from what ci-local.sh runs for the step's result, so
# a step that keeps its name but runs something else, or nothing, fails. A
# fragment counts only in real command text: one holding `=` in the step's
# env (as KEY=VALUE, with the job's and the workflow's) or its run lines, any
# other in its run lines alone, less comments and less echo or printf lines
# that write nothing to $GITHUB_ENV, $GITHUB_OUTPUT or $GITHUB_PATH. A mapped
# step with no entry here fails, as does an entry for a step STEPS does not
# map.
CMDS = {
    ("ci-parity", "Check local and GitHub runners cover the same work"):
        ["testing/check-ci-parity.sh"],
    ("ci-parity", "Check test log matchers against the strings the crate sources emit"):
        ["testing/check-log-strings.py"],
    ("ci-parity", "Check the interop zero checks against the levels their lines are logged at"):
        ["testing/interop/check-log-levels.py"],
    ("ci-parity", "Check the mixed-version scenarios' release list and judge"):
        ["testing/interop/releases.py --check", "testing/interop/releases.py --self-test",
         "testing/interop/binaries.sh --self-test", "testing/interop/judge.py --self-test",
         "testing/interop/checks.sh --rekey-controls"],
    ("ci-parity", "Check no tested function's exit status is a log call's"):
        ["testing/check-trailing-log.py"],
    ("ci-parity", "Check the chaos draws do not depend on Python's hash seed"):
        ["testing/check-chaos-schedule.py"],
    ("ci-parity", "Check the chaos path assertions against planted input"):
        ["testing/chaos/sim-assert-test.py", "testing/chaos/sim-links-test.py",
         "testing/chaos/sim-allowance-test.py"],
    ("ci-parity", "Check the chaos compose file pins each node's worker pools"):
        ["testing/chaos/sim-compose-test.py"],
    ("ci-parity", "Check nothing resolves the shared mutable test image"):
        ["testing/check-image-scoping.sh"],
    ("ci-parity", "Check every action is pinned to a commit SHA"):
        ["testing/check-action-pins.sh"],
    ("ci-parity", "Check every CI base image is pinned by digest"):
        ["testing/check-base-pins.sh"],
    ("ci-parity", "Check every source comment resolves in-repo"):
        ["testing/check-comment-refs.sh"],
    ("ci-parity", "Check committed text names no internal infrastructure"):
        ["testing/check-internal-refs.sh"],
    ("ci-parity", "Check every ignored test against its inventory"):
        ["testing/check-ignored-tests.py"],
    ("ci-parity", "Check no non-test code uses std 64-bit atomics"):
        ["testing/check-portable-atomics.py"],
    ("ci-parity", "Check the Nostr machine guard against its fixtures"):
        ["testing/nostr-machine/test.sh"],
    ("ci-parity", "Check the Nostr machine names nothing outside its fence"):
        ["testing/check-nostr-machine.py"],
    ("ci-parity", "Check no bind-mount source comes from a bare mktemp"):
        ["testing/check-mount-tmpdir.py"],
    ("ci-parity", "Check every CI container, network and volume carries the run label"):
        ["testing/check-ci-labels.py"],
    ("ci-parity", "Check every directory carries a README.md"):
        ["testing/check-readmes.py"],
    ("ci-parity", "Check the OpenWrt package's shell scripts with shellcheck"):
        ["testing/check-shellcheck.sh", "SHELLCHECK="],
    ("ci-parity", "Check the release signing scripts with a throwaway key"):
        ["packaging/signing/test-release-signing.sh"],
    ("ci-parity", "Check the release key and its published fingerprint"):
        ["testing/check-release-key.sh"],
    ("ci-parity", "Check the Docker Hub mirror helper"):
        [".github/scripts/test-docker-mirror.sh"],
    ("ci-parity", "Run convergence-gate unit tests"): ["testing/lib/wait-converge-test.sh"],
    ("ci-parity", "Run NAT lab relay start and guard unit tests"):
        ["testing/lib/relay-verdict-test.sh"],
    ("ci-parity", "Run container start retry unit tests"): ["testing/lib/docker-run-test.sh"],
    ("ci-parity", "Run image build retry unit tests"): ["testing/lib/retry-build-test.sh"],
    ("ci-parity", "Check the package versions derived for tags and branches"):
        ["testing/check-package-versions.sh"],
    ("ci-parity", "Check the flaky-test reporter against its fixtures"):
        ["testing/nextest-flaky/test.sh"],
    ("ci-parity", "Check the node test groups guard against its fixtures"):
        ["testing/node-test-groups/test.sh"],
    ("ci-parity", "Check every socket node test module is in its nextest group"):
        ["testing/check-node-test-groups.py"],
    ("ci-parity", "Check the mutation lane's job pool against its cases"):
        ["testing/mutations/pool-test.sh"],
    ("ci-parity", "Check the glibc floor check against its cases"): ["testing/glibc-floor/test.sh"],
    ("ci-parity", "Check ci-local.sh's argument handling"): ["testing/lib/ci-args-test.sh"],
    ("ci-parity", "Check ci-local.sh's plan check against planted results"):
        ["testing/lib/ci-plan-test.sh"],
    ("ci-parity", "Check ci-local.sh's integration lanes against planted lanes"):
        ["testing/lib/ci-lanes-test.sh"],
    ("ci-parity", "Check the parity check against planted divergences"):
        ["testing/lib/ci-parity-test.sh"],
    ("ci-parity", "Check the firewall suite's table check against its cases"):
        ["testing/firewall/table-check-test.sh"],
    ("ci-parity", "Check the chaos veth host-command bound against its cases"):
        ["testing/chaos/veth-host-test.sh"],
    ("ci-parity", "Check the Node struct declares no NodeContext field"):
        ["testing/check-node-context.sh"],
    ("fmt", "cargo fmt --check"): ["cargo fmt --check"],
    ("clippy", "Check Cargo.lock matches the manifests"): ["cargo tree --workspace --locked"],
    ("clippy", "cargo clippy --all-targets --all-features -- -D warnings"):
        ["cargo clippy --all-targets --all-features -- -D warnings"],
    ("clippy", "Clippy (default features)"): ["cargo clippy --all-targets -- -D warnings"],
    ("clippy", "Check the nostr clock and randomness ban against its fixture"):
        ["testing/nostr-ban/test.sh"],
    ("clippy", "Clippy the no_std core library on its own"):
        ["cargo clippy -p fips-core --lib -- -D warnings"],
    ("clippy", "Clippy the no_std core and its tests on their own"):
        ["cargo clippy -p fips-core --all-targets -- -D warnings"],
    ("clippy", "Clippy the no_std core's slow test suites"):
        ["cargo clippy -p fips-core --all-targets --features slow-tests -- -D warnings"],
    ("clippy", "Document the no_std core with rustdoc warnings denied"):
        ["RUSTDOCFLAGS=-D warnings", "cargo doc -p fips-core --no-deps"],
    ("clippy", "Check each workspace member builds on its own"):
        ["testing/check-members.sh"],
    ("clippy", "Clippy the release build"):
        ["cargo clippy --release -p fips-mesh --lib --bins -- -D warnings"],
    ("clippy", "Build with the tick-body profiler enabled"):
        ["cargo build --workspace --features profiling"],
    ("core-baremetal", "Build the no_std core for bare-metal targets"):
        ["testing/build-core-baremetal.sh"],
    ("build", "Validate fips.nft syntax (Linux only)"):
        ["nft -c -f packaging/common/fips.nft"],
    ("build", "Build the integration binaries"):
        ["cargo build --profile integration --features test-overrides --bins --examples"],
    ("build", "Build the integration test images"):
        ["docker build -t fips-test:latest testing/docker",
         "-f testing/docker/Dockerfile.app testing/docker"],
    ("deb-package", "Build the .deb in the pinned build container"):
        ["packaging/debian/build-deb-container.sh --output-dir"],
    ("test", "Create an address-less interface for the presence probe"):
        ["ip link add fips-probe0 type dummy", "ip link set fips-probe0 addrgenmode none",
         "FIPS_TEST_ADDRLESS_IFACE=fips-probe0", "FIPS_TEST_REQUIRE_FIXTURES=1"],
    ("test", "Run unit tests"): ["cargo nextest run --all"],
    ("test-core", "Run the no_std core's tests on their own, with its slow suites"):
        ["cargo test -p fips-core --features slow-tests"],
    ("test-core", "Run the known-defect lane"): ["testing/known-defect-lane.sh"],
    ("test-mutations", "Run the mutation lane"): ["testing/mutations/run.sh"],
    ("test-features", "Create an address-less interface for the presence probe"):
        ["ip link add fips-probe0 type dummy", "ip link set fips-probe0 addrgenmode none",
         "FIPS_TEST_ADDRLESS_IFACE=fips-probe0", "FIPS_TEST_REQUIRE_FIXTURES=1"],
    ("test-features", "Run library tests with the optional root features enabled"):
        ["FIPS_AUDIT_REACH=", "cargo test -p fips-mesh --lib --features profiling,test-overrides"],
    ("test-features", "Check the reach of the live map audit"):
        ["testing/check-audit-reach.py"],
    ("test-root", "Run the root-only namespace tests"): ["testing/root-tests.sh"],
    ("test-root", "Run interface-binding tests with privilege"):
        ["FIPS_TEST_PRIVILEGED=1", "transport::ethernet transport::sockbuf",
         "test result: ok\\. [1-9][0-9]* passed;"],
    ("test-release", "Compile the library tests in release mode and run the leg-slot residue test"):
        ["RESIDUE_TEST=peer::handshake::tests::take_leg_leaves_no_session_keys_in_the_slot_it_empties",
         "cargo test --profile integration --lib -- --exact",
         "test result: ok\\. 1 passed;"],
    ("test-musl", "Create an address-less interface for the presence probe"):
        ["ip link add fips-probe0 type dummy", "ip link set fips-probe0 addrgenmode none",
         "FIPS_TEST_ADDRLESS_IFACE=fips-probe0", "FIPS_TEST_REQUIRE_FIXTURES=1"],
    ("test-musl", "Run library tests"): ["cargo test --lib --target x86_64-unknown-linux-musl"],
}
import glob
import os

# Per job and suite step, for the jobs compared by suite above: the kind of
# matrix leg (its type:, or None for a job whose legs carry none) the step
# runs the suite for, the if: that selects that kind (None for none), and the
# fragments of what ci-local.sh runs for the suite. Every kind of leg in a
# suite job must have its step here, so a leg cannot keep its name in the
# matrix while the step that runs it changes, empties or never runs.
SUITE_CMDS = {
    ("openwrt-scripts", "Run the OpenWrt maintainer-script scenarios"):
        (None, None, ["bash testing/openwrt/maintainer-scripts-test.sh"]),
    ("tarball-install", "Run the systemd tarball upgrade scenarios"):
        (None, None, ["bash testing/tarball-install/test.sh"]),
    ("integration", "Run ping test (static)"):
        ("static", "matrix.type == 'static'",
         ["bash testing/static/scripts/ping-test.sh ${{ matrix.topology }}"]),
    ("integration", "Run firewall baseline integration test"):
        ("firewall", "matrix.type == 'firewall'",
         ["bash testing/firewall/test.sh --skip-build"]),
    ("integration", "Run interface binding integration test"):
        ("iface-binding", "matrix.type == 'iface-binding'",
         ["bash testing/iface-binding/test.sh --skip-build"]),
    ("integration", "Run chaos scenario"):
        ("chaos", "matrix.type == 'chaos'",
         ["bash testing/chaos/scripts/chaos.sh ${{ matrix.scenario }} ${{ matrix.chaos_flags }}"]),
    ("integration", "Run NAT lab scenario"):
        ("nat", "matrix.type == 'nat'",
         ["bash testing/nat/scripts/nat-test.sh ${{ matrix.scenario }}"]),
    ("integration", "Run STUN fault-injection test"):
        ("stun-faults", "matrix.type == 'stun-faults'",
         ["bash testing/nat/scripts/stun-faults-test.sh"]),
    ("integration", "Run gateway test"):
        ("gateway", "matrix.type == 'gateway'",
         ["FIPS_GW_EVIDENCE_DIR=", "bash testing/static/scripts/gateway-test.sh"]),
    ("integration", "Run medium-change test"):
        ("medium-change", "matrix.type == 'medium-change'",
         ["bash testing/medium-change/scripts/test.sh"]),
    ("integration", "Run native-api test"):
        ("native-api", "matrix.type == 'native-api'", ["bash testing/native-api/test.sh"]),
    ("integration", "Run mDNS LAN discovery test"):
        ("mdns", "matrix.type == 'mdns'", ["bash testing/mdns/test.sh"]),
    ("dns-resolver", "Run dns-resolver test"):
        (None, None, ['bash testing/dns-resolver/test.sh --deb "$deb"']),
    ("deb-install", "Run deb-install scenario"):
        ("deb-install", None,
         ['bash testing/deb-install/test.sh --deb "$deb" ${{ matrix.scenario }}']),
    ("rpm-install", "Run rpm-install scenario"):
        ("rpm-install", None,
         ['bash testing/rpm-install/test.sh --deb "$deb" ${{ matrix.scenario }}']),
}
# What no step may run, in any job of any workflow a push or a pull request
# starts, mapped or not: fips-mesh's real-node walks run at the
# self-hosted CI runner's tier 2 only (ci-local.sh --tier 2) on a tree that
# builds them, which next does not, never on GitHub. Matched against the
# step's env, run lines and action inputs, with each matrix leg's values put
# in place.
FORBIDDEN = [
    (re.compile(r"\bcargo\s+(\+\S+\s+)?(test|nextest\s+run)\b.*--all-features"),
     "a test run with every feature, the explorers among them"),
    (re.compile(r"FIPS_MUTATION_EXPLORERS"), "the mutation lane's explorer lines"),
]
# A --features (or -F) list, bare, quoted, comma- or space-separated.
FEATURES = re.compile(r"""(?:--features(?:=|\s+)|(?<!\S)-F\s*)("[^"]*"|'[^']*'|\S+)""")
# What may follow `||` and still leave the step able to fail: a test (the
# second half of an if condition), or a block or command that fails.
FAILING_OR = re.compile(r"\|\|(?!\s*(\[|test\b|!|false\b|exit\s+[1-9]|return\s+[1-9]"
                        r"|\{[^}]*\b(exit\s+[1-9]|false)\b))")
# Lines that skip the command outright: an exit that reports success, a
# command handed to : or true as arguments, a branch that never runs.
SKIPS = re.compile(r"\bexit(\s+0)?\s*(;|$)|^(:|true)\s+\S"
                   r"|\b(if|elif|while)\s+(false|!\s*true|!\s*:)\s*(;|$)"
                   r"|\buntil\s+(true|:)\s*(;|$)")
NEVER = re.compile(r"false|0|''|\"\"|!\s*true|null")
MATRIX_REF = re.compile(r"\$\{\{\s*matrix\.([\w-]+)\s*\}\}")


def env_text(env_maps):
    """The env a step sees, as KEY=VALUE lines, from the maps given."""
    return "\n".join(f"{k}={v}" for env in env_maps for k, v in (env or {}).items())


def run_text(run):
    """A run block's real command lines.

    Backslash continuations are joined and whitespace collapsed. Comment
    lines, trailing comments, and echo or printf lines that write to no
    GitHub file are dropped, so a fragment there does not count.
    """
    lines = []
    for line in re.sub(r"\\\n\s*", " ", str(run or "")).splitlines():
        s = re.sub(r"\s+#.*$", "", line.strip())
        if not s or s.startswith("#"):
            continue
        if (re.match(r"(echo|printf)\b", s)
                and not re.search(r'>>?\s*"?\$\{?GITHUB_(ENV|OUTPUT|PATH)\b', s)):
            continue
        lines.append(" ".join(s.split()))
    return "\n".join(lines)


def never_runs(cond):
    """Whether an if: value is constant false, alone or in a conjunction."""
    if cond is False:
        return True
    s = str(cond).strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", s, re.DOTALL)
    s = (m.group(1) if m else s).strip().lower()
    parts = [s] if "||" in s else s.split("&&")
    return any(NEVER.fullmatch(p.strip().strip("()").strip()) for p in parts)


def bare_if(cond):
    """An if: value without ${{ }} and with its whitespace collapsed."""
    s = str(cond or "").strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", s, re.DOTALL)
    return " ".join((m.group(1) if m else s).split())


def legs_of(job):
    """Each matrix leg of a job as a dict, or one empty leg if it has none."""
    matrix = (job.get("strategy") or {}).get("matrix")
    if not isinstance(matrix, dict):
        return [{}]
    combos = [{}]
    for key, values in matrix.items():
        if key not in ("include", "exclude") and isinstance(values, list):
            combos = [dict(c, **{key: v}) for c in combos for v in values]
    include = [leg for leg in (matrix.get("include") or []) if isinstance(leg, dict)]
    return combos + include + [dict(c, **leg) for c in combos for leg in include]


def has_pipefail(wf, job, st, run):
    """Whether a pipe in the step's run block reports its first command's failure.

    GitHub runs `shell: bash` as bash -eo pipefail, and the default shell, or
    any other, without pipefail unless the script turns it on.
    """
    shell = (st.get("shell") or ((job.get("defaults") or {}).get("run") or {}).get("shell")
             or ((wf.get("defaults") or {}).get("run") or {}).get("shell") or "")
    return (str(shell).strip() == "bash"
            or bool(re.search(r"\bset\s+(-\w+\s+)*-\w*o\s+pipefail\b", str(run or ""))))


def step_faults(where, wf, job, st, frags):
    """Problems with a step that must run the given fragments and be able to fail."""
    out = []
    env = env_text([wf.get("env"), job.get("env"), st.get("env")])
    run = run_text(st.get("run"))
    pipefail = has_pipefail(wf, job, st, st.get("run"))
    for frag in frags:
        if frag not in (env + "\n" + run if "=" in frag else run):
            out.append(f"{where} does not run '{frag}'")
            continue
        for line in run.splitlines():
            if frag not in line:
                continue
            tail = line[line.index(frag) + len(frag):]
            if not pipefail and re.search(r"(?<!\|)\|(?!\|)", tail):
                out.append(f"{where} hides the exit status of '{frag}' behind a pipe, "
                           f"in a shell without pipefail: '{line}'")
            if (re.match(r"cargo (test|nextest run)\b", frag)
                    and re.search(r"(?<!\S)(--no-run|--list)\b", line)):
                out.append(f"{where} builds its tests but runs none: '{line}'")
    for line in run.splitlines():
        if FAILING_OR.search(line):
            out.append(f"{where} cannot fail: '{line}'")
        if SKIPS.search(line):
            out.append(f"{where} skips its command: '{line}'")
    for what, obj in (("step", st), ("job", job)):
        if never_runs(obj.get("if", True)):
            out.append(f"{where} never runs: its {what}'s if: is {obj.get('if')!r}")
        if obj.get("continue-on-error") not in (None, False):
            out.append(f"{where} cannot fail its run: its {what} has "
                       f"continue-on-error: {obj.get('continue-on-error')!r}")
    return out


step_problems = []
github_records = set()
seen_steps = set()
used_github_only = set()
used_cmds = set()  # CMDS entries a mapped step used


def forbid(where, text):
    """Record each forbidden pattern the text matches, against where, once."""
    found = [what for pat, what in FORBIDDEN if pat.search(text)]
    for line in text.splitlines():
        if not re.search(r"\bcargo\b", line):
            continue
        for m in FEATURES.finditer(line):
            names = re.split(r"[,\s]+", m.group(1).strip("\"'"))
            if any(n == "explorers" or n.endswith("/explorers") for n in names):
                found.append("fips-mesh's explorers feature")
    for what in dict.fromkeys(found):
        msg = f"{where} runs {what}, which only the nightly run may run"
        if msg not in step_problems:
            step_problems.append(msg)


def started_by_push(wf):
    """Whether a workflow runs on a push or a pull request."""
    on = wf.get("on", wf.get(True))
    names = on if isinstance(on, (list, dict)) else [on]
    return any(n in ("push", "pull_request", "pull_request_target") for n in names)


def forbid_workflow(wf, prefix):
    """Apply FORBIDDEN to every step of a workflow, leg by leg."""
    forbid(f"{prefix}the workflow's env", env_text([wf.get("env")]))
    for jid, job in (wf.get("jobs") or {}).items():
        forbid(f"{prefix}{jid}: the job's env", env_text([job.get("env")]))
        for st in job.get("steps") or []:
            inputs = "\n".join(str(v) for v in (st.get("with") or {}).values())
            text = "\n".join([env_text([st.get("env")]), run_text(st.get("run")),
                              run_text(inputs)])
            name = st.get("name") or (text.strip().splitlines() or [st.get("uses", "")])[0]
            for leg in legs_of(job):
                forbid(f"{prefix}{jid}: step '{name}'",
                       MATRIX_REF.sub(lambda m: str(leg.get(m.group(1), m.group(0))), text))


workflows_dir = os.path.dirname(ci_yml_path)
for path in sorted(glob.glob(f"{workflows_dir}/*.y*ml")):
    if os.path.samefile(path, ci_yml_path):
        forbid_workflow(doc, "")
        continue
    with open(path, encoding="utf-8") as fh:
        other = yaml.safe_load(fh) or {}
    if started_by_push(other):
        forbid_workflow(other, f"{os.path.basename(path)}: ")
for jid, job in (doc.get("jobs") or {}).items():
    if jid in SUITE_JOBS or jid in GITHUB_ONLY_JOBS:
        continue
    if jid not in STEPS:
        step_problems.append(f"job {jid} is in no list of this check (STEPS, SUITE_JOBS "
                             "or GITHUB_ONLY_JOBS), so nothing compares it")
        continue
    for st in job.get("steps") or []:
        key = st.get("name") or (str(st.get("run", "")).strip().splitlines() or [""])[0]
        if not key or (st.get("uses") and not st.get("name")):
            continue
        if key in SETUP:
            continue
        if (jid, key) in GITHUB_ONLY_STEPS:
            used_github_only.add((jid, key))
            continue
        if key in STEPS[jid]:
            github_records.add(STEPS[jid][key])
            seen_steps.add((jid, key))
            where = f"{jid}: mapped step '{key}'"
            if (jid, key) not in CMDS:
                step_problems.append(f"{where} has no entry in CMDS, so nothing checks "
                                     "what it runs")
                frags = []
            else:
                used_cmds.add((jid, key))
                frags = CMDS[(jid, key)]
            for p in step_faults(where, doc, job, st, frags):
                step_problems.append(p if "does not run" not in p
                                     else f"{p} ({STEPS[jid][key]} locally)")
        else:
            step_problems.append(f"{jid}: step '{key}' maps to no ci-local.sh result "
                                 "(add it to STEPS, or to an exception with its reason)")
for jid, steps in STEPS.items():
    for key in steps:
        if (jid, key) not in seen_steps and jid in (doc.get("jobs") or {}):
            step_problems.append(f"{jid}: mapped step '{key}' is no longer in ci.yml")
for jid in STEPS:
    if jid not in (doc.get("jobs") or {}):
        step_problems.append(f"job {jid} is mapped but no longer in ci.yml")
for jid, key in CMDS:
    if key not in STEPS.get(jid, {}):
        step_problems.append(f"{jid}: CMDS has an entry for '{key}', which STEPS does not map")

# The suite jobs: each kind of leg has the step that runs its suite, under
# the if: that selects that kind, and the step runs the suite's script.
suite_steps = 0
for jid in sorted(SUITE_JOBS):
    job = (doc.get("jobs") or {}).get(jid)
    if job is None:
        continue
    by_name = {st.get("name"): st for st in job.get("steps") or [] if st.get("name")}
    kinds = {(str(leg["type"]) if "type" in leg else None)
             for leg in legs_of(job) if leg}
    covered = set()
    for (sjid, key), (kind, cond, frags) in SUITE_CMDS.items():
        if sjid != jid:
            continue
        covered.add(kind)
        st = by_name.get(key)
        where = f"{jid}: suite step '{key}'"
        if st is None:
            step_problems.append(f"{where} is no longer in ci.yml")
            continue
        suite_steps += 1
        if bare_if(st.get("if")) != bare_if(cond):
            step_problems.append(f"{where} runs under if: {st.get('if')!r}, not "
                                 f"{cond!r}, so its legs do not all reach it")
        step_problems.extend(step_faults(where, doc, job, st, frags))
    for kind in sorted(kinds - covered, key=str):
        what = f"of type {kind}" if kind else "without a type:"
        step_problems.append(f"{jid}: legs {what} have no step in SUITE_CMDS, so "
                             "nothing checks what they run")
for (jid, key) in SUITE_CMDS:
    if jid not in SUITE_JOBS:
        step_problems.append(f"{jid}: SUITE_CMDS has an entry for '{key}', but {jid} "
                             "is not a suite job")
for k in GITHUB_ONLY_STEPS:
    if k not in used_github_only:
        step_problems.append(f"{k[0]}: GitHub-only step '{k[1]}' is no longer in ci.yml")
for jid in GITHUB_ONLY_JOBS:
    if jid not in (doc.get("jobs") or {}):
        step_problems.append(f"GitHub-only job {jid} is no longer in ci.yml")
# The build job's own release build is GitHub-only only off ubuntu-latest:
# there the .deb is the release build, as deb-build is locally, so a Build
# step that ran on that leg too would be work tier 2 does not do.
for st in ((doc.get("jobs") or {}).get("build") or {}).get("steps") or []:
    if st.get("name") == "Build":
        cond = str(st.get("if", ""))
        if not re.search(r"matrix\.os\s*!=\s*'ubuntu-latest'", cond):
            step_problems.append("build: step 'Build' runs on ubuntu-latest, where "
                                 "deb-build is the release build")

plan = subprocess.run(["bash", ci_local_path, "--tier", "2", "--plan"],
                      capture_output=True, text=True,
                      env={k: v for k, v in __import__("os").environ.items()
                           if k != "FIPS_CI_TIER"})
if plan.returncode != 0:
    print(f"check-ci-parity: ci-local.sh --tier 2 --plan failed: {plan.stderr.strip()}",
          file=sys.stderr)
    sys.exit(2)
tier2 = {l.strip() for l in plan.stdout.splitlines() if l.strip() and not l.startswith("#")}
if not tier2:
    print("check-ci-parity: ci-local.sh --tier 2 --plan listed nothing", file=sys.stderr)
    sys.exit(2)
suite_records = (set(local)
                 | {"chaos-" + e.split()[0] for e in arrays.get("CHAOS_SUITES", [])}
                 | {e.split()[0] for e in arrays.get("DEB_INSTALL_SUITES", [])}
                 | {e.split()[0] for e in arrays.get("RPM_INSTALL_SUITES", [])})
for name in sorted(set(local_compat) & tier2):
    compat_problems.append(f"{name} is nightly-only but tier 2 lists it")
local_steps = tier2 - suite_records - set(local_compat)
used_local_only = set()
for r in sorted(local_steps):
    for pat in LOCAL_ONLY:
        if fnmatch.fnmatch(r, pat):
            used_local_only.add(pat)
local_steps = {r for r in local_steps if not any(fnmatch.fnmatch(r, p) for p in LOCAL_ONLY)}
for r in sorted(local_steps - github_records):
    step_problems.append(f"tier 2 stage {r} has no GitHub step mapped to it")
for r in sorted(github_records - tier2):
    step_problems.append(f"GitHub runs the work of {r}, which ci-local.sh --tier 2 does not")
for pat in LOCAL_ONLY:
    if pat not in used_local_only:
        step_problems.append(f"local-only stage {pat} matches no tier 2 stage")

# Each nightly-only scenario must still be run by tier 3's chaos part, those
# of NIGHTLY_CHAOS in its batch.
part = subprocess.run(["bash", ci_local_path, "--tier", "3", "--part", "chaos", "--plan"],
                      capture_output=True, text=True,
                      env={k: v for k, v in __import__("os").environ.items()
                           if k != "FIPS_CI_TIER"})
if part.returncode != 0:
    print("check-ci-parity: ci-local.sh --tier 3 --part chaos --plan failed: "
          f"{part.stderr.strip()}", file=sys.stderr)
    sys.exit(2)
batched = {l.strip().split("-", 2)[2] for l in part.stdout.splitlines()
           if l.startswith("chaos-batch")}
planned = {l.strip() for l in part.stdout.splitlines()}
for name, (array, _, _) in sorted(local_nightly.items()):
    if array == "NIGHTLY_CHAOS" and name not in batched:
        nightly_problems.append(f"{name} is nightly-only but tier 3's chaos part does "
                                "not batch it")
    if array == "NIGHTLY_LONG" and f"chaos-{name}" not in planned:
        nightly_problems.append(f"{name} is nightly-only but tier 3's chaos part does "
                                "not run it")

# Each mixed-version scenario must still be run by tier 3's compat part, which
# a tree without any does not have.
if local_compat:
    part = subprocess.run(["bash", ci_local_path, "--tier", "3", "--part", "compat", "--plan"],
                          capture_output=True, text=True,
                          env={k: v for k, v in __import__("os").environ.items()
                               if k != "FIPS_CI_TIER"})
    if part.returncode != 0:
        print("check-ci-parity: ci-local.sh --tier 3 --part compat --plan failed: "
              f"{part.stderr.strip()}", file=sys.stderr)
        sys.exit(2)
    planned = {l.strip() for l in part.stdout.splitlines()}
    for name in local_compat:
        if name not in planned:
            compat_problems.append(f"{name} is nightly-only but tier 3's compat part "
                                   "does not run it")

problems = (local_only or github_only or chaos_local_only or chaos_github_only
            or chaos_flag_drift or deb_local_only or deb_github_only
            or rpm_local_only or rpm_github_only
            or dispatch_uncovered or malformed or step_problems or nightly_problems
            or compat_problems)

if problems:
    print("CI parity FAILED: the two runners do not cover the same work.\n")
    if local_only:
        print("  Suites local-only (in ci-local.sh, missing from ci.yml, "
              "not in the deliberate allowlist):")
        for n in local_only:
            print(f"    - {n}")
    if github_only:
        print("  Suites GitHub-only (in ci.yml, missing from the local default path):")
        for n in github_only:
            print(f"    - {n}")
    if chaos_local_only:
        print("  Chaos scenarios local-only:")
        for n in chaos_local_only:
            print(f"    - {n}")
    if chaos_github_only:
        print("  Chaos scenarios GitHub-only:")
        for n in chaos_github_only:
            print(f"    - {n}")
    if chaos_flag_drift:
        print("  Chaos scenarios whose flags differ between runners:")
        for name, lflags, gflags in chaos_flag_drift:
            print(f"    - {name}: local '{lflags}' vs GitHub '{gflags}'")
    if deb_local_only:
        print("  deb-install distros local-only:")
        for n in deb_local_only:
            print(f"    - {n}")
    if deb_github_only:
        print("  deb-install distros GitHub-only:")
        for n in deb_github_only:
            print(f"    - {n}")
    if rpm_local_only:
        print("  rpm-install scenarios local-only:")
        for n in rpm_local_only:
            print(f"    - {n}")
    if rpm_github_only:
        print("  rpm-install scenarios GitHub-only:")
        for n in rpm_github_only:
            print(f"    - {n}")
    if malformed:
        print("  Matrix legs this guard cannot identify:")
        for n in malformed:
            print(f"    - {n}")
    if nightly_problems:
        print("  Nightly-only chaos scenarios out of place:")
        for n in nightly_problems:
            print(f"    - {n}")
    if compat_problems:
        print("  Nightly-only mixed-version scenarios out of place:")
        for n in compat_problems:
            print(f"    - {n}")
    if step_problems:
        print("  Steps that do not match between ci.yml and ci-local.sh --tier 2:")
        for n in step_problems:
            print(f"    - {n}")
    if dispatch_uncovered:
        print("  run_suite dispatches these with no backing *_SUITES array, so "
              "this guard\n  cannot see them in the local set:")
        for n in dispatch_uncovered:
            print(f"    - {n}")
    print("\n  Resolve by adding the suite to the other runner, by giving a "
          "dispatchable\n  suite a *_SUITES array, or by adding it to the "
          "deliberate local-only\n  allowlist in check-ci-parity.sh with a "
          "stated reason.")
    sys.exit(1)

total = len(github) + len(github_chaos) + len(github_deb) + len(github_rpm)
print("CI parity OK: both runners cover the same work "
      "(allowlist: " + ", ".join(sorted(allowlist)) + ").")
print(f"  {len(github)} suites, {len(github_chaos)} chaos scenarios "
      f"(flags compared), {len(github_deb)} deb-install distros, "
      f"{len(github_rpm)} rpm-install scenarios "
      f"— {total} legs on each side.")
print(f"  {len(github_records)} build, lint, guard and unit-test results match "
      "ci-local.sh --tier 2, step for step.")
print(f"  {len(used_cmds)} mapped steps run what ci-local.sh runs for their result, "
      "and no step runs the explorers.")
print(f"  plus {len(local_nightly)} nightly-only chaos scenarios, run by tier 3 "
      f"alone ({', '.join(sorted(local_nightly))}).")
print(f"  plus {len(local_compat)} nightly-only mixed-version scenarios"
      + (", run by tier 3 alone." if local_compat else ": this tree has none."))
for arch, distros in sorted(github_deb_extra.items()):
    legs = "leg" if len(distros) == 1 else "legs"
    print(f"  plus {len(distros)} GitHub-only {arch} install {legs} "
          f"({', '.join(sorted(distros))}).")
print(f"  {suite_steps} suite steps run their suite's script for every kind of leg.")
sys.exit(0)
PY
