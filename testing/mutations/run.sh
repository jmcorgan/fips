#!/bin/bash
# ── Mutation lane ───────────────────────────────────────────────────────────
# Each break puts back the shape a real defect took in the node, or makes the
# smallest change that fixes a known defect. manifest.txt names, for each
# break, the tests it must turn red and the tests it must let pass.
#
# Every break is a switch: a variant of `Fault` in crates/fips-core/src/faults.rs,
# written in the code behind `node_fault!(Name)` and turned on for one
# process by FIPS_NODE_FAULTS=<Name>. Every line runs against one build of
# the tree as it stands, so the tree need not be clean.
#
# The script, in order:
#   1. A preflight over the sources and the manifest: every line names a
#      variant, and every variant has a manifest line and a `node_fault!`
#      site. The exception is the self-check's switches (SELF below):
#      neither may have a manifest line, and PlantedGreen may have no site.
#   2. The normal-build fence: builds the `fips` binary as a user would (or
#      reads FIPS_MUTATION_FENCE_BIN) and requires the name FIPS_NODE_FAULTS
#      to appear in it 0 times (not in
#      the explorer-only mode, below). Then
#      builds both library test binaries once with testing/lib/test-verdict.sh
#      and checks that every test the manifest or the self-check names
#      resolves. On a host whose build compiles no BLE transport (build.rs
#      sets `ble_available` for glibc Linux, Android and macOS), the fips-mesh
#      binary lists no test under transport::ble::, and then the lines whose
#      test is behind `ble_available` (BLE_ONLY below) are skipped, and their
#      count printed. Where transport::ble:: tests are listed, a BLE line
#      whose test does not resolve is a miss like any other. The tests only
#      fips-mesh's `explorers` feature compiles (EXPLORER_ONLY below)
#      are skipped the same way, by module, when the build lists none of the
#      module's tests: each skipped line's test must still be defined, as
#      `fn <name>(`, in its module's file, so a misspelled or renamed name
#      is a miss in every build. FIPS_MUTATION_EXPLORERS=1 builds with that
#      feature and skips none of them. FIPS_MUTATION_EXPLORERS=only builds
#      with it and runs those lines alone: every other line is skipped, the
#      fence is left to the plain lane on the same tree, and a manifest with
#      no such line fails before anything is built. The switches left with no
#      line to run are printed by name.
#   3. The self-check: each SELF entry runs its planted test with its switch
#      on and goes through the same `held` decision as a red manifest line
#      with no anchor; the decision must be the one SELF gives. PlantedRed's
#      test must be decided held, and PlantedGreen's, a test that passes,
#      must be decided not held. A wrong decision, or a run that leaves no
#      result, exits 1 before any manifest line runs. It runs through the
#      same pool, at the same width, as the lines below.
#   4. Every test the manifest names runs once with no switch and must pass,
#      unless testing/ignored-tests.txt marks it known-defect.
#   5. The switch lines, each test in its own process, classified with
#      testing/lib/test-verdict.sh.
# Steps 4 and 5 are one queue: the no-switch runs in manifest order, then
# each break's lines in manifest order. FIPS_MUTATION_JOBS of them run at
# once (pool.sh), but never two tests nextest's default profile puts in one
# test group of max-threads 1, and never one test beside itself: the group of
# every line comes from testing/check-node-test-groups.py --serial-groups,
# which reads .config/nextest.toml with the same filter parser the group
# guard uses. Each test's result is printed in queue order whatever order the
# tests end in, and each result is checked to name the crate, test and
# switch of the line it is printed for, so a result can never be scored
# against another line. A test whose job ends with no result is a miss.
#
# A `red` line holds when the test fails at the behaviour the break breaks:
#   - with no anchor, the class must be `defect` (the test's own `defect:`
#     assertion);
#   - with an anchor, the class must be `defect` or `unmarked`, and the anchor
#     must be a substring of the panic's first message line, or the panic
#     location must be at the anchor's `file:line`. An existing test that
#     predates the `defect:` marker is checked this way.
# A `pass` line holds when the test passes. `precondition`, `timeout` and
# `norun` never hold: a test that broke in setup or hung has not shown the
# break's effect.
#
# Environment:
#   FIPS_MUTATION_TIMEOUT  seconds per test run (default 120)
#   FIPS_MUTATION_JOBS     how many tests run at once (default 1, today's
#                          serial run, which skips the group lookup). Any
#                          value but a positive integer exits 2. Local CI
#                          sets it for the plain lane only (MUTATION_JOBS in
#                          testing/ci-local.sh); GitHub's test-mutations job
#                          leaves the default.
#   FIPS_MUTATION_ONLY     run only the break of this name (for trying one)
#   FIPS_MUTATION_FENCE_BIN  a fips binary for the normal-build fence to read
#                          instead of building one; testing/ci-local.sh passes
#                          the one from the .deb its build stage made, which is
#                          what users install. A path that is not an
#                          executable exits 2. GitHub's test-mutations job
#                          starts before its package exists and builds its own,
#                          which the check treats the same.
#   FIPS_MUTATION_EXPLORERS  1 to build fips-mesh's library tests with
#                          its `explorers` feature and run every line; only
#                          to build with it and run just the lines whose
#                          test that feature compiles (EXPLORER_ONLY).
#                          testing/ci-local.sh uses only, as its own stage,
#                          with --explorers and at tiers 2 and 3 on a tree
#                          that builds the root explorer, which next does
#                          not; no GitHub workflow and no tier 1 run sets
#                          it. Any other value exits 2.
# FIPS_NODE_FAULTS from the caller's environment is ignored: the lane sets
# it per run.
#
# A TERM, INT or HUP while the lane's tests run stops every test the lane
# started (pool.sh's pool_stop) and exits 2. Before then (the preflight, the
# group lookup, the fence, the build) the lane sets no trap, and the signal's
# default action ends it.
#
# Exit 0 = every manifest line held. Exit 1 = a line missed, the preflight,
# the fence or the self-check failed, a test name did not resolve, a named
# test failed with no switch, or a test's job ended with no result. Exit 2 =
# the lane could not run (a build failed or named no binary, manifest or
# switch list unreadable, FIPS_MUTATION_JOBS not a positive integer, the
# group lookup failed) or was stopped by a signal while its tests ran.
# ─────────────────────────────────────────────────────────────────────────────
# pool.sh's pool_run calls lane_job, lane_key, lane_emit and
# self_emit by name, which shellcheck reads as unreachable (SC2317 under
# 0.9.0) or never invoked (SC2329 under 0.11.0, the version
# testing/install-shellcheck.sh pins).
# shellcheck disable=SC2317,SC2329
set -uo pipefail
unset FIPS_NODE_FAULTS

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MANIFEST="$SCRIPT_DIR/manifest.txt"
FAULTS="$PROJECT_ROOT/crates/fips-core/src/faults.rs"
INVENTORY="$PROJECT_ROOT/testing/ignored-tests.txt"
LIMIT="${FIPS_MUTATION_TIMEOUT:-120}"
JOBS="${FIPS_MUTATION_JOBS:-1}"
ONLY="${FIPS_MUTATION_ONLY:-}"
EXPLORERS="${FIPS_MUTATION_EXPLORERS:-}"

cd "$PROJECT_ROOT" || exit 2
case "$EXPLORERS" in
    "" | 1 | only) ;;
    *) echo "mutation-lane: FIPS_MUTATION_EXPLORERS takes 1 or only, not: $EXPLORERS" >&2; exit 2 ;;
esac
if [[ ! "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
    echo "mutation-lane: FIPS_MUTATION_JOBS takes a positive integer, not: $JOBS" >&2
    exit 2
fi
for f in "$MANIFEST" "$FAULTS" "$INVENTORY"; do
    [[ -r "$f" ]] || { echo "mutation-lane: cannot read $f" >&2; exit 2; }
done

# shellcheck source-path=SCRIPTDIR source=../lib/test-verdict.sh disable=SC1091
source "$SCRIPT_DIR/../lib/test-verdict.sh"
# shellcheck source-path=SCRIPTDIR source=pool.sh
source "$SCRIPT_DIR/pool.sh"

# The self-check: <switch> <decision held must give> <planted test>, each test
# under node::tests::settle::lane. Neither switch has a manifest line;
# PlantedGreen has no site, so its test passes and a red line run on it must
# be decided a miss.
SELF_TESTS="node::tests::settle::lane"
declare -a S_SWITCH=() S_WANT=() S_TEST=()
while read -r sw want name; do
    S_SWITCH+=("$sw"); S_WANT+=("$want"); S_TEST+=("$SELF_TESTS::$name")
done <<'SELF'
PlantedRed   yes a_planted_switch_reds_at_its_defect_assertion
PlantedGreen no  a_planted_test_that_passes
SELF

# The tests behind `ble_available`, skipped on a host that compiles no BLE
# transport: a name ending in `::` is a module prefix, any other one test.
# Each module is gated in its parent (crates/fips/src/node/tests/mod.rs,
# crates/fips/src/transport/mod.rs, crates/fips/src/transport/tests/conformance/mod.rs) and the test
# by its own attribute. A BLE line missing here reds on such a host, the
# loud direction.
BLE_ONLY=(
    "node::tests::ble::"
    "node::tests::ble_lifecycle::"
    "transport::ble::close_tests::"
    "transport::ble::lane_tests::"
    "transport::ble::retry_tests::"
    "node::tests::ble_queue::"
    "transport::conformance::ble::"
    "node::tests::settle::carry::the_ble_initiators_link_is_verified_before_any_responder_frame"
    "node::tests::settle::table::promote::a_promotion_on_a_ble_link_marks_it_at_the_initiator_and_at_the_responders_first_frame"
    "node::tests::settle::table::crossing::a_crossing_won_on_a_second_ble_link_relinks_the_mark"
    "node::tests::settle::table::remove::disconnect_on_a_ble_link_leaves_the_mark_as_its_cell_says"
    "node::tests::settle::table::remove::disconnect_on_a_ble_link_leaves_the_mark_as_its_cell_says_with_multipath_on"
    "node::tests::settle::crossing::a_reaped_ble_dial_leaves_the_channel_another_dial_in_flight_uses"
    "node::tests::settle::crossing::a_reaped_ble_dial_leaves_the_channel_another_dial_in_flight_uses_with_multipath_on"
)

# The fips-mesh tests only fips-mesh's `explorers` feature compiles:
# the module prefix (gated in crates/fips/src/node/tests/settle/explore/mod.rs), then
# the file that defines its tests.
EXPLORER_ONLY=(
    "node::tests::settle::explore::oracle:: crates/fips/src/node/tests/settle/explore/oracle.rs"
    "node::tests::settle::explore::parity:: crates/fips/src/node/tests/settle/explore/parity.rs"
)

# The manifest's lines: break, expectation, crate, test, anchor.
declare -a M_BREAK=() M_WANT=() M_CRATE=() M_TEST=() M_ANCHOR=()
while IFS=$'\t' read -r brk want crate test anchor; do
    [[ -z "$brk" || "$brk" == \#* ]] && continue
    M_BREAK+=("$brk"); M_WANT+=("$want"); M_CRATE+=("$crate")
    M_TEST+=("$test"); M_ANCHOR+=("${anchor:-}")
done <"$MANIFEST"
[[ ${#M_BREAK[@]} -gt 0 ]] || { echo "mutation-lane: the manifest names no test" >&2; exit 2; }

# The variants, from the `faults!` invocation in faults.rs: one name per
# line, followed by a comma.
mapfile -t VARIANTS < <(awk '
    /^faults! \{/ { on = 1; next }
    on && /^\}/ { exit }
    on && /^[[:space:]]+[A-Z][A-Za-z0-9]*,[[:space:]]*$/ { gsub(/[[:space:],]/, ""); print }
' "$FAULTS")
[[ ${#VARIANTS[@]} -gt 0 ]] || { echo "mutation-lane: no switch found in $FAULTS" >&2; exit 2; }

in_list() {
    local x="$1" y
    shift
    for y in "$@"; do [[ "$x" == "$y" ]] && return 0; done
    return 1
}
# The number of `node_fault!(<name>)` sites in the crates' Rust sources,
# outside comment lines.
sites() {
    grep -rhE --include='*.rs' "node_fault!\\($1\\)" crates 2>/dev/null \
        | grep -cvE '^[[:space:]]*//'
    return 0
}

misses=0
miss() {
    echo "mutation-lane: MISS $*"
    misses=$((misses + 1))
    return 0
}

# 1. The preflight.
for i in "${!M_BREAK[@]}"; do
    n=$((i + 1)) brk="${M_BREAK[$i]}"
    case "${M_WANT[$i]}" in red | pass) ;; *) miss "line $n: expectation ${M_WANT[$i]}" ;; esac
    in_list "$brk" "${VARIANTS[@]}" || miss "line $n: $brk is no variant of Fault"
    if in_list "$brk" "${S_SWITCH[@]}"; then
        miss "line $n: $brk is a self-check switch, which takes no manifest line"
    fi
done
for sw in "${S_SWITCH[@]}"; do
    in_list "$sw" "${VARIANTS[@]}" || miss "self-check switch $sw is no variant of Fault"
done
for v in "${VARIANTS[@]}"; do
    if [[ "$v" == PlantedGreen ]]; then
        [[ $(sites "$v") -eq 0 ]] || miss "PlantedGreen has a node_fault! site; it must have none"
        continue
    fi
    in_list "$v" "${S_SWITCH[@]}" && continue
    in_list "$v" "${M_BREAK[@]}" || miss "switch $v has no manifest line"
    [[ $(sites "$v") -gt 0 ]] || miss "switch $v has no node_fault! site"
done
if [[ $misses -gt 0 ]]; then
    echo "mutation-lane: $misses problem(s) in the preflight; no test was run"
    exit 1
fi

# In the explorer-only mode, the lines whose test is in an EXPLORER_ONLY
# module, by index; a manifest with none fails here, before any build, since
# a lane that runs nothing would otherwise pass.
declare -A PICKED=()
if [[ "$EXPLORERS" == only ]]; then
    for i in "${!M_BREAK[@]}"; do
        [[ "${M_CRATE[$i]}" == fips-mesh ]] || continue
        for entry in "${EXPLORER_ONLY[@]}"; do
            read -r prefix _ <<<"$entry"
            [[ "${M_TEST[$i]}" == "$prefix"* ]] && { PICKED[$i]=1; break; }
        done
    done
    if [[ ${#PICKED[@]} -eq 0 ]]; then
        echo "mutation-lane: no manifest line's test is an explorer walk; nothing to run"
        exit 1
    fi
fi

# The nextest test group of each self-check test and each manifest line, by
# index: S_GROUP/S_CAP and M_GROUP/M_CAP, - and 0 for none. Every line is
# looked up, whichever FIPS_MUTATION_ONLY or the explorer-only mode picks, so
# the lookup's own check, that each socket group matches some line, is made
# against the whole manifest. At width 1 nothing runs beside anything else,
# and the lookup is skipped.
declare -a S_GROUP=() S_CAP=() M_GROUP=() M_CAP=()
if [[ "$JOBS" -gt 1 ]]; then
    groups_out=$(mktemp "${TMPDIR:-/tmp}/mutation-groups.XXXXXX") || exit 2
    groups_rc=0
    for i in "${!S_TEST[@]}"; do printf 'fips-mesh\t%s\n' "${S_TEST[$i]}"; done >"$groups_out.in"
    for i in "${!M_BREAK[@]}"; do printf '%s\t%s\n' "${M_CRATE[$i]}" "${M_TEST[$i]}"; done >>"$groups_out.in"
    python3 "$PROJECT_ROOT/testing/check-node-test-groups.py" --serial-groups \
        <"$groups_out.in" 2>&1 >"$groups_out" || groups_rc=$?
    mapfile -t GROUP_LINES <"$groups_out"
    rm -f "$groups_out" "$groups_out.in"
    want_lines=$(( ${#S_TEST[@]} + ${#M_BREAK[@]} ))
    if [[ $groups_rc -ne 0 || ${#GROUP_LINES[@]} -ne $want_lines ]]; then
        echo "mutation-lane: the test-group lookup failed (exit $groups_rc, ${#GROUP_LINES[@]} of" \
            "$want_lines lines); not running $JOBS tests at once without it" >&2
        exit 2
    fi
    for i in "${!GROUP_LINES[@]}"; do
        IFS=$'\t' read -r g c <<<"${GROUP_LINES[$i]}"
        if (( i < ${#S_TEST[@]} )); then
            S_GROUP[i]="$g" S_CAP[i]="$c"
        else
            M_GROUP[i - ${#S_TEST[@]}]="$g" M_CAP[i - ${#S_TEST[@]}]="$c"
        fi
    done
    echo "mutation-lane: $JOBS tests at once, within the nextest test groups" \
        "(the self-check's ${#S_TEST[@]} tests and every manifest line)"
else
    for i in "${!S_TEST[@]}"; do S_GROUP[i]=- S_CAP[i]=0; done
    for i in "${!M_BREAK[@]}"; do M_GROUP[i]=- M_CAP[i]=0; done
fi

start_all=$(date +%s)

# The normal-build fence: the switches must be absent from a normal build.
# The `fips` binary is built as a user would build it, and the variable's
# name must not appear in it: with `test-hooks` reaching a normal build, the
# core's `faults` module and its sites are linked in and the name with them.
# A failed build or a missing binary exits 2 and is never read as a count,
# since a failed build leaves the previous binary in place.
fence() {
    local fence_bin fence_count
    if [[ -n "${FIPS_MUTATION_FENCE_BIN:-}" ]]; then
        fence_bin="$FIPS_MUTATION_FENCE_BIN"
        if [[ ! -f "$fence_bin" || ! -x "$fence_bin" ]]; then
            echo "mutation-lane: fence: $fence_bin is not an executable" >&2
            exit 2
        fi
        echo "mutation-lane: the fence reads $fence_bin"
    else
        fence_build
    fi
    fence_count=$(grep -a -c FIPS_NODE_FAULTS "$fence_bin")
    case $? in
        0 | 1) ;;
        *) echo "mutation-lane: fence: could not read $fence_bin" >&2; exit 2 ;;
    esac
    if [[ "$fence_count" != 0 ]]; then
        miss "fence: FIPS_NODE_FAULTS appears $fence_count time(s) in the normal build $fence_bin"
        echo "mutation-lane: the switches reach a normal build; no test was run"
        exit 1
    fi
    echo "   fence $fence_bin: FIPS_NODE_FAULTS appears 0 times"
    return 0
}

# Build the normal fips binary for the fence and set the caller's fence_bin
# to it.
fence_build() {
    local fence_json
    echo "mutation-lane: building the normal fips binary for the fence"
    fence_json=$(cargo build -p fips-mesh --bin fips --message-format=json) || {
        echo "mutation-lane: fence: the normal build of fips failed" >&2
        exit 2
    }
    fence_bin=$(python3 -c '
import json, sys
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    if msg.get("reason") == "compiler-artifact" and msg.get("executable") \
            and msg["target"]["name"] == "fips" and "bin" in msg["target"]["kind"]:
        print(msg["executable"])
' <<<"$fence_json")
    if [[ -z "$fence_bin" || ! -x "$fence_bin" ]]; then
        echo "mutation-lane: fence: the build named no fips binary" >&2
        exit 2
    fi
    return 0
}

# The explorer-only mode leaves the fence out: the plain lane runs it on the
# same tree.
if [[ "$EXPLORERS" == only ]]; then
    echo "mutation-lane: explorer lines only; the normal-build fence is the plain lane's, on the same tree"
else
    fence
fi

if [[ -n "$EXPLORERS" ]]; then
    echo "mutation-lane: building the healthy tree, with fips-mesh's explorers"
    test_bins fips-mesh/explorers || exit 2
else
    echo "mutation-lane: building the healthy tree"
    test_bins || exit 2
fi

# 2. Every name resolves. Each binary is listed once, into a variable: a
# `grep -q` reading the listing through a pipe would stop it early, and
# pipefail would count that as a missing name.
declare -A LISTED=()
for pkg in fips-mesh fips-core; do
    LISTED[$pkg]=$("${BIN[$pkg]}" --list --format terse 2>/dev/null) || {
        echo "mutation-lane: listing $pkg's tests failed" >&2
        exit 2
    }
done
# The lines skipped on a host with no BLE transport, by index.
declare -A SKIP=()
# The explorer-only mode runs the picked lines and no other.
if [[ "$EXPLORERS" == only ]]; then
    declare -A SWITCHES=()
    for i in "${!M_BREAK[@]}"; do
        if [[ -n "${PICKED[$i]:-}" ]]; then
            SWITCHES[${M_BREAK[$i]}]=1
        else
            SKIP[$i]=1
        fi
    done
    echo "mutation-lane: explorer lines only: ${#PICKED[@]} line(s) over ${#SWITCHES[@]} switch(es)"
fi
if ! grep -q '^transport::ble::' <<<"${LISTED[fips-mesh]}"; then
    for i in "${!M_BREAK[@]}"; do
        [[ "${M_CRATE[$i]}" == fips-mesh ]] || continue
        for b in "${BLE_ONLY[@]}"; do
            if [[ ( "$b" == *:: && "${M_TEST[$i]}" == "$b"* ) || "${M_TEST[$i]}" == "$b" ]]; then
                SKIP[$i]=1
                break
            fi
        done
    done
    echo "mutation-lane: this build has no BLE transport (no transport::ble:: test);" \
        "${#SKIP[@]} line(s) whose test is behind ble_available skipped"
fi
# The lines skipped in a build without the explorers, each test checked
# against its module's file instead of the list.
explorer_skips=0
if [[ -z "$EXPLORERS" ]]; then
    for entry in "${EXPLORER_ONLY[@]}"; do
        read -r prefix file <<<"$entry"
        grep -qF -- "$prefix" <<<"${LISTED[fips-mesh]}" && continue
        for i in "${!M_BREAK[@]}"; do
            [[ "${M_CRATE[$i]}" == fips-mesh && "${M_TEST[$i]}" == "$prefix"* ]] || continue
            [[ -n "${SKIP[$i]:-}" ]] && continue
            if grep -qE "^[[:space:]]*fn ${M_TEST[$i]#"$prefix"}\(" "$file"; then
                SKIP[$i]=1
                explorer_skips=$((explorer_skips + 1))
            else
                miss "line $((i + 1)): ${M_TEST[$i]} is defined in no fn of $file"
                SKIP[$i]=1
            fi
        done
    done
fi
if [[ $explorer_skips -gt 0 ]]; then
    declare -a BARE=()
    for b in "${M_BREAK[@]}"; do
        in_list "$b" "${BARE[@]}" && continue
        runs=false
        for i in "${!M_BREAK[@]}"; do
            [[ "${M_BREAK[$i]}" == "$b" && -z "${SKIP[$i]:-}" ]] && { runs=true; break; }
        done
        [[ "$runs" == false ]] && BARE+=("$b")
    done
    echo "mutation-lane: this build has no explorers (FIPS_MUTATION_EXPLORERS is unset);" \
        "$explorer_skips line(s) whose test only the explorers feature compiles skipped;" \
        "switches with no line left to run: ${BARE[*]:-none}"
fi
for i in "${!M_BREAK[@]}"; do
    [[ -n "${SKIP[$i]:-}" ]] && continue
    if ! grep -qxF "${M_TEST[$i]}: test" <<<"${LISTED[${M_CRATE[$i]}]:-}"; then
        miss "line $((i + 1)): ${M_CRATE[$i]} has no test ${M_TEST[$i]}"
    fi
done
for name in "${S_TEST[@]}"; do
    grep -qxF "$name: test" <<<"${LISTED[fips-mesh]}" || miss "self-check: fips-mesh has no test $name"
done
if [[ $misses -gt 0 ]]; then
    echo "mutation-lane: $misses problem(s) in the manifest; no test was run"
    exit 1
fi

# run_test <crate> <name> <switch> <out>: run one test in its own process,
# with the switch on if one is given, its output to <out>; returns its exit
# status. The timeout runs in the background (pool_exec), so a TERM to the
# job reaches it.
run_test() {
    local crate="$1" name="$2" sw="$3" out="$4"
    if [[ -n "$sw" ]]; then
        FIPS_NODE_FAULTS="$sw" pool_exec "$out" \
            timeout -k 5 "$LIMIT" "${BIN[$crate]}" --include-ignored --exact "$name"
    else
        pool_exec "$out" timeout -k 5 "$LIMIT" "${BIN[$crate]}" --include-ignored --exact "$name"
    fi
}

# The pool's jobs, by index: crate, test and switch (empty for a no-switch
# run), the kind of job (self, healthy or switch), the manifest line or SELF
# entry it runs, its group and the group's max-threads, and the notes to
# print just before it (PRE). TRAIL holds the notes after the last job.
declare -a J_CRATE=() J_TEST=() J_SW=() J_KIND=() J_IDX=() J_GROUP=() J_CAP=() PRE=()
TRAIL=""
add_job() {
    local n=${#J_CRATE[@]}
    J_CRATE[n]="$1" J_TEST[n]="$2" J_SW[n]="$3" J_KIND[n]="$4" J_IDX[n]="$5"
    J_GROUP[n]="$6" J_CAP[n]="$7"
    PRE[n]="$TRAIL"
    TRAIL=""
}
# note <action>: printed just before the next job added, or after the last.
# An action is `text <line>` or `break <name>` (a break with no line to run).
note() { TRAIL+="$1"$'\n'; }

lane_key() { echo "${J_GROUP[$1]} ${J_CAP[$1]} ${J_CRATE[$1]}::${J_TEST[$1]}"; }

# lane_job <k>: run job k and write its result for the pool, one line:
# crate, test, switch, tenths of a second taken, class, location, message,
# tab-separated, the message last.
lane_job() {
    local k="$1" out rc ts class loc msg
    out="$POOL_WORK/$k.out"
    ts=$(date +%s%N)
    run_test "${J_CRATE[$k]}" "${J_TEST[$k]}" "${J_SW[$k]}" "$out"
    rc=$?
    IFS=$'\t' read -r class loc msg < <(verdict "$(<"$out")" "$rc" "${J_TEST[$k]}")
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${J_CRATE[$k]}" "${J_TEST[$k]}" "${J_SW[$k]}" \
        "$(( ($(date +%s%N) - ts) / 100000000 ))" "$class" "$loc" "$msg" >"$POOL_WORK/$k.tmp"
    rm -f "$out"
    mv "$POOL_WORK/$k.tmp" "$POOL_WORK/$k"
}

# read_result <k> <result>: set class, loc, msg, tenths and took from job k's
# result, or from no-result. Returns 1, having counted a miss, when the
# result names another crate, test or switch than job k.
read_result() {
    local k="$1" res="$2" line
    local -a f=()
    if [[ "$res" == no-result ]]; then
        class=no-result loc="" msg="the test's job ended without writing a result" tenths=0
        took="? s"
        return 0
    fi
    IFS= read -r line <"$res"
    while [[ "$line" == *$'\t'* && ${#f[@]} -lt 6 ]]; do
        f+=("${line%%$'\t'*}")
        line="${line#*$'\t'}"
    done
    f+=("$line")
    if [[ ${#f[@]} -ne 7 || "${f[0]}" != "${J_CRATE[$k]}" || "${f[1]}" != "${J_TEST[$k]}" \
            || "${f[2]}" != "${J_SW[$k]}" ]]; then
        miss "result for ${J_CRATE[$k]} ${J_TEST[$k]} (switch ${J_SW[$k]:-none})" \
            "attributed to ${f[0]:-?} ${f[1]:-?} (switch ${f[2]:-none})"
        return 1
    fi
    tenths="${f[3]}" class="${f[4]}" loc="${f[5]}" msg="${f[6]}"
    took="$((tenths / 10)).$((tenths % 10)) s"
    return 0
}

# held <want> <anchor> <class> <location> <message>: whether a run with that
# verdict holds a line with that expectation and anchor. Prints yes or no.
held() {
    local want="$1" anchor="$2" class="$3" loc="$4" msg="$5"
    if [[ "$want" == pass ]]; then
        [[ "$class" == passed ]] && { echo yes; return 0; }
    elif [[ -z "$anchor" ]]; then
        [[ "$class" == defect ]] && { echo yes; return 0; }
    elif [[ "$class" == defect || "$class" == unmarked ]]; then
        if [[ "$msg" == *"$anchor"* || "$loc" == "$anchor":* ]]; then
            echo yes
            return 0
        fi
    fi
    echo no
    return 0
}

# The break being printed and the tenths of a second its tests took, summed:
# with tests running at once, a break's wall time is no longer its own.
cur_brk="" cur_sum=0
close_break() {
    [[ -n "$cur_brk" ]] && echo "   $cur_brk: $((cur_sum / 10)).$((cur_sum % 10)) s summed"
    cur_brk="" cur_sum=0
    return 0
}
open_break() {
    close_break
    cur_brk="$1"
    echo "== $1"
    return 0
}
# run_notes <actions>: print the notes queued before a job.
run_notes() {
    local action
    while IFS= read -r action; do
        case "$action" in
            "text "*) echo "${action#text }" ;;
            "break "*) open_break "${action#break }" ;;
        esac
    done <<<"$1"
    return 0
}

# lane_emit <k> <result>: print job k's line and decide it, in queue order.
lane_emit() {
    local k="$1" res="$2" i want anchor line class loc msg tenths took
    [[ -n "${PRE[$k]}" ]] && run_notes "${PRE[$k]}"
    i="${J_IDX[$k]}"
    if [[ "${J_KIND[$k]}" == switch && "${M_BREAK[$i]}" != "$cur_brk" ]]; then
        open_break "${M_BREAK[$i]}"
    fi
    read_result "$k" "$res" || return 0
    if [[ "${J_KIND[$k]}" == healthy ]]; then
        if [[ "$class" == passed ]]; then
            echo "   healthy ${J_TEST[$k]} ($took)"
        else
            miss "no switch: ${J_TEST[$k]} ($took): $class${loc:+ at $loc}${msg:+: $msg}"
        fi
        return 0
    fi
    cur_sum=$((cur_sum + tenths))
    want="${M_WANT[$i]}" anchor="${M_ANCHOR[$i]}"
    line="$want ${M_TEST[$i]} ($took): $class${loc:+ at $loc}${msg:+: $msg}"
    if [[ $(held "$want" "$anchor" "$class" "$loc" "$msg") == yes ]]; then
        echo "   held  $line"
    else
        miss "${M_BREAK[$i]}: $line${anchor:+ (anchor: $anchor)}"
    fi
    return 0
}

# self_emit <k> <result>: print and decide one self-check run.
self_emit() {
    local k="$1" res="$2" i got class loc msg tenths took
    i="${J_IDX[$k]}"
    if ! read_result "$k" "$res"; then
        self_misses=$((self_misses + 1))
        return 0
    fi
    # A run that left no result decided nothing. PlantedGreen's expected
    # decision is not held, which no-result would also give.
    if [[ "$res" == no-result ]]; then
        echo "mutation-lane: lane self-check: ${S_SWITCH[$i]} on ${S_TEST[$i]} left no result"
        self_misses=$((self_misses + 1))
        return 0
    fi
    got=$(held red "" "$class" "$loc" "$msg")
    echo "   self  ${S_SWITCH[$i]} ${S_TEST[$i]} ($took): $class${loc:+ at $loc}: held $got, expected ${S_WANT[$i]}"
    if [[ "$got" != "${S_WANT[$i]}" ]]; then
        echo "mutation-lane: lane self-check: ${S_SWITCH[$i]} on ${S_TEST[$i]} was decided held $got, expected ${S_WANT[$i]}"
        self_misses=$((self_misses + 1))
    fi
    return 0
}

# 3. The self-check, through the pool at the lane's width.
self_misses=0
for i in "${!S_SWITCH[@]}"; do
    add_job fips-mesh "${S_TEST[$i]}" "${S_SWITCH[$i]}" self "$i" "${S_GROUP[$i]}" "${S_CAP[$i]}"
done
pool_run "$JOBS" "${#J_CRATE[@]}" lane_job self_emit lane_key
case $? in
    0) ;;
    2) exit 2 ;;
    *) self_misses=$((self_misses + 1)) ;;
esac
if [[ $self_misses -gt 0 ]]; then
    echo "mutation-lane: lane self-check: $self_misses miss(es); no manifest line was run"
    exit 1
fi
echo "mutation-lane: lane self-check passed (PlantedRed held, PlantedGreen a miss)"
J_CRATE=() J_TEST=() J_SW=() J_KIND=() J_IDX=() J_GROUP=() J_CAP=() PRE=()
TRAIL=""

# The breaks, in manifest order, each once.
declare -a BREAKS=()
for b in "${M_BREAK[@]}"; do
    in_list "$b" "${BREAKS[@]}" || BREAKS+=("$b")
done
selected() { [[ -z "$ONLY" || "$1" == "$ONLY" ]]; }

# 4. Each named test, once, with no switch.
known_defect() {
    awk -v c="$1" -v t="$2" \
        '!/^[[:space:]]*#/ && $1 == "known-defect" && $2 == c && $3 == t { f = 1 } END { exit !f }' \
        "$INVENTORY"
}
declare -A HEALTHY=()
for i in "${!M_BREAK[@]}"; do
    selected "${M_BREAK[$i]}" || continue
    [[ -n "${SKIP[$i]:-}" ]] && continue
    key="${M_CRATE[$i]} ${M_TEST[$i]}"
    [[ -n "${HEALTHY[$key]:-}" ]] && continue
    HEALTHY[$key]=1
    if known_defect "${M_CRATE[$i]}" "${M_TEST[$i]}"; then
        note "text    known-defect, not run with no switch: ${M_TEST[$i]}"
        continue
    fi
    add_job "${M_CRATE[$i]}" "${M_TEST[$i]}" "" healthy "$i" "${M_GROUP[$i]}" "${M_CAP[$i]}"
done

# 5. The switches, against the one build.
for brk in "${BREAKS[@]}"; do
    selected "$brk" || continue
    # The explorer-only mode passes over the switches it runs no line of.
    [[ "$EXPLORERS" == only ]] && ! in_list "$brk" "${!SWITCHES[@]}" && continue
    lines=0
    for i in "${!M_BREAK[@]}"; do
        if [[ "${M_BREAK[$i]}" == "$brk" && -z "${SKIP[$i]:-}" ]]; then
            add_job "${M_CRATE[$i]}" "${M_TEST[$i]}" "$brk" switch "$i" "${M_GROUP[$i]}" "${M_CAP[$i]}"
            lines=$((lines + 1))
        fi
    done
    # A break whose every line is skipped is still listed, with 0 s.
    [[ $lines -eq 0 ]] && note "break $brk"
done

pool_run "$JOBS" "${#J_CRATE[@]}" lane_job lane_emit lane_key
case $? in
    0) ;;
    2) exit 2 ;;
    *) miss "the pool emitted fewer results than it had tests" ;;
esac
[[ -n "$TRAIL" ]] && run_notes "$TRAIL"
close_break

echo "mutation-lane: total $(($(date +%s) - start_all)) s"
if [[ $misses -gt 0 ]]; then
    echo "mutation-lane: $misses miss(es)"
    exit 1
fi
echo "mutation-lane: every line of $(basename "$MANIFEST") held"
exit 0
