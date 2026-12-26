#!/bin/bash
# Tests for ci-local.sh's plan check: a green tier run must record exactly
# the results --plan lists for its tier, less the stages it skipped for want
# of something on the host (check_plan). Each case loads ci-local.sh's
# configuration, stage lists and plan functions, plants a set of recorded
# results, and runs check_plan on them: the plan itself passes, a missing or
# an extra result fails and is named, and a skipped stage is not counted as
# missing. The same holds for the parts of tier 3 (--part). The parts,
# with tier 2, must list exactly what tier 3 lists, each only results tier 3
# lists, and no two a result in common but the integration build; each
# failure names the result at fault. Tier 2 runs fips-mesh's explorers
# and its mutation lines on a tree that builds the real-node explorer
# (ROOT_EXPLORER), so a run of it that records either one short fails; on
# next, which builds none, tier 2 and tier 3 list neither. A part whose plan
# has nothing of its own is refused, and the chaos part with no scenario
# fails before it builds anything.
#
# A tree either has every mixed-version scenario (COMPAT_SUITES) or none, and
# with none it has no compat part. The parts are tested in both states, on
# whichever tree this is, and the tree's own list must be one of the two.
# run_compat is run on planted verdict files: a scenario with no PASS line is
# red, and so is every one when compat.sh fails without saying which.
#
# Nothing is built or started: the functions are read out of ci-local.sh and
# run in this shell, and record() is a stand-in that only stores the result.
# About two seconds.
#
# Run:
#   ./ci-plan-test.sh
# Exits 0 only if every case passes; non-zero if any case fails.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CI_LOCAL="$SCRIPT_DIR/ci-local.sh"

FAILURES=0

# Record a single assertion result.
check() {
    local name="$1" ok="$2" detail="${3:-}"
    if [ "$ok" -eq 0 ]; then
        echo "PASS  $name${detail:+  ($detail)}"
    else
        echo "FAIL  $name${detail:+  ($detail)}"
        FAILURES=$((FAILURES + 1))
    fi
    return 0
}

# The part of ci-local.sh that defines the switches, the suite arrays, the
# helpers and the plan, then check_plan and skip_stage. If any is missing the
# test cannot run, which is not a pass.
defs="$(sed -n '/^# ── Configuration/,/^# ── Parse arguments/p' "$CI_LOCAL")
$(awk '/^(check_plan|skip_stage|run_part|run_compat|run_compat_all)\(\) \{/,/^}/' "$CI_LOCAL")"
for fn in print_plan apply_tier nightly_chaos print_part_plan apply_part part_has_work \
        check_plan skip_stage run_part run_compat run_compat_all; do
    if ! grep -q "^$fn() {" <<<"$defs"; then
        echo "ci-plan-test: $fn() not found in $CI_LOCAL; nothing was tested" >&2
        exit 2
    fi
done

# Every mixed-version scenario there is, from the one list of them.
COMPAT_ALL="$(python3 -B "$SCRIPT_DIR/interop/scenarios.py" --names)" || COMPAT_ALL=""
if [ -z "$COMPAT_ALL" ]; then
    echo "ci-plan-test: interop/scenarios.py names no scenario; nothing was tested" >&2
    exit 2
fi
# Which COMPAT_SUITES load sets: the tree's own (empty), all or none.
COMPAT_STATE=""

# Load the definitions for tier $1, and part $2 if given, with no results
# yet, in this shell.
load() {
    eval "$defs"
    # shellcheck disable=SC2034  # read by the functions loaded from ci-local.sh
    case "$COMPAT_STATE" in
        all) mapfile -t COMPAT_SUITES <<<"$COMPAT_ALL" ;;
        none) COMPAT_SUITES=() ;;
    esac
    # shellcheck disable=SC2034  # read by the functions loaded from ci-local.sh
    TIER="$1"
    # shellcheck disable=SC2034
    PART="${2:-}"
    apply_tier 2>/dev/null
    [[ -n "$PART" ]] && apply_part
    declare -gA RESULTS=()
    record() { RESULTS["$1"]=$2; return 0; }
    return 0
}

# Record every result the plan lists for the loaded tier, except those named.
record_plan() {
    local name
    while read -r name; do
        [[ " $* " == *" $name "* ]] || record "$name" 0
    done < <(print_plan | grep -v '^#')
    return 0
}

# Run check_plan; sets OUT and whether it recorded plan-match.
run_check() {
    OUT="$(check_plan 2>&1; echo "plan-match=${RESULTS[plan-match]:-none}")"
    return 0
}

for tier in 1 2 3; do
    load "$tier"
    record_plan
    run_check
    check "tier $tier: the plan itself passes" \
        "$(grep -qx 'plan-match=none' <<<"$OUT" && echo 0 || echo 1)"
done

load 1
record_plan unit-tests
run_check
check "tier 1: a missing result fails" \
    "$(grep -qx 'plan-match=1' <<<"$OUT" && echo 0 || echo 1)"
check "tier 1: the missing result is named" \
    "$(grep -qF 'planned, not recorded: unit-tests' <<<"$OUT" && echo 0 || echo 1)"

load 1
record_plan
record mutations 0
run_check
check "tier 1: an extra result fails" \
    "$(grep -qx 'plan-match=1' <<<"$OUT" && echo 0 || echo 1)"
check "tier 1: the extra result is named" \
    "$(grep -qF 'recorded, not planned: mutations' <<<"$OUT" && echo 0 || echo 1)"

load 2
record_plan musl-tests
skip_stage musl-tests "no musl target on this host" >/dev/null
run_check
check "tier 2: a skipped stage is not missing" \
    "$(grep -qx 'plan-match=none' <<<"$OUT" && echo 0 || echo 1)"

load 2
record_plan musl-tests
run_check
check "tier 2: an unrecorded stage that was not skipped fails" \
    "$(grep -qx 'plan-match=1' <<<"$OUT" && echo 0 || echo 1)"

# The root explorer half and the mutation lane's explorer lines go together,
# from tier 2 on, where the tree builds the real-node explorer
# (ROOT_EXPLORER); where it does not, as on next, no tier lists either.
load 2
if [[ "$ROOT_EXPLORER" == true ]]; then
    record_plan root-explorers
    run_check
    check "tier 2: a missing root explorer run fails" \
        "$(grep -qF 'planned, not recorded: root-explorers' <<<"$OUT" && echo 0 || echo 1)"
    load 2
    record_plan mutations-explorers
    run_check
    check "tier 2: a missing mutations-explorers fails" \
        "$(grep -qF 'planned, not recorded: mutations-explorers' <<<"$OUT" && echo 0 || echo 1)"
else
    check "tier 2 with no real-node explorer lists neither root-explorers nor mutations-explorers" \
        "$(print_plan | grep -qxE 'root-explorers|mutations-explorers' && echo 1 || echo 0)"
fi

load 3
if [[ "$ROOT_EXPLORER" == true ]]; then
    record_plan mutations-explorers
    run_check
    check "tier 3: a missing mutations-explorers fails" \
        "$(grep -qF 'planned, not recorded: mutations-explorers' <<<"$OUT" && echo 0 || echo 1)"
else
    check "tier 3 with no real-node explorer lists neither root-explorers nor mutations-explorers" \
        "$(print_plan | grep -qxE 'root-explorers|mutations-explorers' && echo 1 || echo 0)"
fi

# The plan of tier $1, part $2 (or none), with WITH_TOR $3, sorted, without
# notes. Run in a subshell, so nothing it loads stays.
plan_of() {
    (
        load "$1" "$2"
        # shellcheck disable=SC2034  # read by print_plan
        WITH_TOR="$3"
        print_plan | grep -v '^#' | sort
    )
    return 0
}

for COMPAT_STATE in all none; do
    PARTS=(chaos)
    [[ "$COMPAT_STATE" == all ]] && PARTS+=(compat)
    for part in "${PARTS[@]}"; do
        load 3 "$part"
        record_plan
        run_check
        check "part $part ($COMPAT_STATE mixed): the plan itself passes" \
            "$(grep -qx 'plan-match=none' <<<"$OUT" && echo 0 || echo 1)"
        first=$(print_part_plan | grep -v '^#' | grep -vx build-integration | head -n 1)
        load 3 "$part"
        record_plan "$first"
        run_check
        check "part $part ($COMPAT_STATE mixed): a missing result fails and is named" \
            "$(grep -qF "planned, not recorded: $first" <<<"$OUT" && grep -qx 'plan-match=1' <<<"$OUT" && echo 0 || echo 1)"
        load 3 "$part"
        record_plan
        record unit-tests 0
        run_check
        check "part $part ($COMPAT_STATE mixed): an extra result fails and is named" \
            "$(grep -qF 'recorded, not planned: unit-tests' <<<"$OUT" && grep -qx 'plan-match=1' <<<"$OUT" && echo 0 || echo 1)"
        load 3 "$part"
        run_check
        check "part $part ($COMPAT_STATE mixed): a run that recorded nothing fails" \
            "$(grep -qx 'plan-match=1' <<<"$OUT" && echo 0 || echo 1)"
    done

    # Hold the parts to tier 3, without and with the Tor suites: tier 2 is the
    # nightly's first part and never takes them.
    for tor in false true; do
        t3=$(plan_of 3 "" "$tor")
        t2=$(plan_of 2 "" false)
        declare -A PLANS=([tier2]="$t2")
        for part in "${PARTS[@]}"; do
            PLANS[$part]=$(plan_of 3 "$part" "$([[ "$part" == chaos ]] && echo "$tor" || echo false)")
        done
        union=$(printf '%s\n' "${PLANS[@]}" | grep -v '^$' | sort -u)
        problems=()
        while read -r r; do
            [[ -n "$r" ]] && problems+=("tier 3 lists $r that no part lists")
        done < <(comm -23 <(echo "$t3") <(echo "$union"))
        for part in tier2 "${PARTS[@]}"; do
            while read -r r; do
                [[ -n "$r" ]] && problems+=("part $part lists $r, which tier 3 does not")
            done < <(comm -13 <(echo "$t3") <(echo "${PLANS[$part]}"))
        done
        names=(tier2 "${PARTS[@]}")
        for (( i = 0; i < ${#names[@]}; i++ )); do
            for (( j = i + 1; j < ${#names[@]}; j++ )); do
                while read -r r; do
                    [[ -n "$r" && "$r" != build-integration ]] \
                        && problems+=("parts ${names[$i]} and ${names[$j]} both list $r")
                done < <(comm -12 <(echo "${PLANS[${names[$i]}]}") <(echo "${PLANS[${names[$j]}]}"))
            done
        done
        for p in "${problems[@]}"; do echo "  $p"; done
        check "tier 3 ($COMPAT_STATE mixed) with WITH_TOR=$tor: the parts and tier 2 list exactly tier 3, each only its own" \
            "${#problems[@]}" "${problems[*]:0:3}"
        unset PLANS
    done
done

# The compat part's plan is the integration build and every scenario, in
# order, with no blank line where a tree has none; and it has nothing of its
# own there, so ci-local.sh refuses it (ci-args-test.sh).
COMPAT_STATE=all
load 3 compat
check "part compat (all mixed) lists the integration build and every scenario" \
    "$([ "$(print_part_plan | grep -v '^#')" = "$(printf '%s\n' build-integration "$COMPAT_ALL")" ] && echo 0 || echo 1)"
COMPAT_STATE=none
load 3 compat
check "part compat (none mixed) lists nothing of its own" \
    "$(! part_has_work && [ "$(print_part_plan | grep -v '^#')" = build-integration ] && echo 0 || echo 1)"
load 3
check "tier 3 (none mixed) lists no blank line" \
    "$(print_plan | grep -qx '' && echo 1 || echo 0)"
COMPAT_STATE=""
load 3
own="${COMPAT_SUITES[*]}"
check "the tree lists every mixed-version scenario of interop/scenarios.py, or none" \
    "$([ -z "$own" ] || [ "$own" = "$(tr '\n' ' ' <<<"$COMPAT_ALL" | sed 's/ $//')" ] && echo 0 || echo 1)" "${own:-none}"

# run_compat with compat.sh played by a stand-in that ends with status $1 and
# leaves the verdict lines on stdin (no file when there are none). Prints
# "<scenario>=<result>" for each of three scenarios, sorted, on one line, and
# what it left in the worktree, if anything.
compat_records() {
    local status="$1" lines tree name
    lines="$(cat)"
    tree="$(mktemp -d)"
    (
        load 3 compat
        # shellcheck disable=SC2034  # read by run_compat
        PROJECT_ROOT="$tree" CI_BUILD_CONTEXT="$tree"
        # shellcheck disable=SC2317,SC2329  # run_compat calls them
        {
            load_mark() { return 0; }
            info() { return 0; }
            fail() { return 0; }
            ci_project() { echo "run_$1"; }
            run_bg() {
                mkdir -p "$CI_COMPAT_DIR/runs/run_compat/compat"
                [ -z "$lines" ] || echo "$lines" > "$CI_COMPAT_DIR/runs/run_compat/compat/verdicts"
                return "$status"
            }
        }
        run_compat compat-one-way compat-redial compat-mesh
        for name in "${!RESULTS[@]}"; do echo "$name=${RESULTS[$name]}"; done | sort | tr '\n' ' '
        [ -z "$(ls -A "$tree/target")" ] || echo "left something in target/"
    )
    rm -rf "$tree"
    return 0
}
# One case: $1 its name, $2 the results wanted for mesh, one-way and redial,
# $3 the status, and the verdict lines on stdin.
compat_case() {
    local got
    got="$(compat_records "$3")"
    # shellcheck disable=SC2086  # one word per result
    check "run_compat: $1" \
        "$([ "$got" = "$(printf 'compat-mesh=%s compat-one-way=%s compat-redial=%s ' $2)" ] && echo 0 || echo 1)" "$got"
    return 0
}
good=$'compat: compat-one-way PASS\ncompat: compat-redial PASS\ncompat: compat-mesh PASS'
compat_case "every verdict PASS is green" "0 0 0" 0 <<<"$good"
compat_case "a FAIL is red, alone" "0 0 1" 1 <<<"${good/redial PASS/redial FAIL}"
compat_case "a FAIL is red though compat.sh ends with 0" "0 0 1" 0 <<<"${good/redial PASS/redial FAIL}"
compat_case "a scenario with no line is red, alone" "1 0 0" 0 <<<"${good%$'\n'*}"
compat_case "a line for another scenario of the same start does not count" "0 0 1" 1 \
    <<<"${good/compat-redial PASS/compat-redial-single PASS}"
compat_case "no verdicts at all is red" "1 1 1" 2 </dev/null
compat_case "a failure no line names reds every scenario" "1 1 1" 1 <<<"$good"

# A part with nothing of its own to run is refused at --plan and at the
# start of a run: the chaos part with no scenario lists only the shared
# build.
load 3 chaos
# shellcheck disable=SC2034  # read by the functions loaded from ci-local.sh
CHAOS_SUITES=()
# shellcheck disable=SC2034
NIGHTLY_CHAOS=()
# shellcheck disable=SC2034
NIGHTLY_LONG=()
check "part chaos with no scenario lists nothing of its own" \
    "$(part_has_work && echo 1 || echo 0)"
load 3 chaos
check "part chaos as it stands lists something of its own" \
    "$(part_has_work && echo 0 || echo 1)"

# The chaos part with no scenario fails before it builds anything.
load 3 chaos
# shellcheck disable=SC2034  # read by the functions loaded from ci-local.sh
CHAOS_SUITES=()
# shellcheck disable=SC2034
NIGHTLY_CHAOS=()
# shellcheck disable=SC2034
NIGHTLY_LONG=()
stage() { return 0; }
fail() { echo "FAIL $*"; return 0; }
prepare_images() { echo "prepare_images called"; return 0; }
run_nightly() { echo "run_nightly called"; return 0; }
out=$(run_part; echo "rc=$?")
check "part chaos with no scenario fails before building" \
    "$(grep -qx 'rc=1' <<<"$out" && grep -qF 'part chaos has no scenario to run' <<<"$out" \
        && ! grep -q 'called' <<<"$out" && echo 0 || echo 1)" "$(tr '\n' ' ' <<<"$out")"

echo ""
if [ "$FAILURES" -eq 0 ]; then
    echo "All ci-local.sh plan cases passed"
    exit 0
fi
echo "$FAILURES ci-local.sh plan check(s) failed"
exit 1
