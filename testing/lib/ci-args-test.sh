#!/bin/bash
# Tests for ci-local.sh's argument handling: an unknown option or an option
# missing its value is a usage error (exit 2, message on stderr), and --help
# still exits 0 with the usage on stdout. --rerun <suite> rejects an unknown
# suite name and the options it cannot be combined with, before any build;
# --build-only rejects --root-tests and --explorers, whose stages it would
# skip; and --explorers= takes only root, and on next, which builds no
# real-node explorer, --explorers is refused in every form, and its
# ROOT_EXPLORER must agree with how the source declares that explorer.
# --tier takes 1, 2 or 3 and refuses every option that changes what runs;
# --plan needs a tier and prints that tier's stages: tier 1, which every
# branch push runs, lists no explorer, tier 2 and tier 3 list
# fips-mesh's walks and their mutation lines on a tree that builds them (on next
# neither), and no tier lists fips-core's retired explorers. --part takes
# chaos or compat, the parts of tier 3, and needs that tier, and each part's
# plan lists exactly its own results; the retired explorer parts,
# fips-mesh's and fips-core's, are refused with exit 2, which the builder's
# nightly probe of each reads, and so is compat on a tree with no
# mixed-version scenarios, which is tested in both states on every tree.
# A few checks read ci-local.sh's source for
# wiring no parse shows. The integration stage's wiring: run_integration runs
# its suites through lanes_run with the integration build as its prep lane,
# every suite in a lane function goes through lane_step, veth-host comes just
# before the chaos scenarios, both skipped with --skip-chaos, no lane runs the
# break lane on next, the chaos throttle waits only on its own
# children, the teardown stops the lanes before the docker cleanup,
# ci-cleanup.sh --processes runs env_sweep, and ci-local.sh restarts with its
# run id in its environment before setting its traps. And both mutation
# stages run through run_bg.
#
# Every case invokes ci-local.sh with arguments that end during parsing, before
# the load sampler, traps, containers or any build, so the suite is hermetic and
# takes a few seconds. Should a parse fall through into a real run, cargo,
# docker and sudo are stand-ins that fail at once, and each invocation is
# bounded by a timeout, so the case fails without building or starting anything.
#
# Run:
#   ./ci-args-test.sh
# Exits 0 only if every case passes; non-zero if any case fails.

set -u

# The switches ci-local.sh reads from the environment change what a parse
# rejects first, and the self-hosted CI runner exports both for its runs. Clear
# them so every case sees only what it sets itself.
unset FIPS_CI_BAREMETAL FIPS_CI_SLOW_TESTS FIPS_CI_ROOT_TESTS FIPS_CI_TIER

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CI_LOCAL="$SCRIPT_DIR/../ci-local.sh"

FAILURES=0
OUT_FILE="$(mktemp)"
ERR_FILE="$(mktemp)"
STUB_DIR="$(mktemp -d)"
trap 'rm -rf "$OUT_FILE" "$ERR_FILE" "$STUB_DIR"' EXIT

for tool in cargo docker sudo; do
    printf '#!/bin/sh\necho "ci-args-test: %s called; the parse fell through into a run" >&2\nexit 97\n' \
        "$tool" >"$STUB_DIR/$tool"
    chmod +x "$STUB_DIR/$tool"
done

# Record a single assertion result.
check() {
    local name="$1"
    local ok="$2"      # 0 = pass, anything else = fail
    local detail="${3:-}"
    if [ "$ok" -eq 0 ]; then
        echo "PASS  $name${detail:+  ($detail)}"
    else
        echo "FAIL  $name${detail:+  ($detail)}"
        FAILURES=$((FAILURES + 1))
    fi
    return 0
}

# Run ci-local.sh with the given arguments; sets RC, OUT and ERR. INVOKED is
# the copy to run, this tree's own unless a case sets another.
INVOKED="$CI_LOCAL"
invoke() {
    RC=0
    PATH="$STUB_DIR:$PATH" timeout 30 bash "$INVOKED" "$@" \
        >"$OUT_FILE" 2>"$ERR_FILE" || RC=$?
    OUT="$(cat "$OUT_FILE")"
    ERR="$(cat "$ERR_FILE")"
    return 0
}

# Assert exit status 2 and that stderr carries the expected text.
expect_usage_error() {
    local name="$1" text="$2"
    shift 2
    invoke "$@"
    check "$name: exits 2" "$([ "$RC" -eq 2 ] && echo 0 || echo 1)" "rc=$RC"
    check "$name: stderr names the problem" \
        "$(grep -qF -- "$text" <<<"$ERR" && echo 0 || echo 1)" "want '$text'"
    return 0
}

# Assert exit status 0 and the usage text on stdout.
expect_help() {
    local name="$1"
    shift
    invoke "$@"
    check "$name: exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)" "rc=$RC"
    check "$name: usage on stdout" \
        "$(grep -qF -- "Usage: ./ci-local.sh" <<<"$OUT" && echo 0 || echo 1)"
    return 0
}

expect_usage_error "unknown option" "Unknown option: --no-such-option" \
    --no-such-option
expect_help "--help" --help
expect_help "-h" -h
expect_usage_error "--only without a value" "--only needs a value" --only
expect_usage_error "--jobs without a value" "--jobs needs a value" --jobs
expect_usage_error "-j without a value" "-j needs a value" -j

expect_usage_error "--rerun without a value" "--rerun needs a value" --rerun
expect_usage_error "--rerun of an unknown suite" "Unknown suite: no-such-suite" \
    --rerun no-such-suite
for opt in --only --build-only --test-only --skip-integration --cross-check \
        --baremetal --slow-tests --root-tests --explorers; do
    args=(--rerun firewall "$opt")
    [ "$opt" = --only ] && args+=(firewall)
    expect_usage_error "--rerun with $opt" \
        "--rerun cannot be combined with $opt" "${args[@]}"
done
# A known suite whose name is derived from its array (nat-, chaos-) passes the
# name check, so the conflict is what gets reported.
expect_usage_error "--rerun nat-cone is a known suite" \
    "--rerun cannot be combined with --build-only" --rerun nat-cone --build-only
expect_usage_error "--rerun chaos-tcp-mesh is a known suite" \
    "--rerun cannot be combined with --build-only" \
    --rerun chaos-tcp-mesh --build-only
# The agreement break lane is a suite of its own, named without the chaos-
# prefix, which --list prints and the name check finds.
expect_usage_error "--rerun agreement-break is a known suite" \
    "--rerun cannot be combined with --build-only" \
    --rerun agreement-break --build-only
check "--list names agreement-break" \
    "$(invoke --list; grep -qx '    agreement-break' <<<"$OUT" && echo 0 || echo 1)"
# A listed name passes the name check whether or not run_suite can run it, and
# one it cannot is recorded red only once the integration build has run. So
# run_suite's arms are read here: the lane's must be one of them.
check "run_suite has an arm for agreement-break" \
    "$(sed -n '/^run_suite() {$/,/^}$/p' "$CI_LOCAL" | grep -qE '^        agreement-break\)' && echo 0 || echo 1)"
# The plan is printed by print_plan, apart from what runs, so the stage itself
# is read. The integration suites run in lanes (lib/lanes.sh), whose own test
# (ci-lanes-test.sh) cannot see how ci-local.sh calls them, so the wiring is
# read here.
fn_body() { sed -n "/^$1() {\$/,/^}\$/p" "$CI_LOCAL"; }
lane_bodies() { awk '/^lane_[A-Za-z0-9_]*\(\) \{$/,/^}$/' "$CI_LOCAL"; }
skip_chaos_guards() { sed -n '/^    if \[\[ "\$SKIP_CHAOS" != true \]\]; then$/,/^    fi$/p'; }
# The veth host-command test stays just before the chaos scenarios, in one
# --skip-chaos guard of lane_L4. On master the break lane runs beside them in
# lane_L5; on next it is off until a switch breaks next's crossing in the
# shape its judge expects (AGREEMENT_BREAK_SUITES in ci-local.sh), so neither
# run_integration nor any lane may call it, while lane_L4 must still run the
# chaos scenarios.
check "lane_L4 runs veth-host just before the chaos scenarios, in one --skip-chaos guard" \
    "$(g=$(fn_body lane_L4 | skip_chaos_guards); [ "$(grep -c '^    if ' <<<"$g")" -eq 1 ] && grep -A1 -x '        lane_step veth-host run_veth_host' <<<"$g" | grep -qx '        lane_step chaos run_chaos_set "\${CHAOS_SUITES\[@\]}"' && echo 0 || echo 1)"
check "neither run_integration nor any lane runs agreement-break on next" \
    "$( { fn_body run_integration; lane_bodies; } | grep -v '^ *#' | grep -qE '(^|[^A-Za-z0-9_])run_agreement_break([^A-Za-z0-9_]|$)|lane_step agreement-break' && echo 1 || echo 0)"
# Past its --only branch, run_integration runs the stage through lanes_run,
# and the integration build is a lane's first step or lanes_run's prep, never
# a foreground call that would hold the run's trap until it returned.
ri_lanes="$(fn_body run_integration | awk '/^    if \[\[ -n "\$ONLY_SUITE" \]\]; then$/ { skip = 1 } skip && /^    fi$/ { skip = 0; next } !skip')"
check "run_integration runs the stage through lanes_run, naming L4 and L5" \
    "$(grep -E '^    lanes_run ' <<<"$ri_lanes" | grep -w L4 | grep -qw L5 && echo 0 || echo 1)"
check "outside --only, prepare_images is only lanes_run's prep" \
    "$( { grep -v '^ *#' <<<"$ri_lanes" | grep -w prepare_images | grep -vE '^    lanes_run .* -- prepare_images -- '; lane_bodies | grep -v '^ *#' | grep -w prepare_images; } | grep -q . && echo 1 || echo 0)"
check "run_integration's lanes_run names prepare_images as its prep" \
    "$(grep -qE '^    lanes_run .* -- prepare_images -- ' <<<"$ri_lanes" && echo 0 || echo 1)"
# Every suite a lane runs goes through lane_step, which writes the live
# "[lane <lane>] begin <suite>" line the run log is read by.
n_lanes=$(lane_bodies | grep -c '^lane_[A-Za-z0-9_]*() {$')
bare=$(lane_bodies | grep -v '^ *#' | grep -E '(^|[^A-Za-z0-9_])run_[a-z_]+' | grep -vE '^ +lane_step ')
check "every suite call in a lane function goes through lane_step ($n_lanes lane functions)" \
    "$([ "$n_lanes" -ge 2 ] && [ -z "$bare" ] && echo 0 || echo 1)" "${bare:+bare: $bare}"
# The teardown stops the lanes before the docker cleanup removes what their
# suites are still using.
td="$(fn_body ci_teardown)"
td_lanes=$(grep -n '^    lanes_teardown' <<<"$td" | head -n 1 | cut -d: -f1)
td_clean=$(grep -n 'ci-cleanup\.sh' <<<"$td" | head -n 1 | cut -d: -f1)
check "ci_teardown calls lanes_teardown before ci-cleanup.sh" \
    "$([ -n "$td_lanes" ] && [ -n "$td_clean" ] && [ "$td_lanes" -lt "$td_clean" ] && echo 0 || echo 1)" \
    "lanes_teardown at ${td_lanes:-none}, ci-cleanup.sh at ${td_clean:-none}"
# The chaos throttle waits only on its own children (lanes_wait_any): a bare
# wait -n would let a lane's end free a slot.
cs="$(fn_body run_chaos_set | grep -v '^ *#')"
check "run_chaos_set throttles with lanes_wait_any and no bare wait -n" \
    "$(grep -q 'lanes_wait_any inflight' <<<"$cs" && ! grep -qE '(^|[^_])wait -n' <<<"$cs" && echo 0 || echo 1)"
# The backstop for a run killed without its trap: ci-cleanup.sh --processes
# runs env_sweep, which finds a lane by FIPS_CI_RUN_ID in its environment, so
# ci-local.sh restarts with it there before it sets its traps.
CLEANUP="$SCRIPT_DIR/../ci-cleanup.sh"
check "ci-cleanup.sh's --processes mode calls env_sweep" \
    "$(grep -qx '        --processes)      PROCESSES=1; shift ;;' "$CLEANUP" && sed -n '/^if \[\[ "\$PROCESSES" -eq 1 \]\]; then$/,/^fi$/p' "$CLEANUP" | grep -qx '    env_sweep "\$RUN_ID"' && echo 0 || echo 1)"
re_at=$(grep -n '^    FIPS_CI_RUN_ID="\$CI_RUN_ID" exec "\$BASH" "\$SCRIPT_DIR/ci-local.sh" "\${CI_ARGV\[@\]}"$' "$CI_LOCAL" | cut -d: -f1)
trap_at=$(grep -n "^trap 'on_signal TERM' TERM$" "$CI_LOCAL" | cut -d: -f1)
check "ci-local.sh restarts with FIPS_CI_RUN_ID in its environment before its traps" \
    "$([ -n "$re_at" ] && [ -n "$trap_at" ] && [ "$re_at" -lt "$trap_at" ] && echo 0 || echo 1)" \
    "restart at ${re_at:-none}, trap at ${trap_at:-none}"
# Both mutation stages run in the background through run_bg, so a TERM to
# this script runs its trap at once rather than after the lane has run to its
# end, and the teardown stops the lane and its tests by walking the process
# tree. Neither shows in a parse, so the source is read: every line that runs
# testing/mutations/run.sh runs it through run_bg, and there are two.
mut_calls=$(grep -E '^[^#]*bash "\$SCRIPT_DIR/mutations/run\.sh"' "$CI_LOCAL")
check "both mutation stages run testing/mutations/run.sh through run_bg" \
    "$([[ $(grep -c . <<<"$mut_calls") -eq 2 ]] && ! grep -qv 'run_bg with_fd_limit bash ' <<<"$mut_calls" && echo 0 || echo 1)" \
    "$(grep -c . <<<"$mut_calls") call(s)"

# The builder asks for the bare-metal stage by environment, not by option.
FIPS_CI_BAREMETAL=1 expect_usage_error "--rerun with FIPS_CI_BAREMETAL=1" \
    "--rerun cannot be combined with --baremetal" --rerun firewall
FIPS_CI_SLOW_TESTS=1 expect_usage_error "--rerun with FIPS_CI_SLOW_TESTS=1" \
    "--rerun cannot be combined with --slow-tests" --rerun firewall
FIPS_CI_ROOT_TESTS=1 expect_usage_error "--rerun with FIPS_CI_ROOT_TESTS=1" \
    "--rerun cannot be combined with --root-tests" --rerun firewall
expect_help "--rerun with --help" --rerun firewall --help

expect_usage_error "--build-only with --root-tests" \
    "--root-tests cannot be combined with --build-only" --build-only --root-tests
expect_usage_error "--root-tests with --build-only" \
    "--root-tests cannot be combined with --build-only" --root-tests --build-only

expect_usage_error "--build-only with --explorers" \
    "--explorers cannot be combined with --build-only" --build-only --explorers
expect_usage_error "--explorers=root with --build-only" \
    "--explorers cannot be combined with --build-only" --explorers=root --build-only
expect_usage_error "--rerun with --explorers=root" \
    "--rerun cannot be combined with --explorers" --rerun firewall --explorers=root
expect_usage_error "--explorers= with an unknown half" \
    "--explorers takes only root, not: both" --explorers=both
expect_usage_error "--explorers= with no half" \
    "--explorers takes only root, not: nothing" --explorers=
expect_usage_error "--explorers=core, the retired core half" \
    "--explorers takes only root, not: core" --explorers=core
# Next builds no real-node explorer, so --explorers has nothing to run.
expect_usage_error "--explorers on a tree with no real-node explorer" \
    "--explorers: this tree builds no real-node explorer" --explorers
expect_usage_error "--explorers=root on a tree with no real-node explorer" \
    "--explorers: this tree builds no real-node explorer" --explorers=root
# ci-local.sh's ROOT_EXPLORER must agree with the source: false exactly when
# the real-node explorer module is declared under #[cfg(any())]. If the module
# is built again with the constant left false, the root half and the mutation
# lines whose test is a root explorer would quietly never run. Read, not
# built: the nearest line above `mod explore;` that is not a comment decides.
SETTLE_MOD="$SCRIPT_DIR/../../crates/fips/src/node/tests/settle/mod.rs"
root_const=$(sed -n 's/^ROOT_EXPLORER=\(true\|false\)$/\1/p' "$CI_LOCAL")
root_attr=$(awk '/^mod explore;$/ { print prev; found = 1; exit }
    !/^[[:space:]]*\/\// { prev = $0 }
    END { if (!found) print "missing" }' "$SETTLE_MOD" 2>/dev/null)
case "$root_attr" in
    missing|"") root_built="" ;;
    "#[cfg(any())]") root_built=false ;;
    *) root_built=true ;;
esac
check "ROOT_EXPLORER agrees with how crates/fips/src/node/tests/settle/mod.rs declares mod explore" \
    "$([ -n "$root_const" ] && [ "$root_const" = "$root_built" ] && echo 0 || echo 1)" \
    "ROOT_EXPLORER=${root_const:-unset}, module built: ${root_built:-not found}"

expect_usage_error "--tier without a value" "--tier needs a value" --tier
expect_usage_error "--tier 4" "--tier takes 1, 2 or 3, not: 4" --tier 4
expect_usage_error "--tier 0" "--tier takes 1, 2 or 3, not: 0" --tier 0
expect_usage_error "--tier two" "--tier takes 1, 2 or 3, not: two" --tier two
FIPS_CI_TIER=9 expect_usage_error "FIPS_CI_TIER=9" "--tier takes 1, 2 or 3, not: 9"
expect_usage_error "--plan without --tier" "--plan needs --tier" --plan
for opt in --build-only --test-only --skip-integration --skip-chaos --baremetal \
        --slow-tests --explorers --explorers=root --cross-check --root-tests \
        --with-tor --only --rerun; do
    args=(--tier 2 "$opt")
    case "$opt" in --only|--rerun) args+=(firewall) ;; esac
    want="${opt%%=*}"
    expect_usage_error "--tier 2 with $opt" "--tier 2 cannot be combined with $want" "${args[@]}"
done
# The option order does not matter, and tier 3 refuses them too, but for Tor.
expect_usage_error "--slow-tests before --tier 3" \
    "--tier 3 cannot be combined with --slow-tests" --slow-tests --tier 3
expect_usage_error "--tier 1 with --with-tor" \
    "--tier 1 cannot be combined with --with-tor" --tier 1 --with-tor

# --plan for each tier: exit 0, nothing built (the stubs would exit 97), and
# the stages that tell the tiers apart.
expect_plan() {
    local name="$1" want="$2" refuse="$3"
    shift 3
    invoke "$@"
    check "$name: exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)" "rc=$RC"
    local missing=() present=() w
    for w in $want; do grep -qxF -- "$w" <<<"$OUT" || missing+=("$w"); done
    for w in $refuse; do grep -qxF -- "$w" <<<"$OUT" && present+=("$w"); done
    check "$name: lists $want" "${#missing[@]}" "missing: ${missing[*]:-none}"
    check "$name: does not list $refuse" "${#present[@]}" "present: ${present[*]:-none}"
    return 0
}
expect_plan "--tier 1 --plan" \
    "ci-parity core-baremetal cross-check-x86_64-apple-darwin unit-tests core-fence-tests known-defect release-test-compile root-tests" \
    "mutations musl-tests build-integration chaos-tcp-mesh agreement-break root-explorers mutations-explorers build deb-build build-profiling" \
    --tier 1 --plan
# On next the break lane is off, so no tier's plan lists it, and with no
# real-node explorer tier 2 lists neither the walks nor their mutation lines.
expect_plan "--tier 2 --plan" \
    "root-tests mutations musl-tests build-integration chaos-tcp-mesh rpm-install deb-build build-profiling" \
    "core-explorers root-explorers mutations-explorers chaos-batch1-tcp-mesh chaos-maelstrom tor-socks5 build agreement-break" \
    --tier 2 --plan
# The .deb is the release build at tier 2, so it comes first in the build
# stage, before the lints.
check "--tier 2 --plan: deb-build comes before clippy" \
    "$(invoke --tier 2 --plan; d=$(grep -nx deb-build <<<"$OUT" | cut -d: -f1); f=$(grep -nx clippy <<<"$OUT" | cut -d: -f1); [ -n "$d" ] && [ -n "$f" ] && [ "$d" -lt "$f" ] && echo 0 || echo 1)"
expect_plan "--tier 3 --plan" \
    "mutations musl-tests chaos-tcp-mesh chaos-batch3-tcp-mesh chaos-maelstrom chaos-maelstrom-sparse chaos-dead-grace-long" \
    "tor-socks5 core-explorers root-explorers mutations-explorers agreement-break" \
    --tier 3 --plan
expect_plan "--tier 3 --with-tor --plan" "tor-socks5 tor-directory" "" \
    --plan --with-tor --tier 3
FIPS_CI_TIER=1 expect_plan "FIPS_CI_TIER=1 --plan" "root-tests" "mutations" --plan
# A tier overrides the builder's environment switches rather than refusing
# them, and says so.
FIPS_CI_SLOW_TESTS=1 FIPS_CI_ROOT_TESTS=1 expect_plan "--tier 1 under FIPS_CI_SLOW_TESTS=1" \
    "root-tests" "mutations" --tier 1 --plan
check "--tier 1 under FIPS_CI_SLOW_TESTS=1: says the switches are ignored" \
    "$(grep -qF -- "FIPS_CI_* switches in the environment are ignored" <<<"$ERR" && echo 0 || echo 1)"
# --part: one share of tier 3, so it needs that tier and a known name; the Tor
# suites go with the chaos part alone.
expect_usage_error "--part without a value" "--part needs a value" --tier 3 --part
expect_usage_error "--part with an unknown name" \
    "--part takes chaos or compat, not: bogus" --tier 3 --part bogus
expect_usage_error "--part root-explorers, retired into tier 2" \
    "--part takes chaos or compat, not: root-explorers" --tier 3 --part root-explorers
expect_usage_error "--part root-explorers --plan, the builder's nightly probe" \
    "--part takes chaos or compat, not: root-explorers" --tier 3 --part root-explorers --plan
expect_usage_error "--part core-explorers --plan, the builder's nightly probe of the retired part" \
    "--part takes chaos or compat, not: core-explorers" --tier 3 --part core-explorers --plan
expect_usage_error "--part without a tier" "--part needs --tier 3" --part chaos
expect_usage_error "--part with --tier 2" "--part needs --tier 3" --tier 2 --part chaos
expect_usage_error "--part --plan without a tier" "--part needs --tier 3" --part chaos --plan
expect_usage_error "--part with --slow-tests" \
    "--tier 3 cannot be combined with --slow-tests" --tier 3 --part chaos --slow-tests

# The part's plan is exactly its own results. The chaos part's count comes
# from ci-local.sh's own arrays: each CI scenario NIGHTLY_CHAOS_RUNS times,
# the long scenarios, and the integration build.
n_chaos=$(invoke --list; grep -c '^    chaos-' <<<"$OUT")
n_runs=$(sed -n 's/^NIGHTLY_CHAOS_RUNS=\([0-9]*\)$/\1/p' "$CI_LOCAL")
n_long=$(sed -n '/^NIGHTLY_LONG=(/,/^)/p' "$CI_LOCAL" | grep -c '^    "')
want_chaos=$(( n_chaos * n_runs + n_long + 1 ))
invoke --tier 3 --part chaos -j 2 --plan
check "--part chaos -j 2 --plan: exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)" "rc=$RC"
plan_lines="$(grep -v '^#' <<<"$OUT")"
check "--part chaos --plan: lists $want_chaos results ($n_chaos scenarios x $n_runs, $n_long long, the build)" \
    "$([ "$(grep -c . <<<"$plan_lines")" -eq "$want_chaos" ] && [ "$want_chaos" -gt 1 ] && echo 0 || echo 1)" \
    "got $(grep -c . <<<"$plan_lines")"
check "--part chaos --plan: starts with build-integration" \
    "$([ "$(head -n 1 <<<"$plan_lines")" = build-integration ] && echo 0 || echo 1)"
check "--part chaos --plan: lists the batch and the long scenarios" \
    "$(grep -qx chaos-batch1-tcp-mesh <<<"$plan_lines" && grep -qx chaos-dead-grace-long <<<"$plan_lines" && echo 0 || echo 1)"
check "--part chaos --plan: lists no Tor suite" \
    "$(grep -qx tor-socks5 <<<"$plan_lines" && echo 1 || echo 0)"
expect_plan "--part chaos --with-tor --plan" "tor-socks5 tor-directory chaos-maelstrom build-integration" \
    "unit-tests ci-parity" --tier 3 --part chaos --with-tor --plan

# The compat part, on a copy of ci-local.sh whose COMPAT_SUITES holds every
# scenario interop/scenarios.py names, and on one where it is empty, whichever
# of the two this tree has. The rest of each copy's tree is links to this one.
compat_tree() {
    local root="$STUB_DIR/tree-$1" f
    mkdir -p "$root/testing"
    ln -s "$(cd "$SCRIPT_DIR/../.." && pwd)/Cargo.toml" "$root/Cargo.toml"
    for f in "$SCRIPT_DIR"/../*; do
        [ "$(basename "$f")" = ci-local.sh ] || ln -s "$(realpath "$f")" "$root/testing/"
    done
    python3 - "$CI_LOCAL" "$root/testing/ci-local.sh" "$2" <<'PY' || return 1
import re
import sys
source, copy, names = sys.argv[1:4]
text, n = re.subn(r"^COMPAT_SUITES=\(.*?\)$", f"COMPAT_SUITES=({' '.join(names.split())})",
                  open(source).read(), flags=re.M | re.S)
if n != 1:
    sys.exit(f"ci-args-test: {n} COMPAT_SUITES arrays in {source}, not 1")
open(copy, "w").write(text)
PY
    INVOKED="$root/testing/ci-local.sh"
    return 0
}
compat_names="$(python3 -B "$SCRIPT_DIR/../interop/scenarios.py" --names)"
n_compat=$(grep -c '^compat-' <<<"$compat_names")
check "interop/scenarios.py names the mixed-version scenarios" \
    "$([ "$n_compat" -gt 0 ] && echo 0 || echo 1)" "$n_compat"

compat_tree all "$compat_names" || check "a copy with every mixed-version scenario" 1
invoke --tier 3 --part compat -j 2 --plan
check "--part compat -j 2 --plan: exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)" "rc=$RC"
check "--part compat --plan: lists the integration build and the $n_compat scenarios, nothing else" \
    "$([ "$(grep -v '^#' <<<"$OUT")" = "$(printf '%s\n' build-integration "$compat_names")" ] && echo 0 || echo 1)" \
    "got $(grep -vc '^#' <<<"$OUT")"
expect_plan "--tier 3 --plan, with mixed-version scenarios" \
    "$(tr '\n' ' ' <<<"$compat_names")chaos-maelstrom" "" --tier 3 --plan
expect_plan "--tier 2 --plan, with mixed-version scenarios" \
    "chaos-tcp-mesh" "$(tr '\n' ' ' <<<"$compat_names")" --tier 2 --plan
expect_plan "--part chaos --plan, with mixed-version scenarios" \
    "chaos-maelstrom" "$(tr '\n' ' ' <<<"$compat_names")" --tier 3 --part chaos --plan
expect_usage_error "--part compat with --with-tor" \
    "--with-tor goes with --part chaos, not --part compat" --tier 3 --part compat --with-tor
expect_usage_error "--part compat without a tier" "--part needs --tier 3" --part compat
expect_usage_error "--rerun compat-mesh is a known suite" \
    "--rerun cannot be combined with --build-only" --rerun compat-mesh --build-only

compat_tree none "" || check "a copy with no mixed-version scenario" 1
expect_usage_error "--part compat --plan on a tree with no mixed-version scenarios" \
    "--part compat: this tree has no mixed-version scenarios" --tier 3 --part compat --plan
expect_usage_error "--part compat on a tree with no mixed-version scenarios" \
    "--part compat: this tree has no mixed-version scenarios" --tier 3 --part compat
expect_plan "--tier 3 --plan, with no mixed-version scenario" \
    "chaos-maelstrom" "$(tr '\n' ' ' <<<"$compat_names")" --tier 3 --plan
check "--tier 3 --plan, with no mixed-version scenario: no blank line" \
    "$(grep -qx '' <<<"$OUT" && echo 1 || echo 0)"
expect_usage_error "--rerun compat-mesh with no mixed-version scenario" \
    "Unknown suite: compat-mesh" --rerun compat-mesh
INVOKED="$CI_LOCAL"

# compat.sh takes many minutes and is one command, so it runs through run_bg
# like the mutation lane, for a signal's trap to run at once.
check "run_compat runs interop/compat.sh through run_bg" \
    "$(fn_body run_compat | grep -v '^ *#' | tr -d '\\\n' | grep -qE 'run_bg env [^;|&]*bash "\$SCRIPT_DIR/interop/compat\.sh"' && echo 0 || echo 1)"

check "--tier 1 --plan: core-fence-tests without slow-tests" \
    "$(invoke --tier 1 --plan; grep -qF -- "slow-tests feature" <<<"$OUT" && echo 1 || echo 0)"
check "--tier 2 --plan: core-fence-tests with slow-tests" \
    "$(invoke --tier 2 --plan; grep -qF -- "core-fence-tests runs with fips-core's slow-tests feature" <<<"$OUT" && echo 0 || echo 1)"

echo ""
if [ "$FAILURES" -eq 0 ]; then
    echo "All ci-local.sh argument cases passed"
    exit 0
fi
echo "$FAILURES ci-local.sh argument check(s) failed"
exit 1
