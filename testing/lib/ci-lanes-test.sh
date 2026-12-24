#!/bin/bash
# Tests for the integration stage's parallel lanes (lanes.sh), the build
# stage's concurrent steps (steps.sh) and the process-tree teardown under
# them (proc-tree.sh), driving the shipped functions with planted lane and
# step bodies. Each run case starts this script again
# as a stand-in for ci-local.sh (--parent), which sources both libraries and
# installs ci-local.sh's trap shape: TERM and INT run the teardown and exit
# 143 or 130, EXIT runs it and keeps the status.
#
#   (a) a lane that records a red reds the run and names the suite; a chaos
#       child's green then the lane's red for one result ends red (last wins)
#   (b) a lane killed with KILL mid-run records lane-<name> red, and its log
#       is still printed
#   (c) a lane that exits 0 without finishing records lane-<name> red
#   (d) TERM to the parent's PID, TERM to its process group, TERM while
#       lanes_run waits on the prep lane, and INT: no descendant left, no
#       grandchild's marker written (one under a direct `timeout`, one under
#       a `timeout` in a nested subshell), each lane log printed once, and
#       the image lanes never started when prep was cut short
#   (d2) as (d), TERM to the PID, with a suite whose TERM handler forks a
#       child that would write a marker after the teardown's grace; and
#       (d2t) the same suite run under GNU timeout, as deb-install and
#       rpm-install are, whose process group is not the lane's. In (d) and
#       (d2) only the lanes' watchdogs may be left when the teardown
#       returns, so the teardown is shown to stop everything without them;
#       (d2b) a suite under GNU timeout whose TERM handler backgrounds its
#       cleanup child and exits, so the child is in the timeout's process
#       group and no longer below anything the teardown walks from
#   (k) TERM to the parent's PID while it runs a long child through run_bg
#       before any lane has started, as ci-local.sh runs the mutation lane:
#       the teardown, with no lanes to name, still stops the child and the
#       GNU timeout under it
#   (k2) lanes that cannot start (no temporary directory) each record
#       lane-<name> red, and (k3) a prep lane that cannot start records
#       lane-prep red and starts no image lane; neither prints "no such job"
#   (e) a lane that ends while ci-local.sh's run_chaos_set, read out of it,
#       throttles three jobs at width 2: two at most run at once, the lane's
#       status is still collected, and stderr has no "no such job" line
#   (f) load-annotate.py: interleaved lanes' windows each start at their own
#       lane's previous mark; an untagged log gives the sequential windows;
#       the stage 3 line, with a "runs ?" sample counted unknown, not 0
#   (f2) ci-local.sh's foreign_runs, read out of it: ? when docker ps fails,
#       the count of other runs when it lists them
#   (g) the parent killed by process group with no trap, as the self-hosted CI
#       runner stops a run: the lanes' watchdogs stop the lane and the GNU
#       timeout under it; a daemon the lane started, which left its tree and
#       group, outlives that, and ci-cleanup.sh --processes refuses while the
#       run's live marker names a live PID, then kills it in one pass. The
#       stand-in parent is exec'd with the run id, so this case cannot tell
#       whether ci-local.sh restarts to carry it; ci-args-test.sh pins that
#   (g2) the builder's stop landing while the parent's trap runs: TERM to its
#       process group, then KILL once a suite's TERM handler has forked its
#       late child; the watchdog, which the teardown leaves alone, stops the
#       child the cut-off teardown would have
#   (h) a green run whose EXIT trap runs the teardown after the lanes were
#       collected prints each lane log exactly once
#   (i) lane_step writes "[lane <lane>] begin <label>" to the run log before
#       the step's own output and its result
#   (j) lanes_run given a lane with no function, or arguments without the
#       two --, records lanes-setup red and starts nothing
#   (s) the build stage's concurrent steps, with ci-local.sh's record() and
#       print_summary read out of it: two steps run at once; a red in
#       either slot reds the run's exit status and its summary; each result
#       lands in the parent's RESULTS; each step's output is printed once,
#       in start order, though the second ends first
#   (s1) two steps that cannot start (no temporary directory) each record
#       red, and the steps_wait after them returns 1
#   (s2) ci-local.sh's run_build, read out of it, around a planted
#       build_steps that starts a slow step and returns 1 at once: run_build
#       returns only once the step has ended, and records it, green or red
#   (r) ci-local.sh's build stage itself (run_build and build_steps, read
#       out of it) over a stand-in cargo and stand-in step scripts: the two
#       workspace clippy passes run at once, the --all-features one in
#       <target>/clippy-all-features, and so do core-fence and
#       core-fence-slow, the latter in <target>/core-fence-slow, with
#       <target> CARGO_TARGET_DIR or target; a red in any of the four slots
#       reds the stage, the run and its summary, records its partner with
#       the partner's own status, and runs no step after the pair
#   (rd) the same stage where the package is built (deb_early), over a
#       stand-in build_ci_deb: the package builds while the lints run;
#       deb-build is recorded with the build's own status, BUILD_GATE opens
#       only on a green build, and ci-local.sh's own build_ci_deb then reuses
#       that package, or its failure, rather than building again; a red lint
#       still waits for the build and records it; a build killed before it
#       wrote its status is red; and a lint that rewrites Cargo.lock while
#       the package builds reds deb-build
#   (s3) TERM to the parent's PID, INT to it, and (s3-gterm) TERM to its
#       process group, as the self-hosted CI runner stops a run, while it waits on
#       two steps, each with a grandchild under a direct timeout and one under
#       a timeout in a nested subshell: no descendant left, no marker written,
#       each step's output printed once as stopped by the teardown; and (s3g)
#       the parent killed by process group with no trap: the step's watchdog
#       stops the step and both of its timeouts
#
# Run:
#   ./ci-lanes-test.sh
# Exits 0 only if every case passes; 1 if any fails; 2 if a function it tests
# cannot be found, which is not a pass. Linux, bash 5.1 or later, and
# util-linux setsid. About 20 s. On exit it kills any stand-in process a
# failed case left running.

# The planted lane bodies and stand-ins are called by lanes_run, by a lane,
# or by code read out of ci-local.sh, never by name here.
# shellcheck disable=SC2329
# steps_wait takes optional step names, and the cases call it with none, to
# collect every step.
# shellcheck disable=SC2119

set -u

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CI_LOCAL="$LIB_DIR/../ci-local.sh"
CLEANUP="$LIB_DIR/../ci-cleanup.sh"
ANNOTATE="$LIB_DIR/load-annotate.py"
SELF="$LIB_DIR/ci-lanes-test.sh"

# shellcheck source=SCRIPTDIR/proc-tree.sh
. "$LIB_DIR/proc-tree.sh"
# shellcheck source=SCRIPTDIR/lanes.sh
. "$LIB_DIR/lanes.sh"

# shellcheck source=SCRIPTDIR/steps.sh
. "$LIB_DIR/steps.sh"

for fn in tree_kill env_sweep lanes_wait_any start_lane lane_step replay_result \
        lane_collect wait_lanes lanes_run lanes_teardown step_start step_collect \
        steps_wait steps_teardown; do
    if ! declare -F "$fn" >/dev/null; then
        echo "ci-lanes-test: $fn() not found in lanes.sh, steps.sh or proc-tree.sh; nothing was tested" >&2
        exit 2
    fi
done

# ci_fn <name>: define the function <name> as ci-local.sh has it, read out of
# the file; exit 2 when it is not there, which is not a pass.
ci_fn() {
    local body
    body="$(awk -v n="$1" '$0 ~ "^" n "\\(\\) \\{" { p = 1 } p { print } p && /^}/ { exit }' "$CI_LOCAL")"
    if [[ -z "$body" ]]; then
        echo "ci-lanes-test: $1() not found in $CI_LOCAL; nothing was tested" >&2
        exit 2
    fi
    eval "$body"
}

# ── The stand-in parent (--parent <case> <work-dir>) ───────────────────────
if [[ "${1:-}" == --parent ]]; then
    CASE="$2"
    W="$3"
    declare -A RESULTS=()
    OVERALL=0
    record() {
        local name="$1" rc="$2"
        RESULTS["$name"]=$rc
        if [[ $rc -ne 0 ]]; then
            OVERALL=1
            echo "FAIL $name"
        else
            echo "PASS $name"
        fi
    }
    # survivors: the PIDs of this case still alive, other than this shell and
    # the lanes' watchdogs, each of which leads a process group of its own
    # that its sleep and ps children share. Reads /proc only, so it forks
    # nothing that it would then find.
    survivors() {
        local d p var stat
        local -a f
        local -A wd=()
        for p in "${LANE_WD[@]}"; do wd[$p]=1; done
        for d in /proc/[0-9]*; do
            p="${d#/proc/}"
            [[ "$p" == "$$" ]] && continue
            while IFS= read -r -d '' var; do
                [[ "$var" == "CI_LANES_TEST_TAG=$W" ]] || continue
                read -r stat 2>/dev/null <"$d/stat" || break
                read -r -a f <<<"${stat##*) }"
                [[ "${f[0]}" == Z || -n "${wd[${f[2]}]:-}" ]] || echo "$p"
                break
            done 2>/dev/null <"$d/environ"
        done
    }
    on_signal() {
        trap '' TERM INT EXIT
        echo "trap $1" >>"$W/trap"
        # shellcheck disable=SC2119  # no -x: this parent has no sampler
        lanes_teardown
        steps_teardown
        # What the teardown itself left: the watchdogs act only once this
        # shell has gone, and ci-local.sh's docker cleanup runs before that.
        survivors >"$W/after-teardown"
        if [[ "$1" == TERM ]]; then exit 143; else exit 130; fi
    }
    on_exit() {
        local code=$?
        trap '' TERM INT EXIT
        # shellcheck disable=SC2119
        lanes_teardown
        steps_teardown
        exit "$code"
    }
    trap 'on_signal TERM' TERM
    trap 'on_signal INT' INT
    trap on_exit EXIT
    echo "$$" >"$W/parent.pid"

    # A suite that starts two grandchildren, each writing a marker after 5 s:
    # one under a timeout in a nested subshell, one under a direct timeout.
    hold_suite() {
        ( timeout 300 sh -c "sleep 5; touch '$W/marker.$1.nested'" ) &
        touch "$W/ready.$1"
        timeout 300 sh -c "sleep 5; touch '$W/marker.$1.direct'"
        wait
        record "$1" 0
    }
    lane_hold() { lane_step hold hold_suite hold; }
    lane_idle() { lane_step idle sleep 30; record idle 0; }
    lane_after() { touch "$W/marker.after-ran"; record after 0; }
    prep_hold() { hold_suite prep; }
    # A suite that, like medium-change's and the NAT lab's, traps TERM and
    # cleans up in a child it forks from the handler.
    trapper_suite() {
        bash -c "trap 'touch $W/handler.ran; sh -c \"sleep 4; touch $W/marker.late\"; exit 0' TERM
            touch '$W/ready.trapper'
            while :; do sleep 0.2; done"
        record trapper 0
    }
    lane_trapper() { lane_step trapper trapper_suite; }
    lane_trappert() {
        lane_step trappert timeout 300 bash -c "trap 'sh -c \"sleep 4; touch $W/marker.late\"; exit 0' TERM
            touch '$W/ready.trappert'
            while :; do sleep 0.2; done"
    }
    lane_trapbg() {
        lane_step trapbg timeout 300 bash -c "trap '( sleep 4; touch $W/marker.late ) & exit 0' TERM
            touch '$W/ready.trapbg'
            while :; do sleep 0.2; done"
    }
    lane_red() {
        lane_step s1 record s1 0
        lane_step s2 record s2 1
    }
    lane_pair() {
        ( record p 0 )
        record p 1
    }
    lane_victim() {
        echo "$BASHPID" >"$W/victim.pid"
        echo "victim running"
        touch "$W/ready.victim"
        sleep 30
        record victim 0
    }
    lane_nodone() { record nodone-before 0; exit 0; }
    lane_one() { lane_step one record one 0; }
    lane_two() { lane_step two record two 0; }
    lane_three() { lane_step three record three 0; }
    step_fn() { echo "step output"; record stepped 0; }
    lane_steps() { lane_step lbl step_fn; }
    # A step under GNU timeout, whose process group is not the lane's, after
    # a daemon that leaves both the lane's tree and its group.
    lane_gsweep() {
        lane_step g0 setsid -f sh -c "echo \$\$ >'$W/daemon.pid'; sleep 6; touch '$W/marker.daemon'"
        lane_step g1 timeout 300 sh -c "touch '$W/ready.gsweep'; sleep 5; touch '$W/marker.g1'"
        lane_step g2 sh -c "sleep 1; touch '$W/marker.g2'"
    }

    # The build stage's steps (s, s2, s3, r): ci-local.sh's own record() and
    # print_summary, with what they call stood in for.
    if [[ "$CASE" == s* || "$CASE" == r-* ]]; then
        # shellcheck disable=SC2034  # read by the functions read out of ci-local.sh
        {
            SCRIPT_DIR="$LIB_DIR/.."
            CI_LOAD_LOG="$W/load.log"
            CI_LOAD_THRESHOLD=15
            SKIPPED=()
            RED="" GREEN="" YELLOW="" BOLD="" RESET=""
        }
        : >"$CI_LOAD_LOG"
        load_mark() { :; }
        pass() { echo "PASS $*"; }
        fail() { echo "FAIL $*"; }
        stage() { echo "== $*"; }
        ci_fn record
        ci_fn print_summary
    fi
    # pair_step <me> <other> <rc> <delay>: prints, waits up to 5 s to see the
    # other step running (so the two must overlap), then after <delay>
    # returns <rc>; 3 if the other never started.
    pair_step() {
        local end=$(( SECONDS + 5 ))
        echo "output of $1"
        touch "$W/started.$1"
        while [[ ! -e "$W/started.$2" ]] && (( SECONDS < end )); do sleep 0.05; done
        if [[ ! -e "$W/started.$2" ]]; then
            echo "$1 never saw $2 running"
            return 3
        fi
        sleep "$4"
        echo "end of $1"
        return "$3"
    }
    slow_step() { sleep 1.5; touch "$W/done.slow"; return "$1"; }
    hold_step() {
        ( timeout 300 sh -c "sleep 5; touch '$W/marker.$1.nested'" ) &
        echo "partial output of $1"
        touch "$W/ready.$1"
        timeout 300 sh -c "sleep 5; touch '$W/marker.$1.direct'"
        wait
    }
    # pair <rc of a> <rc of b>: a ends after b, and its output still comes
    # first.
    pair() {
        local rc=0
        step_start a pair_step a b "$1" 0.6
        step_start b pair_step b a "$2" 0.1
        steps_wait || rc=$?
        echo "WAIT $rc"
        print_summary
    }

    case "$CASE" in
        s-green) pair 0 0 ;;
        s-red-a) pair 1 0 ;;
        s-red-b) pair 0 1 ;;
        s1)
            rc=0
            step_start a pair_step a b 0 0
            step_start b pair_step b a 0 0
            steps_wait || rc=$?
            echo "WAIT $rc"
            ;;
        s2|s2-red)
            ci_fn run_build
            ci_fn deb_collect
            # shellcheck disable=SC2034  # read by deb_collect: no package build
            CI_DEB_STATE=""
            # shellcheck disable=SC2329  # called by run_build
            build_steps() {
                step_start slow slow_step "$([[ "$CASE" == s2-red ]] && echo 1 || echo 0)"
                return 1
            }
            rc=0
            run_build || rc=$?
            echo "BUILD $rc"
            if [[ -e "$W/done.slow" ]]; then echo "SLOW ended before run_build returned"; fi
            ;;
        s3-term|s3-int|s3-gterm)
            step_start sa hold_step sa
            step_start sb hold_step sb
            steps_wait
            ;;
        s3g)
            step_start sa hold_step sa
            echo "$STEPS_DIR" >"$W/steps-dir"
            steps_wait
            ;;
        r-*)
            # The stage itself, over the stand-ins in $STUB_CI (built below,
            # before any case starts), which load-annotate.py is linked into.
            # shellcheck disable=SC2034  # read by the functions read out of ci-local.sh
            {
                SCRIPT_DIR="$STUB_CI"
                SKIP_INTEGRATION=true BUILD_ONLY=false TEST_ONLY=false RERUN=false
                ONLY_SUITE="" BAREMETAL=false CROSS_CHECK=false BUILD_PROFILING=true
                BUILD_GATE=1 CI_DEB_DONE=0 CI_DEB_RC=0 CI_DEB_PATH="" CI_DEB_STATE=""
            }
            PATH="$STUB_CI/bin:$PATH"
            info() { echo "INFO $*"; }
            for f in run_build build_steps run_cross_check deb_early deb_start deb_step \
                    deb_collect; do
                ci_fn "$f"
            done
            cd "$W" || exit 2
            echo "the lock" >Cargo.lock
            if [[ "$CASE" == r-deb-* ]]; then
                # shellcheck disable=SC2034  # read by deb_early
                SKIP_INTEGRATION=false
                # The stand-in package build: it sees the lints start, then
                # ends as STUB_DEB says, setting CI_DEB_* as build_ci_deb does.
                build_ci_deb() {
                    local end=$(( SECONDS + 5 ))
                    CI_DEB_DONE=1
                    echo "building the package"
                    while [[ ! -e "$W/started.clippy" ]] && (( SECONDS < end )); do sleep 0.05; done
                    [[ -e "$W/started.clippy" ]] || echo "deb-build ran alone" >>"$W/alone"
                    sleep "${STUB_DEB_SLEEP:-0.5}"
                    case "${STUB_DEB:-ok}" in
                        ok)
                            mkdir -p "$W/deploy"
                            CI_DEB_PATH="$W/deploy/fips_1.0_amd64.deb"
                            : >"$CI_DEB_PATH"
                            touch "$W/done.deb"
                            return 0 ;;
                        fail) CI_DEB_RC=124; touch "$W/done.deb"; return 1 ;;
                        die) kill -KILL "$BASHPID" ;;
                    esac
                }
            fi
            rc=0
            run_build || rc=$?
            echo "BUILD $rc"
            echo "GATE $BUILD_GATE"
            echo "DEB $CI_DEB_DONE $CI_DEB_RC $CI_DEB_PATH"
            [[ -e "$W/done.deb" ]] && echo "the package build ended before run_build returned"
            if [[ "$CASE" == r-deb-* ]]; then
                # A later suite's call, through ci-local.sh's own build_ci_deb.
                ci_fn build_ci_deb
                if build_ci_deb deb-install; then
                    echo "LATER 0 $CI_DEB_PATH"
                else
                    echo "LATER 1"
                fi
            fi
            print_summary
            ;;
        a) lanes_run red -- -- pair ;;
        b) lanes_run victim -- -- ;;
        c) lanes_run nodone -- -- ;;
        d-*) lanes_run hold -- -- idle ;;
        d3) lanes_run -- prep_hold -- after ;;
        d2) lanes_run trapper -- -- ;;
        d2t) lanes_run trappert -- -- ;;
        d2b) lanes_run trapbg -- -- ;;
        g) lanes_run gsweep -- -- ;;
        g2) lanes_run trapper -- -- ;;
        h) lanes_run one two -- -- three ;;
        i) lanes_run steps -- -- ;;
        j) lanes_run one nosuch -- -- ;;
        j2) lanes_run one ;;
        k) run_bg hold_suite nolanes ;;
        k2) lanes_run one -- -- two ;;
        k3) lanes_run -- prep_hold -- after ;;
        *) echo "unknown case $CASE" >&2; exit 2 ;;
    esac
    for name in "${!RESULTS[@]}"; do
        echo "RESULT $name ${RESULTS[$name]}"
    done
    echo "OVERALL $OVERALL"
    exit "$OVERALL"
fi

# ── The test ───────────────────────────────────────────────────────────────

FAILURES=0
ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ci-lanes-test.XXXXXX")"

# On exit, kill whatever a stand-in parent left running (its environment
# carries CI_LANES_TEST_TAG under $ROOT), then remove $ROOT.
cleanup() {
    local d var
    for d in /proc/[0-9]*; do
        while IFS= read -r -d '' var; do
            if [[ "$var" == "CI_LANES_TEST_TAG=$ROOT/"* ]]; then
                kill -KILL "${d#/proc/}" 2>/dev/null
                break
            fi
        done 2>/dev/null <"$d/environ"
    done
    rm -rf "$ROOT"
}
trap cleanup EXIT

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

# ok_if <command...>: 0 when the command succeeds, 1 otherwise, for check.
ok_if() { if "$@"; then echo 0; else echo 1; fi; }

# tagged <tag>: PIDs whose environment carries CI_LANES_TEST_TAG=<tag>. Every
# process a stand-in parent starts carries it, lanes included, since the
# parent is exec'd with it.
tagged() {
    local d p var
    for d in /proc/[0-9]*; do
        p="${d#/proc/}"
        while IFS= read -r -d '' var; do
            if [[ "$var" == "CI_LANES_TEST_TAG=$1" ]]; then
                echo "$p"
                break
            fi
        done 2>/dev/null <"$d/environ"
    done
}

# start_parent <case> [env...]: start a stand-in parent in its own process
# group with job control, so it can trap INT; sets PARENTS[<case>] and W.
# INT is reset to its default first: the self-hosted CI runner starts each run as
# an asynchronous command of a non-interactive shell, so the whole run
# inherits INT ignored, and bash cannot trap a signal ignored on entry.
declare -A PARENTS=()
start_parent() {
    local c="$1"
    shift
    W="$ROOT/$c"
    mkdir -p "$W"
    set -m
    env --default-signal=INT CI_LANES_TEST_TAG="$W" "$@" bash "$SELF" --parent "$c" "$W" >"$W/out" 2>"$W/err" &
    PARENTS[$c]=$!
    set +m
}

# await <file>...: wait up to 10 s for every file to exist.
await() {
    local f end=$(( SECONDS + 10 ))
    for f in "$@"; do
        while [[ ! -e "$f" ]] && (( SECONDS < end )); do sleep 0.05; done
        [[ -e "$f" ]] || return 1
    done
    return 0
}

# case_status <case>: wait for that case's parent and return its exit status.
case_status() {
    wait "${PARENTS[$1]}" 2>/dev/null
}

result_of() { sed -n "s/^RESULT $2 //p" "$ROOT/$1/out"; }
lane_logs() { grep -c "^=== lane $2 (" "$ROOT/$1/out"; }

# ── The stand-ins the build stage cases (r) run over: cargo, and the step
#    scripts ci-local.sh runs from its SCRIPT_DIR. Each logs what it was run
#    as, with CARGO_TARGET_DIR, to $STUB_LOG/calls, and fails when its step
#    is named in STUB_FAIL. A step that has a partner waits up to 5 s to see
#    it start, and notes in $STUB_LOG/alone when it did not. ────────────────

STUB_CI="$ROOT/stub-ci"
export STUB_CI
mkdir -p "$STUB_CI/bin" "$STUB_CI/lib" "$STUB_CI/nostr-ban"
ln -s "$ANNOTATE" "$STUB_CI/lib/load-annotate.py"
cat >"$STUB_CI/step" <<'STUB'
#!/bin/bash
# step <name> <partner or ->: the stand-in for one build stage step.
s="$1" o="$2"
echo "$s ${CARGO_TARGET_DIR-unset}" >>"$STUB_LOG/calls"
echo "output of $s"
touch "$STUB_LOG/started.$s"
# A stale lock, which an unlocked cargo rewrites in place.
if [ "$s" = clippy-default-features ] && [ -n "${STUB_REWRITE_LOCK:-}" ]; then
    echo "rewritten" >>Cargo.lock
fi
if [ "$o" != - ]; then
    end=$((SECONDS + 5))
    while [ ! -e "$STUB_LOG/started.$o" ] && [ "$SECONDS" -lt "$end" ]; do sleep 0.05; done
    [ -e "$STUB_LOG/started.$o" ] || echo "$s ran alone" >>"$STUB_LOG/alone"
fi
sleep 0.2
case " ${STUB_FAIL:-} " in *" $s "*) exit 1 ;; esac
exit 0
STUB
cat >"$STUB_CI/bin/cargo" <<'STUB'
#!/bin/bash
case "$*" in
    "tree --workspace --locked") exec "$STUB_CI/step" lock-file - ;;
    "clippy --all-targets --all-features -- -D warnings") exec "$STUB_CI/step" clippy clippy-default-features ;;
    "clippy --all-targets -- -D warnings") exec "$STUB_CI/step" clippy-default-features clippy ;;
    "clippy -p fips-core --lib -- -D warnings") exec "$STUB_CI/step" core-fence-lib - ;;
    "clippy -p fips-core --all-targets -- -D warnings") exec "$STUB_CI/step" core-fence core-fence-slow ;;
    "clippy -p fips-core --all-targets --features slow-tests -- -D warnings") exec "$STUB_CI/step" core-fence-slow core-fence ;;
    "doc -p fips-core --no-deps") exec "$STUB_CI/step" core-doc - ;;
    "build --workspace --features profiling") exec "$STUB_CI/step" build-profiling - ;;
    "clippy --release -p fips-mesh --lib --bins -- -D warnings") exec "$STUB_CI/step" release-lint - ;;
esac
echo "stand-in cargo: not a build stage command: $*"
exit 99
STUB
# stub_script <path under STUB_CI> <step>: a step script that is the stand-in.
stub_script() {
    cat >"$STUB_CI/$1" <<STUB
#!/bin/bash
exec "\$STUB_CI/step" $2 -
STUB
}
stub_script check-nft-syntax.sh nft-syntax
stub_script nostr-ban/test.sh nostr-ban
stub_script check-members.sh member-check
chmod +x "$STUB_CI/step" "$STUB_CI/bin/cargo"

# ── Signal cases first: they run beside each other, and each needs a few
#    seconds of quiet afterwards to show no marker is written. ──────────────

start_parent d-pid
start_parent d-group
start_parent d3
start_parent d-int
start_parent d2 TREE_KILL_GRACE=2
start_parent d2t TREE_KILL_GRACE=2
start_parent d2b TREE_KILL_GRACE=2
start_parent k
start_parent g FIPS_CI_RUN_ID=lanes-test-g-$$
start_parent g2 TREE_KILL_GRACE=2
start_parent s3-term
start_parent s3-int
start_parent s3-gterm
start_parent s3g
for c in d-pid d-group d-int; do
    await "$ROOT/$c/ready.hold" || check "$c: the lane started" 1
done
await "$ROOT/d3/ready.prep" || check "d3: the prep lane started" 1
await "$ROOT/d2/ready.trapper" || check "d2: the lane started" 1
await "$ROOT/d2t/ready.trappert" || check "d2t: the lane started" 1
await "$ROOT/d2b/ready.trapbg" || check "d2b: the lane started" 1
await "$ROOT/k/ready.nolanes" || check "k: the child started" 1
await "$ROOT/g/ready.gsweep" "$ROOT/g/daemon.pid" || check "g: the lane started" 1
await "$ROOT/g2/ready.trapper" || check "g2: the lane started" 1
for c in s3-term s3-int s3-gterm; do
    await "$ROOT/$c/ready.sa" "$ROOT/$c/ready.sb" || check "$c: both steps started" 1
done
await "$ROOT/s3g/ready.sa" || check "s3g: the step started" 1
sleep 0.3
kill -TERM "${PARENTS[d-pid]}"
kill -TERM -- "-${PARENTS[d-group]}"
kill -TERM "${PARENTS[d3]}"
kill -INT "${PARENTS[d-int]}"
kill -TERM "${PARENTS[d2]}"
kill -TERM "${PARENTS[d2t]}"
kill -TERM "${PARENTS[d2b]}"
kill -TERM "${PARENTS[k]}"
kill -TERM "${PARENTS[s3-term]}"
kill -INT "${PARENTS[s3-int]}"
# (s3-gterm): the builder's stop, TERM to the parent's process group. Each
# timeout in a step leads a group of its own, so only the teardown can reach
# it, and only while the step that started it is alive to lead the walk.
kill -TERM -- "-${PARENTS[s3-gterm]}"
# (g2): the builder's stop, cut to land while the parent's teardown runs.
# Each KILLed parent is waited for at once, so bash prints no job status
# line for it.
kill -TERM -- "-${PARENTS[g2]}"
await "$ROOT/g2/handler.ran" || check "g2: the suite's TERM handler ran" 1
sleep 0.2
kill -KILL -- "-${PARENTS[g2]}"
g2_rc=0
case_status g2 || g2_rc=$?
kill -KILL -- "-${PARENTS[g]}"
# (s3g): the builder's stop with no trap run. The step leads a group of its
# own, which the KILL does not reach, so its watchdog stops it. With no
# teardown, its output directory is left, as a killed run's would be; remove
# it here.
kill -KILL -- "-${PARENTS[s3g]}"
s3g_rc=0
case_status s3g || s3g_rc=$?
s3g_dir="$(cat "$ROOT/s3g/steps-dir" 2>/dev/null)"
[[ "$s3g_dir" == */fips-ci-steps.* ]] && rm -rf "$s3g_dir"

# (g): the parent is gone without its trap. Its lane leads a group of its
# own, so only the lane's watchdog can stop it.
case_status g
G_ID="lanes-test-g-$$"
daemon="$(cat "$ROOT/g/daemon.pid" 2>/dev/null)"
# not_daemon <tag>: the tagged PIDs other than the daemon and its sleep.
not_daemon() {
    tagged "$1" | grep -vxF -e "${daemon:-none}" -e "$(tree_snapshot "${daemon:-0}")"
}
end=$(( SECONDS + 5 ))
while [[ -n "$(not_daemon "$ROOT/g")" ]] && (( SECONDS < end )); do sleep 0.1; done
g_left="$(not_daemon "$ROOT/g" | tr '\n' ' ')"
check "g: the watchdog stops the lane once its parent is killed by group" \
    "$([ -z "$g_left" ] && echo 0 || echo 1)" "${g_left:-none} left"
check "g: the daemon, outside the lane's tree and group, outlives the watchdog" \
    "$([ -n "$daemon" ] && _proc_alive "$daemon" && echo 0 || echo 1)" "daemon ${daemon:-none}"
mkdir -p "$ROOT/live"
echo "$$" >"$ROOT/live/$G_ID.live"
rc=0
FIPS_CI_LIVE_DIR="$ROOT/live" bash "$CLEANUP" --run-id "$G_ID" --processes \
    >"$ROOT/g/sweep-refused" 2>&1 || rc=$?
check "g: --processes refuses while the live marker's PID is alive" \
    "$([ "$rc" -eq 1 ] && [ "$(tagged "$ROOT/g" | wc -l)" -gt 0 ] && echo 0 || echo 1)" "rc=$rc"
rm -f "$ROOT/live/$G_ID.live"
rc=0
# One pass, which must be enough for a process exec'd with the run id.
ENV_SWEEP_PASSES=1 FIPS_CI_LIVE_DIR="$ROOT/live" bash "$CLEANUP" --run-id "$G_ID" --processes \
    >"$ROOT/g/sweep" 2>&1 || rc=$?
end=$(( SECONDS + 2 ))
while [[ -n "$(tagged "$ROOT/g")" ]] && (( SECONDS < end )); do sleep 0.1; done
check "g: --processes exits 0, reports what it killed, and the daemon is gone" \
    "$([ "$rc" -eq 0 ] && grep -q '^env_sweep: killed [1-9]' "$ROOT/g/sweep" \
        && [ -z "$(tagged "$ROOT/g")" ] && echo 0 || echo 1)" \
    "rc=$rc: $(head -n 1 "$ROOT/g/sweep")"
rc=0
bash "$CLEANUP" --processes >/dev/null 2>&1 || rc=$?
check "g: --processes without --run-id exits 2" "$([ "$rc" -eq 2 ] && echo 0 || echo 1)" "rc=$rc"

for c in d-pid d-group d3 d2 d2t d2b k s3-term s3-gterm; do
    rc=0
    case_status "$c" || rc=$?
    check "$c: the parent exits 143" "$([ "$rc" -eq 143 ] && echo 0 || echo 1)" "rc=$rc"
done
for c in d-int s3-int; do
    rc=0
    case_status "$c" || rc=$?
    check "$c: the parent exits 130" "$([ "$rc" -eq 130 ] && echo 0 || echo 1)" "rc=$rc"
done
check "s3g: the parent was killed outright" "$([ "$s3g_rc" -eq 137 ] && echo 0 || echo 1)" "rc=$s3g_rc"
# Within 2 s of the KILL: the watchdog polls every 0.5 s, and the step and
# its timeouts end at the first TERM.
end=$(( SECONDS + 2 ))
while [[ -n "$(tagged "$ROOT/s3g")" ]] && (( SECONDS < end )); do sleep 0.1; done
s3g_left="$(tagged "$ROOT/s3g" | tr '\n' ' ')"
check "s3g: the step's watchdog stops it and both of its timeouts" \
    "$([ -z "$s3g_left" ] && echo 0 || echo 1)" "${s3g_left:-none} left"

check "g2: the parent was killed during its teardown" \
    "$([ "$g2_rc" -eq 137 ] && grep -q '^trap TERM' "$ROOT/g2/trap" && echo 0 || echo 1)" "rc=$g2_rc"

# Past every marker's delay: 5 s from the start, 4 s from d2's and g2's
# TERM, and 6 s for g's daemon.
sleep 6.5
for c in d-pid d-group d3 d-int d2 d2t d2b k g g2 s3-term s3-int s3-gterm s3g; do
    left="$(tagged "$ROOT/$c" | tr '\n' ' ')"
    check "$c: no descendant left" "$([ -z "$left" ] && echo 0 || echo 1)" "${left:-none}"
    markers="$(find "$ROOT/$c" -maxdepth 1 -name 'marker.*' -printf '%f ')"
    check "$c: no marker written" "$([ -z "$markers" ] && echo 0 || echo 1)" "${markers:-none}"
done
for c in d-pid d-group d3 d-int d2 d2t d2b k s3-term s3-int s3-gterm; do
    left="$(tr '\n' ' ' <"$ROOT/$c/after-teardown" 2>/dev/null || echo "no record")"
    check "$c: nothing but the watchdogs is left when the teardown returns" \
        "$([ -f "$ROOT/$c/after-teardown" ] && [ -z "$left" ] && echo 0 || echo 1)" "${left:-none}"
done
for c in d-pid d-group d-int; do
    check "$c: the trap ran" "$(ok_if grep -q '^trap ' "$ROOT/$c/trap")"
    for l in hold idle; do
        n=$(lane_logs "$c" "$l")
        check "$c: lane $l's log printed once" "$([ "$n" -eq 1 ] && echo 0 || echo 1)" "$n"
    done
done
n=$(lane_logs d3 prep)
check "d3: the prep lane's log printed once" "$([ "$n" -eq 1 ] && echo 0 || echo 1)" "$n"
check "d3: the image lane was never started" \
    "$([ "$(lane_logs d3 after)" -eq 0 ] && echo 0 || echo 1)"
n=$(lane_logs d2 trapper)
check "d2: the lane's log printed once" "$([ "$n" -eq 1 ] && echo 0 || echo 1)" "$n"
for c in s3-term s3-int s3-gterm; do
    for st in sa sb; do
        n=$(grep -c "^=== step $st ([0-9]* s, stopped by the teardown) ===\$" "$ROOT/$c/out")
        check "$c: step $st's output printed once, as stopped by the teardown" \
            "$([ "$n" -eq 1 ] && grep -qx "partial output of $st" "$ROOT/$c/out" && echo 0 || echo 1)" "$n"
    done
done

# ── Results ────────────────────────────────────────────────────────────────

start_parent a
rc=0; case_status a || rc=$?
check "a: a lane's red fails the run" \
    "$([ "$rc" -eq 1 ] && grep -qx 'OVERALL 1' "$ROOT/a/out" && echo 0 || echo 1)" "rc=$rc"
check "a: the red suite is named red, the green one green" \
    "$([ "$(result_of a s2)" = 1 ] && [ "$(result_of a s1)" = 0 ] && echo 0 || echo 1)" \
    "s2=$(result_of a s2) s1=$(result_of a s1)"
check "a: a child's green then the lane's red for one result is red" \
    "$([ "$(result_of a p)" = 1 ] && echo 0 || echo 1)" "p=$(result_of a p)"
check "a: no lane is recorded lost" \
    "$(grep -q '^RESULT lane-' "$ROOT/a/out" && echo 1 || echo 0)"

start_parent b
await "$ROOT/b/ready.victim" "$ROOT/b/victim.pid" || check "b: the lane started" 1
kill -KILL -- "-$(cat "$ROOT/b/victim.pid")"
rc=0; case_status b || rc=$?
check "b: a lane killed mid-run records lane-victim red" \
    "$([ "$(result_of b lane-victim)" = 1 ] && [ "$rc" -eq 1 ] && echo 0 || echo 1)" \
    "lane-victim=$(result_of b lane-victim) rc=$rc"
check "b: the killed lane's log is printed" \
    "$([ "$(lane_logs b victim)" -eq 1 ] && grep -qx 'victim running' "$ROOT/b/out" && echo 0 || echo 1)"

start_parent c
rc=0; case_status c || rc=$?
check "c: a lane that exits 0 without finishing records lane-nodone red" \
    "$([ "$(result_of c lane-nodone)" = 1 ] && [ "$rc" -eq 1 ] && echo 0 || echo 1)" \
    "lane-nodone=$(result_of c lane-nodone) rc=$rc"

start_parent h
rc=0; case_status h || rc=$?
check "h: a green run exits 0" "$([ "$rc" -eq 0 ] && echo 0 || echo 1)" "rc=$rc"
for l in one two three; do
    n=$(lane_logs h "$l")
    check "h: lane $l's log printed exactly once" "$([ "$n" -eq 1 ] && echo 0 || echo 1)" "$n"
done

start_parent j
rc=0; case_status j || rc=$?
check "j: a lane with no function reds the run and starts nothing" \
    "$([ "$rc" -eq 1 ] && [ "$(result_of j lanes-setup)" = 1 ] && [ "$(lane_logs j one)" -eq 0 ] \
        && grep -q 'lanes_run: no function lane_nosuch' "$ROOT/j/err" && echo 0 || echo 1)" \
    "rc=$rc lanes-setup=$(result_of j lanes-setup)"
start_parent j2
rc=0; case_status j2 || rc=$?
check "j2: lanes_run without its two -- reds the run" \
    "$([ "$rc" -eq 1 ] && [ "$(result_of j2 lanes-setup)" = 1 ] && echo 0 || echo 1)" \
    "rc=$rc lanes-setup=$(result_of j2 lanes-setup)"

# A temporary directory that does not exist, so start_lane cannot make
# LANE_DIR and no lane starts.
for c in k2 k3; do
    start_parent "$c" TMPDIR="$ROOT/$c/no-such-dir"
done
rc=0; case_status k2 || rc=$?
check "k2: each lane that cannot start records lane-<name> red" \
    "$([ "$rc" -eq 1 ] && [ "$(result_of k2 lane-one)" = 1 ] && [ "$(result_of k2 lane-two)" = 1 ] \
        && echo 0 || echo 1)" \
    "rc=$rc lane-one=$(result_of k2 lane-one) lane-two=$(result_of k2 lane-two)"
rc=0; case_status k3 || rc=$?
check "k3: a prep lane that cannot start records lane-prep red and starts no image lane" \
    "$([ "$rc" -eq 1 ] && [ "$(result_of k3 lane-prep)" = 1 ] && [ -z "$(result_of k3 lane-after)" ] \
        && [ ! -e "$ROOT/k3/marker.after-ran" ] && echo 0 || echo 1)" \
    "rc=$rc lane-prep=$(result_of k3 lane-prep) lane-after=$(result_of k3 lane-after)"
for c in k2 k3; do
    check "$c: stderr has no \"no such job\" line" \
        "$(grep -q 'no such job' "$ROOT/$c/err" && echo 1 || echo 0)" "$(grep -c 'no such job' "$ROOT/$c/err") line(s)"
done

start_parent i
rc=0; case_status i || rc=$?
begin_at=$(grep -n -m1 -x '\[lane steps\] begin lbl' "$ROOT/i/out" | cut -d: -f1)
output_at=$(grep -n -m1 -x 'step output' "$ROOT/i/out" | cut -d: -f1)
pass_at=$(grep -n -m1 -x '\[lane steps\] stepped PASS' "$ROOT/i/out" | cut -d: -f1)
check "i: lane_step's begin line comes before the step's output and its result" \
    "$([ -n "$begin_at" ] && [ -n "$output_at" ] && [ -n "$pass_at" ] \
        && [ "$begin_at" -lt "$output_at" ] && [ "$begin_at" -lt "$pass_at" ] && echo 0 || echo 1)" \
    "begin ${begin_at:-none}, output ${output_at:-none}, result ${pass_at:-none}"

# ── (s) The build stage's concurrent steps ─────────────────────────────────

# at_line <case> <regex>: the line number of the first line matching.
at_line() { grep -n -m1 -x -e "$2" "$ROOT/$1/out" | cut -d: -f1; }
for c in s-green s-red-a s-red-b; do
    start_parent "$c"
done
rc=0; case_status s-green || rc=$?
check "s: two green steps run at once, and the run is green" \
    "$([ "$rc" -eq 0 ] && grep -qx 'OVERALL 0' "$ROOT/s-green/out" && grep -qx 'WAIT 0' "$ROOT/s-green/out" \
        && grep -qx 'end of a' "$ROOT/s-green/out" && grep -qx 'end of b' "$ROOT/s-green/out" \
        && echo 0 || echo 1)" "rc=$rc"
check "s: each step's result lands in the parent's RESULTS" \
    "$([ "$(result_of s-green a)" = 0 ] && [ "$(result_of s-green b)" = 0 ] && echo 0 || echo 1)" \
    "a=$(result_of s-green a) b=$(result_of s-green b)"
check "s: the summary lists both steps and passes" \
    "$(grep -qx '  ✓ a' "$ROOT/s-green/out" && grep -qx '  ✓ b' "$ROOT/s-green/out" \
        && grep -qx '  ALL PASSED' "$ROOT/s-green/out" && echo 0 || echo 1)"
a_at=$(at_line s-green '=== step a ([0-9]* s, exit 0) ===')
b_at=$(at_line s-green '=== step b ([0-9]* s, exit 0) ===')
ao_at=$(at_line s-green 'output of a')
check "s: the outputs are printed in start order, a's inside its own markers" \
    "$([ -n "$a_at" ] && [ -n "$b_at" ] && [ -n "$ao_at" ] && [ "$a_at" -lt "$ao_at" ] \
        && [ "$ao_at" -lt "$b_at" ] && echo 0 || echo 1)" \
    "a at ${a_at:-none}, its output at ${ao_at:-none}, b at ${b_at:-none}"
for st in a b; do
    n=$(grep -c "^=== step $st (" "$ROOT/s-green/out")
    check "s: step $st's output printed once" "$([ "$n" -eq 1 ] && echo 0 || echo 1)" "$n"
done
for c in s-red-a s-red-b; do
    red=${c#s-red-}
    rc=0; case_status "$c" || rc=$?
    check "$c: a red step $red reds the run and the wait" \
        "$([ "$rc" -eq 1 ] && grep -qx 'OVERALL 1' "$ROOT/$c/out" && grep -qx 'WAIT 1' "$ROOT/$c/out" \
            && [ "$(result_of "$c" "$red")" = 1 ] && echo 0 || echo 1)" \
        "rc=$rc $red=$(result_of "$c" "$red")"
    check "$c: the summary marks step $red failed and the run FAILED" \
        "$(grep -qx "  ✗ $red" "$ROOT/$c/out" && grep -qx '  FAILED' "$ROOT/$c/out" && echo 0 || echo 1)"
done
check "s-red-a: the other step is still recorded green" \
    "$([ "$(result_of s-red-a b)" = 0 ] && echo 0 || echo 1)" "b=$(result_of s-red-a b)"
check "s-red-b: the other step is still recorded green" \
    "$([ "$(result_of s-red-b a)" = 0 ] && echo 0 || echo 1)" "a=$(result_of s-red-b a)"

start_parent s1 TMPDIR="$ROOT/s1/no-such-dir"
rc=0; case_status s1 || rc=$?
check "s1: steps that cannot start each record red, and the wait after them returns 1" \
    "$([ "$rc" -eq 1 ] && grep -qx 'WAIT 1' "$ROOT/s1/out" && [ "$(result_of s1 a)" = 1 ] \
        && [ "$(result_of s1 b)" = 1 ] && echo 0 || echo 1)" \
    "rc=$rc a=$(result_of s1 a) b=$(result_of s1 b)"

for c in s2 s2-red; do
    start_parent "$c"
done
for c in s2 s2-red; do
    want=0
    [[ "$c" == s2-red ]] && want=1
    rc=0; case_status "$c" || rc=$?
    check "$c: run_build returns 1 for build_steps' early return" \
        "$(grep -qx 'BUILD 1' "$ROOT/$c/out" && echo 0 || echo 1)"
    check "$c: run_build returned only after the step it left running ended" \
        "$(grep -qx 'SLOW ended before run_build returned' "$ROOT/$c/out" && echo 0 || echo 1)"
    check "$c: that step is recorded with its own status" \
        "$([ "$(result_of "$c" slow)" = "$want" ] && echo 0 || echo 1)" "slow=$(result_of "$c" slow)"
done

# ── (r) ci-local.sh's build stage over the stand-ins ───────────────────────

R_ALL="nft-syntax lock-file clippy clippy-default-features nostr-ban core-fence-lib core-fence core-fence-slow core-doc member-check release-lint build-profiling"
# partner_of <step>: the step run beside it.
partner_of() {
    case "$1" in
        clippy) echo clippy-default-features ;;
        clippy-default-features) echo clippy ;;
        core-fence) echo core-fence-slow ;;
        core-fence-slow) echo core-fence ;;
    esac
}
start_parent r-green STUB_LOG="$ROOT/r-green" CARGO_TARGET_DIR=
start_parent r-env STUB_LOG="$ROOT/r-env" CARGO_TARGET_DIR="$ROOT/r-env/tgt"
start_parent r-red-lock STUB_LOG="$ROOT/r-red-lock" CARGO_TARGET_DIR= STUB_FAIL=lock-file
for st in clippy clippy-default-features core-fence core-fence-slow; do
    start_parent "r-red-$st" STUB_LOG="$ROOT/r-red-$st" CARGO_TARGET_DIR= STUB_FAIL="$st"
done
# The env above sets CARGO_TARGET_DIR empty, which ${CARGO_TARGET_DIR:-target}
# reads as unset, as it does for a builder that exports it empty.
rc=0; case_status r-green || rc=$?
missing=()
for st in $R_ALL; do [ "$(result_of r-green "$st")" = 0 ] || missing+=("$st"); done
check "r: a green build stage records every step green" \
    "$([ "$rc" -eq 0 ] && grep -qx 'BUILD 0' "$ROOT/r-green/out" && [ ${#missing[@]} -eq 0 ] && echo 0 || echo 1)" \
    "rc=$rc, not green: ${missing[*]:-none}"
check "r: each pair ran at once" \
    "$([ ! -e "$ROOT/r-green/alone" ] && echo 0 || echo 1)" "$(tr '\n' ' ' <"$ROOT/r-green/alone" 2>/dev/null)"
check "r: --all-features clippy and core-fence-slow use their nested target directories" \
    "$(grep -qx 'clippy target/clippy-all-features' "$ROOT/r-green/calls" \
        && grep -qx 'core-fence-slow target/core-fence-slow' "$ROOT/r-green/calls" \
        && grep -qx 'clippy-default-features ' "$ROOT/r-green/calls" \
        && grep -qx 'core-fence ' "$ROOT/r-green/calls" && echo 0 || echo 1)" \
    "$(tr '\n' ',' <"$ROOT/r-green/calls")"
rc=0; case_status r-env || rc=$?
T="$ROOT/r-env/tgt"
check "r-env: the nested target directories follow CARGO_TARGET_DIR" \
    "$([ "$rc" -eq 0 ] && grep -qxF "clippy $T/clippy-all-features" "$ROOT/r-env/calls" \
        && grep -qxF "core-fence-slow $T/core-fence-slow" "$ROOT/r-env/calls" \
        && grep -qxF "clippy-default-features $T" "$ROOT/r-env/calls" && echo 0 || echo 1)" \
    "rc=$rc: $(tr '\n' ',' <"$ROOT/r-env/calls")"
rc=0; case_status r-red-lock || rc=$?
check "r-red-lock: a stale Cargo.lock reds the stage before any lint can rewrite it" \
    "$([ "$rc" -eq 1 ] && grep -qx 'BUILD 1' "$ROOT/r-red-lock/out" && [ "$(result_of r-red-lock lock-file)" = 1 ] \
        && [ "$(tail -n 1 "$ROOT/r-red-lock/calls")" = "lock-file " ] && echo 0 || echo 1)" \
    "rc=$rc: $(tr '\n' ',' <"$ROOT/r-red-lock/calls")"
for st in clippy clippy-default-features core-fence core-fence-slow; do
    c="r-red-$st"
    p="$(partner_of "$st")"
    after=nostr-ban
    [[ "$st" == core-fence* ]] && after=core-doc
    rc=0; case_status "$c" || rc=$?
    check "$c: a red $st reds the stage and the run" \
        "$([ "$rc" -eq 1 ] && grep -qx 'BUILD 1' "$ROOT/$c/out" && grep -qx 'OVERALL 1' "$ROOT/$c/out" \
            && [ "$(result_of "$c" "$st")" = 1 ] && echo 0 || echo 1)" "rc=$rc $st=$(result_of "$c" "$st")"
    check "$c: the summary marks $st failed and the run FAILED" \
        "$(grep -qx "  ✗ $st" "$ROOT/$c/out" && grep -qx '  FAILED' "$ROOT/$c/out" && echo 0 || echo 1)"
    check "$c: $p, beside it, is recorded green" \
        "$([ "$(result_of "$c" "$p")" = 0 ] && [ ! -e "$ROOT/$c/alone" ] && echo 0 || echo 1)" "$p=$(result_of "$c" "$p")"
    check "$c: no step after the pair ran" \
        "$([ -z "$(result_of "$c" "$after")" ] && ! grep -q "^$after " "$ROOT/$c/calls" && echo 0 || echo 1)"
done

# ── (rd) The same stage with the package build beside the lints ────────────

start_parent r-deb-green STUB_LOG="$ROOT/r-deb-green" CARGO_TARGET_DIR=
start_parent r-deb-red STUB_LOG="$ROOT/r-deb-red" CARGO_TARGET_DIR= STUB_DEB=fail
start_parent r-deb-lint STUB_LOG="$ROOT/r-deb-lint" CARGO_TARGET_DIR= STUB_FAIL=clippy STUB_DEB_SLEEP=1.5
start_parent r-deb-die STUB_LOG="$ROOT/r-deb-die" CARGO_TARGET_DIR= STUB_DEB=die
start_parent r-deb-lock STUB_LOG="$ROOT/r-deb-lock" CARGO_TARGET_DIR= STUB_REWRITE_LOCK=1
D="$ROOT/r-deb-green"
rc=0; case_status r-deb-green || rc=$?
missing=()
for st in $R_ALL deb-build; do [ "$(result_of r-deb-green "$st")" = 0 ] || missing+=("$st"); done
check "rd: a green stage with the package build records every step green" \
    "$([ "$rc" -eq 0 ] && grep -qx 'BUILD 0' "$D/out" && [ ${#missing[@]} -eq 0 ] && echo 0 || echo 1)" \
    "rc=$rc, not green: ${missing[*]:-none}"
check "rd: the package builds while the lints run" \
    "$([ ! -e "$D/alone" ] && grep -qx 'building the package' "$D/out" && echo 0 || echo 1)" \
    "$(tr '\n' ' ' <"$D/alone" 2>/dev/null)"
check "rd: the package's status and path reach the parent, and BUILD_GATE opens" \
    "$(grep -qx 'GATE 0' "$D/out" && grep -qxF "DEB 1 0 $D/deploy/fips_1.0_amd64.deb" "$D/out" && echo 0 || echo 1)" \
    "$(grep -E '^(GATE|DEB) ' "$D/out" | tr '\n' ' ')"
check "rd: a later suite reuses the package rather than building it again" \
    "$(grep -qxF "LATER 0 $D/deploy/fips_1.0_amd64.deb" "$D/out" \
        && grep -q 'Reusing the package built earlier in this run' "$D/out" && echo 0 || echo 1)"
D="$ROOT/r-deb-red"
rc=0; case_status r-deb-red || rc=$?
check "rd-red: a red package build is recorded with its own status and keeps BUILD_GATE shut" \
    "$([ "$rc" -eq 1 ] && [ "$(result_of r-deb-red deb-build)" = 124 ] && grep -qx 'GATE 1' "$D/out" \
        && grep -qx 'BUILD 1' "$D/out" && grep -qx '  ✗ deb-build' "$D/out" && grep -qx '  FAILED' "$D/out" \
        && echo 0 || echo 1)" "rc=$rc deb-build=$(result_of r-deb-red deb-build)"
check "rd-red: the lints beside it still ran and are recorded" \
    "$([ "$(result_of r-deb-red clippy)" = 0 ] && [ "$(result_of r-deb-red build-profiling)" = 0 ] && echo 0 || echo 1)"
check "rd-red: a later suite gets the failure, not a second build" \
    "$(grep -qx 'LATER 1' "$D/out" && grep -q 'failed earlier in the run (exit 124)' "$D/err" && echo 0 || echo 1)"
D="$ROOT/r-deb-lint"
rc=0; case_status r-deb-lint || rc=$?
check "rd-lint: a red lint waits for the package build and records it" \
    "$([ "$rc" -eq 1 ] && grep -qx 'the package build ended before run_build returned' "$D/out" \
        && [ "$(result_of r-deb-lint deb-build)" = 0 ] && [ "$(result_of r-deb-lint clippy)" = 1 ] \
        && grep -qx 'GATE 0' "$D/out" && echo 0 || echo 1)" \
    "rc=$rc deb-build=$(result_of r-deb-lint deb-build) clippy=$(result_of r-deb-lint clippy)"
D="$ROOT/r-deb-die"
rc=0; case_status r-deb-die || rc=$?
check "rd-die: a package build killed before it wrote its status is red and keeps BUILD_GATE shut" \
    "$([ "$rc" -eq 1 ] && [ "$(result_of r-deb-die deb-build)" = 137 ] && grep -qx 'GATE 1' "$D/out" \
        && grep -q 'did not finish' "$D/out" && echo 0 || echo 1)" \
    "rc=$rc deb-build=$(result_of r-deb-die deb-build)"
D="$ROOT/r-deb-lock"
rc=0; case_status r-deb-lock || rc=$?
check "rd-lock: a lint that rewrites Cargo.lock while the package builds reds deb-build" \
    "$([ "$rc" -eq 1 ] && [ "$(result_of r-deb-lock deb-build)" = 1 ] && grep -qx 'GATE 1' "$D/out" \
        && grep -q 'Cargo.lock changed while the package built' "$D/out" && echo 0 || echo 1)" \
    "rc=$rc deb-build=$(result_of r-deb-lock deb-build)"

# ── (e) The chaos throttle beside a lane ───────────────────────────────────

chaos_set="$(awk '/^run_chaos_set\(\) \{/,/^}/' "$CI_LOCAL")"
if ! grep -q '^run_chaos_set() {' <<<"$chaos_set"; then
    echo "ci-lanes-test: run_chaos_set() not found in $CI_LOCAL; nothing was tested" >&2
    exit 2
fi
E="$ROOT/e"
mkdir -p "$E/running"
(
    declare -A RESULTS=()
    OVERALL=0
    # shellcheck disable=SC2034  # read by run_chaos_set, read out of ci-local.sh
    PARALLEL_JOBS=2
    info() { :; }
    load_mark() { :; }
    record() { RESULTS["$1"]=$2; [[ "$2" -eq 0 ]] || OVERALL=1; }
    run_chaos() {
        local n
        touch "$E/running/$1"
        n=$(find "$E/running" -type f | wc -l)
        echo "$n" >>"$E/peaks"
        sleep 1
        rm -f "$E/running/$1"
        return 0
    }
    lane_quick() { sleep 0.3; record quick 0; }
    eval "$chaos_set"
    start_lane quick lane_quick
    run_chaos_set "j1 x" "j2 x" "j3 x"
    lane_collect quick >/dev/null
    echo "peak $(sort -n "$E/peaks" | tail -n 1)"
    echo "lane-rc ${LANE_RC[quick]:-none}"
    for n in j1 j2 j3 quick lane-quick; do echo "result $n ${RESULTS[chaos-$n]:-${RESULTS[$n]:-none}}"; done
    rm -rf "$LANE_DIR"
) >"$E/out" 2>"$E/err"
peak=$(sed -n 's/^peak //p' "$E/out")
check "e: at width 2 no more than two jobs run at once beside a lane" \
    "$([ "${peak:-9}" -le 2 ] && echo 0 || echo 1)" "peak ${peak:-none}"
check "e: the lane's status is still collected" \
    "$(grep -qx 'lane-rc 0' "$E/out" && grep -qx 'result quick 0' "$E/out" \
        && grep -qx 'result lane-quick none' "$E/out" && echo 0 || echo 1)"
check "e: every job's result is recorded" \
    "$([ "$(grep -cE '^result j[123] 0$' "$E/out")" -eq 3 ] && echo 0 || echo 1)"
check "e: stderr has no \"no such job\" line" \
    "$(grep -q 'no such job' "$E/err" && echo 1 || echo 0)" "$(grep -c 'no such job' "$E/err") line(s)"

# ── (f) load-annotate ──────────────────────────────────────────────────────

F="$ROOT/f"
mkdir -p "$F"
# samples <from> <to>: a psi sample every 5 s, 0.1 s of stall per second.
samples() {
    local t
    for (( t = $1; t <= $2; t += 5 )); do
        echo "$t psi $(( (t - 100) * 100000 )) runs ${RUNS:-0} load1 0.1"
    done
}
{
    echo "100 barrier"
    samples 100 105
    echo "108 begin stage3"
    echo "110 barrier lane=a"
    echo "110 barrier lane=b"
    RUNS=1 samples 110 115
    echo "118 psi 1800000 runs ? load1 0.1"
    echo "130 end a1 lane=a"
    RUNS=2 samples 120 135
    echo "140 end b1 lane=b"
    echo "141 begin chaos-x lane=a"
    echo "149 end chaos-x lane=a"
    echo "150 end a2 lane=a"
    RUNS=1 samples 140 165
    echo "170 end b2 lane=b"
    echo "171 barrier"
    echo "178 end tor-socks5"
    echo "180 end stage3"
    samples 185 190
} | sort -s -n -k1,1 >"$F/lanes.log"
annot() { python3 "$ANNOTATE" "$1" --threshold 15 "$2" | sed -n 's/.* over \([0-9]*\)s.*/\1/p'; }
check "f: a lane's suite window starts at its lane's previous end" \
    "$([ "$(annot "$F/lanes.log" a2)" = 20 ] && [ "$(annot "$F/lanes.log" b2)" = 30 ] && echo 0 || echo 1)" \
    "a2 $(annot "$F/lanes.log" a2) s, b2 $(annot "$F/lanes.log" b2) s; want 20 and 30"
check "f: a lane's first suite window starts at its lane's barrier" \
    "$([ "$(annot "$F/lanes.log" a1)" = 20 ] && [ "$(annot "$F/lanes.log" b1)" = 30 ] && echo 0 || echo 1)" \
    "a1 $(annot "$F/lanes.log" a1) s, b1 $(annot "$F/lanes.log" b1) s; want 20 and 30"
check "f: a chaos window inside a lane is its begin to its end" \
    "$([ "$(annot "$F/lanes.log" chaos-x)" = 8 ] && echo 0 || echo 1)" "$(annot "$F/lanes.log" chaos-x) s"
check "f: an untagged suite after the lanes starts at the untagged barrier" \
    "$([ "$(annot "$F/lanes.log" tor-socks5)" = 7 ] && echo 0 || echo 1)" "$(annot "$F/lanes.log" tor-socks5) s"
{
    echo "100 barrier"
    samples 100 160
    echo "120 end s1"
    echo "125 begin chaos-y"
    echo "135 end chaos-y"
    echo "150 end s2"
} | sort -s -n -k1,1 >"$F/seq.log"
check "f: an untagged sequential log keeps today's windows" \
    "$([ "$(annot "$F/seq.log" s1)" = 20 ] && [ "$(annot "$F/seq.log" s2)" = 30 ] \
        && [ "$(annot "$F/seq.log" chaos-y)" = 10 ] && echo 0 || echo 1)" \
    "s1 $(annot "$F/seq.log" s1) s, s2 $(annot "$F/seq.log" s2) s, chaos-y $(annot "$F/seq.log" chaos-y) s"
s3="$(python3 "$ANNOTATE" "$F/lanes.log" --stage3)"
check "f: the stage 3 line gives the window, the runs and the unknown sample" \
    "$(grep -qF 'stage 3: start 108 end 180 UTC epoch (72 s); foreign CI runs min 1 max 2, 1 of ' <<<"$s3" && echo 0 || echo 1)" \
    "$s3"
check "f: no stage 3 line for a log without the stage" \
    "$([ -z "$(python3 "$ANNOTATE" "$F/seq.log" --stage3)" ] && echo 0 || echo 1)"

# ── (f2) foreign_runs ──────────────────────────────────────────────────────

fr="$(awk '/^foreign_runs\(\) \{/,/^}/' "$CI_LOCAL")"
if ! grep -q '^foreign_runs() {' <<<"$fr"; then
    echo "ci-lanes-test: foreign_runs() not found in $CI_LOCAL; nothing was tested" >&2
    exit 2
fi
STUB="$ROOT/stub"
STUB_DOCKER="$STUB/docker"
mkdir -p "$STUB"
foreign_with() {
    printf '#!/bin/sh\n%s\n' "$1" >"$STUB_DOCKER"
    chmod +x "$STUB_DOCKER"
    (
        # shellcheck disable=SC2034  # read by the function read out of ci-local.sh
        CI_LABEL="com.corganlabs.fips-ci=1"
        # shellcheck disable=SC2034
        CI_RUN_ID="myrun"
        eval "$fr"
        PATH="$STUB:$PATH" foreign_runs
    )
}
fr_out="$(foreign_with 'exit 1')"
check "f2: a failed docker ps is ? runs, not 0" "$([ "$fr_out" = '?' ] && echo 0 || echo 1)" "got '$fr_out'"
fr_out="$(foreign_with 'printf "myrun\nother1\nother2\nother1\n"')"
check "f2: two other runs listed is 2" "$([ "$fr_out" = 2 ] && echo 0 || echo 1)" "got '$fr_out'"
fr_out="$(foreign_with 'exit 0')"
check "f2: an empty listing is 0" "$([ "$fr_out" = 0 ] && echo 0 || echo 1)" "got '$fr_out'"

echo ""
if [ "$FAILURES" -eq 0 ]; then
    echo "All integration lane cases passed"
    exit 0
fi
echo "$FAILURES integration lane check(s) failed"
exit 1
