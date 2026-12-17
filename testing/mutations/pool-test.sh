#!/bin/bash
# ── Cases for the mutation lane's job pool (pool.sh) ────────────────────────
# The pool runs the lane's tests several at a time. Run wrong, it would hand
# one test's result to another (a false hold), run two tests nextest keeps
# apart, lose a result silently, or leave tests running after the run that
# started them was cancelled. Each case below plants one of those shapes
# against the shipped pool.sh and lib/proc-tree.sh, with fake jobs that
# sleep and write markers; nothing is built and no test binary runs.
#
#   a  jobs that finish in reverse order are emitted in submission order
#   b  a job killed with KILL is emitted as no-result
#   c  a job no slot can ever take (its group's max-threads is 0) leaves the
#      emit count short, and the pool returns 1
#   d  a TERM to the pool, to its PID and to its process group, while jobs
#      run `timeout 300 sh -c 'sleep N; touch marker'`, leaves no process of
#      the pool alive and no marker, the pool exits 2, and stderr holds no
#      "no such job" line (jobs that ended earlier are not waited on again)
#   e  FIPS_MUTATION_JOBS of 0, -1 or x makes run.sh exit 2 before any build
#   f  width 1 runs the jobs one at a time, in order
#   g  at width 4, three jobs in a group of max-threads 1 never overlap,
#      while an ungrouped job runs beside them
#   h  two jobs for the same test never overlap
#   i  a group of max-threads 2 runs two of its jobs at once, never three
#   j  a stand-in for ci-local.sh, with its trap shape, runs a pool through
#      run_bg; a TERM to its PID alone, then KILL 2 s later, leaves no job
#      finished
#   k  a job whose TERM handler forks `sh -c 'sleep N; touch marker'` leaves
#      no marker once the pool stops (the second snapshot)
#   l  check-node-test-groups.py --serial-groups, on a fixture config, gives
#      each job its group in order and exits 2 when no job is in a socket
#      group (node-synthetic or node-settle), or on a malformed line
#   m  a job that ends while the pool starts another is still collected: a
#      non-interactive bash drops a finished job from its job table when it
#      starts the next, and `wait -n` then reports "no such job" for it. Two
#      jobs of a group of max-threads 2 end together and a third starts, 30
#      times; before the pool collected such a job with a plain `wait`, about
#      one round in four lost it.
#   n  run.sh's own self-check decision, read out of run.sh, on two jobs
#      through the pool: a PlantedGreen job killed before its result counts
#      as a self-check miss, though not held is what PlantedGreen expects;
#      with both results written, the self-check passes
#   o  the builder's stop: the stand-in for ci-local.sh from case j leads a
#      process group of its own (setsid), and gets TERM to that group and
#      KILL to it at once, before any trap can finish. The jobs, each in a
#      group of its own, outlive the KILL, and their watchdogs must stop
#      them and their timeouts: no job finished, nothing of the run left.
#      Then the same with the KILL sent once the trap's TERM has reached
#      every job and its TERM handler has started a late child: the
#      watchdogs ignore TERM, so the trap's TERM, which reaches them too,
#      leaves them to stop the late children once the KILL has cut the trap
#      off. A 1 s grace, shorter than the late child's sleep, as in case k,
#      so only the watchdog's KILL can stop a child it did not see at its TERM
#   p  a job that `wait -n` reaps but does not report is still collected:
#      bash 5.2's `wait -n` returns 127 with its -p variable unset when the
#      last running job it was given ends between its scan for ended jobs and
#      its check for running ones, and the job's status is then only in a
#      plain `wait`. A stand-in `wait` makes the first `wait -n` do exactly
#      that; the pool must emit all three jobs and return 0, where before it
#      aborted with "wait returned no job of this pool"
#   q  the same race for real: 400 jobs that end at once, at width 1, in 6
#      rounds, every one emitted in order and no abort. Statistical, like m:
#      before the second sweep, one round in three to one in two aborted on
#      a 12-CPU Linux host
#
# The overlap cases read each job's start and end times, so they show what
# ran at once rather than inferring it.
#
# Exit 0 = every case behaved. Exit 1 = a case did not. Exit 2 = a helper the
# cases need is missing.
#
# Internal modes, used by the cases themselves: --driver <mode> <dir> runs a
# pool of one of the shapes below, and --parent <dir> [<mode>] is the
# stand-in for ci-local.sh in cases j and o, running the driver in <mode>
# (default long).
# ─────────────────────────────────────────────────────────────────────────────
# pool_run calls the fake jobs, keys and emits by name; to the linter they
# look unreachable (SC2317 under shellcheck 0.9.0) or never invoked (SC2329
# under 0.11.0, the version testing/install-shellcheck.sh pins).
# shellcheck disable=SC2317,SC2329
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SELF="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
GROUPS_CHECK="$PROJECT_ROOT/testing/check-node-test-groups.py"

# shellcheck source-path=SCRIPTDIR source=pool.sh
source "$SCRIPT_DIR/pool.sh"

for fn in pool_run pool_exec pool_stop tree_kill run_bg; do
    if ! declare -F "$fn" >/dev/null; then
        echo "pool-test: $fn is not defined by pool.sh or lib/proc-tree.sh; nothing was tested" >&2
        exit 2
    fi
done

# How long a job that must never finish sleeps before writing its marker,
# and how long after the stop a case waits before looking for one.
LONG=2
SETTLE=3

# ── Fake jobs ───────────────────────────────────────────────────────────────
# Each job k has a group (K_GRP), the group's max-threads (K_CAP), a test id
# (K_ID), a sleep in seconds (K_SLEEP) and an action (K_ACT): ok writes its
# result, kill sends itself KILL instead. It records its start and end times
# in $D/<k>.start and $D/<k>.end.
declare -a K_GRP=() K_CAP=() K_ID=() K_SLEEP=() K_ACT=()
D=""

fake_key() { echo "${K_GRP[$1]} ${K_CAP[$1]} ${K_ID[$1]}"; }
fake_job() {
    local k="$1"
    date +%s%N >"$D/$k.start"
    sleep "${K_SLEEP[$k]}"
    date +%s%N >"$D/$k.end"
    [[ "${K_ACT[$k]}" == kill ]] && kill -KILL "$BASHPID"
    echo "r$k" >"$POOL_WORK/$k.tmp"
    mv "$POOL_WORK/$k.tmp" "$POOL_WORK/$k"
}
fake_emit() {
    if [[ "$2" == no-result ]]; then
        echo "emit $1 no-result"
    else
        echo "emit $1 $(<"$2")"
    fi
}

# jobs_from <spec>...: set the fake jobs, one spec each,
# group:cap:id:sleep:act.
jobs_from() {
    local spec k=0
    K_GRP=() K_CAP=() K_ID=() K_SLEEP=() K_ACT=()
    for spec in "$@"; do
        IFS=: read -r "K_GRP[$k]" "K_CAP[$k]" "K_ID[$k]" "K_SLEEP[$k]" "K_ACT[$k]" <<<"$spec"
        k=$((k + 1))
    done
}

# peak <k>...: the most of those jobs that ran at one time.
peak() {
    local k
    for k in "$@"; do
        echo "$(<"$D/$k.start") 1"
        echo "$(<"$D/$k.end") -1"
    done | sort -k1,1n -k2,2n | awk '{ c += $2; if (c > m) m = c } END { print m + 0 }'
}

# ── Internal modes ──────────────────────────────────────────────────────────

# A job for the signal cases: it starts a long command the way run.sh's
# run_test does, through pool_exec and timeout, which must never finish.
long_job() {
    local k="$1"
    touch "$D/started-$k"
    pool_exec "$D/$k.out" timeout 300 sh -c "sleep $LONG; touch '$D/finished-$k'"
    echo "$?" >"$POOL_WORK/$k.tmp"
    mv "$POOL_WORK/$k.tmp" "$POOL_WORK/$k"
}
# A job whose own TERM handler forks a cleanup child that outlives the first
# snapshot, the shape of a suite that runs `docker compose down` on TERM.
late_job() {
    local k="$1"
    # shellcheck disable=SC2064 # the marker path is fixed when the trap is set
    trap "touch '$D/handler-$k'; sh -c 'sleep $LONG; touch \"$D/finished-$k\"'; exit 143" TERM
    touch "$D/started-$k"
    sleep 300 &
    wait "$!"
}
quick_job() {
    echo ok >"$POOL_WORK/$1.tmp"
    mv "$POOL_WORK/$1.tmp" "$POOL_WORK/$1"
}
# Jobs 0 to 3 are quick, so that by the time the long ones run, the pool has
# reaped jobs it must not wait on again; 4 to 6 are long (or late).
mixed_job() {
    if (( $1 < 4 )); then quick_job "$1"; else "${MIXED_LONG:-long_job}" "$1"; fi
}
mixed_key() { echo "- 0 t$1"; }
quiet_emit() { :; }

if [[ "${1:-}" == --driver ]]; then
    D="$3"
    case "$2" in
        long) MIXED_LONG=long_job ;;
        late) MIXED_LONG=late_job ;;
        *) echo "pool-test: unknown driver mode $2" >&2; exit 2 ;;
    esac
    pool_run 3 7 mixed_job quiet_emit mixed_key
    exit $?
fi

if [[ "${1:-}" == --parent ]]; then
    # ci-local.sh's trap shape: a signal tears down every descendant and
    # exits 128 + the signal; the lane runs through run_bg.
    on_signal() {
        trap '' TERM INT EXIT
        tree_kill "$$"
        if [[ "$1" == TERM ]]; then exit 143; else exit 130; fi
    }
    trap 'on_signal TERM' TERM
    trap 'on_signal INT' INT
    run_bg bash "$SELF" --driver "${3:-long}" "$2"
    exit $?
fi

# ── The cases ───────────────────────────────────────────────────────────────

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
ok()  { echo "  ok   $*"; return 0; }
bad() { echo "  FAIL $*"; FAILED=$((FAILED + 1)); return 0; }

# The processes a signal case started carry POOLTEST_DIR=<its directory> in
# the environment they were exec'd with, a bare `sleep` included, which its
# command line would not show.
# tagged <dir>: the PIDs of every process still alive with that tag.
tagged() {
    local d p var
    for d in /proc/[0-9]*; do
        p="${d#/proc/}"
        while IFS= read -r -d '' var; do
            if [[ "$var" == "POOLTEST_DIR=$1" ]]; then
                printf '%s ' "$p"
                break
            fi
        done 2>/dev/null <"$d/environ"
    done
}
# kill_tagged <dir>: whatever a broken run left must not outlive this test.
kill_tagged() {
    local p
    for p in $(tagged "$1"); do kill -KILL "$p" 2>/dev/null; done
    return 0
}

# newdir <name>: a fresh directory for one case, in D.
newdir() { D="$WORK/$1"; mkdir -p "$D"; }

# run_pool <width> <out>: run the fake jobs through the pool in a subshell,
# output to <out>; prints the pool's status.
run_pool() {
    local rc
    ( pool_run "$1" "${#K_GRP[@]}" fake_job fake_emit fake_key ) >"$2" 2>&1
    rc=$?
    echo "$rc"
    return 0
}

echo "pool-test: the mutation lane's job pool"

# a
newdir a
jobs_from -:0:a0:0.8:ok -:0:a1:0.6:ok -:0:a2:0.4:ok -:0:a3:0.2:ok
rc=$(run_pool 4 "$D/out")
want=$'emit 0 r0\nemit 1 r1\nemit 2 r2\nemit 3 r3'
if [[ "$rc" == 0 && "$(<"$D/out")" == "$want" && $(peak 0 1 2 3) == 4 ]]; then
    ok "a: jobs that finish in reverse order are emitted in submission order"
else
    bad "a: rc $rc, peak $(peak 0 1 2 3), output:"; sed 's/^/         /' "$D/out"
fi

# b
newdir b
jobs_from -:0:b0:0.1:ok -:0:b1:0.1:kill -:0:b2:0.1:ok
rc=$(run_pool 2 "$D/out")
want=$'emit 0 r0\nemit 1 no-result\nemit 2 r2'
# bash reports the killed job on stderr too; only the emits are compared.
if [[ "$rc" == 0 && "$(grep '^emit' "$D/out")" == "$want" ]]; then
    ok "b: a job killed with KILL is emitted as no-result"
else
    bad "b: rc $rc, output:"; sed 's/^/         /' "$D/out"
fi

# c
newdir c
jobs_from -:0:c0:0.1:ok never:0:c1:0.1:ok -:0:c2:0.1:ok
rc=$(run_pool 2 "$D/out")
if [[ "$rc" == 1 ]] && grep -qx 'emit 0 r0' "$D/out" && ! grep -q 'emit [12]' "$D/out" \
        && grep -q '1 of 3 job(s) emitted' "$D/out"; then
    ok "c: an emit count short of the job count returns 1"
else
    bad "c: rc $rc, output:"; sed 's/^/         /' "$D/out"
fi

# d: TERM to the pool's PID, then to its process group.
signal_case() {
    local name="$1" how="$2" mode="$3" grace="$4" pid rc n left
    newdir "$name"
    POOLTEST_DIR="$D" TREE_KILL_GRACE="$grace" setsid bash "$SELF" --driver "$mode" "$D" \
        >"$D/out" 2>"$D/err" </dev/null &
    pid=$!
    for (( n = 0; n < 100; n++ )); do
        [[ -e "$D/started-4" && -e "$D/started-5" && -e "$D/started-6" ]] && break
        sleep 0.05
    done
    if [[ "$(ps -o pgid= -p "$pid" | tr -d ' ')" != "$pid" ]]; then
        bad "$name: the driver is not the leader of its own process group"
    fi
    case "$how" in
        pid) kill -TERM "$pid" ;;
        group) kill -TERM -- "-$pid" ;;
    esac
    wait "$pid"
    rc=$?
    sleep "$SETTLE"
    left=$(tagged "$D")
    if [[ "$rc" == 2 ]] && grep -q 'interrupted' "$D/out" && [[ -z "$left" ]] \
            && ! compgen -G "$D/finished-*" >/dev/null && ! grep -q 'no such job' "$D/err"; then
        return 0
    fi
    echo "         exit $rc; still alive: ${left:-none}; markers: $(cd "$D" && echo finished-*)"
    sed 's/^/         out: /' "$D/out"
    sed 's/^/         err: /' "$D/err"
    kill_tagged "$D"
    return 1
}
if signal_case d-pid pid long 10; then
    ok "d: a TERM to the pool's PID stops every job and its timeout, exit 2, no 'no such job'"
else
    bad "d: a TERM to the pool's PID"
fi
if signal_case d-group group long 10; then
    ok "d: a TERM to the pool's process group stops every job and its timeout, exit 2"
else
    bad "d: a TERM to the pool's process group"
fi

# e
newdir e
mkdir -p "$D/bin"
printf '#!/bin/sh\ntouch "%s/cargo-ran"\nexit 97\n' "$D" >"$D/bin/cargo"
chmod +x "$D/bin/cargo"
for v in 0 -1 x; do
    FIPS_MUTATION_JOBS="$v" PATH="$D/bin:$PATH" bash "$SCRIPT_DIR/run.sh" >"$D/out" 2>&1
    rc=$?
    if [[ "$rc" == 2 && ! -e "$D/cargo-ran" ]] && grep -q 'FIPS_MUTATION_JOBS takes a positive integer' "$D/out"; then
        ok "e: FIPS_MUTATION_JOBS=$v exits 2 before any build"
    else
        bad "e: FIPS_MUTATION_JOBS=$v: exit $rc, cargo ran: $([[ -e "$D/cargo-ran" ]] && echo yes || echo no)"
        sed 's/^/         /' "$D/out" | head -5
    fi
    rm -f "$D/cargo-ran"
done

# f
newdir f
jobs_from -:0:f0:0.2:ok -:0:f1:0.2:ok -:0:f2:0.2:ok -:0:f3:0.2:ok
rc=$(run_pool 1 "$D/out")
order=$(for k in 0 1 2 3; do echo "$(<"$D/$k.start") $k"; done | sort -n | cut -d' ' -f2 | tr -d '\n')
if [[ "$rc" == 0 && $(peak 0 1 2 3) == 1 && "$order" == 0123 ]]; then
    ok "f: width 1 runs one job at a time, in order"
else
    bad "f: rc $rc, peak $(peak 0 1 2 3), start order $order"
fi

# g
newdir g
jobs_from g:1:g0:0.4:ok g:1:g1:0.4:ok g:1:g2:0.4:ok -:0:g3:1.0:ok
rc=$(run_pool 4 "$D/out")
if [[ "$rc" == 0 && $(peak 0 1 2) == 1 && $(peak 0 3) == 2 ]]; then
    ok "g: a group of max-threads 1 runs one job at a time, beside an ungrouped job"
else
    bad "g: rc $rc, group peak $(peak 0 1 2), with the ungrouped job $(peak 0 3)"
fi

# h
newdir h
jobs_from -:0:same:0.4:ok -:0:same:0.4:ok -:0:other:0.4:ok
rc=$(run_pool 4 "$D/out")
if [[ "$rc" == 0 && $(peak 0 1) == 1 && $(peak 0 2) == 2 ]]; then
    ok "h: two jobs for the same test never run at once"
else
    bad "h: rc $rc, same-test peak $(peak 0 1), with another test $(peak 0 2)"
fi

# i
newdir i
jobs_from two:2:i0:0.5:ok two:2:i1:0.5:ok two:2:i2:0.5:ok
rc=$(run_pool 4 "$D/out")
if [[ "$rc" == 0 && $(peak 0 1 2) == 2 ]]; then
    ok "i: a group of max-threads 2 runs two of its jobs at once"
else
    bad "i: rc $rc, group peak $(peak 0 1 2)"
fi

# j
newdir j
POOLTEST_DIR="$D" bash "$SELF" --parent "$D" >"$D/out" 2>&1 </dev/null &
pid=$!
for (( n = 0; n < 100; n++ )); do
    [[ -e "$D/started-4" && -e "$D/started-5" && -e "$D/started-6" ]] && break
    sleep 0.05
done
kill -TERM "$pid"
sleep 2
kill -KILL "$pid" 2>/dev/null
wait "$pid" 2>/dev/null
sleep "$SETTLE"
left=$(tagged "$D")
if ! compgen -G "$D/finished-*" >/dev/null && [[ -z "$left" ]]; then
    ok "j: a TERM to a parent whose lane runs through run_bg leaves no job finished"
else
    bad "j: markers: $(cd "$D" && echo finished-*); still alive: ${left:-none}"
    sed 's/^/         /' "$D/out"
    kill_tagged "$D"
fi

# k: a 1 s grace, shorter than the cleanup child's sleep, so only the KILL
# of the second snapshot can stop it.
if signal_case k pid late 1; then
    ok "k: a child a job's TERM handler forks is killed with the job"
else
    bad "k: a child a job's TERM handler forks outlived the pool"
fi

# l
newdir l
mkdir -p "$D/.config"
cat >"$D/.config/nextest.toml" <<'TOML'
nextest-version = { required = "0.9.100" }

[test-groups]
node-large = { max-threads = 1 }
node-synthetic = { max-threads = 1 }
node-settle = { max-threads = 1 }

[[profile.default.overrides]]
filter = 'package(fips-mesh) & test(/^node::tests::(big::test_100)$/)'
test-group = 'node-large'

[[profile.default.overrides]]
filter = 'package(fips-mesh) & test(/^node::tests::(udp|big)::/)'
test-group = 'node-synthetic'

[[profile.default.overrides]]
filter = 'package(fips-mesh) & test(/^node::tests::(path_control|settle)::/)'
test-group = 'node-settle'

[[profile.ci.overrides]]
filter = 'package(fips-mesh) & test(/^node::tests::(big::test_100)$/)'
test-group = 'node-large'

[[profile.ci.overrides]]
filter = 'package(fips-mesh) & test(/^node::tests::(udp|big)::/)'
test-group = 'node-synthetic'

[[profile.ci.overrides]]
filter = 'package(fips-mesh) & test(/^node::tests::(path_control|settle)::/)'
test-group = 'node-settle'
TOML
printf '%s\t%s\n' \
    fips-mesh node::tests::udp::a \
    fips-core node::tests::udp::a \
    fips-mesh node::tests::big::test_100 \
    fips-mesh node::tests::big::other \
    fips-mesh node::tests::settle::s \
    fips-mesh node::tests::other::x >"$D/jobs"
want=$'node-synthetic\t1\n-\t0\nnode-large\t1\nnode-synthetic\t1\nnode-settle\t1\n-\t0'
python3 "$GROUPS_CHECK" --root "$D" --serial-groups <"$D/jobs" >"$D/out" 2>"$D/err"
rc=$?
if [[ "$rc" == 0 && "$(<"$D/out")" == "$want" ]] \
        && grep -qx 'serial-groups: no group 2, node-large 1, node-settle 1, node-synthetic 2' "$D/err"; then
    ok "l: --serial-groups gives each job its group, in order, and the counts"
else
    bad "l: exit $rc, output:"; sed 's/^/         /' "$D/out" "$D/err"
fi
grep -v 'udp::a$\|big::other$\|settle::s$' "$D/jobs" | grep -v '^fips-core' >"$D/jobs-none"
python3 "$GROUPS_CHECK" --root "$D" --serial-groups <"$D/jobs-none" >"$D/out" 2>"$D/err"
rc=$?
if [[ "$rc" == 2 && ! -s "$D/out" ]] && grep -q 'no line is in node-settle, node-synthetic' "$D/err"; then
    ok "l: --serial-groups exits 2 when no job is in the socket groups"
else
    bad "l: no socket job: exit $rc, output:"; sed 's/^/         /' "$D/out" "$D/err"
fi
grep -v 'settle::s$' "$D/jobs" >"$D/jobs-nosettle"
python3 "$GROUPS_CHECK" --root "$D" --serial-groups <"$D/jobs-nosettle" >"$D/out" 2>"$D/err"
rc=$?
if [[ "$rc" == 2 && ! -s "$D/out" ]] && grep -q 'no line is in node-settle;' "$D/err"; then
    ok "l: --serial-groups exits 2 when no job is in node-settle"
else
    bad "l: no node-settle job: exit $rc, output:"; sed 's/^/         /' "$D/out" "$D/err"
fi
printf 'fips-mesh node::tests::udp::a\n' | python3 "$GROUPS_CHECK" --root "$D" --serial-groups \
    >"$D/out" 2>"$D/err"
rc=$?
if [[ "$rc" == 2 ]] && grep -q 'expected <package><TAB><test>' "$D/err"; then
    ok "l: --serial-groups exits 2 on a line that is not <package><TAB><test>"
else
    bad "l: malformed line: exit $rc"; sed 's/^/         /' "$D/out" "$D/err"
fi

# m
newdir m
lost=0
for (( n = 0; n < 30; n++ )); do
    jobs_from two:2:m0:0.05:ok two:2:m1:0.05:ok two:2:m2:0.05:ok
    rc=$(run_pool 4 "$D/out")
    if [[ "$rc" != 0 ]] || grep -q 'no such job' "$D/out" \
            || [[ "$(grep '^emit' "$D/out")" != $'emit 0 r0\nemit 1 r1\nemit 2 r2' ]]; then
        lost=$((lost + 1))
        cp "$D/out" "$D/out-$n"
    fi
done
if [[ $lost -eq 0 ]]; then
    ok "m: jobs that end while another starts are collected, in all 30 rounds"
else
    bad "m: $lost of 30 rounds lost a job or printed 'no such job'; the first:"
    sed 's/^/         /' "$(compgen -G "$D/out-*" | head -1)"
fi

# n: the functions are taken from run.sh as written, since sourcing it would
# run the lane.
newdir n
awk '/^(miss|read_result|held|self_emit)\(\) \{$/ { on = 1 } on { print } on && /^}$/ { on = 0 }' \
    "$SCRIPT_DIR/run.sh" >"$D/fns.sh"
# self_job <k>: job 0 is PlantedRed, red at its defect assertion; job 1 is
# PlantedGreen, which passes, or is killed first when NO_RESULT is set.
self_job() {
    local k="$1"
    if [[ "$k" == 1 && -n "${NO_RESULT:-}" ]]; then
        kill -KILL "$BASHPID"
    fi
    if [[ "$k" == 0 ]]; then
        printf 'fips-mesh\tt::red\tPlantedRed\t12\tdefect\tx.rs:1\tdefect: planted\n'
    else
        printf 'fips-mesh\tt::green\tPlantedGreen\t9\tpassed\t\t\n'
    fi >"$POOL_WORK/$k.tmp"
    mv "$POOL_WORK/$k.tmp" "$POOL_WORK/$k"
}
self_key() { echo "- 0 t$1"; }
# self_check: the pool's status, self_misses and misses, on one line.
self_check() {
    (
        # shellcheck disable=SC1091 # written above, from run.sh
        source "$D/fns.sh"
        for fn in miss read_result held self_emit; do
            declare -F "$fn" >/dev/null || { echo "run.sh has no $fn"; exit 0; }
        done
        # shellcheck disable=SC2034 # read by the functions taken from run.sh
        S_SWITCH=(PlantedRed PlantedGreen) S_WANT=(yes no) S_TEST=(t::red t::green)
        # shellcheck disable=SC2034
        J_CRATE=(fips-mesh fips-mesh) J_TEST=(t::red t::green) J_SW=(PlantedRed PlantedGreen)
        # shellcheck disable=SC2034
        J_IDX=(0 1)
        misses=0 self_misses=0
        pool_run 2 2 self_job self_emit self_key
        echo "pool $? self_misses $self_misses misses $misses"
    ) 2>&1
}
NO_RESULT=1 self_check >"$D/out-lost"
self_check >"$D/out-healthy"
if grep -qx 'pool 0 self_misses 1 misses 0' "$D/out-lost" \
        && grep -q 'PlantedGreen on t::green left no result' "$D/out-lost"; then
    ok "n: a self-check job that leaves no result is a self-check miss"
else
    bad "n: a PlantedGreen job that left no result, output:"; sed 's/^/         /' "$D/out-lost"
fi
if grep -qx 'pool 0 self_misses 0 misses 0' "$D/out-healthy"; then
    ok "n: with both self-check results written, the self-check passes"
else
    bad "n: both self-check results written, output:"; sed 's/^/         /' "$D/out-healthy"
fi

# o: the builder's stop. Each round leaves LONG - 0.2 s for the watchdogs to
# act before a job that escaped writes its marker.
o_bad=""
for r in 1 2 3; do
    newdir "o$r"
    POOLTEST_DIR="$D" setsid bash "$SELF" --parent "$D" >"$D/out" 2>&1 </dev/null &
    pid=$!
    for (( n = 0; n < 100; n++ )); do
        [[ -e "$D/started-4" && -e "$D/started-5" && -e "$D/started-6" ]] && break
        sleep 0.05
    done
    sleep 0.2
    kill -TERM -- "-$pid"
    kill -KILL -- "-$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    sleep "$SETTLE"
    left=$(tagged "$D")
    if compgen -G "$D/finished-*" >/dev/null || [[ -n "$left" ]]; then
        o_bad+=" round $r: markers: $(cd "$D" && echo finished-*); still alive: ${left:-none};"
        kill_tagged "$D"
    fi
done
if [[ -z "$o_bad" ]]; then
    ok "o: TERM then KILL to the parent's process group leaves no job finished, in 3 rounds"
else
    bad "o: the builder's stop:$o_bad"
fi
o_bad=""
for r in 1 2 3; do
    newdir "o-late$r"
    POOLTEST_DIR="$D" TREE_KILL_GRACE=1 setsid bash "$SELF" --parent "$D" late >"$D/out" 2>&1 </dev/null &
    pid=$!
    for (( n = 0; n < 100; n++ )); do
        [[ -e "$D/started-4" && -e "$D/started-5" && -e "$D/started-6" ]] && break
        sleep 0.05
    done
    kill -TERM -- "-$pid"
    for (( n = 0; n < 100; n++ )); do
        [[ -e "$D/handler-4" && -e "$D/handler-5" && -e "$D/handler-6" ]] && break
        sleep 0.02
    done
    kill -KILL -- "-$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    sleep "$SETTLE"
    left=$(tagged "$D")
    if (( n == 100 )) || compgen -G "$D/finished-*" >/dev/null || [[ -n "$left" ]]; then
        o_bad+=" round $r: handlers: $(cd "$D" && echo handler-*); markers: $(cd "$D" && echo finished-*); still alive: ${left:-none};"
        kill_tagged "$D"
    fi
done
if [[ -z "$o_bad" ]]; then
    ok "o: a KILL after the trap's TERM reached the jobs leaves no late child, in 3 rounds"
else
    bad "o: KILL after the trap's TERM:$o_bad"
fi

# p: the stand-in `wait` lives only in this subshell. On its first `-n`
# call it reaps one of the listed jobs, as bash's own `wait -n` does, then
# unsets the -p variable and returns 127, as bash 5.2 does when it loses
# the race; every other call is the builtin.
newdir p
jobs_from -:0:p0:0.2:ok -:0:p1:0.2:ok -:0:p2:0.2:ok
(
    wait() {
        if [[ "${1:-}" == -n && ! -e "$D/stubbed" ]]; then
            touch "$D/stubbed"
            local got
            builtin wait -n -p got "${@:4}"
            unset "$3"
            return 127
        fi
        builtin wait "$@"
    }
    pool_run 1 3 fake_job fake_emit fake_key
) >"$D/out" 2>&1
rc=$?
if [[ "$rc" == 0 && -e "$D/stubbed" && "$(grep '^emit' "$D/out")" == $'emit 0 r0\nemit 1 r1\nemit 2 r2' ]] \
        && ! grep -q 'wait returned no job' "$D/out"; then
    ok "p: a job wait -n reaped without naming it is collected by the second sweep"
else
    bad "p: rc $rc, stand-in fired: $([[ -e "$D/stubbed" ]] && echo yes || echo no), output:"
    sed 's/^/         /' "$D/out"
fi

# q
newdir q
specs=() want=""
for (( k = 0; k < 400; k++ )); do
    specs+=("-:0:q$k:0:ok")
    want+="emit $k r$k"$'\n'
done
jobs_from "${specs[@]}"
want="${want%$'\n'}"
lost=0
for (( n = 0; n < 6; n++ )); do
    rc=$(run_pool 1 "$D/out")
    if [[ "$rc" != 0 ]] || grep -q 'wait returned no job' "$D/out" \
            || [[ "$(grep '^emit' "$D/out")" != "$want" ]]; then
        lost=$((lost + 1))
        cp "$D/out" "$D/out-$n"
    fi
done
if [[ $lost -eq 0 ]]; then
    ok "q: 400 jobs that end at once, at width 1, are all collected, in all 6 rounds"
else
    bad "q: $lost of 6 rounds aborted or lost a job; the first ends:"
    tail -3 "$(compgen -G "$D/out-*" | head -1)" | sed 's/^/         /'
fi

echo ""
if [[ $FAILED -eq 0 ]]; then
    echo "pool-test: every case behaved"
    exit 0
fi
echo "pool-test: $FAILED case(s) failed"
exit 1
