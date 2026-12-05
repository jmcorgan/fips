# shellcheck shell=bash
# ── The mutation lane's job pool ────────────────────────────────────────────
# Sourced by run.sh and pool-test.sh, not run. It runs a numbered list of
# jobs a few at a time and hands their results back in the order the jobs
# were submitted, so the lane's output reads as a serial run would.
#
# nextest keeps some node tests one at a time with test groups
# (.config/nextest.toml): a lone handshake message can be dropped while
# another socket test floods the loopback interface, and the control
# socket's default path is shared. The pool keeps the same rule, so a test
# the lane runs is never beside one nextest would keep it apart from. Nor
# does it run one test beside itself, which libtest and nextest never do.
#
# pool_run <jobs> <count> <job-fn> <emit-fn> <key-fn>
#   Runs jobs 0 to <count>-1, at most <jobs> at once. A job may start when
#   fewer than <jobs> are running, fewer than its group's max-threads of its
#   group are running, and no running job has its id. The lowest-numbered
#   job that may start is started; a blocked job is passed over, so a free
#   slot does not idle while another job could use it.
#   <key-fn> <k>    prints, on one line, job k's group (- for none), the
#                   group's max-threads (0 for none) and the job's id (the
#                   crate and test it runs), separated by spaces. Called once
#                   per job, before any starts.
#   <job-fn> <k>    runs job k in a background subshell, with standard input
#                   from /dev/null and its output to a file that is printed
#                   just before job k is emitted. It writes its result to
#                   "$POOL_WORK/<k>.tmp" and renames it to "$POOL_WORK/<k>",
#                   so a result file is whole or absent.
#   <emit-fn> <k> <result>
#                   called in the pool's own shell, for every job in index
#                   order as soon as it and every job before it have ended:
#                   output streams, in submission order. <result> is the
#                   result file, or no-result when the job ended without
#                   writing one (it was killed, or failed before the
#                   rename).
#   POOL_WORK, a directory made for the call and removed when it returns or
#   the shell exits, holds the results. While it runs, pool_run owns the
#   shell's EXIT, TERM, INT and HUP traps, and it clears them when it
#   returns; a caller with traps of its own runs it in a subshell. Returns 0 when every job was
#   emitted, 1 when fewer were (a job no slot could ever take, such as one
#   in a group of max-threads 0), and 2 on a bad argument or a key-fn line it
#   cannot read.
#
# Each job leads a process group of its own and has a watchdog beside it,
# proc-tree.sh's tree_watchdog, the one the integration lanes use
# (lib/lanes.sh). A builder stops a run with TERM to the run's process group
# and KILL to it milliseconds later, before any trap can finish; a job in the
# run's group would die of that KILL and leave its GNU timeout, which is in
# a group of its own, running the test to the end. In a group of its own the
# job outlives the KILL with its tree whole, and its watchdog, also in a
# group of its own, sees the pool's shell gone within 0.5 s and stops the
# job, its timeout and whatever the test started, with tree_kill. The
# watchdog ignores TERM: a trap's tree_kill over the run (pool_stop's, or
# ci-local.sh's teardown, which cannot tell the pool's watchdogs from its
# jobs) sends TERM to it too, and the KILL may land before that tree_kill
# reaches its own KILL. A watchdog whose job has ended returns within 0.5 s,
# so it holds a teardown's grace no longer than that. Job control is on only
# while a job and its watchdog are forked, so bash prints no status line for
# each job.
#
# pool_exec <out> <cmd> [args...]
#   For a job-fn: runs the command in the background with its standard
#   output and error to <out>, and waits on it, returning its status. While
#   it waits, a TERM to the job is forwarded to the command, and the job
#   exits 143. GNU timeout moves itself into a process group of its own, so a
#   TERM to the lane's process group reaches the job but not a timeout the
#   job started; the forward is what reaches it.
#
# pool_stop
#   The TERM, INT and HUP trap while pool_run runs. It ignores further
#   signals, stops every descendant of the pool's shell with tree_kill
#   (lib/proc-tree.sh: TERM, up to TREE_KILL_GRACE seconds, a second
#   snapshot for children a test's own TERM handler forked, then KILL),
#   prints `interrupted` and exits 2. The pool waits in `wait`, never in a
#   foreground command, so the trap runs as soon as the signal arrives.
#
# Needs bash 5.1 or later, for `wait -n -p` over a list of PIDs; below it,
# sourcing this file exits 2. The list given to `wait -n` holds only jobs
# still running: a PID already reaped makes bash print "no such job", and a
# job that ended while others were started is collected with a plain `wait`
# first (pool_run says why). A job that `wait -n` reaps without naming it,
# which bash 5.2 does when the job ends inside the call, is collected by a
# second sweep.
# ─────────────────────────────────────────────────────────────────────────────

if (( BASH_VERSINFO[0] < 5 || (BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] < 1) )); then
    echo "mutation pool: needs bash 5.1 or later (wait -n -p); this is $BASH_VERSION" >&2
    exit 2
fi

# shellcheck source-path=SCRIPTDIR source=../lib/proc-tree.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/proc-tree.sh"

POOL_WORK=""

_pool_clean() {
    [[ -n "$POOL_WORK" ]] && rm -rf "$POOL_WORK"
    POOL_WORK=""
    return 0
}

# _pool_release: the work directory gone and the traps pool_run set cleared.
_pool_release() {
    _pool_clean
    trap - EXIT TERM INT HUP
    return 0
}

pool_stop() {
    trap '' TERM INT HUP
    tree_kill "$BASHPID"
    echo "mutation pool: interrupted; every job it started is stopped"
    _pool_release
    exit 2
}

pool_exec() {
    local out="$1" tpid rc
    shift
    "$@" >"$out" 2>&1 </dev/null &
    tpid=$!
    trap 'kill -TERM "$tpid" 2>/dev/null; exit 143' TERM
    wait "$tpid"
    rc=$?
    trap - TERM
    return "$rc"
}

pool_run() {
    local jobs="$1" count="$2" jobfn="$3" emitfn="$4" keyfn="$5"
    local k g m id p pick pass low=0 head=0 emitted=0 reaped self="$BASHPID" mon=+m
    local -a grp=() cap=() tid=() state=() inflight=() rest=()
    local -A pidk=() ingrp=() intest=()
    if [[ ! "$jobs" =~ ^[1-9][0-9]*$ || ! "$count" =~ ^[0-9]+$ ]]; then
        echo "mutation pool: pool_run needs a positive width and a job count, got '$jobs' '$count'" >&2
        return 2
    fi
    for (( k = 0; k < count; k++ )); do
        g="" m="" id=""
        read -r g m id < <("$keyfn" "$k")
        if [[ -z "$g" || ! "$m" =~ ^[0-9]+$ || -z "$id" ]]; then
            echo "mutation pool: job $k has no usable key ('$g' '$m' '$id')" >&2
            return 2
        fi
        grp[k]="$g" cap[k]="$m" tid[k]="$id"
    done

    POOL_WORK=$(mktemp -d "${TMPDIR:-/tmp}/mutation-lane.XXXXXX") || {
        echo "mutation pool: cannot make a work directory" >&2
        return 2
    }
    trap _pool_clean EXIT
    trap pool_stop TERM INT HUP
    [[ $- == *m* ]] && mon=-m

    while (( emitted < count )); do
        # Start every job a slot can take, lowest index first.
        while (( ${#inflight[@]} < jobs )); do
            pick=-1
            for (( k = low; k < count; k++ )); do
                [[ -n "${state[k]:-}" ]] && continue
                g="${grp[k]}"
                if [[ "$g" != - ]] && (( ${ingrp[$g]:-0} >= cap[k] )); then
                    continue
                fi
                (( ${intest[${tid[k]}]:-0} > 0 )) && continue
                pick=$k
                break
            done
            (( pick < 0 )) && break
            set -m
            ( "$jobfn" "$pick" ) </dev/null >"$POOL_WORK/$pick.log" 2>&1 &
            p=$!
            ( trap '' TERM INT HUP; tree_watchdog "$self" "$p" ) </dev/null >/dev/null 2>&1 &
            set "$mon"
            # Out of the job table: nothing waits on it.
            disown "$!"
            pidk[$p]=$pick
            inflight+=("$p")
            state[pick]=running
            g="${grp[pick]}" id="${tid[pick]}"
            ingrp[$g]=$(( ${ingrp[$g]:-0} + 1 ))
            intest[$id]=$(( ${intest[$id]:-0} + 1 ))
        done
        while (( low < count )) && [[ -n "${state[low]:-}" ]]; do low=$((low + 1)); done
        (( ${#inflight[@]} == 0 )) && break

        # A job that ended while others were being started may already be
        # gone from bash's job table: a non-interactive bash drops finished
        # jobs from it when it starts another, and `wait -n` then reports
        # "no such job" for that PID, while a plain `wait` still returns the
        # status bash kept. So a job no longer running is collected by plain
        # `wait` first, and `wait -n` is given only jobs that were running
        # when it was called, which bash cannot drop before it returns.
        # bash 5.2's `wait -n` can still lose one: when the last running job
        # it was given ends between its scan for ended jobs and its check for
        # running ones, it reaps the job but returns 127 with the -p variable
        # unset, and only a plain `wait` has the status. So when `wait -n`
        # names no job, the sweep runs once more.
        reaped=""
        for (( pass = 0; pass < 2; pass++ )); do
            for p in "${inflight[@]}"; do
                if ! kill -0 "$p" 2>/dev/null; then
                    wait "$p"
                    reaped="$p"
                    break
                fi
            done
            [[ -n "$reaped" ]] && break
            (( pass == 0 )) || break
            wait -n -p reaped "${inflight[@]}"
            [[ -n "${reaped:-}" ]] && break
            reaped=""
        done
        if [[ -z "${reaped:-}" || -z "${pidk[$reaped]:-}" ]]; then
            echo "mutation pool: wait returned no job of this pool" >&2
            tree_kill "$BASHPID"
            _pool_release
            return 1
        fi
        k="${pidk[$reaped]}"
        unset "pidk[$reaped]"
        rest=()
        for p in "${inflight[@]}"; do
            [[ "$p" != "$reaped" ]] && rest+=("$p")
        done
        inflight=("${rest[@]}")
        state[k]=ended
        g="${grp[k]}" id="${tid[k]}"
        ingrp[$g]=$(( ${ingrp[$g]} - 1 ))
        intest[$id]=$(( ${intest[$id]} - 1 ))

        # Emit every finished job from the next unprinted one on.
        while (( head < count )) && [[ "${state[head]:-}" == ended ]]; do
            [[ -s "$POOL_WORK/$head.log" ]] && cat "$POOL_WORK/$head.log"
            if [[ -f "$POOL_WORK/$head" ]]; then
                "$emitfn" "$head" "$POOL_WORK/$head"
            else
                "$emitfn" "$head" no-result
            fi
            emitted=$((emitted + 1))
            head=$((head + 1))
        done
    done

    _pool_release
    if (( emitted != count )); then
        echo "mutation pool: $emitted of $count job(s) emitted; the rest could never start"
        return 1
    fi
    return 0
}
