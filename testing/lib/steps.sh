# shellcheck shell=bash
# ── Concurrent steps for local CI's build stage ─────────────────────────────
# Sourced, not run, by ci-local.sh and by its hermetic test
# (ci-lanes-test.sh), so the test drives the code the stage runs. Linux,
# bash 4.3 or later.
#
# A step is a command, usually a function, run in the background beside the
# stage's other work, with its output in a file of its own. A step records
# nothing itself: it runs in a subshell, so a record() there would set
# RESULTS and OVERALL in that subshell alone, and check_plan would then red
# the run for a result its plan lists and nobody recorded. Its exit status is
# its result, and the parent shell, which waits for it, records it.
#
# step_start <name> <command> [args...]
#   Starts the command in the background, in a process group of its own and
#   with a watchdog beside it (Teardown, below), stdin from /dev/null and
#   stdout and stderr in $STEPS_DIR/<name>.out, and returns at once. A name is
#   letters, digits, - and _, and is started once until it is collected.
#   When STEPS_DIR cannot be made, the step is not started: it is recorded
#   red through the caller's record(), step_start returns 1, and the next
#   steps_wait returns 1 too, so a caller that starts a batch of steps and
#   tests only steps_wait still sees the red.
#
# step_collect <name>
#   Waits for the step, prints its output once between
#   "=== step <name> (<s> s, exit <rc>) ===" and "=== end of step <name> ===",
#   and returns its exit status, also left in STEP_RC[<name>]. It records
#   nothing, for a caller that reads more than the status before it records.
#   A trap that interrupts the wait and returns sends it back to waiting.
#
# steps_wait [<name>...]
#   Collects each step named, or with no names every step, started and not
#   yet collected, in start order, and records each, under its name, with its
#   exit status through the caller's record(). A step not named keeps
#   running. Returns 1 if any collected was red or any step_start since the
#   last steps_wait could not start its step, else 0. Removes STEPS_DIR once
#   no step is outstanding.
#
# steps_teardown
#   For the signal and exit paths, after the run's processes have been
#   stopped (lanes_teardown): reaps each step not yet collected, prints its
#   output with "stopped by the teardown" in place of its exit status, and
#   removes STEPS_DIR. Records nothing. Safe to call twice.
#
# Teardown: each step leads a process group of its own, with a watchdog
# beside it, as each job of the mutation pool (../mutations/pool.sh) does.
# The self-hosted CI runner stops a run with TERM to the run's process group, then
# KILL. A GNU timeout inside a step moves into a group of its own, which that
# TERM does not reach; a step in the run's group would die of it at once and
# leave the timeout, reparented, below nothing the trap's teardown walks, so
# the build under it would outlive the run's teardown and its docker reap. In
# a group of its own the step is out of reach of the TERM, its tree stays
# whole, and lanes_teardown (tree_kill on $$) stops it with its timeouts. A
# TERM or INT to the run's PID reaches it the same way. A KILL to the run's
# group, with no trap run, does not reach the step either: its watchdog,
# proc-tree.sh's tree_watchdog in a group of its own, sees the run's shell
# gone within 0.5 s and stops the step, its group and its timeouts' subtrees
# with tree_kill. The watchdog ignores TERM, INT and HUP, since a teardown's
# tree_kill over the run cannot tell it from the steps, and returns within
# 0.5 s of its step ending. Job control is on only while a step and its
# watchdog are forked, so bash prints no status line for a step. Needs
# proc-tree.sh sourced first.
# ─────────────────────────────────────────────────────────────────────────────

STEPS_DIR=""
# Set when a step could not be started; steps_wait returns 1 and clears it.
STEPS_LOST=0
STEP_ORDER=()
declare -A STEP_PIDS=() STEP_START=() STEP_END=() STEP_RC=() STEP_SHOWN=()

step_start() {
    local name="$1"
    shift
    if [[ ! "$name" =~ ^[A-Za-z0-9_-]+$ ]]; then
        echo "step_start: a step name is letters, digits, - and _, not: $name" >&2
        return 2
    fi
    if [[ -n "${STEP_PIDS[$name]+set}" && -z "${STEP_RC[$name]+set}" ]]; then
        echo "step_start: step $name is already running" >&2
        return 2
    fi
    if [[ -z "$STEPS_DIR" ]]; then
        if ! STEPS_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fips-ci-steps.XXXXXX")"; then
            STEPS_DIR=""
            echo "step_start: no directory for the output of step $name; it did not run" >&2
            record "$name" 1
            STEPS_LOST=1
            return 1
        fi
    fi
    local self=$BASHPID mon=+m
    [[ $- == *m* ]] && mon=-m
    set -m
    "$@" >"$STEPS_DIR/$name.out" 2>&1 </dev/null &
    STEP_PIDS[$name]=$!
    ( trap '' TERM INT HUP; tree_watchdog "$self" "${STEP_PIDS[$name]}" ) </dev/null >/dev/null 2>&1 &
    set "$mon"
    # Out of the job table: nothing waits on it.
    disown "$!"
    STEP_START[$name]=$SECONDS
    unset 'STEP_END[$name]' 'STEP_RC[$name]' 'STEP_SHOWN[$name]'
    STEP_ORDER+=("$name")
    return 0
}

# step_reap <pid>: wait for one step's process and return its status, going
# back to waiting when a trap interrupted the wait and returned.
step_reap() {
    local pid="$1" rc
    while true; do
        wait "$pid"
        rc=$?
        if (( rc > 128 )) && kill -0 "$pid" 2>/dev/null; then
            continue
        fi
        return "$rc"
    done
}

# step_print <name> <status>: print one step's output once, between markers.
step_print() {
    local name="$1" status="$2" out="$STEPS_DIR/$1.out" took
    [[ -n "${STEP_SHOWN[$name]:-}" ]] && return 0
    STEP_SHOWN[$name]=1
    took=$(( ${STEP_END[$name]:-$SECONDS} - ${STEP_START[$name]:-$SECONDS} ))
    echo "=== step $name ($took s, $status) ==="
    if [[ -n "$STEPS_DIR" && -f "$out" ]]; then
        sed 's/.*\r//' "$out" 2>/dev/null || true
        rm -f "$out"
    else
        echo "(no output file)"
    fi
    echo "=== end of step $name ==="
    return 0
}

step_collect() {
    local name="$1" rc=0
    if [[ -z "${STEP_PIDS[$name]+set}" ]]; then
        echo "step_collect: no step $name was started" >&2
        return 2
    fi
    if [[ -n "${STEP_RC[$name]+set}" ]]; then
        return "${STEP_RC[$name]}"
    fi
    step_reap "${STEP_PIDS[$name]}" || rc=$?
    STEP_END[$name]=$SECONDS
    STEP_RC[$name]=$rc
    step_print "$name" "exit $rc"
    return "$rc"
}

# steps_outstanding: true while a started step has not been collected.
steps_outstanding() {
    local name
    for name in "${STEP_ORDER[@]}"; do
        [[ -n "${STEP_RC[$name]+set}" ]] || return 0
    done
    return 1
}

steps_wait() {
    local name rc red=$STEPS_LOST
    local -A want=()
    STEPS_LOST=0
    for name in "$@"; do want[$name]=1; done
    for name in "${STEP_ORDER[@]}"; do
        [[ -n "${STEP_RC[$name]+set}" ]] && continue
        [[ $# -eq 0 || -n "${want[$name]:-}" ]] || continue
        rc=0
        step_collect "$name" || rc=$?
        record "$name" "$rc"
        (( rc == 0 )) || red=1
    done
    if ! steps_outstanding && [[ -n "$STEPS_DIR" ]]; then
        rm -rf "$STEPS_DIR"
        STEPS_DIR=""
    fi
    return "$red"
}

steps_teardown() {
    local name
    for name in "${STEP_ORDER[@]}"; do
        [[ -n "${STEP_RC[$name]+set}" ]] && continue
        wait "${STEP_PIDS[$name]}" 2>/dev/null
        STEP_END[$name]=$SECONDS
        STEP_RC[$name]=1
        step_print "$name" "stopped by the teardown"
    done
    if [[ -n "$STEPS_DIR" ]]; then
        rm -rf "$STEPS_DIR"
        STEPS_DIR=""
    fi
    return 0
}
