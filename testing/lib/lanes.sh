# shellcheck shell=bash
# ── Parallel lanes for local CI's integration stage ─────────────────────────
# Sourced, not run, by ci-local.sh and by its hermetic test
# (ci-lanes-test.sh), so the test drives the code the stage runs. Needs
# proc-tree.sh sourced first, for lanes_teardown and the lanes' watchdogs.
# Linux only, bash 5.1 or later: the throttle waits with `wait -n -p`, which
# 5.0 lacks, and its failure would otherwise be silent wherever a caller
# discards stderr.
#
# A lane is a function, lane_<name>, run in a background subshell with its
# output in $LANE_DIR/<name>.log. Inside it:
#   - CI_LANE is the lane's name, which load_mark adds to every window line;
#   - record() still does what the caller's record() does, then appends
#     "<result> <rc>" to $LANE_DIR/<name>.results and, from the lane's own
#     shell (not from a chaos child), writes "[lane <name>] <result> PASS" or
#     "FAIL" to the parent's stdout, kept open as fd 3;
#   - the lane ends by appending "done <rc>" to its results file and exiting
#     with <rc>, the lane function's status.
# The parent replays each lane's results into RESULTS and OVERALL once the
# lane has ended, last line wins per result: a chaos child records its own
# scenario, and the lane records it again after `wait`, later in the file.
#
# lanes_wait_any <array-name>
#   Waits for any one PID listed in the named array, removes it from the
#   array, and leaves it in LANES_DONE_PID (empty if nothing was reaped).
#   Returns its exit status. Only the listed PIDs are waited on, so a lane
#   ending in the same shell does not free a throttle slot, and a PID is
#   removed as soon as it is reaped, so `wait` never names a reaped PID and
#   prints no "no such job" line.
#
# start_lane <name> <fn> [args...]
#   Forks the lane described above, running <fn> [args...], and beside it the
#   lane's watchdog (below).
#
# The watchdog: a lane leads a process group of its own under job control,
# so when the parent is killed without running its trap (a builder that
# kills the run's process group, an OOM kill) nothing else stops the lane.
# Each lane therefore has a watchdog, a child of the parent in a process
# group of its own, running proc-tree.sh's tree_watchdog on the parent and
# the lane: when the parent is gone and the lane, or anything left in its
# group, is not, it stops them as lanes_teardown would, with tree_kill from
# the lane, naming the lane's group, which also reaches a GNU timeout's
# subtree. lanes_teardown leaves the watchdogs alone, so one whose parent is
# killed while its teardown runs still stops what is left. The mutation
# pool (testing/mutations/pool.sh) gives each of its jobs the same watchdog.
#
# lane_step <label> <fn> [args...]
#   Writes "[lane <lane>] begin <label>" to fd 3, then runs the function. A
#   lane body runs every suite through it, so the run log shows live which
#   suite each lane is in even if the run is killed before any lane log is
#   printed.
#
# replay_result <result> <rc>
#   Sets RESULTS[<result>] and, for a red, OVERALL=1, without printing and
#   without a load mark.
#
# lane_collect <name>
#   Waits for one lane and replays its results. A lane whose results file
#   lacks "done", or that exited non-zero without recording a red, records
#   lane-<name> red, a name no plan lists, so the plan check cannot pass a
#   run whose lane lost results.
#
# wait_lanes
#   Collects every lane in start order and prints each lane's log between
#   "=== lane <name> (<s> s, exit <rc>) ===" and "=== end of lane <name> ===",
#   keeping the last frame of each line a progress display redraws with
#   carriage returns, then renames the log <name>.log.printed. When
#   lanes_teardown prints the log of a lane that had not ended, the first
#   marker says "(<s> s, stopped by the teardown)".
#
# lanes_run <lane>... -- [<prep-fn>] -- <lane>...
#   The stage: job control on, so each lane leads its own process group;
#   the lanes before the first -- start at once, with <prep-fn> as the lane
#   "prep" if one is named; the lanes after the second -- start when prep
#   ends with "done 0" (at once when there is no prep, never when prep
#   fails, whose own record is the red). The caller sits in `wait` the whole
#   time, never in a foreground command, so its signal trap runs at once.
#   Then wait_lanes, and job control off. When a lane function or <prep-fn>
#   is not defined, or the arguments do not parse, it records lanes-setup
#   red and returns 2 before starting anything, so a caller that ignores the
#   status still has a red run. A lane that start_lane cannot start (no
#   temporary directory for LANE_DIR, say) records lane-<name> red and is
#   left out of the wait; a prep lane that cannot start starts no later lane.
#
# lanes_teardown [-x <pid>]...
#   Stops everything below the caller: tree_kill on $$, with each lane not
#   yet reaped named as a process group (under job control a TERM or KILL to
#   the caller's group no longer reaches the lanes), -x passed through, and
#   every lane's watchdog left out with -x. Then
#   prints each lane log not yet printed and removes LANE_DIR. Safe to call
#   twice, and with no lanes started it is tree_kill on $$ alone.
# ─────────────────────────────────────────────────────────────────────────────

if (( BASH_VERSINFO[0] < 5 || (BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] < 1) )); then
    echo "lanes.sh: needs bash 5.1 or later for wait -n -p; this is bash $BASH_VERSION" >&2
    exit 2
fi

LANE_DIR=""
LANES_DONE_PID=""
LANE_ORDER=()
declare -A LANE_PIDS=() LANE_START=() LANE_END=() LANE_REAPED=() LANE_RC=() LANE_EXIT=() LANE_WD=() LANE_WD_START=()

lanes_wait_any() {
    local -n _lwa_list="$1"
    local _lwa_pid _lwa_rc _lwa_kept=()
    LANES_DONE_PID=""
    [[ ${#_lwa_list[@]} -gt 0 ]] || return 127
    wait -n -p LANES_DONE_PID "${_lwa_list[@]}"
    _lwa_rc=$?
    if [[ -z "$LANES_DONE_PID" ]]; then
        # Nothing listed is a child of this shell any more: drop the list
        # rather than wait on it forever. A trap that returned also lands
        # here, with a signal status, and leaves the list as it was.
        (( _lwa_rc == 127 )) && _lwa_list=()
        return "$_lwa_rc"
    fi
    for _lwa_pid in "${_lwa_list[@]}"; do
        [[ "$_lwa_pid" == "$LANES_DONE_PID" ]] || _lwa_kept+=("$_lwa_pid")
    done
    _lwa_list=("${_lwa_kept[@]}")
    return "$_lwa_rc"
}

# _lane_wrap_record: inside a lane, wrap the record() in force (above). The
# functions it defines are called by the lane's suites, not here.
# shellcheck disable=SC2329
_lane_wrap_record() {
    if declare -F record >/dev/null; then
        eval "$(declare -f record | sed '1s/^record /_lane_base_record /')"
    else
        _lane_base_record() { return 0; }
    fi
    record() {
        local name="$1" rc="$2"
        _lane_base_record "$@"
        echo "$name $rc" >>"$LANE_DIR/$CI_LANE.results"
        if [[ "$BASHPID" == "$LANE_SHELL" ]]; then
            if [[ "$rc" -eq 0 ]]; then
                echo "[lane $CI_LANE] $name PASS" >&3
            else
                echo "[lane $CI_LANE] $name FAIL" >&3
            fi
        fi
        return 0
    }
}

# _lane_run <name> <fn> [args...]: the lane's own shell (start_lane runs it in
# the background, which is a subshell of its own).
_lane_run() {
    local _lane_rc
    CI_LANE="$1"
    shift
    LANE_SHELL=$BASHPID
    _lane_wrap_record
    if declare -F load_mark >/dev/null; then load_mark barrier; fi
    "$@"
    _lane_rc=$?
    echo "done $_lane_rc" >>"$LANE_DIR/$CI_LANE.results"
    exit "$_lane_rc"
}

start_lane() {
    local name="$1"
    shift
    if [[ ! "$name" =~ ^[A-Za-z0-9_-]+$ ]]; then
        echo "start_lane: a lane name is letters, digits, - and _, not: $name" >&2
        return 2
    fi
    if [[ -z "$LANE_DIR" ]]; then
        LANE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fips-ci-lanes.XXXXXX")" || return 1
    fi
    : >"$LANE_DIR/$name.results" || return 1
    # Through eval so the name is in the job's text: under job control bash
    # prints that text in a status line such as "Terminated", and the line
    # then names the lane.
    eval "_lane_run $name \"\$@\" 3>&1 >\"\$LANE_DIR/$name.log\" 2>&1 </dev/null &"
    LANE_PIDS[$name]=$!
    tree_watchdog "$$" "${LANE_PIDS[$name]}" </dev/null >/dev/null 2>&1 3>&- &
    LANE_WD[$name]=$!
    LANE_WD_START[$name]="$(_proc_start "${LANE_WD[$name]}")"
    # Out of the job table, so no `wait` waits on it and bash prints no job
    # status line for it.
    disown "${LANE_WD[$name]}"
    LANE_START[$name]=$SECONDS
    LANE_ORDER+=("$name")
    return 0
}

lane_step() {
    local label="$1"
    shift
    # shellcheck disable=SC2031  # set by start_lane in the lane's subshell
    { echo "[lane ${CI_LANE:-none}] begin $label" >&3; } 2>/dev/null
    "$@"
}

# RESULTS and OVERALL are the caller's (ci-local.sh's, or the test's).
# shellcheck disable=SC2034
replay_result() {
    RESULTS["$1"]=$2
    [[ "$2" -eq 0 ]] || OVERALL=1
    return 0
}

lane_collect() {
    local name="$1" pid rc=0 result code done_seen=0 red=0
    local -A last=()
    local -a order=()
    pid="${LANE_PIDS[$name]}"
    wait "$pid" 2>/dev/null || rc=$?
    LANE_REAPED[$name]=1
    [[ -n "${LANE_END[$name]:-}" ]] || LANE_END[$name]=$SECONDS
    while read -r result code; do
        if [[ "$result" == "done" ]]; then
            done_seen=1
            continue
        fi
        [[ -n "$result" && "$code" =~ ^[0-9]+$ ]] || continue
        [[ -n "${last[$result]+set}" ]] || order+=("$result")
        last[$result]=$code
    done <"$LANE_DIR/$name.results"
    for result in "${order[@]}"; do
        replay_result "$result" "${last[$result]}"
        [[ "${last[$result]}" -eq 0 ]] || red=1
    done
    LANE_RC[$name]=$rc
    if (( done_seen == 0 )); then
        echo "lane $name ended (exit $rc) without finishing: its results are incomplete"
        record "lane-$name" 1
    elif (( rc != 0 && red == 0 )); then
        echo "lane $name exited $rc without recording a red result"
        record "lane-$name" 1
    fi
    return 0
}

# _lane_print <name>: print one lane's log once, between markers.
_lane_print() {
    local name="$1" log="$LANE_DIR/$1.log" took rc
    [[ -f "$log" ]] || return 0
    took=$(( ${LANE_END[$name]:-$SECONDS} - ${LANE_START[$name]:-$SECONDS} ))
    if [[ -n "${LANE_RC[$name]+set}" ]]; then
        rc="exit ${LANE_RC[$name]}"
    elif [[ -n "${LANE_EXIT[$name]+set}" ]]; then
        rc="exit ${LANE_EXIT[$name]}"
    else
        rc="stopped by the teardown"
    fi
    echo "=== lane $name ($took s, $rc) ==="
    sed 's/.*\r//' "$log" 2>/dev/null || true
    echo "=== end of lane $name ==="
    mv -f "$log" "$log.printed"
}

wait_lanes() {
    local name
    for name in "${LANE_ORDER[@]}"; do
        [[ -n "${LANE_RC[$name]+set}" ]] && continue
        lane_collect "$name"
        _lane_print "$name"
    done
    return 0
}

# _lane_of <pid>: the name of the lane started as <pid>, or nothing.
_lane_of() {
    local name
    for name in "${LANE_ORDER[@]}"; do
        [[ "${LANE_PIDS[$name]}" == "$1" ]] && { echo "$name"; return 0; }
    done
    return 0
}

# _lanes_setup_red <message>: lanes_run's refusal. Prints the message and
# records lanes-setup red, through the caller's record() when it has one.
_lanes_setup_red() {
    echo "lanes_run: $1" >&2
    if declare -F record >/dev/null; then
        record lanes-setup 1
    else
        replay_result lanes-setup 1
    fi
    return 2
}

# _lanes_start <name> <fn> [args...]: start_lane, recording lane-<name> red,
# through the caller's record() when it has one, if the lane cannot start.
_lanes_start() {
    start_lane "$@" && return 0
    echo "lanes_run: lane $1 could not start" >&2
    if declare -F record >/dev/null; then
        record "lane-$1" 1
    else
        replay_result "lane-$1" 1
    fi
    return 1
}

lanes_run() {
    local -a first=() later=() inflight=()
    local prep="" name pid rc
    local usage="usage: lanes_run <lane>... -- [<prep-fn>] -- <lane>..."
    while [[ $# -gt 0 && "$1" != -- ]]; do first+=("$1"); shift; done
    [[ "${1:-}" == -- ]] || { _lanes_setup_red "$usage"; return 2; }
    shift
    if [[ $# -gt 0 && "$1" != -- ]]; then prep="$1"; shift; fi
    [[ "${1:-}" == -- ]] || { _lanes_setup_red "$usage"; return 2; }
    shift
    later=("$@")
    for name in "${first[@]}" "${later[@]}"; do
        if ! declare -F "lane_$name" >/dev/null; then
            _lanes_setup_red "no function lane_$name"
            return 2
        fi
    done
    if [[ -n "$prep" ]] && ! declare -F "$prep" >/dev/null; then
        _lanes_setup_red "no function $prep"
        return 2
    fi

    set -m
    for name in "${first[@]}"; do
        _lanes_start "$name" "lane_$name" && inflight+=("${LANE_PIDS[$name]}")
    done
    if [[ -n "$prep" ]]; then
        _lanes_start prep lane_step build "$prep" && inflight+=("${LANE_PIDS[prep]}")
    else
        for name in "${later[@]}"; do
            _lanes_start "$name" "lane_$name" && inflight+=("${LANE_PIDS[$name]}")
        done
    fi
    while [[ ${#inflight[@]} -gt 0 ]]; do
        lanes_wait_any inflight
        rc=$?
        pid="$LANES_DONE_PID"
        [[ -n "$pid" ]] || continue
        name="$(_lane_of "$pid")"
        [[ -n "$name" ]] || continue
        LANE_END[$name]=$SECONDS
        LANE_REAPED[$name]=1
        LANE_EXIT[$name]=$rc
        if [[ "$name" == prep ]] && grep -qx 'done 0' "$LANE_DIR/prep.results"; then
            for name in "${later[@]}"; do
                _lanes_start "$name" "lane_$name" && inflight+=("${LANE_PIDS[$name]}")
            done
        fi
    done
    wait_lanes
    set +m
    return 0
}

lanes_teardown() {
    local -a args=()
    local name
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -x) [[ -n "${2:-}" ]] && args+=(-x "$2"); shift 2 ;;
            *) echo "lanes_teardown: unknown argument $1" >&2; return 2 ;;
        esac
    done
    for name in "${LANE_ORDER[@]}"; do
        [[ -n "${LANE_REAPED[$name]:-}" ]] || args+=(-g "${LANE_PIDS[$name]}")
        if _proc_is "${LANE_WD[$name]:-0}" "${LANE_WD_START[$name]:-}"; then
            args+=(-x "${LANE_WD[$name]}")
        fi
    done
    tree_kill "$$" "${args[@]}"
    if [[ -n "$LANE_DIR" ]]; then
        for name in "${LANE_ORDER[@]}"; do
            _lane_print "$name"
        done
        rm -rf "$LANE_DIR"
        LANE_DIR=""
    fi
    return 0
}
