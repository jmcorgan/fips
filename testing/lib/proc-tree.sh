# shellcheck shell=bash
# ── Process-tree teardown for local CI and the mutation lane ────────────────
# Sourced, not run. Linux only: it reads ps and /proc.
#
# A run's background work (a mutation pool, chaos children, the suites they
# start) has to be stopped as a whole when the run is cancelled, including the
# processes a suite's own TERM handler forks while it cleans up. A list of
# the PIDs the caller started is not enough, because the caller cannot see
# its children's children, and GNU `timeout` moves itself into a process group
# of its own, so a group kill misses it.
#
# tree_snapshot <pid>...
#   Prints the PID of every descendant of each <pid>, one per line, read from
#   one `ps -e -o pid=,ppid=` listing. The <pid>s themselves are not printed,
#   unless one descends from another.
#
# tree_kill <pid> [-g <pgid>]... [-x <pid>]...
#   Stops every descendant of <pid>. It takes a snapshot, sends TERM to every
#   PID in it and to each named process group, waits up to TREE_KILL_GRACE
#   seconds (default 10) for them to go, takes a second snapshot, and sends
#   KILL to every PID in either snapshot and to each named group. The second
#   snapshot catches a child a TERM handler forked after the first. It walks
#   from <pid> and from every PID of the first snapshot still alive, because
#   a subshell that died of the TERM cuts its children off from <pid>: a GNU
#   timeout still waiting on a suite that is cleaning up, say, once the
#   subshell that ran it has gone. The group kill catches a child reparented
#   away from the tree before the second snapshot. Besides the named groups,
#   every process of the first snapshot that leads a group of its own (GNU
#   timeout does) has its group signalled with them: a TERM handler that
#   backgrounds its cleanup child and exits leaves that child in the
#   timeout's group, below nothing either snapshot walks from. A child that
#   calls setsid or setpgid leaves the group but stays in the tree, which is
#   why both are kept. -x leaves a PID alone, and its own group unless that
#   is named; it does not shield a PID from a named group. The caller and its
#   ancestors are always left out of the snapshots, so a subshell can stop the
#   tree it belongs to. It then reaps whichever of the PIDs are the caller's
#   own children.
#
# tree_watchdog <watched-pid> <target-pid>
#   For a target that leads a process group of its own (a background job
#   started under `set -m`), which nothing stops when the process that
#   started it is killed without running its trap: a builder's KILL to the
#   run's process group does not reach another group, and an OOM kill reaches
#   one process. Run in the background, it polls every 0.5 s while
#   <watched-pid> runs. Once the watched process is gone and the target, or
#   anything left in the target's group, is not, it stops them with tree_kill
#   from the target, naming its group, which also reaches the subtree of a
#   GNU timeout the target started. It returns once the target has ended and
#   its group is empty, or once it has stopped them. It tells both processes
#   from later ones given the same PIDs by their start times (_proc_start).
#   Used by lanes.sh for each lane and by ../mutations/pool.sh for each job.
#
# env_sweep <run-id>
#   Sends KILL to every process whose /proc/<pid>/environ holds
#   FIPS_CI_RUN_ID=<run-id>, other than the caller and its ancestors, and
#   repeats until a pass finds none (at most ENV_SWEEP_PASSES passes, default
#   10), so a child forked while a pass runs is caught by the next. It is the
#   backstop for a run whose parent was killed without running its trap.
#   /proc/<pid>/environ is the environment a process was exec'd with: a
#   process that ran exec after ci-local.sh exported FIPS_CI_RUN_ID carries
#   it, but a forked bash subshell does not, and neither does ci-local.sh
#   itself unless its own caller set the variable. Prints one line with the
#   number of processes killed. Returns 2 when /proc cannot be read.
#
# run_bg <cmd> [args...]
#   Runs the command in the background and waits on it, returning its exit
#   status. A trapped signal interrupts `wait` at once, where a foreground
#   command would defer the caller's trap until it returned. Standard input is
#   passed through, not replaced by /dev/null as a plain `&` would do. If the
#   trap returns rather than exiting, run_bg goes back to waiting.
# ─────────────────────────────────────────────────────────────────────────────

# _proc_alive <pid>: true while <pid> exists and is not a zombie.
_proc_alive() {
    local stat state
    if read -r stat 2>/dev/null < "/proc/$1/stat"; then
        state="${stat##*) }"
        [[ "${state%% *}" != Z ]]
    else
        kill -0 "$1" 2>/dev/null
    fi
}

# _proc_start <pid>: prints the process's start time, field 22 of
# /proc/<pid>/stat, which tells it from a later process given the same PID.
_proc_start() {
    local stat
    local -a f
    read -r stat 2>/dev/null < "/proc/$1/stat" || return 1
    read -r -a f <<< "${stat##*) }"
    echo "${f[19]}"
}

# _proc_is <pid> <start>: true while <pid> is alive, not a zombie, and still
# the process _proc_start saw start at <start>.
_proc_is() {
    local stat
    local -a f
    read -r stat 2>/dev/null < "/proc/$1/stat" || return 1
    read -r -a f <<< "${stat##*) }"
    [[ "${f[0]}" != Z && "${f[19]}" == "$2" ]]
}

# _proc_self_chain: the caller's PID and every ancestor's, one per line.
_proc_self_chain() {
    local p="$BASHPID" stat rest
    while [[ -n "$p" && "$p" != 0 ]]; do
        echo "$p"
        read -r stat 2>/dev/null < "/proc/$p/stat" || break
        rest="${stat##*) }"
        read -r _ p _ <<< "$rest"
    done
}

# _group_alive <pgid>: true while a live process is in group <pgid>.
_group_alive() {
    local g s
    while read -r g s; do
        [[ "$g" == "$1" && "$s" != Z* ]] && return 0
    done < <(ps -e -o pgid=,stat=)
    return 1
}

tree_watchdog() {
    local watched="$1" target="$2" run_start target_start
    run_start="$(_proc_start "$watched")" || return 0
    # Empty when the target has already been reaped; _proc_is then never
    # matches, and only the target's group is watched.
    target_start="$(_proc_start "$target")"
    while _proc_is "$watched" "$run_start"; do
        if ! _proc_is "$target" "$target_start" && ! _group_alive "$target"; then
            return 0
        fi
        sleep 0.5
    done
    if _proc_is "$target" "$target_start"; then
        tree_kill "$target" -g "$target"
    elif _group_alive "$target"; then
        tree_kill "$BASHPID" -g "$target"
    fi
    return 0
}

tree_snapshot() {
    local table p pp c
    local -A kids=()
    table="$(ps -e -o pid=,ppid=)" || return 1
    while read -r p pp; do
        kids[$pp]+="$p "
    done <<< "$table"
    local -a frontier=("$@") next
    while [[ ${#frontier[@]} -gt 0 ]]; do
        next=()
        for p in "${frontier[@]}"; do
            for c in ${kids[$p]:-}; do
                echo "$c"
                next+=("$c")
            done
        done
        frontier=("${next[@]}")
    done
}

tree_kill() {
    local root="$1" p g
    shift
    local -a groups=() pids=()
    local -A skip=() seen=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -g|-x)
                if [[ ! "${2-}" =~ ^[0-9]+$ ]]; then
                    echo "tree_kill: $1 needs a numeric argument" >&2
                    return 2
                fi
                if [[ "$1" == -g ]]; then groups+=("$2"); else skip[$2]=1; fi
                shift 2 ;;
            *) echo "tree_kill: unknown argument $1" >&2; return 2 ;;
        esac
    done
    for p in $(_proc_self_chain); do skip[$p]=1; done

    for p in $(tree_snapshot "$root"); do
        [[ -n "${skip[$p]:-}" || -n "${seen[$p]:-}" ]] && continue
        seen[$p]=1
        pids+=("$p")
    done
    local lp lg
    while read -r lp lg; do
        [[ -n "${seen[$lp]:-}" && "$lp" == "$lg" ]] && groups+=("$lg")
    done < <(ps -e -o pid=,pgid=)
    [[ ${#pids[@]} -gt 0 ]] && kill -TERM "${pids[@]}" 2>/dev/null
    for g in "${groups[@]}"; do kill -TERM -- "-$g" 2>/dev/null; done

    local end=$(( SECONDS + ${TREE_KILL_GRACE:-10} )) busy
    while (( SECONDS < end )); do
        busy=0
        for p in "${pids[@]}"; do
            _proc_alive "$p" && { busy=1; break; }
        done
        if [[ $busy -eq 0 ]]; then
            for g in "${groups[@]}"; do
                _group_alive "$g" && { busy=1; break; }
            done
        fi
        [[ $busy -eq 0 ]] && break
        sleep 0.2
    done

    local -a alive=()
    for p in "${pids[@]}"; do
        _proc_alive "$p" && alive+=("$p")
    done
    for p in $(tree_snapshot "$root" "${alive[@]}"); do
        [[ -n "${skip[$p]:-}" || -n "${seen[$p]:-}" ]] && continue
        seen[$p]=1
        pids+=("$p")
    done
    [[ ${#pids[@]} -gt 0 ]] && kill -KILL "${pids[@]}" 2>/dev/null
    for g in "${groups[@]}"; do kill -KILL -- "-$g" 2>/dev/null; done
    # Reap the caller's own children; wait refuses any other PID at once.
    for p in "${pids[@]}"; do wait "$p" 2>/dev/null; done
    return 0
}

env_sweep() {
    local id="$1" needle d p var pass killed=0
    if [[ -z "$id" ]]; then
        echo "env_sweep: no run id given" >&2
        return 2
    fi
    if [[ ! -r /proc/self/environ ]]; then
        echo "env_sweep: cannot read /proc, so cannot find run $id's processes" >&2
        return 2
    fi
    needle="FIPS_CI_RUN_ID=$id"
    local -A skip=() got=()
    for p in $(_proc_self_chain); do skip[$p]=1; done
    local -a hits
    for (( pass = 0; pass < ${ENV_SWEEP_PASSES:-10}; pass++ )); do
        hits=()
        for d in /proc/[0-9]*; do
            p="${d#/proc/}"
            [[ -n "${skip[$p]:-}" ]] && continue
            # Unreadable (another user's) or already gone: not ours to kill.
            while IFS= read -r -d '' var; do
                if [[ "$var" == "$needle" ]]; then
                    hits+=("$p")
                    break
                fi
            done 2>/dev/null < "$d/environ"
        done
        [[ ${#hits[@]} -eq 0 ]] && break
        kill -KILL "${hits[@]}" 2>/dev/null
        for p in "${hits[@]}"; do got[$p]=1; done
    done
    killed=${#got[@]}
    echo "env_sweep: killed $killed process(es) of run $id"
    return 0
}

run_bg() {
    local pid rc
    "$@" 0<&0 &
    pid=$!
    while true; do
        wait "$pid"
        rc=$?
        # Above 128 is either the job's own signal death, which wait has
        # reaped, or a trap that interrupted wait and returned, which leaves
        # the job running or unreaped; wait again for its own status.
        if (( rc > 128 )) && kill -0 "$pid" 2>/dev/null; then
            continue
        fi
        return "$rc"
    done
}
