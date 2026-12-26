#!/bin/bash
# Mixed-version scenarios: the version under test beside the last two releases.
#
# A plain mesh of several versions misses the faults that need something to go
# wrong at the wrong moment: an answer that comes late, or an address that
# works in one direction only. Each scenario here makes one such moment
# between two real daemons, for every pairing of the version under test with
# itself and with each of the last two releases, and of each release with
# itself as the control that says whether a failure is new. Two of the
# scenarios are the plain mesh of all three (interop-test.sh), in both orders.
# README.md has what each is for; scenarios.py has their numbers.
#
# Usage:
#   compat.sh [options] [scenario...]        default: every scenario
#
#   --tip-binaries <dir>  the version under test, already built from HEAD
#                         (fips, fipsctl, fipstop, fips-gateway). Without it
#                         HEAD is built, as committed.
#   --runs <n>            runs a cell and setting (default 3)
#   --jobs <n>            pairs run at once (default 24)
#   --cell <dialler>:<answerer>
#                         run only this pairing, in the scenarios of pairs; may
#                         be repeated. Each end is `tip`, a listed release's
#                         version, or any commit, which is how a scenario is
#                         shown to fail on a build with the defect.
#
# Each pair runs in one container with no network but its own loopback, as the
# calling user and without added privileges, so pairs clash with nothing. The
# meshes run beside them on Docker networks of their own.
#
# Output: each scenario's cells and runs, with a timeline of every run that
# did not pass, then one line a scenario, "compat: <scenario> PASS|FAIL", also
# in <run-base>/compat/verdicts. Everything a run left is under
# <run-base>/compat/ until the next one of the same name. What a red run's
# failing pairs and meshes left is also copied to a new directory under
# $FIPS_INTEROP_EVIDENCE_DIR (default /tmp), named in the output.
#
# Environment (names.sh, binaries.sh):
#   FIPS_INTEROP_RUNS_DIR  root for everything written here
#   FIPS_INTEROP_NAME      run name: the prefix of its containers and projects
#                          (default here fips-compat, so that a run by hand
#                          leaves alone the images and refs.env of the
#                          harness's own default, fips-interop)
#   FIPS_INTEROP_IMAGE     repository of its images, :a :b :c and :pairs, which
#                          the run replaces (default: the run name)
#   FIPS_INTEROP_SUBNET    the first /24 a mesh tries (default here 10.44.0);
#                          one that is taken moves on to the next
#   FIPS_CI_ARTIFACT_DIR   where the releases' binaries are kept between runs
#
# Exit: 0 every scenario passed; 1 one did not; 2 the run could not be set up,
# and then no verdict line is printed.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -n "${FIPS_INTEROP_RUNS_DIR:-}" ]]; then
    RUNS_BASE="$FIPS_INTEROP_RUNS_DIR"
    mkdir -p "$RUNS_BASE" || exit 2
else
    RUNS_BASE="$SCRIPT_DIR"
    if [[ -z "${_FIPS_INTEROP_WARNED:-}" ]]; then
        echo >&2 "WARNING: FIPS_INTEROP_RUNS_DIR not set; harness output will be written under the source tree at $RUNS_BASE. Set FIPS_INTEROP_RUNS_DIR to a path outside the source tree to avoid this."
        export _FIPS_INTEROP_WARNED=1
    fi
fi
export FIPS_INTEROP_NAME="${FIPS_INTEROP_NAME:-fips-compat}"
export FIPS_INTEROP_SUBNET="${FIPS_INTEROP_SUBNET:-10.44.0}"
# shellcheck source=SCRIPTDIR/names.sh
source "$SCRIPT_DIR/names.sh"
interop_names
# CI_LABELS and CI_BUILD_PROXY; lanes_wait_any and tree_kill.
# shellcheck source=SCRIPTDIR/../lib/image-build.sh
source "$SCRIPT_DIR/../lib/image-build.sh"
# shellcheck source=SCRIPTDIR/../lib/proc-tree.sh
source "$SCRIPT_DIR/../lib/proc-tree.sh"
# shellcheck source=SCRIPTDIR/../lib/lanes.sh
source "$SCRIPT_DIR/../lib/lanes.sh"

OUT="$RUN_BASE/compat"
# Names this run's pair containers to its own teardown.
NAME_LABEL="fips.interop.name=$INTEROP_NAME"
# A pair ends itself well before this; past it the pair has hung.
PAIR_LIMIT=330
MESH_REKEY_SECS=60
SUBNET_CANDIDATES=64

# ── Args ─────────────────────────────────────────────────────────────

die() {
    echo "compat: $*" >&2
    exit 2
}

TIP_BINARIES=""
RUNS=3
JOBS=24
CELLS=()
SCENARIOS=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --tip-binaries|--runs|--jobs|--cell)
            [ "$#" -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --tip-binaries) TIP_BINARIES="$2" ;;
                --runs) RUNS="$2" ;;
                --jobs) JOBS="$2" ;;
                --cell) CELLS+=(--cell "$2") ;;
            esac
            shift 2
            ;;
        -*) die "unknown option $1" ;;
        *) SCENARIOS+=("$1"); shift ;;
    esac
done
[[ "$RUNS" =~ ^[1-9][0-9]*$ ]] || die "--runs takes a number above 0"
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || die "--jobs takes a number above 0"

ALL="$(python3 -B "$SCRIPT_DIR/scenarios.py" --names)" || die "cannot read the scenarios"
if [ "${#SCENARIOS[@]}" -eq 0 ]; then
    mapfile -t SCENARIOS <<<"$ALL"
fi
PAIR_SCENARIOS=()
MESHES=()
for name in "${SCENARIOS[@]}"; do
    grep -qxF -- "$name" <<<"$ALL" || die "no such scenario: $name"
    case "$name" in
        compat-mesh*) MESHES+=("$name") ;;
        *) PAIR_SCENARIOS+=("$name") ;;
    esac
done

# ── Teardown ─────────────────────────────────────────────────────────

# mesh_project <scenario>: the run name of a mesh, from which interop-test.sh
# takes its containers, compose project and directory.
mesh_project() { echo "$INTEROP_NAME-${1#compat-}"; }

# mesh_down <scenario>: remove a mesh's containers and network.
mesh_down() {
    local compose
    compose="$RUNS_BASE/runs/$(mesh_project "$1")/generated-configs/docker-compose.generated.yml"
    [ -f "$compose" ] || return 0
    docker compose -f "$compose" down --volumes --remove-orphans >/dev/null 2>&1
}

# finish: stop whatever is still running, on every way out.
# shellcheck disable=SC2317,SC2329  # the EXIT trap runs it
finish() {
    local left
    trap - EXIT INT TERM
    tree_kill $$
    left="$(docker ps -aq --filter "label=$NAME_LABEL")"
    # shellcheck disable=SC2086  # one word per container
    [ -z "$left" ] || docker rm -f $left >/dev/null 2>&1
    for name in ${MESHES[@]+"${MESHES[@]}"}; do mesh_down "$name"; done
}

# ── Binaries and images ──────────────────────────────────────────────

# release_of <version>: the commit releases.env pins the version to.
release_of() {
    python3 -B "$SCRIPT_DIR/releases.py" --list | sed -n "s/^${1//./\\.} //p"
}

# binaries_for <name>: print the directory holding the binaries of `tip`, a
# release's version, or a commit.
binaries_for() {
    local commit
    if [ "$1" = tip ] && [ -n "$TIP_BINARIES" ]; then
        bash "$SCRIPT_DIR/binaries.sh" take "$TIP_BINARIES" "$OUT/tip" && echo "$OUT/tip"
        return
    fi
    if [ "$1" = tip ]; then
        commit=HEAD
    else
        commit="$(release_of "$1")"
    fi
    bash "$SCRIPT_DIR/binaries.sh" build "${commit:-$1}"
}

# prepare: the job list, the binaries each job names, and the images.
prepare() {
    local newest previous version dir tip versions=()
    python3 -B "$SCRIPT_DIR/releases.py" --resolve || return 1
    # Only this script writes here, and a record of the last run must not be
    # judged as this one's.
    rm -rf -- "${OUT:?}"
    mkdir -p "$OUT/pairs" "$OUT/binaries" "$OUT/harness" || return 1
    : > "$OUT/jobs"
    if [ "${#PAIR_SCENARIOS[@]}" -gt 0 ]; then
        python3 -B "$SCRIPT_DIR/scenarios.py" --jobs --runs "$RUNS" ${CELLS[@]+"${CELLS[@]}"} \
            "${PAIR_SCENARIOS[@]}" > "$OUT/jobs" || return 1
        mapfile -t versions < <(python3 -c '
import json, sys
jobs = [json.loads(line.split("\t")[1]) for line in open(sys.argv[1], encoding="utf-8")]
print("\n".join(sorted({job[end] for job in jobs for end in ("dialler", "answerer")})))' "$OUT/jobs")
    fi
    for version in ${versions[@]+"${versions[@]}"}; do
        [[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "compat: '$version' cannot name a build" >&2; return 1; }
        dir="$(binaries_for "$version")" || return 1
        mkdir "$OUT/binaries/$version" || return 1
        cp "$dir/fips" "$dir/fipsctl" "$dir/manifest" "$OUT/binaries/$version/" || return 1
    done

    # The meshes' three images. The pairs' image is built on the first, which
    # has the libraries the daemons need, and Python.
    newest="$(sed -n 's/^NEWEST_RELEASE="\([^ ]*\) .*/\1/p' "$SCRIPT_DIR/releases.env")"
    previous="$(sed -n 's/^PREVIOUS_RELEASE="\([^ ]*\) .*/\1/p' "$SCRIPT_DIR/releases.env")"
    tip="$(binaries_for tip)" || return 1
    previous="$(binaries_for "$previous")" || return 1
    newest="$(binaries_for "$newest")" || return 1
    bash "$SCRIPT_DIR/build-images.sh" --binaries "$tip" "$previous" "$newest" > "$OUT/images.log" 2>&1 \
        || { cat "$OUT/images.log" >&2; return 1; }
    [ "${#PAIR_SCENARIOS[@]}" -gt 0 ] || return 0
    cp "$SCRIPT_DIR/pair.py" "$SCRIPT_DIR/../lib/derive_keys.py" "$OUT/harness/" || return 1
    printf '%s\n' "FROM $INTEROP_IMAGE:a" 'COPY harness /harness' 'COPY binaries /binaries' \
        'ENTRYPOINT ["python3", "-B", "/harness/pair.py", "/out"]' > "$OUT/Dockerfile"
    docker build "${CI_LABELS[@]}" "${CI_BUILD_PROXY[@]}" -t "$INTEROP_IMAGE:pairs" "$OUT" \
        > "$OUT/pairs-image.log" 2>&1 || { cat "$OUT/pairs-image.log" >&2; return 1; }
}

# ── The runs ─────────────────────────────────────────────────────────

# run_pair <id> <json>: one pair in its container. Its status is not a
# verdict: the judge reads the record, and a pair that left none is seen.
run_pair() {
    local dir="$OUT/pairs/$1" ctr="$INTEROP_NAME-$1" rc=0
    mkdir -p "$dir"
    timeout -k 10 "$PAIR_LIMIT" docker run --rm --init --network none --name "$ctr" \
        "${CI_LABELS[@]}" --label "$NAME_LABEL" --user "$(id -u):$(id -g)" \
        -v "$dir:/out" "$INTEROP_IMAGE:pairs" "$2" > "$dir/container.log" 2>&1 < /dev/null || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "the container ended with status $rc" >> "$dir/container.log"
        docker rm -f "$ctr" >/dev/null 2>&1
    fi
    return 0
}

run_pairs() {
    local id params
    local -a running=()
    while IFS=$'\t' read -r id params; do
        while [ "${#running[@]}" -ge "$JOBS" ]; do lanes_wait_any running; done
        run_pair "$id" "$params" &
        running+=("$!")
    done < "$OUT/jobs"
    while [ "${#running[@]}" -gt 0 ]; do lanes_wait_any running; done
    return 0
}

# run_mesh <scenario> <offset>: run one mesh on the first free subnet from the
# <offset>th candidate on, and leave its output, its nodes' logs and its exit
# status in OUT. Status 4 is interop-test.sh's for a taken subnet; anything
# else is the mesh's own result, and is not run again.
run_mesh() {
    local name="$1" i octet="${INTEROP_SUBNET##*.}" rc=4 n
    local base="${INTEROP_SUBNET%.*}" project spec
    project="$(mesh_project "$name")"
    spec="$(python3 -B -c 'import sys; sys.path.insert(0, sys.argv[1])
import scenarios; print(*scenarios.MESHES[sys.argv[2]])' "$SCRIPT_DIR" "$name")" || return 0
    mkdir -p "$OUT/$name"
    for ((i = $2; i < SUBNET_CANDIDATES && octet + i < 256; i++)); do
        # shellcheck disable=SC2086  # the spec is one word a node
        FIPS_INTEROP_NAME="$project" FIPS_INTEROP_IMAGE="$INTEROP_IMAGE" \
            FIPS_INTEROP_SUBNET="$base.$((octet + i))" FIPS_INTEROP_KEEP_UP=1 \
            REKEY_AFTER_SECS="$MESH_REKEY_SECS" \
            bash "$SCRIPT_DIR/interop-test.sh" --pair-rekeys $spec > "$OUT/$name/driver.log" 2>&1 < /dev/null
        rc=$?
        [ "$rc" -eq 4 ] || break
    done
    for n in $(docker ps -aq --filter "label=com.docker.compose.project=$project"); do
        docker logs "$n" > "$OUT/$name/$(docker inspect --format '{{.Config.Hostname}}' "$n").log" 2>&1
    done
    mesh_down "$name"
    echo "$rc" > "$OUT/$name/status"
}

# ── Verdicts ─────────────────────────────────────────────────────────

EVIDENCE=""
# keep_evidence <dir>: copy what a red pair or mesh left out of the run's
# directory, which a CI run removes.
keep_evidence() {
    if [ -z "$EVIDENCE" ]; then
        mkdir -p "${FIPS_INTEROP_EVIDENCE_DIR:-/tmp}" || return 1
        EVIDENCE="$(mktemp -d "${FIPS_INTEROP_EVIDENCE_DIR:-/tmp}/ci-compat-evidence${FIPS_CI_NAME_SUFFIX:-}.XXXXXX")" || return 1 # mount-tmpdir: copies for a reader, never a bind mount
    fi
    # The keys are throwaway, but nothing needs them.
    cp -r "$1" "$EVIDENCE/" && rm -f "$EVIDENCE/$(basename "$1")"/?/fips.key
}

# verdict <scenario>: print its results and return 0 only when it passed.
verdict() {
    local name="$1" id status rc=0
    echo ""
    echo "=== $name ==="
    case " ${MESHES[*]-} " in
        *" $name "*)
            status="$(cat "$OUT/$name/status" 2>/dev/null)" || status="none"
            if [ "$status" = 0 ]; then
                grep -E '^ *(PASS|FAIL|NOTE)|session cutovers' "$OUT/$name/driver.log"
                return 0
            fi
            cat "$OUT/$name/driver.log" 2>/dev/null
            echo "$name: the mesh run ended with status $status"
            [ ! -d "$OUT/$name" ] || keep_evidence "$OUT/$name"
            return 1
            ;;
    esac
    python3 -B "$SCRIPT_DIR/judge.py" "$name" "$OUT" || rc=$?
    [ "$rc" -ne 0 ] || return 0
    if [ -f "$OUT/$name.red" ]; then
        while read -r id; do
            if [ -s "$OUT/pairs/$id/container.log" ]; then
                echo "$id, its container said:"
                sed 's/^/    /' "$OUT/pairs/$id/container.log"
            fi
            [ ! -d "$OUT/pairs/$id" ] || keep_evidence "$OUT/pairs/$id"
        done < "$OUT/$name.red"
    fi
    return 1
}

# ── The run ──────────────────────────────────────────────────────────

docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable"
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

prepare || die "could not prepare the run"
echo "compat: $(wc -l < "$OUT/jobs") pairs, $JOBS at once, and ${#MESHES[@]} meshes; in $OUT"
for manifest in "$OUT"/binaries/*/manifest; do
    [ -f "$manifest" ] || continue
    echo "compat: $(basename "$(dirname "$manifest")") is $(sed -n 's/^version=//p' "$manifest") at $(sed -n 's/^commit=//p' "$manifest")"
done
began=$SECONDS
waiting=()
run_pairs &
waiting+=("$!")
for i in "${!MESHES[@]}"; do
    run_mesh "${MESHES[$i]}" "$i" &
    waiting+=("$!")
done
wait "${waiting[@]}"
echo "compat: ran for $((SECONDS - began)) s"

red=0
: > "$OUT/verdicts"
for name in "${SCENARIOS[@]}"; do
    if verdict "$name"; then
        echo "compat: $name PASS" >> "$OUT/verdicts"
    else
        echo "compat: $name FAIL" >> "$OUT/verdicts"
        red=1
    fi
done
echo ""
[ -z "$EVIDENCE" ] || echo "compat: what the red runs left is in $EVIDENCE"
cat "$OUT/verdicts"
exit "$red"
