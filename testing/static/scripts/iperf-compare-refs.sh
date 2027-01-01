#!/bin/bash
# Build two git refs into separate FIPS test images and run the same static
# iperf3 topology against each one. This keeps performance PR evidence
# repeatable: compare origin/master with a candidate branch using identical
# configs, topology, duration, and parallelism.
#
# Usage:
#   ./testing/static/scripts/iperf-compare-refs.sh <base-ref> <candidate-ref> [mesh|chain]
#
# Environment:
#   DURATION=10        iperf3 duration passed through to iperf-test.sh
#   PARALLEL=8         iperf3 parallel streams passed through to iperf-test.sh
#   SETTLE_SECONDS=3   topology startup delay passed through to iperf-test.sh
#   IPERF_TIMEOUT      per-path timeout, defaults to DURATION + 30
#   RUNS=1             total measurement runs per ref
#   TRANSPORT=udp      what the links between the nodes run over, udp or tcp.
#                      Each run checks that its links do, on every node
#   FIXED_IMAGE        an image built earlier, by tag or ID, measured beside
#                      the two refs in every run. It runs twice, as the arms
#                      fixed-1 and fixed-2: the difference between those two
#                      is the session's noise. Keep it under a repository
#                      name of its own, which no build or CI cleanup touches
#
# The order of the arms moves on by one with each run, so with RUNS a
# multiple of the number of arms each arm runs equally often in each place.
#
# Exit 0: every run read every path. Exit 1: a run failed, lost a path or had
# a link over another transport; the tables are printed all the same, and the
# failures are listed after them.
# Exit 2: wrong arguments, or no such fixed image.
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Usage: $0 <base-ref> <candidate-ref> [mesh|chain]" >&2
    exit 2
fi

BASE_REF="$1"
CANDIDATE_REF="$2"
PROFILE="${3:-mesh}"
RUNS="${RUNS:-1}"
FIXED_IMAGE="${FIXED_IMAGE:-}"
TRANSPORT="${TRANSPORT:-udp}"

# The paths iperf-test.sh measures, in both of its topologies.
PATHS=("A→B" "A→C" "A→D" "A→E" "E→A")

# The nodes of both topologies.
NODES=(a b c d e)

if [[ "$PROFILE" != mesh && "$PROFILE" != chain ]]; then
    echo "The topology must be mesh or chain" >&2
    exit 2
fi
if [[ "$TRANSPORT" != udp && "$TRANSPORT" != tcp ]]; then
    echo "TRANSPORT must be udp or tcp" >&2
    exit 2
fi
if ! [[ "$RUNS" =~ ^[1-9][0-9]*$ ]]; then
    echo "RUNS must be a positive integer" >&2
    exit 2
fi
# By ID from here on, so that no build below can move the tag to another image.
if [ -n "$FIXED_IMAGE" ] \
    && ! FIXED_ID="$(docker image inspect --format '{{.Id}}' "$FIXED_IMAGE")"; then
    echo "FIXED_IMAGE=$FIXED_IMAGE cannot be read" >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
COMPOSE_FILE="$PROJECT_ROOT/testing/static/docker-compose.yml"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fips-iperf-compare.XXXXXX")"
WORKTREES=()
FAILURES=()

cleanup() {
    docker compose -f "$COMPOSE_FILE" --profile "$PROFILE" down >/dev/null 2>&1 || true
    for wt in "${WORKTREES[@]}"; do
        git -C "$PROJECT_ROOT" worktree remove --force "$wt" >/dev/null 2>&1 || true
    done
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

slug_ref() {
    echo "$1" \
        | tr '[:upper:]' '[:lower:]' \
        | sed 's/[^a-z0-9_.-]/-/g; s/^-*//; s/-*$//' \
        | cut -c1-48
}

image_tag() {
    local label="$1"
    local ref="$2"
    local slug
    slug="$(slug_ref "$ref")"
    [ -n "$slug" ] || slug="ref"
    printf 'fips-test:compare-%s-%s\n' "$label" "$slug"
}

build_ref_image() {
    local label="$1"
    local ref="$2"
    local tag="$3"

    local wt="$TMP_DIR/$label"
    local target_dir="$PROJECT_ROOT/target/iperf-compare-$label-$(slug_ref "$ref")"

    echo ""
    echo "=== Building $label: $ref -> $tag ==="
    git -C "$PROJECT_ROOT" worktree add --detach "$wt" "$ref"
    WORKTREES+=("$wt")

    mkdir -p "$target_dir"
    ln -s "$target_dir" "$wt/target"
    (
        cd "$wt"
        CARGO_TARGET_DIR="$wt/target" ./testing/scripts/build.sh
    )
    docker tag fips-test:latest "$tag"
}

run_profile() {
    local label="$1"
    local image="$2"
    local run="$3"
    local log="$TMP_DIR/$label-run-$run.log"
    local duration="${DURATION:-10}"
    local parallel="${PARALLEL:-8}"
    local settle_seconds="${SETTLE_SECONDS:-3}"
    local iperf_timeout="${IPERF_TIMEOUT:-$((duration + 30))}"

    echo ""
    echo "=== Running $label run $run/$RUNS with $image ==="
    FIPS_TEST_IMAGE="$image" docker compose -f "$COMPOSE_FILE" --profile "$PROFILE" up -d --force-recreate
    if DURATION="$duration" PARALLEL="$parallel" \
        SETTLE_SECONDS="$settle_seconds" IPERF_TIMEOUT="$iperf_timeout" \
        "$SCRIPT_DIR/iperf-test.sh" "$PROFILE" | tee "$log"; then
        :
    else
        local status="$?"
        echo "=== $label exited with status $status ===" | tee -a "$log"
        FAILURES+=("$label run $run: iperf-test.sh exited with status $status")
    fi
    # Before the containers go, and after the traffic went over the links.
    check_links "$label" "$run"
    docker compose -f "$COMPOSE_FILE" --profile "$PROFILE" down
    check_paths "$label" "$run"
}

# Record a failure for each node that has a link over another transport than
# TRANSPORT, or no link at all: the figures would then be of something else.
check_links() {
    local label="$1"
    local run="$2"
    local node links
    for node in "${NODES[@]}"; do
        links="$(docker exec "fips-node-$node${FIPS_CI_NAME_SUFFIX:-}" fipsctl show peers \
            | python3 -c '
import json, sys
kinds = [str(p.get("transport_type")) for p in json.load(sys.stdin)["peers"]]
print(" ".join(f"{kinds.count(k)} {k}" for k in sorted(set(kinds))))')" || links=""
        echo "$label run $run: node $node has these links: ${links:-none}"
        if ! [[ "$links" =~ ^[1-9][0-9]*\ $TRANSPORT$ ]]; then
            FAILURES+=("$label run $run: node $node should have only $TRANSPORT links and has: ${links:-none}")
        fi
    done
}

# Record a failure for each path the run has no bandwidth for. A median over
# the runs that did read a path says nothing of the one that did not.
check_paths() {
    local label="$1"
    local run="$2"
    local found path
    found="$(print_summary "$label" "$run" | cut -f3)"
    for path in "${PATHS[@]}"; do
        if ! grep -qxF -- "$path" <<<"$found"; then
            echo "=== $label run $run: no bandwidth for $path ==="
            FAILURES+=("$label run $run: no bandwidth for $path")
        fi
    done
}

# A line for each path the run read a bandwidth for. Zero is not one: a path
# that carried nothing was not measured, and would lower every mean it is in.
print_summary() {
    local label="$1"
    local run="$2"
    local log="$TMP_DIR/$label-run-$run.log"

    [ -f "$log" ] || return 0

    awk -v label="$label" -v run="$run" '
        /^=== .* ===$/ && $0 !~ /FIPS iperf3 Bandwidth Test/ && $0 !~ /Results:/ {
            test=$0
            sub(/^=== /, "", test)
            sub(/ ===$/, "", test)
        }
        /^Bandwidth: [0-9.]+ [KMGT]?bits\/sec$/ && $2 + 0 > 0 {
            print label "\t" run "\t" test "\t" $2 " " $3
        }
    ' "$log"
}

# Per arm and path: the readings' average, least, most and median, and the
# median's difference from that of the base ref and of the fixed image, whose
# two arms are pooled for it. The "mean of paths" rows are over each run's mean
# of its paths, for the runs that read them all, and compare the averages.
# With a fixed image, a second table compares its two arms: the noise.
print_aggregate() {
    local summary="$1"

    awk -F '\t' -v paths="${#PATHS[@]}" '
        function to_mbps(value, unit) {
            if (unit ~ /^Tbits/) return value * 1000000
            if (unit ~ /^Gbits/) return value * 1000
            if (unit ~ /^Mbits/) return value
            if (unit ~ /^Kbits/) return value / 1000
            return value / 1000000
        }

        function add(arm, test, mbps,    key) {
            key = arm SUBSEP test
            reading[key, ++count[key]] = mbps
            sum[key] += mbps
        }

        # Record one reading, for the fixed arms also in their pool.
        function record(arm, test, mbps) {
            if (!((arm, test) in count)) {
                order[++rows] = arm SUBSEP test
                if (!(test in listed)) {
                    listed[test] = 1
                    tests[++test_count] = test
                }
            }
            add(arm, test, mbps)
            if (arm ~ /^fixed-/) add("fixed", test, mbps)
        }

        # Sort the readings under key, least first.
        function sort(key,    i, j, held) {
            for (i = 2; i <= count[key]; i++) {
                held = reading[key, i]
                for (j = i - 1; j >= 1 && reading[key, j] > held; j--)
                    reading[key, j + 1] = reading[key, j]
                reading[key, j + 1] = held
            }
        }

        function median(key,    n) {
            sort(key)
            n = count[key]
            if (n % 2) return reading[key, (n + 1) / 2]
            return (reading[key, n / 2] + reading[key, n / 2 + 1]) / 2
        }

        # The figure an arm is compared by for a test.
        function figure(arm, test,    key) {
            key = arm SUBSEP test
            return test == MEAN ? sum[key] / count[key] : median(key)
        }

        # How far arm is from reference, in percent of reference.
        function percent(arm, reference, test,    base) {
            if (!((arm, test) in count) || !((reference, test) in count)) return "-"
            base = figure(reference, test)
            if (base == 0) return "-"
            return sprintf("%+.1f", (figure(arm, test) - base) * 100 / base)
        }

        BEGIN { MEAN = "mean of paths" }
        NR == 1 { next }

        {
            split($4, parts, " ")
            mbps = to_mbps(parts[1] + 0, parts[2])
            record($1, $3, mbps)
            run = $1 SUBSEP $2
            if (!(run in read)) runs[++run_count] = run
            read[run]++
            total[run] += mbps
        }

        END {
            for (i = 1; i <= run_count; i++) {
                split(runs[i], parts, SUBSEP)
                if (read[runs[i]] == paths) record(parts[1], MEAN, total[runs[i]] / paths)
            }
            print "ref\ttest\truns\tavg_mbps\tmin_mbps\tmax_mbps\tmedian_mbps\tvs_base_pct\tvs_fixed_pct"
            for (i = 1; i <= rows; i++) {
                key = order[i]
                split(key, parts, SUBSEP)
                middle = median(key)
                printf "%s\t%s\t%d\t%.0f\t%.0f\t%.0f\t%.0f\t%s\t%s\n",
                    parts[1], parts[2], count[key], sum[key] / count[key],
                    reading[key, 1], reading[key, count[key]], middle,
                    parts[1] == "base" ? "-" : percent(parts[1], "base", parts[2]),
                    parts[1] ~ /^fixed-/ ? "-" : percent(parts[1], "fixed", parts[2])
            }
            if (!(("fixed", tests[1]) in count)) exit
            print "\n=== Noise: fixed-2 against fixed-1 ==="
            print "test\tdiff_pct"
            for (i = 1; i <= test_count; i++)
                printf "%s\t%s\n", tests[i], percent("fixed-2", "fixed-1", tests[i])
        }
    ' "$summary"
}

DEFAULT_TRANSPORT="$TRANSPORT" "$SCRIPT_DIR/generate-configs.sh" "$PROFILE"

BASE_IMAGE="$(image_tag base "$BASE_REF")"
CANDIDATE_IMAGE="$(image_tag candidate "$CANDIDATE_REF")"

build_ref_image base "$BASE_REF" "$BASE_IMAGE"
build_ref_image candidate "$CANDIDATE_REF" "$CANDIDATE_IMAGE"

ARMS=(base candidate)
IMAGES=("$BASE_IMAGE" "$CANDIDATE_IMAGE")
if [ -n "$FIXED_IMAGE" ]; then
    ARMS+=(fixed-1 fixed-2)
    IMAGES+=("$FIXED_ID" "$FIXED_ID")
    echo ""
    echo "=== Fixed image: $FIXED_IMAGE is $FIXED_ID ==="
fi

for run in $(seq 1 "$RUNS"); do
    for place in "${!ARMS[@]}"; do
        arm=$(((run - 1 + place) % ${#ARMS[@]}))
        run_profile "${ARMS[arm]}" "${IMAGES[arm]}" "$run"
    done
done

echo ""
echo "=== Summary: links over $TRANSPORT ==="
SUMMARY_FILE="$TMP_DIR/summary.tsv"
{
    printf 'ref\trun\ttest\tbandwidth\n'
    for run in $(seq 1 "$RUNS"); do
        for label in "${ARMS[@]}"; do
            print_summary "$label" "$run"
        done
    done
} | tee "$SUMMARY_FILE"

echo ""
echo "=== Aggregate ==="
print_aggregate "$SUMMARY_FILE"

if [ "${#FAILURES[@]}" -gt 0 ]; then
    echo ""
    echo "=== Failures: the figures above are incomplete ==="
    printf '%s\n' "${FAILURES[@]}"
    exit 1
fi
