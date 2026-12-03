#!/bin/bash
# Unit tests for retry_build and pull_pinned in image-build.sh: what
# retry_build says about a recovered and a failed build, off and on GitHub
# Actions, that a first-attempt success says nothing, and that pull_pinned
# bounds each attempt of a pull that stalls, pulls only on a miss, and gives a
# pulled image its fixed local tag; and that the RPM install suite pulls a
# stalled image once and stops, rather than once per scenario.
#
# The build is a counting stand-in function, and sleep is a stand-in that only
# records the pause. docker is a stand-in script on PATH: `image inspect`
# answers as each case sets STUB_PRESENT, `pull` records itself and then
# either succeeds or sleeps for a minute (STUB_PULL=stall), the shape of a
# registry that accepts the connection and never answers, and `tag` records
# its arguments. The stall case runs pull_pinned in a bash of its own under
# a 40 s limit, so a pull_pinned that stops bounding its attempts reds here
# rather than hanging the run; the suite case runs test.sh the same way,
# under 120 s. No containers and no network; about fifteen seconds.
#
# Run:
#   ./retry-build-test.sh
# Exits 0 only if every case passes; non-zero if any case fails.

# The stand-ins below are called only through the library, which shellcheck
# cannot follow (SC2317 under 0.9.0, SC2329 under 0.11.0). Each assertion
# hands check the status of the test just before it, as $? (SC2319, SC2181).
# shellcheck disable=SC2317,SC2329,SC2319,SC2181

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB="$SCRIPT_DIR/image-build.sh"
# shellcheck source=SCRIPTDIR/image-build.sh
source "$LIB"
# retry_build's network-budget deadline is the RPM suite's alone; one inherited
# from a caller would change what these cases see.
unset FIPS_CI_DEADLINE

WORK=$(mktemp -d) || exit 2
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/dockerbin"

export STUB_LOG="$WORK/docker.log"
export STUB_PRESENT=0
export STUB_PULL=ok
STUB_DOCKER="$WORK/dockerbin/docker"
cat >"$STUB_DOCKER" <<'STUB'
#!/bin/bash
case "${1:-} ${2:-}" in
    "image inspect")
        echo "inspect" >>"$STUB_LOG"
        [ "$STUB_PRESENT" = 1 ]
        exit
        ;;
esac
case "${1:-}" in
    pull)
        echo "pull ${*: -1}" >>"$STUB_LOG"
        [ "$STUB_PULL" = stall ] && exec sleep 60
        exit 0
        ;;
    tag)
        echo "tag $2 $3" >>"$STUB_LOG"
        exit 0
        ;;
esac
exit 1
STUB
chmod +x "$STUB_DOCKER"

RESULTS=()
FAILURES=0

# Record a single assertion result.
check() {
    local name="$1" ok="$2" detail="${3:-}"
    if [ "$ok" -eq 0 ]; then
        RESULTS+=("PASS  $name")
        echo "PASS  $name${detail:+  ($detail)}"
    else
        RESULTS+=("FAIL  $name")
        echo "FAIL  $name${detail:+  ($detail)}"
        FAILURES=$((FAILURES + 1))
    fi
    return 0
}

OUT=""
RC=0
CALLS=0

expect_rc() {
    local name="$1" want="$2"
    [ "$RC" -eq "$want" ]
    check "$name: exits $want" $? "exit $RC"
}

expect_has() {
    local name="$1" text="$2"
    [[ "$OUT" == *"$text"* ]]
    # A multi-line expectation is shown on one line, so that an expected
    # "::warning::" line cannot start a line of this test's output, where
    # GitHub Actions would read it as a workflow command.
    check "$name: says '${text//$'\n'/|}'" $? "$(tail -n 3 <<<"$OUT" | tr '\n' '|')"
}

BUILDS=0
BUILD_RCS=()
PAUSES=()
# The build stand-in exits with the next status in BUILD_RCS.
fake_build() {
    BUILDS=$((BUILDS + 1))
    return "${BUILD_RCS[$((BUILDS - 1))]:-0}"
}
sleep() {
    PAUSES+=("$1")
    return 0
}

# Run retry_build over fake_build; leave its stderr in OUT and status in RC.
run_retry() {
    BUILDS=0
    PAUSES=()
    BUILD_RCS=("$@")
    RC=0
    OUT=$(retry_build "docker build -t x" fake_build 2>&1; echo "rc=$? builds=$BUILDS")
    RC=$(sed -n 's/.*rc=\([0-9]*\) builds=.*/\1/p' <<<"$OUT" | tail -n 1)
    CALLS=$(sed -n 's/.*builds=\([0-9]*\)$/\1/p' <<<"$OUT" | tail -n 1)
    return 0
}

echo "== Case 1: retry_build says what it always said =="
# Off GitHub Actions, so these lines are the same wherever the suite runs;
# case 2 covers the annotation GitHub Actions adds.
unset GITHUB_ACTIONS
run_retry 1 0
expect_rc "unset, recovered" 0
expect_has "unset, recovered" "image-build: docker build -t x failed on attempt 1 of 3 (exit 1); retrying in 10s
image-build: docker build -t x recovered on attempt 2 of 3
rc=0 builds=2"
run_retry 1 1 1
expect_rc "unset, all failed" 1
expect_has "unset, all failed" "image-build: docker build -t x failed on attempt 1 of 3 (exit 1); retrying in 10s
image-build: docker build -t x failed on attempt 2 of 3 (exit 1); retrying in 20s
image-build: docker build -t x failed on all 3 attempts (last exit 1)
rc=1 builds=3"

echo
echo "== Case 2: on GitHub Actions, a recovery is also raised as a warning =="
GITHUB_ACTIONS=true run_retry 1 0
expect_rc "actions, recovered" 0
expect_has "actions, recovered" "image-build: docker build -t x recovered on attempt 2 of 3
::warning::image-build: docker build -t x recovered on attempt 2 of 3
rc=0 builds=2"

echo
echo "== Case 3: a first-attempt success says nothing =="
GITHUB_ACTIONS=true run_retry 0
expect_rc "silent" 0
[ "$OUT" = "rc=0 builds=1" ]
check "silent: no line but the status" $? "$(tr '\n' '|' <<<"$OUT")"

# --- pull_pinned --------------------------------------------------------

PINNED="registry.example/fips/stall:1@sha256:$(printf 'a%.0s' {1..64})"
FIXED="fips-ci-pinned/stall:1-aaaaaaaaaaaa"

# Run pull_pinned REF in a bash of its own, with the stand-in docker first on
# PATH, sleep stubbed and FIPS_PULL_TIMEOUT at 2 s, under a 40 s limit; leave
# its stderr in OUT, its status in RC, the pulls the stand-in saw in CALLS and
# its time in TOOK.
TOOK=0
run_pull() {
    local start=$SECONDS
    rm -f "$STUB_LOG"
    RC=0
    # shellcheck disable=SC2016  # expanded by the inner bash, from its arguments
    OUT=$(PATH="$WORK/dockerbin:$PATH" FIPS_PULL_TIMEOUT=2 timeout -k 5 40 \
        bash -c 'source "$1"; sleep() { return 0; }; pull_pinned "$2"' _ "$LIB" "$1" 2>&1) || RC=$?
    TOOK=$((SECONDS - start))
    CALLS=$(grep -c '^pull ' "$STUB_LOG" 2>/dev/null)
    return 0
}

echo
echo "== Case 4: a pull that stalls is ended at each attempt's bound =="
name="stall"
STUB_PRESENT=0 STUB_PULL=stall run_pull "$PINNED"
[ "$CALLS" -eq 3 ]
check "$name: the pull started 3 times" $? "${CALLS}"
[ "$RC" -ne 0 ]
check "$name: pull_pinned fails" $? "exit $RC"
expect_has "$name" "image-build: docker pull $PINNED failed on all 3 attempts"
[ "$TOOK" -le 15 ]
check "$name: ended within 15 s, not when the pulls would have" $? "${TOOK}s"
grep -q '^tag ' "$STUB_LOG" 2>/dev/null
[ $? -ne 0 ]
check "$name: nothing was tagged" $?

echo
echo "== Case 5: a missing image is pulled once and given its fixed tag =="
name="miss"
STUB_PRESENT=0 STUB_PULL=ok run_pull "$PINNED"
expect_rc "$name" 0
[ "$CALLS" -eq 1 ]
check "$name: pulled once" $? "${CALLS}"
grep -qxF "tag $PINNED $FIXED" "$STUB_LOG"
check "$name: tagged $FIXED" $? "$(grep '^tag ' "$STUB_LOG" | tr '\n' '|')"
[ -z "$OUT" ]
check "$name: says nothing" $? "$(tr '\n' '|' <<<"$OUT")"

echo
echo "== Case 6: a present image is not pulled, and is still tagged =="
name="hit"
STUB_PRESENT=1 STUB_PULL=stall run_pull "$PINNED"
expect_rc "$name" 0
[ "$CALLS" -eq 0 ]
check "$name: not pulled" $? "${CALLS}"
grep -qxF "tag $PINNED $FIXED" "$STUB_LOG"
check "$name: tagged $FIXED" $?

echo
echo "== Case 7: a reference with no digest, or no tag, gets the right fixed tag or none =="
name="local candidate"
STUB_PRESENT=1 run_pull "fips-rpm-candidate/el9:el9-0123456789ab"
expect_rc "$name" 0
grep -q '^tag ' "$STUB_LOG"
[ $? -ne 0 ]
check "$name: not tagged" $? "$(grep '^tag ' "$STUB_LOG" | tr '\n' '|')"
name="digest only, registry port"
ref="registry.example:5000/fips/tools@sha256:$(printf 'b%.0s' {1..64})"
STUB_PRESENT=1 run_pull "$ref"
expect_rc "$name" 0
grep -qxF "tag $ref fips-ci-pinned/tools:bbbbbbbbbbbb" "$STUB_LOG"
check "$name: tagged fips-ci-pinned/tools:bbbbbbbbbbbb" $? "$(grep '^tag ' "$STUB_LOG" | tr '\n' '|')"

# --- The RPM install suite's fetches -------------------------------------

# testing/rpm-install/test.sh fetches every image its scenarios run on before
# the first scenario, once each, and stops at the first that fails. Fetched
# per scenario instead, one stalled image would be pulled again by every
# scenario that uses it, each time up to pull_pinned's whole bound, past the
# outer timeout that is sized for one. The suite runs from a copy of the files
# it reads, with well-formed pins of its own in the copied env files, so the
# case needs no real pin and writes nothing in this tree; --rpm takes a stand-in
# package, so nothing is built and the fetches are the suite's first docker use.
SUITE="$WORK/suite"
mkdir -p "$SUITE/testing/rpm-install" "$SUITE/packaging/rpm"
cp -r "$SCRIPT_DIR" "$SUITE/testing/lib"
cp -r "$SCRIPT_DIR/../rpm-install/images" "$SCRIPT_DIR/../rpm-install/test.sh" "$SUITE/testing/rpm-install/"
cp "$SCRIPT_DIR/../base-images.env" "$SUITE/testing/"
cp "$SCRIPT_DIR/../../packaging/build-floor.env" "$SUITE/packaging/"
cp "$SCRIPT_DIR/../../packaging/rpm/Dockerfile.tools" "$SUITE/packaging/rpm/"
for pin in RPM_EL9_IMAGE:el9 RPM_EL9_BARE_IMAGE:el9-bare RPM_FEDORA44_IMAGE:fedora44 \
    FIPS_RPM_TOOLS_IMAGE:tools; do
    sed -i "s|^${pin%%:*}=.*|${pin%%:*}=\"ghcr.io/jmcorgan/fips-rpm-images:${pin#*:}-0123456789ab-20260101-1@sha256:$(printf 'c%.0s' {1..64})\"|" \
        "$SUITE/testing/base-images.env" "$SUITE/packaging/build-floor.env"
done
: >"$WORK/stand-in.rpm"

echo
echo "== Case 8: the RPM install suite pulls a stalled image once, then stops =="
name="suite stall"
rm -f "$STUB_LOG"
start=$SECONDS
RC=0
# shellcheck disable=SC2016  # expanded by the inner bash, from its arguments
OUT=$(env -u FIPS_RPM_CANDIDATE -u FIPS_RPM_IMAGE_EL9 -u FIPS_RPM_IMAGE_EL9_BARE \
    -u FIPS_RPM_IMAGE_FEDORA44 -u FIPS_RPM_IMAGE_TOOLS \
    PATH="$WORK/dockerbin:$PATH" FIPS_PULL_TIMEOUT=2 STUB_PRESENT=0 STUB_PULL=stall \
    timeout -k 5 120 bash -c 'sleep() { return 0; }; export -f sleep; bash "$1" --rpm "$2"' \
    _ "$SUITE/testing/rpm-install/test.sh" "$WORK/stand-in.rpm" 2>&1) || RC=$?
TOOK=$((SECONDS - start))
CALLS=$(grep -c '^pull ' "$STUB_LOG" 2>/dev/null)
[ "$CALLS" -eq 3 ]
check "$name: one image's pull started 3 times, and no other was pulled" $? \
    "$(grep '^pull ' "$STUB_LOG" | sed 's/@sha256:.*//' | sort | uniq -c | tr -s ' ' | tr '\n' '|')"
[ "$RC" -ne 0 ] && [ "$RC" -ne 124 ]
check "$name: the suite fails on its own, not at the limit" $? "exit $RC"
expect_has "$name" "failed on all 3 attempts"
[ "$TOOK" -le 15 ]
check "$name: ended within 15 s" $? "${TOOK}s"

# --- Summary ----------------------------------------------------------
echo
echo "=============================================="
for r in "${RESULTS[@]}"; do
    echo "  $r"
done
echo "=============================================="
if [ "$FAILURES" -ne 0 ]; then
    echo "RESULT: $FAILURES assertion(s) FAILED"
    exit 1
fi
echo "RESULT: all assertions passed"
exit 0
