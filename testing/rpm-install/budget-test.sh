#!/bin/bash
# Unit tests for the RPM install suite's network budget: the --deadline and
# --label handling in packaging/rpm/dnf-bounded.sh and its exit status when
# the budget refuses a retry, and retry_build's refusal of a late retry and
# its messages with no deadline, off and on GitHub Actions, within_budget and
# budget_fail_line, in testing/lib/image-build.sh, and test.sh's setup_fail,
# which must use budget_fail_line. Also dnf-bounded.sh's
# retry after a repository's metadata failed, which must leave the failed
# mirror out of every repository; its --cache copy-back failing partway; its
# report of a seeded cache dnf would not read; and the bound the budget puts
# on build-rpm-container.sh's pull of the packaging image.
#
# dnf is a stand-in script on PATH that writes the librepo log lines the
# report reads (DNF_BOUNDED_LOG points the script at it) and then sleeps and
# exits as each case scripts it, or, for the metadata cases, fetches from the
# first mirror of each repository's mirror list and fails on a broken one, as
# dnf 4 does. DNF_BOUNDED_CACHE stands in for /var/cache/dnf. retry_build runs
# a counting stand-in command, and its sleep is a stand-in that only records
# the pause; docker, setpriv and tar have stand-ins for the cases that need
# them. Deadlines are a few seconds out, and the metadata cases wait out the
# wrapper's own pauses between attempts, so the cases run in under a minute
# with no containers and no network.
#
# What it does not assert: the per-attempt report line's wording beyond the
# budget's own phrases, so a change to that line elsewhere does not break it.
#
# Run:
#   ./budget-test.sh
# Exits 0 only if every case passes; non-zero if any case fails.

# The stand-ins below are called only through the library, which shellcheck
# cannot follow.
# shellcheck disable=SC2317

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
DNF_BOUNDED="$REPO_ROOT/packaging/rpm/dnf-bounded.sh"
# shellcheck source=../lib/image-build.sh
source "$REPO_ROOT/testing/lib/image-build.sh"

WORK=$(mktemp -d) || exit 2
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"
export DNF_BOUNDED_LOG="$WORK/librepo.log"
export STUB_COUNT="$WORK/count"
export STUB_PLAN=""
export STUB_CONF="$WORK/repo.conf"
export STUB_BROKEN=""
export STUB_REPOS=""
# dnf's own cache as dnf-bounded.sh sees it, in place of /var/cache/dnf, so no
# case reads or writes the host's.
export DNF_BOUNDED_CACHE="$WORK/dnf-cache"

# The dnf stand-in. STUB_PLAN holds one "SECONDS:STATUS:MIRROR" step per
# attempt; each call takes the next, logs one download from MIRROR, sleeps,
# and exits with STATUS. A step whose MIRROR is "list:REPO", or
# "list:REPO1,REPO2,...", stands for dnf loading each repository's metadata
# in turn instead: for each it reads the mirror list from the
# --setopt=REPO.mirrorlist=file://... it was given, or else from STUB_LIST,
# or from the one `dnf config-manager --dump REPO` names, logs that fetch and
# a repomd.xml download from the list's first mirror, and fails with dnf's
# error when that mirror is one of STUB_BROKEN, without trying the next.
# `dnf config-manager --dump REPO` prints STUB_CONF.REPO when that file
# exists, and STUB_CONF otherwise; `dnf repolist` lists STUB_REPOS.
cat >"$WORK/bin/dnf" <<'STUB'
#!/bin/bash
if [ "${1:-}" = "--version" ]; then
    echo "4.14.0"
    exit 0
fi
conf_of() {
    if [ -f "$STUB_CONF.$1" ]; then
        echo "$STUB_CONF.$1"
    else
        echo "$STUB_CONF"
    fi
}
if [ "${1:-}" = "config-manager" ] && [ "${2:-}" = "--dump" ]; then
    cat "$(conf_of "$3")"
    exit 0
fi
if [ "${1:-}" = "repolist" ]; then
    echo "repo id                          repo name"
    for repo in ${STUB_REPOS:-appstream}; do
        echo "$repo                        AlmaLinux 9 - $repo"
    done
    exit 0
fi
n=$(($(cat "$STUB_COUNT" 2>/dev/null || echo 0) + 1))
echo "$n" >"$STUB_COUNT"
read -ra steps <<<"$STUB_PLAN"
IFS=: read -r secs status mirror <<<"${steps[$((n - 1))]:-0:0:http://none.example}"
if [[ "$mirror" == list:* ]]; then
    IFS=, read -ra repos <<<"${mirror#list:}"
    for repo in "${repos[@]}"; do
        list=${STUB_LIST:-$(sed -n 's/^mirrorlist = //p' "$(conf_of "$repo")")}
        for arg in "$@"; do
            case "$arg" in
                --setopt="$repo".mirrorlist=*) list=${arg#*.mirrorlist=} ;;
            esac
        done
        echo "Downloading: $list" >>"$DNF_BOUNDED_LOG"
        mirror=$(grep -m 1 -E '^[a-z]+://' "${list#file://}") || {
            echo "dnf stand-in: no mirror in $list" >&2
            exit 99
        }
        echo "Downloading: ${mirror}repodata/repomd.xml" >>"$DNF_BOUNDED_LOG"
        if [[ " $STUB_BROKEN " == *" $mirror "* ]]; then
            echo "Error: Failed to download metadata for repo '$repo': repomd.xml parser error: Parse error at line: 1 (Document is empty"
            exit 1
        fi
    done
    exit 0
fi
echo "Downloading: $mirror/repodata/repomd.xml" >>"$DNF_BOUNDED_LOG"
sleep "$secs"
exit "$status"
STUB
chmod +x "$WORK/bin/dnf"
export PATH="$WORK/bin:$PATH"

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
TOOK=0

# Run dnf-bounded with the given plan and arguments; leave its stderr in OUT,
# its status in RC, the stand-in's call count in CALLS, its time in TOOK.
run_bounded() {
    STUB_PLAN="$1"
    shift
    rm -f "$STUB_COUNT" "$DNF_BOUNDED_LOG"
    local start=$SECONDS
    RC=0
    OUT=$(bash "$DNF_BOUNDED" "$@" 2>&1 >/dev/null) || RC=$?
    TOOK=$((SECONDS - start))
    CALLS=$(cat "$STUB_COUNT" 2>/dev/null || echo 0)
    return 0
}

expect_rc() {
    local name="$1" want="$2"
    [ "$RC" -eq "$want" ]
    check "$name: exits $want" $? "exit $RC"
}

expect_calls() {
    local name="$1" want="$2" what="${3:-dnf ran}"
    [ "$CALLS" -eq "$want" ]
    check "$name: $what $want time(s)" $? "$CALLS"
}

expect_has() {
    local name="$1" text="$2"
    [[ "$OUT" == *"$text"* ]]
    # A multi-line expectation is shown on one line, so that an expected
    # "::warning::" line cannot start a line of this test's output, where
    # GitHub Actions would read it as a workflow command.
    check "$name: says '${text//$'\n'/|}'" $? "$(tail -n 3 <<<"$OUT" | tr '\n' '|')"
}

expect_lacks() {
    local name="$1" text="$2"
    [[ "$OUT" != *"$text"* ]]
    check "$name: does not say '$text'" $?
}

now() { date +%s; }

echo "== Case 1: an attempt its own bound would allow ends at the deadline =="
run_bounded "20:0:http://m1.example" --bound 60 --attempts 3 --label "packaging tools" \
    --deadline $(($(now) + 3)) -- install x
expect_rc clamp 124
expect_calls clamp 1
[ "$TOOK" -le 8 ]
check "clamp: ended near the deadline, not at the 60 s bound" $? "${TOOK}s"
expect_has clamp "killed at the run's budget (deadline "
expect_has clamp "dnf-bounded: packaging tools: the run's network budget is spent after attempt 1 of 3; mirrors tried: http://m1.example (1)"
expect_lacks clamp "killed at the 60s bound"

echo
echo "== Case 2: no retry starts with under 30 s left, and the status stays the attempt's =="
run_bounded "0:1:http://m1.example" --bound 60 --attempts 3 --deadline $(($(now) + 20)) -- install x
expect_rc floor 1
expect_calls floor 1
expect_has floor "dnf-bounded: dnf install: the run's network budget is spent after attempt 1 of 3"

echo
echo "== Case 3: a first attempt still starts with 5 s left =="
run_bounded "0:0:http://m1.example" --bound 60 --attempts 3 --deadline $(($(now) + 5)) -- makecache
expect_rc first 0
expect_calls first 1

echo
echo "== Case 4: a deadline already reached runs nothing =="
for offset in 0 -60; do
    run_bounded "0:0:http://m1.example" --bound 60 --attempts 2 --label "runtime image almalinux:9" \
        --deadline $(($(now) + offset)) -- install x
    expect_rc "spent ($offset)" 124
    expect_calls "spent ($offset)" 0
    expect_has "spent ($offset)" "dnf-bounded: runtime image almalinux:9: the run's network budget was spent before attempt 1 of 2"
done

echo
echo "== Case 5: the budget's last line names every attempt's mirrors =="
run_bounded "0:1:http://m1.example 0:1:http://m2.example 0:0:http://m3.example" \
    --bound 60 --attempts 3 --deadline $(($(now) + 40)) -- install x
expect_rc union 1
expect_calls union 2
expect_has union "spent after attempt 2 of 3; mirrors tried: http://m1.example (1), http://m2.example (1)"

echo
echo "== Case 6: a deadline file that cannot be read is a usage error =="
printf '' >"$WORK/empty"
printf 'abc\n' >"$WORK/abc"
for c in "missing:$WORK/missing" "empty:$WORK/empty" "not an integer:$WORK/abc"; do
    why="${c%%:*}" file="${c#*:}"
    run_bounded "0:0:http://m1.example" --bound 60 --deadline "@$file" -- install x
    expect_rc "@FILE $why" 2
    expect_calls "@FILE $why" 0
    expect_has "@FILE $why" "dnf-bounded: --deadline @FILE: $file is $why"
done
echo "$(($(now) + 60))" >"$WORK/good"
run_bounded "0:0:http://m1.example" --bound 60 --deadline "@$WORK/good" -- install x
expect_rc "@FILE good" 0
expect_calls "@FILE good" 1

echo
echo "== Case 7: with no deadline, the status is the attempt's own =="
run_bounded "0:3:http://m1.example" --bound 60 -- install x
expect_rc "no deadline" 3
expect_lacks "no deadline" "budget"
run_bounded "5:0:http://m1.example" --bound 1 -- install x
expect_rc "no deadline, bound" 124
expect_has "no deadline, bound" "killed at the 1s bound"
expect_lacks "no deadline, bound" "budget"

# --- retry_build --------------------------------------------------------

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

echo
echo "== Case 8: retry_build does not start a retry the budget cannot hold =="
export FIPS_CI_DEADLINE=$(($(now) + 25))
run_retry 1 0
expect_rc "late retry" 1
expect_calls "late retry" 1 "the build ran"
expect_has "late retry" "image-build: docker build -t x not retried: the run's budget ends in "
FIPS_CI_DEADLINE=$(($(now) + 600))
run_retry 1 0
expect_rc "early retry" 0
expect_calls "early retry" 2 "the build ran"
expect_has "early retry" "image-build: docker build -t x recovered on attempt 2 of 3"
FIPS_CI_DEADLINE="soon"
run_retry 1 0
expect_rc "bad deadline" 1
expect_calls "bad deadline" 1 "the build ran"
expect_has "bad deadline" "not retried: FIPS_CI_DEADLINE is not an integer"
unset FIPS_CI_DEADLINE

echo
echo "== Case 9: with no deadline, retry_build says what it always said =="
# Off GitHub Actions, so these lines are the same wherever the suite runs;
# case 10 covers the annotation GitHub Actions adds.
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
echo "== Case 10: on GitHub Actions, a recovery is also raised as a warning =="
GITHUB_ACTIONS=true run_retry 1 0
expect_rc "actions, recovered" 0
expect_has "actions, recovered" "image-build: docker build -t x recovered on attempt 2 of 3
::warning::image-build: docker build -t x recovered on attempt 2 of 3
rc=0 builds=2"

# --- dnf-bounded: a retry after a repository's metadata failed ----------

# The repomd.xml mirrors the stand-in fetched from, in order, from the log.
fetched() {
    grep -oE 'Downloading: [a-z]+://[^ ]+/repodata/repomd\.xml' "$DNF_BOUNDED_LOG" \
        | sed -E 's|^Downloading: ||; s|repodata/repomd\.xml$||' | paste -sd' '
}

printf '%s\n' "# mirrors for appstream" http://broken1.example/9/AppStream/ \
    http://broken2.example/9/AppStream/ http://good.example/9/AppStream/ >"$WORK/mirrorlist"
STUB_BROKEN="http://broken1.example/9/AppStream/ http://broken2.example/9/AppStream/"

echo
echo "== Case 11: a retry after a metadata parse error asks a different mirror =="
printf 'mirrorlist = file://%s\nbaseurl = \n' "$WORK/mirrorlist" >"$STUB_CONF"
name="metadata retry"
run_bounded "0:0:list:appstream 0:0:list:appstream 0:0:list:appstream" \
    --bound 60 --attempts 3 --deadline $(($(now) + 90)) -- install x
expect_rc "$name" 0
expect_calls "$name" 3
mirrors=$(fetched)
[ "$mirrors" = "http://broken1.example/9/AppStream/ http://broken2.example/9/AppStream/ http://good.example/9/AppStream/" ]
check "$name: each attempt asks a mirror no earlier attempt failed on" $? "$mirrors"
expect_has "$name" "appstream: the next attempt leaves out http://broken1.example, 2 of 3 mirrors left"
expect_has "$name" "appstream: the next attempt leaves out http://broken1.example http://broken2.example, 1 of 3 mirrors left"
expect_has "$name" "; left out of appstream: http://broken1.example http://broken2.example"

echo
echo "== Case 12: a repository with a metalink is retried as it is, and says so =="
printf 'metalink = https://mirrors.example/metalink?repo=appstream\nmirrorlist = file://%s\n' \
    "$WORK/mirrorlist" >"$STUB_CONF"
name="metalink"
run_bounded "0:0:list:appstream 0:0:list:appstream" --bound 60 --attempts 2 -- install x
expect_rc "$name" 1
expect_calls "$name" 2
mirrors=$(fetched)
[ "$mirrors" = "http://broken1.example/9/AppStream/ http://broken1.example/9/AppStream/" ]
check "$name: the retry asks the same mirror" $? "$mirrors"
expect_has "$name" "appstream: its metadata failed; retrying with its mirrors as they are: it uses a metalink"
expect_lacks "$name" "left out"

echo
echo "== Case 13: a mirror list that cannot be fetched leaves the retry as it is, and says so =="
# dnf itself reads the list; the wrapper's own fetch of it fails.
printf 'mirrorlist = file://%s\n' "$WORK/missing-mirrorlist" >"$STUB_CONF"
name="unfetched list"
STUB_LIST="file://$WORK/mirrorlist" run_bounded "0:0:list:appstream 0:0:list:appstream" \
    --bound 60 --attempts 2 -- install x
expect_rc "$name" 1
expect_calls "$name" 2
expect_has "$name" "appstream: its metadata failed; retrying with its mirrors as they are: its mirror list could not be fetched from file://$WORK/missing-mirrorlist"
expect_lacks "$name" "left out"

echo
echo "== Case 14: a mirror whose metadata failed for one repository is left out of every repository =="
# One mirror first in every list and broken in all of them, as the AlmaLinux
# mirror that served an empty repomd.xml for each repository was: dnf stops at
# the first repository that fails, so leaving the mirror out of that one alone
# spends an attempt on each repository in turn.
for r in appstream baseos extras; do
    printf '%s\n' "# mirrors for $r" "http://yuki.example/9/$r/" "http://good.example/9/$r/" \
        >"$WORK/mirrorlist-$r"
    printf 'mirrorlist = file://%s\n' "$WORK/mirrorlist-$r" >"$STUB_CONF.$r"
done
name="every repository"
STUB_REPOS="appstream baseos extras" \
    STUB_BROKEN="http://yuki.example/9/appstream/ http://yuki.example/9/baseos/ http://yuki.example/9/extras/" \
    run_bounded "0:0:list:appstream,baseos,extras 0:0:list:appstream,baseos,extras 0:0:list:appstream,baseos,extras" \
    --bound 60 --attempts 3 --deadline $(($(now) + 90)) -- install x
expect_rc "$name" 0
expect_calls "$name" 2
mirrors=$(fetched)
[ "$mirrors" = "http://yuki.example/9/appstream/ http://good.example/9/appstream/ http://good.example/9/baseos/ http://good.example/9/extras/" ]
check "$name: the retry reads every repository from a mirror other than the failed one" $? "$mirrors"
for r in appstream baseos extras; do
    expect_has "$name" "$r: the next attempt leaves out http://yuki.example, 1 of 2 mirrors left"
done
rm -f "$STUB_CONF".*

echo
echo "== Case 15: a retry the budget refuses after an ordinary failure keeps the attempt's status =="
# 32 s out: the 5 s pause and the 30 s floor leave no room for attempt 2.
run_bounded "0:3:http://m1.example" --bound 60 --attempts 3 --deadline $(($(now) + 32)) -- install x
expect_rc "refused retry" 3
expect_calls "refused retry" 1
expect_has "refused retry" "the run's network budget is spent after attempt 1 of 3"

echo
echo "== Case 16: a setup step stopped with 30 to 50 s left names the budget =="
# dnf-bounded refuses a retry with under 30 s left after its 5 or 10 s pause,
# and retry_build after its 10 or 20 s wait, so a refusal can come with up to
# 50 s left.
for offset in 35 45; do
    OUT=$(FIPS_CI_DEADLINE=$(($(now) + offset)) \
        budget_fail_line "packaging tools" "build-rpm-container.sh --no-build exited 1" 300 2>&1)
    expect_has "${offset} s left" "packaging tools: the suite's 300 s network budget ran out; dnf-bounded's report above names the mirrors (build-rpm-container.sh --no-build exited 1)"
done
OUT=$(FIPS_CI_DEADLINE=$(($(now) + 120)) \
    budget_fail_line "packaging tools" "build-rpm-container.sh --no-build exited 1" 300 2>&1)
[ "$OUT" = "build-rpm-container.sh --no-build exited 1" ]
check "120 s left: the line is the step's own message" $? "$OUT"
OUT=$(unset FIPS_CI_DEADLINE; budget_fail_line "packaging tools" "exited 1" 300 2>&1)
[ "$OUT" = "exited 1" ]
check "no budget: the line is the step's own message" $? "$OUT"
# The suite's own setup_fail, taken from test.sh as written, with a fail that
# prints its line, so a setup_fail that stops using budget_fail_line reds here.
SETUP_FAIL=$(awk '/^setup_fail\(\) \{$/ { on = 1 } on { print } on && /^\}$/ { exit }' \
    "$SCRIPT_DIR/test.sh")
[ -n "$SETUP_FAIL" ]
check "setup_fail found in test.sh" $? ""
OUT=$(fail() { echo "FAIL: $*"; }
    export DNF_BUDGET=300
    eval "$SETUP_FAIL"
    FIPS_CI_DEADLINE=$(($(now) + 40)) setup_fail "packaging tools" "exited 1" 2>&1)
expect_has "setup_fail at 40 s left" "FAIL: packaging tools: the suite's 300 s network budget ran out; dnf-bounded's report above names the mirrors (exited 1)"

echo
echo "== Case 17: a cache copy-back that fails partway is removed and reported =="
# setpriv cannot drop to the same user without privilege outside a container,
# so its stand-in only runs the command; the tar stand-in that extracts writes
# one file and fails, as a container killed mid-copy would leave it.
REAL_TAR=$(command -v tar)
mkdir -p "$WORK/cachebin" "$WORK/shared"
cat >"$WORK/cachebin/setpriv" <<'STUB'
#!/bin/bash
while [[ "${1:-}" == --* ]]; do shift; done
exec "$@"
STUB
cat >"$WORK/cachebin/tar" <<STUB
#!/bin/bash
if [[ " \$* " == *" -xf "* ]]; then
    echo x >>"$WORK/tar-extracts"
    while [ \$# -gt 0 ]; do [ "\$1" = -C ] && { echo partial >"\$2/partial"; break; }; shift; done
    exit 2
fi
exec "$REAL_TAR" "\$@"
STUB
chmod +x "$WORK/cachebin/setpriv" "$WORK/cachebin/tar"
echo old >"$WORK/shared/repomd.xml"
rm -rf "$DNF_BOUNDED_CACHE"
name="cache copy-back"
PATH="$WORK/cachebin:$PATH" run_bounded "0:0:http://m1.example" --bound 60 --cache "$WORK/shared" -- install x
expect_rc "$name" 0
[ "$(cat "$WORK/tar-extracts" 2>/dev/null)" = "x" ]
check "$name: the copy back was attempted once" $? "$(wc -l <"$WORK/tar-extracts" 2>/dev/null)"
left=$(find "$WORK/shared" -mindepth 1 -printf '%f ')
[ -z "$left" ]
check "$name: the shared directory is left empty" $? "$left"
expect_has "$name" "dnf-bounded: dnf install: could not copy the cache back to $WORK/shared; the next call downloads afresh"
rm -rf "$DNF_BOUNDED_CACHE"

echo
echo "== Case 18: seeded metadata that no configured repository reads is reported =="
# dnf 4 keeps a repository's metadata in <id>-<the first 16 hex digits of the
# SHA-256 of its metalink, mirror list or first base URL>.
printf 'mirrorlist = file://%s\n' "$WORK/mirrorlist" >"$STUB_CONF"
want="appstream-$(printf '%s' "file://$WORK/mirrorlist" | sha256sum | cut -c1-16)"
for c in "renamed:appstream-0123456789abcdef" "matching:$want"; do
    what="${c%%:*}" dir="${c#*:}"
    rm -rf "$DNF_BOUNDED_CACHE"
    mkdir -p "$DNF_BOUNDED_CACHE/$dir/repodata"
    echo '<repomd/>' >"$DNF_BOUNDED_CACHE/$dir/repodata/repomd.xml"
    run_bounded "0:0:http://m1.example" --bound 60 --label "runtime image" -- install x
    expect_rc "seed $what" 0
    if [ "$what" = renamed ]; then
        expect_has "seed $what" "dnf-bounded: runtime image: no seeded metadata in $DNF_BOUNDED_CACHE is in the directory dnf reads for appstream ($want); it downloads that repository's metadata again"
    else
        expect_lacks "seed $what" "no seeded metadata"
    fi
done
rm -rf "$DNF_BOUNDED_CACHE"

echo
echo "== Case 19: the packaging image's pull ends at the deadline =="
mkdir -p "$WORK/dockerbin" "$WORK/bins" "$WORK/out"
export STUB_PULLS="$WORK/pulls"
STUB_DOCKER="$WORK/dockerbin/docker"
cat >"$STUB_DOCKER" <<'STUB'
#!/bin/bash
if [ "${1:-}" = "pull" ]; then
    echo pull >>"$STUB_PULLS"
    exec sleep 60
fi
exit 1
STUB
chmod +x "$STUB_DOCKER"
name="pull"
start=$SECONDS
RC=0
OUT=$(PATH="$WORK/dockerbin:$PATH" FIPS_CI_DEADLINE=$(($(now) + 4)) SOURCE_DATE_EPOCH=1 timeout -k 5 40 \
    bash "$REPO_ROOT/packaging/rpm/build-rpm-container.sh" --bin-dir "$WORK/bins" \
    --version 1.0.0 --output-dir "$WORK/out" 2>&1) || RC=$?
TOOK=$((SECONDS - start))
[ "$(cat "$STUB_PULLS" 2>/dev/null)" = "pull" ]
check "$name: the pull started once" $? "$(wc -l <"$STUB_PULLS" 2>/dev/null)"
[ "$RC" -ne 0 ]
check "$name: the script fails" $? "exit $RC"
[ "$TOOK" -le 12 ]
check "$name: ended near the 4 s deadline, not when the pull would have" $? "${TOOK}s"
expect_has "$name" "image-build: docker pull "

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
