#!/bin/bash
# Run a dnf command inside an RPM-family container with a wall-clock bound on
# each attempt, and report how long each attempt took and which mirrors it
# fetched from.
#
# Usage: dnf-bounded.sh --bound SECONDS [--attempts N] [--record FILE]
#                       [--deadline EPOCH|@FILE] [--label TEXT] [--cache DIR]
#                       -- DNF-ARGS...
#
#   --bound     seconds one attempt may run before it is killed (required)
#   --attempts  attempts before giving up, default 1; 5 s, then 10 s, ... between
#   --record    also append the per-attempt report to FILE
#   --deadline  the caller's network budget ends at EPOCH (seconds since 1970),
#               or at the epoch read from FILE: no attempt runs past it
#   --label     what the budget messages call this call, default "dnf <command>"
#   --cache     share dnf's cache with DIR, a bind-mounted directory the host
#               user owns: copied in before the first attempt, and copied back
#               after the attempt that succeeds, written as DIR's owner, with
#               keepcache on so the packages are kept too (dnf 4 only)
#
# Exit status: 0 once an attempt succeeds, otherwise the last attempt's status
# (124 when the bound or the deadline ended it), also when the deadline left
# no time for the next attempt, so a failure that is not the network's keeps
# its own status. 124 when the deadline was spent before attempt 1, and 2 for
# a usage error, which includes a --deadline @FILE that is missing, empty or
# not an integer.
#
# Why: a fresh container downloads the whole repository metadata (about 80 MB
# for AlmaLinux 9) from whichever mirror the mirror list hands it. On GitHub
# that silent download has taken from seconds to nearly ten minutes, and once
# ran until the job's own limit with nothing to say which mirror or step held
# it. dnf's own limits do not help there: its default minrate trips only below
# 1 kB/s. So each attempt carries a wall-clock bound, a mirror slower than
# 50 kB/s for 20 s is abandoned for the next one, and the report names the
# mirrors and the transfer rates, so a slow job's log says where the time went.
#
# The per-attempt bound alone cannot keep a job inside its limit: a job runs
# several such calls, each slow but under its bound, and their sum can still
# pass the limit. --deadline is the job-wide answer. Each attempt is bounded by
# the smaller of --bound and the time left; a first attempt starts whenever
# any time is left, so a short no-network step after a slow one still runs,
# and a retry does not start with under 30 s left, because it would only be
# killed again. A deadline that cannot be read is an error rather than no
# deadline, so a broken hand-off fails loudly instead of running unbounded.
#
# A retry after a repository's metadata failed would reach the same mirror:
# dnf 4 does not move on to the next mirror when repomd.xml fails to parse,
# and the mirror list comes back in the same order each time, so one broken
# mirror at the top of the list fails every attempt within seconds. So after
# an attempt whose output names a repository whose metadata failed, the
# mirror it last fetched that repository's repomd.xml from is left out for
# the rest of the run, and out of every repository, not only that one: a
# mirror that serves empty metadata for one repository has done so for all
# of them, and dnf stops at the first repository that fails, so leaving it
# out of one repository at a time spent an attempt on each. Each enabled
# repository's mirror list is fetched once, inside a short bound within the
# deadline, every mirror left out so far is dropped from it, and the
# remaining attempts read the rest through
# --setopt=REPO.mirrorlist=file://LIST. The attempt line names what was left
# out of each. A repository with a metalink (dnf5 on Fedora) or no mirror
# list is retried as it is; for the repository that failed, and for one whose
# list cannot be fetched or has no mirror left, the report says why. The
# cache is copied back only after an attempt succeeds, so no excluded mirror
# reaches a later call through it.
#
# A cache that arrives seeded, from --cache or copied into an image, saves
# the download only if its directories are the ones dnf reads, and dnf 4
# names each after the repository's metalink, mirror list or base URL. An
# image whose repositories are configured otherwise ignores the seed and
# downloads everything again, inside the budget and with nothing else to say
# why, so before the first attempt each enabled repository whose directory
# the seed lacks is reported.
#
# --cache lets the calls of one run share a single download of the metadata,
# each in its own fresh container. dnf writes only to the container's own
# cache, and the copy back is written by DIR's owner, never by root, so a
# container killed from outside at any point leaves nothing in DIR that its
# owner cannot remove; a partial copy is removed and reported, and the next
# call downloads what it needs.
#
# Runs inside the container, so it needs only bash, coreutils and dnf (and
# tar and setpriv for --cache, and curl and dnf's config-manager plugin to
# leave a failed mirror out; without them a retry runs as it is). It
# handles both dnf 4 (EL9, which takes -v) and dnf5 (Fedora, which does not and
# logs to a different file). For testing/rpm-install/budget-test.sh,
# DNF_BOUNDED_LOG overrides the librepo log it reads the mirrors from, and
# DNF_BOUNDED_CACHE the directory it takes for dnf's cache.

set -uo pipefail

bound=""
attempts=1
record=""
deadline=""
label=""
cache=""
while [ $# -gt 0 ]; do
    case "$1" in
        --bound) bound="${2:?missing value for --bound}"; shift 2 ;;
        --attempts) attempts="${2:?missing value for --attempts}"; shift 2 ;;
        --record) record="${2:?missing value for --record}"; shift 2 ;;
        --deadline) deadline="${2:?missing value for --deadline}"; shift 2 ;;
        --label) label="${2:?missing value for --label}"; shift 2 ;;
        --cache) cache="${2:?missing value for --cache}"; shift 2 ;;
        --) shift; break ;;
        *) echo "dnf-bounded: unknown option $1" >&2; exit 2 ;;
    esac
done
if ! [[ "$bound" =~ ^[1-9][0-9]*$ && "$attempts" =~ ^[1-9][0-9]*$ ]] || [ $# -eq 0 ]; then
    echo "dnf-bounded: usage: dnf-bounded.sh --bound SECONDS [--attempts N] [--record FILE]" >&2
    echo "                    [--deadline EPOCH|@FILE] [--label TEXT] [--cache DIR] -- DNF-ARGS..." >&2
    exit 2
fi
: "${label:=dnf $1}"

# The deadline is read once, before dnf runs. A secret file arrives empty when
# the build was not handed a value, and that must not read as "no deadline".
if [[ "$deadline" == @* ]]; then
    file="${deadline#@}"
    why=""
    if [ ! -e "$file" ]; then
        why="missing"
    else
        deadline=$(tr -d '[:space:]' <"$file")
        if [ -z "$deadline" ]; then
            why="empty"
        elif ! [[ "$deadline" =~ ^[0-9]+$ ]]; then
            why="not an integer"
        fi
    fi
    if [ -n "$why" ]; then
        echo "dnf-bounded: --deadline @FILE: $file is $why" >&2
        exit 2
    fi
elif [ -n "$deadline" ] && ! [[ "$deadline" =~ ^[0-9]+$ ]]; then
    echo "dnf-bounded: --deadline: '$deadline' is not an integer" >&2
    exit 2
fi

# dnf5 rejects -v; its progress lines and librepo's URLs come without it. The
# version is read whole before it is matched: `dnf --version | grep -q` lets
# grep exit at the first line, dnf then dies of SIGPIPE, and under pipefail the
# test fails on dnf5 some of the time.
verbose=(-v)
dnf4=1
librepo_log=${DNF_BOUNDED_LOG:-/var/log/dnf.librepo.log}
version=$(dnf --version 2>/dev/null)
if [[ "$version" == dnf5* ]]; then
    verbose=()
    dnf4=0
    librepo_log=${DNF_BOUNDED_LOG:-/var/log/dnf5.log}
fi

out=$(mktemp) || exit 1
lists=$(mktemp -d) || exit 1
trap 'rm -rf "$out" "$lists"' EXIT

# dnf's own cache, inside the container.
dnf_cache=${DNF_BOUNDED_CACHE:-/var/cache/dnf}
keep=()
owner=""
if [ -n "$cache" ]; then
    if [ ! -d "$cache" ]; then
        echo "dnf-bounded: --cache: $cache is not a directory" >&2
        exit 2
    fi
    owner=$(stat -c %u:%g "$cache")
    mkdir -p "$dnf_cache"
    cp -a "$cache/." "$dnf_cache/" || {
        echo "dnf-bounded: could not copy $cache into $dnf_cache" >&2
        exit 1
    }
    keep=(--setopt=keepcache=True)
fi

# Copy dnf's cache back into the shared directory as its owner. On failure,
# remove the partial copy, so a later call downloads afresh rather than reading
# half a repository, and say so; the call itself has still succeeded.
export_cache() {
    local as=(setpriv --reuid="${owner%:*}" --regid="${owner#*:}" --clear-groups)
    if ! tar -C "$dnf_cache" -cf - . | "${as[@]}" tar -C "$cache" -xf -; then
        "${as[@]}" find "$cache" -mindepth 1 -delete 2>/dev/null
        report "dnf-bounded: $label: could not copy the cache back to $cache; the next call downloads afresh"
    fi
    return 0
}
# Print to stderr, and to the record file when one was asked for.
report() {
    echo "$*" >&2
    if [ -n "$record" ]; then
        echo "$*" >>"$record"
    fi
    return 0
}

# The mirrors a list of URLs reached, with a count of requests each.
mirror_list() {
    grep -oE '^[a-z]+://[^/]+' <<<"$1" | sort | uniq -c \
        | awk '{ printf "%s%s (%s)", sep, $2, $1; sep = ", " }'
}

# The scheme and host of each URL in a list, one per line.
hosts_of() {
    grep -oE '^[a-z]+://[^/]+' <<<"$1"
}

# Mirrors left out so far: badhosts holds every one, newline-separated, for
# the whole run, and failed[REPO] those of them REPO's own list holds.
# steered holds the repositories whose filtered mirror list the next attempt
# reads.
badhosts=""
declare -A failed=()
declare -A steered=()
extra=()
why=""

# The enabled repositories, one id per line, without dnf's heading.
enabled_repos() {
    timeout -k 2 "$1" dnf repolist -q --enabled 2>/dev/null \
        | awk '!(NR == 1 && $1 == "repo" && $2 == "id") { print $1 }'
}

# Fetch repository $1's mirror list into $lists/$1.full by the epoch $2, once
# per run. When it cannot, set why and return 1: a metalink or no mirror list
# is such a case too, since there is no list to filter.
fetch_list() {
    local repo="$1" by="$2" conf url list left
    [ -s "$lists/$repo.full" ] && return 0
    left=$((by - $(date +%s)))
    if [ "$left" -lt 1 ]; then
        why="the budget leaves no time to fetch its mirror list"
    elif ! conf=$(timeout -k 2 "$left" dnf config-manager --dump "$repo" 2>/dev/null); then
        why="its configuration could not be read"
    elif [ -n "$(sed -n 's/^metalink = //p' <<<"$conf")" ]; then
        why="it uses a metalink"
    else
        url=$(sed -n 's/^mirrorlist = //p' <<<"$conf")
        left=$((by - $(date +%s)))
        if [ -z "$url" ]; then
            why="it has no mirror list"
        elif [ "$left" -lt 1 ] \
            || ! list=$(curl -fsSL --max-time "$left" "$url" 2>/dev/null); then
            why="its mirror list could not be fetched from $url"
        else
            grep -E '^[a-z]+://' <<<"$list" >"$lists/$repo.full"
            return 0
        fi
    fi
    return 1
}

# Point repository $1's remaining attempts at its fetched mirror list less
# every mirror in badhosts, and report what that leaves out. A list that holds
# none of them is left as it is. When no mirror is left, set why and return 1.
steer_repo() {
    local repo="$1" list hosts keep h n m
    list=$(<"$lists/$repo.full")
    hosts=$(hosts_of "$list")
    failed[$repo]=$(while IFS= read -r h; do
        if [ -n "$h" ] && grep -qxF -- "$h" <<<"$hosts"; then
            echo "$h"
        fi
    done <<<"$badhosts")
    [ -n "${failed[$repo]}" ] || return 0
    keep=$(while IFS= read -r h; do
        grep -qxF -- "$(hosts_of "$h")" <<<"$badhosts" || echo "$h"
    done <<<"$list")
    n=$(grep -c . <<<"$keep")
    m=$(grep -c . <<<"$hosts")
    if [ "$n" -eq 0 ]; then
        unset "steered[$repo]"
        why="every mirror in its list has failed"
        return 1
    fi
    echo "$keep" >"$lists/$repo.mirrorlist"
    steered[$repo]=1
    report "dnf-bounded:   $repo: the next attempt leaves out $(paste -sd' ' <<<"${failed[$repo]}"), $n of $m mirrors left"
    return 0
}

# The last attempt failed: if its output names a repository whose metadata
# failed, leave out the mirror that repository's repomd.xml last came from,
# for every repository and the attempts that remain. $1 is how many seconds
# this may take. Anything that stops it leaves the retry as it was, and the
# report says why.
steer_retry() {
    local by=$(($(date +%s) + $1)) repo r url hosts bad="" left
    why=""
    repo=$(grep -oE "Failed to download metadata[^']* for repo(sitory)? '[^']+'" "$out" \
        | tail -n 1 | cut -d"'" -f2)
    [ -n "$repo" ] || return 0
    if [ "$1" -lt 1 ]; then
        why="the budget leaves no time to fetch its mirror list"
    elif ! command -v curl >/dev/null; then
        why="curl is not installed"
    elif fetch_list "$repo" "$by"; then
        hosts=$(hosts_of "$(<"$lists/$repo.full")")
        while IFS= read -r url; do
            if grep -qxF -- "$(hosts_of "$url")" <<<"$hosts"; then
                bad=$(hosts_of "$url")
            fi
        done < <(grep '/repodata/repomd\.xml$' <<<"$urls")
        if [ -z "$bad" ]; then
            why="none of its mirrors is in this attempt's log"
        fi
    fi
    if [ -z "$why" ]; then
        grep -qxF -- "$bad" <<<"$badhosts" || badhosts+="$bad"$'\n'
        steer_repo "$repo"
    fi
    if [ -n "$why" ]; then
        unset "steered[$repo]"
        report "dnf-bounded:   $repo: its metadata failed; retrying with its mirrors as they are: $why"
    fi
    # The other repositories. A metalink or a missing mirror list leaves one
    # as it is without a word, as for any repository that never failed.
    left=$((by - $(date +%s)))
    if [ -n "$bad" ] && [ "$left" -ge 1 ]; then
        for r in $(enabled_repos "$left"); do
            [ "$r" = "$repo" ] && continue
            why=""
            if fetch_list "$r" "$by"; then
                steer_repo "$r" || report "dnf-bounded:   $r: retrying with its mirrors as they are: $why"
            elif [[ "$why" == "the budget"* || "$why" == *"could not be fetched"* ]]; then
                report "dnf-bounded:   $r: its mirrors are not filtered: $why"
            fi
        done
    fi
    extra=()
    for repo in "${!steered[@]}"; do
        extra+=(--setopt="$repo.mirrorlist=file://$lists/$repo.mirrorlist")
    done
    return 0
}

# What the attempt about to run leaves out, for its report line.
left_out() {
    local repo text=""
    for repo in "${!steered[@]}"; do
        text+="; left out of $repo: $(paste -sd' ' <<<"${failed[$repo]}")"
    done
    echo "$text"
}

# Report each enabled repository whose metadata directory a seeded cache
# lacks, since dnf downloads that repository's metadata again. dnf 4 names
# the directory <id>-<the first 16 hex digits of the SHA-256 of the
# repository's metalink, else its mirror list, else its first base URL, else
# its id>. dnf5 names it otherwise, and nothing here seeds a dnf5 cache.
check_seed() {
    local seeded r conf src dir
    seeded=$(cd "$dnf_cache" 2>/dev/null && compgen -G '*/repodata' | sed 's|/repodata$||')
    [ -n "$seeded" ] || return 0
    for r in $(enabled_repos 20); do
        conf=$(timeout -k 2 10 dnf config-manager --dump "$r" 2>/dev/null) || continue
        src=$(sed -n 's/^metalink = //p' <<<"$conf")
        [ -n "$src" ] || src=$(sed -n 's/^mirrorlist = //p' <<<"$conf")
        [ -n "$src" ] || src=$(sed -n 's/^baseurl = //p' <<<"$conf" | awk -F'[ ,]+' '{ print $1 }')
        [ -n "$src" ] || src=$r
        dir="$r-$(printf '%s' "$src" | sha256sum | cut -c1-16)"
        if ! grep -qxF -- "$dir" <<<"$seeded"; then
            report "dnf-bounded: $label: no seeded metadata in $dnf_cache is in the directory dnf reads for $r ($dir); it downloads that repository's metadata again"
        fi
    done
    return 0
}

# Seconds left before the deadline; meaningful only when one was given.
time_left() {
    echo $((deadline - $(date +%s)))
}

# The loop stops because the budget is spent: say so, with every mirror any
# attempt reached, and exit with the last attempt's status, or 124 when a
# bound or the deadline ended it. A failure that is not the network's, such
# as a package that does not exist, keeps its own status that way.
budget_spent() {
    local after="$1" tried
    tried=$(mirror_list "$all_urls")
    report "dnf-bounded: $label: the run's network budget is spent after attempt $after of $attempts; mirrors tried: ${tried:-none}"
    if [ "$killed" -eq 1 ]; then
        exit 124
    fi
    exit "$rc"
}

if [ "$dnf4" -eq 1 ]; then
    check_seed
fi

attempt=1
all_urls=""
killed=0
rc=0
while true; do
    limit=$bound
    clamped=0
    if [ -n "$deadline" ]; then
        left=$(time_left)
        if [ "$attempt" -eq 1 ] && [ "$left" -le 0 ]; then
            report "dnf-bounded: $label: the run's network budget was spent before attempt 1 of $attempts"
            exit 124
        fi
        if [ "$attempt" -gt 1 ] && [ "$left" -lt 30 ]; then
            budget_spent $((attempt - 1))
        fi
        # timeout treats 0 as no bound at all, which the checks above rule
        # out: left is at least 1 here.
        if [ "$left" -lt "$bound" ]; then
            limit=$left
            clamped=1
        fi
    fi
    seen=0
    [ -f "$librepo_log" ] && seen=$(wc -l <"$librepo_log")
    skipped=$(left_out)
    start=$SECONDS
    rc=0
    timeout -k 10 "$limit" dnf "${verbose[@]}" \
        --setopt=timeout=20 --setopt=minrate=50k "${keep[@]}" "${extra[@]}" "$@" >"$out" 2>&1 || rc=$?
    took=$((SECONDS - start))

    urls=""
    [ -f "$librepo_log" ] && urls=$(tail -n +"$((seen + 1))" "$librepo_log" \
        | grep -oE 'Downloading: [a-z]+://[^ ]+' | sed 's/^Downloading: //')
    [ -n "$urls" ] && all_urls+="$urls"$'\n'
    mirrors=$(mirror_list "$urls")

    outcome="exit $rc"
    killed=0
    [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ] && killed=1
    if [ "$killed" -eq 1 ]; then
        if [ "$clamped" -eq 1 ]; then
            outcome="killed at the run's budget (deadline $(date -u -d "@$deadline" +%FT%TZ))"
        else
            outcome="killed at the ${bound}s bound"
        fi
    fi
    report "dnf-bounded: $(date -u +%FT%TZ) attempt $attempt of $attempts, dnf $1: $outcome after ${took}s; mirrors: ${mirrors:-none}$skipped"
    # The transfer lines, rate and size, from both dnf versions: one per
    # repository's metadata and the packages' total, not one per package.
    while IFS= read -r line; do
        report "dnf-bounded:   $line"
    done < <(grep -E '[0-9.]+ +[kKMG]i?B/s +\|' "$out" \
        | awk '!/^[[:space:]]*[([] *[0-9]+\/[0-9]+[])]/ || / Total /' \
        | sed 's/[[:space:]]\+$//')

    if [ "$rc" -eq 0 ]; then
        [ -n "$cache" ] && export_cache
        exit 0
    fi
    if [ -n "$urls" ]; then
        report "dnf-bounded:   last fetch started: $(tail -n 1 <<<"$urls")"
    fi
    echo "dnf-bounded:   --- last lines of dnf's output ---" >&2
    tail -n 20 "$out" >&2
    if [ "$killed" -eq 1 ] && [ "$clamped" -eq 1 ]; then
        budget_spent "$attempt"
    fi
    if [ "$attempt" -ge "$attempts" ]; then
        exit "$rc"
    fi
    pause=$((attempt * 5))
    # The mirror list fetch may take only what the next attempt's own floor
    # leaves of the budget, and 15 s at most.
    steer=15
    if [ -n "$deadline" ]; then
        spare=$(($(time_left) - pause - 30))
        if [ "$spare" -lt 0 ]; then
            budget_spent "$attempt"
        fi
        [ "$spare" -lt "$steer" ] && steer=$spare
    fi
    steer_retry "$steer"
    sleep "$pause"
    attempt=$((attempt + 1))
done
