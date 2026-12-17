#!/usr/bin/env bash
# Check that every release asset is a file the tag's own CI runs built.
#
# Usage: check-provenance.sh [--repo-dir DIR] ASSET_DIR
#
# The release signing key signs only bytes CI built, so the Release Signing
# workflow runs this before it decides what to sign. ASSET_DIR holds the
# release's assets as `gh release download` leaves them.
#
# It lists the successful runs of each package-*.yml workflow (discovered the
# way packaging/aur/await-package-runs.sh discovers them) whose head_sha is
# SHA, whose head_branch is TAG and whose event is push or workflow_dispatch,
# so a manual run of a package workflow on the tag counts and a pull_request
# run never does. It downloads every unexpired artifact of those runs, by
# artifact id, so artifacts from different attempts of one run cannot collide.
#
# Every asset must then be one of:
#   * byte for byte, a file in one of those artifacts;
#   * a checksums-*.txt whose every line names an asset traced another way
#     (a CI-built file or the source tarball) and gives its SHA-256, which is
#     how release.yml's checksums-source.txt is traced;
#   * fips-<version>-source.tar.gz whose decompressed bytes equal
#     `git archive --format=tar --prefix=fips-<version>/ SHA` in the
#     repository at --repo-dir (default: the current directory);
#   * an .asc, which the signature policy judges instead.
# Anything else is untraced, named, and fails the check. A hand-uploaded
# asset fails here; the fix is to delete it or rebuild it through CI. So does
# an asset uploaded by a run that then failed or was cancelled; the fix is to
# re-run that run until it succeeds. The Release Signing workflow waits for any
# unfinished run of a package workflow on the tag before it runs this.
#
# Required environment variables:
#   GITHUB_REPOSITORY  owner/repo
#   TAG                the release tag
#   SHA                the commit the tag points at
#   GH_TOKEN           token with actions:read (read by gh)
# Optional:
#   WORKFLOW_DIR       where to discover package-*.yml (default .github/workflows)
#
# Exit status: 0 every asset traced; 1 an untraced asset; 2 the check could
# not run (the API, a download or git failed).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AWAIT="$HERE/../aur/await-package-runs.sh"

usage() {
    echo "usage: check-provenance.sh [--repo-dir DIR] ASSET_DIR" >&2
    exit 2
}

REPO_DIR=.
ASSET_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo-dir) [[ $# -ge 2 ]] || usage; REPO_DIR=$2; shift 2 ;;
        -*) usage ;;
        *) [[ -z "$ASSET_DIR" ]] || usage; ASSET_DIR=$1; shift ;;
    esac
done
[[ -n "$ASSET_DIR" && -d "$ASSET_DIR" ]] || usage
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set}"
: "${TAG:?TAG must be set}"
: "${SHA:?SHA must be set}"
WORKFLOW_DIR="${WORKFLOW_DIR:-.github/workflows}"
VERSION="${TAG#v}"
SOURCE_NAME="fips-${VERSION}-source.tar.gz"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

could_not() {
    echo "check-provenance: $*; cannot judge provenance" >&2
    exit 2
}

if ! WORKFLOWS=$(DISCOVER_ONLY=1 WORKFLOW_DIR="$WORKFLOW_DIR" bash "$AWAIT"); then
    could_not "no package workflows were discovered in $WORKFLOW_DIR"
fi

# Collect the qualifying runs and their artifacts.
RUNS=()
while IFS= read -r wf; do
    body=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/$wf/runs?head_sha=$SHA&per_page=100" </dev/null 2>"$WORK/err") \
        || could_not "listing the runs of $wf failed: $(tr '\n' ' ' < "$WORK/err")"
    mapfile -t ids < <(jq -er --arg tag "$TAG" --arg sha "$SHA" '
        .workflow_runs[]
        | select(.head_branch == $tag and .head_sha == $sha
                 and (.event == "push" or .event == "workflow_dispatch")
                 and .conclusion == "success")
        | .id' <<<"$body" 2>/dev/null || true)
    for id in "${ids[@]}"; do
        RUNS+=("$wf $id")
    done
    echo "$wf: ${#ids[@]} qualifying run(s) for $TAG at $SHA"
done <<<"$WORKFLOWS"

mkdir -p "$WORK/artifacts"
for entry in "${RUNS[@]}"; do
    read -r wf id <<<"$entry"
    body=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$id/artifacts?per_page=100" </dev/null 2>"$WORK/err") \
        || could_not "listing the artifacts of run $id failed: $(tr '\n' ' ' < "$WORK/err")"
    mapfile -t aids < <(jq -er '.artifacts[] | select(.expired | not) | .id' <<<"$body" 2>/dev/null || true)
    for aid in "${aids[@]}"; do
        gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/$aid/zip" </dev/null > "$WORK/$aid.zip" 2>"$WORK/err" \
            || could_not "downloading artifact $aid of run $id failed: $(tr '\n' ' ' < "$WORK/err")"
        mkdir -p "$WORK/artifacts/$wf.$id.$aid"
        unzip -q -o "$WORK/$aid.zip" -d "$WORK/artifacts/$wf.$id.$aid" \
            || could_not "artifact $aid of run $id is not a readable zip"
        rm -f "$WORK/$aid.zip"
    done
done

# Index every artifact file by its SHA-256.
declare -A FROM=()
while IFS= read -r -d '' f; do
    sum=$(sha256sum "$f" | cut -d' ' -f1)
    rel=${f#"$WORK/artifacts/"}
    FROM[$sum]=${rel%%/*}
done < <(find "$WORK/artifacts" -type f -print0)
echo "Indexed ${#FROM[@]} distinct artifact file(s) from ${#RUNS[@]} run(s)"

declare -A TRACED=() SUM=()
UNTRACED=()
CHECKSUMS=()
while IFS= read -r a; do
    [[ -n "$a" ]] || continue
    case "$a" in
        *.asc) continue ;;
        checksums-*.txt) CHECKSUMS+=("$a"); continue ;;
    esac
    sum=$(sha256sum "$ASSET_DIR/$a" | cut -d' ' -f1)
    SUM[$a]=$sum
    if [[ -n "${FROM[$sum]:-}" ]]; then
        TRACED[$a]=1
        echo "traced: $a (artifact ${FROM[$sum]})"
    elif [[ "$a" == "$SOURCE_NAME" ]]; then
        want=$(git -C "$REPO_DIR" archive --format=tar --prefix="fips-${VERSION}/" "$SHA" | sha256sum | cut -d' ' -f1) \
            || could_not "git archive of $SHA failed in $REPO_DIR"
        have=$(gunzip -c "$ASSET_DIR/$a" 2>/dev/null | sha256sum | cut -d' ' -f1) || have=unreadable
        if [[ "$want" == "$have" ]]; then
            TRACED[$a]=1
            echo "traced: $a (equals git archive of $SHA)"
        else
            UNTRACED+=("$a (its contents differ from git archive of $SHA)")
        fi
    else
        UNTRACED+=("$a (no artifact of a $TAG run has these bytes)")
    fi
done < <(find "$ASSET_DIR" -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort)

for c in "${CHECKSUMS[@]}"; do
    ok=1
    lines=0
    why=""
    while IFS= read -r line || [[ -n "$line" ]]; do
        lines=$((lines + 1))
        if [[ ! "$line" =~ ^([0-9a-f]{64})\ [\ *](.+)$ ]]; then
            ok=0; why="line $lines is not a sha256sum line"; break
        fi
        sum=${BASH_REMATCH[1]}
        name=${BASH_REMATCH[2]}
        if [[ -z "${TRACED[$name]:-}" ]]; then
            ok=0; why="it names $name, which is not a traced asset"; break
        fi
        if [[ "${SUM[$name]}" != "$sum" ]]; then
            ok=0; why="its hash for $name does not match the asset"; break
        fi
    done < "$ASSET_DIR/$c"
    if [[ $ok -eq 1 && $lines -gt 0 ]]; then
        echo "traced: $c (every line matches a traced asset)"
    else
        UNTRACED+=("$c (${why:-it is empty})")
    fi
done

if [[ ${#UNTRACED[@]} -gt 0 ]]; then
    echo "Provenance check FAILED: these assets are not traced to a CI build of $TAG:"
    printf '  %s\n' "${UNTRACED[@]}"
    echo "The key signs only bytes a successful CI run of $TAG built. If a package workflow run on $TAG"
    echo "failed or was cancelled after uploading, re-run it until it succeeds; its last step requests"
    echo "signing again. Otherwise the file did not come from CI: delete it from the release, or rebuild"
    echo "it with the package workflow on $TAG."
    exit 1
fi
echo "Provenance check PASSED: every asset traces to a CI build of $TAG at $SHA"
