#!/usr/bin/env bash
# Work out what a run of the Windows installer checks tests.
#
# Fetches the zips under test, checks each release's zip against that
# release's checksums file, and that file's signature where the release is
# signed, derives the version string each fips.exe must print, and chooses the
# cases and the expectations that depend on the two versions. Every version
# boundary the checks know is in this script. Run by
# .github/workflows/windows-installer-checks.yml; it needs gh, jq, git and
# gpg, and changes nothing outside the output directory.
#
# Read from the environment:
#   NEW_SOURCE         where the new version's zip comes from:
#                        release  the published zip of the tag in NEW
#                        run      the artifact of the Windows Package run
#                                 whose ID is in NEW
#                        build    this checkout, which the workflow builds
#                                 itself; NEW stays empty
#   NEW                the tag or run ID
#   OLD_TAG            the published release to upgrade from
#   EXPECT_VERSION     optional: the version string to require of the new
#                      fips.exe in place of the derived one. A wrong one shows
#                      that the checks can fail
#   ZIPS_DIR           output directory: new/<zip> (not for a build) and
#                      old/<zip>
#   GITHUB_REPOSITORY  the repository, owner/name
#   GITHUB_OUTPUT      where the outputs go; standard output when unset
#
# Exit status: 0 resolved; 1 the request or a downloaded file is refused; 2 a
# tool, GitHub or a file could not be used.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck source=packaging/signing/lib.sh
. "$ROOT/packaging/signing/lib.sh"

# The first release that reads nothing under \etc\fips, whose service exits
# when stopped with a TUN, and whose behaviour these checks describe.
FIRST_CHECKED=0.6.0
# The first release whose installer stops a running service itself.
FIRST_STOPPING=0.6.1

NEW_SOURCE=${NEW_SOURCE:-}
NEW=${NEW:-}
OLD_TAG=${OLD_TAG:-}
EXPECT_VERSION=${EXPECT_VERSION:-}
ZIPS_DIR=${ZIPS_DIR:?set ZIPS_DIR}
REPO=${GITHUB_REPOSITORY:?set GITHUB_REPOSITORY}
TAG_RE='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'

# Print a message and stop: refuse with status 1, fail with status 2.
refuse() { echo "resolve: $*" >&2; exit 1; }
fail() { echo "resolve: $*" >&2; exit 2; }

# Whether version $1 is older than version $2, by MAJOR.MINOR.PATCH alone: a
# development version or a release candidate counts as its release.
older() {
    local -a a b
    local i
    IFS=. read -r -a a <<<"${1%%[-+]*}"
    IFS=. read -r -a b <<<"${2%%[-+]*}"
    for i in 0 1 2; do
        if (( 10#${a[i]} != 10#${b[i]} )); then
            (( 10#${a[i]} < 10#${b[i]} ))
            return
        fi
    done
    return 1
}

# Print the workspace version, the first version line, of a Cargo.toml on
# standard input.
cargo_version() {
    local version
    version=$(sed -n 's/^version = "\([^"]*\)".*/\1/p' | sed -n 1p)
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+].*)?$ ]] || return 1
    printf '%s\n' "$version"
    return 0
}

# Print the version of the tree at commit $1.
version_at() {
    gh api "repos/$REPO/contents/Cargo.toml?ref=$1" \
        -H 'Accept: application/vnd.github.raw' | cargo_version
}

# Print what fips --version calls version $1 built from commit $2.
version_text() { printf '%s (rev %s)\n' "$1" "${2:0:10}"; }

# Download tag $1's Windows zip and checksums file to $2/ and check them.
fetch_release() {
    local tag=$1 dir=$2 zip="fips-${1#v}-windows-x86_64.zip" sums=checksums-windows.txt
    local listed got signed=0 home=""
    mkdir -p "$dir" "$WORK/$tag"
    gh release download "$tag" --repo "$REPO" --dir "$WORK/$tag" \
        --pattern "$zip" --pattern "$sums" --pattern "$sums.asc" \
        || fail "could not download the Windows files of release $tag"
    [[ -f "$WORK/$tag/$zip" && -f "$WORK/$tag/$sums" ]] \
        || refuse "release $tag has no $zip or no $sums"

    bash "$ROOT/packaging/signing/tag-signed.sh" "$tag" || signed=$?
    case $signed in
        0)
            sig_new_home home || fail "could not create a gpg home"
            sig_import_keys "$home" || fail "could not import the release key"
            sig_check "$home" "$SIG_PIN" "$WORK/$tag/$sums.asc" "$WORK/$tag/$sums" \
                || refuse "the signature of $tag's $sums: $SIG_REASON"
            echo "$tag: $sums is signed by the release key" ;;
        1) ;;
        *) fail "could not tell whether $tag is signed" ;;
    esac

    listed=$(awk -v name="$zip" '$2 == name || $2 == "*" name { print $1 }' "$WORK/$tag/$sums")
    [[ "$listed" =~ ^[0-9a-f]{64}$ ]] || refuse "$tag's $sums does not list $zip exactly once"
    got=$(sha256sum "$WORK/$tag/$zip" | cut -d' ' -f1)
    [[ "$got" == "$listed" ]] || refuse "$zip is $got, and $tag's $sums says $listed"
    mv "$WORK/$tag/$zip" "$dir/"
}

# Download the zip that package-windows.yml run $1 built to $2/, and print the
# commit it was built from as the last line.
fetch_run() {
    local id=$1 dir=$2 run path event conclusion repo sha
    local -a zips
    run=$(gh api "repos/$REPO/actions/runs/$id") || fail "could not read run $id"
    IFS=$'\t' read -r path event conclusion repo sha < <(jq -r \
        '[.path, .event, .conclusion // "none", .head_repository.full_name, .head_sha] | @tsv' <<<"$run")
    [[ "${path%%@*}" == .github/workflows/package-windows.yml ]] \
        || refuse "run $id is of $path, not of package-windows.yml"
    [[ "$conclusion" == success ]] || refuse "run $id did not succeed (conclusion: $conclusion)"
    # A pull request's run builds a merge commit, which the run does not name.
    [[ "$event" != pull_request && "$repo" == "$REPO" ]] \
        || refuse "run $id is a $event run of $repo; use a push or a manual run of $REPO"
    mkdir -p "$dir" "$WORK/run"
    gh run download "$id" --repo "$REPO" --dir "$WORK/run" --pattern '*_x86_64_windows' >&2 \
        || fail "could not download run $id's artifact, which GitHub keeps for 30 days"
    mapfile -t zips < <(find "$WORK/run" -type f -name 'fips-*-windows-x86_64.zip')
    [[ ${#zips[@]} -eq 1 ]] || refuse "run $id has ${#zips[@]} Windows zips, not one"
    mv "${zips[0]}" "$dir/" || fail "could not move ${zips[0]##*/}"
    printf '%s\n' "$sha"
    return 0
}

# Print the commit a release tag names.
tag_commit() { gh api "repos/$REPO/commits/refs/tags/$1" --jq .sha; }

[[ "$OLD_TAG" =~ $TAG_RE ]] || refuse "the old version '$OLD_TAG' is not a release tag such as v0.6.0"
case "$NEW_SOURCE" in
    release) [[ "$NEW" =~ $TAG_RE ]] || refuse "the new version '$NEW' is not a release tag such as v0.6.0" ;;
    run) [[ "$NEW" =~ ^[0-9]+$ ]] || refuse "'$NEW' is not a workflow run ID" ;;
    build) [[ -z "$NEW" ]] || refuse "a build takes the ref the workflow is run from, so leave '$NEW' out" ;;
    *) refuse "the new version comes from release, run or build, not '$NEW_SOURCE'" ;;
esac
[[ "$NEW" != "$OLD_TAG" ]] || refuse "$OLD_TAG is both the new version and the old one"
for tool in gh jq git sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done
sig_require_gpg || exit 2

WORK=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/win-checks.XXXXXXXX")
trap 'sig_cleanup; rm -rf "$WORK"' EXIT
# A revocation published after this ref was cut is honoured too.
cd "$ROOT"
sig_common_opt --default-branch-key
sig_resolve_keyring || exit 2

old_sha=$(tag_commit "$OLD_TAG") || fail "could not read tag $OLD_TAG"
old_version=$(version_at "$old_sha") || fail "could not read $OLD_TAG's version"
fetch_release "$OLD_TAG" "$ZIPS_DIR/old"

case "$NEW_SOURCE" in
    release)
        new_sha=$(tag_commit "$NEW") || fail "could not read tag $NEW"
        fetch_release "$NEW" "$ZIPS_DIR/new"
        from="release $NEW" ;;
    run)
        new_sha=$(fetch_run "$NEW" "$ZIPS_DIR/new")
        from="Windows Package run $NEW" ;;
    build)
        new_sha=$(git rev-parse HEAD) || fail "could not read this checkout's commit"
        from="a build of this checkout" ;;
esac
if [[ "$NEW_SOURCE" == build ]]; then
    new_version=$(cargo_version < "$ROOT/Cargo.toml") || fail "could not read this checkout's version"
else
    new_version=$(version_at "$new_sha") || fail "could not read the version at $new_sha"
fi

if older "$new_version" "$FIRST_CHECKED"; then
    refuse "these checks describe v$FIRST_CHECKED and later, and the new version is $new_version"
fi
if older "$new_version" "$old_version" || [[ "$new_sha" == "$old_sha" ]]; then
    refuse "$new_version ($new_sha) is not an upgrade from $OLD_TAG"
fi

installer_stops=true
if older "$new_version" "$FIRST_STOPPING"; then installer_stops=false; fi
# Releases before v0.6.0 read \etc\fips, and hang when stopped with a TUN.
old_legacy=false
if older "$old_version" "$FIRST_CHECKED"; then old_legacy=true; fi

cases=('fresh none' 'legacy none' 'keyrefusal none' 'upgrade none' 'upgrade literal'
    'upgrade steps' 'repoint none' 'docs none')
left_out=()
if [[ "$installer_stops" == true ]]; then
    cases+=('upgrade running')
else
    left_out+=("upgrade running: $new_version's installer does not stop a running service")
fi
etc_cases=('upgrade etcpeers' 'keymove notes' 'keymove repoint' 'keymove keyonly' 'keymove inplace')
if [[ "$old_legacy" == true ]]; then
    cases+=("${etc_cases[@]}")
else
    left_out+=("upgrade etcpeers and every keymove: $OLD_TAG does not run from \\etc\\fips")
fi

expect=$(version_text "$new_version" "$new_sha")
if [[ -n "$EXPECT_VERSION" ]]; then
    echo "requiring '$EXPECT_VERSION' of the new fips.exe in place of '$expect'"
    expect=$EXPECT_VERSION
fi
[[ "$expect" != *$'\n'* ]] || refuse "the expected version must be one line"

{
    echo "expect_version=$expect"
    echo "old_version=$(version_text "$old_version" "$old_sha")"
    echo "installer_stops=$installer_stops"
    echo "old_stop_hangs=$old_legacy"
    printf 'cases=%s\n' "$(printf '%s\n' "${cases[@]}" \
        | jq -Rnc '[inputs | split(" ") | {mode: .[0], variant: .[1]}]')"
} >> "${GITHUB_OUTPUT:-/dev/stdout}"

{
    echo "New: $from, commit $new_sha, must print \`$expect\`"
    echo
    echo "Old: release $OLD_TAG, commit $old_sha"
    echo
    echo "The new installer stops a running service: $installer_stops. The old service hangs when stopped with a TUN: $old_legacy."
    echo
    for line in "${left_out[@]}"; do echo "- Left out, $line"; done
    echo
    echo '```text'
    (cd "$ZIPS_DIR" && find . -name '*.zip' -exec sha256sum {} +)
    echo '```'
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
