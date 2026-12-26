#!/bin/bash
# Mixed-version interop harness: keep one commit's release binaries, with a
# manifest that says which build they are.
#
#   binaries.sh build <commit-ish>        build unless kept; print the directory
#   binaries.sh take <from-dir> <to-dir>  copy HEAD's binaries out of a build
#                                         made elsewhere, and write a manifest
#   binaries.sh check <dir>               do the binaries match the manifest?
#   binaries.sh --self-test               show the check refusing planted sets
#
# A directory holds fips, fipsctl, fipstop, fips-gateway and `manifest`:
#
#   commit=<40-hex commit>
#   version=<the commit's Cargo.toml version>
#   sha256 <binary> <sum>                 one line per binary
#
# The sums are what tells two builds apart. `fips --version` does not: a build
# from an export names no commit, so every one between two releases prints the
# same -dev version. A set whose sums do not match its manifest is built
# again, never used.
#
# Where a build is kept: a release (a commit whose version has no suffix) goes
# to $FIPS_CI_ARTIFACT_DIR/release-<version>-<sha12>/ when that variable is
# set, so one build serves every later run. Anything else, and everything when
# it is not set, goes to binaries/ under FIPS_INTEROP_RUNS_DIR (default: this
# directory). Two runs may build one commit at once: each builds in a
# directory of its own, and the first rename wins. A build that was killed
# leaves that directory, .build.*, behind; the next build in the same place
# removes any older than two hours.
#
# The source is `git archive` of the commit, so uncommitted changes are never
# in a build, and nothing is checked out or left registered as a worktree.
#
# stdout carries only the directory; progress goes to stderr.
# Exit: 0 done, 1 the build or the check failed, 2 bad usage.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SET=(fips fipsctl fipstop fips-gateway)
# shared_tmpdir
# shellcheck source=SCRIPTDIR/../lib/image-build.sh
source "$SCRIPT_DIR/../lib/image-build.sh"

say() { echo "binaries: $*" >&2; }

# write_manifest <dir> <commit> <version>: record the set in <dir>.
write_manifest() {
    local dir="$1" bin sum
    {
        echo "commit=$2"
        echo "version=$3"
        for bin in "${SET[@]}"; do
            sum="$(sha256sum "$dir/$bin")" || return 1
            echo "sha256 $bin ${sum%% *}"
        done
    } > "$dir/manifest"
}

# check_set <dir> [commit]: return 0 when every binary is there, executable
# and has the sum its manifest gives (and the manifest names <commit>).
check_set() {
    local dir="$1" want="${2:-}" bin sum kept
    if [ ! -s "$dir/manifest" ]; then
        say "$dir has no manifest"
        return 1
    fi
    if ! grep -qE '^commit=[0-9a-f]{40}$' "$dir/manifest" \
        || ! grep -qE '^version=[^ ]+$' "$dir/manifest"; then
        say "$dir: the manifest names no commit or version"
        return 1
    fi
    if [ -n "$want" ] && ! grep -qxF "commit=$want" "$dir/manifest"; then
        say "$dir: the manifest is for another commit than ${want:0:12}"
        return 1
    fi
    for bin in "${SET[@]}"; do
        kept="$(sed -n "s/^sha256 $bin //p" "$dir/manifest")"
        if [ ! -x "$dir/$bin" ] || [ -z "$kept" ]; then
            say "$dir: $bin is missing, or not in the manifest"
            return 1
        fi
        sum="$(sha256sum "$dir/$bin")" || return 1
        if [ "${sum%% *}" != "$kept" ]; then
            say "$dir: $bin is not the build the manifest records"
            return 1
        fi
    done
    return 0
}

# version_at <commit>: the version the commit's root Cargo.toml carries.
version_at() {
    local text
    text="$(git -C "$REPO_ROOT" show "$1:Cargo.toml")" || return 1
    text="$(sed -n 's/^version = "\(.*\)"$/\1/p' <<<"$text")"
    [ -n "$text" ] || return 1
    echo "${text%%$'\n'*}"
    return 0
}

# build_set <commit-ish>: print the directory holding its binaries, building
# them first unless a kept set passes the check.
build_set() {
    local commit version root dir work
    if ! commit="$(git -C "$REPO_ROOT" rev-parse --verify --quiet "$1^{commit}")"; then
        say "'$1' names no commit in this checkout"
        return 1
    fi
    if ! version="$(version_at "$commit")"; then
        say "${commit:0:12} has no version in Cargo.toml"
        return 1
    fi
    root="${FIPS_INTEROP_RUNS_DIR:-$SCRIPT_DIR}/binaries"
    dir="$root/build-$version-${commit:0:12}"
    if [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        root="${FIPS_CI_ARTIFACT_DIR:-$root}"
        dir="$root/release-$version-${commit:0:12}"
    fi
    if [ -d "$dir" ] && check_set "$dir" "$commit"; then
        say "reusing $version (${commit:0:12}) from $dir"
        echo "$dir"
        return 0
    fi
    work="$(shared_tmpdir --sweep "$root" .build)" || return 1
    say "building $version (${commit:0:12}); the output is in $work/build.log until it is done"
    if ! compile "$commit" "$work"; then
        say "building $version (${commit:0:12}) failed:"
        tail -n 40 "$work/build.log" >&2 || true
        rm -rf "$work"
        return 1
    fi
    write_manifest "$work/set" "$commit" "$version"
    # A set that failed the check is moved aside whole before the rename, so
    # a reader never sees half of each.
    if [ -d "$dir" ] && ! check_set "$dir" "$commit" 2>/dev/null; then
        mv -T "$dir" "$work/refused" 2>/dev/null || true
    fi
    mv -T "$work/set" "$dir" 2>/dev/null || say "another run kept this build first; using that one"
    rm -rf "$work"
    check_set "$dir" "$commit" || return 1
    echo "$dir"
}

# compile <commit> <work>: build the commit's four binaries into <work>/set.
# The target directory is named here, so an exported CARGO_TARGET_DIR or
# CARGO_BUILD_TARGET cannot send them somewhere else, and git is kept from
# finding the checkout around <work>, whose commit is not the one being built.
compile() {
    local commit="$1" work="$2" bin args=()
    [ -z "${CARGO_BUILD_JOBS:-}" ] || args=(--jobs "$CARGO_BUILD_JOBS")
    for bin in "${SET[@]}"; do args+=(--bin "$bin"); done
    mkdir -p "$work/src" "$work/set"
    git -C "$REPO_ROOT" archive "$commit" | tar -x -C "$work/src" || return 1
    (
        cd "$work/src" \
            && unset CARGO_BUILD_TARGET \
            && GIT_CEILING_DIRECTORIES="$work" CARGO_TARGET_DIR="$work/target" \
                cargo build --release --locked "${args[@]}"
    ) > "$work/build.log" 2>&1 || return 1
    for bin in "${SET[@]}"; do
        cp "$work/target/release/$bin" "$work/set/$bin" || return 1
    done
}

# take_set <from> <to>: copy HEAD's binaries from a build made by the caller.
# The caller vouches that <from> is HEAD's; the manifest then pins it.
take_set() {
    local from="$1" to="$2" bin commit version
    commit="$(git -C "$REPO_ROOT" rev-parse 'HEAD^{commit}')"
    version="$(version_at "$commit")"
    mkdir -p "$to"
    for bin in "${SET[@]}"; do
        if [ ! -x "$from/$bin" ]; then
            say "$from has no $bin"
            return 1
        fi
        cp "$from/$bin" "$to/$bin"
    done
    write_manifest "$to" "$commit" "$version"
    check_set "$to" "$commit"
}

# self_test: the check on a sound set and on each way a set can be wrong.
self_test() {
    local dir bin bad=0 commit other
    commit="$(printf '%040d' 1)"
    other="$(printf '%040d' 2)"
    dir="$(mktemp -d)"
    # shellcheck disable=SC2064  # the path is fixed now
    trap "rm -rf '$dir'" EXIT
    plant() {
        rm -rf "${dir:?}/set"
        mkdir "$dir/set"
        for bin in "${SET[@]}"; do
            echo "build of $bin" > "$dir/set/$bin"
            chmod +x "$dir/set/$bin"
        done
        write_manifest "$dir/set" "$commit" 1.2.3-dev
    }
    expect() {
        local name="$1" want="$2" got=refused
        check_set "$dir/set" "${3:-}" 2>/dev/null && got=accepted
        [ "$got" = "$want" ] && return 0
        say "self-test WRONG: $name: expected $want, got $got"
        bad=1
    }
    plant; expect "a sound set" accepted "$commit"
    plant; expect "another commit's set" refused "$other"
    plant; echo "another build of fips" > "$dir/set/fips"; expect "a swapped binary" refused "$commit"
    plant; rm "$dir/set/fipsctl"; expect "a missing binary" refused "$commit"
    plant; chmod -x "$dir/set/fips"; expect "a binary that cannot run" refused "$commit"
    plant; rm "$dir/set/manifest"; expect "no manifest" refused "$commit"
    plant; sed -i '/fipstop/d' "$dir/set/manifest"; expect "a binary not in the manifest" refused "$commit"
    plant; sed -i 's/^commit=.*/commit=unknown/' "$dir/set/manifest"; expect "no commit" refused
    [ "$bad" -eq 0 ] && say "self-test passed, 8 cases"
    return "$bad"
}

case "${1:-}:$#" in
    build:2) build_set "$2" ;;
    take:3) take_set "$2" "$3" ;;
    check:2) check_set "$2" ;;
    --self-test:1) self_test ;;
    *)
        echo "Usage: $0 build <commit-ish> | take <from-dir> <to-dir> | check <dir> | --self-test" >&2
        exit 2
        ;;
esac
