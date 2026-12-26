#!/bin/bash
# Mixed-version interop harness: build three Docker images, one per git ref.
#
# Given three git refs, this script builds the FIPS daemon from each ref and
# produces three distinct Docker images:
#
#   fips-interop:a   <- ref A  ("version under test")
#   fips-interop:b   <- ref B  ("parent")
#   fips-interop:c   <- ref C  ("release")
#
# The repository is FIPS_INTEROP_IMAGE (default: FIPS_INTEROP_NAME, whose
# default is fips-interop); see names.sh.
#
# It deliberately does NOT reuse the fips-test:latest tag — that tag is owned
# by the flake-lab and the static suite, which bake a single binary set for
# all nodes. This harness needs a different binary set per node, so each ref
# gets its own tag.
#
# Mechanism:
#   1. For each ref, `git worktree add --detach` a temp checkout of this repo.
#   2. `cargo build --release` the four binaries in that worktree.
#   3. Copy fips/fipsctl/fipstop/fips-gateway into a per-ref build context.
#   4. `docker build` that context with the testing/docker Dockerfile, tagging
#      <image>:<slot>.
#   5. Remove the temp worktree.
#
# The harness reuses the testing/docker/Dockerfile (and its entrypoint.sh,
# resolv.conf), so the runtime environment is identical to the static and
# rekey suites — only the daemon binaries differ between the three images.
#
# Idempotent and safe to re-run: each invocation rebuilds all three images
# from scratch and cleans up its worktrees, including stale worktrees from a
# previous interrupted run.
#
# Usage:
#   ./build-images.sh <ref-a> <ref-b> <ref-c>
#   ./build-images.sh --binaries <dir-a> <dir-b> <dir-c>
#
# With --binaries nothing is compiled: each argument is a directory
# binaries.sh kept or took, whose manifest is checked again and says which
# commit the slot is. compat.sh builds its images this way. They belong to one
# run, so they carry the CI labels, where the default's fixed tags do not.
#
# Example (the motivating run):
#   ./build-images.sh fix/fsp-rekey-overlapping-epoch 79975d72 v0.3.0
#
# Environment:
#   FIPS_INTEROP_KEEP_WORKTREES=1   Keep temp worktrees after build (debug).
#   CARGO_BUILD_JOBS=N              Passed through to cargo if set.
#   FIPS_INTEROP_RUNS_DIR=DIR       Root for harness scratch dirs (.build/,
#                                   .stress-runs/, generated-configs/). When
#                                   unset, falls back to in-tree paths under
#                                   testing/interop/ and prints a warning to
#                                   stderr; set it to a path outside the
#                                   source tree to keep generated artefacts
#                                   out of the checkout.
#   FIPS_INTEROP_IMAGE=REPO         Image repository (default: the run name,
#   FIPS_INTEROP_NAME=NAME          default fips-interop). A repository
#                                   other than fips-interop keeps its
#                                   worktrees and refs.env under
#                                   .build/images/<repo>/, so two builds
#                                   under different repositories do not
#                                   share them.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
DOCKER_CTX_SRC="$REPO_ROOT/testing/docker"

# ── Scratch-dir root ─────────────────────────────────────────────────
#
# FIPS_INTEROP_RUNS_DIR controls where the harness writes its scratch
# directories (.build/, .stress-runs/, generated-configs/). When unset
# we fall back to in-tree paths under testing/interop/ and warn the
# operator, so the warning fires exactly once per invocation. When a
# parent script has already warned it exports _FIPS_INTEROP_WARNED=1
# to suppress duplicate warnings in child scripts.
if [[ -n "${FIPS_INTEROP_RUNS_DIR:-}" ]]; then
    RUNS_BASE="$FIPS_INTEROP_RUNS_DIR"
    mkdir -p "$RUNS_BASE"
else
    RUNS_BASE="$SCRIPT_DIR"
    if [[ -z "${_FIPS_INTEROP_WARNED:-}" ]]; then
        echo >&2 "WARNING: FIPS_INTEROP_RUNS_DIR not set; harness output will be written under the source tree at $RUNS_BASE. Set FIPS_INTEROP_RUNS_DIR to a path outside the source tree to avoid this."
        export _FIPS_INTEROP_WARNED=1
    fi
fi

# shellcheck source=SCRIPTDIR/names.sh
source "$SCRIPT_DIR/names.sh"
interop_names
# CI_LABELS and CI_BUILD_PROXY.
# shellcheck source=SCRIPTDIR/../lib/image-build.sh
source "$SCRIPT_DIR/../lib/image-build.sh"

# Per-ref tag slots. Order matters: slot[i] <- ref[i].
SLOTS=(a b c)

# ── Args ─────────────────────────────────────────────────────────────

FROM_BINARIES=0
if [ "${1:-}" = "--binaries" ]; then
    FROM_BINARIES=1
    shift
fi
if [ "$#" -ne 3 ]; then
    echo "Usage: $0 [--binaries] <ref-a> <ref-b> <ref-c>" >&2
    echo "" >&2
    echo "  ref-a  version under test       -> $INTEROP_IMAGE:a" >&2
    echo "  ref-b  parent / comparison      -> $INTEROP_IMAGE:b" >&2
    echo "  ref-c  release baseline         -> $INTEROP_IMAGE:c" >&2
    exit 1
fi

REFS=("$1" "$2" "$3")

# ── Preflight ────────────────────────────────────────────────────────

if ! docker info >/dev/null 2>&1; then
    echo "ERROR: Docker daemon is not reachable" >&2
    exit 2
fi

if [ "$FROM_BINARIES" -eq 0 ] && ! command -v cargo >/dev/null 2>&1; then
    echo "ERROR: cargo not found on PATH" >&2
    exit 2
fi

# With --binaries the ref shown for a slot is its version, and the commit
# comes from the manifest, which binaries.sh has just matched to the files.
SHAS=()
COMMITS=()
DIRS=()
for i in 0 1 2; do
    ref="${REFS[$i]}"
    if [ "$FROM_BINARIES" -eq 1 ]; then
        if ! bash "$SCRIPT_DIR/binaries.sh" check "$ref"; then
            echo "ERROR: '$ref' does not hold a checked set of binaries" >&2
            exit 2
        fi
        DIRS+=("$ref")
        REFS[i]="v$(sed -n 's/^version=//p' "$ref/manifest")"
        SHAS+=("$(sed -n 's/^commit=\(.\{12\}\).*/\1/p' "$ref/manifest")")
        continue
    fi
    if ! git -C "$REPO_ROOT" rev-parse --verify --quiet "${ref}^{commit}" >/dev/null; then
        echo "ERROR: git ref '$ref' does not resolve to a commit" >&2
        exit 2
    fi
    # Peel to the commit: an annotated tag's own name resolves to the tag
    # object, which is not what was built. The commit is what is checked out
    # later: a branch can move while the slots before it are built.
    COMMITS+=("$(git -C "$REPO_ROOT" rev-parse "${ref}^{commit}")")
    SHAS+=("$(git -C "$REPO_ROOT" rev-parse --short "${COMMITS[i]}")")
done

# ── Worktree + build-context scratch space ───────────────────────────

WORK_BASE="$BUILD_BASE"
mkdir -p "$WORK_BASE"

# Track worktree paths for cleanup.
CREATED_WORKTREES=()

cleanup() {
    [ "$FROM_BINARIES" -eq 0 ] || return 0
    if [ "${FIPS_INTEROP_KEEP_WORKTREES:-}" = "1" ]; then
        echo ""
        echo "FIPS_INTEROP_KEEP_WORKTREES=1 — leaving worktrees in place:"
        for wt in "${CREATED_WORKTREES[@]:-}"; do
            [ -n "$wt" ] && echo "  $wt"
        done
        return
    fi
    for wt in "${CREATED_WORKTREES[@]:-}"; do
        [ -n "$wt" ] || continue
        if [ -d "$wt" ]; then
            git -C "$REPO_ROOT" worktree remove --force "$wt" 2>/dev/null \
                || rm -rf "$wt"
        fi
    done
    git -C "$REPO_ROOT" worktree prune 2>/dev/null || true
}
trap cleanup EXIT

# Prune any stale interop worktrees from a prior interrupted run before we
# start, so re-running the script is clean.
[ "$FROM_BINARIES" -eq 1 ] || git -C "$REPO_ROOT" worktree prune 2>/dev/null || true

# ── Per-ref build ────────────────────────────────────────────────────

# compile_ref <slot> <commit>: build the four binaries from it in a fresh
# worktree, and set BIN_DIR to where they are.
compile_ref() {
    local slot="$1" commit="$2"
    local wt="$WORK_BASE/worktree-$slot"

    # Fresh worktree per build (remove a stale one first).
    if [ -d "$wt" ]; then
        git -C "$REPO_ROOT" worktree remove --force "$wt" 2>/dev/null \
            || rm -rf "$wt"
    fi
    git -C "$REPO_ROOT" worktree add --detach "$wt" "$commit"
    CREATED_WORKTREES+=("$wt")

    local cargo_jobs_arg=()
    if [ -n "${CARGO_BUILD_JOBS:-}" ]; then
        cargo_jobs_arg=(--jobs "$CARGO_BUILD_JOBS")
    fi
    # The target directory is named here because the copy below reads it: an
    # exported CARGO_TARGET_DIR would send the binaries somewhere else.
    (
        cd "$wt"
        unset CARGO_BUILD_TARGET
        CARGO_TARGET_DIR="$wt/target" cargo build --release "${cargo_jobs_arg[@]}" \
            --bin fips --bin fipsctl --bin fipstop --bin fips-gateway
    )
    BIN_DIR="$wt/target/release"
}

# build_one <index>: make the image of slot <index>.
build_one() {
    local slot="${SLOTS[$1]}" ref="${REFS[$1]}" sha="${SHAS[$1]}"
    local ctx="$WORK_BASE/ctx-$slot"
    local labels=()

    echo ""
    echo "=== Building slot '$slot'  ref='$ref'  sha=$sha ==="

    if [ "$FROM_BINARIES" -eq 1 ]; then
        BIN_DIR="${DIRS[$1]}"
        labels=("${CI_LABELS[@]}")
    else
        compile_ref "$slot" "${COMMITS[$1]}"
    fi

    # Assemble a build context: the testing/docker Dockerfile + support
    # files from the MAIN checkout, with the per-ref binaries layered in.
    rm -rf "$ctx"
    mkdir -p "$ctx"
    cp "$DOCKER_CTX_SRC/Dockerfile"    "$ctx/Dockerfile"
    cp "$DOCKER_CTX_SRC/entrypoint.sh" "$ctx/entrypoint.sh"
    cp "$DOCKER_CTX_SRC/resolv.conf"   "$ctx/resolv.conf"
    for bin in fips fipsctl fipstop fips-gateway; do
        cp "$BIN_DIR/$bin" "$ctx/$bin"
        chmod +x "$ctx/$bin"
    done

    # The shared Dockerfile COPYs the native datagram API's example programs,
    # which are cargo examples that older refs do not carry and no interop
    # check runs: these images exercise the wire between daemon versions. The
    # cargo invocation above names only the four bins for that reason. Stage a
    # stub for each so the image still builds, and so anything that does reach
    # for one says why it is not there.
    for example in native-echo native-surface; do
        printf '%s\n' \
            '#!/bin/sh' \
            "echo \"$example is not built into interop images\" >&2" \
            'exit 1' > "$ctx/$example"
        chmod +x "$ctx/$example"
    done

    docker build "${labels[@]}" "${CI_BUILD_PROXY[@]}" \
        --label "fips.interop.slot=$slot" \
        --label "fips.interop.ref=$ref" \
        --label "fips.interop.sha=$sha" \
        -t "$INTEROP_IMAGE:$slot" \
        "$ctx"

    # The worktree is large (target/ dir); remove it now rather than at
    # exit so peak disk use stays at one worktree, not three.
    if [ "${FIPS_INTEROP_KEEP_WORKTREES:-}" != "1" ]; then
        if [ "$FROM_BINARIES" -eq 0 ]; then
            git -C "$REPO_ROOT" worktree remove --force "$WORK_BASE/worktree-$slot" 2>/dev/null \
                || rm -rf "$WORK_BASE/worktree-$slot"
        fi
        rm -rf "$ctx"
    fi

    echo "=== Built $INTEROP_IMAGE:$slot  ($ref @ $sha) ==="
}

# Record the ref->sha mapping so the driver and README can report what
# actually ran. Written before the builds so a partial failure still
# leaves a breadcrumb.
MANIFEST="$REFS_ENV"
{
    echo "# Generated by build-images.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    for i in 0 1 2; do
        slot="${SLOTS[$i]}"
        ref="${REFS[$i]}"
        sha="${SHAS[$i]}"
        upper="$(echo "$slot" | tr '[:lower:]' '[:upper:]')"
        echo "INTEROP_REF_${upper}=$ref"
        echo "INTEROP_SHA_${upper}=$sha"
    done
} > "$MANIFEST"

for i in 0 1 2; do
    build_one "$i"
done

echo ""
echo "=== All three interop images built ==="
docker image ls --filter "reference=$INTEROP_IMAGE" \
    --format 'table {{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.CreatedSince}}'
echo ""
echo "Ref manifest: $MANIFEST"
cat "$MANIFEST"
[ "$FROM_BINARIES" -eq 0 ] || exit 0
echo ""
if [ "$INTEROP_IMAGE" = "$INTEROP_DEFAULT_NAME" ]; then
    echo "Next: bash testing/interop/interop-test.sh"
else
    echo "Next: FIPS_INTEROP_IMAGE=$INTEROP_IMAGE bash testing/interop/interop-test.sh"
fi
