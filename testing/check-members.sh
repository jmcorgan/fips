#!/bin/bash
# ── Per-member build check ──────────────────────────────────────────────────
# Builds each workspace member on its own, with `cargo check -p <member>`, so
# that every member compiles under its own feature resolution.
#
# A workspace-wide build unifies dependency features across members, so one
# member's features can stand in for another's. The shared entries in the
# top-level [workspace.dependencies] turn their default features off, because
# fips-core builds without std and a member cannot turn off defaults the
# workspace leaves on. A member that inherits one of them and needs its
# defaults must write `default-features = true`; one that forgets still builds
# in the workspace, because fips-mesh turns the defaults on for everyone, and
# fails only when built alone. This check builds it alone.
#
# The member list is read from `cargo metadata`, so a crate added under
# crates/ is checked without an edit here. Run from anywhere in the tree.
#
# Usage: testing/check-members.sh
#
# Exit 0 = every member builds alone. Exit 1 = at least one does not; each is
# named. Exit 2 = the check could not run (no cargo or jq, cargo metadata
# failed, or it listed no members); never a pass.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

cant() {
    echo "check-members: $*; nothing was checked" >&2
    exit 2
}

command -v cargo >/dev/null || cant "cargo not found"
command -v jq >/dev/null || cant "jq not found"
cd "$PROJECT_ROOT" || cant "cannot enter $PROJECT_ROOT"

meta=$(cargo metadata --locked --no-deps --format-version 1) || cant "cargo metadata failed"
mapfile -t members < <(jq -r '.workspace_members as $m | .packages[] | select(.id as $i | $m | index($i)) | .name' <<<"$meta" | sort)
(( ${#members[@]} > 0 )) || cant "cargo metadata listed no workspace members"

failed=()
for name in "${members[@]}"; do
    echo "check-members: cargo check -p $name"
    if ! cargo check --locked -p "$name" 2>&1; then
        failed+=("$name")
    fi
done

if (( ${#failed[@]} > 0 )); then
    echo "check-members: FAIL: ${failed[*]} did not build on its own" >&2
    echo "check-members: an inherited workspace dependency may need" \
        "\`default-features = true\` in that member's manifest" >&2
    exit 1
fi
echo "check-members: all ${#members[@]} workspace members build on their own: ${members[*]}"
exit 0
