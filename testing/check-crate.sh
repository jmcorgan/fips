#!/bin/bash
# ── Crate publication check ─────────────────────────────────────────────────
# Checks that the workspace's crates would publish to crates.io, without
# publishing anything. Two crates are published, together and at one version:
# fips-core, the protocol core, and fips-mesh, which requires exactly that
# version of it. crate.yml runs this on every push to maint and master and on
# every v* tag, and its publish job runs only after this passes.
#
# What it checks:
#   0. The workspace members cargo would publish (no `publish = false`) are
#      exactly the crates in CRATES below, so a new publishable crate, or one
#      that stops being publishable, fails here instead of being published or
#      dropped silently.
#   1. Versions. On a tag each crate's version matches it: v0.5.3 needs 0.5.3,
#      v0.5.3-rc1 needs 0.5.3-rc.1. Always, a crate's requirement on another
#      crate in the list is that crate's exact version (`=0.6.0-dev`), so a
#      loosened requirement or a pin left at another branch's version fails.
#      The metadata is read with dependencies resolved (no `--no-deps`): a pin
#      that does not match fips-core's version leaves the workspace unable to
#      resolve, which `--no-deps` does not notice.
#   2. Metadata, per crate. A description and a licence, which crates.io
#      requires at upload while the dry run only warns. At most five keywords,
#      each at most 20 characters of ASCII letters, digits, `-`, `_` or `+` and
#      starting with a letter or digit (crates.io's crates_io_database keyword
#      rule), and at most five categories, each one of crates.io's category
#      slugs (fetched from crates.io). And `test-hooks`, the internal test
#      feature, is not reachable from a dependent: no crate's normal
#      dependency on another crate in the list enables it, and no crate's
#      default features reach it.
#   3. `cargo publish --workspace --dry-run --locked` packages both crates and
#      builds each from its unpacked copy. fips-mesh is built against the
#      packaged fips-core through a temporary local registry, so the pair is
#      checked before fips-core is on crates.io. Crates with
#      `publish = false` are skipped. Nothing is uploaded.
#   4. Each .crate is under crates.io's 10 MiB upload limit.
#   5. Each crate's library unit tests pass when run from its unpacked .crate,
#      in publication order, on the toolchain rust-toolchain.toml names
#      (exported as RUSTUP_TOOLCHAIN, because the unpacked copies are outside
#      the repository). A packaged lock names the crates before it in the list
#      from crates.io, where the version being checked does not exist yet, so
#      those entries lose their `source` and `checksum` lines and are patched
#      to the unpacked copies; `--locked` still holds every other package.
#      This is the only check that catches a file the package's tests need
#      but its normal build does not: the dry run builds without tests, so a
#      test-only file left out of `include` passes step 3 and fails here.
#
# WHAT THIS DOES NOT COVER, so a green run is not read as "the publish will
# succeed": the trusted publisher and the token's scope over both crates,
# ownership of the crate names, the upload order and cargo's wait for
# fips-core to appear in the index before fips-mesh is uploaded, and anything
# crates.io decides only at upload (a version already published, its rate
# limits). Those are exercised only by the real publish. Nor does it catch a
# file left out of `include` that neither the build nor any lib test reads.
#
# Usage: testing/check-crate.sh [--allow-dirty] [<git ref>]
#   <git ref> defaults to $GITHUB_REF; a refs/tags/v* ref turns on the tag
#   version check. --allow-dirty passes through to cargo, for a local run on
#   an uncommitted tree.
#
# Exit 0 = clean. Exit 1 = a check failed. Exit 2 = the check could not run
# (no cargo or jq, crates.io unreachable, a .crate missing); never treated
# as a pass.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# The published crates in publication order: each after every listed crate it
# depends on. crates.io's `fips` is an unrelated crate, hence `fips-mesh`.
CRATES=(fips-core fips-mesh)
MAX_BYTES=$((10 * 1024 * 1024))
UA="fips-crate-check (https://github.com/jmcorgan/fips)"

cant() {
    echo "check-crate: $*; cannot verify the crates" >&2
    exit 2
}

fail() {
    echo "check-crate: FAIL: $*" >&2
    exit 1
}

DIRTY=()
REF="${GITHUB_REF:-}"
for arg in "$@"; do
    case "$arg" in
        --allow-dirty) DIRTY=(--allow-dirty) ;;
        -*) echo "check-crate: unknown option $arg" >&2; exit 2 ;;
        *) REF="$arg" ;;
    esac
done

command -v cargo >/dev/null || cant "cargo not found"
command -v jq >/dev/null || cant "jq not found"
command -v curl >/dev/null || cant "curl not found"
cd "$PROJECT_ROOT" || cant "cannot enter $PROJECT_ROOT"

toolchain=$(sed -nE 's/^channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' rust-toolchain.toml)
[ -n "$toolchain" ] || cant "no channel in rust-toolchain.toml"
export RUSTUP_TOOLCHAIN="$toolchain"

# Resolved, so a fips-core pin that does not match fips-core's version fails
# here. When it fails, the unresolved read tells a pin mismatch (a check
# failure) from anything else (cargo could not run, the registry was
# unreachable).
if ! meta=$(cargo metadata --locked --format-version 1); then
    ws=$(cargo metadata --locked --no-deps --format-version 1) || cant "cargo metadata failed"
    mismatch=$(jq -r --args '
        $ARGS.positional as $crates
        | [.packages[] | select(.name as $n | $crates | index($n))] as $pkgs
        | $pkgs[] as $p | $p.dependencies[]
        | select(.name as $n | $crates | index($n))
        | . as $d | ($pkgs[] | select(.name == $d.name) | .version) as $v
        | select(.req != "=" + $v)
        | "\($p.name) requires \($d.name) \(.req), but \($d.name) is \($v)"' \
        "${CRATES[@]}" <<<"$ws") || cant "cannot read the workspace metadata"
    [ -n "$mismatch" ] || cant "cargo metadata could not resolve the workspace"
    fail "the workspace does not resolve: $mismatch"
fi

# Workspace members only, selected by name, not by manifest path: the crates
# are not at the top of the workspace, and a later split may move them.
members=$(jq -c '.workspace_members as $ids | [.packages[] | select(.id as $i | $ids | index($i))]' <<<"$meta") \
    || cant "cannot read the workspace members"
publishable=$(jq -r '[.[] | select(.publish == null) | .name] | sort | join(" ")' <<<"$members")
expected=$(printf '%s\n' "${CRATES[@]}" | sort | paste -sd' ' -)
[ "$publishable" = "$expected" ] \
    || fail "the publishable workspace members are '$publishable', this script publishes '$expected'"
echo "check-crate: publishable members: $publishable"

pkg() {
    jq -c --arg n "$1" '.[] | select(.name == $n)' <<<"$members"
}

# 1. Versions: against the tag, and the exact requirements between the crates.
declare -A VERSION
for crate in "${CRATES[@]}"; do
    VERSION[$crate]=$(pkg "$crate" | jq -r .version)
    echo "check-crate: $crate ${VERSION[$crate]}"
done
case "$REF" in
    refs/tags/v*)
        tag="${REF#refs/tags/v}"
        want=$(sed -E 's/-(rc|beta|alpha)([0-9]+)$/-\1.\2/' <<<"$tag")
        for crate in "${CRATES[@]}"; do
            [ "${VERSION[$crate]}" = "$want" ] \
                || fail "tag v$tag needs $crate version $want, the workspace has ${VERSION[$crate]}"
        done
        echo "check-crate: versions match tag v$tag"
        ;;
esac
for crate in "${CRATES[@]}"; do
    for dep in "${CRATES[@]}"; do
        while IFS=$'\t' read -r kind req; do
            [ "$req" = "=${VERSION[$dep]}" ] \
                || fail "$crate's $kind dependency on $dep is '$req', it must be '=${VERSION[$dep]}'"
            echo "check-crate: $crate requires $dep $req ($kind)"
        done < <(pkg "$crate" | jq -r --arg d "$dep" \
            '.dependencies[] | select(.name == $d) | [(.kind // "normal"), .req] | @tsv')
    done
done

# 2. Upload-time metadata rules and the test-hooks guard.
slugs=""
for crate in "${CRATES[@]}"; do
    root=$(pkg "$crate")
    for field in description license; do
        jq -e --arg f "$field" '.[$f] | type == "string" and length > 0' <<<"$root" >/dev/null \
            || fail "$crate has no $field, which crates.io requires"
    done

    nkw=$(jq '.keywords | length' <<<"$root")
    [ "$nkw" -le 5 ] || fail "$crate has $nkw keywords, crates.io allows 5"
    while IFS= read -r kw; do
        [[ "$kw" =~ ^[A-Za-z0-9][A-Za-z0-9_+-]{0,19}$ ]] \
            || fail "$crate's keyword '$kw' is not a valid crates.io keyword"
    done < <(jq -r '.keywords[]' <<<"$root")

    ncat=$(jq '.categories | length' <<<"$root")
    [ "$ncat" -le 5 ] || fail "$crate has $ncat categories, crates.io allows 5"
    if [ "$ncat" -gt 0 ] && [ -z "$slugs" ]; then
        slugs=$(curl -fsS -A "$UA" https://crates.io/api/v1/category_slugs) \
            || cant "could not fetch crates.io category slugs"
        jq -e '.category_slugs | type == "array" and length > 0' <<<"$slugs" >/dev/null \
            || cant "crates.io category slugs came back in an unexpected shape"
    fi
    while IFS= read -r cat; do
        jq -e --arg c "$cat" '.category_slugs | any(.slug == $c)' <<<"$slugs" >/dev/null \
            || fail "$crate's category '$cat' is not a crates.io category slug"
    done < <(jq -r '.categories[]' <<<"$root")
    echo "check-crate: $crate: description, licence, $nkw keywords and $ncat categories accepted"

    # test-hooks is for the project's own tests. A dependent must not get it
    # through a normal dependency between the crates or through the default
    # features; the dev-dependency route builds only for this workspace.
    for dep in "${CRATES[@]}"; do
        if jq -e --arg d "$dep" \
            'any(.dependencies[]; .name == $d and .kind == null and (.features | index("test-hooks")))' \
            <<<"$root" >/dev/null; then
            fail "$crate's normal dependency on $dep enables test-hooks"
        fi
    done
    reached=$(jq -r '
        .features as $f
        | def grow: . as $s | ($s + [$s[] | select($f[.] != null) | $f[.][]]) | unique;
          ($f.default // []) | until(. == grow; grow)
        | map(select(. == "test-hooks" or endswith("/test-hooks"))) | join(" ")' <<<"$root") \
        || cant "cannot read $crate's features"
    [ -z "$reached" ] || fail "$crate's default features reach test-hooks ($reached)"
done
echo "check-crate: test-hooks is not reachable from a dependent"

# 3. Package every crate and build each from its unpacked copy.
cargo publish --workspace --dry-run --locked "${DIRTY[@]}"
rc=$?
[ "$rc" -eq 0 ] || fail "cargo publish --workspace --dry-run exited $rc"

# cargo publish --dry-run leaves the .crate files in target/package/tmp-crate/
# (cargo 1.94); cargo package leaves them in target/package/. Copy them to one
# path, target/crate-check/, which crate.yml uploads.
target=$(jq -r .target_directory <<<"$meta")
mkdir -p "$target/crate-check" || cant "cannot create $target/crate-check"
FILES=()
for crate in "${CRATES[@]}"; do
    name="$crate-${VERSION[$crate]}.crate"
    file=""
    for f in "$target/package/tmp-crate/$name" "$target/package/$name"; do
        [ -f "$f" ] && { file="$f"; break; }
    done
    [ -n "$file" ] || cant "$name not found under $target/package after the dry run"
    cp "$file" "$target/crate-check/" || cant "cannot copy $file"
    FILES+=("$target/crate-check/$name")
done

# 4. Upload size limit.
for file in "${FILES[@]}"; do
    bytes=$(stat -c %s "$file" 2>/dev/null || stat -f %z "$file") || cant "cannot read the size of $file"
    [ "$bytes" -le "$MAX_BYTES" ] || fail "$file is $bytes bytes, over crates.io's $MAX_BYTES"
    echo "check-crate: $file is $bytes bytes"
done

# 5. Unit tests from the unpacked crates, in publication order.
work=$(mktemp -d) || cant "mktemp failed"
trap 'rm -rf "$work"' EXIT
for file in "${FILES[@]}"; do
    tar -xzf "$file" -C "$work" || cant "cannot unpack $file"
done
for i in "${!CRATES[@]}"; do
    crate="${CRATES[$i]}"
    dir="$work/$crate-${VERSION[$crate]}"
    [ -f "$dir/Cargo.lock" ] || cant "the packaged $crate has no Cargo.lock"
    patches=()
    for dep in "${CRATES[@]:0:$i}"; do
        grep -qx "name = \"$dep\"" "$dir/Cargo.lock" || continue
        mv "$dir/Cargo.lock" "$dir/Cargo.lock.orig" || cant "cannot move $crate's Cargo.lock"
        awk -v n="name = \"$dep\"" '
            /^\[\[package\]\]/ { p = 0 }
            $0 == n { p = 1 }
            p && /^(source|checksum) = / { next }
            { print }' "$dir/Cargo.lock.orig" >"$dir/Cargo.lock" \
            || cant "cannot rewrite $crate's Cargo.lock"
        rm -f "$dir/Cargo.lock.orig"
        patches+=(--config "patch.crates-io.$dep.path=\"$work/$dep-${VERSION[$dep]}\"")
        echo "check-crate: $crate's tests use the unpacked $dep"
    done
    (cd "$dir" && CARGO_TARGET_DIR="$work/target" cargo test --lib --locked "${patches[@]}")
    rc=$?
    [ "$rc" -eq 0 ] || fail "$crate's lib tests from the unpacked crate exited $rc"
done

echo "check-crate: OK (${CRATES[*]})"
exit 0
