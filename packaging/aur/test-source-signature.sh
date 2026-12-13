#!/usr/bin/env bash
# Fixture tests for source-signature.sh, the AUR jobs' handling of the release
# source tarball's signature.
#
# Two fixture trees, each a git repository holding packaging/aur:
#   * "signed", with this revision's PKGBUILD and patch-pkgbuild.sh, which
#     build from the release's signed source tarball;
#   * "old", in the shape of a tag cut before release signing (v0.5.3 and
#     earlier): a PKGBUILD that builds from GitHub's archive and lists no
#     signature, and the repoint rule that tag's patch-pkgbuild.sh applies.
#     A dispatch of AUR Publish may republish such a tag with pkgrel 2 or
#     more, and the workflow runs this script from its own revision against
#     that tag's tree.
# For each, the local tarball must carry the name the tree's PKGBUILD looks
# up after patch-pkgbuild.sh repoints it, signed exactly when the PKGBUILD
# checks a signature, and stage-key must ship the release key exactly then.
# In a "signed" tree, a v0.5.x version is not signed: patch-pkgbuild.sh
# must drop the signature from the PKGBUILD for it, need no published key,
# and leave stage-key nothing to ship, while the v0.6 series (its release
# candidates included) and later still need the key.
#
# Needs bash, git and gpg 2.2 or later. Exits nonzero if any case fails or if
# fewer cases ran than are defined.
#
# Usage: bash packaging/aur/test-source-signature.sh

set -euo pipefail
# Checks match on output captured first, never on a pipe into grep -q.

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SCRIPT="${SOURCE_SIGNATURE:-$HERE/source-signature.sh}"
for tool in git gpg gpgconf; do
    command -v "$tool" >/dev/null 2>&1 || { echo "test-source-signature: $tool is required" >&2; exit 2; }
done

WORK=$(mktemp -d)
HOMES=()
cleanup() {
    local h
    for h in "${HOMES[@]}"; do
        GNUPGHOME="$h" gpgconf --kill all >/dev/null 2>&1 || true
        GNUPGHOME="$h" gpgconf --remove-socketdir >/dev/null 2>&1 || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT
export TMPDIR="$WORK/tmp" HOME="$WORK/home"
mkdir -p "$TMPDIR" "$HOME"
unset GNUPGHOME RUNNER_TEMP

VERSION=9.9.9

CASES_DEFINED=0
CASES_RAN=0
FAILED=0
LAST_OUT=""

defcase() { CASES_DEFINED=$((CASES_DEFINED + 1)); }

# Run source-signature.sh from the root of tree $1 with the remaining arguments.
in_tree() {
    local t=$1
    shift
    (cd "$t" && bash "$SCRIPT" "$@")
}

# Run a command; check its exit status and that its output matches a pattern.
# Args: name expect(zero|nonzero|one) pattern command...
check() {
    local name=$1 expect=$2 pattern=$3 rc=0
    shift 3
    CASES_RAN=$((CASES_RAN + 1))
    LAST_OUT=$("$@" 2>&1) || rc=$?
    if { [ "$expect" = zero ] && [ "$rc" -eq 0 ]; } ||
       { [ "$expect" = one ] && [ "$rc" -eq 1 ]; } ||
       { [ "$expect" = nonzero ] && [ "$rc" -ne 0 ]; }; then
        if [ -z "$pattern" ] || grep -qE -- "$pattern" <<<"$LAST_OUT"; then
            echo "PASS $name (exit $rc)"
            return 0
        fi
        echo "FAIL $name: exit $rc as expected, but output lacks /$pattern/"
    else
        echo "FAIL $name: expected $expect exit, got $rc"
    fi
    printf '%s\n' "$LAST_OUT" | sed 's/^/    /'
    FAILED=$((FAILED + 1))
    return 1
}

fail() {
    echo "FAIL $1"
    FAILED=$((FAILED + 1))
}

# Print the value of KEY=value line KEY in LAST_OUT.
out_value() {
    sed -n "s/^$1=//p" <<<"$LAST_OUT"
}

# A fixture tree: a git repository with packaging/aur. Args: name kind(signed|old)
mktree() {
    local t="$WORK/trees/$1"
    mkdir -p "$t/packaging/aur"
    cp "$HERE/fips.sysusers" "$HERE/fips.tmpfiles" "$t/packaging/aur/"
    if [ "$2" = signed ]; then
        cp "$HERE/PKGBUILD" "$HERE/patch-pkgbuild.sh" "$t/packaging/aur/"
        mkdir -p "$t/packaging/signing"
        cp "$HERE/../signing/tag-signed.sh" "$t/packaging/signing/"
    else
        # The source lines of a pre-signing tag's PKGBUILD, as on v0.5.3.
        cat > "$t/packaging/aur/PKGBUILD" <<'PKG'
pkgname=fips
pkgver=0.1.0
pkgrel=1
source=("$pkgname-$pkgver.tar.gz::https://github.com/jmcorgan/fips/archive/v$pkgver.tar.gz"
        "fips.sysusers"
        "fips.tmpfiles")
b2sums=('SKIP'
        '25a0552f3d67d12f48dfd40fe4776ad7c46afeeab76bd2674b48e234db3c145810a24569a8c1a7f4c186eb546f0fae2ebe1550080c0e91d8eb72ba9934c752a6'
        '844257cb8e09cd935d0d6345922d0f3ec777411daca20e24175b346a7b3cb95ebce12631a9466c4d94f1588ed8d62d92514ff24025ccfd0efb358e542b454b00')
PKG
    fi
    printf 'fixture\n' > "$t/README.md"
    git -C "$t" init -q
    git -C "$t" add -A
    git -C "$t" -c user.name=t -c user.email=t@example.invalid commit -q -m fixture
    printf '%s\n' "$t"
}

# Repoint an old tree's PKGBUILD at LOCAL_TARBALL the way a pre-signing tag's
# patch-pkgbuild.sh does (its sed, verbatim from v0.5.3).
old_repoint() {
    local t=$1 base
    base=$(basename "$2")
    sed -i "s|^source=(\"\$pkgname-\$pkgver.tar.gz::[^\"]*\"|source=(\"\$pkgname-\$pkgver.tar.gz::${base}\"|" \
        "$t/packaging/aur/PKGBUILD"
}

# Print every local file a PKGBUILD's sources name, both the name before '::'
# and the location after it, once each, for the files that must exist.
local_sources() {
    (
        cd "$1/packaging/aur"
        # shellcheck disable=SC1091
        . ./PKGBUILD
        # shellcheck disable=SC2154  # source is the PKGBUILD's array
        for s in "${source[@]}"; do
            case "$s" in
                *::*://*) ;;            # a download; nothing local
                *::*) printf '%s\n%s\n' "${s%%::*}" "${s#*::}" ;;
                *://*) ;;
                *) printf '%s\n' "$s" ;;
            esac
        done
    )
}

# Assert that every local source the PKGBUILD names exists.
assert_sources_exist() {
    local name=$1 t=$2 f missing=""
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        [ -f "$t/packaging/aur/$f" ] || missing+=" $f"
    done < <(local_sources "$t")
    [ -z "$missing" ] || fail "$name: the PKGBUILD names local sources that do not exist:$missing"
}

# ── check ──────────────────────────────────────────────────────────────────

SIGNED=$(mktree signed signed)
OLD=$(mktree old old)

defcase
check "check: this revision's PKGBUILD lists the source signature" zero "" bash "$SCRIPT" check "$SIGNED/packaging/aur/PKGBUILD" || true
defcase
check "check: a pre-signing tag's PKGBUILD lists none" one "" bash "$SCRIPT" check "$OLD/packaging/aur/PKGBUILD" || true
defcase
check "check: an unreadable PKGBUILD could not be checked" nonzero "cannot read" bash "$SCRIPT" check "$WORK/nope" || true

# ── local ──────────────────────────────────────────────────────────────────

defcase
if check "local: a signed PKGBUILD gets a signed fips-VERSION-source.tar.gz" zero \
        "^tarball=packaging/aur/fips-$VERSION-source.tar.gz$" in_tree "$SIGNED" local "$VERSION"; then
    tarball=$(out_value tarball); fpr=$(out_value fpr); pubkey=$(out_value pubkey)
    [[ "$fpr" =~ ^[0-9A-F]{40}$ ]] || fail "local signed: fpr= is '$fpr', not a fingerprint"
    if [ -f "$SIGNED/$tarball.asc" ] && [ -f "$pubkey" ]; then
        vh="$WORK/verify-home"; mkdir -m 700 "$vh"; HOMES+=("$vh")
        GNUPGHOME="$vh" gpg --batch --quiet --import "$pubkey" 2>/dev/null
        vout=$(GNUPGHOME="$vh" gpg --batch --status-fd 1 --verify "$SIGNED/$tarball.asc" "$SIGNED/$tarball" 2>/dev/null || true)
        grep -q "VALIDSIG .* $fpr\$" <<<"$vout" || fail "local signed: the signature does not verify against the printed key"
    else
        fail "local signed: no signature beside $tarball, or no public key at '$pubkey'"
    fi
    # The tree's own patch-pkgbuild.sh repoints the PKGBUILD at the local files.
    if pout=$(cd "$SIGNED" && export VERSION && TAG="v$VERSION" PKGREL=1 LOCAL_TARBALL="$tarball" \
            LOCAL_SIGNING_FPR="$fpr" bash packaging/aur/patch-pkgbuild.sh 2>&1); then
        assert_sources_exist "local signed" "$SIGNED"
        grep -qx "validpgpkeys=('$fpr')" "$SIGNED/packaging/aur/PKGBUILD" ||
            fail "local signed: validpgpkeys is not the throwaway key"
    else
        fail "local signed: patch-pkgbuild.sh failed: $pout"
    fi
fi

defcase
if check "local: a pre-signing tag gets an unsigned fips-VERSION.tar.gz" zero \
        "^tarball=packaging/aur/fips-$VERSION.tar.gz$" in_tree "$OLD" local "$VERSION"; then
    tarball=$(out_value tarball)
    [ -z "$(out_value fpr)" ] && [ -z "$(out_value pubkey)" ] || fail "local old: a key was made for an unsigned PKGBUILD"
    [ ! -e "$OLD/$tarball.asc" ] || fail "local old: the tarball was signed"
    old_repoint "$OLD" "$tarball"
    sed -i "s/^pkgver=.*/pkgver=$VERSION/" "$OLD/packaging/aur/PKGBUILD"
    assert_sources_exist "local old" "$OLD"
fi

defcase
check "local: a missing version is bad usage" nonzero "usage" bash "$SCRIPT" local || true

# A v0.5.x version, as the AUR build job runs it for a v0.5.x tag or
# a maint push: patch-pkgbuild.sh drops the signature, so the PKGBUILD lists
# three sources with three sums and no validpgpkeys, and needs no key.
for v in 0.5.4 0.5.4rc1; do
    defcase
    t=$(mktree "unsigned-$v" signed)
    if check "local: version $v is not signed, so patch-pkgbuild.sh drops the signature" zero \
            "^tarball=packaging/aur/fips-$v-source.tar.gz$" in_tree "$t" local "$v"; then
        tarball=$(out_value tarball)
        if pout=$(cd "$t" && VERSION="$v" TAG="v$v" PKGREL=1 LOCAL_TARBALL="$tarball" \
                bash packaging/aur/patch-pkgbuild.sh 2>&1); then
            assert_sources_exist "local unsigned $v" "$t"
            pk="$t/packaging/aur/PKGBUILD"
            ! grep -qE 'source\.tar\.gz\.asc|^validpgpkeys=' "$pk" ||
                fail "local unsigned $v: the PKGBUILD still names a signature or validpgpkeys"
            # shellcheck disable=SC1091,SC2154  # the PKGBUILD's arrays
            counts=$(cd "$t/packaging/aur" && . ./PKGBUILD && echo "${#source[@]} ${#b2sums[@]}")
            [ "$counts" = "3 3" ] || fail "local unsigned $v: source and b2sums counts are '$counts', not '3 3'"
            check "local unsigned $v: the patched PKGBUILD checks no signature" one "" \
                bash "$SCRIPT" check "$pk" || true
            CASES_DEFINED=$((CASES_DEFINED + 1))
            check "local unsigned $v: stage-key ships no key" zero "no key to ship" in_tree "$t" stage-key || true
            CASES_DEFINED=$((CASES_DEFINED + 1))
        else
            fail "local unsigned $v: patch-pkgbuild.sh failed: $pout"
        fi
    fi
done

# Run tree $1's patch-pkgbuild.sh for version $2 against its local tarball,
# with no throwaway key named.
patch_local() {
    (cd "$1" && VERSION="$2" TAG="v$2" PKGREL=1 LOCAL_TARBALL="packaging/aur/fips-$2-source.tar.gz" \
        bash packaging/aur/patch-pkgbuild.sh)
}

# v0.6.0, its release candidates and a two-digit minor are signed: with no throwaway key and no
# published key, patch-pkgbuild.sh must refuse rather than drop the signature.
for v in 0.6.0 0.6.0-rc1 0.10.0; do
    defcase
    t=$(mktree "signed-nokey-$v" signed)
    git -C "$t" archive --format=tar.gz --prefix="fips-$v/" -o "packaging/aur/fips-$v-source.tar.gz" HEAD
    : > "$t/packaging/aur/fips-$v-source.tar.gz.asc"
    check "patch-pkgbuild: v$v is signed and needs the published key" nonzero "no release signing key is published" \
        patch_local "$t" "$v" || true
done

# ── stage-key ──────────────────────────────────────────────────────────────

# A throwaway release key: primary and signing subkey, published as the tree's
# key file and fingerprint file.
KH="$WORK/key-home"; mkdir -m 700 "$KH"; HOMES+=("$KH")
kg() { GNUPGHOME="$KH" gpg --batch --no-tty --quiet --pinentry-mode loopback --passphrase '' "$@"; }
kg --quick-gen-key "FIPS Test Release <release@example.invalid>" ed25519 cert 1d
KFPR=$(GNUPGHOME="$KH" gpg --no-auto-check-trustdb --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
kg --quick-add-key "$KFPR" ed25519 sign 1d
kg --armor --export "$KFPR" > "$WORK/release-key.asc"

publish() {
    mkdir -p "$1/packaging/signing"
    cp "$WORK/release-key.asc" "$1/packaging/signing/fips-release-key.asc"
    printf '%s\n' "${2:-$KFPR}" > "$1/packaging/signing/fips-release-key.fingerprint"
}

defcase
t=$(mktree stage-ok signed); publish "$t"
if check "stage-key: a signed PKGBUILD ships the release key as keys/pgp/<fingerprint>.asc" zero \
        "Staged packaging/aur/keys/pgp/$KFPR.asc" in_tree "$t" stage-key; then
    cmp -s "$t/packaging/aur/keys/pgp/$KFPR.asc" "$WORK/release-key.asc" ||
        fail "stage-key: the staged key is not the release key file"
fi

defcase
t=$(mktree stage-old old)
if check "stage-key: a pre-signing tag ships no key, and the directory still exists" zero "no key to ship" \
        in_tree "$t" stage-key; then
    [ -d "$t/packaging/aur/keys/pgp" ] || fail "stage-key old: packaging/aur/keys/pgp was not created"
    [ -z "$(ls -A "$t/packaging/aur/keys/pgp")" ] || fail "stage-key old: a key was staged"
fi

defcase
t=$(mktree stage-nokey signed)
check "stage-key: a signed PKGBUILD with no published key fails" one "is missing" \
    in_tree "$t" stage-key || true

defcase
t=$(mktree stage-mismatch signed); publish "$t" 0123456789ABCDEF0123456789ABCDEF01234567
check "stage-key: a key file for another fingerprint fails" one "but packaging/signing/fips-release-key.fingerprint says" \
    in_tree "$t" stage-key || true

# -----------------------------------------------------------------------------

echo "cases defined: $CASES_DEFINED, ran: $CASES_RAN, failed: $FAILED"
if [ "$CASES_RAN" -ne "$CASES_DEFINED" ]; then
    echo "FAIL: not every defined case ran"
    exit 1
fi
[ "$FAILED" -eq 0 ]
