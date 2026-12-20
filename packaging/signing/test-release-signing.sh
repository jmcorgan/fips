#!/usr/bin/env bash
# Tests for the release signing scripts and the release key guard, with
# throwaway keys generated here.
#
# Every key is made in a temporary gpg home by `gpg --quick-gen-key` (an
# Ed25519 certify-only primary) and `--quick-add-key` (an Ed25519 signing
# subkey), with a one- or two-day expiry, and removed with the home on exit.
# No key is ever written into the repository.
#
# Each case breaks what a check guards and asserts that the check goes red for
# the stated reason (the output must match a pattern, so a crash does not pass
# as the intended red), or runs the healthy path and asserts it stays green:
#   * signing and verification, reruns, tampering, missing and orphan
#     signatures, missing expected files, bad checksums files;
#   * a second key's valid signatures rejected by the fingerprint pin;
#   * a secret carrying the primary, a secret carrying two signing subkeys,
#     a public key file without the subkey, a wrong passphrase;
#   * an expired subkey (refused for signing, its old signature still valid),
#     a subkey near expiry (warning), a revoked subkey, a revoked primary;
#   * no agent, socket directory, temporary home or ~/.gnupg left behind, and
#     no passphrase or secret key text in the output;
#   * check-provenance.sh, await-signature.sh, request-signing.sh and
#     attach-source-tarball.sh against a stub gh, in the pattern of
#     packaging/aur/test-await-package-runs.sh;
#   * tag-signed.sh, the decision which tags are signed, on tags either side
#     of the v0.6 series, release candidates and two-digit minors included;
#   * testing/check-release-key.sh against fixture trees.
#
# Needs bash, gpg 2.2 or later, git, jq, zip and unzip. Exits 2 when gpg is
# missing or too old, 1 when any case fails or fewer cases ran than are
# defined, 0 otherwise.
#
# Usage: bash packaging/signing/test-release-signing.sh

set -euo pipefail
# Checks match on output captured first, never on a pipe into grep -q: under
# pipefail a reader that stops at its match can kill the writer with SIGPIPE.

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$HERE/../.." && pwd)
SIGN="$HERE/sign-release.sh"
VERIFY="$HERE/verify-release.sh"
PROVENANCE="$HERE/check-provenance.sh"
AWAIT_SIG="$HERE/await-signature.sh"
REQUEST="$HERE/request-signing.sh"
ATTACH="$HERE/attach-source-tarball.sh"
TAG_SIGNED="$HERE/tag-signed.sh"
KEY_GUARD="$REPO_ROOT/testing/check-release-key.sh"

# shellcheck source=packaging/signing/lib.sh
. "$HERE/lib.sh"
sig_require_gpg || exit 2
for tool in git jq zip unzip; do
    command -v "$tool" >/dev/null 2>&1 || { echo "test-release-signing: $tool is required" >&2; exit 2; }
done

WORK=$(mktemp -d)
KEY_HOMES=()
cleanup() {
    local h
    for h in "${KEY_HOMES[@]}"; do
        GNUPGHOME="$h" gpgconf --kill all >/dev/null 2>&1 || true
        GNUPGHOME="$h" gpgconf --remove-socketdir >/dev/null 2>&1 || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

# The scripts under test get a private HOME and TMPDIR, and none of the
# variables a CI runner may set.
mkdir -p "$WORK/home" "$WORK/tmp"
export HOME="$WORK/home" TMPDIR="$WORK/tmp"
unset GNUPGHOME RUNNER_TEMP GITHUB_STEP_SUMMARY

PASS='throwaway passphrase 4c1e9b'
TAG=v9.9.9
VERSION=9.9.9

# ── Throwaway keys ──────────────────────────────────────────────────────────

# Run gpg in a key's home with the passphrase given by loopback. Extra
# arguments for every call (such as --faked-system-time) go in KGPG_EXTRA.
KGPG_EXTRA=()
kgpg() {
    local home=$1
    shift
    GNUPGHOME="$home" gpg --batch --no-tty --quiet --no-auto-check-trustdb --pinentry-mode loopback \
        --passphrase "$PASS" "${KGPG_EXTRA[@]}" "$@" 2> >(grep -v -e 'running with faked system time' -e 'check-trustdb' >&2)
}

# Make a throwaway key in $WORK/keys/NAME: a certify-only primary (Ed25519
# unless ALGO says otherwise) expiring in PRIMARY_EXPIRY (default 2d) and one
# Ed25519 signing subkey expiring in SUB_EXPIRY (default 1d, or "never").
# Args: name [sub_expiry] [primary_expiry] [usage] [algo]
# Leaves: home/, fpr, subfpr, pub.asc,
# pub-nosub.asc (exported before the subkey existed), sub-secret.asc
# (the subkey alone) and full-secret.asc (primary and subkey).
mkkey() {
    local name=$1 sub_expiry=${2:-1d} primary_expiry=${3:-2d} usage=${4:-cert} algo=${5:-ed25519}
    local d="$WORK/keys/$name"
    mkdir -p "$d"
    mkdir -m 700 "$d/home"
    KEY_HOMES+=("$d/home")
    kgpg "$d/home" --quick-gen-key "FIPS Test $name <test-$name@example.invalid>" \
        "$algo" "$usage" "$primary_expiry" 2>/dev/null
    GNUPGHOME="$d/home" gpg --no-auto-check-trustdb --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }' > "$d/fpr"
    kgpg "$d/home" --armor --export "$(cat "$d/fpr")" > "$d/pub-nosub.asc"
    kgpg "$d/home" --quick-add-key "$(cat "$d/fpr")" ed25519 sign "$sub_expiry"
    newest_sub "$d" > "$d/subfpr"
    kgpg "$d/home" --armor --export "$(cat "$d/fpr")" > "$d/pub.asc"
    kgpg "$d/home" --armor --export-secret-subkeys "$(cat "$d/subfpr")!" > "$d/sub-secret.asc"
    kgpg "$d/home" --armor --export-secret-keys "$(cat "$d/fpr")" > "$d/full-secret.asc"
}

# Print the fingerprint of the newest subkey of the key in directory $1.
newest_sub() {
    GNUPGHOME="$1/home" gpg --no-auto-check-trustdb --with-colons --list-keys 2>/dev/null \
        | awk -F: '$1 == "sub" { want = 1; next } $1 == "fpr" && want { last = $10; want = 0 } END { print last }'
}

# ── Commands under test ─────────────────────────────────────────────────────

# sign-release.sh with KEY's subkey and public key. SIGN_SECRET, SIGN_PASS
# and SIGN_KEYFILE override the secret file, the passphrase and the public
# key file.
sign_with() {
    local k=$1 dir=$2
    shift 2
    RELEASE_SIGNING_KEY="$(cat "${SIGN_SECRET:-$WORK/keys/$k/sub-secret.asc}")" \
    RELEASE_SIGNING_PASSPHRASE="${SIGN_PASS:-$PASS}" \
        bash "$SIGN" --key-file "${SIGN_KEYFILE:-$WORK/keys/$k/pub.asc}" \
        --fingerprint "$(cat "$WORK/keys/$k/fpr")" "$@" "$dir"
}

# verify-release.sh against KEY's public key and pin; extra arguments pass on.
verify_with() {
    local k=$1 dir=$2
    shift 2
    bash "$VERIFY" --key-file "$WORK/keys/$k/pub.asc" --fingerprint "$(cat "$WORK/keys/$k/fpr")" "$@" "$dir"
}

# A directory of release-shaped assets with a correct checksums file.
mkassets() {
    local dir=$1
    mkdir -p "$dir"
    printf 'deb payload\n' > "$dir/fips_9.9.9_amd64.deb"
    printf 'tarball payload\n' > "$dir/fips-9.9.9-linux-x86_64.tar.gz"
    (cd "$dir" && sha256sum fips_9.9.9_amd64.deb fips-9.9.9-linux-x86_64.tar.gz > checksums-x.txt)
}

# ── Case bookkeeping ────────────────────────────────────────────────────────

CASES_DEFINED=0
CASES_RAN=0
FAILED=0
LAST_OUT=""

# Count a case as defined. Every case calls this once, before it runs.
defcase() {
    CASES_DEFINED=$((CASES_DEFINED + 1))
}

# Run a command and check its exit status, and that its combined output
# matches a pattern when one is given.
# Args: name expect(zero|nonzero|one|two) pattern command...
check() {
    local name=$1 expect=$2 pattern=$3 rc=0
    shift 3
    CASES_RAN=$((CASES_RAN + 1))
    LAST_OUT=$("$@" 2>&1) || rc=$?
    if { [ "$expect" = zero ] && [ "$rc" -eq 0 ]; } ||
       { [ "$expect" = one ] && [ "$rc" -eq 1 ]; } ||
       { [ "$expect" = two ] && [ "$rc" -eq 2 ]; } ||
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

# Record an extra assertion's failure against the case that just ran.
fail() {
    echo "FAIL $1"
    FAILED=$((FAILED + 1))
}

# ── Keys ────────────────────────────────────────────────────────────────────

echo "Generating throwaway keys..."
mkkey a                 # the release key in most cases
mkkey b                 # a second, unrelated key
mkkey near 30d 60d      # a subkey that expires within 90 days
mkkey revsub            # its subkey is revoked below
mkkey revpri            # its primary is revoked below
mkkey cansign 1d 2d cert,sign   # a primary that can sign
mkkey rsa 1d 2d cert rsa2048    # a primary that is not EdDSA
mkkey noexp never               # a signing subkey that never expires

# Two usable signing subkeys exported together.
mkkey two
kgpg "$WORK/keys/two/home" --quick-add-key "$(cat "$WORK/keys/two/fpr")" ed25519 sign 1d
newest_sub "$WORK/keys/two" > "$WORK/keys/two/subfpr2"
kgpg "$WORK/keys/two/home" --armor --export-secret-subkeys \
    "$(cat "$WORK/keys/two/subfpr")!" "$(cat "$WORK/keys/two/subfpr2")!" > "$WORK/keys/two/both-secret.asc"
kgpg "$WORK/keys/two/home" --armor --export "$(cat "$WORK/keys/two/fpr")" > "$WORK/keys/two/pub.asc"

# A subkey that expired two days ago, made three days ago with a one-day
# expiry, and a signature it made while it was valid.
PAST=$(( $(date +%s) - 3 * 86400 ))
KGPG_EXTRA=(--faked-system-time "$PAST")
mkkey expired 1d 10d
mkdir -p "$WORK/expired-old"
printf 'old release\n' > "$WORK/expired-old/fips-0.0.1.tar.gz"
kgpg "$WORK/keys/expired/home" --local-user "$(cat "$WORK/keys/expired/subfpr")!" \
    --armor --detach-sign --output "$WORK/expired-old/fips-0.0.1.tar.gz.asc" "$WORK/expired-old/fips-0.0.1.tar.gz"
KGPG_EXTRA=()

A_FPR_EARLY=$(cat "$WORK/keys/a/fpr")

# ── Signing and verification ────────────────────────────────────────────────

D="$WORK/happy"
mkassets "$D"
printf 'name with underscores\n' > "$D/fips_9.9.9_x86_64_openwrt.ipk"
(cd "$D" && sha256sum fips_9.9.9_amd64.deb fips-9.9.9-linux-x86_64.tar.gz fips_9.9.9_x86_64_openwrt.ipk > checksums-x.txt)

defcase
check "sign: every asset is signed" zero "Signed 4 file\(s\)" sign_with a "$D" || true
defcase
check "verify: a fully signed release passes" zero "PASSED: 4 asset" \
    verify_with a "$D" --expect checksums-x.txt || true

defcase
before=$(cat "$D"/*.asc | sha256sum)
if check "rerun: nothing is listed as unsigned" zero "0 of 4 asset" verify_with a "$D" --list-unsigned; then
    listed=$(verify_with a "$D" --list-unsigned 2>/dev/null)
    [ -z "$listed" ] || fail "rerun: --list-unsigned printed: $listed"
    [ "$(cat "$D"/*.asc | sha256sum)" = "$before" ] || fail "rerun: the signatures changed"
fi

# Tampering, each on a fresh copy of the signed release.
copy() {
    rm -rf "${WORK:?}/$1"
    cp -a "$D" "$WORK/$1"
    printf '%s\n' "$WORK/$1"
}

defcase
T=$(copy tampered)
printf 'swapped\n' >> "$T/fips_9.9.9_amd64.deb"
if check "tamper: a modified asset fails completeness" nonzero \
        "fips_9.9.9_amd64.deb.asc is not a valid signature of fips_9.9.9_amd64.deb: the signature does not match" \
        verify_with a "$T"; then
    listed=$(verify_with a "$T" --list-unsigned 2>/dev/null)
    [ "$listed" = fips_9.9.9_amd64.deb ] || fail "tamper: --list-unsigned printed '$listed', not the modified asset"
fi

defcase
T=$(copy missing-asc)
rm "$T/fips_9.9.9_amd64.deb.asc"
check "missing .asc fails" nonzero "fips_9.9.9_amd64.deb has no signature" verify_with a "$T" || true

defcase
T=$(copy orphan)
cp "$T/fips_9.9.9_amd64.deb.asc" "$T/fips_9.9.9_arm64.deb.asc"
check "orphan .asc fails" nonzero "fips_9.9.9_arm64.deb.asc has no asset" verify_with a "$T" || true

defcase
mkdir -p "$WORK/empty"
check "an empty release fails" nonzero "there are no release assets" verify_with a "$WORK/empty" || true

defcase
check "a missing expected checksums file fails" nonzero "the expected asset checksums-linux.txt is absent" \
    verify_with a "$D" --expect checksums-x.txt --expect checksums-linux.txt || true

defcase
T=$(copy badsum)
other=$(printf 'other\n' | sha256sum | cut -d' ' -f1)
sed -i "1s/^[0-9a-f]\{64\}/$other/" "$T/checksums-x.txt"
sign_with a "$T" >/dev/null 2>&1 || true
check "a checksums mismatch fails" nonzero "checksums-x.txt does not verify" verify_with a "$T" || true

defcase
T=$(copy absentname)
printf '%064d  fips_9.9.9_riscv64.deb\n' 0 >> "$T/checksums-x.txt"
sign_with a "$T" >/dev/null 2>&1 || true
check "a checksums line naming an absent file fails" nonzero \
    "checksums-x.txt names fips_9.9.9_riscv64.deb, which is not a release asset" verify_with a "$T" || true

# ── The fingerprint pin ─────────────────────────────────────────────────────

defcase
W="$WORK/wrongkey"
mkassets "$W"
sign_with b "$W" >/dev/null
check "wrong key: valid signatures by another key are rejected" nonzero "does not chain to $(cat "$WORK/keys/a/fpr")" \
    bash "$VERIFY" --key-file "$WORK/keys/a/pub.asc" --key-file "$WORK/keys/b/pub.asc" \
    --fingerprint "$(cat "$WORK/keys/a/fpr")" "$W" || true

defcase
W2="$WORK/wrongpin"
mkassets "$W2"
SIGN_SECRET="$WORK/keys/b/sub-secret.asc" check "wrong key: a secret for another primary is refused" nonzero \
    "belongs to primary $(cat "$WORK/keys/b/fpr"), not the pinned" sign_with a "$W2" || true

# ── Bad secrets ─────────────────────────────────────────────────────────────

defcase
S="$WORK/fullsecret"
mkassets "$S"
if SIGN_SECRET="$WORK/keys/a/full-secret.asc" check "a secret carrying the primary is refused" nonzero \
        "carries the primary key's secret" sign_with a "$S"; then
    [ -z "$(find "$S" -name '*.asc')" ] || fail "a secret carrying the primary: signatures were written"
fi

defcase
S="$WORK/twosubs"
mkassets "$S"
SIGN_SECRET="$WORK/keys/two/both-secret.asc" check "a secret carrying two signing subkeys is refused" nonzero \
    "has 2 usable signing subkeys" sign_with two "$S" || true

defcase
S="$WORK/nosubpub"
mkassets "$S"
if SIGN_KEYFILE="$WORK/keys/a/pub-nosub.asc" check "a key file without the subkey fails the self-check" nonzero \
        "does not verify against the public key files" sign_with a "$S"; then
    [ -z "$(find "$S" -name '*.asc')" ] || fail "key file without the subkey: signatures were left behind"
fi

defcase
S="$WORK/wrongpass"
mkassets "$S"
if SIGN_PASS="not the passphrase" check "a wrong passphrase fails" nonzero "gpg: signing failed: Bad passphrase" sign_with a "$S"; then
    [ -z "$(find "$S" -name '*.asc*')" ] || fail "wrong passphrase: signature files were left behind"
fi

# gpg quotes the line after a malformed armor header, here the first line of
# the secret key.
defcase
S="$WORK/badarmor"
mkassets "$S"
sed '/^$/d' "$WORK/keys/a/sub-secret.asc" > "$WORK/badarmor.asc"
if SIGN_SECRET="$WORK/badarmor.asc" check "a secret with a malformed armor header is refused" nonzero \
        "could not be imported" sign_with a "$S"; then
    if grep -qF -- "$(sed -n 2p "$WORK/badarmor.asc")" <<<"$LAST_OUT"; then
        fail "a malformed secret: key text appears in the output"
    fi
fi

# A gpg that signs the first file and refuses the second, with the reason
# $GPG_REFUSAL, or none when that is empty.
REAL_GPG=$(command -v gpg)
mkdir -p "$WORK/refusebin"
cat > "$WORK/refusebin/gpg" <<STUB
#!/usr/bin/env bash
case " \$* " in
    *" --detach-sign "*)
        if [ -e "\$REFUSE_MARK" ]; then
            [ -z "\$GPG_REFUSAL" ] || printf '%s\\n' "\$GPG_REFUSAL" >&2
            exit 2
        fi
        : > "\$REFUSE_MARK" ;;
esac
exec "$REAL_GPG" "\$@"
STUB
chmod +x "$WORK/refusebin/gpg"

# Args: case-name directory-name refusal pattern
refuse_case() {
    local dir="$WORK/$2"
    mkassets "$dir"
    if REFUSE_MARK="$WORK/$2.mark" GPG_REFUSAL=$3 PATH="$WORK/refusebin:$PATH" \
            check "$1" nonzero "$4" sign_with a "$dir"; then
        [ -e "$WORK/$2.mark" ] || fail "$1: the first file was never signed"
        grep -q '^Signing fips-9.9.9-linux-x86_64.tar.gz failed' <<<"$LAST_OUT" || fail "$1: the file refused is not named"
        [ -z "$(find "$dir" -name '*.asc*')" ] || fail "$1: signature files were left behind"
    fi
}

defcase
refuse_case "a refused signature fails with gpg's reason" refused \
    "gpg: signing failed: Unusable secret key" "^  gpg: signing failed: Unusable secret key"

defcase
refuse_case "a refused signature without a reason says so" refusedmute "" "^gpg printed no reason"

# ── Expiry and revocation ───────────────────────────────────────────────────

defcase
S="$WORK/expiredsign"
mkassets "$S"
check "an expired subkey is refused for signing" nonzero "has no usable signing subkey" sign_with expired "$S" || true

defcase
check "an expired subkey's earlier signature stays valid" zero "PASSED: 1 asset" \
    verify_with expired "$WORK/expired-old" || true

defcase
S="$WORK/nearexpiry"
mkassets "$S"
check "a subkey expiring within 90 days warns" zero "::warning::The release signing subkey .* within 90 days" \
    sign_with near "$S" || true

defcase
R="$WORK/revsub"
mkassets "$R"
sign_with revsub "$R" >/dev/null
printf 'key 1\nrevkey\ny\n0\n\ny\nsave\n' | GNUPGHOME="$WORK/keys/revsub/home" gpg --batch --no-tty \
    --pinentry-mode loopback --passphrase "$PASS" --command-fd 0 --edit-key "$(cat "$WORK/keys/revsub/fpr")" >/dev/null 2>&1
kgpg "$WORK/keys/revsub/home" --armor --export "$(cat "$WORK/keys/revsub/fpr")" > "$WORK/keys/revsub/pub.asc"
check "a revoked subkey's signature is rejected" nonzero "the signing key is revoked" verify_with revsub "$R" || true

# A primary revoked with reason 3 ("no longer used"). The tag's key file is
# the unrevoked one; the default branch's copy carries the revocation.
defcase
R="$WORK/revpri"
mkassets "$R"
sign_with revpri "$R" >/dev/null
printf 'y\n3\nretired\n\ny\n' | GNUPGHOME="$WORK/keys/revpri/home" gpg --no-tty --pinentry-mode loopback \
    --passphrase "$PASS" --command-fd 0 --output "$WORK/keys/revpri/rev3.asc" \
    --gen-revoke "$(cat "$WORK/keys/revpri/fpr")" >/dev/null 2>&1
kgpg "$WORK/keys/revpri/home" --import "$WORK/keys/revpri/rev3.asc" 2>/dev/null
kgpg "$WORK/keys/revpri/home" --armor --export "$(cat "$WORK/keys/revpri/fpr")" > "$WORK/keys/revpri/pub-revoked.asc"
check "a primary revoked as no longer used invalidates earlier signatures" nonzero "the signing key is revoked" \
    bash "$VERIFY" --key-file "$WORK/keys/revpri/pub.asc" --key-file "$WORK/keys/revpri/pub-revoked.asc" \
    --fingerprint "$(cat "$WORK/keys/revpri/fpr")" "$R" || true

# ── The default branch's key file ───────────────────────────────────────────

# A remote whose master carries the given key file (or none), and a full
# clone of it to run in. Args: name [key file]
mkorigin() {
    local o="$WORK/origins/$1" seed="$WORK/origins/$1-seed"
    git init -q --bare "$o"
    git init -q -b master "$seed"
    mkdir -p "$seed/packaging/signing"
    printf 'seed\n' > "$seed/README.md"
    if [ -n "${2:-}" ]; then cp "$2" "$seed/packaging/signing/fips-release-key.asc"; fi
    git -C "$seed" add -A
    git -C "$seed" -c user.name=t -c user.email=t@example.invalid commit -q -m seed
    git -C "$seed" push -q "$o" master
    git clone -q "$o" "$WORK/origins/$1-clone"
    printf '%s\n' "$WORK/origins/$1-clone"
}

# verify-release.sh with --default-branch-key, run in a repository.
# Args: repository verify-script key-file fingerprint asset-dir
verify_in() {
    (cd "$1" && bash "$2" --key-file "$3" --fingerprint "$4" --default-branch-key "$5")
}

defcase
clone=$(mkorigin revoked "$WORK/keys/revpri/pub-revoked.asc")
if check "default branch: a revocation published on master fails a tag's signatures" nonzero "the signing key is revoked" \
        verify_in \
        "$clone" "$VERIFY" "$WORK/keys/revpri/pub.asc" "$(cat "$WORK/keys/revpri/fpr")" "$WORK/revpri"; then
    [ "$(git -C "$clone" rev-parse --is-shallow-repository)" = false ] ||
        fail "default branch: fetching master made a full clone shallow"
fi

defcase
clone=$(mkorigin nokey)
check "default branch: a master without a key file leaves the tag's key in charge" zero "PASSED: 4 asset" \
    verify_in \
    "$clone" "$VERIFY" "$WORK/keys/a/pub.asc" "$A_FPR_EARLY" "$D" || true

defcase
mkdir -p "$WORK/origins/none"
git -C "$WORK/origins/none" init -q
check "default branch: a fetch that fails is reported as could not run" nonzero "Could not fetch master" \
    verify_in \
    "$WORK/origins/none" "$VERIFY" "$WORK/keys/a/pub.asc" "$A_FPR_EARLY" "$D" || true

# ── No leakage ──────────────────────────────────────────────────────────────

# gpg-agent puts a home's sockets in /run/user/<uid>/gnupg/d.<name> when
# that directory exists, where <name> is the first 120 bits of the SHA-1 of
# the home's path in z-base-32. Asking gpgconf for the name would create the
# directory, so it is computed here.
SOCKROOT="/run/user/$(id -u)/gnupg"
socket_dir() {
    local hex val i c out="" alpha=ybndrfg8ejkmcpqxot1uwisza345h769
    hex=$(printf '%s' "$1" | sha1sum | cut -c1-30)
    for ((c = 0; c < 30; c += 5)); do
        val=$((16#${hex:c:5}))
        for ((i = 3; i >= 0; i--)); do out+=${alpha:$(( (val >> (5 * i)) & 31 )):1}; done
    done
    printf '%s/d.%s\n' "$SOCKROOT" "$out"
}

# A mktemp that logs every directory it makes, so the test knows which gpg
# homes a run created without the script under test reporting them.
REAL_MKTEMP=$(command -v mktemp)
mkdir -p "$WORK/leakbin"
cat > "$WORK/leakbin/mktemp" <<STUB
#!/usr/bin/env bash
out=\$("$REAL_MKTEMP" "\$@") || exit \$?
case " \$* " in *" -d "*) printf '%s\\n' "\$out" >> "\$MKTEMP_LOG" ;; esac
printf '%s\\n' "\$out"
STUB
chmod +x "$WORK/leakbin/mktemp"
LEAKN=0

# Run a signing in a fresh HOME and TMPDIR, then assert nothing is left
# behind for any gpg home it made, and no secret text reached the output.
leak_case() {
    local name=$1 expect=$2 pattern=$3 pass=$4 line home homes
    LEAKN=$((LEAKN + 1))
    local base="$WORK/leak-$LEAKN"
    mkassets "$base/assets"
    mkdir -p "$base/home" "$base/tmp"
    HOME="$base/home" TMPDIR="$base/tmp" SIGN_PASS="$pass" MKTEMP_LOG="$base/homes" \
        PATH="$WORK/leakbin:$PATH" check "$name" "$expect" "$pattern" sign_with a "$base/assets" || return 0
    homes=$(cat "$base/homes" 2>/dev/null || true)
    if [ -z "$homes" ]; then
        fail "$name: no temporary gpg home was observed, so nothing was checked"
        return 0
    fi
    while IFS= read -r home; do
        [ ! -e "$home" ] || fail "$name: the temporary gpg home $home was left behind"
        [ ! -e "$(socket_dir "$home")" ] || fail "$name: the socket directory for $home was left in $SOCKROOT"
        if pgrep -f "$home" >/dev/null 2>&1; then fail "$name: a gpg agent for $home is still running"; fi
    done <<<"$homes"
    [ ! -e "$base/home/.gnupg" ] || fail "$name: ~/.gnupg was created"
    if grep -qF -- "$PASS" <<<"$LAST_OUT"; then fail "$name: the passphrase appears in the output"; fi
    while IFS= read -r line; do
        [ ${#line} -ge 20 ] || continue
        case "$line" in -----*) continue ;; esac
        if grep -qF -- "$line" <<<"$LAST_OUT"; then
            fail "$name: secret key text appears in the output"
            break
        fi
    done < "$WORK/keys/a/sub-secret.asc"
    return 0
}

defcase
leak_case "no leakage: a successful signing" zero "Signed 3 file" "$PASS"
defcase
leak_case "no leakage: a refused signing" nonzero "signing failed: Bad passphrase" "wrong $PASS"

# ── A stub gh ───────────────────────────────────────────────────────────────

# It answers `gh api <url>` from $STUB_FIXTURE/runs/<workflow>.json,
# artifacts/<run id>.json and zips/<artifact id>.zip; `gh release download`
# from $STUB_FIXTURE/release.<N>/ for the Nth call, else release/, copying the
# files that match each --pattern; `gh release view --json assets` by listing
# the files in release/; `gh release upload` by copying each file into
# release/, refusing one already there unless --clobber is given, and
# recording each call's file names and flags; and `gh workflow run` by
# recording its arguments. It exits 1 for any call when $STUB_FIXTURE/gh-fails
# exists.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[ -e "$STUB_FIXTURE/gh-fails" ] && { echo "stub gh: simulated failure" >&2; exit 1; }
case "${1:-} ${2:-}" in
  "api "*)
    url=$2
    case "$url" in
      */actions/workflows/*/runs*)
        wf=$(sed -E 's|.*/actions/workflows/([^/]+)/runs.*|\1|' <<<"$url")
        f="$STUB_FIXTURE/runs/$wf.json"; [ -f "$f" ] && cat "$f" || echo '{"workflow_runs":[]}' ;;
      */actions/runs/*/artifacts*)
        id=$(sed -E 's|.*/actions/runs/([0-9]+)/artifacts.*|\1|' <<<"$url")
        f="$STUB_FIXTURE/artifacts/$id.json"; [ -f "$f" ] && cat "$f" || echo '{"artifacts":[]}' ;;
      */actions/artifacts/*/zip)
        id=$(sed -E 's|.*/actions/artifacts/([0-9]+)/zip|\1|' <<<"$url")
        cat "$STUB_FIXTURE/zips/$id.zip" ;;
      *) echo "stub gh: unexpected api url $url" >&2; exit 2 ;;
    esac ;;
  "release download")
    shift 2
    tag=$1; shift
    dir=""; patterns=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --dir) dir=$2; shift 2 ;;
        --pattern) patterns+=("$2"); shift 2 ;;
        --repo) shift 2 ;;
        *) shift ;;
      esac
    done
    n=$(( $(cat "$STUB_CALLS/download" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$STUB_CALLS/download"
    src="$STUB_FIXTURE/release.$n"; [ -d "$src" ] || src="$STUB_FIXTURE/release"
    found=0
    for p in "${patterns[@]}"; do
      for f in "$src"/$p; do
        [ -f "$f" ] || continue
        cp "$f" "$dir/"; found=1
      done
    done
    [ "$found" -eq 1 ] || { echo "no assets match the file pattern" >&2; exit 1; }
    : "$tag" ;;
  "release view")
    case " $* " in
      *" --json assets "*)
        if [ -d "$STUB_FIXTURE/release" ]; then
          find "$STUB_FIXTURE/release" -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort
        fi ;;
      *) echo "stub gh: unexpected release view: $*" >&2; exit 2 ;;
    esac ;;
  "release upload")
    shift 2
    shift   # the tag
    files=(); clobber=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --clobber) clobber=1; shift ;;
        --repo) shift 2 ;;
        -*) echo "stub gh: unexpected release upload flag $1" >&2; exit 2 ;;
        *) files+=("$1"); shift ;;
      esac
    done
    mkdir -p "$STUB_FIXTURE/release"
    line=""
    for f in "${files[@]}"; do
      b=$(basename "$f")
      if [ -e "$STUB_FIXTURE/release/$b" ] && [ "$clobber" -eq 0 ]; then
        echo "stub gh: asset under the same name $b already exists" >&2; exit 1
      fi
      cp "$f" "$STUB_FIXTURE/release/$b"
      line+="$b "
    done
    [ "$clobber" -eq 1 ] && line+="--clobber"
    printf '%s\n' "${line% }" >> "$STUB_CALLS/upload" ;;
  "workflow run")
    shift 2
    printf '%s\n' "$*" >> "$STUB_CALLS/workflow-run" ;;
  *) echo "stub gh: unexpected args: $*" >&2; exit 2 ;;
esac
STUB
chmod +x "$WORK/bin/gh"

# Run a command with the stub gh first on PATH and the given fixture.
with_stub() {
    local fx=$1
    shift
    rm -rf "$WORK/calls"
    mkdir -p "$WORK/calls"
    PATH="$WORK/bin:$PATH" STUB_FIXTURE="$fx" STUB_CALLS="$WORK/calls" GITHUB_REPOSITORY=example/fips "$@"
}

# ── check-provenance.sh ─────────────────────────────────────────────────────

# A repository with one commit; SHA is the commit the tag would point at.
SRC="$WORK/src"
mkdir -p "$SRC"
git -C "$SRC" init -q
printf 'fips source\n' > "$SRC/README.md"
git -C "$SRC" add README.md
git -C "$SRC" -c user.name=t -c user.email=t@example.invalid commit -q -m init
SHA=$(git -C "$SRC" rev-parse HEAD)

PWF="$WORK/prov-workflows"
mkdir -p "$PWF"
: > "$PWF/package-linux.yml"
: > "$PWF/package-macos.yml"

# Print a run object. Args: id event head_branch conclusion [head_sha]
prun() {
    printf '{"id":%s,"event":"%s","head_branch":"%s","head_sha":"%s","status":"completed","conclusion":"%s"}' \
        "$1" "$2" "$3" "${5:-$SHA}" "$4"
}
OTHER_SHA=ffffffffffffffffffffffffffffffffffffffff

# Make an artifact zip holding the files given. Args: fixture artifact-id files...
pzip() {
    local fx=$1 aid=$2
    shift 2
    mkdir -p "$fx/zips"
    zip -q -j "$fx/zips/$aid.zip" "$@"
}

# The healthy fixture: a push run of package-linux with one artifact holding
# the .deb and the tarball, a workflow_dispatch run of package-macos holding
# the .pkg, and a pull_request run of package-macos holding prpayload.
# Beside them, each holding one file of its own that no qualifying run built:
# an expired artifact of the push run (expired.deb), a push run of the trunk
# branch at the same commit (trunk.deb), a failed push run of the tag
# (failed.deb), and a successful push run of the tag at another commit
# (othersha.deb). The stub gh ignores the head_sha query parameter, so only
# check-provenance.sh's own filters keep those files out.
pfixture() {
    local fx="$WORK/pfx/$1"
    mkdir -p "$fx/runs" "$fx/artifacts" "$fx/build" "$fx/assets"
    printf 'deb bytes\n' > "$fx/build/fips_9.9.9_amd64.deb"
    printf 'tar bytes\n' > "$fx/build/fips-9.9.9-linux-x86_64.tar.gz"
    printf 'pkg bytes\n' > "$fx/build/fips-9.9.9-macos-arm64.pkg"
    printf 'pr bytes\n' > "$fx/build/prpayload.pkg"
    printf 'expired bytes\n' > "$fx/build/expired.deb"
    printf 'trunk bytes\n' > "$fx/build/trunk.deb"
    printf 'failed bytes\n' > "$fx/build/failed.deb"
    printf 'other sha bytes\n' > "$fx/build/othersha.deb"
    printf '{"workflow_runs":[%s,%s,%s,%s]}\n' "$(prun 101 push "$TAG" success)" "$(prun 102 push maint success)" \
        "$(prun 103 push "$TAG" failure)" "$(prun 104 push "$TAG" success "$OTHER_SHA")" \
        > "$fx/runs/package-linux.yml.json"
    printf '{"workflow_runs":[%s,%s]}\n' "$(prun 201 workflow_dispatch "$TAG" success)" \
        "$(prun 202 pull_request "$TAG" success)" > "$fx/runs/package-macos.yml.json"
    echo '{"artifacts":[{"id":1001,"expired":false},{"id":1002,"expired":true}]}' > "$fx/artifacts/101.json"
    echo '{"artifacts":[{"id":1020,"expired":false}]}' > "$fx/artifacts/102.json"
    echo '{"artifacts":[{"id":1003,"expired":false}]}' > "$fx/artifacts/103.json"
    echo '{"artifacts":[{"id":1004,"expired":false}]}' > "$fx/artifacts/104.json"
    echo '{"artifacts":[{"id":2001,"expired":false}]}' > "$fx/artifacts/201.json"
    echo '{"artifacts":[{"id":2002,"expired":false}]}' > "$fx/artifacts/202.json"
    pzip "$fx" 1001 "$fx/build/fips_9.9.9_amd64.deb" "$fx/build/fips-9.9.9-linux-x86_64.tar.gz"
    pzip "$fx" 2001 "$fx/build/fips-9.9.9-macos-arm64.pkg"
    pzip "$fx" 2002 "$fx/build/prpayload.pkg"
    pzip "$fx" 1002 "$fx/build/expired.deb"
    pzip "$fx" 1020 "$fx/build/trunk.deb"
    pzip "$fx" 1003 "$fx/build/failed.deb"
    pzip "$fx" 1004 "$fx/build/othersha.deb"
    cp "$fx/build/fips_9.9.9_amd64.deb" "$fx/build/fips-9.9.9-linux-x86_64.tar.gz" "$fx/assets/"
    (cd "$fx/assets" && sha256sum fips_9.9.9_amd64.deb fips-9.9.9-linux-x86_64.tar.gz > checksums-linux.txt)
    git -C "$SRC" archive --format=tar.gz --prefix="fips-$VERSION/" -o "$fx/assets/fips-$VERSION-source.tar.gz" "$SHA"
    printf 'any signature\n' > "$fx/assets/fips_9.9.9_amd64.deb.asc"
    printf '%s\n' "$fx"
}

provenance() {
    local fx=$1
    with_stub "$fx" env TAG="$TAG" SHA="$SHA" WORKFLOW_DIR="$PWF" \
        bash "$PROVENANCE" --repo-dir "$SRC" "$fx/assets"
}

defcase
fx=$(pfixture traced)
check "provenance: CI-built assets, their checksums and the source tarball are traced" zero \
    "Provenance check PASSED" provenance "$fx" || true

defcase
fx=$(pfixture untraced)
printf 'hand made\n' > "$fx/assets/fips_9.9.9_arm64.deb"
check "provenance: a hand-uploaded asset is untraced" nonzero \
    "fips_9.9.9_arm64.deb \(no artifact of a $TAG run has these bytes\)" provenance "$fx" || true

defcase
fx=$(pfixture dispatch)
cp "$fx/build/fips-9.9.9-macos-arm64.pkg" "$fx/assets/"
check "provenance: an asset from a workflow_dispatch run on the tag is traced" zero \
    "traced: fips-9.9.9-macos-arm64.pkg \(artifact package-macos.yml.201.2001\)" provenance "$fx" || true

defcase
fx=$(pfixture pullrequest)
cp "$fx/build/prpayload.pkg" "$fx/assets/"
check "provenance: an asset only a pull_request run built is untraced" nonzero \
    "prpayload.pkg \(no artifact" provenance "$fx" || true

# Each file below sits in an artifact the stub serves, so removing the filter
# that excludes its run or artifact makes it traced and the case go red.
for excluded in "expired.deb:in an expired artifact" "trunk.deb:in a run of another branch at the same commit" \
        "failed.deb:in a failed run of the tag" "othersha.deb:in a run of the tag at another commit"; do
    defcase
    name=${excluded%%:*}
    fx=$(pfixture "excluded-${name%.deb}")
    cp "$fx/build/$name" "$fx/assets/"
    check "provenance: an asset found only ${excluded#*:} is untraced" nonzero \
        "$name \(no artifact of a $TAG run has these bytes\)" provenance "$fx" || true
done

defcase
fx=$(pfixture badsource)
git -C "$SRC" archive --format=tar.gz --prefix="fips-$VERSION-other/" -o "$fx/assets/fips-$VERSION-source.tar.gz" "$SHA"
check "provenance: a source tarball that differs from git archive is untraced" nonzero \
    "fips-$VERSION-source.tar.gz \(its contents differ from git archive" provenance "$fx" || true

defcase
fx=$(pfixture badchecksums)
printf '%s  fips_9.9.9_amd64.deb\n' "$(printf 'other\n' | sha256sum | cut -d' ' -f1)" > "$fx/assets/checksums-linux.txt"
check "provenance: a checksums file with a wrong hash is untraced" nonzero \
    "checksums-linux.txt \(its hash for fips_9.9.9_amd64.deb does not match" provenance "$fx" || true

defcase
fx=$(pfixture sourcesums)
(cd "$fx/assets" && sha256sum "fips-$VERSION-source.tar.gz" > checksums-source.txt)
check "provenance: checksums-source.txt naming the traced source tarball is traced" zero \
    "traced: checksums-source.txt \(every line matches a traced asset\)" provenance "$fx" || true

defcase
fx=$(pfixture badsourcesums)
printf '%s  fips-%s-source.tar.gz\n' "$(printf 'other\n' | sha256sum | cut -d' ' -f1)" "$VERSION" \
    > "$fx/assets/checksums-source.txt"
check "provenance: checksums-source.txt with a wrong hash is untraced" nonzero \
    "checksums-source.txt \(its hash for fips-$VERSION-source.tar.gz does not match" provenance "$fx" || true

defcase
fx=$(pfixture apifails)
: > "$fx/gh-fails"
check "provenance: an API failure is reported as could not run" nonzero "cannot judge provenance" provenance "$fx" || true

# ── await-signature.sh ──────────────────────────────────────────────────────

afixture() {
    local fx="$WORK/afx/$1"
    mkdir -p "$fx/release"
    printf 'source bytes\n' > "$fx/release/fips-$VERSION-source.tar.gz"
    printf '%s\n' "$fx"
}

await_sig() {
    local fx=$1 k=${2:-a}
    with_stub "$fx" env SIGNATURE_POLLS=3 SIGNATURE_INTERVAL=0 bash "$AWAIT_SIG" \
        --key-file "$WORK/keys/$k/pub.asc" --fingerprint "$(cat "$WORK/keys/a/fpr")" "$TAG" "fips-$VERSION-source.tar.gz"
}

defcase
fx=$(afixture arrives)
mkdir -p "$fx/release.1"
cp "$fx/release/fips-$VERSION-source.tar.gz" "$fx/release.1/"
sign_with a "$fx/release" >/dev/null
if check "await-signature: a signature arriving on the second poll is accepted" zero "has a valid signature" await_sig "$fx"; then
    calls=$(cat "$WORK/calls/download" 2>/dev/null || echo 0)
    [ "$calls" -eq 2 ] || fail "await-signature: expected 2 downloads, saw $calls"
fi

defcase
fx=$(afixture never)
check "await-signature: no signature within the budget times out" nonzero \
    "Gave up after 3 polls: fips-$VERSION-source.tar.gz.asc is not on the $TAG release" await_sig "$fx" || true
grep -q "re-run AUR Publish once Release Signing has finished" <<<"$LAST_OUT" ||
    fail "await-signature: the timeout does not say to re-run AUR Publish"

defcase
fx=$(afixture wrongkey)
sign_with b "$fx/release" >/dev/null
check "await-signature: a signature by another key never satisfies it" nonzero \
    "is not valid: signed by a key that does not chain" await_sig "$fx" b || true

# ── tag-signed.sh ───────────────────────────────────────────────────────────

# v0.5.x and earlier tags are not signed (exit 1); v0.6.0, its release
# candidates and later tags are (exit 0), compared as numbers, so a two-digit minor is later than 6. The rc1 and
# dev forms without a dash are the versions the AUR build job derives.
for t in v0.5.4 v0.5.4-rc1 v0.5.4rc1 v0.5.4dev v0.5.0 v0.4.2 v0.0.1 v0.05.9; do
    defcase
    check "tag-signed: $t is not signed" one "^$t is not signed" bash "$TAG_SIGNED" "$t" || true
done
for t in v0.6.0 v0.6.0-rc1 v0.6.0dev v0.6.1 v0.7.0 v0.10.0 v0.10.0-rc1 v0.12.3 v0.06.0 v1.0.0 v1.0.0-rc1 v1.2.3 v10.0.0; do
    defcase
    check "tag-signed: $t is signed" zero "^$t is signed$" bash "$TAG_SIGNED" "$t" || true
done
for t in maint v1 vtest v0.6x 0.6.0 ""; do
    defcase
    check "tag-signed: '$t' is not a release version" two "is not a release version" bash "$TAG_SIGNED" "$t" || true
done
defcase
check "tag-signed: no argument is bad usage" two "usage" bash "$TAG_SIGNED" || true

# ── request-signing.sh ──────────────────────────────────────────────────────

defcase
mkdir -p "$WORK/rfx/ok"
if check "request-signing: dispatches Release Signing on the tag" zero "Requested Release Signing for $TAG" \
        with_stub "$WORK/rfx/ok" env TAG="$TAG" bash "$REQUEST"; then
    recorded=$(cat "$WORK/calls/workflow-run" 2>/dev/null || true)
    [ "$recorded" = "release-signing.yml --repo example/fips --ref $TAG -f tag=$TAG" ] ||
        fail "request-signing: gh workflow run got '$recorded'"
fi

defcase
mkdir -p "$WORK/rfx/fails"
: > "$WORK/rfx/fails/gh-fails"
check "request-signing: a failed dispatch fails the step" nonzero "Start it by hand" \
    with_stub "$WORK/rfx/fails" env TAG="$TAG" bash "$REQUEST" || true

defcase
check "request-signing: a branch is not a release tag" nonzero "is not a release tag" \
    with_stub "$WORK/rfx/ok" env TAG=maint bash "$REQUEST" || true

for t in v0.5.4 v0.5.4-rc1; do
    defcase
    if check "request-signing: $t is not signed, so nothing is dispatched" zero "Not requesting Release Signing for $t" \
            with_stub "$WORK/rfx/ok" env TAG="$t" bash "$REQUEST"; then
        [ ! -e "$WORK/calls/workflow-run" ] ||
            fail "request-signing: $t dispatched '$(cat "$WORK/calls/workflow-run")'"
    fi
done

for t in v0.6.0 v0.6.0-rc1 v0.10.0; do
    defcase
    if check "request-signing: $t is signed, so Release Signing is dispatched" zero "Requested Release Signing for $t" \
            with_stub "$WORK/rfx/ok" env TAG="$t" bash "$REQUEST"; then
        recorded=$(cat "$WORK/calls/workflow-run" 2>/dev/null || true)
        [ "$recorded" = "release-signing.yml --repo example/fips --ref $t -f tag=$t" ] ||
            fail "request-signing: $t: gh workflow run got '$recorded'"
    fi
done

# ── attach-source-tarball.sh ────────────────────────────────────────────────

# A checkout of a tag that has release signing (ATREE) and one cut before it
# (OLDTREE, no request-signing.sh).
ATREE="$WORK/atree"
OLDTREE="$WORK/oldtree"
for t in "$ATREE" "$OLDTREE"; do
    mkdir -p "$t"
    git -C "$t" init -q
    printf 'fips source\n' > "$t/README.md"
    git -C "$t" add README.md
done
mkdir -p "$ATREE/packaging/signing"
printf '#!/bin/sh\n' > "$ATREE/packaging/signing/request-signing.sh"
git -C "$ATREE" add packaging/signing/request-signing.sh
for t in "$ATREE" "$OLDTREE"; do
    git -C "$t" -c user.name=t -c user.email=t@example.invalid commit -q -m init
done
SNAME="fips-$VERSION-source.tar.gz"

# A release fixture whose release/ holds a .deb and the files given.
xfixture() {
    local fx="$WORK/xfx/$1"
    mkdir -p "$fx/release"
    printf 'deb bytes\n' > "$fx/release/fips_9.9.9_amd64.deb"
    printf '%s\n' "$fx"
}

# Run attach-source-tarball.sh in a tree against a fixture. Args: fixture [tree]
attach() {
    local fx=$1 tree=${2:-$ATREE}
    : > "$WORK/attach-output"
    (cd "$tree" && with_stub "$fx" env TAG="$TAG" GITHUB_OUTPUT="$WORK/attach-output" bash "$ATTACH")
}

# Fail the current case unless checksums-source.txt in fixture $1 verifies
# the tarball beside it. Args: fixture case-name
sums_verify() {
    (cd "$1/release" && sha256sum --strict -c checksums-source.txt >/dev/null 2>&1) ||
        fail "$2: checksums-source.txt does not verify the attached tarball"
}

defcase
fx=$(xfixture fresh)
if check "attach: a release without the tarball gets it and its checksums file" zero \
        "$SNAME" attach "$fx"; then
    [ -f "$fx/release/$SNAME" ] && [ -f "$fx/release/checksums-source.txt" ] ||
        fail "attach: fresh: the tarball or checksums-source.txt was not uploaded"
    sums_verify "$fx" "attach: fresh"
    want=$(git -C "$ATREE" archive --format=tar --prefix="fips-$VERSION/" HEAD | sha256sum)
    have=$(gunzip -c "$fx/release/$SNAME" | sha256sum)
    [ "$want" = "$have" ] || fail "attach: fresh: the tarball is not git archive of HEAD"
    [ "$(cat "$WORK/calls/upload")" = "$(printf '%s\n%s' "$SNAME" checksums-source.txt)" ] ||
        fail "attach: fresh: uploads were '$(cat "$WORK/calls/upload")'"
    grep -qx 'signing=true' "$WORK/attach-output" || fail "attach: fresh: signing=true was not written"
fi

defcase
fx=$(xfixture published)
# A published tarball with the right contents but gzip bytes a fresh archive
# would not reproduce, so a checksum of a fresh archive cannot match it.
git -C "$ATREE" archive --format=tar --prefix="fips-$VERSION/" HEAD | gzip -1n > "$fx/release/$SNAME"
before=$(sha256sum < "$fx/release/$SNAME")
if check "attach: a release with the tarball but no checksums file gets one for the published bytes" zero \
        "checksumming the published tarball" attach "$fx"; then
    sums_verify "$fx" "attach: published"
    [ "$(sha256sum < "$fx/release/$SNAME")" = "$before" ] || fail "attach: published: the tarball was replaced"
    [ "$(cat "$WORK/calls/upload")" = checksums-source.txt ] ||
        fail "attach: published: uploads were '$(cat "$WORK/calls/upload")'"
    [ "$(cat "$WORK/calls/download" 2>/dev/null)" = 1 ] || fail "attach: published: the tarball was not downloaded"
fi

defcase
fx=$(xfixture both)
printf 'published tarball\n' > "$fx/release/$SNAME"
(cd "$fx/release" && sha256sum "$SNAME" > checksums-source.txt)
if check "attach: a release with both files is left untouched" zero "already attached" attach "$fx"; then
    [ ! -e "$WORK/calls/upload" ] || fail "attach: both: uploaded '$(cat "$WORK/calls/upload")'"
    grep -qx 'signing=true' "$WORK/attach-output" || fail "attach: both: signing=true was not written"
fi

defcase
fx=$(xfixture predates)
if check "attach: a tag that predates release signing gets nothing" zero "predates release signing" \
        attach "$fx" "$OLDTREE"; then
    [ ! -e "$WORK/calls/upload" ] || fail "attach: predates: uploaded '$(cat "$WORK/calls/upload")'"
    [ ! -s "$WORK/attach-output" ] || fail "attach: predates: wrote output '$(cat "$WORK/attach-output")'"
fi

defcase
fx=$(xfixture orphansums)
printf '%064d  %s\n' 0 "$SNAME" > "$fx/release/checksums-source.txt"
if check "attach: a checksums file without its tarball is replaced to match the new tarball" zero \
        "had checksums-source.txt but no $SNAME" attach "$fx"; then
    sums_verify "$fx" "attach: orphansums"
    [ "$(cat "$WORK/calls/upload")" = "$(printf '%s\n%s' "$SNAME" "checksums-source.txt --clobber")" ] ||
        fail "attach: orphansums: uploads were '$(cat "$WORK/calls/upload")'"
fi

# ── testing/check-release-key.sh ────────────────────────────────────────────

# Make a fixture tree. Args: name fingerprint-shown-in-docs (or "none").
# The key files are added by the caller.
ktree() {
    local t="$WORK/ktree/$1" shown=$2 text
    mkdir -p "$t/docs/how-to" "$t/packaging/signing"
    if [ "$shown" = none ]; then
        text="The release signing key is not yet published. <!-- release-key-fingerprint -->"
    else
        text="Release signing key: \`$(sed -E 's/(.{4})/\1 /g; s/ $//' <<<"$shown")\` <!-- release-key-fingerprint -->"
    fi
    printf '# Fixture\n\n%s\n' "$text" > "$t/README.md"
    printf '# Verify\n\n%s\n' "$text" > "$t/docs/how-to/verify-downloads.md"
    printf '%s\n' "$t"
}

# Publish KEY's public key and fingerprint in tree T.
kpublish() {
    cp "$WORK/keys/$2/pub.asc" "$1/packaging/signing/fips-release-key.asc"
    cp "$WORK/keys/$2/fpr" "$1/packaging/signing/fips-release-key.fingerprint"
}

key_guard() {
    git -C "$1" init -q 2>/dev/null || true
    git -C "$1" add -A
    REPO_ROOT="$1" bash "$KEY_GUARD"
}

A_FPR=$(cat "$WORK/keys/a/fpr")
B_FPR=$(cat "$WORK/keys/b/fpr")

defcase
t=$(ktree clean "$A_FPR"); kpublish "$t" a
check "key guard: a clean tree passes" zero "is primary $A_FPR" key_guard "$t" || true

defcase
t=$(ktree pre none)
check "key guard: the pre-ceremony tree passes" zero "no release signing key is published yet" key_guard "$t" || true

defcase
t=$(ktree preshown "$A_FPR")
check "key guard: a fingerprint shown before any key is published fails" nonzero \
    "shows a fingerprint, but no release key is published" key_guard "$t" || true

defcase
t=$(ktree private "$A_FPR"); kpublish "$t" a
cp "$WORK/keys/a/sub-secret.asc" "$t/packaging/signing/oops.asc"
check "key guard: a private key block fails" nonzero "packaging/signing/oops.asc contains a private key block" key_guard "$t" || true

defcase
t=$(ktree fprmismatch "$A_FPR"); kpublish "$t" a
cp "$WORK/keys/b/fpr" "$t/packaging/signing/fips-release-key.fingerprint"
check "key guard: a fingerprint file for another key fails" nonzero "the primary key is $A_FPR, but" key_guard "$t" || true

defcase
t=$(ktree docsmismatch "$A_FPR"); kpublish "$t" a
sed -i "s/<!--/<!-- --> \`$B_FPR\` <!--/" "$t/README.md"
check "key guard: docs showing another fingerprint fail" nonzero "README.md shows a fingerprint other than $A_FPR" \
    key_guard "$t" || true

defcase
t=$(ktree onefile "$A_FPR"); kpublish "$t" a
rm "$t/packaging/signing/fips-release-key.fingerprint"
check "key guard: only one of the key files fails" nonzero "only one of" key_guard "$t" || true

defcase
t=$(ktree cansign "$(cat "$WORK/keys/cansign/fpr")"); kpublish "$t" cansign
check "key guard: a primary that can sign fails" nonzero "it must be certify-only" key_guard "$t" || true

defcase
t=$(ktree rsa "$(cat "$WORK/keys/rsa/fpr")"); kpublish "$t" rsa
check "key guard: a primary that is not EdDSA fails" nonzero "the primary key's algorithm is 1, not EdDSA \(22\)" \
    key_guard "$t" || true

defcase
t=$(ktree nosub "$A_FPR"); kpublish "$t" a
cp "$WORK/keys/a/pub-nosub.asc" "$t/packaging/signing/fips-release-key.asc"
check "key guard: a key with no signing subkey fails" nonzero "has no signing subkey with an expiry" key_guard "$t" || true

defcase
t=$(ktree noexp "$(cat "$WORK/keys/noexp/fpr")"); kpublish "$t" noexp
check "key guard: a signing subkey that never expires fails" nonzero "has no signing subkey with an expiry" \
    key_guard "$t" || true

# -----------------------------------------------------------------------------

echo "cases defined: $CASES_DEFINED, ran: $CASES_RAN, failed: $FAILED"
if [ "$CASES_RAN" -ne "$CASES_DEFINED" ]; then
    echo "FAIL: not every defined case ran"
    exit 1
fi
[ "$FAILED" -eq 0 ]
