#!/bin/bash
# ── Release signing key guard ───────────────────────────────────────────────
# Checks the published release signing key and every place its fingerprint
# is printed for users, so they cannot drift apart, and that no secret key is
# ever committed.
#
#   * No tracked file contains an armored private key block.
#   * packaging/signing/fips-release-key.asc (the public key) and
#     packaging/signing/fips-release-key.fingerprint (the pin every signing
#     script reads) exist together or not at all.
#   * README.md and docs/how-to/verify-downloads.md each carry a line marked
#     with <!-- release-key-fingerprint -->.
#   * When the key is published:
#       - the fingerprint file is one line of 40 upper-case hex digits;
#       - the key file holds one primary key, EdDSA (algorithm 22), whose
#         fingerprint is the file's and whose own capability is certify only;
#       - it has at least one signing subkey with an expiry;
#       - every marked line shows the same fingerprint, spaces aside.
#   * When it is not, the marked lines carry no fingerprint, and the guard
#     says the key is unpublished and passes. Signing a tag of the v0.6
#     series or later then fails red; v0.5.x and earlier tags are not signed.
#
# REPO_ROOT overrides the tree checked (the fixture tests use it); the tree
# must be a git work tree, since only tracked files are swept.
#
# Exit 0 = clean. Exit 1 = a finding. Exit 2 = the guard could not run (git or
# gpg missing, or the tree unreadable); never treated as a pass.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="${REPO_ROOT:-$SCRIPT_DIR/..}"
KEY=packaging/signing/fips-release-key.asc
FPR_FILE=packaging/signing/fips-release-key.fingerprint
DOCS=(README.md docs/how-to/verify-downloads.md)
MARK='<!-- release-key-fingerprint -->'

if ! command -v git >/dev/null 2>&1; then
    echo "check-release-key: git not found" >&2
    exit 2
fi
if ! git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "check-release-key: $REPO_ROOT is not a git work tree" >&2
    exit 2
fi

findings=0
finding() {
    echo "FAIL: $*"
    findings=1
}

# ── No secret key in the tree ───────────────────────────────────────────────
# The armor line is matched as a whole line, written so this file does not
# match itself.
rc=0
hits=$(git -C "$REPO_ROOT" grep -lE -e '^-{5}BEGIN PGP PRIVATE KEY BLOCK-{5}' 2>&1) || rc=$?
case $rc in
    0) while IFS= read -r f; do finding "$f contains a private key block"; done <<< "$hits" ;;
    1) ;;
    *) echo "check-release-key: git grep failed: $hits" >&2; exit 2 ;;
esac

# ── The marked fingerprint lines ────────────────────────────────────────────
declare -A MARKED=()
for doc in "${DOCS[@]}"; do
    if [[ ! -f "$REPO_ROOT/$doc" ]]; then
        finding "$doc is missing"
        continue
    fi
    lines=$(grep -F -- "$MARK" "$REPO_ROOT/$doc" || true)
    if [[ -z "$lines" ]]; then
        finding "$doc has no line marked $MARK"
        continue
    fi
    MARKED[$doc]=$lines
done

# Print every 40-hex-digit run on the lines given, spaces and backticks removed.
fingerprints_in() {
    tr -d ' `' <<< "$1" | grep -oE '[0-9A-Fa-f]{40}' | tr '[:lower:]' '[:upper:]' || true
}

have_key=0; have_fpr=0
[[ -f "$REPO_ROOT/$KEY" ]] && have_key=1
[[ -f "$REPO_ROOT/$FPR_FILE" ]] && have_fpr=1

if [[ $have_key -eq 0 && $have_fpr -eq 0 ]]; then
    for doc in "${!MARKED[@]}"; do
        [[ -z "$(fingerprints_in "${MARKED[$doc]}")" ]] ||
            finding "$doc shows a fingerprint, but no release key is published"
    done
    if [[ $findings -ne 0 ]]; then
        echo "check-release-key FAILED"
        exit 1
    fi
    echo "check-release-key: no release signing key is published yet ($KEY and $FPR_FILE are absent); signing a tag of the v0.6 series or later will fail until it is"
    exit 0
fi
if [[ $have_key -ne $have_fpr ]]; then
    finding "only one of $KEY and $FPR_FILE exists; publish both or neither"
    echo "check-release-key FAILED"
    exit 1
fi

# ── The published key ───────────────────────────────────────────────────────
mapfile -t fpr_lines < "$REPO_ROOT/$FPR_FILE"
FPR=${fpr_lines[0]:-}
if [[ ${#fpr_lines[@]} -ne 1 || ! "$FPR" =~ ^[0-9A-F]{40}$ ]]; then
    finding "$FPR_FILE must be one line of 40 upper-case hex digits"
fi

if ! command -v gpg >/dev/null 2>&1; then
    echo "check-release-key: gpg not found; cannot read $KEY" >&2
    exit 2
fi
# shellcheck source=packaging/signing/lib.sh
. "$SCRIPT_DIR/../packaging/signing/lib.sh"
trap sig_cleanup EXIT
sig_new_home HOME_DIR || { echo "check-release-key: cannot make a temporary gpg home" >&2; exit 2; }
if ! listing=$(GNUPGHOME="$HOME_DIR" gpg --batch --no-tty --with-colons --fixed-list-mode \
        --show-keys -- "$REPO_ROOT/$KEY" 2>/dev/null); then
    finding "$KEY could not be read as an OpenPGP key"
    echo "check-release-key FAILED"
    exit 1
fi

# "pub <algo> <own capabilities> <fpr>" and "sub <expiry or -> <capabilities> <fpr>".
summary=$(awk -F: '
    $1 == "pub" || $1 == "sub" { kind = $1; algo = $4; expiry = ($7 == "" ? "-" : $7); caps = $12; want = 1; next }
    $1 == "fpr" && want {
        own = caps; gsub(/[A-Z]/, "", own)
        if (kind == "pub") print "pub", algo, (own == "" ? "-" : own), $10
        else print "sub", expiry, (caps == "" ? "-" : caps), $10
        want = 0
    }' <<< "$listing")

mapfile -t pubs < <(grep '^pub ' <<< "$summary")
if [[ ${#pubs[@]} -ne 1 ]]; then
    finding "$KEY holds ${#pubs[@]} primary keys; it must hold exactly one"
else
    read -r _ algo own pfpr <<< "${pubs[0]}"
    [[ "$algo" == 22 ]] || finding "the primary key's algorithm is $algo, not EdDSA (22)"
    [[ "$pfpr" == "$FPR" ]] || finding "the primary key is $pfpr, but $FPR_FILE says $FPR"
    [[ "$own" == c ]] || finding "the primary key's own capabilities are '$own'; it must be certify-only ('c')"
fi
signing_subs=$(awk '$1 == "sub" && $3 ~ /s/ && $2 != "-"' <<< "$summary")
[[ -n "$signing_subs" ]] || finding "$KEY has no signing subkey with an expiry"

for doc in "${DOCS[@]}"; do
    [[ -n "${MARKED[$doc]:-}" ]] || continue
    shown=$(fingerprints_in "${MARKED[$doc]}")
    if [[ -z "$shown" ]]; then
        finding "$doc's marked line shows no fingerprint"
    elif grep -qvx -- "$FPR" <<< "$shown"; then
        finding "$doc shows a fingerprint other than $FPR"
    fi
done

if [[ $findings -ne 0 ]]; then
    echo "check-release-key FAILED"
    exit 1
fi
echo "check-release-key: $KEY is primary $FPR, matching $FPR_FILE and the marked lines in ${DOCS[*]}"
exit 0
