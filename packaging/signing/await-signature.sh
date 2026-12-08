#!/usr/bin/env bash
# Wait until a release asset carries a valid signature.
#
# Usage: await-signature.sh [--key-file FILE]... [--fingerprint FPR]
#                           [--default-branch-key] TAG ASSET
#
# The AUR publish job runs this before it pushes a PKGBUILD that names the
# release's source tarball and its signature: makepkg would refuse a missing
# or bad signature on every user's machine. Each poll downloads ASSET and
# ASSET.asc from the TAG release and judges the pair with lib.sh's signature
# policy. The key options are described in lib.sh.
#
# Required environment variables:
#   GITHUB_REPOSITORY  owner/repo
#   GH_TOKEN           token with contents:read (read by gh)
# Optional:
#   SIGNATURE_POLLS    number of polls before giving up (default 60)
#   SIGNATURE_INTERVAL seconds between polls (default 60)
#
# Exit status: 0 the signature is valid; 1 the budget ran out first; 2 the
# script could not run.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=packaging/signing/lib.sh
. "$HERE/lib.sh"

usage() {
    sig_err "usage: await-signature.sh [--key-file FILE]... [--fingerprint FPR] [--default-branch-key] TAG ASSET"
    exit 2
}

ARGS=()
while [[ $# -gt 0 ]]; do
    sig_common_opt "$@" || usage
    if [[ "$SIG_SHIFT" -gt 0 ]]; then
        shift "$SIG_SHIFT"
        continue
    fi
    case "$1" in
        -*) usage ;;
        *) ARGS+=("$1"); shift ;;
    esac
done
[[ ${#ARGS[@]} -eq 2 ]] || usage
TAG=${ARGS[0]}
ASSET=${ARGS[1]}
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set}"
SIGNATURE_POLLS="${SIGNATURE_POLLS:-60}"
SIGNATURE_INTERVAL="${SIGNATURE_INTERVAL:-60}"
sig_require_gpg || exit 2

trap sig_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

rc=0
sig_resolve_keyring || rc=$?
[[ $rc -eq 0 ]] || exit "$rc"
sig_new_home PUBHOME
sig_import_keys "$PUBHOME" || exit 2
sig_new_home DL

last="not checked yet"
for ((poll = 1; poll <= SIGNATURE_POLLS; poll++)); do
    rm -f -- "$DL/$ASSET" "$DL/$ASSET.asc"
    if ! gh release download "$TAG" --repo "$GITHUB_REPOSITORY" --dir "$DL" \
            --pattern "$ASSET" --pattern "$ASSET.asc" </dev/null >/dev/null 2>"$DL/err"; then
        last="download failed: $(tr '\n' ' ' < "$DL/err")"
    elif [[ ! -f "$DL/$ASSET" ]]; then
        last="$ASSET is not on the $TAG release"
    elif [[ ! -f "$DL/$ASSET.asc" ]]; then
        last="$ASSET.asc is not on the $TAG release"
    elif sig_check "$PUBHOME" "$SIG_PIN" "$DL/$ASSET.asc" "$DL/$ASSET"; then
        echo "$ASSET on $TAG has a valid signature by $SIG_PIN"
        exit 0
    else
        last="$ASSET.asc is not valid: $SIG_REASON"
    fi
    echo "Poll $poll/$SIGNATURE_POLLS: $last"
    if [[ "$poll" -lt "$SIGNATURE_POLLS" ]]; then sleep "$SIGNATURE_INTERVAL"; fi
done

echo "Gave up after $SIGNATURE_POLLS polls: $last" >&2
echo "Approve or re-run Release Signing for $TAG, then re-run AUR Publish once Release Signing has finished." >&2
exit 1
