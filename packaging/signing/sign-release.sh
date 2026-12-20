#!/usr/bin/env bash
# Make a detached, ASCII-armored signature (<file>.asc) for every file in a
# directory, with the release signing subkey.
#
# Usage: sign-release.sh [--key-file FILE]... [--fingerprint FPR]
#                        [--default-branch-key] DIR
#
# The Release Signing workflow's sign job runs this on the release assets that
# lack a valid signature. Every regular file in DIR that is not itself an .asc
# is signed; an existing <file>.asc is replaced.
#
# Required environment variables:
#   RELEASE_SIGNING_KEY        armored output of
#                              `gpg --export-secret-subkeys <subkey>!`: the
#                              signing subkey alone, with the primary as a stub
#   RELEASE_SIGNING_PASSPHRASE the subkey's passphrase
#
# The key options are described in lib.sh. The secret is imported into a
# private temporary gpg home, removed on exit together with its agent and
# sockets. The script refuses, before signing anything, when:
#   * the imported primary is not the pinned fingerprint;
#   * the primary's secret is present (the whole key was exported, not the
#     subkey alone);
#   * there is no usable signing subkey (present, not expired or revoked);
#   * there is more than one usable signing subkey.
# It warns when the subkey expires within 90 days. Every new signature is
# then checked against the public key files in a separate public-only home,
# so a key file that lacks the subkey (a renewal step missed) fails here,
# before anything is uploaded; the new signatures are removed in that case.
#
# Nothing here prints key or passphrase material: only the subkey's
# fingerprint, its expiry, the names of the files signed and, when a
# signature fails, gpg's own messages. Its messages from the import are not
# shown, because for a malformed armor header they quote a line of the key.
#
# Exit status: 0 every file signed and checked; 1 a refusal or a failed
# signature; 2 the script could not run.

set -euo pipefail
umask 077

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=packaging/signing/lib.sh
. "$HERE/lib.sh"

usage() {
    sig_err "usage: sign-release.sh [--key-file FILE]... [--fingerprint FPR] [--default-branch-key] DIR"
    exit 2
}

# Print what gpg wrote to the file $1, indented, or that it wrote nothing.
gpg_said() {
    if [[ -s "$1" ]]; then
        sig_err "gpg said:"
        sed 's/^/  /' "$1" >&2
    else
        sig_err "gpg printed no reason."
    fi
}

DIR=""
while [[ $# -gt 0 ]]; do
    sig_common_opt "$@" || usage
    if [[ "$SIG_SHIFT" -gt 0 ]]; then
        shift "$SIG_SHIFT"
        continue
    fi
    case "$1" in
        -h|--help) usage ;;
        -*) sig_err "unknown option $1"; usage ;;
        *) [[ -z "$DIR" ]] || usage; DIR=$1; shift ;;
    esac
done
[[ -n "$DIR" ]] || usage
[[ -d "$DIR" ]] || { sig_err "$DIR is not a directory"; exit 2; }
sig_require_gpg || exit 2

if [[ -z "${RELEASE_SIGNING_KEY:-}" ]]; then
    sig_err "RELEASE_SIGNING_KEY is empty: set the signing subkey as a secret of the release-signing environment"
    exit 1
fi
if [[ -z "${RELEASE_SIGNING_PASSPHRASE:-}" ]]; then
    sig_err "RELEASE_SIGNING_PASSPHRASE is empty: set the subkey's passphrase as a secret of the release-signing environment"
    exit 1
fi

mapfile -t FILES < <(sig_assets "$DIR")
if [[ ${#FILES[@]} -eq 0 ]]; then
    sig_err "Nothing to sign in $DIR"
    exit 1
fi

trap sig_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Resolve (and fetch) the public key files before the secret is imported.
rc=0
sig_resolve_keyring || rc=$?
[[ $rc -eq 0 ]] || exit "$rc"

sig_new_home SECHOME
if ! printf '%s\n' "$RELEASE_SIGNING_KEY" \
        | GNUPGHOME="$SECHOME" gpg --batch --no-tty --quiet --import >/dev/null 2>&1; then
    unset RELEASE_SIGNING_KEY
    sig_err "RELEASE_SIGNING_KEY could not be imported; it must be the armored output of gpg --export-secret-subkeys"
    exit 1
fi
unset RELEASE_SIGNING_KEY

# One record per key: "sec <fpr> <secret flag>" for a primary and
# "ssb <fpr> <validity> <expiry> <capabilities> <secret flag>" for a subkey.
# The secret flag is colon field 15: '#' for a stub, '+' for a secret present.
LISTING=$(GNUPGHOME="$SECHOME" gpg --batch --no-tty --with-colons --fixed-list-mode \
    --list-secret-keys 2>/dev/null | awk -F: '
        $1 == "sec" || $1 == "ssb" { kind = $1; validity = $2; expiry = $7; caps = $12; flag = $15; want = 1; next }
        $1 == "fpr" && want {
            if (kind == "sec") print "sec", $10, (flag == "" ? "-" : flag)
            else print "ssb", $10, (validity == "" ? "-" : validity), (expiry == "" ? "0" : expiry), (caps == "" ? "-" : caps), (flag == "" ? "-" : flag)
            want = 0
        }')

mapfile -t PRIMARIES < <(awk '$1 == "sec"' <<<"$LISTING")
if [[ ${#PRIMARIES[@]} -ne 1 ]]; then
    sig_err "RELEASE_SIGNING_KEY holds ${#PRIMARIES[@]} primary keys; it must hold the FIPS release key's signing subkey only"
    exit 1
fi
read -r _ PRIMARY_FPR PRIMARY_FLAG <<<"${PRIMARIES[0]}"
if [[ "$PRIMARY_FPR" != "$SIG_PIN" ]]; then
    sig_err "RELEASE_SIGNING_KEY belongs to primary $PRIMARY_FPR, not the pinned $SIG_PIN"
    exit 1
fi
if [[ "$PRIMARY_FLAG" != "#" ]]; then
    sig_err "RELEASE_SIGNING_KEY carries the primary key's secret. Export the signing subkey alone"
    sig_err "(gpg --export-secret-subkeys <subkey fingerprint>!), store that, and treat the primary as exposed."
    exit 1
fi

NOW=$(date +%s)
USABLE=()
while read -r kind fpr validity expiry caps flag; do
    [[ "$kind" == ssb ]] || continue
    [[ "$caps" == *s* ]] || continue
    [[ "$flag" == "+" ]] || continue
    [[ "$validity" != e && "$validity" != r ]] || continue
    if [[ "$expiry" != 0 ]] && (( expiry <= NOW )); then
        continue
    fi
    USABLE+=("$fpr $expiry")
done <<<"$LISTING"

if [[ ${#USABLE[@]} -eq 0 ]]; then
    sig_err "RELEASE_SIGNING_KEY has no usable signing subkey (each is missing its secret, expired or revoked)."
    sig_err "Certify a new signing subkey with the offline primary and replace the secret (packaging/signing/README.md)."
    exit 1
fi
if [[ ${#USABLE[@]} -gt 1 ]]; then
    sig_err "RELEASE_SIGNING_KEY has ${#USABLE[@]} usable signing subkeys; it must hold exactly one."
    sig_err "Export the current subkey alone (gpg --export-secret-subkeys <subkey fingerprint>!) and replace the secret."
    exit 1
fi
read -r SUBFPR SUBEXP <<<"${USABLE[0]}"

if [[ "$SUBEXP" == 0 ]]; then
    EXPIRY_TEXT="never"
else
    EXPIRY_TEXT=$(date -u -d "@$SUBEXP" '+%Y-%m-%d %H:%M UTC')
    if (( SUBEXP - NOW < 90 * 86400 )); then
        warn="The release signing subkey $SUBFPR expires $EXPIRY_TEXT, within 90 days. Certify its successor (packaging/signing/README.md)."
        echo "::warning::$warn"
        if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
            echo "$warn" >> "$GITHUB_STEP_SUMMARY"
        fi
    fi
fi
echo "Signing with subkey $SUBFPR (expires $EXPIRY_TEXT)"

# gpg's messages go to a file in the private home, removed with it.
GPG_ERR="$SECHOME/gpg-messages"
SIGNED=()
remove_signed() {
    local f
    for f in "${SIGNED[@]}"; do
        rm -f -- "$DIR/$f.asc"
    done
}

for f in "${FILES[@]}"; do
    path="$DIR/$f"
    rm -f -- "$path.asc.tmp"
    if ! LC_ALL=C GNUPGHOME="$SECHOME" gpg --batch --no-tty --no-auto-key-retrieve \
            --pinentry-mode loopback --passphrase-fd 3 \
            --local-user "${SUBFPR}!" --digest-algo SHA512 \
            --armor --detach-sign --output "$path.asc.tmp" -- "$path" \
            3< <(printf '%s' "$RELEASE_SIGNING_PASSPHRASE") >/dev/null 2>"$GPG_ERR"; then
        rm -f -- "$path.asc.tmp"
        remove_signed
        sig_err "Signing $f failed."
        gpg_said "$GPG_ERR"
        exit 1
    fi
    mv -- "$path.asc.tmp" "$path.asc"
    SIGNED+=("$f")
done
unset RELEASE_SIGNING_PASSPHRASE

# Check every new signature the way a downloader would, against the public
# key files only.
sig_new_home PUBHOME
rc=0
sig_import_keys "$PUBHOME" || rc=$?
if [[ $rc -ne 0 ]]; then
    remove_signed
    exit "$rc"
fi
for f in "${SIGNED[@]}"; do
    if ! sig_check "$PUBHOME" "$SIG_PIN" "$DIR/$f.asc" "$DIR/$f"; then
        remove_signed
        sig_err "The new signature of $f does not verify against the public key files: $SIG_REASON."
        sig_err "Publish the key file carrying subkey $SUBFPR in packaging/signing/fips-release-key.asc first."
        exit 1
    fi
done

echo "Signed ${#SIGNED[@]} file(s):"
printf '  %s\n' "${SIGNED[@]}"
