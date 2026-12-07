#!/usr/bin/env bash
# Check that a directory of release assets is completely and validly signed.
#
# Usage: verify-release.sh [--key-file FILE]... [--fingerprint FPR]
#                          [--default-branch-key] [--expect NAME]... DIR
#        verify-release.sh [key options] --list-unsigned DIR
#
# DIR holds a release's assets as `gh release download` leaves them: the
# files and their .asc signatures side by side. The key options are described
# in lib.sh, and every signature is judged by lib.sh's sig_check.
#
# With --list-unsigned, print the name of every asset (any file that is not
# an .asc) whose signature is missing or invalid, one per line, and exit 0.
# The reasons go to stderr. The Release Signing workflow's prepare job uses
# this to choose what to sign.
#
# Otherwise check completeness, and fail when any of these holds:
#   (a) an asset has no .asc;
#   (b) an .asc has no asset;
#   (c) a signature is not valid;
#   (d) a file named with --expect is absent;
#   (e) a checksums-*.txt does not verify with `sha256sum -c`, or names a
#       file that is not an asset;
#   (f) there are no assets at all.
# Anything in DIR that is not a regular file fails too.
#
# Exit status: 0 complete (or the list printed); 1 a finding; 2 the script
# could not run.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=packaging/signing/lib.sh
. "$HERE/lib.sh"

usage() {
    sig_err "usage: verify-release.sh [--key-file FILE]... [--fingerprint FPR] [--default-branch-key] [--list-unsigned | --expect NAME...] DIR"
    exit 2
}

DIR=""
LIST=0
EXPECT=()
while [[ $# -gt 0 ]]; do
    sig_common_opt "$@" || usage
    if [[ "$SIG_SHIFT" -gt 0 ]]; then
        shift "$SIG_SHIFT"
        continue
    fi
    case "$1" in
        --list-unsigned) LIST=1; shift ;;
        --expect)
            [[ $# -ge 2 && -n "$2" ]] || usage
            EXPECT+=("$2"); shift 2 ;;
        -h|--help) usage ;;
        -*) sig_err "unknown option $1"; usage ;;
        *) [[ -z "$DIR" ]] || usage; DIR=$1; shift ;;
    esac
done
[[ -n "$DIR" ]] || usage
[[ -d "$DIR" ]] || { sig_err "$DIR is not a directory"; exit 2; }
sig_require_gpg || exit 2

trap sig_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

rc=0
sig_resolve_keyring || rc=$?
[[ $rc -eq 0 ]] || exit "$rc"
sig_new_home PUBHOME
sig_import_keys "$PUBHOME" || exit 2

mapfile -t ASSETS < <(sig_assets "$DIR")
mapfile -t SIGS < <(sig_signatures "$DIR")
declare -A IS_ASSET=()
for a in "${ASSETS[@]}"; do IS_ASSET[$a]=1; done

# Judge every asset's signature once.
UNSIGNED=()
declare -A WHY=()
for a in "${ASSETS[@]}"; do
    if [[ ! -f "$DIR/$a.asc" ]]; then
        UNSIGNED+=("$a")
        WHY[$a]="missing"
    elif ! sig_check "$PUBHOME" "$SIG_PIN" "$DIR/$a.asc" "$DIR/$a"; then
        UNSIGNED+=("$a")
        WHY[$a]="invalid: $SIG_REASON"
    fi
done

if [[ "$LIST" -eq 1 ]]; then
    for a in "${UNSIGNED[@]}"; do
        sig_err "needs a signature: $a (${WHY[$a]})"
        printf '%s\n' "$a"
    done
    sig_err "${#UNSIGNED[@]} of ${#ASSETS[@]} asset(s) need a signature"
    exit 0
fi

FINDINGS=0
finding() {
    echo "FAIL: $*"
    FINDINGS=$((FINDINGS + 1))
}

while IFS= read -r odd; do
    [[ -n "$odd" ]] && finding "$odd is not a regular file"
done < <(find "$DIR" -mindepth 1 -maxdepth 1 ! -type f -printf '%f\n')

# (f)
if [[ ${#ASSETS[@]} -eq 0 ]]; then
    finding "there are no release assets in $DIR"
fi

# (a) and (c)
for a in "${UNSIGNED[@]}"; do
    if [[ "${WHY[$a]}" == missing ]]; then
        finding "$a has no signature ($a.asc)"
    else
        finding "$a.asc is not a valid signature of $a: ${WHY[$a]#invalid: }"
    fi
done

# (b)
for s in "${SIGS[@]}"; do
    [[ -n "${IS_ASSET[${s%.asc}]:-}" ]] || finding "$s has no asset ${s%.asc}"
done

# (d)
for e in "${EXPECT[@]}"; do
    [[ -n "${IS_ASSET[$e]:-}" ]] || finding "the expected asset $e is absent"
done

# (e)
for a in "${ASSETS[@]}"; do
    [[ "$a" == checksums-*.txt ]] || continue
    bad=0
    lines=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        lines=$((lines + 1))
        if [[ ! "$line" =~ ^[0-9a-f]{64}\ [\ *](.+)$ ]]; then
            finding "$a line $lines is not a sha256sum line"
            bad=1
            continue
        fi
        name=${BASH_REMATCH[1]}
        if [[ "$name" == */* || -z "${IS_ASSET[$name]:-}" ]]; then
            finding "$a names $name, which is not a release asset"
            bad=1
        fi
    done < "$DIR/$a"
    if [[ $lines -eq 0 ]]; then
        finding "$a is empty"
        continue
    fi
    [[ $bad -eq 0 ]] || continue
    if ! out=$(cd "$DIR" && sha256sum --strict -c -- "$a" 2>&1); then
        finding "$a does not verify:"
        printf '%s\n' "$out" | grep -v ': OK$' | sed 's/^/    /' || true
    fi
done

if [[ $FINDINGS -gt 0 ]]; then
    echo "Release signing check FAILED: $FINDINGS finding(s) in ${#ASSETS[@]} asset(s)"
    exit 1
fi
echo "Release signing check PASSED: ${#ASSETS[@]} asset(s), each with a valid signature by $SIG_PIN"
