# shellcheck shell=bash
# The SIG_* variables set here are read by the scripts that source this file.
# shellcheck disable=SC2034
# Shared helpers for the release signing scripts in this directory.
#
# Sourced, never run. It holds the one copy of the signature policy
# (sig_check), the temporary gpg homes every script works in, and the handling
# of the options every script takes to choose the key:
#
#   --key-file FILE      a public key file to verify against; repeatable.
#                        Default: packaging/signing/fips-release-key.asc.
#   --fingerprint FPR    the primary key fingerprint a signature must chain
#                        to. Default: packaging/signing/fips-release-key.fingerprint.
#   --default-branch-key also verify against the default branch's copy of the
#                        key file, fetched from origin. A revocation or a
#                        renewed subkey published after a tag was cut is then
#                        honoured when that tag is checked. The pin on the
#                        primary fingerprint is what makes adding a second key
#                        file safe.
#
# Exit status convention for every script: 0 clean, 1 a finding or a refusal,
# 2 the script could not run (bad usage, gpg missing, a file unreadable).

SIG_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIG_REPO_ROOT="$(cd "$SIG_LIB_DIR/../.." && pwd)"
SIG_KEY_FILE_DEFAULT="$SIG_REPO_ROOT/packaging/signing/fips-release-key.asc"
SIG_PIN_FILE_DEFAULT="$SIG_REPO_ROOT/packaging/signing/fips-release-key.fingerprint"
SIG_DEFAULT_BRANCH="${SIG_DEFAULT_BRANCH:-master}"

SIG_KEY_FILES=()
SIG_PIN=""
SIG_WITH_DEFAULT_BRANCH=0
SIG_HOMES=()
SIG_SHIFT=0
SIG_REASON=""

# Print a message on stderr.
sig_err() {
    printf '%s\n' "$*" >&2
}

# Return 0 when gpg 2.2 or later is on PATH; print why not and return 2.
sig_require_gpg() {
    local ver major minor
    if ! command -v gpg >/dev/null 2>&1 || ! command -v gpgconf >/dev/null 2>&1; then
        sig_err "gpg and gpgconf are required and were not found on PATH"
        return 2
    fi
    ver=$(gpg --version | sed -n '1s/^gpg (GnuPG) \([0-9][0-9.]*\).*/\1/p')
    major=${ver%%.*}
    minor=${ver#*.}
    minor=${minor%%.*}
    if [[ -z "$ver" || ! "$major" =~ ^[0-9]+$ || ! "$minor" =~ ^[0-9]+$ ]]; then
        sig_err "could not read the gpg version"
        return 2
    fi
    if (( major < 2 || (major == 2 && minor < 2) )); then
        sig_err "gpg $ver is too old; 2.2 or later is required"
        return 2
    fi
    return 0
}

# Consume one of the common options from the arguments given. Sets SIG_SHIFT
# to the number of words used, or 0 when the first word is not a common
# option. Returns 2 when an option is missing its value.
sig_common_opt() {
    SIG_SHIFT=0
    case "${1:-}" in
        --key-file|--fingerprint)
            if [[ $# -lt 2 || -z "$2" ]]; then
                sig_err "$1 needs a value"
                return 2
            fi
            if [[ "$1" == --key-file ]]; then
                SIG_KEY_FILES+=("$2")
            else
                SIG_PIN="$2"
            fi
            SIG_SHIFT=2 ;;
        --default-branch-key)
            SIG_WITH_DEFAULT_BRANCH=1
            SIG_SHIFT=1 ;;
    esac
    return 0
}

# Normalise a fingerprint (drop spaces, upper-case it) and print it. Returns 1
# when the result is not 40 hex digits.
sig_norm_fpr() {
    local fpr
    fpr=$(printf '%s' "$1" | tr -d ' \t\r\n' | tr '[:lower:]' '[:upper:]')
    [[ "$fpr" =~ ^[0-9A-F]{40}$ ]] || return 1
    printf '%s\n' "$fpr"
}

# Create a private temporary gpg home and store its path in the variable
# named by $1. The agent it starts allows loopback pinentry and caches no
# passphrase. sig_cleanup removes it.
sig_new_home() {
    local home
    home=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/fips-sign.XXXXXXXX") || return 2
    chmod 700 "$home"
    printf '%s\n' allow-loopback-pinentry 'default-cache-ttl 0' 'max-cache-ttl 0' \
        > "$home/gpg-agent.conf"
    SIG_HOMES+=("$home")
    printf -v "$1" '%s' "$home"
}

# Stop every agent started for a temporary home, remove its socket directory
# and delete it. The sockets live under /run/user/<uid>/gnupg/ when that
# exists, outside the home, so deleting the home alone would leave them.
sig_cleanup() {
    local home
    for home in "${SIG_HOMES[@]}"; do
        [[ -d "$home" ]] || continue
        GNUPGHOME="$home" gpgconf --kill all >/dev/null 2>&1 || true
        GNUPGHOME="$home" gpgconf --remove-socketdir >/dev/null 2>&1 || true
        rm -rf "$home"
    done
    SIG_HOMES=()
    return 0
}

# Resolve the key files and the pinned fingerprint from the options given and
# the repository defaults, fetching the default branch's key file when asked.
# Returns 1 when no key is published, 2 when something could not be read.
sig_resolve_keyring() {
    local f
    if [[ -z "$SIG_PIN" ]]; then
        if [[ ! -f "$SIG_PIN_FILE_DEFAULT" ]]; then
            sig_err "No release signing key is published: $SIG_PIN_FILE_DEFAULT does not exist."
            sig_err "Publish the key file and its fingerprint (packaging/signing/README.md) before signing or checking a release."
            return 1
        fi
        SIG_PIN=$(head -n 1 "$SIG_PIN_FILE_DEFAULT")
    fi
    if ! SIG_PIN=$(sig_norm_fpr "$SIG_PIN"); then
        sig_err "The pinned fingerprint is not 40 hex digits"
        return 2
    fi
    if [[ ${#SIG_KEY_FILES[@]} -eq 0 ]]; then
        if [[ ! -f "$SIG_KEY_FILE_DEFAULT" ]]; then
            sig_err "No release signing key is published: $SIG_KEY_FILE_DEFAULT does not exist."
            return 1
        fi
        SIG_KEY_FILES=("$SIG_KEY_FILE_DEFAULT")
    fi
    for f in "${SIG_KEY_FILES[@]}"; do
        if [[ ! -r "$f" ]]; then
            sig_err "Cannot read the key file $f"
            return 2
        fi
    done
    if [[ "$SIG_WITH_DEFAULT_BRANCH" -eq 1 ]]; then
        sig_fetch_default_branch_key || return $?
    fi
    return 0
}

# Fetch the default branch from origin and, when it carries a key file, add
# that copy to SIG_KEY_FILES. Runs in the current directory's repository.
sig_fetch_default_branch_key() {
    local path=packaging/signing/fips-release-key.asc dir copy depth=()
    # A shallow checkout fetches one commit; a full clone fetches normally, so
    # it is not made shallow.
    if [[ "$(git rev-parse --is-shallow-repository 2>/dev/null)" == true ]]; then
        depth=(--depth 1)
    fi
    if ! git fetch --quiet --no-tags "${depth[@]}" origin "$SIG_DEFAULT_BRANCH" >/dev/null 2>&1; then
        sig_err "Could not fetch $SIG_DEFAULT_BRANCH from origin to read its key file"
        return 2
    fi
    if ! git cat-file -e "FETCH_HEAD:$path" 2>/dev/null; then
        sig_err "The $SIG_DEFAULT_BRANCH branch has no $path; using the key files given only"
        return 0
    fi
    # A temporary directory sig_cleanup removes with the gpg homes.
    sig_new_home dir || return 2
    copy="$dir/default-branch-key.asc"
    git show "FETCH_HEAD:$path" > "$copy" || return 2
    SIG_KEY_FILES+=("$copy")
    sig_err "Also verifying against the $SIG_DEFAULT_BRANCH branch's copy of the key file"
    return 0
}

# Import the resolved public key files into the gpg home $1.
sig_import_keys() {
    local home=$1 f
    for f in "${SIG_KEY_FILES[@]}"; do
        if ! GNUPGHOME="$home" gpg --batch --no-tty --quiet --import -- "$f" >/dev/null 2>&1; then
            sig_err "Could not import the key file $f"
            return 2
        fi
    done
    return 0
}

# The signature policy. Check the detached signature $3 of the file $4 in the
# public-only gpg home $1 against the primary fingerprint $2. Returns 0 when
# the signature is valid and 1 otherwise, with the reason in SIG_REASON.
#
# Valid means: exactly one signature, made by a key that chains to the pinned
# primary (VALIDSIG's last field), reported GOODSIG, or EXPKEYSIG for a
# signature made before its subkey expired; and no BADSIG, ERRSIG, EXPSIG or
# REVKEYSIG. REVKEYSIG is refused whatever the revocation's reason, so a
# published revocation of the primary makes every earlier signature fail.
# Literal data in the signature file (an inline signed message rather than a
# detached signature) is refused too.
sig_check() {
    local home=$1 pin=$2 sig=$3 file=$4 status
    SIG_REASON=""
    if [[ ! -f "$sig" ]]; then
        SIG_REASON="no signature file"
        return 1
    fi
    status=$(GNUPGHOME="$home" gpg --batch --no-tty --trust-model always \
        --no-auto-key-retrieve --status-fd 1 --verify -- "$sig" "$file" 2>/dev/null) || true
    SIG_REASON=$(awk -v pin="$pin" '
        $1 != "[GNUPG:]" { next }
        $2 == "NEWSIG" { sigs++ }
        $2 == "GOODSIG" || $2 == "EXPKEYSIG" { good++ }
        $2 == "BADSIG" { bad = "the signature does not match the file" }
        $2 == "ERRSIG" { bad = "the signature could not be checked (unknown key or unusable signature)" }
        $2 == "REVKEYSIG" { bad = "the signing key is revoked" }
        $2 == "EXPSIG" { bad = "the signature itself has expired" }
        $2 == "PLAINTEXT" { bad = "the file holds signed data, not a detached signature" }
        $2 == "VALIDSIG" { valid++; primary = $12 }
        END {
            if (bad != "") { print bad; exit }
            if (sigs != 1) { print "expected exactly one signature, found " sigs + 0; exit }
            if (valid != 1 || good != 1) { print "gpg did not report a good signature"; exit }
            if (toupper(primary) != pin) { print "signed by a key that does not chain to " pin " (primary " primary ")"; exit }
            print "ok"
        }' <<<"$status")
    [[ "$SIG_REASON" == ok ]]
}

# Print the regular files in directory $1 that are not signatures, one name
# per line, sorted.
sig_assets() {
    find "$1" -maxdepth 1 -type f ! -name '*.asc' -printf '%f\n' | LC_ALL=C sort
}

# Print the signature files in directory $1, one name per line, sorted.
sig_signatures() {
    find "$1" -maxdepth 1 -type f -name '*.asc' -printf '%f\n' | LC_ALL=C sort
}
