#!/usr/bin/env bash
# The AUR jobs' handling of the release source tarball's signature, for the
# tree being built or published, whichever tag it is.
#
# Usage, from the root of the checked-out tree:
#   source-signature.sh check [PKGBUILD]
#   source-signature.sh local VERSION
#   source-signature.sh stage-key
#
# The AUR workflow runs this script from its own revision (gate-src), not from
# the tag's tree, because a dispatch may republish a tag cut before release
# signing existed. Such a tag's PKGBUILD builds from GitHub's archive and
# lists no signature, so nothing here may assume one. Every subcommand asks
# the tree's PKGBUILD first.
#
#   check      exit 0 when the PKGBUILD (default packaging/aur/PKGBUILD) lists
#              the source tarball's .asc as a source, 1 when it does not.
#   local      pack the tree (git archive of HEAD) into the local tarball that
#              the tree's patch-pkgbuild.sh repoints the PKGBUILD at, for a
#              build that has no published release. When the PKGBUILD lists a
#              signature, the tarball is fips-VERSION-source.tar.gz, and it is
#              signed with a throwaway key made here, so makepkg's signature
#              check runs as it does for users. Otherwise it is
#              fips-VERSION.tar.gz, the name a pre-signing tag's
#              patch-pkgbuild.sh expects, and it is not signed. Prints
#              tarball=, fpr= and pubkey= lines (fpr and pubkey empty when
#              unsigned) for $GITHUB_OUTPUT; the caller imports pubkey into the
#              build user's keyring.
#   stage-key  create packaging/aur/keys/pgp, and when the PKGBUILD lists a
#              signature, put the release key there as <fingerprint>.asc, the
#              AUR's place for the keys a package's validpgpkeys names, so AUR
#              helpers and makepkg users can import it. The key comes from
#              packaging/signing/fips-release-key.asc, and its primary must be
#              the fingerprint in packaging/signing/fips-release-key.fingerprint.
#              The directory is created even when empty so the publish step can
#              always name it.
#
# Exit status: 0 done (check: signed); 1 check: not signed, or stage-key: the
# key is missing or does not match its fingerprint; 2 bad usage or a tool
# failed.

set -euo pipefail

PKGBUILD_DEFAULT=packaging/aur/PKGBUILD
KEY=packaging/signing/fips-release-key.asc
FPR_FILE=packaging/signing/fips-release-key.fingerprint

usage() {
    echo "usage: source-signature.sh check [PKGBUILD] | local VERSION | stage-key" >&2
    exit 2
}

# Return 0 when PKGBUILD $1 lists the source tarball's signature.
signed() {
    [[ -r "$1" ]] || { echo "source-signature: cannot read $1" >&2; exit 2; }
    # shellcheck disable=SC2016  # $pkgver is literal PKGBUILD text
    grep -qE '^[[:space:]]*(source=\()?"fips-\$pkgver-source\.tar\.gz\.asc::' "$1"
}

cmd_local() {
    local version=$1 tarball home fpr pubkey
    if ! signed "$PKGBUILD_DEFAULT"; then
        tarball="packaging/aur/fips-${version}.tar.gz"
        git archive --format=tar.gz --prefix="fips-${version}/" -o "$tarball" HEAD
        echo "tarball=$tarball"
        echo "fpr="
        echo "pubkey="
        return 0
    fi
    tarball="packaging/aur/fips-${version}-source.tar.gz"
    git archive --format=tar.gz --prefix="fips-${version}/" -o "$tarball" HEAD
    home=$(mktemp -d)
    pubkey=$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/aur-check-key.XXXXXX")
    # shellcheck disable=SC2064  # expand $home now; it is local to this function
    trap "GNUPGHOME='$home' gpgconf --kill all >/dev/null 2>&1 || true; GNUPGHOME='$home' gpgconf --remove-socketdir >/dev/null 2>&1 || true; rm -rf '$home'" EXIT
    g() { GNUPGHOME="$home" gpg --batch --no-tty --quiet --pinentry-mode loopback --passphrase '' "$@"; }
    g --quick-gen-key "FIPS AUR Check Key <aur-check@example.invalid>" ed25519 cert 1d
    fpr=$(GNUPGHOME="$home" gpg --no-auto-check-trustdb --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
    g --quick-add-key "$fpr" ed25519 sign 1d
    g --armor --detach-sign --output "$tarball.asc" "$tarball"
    g --armor --export "$fpr" > "$pubkey"
    chmod 0644 "$pubkey"
    echo "tarball=$tarball"
    echo "fpr=$fpr"
    echo "pubkey=$pubkey"
}

cmd_stage_key() {
    local fpr listing primary dir=packaging/aur/keys/pgp
    mkdir -p "$dir"
    if ! signed "$PKGBUILD_DEFAULT"; then
        echo "The PKGBUILD checks no signature; no key to ship with it."
        return 0
    fi
    if [[ ! -f "$KEY" || ! -f "$FPR_FILE" ]]; then
        echo "The PKGBUILD checks a signature, but $KEY or $FPR_FILE is missing" >&2
        return 1
    fi
    fpr=$(head -n 1 "$FPR_FILE")
    if [[ ! "$fpr" =~ ^[0-9A-F]{40}$ ]]; then
        echo "$FPR_FILE does not hold 40 upper-case hex digits" >&2
        return 1
    fi
    local home
    home=$(mktemp -d)
    listing=$(GNUPGHOME="$home" gpg --batch --no-tty --with-colons --show-keys -- "$KEY" 2>/dev/null) || listing=""
    GNUPGHOME="$home" gpgconf --kill all >/dev/null 2>&1 || true
    GNUPGHOME="$home" gpgconf --remove-socketdir >/dev/null 2>&1 || true
    rm -rf "$home"
    if [[ -z "$listing" ]]; then
        echo "$KEY could not be read as an OpenPGP key" >&2
        return 1
    fi
    primary=$(awk -F: '$1 == "pub" { want = 1; next } $1 == "fpr" && want { print $10; exit }' <<<"$listing")
    if [[ "$primary" != "$fpr" ]]; then
        echo "$KEY is primary ${primary:-none}, but $FPR_FILE says $fpr" >&2
        return 1
    fi
    cp -- "$KEY" "$dir/$fpr.asc"
    echo "Staged $dir/$fpr.asc for the AUR package"
}

case "${1:-}" in
    check)
        [[ $# -le 2 ]] || usage
        if signed "${2:-$PKGBUILD_DEFAULT}"; then exit 0; else exit 1; fi ;;
    local)
        [[ $# -eq 2 && -n "$2" ]] || usage
        cmd_local "$2" ;;
    stage-key)
        [[ $# -eq 1 ]] || usage
        cmd_stage_key ;;
    *) usage ;;
esac
