#!/usr/bin/env bash
# Say whether a release tag is signed.
#
# Usage: tag-signed.sh TAG
#
# The one place that names the first signed release series. v0.5.x and
# earlier releases, their release candidates included, are published without
# signatures; the v0.6 series and every later tag, v0.6.0's release
# candidates included, are signed. The Release Signing workflow,
# request-signing.sh, the AUR Publish workflow and
# packaging/aur/patch-pkgbuild.sh ask this before they sign, wait for or
# require a signature, so a v0.5.x or earlier tag is released with no signing
# step at all.
#
# TAG is vMAJOR.MINOR followed by nothing or by "." or "-" and anything:
# v0.6.0, v0.6.0-rc1, v0.10.2, and the v0.5.4rc1 and v0.6.0dev forms the AUR
# build job derives. MAJOR and MINOR are compared as whole numbers, never as
# text, so v0.10.0 is later than v0.6.0.
#
# Exit status: 0 the tag is signed; 1 it is not; 2 TAG is not a release
# version or the usage is wrong.

set -euo pipefail

# The first signed release series, as MAJOR and MINOR.
FIRST_MAJOR=0
FIRST_MINOR=6

# Compare the decimal digit strings $1 and $2 as numbers of any length, and
# print lt, eq or gt.
num_cmp() {
    local a=$1 b=$2
    a=${a#"${a%%[!0]*}"}
    b=${b#"${b%%[!0]*}"}
    if [[ ${#a} -ne ${#b} ]]; then
        if [[ ${#a} -lt ${#b} ]]; then echo lt; else echo gt; fi
    elif [[ "$a" == "$b" ]]; then
        echo eq
    elif [[ "$a" < "$b" ]]; then
        echo lt
    else
        echo gt
    fi
}

[[ $# -eq 1 ]] || { echo "usage: tag-signed.sh TAG" >&2; exit 2; }
TAG=$1
if [[ ! "$TAG" =~ ^v([0-9]+)\.([0-9]+)([.-].*)?$ ]]; then
    echo "tag-signed: '$TAG' is not a release version (vMAJOR.MINOR...)" >&2
    exit 2
fi
major=${BASH_REMATCH[1]}
minor=${BASH_REMATCH[2]}

signed=0
case $(num_cmp "$major" "$FIRST_MAJOR") in
    gt) signed=1 ;;
    eq) if [[ $(num_cmp "$minor" "$FIRST_MINOR") != lt ]]; then signed=1; fi ;;
esac

if [[ $signed -eq 1 ]]; then
    echo "$TAG is signed"
    exit 0
fi
echo "$TAG is not signed: releases before the v$FIRST_MAJOR.$FIRST_MINOR series, their release candidates included, are published without signatures"
exit 1
