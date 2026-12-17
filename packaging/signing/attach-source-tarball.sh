#!/usr/bin/env bash
# Attach the source tarball and its checksums file to a tag's GitHub Release.
#
# Usage: attach-source-tarball.sh
#
# Run from a checkout of the tag. release.yml's source-tarball job runs it,
# from a second checkout of the workflow's own commit, so a manual run for a
# tag cut before this script existed still finds it.
#
# The tarball is fips-<version>-source.tar.gz, `git archive` of HEAD with a
# fips-<version>/ prefix. Its checksums file is checksums-source.txt, one
# sha256sum line, in the format the package workflows use for their
# checksums-<platform>.txt, so it is signed, checked by check-provenance.sh
# and verified by verify-release.sh the same way they are.
#
# The tarball is uploaded once and never replaced: gzip output can differ
# between git and zlib versions, and replacing it would change bytes that were
# already signed. So the script acts on what the release already holds:
#   * neither file: archive, checksum and upload both;
#   * the tarball but no checksums file (a re-run after a failed upload, or a
#     release whose tarball came before checksums-source.txt existed):
#     download the published tarball and checksum those bytes, never a fresh
#     archive, and upload the checksums file;
#   * both: nothing;
#   * the checksums file but no tarball (someone deleted the tarball): archive
#     and upload the tarball, and replace the checksums file to match it.
#
# A tag whose tree has no packaging/signing/request-signing.sh predates
# release signing: nothing would sign the tarball and its PKGBUILD builds from
# GitHub's archive, so the script does nothing and writes no output.
# Otherwise it writes signing=true to $GITHUB_OUTPUT, so the job can ask for
# the release to be signed again.
#
# Required environment variables:
#   TAG                the release tag
#   GITHUB_REPOSITORY  owner/repo
#   GITHUB_OUTPUT      the step's output file
#   GH_TOKEN           token with contents:write (read by gh)

set -euo pipefail

: "${TAG:?TAG is required}" "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"

if [ ! -f packaging/signing/request-signing.sh ]; then
    echo "$TAG predates release signing; not attaching a source tarball."
    exit 0
fi
echo "signing=true" >> "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"

VER="${TAG#v}"
NAME="fips-${VER}-source.tar.gz"
SUMS="checksums-source.txt"

assets=$(gh release view "$TAG" --repo "$GITHUB_REPOSITORY" --json assets --jq '.assets[].name')
attached() {
    grep -qxF -- "$1" <<<"$assets"
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

if attached "$NAME"; then
    if attached "$SUMS"; then
        echo "$NAME and $SUMS are already attached to $TAG; leaving them untouched."
        exit 0
    fi
    echo "$NAME is attached to $TAG but $SUMS is not; checksumming the published tarball."
    gh release download "$TAG" --repo "$GITHUB_REPOSITORY" --pattern "$NAME" --dir "$WORK"
    (cd "$WORK" && sha256sum "$NAME" > "$SUMS")
    cat "$WORK/$SUMS"
    gh release upload "$TAG" "$WORK/$SUMS" --repo "$GITHUB_REPOSITORY"
    exit 0
fi

git archive --format=tar.gz --prefix="fips-${VER}/" -o "$WORK/$NAME" HEAD
(cd "$WORK" && sha256sum "$NAME" > "$SUMS")
cat "$WORK/$SUMS"
# No --clobber on the tarball: if another run attached one since the check
# above, this upload fails rather than replacing it.
gh release upload "$TAG" "$WORK/$NAME" --repo "$GITHUB_REPOSITORY"
if attached "$SUMS"; then
    echo "::warning::$TAG had $SUMS but no $NAME; replacing $SUMS to match the tarball just attached."
    gh release upload "$TAG" "$WORK/$SUMS" --repo "$GITHUB_REPOSITORY" --clobber
else
    gh release upload "$TAG" "$WORK/$SUMS" --repo "$GITHUB_REPOSITORY"
fi
