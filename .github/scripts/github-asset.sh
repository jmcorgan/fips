#!/bin/bash
# ── Locate one GitHub release asset for a NIP-94 event ──────────────────────
# Usage: github-asset.sh <tag> <file>
#
# Downloads the asset named <file> from the GitHub release <tag> of
# $GITHUB_REPOSITORY with `gh release download`, in up to three attempts. On
# success it writes
#   url=https://github.com/<owner>/<repo>/releases/download/<tag>/<file>
#   hash=<SHA-256 of the downloaded bytes>
# to $GITHUB_OUTPUT and exits 0. These are the output names blossom-upload.sh
# writes, so the NIP-94 event step that follows reads either the same way. The
# hash is taken from the bytes GitHub serves at that URL, so the event's x and
# ox tags describe what a user downloading from it receives.
#
# This is how the OpenWrt .apk packages are announced. blossom.primal.net
# refuses their uploads with HTTP 415 even when they are sent as
# application/octet-stream, the type the accepted .ipk uploads carry. The
# remaining difference is the bytes (an .apk starts with the ADB magic, an .ipk
# is gzip), so the server most likely sniffs them; that is inferred, not
# confirmed. Its BUD-06 HEAD /upload preflight cannot tell: with an upload
# authorization it answers 200 for an .apk-shaped and a gzip file alike, under
# either content type. The event's url therefore points at the GitHub release
# asset instead of a Blossom copy.
#
# A failure is not fatal to the release, which already carries the package, but
# it is made visible: a ::warning:: annotation and a line in the run summary
# ($GITHUB_STEP_SUMMARY), since the NIP-94 event for the file is then not
# published. It exits 1.
#
# Called from .github/workflows/package-openwrt.yml by the `announce-apk` job's
# "Locate the release asset" step, which runs on release tags only, after the
# `release` job has uploaded the assets. .github/scripts/test-github-asset.sh
# tests it against a stub gh, together with that job's wiring.
#
# GITHUB_ASSET_RETRY_DELAY scales the pause between attempts (attempt N waits N
# times this many seconds); the default is 10. The test sets it to 0.
# ─────────────────────────────────────────────────────────────────────────────
set -eo pipefail

TAG="${1:?usage: github-asset.sh <tag> <file>}"
FILE="${2:?usage: github-asset.sh <tag> <file>}"
REPO="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
DELAY="${GITHUB_ASSET_RETRY_DELAY:-10}"
: "${GITHUB_OUTPUT:=/tmp/github_output}"

STAGE=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/github-asset.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT

FILE_HASH=""
for attempt in 1 2 3; do
  rm -f "$STAGE/$FILE"
  if gh release download "$TAG" --repo "$REPO" --pattern "$FILE" --dir "$STAGE" </dev/null &&
    [ -s "$STAGE/$FILE" ]; then
    FILE_HASH=$(sha256sum "$STAGE/$FILE" | cut -d' ' -f1)
    break
  fi
  echo "Download of $FILE from release $TAG failed (attempt $attempt)"
  [ "$attempt" -lt 3 ] && sleep $((attempt * DELAY))
done

if [ -z "$FILE_HASH" ]; then
  echo "::warning::$FILE could not be downloaded from the $TAG release after 3 attempts; no NIP-94 event is published for it"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    echo "- \`$FILE\` could not be downloaded from the $TAG release after 3 attempts; no NIP-94 event was published for it." >> "$GITHUB_STEP_SUMMARY"
  fi
  exit 1
fi

URL="https://github.com/${REPO}/releases/download/${TAG}/${FILE}"
echo "url=$URL" >> "$GITHUB_OUTPUT"
echo "hash=$FILE_HASH" >> "$GITHUB_OUTPUT"
echo "Release asset: $URL ($FILE_HASH)"
