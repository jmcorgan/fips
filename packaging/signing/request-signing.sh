#!/usr/bin/env bash
# Ask the Release Signing workflow to run again for a release tag.
#
# Usage: request-signing.sh
#
# A re-run or a manual run of a package workflow on a tag replaces assets
# (gh release upload --clobber) whose signatures were made from the earlier
# bytes, and release.yml's source job may add the source tarball late. Each
# of those jobs ends with a step that runs this. It dispatches
# release-signing.yml on the tag, which finds the stale or missing signatures
# and signs those files again. GitHub starts runs for a workflow_dispatch
# raised with GITHUB_TOKEN, and the tag's own push has already run the
# workflow once, so the dispatch is accepted.
#
# Required environment variables:
#   GITHUB_REPOSITORY  owner/repo
#   GH_TOKEN           token with actions:write (read by gh)
#   TAG                the release tag (defaults to GITHUB_REF_NAME)
#
# Exit status: 0 the run was requested; 1 the request failed; 2 bad input.

set -euo pipefail

: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set}"
TAG="${TAG:-${GITHUB_REF_NAME:-}}"
case "$TAG" in
    v*) ;;
    *) echo "request-signing: '$TAG' is not a release tag (v*)" >&2; exit 2 ;;
esac

if ! gh workflow run release-signing.yml --repo "$GITHUB_REPOSITORY" \
        --ref "$TAG" -f tag="$TAG" </dev/null; then
    echo "::error::Could not start Release Signing for $TAG. The assets just uploaded are not signed." >&2
    echo "Start it by hand: gh workflow run release-signing.yml --ref $TAG -f tag=$TAG" >&2
    exit 1
fi
echo "Requested Release Signing for $TAG"
