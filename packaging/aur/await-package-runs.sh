#!/usr/bin/env bash
# Wait until every package workflow run for a release tag has succeeded.
#
# The AUR publish job runs this before it pushes a new pkgver, so the AUR never
# points at a tag whose release assets are still uploading or failed to build.
# The Release Signing workflow runs it too, with release.yml added through
# AWAIT_ALSO, so no asset is signed while another may still be uploading.
# Each package-*.yml workflow uploads its assets from a `release` job inside
# the same run, so a successful tag run means that workflow's assets are up.
#
# The population is discovered from the checked-out tree rather than listed
# here: the package-*.yml files at the tag are the workflows the tag push
# triggered. Finding none is a failure, never a pass.
#
# A tag push and the branch push of the same commit each start a run with the
# same head_sha; only the tag run carries the tag name in head_branch, so runs
# are matched on both. If the tag was re-pushed at the same commit, the newest
# matching run decides.
#
# Required environment variables:
#   GITHUB_REPOSITORY - owner/repo
#   TAG               - release tag (e.g. v0.5.1)
#   SHA               - the commit the tag points at
#   GH_TOKEN          - token with actions:read (read by gh; not checked here)
# Optional:
#   WORKFLOW_DIR   - where to discover package-*.yml (default .github/workflows)
#   AWAIT_POLLS    - number of polls before giving up (default 60)
#   AWAIT_INTERVAL - seconds between polls (default 60)
#   DISCOVER_ONLY  - if set to 1, print the discovered package workflows
#                    (not AWAIT_ALSO) and exit
#   AWAIT_ALSO     - space-separated workflow files to wait for as well as the
#                    discovered ones (e.g. release.yml); each must exist in
#                    WORKFLOW_DIR
#   RUNS_FILE      - file to which one "<workflow> <run id>" line is appended
#                    for each successful run
#   AWAIT_FOR      - what a failure holds back, for the messages
#                    (default "publishing to the AUR")
#   AWAIT_RERUN    - the job to re-run once the runs have succeeded, for the
#                    messages (default "the AUR Publish job")
#   AWAIT_DISPATCH - if set to 1, also keep waiting on a workflow while any
#                    workflow_dispatch run of it on TAG at SHA, or a re-run
#                    of one, has not finished. Its conclusion is not judged
#                    here: Release Signing sets this, and its provenance check
#                    judges the bytes such a run uploaded. A manual package
#                    run on a tag ends by dispatching Release Signing while it
#                    is still running, so without this the signing run would
#                    look at the release before that run had finished.
#
# Exit status: 0 when every discovered workflow has a successful tag run (and,
# with AWAIT_DISPATCH=1, no unfinished workflow_dispatch run on the tag);
# 1 at once when a tag run concludes anything but success; 1 when the poll
# budget runs out with any workflow unobserved, not finished, or unreadable.

set -euo pipefail

: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set}"
: "${TAG:?TAG must be set}"
: "${SHA:?SHA must be set}"
WORKFLOW_DIR="${WORKFLOW_DIR:-.github/workflows}"
AWAIT_POLLS="${AWAIT_POLLS:-60}"
AWAIT_INTERVAL="${AWAIT_INTERVAL:-60}"
AWAIT_FOR="${AWAIT_FOR:-publishing to the AUR}"
AWAIT_RERUN="${AWAIT_RERUN:-the AUR Publish job}"

# How to recover once the cause of a failure is fixed. A workflow_dispatch run
# of a package workflow is not a push run of the tag and never satisfies this
# gate; re-running the failed jobs of the tag's own run keeps it one.
RECOVERY="If a run failed: use \"Re-run failed jobs\" on the package workflow's run for $TAG \
(a new workflow_dispatch run does not count), then re-run $AWAIT_RERUN for $TAG."

# Print the basenames of the package workflows found in WORKFLOW_DIR.
discover() {
  local f
  for f in "$WORKFLOW_DIR"/package-*.yml; do
    [ -e "$f" ] && basename "$f"
  done
  return 0
}

# Print "<status> <conclusion> <html_url>" for the newest push run of TAG at
# SHA for one workflow, or "none" if there is no such run yet. On an API or
# parse failure, print the error text and return nonzero.
latest() {
  local wf=$1 body
  if ! body=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/$wf/runs?head_sha=$SHA&event=push&per_page=100" 2>"$ERRS"); then
    tr '\n' ' ' < "$ERRS"
    return 1
  fi
  printf '%s\n' "$body" | jq -er --arg tag "$TAG" --arg sha "$SHA" '
    [.workflow_runs[]
      | select(.head_branch == $tag and .head_sha == $sha and .event == "push")]
    | sort_by(.created_at)
    | if length == 0 then "none"
      else last | "\(.status) \(.conclusion // "none") \(.html_url)" end' 2>&1
}

# Print "<status> <html_url>" for the oldest unfinished workflow_dispatch run
# of TAG at SHA for one workflow, or "none" when every such run has finished.
# On an API or parse failure, print the error text and return nonzero.
dispatch_running() {
  local wf=$1 body
  if ! body=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/$wf/runs?head_sha=$SHA&event=workflow_dispatch&per_page=100" 2>"$ERRS"); then
    tr '\n' ' ' < "$ERRS"
    return 1
  fi
  printf '%s\n' "$body" | jq -er --arg tag "$TAG" --arg sha "$SHA" '
    [.workflow_runs[]
      | select(.head_branch == $tag and .head_sha == $sha
               and .event == "workflow_dispatch" and .status != "completed")]
    | sort_by(.created_at)
    | if length == 0 then "none" else first | "\(.status) \(.html_url)" end' 2>&1
}

mapfile -t pending < <(discover)
if [ "${#pending[@]}" -eq 0 ]; then
  echo "No package-*.yml workflows found in $WORKFLOW_DIR; refusing to treat an empty set as done" >&2
  exit 1
fi
if [ "${DISCOVER_ONLY:-}" = 1 ]; then
  printf '%s\n' "${pending[@]}"
  exit 0
fi
for wf in ${AWAIT_ALSO:-}; do
  if [ ! -e "$WORKFLOW_DIR/$wf" ]; then
    echo "AWAIT_ALSO names $wf, which is not in $WORKFLOW_DIR; refusing to wait on a workflow that does not exist" >&2
    exit 1
  fi
  pending+=("$wf")
done

ERRS=$(mktemp)
trap 'rm -f "$ERRS"' EXIT

echo "Waiting for $TAG ($SHA) runs of: ${pending[*]}"
declare -A seen
for ((poll = 1; poll <= AWAIT_POLLS; poll++)); do
  still=()
  for wf in "${pending[@]}"; do
    if ! state=$(latest "$wf"); then
      seen[$wf]="API error: $state"
      still+=("$wf")
      continue
    fi
    seen[$wf]=$state
    read -r status conclusion url <<< "$state"
    case "$status" in
      none)
        # The tag run has not been created yet.
        still+=("$wf") ;;
      completed)
        if [ "$conclusion" = success ] && [ "${AWAIT_DISPATCH:-}" = 1 ]; then
          if ! dstate=$(dispatch_running "$wf"); then
            seen[$wf]="API error: $dstate"
            still+=("$wf")
            continue
          fi
          if [ "$dstate" != none ]; then
            read -r dstatus durl <<< "$dstate"
            seen[$wf]="$dstatus (a workflow_dispatch run on the tag) $durl"
            still+=("$wf")
            continue
          fi
        fi
        if [ "$conclusion" = success ]; then
          echo "$wf: succeeded ($url)"
          if [ -n "${RUNS_FILE:-}" ]; then
            echo "$wf ${url##*/}" >> "$RUNS_FILE"
          fi
        else
          echo "$wf: run for $TAG concluded '$conclusion' ($url); not $AWAIT_FOR" >&2
          echo "$RECOVERY" >&2
          exit 1
        fi ;;
      *)
        # queued, in_progress, waiting, requested or pending.
        still+=("$wf") ;;
    esac
  done
  pending=("${still[@]}")
  if [ "${#pending[@]}" -eq 0 ]; then
    echo "Every package workflow run for $TAG has succeeded"
    exit 0
  fi
  echo "Poll $poll/$AWAIT_POLLS: waiting on ${pending[*]}"
  if [ "$poll" -lt "$AWAIT_POLLS" ]; then sleep "$AWAIT_INTERVAL"; fi
done

echo "Gave up after $AWAIT_POLLS polls; not $AWAIT_FOR. Still unfinished:" >&2
for wf in "${pending[@]}"; do
  echo "  $wf: ${seen[$wf]}" >&2
done
echo "If a run is still going, re-run $AWAIT_RERUN for $TAG once it has succeeded." >&2
echo "$RECOVERY" >&2
exit 1
