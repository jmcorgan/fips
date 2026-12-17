#!/bin/bash
# ── Test github-asset.sh and the .apk announcement wiring ───────────────────
# github-asset.sh gives the NIP-94 event for an OpenWrt .apk its url and hash
# from the GitHub release asset, since blossom.primal.net refuses the .apk
# bytes. This runs it against a stub gh on PATH that serves release assets
# from a directory, and reads package-openwrt.yml to check the jobs use it the
# way the announcement needs.
#
# Cases, against the helper:
#   present_asset_gives_the_release_url_and_the_hash_of_its_bytes: exit 0,
#     url= is exactly https://github.com/<repo>/releases/download/<tag>/<file>
#     and hash= equals an independent SHA-256 of the served file.
#   absent_asset_warns_writes_a_summary_line_and_no_outputs: exit 1, a
#     ::warning:: naming the file, a $GITHUB_STEP_SUMMARY line, and neither
#     url= nor hash= in $GITHUB_OUTPUT, after three attempts.
# Cases, against .github/workflows/package-openwrt.yml (parsed with PyYAML):
#   build_apk_no_longer_uploads_to_blossom: no build-apk step calls
#     blossom-upload.sh or publishes an event; it runs before the release
#     assets exist.
#   announce_apk_runs_after_release_on_tags_and_cannot_fail_the_run: the
#     announce-apk job needs `release`, is gated on refs/tags/ at job level and
#     is continue-on-error, and its matrix covers build-apk's arches.
#   announce_apk_event_takes_url_and_hash_from_the_release_asset: its asset
#     step calls github-asset.sh, and its kind-1063 step is gated on refs/tags/
#     and on that step's success and takes url, x and ox from it.
#   ipk_job_still_uploads_to_blossom: the build job keeps the Blossom path.
#
# Needs python3 with PyYAML. Run by the OpenWrt Package workflow's build job
# on every run. Exit 0 only if every case passes, 2 when it cannot run.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HELPER="$SCRIPT_DIR/github-asset.sh"
WORKFLOW="${WORKFLOW_FILE:-$SCRIPT_DIR/../workflows/package-openwrt.yml}"

if ! python3 -c 'import yaml' 2>/dev/null; then
  echo "test-github-asset: python3 with PyYAML is required" >&2
  exit 2
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

FAILURES=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILURES=$((FAILURES + 1)); }

# A stub gh: `gh release download <tag> --repo R --pattern P --dir D` copies
# $STUB_RELEASE/<tag>/P into D and counts the call in $WORK/downloads; anything
# else is an error.
mkdir -p "$WORK/bin"
cat >"$WORK/bin/gh" <<'STUB'
#!/bin/bash
set -euo pipefail
[ "${1:-} ${2:-}" = "release download" ] || { echo "stub gh: unexpected args: $*" >&2; exit 2; }
shift 2
tag=$1; shift
dir=""; pattern=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) dir=$2; shift 2 ;;
    --pattern) pattern=$2; shift 2 ;;
    --repo) shift 2 ;;
    *) echo "stub gh: unexpected flag $1" >&2; exit 2 ;;
  esac
done
echo x >> "$STUB_CALLS"
src="$STUB_RELEASE/$tag/$pattern"
[ -f "$src" ] || { echo "no assets match the file pattern" >&2; exit 1; }
cp "$src" "$dir/"
STUB
chmod +x "$WORK/bin/gh"

TAG=v9.9.9
FILE=fips_9.9.9-r1_x86_64.apk
mkdir -p "$WORK/release/$TAG"
printf 'ADBd' >"$WORK/release/$TAG/$FILE"
head -c 4096 /dev/urandom >>"$WORK/release/$TAG/$FILE"
WANT_HASH=$(sha256sum "$WORK/release/$TAG/$FILE" | cut -d' ' -f1)

# run_helper <file>: runs the helper against the stub; sets rc.
run_helper() {
  rm -f "$WORK/output" "$WORK/summary" "$WORK/downloads"
  rc=0
  PATH="$WORK/bin:$PATH" STUB_RELEASE="$WORK/release" STUB_CALLS="$WORK/downloads" \
    GITHUB_REPOSITORY=example/fips GITHUB_OUTPUT="$WORK/output" GITHUB_STEP_SUMMARY="$WORK/summary" \
    GITHUB_ASSET_RETRY_DELAY=0 bash "$HELPER" "$TAG" "$1" >"$WORK/helper.out" 2>&1 || rc=$?
}

run_helper "$FILE"
got_url=$(sed -n 's/^url=//p' "$WORK/output" 2>/dev/null)
got_hash=$(sed -n 's/^hash=//p' "$WORK/output" 2>/dev/null)
want_url="https://github.com/example/fips/releases/download/$TAG/$FILE"
if [ "$rc" -eq 0 ] && [ "$got_url" = "$want_url" ] && [ "$got_hash" = "$WANT_HASH" ]; then
  pass "present_asset_gives_the_release_url_and_the_hash_of_its_bytes"
else
  fail "present_asset_gives_the_release_url_and_the_hash_of_its_bytes  (exit $rc, url '$got_url' want '$want_url', hash '$got_hash' want '$WANT_HASH')"
  sed 's/^/      /' "$WORK/helper.out"
fi

MISSING=fips_9.9.9-r1_aarch64_cortex-a53.apk
run_helper "$MISSING"
attempts=$(wc -l <"$WORK/downloads" 2>/dev/null || echo 0)
if [ "$rc" -eq 1 ] && [ "$attempts" -eq 3 ] &&
  grep -q "^::warning::.*$MISSING" "$WORK/helper.out" &&
  grep -qF "$MISSING" "$WORK/summary" 2>/dev/null &&
  ! grep -qE '^(url|hash)=' "$WORK/output" 2>/dev/null; then
  pass "absent_asset_warns_writes_a_summary_line_and_no_outputs  ($attempts attempts)"
else
  fail "absent_asset_warns_writes_a_summary_line_and_no_outputs  (exit $rc want 1, $attempts attempts want 3, warning and summary line required, no outputs)"
  sed 's/^/      /' "$WORK/helper.out"
fi

# The workflow's wiring. Prints PASS/FAIL lines and exits with the failure count.
wiring_rc=0
python3 - "$WORKFLOW" <<'PY' || wiring_rc=$?
import re, sys, yaml

with open(sys.argv[1]) as f:
    jobs = yaml.safe_load(f)["jobs"]
failures = 0

def check(name, ok, why=""):
    global failures
    if ok:
        print(f"PASS  {name}")
    else:
        failures += 1
        print(f"FAIL  {name}  ({why})")

def runs(step):
    return str(step.get("run", ""))

def uploads(step):
    """True if the step runs blossom-upload.sh itself (not its test)."""
    return re.search(r"(?<!test-)blossom-upload\.sh", runs(step)) is not None

def tag_gated(cond):
    return "startsWith(github.ref, 'refs/tags/')" in str(cond or "")

apk = jobs.get("build-apk", {})
bad = [s.get("name") for s in apk.get("steps", [])
       if uploads(s) or "nak event" in runs(s)]
check("build_apk_no_longer_uploads_to_blossom", "build-apk" in jobs and not bad,
      f"build-apk steps still publishing: {bad}" if bad else "no build-apk job")

ann = jobs.get("announce-apk")
if ann is None:
    check("announce_apk_runs_after_release_on_tags_and_cannot_fail_the_run", False, "no announce-apk job")
    check("announce_apk_event_takes_url_and_hash_from_the_release_asset", False, "no announce-apk job")
else:
    needs = ann.get("needs", [])
    needs = [needs] if isinstance(needs, str) else needs
    arches = sorted(i["openwrt_arch"] for i in apk.get("strategy", {}).get("matrix", {}).get("include", []))
    mine = sorted(ann.get("strategy", {}).get("matrix", {}).get("openwrt_arch", []))
    problems = []
    if "release" not in needs:
        problems.append(f"needs {needs}, not release")
    if not tag_gated(ann.get("if")):
        problems.append(f"job if is {ann.get('if')!r}")
    if ann.get("continue-on-error") is not True:
        problems.append("not continue-on-error")
    if not arches or mine != arches:
        problems.append(f"matrix {mine} but build-apk builds {arches}")
    check("announce_apk_runs_after_release_on_tags_and_cannot_fail_the_run", not problems, "; ".join(problems))

    steps = ann.get("steps", [])
    asset = [s for s in steps if "github-asset.sh" in runs(s)]
    event = [s for s in steps if "nak event -k 1063" in runs(s)]
    problems = []
    if len(asset) != 1 or not asset[0].get("id"):
        problems.append(f"{len(asset)} steps call github-asset.sh with an id")
    if len(event) != 1:
        problems.append(f"{len(event)} kind-1063 steps")
    if not problems:
        sid = asset[0]["id"]
        body, cond = runs(event[0]), str(event[0].get("if", ""))
        if not tag_gated(cond) or f"steps.{sid}.outcome == 'success'" not in cond:
            problems.append(f"event step if is {cond!r}")
        for tag, out in (("url", "url"), ("x", "hash"), ("ox", "hash")):
            if f'--tag {tag}="${{{{ steps.{sid}.outputs.{out} }}}}"' not in body:
                problems.append(f"{tag} does not come from steps.{sid}.outputs.{out}")
        if "blossom" in body:
            problems.append("the event step still names blossom")
    check("announce_apk_event_takes_url_and_hash_from_the_release_asset", not problems, "; ".join(problems))

ipk = jobs.get("build", {})
check("ipk_job_still_uploads_to_blossom",
      any(uploads(s) for s in ipk.get("steps", [])),
      "the build job no longer calls blossom-upload.sh")
sys.exit(failures)
PY
FAILURES=$((FAILURES + wiring_rc))

echo
if [ "$FAILURES" -eq 0 ]; then
  echo "test-github-asset: all cases passed"
  exit 0
fi
echo "test-github-asset: $FAILURES case(s) failed"
exit 1
