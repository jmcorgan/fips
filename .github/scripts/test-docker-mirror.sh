#!/bin/bash
# ── Test docker-hub-mirror.sh with stub sudo, systemctl and docker ─────────
# Hermetic: the helper edits a daemon.json in a temporary directory
# ($DOCKER_DAEMON_JSON), and stubs on PATH stand in for the daemon. The stub
# systemctl records each call and, on a reload or restart that "takes", copies
# the file's registry-mirrors into the daemon state the way dockerd reports
# them, with a trailing slash (https://mirror.gcr.io/, as dockerd 29.10.2 does
# in `docker info`); the stub docker prints that state for
# `docker info --format '{{json .RegistryConfig.Mirrors}}'`. A helper that
# compared mirrors exactly would therefore never see its own mirror here, as
# on a real runner.
#
# Cases:
#   runner_file_keeps_its_keys_and_gains_the_mirror: a daemon.json shaped like
#     the runner image's keeps every key (compared with jq -S) and gains the
#     mirror, applied by a reload alone.
#   missing_file_is_created_with_the_mirror
#   another_mirror_is_kept_and_the_mirror_added_after_it
#   listed_but_not_live_is_applied_without_a_write: a file that lists the
#     mirror (with a trailing slash) is left byte-identical, and reloaded.
#   live_mirror_means_no_write_and_no_reload
#   invalid_json_is_left_alone_with_a_warning
#   mirrors_not_a_list_is_left_alone_with_a_warning
#   reload_that_does_not_take_is_followed_by_a_restart
#   failed_restart_restores_the_original_file_and_warns: byte-identical, exit 0.
#   failed_restart_without_a_file_removes_the_created_file
#   docker_down_at_the_end_exits_1
#   self_hosted_runner_is_left_alone
#
# Needs jq. Run by ci.yml's ci-parity job and by testing/ci-local.sh. Exit 0
# only if every case passes, 2 when it cannot run.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HELPER="$SCRIPT_DIR/docker-hub-mirror.sh"

if ! command -v jq >/dev/null 2>&1; then
  echo "test-docker-mirror: jq is required" >&2
  exit 2
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

FAILURES=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILURES=$((FAILURES + 1)); }

mkdir -p "$WORK/bin"
cat >"$WORK/bin/sudo" <<'STUB'
#!/bin/bash
exec "$@"
STUB
cat >"$WORK/bin/systemctl" <<'STUB'
#!/bin/bash
# Stub: records the call; a reload or restart that takes loads the mirrors.
echo "$*" >>"$STUB_STATE/calls"
load() {
  if [ -f "$DOCKER_DAEMON_JSON" ]; then
    jq -c '[(.["registry-mirrors"] // [])[] | sub("/*$"; "/")]' "$DOCKER_DAEMON_JSON" >"$STUB_STATE/live"
  else
    echo '[]' >"$STUB_STATE/live"
  fi
}
case "$*" in
  "reload docker")
    [ "${STUB_RELOAD_FAILS:-0}" = 1 ] && exit 1
    [ "${STUB_RELOAD_TAKES:-1}" = 1 ] && load
    exit 0 ;;
  "restart docker")
    if [ "${STUB_RESTART_FAILS:-0}" = 1 ]; then
      [ "${STUB_RESTART_KILLS:-0}" = 1 ] && touch "$STUB_STATE/down"
      exit 1
    fi
    load
    exit 0 ;;
  *) echo "stub systemctl: unexpected $*" >&2; exit 2 ;;
esac
STUB
cat >"$WORK/bin/docker" <<'STUB'
#!/bin/bash
[ "${1:-}" = info ] || { echo "stub docker: unexpected $*" >&2; exit 2; }
[ -e "$STUB_STATE/down" ] && { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
if [ "${2:-}" = --format ]; then
  cat "$STUB_STATE/live" 2>/dev/null || echo '[]'
fi
exit 0
STUB
chmod +x "$WORK/bin/"*

RUNNER_JSON='{"exec-opts": ["native.cgroupdriver=cgroupfs"], "cgroup-parent": "/actions_job"}'
MIRROR="https://mirror.gcr.io"

# setup <name> [file contents|-]: a fresh case directory; "-" means no file.
setup() {
  CASE="$WORK/case-$1"
  mkdir -p "$CASE/state" "$CASE/etc"
  CONF="$CASE/etc/daemon.json"
  if [ "${2:--}" != - ]; then
    printf '%s\n' "$2" >"$CONF"
    cp "$CONF" "$CASE/original"
  fi
  echo '[]' >"$CASE/state/live"
}

# run_helper [env assignments...]: runs the helper; sets rc and OUT.
run_helper() {
  rc=0
  OUT=$(env PATH="$WORK/bin:$PATH" STUB_STATE="$CASE/state" DOCKER_DAEMON_JSON="$CONF" \
    RUNNER_ENVIRONMENT=github-hosted RUNNER_TEMP="$CASE" DOCKER_MIRROR_WAIT=0 "$@" \
    bash "$HELPER" 2>&1) || rc=$?
}

calls() {
  if [ -f "$CASE/state/calls" ]; then
    tr '\n' ',' <"$CASE/state/calls"
  fi
}

report() {
  local name=$1 ok=$2 why=$3
  if [ "$ok" = 1 ]; then
    pass "$name"
  else
    fail "$name  ($why)"
    printf '%s\n' "$OUT" | sed 's/^/      /'
  fi
}

# 1
setup runner "$RUNNER_JSON"
run_helper
want=$(jq -S --arg m "$MIRROR" '. + {"registry-mirrors": [$m]}' "$CASE/original")
got=$(jq -S . "$CONF" 2>/dev/null)
ok=0; [ "$rc" -eq 0 ] && [ "$got" = "$want" ] && [ "$(calls)" = "reload docker," ] && ok=1
report runner_file_keeps_its_keys_and_gains_the_mirror "$ok" "exit $rc, calls '$(calls)', file $(jq -c . "$CONF" 2>/dev/null)"

# 2
setup nofile -
run_helper
ok=0; [ "$rc" -eq 0 ] && [ "$(jq -c '.["registry-mirrors"]' "$CONF" 2>/dev/null)" = "[\"$MIRROR\"]" ] && ok=1
report missing_file_is_created_with_the_mirror "$ok" "exit $rc, file $(cat "$CONF" 2>/dev/null)"

# 3
setup other '{"registry-mirrors": ["https://mirror.example.invalid"]}'
run_helper
ok=0; [ "$rc" -eq 0 ] &&
  [ "$(jq -c '.["registry-mirrors"]' "$CONF")" = "[\"https://mirror.example.invalid\",\"$MIRROR\"]" ] && ok=1
report another_mirror_is_kept_and_the_mirror_added_after_it "$ok" "exit $rc, file $(jq -c . "$CONF")"

# 4
setup listed '{"registry-mirrors": ["https://mirror.gcr.io/"]}'
run_helper
ok=0; [ "$rc" -eq 0 ] && cmp -s "$CONF" "$CASE/original" && [ "$(calls)" = "reload docker," ] && ok=1
report listed_but_not_live_is_applied_without_a_write "$ok" "exit $rc, calls '$(calls)', file $(jq -c . "$CONF")"

# 5
setup live "$RUNNER_JSON"
echo '["https://mirror.gcr.io/"]' >"$CASE/state/live"
run_helper
ok=0; [ "$rc" -eq 0 ] && cmp -s "$CONF" "$CASE/original" && [ -z "$(calls)" ] && ok=1
report live_mirror_means_no_write_and_no_reload "$ok" "exit $rc, calls '$(calls)'"

# 6
setup invalid '{"exec-opts": ['
run_helper
ok=0; [ "$rc" -eq 0 ] && cmp -s "$CONF" "$CASE/original" && [ -z "$(calls)" ] &&
  grep -q '^::warning::.*not a JSON object' <<<"$OUT" && ok=1
report invalid_json_is_left_alone_with_a_warning "$ok" "exit $rc, calls '$(calls)'"

# 7
setup notlist '{"registry-mirrors": "https://mirror.example.invalid"}'
run_helper
ok=0; [ "$rc" -eq 0 ] && cmp -s "$CONF" "$CASE/original" && [ -z "$(calls)" ] &&
  grep -q '^::warning::' <<<"$OUT" && ok=1
report mirrors_not_a_list_is_left_alone_with_a_warning "$ok" "exit $rc, calls '$(calls)'"

# 8
setup restart "$RUNNER_JSON"
run_helper STUB_RELOAD_TAKES=0
ok=0; [ "$rc" -eq 0 ] && [ "$(calls)" = "reload docker,restart docker," ] &&
  [ "$(jq -c '.["registry-mirrors"]' "$CONF")" = "[\"$MIRROR\"]" ] && ok=1
report reload_that_does_not_take_is_followed_by_a_restart "$ok" "exit $rc, calls '$(calls)'"

# 9
setup restore "$RUNNER_JSON"
run_helper STUB_RELOAD_TAKES=0 STUB_RESTART_FAILS=1
ok=0; [ "$rc" -eq 0 ] && cmp -s "$CONF" "$CASE/original" &&
  grep -q '^::warning::.*restoring' <<<"$OUT" && ok=1
report failed_restart_restores_the_original_file_and_warns "$ok" "exit $rc, calls '$(calls)', file $(cat "$CONF")"

# 10
setup restore-nofile -
run_helper STUB_RELOAD_TAKES=0 STUB_RESTART_FAILS=1
ok=0; [ "$rc" -eq 0 ] && [ ! -e "$CONF" ] && grep -q '^::warning::' <<<"$OUT" && ok=1
report failed_restart_without_a_file_removes_the_created_file "$ok" "exit $rc, file $(cat "$CONF" 2>/dev/null)"

# 11
setup down "$RUNNER_JSON"
run_helper STUB_RELOAD_TAKES=0 STUB_RESTART_FAILS=1 STUB_RESTART_KILLS=1
ok=0; [ "$rc" -eq 1 ] && grep -q '^::error::docker does not answer' <<<"$OUT" && cmp -s "$CONF" "$CASE/original" && ok=1
report docker_down_at_the_end_exits_1 "$ok" "exit $rc want 1"

# 12
setup selfhosted "$RUNNER_JSON"
run_helper RUNNER_ENVIRONMENT=self-hosted
ok=0; [ "$rc" -eq 0 ] && cmp -s "$CONF" "$CASE/original" && [ -z "$(calls)" ] && ok=1
report self_hosted_runner_is_left_alone "$ok" "exit $rc, calls '$(calls)'"

echo
if [ "$FAILURES" -eq 0 ]; then
  echo "test-docker-mirror: all cases passed"
  exit 0
fi
echo "test-docker-mirror: $FAILURES case(s) failed"
exit 1
