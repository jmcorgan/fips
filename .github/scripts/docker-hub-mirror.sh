#!/bin/bash
# ── Pull Docker Hub images through Google's mirror on GitHub runners ───────
# GitHub-hosted runners pull from Docker Hub anonymously, from addresses many
# other users share, and Docker Hub's anonymous pull limit is counted per
# address, so a job can fail on a pull it did nothing to deserve (HTTP 429 or
# 401 "toomanyrequests"). Google runs a pull-through cache of Docker Hub at
# mirror.gcr.io. This adds it to the docker daemon's "registry-mirrors", so
# `docker pull`, `docker run`, `docker build` and `docker compose build` ask
# the mirror first. The image references in the source stay as they are, so
# local CI and anyone building by hand still pull from Docker Hub, and a
# reference pinned by digest resolves the same through either.
#
# It is fallback-safe: when the mirror refuses or cannot serve a pull, the
# daemon goes on to Docker Hub itself. Checked with dockerd 29.10.2 (containerd
# image store) in a docker:29-dind container: pulls by tag and by digest and a
# `docker build` FROM line went to mirror.gcr.io, and with a mirror refusing
# the connection or answering every request with 429 the pull still succeeded
# from registry-1.docker.io.
#
# Only on GitHub-hosted Linux runners (RUNNER_ENVIRONMENT=github-hosted); on
# anything else it prints a line and does nothing. It merges into
# $DOCKER_DAEMON_JSON (default /etc/docker/daemon.json) with jq, keeping every
# other key and any mirror already listed, and creates the file if there is
# none. A file that already lists the mirror is not written. A file that is not
# a JSON object, or whose "registry-mirrors" is not a list, is left alone with
# a ::warning::.
#
# registry-mirrors is one of the options dockerd reloads on SIGHUP, so the
# change is applied with `systemctl reload docker`, without stopping the
# daemon. dockerd reports each mirror with a trailing slash
# (https://mirror.gcr.io/), so mirrors are compared without one. If
# `docker info` does not list the mirror within ten seconds, docker is
# restarted and checked again. If that fails too, the original file is put
# back, docker is reloaded or restarted onto it, and a ::warning:: says the
# job pulls from Docker Hub directly.
#
# Exit 0 = the mirror is in use, or was left out with a warning. Exit 1 =
# docker does not answer at the end, which every later docker step would hit.
#
# Called first, right after checkout, by every GitHub job that pulls or builds
# from Docker Hub on a hosted runner: in ci.yml the ci-parity, build (Ubuntu
# leg), openwrt-scripts, tarball-install, integration, deb-package,
# dns-resolver, deb-install and rpm-install jobs; package-linux.yml's build
# job; and rpm-images.yml's build, suite and tools-compare jobs. Jobs that
# take their image from a job-level `container:` (the AUR jobs) are pulled by
# the runner before any step runs, so this cannot cover them.
# .github/scripts/test-docker-mirror.sh tests it with stub sudo, systemctl and
# docker.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

MIRROR="https://mirror.gcr.io"
CONF="${DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}"
WAIT="${DOCKER_MIRROR_WAIT:-10}"

warn() {
  echo "::warning::$*"
}

if [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ] || [ "$(uname -s)" != Linux ]; then
  echo "Not a GitHub-hosted Linux runner; leaving the docker daemon's registry mirrors as they are."
  exit 0
fi
if ! command -v jq >/dev/null 2>&1; then
  warn "jq not found; Docker Hub pulls in this job go to Docker Hub directly, not through $MIRROR."
  exit 0
fi

# Prints the daemon's mirrors, one per line, without a trailing slash.
live_mirrors() {
  docker info --format '{{json .RegistryConfig.Mirrors}}' 2>/dev/null |
    jq -r '.[]? | sub("/+$"; "")' 2>/dev/null
}

# True once the daemon lists the mirror, polling for up to $1 seconds.
mirror_live() {
  local i
  for ((i = 0; i <= $1; i++)); do
    live_mirrors | grep -qxF "$MIRROR" && return 0
    [ "$i" -lt "$1" ] && sleep 1
  done
  return 1
}

# Reload docker onto the current file, or restart it if the reload fails.
apply() {
  sudo systemctl reload docker || sudo systemctl restart docker
}

docker_answers() {
  local i
  for ((i = 0; i <= WAIT; i++)); do
    docker info >/dev/null 2>&1 && return 0
    [ "$i" -lt "$WAIT" ] && sleep 1
  done
  return 1
}

if mirror_live 0; then
  echo "The docker daemon already pulls Docker Hub images through $MIRROR."
  exit 0
fi

STAGE=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/docker-mirror.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT

had_conf=0
if sudo test -e "$CONF"; then
  had_conf=1
  # Read as root, written as this user into its own staging directory.
  # shellcheck disable=SC2024
  sudo cat "$CONF" >"$STAGE/original" || {
    warn "$CONF could not be read; Docker Hub pulls go to Docker Hub directly."
    exit 0
  }
else
  echo '{}' >"$STAGE/original"
fi

if ! jq -e 'type == "object" and ((.["registry-mirrors"] // []) | type == "array")' \
  "$STAGE/original" >/dev/null 2>&1; then
  warn "$CONF is not a JSON object with a list of registry-mirrors; left as it is, so Docker Hub pulls go to Docker Hub directly."
  exit 0
fi

if jq -e --arg m "$MIRROR" '(.["registry-mirrors"] // []) | map(sub("/+$"; "")) | index($m) != null' \
  "$STAGE/original" >/dev/null; then
  echo "$CONF already lists $MIRROR; applying it."
else
  jq --arg m "$MIRROR" '.["registry-mirrors"] = ((.["registry-mirrors"] // []) + [$m])' \
    "$STAGE/original" >"$STAGE/new"
  sudo mkdir -p "$(dirname "$CONF")"
  sudo cp "$STAGE/new" "$CONF"
  echo "Added $MIRROR to the registry-mirrors in $CONF."
fi

if apply && mirror_live "$WAIT"; then
  echo "The docker daemon now pulls Docker Hub images through $MIRROR."
  exit 0
fi
echo "The reload did not take; restarting docker."
if sudo systemctl restart docker && mirror_live "$WAIT"; then
  echo "The docker daemon now pulls Docker Hub images through $MIRROR."
  exit 0
fi

warn "docker did not take $MIRROR as a registry mirror; restoring $CONF, so Docker Hub pulls in this job go to Docker Hub directly."
if [ "$had_conf" -eq 1 ]; then
  sudo cp "$STAGE/original" "$CONF"
else
  sudo rm -f "$CONF"
fi
apply || true
if ! docker_answers; then
  echo "::error::docker does not answer after restoring $CONF."
  exit 1
fi
exit 0
