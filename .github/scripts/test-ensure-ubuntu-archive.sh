#!/bin/bash
# ── Test ensure-ubuntu-archive.sh on intact and stripped Ubuntu images ──────
# Some GitHub runner images list no Ubuntu archive in their apt sources, only
# packages.microsoft.com, and a job that draws one fails `apt-get install`
# with "Unable to locate package". Which image a job draws cannot be chosen,
# so this reproduces both kinds in containers of the pinned Ubuntu releases
# the runners use, 24.04 and 26.04, on amd64:
#
#   intact: the stock image. The helper exits 0, says the archive is present
#     and changes nothing under /etc/apt.
#   mirror: the stock sources rewritten to mirror+file:, as GitHub's healthy
#     images list their Azure mirror. Same assertions as intact.
#   legacy: the stock sources rewritten as one-line /etc/apt/sources.list
#     entries. Same assertions as intact.
#   stripped: the image's sources removed and a stand-in for Microsoft's
#     repository added (a local repository with the release codename as its
#     suite and component main, as Microsoft's has). First, as preconditions,
#     installing every package the workflows install fails with "Unable to
#     locate package" for llvm (universe) and libdbus-1-dev (main), and apt
#     lists "deb <codename> main" from the stand-in, so a helper that looked
#     for main alone would be fooled. Then the helper exits 0, writes its file
#     and prints a ::warning:: annotation, after which `apt-get update`
#     succeeds, the whole package list resolves, and scdoc (universe) really
#     installs through the file's Signed-By keyring.
#   sudo: the stripped case with the helper run as an unprivileged user with
#     passwordless sudo, as a GitHub runner runs steps. The file must be
#     written root-owned with mode 0644 and the package list must resolve.
#   layout-amd64, layout-arm64: on a stripped image, the file the helper
#     writes matches the stock ubuntu.sources of the same release and
#     architecture, comments aside. The arm64 case stubs
#     `dpkg --print-architecture` and compares against the stock file copied
#     out of the arm64 image with `docker cp`, since an amd64 host cannot run
#     arm64 containers without emulation.
#   nonubuntu: with /etc/os-release saying Debian, the helper exits non-zero,
#     says why, and writes nothing.
#   msfail: the stock image plus a one-line source for packages.microsoft.com,
#     which --add-host points at a local server answering 403 to everything,
#     as the real repository did, and a second one-line source with options
#     for an https Microsoft URI, as runner images list it. First, as
#     preconditions, apt lists the https repository and `apt-get update`
#     exits non-zero naming packages.microsoft.com and 403. Then the helper
#     exits 0, says it disabled both sources and moves both files out of
#     sources.list.d, apt lists no Microsoft index, `apt-get update`
#     succeeds, the package list resolves, and the image's own sources are
#     untouched: ubuntu.sources unchanged and no archive file written.
#   msfail-sudo: the msfail case with the helper run as an unprivileged user
#     with passwordless sudo. The moved file must be root-owned and the
#     sources directory must stay unwritable by that user.
#   msonly: the stripped image with the 403 Microsoft source, in deb822 form,
#     as its only source, as runner image 20261207.23.1 had, plus two https
#     deb822 sources, one with Signed-By and one with lowercase field names.
#     The helper adds the archive and disables all three; `apt-get update` succeeds and the
#     package list resolves.
#   mslegacy: the legacy one-line layout with the 403 Microsoft entry and an
#     https one with options in /etc/apt/sources.list itself. The helper
#     comments both entries out and leaves the archive entries, and `apt-get update` succeeds.
#   msmixed: one file listing both packages.microsoft.com and the Ubuntu
#     archive. The helper exits 0, names the file in a ::warning:: annotation
#     and leaves it byte-identical: it fails open rather than editing a file
#     it does not fully own.
#
# The package list is read from the workflows themselves: every step whose run
# text holds `apt-get install`, its package arguments after continuation lines
# are joined. The packages vmactions/freebsd-vm installs on the host are added
# by hand, since they live in that action's source (index.js, install(), at
# the two commits package-freebsd.yml pins, which list the same packages for
# an amd64 guest). The read fails if it misses libdbus-1-dev or llvm, so an
# extraction that finds nothing cannot pass.
#
# ENSURE_HELPER names a different helper to test, which is how a deliberately
# broken helper is shown to turn the test red. The script mounts its own
# directory into each container read-only and re-enters itself there with
# --in-container <case>.
#
# Needs docker, network access from containers to the Ubuntu archive and the
# registry, and python3 with PyYAML. Run by ci.yml's ci-parity job.
#
# Exit 0 = every case passed. Exit 1 = a case failed. Exit 2 = the test could
# not run: a tool missing, an image pull failed, or the Ubuntu archive could
# not be reached; never treated as a pass.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

DEST=/etc/apt/sources.list.d/fips-ubuntu-archive.sources

# ── Inside a container ──────────────────────────────────────────────────────
# Each function prints "RESULT ok", "RESULT fail <why>" or "RESULT net <why>"
# as its last line, which the host side reads.

in_ok() { echo "RESULT ok"; exit 0; }
in_fail() { echo "RESULT fail $*"; exit 1; }
in_net() { echo "RESULT net $*"; exit 3; }

# Every path, type and mode under /etc/apt, and every file's hash.
in_hash() {
  find /etc/apt -printf '%p %y %m\n' | sort
  find /etc/apt -type f -print0 | sort -z | xargs -0 sha256sum
}

in_targets() {
  # shellcheck disable=SC2016  # apt expands these, not the shell
  apt-get indextargets --no-release-info \
    --format '$(TARGET_OF) $(RELEASE) $(COMPONENT)' | sort -u
}

in_strip() {
  rm -f /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list
}

# A stand-in for packages.microsoft.com: suite = codename, component main.
# Its file: URI is not Microsoft's host, so the helper leaves it in place.
in_decoy() {
  mkdir -p "/srv/decoy/dists/$C/main/binary-amd64"
  : >"/srv/decoy/dists/$C/main/binary-amd64/Packages"
  echo "deb [trusted=yes] file:/srv/decoy $C main" \
    >/etc/apt/sources.list.d/microsoft-prod.list
}

# Run apt-get with the given arguments, logging to $1. A failure that reads as
# the network is reported as such; any other failure is the case's.
in_apt() {
  local log=$1 what=$2
  shift 2
  apt-get -o Acquire::Retries=3 "$@" >"$log" 2>&1
  local rc=$?
  if grep -qE 'NO_PUBKEY|not signed|BADSIG|EXPKEYSIG|unauthenticated|Malformed|Conflicting values' "$log"; then
    cat "$log"
    in_fail "$what: apt reports a signing or source error (exit $rc)"
  fi
  if grep -qE 'Temporary failure resolving|Could not resolve|Could not connect|Connection timed out|Connection failed|Unable to connect|Network is unreachable|No route to host|Failed to fetch' "$log"; then
    cat "$log"
    in_net "$what: could not reach the archive (exit $rc)"
  fi
  if [ "$rc" -ne 0 ]; then
    cat "$log"
    in_fail "$what: exit $rc"
  fi
}

# The helper changes nothing on an image whose sources list the archive.
in_noop() {
  local before out rc
  before=$(in_hash)
  out=$(bash "$H" 2>&1)
  rc=$?
  echo "$out"
  [ "$rc" -eq 0 ] || in_fail "helper exited $rc"
  grep -qx "Ubuntu archive for $C present" <<<"$out" || in_fail "no 'present' message"
  [ "$(in_hash)" = "$before" ] || in_fail "helper changed /etc/apt"
  in_ok
}

in_intact() {
  in_noop
}

in_mirror() {
  sed -i 's|^URIs: http://archive.ubuntu.com/ubuntu/$|URIs: mirror+file:/etc/apt/apt-mirrors.txt|' \
    /etc/apt/sources.list.d/ubuntu.sources
  echo http://archive.ubuntu.com/ubuntu/ >/etc/apt/apt-mirrors.txt
  # Captured first: under pipefail, grep -q closing the pipe early fails apt.
  local listed
  listed=$(apt-get indextargets --no-release-info)
  grep -q '^Repo-URI: mirror+file:/etc/apt/apt-mirrors.txt' <<<"$listed" \
    || in_fail "precondition: apt lists no mirror+file source"
  in_noop
}

in_legacy() {
  local u=http://archive.ubuntu.com/ubuntu/ s=http://security.ubuntu.com/ubuntu/
  local comp="main restricted universe multiverse"
  rm -f /etc/apt/sources.list.d/ubuntu.sources
  {
    echo "deb $u $C $comp"
    echo "deb $u $C-updates $comp"
    echo "deb $u $C-backports $comp"
    echo "deb $s $C-security $comp"
  } >/etc/apt/sources.list
  [ -z "$(find /etc/apt/sources.list.d -name '*.sources')" ] \
    || in_fail "precondition: a .sources file remains"
  in_noop
}

# Strip the image, add the decoy, and show the failure the helper exists for.
in_break() {
  in_strip
  in_decoy
  in_apt /tmp/update0 "update with only the stand-in" update
  apt-get install -s "${pkgs[@]}" >/tmp/sim0 2>&1
  local rc=$?
  [ "$rc" -ne 0 ] || in_fail "precondition: the package list resolves with no archive"
  grep -q 'Unable to locate package llvm' /tmp/sim0 \
    || { cat /tmp/sim0; in_fail "precondition: llvm did not fail to locate"; }
  grep -q 'Unable to locate package libdbus-1-dev' /tmp/sim0 \
    || { cat /tmp/sim0; in_fail "precondition: libdbus-1-dev did not fail to locate"; }
  grep -qx "deb $C main" <<<"$(in_targets)" || in_fail "precondition: apt does not list the stand-in"
  echo "precondition met: $(grep -c 'Unable to locate package' /tmp/sim0) packages fail to locate"
}

# The helper's output in $1 and exit status in $2 show an archive was added.
in_added() {
  echo "$1"
  [ "$2" -eq 0 ] || in_fail "helper exited $2 on a stripped image"
  [ -f "$DEST" ] || in_fail "helper wrote no $DEST"
  grep -q '^::warning title=Ubuntu archive::' <<<"$1" || in_fail "no ::warning:: annotation"
}

in_stripped() {
  local out rc
  in_break
  out=$(bash "$H" 2>&1)
  rc=$?
  in_added "$out" "$rc"
  in_apt /tmp/update1 "update after the helper" update
  apt-get install -s "${pkgs[@]}" >/tmp/sim1 2>&1 \
    || { cat /tmp/sim1; in_fail "package list does not resolve after the helper"; }
  in_apt /tmp/scdoc "install scdoc" install -y --no-install-recommends scdoc
  dpkg -s scdoc >/dev/null 2>&1 || in_fail "scdoc not installed"
  in_ok
}

in_sudo() {
  local out rc
  in_apt /tmp/update-sudo "update to fetch sudo" update
  in_apt /tmp/install-sudo "install sudo" install -y --no-install-recommends sudo
  useradd -m runner || in_fail "useradd failed"
  echo 'runner ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/runner
  chmod 0440 /etc/sudoers.d/runner
  [ "$(runuser -u runner -- id -u)" != 0 ] || in_fail "precondition: runner is root"
  runuser -u runner -- test -w /etc/apt/sources.list.d \
    && in_fail "precondition: runner can write the sources directory without sudo"
  in_break
  out=$(runuser -u runner -- bash "$H" 2>&1)
  rc=$?
  in_added "$out" "$rc"
  [ "$(stat -c '%a %U %G' "$DEST")" = "644 root root" ] \
    || in_fail "$DEST is $(stat -c '%a %U %G' "$DEST"), not 644 root root"
  in_apt /tmp/update1 "update after the helper" update
  apt-get install -s "${pkgs[@]}" >/tmp/sim1 2>&1 \
    || { cat /tmp/sim1; in_fail "package list does not resolve after the helper"; }
  in_ok
}

# $1 = arm64 to stub the architecture and compare against $STOCK.
in_layout() {
  local want got rc
  want=$(grep -v '^#' /etc/apt/sources.list.d/ubuntu.sources | grep -v '^$')
  in_strip
  if [ "${1:-}" = arm64 ]; then
    # shellcheck disable=SC2016  # the stub's own $1 and $@
    printf '%s\n' '#!/bin/sh' \
      'if [ "$1" = --print-architecture ]; then echo arm64; exit 0; fi' \
      'exec /usr/bin/dpkg "$@"' >/usr/local/bin/dpkg
    chmod 0755 /usr/local/bin/dpkg
    [ "$(dpkg --print-architecture)" = arm64 ] || in_fail "precondition: dpkg stub not on PATH"
    want=$(grep -v '^#' <<<"$STOCK" | grep -v '^$')
    [ -n "$want" ] || in_fail "precondition: no stock arm64 sources"
  fi
  bash "$H"
  rc=$?
  [ "$rc" -eq 0 ] || in_fail "helper exited $rc"
  got=$(grep -v '^#' "$DEST" | grep -v '^$')
  if [ "$got" != "$want" ]; then
    diff <(echo "$want") <(echo "$got")
    in_fail "written layout differs from the stock ubuntu.sources"
  fi
  in_ok
}

in_nonubuntu() {
  local out rc
  in_strip
  rm -f /etc/os-release
  printf '%s\n' 'ID=debian' 'VERSION_ID="13"' 'VERSION_CODENAME=trixie' >/etc/os-release
  out=$(bash "$H" 2>&1)
  rc=$?
  echo "$out"
  [ "$rc" -ne 0 ] || in_fail "helper exited 0 on Debian"
  grep -q 'not Ubuntu' <<<"$out" || in_fail "no 'not Ubuntu' message"
  [ ! -e "$DEST" ] || in_fail "helper wrote $DEST on Debian"
  in_ok
}

# A server for packages.microsoft.com, mapped to 127.0.0.1 by run_case, that
# answers every request with 403 Forbidden.
in_ms_server() {
  local _
  python3 -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_error(403)
    do_HEAD = do_GET
http.server.HTTPServer(("127.0.0.1", 80), H).serve_forever()
' >/tmp/ms-server.log 2>&1 &
  for _ in $(seq 50); do
    if (exec 3<>/dev/tcp/127.0.0.1/80) 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  cat /tmp/ms-server.log
  in_fail "precondition: the 403 server did not start"
}

# Installs python3 and any extra packages from the stock sources, then starts
# the 403 server.
in_ms_prep() {
  in_apt /tmp/update-ms "update to fetch python3" update
  in_apt /tmp/install-ms "install python3" install -y --no-install-recommends python3 "$@"
  in_ms_server
}

# Shows the failure the Microsoft disable exists for: a plain update, outside
# in_apt, whose classifier would read "Failed to fetch" as the network.
in_ms_breaks() {
  apt-get update >/tmp/update-403 2>&1 && { cat /tmp/update-403; in_fail "precondition: update succeeded with the 403 source"; }
  if ! { grep -q 'packages.microsoft.com' /tmp/update-403 && grep -q '403' /tmp/update-403; }; then
    cat /tmp/update-403
    in_fail "precondition: the update failure does not name packages.microsoft.com and 403"
  fi
  echo "precondition met: $(grep -m1 '403' /tmp/update-403)"
}

# Prints any packages.microsoft.com URI apt would fetch.
in_ms_listed() {
  # shellcheck disable=SC2016  # apt expands this, not the shell
  apt-get indextargets --no-release-info --format '$(REPO_URI)' \
    | grep -E '^https?://packages\.microsoft\.com(/|$)' | sort -u
}

# Precondition: apt lists the repository $1, so the case can fail if the
# helper leaves it.
in_ms_seen() {
  grep -qxF "$1" <<<"$(in_ms_listed)" \
    || { in_ms_listed; in_fail "precondition: apt does not list $1"; }
}

# The helper's output in $1 and exit status in $2 show it disabled each source
# file named after them; afterwards update succeeds and the package list
# resolves.
in_ms_disabled() {
  local out=$1 rc=$2 f
  shift 2
  echo "$out"
  [ "$rc" -eq 0 ] || in_fail "helper exited $rc"
  for f in "$@"; do
    grep -q "^Disabled the packages.microsoft.com source $f " <<<"$out" || in_fail "no 'Disabled' line for $f"
    [ ! -e "$f" ] || in_fail "$f is still in place"
    [ -f "/etc/apt/fips-disabled/$(basename "$f")" ] || in_fail "no /etc/apt/fips-disabled/$(basename "$f")"
  done
  [ -z "$(in_ms_listed)" ] || in_fail "apt still lists $(in_ms_listed)"
  in_apt /tmp/update1 "update after the helper" update
  apt-get install -s "${pkgs[@]}" >/tmp/sim1 2>&1 \
    || { cat /tmp/sim1; in_fail "package list does not resolve after the helper"; }
}

# The repositories runner images list are https, with options, but nothing
# here answers https; the http source gives the 403, and the https one, which
# a disabled file never fetches, checks the helper matches both schemes.
MS_HTTPS=https://packages.microsoft.com/repos/azure-cli/
in_ms_list() {
  echo "deb [arch=amd64] http://packages.microsoft.com/ubuntu/$V/prod $C main" \
    >/etc/apt/sources.list.d/microsoft-prod.list
  echo "deb [arch=amd64,arm64 signed-by=/usr/share/keyrings/microsoft-prod.gpg] $MS_HTTPS $C main" \
    >/etc/apt/sources.list.d/azure-cli.list
  in_ms_seen "$MS_HTTPS"
}

in_msfail() {
  local out rc before
  in_ms_prep
  in_ms_list
  in_ms_breaks
  before=$(sha256sum /etc/apt/sources.list.d/ubuntu.sources)
  out=$(bash "$H" 2>&1)
  rc=$?
  in_ms_disabled "$out" "$rc" /etc/apt/sources.list.d/microsoft-prod.list /etc/apt/sources.list.d/azure-cli.list
  [ "$(sha256sum /etc/apt/sources.list.d/ubuntu.sources)" = "$before" ] || in_fail "ubuntu.sources changed"
  [ ! -e "$DEST" ] || in_fail "helper wrote $DEST on an image with the archive"
  in_ok
}

in_msfail_sudo() {
  local out rc f
  in_ms_prep sudo
  useradd -m runner || in_fail "useradd failed"
  echo 'runner ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/runner
  chmod 0440 /etc/sudoers.d/runner
  [ "$(runuser -u runner -- id -u)" != 0 ] || in_fail "precondition: runner is root"
  in_ms_list
  in_ms_breaks
  out=$(runuser -u runner -- bash "$H" 2>&1)
  rc=$?
  in_ms_disabled "$out" "$rc" /etc/apt/sources.list.d/microsoft-prod.list /etc/apt/sources.list.d/azure-cli.list
  for f in microsoft-prod.list azure-cli.list; do
    [ "$(stat -c '%U %G' "/etc/apt/fips-disabled/$f")" = "root root" ] \
      || in_fail "the moved $f is $(stat -c '%U %G' "/etc/apt/fips-disabled/$f"), not root root"
  done
  runuser -u runner -- test -w /etc/apt/sources.list.d \
    && in_fail "runner can write the sources directory without sudo"
  in_ok
}

in_msonly() {
  local out rc
  in_ms_prep
  in_strip
  printf '%s\n' 'Types: deb' "URIs: http://packages.microsoft.com/ubuntu/$V/prod" \
    "Suites: $C" 'Components: main' >/etc/apt/sources.list.d/microsoft-prod.sources
  printf '%s\n' 'Types: deb' "URIs: $MS_HTTPS" "Suites: $C" 'Components: main' \
    'Architectures: amd64' 'Signed-By: /etc/apt/keyrings/microsoft.gpg' \
    >/etc/apt/sources.list.d/azure-cli.sources
  # Field names are case-insensitive in deb822.
  printf '%s\n' 'types: deb' 'uris: https://packages.microsoft.com/repos/edge/' \
    'suites: stable' 'components: main' >/etc/apt/sources.list.d/edge.sources
  in_ms_seen "$MS_HTTPS"
  in_ms_seen https://packages.microsoft.com/repos/edge/
  in_ms_breaks
  out=$(bash "$H" 2>&1)
  rc=$?
  in_added "$out" "$rc"
  in_ms_disabled "$out" "$rc" /etc/apt/sources.list.d/microsoft-prod.sources \
    /etc/apt/sources.list.d/azure-cli.sources /etc/apt/sources.list.d/edge.sources
  in_ok
}

in_mslegacy() {
  local out rc u=http://archive.ubuntu.com/ubuntu/ comp="main restricted universe multiverse"
  in_ms_prep
  rm -f /etc/apt/sources.list.d/ubuntu.sources
  {
    echo "deb $u $C $comp"
    echo "deb $u $C-updates $comp"
    echo "deb [arch=amd64] http://packages.microsoft.com/ubuntu/$V/prod $C main"
    echo "deb [arch=amd64,arm64 signed-by=/usr/share/keyrings/microsoft-prod.gpg] $MS_HTTPS $C main"
  } >/etc/apt/sources.list
  in_ms_seen "$MS_HTTPS"
  in_ms_breaks
  out=$(bash "$H" 2>&1)
  rc=$?
  echo "$out"
  [ "$rc" -eq 0 ] || in_fail "helper exited $rc"
  grep -qx "Disabled the packages.microsoft.com entries in /etc/apt/sources.list" <<<"$out" \
    || in_fail "no 'Disabled' line for /etc/apt/sources.list"
  grep -qx "Ubuntu archive for $C present" <<<"$out" || in_fail "no 'present' message"
  [ "$(grep -c "^deb $u " /etc/apt/sources.list)" -eq 2 ] || in_fail "the archive entries changed"
  [ "$(grep -c '^# disabled by ensure-ubuntu-archive.sh: deb ' /etc/apt/sources.list)" -eq 2 ] \
    || in_fail "the http and https Microsoft entries were not both commented out"
  [ -z "$(in_ms_listed)" ] || in_fail "apt still lists $(in_ms_listed)"
  in_apt /tmp/update1 "update after the helper" update
  in_ok
}

in_msmixed() {
  local out rc before f=/etc/apt/sources.list.d/mixed.list
  {
    echo "deb http://archive.ubuntu.com/ubuntu/ $C main universe"
    echo "deb http://packages.microsoft.com/ubuntu/$V/prod $C main"
  } >"$f"
  before=$(sha256sum "$f")
  out=$(bash "$H" 2>&1)
  rc=$?
  echo "$out"
  [ "$rc" -eq 0 ] || in_fail "helper exited $rc on a mixed file"
  grep -q "^::warning title=Microsoft apt source::$f " <<<"$out" || in_fail "no ::warning:: naming $f"
  [ "$(sha256sum "$f" 2>/dev/null)" = "$before" ] || in_fail "$f was changed or moved"
  in_ok
}

if [ "${1:-}" = --in-container ]; then
  H=/helper/$HELPER_NAME
  read -ra pkgs <<<"${PKGS:-}"
  # shellcheck disable=SC1091  # the container's own file
  C=$(. /etc/os-release && echo "$VERSION_CODENAME")
  # shellcheck disable=SC1091  # the container's own file
  V=$(. /etc/os-release && echo "$VERSION_ID")
  case "${2:-}" in
    intact) in_intact ;;
    mirror) in_mirror ;;
    legacy) in_legacy ;;
    stripped) in_stripped ;;
    sudo) in_sudo ;;
    layout-amd64) in_layout amd64 ;;
    layout-arm64) in_layout arm64 ;;
    nonubuntu) in_nonubuntu ;;
    msfail) in_msfail ;;
    msfail-sudo) in_msfail_sudo ;;
    msonly) in_msonly ;;
    mslegacy) in_mslegacy ;;
    msmixed) in_msmixed ;;
    *) echo "RESULT fail unknown case '${2:-}'"; exit 1 ;;
  esac
fi

# ── On the host ─────────────────────────────────────────────────────────────

# The runners' releases, pinned by index digest and run as amd64, and the
# arm64 images of the same releases, pinned by platform digest so pulling
# them cannot repoint the amd64 references.
U2404=ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
U2604=ubuntu@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
U2404_ARM64=ubuntu@sha256:0441d7a15b4d567b3e581c598cea45bd2f38cb2834c3b706550c8bebf075064f
U2604_ARM64=ubuntu@sha256:342e1ed93443c2aa3cc044a6aea80973526c163f0944115564890a18de7d2ace

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
HELPER="${ENSURE_HELPER:-$SCRIPT_DIR/ensure-ubuntu-archive.sh}"

for tool in docker python3 tar; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "test-ensure-ubuntu-archive: $tool not found; cannot run" >&2
    exit 2
  fi
done
if [ ! -f "$HELPER" ]; then
  echo "test-ensure-ubuntu-archive: no helper at $HELPER" >&2
  exit 2
fi
HELPER_DIR="$(cd "$(dirname "$HELPER")" && pwd)"
HELPER_NAME="$(basename "$HELPER")"
export HELPER_NAME

PKGS=$(python3 - "$REPO_ROOT" <<'EOF'
import glob, re, sys
import yaml

pkgs = []
for path in sorted(glob.glob(sys.argv[1] + "/.github/workflows/*.yml")):
    with open(path) as f:
        doc = yaml.safe_load(f)
    for job in (doc.get("jobs") or {}).values():
        for step in job.get("steps") or []:
            run = step.get("run") or ""
            text = run.replace("\\\n", " ")
            for m in re.finditer(r"apt-get\s+install\b([^\n;&|]*)", text):
                skip = False
                for tok in m.group(1).split():
                    if skip:
                        skip = False
                    elif tok == "-o":
                        skip = True
                    elif not tok.startswith("-") and tok not in pkgs:
                        pkgs.append(tok)
print(" ".join(pkgs))
EOF
) || { echo "test-ensure-ubuntu-archive: could not read the workflows' package lists" >&2; exit 2; }
for want in libdbus-1-dev llvm; do
  if ! grep -qw -- "$want" <<<"$PKGS"; then
    echo "FAIL: the workflows' package list lacks $want: '$PKGS'"
    exit 1
  fi
done
# vmactions/freebsd-vm, amd64 guest with sync: rsync.
PKGS="$PKGS qemu-utils qemu-system-x86 ovmf rsync"
export PKGS
echo "packages: $PKGS"

NAMES=()
# shellcheck disable=SC2317,SC2329  # called by the EXIT trap
cleanup() {
  local n
  for n in "${NAMES[@]}"; do
    docker rm -f "$n" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

failed=0
unreached=0

# run_case <label> <image> <case> [docker args...]
run_case() {
  local label=$1 image=$2 case=$3 name out rc result line
  shift 3
  name="fips-ensure-archive-$$-$label-$case"
  NAMES+=("$name")
  out=$(docker run --rm --name "$name" --platform linux/amd64 \
    -e HELPER_NAME -e PKGS "$@" \
    -v "$SCRIPT_DIR:/t:ro" -v "$HELPER_DIR:/helper:ro" \
    "$image" bash /t/test-ensure-ubuntu-archive.sh --in-container "$case" 2>&1)
  rc=$?
  while IFS= read -r line; do echo "  | $line"; done <<<"$out"
  result=$(grep '^RESULT ' <<<"$out" | tail -n 1)
  case "$result" in
    "RESULT ok")
      [ "$rc" -eq 0 ] || { echo "FAIL: $label $case: ok but exit $rc"; failed=1; return; }
      echo "PASS: $label $case"
      ;;
    "RESULT net "*)
      echo "COULD NOT RUN: $label $case: ${result#RESULT net }"
      unreached=1
      ;;
    "RESULT fail "*)
      echo "FAIL: $label $case: ${result#RESULT fail }"
      failed=1
      ;;
    *)
      if [ "$rc" -eq 125 ]; then
        echo "COULD NOT RUN: $label $case: docker could not start the container"
        unreached=1
      else
        echo "FAIL: $label $case: no result line (exit $rc)"
        failed=1
      fi
      ;;
  esac
}

# Prints the stock ubuntu.sources of an arm64 image without running it.
stock_sources() {
  local image=$1 name="fips-ensure-archive-$$-stock-$2"
  NAMES+=("$name")
  docker create --name "$name" --platform linux/arm64 "$image" >/dev/null || return 1
  docker cp "$name:/etc/apt/sources.list.d/ubuntu.sources" - | tar -xO || return 1
  docker rm -f "$name" >/dev/null 2>&1
}

for release in "2404 $U2404 $U2404_ARM64" "2604 $U2604 $U2604_ARM64"; do
  read -r rel image arm_image <<<"$release"
  for case in intact mirror legacy stripped sudo layout-amd64 nonubuntu; do
    run_case "$rel" "$image" "$case"
  done
  for case in msfail msfail-sudo msonly mslegacy msmixed; do
    run_case "$rel" "$image" "$case" --add-host packages.microsoft.com:127.0.0.1
  done
  if STOCK=$(stock_sources "$arm_image" "$rel") && [ -n "$STOCK" ]; then
    run_case "$rel" "$image" layout-arm64 -e STOCK="$STOCK"
  else
    echo "COULD NOT RUN: $rel layout-arm64: could not copy the arm64 image's ubuntu.sources"
    unreached=1
  fi
done

if [ "$failed" -ne 0 ]; then
  echo "test-ensure-ubuntu-archive: FAILED"
  exit 1
fi
if [ "$unreached" -ne 0 ]; then
  echo "test-ensure-ubuntu-archive: some cases could not run"
  exit 2
fi
echo "test-ensure-ubuntu-archive: all cases passed"
