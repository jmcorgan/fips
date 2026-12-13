#!/bin/bash
# ── Make sure apt has an Ubuntu archive source for the running release ─────
# Some GitHub runner images list no Ubuntu archive in their apt sources: on
# ubuntu-26.04 image 20261207.23.1 the only source was packages.microsoft.com,
# while the 20261129.15.1 image listed the Azure Ubuntu mirror. A job that
# draws such an image fails `apt-get install` with "Unable to locate package"
# for anything outside Microsoft's repository. Every workflow step that
# installs packages on the host runner runs this first, so the step works on
# whichever image the job draws.
#
# Detection is offline and uses apt's own parser, which reads one-line
# sources.list files and deb822 .sources files alike:
#   apt-get indextargets --no-release-info
# The archive counts as present when it lists both "deb <codename> main" and
# "deb <codename> universe". Requiring universe matters: Microsoft's source
# uses the release codename as its suite with component main, so a check on
# main alone reads the broken image as healthy. Only the Ubuntu archive and
# its mirrors carry universe.
#
# When the archive is present, nothing is written. When it is absent, the
# release's stock layout is written to $DEST, a file of its own, so the
# image's ubuntu.sources is never overwritten: archive.ubuntu.com and
# security.ubuntu.com for amd64 and i386, and for every architecture from
# 26.04 on; ports.ubuntu.com for other architectures before 26.04 (the arm64
# 24.04 runner). Components main, universe, restricted and multiverse, signed
# by the image's ubuntu-archive-keyring.gpg. A ::warning:: annotation names
# the run as one that drew such an image. apt is asked again afterwards, and
# the helper fails unless the new file now supplies universe.
#
# Before that check, any source for packages.microsoft.com is disabled.
# Runner images list Microsoft's repository, and when it answers 403 the
# caller's `apt-get update` exits 100 and ends the step, although nothing the
# workflows install comes from it. A file under sources.list.d whose every URI
# is Microsoft's, over http or https, one-line or deb822, is moved to
# /etc/apt/fips-disabled, out of apt's sight; matching one-line entries in
# /etc/apt/sources.list are commented out. One plain line names each. This
# fails open: a file that lists Microsoft beside other repositories is left
# as it is with a ::warning:: annotation, as is any Microsoft index apt still
# lists afterwards, and neither ends the helper. vmactions/freebsd-vm's own
# internal update relies on this too, since no step can wrap it.
#
# This does not run `apt-get update`; every caller runs its own.
#
# Runs as root or as a user with passwordless sudo (the GitHub runner user).
# The architecture comes from `dpkg --print-architecture` through PATH, which
# is how test-ensure-ubuntu-archive.sh checks the arm64 layout on an amd64
# host.
#
# Exit 0 = archive present, or added and seen by apt, whatever became of the
# Microsoft source. Exit 1 = not Ubuntu, no codename, no archive keyring, or
# apt does not see the added source.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

DEST=/etc/apt/sources.list.d/fips-ubuntu-archive.sources
KEYRING=/usr/share/keyrings/ubuntu-archive-keyring.gpg
PARKED=/etc/apt/fips-disabled
MSFT='^https?://packages\.microsoft\.com(/|$)'

die() {
  echo "ensure-ubuntu-archive: $*" >&2
  exit 1
}

# Prints "<type> <suite> <component>" for every index apt would fetch,
# without network access and without downloaded lists.
targets() {
  # shellcheck disable=SC2016  # apt expands these, not the shell
  apt-get indextargets --no-release-info \
    --format '$(TARGET_OF) $(RELEASE) $(COMPONENT)' | sort -u
}

# Prints every repository URI a source file lists: the URI field of each
# one-line deb or deb-src entry, or the values of each deb822 URIs field and
# its continuation lines, a field name in any case as apt accepts it.
# Comments are skipped.
uris() {
  case "$1" in
    *.sources)
      awk '/^[[:space:]]*#/ { next }
        /^[^[:space:]]/ { inuri = 0 }
        tolower($0) ~ /^uris:/ { inuri = 1; sub(/^[^:]*:/, "") }
        inuri { for (i = 1; i <= NF; i++) print $i }' "$1"
      ;;
    *)
      awk '$1 == "deb" || $1 == "deb-src" {
        i = 2
        if ($i ~ /^\[/) { while (i <= NF && $i !~ /\]$/) i++; i++ }
        if (i <= NF) print $i
      }' "$1"
      ;;
  esac
}

# Moves aside or comments out every source for packages.microsoft.com.
disable_microsoft() {
  local f all ms
  for f in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    all=$(uris "$f")
    ms=$(grep -cE "$MSFT" <<<"$all" || true)
    [ "$ms" -gt 0 ] || continue
    if [ "$ms" -ne "$(grep -c . <<<"$all")" ]; then
      echo "::warning title=Microsoft apt source::$f lists packages.microsoft.com beside other repositories; left in place"
      continue
    fi
    "${sudo[@]}" mkdir -p "$PARKED"
    "${sudo[@]}" mv -f "$f" "$PARKED/"
    echo "Disabled the packages.microsoft.com source $f (moved to $PARKED)"
  done
  f=/etc/apt/sources.list
  if [ -f "$f" ] && grep -qE "$MSFT" <<<"$(uris "$f")"; then
    "${sudo[@]}" sed -i -E \
      's@^([[:space:]]*deb(-src)?[[:space:]]+(\[[^]]*\][[:space:]]+)?https?://packages\.microsoft\.com([/[:space:]]|$))@# disabled by ensure-ubuntu-archive.sh: \1@' "$f"
    echo "Disabled the packages.microsoft.com entries in $f"
  fi
  # Captured first: under pipefail, grep -q closing the pipe early fails apt.
  # shellcheck disable=SC2016  # apt expands this, not the shell
  all=$(apt-get indextargets --no-release-info --format '$(REPO_URI)' 2>/dev/null || true)
  if grep -qE "$MSFT" <<<"$all"; then
    echo "::warning title=Microsoft apt source::apt still lists packages.microsoft.com; an apt-get update may fail on it"
  fi
}

[ -r /etc/os-release ] || die "/etc/os-release not readable"
# shellcheck disable=SC1091  # the running system's own file
. /etc/os-release
[ "${ID:-}" = ubuntu ] || die "not Ubuntu (ID=${ID:-unset}); every caller is a GitHub Ubuntu runner"
codename="${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}"
[ -n "$codename" ] || die "no VERSION_CODENAME or UBUNTU_CODENAME in /etc/os-release"

sudo=()
[ "$(id -u)" -eq 0 ] || sudo=(sudo)

disable_microsoft

have=$(targets) || die "apt-get indextargets failed"
if grep -qx "deb $codename main" <<<"$have" && grep -qx "deb $codename universe" <<<"$have"; then
  echo "Ubuntu archive for $codename present"
  exit 0
fi

[ -f "$KEYRING" ] || die "no Ubuntu archive found and $KEYRING is missing"

arch=$(dpkg --print-architecture)
IFS=. read -r major minor <<<"${VERSION_ID:-0.0}"
release=$(( 10#${major:-0} * 100 + 10#${minor:-0} ))
case "$arch" in
  amd64 | i386)
    main_uri=http://archive.ubuntu.com/ubuntu/
    security_uri=http://security.ubuntu.com/ubuntu/
    ;;
  *)
    if (( release >= 2604 )); then
      main_uri=http://archive.ubuntu.com/ubuntu/
      security_uri=http://security.ubuntu.com/ubuntu/
    else
      main_uri=http://ports.ubuntu.com/ubuntu-ports/
      security_uri=http://ports.ubuntu.com/ubuntu-ports/
    fi
    ;;
esac

components="main universe restricted multiverse"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
cat >"$tmp" <<EOF
# Written by .github/scripts/ensure-ubuntu-archive.sh: the runner image listed
# no Ubuntu archive for $codename.
Types: deb
URIs: $main_uri
Suites: $codename $codename-updates $codename-backports
Components: $components
Signed-By: $KEYRING

Types: deb
URIs: $security_uri
Suites: $codename-security
Components: $components
Signed-By: $KEYRING
EOF

"${sudo[@]}" install -m 0644 -o root -g root "$tmp" "$DEST"

if ! grep -qx "deb $codename universe" <<<"$(targets)"; then
  die "wrote $DEST, but apt still lists no universe index for $codename"
fi
echo "::warning title=Ubuntu archive::runner image listed no Ubuntu archive for $codename; added $DEST"
