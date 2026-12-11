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
# This does not run `apt-get update`; every caller runs its own.
#
# Runs as root or as a user with passwordless sudo (the GitHub runner user).
# The architecture comes from `dpkg --print-architecture` through PATH, which
# is how test-ensure-ubuntu-archive.sh checks the arm64 layout on an amd64
# host.
#
# Exit 0 = archive present, or added and seen by apt. Exit 1 = not Ubuntu, no
# codename, no archive keyring, or apt does not see the added source.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

DEST=/etc/apt/sources.list.d/fips-ubuntu-archive.sources
KEYRING=/usr/share/keyrings/ubuntu-archive-keyring.gpg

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

[ -r /etc/os-release ] || die "/etc/os-release not readable"
# shellcheck disable=SC1091  # the running system's own file
. /etc/os-release
[ "${ID:-}" = ubuntu ] || die "not Ubuntu (ID=${ID:-unset}); every caller is a GitHub Ubuntu runner"
codename="${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}"
[ -n "$codename" ] || die "no VERSION_CODENAME or UBUNTU_CODENAME in /etc/os-release"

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

sudo=()
[ "$(id -u)" -eq 0 ] || sudo=(sudo)
"${sudo[@]}" install -m 0644 -o root -g root "$tmp" "$DEST"

if ! grep -qx "deb $codename universe" <<<"$(targets)"; then
  die "wrote $DEST, but apt still lists no universe index for $codename"
fi
echo "::warning title=Ubuntu archive::runner image listed no Ubuntu archive for $codename; added $DEST"
