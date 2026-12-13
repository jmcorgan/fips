#!/usr/bin/env bash
# Patch packaging/aur/PKGBUILD in place with the release pkgver, pkgrel,
# conflicts, options, b2sums and validpgpkeys.
#
# Shared by the AUR publish workflow's real-publish job and its dry-run job
# so the patching logic lives in exactly one place.
#
# Required environment variables:
#   TAG     - release tag (e.g. v0.4.0 or v0.4.0-rc1)
#   VERSION - tag without the leading 'v' (e.g. 0.4.0)
#   PKGREL  - AUR pkgrel (positive integer)
#
# The PKGBUILD builds from the release asset fips-$VERSION-source.tar.gz and
# has makepkg check its detached signature, fips-$VERSION-source.tar.gz.asc,
# against the key named in validpgpkeys. A tag that is not signed
# (packaging/signing/tag-signed.sh: v0.5.x and earlier) has no signature
# to check, so for one this script removes the signature's source and b2sums
# entries and the validpgpkeys line, and needs no key, fingerprint or
# LOCAL_SIGNATURE.
#
# Source of the tarball b2sum and the signing key:
#   Default: fetch the release asset fips-$VERSION-source.tar.gz for $TAG and
#            hash it; validpgpkeys is the fingerprint in
#            packaging/signing/fips-release-key.fingerprint, and the script
#            fails if that file is absent.
#   Dry-run: set LOCAL_TARBALL to a local tarball named
#            fips-$VERSION-source.tar.gz; its b2sum is used instead, and the
#            PKGBUILD's tarball and signature entries are rewritten to that
#            file and to LOCAL_SIGNATURE (default "$LOCAL_TARBALL.asc"), which
#            must sit beside it. LOCAL_SIGNING_FPR, when set, names the key
#            for validpgpkeys instead of the fingerprint file. This lets a
#            dry-run build a branch, a pull request or an rc tag that has no
#            published release, with a throwaway key.
#
# Uses $GITHUB_REPOSITORY for the source URL (owner/repo).

set -euo pipefail

: "${TAG:?TAG must be set}"
: "${VERSION:?VERSION must be set}"
: "${PKGREL:?PKGREL must be set}"

PKGBUILD="packaging/aur/PKGBUILD"
FPR_FILE="packaging/signing/fips-release-key.fingerprint"
SOURCE_NAME="fips-${VERSION}-source.tar.gz"

SYSUSERS_SUM=$(b2sum packaging/aur/fips.sysusers | awk '{print $1}')
TMPFILES_SUM=$(b2sum packaging/aur/fips.tmpfiles | awk '{print $1}')

rc=0
bash packaging/signing/tag-signed.sh "$TAG" || rc=$?
case "$rc" in
  0) SIGNED=1 ;;
  1) SIGNED=0 ;;
  *) exit 1 ;;
esac

if [ "$SIGNED" -eq 0 ]; then
  SIGNING_FPR=""
elif [ -n "${LOCAL_TARBALL:-}" ] && [ -n "${LOCAL_SIGNING_FPR:-}" ]; then
  SIGNING_FPR="$LOCAL_SIGNING_FPR"
elif [ -f "$FPR_FILE" ]; then
  SIGNING_FPR=$(head -n 1 "$FPR_FILE")
else
  echo "$FPR_FILE does not exist: no release signing key is published, so makepkg could not check the source"
  exit 1
fi
if [ "$SIGNED" -eq 1 ] && ! printf '%s\n' "$SIGNING_FPR" | grep -qxE '[0-9A-F]{40}'; then
  echo "The signing key fingerprint '$SIGNING_FPR' is not 40 upper-case hex digits"; exit 1
fi

if [ -n "${LOCAL_TARBALL:-}" ]; then
  # Dry-run path: hash the locally-created tarball of the checkout.
  echo "Using local tarball $LOCAL_TARBALL for b2sum (dry-run)"
  if [ "$(basename "$LOCAL_TARBALL")" != "$SOURCE_NAME" ]; then
    echo "LOCAL_TARBALL must be named $SOURCE_NAME, the PKGBUILD's name for it"; exit 1
  fi
  LOCAL_SIGNATURE="${LOCAL_SIGNATURE:-$LOCAL_TARBALL.asc}"
  if [ "$SIGNED" -eq 1 ] && [ ! -f "$LOCAL_SIGNATURE" ]; then
    echo "LOCAL_SIGNATURE $LOCAL_SIGNATURE does not exist"; exit 1
  fi
  SOURCE_SUM=$(b2sum "$LOCAL_TARBALL" | awk '{print $1}')
else
  URL="https://github.com/${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set}/releases/download/${TAG}/${SOURCE_NAME}"
  echo "Fetching $URL"
  SOURCE_SUM=$(curl -fsSL --retry 3 "$URL" | b2sum | awk '{print $1}')
fi

for v in SOURCE_SUM SYSUSERS_SUM TMPFILES_SUM; do
  eval val=\$$v
  if [ -z "$val" ]; then echo "$v is empty"; exit 1; fi
done

sed -i "s/^pkgver=.*/pkgver=${VERSION}/" "$PKGBUILD"
sed -i "s/^pkgrel=.*/pkgrel=${PKGREL}/" "$PKGBUILD"
sed -i "s/^conflicts=.*/conflicts=('fips-git' 'fips-git-debug')/" "$PKGBUILD"
sed -i "s/^options=.*/options=('!lto' '!debug')/" "$PKGBUILD"

if [ "$SIGNED" -eq 1 ]; then
  sed -i "s/^validpgpkeys=.*/validpgpkeys=('${SIGNING_FPR}')/" "$PKGBUILD"
else
  # Drop the signature: its source entry, its b2sums entry (the fourth) and
  # validpgpkeys. A dropped entry that closed its array passes the ')' to the
  # entry before it.
  awk '
    function flush() { if (held) print prev; held = 0 }
    /^source=\(/ { blk = "source" }
    /^b2sums=\(/ { blk = "b2sums"; n = 0 }
    /^validpgpkeys=/ { next }
    {
      drop = 0
      if (blk == "source" && index($0, "\"fips-$pkgver-source.tar.gz.asc::")) drop = 1
      if (blk == "b2sums" && ++n == 4) drop = 1
      closes = ($0 ~ /\)[[:space:]]*$/)
      if (drop) {
        if (closes) { prev = prev ")"; blk = "" }
        next
      }
      if (closes) blk = ""
      flush(); prev = $0; held = 1
    }
    END { flush() }
  ' "$PKGBUILD" > "$PKGBUILD.new"
  mv "$PKGBUILD.new" "$PKGBUILD"
  if grep -qE 'source\.tar\.gz\.asc|^validpgpkeys=' "$PKGBUILD"; then
    echo "Could not remove the signature from the PKGBUILD"; exit 1
  fi
fi

if [ -n "${LOCAL_TARBALL:-}" ]; then
  # Repoint the tarball and signature entries at the local files so makepkg
  # builds the checked-out tree instead of fetching a (possibly unpublished)
  # release asset. makepkg looks a local source up in $startdir by the name
  # before '::', which is why the local files must carry those names.
  LOCAL_BASE=$(basename "$LOCAL_TARBALL")
  LOCAL_SIG_BASE=$(basename "$LOCAL_SIGNATURE")
  sed -i "s|^source=(\"fips-\$pkgver-source.tar.gz::[^\"]*\"|source=(\"fips-\$pkgver-source.tar.gz::${LOCAL_BASE}\"|" "$PKGBUILD"
  if ! grep -qF "::${LOCAL_BASE}\"" "$PKGBUILD"; then
    echo "Could not repoint the PKGBUILD's source entries at the local files"; exit 1
  fi
  if [ "$SIGNED" -eq 1 ]; then
    sed -i "s|^\([[:space:]]*\)\"fips-\$pkgver-source.tar.gz.asc::[^\"]*\"|\1\"fips-\$pkgver-source.tar.gz.asc::${LOCAL_SIG_BASE}\"|" "$PKGBUILD"
    if ! grep -qF "::${LOCAL_SIG_BASE}\"" "$PKGBUILD"; then
      echo "Could not repoint the PKGBUILD's source entries at the local files"; exit 1
    fi
  fi
fi

sed -i "s|^b2sums=('SKIP'.*|b2sums=('${SOURCE_SUM}'|" "$PKGBUILD"
awk -v s1="$SYSUSERS_SUM" -v s2="$TMPFILES_SUM" '
  /^b2sums=\(/ { in_block=1; count=0 }
  in_block {
    count++
    if (count == 2) sub(/[a-f0-9]{128}/, s1)
    if (count == 3) sub(/[a-f0-9]{128}/, s2)
    if ($0 ~ /\)/) in_block=0
  }
  { print }
' "$PKGBUILD" > "$PKGBUILD.new"
mv "$PKGBUILD.new" "$PKGBUILD"

echo "Patched PKGBUILD:"
grep -E "^(pkgver|pkgrel|conflicts|options|validpgpkeys)=" "$PKGBUILD"
awk '/^source=\(/,/\)$/' "$PKGBUILD"
awk '/^b2sums=\(/,/\)$/' "$PKGBUILD"
