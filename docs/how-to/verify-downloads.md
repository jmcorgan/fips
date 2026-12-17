# Verify a FIPS download

From the v0.6 series on, every file attached to a FIPS GitHub release has a
detached OpenPGP signature beside it, named `<file>.asc`, made with the
FIPS release signing key. A good signature shows that the file was signed
by the project's key and is unchanged since. It does not show which
release the file belongs to: a signature covers the file's bytes, not its
name, so a file from an older release renamed to a newer version's name
still has a good signature. What ties a file to its release is the
release's checksums file, which is signed too and lists every file by its
versioned name. This guide checks a download against both.

Release signing key: `323C 23DB 0C9D 46DE 5DB8 3B89 5A91 C2E6 B7F7 914C` <!-- release-key-fingerprint -->

The key's user ID is `The FIPS Project <fips@fips.network>`. It is
published in the repository as `packaging/signing/fips-release-key.asc`,
and on the keys.openpgp.org and keyserver.ubuntu.com keyservers.

Signing starts with v0.6.0, its release candidates included. v0.5.x and
earlier releases, their release candidates included, are published
without signatures.

## What you need

- `gpg` (GnuPG 2.2 or later)
- `sha256sum` (coreutils), for the checksums files
- the file you downloaded, its `.asc`, and the release's
  `checksums-<platform>.txt` with its `.asc`; for the source tarball,
  `checksums-source.txt` with its `.asc`

## 1. Get the release key

Import the public key from the repository:

```sh
curl -fsSLO https://raw.githubusercontent.com/jmcorgan/fips/master/packaging/signing/fips-release-key.asc
gpg --import fips-release-key.asc
```

or from a keyserver, by its full fingerprint:

```sh
gpg --keyserver hkps://keys.openpgp.org --recv-keys 323C23DB0C9D46DE5DB83B895A91C2E6B7F7914C
```

`hkps://keyserver.ubuntu.com` serves the same key.

## 2. Check the fingerprint

Ask gpg for the key by its full fingerprint, as given above, rather than by
name:

```sh
gpg --fingerprint 323C23DB0C9D46DE5DB83B895A91C2E6B7F7914C
```

The fingerprint gpg prints must match the one above, the one in the
project's `README.md`, and the one in
`packaging/signing/fips-release-key.fingerprint`. Check at least two of
those places. A key with the right name and a different fingerprint is not
the project's key.

## 3. Verify the signature and the checksum

Put the name of the file you downloaded in place of
`fips_<version>_amd64.deb`, and its platform's checksums file in place of
`checksums-linux.txt`:

```sh
gpg --verify fips_<version>_amd64.deb.asc fips_<version>_amd64.deb
gpg --verify checksums-linux.txt.asc checksums-linux.txt
sha256sum --ignore-missing -c checksums-linux.txt
```

The checksums file lists every package of its platform, so
`--ignore-missing` skips the ones you did not download. Look for your own
file in its output: `sha256sum` must print `<your file>: OK`. That line,
from a checksums file with a good signature, is what shows the file belongs
to this release. If it prints `no file was verified` and exits with status
1, this release does not list a file of that name: do not use it.

## 4. Read the result

A good result looks like this:

```text
gpg: Good signature from "The FIPS Project <fips@fips.network>" [unknown]
Primary key fingerprint: 323C 23DB 0C9D 46DE 5DB8  3B89 5A91 C2E6 B7F7 914C
     Subkey fingerprint: 61AE 37B9 20A7 B68D B14F  5F55 1D76 044D 9E0A 6811
```

The subkey fingerprint is that of the signing subkey that made the
signature. The one shown is the first, which expires on 2028-12-16; a
release signed after it is renewed shows its successor's.

- **`Good signature`** with the primary key fingerprint you checked in step
  2 means the file is intact and was signed by the project's key. Together
  with `<your file>: OK` from step 3 it means the file is the one this
  release lists.
- **`WARNING: This key is not certified with a trusted signature!`** is
  normal. It means you have not signed the key yourself in your own web of
  trust. Checking the fingerprint in step 2 is what establishes trust here.
- **`Note: This key has expired!`** on an older release is expected. The
  signing subkey is replaced before it expires, and the old one is left to
  expire; a signature it made while it was valid stays good.
- **`BAD signature`** means the file does not match its signature. Do not
  use it. Download it again from the release page.
- **`WARNING: This key has been revoked by its owner!`** means stop. Do not
  use the file, and look for the project's notice on the releases page and
  in the repository.

## 5. Verify the source tarball against the tag

From v0.5.4 on, each release also carries `fips-<version>-source.tar.gz`,
a `git archive` of the tag, signed like everything else from the v0.6
series on. From v0.6.0 on, its SHA-256 is in `checksums-source.txt`,
which is signed too and is checked like a platform's checksums file:

```sh
gpg --verify checksums-source.txt.asc checksums-source.txt
sha256sum --ignore-missing -c checksums-source.txt
```

Its decompressed contents can also be compared with the tag in a clone.
Set `VERSION` to the release you downloaded, without the `v`:

```sh
VERSION=0.6.0
git clone https://github.com/jmcorgan/fips.git
cd fips
git archive --format=tar --prefix="fips-${VERSION}/" "v${VERSION}" | sha256sum
gunzip -c "../fips-${VERSION}-source.tar.gz" | sha256sum
```

The two hashes must be equal. The compressed bytes can differ between git
versions, which is why the comparison is made on the decompressed archive.

## 6. Arch Linux (AUR)

The `fips` AUR package builds from that source tarball, and its PKGBUILD
lists the tarball's signature and the key's fingerprint in `validpgpkeys`.
makepkg checks the signature before building and stops if it is missing or
bad. It checks against your own keyring, so it also stops, with an unknown
public key error, until you have imported the key. Import it as in step 1,
or from the copy the AUR package carries, in the package's directory:

```sh
gpg --import keys/pgp/*.asc
```

Some AUR helpers offer to import it for you. Either way, check its
fingerprint as in step 2.

For v0.5.4 and later v0.5.x releases, the `fips` AUR package builds from
the same source tarball but lists no signature and no `validpgpkeys`, so
makepkg checks only the tarball's `b2sums` entry. Earlier releases build
from GitHub's generated archive of the tag.

## What the signatures do not cover

- **crates.io.** The `fips-core` and `fips-mesh` crates are published
  through crates.io's own trusted publishing, not signed with this key.
- **`fips-git`.** The development AUR package builds from git `master` and
  has no release tarball to sign.
- **Blossom copies and NIP-94 events** of the OpenWrt packages. Check a
  file fetched through them against the signed `checksums-openwrt.txt` from
  the GitHub release.

## Earlier release keys

None. If the project ever replaces its release key, the old key's
fingerprint stays listed here, so releases signed with it can still be
checked.
