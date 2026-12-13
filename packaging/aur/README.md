# AUR Publication Guide for FIPS

This directory contains Arch Linux packaging files for two AUR packages:

- **`fips`** -- release package, builds from the source tarball attached
  to each GitHub release, signed from the v0.6 series on
- **`fips-git`** -- development package, builds from latest git master

## Overview

### Files in This Directory

| File | Purpose |
|------|---------|
| `PKGBUILD` | Release package build script (builds from the release's source tarball, signed from the v0.6 series on) |
| `PKGBUILD-git` | Git development package build script (builds from latest master) |
| `fips.install` | Pacman post-install/post-upgrade messaging |
| `fips.sysusers` | sysusers.d fragment (creates `fips` system group) |
| `fips.tmpfiles` | tmpfiles.d fragment (creates `/run/fips/`) |
| `fips.service` | Symlink to `../debian/fips.service` |
| `fips-dns.service` | Symlink to `../debian/fips-dns.service` |
| `build-aur.sh` | Local `fips-git` build plus the namcap gate (run by `make aur`) |
| `patch-pkgbuild.sh` | Rewrites `pkgver`, `pkgrel`, `conflicts`, `options`, `b2sums` and `validpgpkeys` in the PKGBUILD at publish time, and, given a local tarball (`LOCAL_TARBALL`), the first `source=` entry; drops the signature for a v0.5.x or earlier tag |
| `patch-pkgbuild-git.sh` | Rewrites the asset `b2sums` in `PKGBUILD-git` at publish time |
| `await-package-runs.sh` | Holds the AUR publish until every `package-*.yml` run for the release tag has succeeded. The Release Signing workflow runs it too, with `AWAIT_ALSO=release.yml` and `AWAIT_DISPATCH=1` (also wait for any unfinished manual run on the tag), before it signs; `packaging/signing/check-provenance.sh` uses its `DISCOVER_ONLY` mode |
| `test-await-package-runs.sh` | Fixture tests for `await-package-runs.sh`, run by the `aur-build` job |
| `source-signature.sh` | The AUR jobs' handling of the source tarball's signature for the tree being built, whichever tag it is: whether its PKGBUILD checks one (`check`), the local tarball for a build with no release, signed with a throwaway key when the PKGBUILD checks one (`local`), and the release key the AUR package carries as `keys/pgp/<fingerprint>.asc` (`stage-key`). Run from the workflow's own revision |
| `test-source-signature.sh` | Fixture tests for `source-signature.sh`, against this PKGBUILD and a pre-signing tag's, and for `patch-pkgbuild.sh` dropping the signature for v0.5.x versions, run by the `aur-build` job |
| `namcap-gate.sh` | Fails the `aur-build` job on namcap error-level findings; warnings are advisory |
| `test-namcap-gate.sh` | Fixture tests for `namcap-gate.sh` with canned namcap output, plus `--live` against real namcap; both run by the `aur-build` job |

### The source and its signature

The release `PKGBUILD` builds from `fips-<version>-source.tar.gz`, a git
archive of the tag that `release.yml` attaches to the GitHub release, and
lists its detached signature `fips-<version>-source.tar.gz.asc` as a fourth
source. makepkg pairs the two by name and checks the signature against the
key in `validpgpkeys`, the FIPS release key's primary fingerprint, which
`patch-pkgbuild.sh` fills in from
`packaging/signing/fips-release-key.fingerprint`. The signature's `b2sums`
entry is `SKIP`, and it is appended last so the sysusers and tmpfiles sums
stay in entries 2 and 3, where `patch-pkgbuild.sh` writes them.

The publish job waits for both: first for every package workflow run on the
tag, then, with `packaging/signing/await-signature.sh`, for a valid
signature of the source tarball, which the Release Signing workflow makes
once the maintainer approves it. If the approval comes after that wait gives
up, re-run AUR Publish once Release Signing has finished. makepkg checks
the signature against the user's own keyring, so the publish job also puts
the release key into the AUR package as `keys/pgp/<fingerprint>.asc`, the
AUR's place for the keys `validpgpkeys` names. The `aur-build` job signs
its local tarball with a throwaway key whenever it runs. When the version
it builds is signed (the v0.6 series or later), makepkg checks that
signature, on trunk pushes, tags, pull requests and manual runs alike; for
a v0.5.x version, such as a `maint` push or a v0.5.x tag, the signature is
dropped from the PKGBUILD as described below and makepkg checks only the
tarball's `b2sums` entry. Topic-branch pushes do not run AUR Publish at
all. See [../signing/README.md](../signing/README.md) for the key.

v0.5.x and earlier tags, their release candidates included, are not
signed; signing starts with the v0.6 series
(`packaging/signing/tag-signed.sh`).
For such a tag `patch-pkgbuild.sh` removes the signature's source and
`b2sums` entries and the `validpgpkeys` line, so makepkg builds the
release's source tarball checking only its `b2sums` entry. The publish job
then waits for `release.yml`, which attaches the tarball, alongside the
package workflows, instead of for a signature, and ships no key. The
`aur-build` job still signs its local tarball for such a version, but the
patched PKGBUILD does not check that signature.

A dispatch may republish a tag cut before release signing (pkgrel 2 or
more). That tag's PKGBUILD builds from GitHub's archive and checks no
signature, so `source-signature.sh`, which both jobs run from the
workflow's own revision, asks the tag's PKGBUILD first: such a tag gets an
unsigned local tarball under the older name its `patch-pkgbuild.sh`
expects, no wait for a signature, and no key in the AUR package.

Both PKGBUILDs reference files from `packaging/debian/` (service files) and
`packaging/common/` (config files) at build time. These are pulled from the
source tree during `package()`, not from this directory.

### What Gets Installed

Both PKGBUILDs install the same payload, kept at parity with the Debian
package:

- Binaries: `fips`, `fipsctl`, `fipstop`, `fips-gateway`
- Systemd units: `fips.service`, `fips-dns.service`, `fips-gateway.service`,
  `fips-firewall.service`
- DNS helpers: `/usr/lib/fips/fips-dns-setup`,
  `/usr/lib/fips/fips-dns-teardown`
- Config: `/etc/fips/fips.yaml`, `/etc/fips/hosts`, `/etc/fips/fips.nft`
- sysusers/tmpfiles fragments for the `fips` group and `/run/fips/`

The `fips.nft` baseline is shipped as a conffile (listed in `backup=()`) so
operator edits to the nftables ruleset survive package upgrades.
`fips-firewall.service` is shipped disabled by default, matching the Debian
package: operators opt in by enabling it explicitly.

Both PKGBUILDs opt out of makepkg's automatic `*-debug` split packages. The
package metadata still conflicts with stale peer debug package names
(`fips-debug` / `fips-git-debug`) so switching between release and development
variants removes old debug-file owners cleanly.

## Local Build and Validation

Build and validate the `-git` package locally using the Makefile target:

```sh
make -C packaging aur
```

This runs `makepkg -sf` followed by the namcap gate (`namcap-gate.sh`) on
`PKGBUILD-git` and the resulting package, and fails on an error-level finding.
The gate lints every `fips-git-*.pkg.tar.zst` in the directory, so remove
packages left by earlier builds first.

For manual testing of individual steps:

```sh
# Build the -git package (clones the source from GitHub)
cd packaging/aur
makepkg -sf -p PKGBUILD-git

# Lint the built package
namcap fips-git-*.pkg.tar.zst

# Lint the PKGBUILD itself
namcap PKGBUILD-git
```

The `-git` variant's `source=` is `git+https://github.com/jmcorgan/fips.git`,
so makepkg clones the repository from GitHub and builds its default branch, not
your working tree: local commits and uncommitted changes are not what
`make aur` builds. The release PKGBUILD requires a tagged release's source
tarball (and from the v0.6 series on its signature) on GitHub to build and
cannot be tested without one.

## Prerequisites for AUR Publication

### 1. AUR Account

Register at <https://aur.archlinux.org/register/> using the maintainer email
(`jcorgan@corganlabs.com`).

### 2. SSH Key

Generate a dedicated ed25519 key for AUR access:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/aur -C "jcorgan@corganlabs.com" -N ""
```

### 3. SSH Config

Add the following to `~/.ssh/config`:

```text
Host aur.archlinux.org
    IdentityFile ~/.ssh/aur
    User aur
```

### 4. Register the Key with AUR

1. Copy the public key contents:

   ```sh
   cat ~/.ssh/aur.pub
   ```

2. Go to <https://aur.archlinux.org> -> My Account -> SSH Public Key
3. Paste the public key and save

### 5. Test the Connection

```sh
ssh -T aur@aur.archlinux.org
```

This should print a welcome message or your username. If it hangs or
returns "Permission denied", verify that the key was added correctly.

## Initial Push -- fips-git Package

Follow these steps exactly. Each command is concrete and copy-pasteable.

### Step 1: Clone the AUR Repo

Cloning an AUR repo that does not yet exist creates the package entry:

```sh
git clone ssh://aur@aur.archlinux.org/fips-git.git /tmp/aur-fips-git
```

If the package does not exist yet, this creates an empty repository.

### Step 2: Copy Required Files

From the root of the fips source repository:

```sh
cp packaging/aur/PKGBUILD-git /tmp/aur-fips-git/PKGBUILD
cp packaging/aur/fips.install /tmp/aur-fips-git/
cp packaging/aur/fips.sysusers /tmp/aur-fips-git/
cp packaging/aur/fips.tmpfiles /tmp/aur-fips-git/
```

Only `PKGBUILD`, `.SRCINFO`, and files referenced in `source=()` or `install=`
go into the AUR repo. Service files and config files are NOT copied -- they
come from the source tree at build time via the `source=()` git clone.

### Step 3: Generate .SRCINFO

This step is **critical** -- AUR requires `.SRCINFO` alongside every PKGBUILD:

```sh
cd /tmp/aur-fips-git
makepkg --printsrcinfo > .SRCINFO
```

### Step 4: Commit and Push

```sh
cd /tmp/aur-fips-git
git add PKGBUILD .SRCINFO fips.install fips.sysusers fips.tmpfiles
git commit -m "Initial import of fips-git"
git push
```

### Step 5: Verify

Visit <https://aur.archlinux.org/packages/fips-git> -- the package should
appear within a few seconds of the push.

## Initial Push -- fips Release Package

Same pattern as the `-git` package, but using the release PKGBUILD.

### Step 1: Clone the Release AUR Repo

```sh
git clone ssh://aur@aur.archlinux.org/fips.git /tmp/aur-fips
```

### Step 2: Copy Files

From the root of the fips source repository:

```sh
cp packaging/aur/PKGBUILD /tmp/aur-fips/PKGBUILD
cp packaging/aur/fips.install /tmp/aur-fips/
cp packaging/aur/fips.sysusers /tmp/aur-fips/
cp packaging/aur/fips.tmpfiles /tmp/aur-fips/
```

### Step 3: Verify the Release PKGBUILD

Before pushing, ensure the PKGBUILD is correct for the current release:

1. Verify `pkgver` matches the latest tagged release. The checked-in value is a
   placeholder; `patch-pkgbuild.sh` rewrites it at publish time
2. If the tarball b2sum is a placeholder, download the tarball and compute:

   ```sh
   url=https://github.com/jmcorgan/fips/releases/download/v<VERSION>
   curl -sL "$url/fips-<VERSION>-source.tar.gz" | b2sum | cut -d' ' -f1
   ```

3. Update the first entry in `b2sums=()` in the PKGBUILD with the real hash
4. Set `validpgpkeys=()` to the fingerprint in
   `packaging/signing/fips-release-key.fingerprint`
5. Copy `packaging/signing/fips-release-key.asc` into the AUR repository as
   `keys/pgp/<fingerprint>.asc`, so users can import the key makepkg checks
   against

For a v0.5.x or earlier release, skip steps 4 and 5 and instead remove the
`.asc` entry from `source=()`, its `SKIP` entry from `b2sums=()`, and the
`validpgpkeys` line.

### Step 4: Generate .SRCINFO

```sh
cd /tmp/aur-fips
makepkg --printsrcinfo > .SRCINFO
```

### Step 5: Commit and Push

```sh
cd /tmp/aur-fips
git add PKGBUILD .SRCINFO fips.install fips.sysusers fips.tmpfiles keys
git commit -m "Initial import of fips <VERSION>"
git push
```

### Step 6: Verify

Visit <https://aur.archlinux.org/packages/fips> -- the package should appear.

## Verification

After both packages are pushed, verify everything works end-to-end.

### Search AUR

```sh
yay -Ss fips
```

Or visit <https://aur.archlinux.org/?K=fips> in a browser.

### Install the Git Variant

```sh
yay -S fips-git
```

### Verify the Installation

```sh
fips --version
fipsctl --version
fipstop --version
systemctl cat fips.service
cat /usr/lib/sysusers.d/fips.conf
cat /usr/lib/tmpfiles.d/fips.conf
```

### Test the Release Variant

On a separate machine or after removing `fips-git`:

```sh
yay -R fips-git
yay -S fips
```

Then run the same verification commands above.

## GitHub Secrets for CI

AUR publication is automated: `.github/workflows/aur-publish.yml` pushes the
release package, and `aur-publish-git.yml` lints and pushes `fips-git`. The
manual steps above are the fallback for when the workflow cannot be used. The
automation needs a separate SSH key.

### Step 1: Generate a CI-Specific Key

Generate a **separate** passphrase-less ed25519 key for CI. Do NOT reuse the
personal key from the prerequisites section:

```sh
ssh-keygen -t ed25519 -f /tmp/github-aur -C "github-actions-aur" -N ""
```

### Step 2: Add the Public Key to AUR

AUR supports multiple SSH keys per account. Add the contents of
`/tmp/github-aur.pub` to the AUR account alongside the personal key:

1. Go to <https://aur.archlinux.org> -> My Account -> SSH Public Key
2. Paste the new public key (you can have multiple keys, one per line)

### Step 3: Add the Private Key to GitHub

1. Go to <https://github.com/jmcorgan/fips/settings/secrets/actions>
2. Create a new repository secret named `AUR_SSH_PRIVATE_KEY`
3. Paste the contents of `/tmp/github-aur` (the private key file)

### Step 4: Clean Up Local Key Files

```sh
rm /tmp/github-aur /tmp/github-aur.pub
```

## Updating Packages

### fips-git (Development)

AUR convention is to only push when the PKGBUILD itself changes (new
dependencies, build flags, source URL changes, etc.). Users get new builds
automatically via:

```sh
yay -Syu --devel
```

Do **NOT** push pkgver-only bumps to the AUR -- the `pkgver()` function
handles versioning at build time.

### fips (Release)

Push an update when a new version is tagged. The steps are:

1. Update `pkgver` in the PKGBUILD to the new version
2. Reset `pkgrel` to `1`
3. From the v0.6 series on, check that `fips-<NEW_VERSION>-source.tar.gz.asc`
   is on the release (for v0.5.x, remove the signature entries as in Step 3
   above). Then recompute the tarball b2sum:

   ```sh
   url=https://github.com/jmcorgan/fips/releases/download/v<NEW_VERSION>
   curl -sL "$url/fips-<NEW_VERSION>-source.tar.gz" | b2sum | cut -d' ' -f1
   ```

4. Update the first entry of `b2sums=()` with the new hash
5. Regenerate `.SRCINFO`:

   ```sh
   makepkg --printsrcinfo > .SRCINFO
   ```

6. If the release key changed, replace `keys/pgp/` with the current
   `packaging/signing/fips-release-key.asc` named by its fingerprint
7. Commit and push `PKGBUILD`, `.SRCINFO` and any change under `keys/`

The AUR Publish workflow performs these steps automatically on a new GitHub
release; run them by hand only as a fallback.

For a packaging-only republish of an existing release tag, run the AUR Publish
workflow manually with the existing tag and incremented `pkgrel` (for example,
`tag=v0.3.0`, `pkgrel=2`). This keeps the upstream source tarball unchanged
while forcing AUR helpers to rebuild with the corrected package metadata.
