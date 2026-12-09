# .github/workflows

The repository's GitHub Actions workflows: the CI gate, the package builds
and the release publishers. GitHub runs every `*.yml` file here; this README
is not a workflow and is ignored. Helper scripts that only these workflows
call are in `../scripts/`.

## Files

- `ci.yml` (CI): the gate, on every branch push, every pull request and by
  hand (with an input to skip the integration jobs). Its header states the
  parity invariant described below and how the Rust dependency cache is
  keyed. The jobs:
  - `ci-parity`: the repository guards (runner parity, log-string,
    trailing-log and interop log-level checks, the mixed-version scenarios'
    release list and judge, action pins, shellcheck, the
    fixture tests of several checkers, and more), none of which need a build.
  - `fmt` and `clippy`.
  - `build`: release builds on Linux x86_64 and aarch64, macOS and Windows;
    the Linux x86_64 leg also builds the integration binaries and the shared
    test images the integration jobs load.
  - Unit tests on Linux in five jobs (`test`, `test-core`, `test-mutations`,
    `test-features`, `test-root`), and `test-release`, `test-macos`,
    `test-musl` and `test-windows`. The nextest jobs use the `ci` profile in
    `.config/nextest.toml` and report retried-but-passed tests through
    `testing/check-nextest-flaky.sh`.
  - `core-baremetal`, `android-check`, `ios-check` and `windows-lint`
    (PSScriptAnalyzer over the Windows package's scripts).
  - `openwrt-scripts` and `tarball-install`: packaging script tests that need
    no FIPS build (`testing/openwrt/`, `testing/tarball-install/`).
  - `integration`: one matrix leg per Docker suite (static topologies,
    gateway, firewall, chaos scenarios, NAT, and others), on the build job's
    artifacts.
  - `deb-package`, then `dns-resolver`, `deb-install` and `rpm-install`, which
    install or run that package.
- `package-linux.yml`, `package-macos.yml`, `package-windows.yml`,
  `package-freebsd.yml`, `package-openwrt.yml`: build and check each
  platform's packages (Linux `.deb`, `.rpm` and systemd tarball; macOS
  `.pkg`; Windows ZIP; FreeBSD and pfSense `.pkg`; OpenWrt `.ipk` and `.apk`)
  on pushes to `maint`, `master` and `next`, on `v*` tags, on pull requests
  and by hand. Each starts with a `determine-versioning` job and ends with a
  `release` job that runs on tags only: it waits for the tag's GitHub Release
  object to exist, then uploads the assets and their checksums. On tags the
  OpenWrt workflow also announces each package in a NIP-94 event, using
  `../scripts/install-nak.sh`: the `.ipk` job uploads its package to Blossom
  first (`../scripts/blossom-upload.sh`), and an `announce-apk` job after
  `release` points each `.apk` event at the GitHub release asset
  (`../scripts/github-asset.sh`), since Blossom refuses the `.apk`.
  A re-run or a manual run of a `release` job replaces assets whose
  signatures were made from the earlier bytes, so it ends by asking the
  Release Signing workflow to run again
  (`packaging/signing/request-signing.sh`, which does nothing for a tag that
  is not signed).
- `windows-installer-checks.yml` (Windows installer checks): installs and
  upgrades the Windows zip on fresh runners, in Windows PowerShell 5.1 and
  PowerShell 7. Started by hand only, with the new version (a release's tag, a
  Windows Package run's ID, or a build of the ref) and the release to upgrade
  from as inputs. It gates and publishes nothing.
  `testing/windows/README.md` gives the commands and when to run it.
- `rpm-images.yml` (RPM images): builds the RPM install suite's prebuilt
  runtime images and the packaging tools image from their recipes, runs the
  whole suite on the candidates, compares the RPM built in the tools
  candidate with the one master's release path builds on amd64 and arm64
  (a run by hand with `accept_tools_diff` accepts a difference), and only
  then pushes them to the GHCR package `fips-rpm-images` and
  reports the pin lines. On a push to `ci/rpm-images` and by hand; a monthly
  scheduled run builds and tests without pushing, to show drift. Only its
  push job may write packages, and it runs no build code. It never commits:
  the pins are applied with `testing/rpm-install/images/images.sh --apply`
  on a branch (`testing/rpm-install/images/README.md`).
- `release.yml` (Release Object): on a `v*` tag, or by hand for a named tag,
  creates the GitHub Release the packaging workflows wait for, unless it
  already exists. A stable tag's body is `docs/releases/release-notes-<tag>.md`
  (empty, with a warning, when that file is missing; never generated notes).
  A tag with a `-` in it is marked a pre-release with a fixed note. A second
  job attaches `fips-<version>-source.tar.gz`, a `git archive` of the tag, and
  `checksums-source.txt`, its SHA-256, through
  `packaging/signing/attach-source-tarball.sh`. The tarball is attached once
  and never replaced, so its signature stays valid; a tag cut before release
  signing gets neither.
- `release-signing.yml` (Release Signing): on every `v*` tag, and on a
  dispatch from a package workflow's re-run, signs each asset of the tag's
  Release with the release signing subkey as a detached `<asset>.asc`. Its
  `prepare` job waits for the tag's package workflows and `release.yml`,
  checks that every asset is a file the tag's CI built
  (`packaging/signing/check-provenance.sh`) and lists the unsigned ones; only
  then does `sign` run, in the protected `release-signing` environment, which
  holds the secret and needs the maintainer's approval; `verify` downloads the
  Release again and fails unless it is completely and validly signed. A push
  of the `release-signing-rehearsal` branch runs the same path with a
  throwaway key on a draft release. Signing starts with the v0.6 series:
  for a v0.5.x or earlier tag (`packaging/signing/tag-signed.sh`) `prepare`
  reports that the tag is not signed and `sign` and `verify` are skipped.
  `packaging/signing/README.md` describes the key and the policy.
- `crate.yml` (Crate): on pushes to `maint` and `master`, on `v*` tags and
  by hand, checks with `testing/check-crate.sh` that `fips-core` and
  `fips-mesh` would publish to crates.io together, and publishes both on a
  pushed release tag without a `-` (`cargo publish --workspace`, which
  uploads `fips-core` first). A crate whose version is already on crates.io
  is left out, so a re-run after a partial upload finishes the job. A run
  started by hand never publishes. `next` is not checked: it carries its own
  dev version and is never released from.
- `aur-publish.yml` (AUR Publish): builds and lints the `fips` AUR package
  with makepkg and namcap in an Arch container on every trigger, from the
  checked-out tree. On a release tag without a `-`, or by hand, a second job
  publishes it to the AUR after `packaging/aur/await-package-runs.sh` has seen
  every packaging workflow's run for that tag succeed and, for a tag of the
  v0.6 series or later, the source tarball carries a valid signature
  (`packaging/aur/source-signature.sh`), since the PKGBUILD lists that
  signature and makepkg checks it. For a v0.5.x tag it waits for
  `release.yml`, which attaches the tarball, instead, and
  `packaging/aur/patch-pkgbuild.sh` drops the signature from the PKGBUILD.
- `aur-publish-git.yml` (AUR Publish (fips-git)): lints `PKGBUILD-git` on pull
  requests that touch the `fips-git` package's files, and publishes `fips-git`
  on pushes to `master` that change them and by hand.

## How the release workflows fit together

A `v*` tag push starts `release.yml`, the five packaging workflows,
`crate.yml` and `aur-publish.yml` at once. `release.yml` is the only creator
of the Release object; each packaging workflow's `release` job polls for that
object for a few minutes before it uploads. `aur-publish.yml` publishes only
after every packaging workflow's tag run has succeeded and, from the v0.6
series on, the source tarball is signed, so the AUR never points at a tag
whose assets are missing.
`release-signing.yml` starts with the others and waits for the packaging
workflows and `release.yml` before it signs anything.

## Rules for changing it

- **Parity with local CI.** The integration suites here and the default
  suite set of `testing/ci-local.sh` must be the same, apart from the
  deliberate exceptions listed in `ci.yml`'s header, and every build, lint,
  guard and unit-test step must also be a stage of `ci-local.sh --tier 2`,
  apart from what only one runner can do. `testing/check-ci-parity.sh`
  enforces this, matching steps by name and command text through its `STEPS`
  table. A new step or suite is added to both runners and to that table in
  the same change.
- **Action pins.** Every third-party action is referenced by a 40-character
  commit SHA with its tag in a trailing comment (`owner/repo@<sha> # v6`).
  `testing/check-action-pins.sh` fails on any other form.
- **Package workflow names.** `await-package-runs.sh` discovers the workflows
  it waits for by the file pattern `package-*.yml` at the tag, and finding
  none fails. A new packaging workflow gets that prefix, and a workflow that
  is not a package build does not.
- **Containers and temporary directories.** `testing/check-ci-labels.py` and
  `testing/check-mount-tmpdir.py` read the workflow files as well as the
  scripts: the first fails on a container, network or volume created without
  the CI run label, the second on a bind-mount source taken from a bare
  `mktemp`, which the Docker daemon may not see.
- **The nextest pin.** The `nextest@<version>` that the install steps in
  `ci.yml` pin must equal `nextest-version` in `.config/nextest.toml`;
  `testing/check-node-test-groups.py` fails when they differ.
- **Caches.** Only a push to `master` saves a cache, in `ci.yml` and in the
  package workflows; every other ref restores master's entry. `ci.yml`'s
  header says why, and names the three jobs there that keep entries of their
  own. A new cache is saved under the same condition: the repository's limit
  is 10 GB for all of them together. The FreeBSD VM image is the exception,
  since the `freebsd-vm` action caches it by itself.
