# testing/rpm-install/images

The RPM install suite's prebuilt images: the recipes of its three runtime
images, and `images.sh`, which knows all four of the suite's images (these
three and the packaging tools image, whose recipe is
`packaging/rpm/Dockerfile.tools`). The images are built from these recipes
once, on GitHub, tested there, pushed to the public GHCR package
`ghcr.io/jmcorgan/fips-rpm-images`, and then run by digest. No CI run of the
suite reaches a distribution mirror: every package a scenario or the packaging
step needs is already in the image, and every repository in the image is
disabled.

## Files

- `Dockerfile.el9`: AlmaLinux 9 (`ALMALINUX9`) with `systemd`, `iproute`,
  `dbus-daemon`, `bind-utils`, `procps-ng` and `systemd-resolved`, with
  resolved enabled. The almalinux9 and upgrade scenarios.
- `Dockerfile.el9-bare`: the same without `systemd-resolved`, so no resolver
  backend applies. The no-resolver scenario.
- `Dockerfile.fedora44`: Fedora 44 (`FEDORA44`) with the same packages as
  `el9`. The fedora scenario.
- `images.sh`: builds a candidate (`--build`), resolves which image a run
  uses (`--resolve`, `--fetch`), checks pins against recipes (`--check`,
  run by `testing/check-base-pins.sh`), compares two packages
  (`--compare`), and applies a refresh's pins (`--apply`). Its header lists
  every mode.

Each recipe takes `ARG BASE` and `ARG RECIPE_ID` from `images.sh`, installs
its `PACKAGES` with `install_weak_deps=False` under a plain `timeout`, writes
`rpm -qa | sort` to `/usr/share/fips-ci/packages.txt`, and, as its last
`RUN`, disables every repository and runs `dnf clean all`. Each carries the
labels `org.opencontainers.image.source=https://github.com/jmcorgan/fips` and
`org.corganlabs.fips.rpm-image=<id>-<recipe hash>`.

## Pins

The three runtime pins are `RPM_EL9_IMAGE`, `RPM_EL9_BARE_IMAGE` and
`RPM_FEDORA44_IMAGE` in `testing/base-images.env`; the tools pin is
`FIPS_RPM_TOOLS_IMAGE` in `packaging/build-floor.env`. A pin is
`ghcr.io/jmcorgan/fips-rpm-images:<id>-<hash>-<YYYYMMDD>-<run>@sha256:<digest>`:

- `<hash>` is the recipe hash, the first 12 hex digits of the SHA-256 of the
  recipe's bytes followed by its BASE pin's value. `images.sh --check` reds
  a pin whose hash is not its recipe's, so editing a recipe, or moving
  `ALMALINUX9`, `FEDORA44` or `FIPS_RPM_BUILD_IMAGE`, reds
  `check-base-pins.sh` until the images are refreshed.
- `<YYYYMMDD>-<run>` is the refresh run's date and number. A tag is never
  reused, so `check-base-pins.sh --current` reports an old pin as current,
  and the pin itself says how old the image is.
- The tag text is not what Docker runs; the digest is. So after every pull,
  `images.sh --fetch` compares the image's `rpm-image` label with the recipe
  hash, and a digest from another recipe is a red setup failure.

## Refreshing

1. Push the tree to `ci/rpm-images` on GitHub, or run
   `.github/workflows/rpm-images.yml` by hand. It builds each candidate,
   runs the whole suite on the runtime candidates, builds the RPM on amd64
   and arm64 with the candidate and with master's release path (master's
   tools pin, which matches master's recipe even when this tree changes it)
   and compares them, and only then pushes. A difference between the two
   RPMs fails the run, and nothing is pushed; the summary shows it.
   Accepting it means reading that difference and then running the workflow
   by hand on the same branch with `accept_tools_diff` set, which reports
   the difference as a warning instead of failing, so the push goes ahead.
   A failure to build or compare is never accepted.
2. Take the pin lines from the run's summary or its `rpm-image-pins`
   artifact, apply them with `images.sh --apply <file>`, and land them on a
   branch through normal CI. The workflow never commits.
3. The first push of the package creates it private. Its owner sets it public
   in the package settings once, before any CI run pulls it. GitHub documents
   that a public package cannot be made private again.

Refresh when a recipe or a base pin moves, when `fips.spec` gains a
`Requires:` (the suite's installs fail with "nothing provides" until a recipe
installs it), and at least before each release. The monthly scheduled run of
the workflow builds candidates from the current packages and runs the suite on
them without pushing, to show drift.

**Never delete a version of the package that any commit pins**, and attach no
cleanup policy to it: a tree whose pin is gone can no longer run its suite or
build its RPM. Candidates are pushed only after they pass, so nothing broken
reaches the package.

## Candidates

A candidate is a local image (`images.sh --build`), which has no repository
digest, so no pin can name it. `FIPS_RPM_IMAGE_<ID>` (`EL9`, `EL9_BARE`,
`FEDORA44`, `TOOLS`) names one instead. It is honoured only with
`FIPS_RPM_CANDIDATE=1`, and then prints `CANDIDATE RUN: not a CI verdict`.
It is refused, and the run's setup goes red, without `FIPS_RPM_CANDIDATE=1`,
whenever `FIPS_CI_RUN_ID` is set (local CI and the self-hosted CI runner), and on
GitHub in any workflow but the refresh workflow. `images.sh --check` tests
those rules as planted cases each time it runs. For a hand run:

```sh
ref=$(testing/rpm-install/images/images.sh --build el9)
FIPS_RPM_CANDIDATE=1 FIPS_RPM_IMAGE_EL9="$ref" testing/rpm-install/test.sh --deb <deb> almalinux9
```

## Rules for changing it

- Keep image names out of the refresh workflow: every image it builds,
  tests or pushes comes from `images.sh`, which reads the pins
  `check-base-pins.sh` scans.
- A recipe's last `RUN` disables every repository. The suite checks that
  `dnf repolist --enabled` is empty in each scenario container.
- A new package a scenario needs goes in a recipe's `PACKAGES`, never in a
  test-time dnf call, which has no repository to fetch it from.
