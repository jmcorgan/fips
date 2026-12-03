# packaging/rpm

The Fedora and RHEL family `.rpm`, named `fips-mesh`. The package carries
the same binaries and files as the `.deb`: the spec installs the four
systemd units and the tmpfiles entry from `../debian/` unchanged, and the
configuration and DNS helpers from `../common/`. It writes
`deploy/fips-mesh-<version>-<release>.<arch>.rpm`.

The name is not `fips` because Fedora already has an unrelated package by
that name (a FITS image viewer) that owns `/usr/bin/fips` and has a higher
version, so `dnf upgrade` would replace the mesh daemon with it. The spec
declares `Conflicts: fips`.

## Files

- `build-rpm-container.sh`: the supported build, behind `make rpm`, and
  the one `.github/workflows/package-linux.yml` runs. It compiles nothing
  itself: it builds the binaries through `../debian/build-deb-container.sh`
  in the same pinned image, or with `--no-build` takes them from
  `target/release` or `--bin-dir` (the release workflow recovers them from
  the `.deb`), then runs `build-rpm.sh` with `--bin-dir` inside
  `FIPS_RPM_BUILD_IMAGE` from `../build-floor.env`, which supplies
  `rpmbuild` and `systemd-rpm-macros`. Afterwards it runs
  `testing/check-rpm-floor.sh` on the package. Docker is the only host
  requirement.
- `build-rpm.sh`: runs `rpmbuild -bb fips.spec` over binaries already
  built, passing the source tree and binary directory with `--define`.
  Also `make rpm-host`, which packages the host's own build and checks no
  floor; that output is for local iteration. A `-dev` crate version gives
  `Version` `<x.y.z>` and `Release` `0.dev.git<date>.<sha>[...]`, which
  sorts below a tagged release's `1`. No `%{dist}` tag is set. The last
  line of its output is the package path, which callers read.
- `fips.spec`: the spec. No `%prep` or `%build`; `%install` copies the
  binaries and files into place. `%post` creates the `fips` group, seeds
  `/etc/fips/fips.yaml` from `/usr/share/fips/fips.yaml.example` only if
  absent, enables `fips.service` and `fips-dns.service` on a first install
  only, and on an upgrade reloads a running `fips-firewall.service` in
  place. `%preun` stops and disables the units on the last erase.
  `%postun` queues a `try-restart` of the daemon, `fips-dns` and the
  gateway on upgrade, and on the last erase removes `/run/fips` and the
  resolver files `fips-dns-setup` may have written. Dependencies are
  derived by rpmbuild from the binaries.
- `Dockerfile.tools`: the recipe of the packaging tools image,
  `FIPS_RPM_BUILD_IMAGE` with `rpm-build`, `systemd-rpm-macros` and `cpio`
  installed and every repository disabled, for amd64 and arm64. Built and
  pushed by the refresh workflow and pinned as `FIPS_RPM_TOOLS_IMAGE` in
  `../build-floor.env`; `testing/rpm-install/images/images.sh` and its README
  say how it is refreshed.
- `dnf-bounded.sh`: runs one dnf command in an RPM-family container with a
  wall-clock bound per attempt, retries, an optional job-wide deadline, an
  optional shared cache, and a report of the time, transfer rates and
  mirrors of each attempt; a retry after a repository's metadata failed
  leaves out the mirror it came from, for every repository, and a seeded
  cache that dnf would not read is reported. `build-rpm-container.sh` uses it to
  install `rpm-build` and `systemd-rpm-macros`, and `testing/rpm-install/`
  and `testing/ci-local.sh` use it too.

## Rules for changing these files

- Unit changes belong in `../debian/`; this package picks them up.
- There is no purge. `%postun` on the last erase must not remove
  `/etc/fips` or the group: rpm runs it on every erase, including one a
  distribution upgrade makes, and the identity keys would go with it.
- `%postun` restarts with `systemctl --no-block try-restart`, spelled out,
  rather than `%systemd_postun_with_restart`, whose EL9 expansion only
  marks units for a trigger other distributions lack. It does not wait,
  because the scriptlet holds dnf's lock. `fips-firewall.service` is
  reloaded in `%post`, never restarted, because its `ExecStop` deletes the
  table.
- A package built above the glibc floor fails `testing/check-rpm-floor.sh`,
  which reads the `GLIBC_` requirements rpm derived for the package.
