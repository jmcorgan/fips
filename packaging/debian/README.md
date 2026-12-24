# packaging/debian

The Debian and Ubuntu `.deb`, built with cargo-deb. The package metadata
and the list of installed files are not here: they are in
`[package.metadata.deb]` in `crates/fips/Cargo.toml`, whose `assets` table
names files in this directory and in `../common/`, and whose
`maintainer-scripts` key points cargo-deb at this directory for the
scripts named `preinst`, `postinst`, `prerm` and `postrm`. cargo-deb takes
those four by name; it does not package other files from here.

The service units here are shared beyond the `.deb`: `../rpm/fips.spec`
installs all four unchanged along with `fips.tmpfiles`, and the AUR
PKGBUILDs install the four units from here (two of them through symlinks
in `../aur/`). The systemd tarball keeps its own copies in `../systemd/`,
which differ in binary path.

## Files

### Build

- `build-deb-container.sh`: the supported build, behind `make deb`, and
  the one the release workflow, CI and the integration suite run. It
  builds the image from `Dockerfile.build` on the floor image pinned in
  `../build-floor.env`, mounts the source read-only, runs
  `build-in-container.sh` inside, then runs `testing/check-glibc-floor.sh`
  and `testing/check-deb-depends.sh` on the result. The package belongs to
  the user who ran the script, not to root. The image tag carries
  the floor image, the toolchain from `rust-toolchain.toml` and a hash of
  `Dockerfile.build`, so changing any of them builds a new image.
  `--print-image-tag` prints that tag without docker.
- `Dockerfile.build`: the build image: toolchain, cargo-deb (pinned) and
  build dependencies, never the source.
- `build-in-container.sh`: run inside the container only. Takes a lock on
  the shared target volume, cleans the workspace crates so they are always
  compiled from the mounted tree, calls `build-deb.sh`, and runs
  `testing/check-deb-revision.sh` on the package.
- `build-deb.sh`: runs cargo-deb. Also `make deb-host`, which builds with
  the host's toolchain and C library and checks no floor; that output is
  for local iteration, not for distribution. Derives the dev version
  `<x.y.z>~dev+git<date>.<sha>[.dirty][+<features>]-1` when the crate
  version ends in `-dev`.

### Installed files

- `fips.service`, `fips-dns.service`, `fips-firewall.service`,
  `fips-gateway.service`: the systemd units, installed to
  `/lib/systemd/system/`. The binaries are in `/usr/bin`. `fips.service`
  is skipped (not failed) when `/etc/fips/fips.yaml` is missing.
  `fips-dns.service` requires the daemon and runs
  `/usr/lib/fips/fips-dns-setup` and `fips-dns-teardown`.
  `fips-firewall.service` loads `/etc/fips/fips.nft`, reloads it in place,
  and deletes the table on stop. `fips-gateway.service` requires the
  daemon.
- `fips.tmpfiles`: `/run/fips` as `0750 root:fips`, installed as
  `/usr/lib/tmpfiles.d/fips.conf`.
- `copyright`: a DEP-5 copyright file. No build references it (searched
  for `debian/copyright` across the tree); cargo-deb writes the package's
  copyright file from `copyright` and `license-file` in
  `crates/fips/Cargo.toml`.

### Maintainer scripts

- `preinst`: on an install from config-files state, records
  `fips-dns.service` as enabled when no record from `prerm` exists, so a
  package removed by an older version keeps the old behaviour.
- `postinst`: on configure, creates the `fips` group, seeds
  `/etc/fips/fips.yaml` from `/usr/share/fips/fips.yaml.example` only if
  absent, creates `/etc/fips/fips.d`, enables `fips.service`, and enables
  `fips-dns.service` on a first install or when it was enabled at the last
  remove. On an upgrade it reloads `fips-firewall.service` in place if it
  is running, then starts the daemon and the units that require it, each
  start bounded by a poll (60 s, 90 s for the gateway). A unit that does not
  come up has its status and its last log lines printed, and the configure
  step fails at the end if that unit is the daemon or `fips-dns`.
  `fips-firewall.service` and `fips-gateway.service` are never enabled.
- `prerm`: on remove, stops and disables every unit, recording whether
  `fips-dns.service` was enabled in `/var/lib/fips/fips-dns.at-remove`. On
  upgrade it only stops the daemon, `fips-dns` and the gateway.
- `postrm`: on remove and purge, deletes the resolver files
  `fips-dns-setup` may have written and restarts the resolver. On purge,
  also deletes `/etc/fips` (configuration and identity keys), the
  tmpfiles entry, `/run/fips`, the remove record and the `fips` group.

## Rules for changing these files

- A file added here is not packaged until `crates/fips/Cargo.toml` names it in
  `assets`, and the `.rpm` and AUR packages pick up unit changes without
  any change of their own.
- `fips.service` and `fips-gateway.service` must keep `RestartSteps=` and
  `RestartMaxDelaySec=` equal to their copies in `../systemd/`
  (`crates/repo-checks/src/tests/packaging.rs` reads every `.service` file in both
  directories). If `fips-firewall.service` stops running `/usr/sbin/nft`,
  revisit the `nftables` recommendation, which the same test ties to it.
- `postrm` must remove every file `../common/fips-dns-setup` writes; the
  same test checks this. It cannot call `fips-dns-teardown`, which dpkg has
  already removed by then.
- `crates/fips/Cargo.toml` sets no `systemd-units`, so cargo-deb generates no unit
  handling: the scripts enable, start and stop the units themselves. The
  `#DEBHELPER#` line in each script is not replaced by cargo-deb 3.6.3, the
  version `Dockerfile.build` pins (seen in a test package), and is a
  comment in the shipped scripts.
