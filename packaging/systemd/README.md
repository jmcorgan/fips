# packaging/systemd

The generic Linux install tarball, for any systemd distribution without a
native package. `build-tarball.sh` (`make tarball`, and the tarball step
of `.github/workflows/package-linux.yml`) builds
`deploy/fips-<version>-linux-<arch>.tar.gz`: one flat directory holding
the four binaries, stripped, the files from this directory listed below,
and `fips.yaml`, `hosts`, `fips.nft`, `fips-dns-setup` and
`fips-dns-teardown` from `../common/`. On the target host the operator
unpacks it and runs `install.sh`.

## Files

- `build-tarball.sh`: builds (unless `--no-build`) and stages the tarball.
  It copies each file by name, so a file added here is not shipped until
  it is added to the copy list. The archive is reproducible: timestamps
  from `SOURCE_DATE_EPOCH` (the last commit's time when unset), sorted
  names, and, under GNU tar, numeric root ownership and modes that do not
  depend on the builder's umask. `testing/repro-tarball-gate.sh` builds it
  under two umasks and compares the bytes.
- `install.sh`: run as root from the unpacked directory. Creates the
  `fips` group; installs the binaries to `/usr/local/bin`; installs
  `fips.yaml` (0600), `hosts` and `fips.nft` to `/etc/fips/`, keeping any
  existing `fips.yaml` or `fips.nft` and putting the new copy beside it as
  `fips.yaml.template` or `fips.nft.template`; creates `/etc/fips/fips.d/`;
  installs the units to `/etc/systemd/system/` and the DNS helpers to
  `/usr/lib/fips/`; writes `/etc/tmpfiles.d/fips.conf` for `/run/fips`;
  enables `fips.service` and `fips-dns.service`; and restarts the units
  that were running before. `fips-gateway.service` and
  `fips-firewall.service` are installed but not enabled. Run from a source
  checkout, it finds the DNS helpers under `../common/`.
- `uninstall.sh`: stops and disables the four units, removes them, the DNS
  helpers, the resolver files `fips-dns-setup` may have written (restarting
  the resolver), the tmpfiles entry and the binaries. `--purge` also
  removes `/etc/fips/` and the `fips` group. Shipped in the tarball.
- `fips.service`, `fips-dns.service`, `fips-firewall.service`,
  `fips-gateway.service`: the units the tarball installs. They are copies
  of the units in `../debian/`, except that the binaries are in
  `/usr/local/bin`, `fips.service` has no `ConditionPathExists=` on the
  config, and `fips-firewall.service` does not point its documentation at
  `/usr/share/doc/fips/`, which the tarball does not install.
- `README.install.md`: the operator's install and configuration guide,
  shipped in the tarball under the same name. It is the document a user
  reads after unpacking; this README is not shipped.

## Rules for changing these files

- A change to a unit here usually needs the same change in `../debian/`.
  `crates/repo-checks/src/tests/packaging.rs` reads every `.service` file in both directories
  and fails when a restarting unit lacks `RestartSteps=` or
  `RestartMaxDelaySec=`, or when the two copies of a unit disagree on
  them, and when a NixOS service restarted on failure
  (`../nixos/default.nix`, whose daemon service is commented as mirroring
  `fips.service` here) sets other values than the unit of the same name.
- `uninstall.sh` must remove every file `../common/fips-dns-setup` writes;
  the same test checks it. No suite runs `uninstall.sh` itself.
- `testing/tarball-install/` stages a tarball from the real `install.sh`,
  these units and the `../common/` configuration, with stub binaries, and
  runs it.
