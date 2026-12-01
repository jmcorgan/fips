# packaging/common

Files more than one package ships, and the shell helpers more than one
package builder sources. Nothing here builds a package by itself. Each
builder under `packaging/` names the files it takes by path, and so do
`crates/fips/Cargo.toml` (the `.deb` assets), `flake.nix` and the AUR PKGBUILDs; no
builder copies this directory as a whole. The OpenWrt packages are the
exception to the sharing: they carry their own configuration under
`../openwrt-ipk/files/` and use nothing from here.

## Files

- `fips.yaml`: the default node configuration. The `.deb` and `.rpm`
  install it as `/usr/share/fips/fips.yaml.example` and their postinst
  copies it to `/etc/fips/fips.yaml` (mode 600) only when that file does
  not exist. The tarball installer, the macOS, FreeBSD and pfSense
  packages, the Windows zip, the AUR packages and the Nix package carry it
  too, each under its own name and path. Identity is ephemeral by default
  (`node.identity.persistent` ships commented out).
- `hosts`: the static `hostname npub` table for `.fips` names, installed
  as `/etc/fips/hosts` (a conffile in the `.deb`, `%config(noreplace)` in
  the `.rpm`). It ships the public test mesh nodes.
- `fips.nft`: the nftables baseline for the mesh interface, `table inet
  fips`, installed as `/etc/fips/fips.nft` and loaded by the opt-in
  `fips-firewall.service`. It polices only the interface named by its
  `fips_if` define, drops inbound mesh traffic other than replies and
  ICMPv6 echo, and includes operator drop-ins from `/etc/fips/fips.d/*.nft`
  (inbound) and `/etc/fips/fips.d/forward/*.nft` (gateway port forwards).
  The `.deb`, `.rpm`, tarball, AUR and Nix packages ship it; the OpenWrt,
  macOS, FreeBSD, pfSense and Windows packages do not.
- `fips-dns-setup`: bash, run by `fips-dns.service` (`ExecStart`) from
  `/usr/lib/fips/`. Points the host resolver's `.fips` zone at the daemon's
  responder on `[::1]:5354`, trying in order systemd `dns-delegate`
  (systemd 258 and later), a systemd-resolved global drop-in, standalone
  dnsmasq and NetworkManager's dnsmasq plugin, and prints manual
  instructions when none applies. It records the backend it used in
  `/run/fips/dns-backend`. Sourcing it defines the functions without
  running `main`.
- `fips-dns-teardown`: bash, run by `fips-dns.service` (`ExecStop`).
  Reverses what the state file says `fips-dns-setup` configured, or every
  backend when the state file is missing.
- `target-dir.sh`: POSIX sh, sourced (never run) by the macOS, FreeBSD,
  pfSense, RPM and tarball builders and by `../freebsd/test-upgrade.sh`.
  `target_dir ROOT BUILT` prints the cargo target directory to stage
  binaries from: from `cargo metadata` after a build, or
  `${CARGO_TARGET_DIR:-ROOT/target}` for `--no-build`. Not installed by any
  package.
- `pkg-lib.sh`: POSIX sh, sourced by `../freebsd/build-pkg.sh` and
  `../pfsense/build-pkg.sh` only. Version mangling for pkg, binary staging,
  the hand-written `@sample` install and deinstall lines, the shared
  manifest header, the `fips` group, and the `pkg create` call. What the two
  packages disagree about (boot script, DNS integration, linkage, ABI) is
  deliberately kept out of it.

## Rules for changing these files

- A change to `fips.yaml`, `hosts` or `fips.nft` reaches every package that
  ships the file. `crates/repo-checks/src/tests/packaging.rs` reads `fips.yaml` (every cargo
  feature it names must exist, and it must keep its `ble:` example) and
  `fips.nft` (the forward chain's shape). `../pfsense/build-pkg.sh` replaces
  the `dns:` block of `fips.yaml` with its own and fails the build when that
  block's active keys are no longer exactly `enabled` and `port`.
- `fips.nft` is syntax-checked by `nft -c` in CI and by
  `testing/check-nft-syntax.sh`, and exercised by `testing/firewall/`.
  `fips_if` must name the daemon's TUN (`tun.name`, default `fips0`).
- Every file `fips-dns-setup` writes must be removed by `fips-dns-teardown`
  under the same variable name, and by the remove paths that cannot call
  the teardown (`../debian/postrm`, the `.rpm` `%postun`,
  `../systemd/uninstall.sh`). `crates/repo-checks/src/tests/packaging.rs` checks the variable
  names and the `.deb` and tarball paths; `testing/dns-resolver/` runs both
  scripts. The no-resolver hint must not name a distribution's package
  manager, since the script is shared across distributions.
- `target-dir.sh` and `pkg-lib.sh` must stay POSIX sh, because the FreeBSD
  and pfSense builders source them under `/bin/sh`.
