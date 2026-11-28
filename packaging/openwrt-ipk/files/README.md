# packaging/openwrt-ipk/files

The files the OpenWrt packages install on a router, other than the four
compiled binaries, laid out under the paths they are installed to. This is
the one copy for both OpenWrt packages: `../build-ipk.sh` stages the
`.ipk` from it, `../../openwrt-apk/build-apk.sh` stages the `.apk` from it,
and the SDK feed `../Makefile` installs from it. The maintainer scripts are
not here; they are in `../scripts/`.

## Layout

- `etc/fips/fips.yaml`: the router's node configuration.
- `etc/init.d/`: the procd init scripts for `fips` and `fips-gateway`.
- `etc/sysctl.d/`: the bridge-netfilter and gateway sysctl drop-ins.
- `etc/uci-defaults/90-fips-setup`: the one-time setup the postinst runs.
- `lib/upgrade/keep.d/fips`: keeps `/etc/fips/` across `sysupgrade`.
- `usr/bin/`: the `fips-mesh-setup` and `fips-ap-setup` helpers.
- `usr/share/nftables.d/`: the sources of the two fw4 includes.

Each subdirectory has a README of its own.

## How the builders use this tree

None of the three builders copies this tree as a whole. Each installs
every file by its own name, with its own mode (0755 for scripts, 0600 for
`fips.yaml`, 0644 for the rest), so a file added here is not shipped until
it is added to all three: `../build-ipk.sh`,
`../../openwrt-apk/build-apk.sh` and `../Makefile`. Those three lists must
stay the same. `testing/openwrt/package-test.sh` builds the `.ipk` and the
`.apk` (with a stub `apk`) and checks the installed paths, and reads the
SDK Makefile's install lines for the firewall files, since nothing here
builds the SDK package.

The source path is not always the installed path. The two files in
`usr/share/nftables.d/` are installed under `chain-post/` and `chain-pre/`
subdirectories, one of them twice, and the package test fails if either
is installed at its source path.

`build-apk.sh` changes one thing on the way: in the staged `fips.yaml` it
rewrites `interface: "eth0"` to `interface: "wan"`, the WAN port name on
OpenWrt 25 boards.

## Rules for changing files here

- Every shell script here must be listed in `SH_TARGETS` in
  `testing/check-shellcheck.sh`, which lints them as POSIX sh (they run
  under busybox ash) and fails on any tracked file here with a shell
  shebang that is not listed.
- A README.md here is never shipped, because the builders install files by
  name. A builder changed to copy this tree wholesale would ship every
  README onto the router, including into directories OpenWrt reads as a
  whole (`/etc/uci-defaults/`, `/lib/upgrade/keep.d/`).
- `testing/openwrt/package-test.sh` greps all of `packaging/openwrt-ipk`,
  `packaging/openwrt-apk` and `.github/workflows/package-openwrt.yml`,
  recursively, for the path of the dnsmasq drop-in older packages shipped
  under `/etc`, and fails on any match, in a README too. Write it some
  other way.
