# packaging/openwrt-ipk/files/etc/uci-defaults

`90-fips-setup`, the one-time setup the OpenWrt packages install as
`/etc/uci-defaults/90-fips-setup`, mode 0755. OpenWrt's uci-defaults
mechanism runs a script in that directory once and deletes it when it
ends with status 0.

## How it is run

It is reached three ways, and must work under all of them:

- executed by the package's postinst (`../../../scripts/postinst`), which
  deletes it when it succeeds;
- sourced, not executed, by OpenWrt's `default_postinst` for a package
  built from the SDK feed, which runs it twice in one install;
- sourced by the first-boot uci-defaults run after a `sysupgrade`.

Because it may be sourced, nothing in it may exit early, change directory
or set shell options. It ends with status 0, except when the firewall or
wireless configuration could not be saved: it then ends with status 1, so
it is kept and runs again at the next boot.

## What it does

1. Loads `tun` and `br_netfilter`, writes them to `/etc/modules.d/`, and
   applies `../sysctl.d/fips-bridge.conf`.
2. Creates the `fips` firewall zone for the TUN (input and forward
   REJECT, output ACCEPT), a `lan` to `fips` forwarding and an ICMPv6 ping
   rule, unless some zone already holds the TUN. It migrates packages up
   to 0.5.2, which put the TUN in the `lan` zone through
   `/etc/fips/firewall.sh`, and warns when router services are reachable
   from FIPS peers. After the firewall reload it checks the loaded ruleset,
   because the reload exits 0 even when fw4 fails to load; when the load
   failed or cannot be checked, it closes the TUN to new connections until
   the firewall next reloads. On a full overlay `uci commit` can report
   success after a partial write, so the saved file is compared with what
   was meant, and a copy is left in `/tmp/fips-firewall.uci`.
3. Runs `/usr/bin/fips-mesh-setup zone` to put existing 802.11s mesh
   interfaces in the `fips_mesh` zone (or `close` when the firewall save
   failed), and `fips-mesh-setup rates` to give them the mesh's basic
   rates.
4. Registers `/fips/::1#5354` as a dnsmasq server and `fips` as a rebind
   domain in UCI, removing the entries older packages and gateways left.
5. Loads `nf_conntrack` and applies `../sysctl.d/fips-gateway.conf`.
6. Rewrites the 0.5.1-and-earlier gateway DNS listen line in
   `/etc/fips/fips.yaml` (the mDNS port 5353) to the commented default.

`../../../README.md` describes the firewall migration and its failure
cases for operators, and this script's comments say why each step is
built the way it is.

## Tests

`testing/openwrt/scenarios.sh` installs it, with stubbed `uci`,
`modprobe` and `sysctl`, and runs it; `testing/openwrt/firewall-scenarios.sh`
runs the copy from a built `.ipk` against a real fw4 in an OpenWrt rootfs
image. It is POSIX sh for busybox ash and must stay listed in
`testing/check-shellcheck.sh`.
