# packaging/openwrt-ipk/files/etc/fips

`fips.yaml`, the node configuration the OpenWrt packages install as
`/etc/fips/fips.yaml`, mode 0600. Both packagers mark it a conffile (the
`.ipk` control `conffiles`, the `.apk` `lib/apk/packages/fips.conffiles`,
and `Package/fips/conffiles` in the SDK `../../../Makefile`), so an edited
copy is kept across a package upgrade.

It is a separate file from `packaging/common/fips.yaml`, which every other
package ships. The differences are what a router needs: the UDP transport
binds `[::]:2121` rather than `0.0.0.0:2121`; there is an `ethernet:`
transport block with `wan` (`eth0`), `wwan` (`phy0-sta0`), `lan`
(`br-lan`), `mesh0` and `mesh1` (`fips-mesh0`, `fips-mesh1`) and `ap0` and
`ap1` (`fips-ap0`, `fips-ap1`) entries, the radio ones marked `optional:
true`; and there is a `gateway:` block (pool `fd01::/112`, LAN `br-lan`).
It has no `ble:` example, because OpenWrt builds target musl, where the
BLE transport is not compiled. The `.apk` builder rewrites `interface:
"eth0"` to `interface: "wan"` in its staged copy.

`gateway.enabled` is `true` here, but the `fips-gateway` service ships
disabled, so the gateway does not run until the service is enabled.

## What reads this file's text

Several scripts read or edit this file with `awk` and `grep` rather than a
YAML parser, so its layout matters as well as its content:

- `../init.d/fips-gateway` reads `gateway.enabled`, `gateway.pool`,
  `gateway.lan_interface`, `gateway.global_prefix`, `gateway.dns.listen`
  and `tun.name`, block-style only: a flow-style mapping reads as unset.
- `../../usr/bin/fips-ap-setup` finds the `ap<N>:` transport entries at
  four-space indent, and turns on mDNS by uncommenting the `# lan:` block
  under `node.rendezvous`, which must sit at four-space indent with each
  of its lines commented by a hash and one space.
- `../uci-defaults/90-fips-setup` rewrites the exact line
  `listen: "[::1]:5353"`, at four-space indent with nothing after it,
  inside `gateway:` to the commented default `[::1]:5365` line this file
  ships, migrating configs from 0.5.1 and earlier.
- `../../../../openwrt-apk/build-apk.sh` matches `interface: "eth0"`.

## Tests

- `crates/repo-checks/src/tests/openwrt_config.rs` embeds this file with
  `include_str!` and parses it as the daemon's configuration, checking the
  Ethernet entries.
- `crates/repo-checks/src/tests/packaging.rs` checks that every cargo
  feature it names exists and that it offers no `ble:` block.
- `testing/openwrt/scenarios.sh` runs the gateway init script against it.
