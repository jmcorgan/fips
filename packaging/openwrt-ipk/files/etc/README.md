# packaging/openwrt-ipk/files/etc

The part of the OpenWrt payload installed under `/etc` on the router. The
builders (`../../build-ipk.sh`, `../../../openwrt-apk/build-apk.sh` and
the SDK feed `../../Makefile`) install each file by name; see `../README.md`
for how the tree is used.

## Subdirectories

- `fips/`: `fips.yaml`, the node configuration, installed as
  `/etc/fips/fips.yaml` mode 0600 and listed as a conffile, so an edited
  copy survives a package upgrade. `/etc/fips/` is also where the
  persistent identity key and the gateway's saved `ra_default` live on the
  router, and `../lib/upgrade/keep.d/fips` keeps the whole directory
  across `sysupgrade`.
- `init.d/`: the procd services `fips` (enabled and started by the
  postinst) and `fips-gateway` (shipped disabled).
- `sysctl.d/`: `fips-bridge.conf` and `fips-gateway.conf`, applied at boot
  by OpenWrt and, explicitly, by `90-fips-setup` and the gateway's start.
- `uci-defaults/`: `90-fips-setup`, the one-time module, firewall,
  wireless and dnsmasq setup.

The configuration files the setup changes on the router (the firewall,
wireless and dhcp UCI files under `/etc/config/`) are not shipped; the
scripts edit them in place.
