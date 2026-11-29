# packaging/openwrt-ipk/files/usr

The part of the OpenWrt payload installed under `/usr` on the router,
apart from the four compiled binaries (`fips`, `fipsctl`, `fipstop`,
`fips-gateway`), which the builders take from the cargo build rather than
from here. See `../README.md` for how the builders use this tree.

## Subdirectories

- `bin/`: `fips-mesh-setup` and `fips-ap-setup`, opt-in helpers that
  create the 802.11s mesh backhaul and the open access SSID. The package
  installs them but runs only `fips-mesh-setup`'s `zone` and `rates`
  subcommands, from `../etc/uci-defaults/90-fips-setup`.
- `share/`: `share/nftables.d/`, the sources of the two fw4 includes,
  which the builders install under paths other than their source paths.
