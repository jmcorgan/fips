# packaging/openwrt-ipk/files/usr/share

The part of the OpenWrt payload installed under `/usr/share` on the
router. It holds one directory, `nftables.d/`, with the sources of the two
fw4 includes the package installs. The installed paths are subdirectories
of `/usr/share/nftables.d/` that this tree does not mirror; see
`nftables.d/README.md`.
