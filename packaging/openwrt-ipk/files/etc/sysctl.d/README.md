# packaging/openwrt-ipk/files/etc/sysctl.d

Two sysctl drop-ins the OpenWrt packages install in `/etc/sysctl.d/`,
mode 0644. OpenWrt applies them at boot; the package also applies each
one explicitly, so a fresh install takes effect without a reboot.

## Files

- `fips-bridge.conf`: turns off `br_netfilter`'s call hooks
  (`net.bridge.bridge-nf-call-iptables`, `-ip6tables` and `-arptables` set
  to 0), so frames the bridge forwards are not also run through the
  firewall's IP, IPv6 and ARP tables. The package depends on
  `kmod-br-netfilter` and `../uci-defaults/90-fips-setup` loads the module
  and applies this file. The module does not make a bridge member port
  usable for the Ethernet transport (the shipped config binds `br-lan`
  instead); the file's comment records the lab test behind that, and why
  the module and this file are kept until their removal is checked on a
  router.
- `fips-gateway.conf`: `net.ipv6.conf.all.proxy_ndp=1` and
  `net.ipv6.conf.all.forwarding=1`, which `fips-gateway` needs to answer
  neighbour solicitations for its virtual addresses on the LAN and to
  route LAN traffic through the TUN. Applied by `90-fips-setup` and by
  every start of `../init.d/fips-gateway`, and at boot whether or not the
  gateway is enabled.

## Rules for changing these files

The OpenWrt package workflow (`.github/workflows/package-openwrt.yml`)
checks both files line by line: every line that is not blank or a comment
must be `key = integer`, with a dotted lower-case key. A value that is not
an integer fails that check. A new file here also needs its own line in
that check, and in each of the three builders.
