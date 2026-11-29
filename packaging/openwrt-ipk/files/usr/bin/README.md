# packaging/openwrt-ipk/files/usr/bin

Two opt-in helper scripts the OpenWrt packages install in `/usr/bin/`,
mode 0755, beside the compiled binaries. Neither runs at install except
as noted below; the operator runs each once per radio. Both edit UCI
(`wireless`, `network`, `firewall`, and for the access point `dhcp`) and
reload what they change, except `fips-mesh-setup rates`, which saves the
wireless configuration without reloading the radios. The shipped `../../etc/fips/fips.yaml` already
carries enabled, `optional: true` Ethernet transports bound to the
interface names they create, and the daemon binds an interface when it
appears, so neither helper restarts the daemon for the transport.

## Files

- `fips-mesh-setup`: creates an open 802.11s mesh-point interface,
  `fips-mesh<N>` for `radio<N>`, for router-to-router backhaul. It sets
  `encryption none` (the FIPS handshake authenticates and encrypts each
  link), `mesh_fwding 0` (FIPS does the routing, not 802.11s HWMP),
  `basic_rate '6000 12000 24000'` (mesh points peer only with matching
  basic rates, and OpenWrt 24.10 and 25.12 differ when none is set), and
  puts the interface in the `fips_mesh` firewall zone, which rejects all
  IP input and forwarding, before the radio comes up. The interface is not
  bridged into `br-lan`. Subcommands:
  - `<radio> [mesh-id]`: create or update the instance on a radio.
  - `remove [radio]`: remove one instance, or all, and the zone with the
    last one.
  - `zone`: add existing mesh interfaces to `fips_mesh`.
  - `close`: drop IP traffic arriving on them until the firewall next
    reloads.
  - `rates`: give existing mesh interfaces that have no `basic_rate` the
    mesh's rates, keeping one the operator set.

  `../../etc/uci-defaults/90-fips-setup` runs `zone` (or `close` when its
  own firewall save failed) and `rates` at every install and upgrade.
- `fips-ap-setup`: creates the open access SSID (`!FIPS` by default, the
  same on every router so clients roam between them), interface
  `fips-ap<N>` for `radio<N>`, on its own network with a fixed IPv4 subnet
  `10.21.<N>.0/24` served by dnsmasq and a ULA prefix advertised by odhcpd,
  and its own firewall zone, `fips_ap`, with no path to `br-lan` or the
  WAN. Subcommands: `<radio> [ssid]` and `remove [radio]`. It also edits
  `/etc/fips/fips.yaml`: it uncomments the `lan:` block under
  `node.rendezvous` (mDNS, how phone apps find the daemon), which needs a
  daemon restart and stays on after `remove`. It writes the file back as
  mode 0600, since it may hold a private key.

The guides are `docs/how-to/set-up-80211s-mesh-backhaul.md` and
`docs/how-to/set-up-open-access-ssid.md`; `../../../README.md` covers the
`fips_mesh` zone and the basic-rate migration for operators.

## Rules for changing these files

- `fips-ap-setup` edits `fips.yaml` by matching its text (the `ap<N>:`
  entries and the commented `# lan:` block at four-space indent); a layout
  change to the shipped config must keep those matches working.
- Both are POSIX sh for busybox ash and must stay listed in
  `testing/check-shellcheck.sh`. `testing/openwrt/firewall-scenarios.sh`
  runs `fips-mesh-setup` against a real fw4 in an OpenWrt rootfs image.
