# FIPS v0.5.4

**Released**: 2026-12-16

v0.5.4 is a maintenance release on the v0.5.x line. It closes security gaps in the DNS listeners, the TUN startup, the control tools, Tor control-port authentication, bloom filter exchange, Nostr rendezvous and the native datagram API, and fixes path MTU handling on narrow paths, the gateway, the transports, the spanning tree, and the Linux, OpenWrt, FreeBSD, macOS and Windows packages. It changes three defaults, most visibly the UDP transport's MTU, which rises from 1280 to 1357 so that a default node carries every IPv6 packet up to 1280 bytes. There is no wire format change, so a mixed mesh works and nodes can be upgraded one at a time.

Read "Before you upgrade", below, if you are upgrading from 0.5.2 or earlier, run FIPS on OpenWrt or FreeBSD, run the gateway, run the daemon's `.fips` responder on Windows or with an application-supplied TUN, run `fipsctl` or `fipstop` against a daemon under another account, use Tor's control port, set `tun.name` to the name of an existing interface, have masked `fips-dns.service` on Debian or Ubuntu as the v0.5.3 notes advised, start `fips` or `fips-gateway` as root without `-c`, configure a peer with `auto_reconnect: false`, or set any of `node.bloom.*`, `node.lookup.attempt_timeouts_secs`, `node.mmp.owd_window_size`, `node.session_mmp.owd_window_size`, `node.native_api.max_flows`, `node.rendezvous.nostr.seen_sessions_max_entries` or `transports.udp.mtu`.

## At a glance

### Who should upgrade

- **Every node: upgrade.** On every platform, a captured handshake from a peer's earlier run can no longer end a live peering when it is replayed, a peer can no longer poison the node's bloom filters by declaring a large hash count or estimate its uptime from filter sequence numbers, a forged transit report can no longer raise a path MTU estimate, any mesh node can no longer push a live session peer out of the identity store, and IPv6 packets of 1204 to 1280 bytes that are not TCP are no longer lost at the default UDP MTU.
- **Linux: upgrade.** The daemon no longer deletes an existing interface named `tun.name` at startup, `fipsctl` run as root no longer falls back to a `/tmp` socket any local account could bind, starting the BLE transport no longer unpairs the host's Bluetooth devices, and an Ethernet transport whose interface is recreated rebinds without a restart.
- **Gateway operators: upgrade.** The gateway's DNS listener no longer answers queries that arrive from the mesh, it follows the daemon's `tun.name`, its stop is bounded, a crashed run's pool route and proxy NDP entries are cleaned up, and its DNS resolver no longer lets one silent upstream hold back every other LAN lookup.
- **OpenWrt: upgrade, and read the OpenWrt notes below first.** The gateway no longer replaces the LAN's IPv6 address or `ra_default`, it follows `gateway.lan_interface`, and the package's upgrade marker no longer lives in `/tmp`, where any local account could make every later opkg upgrade fail.
- **FreeBSD: upgrade, then restart the daemon.** A package upgrade no longer leaves the node with no daemon; the upgrade from 0.5.3 still does, once.
- **Debian and Ubuntu: upgrade.** `fips-dns` works on a host that renamed the TUN, and an upgrade no longer re-enables a `fips-dns.service` you disabled.
- **Windows, macOS and NixOS: upgrade.** Windows: the installer repoints a service registered from another folder at the new `fips.exe`, and Nostr NAT traversal no longer gives up on an ICMP port-unreachable. macOS: an Ethernet transport no longer drops most of a burst in a 4 KiB kernel buffer. NixOS: the module's first start no longer writes through a symlink planted in its group-writable directories.

### Before you upgrade

- **From 0.5.2 or earlier: the v0.5.3 steps still apply.** Read [Before you upgrade in the v0.5.3 notes](https://github.com/jmcorgan/fips/blob/v0.5.3/docs/releases/release-notes-v0.5.3.md#before-you-upgrade) as well. On OpenWrt the upgrade moves `fips0` into its own `fips` zone, which rejects input, so if you manage the router over FIPS, add a `src fips` rule for SSH, and for LuCI if you use it, before upgrading; and it sets the 802.11s mesh's basic rates, so upgrade the routers you reach over the mesh one at a time, farthest first. See [Upgrading from 0.5.2 or earlier: the firewall](https://github.com/jmcorgan/fips/blob/v0.5.4/packaging/openwrt-ipk/README.md#upgrading-from-052-or-earlier-the-firewall) in the package README. On Debian and Ubuntu, dpkg asks whether to keep an edited `/etc/fips/fips.nft`, and an upgrade run without a terminal stops at that prompt unless you pass `--force-confold` or `--force-confnew`.
- **Three defaults changed.** `transports.udp.mtu` goes from 1280 to 1357; `node.lookup.attempt_timeouts_secs` from `[1, 2, 4, 8]` to `[3, 3, 3, 6]`; and `node.rendezvous.nostr.seen_sessions_max_entries` from 2048 to 4096. A value you set yourself is kept. A `node.lookup.attempt_timeouts_secs` whose entries before the last are not longer than `node.lookup.forward_min_interval_secs`, such as the old default, logs a warning at start. A `seen_sessions_max_entries` set below 4096 can now fill during a flood of traversal offers, and while it is full new offers are refused, where v0.5.3 forgot the oldest session ids. No configuration key was added or removed.
- **UDP MTU: a node on the default now needs an underlay path that carries 1385-byte IPv4 packets, or 1405-byte IPv6 packets.** On a narrower path, set `transports.udp.mtu` to fit. The node warns at start when its transports cannot carry a 1280-byte IPv6 packet, naming the `mtu` needed. Keep `transports.udp.mtu` at 1,071 or above: below that, bloom filters no longer reach UDP peers. UDP peers should use MTUs within 100 bytes of each other; a v0.5.3 peer at the old default receives the new default's datagrams.
- **Some settings now run at their bounds, and one stops the node at start.** `node.bloom.max_inbound_fpr` below 0.20, at or above 1.0, or NaN runs as 0.20, so **a config that pins it at `0.10`, as the v0.4.1 notes suggested during a rolling upgrade, or at `0.05`, the default before v0.4.0, now runs at 0.20**. `node.bloom.update_debounce_ms` below 500 runs as 500. An empty `node.lookup.attempt_timeouts_secs` runs as the default, and a list longer than 255 entries runs its first 255. `node.mmp.owd_window_size` and `node.session_mmp.owd_window_size` run between 2 and 4096. Each replacement logs a warning at start. **`node.native_api.max_flows: 0` is now refused at start**; remove it or set it to at least 1 before upgrading.
- **`fipsctl` and `fipstop` talk only to a control socket served by root, by their own user, or by the `fips` account.** Membership of group `fips` is not enough. A daemon you run under some other account is refused, as is a daemon seen from a user namespace that does not map its uid, such as a rootless container reaching the host's socket through a bind mount; run the client outside the namespace. Run as root, the daemon and both clients always use `/run/fips/control.sock` (or `/var/run/fips/control.sock` on macOS and FreeBSD when `/run/fips` is absent) and never the `$XDG_RUNTIME_DIR` or `/tmp` fallbacks.
- **Tor control port: cookie authentication now uses Tor's SAFECOOKIE exchange, with no fallback**, so a control port, or anything standing in for one, that refuses the exchange fails authentication. A `control_auth` password containing a line break is refused at start.
- **A restarted peer now takes up to the link-dead timeout to re-peer.** A handshake from a restarted peer replaces a peering that is still heard from only after `node.link_dead_timeout_secs` (30 s by default, never less than 15 s) of silence, so a peer that really restarted re-peers after about 30 to 40 s instead of about 15 s.
- **A configured peer with `auto_reconnect: false` is now given up after `node.retry.max_retries` retry rounds**, where it was redialed for as long as the node ran. Peers with `auto_reconnect: true`, the default, are retried without limit as before.
- **Gateway: the DNS listener drops queries that arrive on the daemon's TUN**, including from a local resolver that forwards to the TUN's own address. Point such a resolver at a loopback or LAN address of the listener.
- **Daemon DNS responder: where the node does not know its mesh interface's index, some queries v0.5.3 answered are now dropped.** That is on Windows, with an application-supplied TUN, or where the TUN's index cannot be read, and only while a TUN is up. On Windows, a query from any `fd00::/8` address other than the node's own mesh address is dropped, so under a non-loopback `dns.bind_addr` LAN clients querying from ULA addresses get no answer; a client querying from another address is still answered. Elsewhere, a query sent to the node's mesh address from any other address is dropped. With an application-supplied TUN that carries no IPv6 address, a ULA client reached through a LAN router also gets no reply (on Linux, only when `dns.bind_addr` is a specific address rather than `::` or `0.0.0.0`).
- **TUN: an existing interface named `tun.name` is no longer deleted or taken over.** On Linux an existing TUN that no process holds is reused; anything else is refused with an error naming it, and the node runs without a TUN. If your `tun.name` collides with another interface, rename one of them.
- **OpenWrt: an opkg upgrade from 0.5.2 or 0.5.3 can fail with `prerm script for package "fips" failed`, or stop responding at that script,** when `/tmp/fips-prerm-upgrade` cannot be written. If it does, run `rm -rf /tmp/fips-prerm-upgrade && touch /tmp/fips-prerm-upgrade` as root and try again. The fixed script ships in this release, so later upgrades do not need this.
- **FreeBSD: after upgrading from 0.5.3, run `service fips restart`**, and `service fips_dns restart` if you use it. From this release on, an upgrade leaves the running daemon on its replaced binary and prints the same instruction.
- **Debian and Ubuntu with a renamed TUN: if you masked `fips-dns.service` as the v0.5.3 notes advised, unmask it after the upgrade** (`systemctl unmask fips-dns.service`, then `systemctl enable --now fips-dns.service`).
- **Run as root without `-c`, `fips` and `fips-gateway` warn at ERROR level for each config file they read from root's user config directory, `~/.fips.yaml` or `./fips.yaml`.** The packaged services pass `-c` and see no warning. To start a root node by hand, pass `-c`.

### What changed

- Security: DNS listeners no longer answer the mesh or send replies to forged mesh sources into it; TUN startup no longer deletes interfaces; control tools check the socket's owner and stop terminal escapes in replies; Tor SAFECOOKIE; restart replay no longer ends a live peering; bloom, Nostr rendezvous and native API bounds; OpenWrt upgrade marker, NixOS seed and example images fixed.
- Paths and MTU: UDP default MTU 1357; IPv6 packets up to 1280 bytes are fragmented on narrower paths instead of lost; a held TCP SYN is clamped again when released; a lowered path MTU estimate recovers; TCP, Tor and Nym links no longer reset between peers with different `mtu` values.
- Routing: a smaller root is adopted through an unmeasured peer, a loop drop takes a loop-free parent instead of becoming root, a silent new parent is dropped, and the default lookup retries no longer fall inside the transits' forward interval.
- Gateway: follows `tun.name`, bounded stop, crash leftovers removed, concurrent DNS answers, an address given only once its NAT rules and proxy NDP entry are in place.
- Transports: UDP hostnames resolved in the socket's own address family; Ethernet rebinds a recreated interface and drops group-address sources; macOS Ethernet BPF buffer sized for bursts; BLE no longer unpairs host devices and backs off failing dials.
- Packages: FreeBSD upgrades keep the daemon; Debian `fips-dns` follows `tun.name` and stays disabled when you disabled it; Windows install repoints an existing service; OpenWrt `.apk` packages published on Blossom and the OpenWrt dhcp save checked; the AUR package builds from a source tarball attached to the release.
- Deprecated: `gateway.conntrack.*`, removed in 0.6.0.

## Security fixes

### DNS: mesh queries at the gateway and daemon listeners

The gateway's DNS listener drops queries that arrive on the daemon's TUN (`tun.name`, `fips0` by default). With `listen: "[::]:53"` and no mesh firewall, any mesh node with a session could fill the virtual-IP pool and probe host-map aliases. The daemon's `.fips` responder now also filters mesh queries with an application-supplied TUN and on Windows, where it did not know the mesh interface: under a non-loopback `dns.bind_addr`, a query to the node's mesh address from another source is dropped, and on Windows a query from any remote `fd00::/8` source is dropped while a TUN is up, so LAN clients with ULA addresses go unanswered under such a bind. A LAN host forging a mesh source address can no longer have the reply sent into the mesh, at the gateway or, with an application-supplied TUN that carries no IPv6 address, at the daemon. The [configuration reference](https://github.com/jmcorgan/fips/blob/v0.5.4/docs/reference/configuration.md) gives the rule for each platform and bind.

### TUN: startup deleted interfaces it did not own

At start the daemon deleted (Linux) or brought down (macOS, FreeBSD) any existing interface named `tun.name` without checking what it was. A mistyped name, a second daemon, or any local user under the `setcap` deployment could delete a bridge, a WireGuard link or a NIC, or take the TUN from a running daemon. Nothing is deleted now. On Linux an existing TUN that no process holds is reused, with the previous run's mesh address and route removed first; anything else is refused with an error naming it.

On Linux, the `fd00::/8` IPv6 policy rule is also removed when the node stops and is added with `suppress_prefixlength 0`, so a rule left by a crash no longer sends other ULA traffic, such as Tailscale's `fd7a:115c:a1e0::/48`, out the default route.

### Control tools

`fipsctl` and `fipstop` check which account serves the control socket before sending anything, including a path given with `-s`, as described under "Before you upgrade". A root daemon or client never falls back to `$XDG_RUNTIME_DIR` or `/tmp`, where any local account could have bound the socket first; the same holds for the native API socket and the gateway socket `fipstop` reads. `fipsctl` prints each control character in a reply as U+FFFD, so a reply cannot drive the terminal. The daemon and gateway control sockets refuse a request over the 4 KB cap as soon as it passes the cap, instead of holding a request with no newline in memory until the read timed out.

### Tor control port

With cookie authentication the daemon no longer sends the cookie to the control port. It runs Tor's SAFECOOKIE exchange and sends its own hash only after the port has shown that it holds the cookie; before, whatever answered on `control_addr` received the cookie. An active on-path attacker on a TCP control connection that crosses a network can still relay the exchange, so keep the control port on the Unix socket or on loopback. A `control_auth` password with a CR or LF, which ran the rest of the password as a second control command, is refused at start, and a password sent in clear to a non-loopback address draws a warning. The control client also reads replies as bytes with size caps and a 30 s deadline: a malformed reply line panicked the daemon, and a silent control port blocked node start for good. In `control_port` mode such a port now fails the Tor transport and the node starts DEGRADED without it.

### Links, handshakes and sessions

- **A captured msg1 from a peer's earlier run no longer ends the live peering when it is replayed** during a short silence, such as one or two lost heartbeats. Before, anyone holding such a msg1 could replay it from any address once the peer had been silent for 15 s, and the node moved the peering to the replayer's address. The cost is the slower re-peering after a real restart described under "Before you upgrade".
- **A forged msg2 costs a dialing node one Diffie-Hellman operation instead of two.** The number of forged msg2s a node reads during one handshake is still not limited. The wire format and the session keys are unchanged.
- **An `MtuExceeded` from a transit node can only lower the path MTU estimate.** Reports from anywhere on the mesh could complete or reset a path MTU increase.
- **A host can keep sending to an established session peer after the peer's key leaves the bounded identity store.** Any mesh node could open sessions under fresh keys to push the entry out, after which the TUN answered traffic to that peer with Destination Unreachable.

### Bloom filters

A `FilterAnnounce` whose hash count is not 5 is rejected as non-v1, since a peer could pass a nearly full filter under the false-positive cap by declaring a large hash count. Each peer gets its own filter sequence from a random offset, where one node-wide counter let any direct peer estimate the node's uptime. Accepted filters are merged once per tick rather than on every inbound announce. A new peer's first filter waits until the peer has sent an authenticated frame, so a msg1 under a forged UDP source address no longer draws a 1 KB filter toward that address.

### Nostr rendezvous

With Nostr rendezvous enabled, inbound traversal offers and answers have a notification channel of their own, so a flood of adverts can no longer push them out unread. Traversal offers with a session id or nonce over 128 bytes, and adverts over 8 KiB or with more than 32 entries in a list, are refused before anything is cached; one advert of 1000 Tor endpoints held about 4 MB. A full seen-sessions memory refuses a new offer instead of forgetting session ids that could still be replayed, and its default rises to 4096, which the inbound signal rate limit does not fill in one replay window. A node publishes at most the first 32 entries of each of its own advert lists, with a warning when it cuts one.

### Native datagram API

Ephemeral ports start from a random port in the range, so a peer can no longer count the flows local programs opened between two of its own. One peer's inbound flows are limited to a quarter of `node.native_api.max_flows` (64 at the default), counted in `drop_peer_share`, where one peer could fill the flow table. Sessions a native API flow opens toward new destinations go through session admission, so a client can no longer grow the session table past `node.limits.max_sessions`. One local client can no longer use up the daemon's file descriptors: listeners now count against `node.native_api.max_flows` with the flows, the setup socket serves at most 64 connections at once, and a setup connection that sends no complete command for 30 s is closed.

### Packages and examples

- **OpenWrt**: the package's pre-removal script kept its upgrade marker at `/tmp/fips-prerm-upgrade`, where any local account could occupy the name and make every opkg upgrade fail. It now lives in `/var/run`. See "Before you upgrade" for an upgrade from 0.5.2 or 0.5.3.
- **NixOS**: the module's service start no longer writes through a symlink planted at `/var/lib/fips/fips.yaml` or `/etc/fips/hosts`, which a member of group `fips` could use to make a root-only device writable by the group.
- **Root without `-c`**: `fips` and `fips-gateway` warn at ERROR for each config file read from a location another account may be able to write, as described under "Before you upgrade".
- **Examples**: the macOS WireGuard example no longer starts an ssh server or publishes port 2222, and the `fips-test` image no longer gives root an empty password.

The [security reference](https://github.com/jmcorgan/fips/blob/v0.5.4/docs/reference/security.md) now also states that the peer allowlist is applied after the responder's handshake computation, not before it, and that `peers.allow` alone refuses no one. The OpenWrt gateway tutorial no longer says the mesh firewall restricts who reaches a port forward.

## Notable fixes to bugs in v0.5.3

- **IPv6 packets of 1204 to 1280 bytes that are not TCP are no longer lost at the default settings.** At the old UDP MTU of 1280 the node answered them with a Packet Too Big below 1280, which hosts ignore, so the host resent the same size and every such packet was lost. The new default carries them, and on a path narrower than that, the node that reads such a packet from its TUN now splits it into IPv6 fragments.
- **The first TCP connection to a new destination across a link narrower than 1280 bytes no longer stalls.** The SYN was clamped for a 1280-byte path before discovery had learned the narrower one; a held SYN is now clamped again, with the discovered path MTU, when it is sent.
- **A lowered path MTU estimate recovers** when the destination later reports the higher value, instead of staying low until the session was rebuilt.
- **TCP, Tor and Nym links no longer reset or drop on frames they should carry.** Between peers with different `mtu` values, frames between the two values reset a TCP link or dropped a Tor or Nym connection, and on Linux a frame above the local MSS reset a TCP link over WireGuard, Tailscale or an MSS-clamping middlebox. A receiver now accepts frames up to 65535 bytes whatever its own `mtu`.
- **A UDP peer configured by hostname now resolves in the socket's own address family.** On a DNS64/NAT64 network, such as an IPv6-only mobile carrier, a transport bound to `0.0.0.0` failed every send to a name with only an A record and never linked ([#204](https://github.com/jmcorgan/fips/pull/204)).
- **Spanning tree**: a node adopts a smaller root through a peer with no round-trip measurement yet, so a node in MMP mode `minimal` no longer leaves two parts of a mesh on separate roots; a parent announce that loops back takes a loop-free parent instead of making the node root; and two nodes that picked each other as parent across a silent link no longer hold that loop until the link carries frames again.
- **Lookups**: the default retry timeouts are now `[3, 3, 3, 6]`. With `[1, 2, 4, 8]`, the second attempt fell inside the 2 s interval in which every transit that forwarded the first drops a repeat, so a lookup lost past the first hop waited for the third attempt. Only the originating node needs the new default.
- **Nostr**: FIPS nodes now read each other's inbox relay lists, which all read as empty, and the list is republished every 24 hours so a node up longer than 30 days stays inside its peers' lookup window.
- **`fipsctl probe`** no longer leaves the other node with a one-sided session that dropped its traffic for up to about two minutes, and reports `sub_millisecond` rather than an anomaly for a path under 1 ms.
- **`show_tree`** reports `distance_to_us` as `null`, not 18446744073709551615, for a peer under another root, which JSON readers limited to signed 64-bit integers refused whole.
- **A configured peer with `auto_reconnect: false` that never connects is given up after `node.retry.max_retries`**, as described under "Before you upgrade", and retries back off once per dial round however many addresses the peer has ([#212](https://github.com/jmcorgan/fips/issues/212)).
- **At `max_peers`, a msg1 from a node this node is itself dialing is dropped**, instead of answered and then refused, which left the dialer's link unanswered until its link-dead timeout.
- **Identity**: a start that changes the node's identity now says so in its log and names the old and new npubs ([#187](https://github.com/jmcorgan/fips/pull/187)), and a node takes a peer's npub in any letter case, so a `.fips` name from a resolver that randomizes query-name case resolves.

## Gateway

- `fips-gateway` uses the daemon's `tun.name` for its TUN instead of `fips0`, and waits up to 30 seconds for it at start, so the packaged units and the NixOS module no longer wait for `fips0` before starting it.
- A stop waits at most one second for the DNS resolver and the periodic task, then goes on to remove routes and NAT state; a resolver waiting on a silent upstream held the stop for up to five seconds.
- A start that finds its pool route left by a crashed run takes it over, and proxy NDP entries inside the pool left by such a run are removed, so the host no longer keeps claiming the old pool range.
- The DNS resolver answers queries side by side, with up to 64 `.fips` queries waiting on the daemon at once. A new `.fips` name gets its pool address only once its NAT rules and proxy NDP entry are in place, or `SERVFAIL` after 2 s.
- The gateway warns at start when `proxy_ndp` is off, and when a `gateway.port_forwards[]` target is routed back into the mesh, where its traffic is dropped.
- A gateway with more than about 2340 distinct mapped mesh addresses now installs all of them in its mesh-source set. Before, the set was cut short or left empty, so the forged-source drop and the local masquerade did not cover the addresses left out. The gateway encodes its nftables rules itself instead of through the `rustables` crate, so building from source on Linux no longer needs `libclang`.
- The gateway how-to now names the lines a running gateway logs as DNS-driven allocations come and go, `Allocated virtual IP` and `Reclaimed virtual IP`. The `MappingCreated` and `MappingRemoved` lines it named before are never logged.
- `gateway.conntrack.*` is deprecated; see Deprecated.

## OpenWrt

- **Starting `fips-gateway` no longer replaces an IPv6 address set on the LAN** (`network.lan.ip6addr`); the gateway's prefix is added only to a LAN with none. Stopping it restores the LAN's `ra_default` as it was. The pool route and router advertisement follow `gateway.lan_interface`, including a VLAN device such as `br-lan.3`, instead of always `br-lan`.
- **`stop` followed at once by `disable`, and removing the package, now delete the gateway's LAN address.** On OpenWrt 23.05 and 24.10 the address usually stayed. A router an older package left the address on still needs it deleted by hand.
- **On Linux, including OpenWrt, an Ethernet transport whose interface is deleted and recreated rebinds within about five seconds.** A network or wifi reload recreates interfaces, and the node formed no links over the new one until it was restarted. The v0.5.3 advice to restart `fips` after a `wifi reload` or a LuCI apply no longer applies.
- `fips-gateway` waits up to 30 seconds for the daemon's TUN, so its first start after a package upgrade no longer fails.
- `.apk` packages are uploaded to Blossom and announced on Nostr relays on a release, as `.ipk` packages already were.
- **The package's setup now checks its save of `/etc/config/dhcp`**, made on every install and upgrade. On a full overlay `uci commit` can exit 0 after cutting the file short, which broke DHCP and DNS on the router at the next dnsmasq reload with nothing said; the setup now warns and names `/tmp/fips-dhcp.uci`, a copy that restores the file.
- On OpenWrt 22.03 and 23.05 the control socket's directory is no longer created in flash, where it outlived a reboot: the init script mounts a tmpfs at `/run` when the release has none. `fipstop` no longer says every listener on `fips0` is exposed when fw4's `fips` zone filters it.
- A port forward is open to every mesh peer until fw4 rules with `src fips` refuse the others; the gateway tutorial now says so.
- The OpenWrt documents now name 25.12, the release OpenWrt currently supports, in place of "22.03+". Packages are still built for 22.03 to 24.10, best-effort, since OpenWrt no longer supports those releases.

## Linux, FreeBSD, macOS and Windows

- **Linux BLE: starting the BLE transport no longer unpairs the host's Bluetooth devices.** Scan start removed every device BlueZ had cached, deleting pairing keys and dropping live connections. A BLE dial now also uses the address type BlueZ reports, so a peer advertising from a random address can be dialed.
- **BLE**: a peer that refuses or stalls the connect is no longer redialed on every send; a failed dial holds off the next, doubling from 1 s to 60 s ([#210](https://github.com/jmcorgan/fips/pull/210)). A channel that never carries a handshake is closed after the handshake timeout, so devices that never handshake cannot hold the adapter's connections.
- **Debian and Ubuntu**: `fips-dns-setup` no longer waits for `fips0`, so a host with another TUN name no longer times out and an upgrade no longer leaves the package half-configured with apt exiting 100. An upgrade or reinstall keeps `fips-dns.service` disabled if you disabled it.
- **FreeBSD**: a package upgrade leaves the running daemon alone and prints a message saying to run `service fips restart`. Before, `pkg` ended the daemon the new package started, so every upgrade left the node with no daemon and no `.fips` resolver drop-in.
- **macOS**: an Ethernet transport receives through a 512 KiB BPF buffer instead of 4 KiB, which held two or three frames, and no longer reads back the frames it sends. On one Wi-Fi link that carried 69 Mbit/s of plain IP, FIPS went from about 10 Mbit/s with half of it lost to 50 Mbit/s with no loss ([#202](https://github.com/jmcorgan/fips/pull/202)). Each Ethernet transport takes about 1 MiB more kernel memory and 1.5 MiB more process memory. With a VPN up, the node no longer warns that interface prefixes are unreadable. A daemon that moves to another network without a restart answers LAN mDNS queries again ([#219](https://github.com/jmcorgan/fips/pull/219)).
- **Windows**: `fips --install-service`, and so `install-service.ps1`, repoints an existing `fips` service at the installed `fips.exe`, keeping its start type and account, where a service registered from another folder kept starting that folder's binary. A Nostr NAT traversal no longer gives up within milliseconds when a punch target answers with an ICMP port-unreachable.
- **mDNS**: the LAN advert lists only the address families the advertised UDP socket receives ([#207](https://github.com/jmcorgan/fips/pull/207)) and names a UDP transport that accepts inbound handshakes, so LAN peers no longer dial addresses or ports the node never answers.
- **Package builds**: the macOS, FreeBSD and tarball package scripts take binaries from cargo's target directory, honoring `CARGO_TARGET_DIR`, and the AUR package's `check()` no longer fails on a kernel built with `HZ=300`, Arch's default ([#197](https://github.com/jmcorgan/fips/pull/197)).
- **Example images**: the Kubernetes, Nostr relay and Nostr mixnet relay example images no longer fail to build. The first two now install the D-Bus headers that the Bluetooth LE dependency needs on glibc Linux, and the mixnet relay's strfry stage runs as root to collect strfry's libraries, since the strfry image runs as an unprivileged user.

## Rust package

`fips-mesh` 0.5.4 keeps the library name `fips`. Cargo treats an update from 0.5.3 to 0.5.4 as compatible, but some public items changed in ways that stop a crate using them from building, so check these before running `cargo update`:

- `decode_npub` refuses an npub that is not in its NIP-19 form (a bech32m checksum or non-zero padding bits) and accepts any letter case. `IdentityError` gains a variant, `NonCanonicalNpub`.
- Three more public enums gain a variant: `DropReason::PeerShare` in `fips::native::link`, `DropCause::PeerShare` in `fips::native::registry`, and `OverlayTransportKind::Unknown` in `fips::nostr`. None of the four enums is `#[non_exhaustive]`, so a crate that matches one exhaustively needs a new arm or a wildcard.
- `BloomState::next_sequence` takes the peer and a floor: `next_sequence(&mut self, peer: &NodeAddr, floor: u64)`, where it took no arguments.
- On Linux, `fips::gateway::nat::NatManager::new` takes the daemon's TUN interface name between the LAN interface and the pool, and `fips::gateway::dns::run_dns_resolver` and `fips::gateway::dns::serve` take it as a new last parameter, `mesh_if: String`.
- On Linux, `fips::gateway::nat::NatError` no longer converts from `rustables::error::BuilderError` or `rustables::error::QueryError`, since the gateway no longer uses `rustables`; code that turns those errors into a `NatError` with `?` or `.into()` needs its own conversion.
- `EthernetStats` and `EthernetStatsSnapshot` gain a public field, `group_drops`, `BleConnection` gains `held_from` and `proven`, and on Linux the `MappingCreated` variant of `fips::gateway::pool::PoolEvent` gains `ready`; code that builds one of these with a literal, or destructures it without `..`, needs the new fields.
- `ConntrackConfig` is deprecated with the `gateway.conntrack.*` settings.
- `LanRendezvous::start_with_families`, `AdvertFamilies::of_socket`, `LanRendezvous::browse_only` and `LanRendezvous::advertised_port` are new; `LanRendezvous::start` is unchanged.
- `ReplayWindow::accept` no longer panics on a counter far below the highest seen, and `CipherState::decrypt_with_counter` and `decrypt_with_counter_and_aad` refuse a ciphertext over `MAX_MESSAGE_SIZE`. The node itself never reached either.
- On musl builds, binding a control, native API or gateway socket no longer uses `getgrnam`, whose static buffer could be freed twice when a program running several nodes bound two sockets at once.

## Compatibility

v0.5.4 is wire-compatible with v0.5.3 for every encoding defined in the files that define FIPS's frames and messages: the seven `src/proto/*/wire.rs` files and their tests, `src/proto/codec.rs`, `src/identity/encoding.rs`, `src/native/client/codec.rs`, `src/noise/`, and the wire-format reference. The diff over them since v0.5.3 changes no encoding: npub decoding accepts any letter case and refuses text not in the NIP-19 form, a `FilterAnnounce` with a hash count other than 5 is refused, msg2 is read with one Diffie-Hellman operation fewer and the same keys, two decrypt paths refuse oversized input, the replay window ignores a counter older than the window instead of panicking, and the rest is comments, the wire-format reference and tests. That diff does not cover encoders and parsers elsewhere, such as the FMP and FSP state machines, transport framing, mDNS records and Nostr event content. Behavioral compatibility with older nodes rests on the mixed-version interop run described under "What was measured and what was not".

Changes in what a node does with messages from an older peer:

- **A v0.5.3 node builds its filters with hash count 5**, so the stricter `FilterAnnounce` check refuses nothing a conformant peer sends.
- **A restarted older peer is re-peered after the link-dead timeout**, about 30 to 40 s by default, instead of about 15 s.
- **A UDP datagram of up to 1357 bytes fits a v0.5.3 peer's receive buffer at the old default MTU.** A TCP, Tor or Nym receiver on v0.5.4 accepts frames up to 65535 bytes, so the mismatched-`mtu` resets end on whichever end has upgraded.
- **`owd_trend` in MMP receiver reports now carries the one-way delay trend in µs per second.** No node acts on the value, so an older peer reading it is unaffected.

## Known limitations

- **One origin's lookups for a target can still hold back other origins' lookups for it** where they arrive over the same link, for the forward interval. Closing this needs an authenticated origin, which changes the wire format. The v0.5.3 notes said one peer repeating lookups no longer stopped other peers' lookups; that holds only per link.
- **The number of forged msg2s a node reads during one handshake is not limited**, though each now costs one Diffie-Hellman operation.
- **Port forwards are not firewall-gated by default.** On Linux every mesh node that can reach the gateway can reach every configured port forward unless the [documented recipe](https://github.com/jmcorgan/fips/blob/v0.5.4/docs/how-to/deploy-gateway.md#compose-with-the-mesh-firewall) is applied, and on OpenWrt until fw4 rules with `src fips` refuse the others.
- **With Nostr enabled and the node below `max_peers`, the node answers a traversal offer from any npub under every `policy`**, `configured_only` included. `accept_connections: false` does not stop that link; only the peer ACL does.
- **On an IPv6-only network without 464XLAT**, a UDP transport bound to `0.0.0.0` still cannot reach an IPv4-only peer; bind it to `[::]`.
- **Where the narrow link is beyond the node's own transport**, oversized packets sent before its `MtuExceeded` arrives are still lost there; later ones are fragmented.
- **A burst of many new `.fips` names at a gateway where `ip -6 neigh` is slow** gets `SERVFAIL` for names beyond about the first 30; a repeat query answers once their entries are in.
- **On macOS, a native API client that pipelines `connect` or `listen` commands on one setup connection can lose a reply's descriptor** before it reads it. Send one setup command per connection, as the shipped Rust client does, or read each reply before sending the next command; the [native API reference](https://github.com/jmcorgan/fips/blob/v0.5.4/docs/reference/native-api.md) says so.

## Deprecated

- **`gateway.conntrack.*`**, removed in 0.6.0. The settings never had an effect: the gateway does not change the host's conntrack timeouts. A config that sets them still loads, and the gateway warns at start naming each key set. Remove them from your config.

## Upgrade notes

**OpenWrt.** From 0.5.2 or earlier, first add the SSH rule and plan the order of an 802.11s mesh's routers as described under "Before you upgrade". Copy the package to `/tmp` on the router. On OpenWrt 25 and later run `apk add --allow-untrusted /tmp/fips_<new-version>_<arch>.apk`; on 24.10 and earlier run `opkg install /tmp/fips_<new-version>_<arch>.ipk`, with the file name you downloaded in place of the placeholders. If opkg fails with `prerm script for package "fips" failed`, or stops responding at that script, interrupt it, run `rm -rf /tmp/fips-prerm-upgrade && touch /tmp/fips-prerm-upgrade` as root and run `opkg install` again. If a gateway you turned off with `stop` and `disable` left its address on the LAN, delete `network.lan.ip6addr` by hand. An opkg downgrade from this release to 0.5.3 or earlier re-enables a gateway you had disabled. An edited `/etc/fips/fips.yaml` is kept. See [Upgrading](https://github.com/jmcorgan/fips/blob/v0.5.4/packaging/openwrt-ipk/README.md#upgrading) in the package README.

**Debian and Ubuntu.** `apt install ./fips_0.5.4_<arch>.deb`, with `amd64` or `arm64` in place of `<arch>`. The upgrade restarts the services as v0.5.3's did. On a host that renamed the TUN, the upgrade now completes; if you masked `fips-dns.service` for the v0.5.3 upgrade, run `systemctl unmask fips-dns.service` and `systemctl enable --now fips-dns.service` afterwards.

**Arch Linux.** pacman does not restart services: after the AUR package updates, run `systemctl restart fips.service`, and `systemctl restart fips-gateway.service` if you run the gateway.

**systemd tarball.** `install.sh` keeps an existing `/etc/fips/fips.yaml` and `/etc/fips/fips.nft` and writes the new versions beside them as `.template` files, and restarts `fips-dns` and `fips-gateway` if they were running.

**FreeBSD.** Install the new package with `pkg install ./fips-0.5.4-freebsd-amd64.pkg`, then run `service fips restart` and, if you use it, `service fips_dns restart`, and check `fipsctl show status`. The upgrade from 0.5.3 stops the daemon, as 0.5.3's own scripts do; later upgrades leave the old daemon running on the replaced binary until the restart. See the [FreeBSD packaging README](https://github.com/jmcorgan/fips/blob/v0.5.4/packaging/freebsd/README.md#install).

**Windows.** Open an elevated PowerShell in the folder where you unzipped the new ZIP, stop the service (`Stop-Service fips`), run `powershell -ExecutionPolicy Bypass -File .\install-service.ps1`, and start the service (`Start-Service fips`). The installer now repoints a service registered from another folder at `C:\Program Files\fips\fips.exe` and says "updated", so the v0.5.3 step of running the old `fips.exe --uninstall-service` first is no longer needed.

**macOS.** Install the new `.pkg`. Each Ethernet transport takes about 1 MiB more kernel memory and 1.5 MiB more process memory.

**NixOS.** Point `inputs.fips.url` at `github:jmcorgan/fips/v0.5.4`, then run `nix flake update fips` and `nixos-rebuild switch`. An existing `fips.yaml` or `hosts` file, or a symlink you placed there, is left alone.

**Gateway.** Remove any `gateway.conntrack` settings. A resolver on the gateway host that forwards `.fips` to the listener through the TUN's address must use a loopback or LAN address instead.

**Rolling upgrade.** No coordination is needed beyond the OpenWrt mesh order for routers still on 0.5.2 or earlier. Otherwise upgrade nodes in any order.

## Dependencies

`cargo audit` reports no vulnerability in the release's lockfile. It allows seven advisories, each accepted for this release, and three yanked crates:

- RUSTSEC-2024-0384, `instant` (unmaintained), through `nostr`.
- RUSTSEC-2026-0243, `nostr-relay-pool` (unmaintained), through `nostr-sdk`.
- RUSTSEC-2024-0436, `paste` (unmaintained), through `netlink-packet-core` on Linux.
- RUSTSEC-2024-0449, `unsafe-libyaml` (unmaintained), through `serde_yaml`, the config file parser. Replacing the parser changes how every `fips.yaml` is parsed, so it is left for a later release, as it was for v0.5.3.
- RUSTSEC-2026-0253, `lru` 0.16.4 (unsound), through `nostr-database` and `nostr-relay-pool`.
- RUSTSEC-2026-0486, `rustix` 1.1.4 (unsound), through `procfs` and `crossterm`. New to the advisory database since v0.5.3, not to the lockfile.
- RUSTSEC-2026-0386, `tokio` 1.53.1 (unsound). Not reported at v0.5.3, though the version is the same.
- `serde`, `serde_core` and `serde_derive` 1.0.229 (yanked). They have no advisory. The version is unchanged since v0.5.3.

What changed since v0.5.3:

- `fips-gateway` no longer uses the `rustables` crate: the gateway encodes the same nftables netlink messages itself. The twelve packages that came in only through it leave the lockfile with it (`rustables`, `rustables-macros`, `ipnetwork`, `proc-macro2-diagnostics`, `yansi`, and the `bindgen` build chain: `bindgen`, `cexpr`, `clang-sys`, `glob`, `prettyplease`, `rustc-hash` and an older `shlex`), so building from source on Linux no longer needs `libclang`.
- `mdns-sd` moves from 0.20 to 0.22 (0.22.1 in the lockfile), for the macOS fix that keeps LAN mDNS answering after a network change.
- The lockfile moves `negentropy` to 0.5.3, `rustls-webpki` to 0.103.17, `webpki-roots` to 1.0.12, `serde_json` to 1.0.157, `url` to 2.5.9 (with `form_urlencoded` 1.2.3) and `ctutils` to 0.4.8, each clear of the RustSec advisories against the version it replaces, and `pin-project-lite` to 0.2.19, replacing a yanked release. These are within the version ranges the dependencies already allowed.
- No package was added. `Cargo.lock` lists 437 packages, against 449 at v0.5.3.

## What was measured and what was not

**Measured, at the release's source content** (the same source as the tag, with the version string at `0.5.4-dev`):

- The full test run, all 57 of its suites and checks, including the chaos scenarios and the `.deb` install suite on five distributions.
- GitHub CI and the Linux, macOS, Windows, FreeBSD and OpenWrt package workflows, and the check that the crate would publish: all succeeded. The FreeBSD package workflow succeeded on its second attempt; on the first, one Tor transport unit test timed out waiting for a monitoring snapshot, a failure seen once before and not yet explained.
- `cargo audit`: no vulnerability, with the seven allowed advisories and three yanked crates listed above.
- The 100-node discovery test.
- The mixed-version interop run, two v0.5.4 nodes with a v0.5.3 and a v0.5.2 node in one mesh: one run without impairment, then four runs of about six minutes with 10 ms of delay (5 ms of jitter) and 2% loss and link and session rekeys every 35 seconds, beside four runs of four v0.5.4 nodes under the same conditions. Every run passed. No link was lost and no decryption failure was logged. Summed over the two v0.5.4 nodes, their links to each older node rekeyed at least seven times per run with v0.5.4 as initiator and at least seven times with it as responder, and session rekeys completed in both roles too. The v0.5.2 node resent its stored msg2 for duplicate msg1s, which its peers logged as `No pending outbound handshake for index`; no link was lost to it.
- The Debian package built through the release's container script, with all four binaries needing glibc 2.34 or older, within the declared floor of 2.35, installed on Debian 12 and 13 and Ubuntu 22.04, 24.04 and 26.04, with the upgrade scenarios (a renamed TUN and a reinstall after removal among them) run on Debian 12 between two builds of the same package.
- The OpenWrt `.ipk` cross-compiled for aarch64 and x86_64, and its contents and dependencies read back. The `.apk` cannot be built on the build host used here and is built by the release workflow.
- The release tarball, built twice on one machine: byte-identical.
- The wire format, by the diff described under Compatibility.
- The macOS Ethernet throughput figures above, on one Wi-Fi link to a Mac.
- The UDP address-family fix, on an IPv6-only mobile carrier through Android's 464XLAT (CLAT).
- The NixOS seed fix, by running the module's start script, not on a NixOS system.
- The new UDP MTU default and the lookup retry default, by tests: a three-node chain at the default MTU delivering 1280-byte IPv6 packets end to end, and the retry ladder against the shipped forward interval.

**Not measured when this was written:**

- No published v0.5.4 artifact existed, and the release candidate's packages had not been tested. Upgrades from the published v0.5.3 packages, on Debian, FreeBSD, Windows, OpenWrt or Arch, had not been run.
- No field soak of the release's source was run. Development builds carrying its changes ran on live nodes during development. Not exercised: an in-place upgrade of a running node in a mixed mesh, an older peer restarting and the time it takes to re-peer, recovery from a key desynchronisation against an older peer, larger or multi-hop meshes under mixed versions, and a mixed-version mesh on real hosts rather than containers: NAT traversal, the TUN and DNS, the gateway, and transports other than UDP. The new UDP MTU default and the lookup retry default have not been measured on live nodes.
- Whether the OpenWrt packages still need `kmod-br-netfilter` was not checked on a router; the dependency ships as in v0.5.3.
- LAN mDNS on macOS after a network change, which has no automated test, BLE, which is tested with mock I/O only, and Android, which was not run on hardware.
- Library test coverage.
- Reproducibility across machines, which has never been tested.

## Getting v0.5.4

- **Linux x86_64 / aarch64**: `.deb` and tarball at the [v0.5.4 release page](https://github.com/jmcorgan/fips/releases/tag/v0.5.4).
- **Arch Linux**: `fips` from the AUR, once every package workflow for the release has finished.
- **macOS**: `.pkg` at the v0.5.4 release page.
- **Windows**: ZIP at the v0.5.4 release page.
- **FreeBSD (x86_64)**: `.pkg` at the v0.5.4 release page.
- **OpenWrt**: `.ipk` (OpenWrt 24.x and earlier) or `.apk` (OpenWrt 25+) at the v0.5.4 release page, for `aarch64_cortex-a53` and `x86_64`.
- **Rust crate**: [`fips-mesh`](https://crates.io/crates/fips-mesh) 0.5.4 on crates.io, for embedding the library.
- **From source**: `cargo build --release` from a checkout of the v0.5.4 tag (Rust 1.94.1 per `rust-toolchain.toml`; on glibc Linux `libdbus-1-dev` and `pkg-config` are required build prerequisites).
- **Nix / NixOS**: `nix build .#fips` from a checkout of the v0.5.4 tag (see the Nix section of [`packaging/README.md`](https://github.com/jmcorgan/fips/blob/v0.5.4/packaging/README.md)).
- **Source tarball**: `fips-0.5.4-source.tar.gz` at the v0.5.4 release page, a `git archive` of the tag, new with this release. The `fips` AUR package now builds from it instead of GitHub's generated archive, whose compressed bytes are not promised stable. [Verify a FIPS download](https://github.com/jmcorgan/fips/blob/v0.5.4/docs/how-to/verify-downloads.md#5-verify-the-source-tarball-against-the-tag) says how to compare it with the tag.

There is no Android daemon artifact. Android is supported as an embedded crate.

This release's files are published without signatures, as are those of every earlier release. Release files will be signed from the v0.6 series on, v0.6.0's release candidates included, each with a detached OpenPGP signature beside it made with the FIPS release signing key.

The full changelog lives in [`CHANGELOG.md`](https://github.com/jmcorgan/fips/blob/v0.5.4/CHANGELOG.md). The release has 168 commits since v0.5.3 (`git rev-list --count --no-merges v0.5.3..v0.5.4`): 166 made before these notes were finished, one that finishes them, and the change to version 0.5.4. Issues and discussion at [github.com/jmcorgan/fips](https://github.com/jmcorgan/fips). Security reports have a private channel; see [`SECURITY.md`](https://github.com/jmcorgan/fips/blob/v0.5.4/SECURITY.md).

## Contributors

Thanks to everyone who contributed code, packaging work, bug reports, or reviews to this release.

- [@jmcorgan](https://github.com/jmcorgan) (Johnathan Corgan): release shepherd; the security fixes, the path MTU, spanning tree, gateway, transport and packaging fixes, and the documentation corrections.
- [@Origami74](https://github.com/Origami74) (Arjen): made a start that changes the node's identity say so ([#187](https://github.com/jmcorgan/fips/pull/187), landed as `7c7722da`); sized the macOS BPF buffer so bursts are not dropped ([#202](https://github.com/jmcorgan/fips/pull/202), `000a4b75`); made the mDNS advert list only the address families the UDP socket receives ([#207](https://github.com/jmcorgan/fips/pull/207), `9e3f0e30`); backed off BLE dials to an address that keeps failing ([#210](https://github.com/jmcorgan/fips/pull/210), `1396405e`); kept LAN mDNS answering on macOS after a network change by moving to mdns-sd 0.22 ([#219](https://github.com/jmcorgan/fips/pull/219), `5d53ea9f`); fixed the AUR `check()` failure on `HZ=300` kernels ([#197](https://github.com/jmcorgan/fips/pull/197), `30566365`); and fixed the AUR tooling install in CI ([#201](https://github.com/jmcorgan/fips/pull/201), `5d0c0c38`).
- [@fr34aky](https://github.com/fr34aky): resolved a UDP peer's hostname in the socket's own address family, confirmed on an IPv6-only mobile carrier ([#204](https://github.com/jmcorgan/fips/pull/204), landed as `e25e8611`).
- [@btcforplebs](https://github.com/btcforplebs) (Logen): reported that a peer with `auto_reconnect: false` was redialed forever because `max_retries` never applied ([#212](https://github.com/jmcorgan/fips/issues/212)).

<!-- markdownlint-disable-file MD013 -->
