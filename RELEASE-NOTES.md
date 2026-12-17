# FIPS v0.6.0

**Released**: not yet (the date is set at the release)

v0.6.0 keeps a node's mesh connections up while the networks under them change. A link to a peer can now hold several paths at once, over Wi-Fi, wired Ethernet, Bluetooth and the Internet, test each of them, carry traffic on the best, and move to another when one fails, all inside the same encrypted session with no new handshake. The node binds interfaces by name, follows them as they appear and disappear, and notices when the network under it changes. The rest of the release serves the same goal: peers are found more safely over Nostr, rekeys and handshakes hold up under loss and restarts, FIPS runs in more places (pfSense, Bluetooth on macOS, RPM-based Linux), its protocol core is a standalone `no_std` crate, and every security and bug fix of v0.5.4 is in it. The only wire addition is three link message types, `0x52` to `0x54`, which v0.5.x nodes ignore, so a mixed mesh works and nodes can be upgraded one at a time.

Read "Before you upgrade", below, if you set `node.identity.nsec`, `node.link_dead_timeout_secs`, `node.netmon.*`, `node.rendezvous.nostr.*`, `node.bloom.*`, `node.lookup.attempt_timeouts_secs`, `node.native_api.max_flows`, `node.rekey.*`, `node.tick_interval_secs`, `node.mmp.owd_window_size`, `node.session_mmp.owd_window_size`, `node.cache.coord_ttl_secs`, `node.rate_limit.handshake_timeout_secs`, `gateway.conntrack` or `transports.udp.mtu`; configure a peer with `auto_reconnect: false`, or a `tun.name` that another interface already uses; run a node with an ephemeral identity, from several config files, or as root without `--config`; use Nostr NAT traversal; run FIPS on OpenWrt, FreeBSD, Windows, NixOS or Debian and Ubuntu with a renamed TUN; run the gateway, or the daemon's `.fips` responder with an application-supplied TUN; keep an edited `fips.nft`; use Tor's control port; run `fipsctl` or `fipstop` against a daemon under another account or from a user namespace; have scripts that read the control socket or match log targets; or embed the `fips-mesh` library.

## At a glance

### Who should upgrade

These bullets are written for a node on v0.5.3. A node on v0.5.4 already has the items marked "also in v0.5.4" below.

- **Every node: upgrade.** Links survive a lost path and a changed network, link and session rekeys recover from lost messages and peer restarts, a step of the system clock no longer expires or holds timers, and a peer that stops reading can no longer stall the node. Also in v0.5.4: a captured handshake can no longer end a live peering, bloom filters can no longer be poisoned, a forged transit report can no longer raise a path MTU estimate, and IPv6 packets of 1204 to 1280 bytes that are not TCP are no longer lost at the default UDP MTU.
- **Roaming and multi-interface nodes: upgrade.** Multipath is on by default: a node that reaches a peer over two interfaces or transports keeps one link with a path on each, and a laptop that moves between Wi-Fi and a cable, or a node whose USB modem comes and goes, keeps its peers. Medium-change detection re-points per-peer UDP sockets after a local network change, which cost up to about 90 s of lost traffic and a re-handshake before.
- **Linux: upgrade.** Interfaces are bound by name and rebound when they return. Also in v0.5.4: the daemon no longer deletes an existing interface named `tun.name`, `fipsctl` run as root no longer falls back to a `/tmp` socket any local account could bind, and starting the BLE transport no longer unpairs the host's Bluetooth devices.
- **Gateway operators: upgrade, and read the gateway items below.** The packaged mesh firewall can now restrict port forwards. Also in v0.5.4: the gateway's DNS listener no longer answers the mesh, it follows `tun.name`, its stop is bounded, a crashed run's leftovers are cleaned up, a new `.fips` name gets an address only once it works, and a gateway with more than about 2340 mapped addresses installs all of them in its firewall set.
- **OpenWrt: upgrade, and read the OpenWrt notes below first.** The radio transports ship enabled and bind when their interfaces appear, which closes the boot race that left a router deaf, and the gateway's unrouted global LAN prefix is now opt-in.
- **FreeBSD and pfSense: upgrade.** pfSense has a package of its own. Also in v0.5.4: a FreeBSD package upgrade no longer leaves the node with no daemon (after the upgrade from 0.5.3, restart it once).
- **Debian, Ubuntu and RPM-based Linux: upgrade.** Fedora and RHEL have an RPM package, `fips-mesh`. Also in v0.5.4: `fips-dns` works on a renamed TUN and stays disabled when you disabled it.
- **Windows, macOS and NixOS: upgrade.** Windows: the TUN is set up through the IP Helper API, stopping it no longer hangs, `\etc\fips` is no longer read, and (also in v0.5.4) the installer repoints an existing service. macOS: BLE over CoreBluetooth, a package upgrade that no longer leaves the daemon without UDP, a log that no longer grows without bound, and (also in v0.5.4) an Ethernet transport that no longer drops most of a burst and LAN mDNS that answers again after a network change. NixOS: the module keeps its files in `/etc/fips` like the other Linux packages (move them before upgrading; see below), takes its settings and identity from the NixOS configuration, resolves `.fips` through a systemd-resolved drop-in and can load the mesh firewall, and (also in v0.5.4) no longer writes through planted symlinks.
- **Nostr discovery and traversal users: upgrade, and read the traversal item below.** The node checks peer adverts' signatures itself, refuses advert endpoints that name excluded addresses in other spellings, and under the default policy answers traversal offers only from peers it is configured to traverse to.
- **Embedders of the library: read the migration guide before upgrading.** `fips-core` is to be published on crates.io beside `fips-mesh` at the release, and code written against v0.5.3's library needs changes to build; see [migrate-an-embedder-to-v0.6.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/migrate-an-embedder-to-v0.6.md).

### Before you upgrade

Each item is covered in full in [upgrade-a-node-to-v0.6.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md), which also lists what each package format does on upgrade.

- **Defaults that changed.** Multipath is on (`node.path.enabled: true`). Medium-change detection (`node.netmon.*`) is new and on. `transports.udp.mtu` goes from 1280 to 1357, `node.lookup.attempt_timeouts_secs` from `[1, 2, 4, 8]` to `[3, 3, 3, 6]`, and `node.rendezvous.nostr.seen_sessions_max_entries` from 2048 to 4096 (all three also in v0.5.4). A config that pins the old `[1, 2, 4, 8]` ladder keeps it and draws a warning at start, because transits may drop its retries (also in v0.5.4). The OpenWrt gateway no longer gives the LAN `2001:2:f1b5::1/64` unless `gateway.global_prefix: true` is set. A value you set yourself is kept, except where a floor or bound below raises it.
- **`node.identity.nsec` is refused at start**, by `fips` and `fips-gateway`. Move the key into `fips.key` beside the config, mode 0600, set `node.identity.persistent: true`, and delete the `nsec:` line ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#nodeidentitynsec)).
- **An ephemeral configuration with `fips.key` beside it is refused at start**, where v0.5.2 and v0.5.3 moved the key aside and ran as a new identity. A node that ran ephemeral on v0.5.1 or earlier has such a stale key; the OpenWrt default config is ephemeral, so check routers. Delete the stale key, or set `node.identity.persistent: true` ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#a-key-file-beside-an-ephemeral-configuration)).
- **`node.rendezvous.nostr.replay_window_secs` of 240 or less is refused at start**, because the Nostr signal lifetime now runs at no less than 120 s. The default, 300, is fine ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#replay_window_secs-of-240-or-less)).
- **`node.link_dead_timeout_secs` below 30, 0 included, runs at 30** with a warning, so a node set to 1 or 2 s for fast failover declares a silent link dead after 30 s. With medium-change detection on and the timeout at the 30 s floor, a `node.netmon.debounce_ms` of 3750 or more is refused at start ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#medium-change-detection-and-a-short-link-dead-timeout)).
- **`node.native_api.max_flows: 0` is refused at start** (also in v0.5.4); remove it or set it to at least 1.
- **Removed settings are ignored with a warning: delete them.** A node that had `node.rekey.enabled: false` now rekeys every `node.rekey.after_secs` (120 s by default) and answers its peers' rekeys. The maintenance tick runs once a second whatever `node.tick_interval_secs` said. `gateway.conntrack` never had an effect; set the host's `net.netfilter.nf_conntrack_*` sysctls instead ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#settings-that-were-removed)).
- **Some values now run at their bounds**, each with a warning at start. `node.bloom.max_inbound_fpr` below 0.20, at or above 1.0, or NaN runs as 0.20, so a config that pins it at `0.10`, as the v0.4.1 notes suggested during a rolling upgrade, or at `0.05` runs at 0.20; `node.bloom.update_debounce_ms` below 500 runs as 500; an empty `node.lookup.attempt_timeouts_secs` runs the default, and a list over 255 entries runs its first 255; `node.mmp.owd_window_size` and `node.session_mmp.owd_window_size` run between 2 and 4096 (all also in v0.5.4). `node.cache.coord_ttl_secs` runs at no less than 300, the Nostr signal lifetime, punch timeout and offer limits at their floors, `node.rekey.after_secs` on links at no less than 45 s, and link rekey timers derived from a `node.rate_limit.handshake_timeout_secs` above 30 at 30 ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#values-that-now-run-differently)).
- **UDP MTU: a node on the default now needs an underlay path that carries 1385-byte IPv4 packets, or 1405-byte IPv6 packets** (also in v0.5.4). On a narrower path set `transports.udp.mtu` to fit; the node warns at start when its transports cannot carry a 1280-byte IPv6 packet. Keep `transports.udp.mtu` at 1,071 or above, or bloom filters no longer reach UDP peers. UDP peers should use MTUs within 100 bytes of each other.
- **Nostr traversal now needs both ends configured.** Under the default `policy: configured_only`, and under `disabled`, a node answers a traversal offer only from a configured peer that uses Nostr traversal (`via_nostr: true`, or a `udp` address of `nat`). Configure both nodes, or set `policy: open` on the answering node ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#nostr-traversal-configured-on-one-side-only)).
- **A configured peer with `auto_reconnect: false` is given up after `node.retry.max_retries` rounds** (5 by default), and is not redialed after a link-dead removal (also in v0.5.4). Set `auto_reconnect: true`, the default, for a peer that should be retried without limit ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#peers-with-auto_reconnect-false-are-given-up)).
- **Multipath toward v0.5.x peers.** A v0.6.0 node that holds a second address for a v0.5.x peer sends it small path probes over the link's path, at most twelve in the first hour and six in each hour after; the older node discards them. Set `node.path.enabled: false` to keep every link on one path ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#multipath-is-on-by-default)).
- **Log targets moved.** The TUN, DNS and ICMPv6 code logs under `fips::ipv6tun::*` instead of `fips::upper::*`, and the hosts file under `fips::hosts`. An old `RUST_LOG` filter still parses and matches nothing ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#rust_log-targets)).
- **Programs that talk to the local sockets directly.** The daemon's control socket no longer answers `tun_state`, `tun_name` and `effective_ipv6_mtu` in `show_status`, or `show_listening_sockets`; the IPv6 adapter answers them on `control-ipv6tun.sock` beside `control.sock` (on Windows, the control port plus 2). Every local socket now refuses a request that is not one JSON object naming `command` once and `params` at most once. The gateway's `show_mappings` no longer carries `node_addr`, and a `show_sessions` row carries `npub` only once a handshake has proven it. `fipsctl` and `fipstop` read both sockets and send only the accepted form ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#logs-scripts-and-tools)).
- **`fipsctl` and `fipstop` talk only to a control socket served by root, by their own user, or by the `fips` account** (also in v0.5.4). Group membership is not enough, and a client in a user namespace that does not map the daemon's uid refuses it. Run as root, the daemon and both clients never fall back to `$XDG_RUNTIME_DIR` or `/tmp`.
- **A kept `fips.nft` must be merged to get the new `forward` chain**, which is what lets you restrict `fips-gateway` port forwards. The `.deb` asks, the Arch package writes `fips.nft.pacnew`, and the tarball writes `fips.nft.template` ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#the-mesh-firewall-merging-a-kept-fipsnft)).
- **Where the node reads its configuration.** Without `--config`, `tun.enabled`, `dns.enabled` and `node.identity.persistent` now layer across the search-path files like every `node` key. Run as root without `--config` on Unix, `fips` and `fips-gateway` read only the system config, name each user or working-directory file they skip, and refuse a system config not owned by root or writable by its group or every user; v0.5.4 only warns. The packaged services pass `--config` ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#where-the-node-reads-its-configuration)).
- **Tor control port: cookie authentication uses Tor's SAFECOOKIE exchange, with no fallback** (also in v0.5.4). A `control_auth` password containing a line break is refused at start.
- **DNS: the gateway's listener drops queries that arrive on the daemon's TUN, and the daemon's responder drops some queries it answered before** where it does not know its mesh interface's index (also in v0.5.4). Point a resolver on the gateway host at a loopback or LAN address of the listener. The [configuration reference](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/reference/configuration.md) gives the rule for each platform and bind.
- **TUN: an existing interface named `tun.name` is no longer deleted or taken over** (also in v0.5.4). On Linux an existing TUN that no process holds is reused; anything else is refused and the node runs without a TUN.
- **Windows: nothing under `\etc\fips` is read.** Move `fips.yaml`, `fips.key`, `peers.allow` and `peers.deny` into `C:\ProgramData\fips` before upgrading, then run `install-service.ps1` again ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#windows-etcfips-is-no-longer-read)).
- **NixOS: the module keeps `fips.yaml`, `fips.key` and `fips.pub` in `/etc/fips` instead of `/var/lib/fips`, and nothing moves them for you.** `fips.service` refuses to start while `/var/lib/fips/fips.key` is present without `/etc/fips/fips.key`, or, without `services.fips.settings`, `/var/lib/fips/fips.yaml` without `/etc/fips/fips.yaml`. Stop `fips`, copy the files across with `install -m 0600 -o root -g root` (`-m 0644` for `fips.pub`), and start it again ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#nixos-state-moved-from-varlibfips-to-etcfips)). The module also no longer turns systemd-resolved on: a host that relied on it for `.fips` names sets `services.resolved.enable = true`, and evaluation warns while it is off.
- **OpenWrt.** Add `optional: true` to each radio transport block a v0.5.x setup script uncommented in your kept `fips.yaml`, or the node reports `Degraded` while that interface is absent. On a router with no upstream IPv6 whose Android or Chrome clients use the gateway, set `gateway.global_prefix: true`. An opkg upgrade from 0.5.2 or 0.5.3 that fails with `prerm script for package "fips" failed` needs `rm -rf /tmp/fips-prerm-upgrade && touch /tmp/fips-prerm-upgrade` run as root and the install run again ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#openwrt-routers)).
- **FreeBSD: after upgrading from 0.5.3, run `service fips restart`**, and `service fips_dns restart` if you use it.
- **Debian and Ubuntu with a renamed TUN: if you masked `fips-dns.service` as the v0.5.3 notes advised, unmask it after the upgrade** (`systemctl unmask fips-dns.service`, then `systemctl enable --now fips-dns.service`).

### What changed

- Multipath, on by default: one link, several proven paths, failover with no new handshake, ranked and pinnable from the config, `fipsctl` and `fipstop`.
- Interfaces bound by name and followed: UDP instances bound to an interface, Ethernet transports that bind when their interface appears, presence in `fipsctl` and `fipstop`, and medium-change detection.
- Nostr discovery and NAT traversal: signatures and advert endpoints checked by the node, traversal answered only for configured peers by default, more dependable traversal, and `nostr-sdk` 0.45.
- Reliability: link rekeys decided per link, end-to-end session handshakes and rekeys that survive loss and restarts, crossed dials that settle on one link, timers on the monotonic clock, `Degraded` as a level, and new warnings, including one for a FilterAnnounce or TreeAnnounce too large for its link.
- Platforms and packages: BLE on macOS, pfSense and RPM packages, a NixOS module with declarative settings and its files in `/etc/fips`, TUN set up by system calls on Windows, macOS and FreeBSD, and the daemon rolling its own log.
- Rust crates: `fips-core`, the `no_std` protocol core, to be published beside `fips-mesh`.
- Under the hood: sans-IO state machines for rekey and Nostr, and the IPv6 adapter split from the node.
- Security and fixes: everything in v0.5.4, and more of the same work on the handshake, bloom, Nostr and control-socket paths.

## Multipath, on by default

A link to a peer can now hold several paths, across transports and addresses, and move between them with no new handshake and one Noise session throughout. Each node proves each path with an authenticated probe and its answer and watches every path. Traffic leaves a failed path at once and moves to a better one only past a margin and a dwell, so it does not flap. A path that fails to authenticate or goes quiet is judged on its own and does not take the link down with it. A path across a hop narrower than its link MTU is probed down to the size it carries, and a cable is preferred to Wi-Fi, and Wi-Fi to BLE, among paths of similar quality.

One path carries traffic at a time; aggregation is not implemented. A link gains no path over Tor or Nym from a clear-net transport, or the other way round. A link that came up on a local medium may gain a path to the peer's Internet address and move onto it; either end setting `node.path.mix_kinds: false` keeps a link to its first path's kind.

Each transport's `role` (`never`, `backup`, `normal`, `preferred`) ranks its paths, and UDP's and TCP's `kind` (`local`, `internet`) overrides the kind an address implies, which a VPN on RFC 1918 space needs. `fipsctl path show`, `path pin` and `path unpin` show a link's paths and pin it to a transport or one path, `show_peers` lists each peer's paths, and `fipstop` shows them. `node.path.enabled: false` turns multipath off.

The path messages are three new link message types, `0x52` to `0x54`, inside the existing encrypted link. A v0.5.x peer discards them, and the pair behaves as before.

See [roam-between-networks.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/tutorials/roam-between-networks.md), [configure-multipath.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/configure-multipath.md), [diagnose-path-switching.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/diagnose-path-switching.md) and the [multipath design](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/design/fips-multi-path-switchover.md).

## Interfaces bound by name and followed

`transports.udp.interface` binds a UDP instance, and the per-peer sockets under it, to one interface, so two instances bound to two interfaces are two paths to a peer reachable over both. An Ethernet transport now binds when its interface appears, unbinds when it goes away, and binds again when it returns or is recreated under the same name, so a router's radio interfaces created after the daemon starts, a USB adapter that comes and goes, or a `wifi reload` no longer need a restart. `transports.ethernet.*.optional: true` marks an interface that is legitimately not always there. `fipsctl show transports` reports each interface-bound transport's presence, carrier, policy and bind count, and `fipstop` shows the same.

While a required interface is missing the node reports `Degraded`, which is now a level that clears when the interface returns. An interface missing at start logs at `info`, a runtime detach at `warn`, and a required interface still missing after ten seconds is reported once at `error`. A bind failure that is not absence, such as a missing capability, still fails the start.

Platform caveats:

- **Linux** binds UDP in both directions (`SO_BINDTODEVICE`), and detects interfaces through netlink.
- **macOS binds UDP egress only** (`IP_BOUND_IF`), so an interface-bound UDP instance there also receives datagrams that arrived on other interfaces. Detection there and on FreeBSD uses the routing socket.
- **Elsewhere**, naming a UDP interface is an error at start.
- **A UDP instance whose interface is missing at start** comes up without a socket, leaves the node `Degraded` until it binds, and binds when the interface appears.

**Medium-change detection** (`node.netmon.*`, on by default) asks the kernel, for each peer with a numeric IP address, which local address it would use to reach that peer, and reports a change when that moves. The node then drops the affected peers' connected UDP sockets and heartbeats them at once, so a laptop moving between WLAN and LAN keeps its Noise sessions, tree position and routes. Linux uses netlink and macOS and FreeBSD the routing socket, with a timer underneath; other platforms use the timer. An embedder can push a platform's network-change callback into the detector with `Node::netmon_trigger()`. Bluetooth is not covered.

See [bind-transports-to-interfaces.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/bind-transports-to-interfaces.md) and [Medium-Change Detection](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/reference/configuration.md#medium-change-detection-nodenetmon) in the configuration reference.

## Nostr discovery and NAT traversal

Finding and reaching peers through Nostr works as in v0.5, and is safer by default and more dependable.

- **Safer by default.** The node checks the event id and signature of every peer advert, and of every inbox relay list it looks up for a traversal, itself, so a forged newer advert can no longer displace a genuine one or redirect a traversal's offer. An advert endpoint that names an excluded address in another spelling (an IPv4-mapped IPv6 address, a numeric host such as `127.1`) is refused, and under `policy: open` a host name in an advert is dialed only at an address that rule accepts. Under the default `configured_only`, and under `disabled`, the node answers a traversal offer only from a peer configured for Nostr traversal; v0.5.x answered any npub and ran the hole punch for a stranger. Oversized offers and adverts are refused before they are stored, and offers and answers have their own channel, so a flood of adverts cannot push them out (also in v0.5.4).
- **More dependable.** A traversal no longer gives up within milliseconds when a punch target answers with ICMP port-unreachable on Windows (also in v0.5.4), a peer's traversal cooldown is cleared when its traversal to this node succeeds, nodes now read each other's inbox relay lists (also in v0.5.4), a retried relay subscription no longer delivers each event twice, relay connections close cleanly at shutdown, and the signal lifetime, punch timeout and offer limits have floors.
- **Easier to see.** Debug lines report a publish no relay took and each refused forged event, with a warning as the count grows.

The Nostr client moves to `nostr-sdk` 0.45, which clears three dependency advisories (see Dependencies). OpenWrt `.apk` packages are now announced on Nostr relays on a release, as `.ipk` packages already were, in a NIP-94 event that points at the `.apk` on the GitHub release page; the Blossom server refuses `.apk` files, so only the `.ipk` has a Blossom copy. See [enable-nostr-discovery.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/enable-nostr-discovery.md).

## Reliability

- **Link rekeys** are decided by one machine per link: an unanswered rekey is given up 30 s after its first message and the next waits longer each time, a copy of a rekey message is recognized by its key rather than its bytes, both ends send a heartbeat under the new session at the cutover, and the previous session is kept until the peer is heard under the new one, at most 120 s.
- **End-to-end sessions** no longer lose a direction of traffic when the last handshake message of a rekey is lost, resend a lost rekey setup instead of waiting out the 30 s timeout, reach a peer that restarted within about 30 s instead of at its next scheduled rekey, and settle crossing handshakes only on an authenticated message. A forged setup message can no longer hold back a session's key rotation.
- **Dials and restarts**: two nodes dialing each other at once, or dialing again over a second transport, settle on one link, one connection and one session; a peer that changes address and dials again is answered at once; a peer's restart is recognized when a rekey or dial reveals it; and a peer whose redials keep replacing its peering while its traffic stays unreadable is disconnected and refused for 30 minutes or more, which `fipsctl acl show` lists and `fipsctl acl unbar` clears.
- **Clocks**: link and session timers, peering retries, routing state, lookups and the native API's pending flows run on the monotonic clock, so a step of the system clock (an NTP correction, a resume from suspend) no longer expires, fires or holds them.
- **Health**: `Degraded` is a level with reasons rather than a latch, and a crypto worker thread that exits now marks the node `Degraded` and its outbound packets are sent from the main loop instead of dropped. Decrypt workers hold about 2 MiB each instead of about 27 MiB.
- **Data path**: a peer that stops reading on TCP, Tor, Nym or BLE fills only its own queue instead of stalling the node; the TUN's TCP MSS clamp follows the egress MTU as transports bind and unbind; the Ethernet receive loop backs off on a dead socket; and the anti-replay window is 8192 frames wide.
- **New counters and warnings**: `show_metrics` serves dataplane, handshake, session, MMP and transport counters; `show_peers` gives each peer's `their_session_index`; and a FilterAnnounce or TreeAnnounce too large for its link is now a warning once per peering.

## Platforms and packages

### macOS

- **BLE over CoreBluetooth.** A macOS node can peer over Bluetooth Low Energy, which is experimental on every platform. Mac to Android has been verified on hardware; Mac to Linux and Mac to Mac are untested. Linux and Android cannot dial a Mac, so the Mac needs `auto_connect: true`. macOS never grants Bluetooth to a root daemon, so the package installs a per-user LaunchAgent, `com.fips.ble-agent`, that lends the radio to the daemon while someone in group `fips` is logged in. See [set-up-bluetooth-peer.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/set-up-bluetooth-peer.md).
- The TUN is configured by kernel calls instead of `ifconfig`, `route` and `sysctl`, so a failure names its step.
- The daemon's log is rolled by the daemon itself, and a package upgrade waits for the old daemon to exit, so the new one no longer starts without UDP.
- An Ethernet transport receives through a 512 KiB BPF buffer, reports its kernel drops, and no longer reads back the frames it sends (buffer and read-back also in v0.5.4).
- A daemon that moves to another network without a restart answers LAN mDNS queries again, where it used to stay silent on the new network until restarted; mdns-sd 0.22.1 fixes the group membership and the failed join behind it ([#219](https://github.com/jmcorgan/fips/pull/219); also in v0.5.4).

### pfSense

A pfSense package, for CE 2.8.1 and for CE 2.9 and Plus 26.x on Intel, wires the `fips.` zone into the DNS Resolver and runs the daemon from a boot script pfSense runs. It has been run on pfSense Plus 26.03.1 and 26.07 with mesh traffic between them. ARM appliances are not covered. See [packaging/pfsense/README.md](https://github.com/jmcorgan/fips/blob/v0.6.0/packaging/pfsense/README.md).

### RPM-based Linux

An RPM package for Fedora and RHEL, built from the same binaries as the `.deb`. It is named `fips-mesh`, because Fedora's `fips` is an unrelated image viewer that owns `/usr/bin/fips`, and it conflicts with that package. The glibc floor is now 2.34, for RHEL 9 and its rebuilds; RHEL 8 is not supported. Erasing the package keeps `/etc/fips`. See [packaging/rpm/README.md](https://github.com/jmcorgan/fips/blob/v0.6.0/packaging/rpm/README.md).

### OpenWrt

- The `mesh0`, `mesh1`, `ap0` and `ap1` Ethernet transports ship enabled with `optional: true`, and bind when the radio creates their interfaces, so a router no longer comes up deaf when `fips` starts before wifi.
- `fips-gateway` gives the LAN `2001:2:f1b5::1/64` only with `gateway.global_prefix: true`. An upgrade without the key removes the address; see "The old prefix's routes" under Upgrade notes.
- The gateway no longer replaces an IPv6 address set on the LAN, follows `gateway.lan_interface`, and reads its settings in `fips.yaml` the way the daemon does (also in v0.5.4, apart from the settings reading).
- Also in v0.5.4: the package's setup checks its save of `/etc/config/dhcp`, which on a full overlay could be cut short and break DHCP and DNS on the router with nothing said; on 22.03 and 23.05 the init script mounts a tmpfs at `/run`, so `/run/fips` is no longer created in flash; and `fipstop` reads fw4's `fips` zone, so its listener panel no longer calls every listener on `fips0` exposed.
- The OpenWrt documents name 25.12, the release OpenWrt currently supports, in place of "22.03+". Packages are still built for 22.03 to 24.10, best-effort, since OpenWrt no longer supports those releases (also in v0.5.4).

### Windows

The TUN adapter's address, MTU and route are set through the IP Helper API instead of `netsh`, and a failure of any of them fails TUN setup instead of leaving a TUN without its address. Stopping the TUN no longer hangs on a quiet adapter. The service log rolls at `node.log_max_size_mb`. Nothing under `\etc\fips` is read.

### Linux, FreeBSD and NixOS

- **Linux**: the packet socket and UDP socket get the buffers they ask for, with `CAP_NET_ADMIN`, and the Ethernet transport reports kernel drops; a TUN on which the kernel refuses IPv6 is reported as such; and, also in v0.5.4, the `fd00::/8` policy rule is removed at stop, and building from source no longer needs `libclang`, nor the AUR packages `clang`, because `fips-gateway` encodes its nftables messages itself.
- **FreeBSD**: a package upgrade no longer stops the daemon, and `service fips restart` waits for the old one to exit.
- **NixOS**: the module keeps `fips.yaml`, `fips.key` and `fips.pub` in `/etc/fips`, where the other Linux packages and `fipsctl` keep them, in a directory the `fips` group can no longer write; the group now gives access to the control socket only (see "Before you upgrade" for the move). `services.fips.settings` renders `fips.yaml` from the NixOS configuration, `services.fips.persistentIdentity` keeps the node's key across restarts, and `services.fips.identityKeyFile` installs the key from a secret store such as sops-nix or agenix. `.fips` names resolve through a systemd-resolved drop-in that leaves the host's own resolver settings alone, `services.fips.firewall.enable` loads the packaged mesh firewall (off by default), `fipsctl` and `fipstop` are on `PATH`, and `nixosModules.default` no longer needs the overlay. A NixOS VM test of the module runs as a flake check. Also in v0.5.4: the module's start no longer writes through a symlink planted in its group-writable directories.
- **Every platform**: the daemon can own and roll its log file (`node.log_file` or `--log-file`, rolled at `node.log_max_size_mb` and keeping `node.log_max_files`), for supervisors that cannot rotate its output.

## Rust crates: `fips-core` and `fips-mesh`

The protocol logic is now its own crate, `fips-core`, with no operating-system dependency: it is `no_std`, does no I/O, and is built for bare-metal targets in CI. It is planned to be published on crates.io at the release, at 0.6.0 beside `fips-mesh` 0.6.0, which requires exactly that version of it. Versions 0.4.65 and below under the name `fips-core` are a different library. `fips-core` has two tiers: the items its documentation shows (identifiers, wire formats and their codecs, constants, and the logic a driver reads and calls) carry its semver promise, while mechanism whose shape may still change, such as the rekey, settlement and path machines, is hidden from the documentation and outside the promise, as is the `test-hooks` feature ([Stability](https://github.com/jmcorgan/fips/blob/v0.6.0/crates/fips-core/README.md#stability)).

Code written against v0.5.3's `fips-mesh` library needs changes to build against v0.6.0: import paths moved to `fips_core`, public enums gained variants, some methods are no longer public, and the source tree is a Cargo workspace with `fips-mesh` in `crates/fips`. The [migration guide](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/migrate-an-embedder-to-v0.6.md) gives what to do for each change, including the library changes v0.6.0 shares with v0.5.4.

Because `fips-core` is `no_std`, much of what a bare-metal FIPS node needs now exists as a crate other projects can build on. That is a direction, not a feature of this release: FIPS does not run on a microcontroller today.

## Under the hood

- **Sans-IO state machines.** Link rekeys and Nostr discovery and traversal are now state machines that take inputs and return effects, with all I/O in a thin shell around them. Each decision is made in one place, every decision can be tested without a network or a clock, and the Nostr advert checks sit in one ingest step.
- **The IPv6 adapter split.** The TUN, DNS and ICMPv6 code is its own module with its own status socket, apart from the node. The split was meant to change no behavior and prepares for the adapter to become a separate daemon on the native API; its visible effects are the status socket and the log targets described under "Before you upgrade".
- **A README in every directory**, describing what is at that level, checked in CI, and library tests run on musl as well as glibc.

## Security and fixes from the v0.5 line

Everything in v0.5.4 is in v0.6.0. The v0.5 maintenance line had 136 commits since v0.5.3 when this was written (`git rev-list --count --no-merges v0.5.3..maint`; provisional, recounted at the release). Items marked "(also in v0.5.4)" ship in both releases; the rest are new in v0.6.0.

### Security fixes

#### DNS (also in v0.5.4)

The gateway's DNS listener drops queries that arrive on the daemon's TUN, so a mesh node can no longer fill the virtual-IP pool or probe host-map aliases. The daemon's `.fips` responder also filters mesh queries with an application-supplied TUN and on Windows, and a LAN host forging a mesh source address can no longer have a reply sent into the mesh.

#### TUN (also in v0.5.4)

The daemon no longer deletes (Linux) or brings down (macOS, FreeBSD) an existing interface named `tun.name`, which a mistyped name, a second daemon or a local user under the `setcap` deployment could use to delete a bridge or a NIC.

#### Control tools

Also in v0.5.4: `fipsctl` and `fipstop` check the account that serves the control socket, a root daemon or client never falls back to `$XDG_RUNTIME_DIR` or `/tmp`, `fipsctl` prints control characters in a reply as U+FFFD, and the control sockets refuse an oversized request as soon as it passes the cap. New in v0.6.0: every local socket refuses a request with a repeated member or a top-level array.

#### Tor control port (also in v0.5.4)

Cookie authentication uses SAFECOOKIE and never sends the cookie, a `control_auth` password with a line break is refused, and the control client reads replies with size caps and a 30 s deadline, so a malformed or silent port fails the Tor transport instead of the daemon.

#### Links, handshakes and sessions

- **A captured msg1 from a peer's earlier run no longer ends a live peering when it is replayed.** A restart handshake is held beside the live peering and replaces it only once a frame under its session authenticates. v0.5.4 closes the same hole by re-peering a restarted peer only after the link-dead timeout; v0.6.0 re-peers a real restart as soon as its first frame arrives.
- **A forged msg2 costs a dialing node one Diffie-Hellman operation instead of two** (also in v0.5.4), and at a link rekey, once 8 forged msg2s have been read and refused, only the peer's link is heard.
- **A peer that completes msg1 and never sends an authenticated frame** can no longer make the node set up a new link for it on every msg1; after three silent links its msg1s are refused for a while.
- **Inbound TCP connections are limited per source**, 8 per IPv4 address or IPv6 /64 by default (`transports.tcp.max_inbound_per_source`).
- **A forged session setup message can no longer hold back an end-to-end session's key rotation.**
- **An unverified BLE channel that never carries a handshake** is closed after the handshake timeout (also in v0.5.4).
- **An `MtuExceeded` from a transit node can only lower the path MTU estimate**, and **a host can keep sending to a session peer after the peer's key leaves the identity store** (both also in v0.5.4).

#### Bloom filters

A tree child that announces back most of a filter this node sent it is refused, so it can no longer make the node's upward filter claim the whole mesh (`node.bloom.child_echo_threshold`, default 0.8). Also in v0.5.4: a `FilterAnnounce` whose hash count is not 5 is refused, each peer gets its own filter sequence from a random offset, accepted filters are merged once per tick, and a new peer's first filter waits until it has sent an authenticated frame.

#### Nostr rendezvous

The signature checks, advert endpoint rules, open-policy host name checks and traversal answers for configured peers only, described above. Also in v0.5.4: a separate channel for offers and answers, size limits on offers and adverts, and a full seen-sessions memory that refuses new offers instead of forgetting fresh ones.

#### Native datagram API (also in v0.5.4)

Ephemeral ports start from a random port, one peer's inbound flows are limited to a quarter of `node.native_api.max_flows`, and sessions a native API flow opens go through session admission. One local client can no longer use up the daemon's file descriptors: listeners count against `node.native_api.max_flows` with the flows, the setup socket serves at most 64 connections at once and closes one that sends no complete command for 30 s, and the native API's and control socket's accept loops wait a second after an accept error instead of spinning.

#### Packages and examples

- **Mesh firewall**: the packaged `fips.nft` has a `forward` chain that sees `fips-gateway` port forwards, so a forward can be restricted to chosen mesh addresses with rules in `/etc/fips/fips.d/forward/*.nft`. Port forwards stay open to the mesh by default.
- **Root without `--config`**: `fips` and `fips-gateway` no longer read a config another account may be able to write, as described under "Before you upgrade" (v0.5.4 warns instead).
- **OpenWrt** (also in v0.5.4): the package's upgrade marker no longer lives in `/tmp`, where any local account could make every opkg upgrade fail.
- **OpenWrt `.ipk` owners**: the `.ipk` records every file and directory it installs as owned by root. Earlier `.ipk` packages carried the uid of the account that built them, 1001 for the released ones, and opkg applied it to the files FIPS installs and to `/etc`, `/usr/bin` and `/lib`, so an account later given uid 1001 could have taken root. Installing or upgrading to v0.6.0 sets back to root what v0.6.0 also installs; `/etc/hotplug.d` and `/etc/hotplug.d/net` from v0.5.2 and earlier and `/etc/dnsmasq.d` from v0.5.1 and earlier keep uid 1001, as does everything on a router from which the package was removed ([details](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#file-owners-from-an-earlier-ipk)).
- **NixOS**: `/etc/fips` and the module's `fips.yaml` are no longer writable by the `fips` group. At start, a `fips.yaml` left `0664 root:fips` by the earlier module, and a `fips.key` owned `root:fips` with any group or other permission bit set, are tightened to `0600 root:root`. Also in v0.5.4: the module's start no longer writes through planted symlinks.
- **Examples**: the macOS WireGuard example no longer starts an ssh server (also in v0.5.4), and the Nostr relay examples bind strfry to loopback, cap its database at 1 GiB and build from pinned inputs.

### Notable fixes to bugs in v0.5.3

- **IPv6 packets of 1204 to 1280 bytes that are not TCP are no longer lost at the default settings**, and on narrower paths they are split into IPv6 fragments; the first TCP connection across a link narrower than 1280 bytes no longer stalls, and a lowered path MTU estimate recovers (also in v0.5.4).
- **A per-peer UDP socket is no longer left pinned to an interface the host moved off**, which cost up to about 90 s of lost traffic and a re-handshake per medium change ([#142](https://github.com/jmcorgan/fips/issues/142)).
- **A peer that stops reading no longer stalls the node.** TCP, Tor, Nym and BLE wrote to the link from the event loop, so one unresponsive peer held back every other peer.
- **An end-to-end session no longer loses a direction of traffic** when the last message of its rekey is lost, and a session whose peer restarted is repaired within about 30 s instead of at its next scheduled rekey.
- **A step of the system clock no longer disrupts the node.** A forward step purged every established session and expired every cached route at once; a backward step held handshakes, rekeys, retries and lookups for as long as the step.
- **A crypto worker thread that exits no longer cuts off every peer whose traffic it carried** until a restart.
- **Losing an interface no longer leaves its peers in the routing table** until the link-dead timeout, and a peer reachable over two interfaces is no longer redialed on the path it is not using.
- **Two BLE nodes that can each reach the other no longer fail to link when only one can dial**, and every BLE dial goes to the PSM the peer advertised ([#166](https://github.com/jmcorgan/fips/pull/166)).
- **A BLE link's MTU is reported as the link's own while a send waits on a slow L2CAP write**, so the node no longer advertises a path MTU larger than the BLE hop carries and has its peers' frames dropped (also in v0.5.4).
- **A gateway with more than about 2340 distinct mapped mesh addresses installs all of them in its mesh-source set**, which was cut short or left empty, so the forged-source drop and the local masquerade covered only some of them (also in v0.5.4).
- **TCP, Tor and Nym links no longer reset or drop on frames they should carry** between peers with different `mtu` values (also in v0.5.4).
- **A UDP peer configured by hostname resolves in the socket's own address family**, so a node on an IPv6-only carrier links to an IPv4-only peer through 464XLAT ([#204](https://github.com/jmcorgan/fips/pull/204); also in v0.5.4).
- **Spanning tree and lookups** (also in v0.5.4): a smaller root is adopted through an unmeasured peer, a loop drop takes a loop-free parent instead of making the node root, a silent new parent is dropped, and the default lookup retries no longer fall inside the transits' forward interval.
- **An app that stops a node and starts another in the same process no longer finds the old node's local sockets still answering.** The control, IPv6 adapter status and native API sockets now end with the node, so the new node can bind them. On the daemon the control and status sockets stop answering once the shutdown drain ends, so a `fipsctl` command in the last moment of a shutdown finds no socket ([#211](https://github.com/jmcorgan/fips/pull/211)).
- **Packages**: on macOS a package upgrade no longer leaves the daemon without UDP ([#199](https://github.com/jmcorgan/fips/pull/199)) and the log no longer grows without bound; on Windows stopping the TUN no longer hangs; and (also in v0.5.4) on FreeBSD and Debian the upgrade defects described above are fixed.
- **Control output** (also in v0.5.4): `fipsctl probe` no longer leaves the other node a one-sided session, and `show_tree` reports `distance_to_us` as `null` rather than 18446744073709551615 for a peer under another root.
- **Identity** (also in v0.5.4): a start that changes the node's identity says so ([#187](https://github.com/jmcorgan/fips/pull/187)), and a node takes a peer's npub in any letter case. New in v0.6.0: the hosts file keeps its names when a read fails.

## Compatibility

v0.6.0 adds three link message types, `PathProbe`, `PathAck` and `PathClose` (`0x52` to `0x54`), defined in `crates/fips-core/src/proto/path/wire.rs`. A v0.5.x node discards a link message type it does not know. The other files that define FIPS's frames and messages, now under `crates/fips-core/src/` (the seven `proto/*/wire.rs` files, `proto/codec.rs`, `identity/encoding.rs` and `noise/`) and `crates/fips/src/native/client/codec.rs`, change no encoding since v0.5.3 (`git diff v0.5.3:src/<file> v0.6.0:crates/fips-core/src/<file>` for each). What they do differently is accept less: a session message or routing signal with a reserved bit set, or a length that disagrees with the message, is refused; npub decoding accepts any case and only the NIP-19 form; a `FilterAnnounce` with a hash count other than 5 is refused; and msg2 is read with one Diffie-Hellman operation fewer and the same keys. FIPS senders already conform. That diff does not cover encoders and parsers elsewhere, such as the FMP and FSP state machines, transport framing, mDNS records and Nostr event content.

**Provisional.** Behavioral compatibility rests on the mixed-version run at the release commit, which is still to come. A mixed-version run before the release ran a v0.6.0 development build against v0.5.3 and against the v0.5.4 maintenance line: all 13 runs passed and no link between the versions was lost.

Changes in what a node does with an older peer:

- **Only `0x52` probes reach a v0.5.x peer**, as described under "Before you upgrade". In the run above they arrived as 27-byte link messages and were dropped as an unknown type; nothing reached the second interfaces.
- **A link rekey interval below 45 s runs at 45 s**, so a v0.6.0 node never starts a rekey a v0.5.0 to v0.5.2 peer would take for a fresh dial; an older peer with a shorter interval still starts its own rekeys, and the v0.6.0 node answers them.
- **A UDP datagram of up to 1357 bytes fits a v0.5.3 peer's receive buffer at the old default MTU** (also in v0.5.4). A TCP, Tor or Nym receiver on v0.6.0 accepts frames up to 65535 bytes whatever its own `mtu`.
- **A v0.5.x node that dials a v0.6.0 node over UDP and a second transport at once** no longer loses the link about every 90 s.
- **A peer on v0.5.0 to v0.5.3 whose end-to-end handshake crosses this node's** settles on the same session unless the first three copies of its last message are lost; the two ends then stay on different keys until a rekey repairs them.

## Known limitations

- **An honest tree child can be refused as an echo.** The bloom check that refuses a child announcing back a filter this node sent it compares with the last four filters sent, so after a large failover a child whose real subtree covers most of an earlier filter is refused, and the node keeps the child's old filter until three more filters have been sent to it and the child announces again. Lookups from the parent's side for nodes in the moved region can miss meanwhile. This was reproduced in a node test; how often a live mesh reaches it is not known. `node.bloom.child_echo_threshold` at 1.0 or above turns the check off.
- **On macOS an interface-bound UDP instance also receives datagrams that arrived on other interfaces**, because macOS binds egress only. This is the binding's documented scope there, read in the code; a reply may leave by a different interface than the one a datagram arrived on.
- **A FIPS upload from macOS over the Ethernet transport on Wi-Fi was reported to build seconds of queue**, delaying other traffic in the tunnel behind it. This rests on one field report and has not been reproduced.
- **One path carries traffic at a time.** Multipath does not aggregate paths.
- **On macOS a native API client must not pipeline `connect` or `listen` commands on one setup connection**: any reply but the last can lose its descriptor before the client reads it. Send one setup command per connection, as the Rust client does, or read each reply before sending the next; the native API reference says so (also in v0.5.4).
- **One origin's lookups for a target can still hold back other origins' lookups for it** where they arrive over the same link, for the forward interval. Closing this needs an authenticated origin, which changes the wire format.
- **The number of forged msg2s a node reads during a first dial is not limited**, though each costs one Diffie-Hellman operation.
- **Port forwards are open to every mesh peer by default.** On Linux, restrict them with the packaged firewall's `forward` chain, following the [documented recipe](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/deploy-gateway.md#compose-with-the-mesh-firewall); on OpenWrt, with fw4 rules with `src fips`.
- **The `fips0` firewall does not see the native datagram API.** Native datagrams never pass through the TUN, so the packaged `inet fips` table neither filters nor counts them, and a flow arriving on a held port is accepted from any node with a session. A program that serves only some nodes checks each flow's `peer_addr()` itself ([security reference](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/reference/security.md#native-datagram-api)).
- **On an IPv6-only network without 464XLAT**, a UDP transport bound to `0.0.0.0` cannot reach an IPv4-only peer; bind it to `[::]`.
- **Where the narrow link is beyond the node's own transport**, oversized packets sent before its `MtuExceeded` arrives are still lost there; later ones are fragmented.
- **A burst of many new `.fips` names at a gateway where `ip -6 neigh` is slow** gets `SERVFAIL` for names beyond about the first 30; a repeat query answers once their entries are in.

## Removed

- **`node.rekey.enabled`**, deprecated in v0.5.3: no setting stops a node rekeying. A config that sets it loads with a warning.
- **`node.tick_interval_secs`**: the maintenance tick runs once a second. A config that sets it loads with a warning.
- **`node.identity.nsec`**: the key lives only in `fips.key`, and a config that sets it is refused.
- **`gateway.conntrack.*`**, deprecated in v0.5.4: a config that sets it loads, and the gateway warns naming each key.
- **Windows `\etc\fips`**: no file there is read, as v0.5.3 announced.
- **Logging**: the `nostr notification channel lagged; advert events dropped` warning is gone, and the default log filter no longer names `nostr_relay_pool`.
- **Library**: items removed from the public API are listed in the [migration guide](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/migrate-an-embedder-to-v0.6.md).

## Upgrade notes

The checks under "Before you upgrade" come first; a configuration v0.6.0 refuses stops the daemon at its first start after the upgrade. The [upgrade table](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/reference/packages.md#upgrading-a-packaged-node) gives each format's command, what happens to the running daemon and what to do afterwards.

**OpenWrt.** Copy the package to `/tmp` on the router. On OpenWrt 25 and later run `apk add --allow-untrusted /tmp/fips_v<version>_<arch>.apk`; on 24.10 and earlier run `opkg install /tmp/fips_v<version>_<arch>.ipk`. If opkg fails with `prerm script for package "fips" failed`, run `rm -rf /tmp/fips-prerm-upgrade && touch /tmp/fips-prerm-upgrade` as root and install again. If a gateway you turned off with `stop` and `disable` left its address on the LAN, delete `network.lan.ip6addr` by hand. A kept `/etc/fips/fips.yaml` needs `optional: true` on any radio transport block a v0.5.x setup script uncommented ([kept transport blocks](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#kept-transport-blocks-need-optional-true)). **The old prefix's routes**: a router upgraded without `gateway.global_prefix` loses `2001:2:f1b5::1/64`, but a LAN client can keep an address in `2001:2:f1b5::/64`, one with a DHCPv6 lease until the lease ends (about 12 hours at OpenWrt's default) and on 23.05 and 22.03 one that missed the withdrawal until its link drops. So that such a client's connections from the address fail at once instead of hanging, the gateway's first start after the upgrade adds two routes, `network.fips_old_prefix` and `network.fips_old_prefix_src`, which are removed at the first start seven days later, when you set `gateway.global_prefix: true`, or when you turn the gateway off; you can delete them sooner once devices have renewed their addresses ([the old prefix's routes](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#the-old-prefixs-routes)). Installing this release gives back to root most of the files and directories an earlier `.ipk` left owned by uid 1001; `find / -xdev -user 1001` lists the rest ([file owners](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#file-owners-from-an-earlier-ipk)). See also [Upgrading](https://github.com/jmcorgan/fips/blob/v0.6.0/packaging/openwrt-ipk/README.md#upgrading) in the package README.

**Debian and Ubuntu.** `sudo apt install ./fips_0.6.0_<arch>.deb`, with `amd64` or `arm64` in place of `<arch>`. A configuration the new daemon refuses fails the package upgrade itself, so make the checks first. If you masked `fips-dns.service` for the v0.5.3 upgrade, unmask and enable it afterwards. If you kept an edited `fips.nft`, merge the packaged file to get the `forward` chain.

**Fedora and RHEL.** Install `fips-mesh` with `sudo dnf install ./fips-mesh-<version>-<release>.<arch>.rpm`. It is new in this release, so there is nothing to upgrade from.

**Arch Linux.** pacman does not restart services: after the AUR package updates, run `systemctl restart fips.service`, and `systemctl restart fips-gateway.service` if you run the gateway. A kept `fips.nft` gets the new file beside it as `fips.nft.pacnew`.

**systemd tarball.** `install.sh` keeps an existing `/etc/fips/fips.yaml` and `/etc/fips/fips.nft`, writes the new versions beside them as `.template` files, and starts again the services that were running.

**FreeBSD.** `pkg install ./fips-0.6.0-freebsd-amd64.pkg`, then `service fips restart` and, if you use it, `service fips_dns restart`. The upgrade from 0.5.3 stops the daemon, as 0.5.3's own scripts do; later upgrades leave the old daemon running until the restart. See the [FreeBSD packaging README](https://github.com/jmcorgan/fips/blob/v0.6.0/packaging/freebsd/README.md).

**pfSense.** Install with `pkg install ./<file>.pkg`, not `pkg add`. It is new in this release. See the [pfSense packaging README](https://github.com/jmcorgan/fips/blob/v0.6.0/packaging/pfsense/README.md) for firmware upgrades.

**Windows.** Move any files under `\etc\fips` into `C:\ProgramData\fips` first. Then, from the folder of the unpacked new ZIP, in an elevated PowerShell: `sc.exe stop fips`, `powershell -ExecutionPolicy Bypass -File .\install-service.ps1`, and `sc.exe start fips`.

**macOS.** Install the new `.pkg`. The installer waits for the old daemon and BLE agent to exit, installs the BLE LaunchAgent and loads it in every logged-in GUI session, and adds the console user to group `fips`; a user newly added to the group may need to log out and back in before the agent reaches the daemon. The existing log rolls to `fips.log.1` on the first write.

**NixOS.** The service refuses to start until `fips.yaml`, `fips.key` and `fips.pub` are moved from `/var/lib/fips` to `/etc/fips`, so copy them across before or straight after the switch, as [the upgrade guide](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/upgrade-a-node-to-v0.6.md#nixos-state-moved-from-varlibfips-to-etcfips) shows; there is no automatic migration. If you move to `services.fips.settings` at the same time, copy only `fips.key` and `fips.pub`. Point `inputs.fips.url` at `github:jmcorgan/fips/v0.6.0`, then run `nix flake update fips` and `nixos-rebuild switch`. Set `services.resolved.enable = true` if the host relied on the module to turn systemd-resolved on. Remove `/var/lib/fips` once the node runs with its old npub.

**Gateway.** Delete any `gateway.conntrack` settings. A resolver on the gateway host that forwards `.fips` to the listener through the TUN's address must use a loopback or LAN address instead. Scripts that read `show_mappings` must use `mesh_addr`.

**Embedders.** Follow the [migration guide](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/migrate-an-embedder-to-v0.6.md). A path dependency on a local checkout names its `crates/fips` directory.

**Rolling upgrade.** No coordination is needed. Upgrade nodes in any order; a v0.6.0 node and a v0.5.x node keep their link on one path.

## Dependencies

**Provisional.** The Nostr client moves to `nostr-sdk` 0.45 and `nostr` 0.45, from 0.44. That clears three advisories against crates only the 0.44 client pulled in: RUSTSEC-2026-0243 (`nostr-relay-pool` is unmaintained), RUSTSEC-2024-0384 (`instant` is unmaintained) and RUSTSEC-2026-0253 (a use-after-free in `lru` 0.16's `LruCache::pop`). It brings in `heapless` 0.8.0, against which `cargo audit` reports nine unsoundness advisories; they do not apply, because its only user, `faster-hex`, uses it only when built without `alloc`, and `nostr` builds it with `alloc`. The lockfile also moves `negentropy`, `rustls-webpki`, `webpki-roots`, `serde_json`, `url` and `ctutils` past the RustSec advisories against their earlier versions, and `pin-project-lite` past a yanked release (also in v0.5.4). `fips-gateway` no longer uses the `rustables` crate, so it and the eleven packages only it brought in, the `bindgen` build chain among them, leave the lockfile, and `mdns-sd` moves from 0.20 to 0.22 (both also in v0.5.4). The dependency update and advisory check run before the release, and this section will list their result then.

## What was measured and what was not

**Provisional.** This section is completed at the release from the release's own test runs. Recorded so far:

- The mixed-version run described under Compatibility, before the release. In it, `0x53` and `0x54` never reached an older node; reading the code, they take the same unknown-type path as `0x52`.
- The multipath path-switch timings in the changelog come from tests, and the macOS Ethernet throughput figures from one Wi-Fi link to a Mac.
- BLE from a Mac was run on hardware against Android only.
- The NixOS seed fix was checked by running the module's start script, not on a NixOS system. The NixOS module's VM test (`nix flake check`, two VMs) passed on the module as it landed; GitHub CI does not run it.
- Throughput against v0.5.3, before the release: one TCP flow through `fips0` (iperf3, 20 s runs) between two nodes in Docker containers on one otherwise idle bare-metal Linux host with a 10-core Intel CPU, over the UDP transport at a 1472-byte MTU, medians of 8 runs in each direction. A development build moved 0.63 to 0.65 of what v0.5.3 moved (947 and 985 Mbit/s against 1513 and 1525); with the three changes that cut per-frame work (the changelog's IPv6 adapter and TUN section), it moved 1.19 times v0.5.3 (1795 and 1806 Mbit/s). The builds measured left out one yield in the node's receive loop, which an earlier comparison on the same host found to make no difference beyond 3%. Other hosts, real network interfaces and paths through transit nodes were not measured.

**Not measured when this was written:** whether the OpenWrt packages still need `kmod-br-netfilter`, which ships as in v0.5.3; BLE between a Mac and Linux or another Mac. No field soak or release-artifact test had been run.

## Getting v0.6.0

- **Linux x86_64 / aarch64**: `.deb`, RPM (`fips-mesh`) and tarball at the [v0.6.0 release page](https://github.com/jmcorgan/fips/releases/tag/v0.6.0).
- **Arch Linux**: `fips` from the AUR, once every package workflow for the release has finished.
- **macOS**: `.pkg` at the v0.6.0 release page.
- **Windows**: ZIP at the v0.6.0 release page.
- **FreeBSD (x86_64)**: `.pkg` at the v0.6.0 release page.
- **pfSense (Intel)**: `.pkg` for CE 2.8.1, and for CE 2.9 and Plus 26.x, at the v0.6.0 release page.
- **OpenWrt**: `.ipk` (OpenWrt 24.x and earlier) or `.apk` (OpenWrt 25+) at the v0.6.0 release page, for `aarch64_cortex-a53` and `x86_64`.
- **Rust crates**: [`fips-core`](https://crates.io/crates/fips-core) and [`fips-mesh`](https://crates.io/crates/fips-mesh) 0.6.0 on crates.io, once published at the release.
- **From source**: `cargo build --release` from a checkout of the v0.6.0 tag (Rust 1.94.1 per `rust-toolchain.toml`; on glibc Linux `libdbus-1-dev` and `pkg-config` are required build prerequisites). The binaries land in `target/`, and `cargo install --path` takes `crates/fips`.
- **Nix / NixOS**: `nix build .#fips` from a checkout of the v0.6.0 tag (see the Nix section of [`packaging/README.md`](https://github.com/jmcorgan/fips/blob/v0.6.0/packaging/README.md)).

There is no Android daemon artifact. Android is supported as an embedded crate.

v0.6.0 is the first FIPS release whose files are signed, its release candidates included; v0.5.x and earlier releases are unsigned. Every file on the release page, the checksums files and the source tarball `fips-0.6.0-source.tar.gz` with its own checksums file `checksums-source.txt` included, has a detached OpenPGP signature (`.asc`) made with the FIPS release key. [`docs/how-to/verify-downloads.md`](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/verify-downloads.md) shows how to check one, and the AUR package checks the source tarball's signature when it builds.

The full changelog lives in [`CHANGELOG.md`](https://github.com/jmcorgan/fips/blob/v0.6.0/CHANGELOG.md). The release line had 663 commits since v0.5.3 when this was written, not counting these notes (`git rev-list --count --no-merges v0.5.3..master`; provisional, recounted at the release, when the count includes the notes and version commits). Issues and discussion at [github.com/jmcorgan/fips](https://github.com/jmcorgan/fips). Security reports have a private channel; see [`SECURITY.md`](https://github.com/jmcorgan/fips/blob/v0.6.0/SECURITY.md).

## Contributors

Thanks to everyone who contributed code, packaging work, bug reports, or reviews to this release.

- [@jmcorgan](https://github.com/jmcorgan) (Johnathan Corgan): release shepherd; multipath, the rekey, handshake and settlement work, the Nostr rewrite, the `fips-core` crate, the IPv6 adapter split, the security fixes, the platform and package fixes, and the documentation.
- [@Origami74](https://github.com/Origami74) (Arjen): dynamic interface binding for the Ethernet transport, with interface presence in `fipsctl` and `fipstop` and the OpenWrt radio transports shipped enabled and optional ([#147](https://github.com/jmcorgan/fips/pull/147), landed as `abe3f0b4` and the commits around it); binding a UDP instance to one interface (`f0553d6a`); the CoreBluetooth backend and the login-session agent for BLE on macOS ([#178](https://github.com/jmcorgan/fips/pull/178), `58eae46c` and `d208a9db`); the daemon's own log rolling ([#177](https://github.com/jmcorgan/fips/pull/177), `62994c14`); BLE link arbitration and the advertised PSM ([#166](https://github.com/jmcorgan/fips/pull/166), `0e4f5feb`); holding a timed-out dial's address as a path candidate ([#200](https://github.com/jmcorgan/fips/pull/200), `b3f5341c`); waiting for the old daemon in the macOS package ([#199](https://github.com/jmcorgan/fips/pull/199), `65a86db8`); the macOS BPF kernel drop count ([#203](https://github.com/jmcorgan/fips/pull/203), `7f74623b`); the L2CAP PSM leak across macOS Bluetooth power cycles ([#192](https://github.com/jmcorgan/fips/pull/192), `07d57f92`); keeping the receive loop `Send` ([#208](https://github.com/jmcorgan/fips/pull/208), `832aca08`); ending a node's local sockets with the node, so an app can stop one node and start another in the same process ([#211](https://github.com/jmcorgan/fips/pull/211), `b2fbad2e`); reported the interface recreate, roamed redial and two-interface path issues ([#125](https://github.com/jmcorgan/fips/issues/125), [#130](https://github.com/jmcorgan/fips/issues/130), [#143](https://github.com/jmcorgan/fips/issues/143)); and, also in v0.5.4, the identity-change log ([#187](https://github.com/jmcorgan/fips/pull/187), `7c7722da`), the macOS BPF buffer ([#202](https://github.com/jmcorgan/fips/pull/202), `000a4b75`), the mDNS address families ([#207](https://github.com/jmcorgan/fips/pull/207), `9e3f0e30`), the BLE dial backoff ([#210](https://github.com/jmcorgan/fips/pull/210), `1396405e`), LAN mDNS on macOS after a network change ([#219](https://github.com/jmcorgan/fips/pull/219), `5d53ea9f`), the AUR `check()` on `HZ=300` kernels ([#197](https://github.com/jmcorgan/fips/pull/197), `30566365`) and the AUR tooling install in CI ([#201](https://github.com/jmcorgan/fips/pull/201), `5d0c0c38`).
- [@fr34aky](https://github.com/fr34aky): the pfSense package, with its CI build, install smoke test and release assets ([#153](https://github.com/jmcorgan/fips/pull/153), landed as `429d7773`; [#159](https://github.com/jmcorgan/fips/pull/159), `eb169ba4`; [#160](https://github.com/jmcorgan/fips/pull/160), `69a512f7`; [#161](https://github.com/jmcorgan/fips/pull/161), `0717d27f`; [#162](https://github.com/jmcorgan/fips/pull/162), `66c96386`); re-pinning connected UDP sockets on a medium change and the per-peer change detection ([#144](https://github.com/jmcorgan/fips/pull/144), `b922568d`; [#148](https://github.com/jmcorgan/fips/pull/148), `957e05b2` and the commits around it); the embedder push into the detector ([#164](https://github.com/jmcorgan/fips/pull/164), `f9da388b`); taking the stream write off the caller's task ([#150](https://github.com/jmcorgan/fips/pull/150), `813c50bb`); the medium-change test subnets ([#149](https://github.com/jmcorgan/fips/pull/149), `eaca285a`); reported the pinned UDP socket, Android interface read, embedder push and FreeBSD 16 builder issues ([#142](https://github.com/jmcorgan/fips/issues/142), [#145](https://github.com/jmcorgan/fips/issues/145), [#146](https://github.com/jmcorgan/fips/issues/146), [#157](https://github.com/jmcorgan/fips/issues/157)); and, also in v0.5.4, resolving a UDP peer's hostname in the socket's own address family ([#204](https://github.com/jmcorgan/fips/pull/204), `e25e8611`).
- [@glima](https://github.com/glima) (Gustavo Lima Chaves): the RPM package for Fedora and RHEL and its install test ([#165](https://github.com/jmcorgan/fips/pull/165), landed as `17ca52e6`; [#168](https://github.com/jmcorgan/fips/pull/168), `92b431c3` and `e34618cb`).
- [@jurraca](https://github.com/jurraca): the NixOS module brought level with the other Linux packages, with state in `/etc/fips`, declarative settings and identity, the systemd-resolved drop-in, the `fips0` firewall baseline, the CLI on `PATH` and a NixOS VM test ([#226](https://github.com/jmcorgan/fips/pull/226), landed as `f24024af` to `63ff6b19`).
- [@mmalmi](https://github.com/mmalmi) (Martti Malmi): allocation-free transport address clones ([#173](https://github.com/jmcorgan/fips/pull/173), landed as `83cb0b49`) and reusing the identity context for tree declaration verification ([#196](https://github.com/jmcorgan/fips/pull/196), `f46f73d5`).
- [@btcforplebs](https://github.com/btcforplebs) (Logen): reported that a peer with `auto_reconnect: false` was redialed forever ([#212](https://github.com/jmcorgan/fips/issues/212); also in v0.5.4), and gated two Linux-only test imports so clippy passes on macOS ([#223](https://github.com/jmcorgan/fips/pull/223), landed as `6e44e88b`).

<!-- markdownlint-disable-file MD013 -->
