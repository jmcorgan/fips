# Upgrade a Node to v0.6

For operators who run the `fips` daemon, from a package or from a
build of their own, and are moving a node from v0.5.x to v0.6.0. Each
section names one change that can stop the node starting, change what
it does, or break a script or recipe that worked on v0.5.x, and says
what to do about it. Code that uses the `fips` library crate has its
own guide: [migrate-an-embedder-to-v0.6.md](migrate-an-embedder-to-v0.6.md).

Most sections are checks of the configuration. Make them before you
upgrade: a configuration v0.6.0 refuses stops the daemon at its first
start after the upgrade, and on Debian or Ubuntu that also fails the
package upgrade itself. How each package format upgrades, and what it
does to the running daemon, is in the
[upgrade table](../reference/packages.md#upgrading-a-packaged-node).

A v0.6.0 node peers with v0.5.x nodes, so the nodes of a mesh can be
upgraded one at a time. What a v0.5.x peer sees of the new release is
under [Multipath is on by default](#multipath-is-on-by-default).

## Settings the node now refuses at start

### `node.identity.nsec`

The node's key is read only from the key file, `fips.key` beside the
config. A config file that still sets `node.identity.nsec` is refused
at start, by `fips` and by `fips-gateway`, with an error naming the file
and the key file the node would read. A null `nsec:` sets nothing and
is still accepted.

Move the key before you upgrade. Put the nsec alone on one line in
`fips.key` beside the config, with mode 0600, set
`node.identity.persistent: true`, and delete the `nsec:` line. On Linux,
for example, open a root shell with `sudo -i`, run
`(umask 077; cat > /etc/fips/fips.key)`, paste the nsec, press Enter and
then Ctrl-D, and edit `/etc/fips/fips.yaml`. The command needs the root
shell, because an ordinary user cannot write the file.

If a Debian or Ubuntu upgrade has already failed on this, or on any other
setting the node refuses, apt's output says to fix the cause but does not
name it. The reason is in `sudo journalctl -u fips`. The package is left
half-configured, so after the fix finish the upgrade:

```sh
sudo dpkg --configure -a
```

### A key file beside an ephemeral configuration

A start with `node.identity.persistent` off now refuses to start when
`fips.key` is beside the config, and leaves the key where it is. v0.5.2
to v0.5.4 moved such a key aside to `fips.key.unused` and ran as a new
identity, so a node that had lost `persistent: true` from its config
came up under a different npub and mesh address.

A node upgraded from v0.5.1 or earlier that ran with an ephemeral
identity meets this on its first start. Those releases wrote
`fips.key` on every ephemeral start, so the node has a stale key file of
its own. The OpenWrt package's default config is ephemeral, so check
routers in particular. Either delete the stale `fips.key`, or set
`node.identity.persistent: true` to run as the identity it holds. See
[persistent-identity.md](persistent-identity.md).

### `replay_window_secs` of 240 or less

The node refuses to start unless
`node.rendezvous.nostr.replay_window_secs` is greater than the Nostr
signal lifetime plus 120 s of clock-skew grace (60 s on each side).
The lifetime now runs at no less than 120 s, whatever
`signal_ttl_secs` says, so a `replay_window_secs` of 240 or less is
refused. A config that passed this check on v0.5.x only because its
`signal_ttl_secs` was below 120 is refused now. The default, 300, is
fine; raise or delete a smaller value.

### Medium-change detection and a short link-dead timeout

`node.link_dead_timeout_secs` now runs at no less than 30. A value
below 30, 0 included, runs at 30 with a warning at start naming the
key, the configured value and the value used. A node that set 1 or 2
seconds for fast failover therefore declares a silent link dead after
30 s, not after the value it was given.

Medium-change detection (`node.netmon.*`) is on by default. With it
on, the node refuses to start when eight rounds of
`node.netmon.debounce_ms` reach the link-dead timeout it runs with. At
the 30 s floor that means a `debounce_ms` of 3750 or more; the default
is 250. Lower `debounce_ms`, raise `node.link_dead_timeout_secs`, or set
`node.netmon.enabled: false`. See
[Medium-Change Detection](../reference/configuration.md#medium-change-detection-nodenetmon).

### Two Ethernet transports on one interface

Two `transports.ethernet` instances that name the same interface are
now refused when the config is loaded, whatever their `ethertype`, with
an error naming both transports and the interface. v0.5.x accepted
such a config. Give each interface one Ethernet transport. See
[bind-transports-to-interfaces.md](bind-transports-to-interfaces.md).

## Settings that were removed

`node.rekey.enabled` and `node.tick_interval_secs` are ignored, and the
daemon logs a warning naming each one at every start; delete them
from the config.

- A node that had `node.rekey.enabled: false` now rekeys, and its peers
  can see it. It starts rekeys of its own on its links and sessions
  every `node.rekey.after_secs` (120 s by default) and answers its
  peers' link rekeys instead of refusing them.
- The maintenance tick runs once a second on every node, whatever
  `node.tick_interval_secs` said.

`node.identity.nsec` is the third removed setting, and it is refused
rather than ignored; see [above](#nodeidentitynsec).

## Values that now run differently

A value outside its bound is not refused. The node runs at the bound
and logs a warning naming the key, the configured value and the value
it uses. The bounds in the first section below are new in v0.6.0. The
two changes after it shipped in v0.5.4, so they matter only to a node
upgraded from v0.5.3 or earlier.

### Bounds new in v0.6.0

Each of these is applied at start, with its warning, unless the entry
says otherwise:

- `node.link_dead_timeout_secs` runs at no less than 30; see
  [above](#medium-change-detection-and-a-short-link-dead-timeout).
- `node.cache.coord_ttl_secs` runs at no less than 300.
- `node.rendezvous.nostr.signal_ttl_secs` runs at no less than 120,
  which also decides the smallest `replay_window_secs` the node accepts;
  see [above](#replay_window_secs-of-240-or-less).
- `node.rendezvous.nostr.attempt_timeout_secs` runs at no less than 10.
- `node.rendezvous.nostr.max_concurrent_incoming_offers` runs at no less
  than 16, and `max_concurrent_offers_per_npub` at no less than 4, 0
  included.
- `node.rekey.after_secs` below 45 runs at 45 on links: 15 s of jitter
  plus the 30 s link age at which a peer answers a rekey. End-to-end
  sessions use the value as given. The warning is logged once, when the
  first link comes up.
- `node.rate_limit.handshake_timeout_secs` above 30 is kept for first
  link handshakes and for end-to-end session handshakes, and a link
  rekey attempt still ends within 30 s.

### A pinned bloom filter cap

`node.bloom.max_inbound_fpr` below 0.20, at or above 1.0, or not a
number now runs at 0.20, the default, with a warning at start. A config
that pinned it at 0.05 or 0.10 for a rolling upgrade runs at 0.20.
Delete the key.

### A pinned lookup ladder

The default `node.lookup.attempt_timeouts_secs` is now `[3, 3, 3, 6]`,
in place of `[1, 2, 4, 8]`. A config that pins a ladder keeps it. The
node warns at start when an entry other than the last is not longer
than `node.lookup.forward_min_interval_secs` (2 s by default), because
a transit that forwarded the attempt before may drop the retry. The
old `[1, 2, 4, 8]` draws that warning. Delete the key to take the new
default, or make every entry but the last at least one second longer
than the forward interval. An empty list now runs the default ladder,
and a list over 255 entries runs its first 255, each with a warning.

## Peering behaviour

### Nostr traversal configured on one side only

Under `node.rendezvous.nostr.policy` `configured_only`, the default,
and under `disabled`, a node now answers an inbound traversal offer
only from a configured peer that uses Nostr traversal: one with
`via_nostr: true`, or with a `udp` address of `nat`. An offer from any
other npub is dropped before it is answered or punched, and the node
logs `traversal offer dropped: sender is not a configured Nostr peer`
at warn, at most once a minute. On v0.5.x a node answered an offer
from any npub under every policy.

Nostr traversal now needs both nodes to list each other that way, or
the answering node to set `policy: open`, which answers every offer as
before. A peer added or removed at run time takes effect without a
restart. See [enable-nostr-discovery.md](enable-nostr-discovery.md).

### Peers with `auto_reconnect: false` are given up

A configured peer with `auto_reconnect: false` is now given up after
`node.retry.max_retries` retry rounds (5 by default), including before
its first connection, and is not redialled after a link-dead removal.
Before v0.5.4, such a peer that never connected was retried for as long
as the node ran. Set `auto_reconnect: true`, the default, for a peer that
should be retried without limit. As before, `node.retry.max_retries: 0`
turns off the retry of a failed dial round for every peer.

Since v0.5.4, retries and backoff are counted per dial round rather
than per address. A round dials up to four of the peer's addresses at
once and counts as one failure once every dial in it has failed, so a peer with
several addresses backs off at the same pace as a peer with one. See
[Retry / Backoff](../reference/configuration.md#retry--backoff-noderetry).

### Inbound TCP connections are limited per source

A TCP transport now accepts at most 8 inbound connections at once from
one source, one IPv4 address or one IPv6 /64
(`transports.tcp.max_inbound_per_source`); v0.5.x had only the overall
inbound cap. The node closes a ninth connection from that source at
once and counts it in the transport's `source_rejected` statistic. A
TCP listener behind a local proxy (sslh, stunnel, a userland port
forwarder) sees every peer arrive from the proxy's address, and a
listener with more than 8 TCP peers behind one NAT address or one /64
meets the limit too. Raise it on such a node, or set it at or above
the transport's inbound cap to turn it off. See
[TCP](../reference/configuration.md#tcp-transportstcp) in the configuration reference.

### Multipath is on by default

`node.path.enabled` defaults to `true`. A node with two paths to a peer
that also runs multipath keeps both under one link and moves between
them with no new handshake. Set `node.path.enabled: false` to keep
every link on one path; such a node discards path messages unanswered,
and its peers treat it as a node without multipath. The other
`node.path.*` settings are in
[Multipath](../reference/configuration.md#multipath-nodepath), and
[configure-multipath.md](configure-multipath.md) shows how to turn
multipath off, rank a node's transports and pin a link.

A v0.5.x peer has no multipath. The v0.6.0 node keeps its link to it
on one path. When the node holds a second address for that peer, from
any source, it sends small path probes over the link's path to learn
whether the peer can use it. The sources are the peer's entry in the
config, a runtime peer update, the peer's Nostr advert, local
discovery (an Ethernet or Bluetooth beacon, or mDNS), an address the
peer was heard from, and `fipsctl connect`. A UDP or TCP address
written as a host name, and `nat`, do not count. The v0.5.x peer
discards each probe as an unknown link message type, logged at debug.
At the default settings these probes come at most
twelve times in the first hour and six times in each hour after, while
the address is held. This was tested at the release's source content,
in Docker, in three runs against v0.5.3 and three against v0.5.4, one of
each three an hour long. Of the multipath traffic, only those probes
reached the older node, each a 27-byte link message inside the
encrypted link: six in the first five minutes and twelve in the first
hour. Nothing was sent on the second network, and `fipsctl path show`
on the v0.6.0 node listed one path for the peer. All six runs passed.
The only link lost was in the four shorter runs, where the test killed
the older node on purpose; the link came back once it was running again.

## Logs, scripts and tools

### `RUST_LOG` targets

The TUN adapter, DNS responder and ICMPv6 code log under
`fips::ipv6tun::*` instead of `fips::upper::*`; for example
`fips::upper::tun` is now `fips::ipv6tun::tun`. A few lines moved
further:

- The TCP MSS clamp's per-destination lines log as
  `fips::ipv6tun::mss`.
- The hosts-file loader logs as `fips::hosts`.
- The ICMPv6 Packet Too Big lines log as `fips::ipv6tun::icmp`, so a
  `fips::node=debug` filter no longer shows them.
- TUN and DNS start and stop log as `fips::ipv6tun::lifecycle`, so a
  filter on `fips::node::lifecycle` or `fips::node` no longer shows
  them.

A filter that names an old target still parses and matches nothing,
so the sign is missing log lines rather than an error. Update
`RUST_LOG` settings, journal searches and log-based alerts.

### Scripts that read `tun_state`

The daemon's control socket no longer answers `tun_state`, `tun_name`
and `effective_ipv6_mtu` in `show_status`, or the
`show_listening_sockets` command. The IPv6 adapter answers them on its
own status socket beside the control socket: `control-ipv6tun.sock`
beside `control.sock`, or on Windows the control port plus 2 (21212 by
default). `fipsctl` and `fipstop` read both sockets, so their output is
unchanged. A script that queries `control.sock` directly must ask the
adapter's socket for these keys. See
[IPv6 Adapter Status Socket](../reference/control-socket.md#ipv6-adapter-status-socket).

### Gateway `show_mappings`

The gateway control socket's `show_mappings` no longer carries
`node_addr`. Read `mesh_addr` instead.

### `gateway.conntrack`

The `gateway.conntrack` settings never had an effect and are now
ignored. `fips-gateway` loads a config that sets them and warns at
start naming each key. Delete the section, and set the host's
`net.netfilter.nf_conntrack_*` sysctls to change a timeout.

### Stricter requests on the local sockets

A request to the daemon's or gateway's control socket, the IPv6
adapter's status socket or the native API socket must be one JSON
object naming `command` once and `params` at most once. Its `params`,
when present and not null, must be an object with no member named
twice at any depth. Anything else is refused with
`invalid request: ...`. On the native API socket, a `params` member
that its command does not use is also refused, with
`invalid params for '<command>': ...`. `fipsctl`, `fipstop` and the
native client library already send only this form; check any script
that writes to a socket itself.

## The mesh firewall: merging a kept `fips.nft`

The packaged `fips.nft` gained a `forward` chain that polices
`fips-gateway` port forwards, which the `inbound` chain never sees. The
`.deb` and Arch packages keep a `fips.nft` you edited, and the tarball
installer keeps any existing `fips.nft`, edited or not. A host that kept
one gets the chain only after merging in the packaged file: the `.deb`
asks whether to keep yours and then writes the new one as
`fips.nft.dpkg-dist`, the Arch package writes it as `fips.nft.pacnew`,
and the tarball installer as `fips.nft.template`. A node moved from the
tarball to the RPM keeps the tarball's `fips.nft`, and the RPM writes
its own beside it as `fips.nft.rpmnew`. A file kept from v0.5.2 or
earlier also lacks the `fips_if` define, which must equal `tun.name`.
Merge, then reload with `nft -f /etc/fips/fips.nft`. See
[enable-mesh-firewall.md](enable-mesh-firewall.md).

### Debian and Ubuntu: an edited `fips.nft`

dpkg asks about an edited `/etc/fips/fips.nft` during the upgrade. The
default, N, keeps yours. Y installs the new file, and the upgrade loads
it at once if `fips-firewall` is running. The new file names `fips0`, so
on a host that renamed the TUN the firewall then stops filtering the
mesh interface: set `define fips_if` to your `tun.name` in it and run
`sudo systemctl reload fips-firewall`.

An upgrade run without a terminal, such as from a script or a
configuration management tool, cannot ask. It stops at the question with
`fips`, `fips-dns` and `fips-gateway` stopped and the package not
configured. Give the answer on the command line, with `--force-confold`
to keep your file or `--force-confnew` to take the new one:

```sh
sudo apt install -y -o Dpkg::Options::=--force-confold ./fips_0.6.0_<arch>.deb
```

`dpkg -i` takes the same two options directly. To recover an upgrade that
has already stopped at the question:

```sh
sudo dpkg --configure -a --force-confold
```

## Where the node reads its configuration

Run without `--config`, `fips` now layers `tun.enabled`, `dns.enabled`
and `node.identity.persistent` across the files on its search path as
it layers every `node` key: the last file that sets one decides it.
Before, a later file could not turn the TUN or a persistent identity
off, and a later file that did not mention `dns.enabled` turned the DNS
responder back on. If a node reads more than one config file, check
what each sets.

On Unix, `fips` or `fips-gateway` started as root without `--config`
now reads only the system config files (`/etc/fips/fips.yaml`, and on
macOS and FreeBSD also `/usr/local/etc/fips/fips.yaml`), never
`./fips.yaml`, `~/.fips.yaml` or root's user config directory. It names
each such file it skips in a warning. It refuses to start when a system
config file is not owned by root, or when its group or every user can
write it. Fix the owner with `chown root`, and the write bit with
`chmod 600` or `chmod 640`. To start a root node by hand from another
file, pass it with `-c` (`--config`). The packaged services pass
`--config` and are not affected.

## Windows: `\etc\fips` is no longer read

A Windows node no longer reads anything under `\etc\fips` on the current
drive: not `fips.yaml`, `fips.key`, `peers.allow` or `peers.deny`. The
config search's system location is now only `C:\ProgramData\fips`, still
followed by the user's config directory, `~\.fips.yaml` and
`.\fips.yaml`, and the peer lists are read only from
`C:\ProgramData\fips`. A node that ran from files there now starts on
another config, possibly as another identity, and no longer applies
those peer lists. If its only config was there, it may not start at all:
with no config file it has no transport, and the start fails with
`no operational transports`. It logs a warning at start naming each file
left there. Move the files the node needs into `C:\ProgramData\fips`
before you upgrade, then upgrade with the commands in
[Upgrading on Windows](../reference/packages.md#upgrading-on-windows),
which run `install-service.ps1` and also handle a v0.5.4 service that
does not exit when it is stopped.

## OpenWrt routers

### Restart FIPS after upgrading a gateway router

On OpenWrt 25.12, a router that runs `fips-gateway` can come up from the
upgrade without FIPS on its LAN Ethernet port. The gateway's first start
removes the old LAN prefix and reloads the network, which recreates
`br-lan`. If `br-lan` goes away at the moment the new daemon is binding
it, the `lan` transport fails to start and is not tried again. Peers
reached over raw Ethernet on the LAN are affected; peers over UDP and TCP
are not. It happened in 10 of 32 measured upgrades from v0.5.4 on 25.12,
and in none of 22 on 24.10. A fix is planned for the next maintenance
release.

After the upgrade, wait until the LAN is back, then restart the daemon
and check that the transport list includes `lan`, or the name your config
gives the transport on `br-lan`:

```sh
/etc/init.d/fips restart
fipsctl show transports
```

### Kept transport blocks need `optional: true`

The package now ships the `mesh0`, `mesh1`, `ap0` and `ap1` Ethernet
transports enabled with `optional: true`, and `fips-mesh-setup` and
`fips-ap-setup` no longer edit the transport blocks in `fips.yaml`. An
upgrade replaces an `/etc/fips/fips.yaml` that is still as the old
package installed it, which gives it the new key, and keeps one that you
or a v0.5.x setup script changed, which then lacks it. In a kept file,
the `wwan` block (`phy0-sta0`), which every v0.5.x package shipped
enabled, and each block a v0.5.x setup script uncommented have no
`optional` key and are therefore required: while such an interface is
absent the node reports itself `Degraded`, and after ten seconds it logs
an error once. `phy0-sta0` exists only while a radio is in station mode.
Add `optional: true` to `wwan` and to each such block, as in the shipped
file, and restart with `/etc/init.d/fips restart`.

On a kept config whose blocks are still commented out, the setup
scripts now say that the entry is missing instead of adding it. Copy
the block from the shipped file, with `optional: true`.

### The gateway's global prefix is opt-in

`fips-gateway` gives the LAN the address `2001:2:f1b5::1/64` only when
`fips.yaml` has `gateway.global_prefix: true`. With upstream IPv6, LAN
clients chose that unrouted address as a source and their connections
failed. A router upgraded without the key loses the address: from
v0.5.3 or v0.5.4 at the gateway's first start, from v0.5.0 to v0.5.2
during the upgrade. On a router with no upstream IPv6, Android and
Chrome clients send AAAA queries only with a global-scope address, so
they stop looking up `.fips` names until you set the key.

### The old prefix's routes

A LAN client can keep an address in `2001:2:f1b5::/64` after the
upgrade. One with a DHCPv6 lease can keep using it until the lease
ends, about 12 hours at OpenWrt's default lease time, and on OpenWrt
23.05 and 22.03 one that missed the withdrawal keeps it until its link
drops. So that such a client's connections fail at once rather than
hang, the gateway's first start without `gateway.global_prefix` after
an upgrade from v0.5.x adds two routes,
`network.fips_old_prefix` and `network.fips_old_prefix_src`. They match
only traffic from or to that prefix. They are removed at the first
start seven days later, when you set `gateway.global_prefix: true`, and
when you turn the gateway off. Once your devices have renewed their
addresses, you can delete them yourself:

```sh
uci delete network.fips_old_prefix
uci delete network.fips_old_prefix_src
uci commit network
/etc/init.d/network reload
```

The package README's gateway section has the details:
`packaging/openwrt-ipk/README.md` in the source tree.

### File owners from an earlier `.ipk`

Earlier `.ipk` packages recorded their files as owned by the account
that built them, uid 1001 for the released packages, and opkg applied
that owner to every file and directory in the package, including `/etc`,
`/etc/init.d`, `/usr`, `/usr/bin` and `/lib`. No account on a stock
OpenWrt install has uid 1001, but one later given it could take root.
Installing or upgrading to v0.6.0 sets back to root every one of them
that v0.6.0 also installs, except an `/etc/fips/fips.yaml` you edited:
opkg keeps that file, and it stays owned by uid 1001. The installation
also leaves alone the directories that only an older package carried:
`/etc/hotplug.d` and `/etc/hotplug.d/net` (v0.5.2 and earlier) and
`/etc/dnsmasq.d` (v0.5.1 and earlier) keep uid 1001. Everything on a
router from which the package was removed, and not reinstalled, keeps it
too. After installing v0.6.0, list what is left with:

```sh
find / -xdev -user 1001
```

and give each back to root with `chown root:root`.

## NixOS: state moved from `/var/lib/fips` to `/etc/fips`

The NixOS module now reads `/etc/fips/fips.yaml` and keeps `fips.key` and
`fips.pub` beside it in `/etc/fips/`, matching the other Linux packages and
`fipsctl`. Earlier revisions stored `fips.yaml`, `fips.key` and `fips.pub`
in `/var/lib/fips/`. There is no automatic migration; `fips.service`
refuses to start if `/var/lib/fips/fips.key` (or `/var/lib/fips/fips.yaml`
in seed-once mode) is present without its `/etc/fips/` counterpart.

Before or immediately after switching to v0.6.0, copy your state across:

```sh
sudo systemctl stop fips
sudo install -m 0600 -o root -g root /var/lib/fips/fips.yaml /etc/fips/fips.yaml
[ -e /var/lib/fips/fips.key ] &&
  sudo install -m 0600 -o root -g root /var/lib/fips/fips.key /etc/fips/fips.key
[ -e /var/lib/fips/fips.pub ] &&
  sudo install -m 0644 -o root -g root /var/lib/fips/fips.pub /etc/fips/fips.pub
sudo systemctl start fips
```

If the node runs the gateway (`services.fips.gateway.enable`), also run
`sudo systemctl start fips-gateway`: stopping `fips`, or a refused start
of it, leaves the gateway stopped, and starting `fips` does not start it
again.

`install` sets the owner and mode as it copies. Earlier revisions wrote
`fips.yaml` as `0664 root:fips`, writable by the `fips` group, and a copy
that keeps the old mode would carry that into `/etc/fips`; the service
also tightens a `fips.yaml` it finds in that state to `0600 root:root` at
start. The `fips.key` and `fips.pub` lines do nothing on a node that ran
without `persistent: true`, which has no key to move.

If you switch to declarative `services.fips.settings` at the same time,
copy `fips.key` and `fips.pub` only (do not copy `fips.yaml`, which is
managed by `environment.etc`). Remove `/var/lib/fips` once the node is
running with its original npub.

## NixOS: systemd-resolved is no longer turned on

With `services.fips.dns.enable`, on by default, the v0.5.x module turned
systemd-resolved on. The v0.6.0 module does not. It installs a
systemd-resolved drop-in that routes `.fips` to the responder on
`[::1]:5354` (a `dns-delegate` drop-in on systemd 258 and later, a
`resolved.conf.d` drop-in before that), and the drop-in takes effect only
where systemd-resolved runs. Evaluation warns while
`services.fips.dns.enable` is on and `services.resolved.enable` is off.
If the host relied on the module to turn systemd-resolved on, set
`services.resolved.enable = true`. Otherwise forward the `fips` zone to
`[::1]:5354` in your own resolver and set
`services.fips.dns.enable = false`.

## Upgrade the package

With the checks above made, upgrade with your platform's package
manager. The [upgrade table](../reference/packages.md#upgrading-a-packaged-node)
gives the command for each format, what happens to the running
daemon, and what to do afterwards.
