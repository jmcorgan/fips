# FIPS Mesh-Interface Security

This document describes the threat model and design rationale for the
operator-facing security posture of the `fips0` mesh interface on Linux
and on OpenWrt. On a general Linux host, the default-deny nftables
baseline shipped as `/etc/fips/fips.nft` is the artifact discussed
below; for the operator activation steps and drop-in extension recipes,
see [enable-mesh-firewall.md](../how-to/enable-mesh-firewall.md).

There, the baseline is a documented configuration file, not an
auto-loaded package side-effect. Activation is an explicit one-liner.
The rationale for that design follows. OpenWrt is different: the router
already runs a zone firewall, and the package gives `fips0` a
default-deny zone of its own at install (see
[OpenWrt: a zone, set up at install](#openwrt-a-zone-set-up-at-install)).

Two later sections go beyond the mesh interface:
[which networks a link may use](#multipath-and-privacy), and
[which local accounts can control the daemon](#local-trust-boundary).

## Threat Model for `fips0`

The mesh is a flat layer-3 segment. Every mesh node that can route to
you can deliver packets to your `fips0` address — your direct peers
forward traffic from non-peer mesh nodes onto your `fips0` the same
way any router forwards transit traffic. Identity on the mesh is the
originating node's npub — the FMP link layer authenticates direct
peers with Noise IK and the FSP session layer authenticates session
endpoints with Noise XK — but identity is **not** authorization.
Knowing who sent a packet does not, by itself, decide whether the
local host should accept it.

That means: any service on a mesh host that binds to a wildcard
address (`0.0.0.0`, `[::]`, or any IPv6 address that includes the
`fips0` interface in its scope) is reachable from every mesh node
that can route to you by default, not only from your direct peers.
There is no NAT, no perimeter firewall, no "local-only" address
space between you and an arbitrary mesh node. The mesh is closer
to a shared LAN than to the public internet.

Compare to the corresponding internet trust assumptions:

| Surface | Public internet | FIPS mesh (no baseline) |
|---|---|---|
| Reachability from arbitrary mesh node | Mediated by NAT, firewalls, ISPs | Direct |
| Default identity | None | Originating node's npub (authenticated) |
| Default authorization | None | None |
| Accidental exposure cost | Low (NAT hides you) | High (every mesh node sees you) |

The third row is the gap this document closes. The default-deny
baseline removes "accidental exposure" from the failure modes an
operator has to think about.

## The Default-Deny Baseline

The shipped baseline is `/etc/fips/fips.nft`. It defines a single
nftables table, `inet fips`, with two chains: `inbound`, hooked at
`input`, and `forward`, hooked at `forward`. The `inbound` chain:

1. Returns immediately for any packet not arriving on `fips0`. This
   makes the table a no-op for every other interface — Docker, Tor,
   the host's main filter table, OPNsense, anything.
2. Accepts packets that conntrack identifies as `established` or
   `related`. Replies to outbound flows initiated from the mesh host
   come back; ICMPv6 errors related to existing flows (Packet Too
   Big, Destination Unreachable) come back.
3. Accepts ICMPv6 echo-request, so `ping6` reachability tests work.
4. Includes operator drop-ins from `/etc/fips/fips.d/*.nft`. An empty
   directory is fine — the include glob simply matches nothing.
5. Falls through to `counter drop`. Every dropped packet increments
   the counter, visible via `nft list table inet fips`.

The `forward` chain sees fips-gateway's port forwards, which the
gateway rewrites to a LAN target before routing, so they never reach
`input`. It returns for anything not arriving on `fips0`, accepts
`established` and `related` packets, includes operator drop-ins from
`/etc/fips/fips.d/forward/*.nft`, and then accepts port-forwarded
connections with a counter. A port forward is already an explicit
operator action, so it stays open to the mesh until a drop-in
restricts it to chosen mesh addresses.

Outbound from `fips0` is unrestricted. The baseline is concerned only
with what the mesh host accepts, not what it sends.

The file belongs to the operator once installed. The `.deb`, the RPM and
the Arch package each mark `/etc/fips/fips.nft` as a configuration file,
and the tarball's installer never replaces an existing one, so your edits
survive an upgrade. The cost is that a changed baseline does not reach a
file you edited: dpkg asks which to keep, the others put the new file
beside yours, and you
[merge it](../how-to/enable-mesh-firewall.md#merge-a-new-baseline-after-an-upgrade).
NixOS is the exception. Its module loads the baseline from the package, so
an upgrade always brings the new one, and your own rules go in the module's
options.

The canonical artifact is the file itself; read it for the inline
documentation that the rest of this document references.

## Why no auto-load on package install

On a general Linux host, the `postinst` script does **not** enable
`fips-firewall.service`. This is deliberate. Quietly mutating host
firewall state on package install is hostile on every axis that
matters: it surprises operators
who already have their own nftables ruleset, it can collide with
podman/Docker/OPNsense integrations even though the early-return
makes it technically safe, and it converts an explicit security
decision into an invisible one. The mesh-interface filter belongs to
the operator, not to the package's `postinst`.

The activation gesture is one short, well-formed command. The
rationale is documented in the file's inline header and in this
document. That is enough; auto-loading would trade discoverability
for no real gain.

## OpenWrt: a zone, set up at install

A router is different. It already runs a zone firewall (fw4), every
interface is expected to sit in a zone, and an interface left out of
every zone meets the firewall's default policy, which accepts input on
stock OpenWrt 22.03. So the OpenWrt package does configure the firewall
at install: it gives `fips0` a zone of its own, `fips`, with the inbound
posture `fips.nft` gives a Linux host, expressed in fw4's terms. Unlike
`fips.nft`, whose forward chain filters only port forwards arriving
from the mesh, the zone also governs forwarding into the mesh.

- Inbound connections from FIPS peers to the router are refused (input
  REJECT, where `fips.nft` drops), except replies to the router's own
  connections, related ICMPv6, echo-request, and fips-gateway's port
  forwards.
- Outbound traffic from the router into the mesh is unrestricted
  (output ACCEPT).
- Forwarding into the mesh is allowed from the `lan` zone, which is the
  gateway's path, and from any zone the operator gives a forwarding to
  `fips`. OpenWrt's stock rules also accept ICMPv6 from `wan` into every
  zone; a second packaged include refuses it into `fips0`. fips-gateway
  translates only traffic that arrives on its LAN interface and drops
  new traffic from its other interfaces into the mesh, so a port forward
  in another zone, whose translated flows fw4 accepts in that zone's
  forward chain, does not open the mesh to it.
- Forwarding from the mesh is refused except for the gateway's port
  forwards.

The port forwards are DNAT rules in fips-gateway's own nftables table,
so the package installs a small fw4 include that accepts them in the
zone, after the zone's own rules. A rule with `src fips` can therefore
restrict them, and opening a port to FIPS peers is likewise a `src fips`
rule; `src_ip` takes a peer's mesh address. Once created, the zone is
the operator's: the package creates it only while no zone holds `fips0`
and never rewrites it. The OpenWrt package README describes the zone
and how to change it.

If the firewall fails to reload during an upgrade, the package blocks
new connections from `fips0` in the loaded ruleset until the firewall
reloads cleanly, and says so.

## Coexistence with other firewalls

The `inet fips` table only matches packets arriving on `fips0`.
Anything else returns from the chain on the first rule. Specifically:

- **Docker / containerd** install nftables rules in the `ip` and `ip6`
  families and operate on `docker0`, `br-*`, and `veth*`
  interfaces. They do not touch `fips0`. The two tables coexist
  without interference.
- **Tor** runs in user space and does not install firewall rules. The
  baseline is independent of Tor's onion-service and SOCKS listeners.
- **OPNsense** is an upstream perimeter device. The baseline runs on
  the local host and applies only to traffic that has already reached
  the host's `fips0` interface. They do not interact.
- **The host's main `/etc/nftables.conf`** typically defines a
  separate `inet filter` table. nftables allows multiple tables in
  the same family to coexist; both run in parallel at hook
  `input`/priority 0 and the `iifname != "fips0" return` rule keeps
  the `inet fips` table from interfering with anything outside the
  mesh interface.
- **`inet fips_gateway`**, when `fips-gateway` is running, manages
  DNAT/SNAT on the LAN-facing interface to translate virtual IPs to
  mesh addresses. It is a separate concern owned by the gateway
  binary and is unrelated to this baseline. See the section below.

## Coexistence with `inet fips_gateway`

When `fips-gateway` is running, it manages a separate nftables
table, `inet fips_gateway`, containing the DNAT and masquerade rules
that translate between the gateway's virtual-IP pool and mesh
addresses on the LAN-facing interface. That table is created and
torn down by the gateway binary at runtime and is not an operator
artifact in the same sense as `inet fips`.

The two tables do not interfere:

- `inet fips` filters inbound on `fips0`.
- `inet fips_gateway` performs NAT on the LAN interface.

They operate on different interfaces and at different hook points
(`input` filter vs. `prerouting`/`postrouting` NAT). Both can be
loaded simultaneously on a gateway host, and that is the intended
deployment shape. See [fips-gateway.md](fips-gateway.md) for the
gateway table's structure.

## What the Baseline Does Not Cover

The baseline is one half of a defense-in-depth posture. It is
explicitly not:

- **Outbound filtering.** Anything the mesh host originates on
  `fips0` is unrestricted. If you need to constrain what the host
  can send to the mesh, add rules to a separate chain hooked at
  `output` — out of scope for the baseline.
- **Application-layer authorization.** The baseline decides whether
  a packet reaches a service. It does not decide whether the
  originating mesh node's npub is allowed to use that service. That
  is the application's responsibility (e.g., an `authorized_keys`
  file for SSH, an ACL in the application's configuration).
- **ACL on the mesh handshake.** The FMP Noise IK handshake
  authenticates the peer's npub and, on both inbound and outbound
  paths, consults the peer ACL (`peers.allow` / `peers.deny`) before
  promoting the connection. The ACL evaluates in TCP-Wrappers order:
  an `allow` match permits, otherwise a `deny` match rejects,
  otherwise the connection is permitted. A strict allowlist posture
  therefore requires an explicit `ALL` entry in `peers.deny`; a
  populated `peers.allow` alone does not turn the ACL into a strict
  allowlist. Mesh-level ACLs are a separate concern from the inbound
  packet filter described here; see the peer ACL section in
  [../reference/security.md](../reference/security.md).
- **The redial-loop bar.** Beside the ACL, a node bars a peer whose
  redials keep replacing its peering while none of the peer's end-to-end
  traffic can be read: the peer's session frames arrive over its own
  authenticated link, none authenticate, and the last of them arrives
  more than 5 s after the replacement, so it cannot be a frame sealed
  under the peer's old keys before a working session healed. Three such
  replacements in a row at one startup epoch, each within 10 minutes of
  the last, bar the peer: it is disconnected, and its handshakes and this
  node's dials to it are refused for 30 minutes, doubling up to 8 hours.
  Only a frame over the peer's own link counts, so a transit node cannot
  forge the evidence. An on-path attacker that blocks the peer's session
  handshakes while passing its data and forces repeated replacements can
  induce a bar; such an attacker can already drop the peer's traffic, and
  the bar extends that harm by at most its length. A second trigger bars
  a peer whose redials keep moving its link between transports, whatever
  its end-to-end traffic shows: five redial replacements in a row at one
  startup epoch, each onto a transport the replaced link was not on and
  each within 10 minutes of the last, bar the peer at the sixth, with the
  same disconnect and the same escalating bar. The transports a link is on
  are those of its paths that are live or acknowledged (its setup
  transport when it has none) and the one the peer is held at; this node's
  own dial moving the peering onto another transport changes the link and
  so counts, while a switch between a link's own paths cannot. A
  replacement on a transport the link was already on, or a redial adopted
  onto the held link, starts the count again; the peer's removal does not.
  A peer whose link holds live paths on both transports never alternates,
  and only the split-session trigger covers it. A peer whose link really
  flaps between two transports this fast is barred too, a cost the
  operator accepted. Only a redial sealed under the peer's key makes a
  replacement, so no third party can count one against the peer; an
  on-path attacker that forces the peer's failovers back and forth can
  induce a bar, extending harm it could already cause by at most the
  bar's length. `fipsctl acl unbar` clears a bar.
- **Compromised peers.** A peer whose key has been stolen or whose
  host has been taken over is, by mesh-level identity, still that
  peer. Source-address filtering in drop-ins operates on the source
  mesh address of inbound traffic regardless of whether that source
  is a direct peer or a multi-hop mesh node, and so can limit damage
  from a known-compromised mesh address; but the baseline cannot
  revoke trust on its own.

Treat the baseline as removing the "wide-open by default" failure
mode. Higher-layer authorization decisions are the operator's and
the application's, the same as on any other shared network.

## Multipath and Privacy

A link to a peer can hold paths over several transports and move between
them. FIPS encrypts the traffic on every path, but a path still shows
addresses: the peer, and the networks in between, see where the traffic
comes from and goes to. Two rules limit which paths a link may gain.

**A link never mixes anonymity classes.** There are three: clear (UDP,
TCP, Ethernet, Bluetooth), Tor and Nym. A link keeps to the class of its
first path. If a link made over Tor could gain a UDP path, it would show
the peer the address that Tor was there to hide. No setting turns this
rule off. It covers the paths of one link only. A node that also runs clear
transports uses the same npub on them, so a peer that meets it on both can
tell it is one node. A node whose addresses must stay hidden should run no
clear transport at all; see [deploy-tor-onion.md](../how-to/deploy-tor-onion.md).

**A link may mix local and Internet paths, by default.** A link that came
up over the LAN or Bluetooth can move onto the peer's Internet address, so
that a device leaving home can keep its links. From then on the networks
between the two can see that these two addresses exchange FIPS traffic,
which they could not while the link was local. Set `node.path.mix_kinds:
false` at either end if a local peering must stay local. The cost is that
the link ends when the device leaves, and has to be made again. See
[Keep a LAN peering off the Internet](../how-to/configure-multipath.md#keep-a-lan-peering-off-the-internet-with-mix_kinds).

## Local Trust Boundary

The threat model above concerns other mesh nodes. The daemon also has to
decide which accounts on its own host to trust. It usually runs as root and
holds the node's private key, so three things matter: who can open its
sockets, whom its clients are talking to, and who can write its
configuration. The exact rules are in
[Local Control Clients](../reference/security.md#local-control-clients);
this section gives the reasons.

**Who can open the sockets.** On Unix the control socket belongs to group
`fips`, and opening it is the whole test. There is no login and no
read-only level: an account in the group can read the node's state and also
connect and disconnect peers. It does not get the private key. Add to the
group only accounts you would trust to run the node. If the
[native datagram API](../reference/security.md#native-datagram-api) is
enabled, its socket has the same group, and membership then also means
sending on the mesh as this node. On a host with no `fips` group the
sockets are open only to root and to the account the daemon runs as,
because the daemon will not hand control to some other group by default.

**Whom a client is talking to.** A client finds the daemon by a path, and a
path proves nothing. `/tmp` is writable by every account, so any of them
could put a socket there first and wait for an administrator's client to
connect. Unless you name a path, root therefore uses only `/run/fips` (or
`/var/run/fips` on macOS and FreeBSD), and never falls back to
`$XDG_RUNTIME_DIR` or `/tmp` as other accounts do. It is better for a root
client to find no daemon than the wrong one. As a second guard, `fipsctl`
and `fipstop` ask the kernel which account serves the socket before they
send anything, and talk only to root, to their own user or to the `fips`
account.

**Who can write the configuration.** Whoever writes the configuration
decides what a root process does. A daemon started as root without `-c`
therefore reads only the system file. It passes over a `fips.yaml` in the
current directory or a home directory, with a warning, since another
account may be able to write there. It refuses to start on a system file
that root does not own or that any other account can write. A file named
with `-c` is read as given: naming it is the operator's decision. See
[Search Paths](../reference/configuration.md#search-paths).

**Windows is weaker here.** The local sockets are TCP ports on
`127.0.0.1`, which have no owner and no permissions. Any local user can
control the daemon, and the clients do not check who is listening. Run a
Windows node only on a host whose local users you trust with it.

## Future Work

The baseline covers Linux and OpenWrt; macOS and the cross-OS gateway
still lack one. Parallel work for those targets:

- **macOS PF baseline.** macOS uses Packet Filter (PF), inherited
  from OpenBSD. PF maps cleanly onto the same conceptual model as
  nftables: stateful inspection (`keep state` ≈ `ct state
  established,related`), default policy, anchor-based modular rule
  loading. A `packaging/macos/fips.pf` will land alongside the
  Linux baseline with the same posture: documented asset, no
  auto-load, operator opts in via launchd. The macOS interface name
  is `utunN` rather than `fips0`, so the rule template needs runtime
  substitution or a PF interface group assigned at TUN bring-up;
  this is being worked through with the macOS port.
- **Cross-OS gateway abstraction.** `fips-gateway` is currently
  Linux-only because `crates/fips/src/gateway/nat.rs` programs
  nftables directly over netfilter netlink. macOS gateway support
  requires a PF-backed equivalent behind a shared backend trait.
  This is a larger lift than the static baseline and is tracked
  separately under the same cross-OS thread.

When those land, this document will grow per-OS sections describing
each baseline's load mechanism and extension points. The threat
model and the operator-extension principle are the same on every OS;
only the filter syntax and the activation gesture differ.

## See also

- [enable-mesh-firewall.md](../how-to/enable-mesh-firewall.md) — operator
  activation steps, drop-in recipes, drop visibility and debugging
- [../reference/security.md](../reference/security.md) — consolidated
  security reference (cryptographic primitives, peer ACL format,
  filesystem permissions, default network exposures)
- [fips-gateway.md](fips-gateway.md) — `fips-gateway` service and the
  separate `inet fips_gateway` table
