# Deploy a `fips-gateway` on an OpenWrt AP

In every other tutorial in this set you put FIPS *on* the host that
needs to talk to the mesh. This one is the exception. Here you stand
up a `fips-gateway` on an OpenWrt access point so the unmodified LAN
behind it — phones, laptops, smart-home gear — can reach mesh
destinations by `<npub>.fips` without any FIPS software of their own,
and so a service running on a LAN box can be exposed to mesh peers
through a port forward. Two halves, one binary, one config.

This is **advanced** material. It assumes you have already worked
through [join-the-test-mesh](join-the-test-mesh.md) on some other
machine, you understand what `<npub>.fips` means, and now you want to
fold an existing LAN into the mesh from the edge router rather than
installing FIPS on every device. The whole exercise should take about
forty-five minutes.

## What you'll build

```text
   ┌──────────────────────────────────────────────────────────────┐
   │  OpenWrt access point                                        │
   │                                                              │
   │   br-lan        ┌──────────────┐   fips0   ┌──────────────┐  │
   │   (LAN side) ◀──│ fips-gateway │──────────▶│ fips daemon  │  │
   │                 │  (service)   │           │              │──┼─▶  mesh
   │                 │              │  fd97:..  │  fd97:..     │  │
   │                 │  fd01::/112  │           │              │  │
   │                 │  pool        │           │              │  │
   │                 └──────┬───────┘           └──────────────┘  │
   │                        │                                     │
   │                        ▼                                     │
   │                  nftables NAT                                │
   │                  (inet fips_gateway)                         │
   └─────────────────┬────────────────────────────────────────────┘
                     │ br-lan
                     ▼
   ┌──────────────────────────────────────────────┐
   │  LAN clients (phones, laptops, smart-home)   │
   │                                              │
   │  no FIPS install — just IPv6 + DNS           │
   │   ▲                                          │
   │   │  curl http://test-us01.fips/             │
   │   └────── DNS to dnsmasq ──▶ gateway DNS     │
   │                                              │
   └──────────────────────────────────────────────┘
```

By the end you will have:

- An OpenWrt AP whose LAN clients can fetch `http://test-us01.fips/`
  with no FIPS software installed on them.
- An inbound port forward exposing one LAN service to the mesh as
  `<your-gateway-npub>.fips:<port>`.
- An understanding of which LAN-side glue OpenWrt automates for you
  (DNS forwarding, default route, IPv6 prefix) and which the operator owns
  (port forwards, mesh firewall).

## Why an OpenWrt AP

The gateway has very specific dependencies on the box it runs on. It
needs to own DNS for the LAN, it needs to advertise an IPv6 route to
the LAN, it needs a stable LAN-side interface, and it needs to be the
default IPv6 router for the segment. An OpenWrt-based access point
already does all of those things — it runs `dnsmasq`, it runs
`odhcpd` for IPv6 RA, it owns `br-lan`, and clients are already using
it as their gateway. The OpenWrt ipk leans into that: the `gateway:`
block in `/etc/fips/fips.yaml` is pre-populated, and the
`/etc/init.d/fips-gateway` init script wires up the LAN-side glue
automatically when you start the service.

On a non-OpenWrt host the same integration is manual; that path is
covered by [../how-to/deploy-gateway.md](../how-to/deploy-gateway.md).

## Prerequisites

- An OpenWrt 25.12 AP, the release OpenWrt currently supports, serving
  DHCP and DNS to a wired or wireless LAN segment. 22.03 to 24.10 are
  best-effort: the package is still built for them, but OpenWrt no longer
  supports them.
- The FIPS package (`.apk` on 25.12, `.ipk` on 24.10 and earlier)
  installed and a working FIPS daemon on the AP. If you
  haven't done that yet, follow
  [../../packaging/openwrt-ipk/README.md](../../packaging/openwrt-ipk/README.md)
  for the install, then come back here.
- The AP joined to the mesh — at least one healthy peer link. If it
  isn't, work through [join-the-test-mesh](join-the-test-mesh.md) on
  the AP first.
- Root SSH to the AP. Every command in this tutorial runs on the AP.
- A LAN client (phone, laptop) to test the outbound half from.

## Step 1: Verify the FIPS daemon is up

Confirm the daemon is running, the TUN is up, and at least one mesh
peer is reachable:

```sh
service fips status
ip -6 addr show fips0
fipsctl show peers
```

You should see:

- `service fips status` reports `running`.
- `fips0` exists and has one `inet6 fd...` address. That is the
  AP's mesh-side identity.
- `fipsctl show peers` lists at least one peer whose `connectivity`
  reads `connected`.

Confirm the AP can resolve a known mesh node by name:

```sh
ping6 -c 2 test-us01.fips
```

If any of these fail, fix the daemon side first — the gateway is a
separate service that runs alongside a working daemon, not a
substitute for one.

## Step 2: Inspect the pre-populated gateway config

The OpenWrt ipk ships `/etc/fips/fips.yaml` with the `gateway:` block
already filled in. View the relevant section:

```sh
sed -n '/^gateway:/,$p' /etc/fips/fips.yaml
```

You will see roughly:

```yaml
gateway:
  enabled: true
  pool: "fd01::/112"            # virtual IP range (up to 65535 addresses)
  lan_interface: "br-lan"       # LAN-facing interface for proxy NDP
  dns:
    # listen: "[::1]:5365"   # the default; the init script points dnsmasq at this port
    upstream: "[::1]:5354"      # FIPS daemon DNS resolver (matches daemon default)
    ttl: 60                     # DNS TTL and mapping lifetime (seconds)
  pool_grace_period: 60         # seconds after last session before reclaiming
```

Three things to notice:

- `pool: "fd01::/112"` — the virtual-IP CIDR the gateway hands out
  to LAN clients. 65 535 usable addresses, the most the pool uses;
  the gateway holds at most 1000 live mappings at once. Pick a
  different `fdXX::/N` prefix if `fd01::/112` collides with anything
  on your network.
- `lan_interface: "br-lan"` — the OpenWrt LAN bridge. The gateway
  installs proxy-NDP entries on this interface so LAN clients can
  ARP-equivalent for pool addresses.
- `dns.listen`, commented out — the gateway's DNS bind, left at its
  default `[::1]:5365`, IPv6 loopback only. dnsmasq, which owns LAN
  port 53, forwards `.fips` queries to it. The init script reads
  `gateway.dns.listen` and points dnsmasq at whatever port it sets;
  you don't bind to a LAN address yourself. It takes only the port and
  always uses `::1`, so do not set a LAN address here (see
  [the package README](../../packaging/openwrt-ipk/README.md#outbound-lan-gateway-optional)).

For the full reference, see
[../reference/configuration.md § Gateway](../reference/configuration.md#gateway-gateway).

## Step 3: Enable and start fips-gateway

The service is shipped disabled — enable it once and start it:

```sh
service fips-gateway enable
service fips-gateway start
```

Behind that single command, the init script
(`/etc/init.d/fips-gateway`) does six things:

1. **Loads gateway sysctls.** `net.ipv6.conf.all.proxy_ndp=1` and
   `net.ipv6.conf.all.forwarding=1` from
   `/etc/sysctl.d/fips-gateway.conf`.
2. **Reconfigures dnsmasq via UCI** so `.fips` queries arriving at
   the LAN's port 53 are forwarded to the gateway's loopback
   listener on port 5365 instead of going straight to the daemon's
   resolver on port 5354. (Dnsmasq still owns 53; the gateway sits
   in front of the daemon for `.fips` only.) The switch happens once
   the gateway is listening, and dnsmasq goes back to port 5354
   whenever the gateway exits, so a gateway that fails to start
   leaves `.fips` resolving through the daemon.
3. **Adds a global-scope IPv6 prefix** to `br-lan`, only if you set
   `gateway.global_prefix: true`. Without a non-ULA address on the
   local interface, Android and Chrome suppress AAAA queries entirely
   — they assume the LAN has no real IPv6 and don't bother. On a
   router with no upstream IPv6, set the option for those clients:
   the init script then adds an address from an unassigned, unrouted
   part of IANA's `2001::/23` block to convince them otherwise. Leave
   it off on a router with upstream IPv6: LAN clients there pick the
   unrouted address as the source for many global destinations, and
   those connections fail. A LAN that already has an IPv6 address you
   set keeps it, and gets no address from the gateway. On a router
   upgraded from v0.5.x, which always added the address, upgrading
   without the option removes it: from v0.5.3 the first start deletes
   it, and from v0.5.0 to v0.5.2 the upgrade itself does. Either way
   the first start keeps the prefix routed for seven days, so that a
   LAN device still holding an address there gets an error at once
   rather than a hang.
4. **Has `odhcpd` advertise a default route**, with or without that
   option, by setting `ra_default` to 2 while the gateway runs. On a
   router with no upstream IPv6 this default route is how LAN clients
   reach the pool. It leads nowhere else, so there a LAN client's
   connection to a global IPv6 address fails at once with an
   unreachable error from the router.
5. **Adds a kernel route for the virtual pool** on `br-lan`. No
   per-client static routes needed: no Router Advertisement carries a
   route for the pool itself, and LAN clients reach it by the default
   route of item 4.
6. **Spawns `fips-gateway` under procd** with `--config
   /etc/fips/fips.yaml`, with crash-respawn.

Verify it is running:

```sh
service fips-gateway status
logread | grep fips-gateway | tail
```

Expect a `running` status and a startup log line of the form
`fips-gateway 0.x.y starting`, followed by entries for DNS bind, NAT
table install, and pool initialisation.

> **What just changed on the LAN.** The AP is now offering two
> things it wasn't offering a moment ago: AAAA records under `.fips`
> that resolve to virtual IPs in `fd01::/112`, and an IPv6 default
> route in its Router Advertisements even without upstream IPv6, which
> leads to that CIDR. Existing LAN clients pick both
> up the next time they re-resolve a name and the next time `odhcpd`
> sends an RA, respectively. No reboot required on the client side.

## Step 4: Test the outbound half from a LAN client

Before bringing a LAN client into the picture, confirm from the AP
itself that the mesh side is still healthy after the gateway start:

```sh
ping6 -c 2 test-us01.fips
```

This isolates the router-to-mesh path before involving the LAN
segment. If this fails, the troubleshooting target is the daemon /
mesh side, not the gateway-to-client side. If it succeeds and the
LAN-client test below fails, the target is the LAN segment —
`proxy_ndp`, the advertised default route, or DNS forwarding through dnsmasq.

Now from a phone or laptop on the AP's LAN — anything that does IPv6
and DNS, with no FIPS software installed — try one of the public test
mesh nodes:

```sh
dig test-us01.fips AAAA
ping6 -c 4 test-us01.fips
curl -6 http://test-us01.fips/
```

Expectations:

- `dig` returns an AAAA from the gateway's pool, `fd01::/112`, not
  `test-us01`'s mesh address. The pool address is the gateway's
  virtual-IP allocation; the LAN client never sees the raw mesh
  address.
- `ping6` succeeds. ICMPv6 echo travels through the NAT pipeline and
  back.
- `curl` fetches the page (whatever the test mesh is currently
  serving on `test-us01`).

> **What just happened end to end.** Your client asked dnsmasq for
> `test-us01.fips`. Dnsmasq forwarded the query to the gateway's
> loopback listener on port 5365. The gateway forwarded the query on
> to the daemon's resolver on port 5354. The daemon answered with
> `test-us01`'s mesh address (`fd00:dc7a:...`). The gateway allocated a
> virtual IP from `fd01::/112`, installed nftables DNAT/SNAT/
> masquerade rules pinning that virtual IP to the mesh address,
> installed a proxy-NDP entry on `br-lan` so the client could resolve
> the virtual IP at the link layer, and returned the virtual IP in
> the AAAA reply. Your client then routed traffic to the virtual IP
> via the default route the AP advertises, the AP's kernel rewrote the
> destination to the mesh address, and the daemon's adapter carried
> the packets across the mesh. Return traffic followed conntrack
> back. The client never knew the mesh existed.

## Step 5 (optional): Inspect the gateway state

The gateway exposes its own control socket separate from the daemon's.
Two useful queries:

```sh
echo '{"command":"show_gateway"}'  | nc -U /run/fips/gateway.sock
echo '{"command":"show_mappings"}' | nc -U /run/fips/gateway.sock
```

`show_gateway` reports pool utilisation, the DNS listen address,
uptime, and the conntrack/NAT counters. `show_mappings` lists each
allocated virtual IP, the mesh address it points at, the DNS name
that triggered the allocation, and the mapping's lifecycle state
(`Allocated`, `Active`, `Draining`).

For the full command catalog and JSON shapes, see
[../reference/control-socket.md § Gateway Command Catalog](../reference/control-socket.md#gateway-command-catalog).
The same data is rendered visually in the **Gateway** tab of
[`fipstop`](../reference/cli-fipstop.md).

If you want to see the kernel rules the gateway installed:

```sh
nft list table inet fips_gateway
```

You will see three rules for each active mapping: a DNAT in
`prerouting`, a second one in `output`, and an SNAT in `postrouting`.
The masquerade, drop and reject rules beside them are fixed.

## Step 6 (Optional): Add an inbound port-forward for a LAN service

The outbound half is the steady-state use of a gateway. The inbound
half — exposing a LAN service to mesh peers — is a separate decision,
configured per service under `gateway.port_forwards[]`.

For the worked example, run a one-page static web server on the AP
itself, bound to its `br-lan` address, and expose it to the mesh
through a port-forward. Anything would do — the point of the exercise
is the port-forward, not the service. We use what is already on the
AP: `busybox httpd`. In a real deployment the LAN-side target would
typically be a separate host (a NAS, a home server, a dev box on the
LAN); the rule shape is identical.

Find the AP's `br-lan` IPv6 address and save it for the rest of the
step:

```sh
BR_LAN_ADDR=$(ip -6 addr show br-lan \
  | awk '/inet6 fd|inet6 2/ && !/scope link/ {print $2}' \
  | head -1 | cut -d/ -f1)
echo "$BR_LAN_ADDR"
```

Pick your ULA on `br-lan`, or the global-scope prefix if you set
`gateway.global_prefix` in Step 3 — anything except a link-local
`fe80::/10` address.

Set up a one-file docroot and start a foreground `busybox httpd`
bound to that LAN address on port 8000:

```sh
mkdir -p /tmp/mesh-demo
echo '<h1>Hello from the mesh-gateway demo</h1>' > /tmp/mesh-demo/index.html
busybox httpd -f -p "[${BR_LAN_ADDR}]:8000" -h /tmp/mesh-demo
```

Leave it running in this shell. Open a second SSH session on the AP
to add the port-forward.

Edit `/etc/fips/fips.yaml`. Inside the existing `gateway:` block,
add a `port_forwards:` list:

```yaml
gateway:
  enabled: true
  pool: "fd01::/112"
  lan_interface: "br-lan"
  dns:
    upstream: "[::1]:5354"
    ttl: 60
  pool_grace_period: 60
  port_forwards:
    - listen_port: 8080
      proto: tcp
      target: "[<BR_LAN_ADDR>]:8000"
```

Substitute the real address for `<BR_LAN_ADDR>`. The IPv6 form
(`[addr]:port`) is required — IPv4 targets are rejected at config
load.

Restart the gateway so it re-reads the config:

```sh
service fips-gateway restart
```

From any *other* mesh node, fetch the demo page through the gateway
using the AP's npub:

```sh
# on the AP, get the npub:
NPUB=$(cat /etc/fips/fips.pub)
echo "$NPUB"
```

Then on the remote mesh node:

```sh
curl -6 "http://${NPUB}.fips:8080/"
```

Expect:

```text
<h1>Hello from the mesh-gateway demo</h1>
```

The connection landed on the gateway's `fips0` ingress on TCP/8080,
nftables DNAT rewrote the destination to `[BR_LAN_ADDR]:8000`, and the
response retraced via conntrack. The demo server runs on the AP itself,
so it saw the mesh node's own address. A target on another LAN host
sees the AP's LAN address instead, because the LAN-side masquerade
rewrites the source on the way out of `br-lan`.

> **What you exposed.** With the port-forward active, every mesh
> peer that can route to your AP can hit `${NPUB}.fips:8080/` and
> reach this service. That is exactly what the inbound half is
> for. The package's `fips` firewall zone accepts port forwards from
> every mesh peer by default, so the forward stays open to all of
> them until a fw4 rule with `src fips` refuses the ones you do not
> want.

To let one peer reach the demo and refuse every other, add two fw4
rules, the accept first: fw4 applies rules in the order they are
listed, and the packaged port-forward accept comes after both. The
rules match the target's port (8000), not the listen port, because
fw4 sees the packet after the gateway rewrites its destination. This
demo's target is on the AP itself, so the rules name no `dest`; for
a target on another LAN host, add `dest lan` and the target's
address as `dest_ip` to each.

Put the mesh address of the peer you allow, the `ipv6_addr` its
`fipsctl show status` reports, in place of `<allowed peer mesh address>`:

```bash
uci add firewall rule
uci set firewall.@rule[-1].name=FIPS-demo-allow
uci set firewall.@rule[-1].src=fips
uci set firewall.@rule[-1].proto=tcp
uci set firewall.@rule[-1].dest_port=8000
uci set firewall.@rule[-1].src_ip=<allowed peer mesh address>
uci set firewall.@rule[-1].target=ACCEPT
uci add firewall rule
uci set firewall.@rule[-1].name=FIPS-demo-refuse
uci set firewall.@rule[-1].src=fips
uci set firewall.@rule[-1].proto=tcp
uci set firewall.@rule[-1].dest_port=8000
uci set firewall.@rule[-1].target=REJECT
uci commit firewall
/etc/init.d/firewall reload
```

A rule that only accepts the allowed peer restricts nothing: every
other peer falls through to the packaged accept. The Firewall section
of `packaging/openwrt-ipk/README.md` describes the zone and that
accept. On a Linux host without fw4, the mesh firewall baseline
(`fips-firewall.service`) accepts every port forward to a LAN host
unless a drop-in under `/etc/fips/fips.d/forward/` refuses it; to
restrict one there, see
[../how-to/deploy-gateway.md](../how-to/deploy-gateway.md#compose-with-the-mesh-firewall).
It drops a forward to the gateway host itself, as in this demo, until a
drop-in accepts it; see
[A target on the gateway host](../how-to/deploy-gateway.md#a-target-on-the-gateway-host).

## Step 7: Tidy up

In the first shell, stop `busybox httpd` with `Ctrl-C`. The demo
docroot at `/tmp/mesh-demo` can stay — it is wiped on reboot — or
remove it now (`rm -rf /tmp/mesh-demo`).

If you want to keep the outbound half but withdraw the inbound
forward, remove the `port_forwards:` entry from `/etc/fips/fips.yaml`
and `service fips-gateway restart`. The mesh-side listener disappears
and so does the corresponding nftables rule.

To turn the gateway off entirely:

```sh
service fips-gateway disable
service fips-gateway stop
```

The init script's `stop_service` handler reverses most of the
LAN-side integration on the way out: dnsmasq's `.fips` forwarder is
pointed back at the daemon's port 5354, the pool's kernel route is
removed, and the LAN's `ra_default` goes back to the value the gateway
replaced. With `gateway.global_prefix` set, the
global-scope IPv6 prefix on `br-lan` stays while the service is
enabled, so that a restart does not reload the network; after the
`disable`, the `stop` removes it, with one network reload, together
with the two routes an upgrade from v0.5.x may have added for the
prefix (`network.fips_old_prefix` and `network.fips_old_prefix_src`).
The LAN then reverts to the state it was in before you ran
`service fips-gateway start` in Step 3. In the other order, `stop`
and then `disable` straight after it, the prefix can stay: it did on
OpenWrt 23.05.6 in every run tried, because `disable` keeps the prefix
while the gateway runs and appears to find it still exiting. A further
`service fips-gateway stop` removes it. If you disable a running
gateway and reboot without stopping it, nothing removes the prefix:
a disabled service is neither stopped at shutdown nor started at boot.
Run `service fips-gateway stop` once after the reboot to remove it.

The daemon and the rest of `/etc/fips/` are untouched. Existing mesh
peering on the AP itself continues to work.

## What you've learned

- **The gateway is a niche feature for a niche box.** Most FIPS
  hosts run the daemon and reach the mesh directly. The gateway
  exists so an AP can fold an entire unmodified LAN behind it into
  the mesh in one place.
- **Two halves of the same binary.** Outbound mode hands LAN clients
  virtual IPs and NATs them onto the mesh; inbound mode listens on
  `fips0` and forwards to LAN targets. They share one nftables
  table, one control socket, and one config block, but each half
  has its own use case.
- **OpenWrt does the LAN-side glue for you.** The init script
  reconfigures dnsmasq, has `odhcpd` advertise a default route and adds
  a kernel route for the pool, loads sysctls, and on request adds the
  global IPv6 prefix. On a non-OpenWrt host that
  integration is manual — see [../how-to/deploy-gateway.md](../how-to/deploy-gateway.md).
- **Inbound forwards stay manual on every distro.** The
  `port_forwards[]` block is uniform across hosts, and on every
  distro you still own the decision of which LAN target to expose
  and on which mesh-side port.
- **The firewall is a separate decision.** A port forward is open
  to every mesh peer the moment it is configured; restricting it
  takes fw4 rules with `src fips` that refuse the peers you do not
  want, as in Step 6.

## Troubleshooting

If something doesn't work as described above, the operator-recipe
guide [../how-to/troubleshoot-gateway.md](../how-to/troubleshoot-gateway.md)
groups the common failures by symptom:

| Symptom | Where to look |
| ------- | ------------- |
| LAN client gets the target's mesh address rather than an address from the gateway's pool | DNS path: dnsmasq still pointing at port 5354. See "DNS queries fail". |
| `dig` succeeds with a pool address but `ping6` times out | Pool route or proxy NDP. See "Virtual IP unreachable from client". |
| `ping6` works but TCP times out | The mesh node's firewall, or the path MTU. See "Ping works but TCP does not". |
| Gateway service won't start | "No gateway section in configuration" recipe. |
| Inbound `curl` hits the listen port but never reaches the LAN target | A fw4 rule with `src fips` that refuses it, or fw4's `auto_includes` turned off (which drops the packaged port-forward accept), then the port-forward rule. |

The first thing the troubleshoot guide does in any of these cases is
ask the gateway directly via `show_gateway` and `show_mappings`. If
the mapping you expect is not there, the failure is on the DNS path;
if it is there in `state: Active` but traffic still fails, the
failure is downstream.

## What's next

- [../how-to/deploy-gateway.md](../how-to/deploy-gateway.md) —
  Manual deployment on a non-OpenWrt Linux host. Same gateway,
  same config, but you wire up dnsmasq/Unbound/etc. yourself,
  install a pool route per LAN client (or via your own RA daemon),
  and manage the systemd unit instead of the procd init script.
- [../design/fips-gateway.md](../design/fips-gateway.md) — The
  design doc: NAT pipeline (DNAT, SNAT, masquerade, inbound DNAT),
  virtual-IP pool lifecycle (Allocated -> Active -> Draining ->
  reclaimed), DNS resolution flow, conntrack integration.
- [../reference/configuration.md § Gateway](../reference/configuration.md#gateway-gateway)
  — Every field of the `gateway:` block, including those not used in
  this tutorial.
- [../reference/cli-fips-gateway.md](../reference/cli-fips-gateway.md)
  — The `fips-gateway` binary's CLI options, exit codes, and
  environment variables.
