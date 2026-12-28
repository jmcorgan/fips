# Troubleshoot `fips-gateway`

Diagnostic recipes for `fips-gateway`, grouped by which half of the
gateway is failing. For gateway design and deployment, see
[../design/fips-gateway.md](../design/fips-gateway.md) and
[deploy-gateway.md](deploy-gateway.md). For OpenWrt-specific
deployment problems, see the
[OpenWrt deployment tutorial](../tutorials/deploy-fips-gateway.md);
most of the recipes below apply on OpenWrt as well, but paths and
service names differ.

In the commands below, a name in angle brackets, such as
`<gateway-lan-addr>` or `<pool-cidr>`, stands for a value from your own
setup, and `hostname.fips` for a `.fips` name you expect to resolve:
replace each, angle brackets included, before running the command.

## Inspect gateway state via the control socket

Before digging into nftables or conntrack, ask the gateway directly
whether it has the mapping or session you expect. `fips-gateway`
exposes a separate control socket (`/run/fips/gateway.sock`) with its
own command set; there is no `fipsctl gateway` subcommand — talk to
the socket directly with `nc -U`. Each request is a single line of
JSON terminated with a newline; the connection is closed after one
response.

Pool summary, listen address, NAT counters, uptime, and the loaded
config snapshot:

```sh
echo '{"command":"show_gateway"}' | sudo nc -U /run/fips/gateway.sock
```

Per-mapping virtual-IP state (allocated, active, draining):

```sh
echo '{"command":"show_mappings"}' | sudo nc -U /run/fips/gateway.sock
```

If either command returns `gateway not yet initialized`, the gateway
is still in early startup; wait a moment and retry. If a mapping you
expect is not in the list, the DNS path didn't allocate it — fall
through to the outbound DNS recipes below. If the mapping exists in
`state: Active` but mesh traffic still fails, the problem is
downstream of the allocation (firewall, route, masquerade); see the
recipes that follow.

For the full command catalog and JSON shapes, see
[../reference/control-socket.md#gateway-command-catalog](../reference/control-socket.md#gateway-command-catalog).

## Common (either-half) issues

These break both halves at once because they affect the gateway
process itself or the shared NAT machinery.

### "No gateway section in configuration"

`fips-gateway` is normally launched by the systemd unit shipped with
the package:

```sh
sudo systemctl restart fips-gateway
sudo journalctl -u fips-gateway -e
```

The unit reads the standard FIPS config search paths (typically
`/etc/fips/fips.yaml`). If the unit logs "no gateway section in
configuration" or "Gateway section exists but is not enabled", confirm
the section is present and `enabled: true`:

```sh
grep -A1 '^gateway:' /etc/fips/fips.yaml
```

For one-off debugging outside systemd, run the binary directly and
point it at a specific config file:

```sh
sudo fips-gateway --config /etc/fips/fips.yaml --log-level debug
```

This is useful to capture stderr in a terminal, but the systemd unit
is the supported entry point in production. See
[../reference/cli-fips-gateway.md](../reference/cli-fips-gateway.md)
for the full flag list.

### Port conflict on the DNS listen port

Symptom: the gateway exits at startup, before it creates the address
pool or the NAT table, and the log carries an error such as this one,
wrapped here for reading:

```text
cannot bind the gateway DNS listener on [::]:53: Address already in
use (os error 98); another DNS server holds port 53: dnsmasq,
systemd-resolved's stub listener, unbound or BIND; find the holder
with `ss -ulpn 'sport = :53'` or `netstat -ulnp`, or set
gateway.dns.listen to a free port and point the resolver that
forwards .fips at it
```

Under systemd and under procd on OpenWrt the service keeps restarting
and fails the same way each time, until the port is freed. The
gateway also exits, after removing its NAT table and routes, when the
DNS resolver stops while the gateway is running; that log line reads
"Gateway DNS resolver stopped; exiting so the service manager
restarts the gateway".

The error names the service most likely to hold the port:

- **53**: another DNS server, such as dnsmasq, systemd-resolved's stub
  listener, unbound or BIND.
- **5353**: mDNS. The fips daemon's LAN rendezvous
  (`node.rendezvous.lan`), avahi-daemon or systemd-resolved's
  MulticastDNS.
- **5354**: the fips daemon's own DNS responder. `gateway.dns.listen`
  must not be the daemon's DNS port.
- **5355**: LLMNR, held by systemd-resolved unless `LLMNR=no`.
- **5365**, the default: another fips-gateway already running.
- **Any other port**: another process.

Find the actual holder, replacing the port with your own:

```sh
sudo ss -ulpn 'sport = :53'
# OpenWrt ships netstat but not ss:
netstat -ulnp
```

The default listen address, `[::1]:5365`, is loopback-only on an
unprivileged port. Releases before 0.5.2 defaulted to `[::1]:5353`,
the mDNS port; a config that still sets it explicitly keeps it, and
the gateway warns at startup. On OpenWrt, an upgrade rewrites the
previously shipped `listen: "[::1]:5353"` line to the new default.
Two options:

- **Move the gateway.** Set `gateway.dns.listen` to a free port and
  point the resolver that forwards `.fips` at the same port. With the
  loopback default, configure the existing resolver to forward `.fips`
  queries to `[::1]:5365` (the canonical OpenWrt deployment works this
  way out of the box).

- **Relocate the conflicting resolver.** Move it to a different port
  (or disable it if not needed) and let the gateway bind the port.
  Practical for systemd-resolved (set `DNSStubListener=no` in
  `/etc/systemd/resolved.conf`); rarely worth it for production
  resolvers.

### IPv6 forwarding disabled

Symptom: gateway exits at startup with
"IPv6 forwarding is disabled. Enable with: sysctl -w
net.ipv6.conf.all.forwarding=1".

The gateway is completely non-functional without forwarding — packets
cannot traverse the NAT pipeline. Enable it:

```sh
sudo sysctl -w net.ipv6.conf.all.forwarding=1
```

Persist via the drop-in shown in
[deploy-gateway.md](deploy-gateway.md#kernel-sysctls). The same
section lists `proxy_ndp`, which is also required for the outbound
half.

### nftables table missing or not loaded

Symptom: `show_gateway` reports an active gateway but
`nft list table inet fips_gateway` errors with "No such file or
directory".

The table is created by the gateway at startup and rebuilt atomically
on every mapping change and on every `set_port_forwards` call. If the
table is missing while the gateway claims to be running, something
else (a host firewall script, a `nft flush ruleset` from another
service) deleted it after creation. Restart the gateway to recreate
it:

```sh
sudo systemctl restart fips-gateway
```

If a peer service is repeatedly clobbering the table, switch that
service to use `add table` / `flush table <name>` for its own table
rather than `flush ruleset`, which destroys every table on the host.

### Leftovers after a crash or a kill

A gateway that crashes or is killed leaves its nftables table, the pool
route and its proxy NDP entries in the kernel. The next start cleans
up after it, and these two lines in its log are normal then:

- `Pool route already present; taking it over`
- `Removed proxy NDP entries in the pool left by an earlier run`, with
  the number removed in `count`

New names can get `SERVFAIL` for a while after such a start if the pool
is small; see
[Choose the pool CIDR](deploy-gateway.md#choose-the-pool-cidr).

If you do not intend to start the gateway again, or you changed
`gateway.pool` or `gateway.lan_interface` before the next start, remove
the old route and entries by hand, with the old values:

```sh
sudo ip -6 route del local <pool-cidr> dev lo
ip -6 neigh show proxy dev <lan_interface>
sudo ip -6 neigh del proxy <virtual-ip> dev <lan_interface>
```

Repeat the last command for each address listed inside the old pool.
With the gateway stopped for good, delete its table too:

```sh
sudo nft delete table inet fips_gateway
```

### Control socket permission errors

Symptom: `nc -U /run/fips/gateway.sock` fails with "Permission
denied" or "No such file or directory".

The socket is owned by root with mode `0770` (group `fips`). Either
run `nc` as root (`sudo nc -U ...`) or add your user to the `fips`
group and re-login. On a host with no `fips` group (OpenWrt, or a
source build) the mode is `0700` and only root can open it: run `nc` as
root, or create the group, add your user and restart the gateway. If
the file does not exist at all, the gateway either failed to start
(check `journalctl -u fips-gateway`) or failed to bind the socket and
continued without it (the warning
`Failed to bind gateway control socket — continuing without it` is
in the journal in that case).

### Session pinning is off

The gateway keeps a mapping while conntrack shows sessions to its
virtual IP. At startup it reads conntrack once, the same way each
10 s tick does, and logs which source answered:

- `Conntrack source: proc; session pinning is on`: sessions are read
  from `/proc/net/nf_conntrack`.
- `Conntrack source: netlink; session pinning is on`: the proc file
  is absent, and sessions are read by dumping the conntrack table over
  netlink, as `conntrack -L` does. The dump needs `CAP_NET_ADMIN`.
- `No conntrack source is readable; session pinning is off, and no
  mapping counts as carrying traffic until reads succeed`: no source
  could be read, and the line carries the error from each source it
  tried. No mapping then counts as having carried traffic, so
  a re-query does not extend a name: each name expires its TTL and
  grace period after it was first answered, even while a client still
  has traffic flowing through it. When the pool is at its ceiling, a
  new name can replace any mapping. Once conntrack reads succeed for
  three ticks in a row (logged as `Conntrack evidence restored`),
  mappings created after that count traffic again; ones created
  before do not.

The proc file exists only on a kernel built with
`CONFIG_NF_CONNTRACK_PROCFS`, and only once `nf_conntrack` is loaded.
Without it the gateway uses the netlink dump:

```sh
ls /proc/net/nf_conntrack
grep NF_CONNTRACK_PROCFS /boot/config-$(uname -r)
```

## Outbound-half diagnostics

Symptoms in this section all involve a LAN client trying to reach a
mesh destination through the gateway and failing.

### DNS queries fail

Symptom: LAN clients get `SERVFAIL` or no response when querying
`.fips` names; or the gateway log shows DNS upstream timeouts.

**Step 1.** Verify the daemon resolver is running and reachable from
the gateway host:

```sh
dig @::1 -p 5354 hostname.fips AAAA
```

If this returns no answer or fails, the FIPS daemon's DNS resolver is
not running or not enabled. Check that the daemon config has
`dns.enabled: true` (the default) and the daemon is healthy:
`fipsctl show status`.

**Step 2.** Verify the gateway is listening on its DNS port:

```sh
sudo ss -tulnp | grep -E ':(53|5365)\b'
```

If nothing is listening on the configured `dns.listen` address, the
gateway either failed to start or is bound to a different address.
Check the gateway log: `sudo journalctl -u fips-gateway -e`.

**Step 3.** Verify the LAN client can reach the gateway's DNS port:

```sh
# from the LAN client
dig @<gateway-lan-addr> hostname.fips AAAA
```

If this hangs, the LAN-side firewall is blocking DNS, or the LAN
route to the gateway is missing.

**Step 4.** If the daemon answers but the gateway gives `SERVFAIL` for
new names only, check the gateway log for `Failed to add NAT rules`.
The gateway answers a new name only once its NAT rules are in place,
so while the kernel refuses the rebuild every new name gets `SERVFAIL`
until a retry, every ten seconds, succeeds. It also waits for the new
name's proxy NDP entry. If no NAT error is logged but a burst of new
names gets `SERVFAIL` and a repeat query answers, time
`ip -6 neigh add proxy`: the gateway runs at most eight at once and
waits 2 s.

### Ping works but TCP does not

Symptom: `ping6 <virtual-ip>` succeeds from a LAN client, but TCP
connections (SSH, HTTP) hang or time out.

The gateway translates ping and TCP by the same rules, so a ping that
is answered shows that they work. Look at the destination mesh node:

- **Its firewall.** The mesh firewall baseline answers ping and silently
  drops every connection that no drop-in allows. On that node, see
  [Inspect drops](enable-mesh-firewall.md#inspect-drops).
- **The path MTU**, if the connection opens and then stalls. See
  [diagnose-mtu-issues.md](diagnose-mtu-issues.md).

### Connection timeout to a virtual IP

Symptom: any traffic to a virtual pool address times out or fails,
including ping.

**Step 1.** Verify IPv6 forwarding is still enabled:

```sh
sysctl net.ipv6.conf.all.forwarding
# Expect: net.ipv6.conf.all.forwarding = 1
```

**Step 2.** Verify the pool route exists:

```sh
ip -6 route show table local | grep <pool-cidr>
```

If the route is missing, the kernel does not recognize pool
addresses as locally-owned and drops the packets before NAT can
process them. The gateway adds this route at startup; if it's
missing, check the gateway log for startup errors.

**Step 3.** Verify the destination mesh address actually exists in
the FIPS daemon's identity cache:

```sh
fipsctl show identity-cache | grep <fd00-mesh-addr>
```

If the entry is missing, the DNS-side mapping never primed the
identity cache, which means the daemon resolver did not actually
resolve the `.fips` name. Re-test the DNS path:

```sh
dig @::1 -p 5354 hostname.fips AAAA
```

**Step 4.** Verify the masquerade rule for LAN traffic is loaded:

```sh
sudo nft list table inet fips_gateway
```

In the `postrouting` chain, look for a rule matching
`iifname "<lan_interface>"` and `oifname "fips0"` with a `masquerade`
verdict. Without masquerade the packet keeps the LAN client's source
address, and the daemon refuses it with ICMPv6 Destination Unreachable
(code 5) instead of sending it into the mesh.

If the rule is missing, restart the gateway. The table is rebuilt
atomically on every mapping change and on startup.

### Virtual IP unreachable from a LAN client

Symptom: client cannot reach the virtual IP at all (no ping, no
ARP/ND response).

**Step 1.** Verify the client has a route to the pool via the
gateway:

```sh
# from the LAN client
ip -6 route get <virtual-ip>
```

The output should show the gateway as the next-hop. If it shows
something else (or "unreachable"), fix the LAN-side route — see
[deploy-gateway.md](deploy-gateway.md#distribute-the-route-to-lan-clients).

**Step 2.** On the gateway, verify proxy NDP entries exist for
allocated virtual IPs:

```sh
ip -6 neigh show proxy
```

If proxy NDP entries are missing, the gateway cannot answer Neighbor
Solicitation requests for virtual IPs on the LAN, so clients cannot
resolve the link-layer address and packets never leave the client's
NIC.

The gateway adds these entries when a mapping is created (i.e., when
a `.fips` DNS query allocates a virtual IP). If they're absent,
trigger a DNS query first:

```sh
dig @<gateway-lan-addr> hostname.fips AAAA
```

Then re-check `ip -6 neigh show proxy`.

**Step 3.** Verify `proxy_ndp` is enabled in the kernel:

```sh
sysctl net.ipv6.conf.all.proxy_ndp
# Expect: net.ipv6.conf.all.proxy_ndp = 1
```

If 0, enable it (see
[deploy-gateway.md](deploy-gateway.md#kernel-sysctls)).

The gateway checks this at start. When `proxy_ndp` is 0 both for all
interfaces and for its `lan_interface`, it keeps running but logs a
warning that begins `Proxy NDP is disabled` and gives the `sysctl`
command that enables it, with the LAN interface in its `interface`
field. It counts proxy NDP as on when either
`net.ipv6.conf.all.proxy_ndp` or `net.ipv6.conf.<lan_interface>.proxy_ndp`
is 1.

### LAN client fails or hangs from a `2001:2:f1b5::` address

OpenWrt only. Symptom: a LAN client's connections to IPv6 addresses on
the internet fail at once, or hang until they time out. On the client,
`ip -6 addr` shows an address that starts with `2001:2:f1b5:`.

That prefix is not routed on the internet. The gateway's init script
gives it to the LAN when `gateway.global_prefix` is `true`, and packages
before v0.6.0 always did.

- **`gateway.global_prefix` is `true` and the router has upstream
  IPv6.** Clients pick the unrouted address as the source for many
  destinations. Remove the key and restart the gateway.
- **The key is not set.** The client still holds an address from before
  you removed the key or upgraded the router from v0.5.x. Take its
  network link down and up, or release its DHCPv6 lease. Connections
  from the address fail at once while the gateway keeps two routes for
  the old prefix, and hang once those are gone. To see whether they
  are still there, run on the router:

  ```sh
  uci show network | grep fips_old_prefix
  ```

The
[package README](../../packaging/openwrt-ipk/README.md#outbound-lan-gateway-optional)
describes the routes and how long they stay.

## Inbound-half diagnostics

Symptoms in this section all involve a mesh peer trying to reach a
LAN-side service through the gateway and failing.

### Mesh peer can't reach `<gateway-npub>.fips:<listen_port>`

First look for a warning from the gateway's start:

```sh
sudo journalctl -u fips-gateway | grep 'Port forward target'
```

```text
Port forward target is routed into the mesh, so the forward drops every
connection; a target must be a LAN destination listen_port=8080
proto=Tcp target=[fd12:3456::10]:80 interface=fips0
```

The line is wrapped here for reading. It means that the host routes the
target's address out of the mesh interface. A mesh address never works
as a target. A LAN address in `fd00::/8` works only if the host has a
more specific route to it than the daemon's `fd00::/8` one. Check which
interface the route uses, and add a route to the LAN prefix if it is not
the LAN one:

```sh
ip -6 route get <target_addr>
sudo ip -6 route add <lan-prefix> dev <lan_interface>
```

The gateway checks the routes only when it starts, so restart it to see
whether the warning is gone.

With no warning, walk the path from the mesh-side ingress to the LAN
target:

**Step 1.** Verify the port-forward rule is loaded. On the gateway:

```sh
sudo nft list table inet fips_gateway
```

Look in the `prerouting` chain for a rule of the form

```text
iifname "<tun_name>" meta nfproto ipv6 meta l4proto <tcp|udp> \
    <th> dport <listen_port> dnat ip6 to [<target_addr>]:<target_port>
```

and, in the `postrouting` chain, a rule of the form

```text
iifname "<tun_name>" oifname "<lan_interface>" meta nfproto ipv6 masquerade
```

where `<tun_name>` is the daemon's `tun.name` (`fips0` by default).

The port-forward DNAT and the LAN-side masquerade come from
`gateway.port_forwards[]` and the active `lan_interface` setting.
The masquerade is emitted only when at least one port-forward exists.
If either rule is missing, restart the gateway — the table is rebuilt
atomically on config load.

**Step 2.** Verify no `forward`-hook rule refuses the connection.
The mesh firewall baseline (`fips-firewall.service`) accepts port
forwards in its `forward` chain unless a drop-in under
`/etc/fips/fips.d/forward/` refuses them; an allow rule in
`/etc/fips/fips.d/*.nft` has no effect on them. The exception is
[a target on the gateway host itself](deploy-gateway.md#a-target-on-the-gateway-host),
which needs such an allow rule. A forwarded connection
is refused only by a `forward`-hook rule: a forward drop-in from
[deploy-gateway.md](deploy-gateway.md#compose-with-the-mesh-firewall),
a restriction table of your own, or another firewall on the host whose
`forward` policy is drop. If you restricted the forward, check that the
accept line names the peer's address and the forward's target address
and port (not `listen_port`), that no earlier drop-in file drops it
first, and that `fips_if` in `/etc/fips/fips.nft` is the node's
`tun.name`. The drop counters show refused connections:

```sh
sudo nft list chain inet fips forward
```

A dropped connection times out on the peer rather than being reset.

**Step 3.** Verify the LAN target is reachable from the gateway
itself:

```sh
ping6 <target_addr>
curl -v http://[<target_addr>]:<target_port>/   # for TCP HTTP
```

If the target is unreachable from the gateway, the DNAT rule will
fire but the inner connection attempt will fail. Fix LAN-side
routing or the target service before going further.

**Step 4.** Verify conntrack is tracking the inbound flow. Try the
connection from a mesh peer once:

```sh
curl -v http://<gateway-npub>.fips:<listen_port>/
```

Then on the gateway:

```sh
sudo conntrack -L | grep -E '<listen_port>|<target_port>'
```

You should see a flow tuple in both directions (orig and reply) with
the mesh peer's source on `fips0` and, for a target reached through
the LAN interface, the gateway's LAN address as the masqueraded source
on the LAN side. No conntrack entry suggests
the prerouting DNAT didn't match — recheck step 1.

**Step 5.** Check the gateway log for nftables or rule install
errors:

```sh
sudo journalctl -u fips-gateway -e | grep -E 'port[-_]forward|nftables'
```

A "Failed to install port-forward rules" log line at startup means
the rule batch was rejected by netlink — usually a transient
condition during a config edit, but persistent failures warrant
inspecting the rule with `nft -d`.

### Config rejected: IPv4 target

Symptom: `fips-gateway` exits at startup with a deserialization
error referencing `port_forwards[N].target` and an invalid IPv6
literal.

The `target` field is typed as `SocketAddrV6` and rejects IPv4
literals at parse time:

```yaml
# fails at config load
- listen_port: 8080
  proto: tcp
  target: "192.168.1.10:80"
```

Either re-address the LAN service to be reachable on IPv6, or front
it with a small IPv6-aware reverse proxy on the gateway and point
the `target` at that proxy. With the mesh firewall loaded, such a
target needs a [drop-in](deploy-gateway.md#a-target-on-the-gateway-host).

### Config rejected: zero or duplicate listen_port

Symptom: `fips-gateway` exits at startup with
"Invalid gateway.port_forwards: …".

`validate_port_forwards()` enforces:

- `listen_port` must be non-zero.
- The pair `(listen_port, proto)` must be unique across the list
  (the same port on TCP and UDP simultaneously is allowed; the same
  port twice on the same proto is not).

Fix the offending entry and reload.

## See also

- [../tutorials/deploy-fips-gateway.md](../tutorials/deploy-fips-gateway.md) —
  canonical OpenWrt deployment.
- [../design/fips-gateway.md](../design/fips-gateway.md) — gateway
  design, NAT pipeline, virtual IP pool lifecycle, security
  considerations.
- [deploy-gateway.md](deploy-gateway.md) — manual Linux-host setup.
- [Gateway section](../reference/configuration.md#gateway-gateway) of
  the configuration reference — full `gateway.*` block.
- [../reference/cli-fips-gateway.md](../reference/cli-fips-gateway.md) —
  `fips-gateway` binary CLI flags.
- [Gateway command catalog](../reference/control-socket.md#gateway-command-catalog)
  in the control-socket reference — JSON schema for `show_gateway`
  and `show_mappings`.
- [enable-mesh-firewall.md](enable-mesh-firewall.md) — mesh-firewall
  baseline and drop-ins.
