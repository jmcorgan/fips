# Troubleshoot the TUN

The TUN is the network interface that carries IPv6 traffic between
this host and the mesh: `fips0` on Linux, `utunN` on macOS, `tunN` on
FreeBSD and the `FIPS` adapter on Windows. This guide covers a TUN
that does not come up, and a TUN that is up while packets still do not
get through on this host.

If the TUN is healthy and one destination does not answer, start with
[diagnose-reachability.md](diagnose-reachability.md) instead.

## Read the state

```sh
fipsctl show status | jq '{state, tun_state, tun_name}'
```

<!-- markdownlint-disable MD013 -->
| `tun_state` | Meaning | Go to |
| ----------- | ------- | ----- |
| `failed` | The TUN could not be created or configured. The node runs on without it | [The TUN did not come up](#the-tun-did-not-come-up) |
| `disabled` | `tun.enabled` is `false`, which is the default when the key is absent. Also shown when `fipsctl` could not ask the IPv6 adapter; then the log has `Failed to bind IPv6 adapter status socket` | Set `tun.enabled: true` and restart |
| `active`, with `state` `running` | The TUN is up | [Packets do not get through](#packets-do-not-get-through) |
| `active`, with `state` `degraded` | Something else may have failed, or the TUN stopped after it came up, which `tun_state` does not show | Look for `TUN read error` or `panicked` in the log, and for the interface itself. If either line is there, or the interface is gone, restart the daemon |
<!-- markdownlint-enable MD013 -->

## The TUN did not come up

The daemon logs the reason once, at start:

```sh
sudo journalctl -u fips -b | grep 'Failed to initialize TUN'
```

Where the daemon does not log to the journal, search
[its log](manage-daemon-logs.md#find-the-log). The text after `error=`
is what to match below:

<!-- markdownlint-disable MD013 -->
```text
WARN fips::ipv6tun::lifecycle: Failed to initialize TUN, continuing without it error=failed to configure TUN device: TUN interface fips0 is held by another process
```
<!-- markdownlint-enable MD013 -->

The daemon does not try again. After each fix, restart it and read
`tun_state` again.

### Linux

<!-- markdownlint-disable MD013 -->
| `error=` contains | Cause | Fix |
| ----------------- | ----- | --- |
| `IPv6 is disabled: the kernel has no IPv6 stack` | The kernel was started with IPv6 off | Remove `ipv6.disable=1` from the kernel command line and reboot |
| `IPv6 is disabled: net.ipv6.conf.fips0.disable_ipv6 is 1` | The host turns IPv6 off on new interfaces | [Allow IPv6 on new interfaces](#allow-ipv6-on-new-interfaces) |
| `an interface named fips0 already exists and is not a TUN` | A bridge, a veth or a physical interface has the name. The daemon leaves it alone | Rename that interface, or set another `tun.name` |
| `TUN interface fips0 is held by another process` | Another program has the TUN open, most often a second `fips` daemon | Stop the other one |
| `failed to create TUN device: Operation not permitted` | The daemon lacks `CAP_NET_ADMIN` | Run it as root, or [grant the capability](run-as-unprivileged-user.md). In a container, add `--cap-add NET_ADMIN` |
| `failed to create TUN device: No such file or directory` | There is no `/dev/net/tun` | `sudo modprobe tun`. In a container, add `--device /dev/net/tun` |
| `failed to add fd00::/8 route` | Another interface already has that route, such as the TUN of a second node on this host | `ip -6 route show fd00::/8` names it. Remove the route, or stop its owner |
<!-- markdownlint-enable MD013 -->

If you change `tun.name`, the mesh firewall has to follow; see
[If you rename the TUN](enable-mesh-firewall.md#if-you-rename-the-tun).

#### Allow IPv6 on new interfaces

A new interface copies its setting from `default`, so that is the one
to change. It does not turn IPv6 on for interfaces that already exist:

```sh
echo 'net.ipv6.conf.default.disable_ipv6 = 0' |
  sudo tee /etc/sysctl.d/60-fips-ipv6.conf
sudo sysctl --system
```

Then check that nothing set it back. This must print `0`:

```sh
sysctl -n net.ipv6.conf.default.disable_ipv6
```

If it prints `1`, find the other setting and change it there:

```sh
grep -r disable_ipv6 /etc/sysctl.conf /etc/sysctl.d/
```

A line that sets `net.ipv6.conf.all.disable_ipv6` to `1` sets `default`
too. Changing that one to `0` turns IPv6 on for the host's other
interfaces as well.

In a container, pass `--sysctl net.ipv6.conf.default.disable_ipv6=0`
when you create it.

If the error does not mention `default`, the TUN is a persistent one
that somebody made earlier, with IPv6 off on it alone. Set the key the
error names to `0`.

### macOS and FreeBSD

The kernel names the interface on these systems and `tun.name` is
ignored, so a name cannot conflict.

<!-- markdownlint-disable MD013 -->
| `error=` contains | Cause | Fix |
| ----------------- | ----- | --- |
| `IPv6 is disabled: net.inet6.ip6.disabled is 1` | IPv6 is off on this Mac | `sudo sysctl net.inet6.ip6.disabled=0` |
| `IPv6 is disabled: the kernel has no IPv6 support` | The FreeBSD kernel was built without it | Use a kernel with `INET6`, such as `GENERIC` |
| `a route for fd00::/8 already goes through interface` | Another program, or a second node, owns the mesh route. The error names the interface | Stop its owner, or delete the route |
<!-- markdownlint-enable MD013 -->

To delete a route whose owner is gone:

```sh
sudo route -n delete -inet6 fd00:: -prefixlen 8
```

### Windows

Each step of the setup has its own message. A code at the end is the
Windows error.

<!-- markdownlint-disable MD013 -->
| `error=` contains | Cause | Fix |
| ----------------- | ----- | --- |
| `Failed to load wintun.dll` | The driver library is missing. FIPS does not ship it | Download it from <https://www.wintun.net/> and put it beside `fips.exe` |
| `Failed to create wintun adapter` | The daemon does not have Administrator rights | Run it as the service, or from an elevated prompt |
| `adapter FIPS has no IPv6 interface after 5s` | IPv6 is off on the adapter, or on the whole system | Turn on Internet Protocol Version 6 in the adapter's properties |
| `failed to add`, `failed to set the IPv6 MTU` | Windows refused the address, the route or the MTU | Look up the error it ends with |
<!-- markdownlint-enable MD013 -->

## Packets do not get through

Work down this list. The first three are faults on this host; the last
is about the mesh.

### The host sends mesh traffic somewhere else

Ask Linux where it would send a packet for a mesh address:

```sh
ip -6 route get <mesh-address>
```

The answer must say `dev fips0`. If it names another interface:

- **A narrower route wins.** Another network on this host, such as a
  container bridge or a VPN, uses part of `fd00::/8`. Find it with
  `ip -6 route show table all | grep '^fd'`. Mesh addresses can fall
  anywhere in `fd00::/8`, so renumber the other network if a mesh
  address you need is inside it.
- **A policy rule wins.** The daemon adds a rule that sends `fd00::/8`
  to the main table ahead of VPN clients that claim all traffic:

  ```sh
  ip -6 rule show
  ```

  ```text
  5265: from all to fd00::/8 lookup main suppress_prefixlength 0
  ```

  Rules are read from the lowest number up. A rule numbered below 5265
  that matches your traffic takes it first; change that program's
  settings. If the rule is missing, look for `ip6 rule for fd00::/8 not
  added` in the log, then restart the daemon.

On macOS and FreeBSD, `netstat -rn -f inet6 | grep fd00` shows the
route and its interface, which should be the `tun_name` that
`fipsctl show status` prints.

### The sender gets "source address failed ingress/egress policy"

This is ICMPv6 Destination Unreachable with code 5. The daemon sends it
for a packet whose source is not the node's own mesh address. A node
speaks for one address only, so a container, virtual machine or LAN host
that is routed into the TUN cannot use its own address on the mesh.
Often the program reports only `Permission denied`.

At `debug`, the daemon names the source:

<!-- markdownlint-disable MD013 -->
```text
DEBUG fips::ipv6tun::outbound: Refusing a packet from the host whose source is not our address src=fd42::5
```
<!-- markdownlint-enable MD013 -->

- For a **LAN**, deploy [`fips-gateway`](deploy-gateway.md), which
  translates the addresses.
- For a **container**, run it in the host's network
  (`docker run --network host`), or give it a node of its own that
  shares its network. The [examples](../../examples/README.md) show the
  second.
- For a **program on this host**, stop it binding to another address.

### "Host not reading"

```text
WARN fips::ipv6tun::queue: Host not reading; dropping packets toward it dropped=1024
```

Packets arrived from the mesh faster than the daemon could write them to
the TUN, and the queue between the two filled. The line is logged at the
first drop and each time the count doubles, so silence after it does not
mean that the drops stopped. Read the count from the IPv6 adapter's own
socket. `fipsctl` does not show it:

```sh
echo '{"command":"show_status"}' |
  sudo nc -U /run/fips/control-ipv6tun.sock | jq .data.host_drops
```

On macOS and FreeBSD the socket is
`/var/run/fips/control-ipv6tun.sock`. The count starts again when the
daemon does.

- **It stays put**: one burst overflowed the queue, and TCP has already
  recovered. If bursts are normal for this node, raise
  `node.buffers.host_channel` (4096 packets by default) and restart. A
  full queue then holds more memory.
- **It keeps rising**: the host is short of CPU. A longer queue does not
  help.

### The sender gets "no route" or "network is unreachable"

This is code 0. The daemon does not know which node the address belongs
to, or found no way to it. A mesh address alone is not enough: the node
learns whose it is when the `.fips` name is looked up, so use the name,
not a saved address. If the name does not resolve or the error remains,
continue with [diagnose-reachability.md](diagnose-reachability.md).

## See also

- [../design/fips-ipv6-adapter.md](../design/fips-ipv6-adapter.md): how
  the TUN, the address and the ICMPv6 answers work
- [../reference/configuration.md](../reference/configuration.md#tun-interface-tun):
  the `tun.*` keys
- [../reference/control-socket.md](../reference/control-socket.md#ipv6-adapter-status-socket):
  the IPv6 adapter's status socket on each platform
- [diagnose-mtu-issues.md](diagnose-mtu-issues.md): small packets pass
  and large ones do not
