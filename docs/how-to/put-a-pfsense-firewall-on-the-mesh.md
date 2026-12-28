# Put a pfSense Firewall on the Mesh

This guide installs FIPS on a pfSense firewall, so that the firewall
itself is a mesh node: it can reach other nodes, and they can reach it
if you allow them. It does not connect the hosts behind the firewall.
That needs `fips-gateway`, which runs on Linux only.

The package is not supported by Netgate and has no GUI. Everything here
is done as root in a shell on the firewall, over SSH or from the
console. How the package works, and which pfSense versions it has been
run on, is in
[packaging/pfsense/README.md](../../packaging/pfsense/README.md).

Do not use the FreeBSD package. It installs on pfSense, but its boot
script and its DNS setup have no effect there.

## Step 1: Choose the package

Ask the firewall which packages it accepts:

```sh
pkg config abi
```

| Answer | Package |
| --- | --- |
| `FreeBSD:15:amd64` | `fips-<version>-pfsense-ce2.8-amd64.pkg` |
| `FreeBSD:16:amd64` | `fips-<version>-pfsense-ce2.9-plus26-amd64.pkg` |
| `FreeBSD:16:aarch64` | None published; build it yourself |

The first is for CE 2.8.1, and the second for CE 2.9.0 and for Plus 26.x
on Intel. The third is Plus 26.x on an ARM appliance; the
[package's README](../../packaging/pfsense/README.md#arm-builds-are-build-it-yourself-and-are-not-released)
says how to build it.

Download the package from the GitHub release on another machine, check
it there as [verify-downloads.md](verify-downloads.md) shows, with
`checksums-freebsd.txt` as the checksums file, and copy it to the
firewall.

## Step 2: Install, configure and start

```sh
pkg add ./<file>.pkg
vi /usr/local/etc/fips/fips.yaml
```

Add at least one peer, as
[Join the test mesh](../tutorials/join-the-test-mesh.md#step-2-add-a-static-peer-to-the-daemon-config)
shows. Leave `dns.bind_addr` at the `127.0.0.1` the package ships with:
pfSense's resolver may not be able to reach an IPv6 address. Then start
the daemon:

```sh
/usr/local/etc/rc.d/fips.sh start
fipsctl show status
```

`state` should read `running`. From now on pfSense starts the daemon at
boot. The log is `/var/log/fips.log`.

## Step 3: Send `.fips` names to the daemon

```sh
/usr/local/libexec/fips/fips-dns-setup
```

This is a separate step because it changes the firewall's own
configuration: it adds a marked block to **Services > DNS Resolver >
Custom options** and restarts the resolver. The rest of your custom
options are left alone. The daemon must be running first.

It ends with `Done. Verify with:` and two commands. If it warns that
`/etc/resolv.conf` has no local nameserver, follow the GUI steps it
prints, or the firewall will never ask its own resolver. If this
firewall uses the DNS Forwarder instead, it prints the one line to add
there.

To undo it, run `/usr/local/libexec/fips/fips-dns-teardown`, or restore
the earlier entry under **Diagnostics > Backup & Restore > Config
History**.

## Step 4: Check that traffic passes

```sh
drill test-us01.fips AAAA
ping6 <the address it returned>
```

`test-us01` is a public test node, which you can reach once one of your
peers is on the test mesh. On another mesh, use `<npub>.fips` for one of
its nodes.

Do not stop at the first command. The daemon answers `.fips` names from
its own data, so a name can resolve while no traffic crosses the mesh.

If names resolve, `fipsctl show peers` lists a connected peer, and the
ping still gets nothing, check that pfSense allows IPv6 at all:

```sh
pfctl -sr | grep -c "Block all IPv6"
```

Anything but `0` means that **System > Advanced > Networking > Allow
IPv6** is off. It is on by default. While it is off, pfSense blocks all
IPv6, mesh traffic included, and no firewall rule of yours can override
that.

## Step 5: Allow inbound connections, if you want them

By default pfSense blocks both kinds of inbound connection. Outbound
ones, and replies to them, pass without a rule. Allow only what you
need.

Other nodes refer to this one by its npub, which by default is a new one
at every start. Set `node.identity.persistent: true` in `fips.yaml` to
keep it; see [persistent-identity.md](persistent-identity.md).

**Nodes that dial this one** arrive on WAN, on UDP port 2121 in the
shipped configuration, or TCP port 8443. Under **Firewall > Rules >
WAN**, add a rule that passes the port to the WAN address. If you do not
want them, you can set `transports.udp.outbound_only: true` in
`fips.yaml`, which makes the node a client only over UDP.

**Mesh nodes that use a service on the firewall** arrive on the tunnel
interface. Find its name as `tun_name` in `fipsctl show status`. Assign
that interface under **Interfaces > Assignments**, then add pass rules
on it for the services you mean to expose. The rules decide who on the
mesh can reach the firewall, so give them a source address wherever you
can.

FreeBSD chooses the tunnel's name, such as `tun0`, and ignores
`tun.name`, while a pfSense assignment is tied to one name. Restart the
daemon and reboot once, and check that the name stays the same, before
you rely on those rules.

## Upgrade

```sh
pkg install ./<file>.pkg
/usr/local/etc/rc.d/fips.sh status
```

Use `pkg install`, not `pkg add`, which skips the package's upgrade
steps. If the second command says `not running`, start the daemon.

A pfSense upgrade keeps the package. After one that changes what
`pkg config abi` answers, such as CE 2.8.1 to 2.9.0, install the package
for the new answer.

## See also

- [../reference/packages.md](../reference/packages.md): files, log
  rotation, and what `pkg delete fips` keeps
- [packaging/pfsense/README.md](../../packaging/pfsense/README.md#debugging):
  more commands for finding a fault
- [diagnose-reachability.md](diagnose-reachability.md): when a node
  cannot be reached
