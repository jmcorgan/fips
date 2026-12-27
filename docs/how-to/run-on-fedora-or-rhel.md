# Run a Node on Fedora or RHEL

This guide installs the `fips-mesh` RPM on Fedora, RHEL 9 or later, or a
rebuild of RHEL, and fits the node to the firewall those systems run,
firewalld. It also covers RHEL 9's missing `.fips` name resolution.

A node that runs the Linux tarball, of any version, has to be moved to
the RPM in a set order. Follow
[Upgrading a packaged node](../reference/packages.md#upgrading-a-packaged-node)
instead of Step 1, then come back for the rest.

## Step 1: Install the package

Download the RPM for your architecture from the GitHub release, check it
as [verify-downloads.md](verify-downloads.md) shows, and install it:

```sh
sudo dnf install ./fips-mesh-<version>-<release>.<arch>.rpm
```

The package is named `fips-mesh` because Fedora's own `fips` is an
unrelated image viewer. The two conflict, so remove that one first if
you have it.

The install enables `fips` and `fips-dns` for the next boot and starts
neither. Add your peers to `/etc/fips/fips.yaml` now, and start the node
in Step 4, after the firewall is ready.

## Step 2: Let other nodes connect to this one

Skip this step if the node only dials out.

Other nodes dial this one by its npub, which by default is a new one at
every start. Set `node.identity.persistent: true` in
`/etc/fips/fips.yaml` to keep it; see
[persistent-identity.md](persistent-identity.md).

Nodes that dial this one arrive on your ordinary network interface, on
`2121/udp` and `8443/tcp` in the shipped configuration. The default
firewalld zone on RHEL, CentOS Stream and Fedora Server does not allow
them. Open the ports:

```sh
sudo firewall-cmd --permanent --add-port=2121/udp --add-port=8443/tcp
sudo firewall-cmd --reload
```

This changes the default zone. If `firewall-cmd --get-active-zones`
shows your interface in another one, add `--zone=<name>` to the first
command.

Fedora Workstation's default zone already allows ports 1025 to 65535 for
both protocols, so nothing is needed there.

## Step 3: Choose what filters the mesh interface

Nothing assigns `fips0` to a firewalld zone, so it falls in the default
one, and that zone decides which of this host's services the mesh can
reach. On RHEL that includes SSH. On Fedora Workstation it includes
every port from 1025 up.

Let the FIPS mesh firewall decide instead. It drops everything inbound
from the mesh except replies and ping until you allow more. Do the two
parts in this order, because the `trusted` zone accepts everything:

1. Load the mesh firewall, now and at every boot:

   ```sh
   sudo systemctl enable --now fips-firewall
   ```

2. Put `fips0` in the `trusted` zone:

   ```sh
   sudo firewall-cmd --permanent --zone=trusted --change-interface=fips0
   sudo firewall-cmd --reload
   ```

To open a service to the mesh, add a rule under `/etc/fips/fips.d/` as
[enable-mesh-firewall.md](enable-mesh-firewall.md#extend-with-per-host-allowances-via-drop-ins)
shows. Opening the port with `firewall-cmd` does not open it in the mesh
firewall, and `firewall-cmd --list-all` does not show the mesh
firewall's rules.

If you use another `tun.name`, put that name in the `firewall-cmd`
command and in the mesh firewall's `fips_if`
([how](enable-mesh-firewall.md#if-you-rename-the-tun)).

## Step 4: Start the node

`.fips` names need a resolver on this host that `fips-dns` can
configure. Fedora runs one, systemd-resolved. A stock RHEL 9 or a
rebuild of it does not, so there run the first three commands under
[`.fips` DNS integration](../reference/packages.md#fips-dns-integration)
before you go on.

```sh
sudo systemctl start fips fips-dns
```

## Step 5: Check

```sh
sudo fipsctl show status
sudo firewall-cmd --get-zone-of-interface=fips0
sudo nft list table inet fips
getent ahosts test-us01.fips
```

In turn, these should show `state` as `running`, the zone `trusted`, the
mesh firewall's rules, and an address that begins with `fd`.

If the last one prints nothing, look at what `fips-dns` found:

```sh
sudo journalctl -u fips-dns
```

`No supported DNS resolver detected` means that no resolver it can
configure was running.

## Upgrade

Install the new RPM with the same `dnf install` command. A running
daemon is restarted for you, after `dnf` has finished, so check
`systemctl status fips`. If you edited `/etc/fips/fips.nft`, look for a
`fips.nft.rpmnew` beside it and
[merge it](enable-mesh-firewall.md#merge-a-new-baseline-after-an-upgrade).

## See also

- [../tutorials/join-the-test-mesh.md](../tutorials/join-the-test-mesh.md):
  add a first peer and reach the mesh through it
- [../reference/packages.md](../reference/packages.md): files, services
  and what a remove keeps
- [diagnose-reachability.md](diagnose-reachability.md): when a node
  cannot be reached
