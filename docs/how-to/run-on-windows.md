# Run a Node on Windows

This guide installs FIPS on 64-bit Intel or AMD Windows from the release
`.zip`, runs the daemon as a Windows service, and reaches another node
from it. Where the package puts each file, and what an uninstall keeps,
is in [../reference/packages.md](../reference/packages.md).

A Windows node uses the UDP, TCP, Tor and Nym transports. Ethernet,
Bluetooth, `fips-gateway` and the native datagram API are not available
on Windows, and the package does not set the system up to resolve
`.fips` names; [Step 5](#step-5-reach-another-node) shows what to do
instead.

Run every command here in PowerShell. Where a step says *elevated*, open
PowerShell with "Run as administrator".

## Step 1: Unpack the zip and add Wintun

Download `fips-<version>-windows-x86_64.zip` from the GitHub release.
Check it as [verify-downloads.md](verify-downloads.md) shows, with
`checksums-windows.txt` as the checksums file. That guide uses `gpg` and
`sha256sum`, which Windows does not include, so either do it on another
machine that has them, or install GnuPG here for the `gpg` commands,
write `curl.exe` for `curl`, and replace the `sha256sum` command with
these:

```powershell
(Get-FileHash .\fips-<version>-windows-x86_64.zip).Hash
Get-Content .\checksums-windows.txt
```

The hash must equal the one listed for the zip; upper and lower case do
not matter. Then unpack the zip:

```powershell
Expand-Archive .\fips-<version>-windows-x86_64.zip -DestinationPath .\fips
cd .\fips
```

The daemon's network adapter needs the Wintun driver, which the zip does
not include. Download it from <https://www.wintun.net/>, and copy
`bin\amd64\wintun.dll` from the Wintun archive into the folder you just
unpacked, beside `fips.exe`. The installer in the next step copies it
into place.

## Step 2: Install the service

Elevated, from the unpacked folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\install-service.ps1
```

This installs the programs in `C:\Program Files\fips` and the
configuration in `C:\ProgramData\fips`, adds the first to the system
`PATH`, and registers the service `fips` to start with Windows. It does
not start the service. Open a new PowerShell window afterwards, since
one that is already open does not see the new `PATH`.

If the installer stops with an error, fix what the message names, then
run it again.

## Step 3: Configure the node

Edit the configuration, elevated:

```powershell
notepad C:\ProgramData\fips\fips.yaml
```

The shipped file has no peers. Add one as
[Join the test mesh](../tutorials/join-the-test-mesh.md#step-2-add-a-static-peer-to-the-daemon-config)
shows, and set `node.identity.persistent: true` if the node should keep
its npub across restarts. See
[persistent-identity.md](persistent-identity.md).

Only SYSTEM and Administrators can use `C:\ProgramData\fips`, because
the node's key is kept there. So these need an elevated window:

- reading or editing any file in it, the log included;
- `fipsctl keygen`, which writes `fips.key` there;
- `fipsctl address` with no argument, which reads that key.

Keep only files in the directory. The installer refuses to run over one
that holds a folder or a link.

## Step 4: Start the service and check it

Elevated:

```powershell
sc.exe start fips
```

Write `sc.exe`, not `sc`, which is another command in Windows
PowerShell. After a later change to `fips.yaml`, use
`Restart-Service fips`.

Then ask the daemon, from any window:

```powershell
fipsctl show status
```

`state` should read `running`, and `tun_state` should read `active`.

If `fipsctl` cannot connect, the daemon has probably exited. Windows
reports the service as running before the daemon has read its
configuration, so a mistake in `fips.yaml` shows only in the log.
Elevated:

```powershell
Get-Content C:\ProgramData\fips\fips.log -Tail 50
```

Add `-Wait` to follow the log as it is written.

If `state` reads `degraded` and `tun_state` reads `failed`, the network
adapter did not come up. The node still links to its peers and forwards
for them, but programs on this machine cannot use the mesh. The log line
that begins `Failed to initialize TUN, continuing without it` gives the
reason. When it goes on with `Failed to load wintun.dll`, put
`wintun.dll` in `C:\Program Files\fips`, elevated, and restart the
service.

## Step 5: Reach another node

The daemon answers `.fips` names on `::1`, port 5354, but Windows does
not ask it. Ask it yourself, and use the address it gives:

```powershell
nslookup -type=AAAA -port=5354 test-us01.fips. ::1
ping -6 <the address it returned, which begins with fd>
```

Keep the final dot in the name. `<npub>.fips.` works in the same place,
and so does any name in `C:\ProgramData\fips\hosts`, which ships with
the test mesh's nodes.

Look the name up even when you already know the address. An address
alone does not carry a node's public key, and the lookup is how the
daemon learns the key of a node that is not one of its peers.

## Let other nodes connect to this one

The node dials its own peers without any firewall change. For other
nodes to dial it, Windows Defender Firewall must allow the transport
ports, `2121/udp` and `8443/tcp` in the shipped configuration. The
installer adds no rule. Elevated:

```powershell
New-NetFirewallRule -DisplayName "FIPS UDP" -Direction Inbound `
  -Action Allow -Protocol UDP -LocalPort 2121
New-NetFirewallRule -DisplayName "FIPS TCP" -Direction Inbound `
  -Action Allow -Protocol TCP -LocalPort 8443
```

Services on this machine are a separate matter. The
[mesh firewall](enable-mesh-firewall.md) is for Linux only, so on
Windows it is the system's own firewall that decides which services the
mesh can reach through the `FIPS` network adapter. Check its rules
before you join a mesh you do not control.

`peers.allow` and `peers.deny` in `C:\ProgramData\fips` limit which
nodes may link to this one. The installer creates both empty, which
allows every node. See
[Peer ACL](../reference/security.md#peer-acl).

## Upgrade

Unpack the new zip and run its installer. It stops a running service,
replaces the programs and starts the service again. The commands, and
what to close first, are under
[Upgrading on Windows](../reference/packages.md#upgrading-on-windows).

You do not need to add `wintun.dll` again: the installer replaces the
installed copy only when the new folder has one.

## Move files from `\etc\fips`

Releases before v0.6.0 could read `fips.yaml`, `fips.key`,
`peers.allow` and `peers.deny` from `\etc\fips`. The node no longer
does, and the installer refuses to continue when it finds a key or a
peer list there and none in `C:\ProgramData\fips`. Elevated:

1. Review each file. Any local user can create files in `\etc\fips`, so
   delete a key or a list you do not recognise.
2. Move the ones that are this node's into `C:\ProgramData\fips`. If
   there is a `fips.yaml` there already, carry the settings you need
   into it and delete the old file instead: the service warns at every
   start while the old one is there. If you move the key, the file must
   set `node.identity.persistent: true`.
3. Run `install-service.ps1` again. A moved file keeps its old
   permissions until the installer resets them.

What else changed for such a node is in
[upgrade-a-node-to-v0.6.md](upgrade-a-node-to-v0.6.md#windows-etcfips-is-no-longer-read).

## See also

- [../reference/packages.md](../reference/packages.md#installing-and-removing):
  the uninstall command, and what it keeps
- [../reference/configuration.md](../reference/configuration.md): which
  configuration files a daemon started by hand reads
- [../reference/control-socket.md](../reference/control-socket.md#windows):
  the control port, which any local user can connect to
- [diagnose-reachability.md](diagnose-reachability.md): when a node
  cannot be reached
