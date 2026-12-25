# Set Up a Bluetooth (BLE) Peer Link

FIPS supports Bluetooth Low Energy as a transport for short-range
mesh extension — same room, same building, no IP infrastructure
between the two endpoints. The BLE transport runs as L2CAP
Connection-Oriented Channels on a configurable PSM and reports
per-link MTU back to the mesh layer for path-MTU computation.

For the design rationale and per-link MTU model, see
[../design/fips-transport-layer.md](../design/fips-transport-layer.md).
For all `transports.ble.*` configuration keys, see
[../reference/configuration.md](../reference/configuration.md).

> **Experimental.** The BLE transport works but is still maturing.
> Expect rougher edges than UDP or TCP — particularly around link
> stability under interference and MTU negotiation on older
> controllers. Treat it as you would any experimental transport in a
> production deployment.

## When to use

BLE is the right transport when:

- Two nodes are within roughly 10 metres line-of-sight (more with
  external antennas, less through walls).
- You want a self-contained mesh segment with no shared WiFi or
  Ethernet between the participants.
- You can work within practical L2CAP CoC throughput (1-2 Mbps in
  good conditions, often substantially less under interference or
  at range) and the higher latency variance compared to WiFi.

It is **not** the right transport for backbone links between rooms
where WiFi or Ethernet exists, for high-throughput data, or for any
deployment where range matters more than infrastructure-freedom.

## Platform support

The BLE transport is built for glibc Linux, macOS and Android. On
Linux the runtime depends on BlueZ via the `bluer` crate, which in
turn needs `glibc` (musl builds skip BLE; the build script gates the
crate accordingly). On Android the radio is supplied by the
embedding application.

On macOS the transport uses CoreBluetooth. macOS does not give
Bluetooth to a root launchd daemon, so the package also installs a
per-user LaunchAgent that lends the radio to the daemon while a
member of the `fips` group is logged in. So far only Mac-to-Android
links have been checked on hardware; Mac-to-Linux and Mac-to-Mac are
untested. Linux and Android cannot dial a Mac, so with a Linux or
Android peer the link forms only from the Mac's own dial, and the Mac
needs `auto_connect: true`.
[Set up a Mac](#set-up-a-mac) covers the agent, the settings a Mac
needs and its other limits, which are also listed in the BLE section
of [../reference/configuration.md](../reference/configuration.md).

| Platform | BLE transport |
| -------- | -------------- |
| Linux (glibc) | Supported. |
| Linux (musl, OpenWrt) | Disabled at build time. |
| macOS | CoreBluetooth; only Mac-to-Android checked on hardware. |
| Windows | Not supported. |

The rest of this guide describes Linux, apart from
[Set up a Mac](#set-up-a-mac). The Debian package
`Recommends: bluez`; install it explicitly if you opted out:

```sh
sudo apt install bluez
```

## Prerequisites

Both endpoints need:

1. A BLE-capable HCI adapter visible to BlueZ. Confirm with:

   ```sh
   sudo bluetoothctl show
   ```

   Note the controller name (typically `hci0`).

2. The `bluetoothd` service running and the adapter powered on:

   ```sh
   sudo systemctl enable --now bluetooth
   sudo bluetoothctl power on
   ```

3. Sufficient privileges for the FIPS daemon. There are two
   independent privilege concerns; the BLE-only deployment case
   (mesh router with `tun.enabled: false`) needs only the second.

   - **TUN adapter (always required when `tun.enabled: true`).**
     The daemon needs `CAP_NET_ADMIN` to create and configure the
     TUN device. The shipped systemd unit handles this by running
     as root; if you prefer to drop privileges, see
     [run-as-unprivileged-user.md](run-as-unprivileged-user.md).

   - **BLE access (required for this how-to).** BlueZ exposes
     L2CAP and D-Bus paths under either group membership or
     `CAP_NET_RAW`. Pick one:

     - Run the daemon as root. The shipped systemd unit takes
       this route.
     - Run as an unprivileged user that is a member of the
       `bluetooth` group. No additional capability is needed for
       the BLE side.
     - Run as an unprivileged user with no group membership, and
       grant the binary `CAP_NET_RAW`:

       ```sh
       sudo setcap cap_net_raw+ep $(which fips)
       ```

       This bypasses BlueZ's polkit/group check by holding
       `CAP_NET_RAW` directly. If you also need `CAP_NET_ADMIN`
       for TUN, combine them:

       ```sh
       sudo setcap cap_net_admin,cap_net_raw+ep $(which fips)
       ```

4. An L2CAP PSM for this node to listen on. The default is `0x0085`
   (133); override only if you need to coexist with another L2CAP
   service on that PSM. The two endpoints do not need the same
   value: Linux and Android nodes advertise the PSM they listen on,
   and a node that has scanned a peer's advertisement dials the PSM
   it carries. A node dials its own configured PSM only when it has
   learned none for that peer. (macOS and Android choose the
   listening PSM themselves, whatever is configured.) Choose a value
   from `0x0080` to `0x00FF`: a scanning node ignores an advertised
   PSM outside that range, and Linux refuses one above it.

## Configuration

Add a `ble` block under `transports` in `fips.yaml`. A minimum BLE-
active node looks like this:

```yaml
transports:
  ble:
    adapter: "hci0"
    advertise: true
    scan: true
    auto_connect: true
    accept_connections: true
```

Note: `auto_connect: true` is intentionally non-default (the default
is `false`). For a symmetric ground-up discovery flow where either
side may dial, both ends must opt in explicitly.

| Key | Purpose |
| --- | ------- |
| `adapter` | HCI controller name. Default: `hci0`. |
| `psm` | L2CAP PSM to listen on, and the dial fallback. Default: `0x0085`. |
| `mtu` | Default L2CAP CoC MTU. Default: `2048`. The kernel may negotiate lower per link. |
| `max_connections` | Concurrent BLE connections. Default: `7` (Bluetooth controllers typically support up to ~7 simultaneous L2CAP CoCs). |
| `advertise` | Broadcast our BLE adverts so other FIPS nodes discover us. No effect with `accept_connections: false`. Default: `true`. |
| `scan` | Listen for other FIPS nodes' BLE adverts. Default: `true`. |
| `auto_connect` | Initiate a BLE connection to discovered FIPS adverts. Default: `false`. |
| `accept_connections` | Accept inbound L2CAP connections. Default: `true`. |
| `connect_timeout_ms` | Outbound L2CAP connect timeout. Default: `10000`. |
| `probe_cooldown_secs` | After probing a BD_ADDR (success or failure), wait this long before probing it again. Default: `30`. |

Two pairing patterns are common:

**Symmetric auto-discovery.** Both nodes advertise, scan, and
auto-connect. Whichever side completes the L2CAP connection first
wins; the other side aborts its in-flight attempt. This is the
"toss two devices in the same room" setup.

```yaml
# Both nodes
transports:
  ble:
    adapter: "hci0"
    advertise: true
    scan: true
    auto_connect: true
    accept_connections: true
```

**Asymmetric peripheral / central.** One node only listens
(peripheral), the other actively dials (central). Useful when one
endpoint is a dedicated bootstrap and the other is mobile.

```yaml
# Listener
transports:
  ble:
    adapter: "hci0"
    advertise: true
    scan: false
    auto_connect: false
    accept_connections: true
```

```yaml
# Dialer
transports:
  ble:
    adapter: "hci0"
    advertise: false
    scan: true
    auto_connect: true
    accept_connections: false
```

After editing, restart the daemon on each side:

```sh
sudo systemctl restart fips
```

## Verify

On each endpoint, confirm the transport came up:

```sh
fipsctl show transports
```

Look for an entry of type `ble` with `state` `up`. The `mtu` field
reports the configured default; per-link MTU is reported separately.

Confirm the link is established:

```sh
fipsctl show peers
```

The peer entry for the BLE-attached neighbour should report
`transport_type: "ble"` and a non-zero `last_seen_ms`.

BLE peering is auto-discovery only: there is no `fipsctl connect`
path for BLE (the command accepts `udp`, `tcp`, `tor`, and
`ethernet` only). Links come up via advert/scan; if you don't see
the peer here, the configuration above is the only knob.

To watch the link in real time, use `fipstop`'s **Peers** and
**Transports** tabs:

```sh
fipstop
```

The Performance tab reports the per-link MMP metrics — SRTT, loss
rate, ETX — which on BLE typically run an order of magnitude worse
than over UDP, with much higher jitter.

## Set up a Mac

On a Mac the transport uses CoreBluetooth. macOS does not let a root
launchd daemon use Bluetooth, and that is how the package runs `fips`,
so the radio comes from a second process: the BLE agent,
`fips-ble-agent --ble-agent`, which the package runs as the
LaunchAgent `com.fips.ble-agent` in each logged-in user's desktop
session. The agent owns the radio and lends it to the daemon over
`/var/run/fips/ble-agent.sock`, which only members of the `fips` group
can open. So far only links between a Mac and an Android device have
been checked on hardware; Mac-to-Linux and Mac-to-Mac links are
untested.

### What a Mac needs

1. The macOS package, installed with
   `sudo installer -pkg fips-<version>-macos-<arch>.pkg -target /`. It
   installs the daemon and the agent, creates the `fips` group, adds the
   user logged in at the console to it, and starts the agent in each
   logged-in desktop session.

2. A member of the `fips` group logged in to the desktop. BLE works
   only while one is: the agent runs in a desktop login session and
   stops when that user logs out. To add another user, with their
   short user name in place of `<user>`:

   ```sh
   sudo dscl . -append /Groups/fips GroupMembership <user>
   ```

   A user added to the group, the one the installer added included, may
   have to log out and back in before the agent can open the daemon's
   socket.

3. Bluetooth permission for the agent. The first time the agent runs,
   macOS asks whether it may use Bluetooth, giving the reason "FIPS uses
   Bluetooth Low Energy to discover and connect to nearby mesh peers."
   Allow it. If it was refused, allow it in System Settings, under
   Privacy & Security, Bluetooth, then restart the agent:

   ```sh
   launchctl kickstart -k gui/$(id -u)/com.fips.ble-agent
   ```

4. Bluetooth turned on. Turning it off and on again needs no restart of
   the daemon or the agent.

### Configure the Mac

The shipped `/usr/local/etc/fips/fips.yaml` already has a `transports:`
key, holding `udp` and `tcp` and a `ble` block commented out below them.
Add a `ble` block under that key, beside `udp` and `tcp`, rather than a
second `transports:` key:

```yaml
transports:
  udp:
    bind_addr: "0.0.0.0:2121"   # as shipped
  tcp:
    bind_addr: "0.0.0.0:8443"   # as shipped
  ble:
    advertise: true
    scan: true
    auto_connect: true
    accept_connections: true
```

- `auto_connect: true` is required. Linux and Android cannot dial a
  Mac, so a link with either forms only when the Mac dials. Between two
  Macs, either one's dial forms the link.
- `scan: true` is required too. CoreBluetooth hides link addresses, so a
  Mac dials only peers it has scanned. A BLE address under `peers` that
  names any adapter but `ble0`, such as `hci0/AA:BB:CC:DD:EE:FF`, cannot
  be dialled, and the daemon refuses to start with one: its error says
  the address "cannot be dialled on macOS".
- Configure one `ble` instance. A Mac has one radio, and the daemon
  refuses to start with two: its error says the platform "has a single
  Bluetooth radio, so configure one".
- `adapter` is ignored. macOS chooses the PSM the Mac listens on, and
  the Mac serves it over GATT, where other Macs read it, since its
  advertisement cannot carry it. The configured `psm` is only the PSM
  the Mac dials when a peer neither advertises nor serves one.

Then restart the daemon:

```sh
sudo launchctl kickstart -k system/com.fips.daemon
```

### Check the Mac

`fipsctl show transports` lists the `ble` transport as `up` whether or
not the agent has lent it the radio, so read the logs. The daemon logs
to `/usr/local/var/log/fips/fips.log`:

```sh
grep 'BLE' /usr/local/var/log/fips/fips.log
```

Under launchd the daemon is refused Bluetooth and says so at warn, in
`BLE: CoreBluetooth access denied to this process`; that is expected.
It then logs `BLE: waiting for the fips BLE agent`, and
`BLE: fips BLE agent connected; radio up` once the agent has connected.
Each user's agent logs to `~/Library/Logs/fips/ble-agent.log`. A working
agent logs `FIPS BLE agent starting`, `BLE: CoreBluetooth radio up` and
`BLE agent: connected to the daemon`. An agent the daemon turns away
logs that last line too, so the daemon's
`BLE: fips BLE agent connected; radio up` is the line that shows the
radio is lent. Then check the link with `fipsctl show peers`, as in
[Verify](#verify).

When the daemon never logs that the agent connected, the agent's log
says why:

| Agent log | Meaning | What to do |
| --------- | ------- | ---------- |
| `BLE: CoreBluetooth access denied to this process` | The agent has no Bluetooth permission. | Allow it, as in step 3 above, and restart the agent. |
| `BLE: Bluetooth is off` | Bluetooth is turned off. | Turn it on. |
| `BLE agent: another agent lends the daemon its radio; standing by` | Another agent holds the radio: another logged-in user's, or one run from a terminal. The daemon takes one agent at a time. | Nothing, if the other agent is the one you want. This one tries again, waiting up to 60 s between tries. |
| `BLE agent: not the daemon; not serving it` | The socket is held by a process that is not running as root. | Stop that process and restart the daemon. |
| Nothing after `BLE: CoreBluetooth radio up` | The agent cannot reach the daemon's socket. It logs why only at debug. | Check that the daemon is running and that the user is in the `fips` group in this login session; log out and back in after adding them. |

No log file at all means the agent is not running for this user;
`launchctl print gui/$(id -u)/com.fips.ble-agent` shows its state.

### Run the agent from a terminal

To watch the agent directly, stop the LaunchAgent and run the agent in
a terminal, where it logs to the terminal rather than to its file.
`RUST_LOG=debug` shows the lines it logs only at debug, such as why it
cannot reach the daemon:

```sh
launchctl bootout gui/$(id -u)/com.fips.ble-agent
RUST_LOG=debug fips-ble-agent --ble-agent
```

If its output shows `BLE: CoreBluetooth access denied to this process`,
allow the terminal application in System Settings, under Privacy &
Security, Bluetooth. Without the `bootout`, the daemon refuses the
second agent while the LaunchAgent's is connected. Stop the agent with
Ctrl-C, and start the LaunchAgent again with:

```sh
launchctl bootstrap gui/$(id -u) /Library/LaunchAgents/com.fips.ble-agent.plist
```

The daemon itself uses CoreBluetooth whenever macOS lets it, as it can
when started from a terminal that has Bluetooth permission rather than
by launchd, and then needs no agent.

## Troubleshooting

### Transport never comes up

Check the BlueZ side first:

```sh
systemctl status bluetooth
sudo bluetoothctl show
```

If `bluetoothctl show` reports `Powered: no`, fix that before
debugging FIPS. The FIPS daemon will log a warning if it cannot
acquire the adapter.

If the FIPS log contains `bluer` D-Bus errors, the daemon usually
lacks permission. Run as root, add the fips user to the
`bluetooth` group, or grant the binary `CAP_NET_RAW`.

### Peers see each other but never connect

Verify `accept_connections` is true on at least one side and
`auto_connect` is true on at least one side. Two listen-only nodes
will discover each other but never establish an L2CAP connection.

A dialer uses the PSM in the peer's advertisement, so the two
ends' `psm` values need not match. They must match only when the
dialer has learned no PSM for the peer: its advertisement carries
none or one outside `0x0080` to `0x00FF`, which is ignored, or the
dialer runs with `scan: false`. A mismatch then
presents as adverts visible (in `fipstop` discovery counters) but
every connect attempt fails.

On Linux a dial uses the address type BlueZ has recorded for the peer,
so a peer that advertises from a random address, as Android devices and
BlueZ hosts with privacy turned on do, is dialled at a random address. A
peer BlueZ has no record of, such as a configured address the node has
not scanned, is dialled at a public address, so a configured address
for a peer that uses a random one connects only once the node has
scanned that peer. v0.5.3 and earlier dialled every peer at a public
address, and could not connect to a peer advertising from a random one.

### Link comes up but throughput is poor

Practical L2CAP CoC throughput in good conditions reaches
1-2 Mbps, but interference, range, and controller capability all
push it lower. FIPS carries BLE over an L2CAP connection-oriented
channel rather than GATT, so there is no ATT_MTU to negotiate: the
per-connection L2CAP CoC MTU applies, defaulting to 2048. The
measured path MTU is the `path_mtu` field of `fipsctl show mmp`,
under the session layer; `show peers` omits it and `show
transports` carries only the transport-wide default.

If MTU is unexpectedly low, both endpoints must support and have
negotiated the BlueZ L2CAP `cocmode=2` extension. Older Bluetooth
controllers cap MTU regardless.

### Unstable links / repeated reconnects

Bluetooth in busy 2.4 GHz environments suffers from WiFi
interference. Switch the adapter to a less crowded channel (kernel
side, not configurable from FIPS) or add an external antenna. The
`probe_cooldown_secs` tunable backs off retry attempts; raise it if
the daemon log shows many short-lived probes.

### Other Bluetooth devices lost their pairing

v0.5.3 and earlier, on Linux, removed every device BlueZ had recorded on
the adapter when the transport started scanning. That deleted the pairing
keys, trust and block settings of the host's own keyboards, headsets and
other devices, and dropped any of them that were connected. The
transport now removes only devices that are not paired, trusted, blocked
or connected. A device that v0.5.3 or earlier unpaired has to be paired
again.

### Permission errors on socket open

Most modern systemd installs do not allow non-root processes to
open raw L2CAP sockets without an explicit policy. Run the daemon
as root (the shipped systemd unit does this) or add a `polkit`
rule for the `bluetooth` group.

## See also

- [../design/fips-transport-layer.md](../design/fips-transport-layer.md)
  — per-transport MTU reporting and the BLE row of the supported-
  transports table.
- [../reference/configuration.md](../reference/configuration.md) —
  full `transports.ble.*` reference.
- [run-as-unprivileged-user.md](run-as-unprivileged-user.md) —
  adjacent privilege handling for the daemon process.
