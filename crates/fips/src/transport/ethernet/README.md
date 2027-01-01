# crates/fips/src/transport/ethernet

The raw Ethernet transport: FIPS frames sent directly on a named network
interface under their own EtherType (default `0x2121`), with neighbors
found by broadcast beacons. On Linux it uses an `AF_PACKET` /
`SOCK_DGRAM` socket; on macOS a BPF device (`/dev/bpf*`). It works on
Wi-Fi interfaces as on wired ones. The module is `transport::ethernet`,
declared in `../mod.rs` for Linux and macOS only. (`io.rs` still defines
empty Windows placeholder types, which that gate keeps from compiling.)

The node builds one `EthernetTransport` per `transports.ethernet` entry,
hands it a channel for presence edges, and drives it through
`TransportHandle::Ethernet` in `../mod.rs`. `EthernetConfig` is in
`crates/fips/src/config/transport.rs`. The transport is the one user today of three
shared modules one level up: `../presence.rs` (the presence state machine
and absence policy, re-exported here as `Presence` and `AbsencePolicy` so
the published path stays `transport::ethernet`), `../medium.rs` (wired or
wireless, read at each bind) and `../watcher.rs` (kernel link events). On
Linux it sizes its socket buffers through `../sockbuf.rs`.

## Binding and presence

The interface does not have to exist when the daemon starts.
`start_async` binds if it can and otherwise returns `Ok` with the
transport `Absent`. A binder task (`binder_loop`), alive for the
transport's whole life, then waits for the interface, binds when it
appears, tears the binding down when it goes, and rebinds when it
returns. Start-time absence and a runtime detach are the same transition.
An interface that goes away part-way through a bind is absent too: when the
kernel says so (`ENODEV` or `ENXIO`) to the bind itself or to the reads of
its MAC address and MTU that follow, they return `InterfaceUnavailable` and
the binder waits. Any other error at the first bind fails the start, an
interface MTU below 260 among them: it leaves less than the 256-byte least
link MTU after the frame header (`effective_mtu`). A bind refused later, on an
interface that appears or returns with such an MTU, is logged once at `error`
and retried with a back-off, so raising the MTU is enough. The interface MTU
is read only at a bind; a change while bound is not seen.

The mutable half of a bound interface (socket, effective MTU, local MAC,
medium, device index and the receive and beacon tasks) lives in a
`Binding` the binder replaces whole on a rebind, while sends, `mtu()` and
the control API read it through an `Arc`. A `None` socket is absence. The
binder wakes on a `LinkWatcher` event or a 1 s poll (`WATCH_INTERVAL`),
and probes at most ten times a second (`MIN_PROBE_INTERVAL`), because
macOS's `PF_ROUTE` source delivers every routing message on the host. It
detaches when the interface is gone, when its device was replaced under
the same name, or when a receive or beacon task has died: the receive
loop exits after 5 consecutive errors and the beacon sender after 3
consecutive send failures, and their exit is the detach signal. Each
presence edge is published to the node, which uses it for health (unless
the interface is configured `optional`) and for its egress MTU floor.
`recv_task_finished` reports the transport to the node as one that no longer
listens only when the binder itself has ended and either no receive loop runs
or the device it reads from is gone or replaced.

## Wire format

Every frame starts with the same 4-byte header,
`[type:1][flags:1][length:2 LE]`. The flags byte is sent as zero and
ignored on receipt.

- Data frame: `[0x00][flags][length:2 LE][payload][padding]`. The length
  field lets the receiver trim the zero padding a NIC adds to a short
  frame, which would otherwise be handed to AEAD verification as
  ciphertext. The effective MTU is the interface MTU less these 4 bytes,
  or the configured `mtu` if smaller. It is never below 256: a smaller
  configured `mtu` is raised by `Config::apply_floors`, and a smaller
  interface is not bound.
- Beacon: `[0x01][flags][length 1:2 LE][version 0x01]`, 5 bytes, sent to
  the broadcast address. It carries no key: a beacon tells the node only
  that a FIPS node is at the source MAC, and the node dials it
  anonymously and learns its identity from the handshake.

## Files

- `mod.rs`: `EthernetTransport`, the binder (`bind_and_spawn`, `bind_now`,
  `binder_loop`, `classify_detach`), the receive loop and its per-frame
  decision (`dispatch_frame`, `data_payload`), the beacon sender, MAC
  helpers, and `Drop`, which stops the binder and releases the socket for a
  transport dropped without `stop_async`. `dispatch_frame` ignores any frame
  whose source is a group address, since taking one as a peer would send
  link traffic to every host on the segment. It declares `rebind_tests`
  (Linux only), `detach_tests`, `congestion_tests`, `medium_tests`,
  `frame_tests`, `mtu_tests` and `exit_tests` from `tests/`, and still carries an inline
  `mod tests` block.
- `io.rs`: the socket abstraction. It selects the platform `PacketSocket`
  by `#[path]` (`io_linux.rs` or `io_macos.rs`, compiled as its child
  module `platform`) and provides `AsyncPacketSocket`: an `AsyncFd`
  wrapper on Linux, and on macOS a dedicated reader thread doing blocking
  BPF reads into a channel. It also holds the interface queries the binder
  uses: `interface_present` (by `getifaddrs`, `IFF_UP` only),
  `interface_index`, `interface_carrier`, `interface_error`, which tells an
  interface that has gone from a fault for both backends, and `send_frame`,
  the macOS reader thread's channel send that wakes on shutdown.
- `io_linux.rs`: the `AF_PACKET` socket: open, bind by device index,
  interface MTU and MAC, the kernel drop counter, and the socket's bound
  index, read back to tell a replaced device. It declares its drop tests
  from `tests/` and carries an inline `mod tests` block.
- `io_macos.rs`: the BPF socket. BPF works on whole frames, so `send_to`
  prepends the 14-byte Ethernet header and `recv_from` strips it, and one
  read can return several frames chained by `bpf_hdr`, split by
  `parse_next_frame`. The ioctl numbers and structure sizes are written
  out and held by compile-time assertions. Its ioctl tests come from
  `tests/`; its inline tests run on macOS only.
- `neighbor.rs`: the frame header and beacon format
  (`ETHERNET_HEADER_SIZE`, `BEACON_SIZE`, `build_beacon`, `parse_beacon`,
  which only says whether a frame is a valid beacon) and `NeighborBuffer`,
  the discovered peers `discover()` drains, keyed by source MAC, with no
  key hint, and capped at 1024 distinct MACs. A MAC already in the buffer
  is always refreshed, so a flood of new MACs cannot hide a known
  neighbor; beacons refused for room are counted.
- `addr.rs`: `parse_mac_string`, a colon-separated MAC to six bytes.
- `stats.rs`: `EthernetStats` and the snapshot `show_transports` reports.
- `tests/`: the unit tests kept out of the source files. Its README names
  each file and the privileges the namespace tests need.

## Rules for this level

- The transport object survives a detach. Configuration, `TransportId`,
  statistics and the neighbor buffer persist; only the descriptor and its
  tasks go. Recovery from a dead socket is the binder's job: a task that
  cannot go on exits, and the binder rebinds. Do not add socket reopening
  to the receive or beacon loops.
- Presence is `IFF_UP`, not carrier. Binding needs no carrier and a socket
  outlives a carrier flap, so carrier is reported in `show_transports` and
  never steers the transport.
- The detach log line's `reason=` strings (`interface down`,
  `interface replaced`, `socket died`) are what operators grep for, and
  the unit test `detach_reason_labels_are_the_ones_greppers_expect` pins
  them. Changing one changes an interface.
- The binding is tied to a device index, not a name. A device recreated
  under the same name gets a new index; one that leaves the namespace and
  returns keeps its index, so the socket's own bound index is what shows
  it was replaced.
- A send while absent fails as absence, not as `NotStarted`, so a caller
  can tell an interface that is away from a transport never started.
- The neighbor buffer's cap bounds what an unauthenticated broadcast
  frame naming a new MAC each time can make the node hold.
- New unit tests go in `tests/`, not in a source file's inline block.
