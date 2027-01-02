# crates/fips/src/transport/ethernet

The raw Ethernet transport: FIPS frames sent directly on a named network
interface under their own EtherType (default `0x2121`), with neighbors
found by broadcast beacons. On Linux it uses an `AF_PACKET` /
`SOCK_DGRAM` socket; on macOS a BPF device (`/dev/bpf*`). It works on
Wi-Fi interfaces as on wired ones. The module is `transport::ethernet`,
declared in `../mod.rs` for Linux and macOS only. (`io.rs` still defines
empty Windows placeholder types, which that gate keeps from compiling.)

The node builds one `EthernetTransport` per `transports.ethernet` entry,
hands it its public key for beacons and a channel for presence edges, and
drives it through `TransportHandle::Ethernet` in `../mod.rs`.
`EthernetConfig` is in `crates/fips/src/config/transport.rs`. The rules for an
interface that can come and go are `fips_core::transport::presence`, whose
`Presence` and `AbsencePolicy` are re-exported here, so the published path stays
`transport::ethernet`. What a frame is, how one is written, which neighbours
are kept, when to beacon and when to give up a failing socket is
`fips_core::transport::ethernet`. The transport uses two shared
modules one level up: `../medium.rs`
(wired or wireless, read at each bind, which only this transport asks) and
`../watcher.rs` (kernel link events, which a UDP instance bound to an interface
and the node watch too). On Linux it sizes its socket buffers through
`../sockbuf.rs`.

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
interface MTU below 259 among them: it leaves less than the 256-byte least
link MTU after the frame header (`payload_mtu` in `fips-core`). A bind refused later, on an
interface that appears or returns with such an MTU, is logged once at `error`
and retried with a back-off, so raising the MTU is enough. The interface MTU
is read only at a bind; a change while bound is not seen.

When to look at the interface, when to bind it, how long to back off and when a
binding is over is decided by the presence machine
(`fips_core::transport::presence::machine`), which is behind the transport's one
lock (`Shared`). `BinderContext::drive` tells it what happened and does what it
answers: it looks (`look`), binds (`bind_now`), tears down, publishes an edge
(`publish`) and writes the log (`tell`). A start, a stop and the binder all go
through it. The start makes the first look and the first bind itself, and the
binder goes on from the wait the start ended with.

The mutable half of a bound interface (socket, effective MTU, local MAC,
medium, device index and the receive and beacon tasks) lives in a
`Binding` that is replaced whole on a rebind, while sends and `mtu()` read it
through an `Arc` without the transport's lock. A `None` socket is absence. The
binder wakes the machine on a `LinkWatcher` event or after 1 s (`PROBE_EVERY`),
and the machine looks at most ten times a second (`PROBE_GAP`), because
macOS's `PF_ROUTE` source delivers every routing message on the host. It
detaches when the interface is gone, when its device was replaced under
the same name, or when a receive or beacon task has died: the receive
loop exits after 5 consecutive errors and the beacon sender after 3
consecutive send failures (`Reads` and `Beacons` in `fips-core`), and their exit is
the detach signal. Each
presence edge is published to the node, which uses it for health (unless
the interface is configured `optional`) and for its egress MTU floor.
`recv_task_finished` reports the transport to the node as one that no longer
listens only when the binder itself has ended and either no receive loop runs
or the device it reads from is gone or replaced.

## Wire format

The bytes are written and read by `fips_core::transport::ethernet`.

- Data frame: `[0x00][length:2 LE][payload][padding]`. The length field
  lets the receiver trim the zero padding a NIC adds to a short frame,
  which would otherwise be handed to AEAD verification as ciphertext. The
  effective MTU is the interface MTU less these 3 bytes, or the configured
  `mtu` if smaller. It is never below 256: a smaller configured `mtu` is
  raised by `Config::apply_floors`, and a smaller interface is not bound.
- Beacon: `[0x01][version 0x01][x-only public key:32]`, 34 bytes, sent to
  the broadcast address.

## Files

- `mod.rs`: `EthernetTransport`, the binder (`BinderContext`, `bind_now`,
  `binder_loop`), the receive loop, `dispatch_frame`, which carries out what
  `fips-core` takes a frame for and counts and logs it, the beacon sender,
  `format_mac`, and `Drop`, which stops the binder and releases the socket for a
  transport dropped without `stop_async`. It declares `rebind_tests`
  (Linux only), `detach_tests`, `congestion_tests`, `medium_tests`,
  `frame_tests`, `mtu_tests`, `send_tests` and `loop_tests` (Linux only),
  `exit_tests`, `log_tests` and `tests` from `tests/`.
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
  index, read back to tell a replaced device.
- `io_macos.rs`: the BPF socket. BPF works on whole frames, so `send_to`
  prepends the 14-byte Ethernet header and `recv_from` strips it, and one
  read can return several frames chained by `bpf_hdr`, split by
  `parse_next_frame`. The ioctl numbers and structure sizes are written
  out and held by compile-time assertions. Its tests run on macOS only.
- `addr.rs`: `parse_mac_string`, a colon-separated MAC to six bytes.
- `stats.rs`: `EthernetStats` and the snapshot `show_transports` reports.
- `tests/`: the unit tests kept out of the source files. Its README names
  each file and the privileges the namespace tests need.

## Rules for this level

- The transport's lock is an ordinary one, which blocks the thread. It is never
  held across an `.await`, nor while the interface is looked at or bound. It covers
  the presence machine and the neighbours heard; of the frames only a beacon takes
  it, and a data frame none. What the
  presence machine answers is done under it, in order, so that the node and the
  log are told in the order things happened. A socket that was let go is dropped
  with the lock free, since on macOS the last drop waits for the reader thread.
- `bind_now` fills the `Binding` before the machine hears of the bind, so the
  transport never reads as bound without a socket.
- The transport object survives a detach. Configuration, `TransportId`
  and statistics persist; only the descriptor, its tasks and the neighbours heard
  through it go. Recovery from a dead socket is the binder's job: a task that
  cannot go on exits, and the binder rebinds. Do not add socket reopening
  to the receive or beacon loops.
- Presence is `IFF_UP`, not carrier. Binding needs no carrier and a socket
  outlives a carrier flap, so carrier is reported in `show_transports` and
  never steers the transport.
- The detach log line's `reason=` strings (`interface down`,
  `interface replaced`, `socket died`) are what operators grep for, and
  the unit test `detach_reason_labels_are_the_ones_greppers_expect` in
  `fips-core` pins them. Changing one changes an interface.
- The binding is tied to a device index, not a name. A device recreated
  under the same name gets a new index; one that leaves the namespace and
  returns keeps its index, so the socket's own bound index is what shows
  it was replaced.
- A send while absent fails as absence, not as `NotStarted`, so a caller
  can tell an interface that is away from a transport never started.
- No rule about a frame is written here. What is heard, kept or refused is
  decided in `fips-core`, the same for both platforms; this file counts it, logs it
  and hands it on.
- Unit tests go in `tests/`, never in a source file.
