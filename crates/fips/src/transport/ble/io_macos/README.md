# crates/fips/src/transport/ble/io_macos

The macOS backend of the BLE transport, over CoreBluetooth. CoreBluetooth
is reachable from Rust (through `objc2`), but it is delegate-driven and
moves an L2CAP channel's bytes through Foundation streams, which is the
shape `../io_radio.rs` already adapts for the Android embedder. So this
backend does not implement `BleIo` itself: it plays the embedder's part in
process. `corebluetooth::MacRadio` implements `BleRadio`, installs a
`BleRadioBridge` into a `BleRadioSlot` whenever Bluetooth comes up, and the
transport runs over `RadioIo`. A Bluetooth toggle is the radio-replaced
case the slot exists for.

The module is `transport::ble::io_macos`, declared from `../mod.rs` on
macOS and, under `cfg(test)`, on every host. Only `corebluetooth.rs` is
macOS only; everything else is platform-neutral and runs in an ordinary
test run. On macOS `create_transports` (`crates/fips/src/node/mod.rs`) calls
`corebluetooth::start_daemon_radio` once per BLE instance and builds the
transport over `RadioIo::with_owner`. `crates/fips/src/bin/fips.rs` runs
`corebluetooth::run_agent` for `fips --ble-agent`. The objc2 crates are
macOS-only dependencies in `crates/fips/Cargo.toml`, and
`crates/fips/build.rs` embeds `crates/fips/Info.plist` in the binary, because CoreBluetooth kills a
process that has no `NSBluetoothAlwaysUsageDescription`.

## The daemon and the agent

macOS gives CoreBluetooth only to processes in a user's login session,
never to a root launchd daemon. `start_daemon_radio` therefore starts the
in-process radio with a fallback: when CoreBluetooth refuses the process,
the daemon listens on `AGENT_SOCKET_PATH` (`/var/run/fips/ble-agent.sock`,
group `fips`, mode `0770`) for a BLE agent, which is the same `fips`
binary run as a per-user LaunchAgent (`packaging/macos/`, label
`com.fips.ble-agent`). The agent owns the radio and lends it to the daemon
over the socket. Each agent connection becomes a bridge installed into the
same slot, so the transport cannot tell the two apart: an agent that
disconnects is a radio switched off, one that reconnects is a radio
replaced. Only one radio ever feeds a slot.

## Files

- `mod.rs`: the platform-neutral logic. `FIPS_SERVICE_UUID` (the UUID the
  BlueZ backend also advertises), `uuid16` and `is_psm_service_data_key`
  for reading adverts, `peer_addr` (CoreBluetooth's per-host peer
  identifier mapped onto the six bytes a `BleAddr` carries), `DialPlan`
  (which PSM a dial ends on, one GATT step at a time), `AdvertThrottle`
  (an unchanged advert from one peer passed on at most once a second),
  `Listener` and `PublishOutcome` (the L2CAP listener's publish state), and
  `spawn_pumps` with the `ChannelRead` and `ChannelWrite` traits, the two
  blocking threads per channel that move bytes between a platform stream
  and the bridge.
- `corebluetooth.rs` (macOS only): `MacRadio`, the only code that speaks
  Objective-C. It owns a `CBCentralManager` (scan, dial) and a
  `CBPeripheralManager` (listen, advertise, serve the GATT PSM), both
  delivering callbacks on one private serial dispatch queue; every
  CoreBluetooth call is made on that queue, and all CoreBluetooth state is
  in one `QueueState` only the queue touches. Also `start_daemon_radio`
  and `run_agent`.
- `agent.rs`: the agent's side, `run`, written against `BleIo` rather than
  CoreBluetooth: on macOS it runs over `RadioIo` and the in-process radio,
  and in tests over `MockBleIo`, which is how it is tested end to end on
  any host. It connects only once the radio is up, ends the session when
  the radio goes down or comes back on another PSM, and reconnects with a
  delay from 2 s up to 60 s. It serves only a socket answered by the
  expected user; `run_agent` passes root.
- `agent_proto.rs`: the wire protocol between daemon and agent (`VERSION`
  2): the `BleRadio` commands and the bridge's `deliver_*` callbacks
  flattened into frames of `len: u32 BE | tag: u8 | payload`, at most
  `MAX_FRAME` (128 KiB), with a hello frame of at most 16 bytes. Channels
  are named by the agent's identifier for them.
- `agent_server.rs`: `AgentServer`, the daemon's side. One agent at a
  time: a second that says hello while one is live is answered
  `Frame::Busy` and dropped. Plain threads: one accepting, one reading
  each connection, one writing its control frames, and one pulling each
  open channel's outbound bytes. The accepting thread waits a second after
  an accept error a retry would meet again (`crate::utils::accept`).
- `tests/`: the unit tests for the files here; its README describes it.

## Rules for this level

- Keep CoreBluetooth calls in `corebluetooth.rs` and logic out of it, so
  the logic is tested on every host. Nothing is scheduled on a run loop;
  the daemon does not give its main thread to `CFRunLoopRun()`.
- Outbound bytes between daemon and agent are credit-based per channel
  (`CHANNEL_WINDOW`, 32 KiB). A peer that stops taking bytes stalls only
  its own channel, never the agent's session, which must keep reading so
  every other channel's data and every close get through. A daemon that
  sends past its credit has the channel closed.
- A power-off does not release the listener's PSM in bluetoothd. Every
  PSM this side was given is kept until it has been unpublished, which
  needs the manager powered on, and publish answers are matched to
  publishes by order; `Listener` holds the rules, including the hold after
  an abandoned publish. Without it, each power cycle's publish was handed
  a new PSM until bluetoothd refused any more.
- A Mac's listener PSM is assigned by the OS and cannot go in its advert,
  so a Mac serves it over GATT and reads a Mac peer's the same way (see
  the GATT section of `../psm.rs`). Every way the GATT read can fail ends
  the dial on the PSM the transport asked for.
- CoreBluetooth names peers by a per-host identifier, not a link address.
  The identifier for a peer we dial may differ from the one it presents
  when it dials us; duplicate links are settled by node address above
  this layer. A configured static peer (`hci0/AA:...`) cannot be dialled
  from a Mac, only a scan-discovered one.
- Sessions are numbered, so a command from a bridge that has since been
  replaced cannot act on the current radio.
- The pump threads never close the platform stream; the channel's owner
  does, and that close is what unblocks a reader parked in `read`.
