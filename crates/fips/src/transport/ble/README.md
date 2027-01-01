# crates/fips/src/transport/ble

The Bluetooth Low Energy transport. Peers find each other by advertising
and scanning for the FIPS service UUID, and each link is an L2CAP
connection-oriented channel. Neither an advertisement nor a channel
carries identity: a channel is reported to the node by address, and the
node's Noise XX handshake learns who is behind it. Addresses take
the form `adapter/AA:BB:CC:DD:EE:FF` (`hci0/...` on BlueZ, `ble0/...` on
the radio-bridge backends).

The module is `transport::ble`, declared in `../mod.rs` only under
`cfg(ble_available)`, which `build.rs` sets on glibc Linux (where BlueZ
is reachable through `bluer`), Android and macOS. The node builds one
`DefaultBleTransport` per `transports.ble` entry in `create_transports`
(`crates/fips/src/node/mod.rs`) and drives it through `TransportHandle::Ble`.
`BleConfig` is in `crates/fips/src/config/transport.rs`. BLE is the only transport
that acts on `TransportHandle::mark_verified`, `clear_verified` and
`settle_link`, and the only one with `tracks_peers()` true: its pool
protects from eviction an address an active peer's session uses, so the
node tells it which addresses those are, and it can hold more than one
channel at an address (at most `MAX_HELD`, 3) until the handshake says
which to keep.

## Backends

Transport logic (pool, discovery, admission, lifecycle) is written once
against the `BleIo` trait in `io.rs`, and `DefaultBleTransport` picks a
backend in this order:

| Build | Backend | Where |
| --- | --- | --- |
| glibc Linux | `BluerIo`, BlueZ over D-Bus | `io_linux.rs` |
| Android | `RadioIo`, over a radio the embedding application drives | `io_radio.rs` |
| macOS | `RadioIo`, over the in-process CoreBluetooth radio or the BLE agent | `io_radio.rs`, `io_macos/` |
| any test build | `MockBleIo`, in memory | `io.rs` |

A `compile_error!` in `mod.rs` fails a non-test build that is
`ble_available` with no backend, rather than letting it fall back to the
in-memory mock, which would start, report itself up and never peer. A
platform is added to `ble_available` in `build.rs` only in the same change
that adds its backend and its arm in the cascade.

## Files

- `mod.rs`: `BleTransport<I: BleIo>` and its background tasks.
  - Lifecycle: `start_async` listens, starts continuous advertising of the
    UUID and the bound PSM, and starts the scan and probe loop;
    `stop_async` stops them and every connection. With
    `accept_connections` off there is no listener, and so no advertising.
    `recv_task_finished` tells the node when the accept loop has ended by
    itself. The scan's end is not reported: it ends whenever the scanner
    does, and the listener goes on.
  - `Channels`: the one place every path that builds a channel (the
    accept loop, the probe, the node's own dial) starts its reader and
    writer and offers it to the pool (`admit`), records the outcome in the
    counters, and lingers each retired channel for `connect_timeout_ms`
    before dropping it, unless its reader saw the peer close it first.
    `admit` closes a channel whose send MTU is known and below `MTU_FLOOR`
    (256, in `../mod.rs`), whichever path built it, before anything is
    written on it, and counts it as rejected.
    Only a newly linked address (`Admission::Admit`) is reported to the
    neighbor buffer.
  - `connect_async`: the node's dial, a background connect at the PSM the
    peer advertised (else the configured one); a send with no channel
    starts it and fails at once. An address whose dials keep failing is
    held off by `DialBackoffs`, and `connection_state_sync` reports it
    `Failed` meanwhile. `settle_link` passes the node's verdict on
    which direction to keep to the pool. `mark_verified` and
    `clear_verified` record which address an active peer uses.
  - `accept_loop`: accepts channels and offers each to the pool. A failed
    accept is logged and tried again through
    `crate::utils::accept::failed`, so the loop outlives a descriptor
    shortage.
  - `scan_probe_loop`: probes each advertiser at once unless it is
    pooled or in cooldown, offers a successful probe's channel straight
    to the pool, and reports a newly linked address to the neighbor buffer
    for the node to dial. Addresses not yet connected wait in a retry book
    of at most 32 (`MAX_PENDING_PROBES`), backed off exponentially to 2^5
    times the cooldown, and the retry tick rotates through them. The book
    exists because BlueZ reports an address once per discovery session.
  - `send_loop` and `receive_loop`: the per-connection writer and the
    framed reader. Each removes only its own channel, by id.
  - It declares `accept_tests` (Unix only), `close_tests`, `lane_tests`,
    `retry_tests`, `connection_tests`, `dial_backoff_tests`, `mtu_tests`,
    `psm_tests` and `advertise_tests` from `tests/`, and still carries an
    inline `mod tests` block.
- `io.rs`: the seam. `BleIo` (listen and report the PSM actually bound,
  connect, start and stop advertising and scanning, local address),
  `BleStream`, `BleAcceptor`, `BleScanner` and `ScanAdvert`, and the
  `MockBleIo` family of test doubles.
- `io_linux.rs` (glibc Linux): `BluerIo`, the BlueZ backend, and the
  128-bit `FIPS_SERVICE_UUID` and the PSM service-data UUID as BlueZ
  wants them. On a host with several adapters a dial is bound to the
  transport's own one, since the kernel otherwise picks one itself. Its
  scan-start and dial-address tests come from `tests/`.
- `io_radio.rs` (Android, macOS, tests): a backend over a radio someone
  else operates. `BleRadio` is the small command surface the embedder
  implements; `BleRadioBridge` is the channel machinery around one radio,
  into which the embedder pushes inbound bytes and from which its writer
  pulls outbound bytes, so no foreign call is made on the byte path;
  `BleRadioSlot` is where a bridge is installed, owned by the node, so a
  radio that arrives late or is replaced does not mean rebuilding the
  transport. Compiled in every test build so its logic runs on an
  ordinary runner.
- `io_android.rs` (Android, tests): the names Android embedders were
  written against, re-exported from `io_radio.rs`.
- `io_macos/`: the CoreBluetooth backend and the daemon-agent split.
  Its README describes it.
- `pool.rs`: `ConnectionPool`, keyed by address, which enforces
  `max_connections` (default 7, counting addresses, not channels) and
  decides eviction; the pure decisions `admit` (what to do with a channel
  offered at an address: `Admit`, `Hold`, `Replace` or `Retire`, with at
  most `MAX_HELD`, 3, channels held at one address) and `settle` (which
  held channels a verdict retires); `BleConnection`, with a channel id, a
  data queue (`SEND_QUEUE_DEPTH`, 16, shallower than the IP transports'
  because a BLE link carries a fraction of their throughput) and a
  path-message queue (`PATH_QUEUE_DEPTH`, 8). It carries an inline
  `mod tests` block.
- `psm.rs`: the wire specification for advertising the L2CAP listener
  PSM, which Android and macOS assign rather than let an application
  choose: a Service Data AD structure keyed on the 16-bit UUID `0x9C90`,
  two bytes little-endian, in the primary advertisement. The 31-byte
  advert budget is asserted at compile time. Also the GATT PSM
  characteristic that macOS serves and reads, and `encode_psm` and the
  decoders. State-free; learning belongs to the probe loop.
- `recall.rs`: `Recall`, the probe loop's bounded memory of what it
  learned per link address; `mod.rs` keeps the advertised PSM in it
  (`LearnedPsm`). Addresses still in use are never evicted; losing any
  other costs one dial at the configured PSM. Its tests are in `tests/`.
- `stream_read.rs`: `BleStreamRead`, an `AsyncRead` over a `BleStream`,
  so the receive path can recover frame boundaries with
  `crate::transport::framing::read_fmp_packet` on a backend that returns
  fragments or coalesced packets. On BlueZ's `SOCK_SEQPACKET` it passes
  reads through unchanged.
- `neighbor.rs`: `NeighborBuffer`, discovered peers drained by
  `discover()`, deduplicated by address. They carry no key: the node
  dials them anonymously.
- `addr.rs`: `BleAddr` parsing and formatting, and conversion from
  `bluer` addresses on BlueZ builds. A link's address is always the
  formatted one, with the radio's own adapter name and upper-case hex; the
  node puts a configured address in that form before it dials.
- `stats.rs`: `BleStats`, the send and receive counters, the counts of
  advertisements sent and scan results, and one counter per connect
  outcome (established, accepted, rejected by a full pool or for its
  MTU, timeouts, errors, evictions, channels held beside another and
  channels retired),
  and the snapshot `show_transports` reports. Each connect
  outcome also logs a `debug!` with an `outcome` field naming it (such as
  `connect-timeout`, `pool-rejected`, `mtu-rejected` or
  `evicted-unverified`).
- `tests/`: unit tests kept out of the source files. Its README names
  each file.

## Rules for this level

- An address counts as a node's only once the node's active peer for
  that node uses it (`mark_verified`). Marking an address demotes any
  other address verified for the same node, but closes nothing: the two
  ends of a pair can briefly send over different links. When the peer is
  removed, `clear_verified` restarts the address's grace; when the peer
  only moved, the grace is left as it was.
- The pool evicts only unverified addresses that have had
  `verify_grace` (`connect_timeout_ms`, at least 10 s) to verify,
  preferring a node's duplicate addresses, oldest first, and only when
  full. A verified address is never evicted; a newcomer that finds
  nothing evictable is refused. Nothing closes an unverified channel on a
  timer.
- A simultaneous dial is settled the same way at both ends. Before the
  handshake neither end can choose, so a second channel at an address is
  held beside the first; once the handshake names the peer the node calls
  `settle_link` with a verdict from node order, and both ends keep the
  channel the smaller node dialled. A verdict for a direction not yet
  held waits for that channel, so an address never loses its only
  channel. A retired channel takes no new frames but finishes its queue
  and keeps delivering until it closes or its linger ends.
- One `BleStreamRead` is threaded through a channel's whole life, so
  bytes one read left over are not lost between frames.
- A PSM is learned from a peer only inside the LE dynamic range, `0x0080`
  to `0x00FF` (`psm::LEARNED_PSMS`): the decoders and the scan loop ignore
  any other number, which leaves one learned earlier in place. The
  configured PSM is not checked.
- A learned PSM is forgotten only when a dial at that PSM is refused,
  never on a timeout: on BlueZ nothing would re-learn it, since
  `DeviceAdded` fires once per discovery session.
- The node's dials back off per address, apart from the probe's retry
  book: a dial that is refused, times out or opens a channel closed for
  its MTU holds off the next one to that address for 1 s, doubling to
  60 s, in a book of at most 256 addresses, and any other dial whose
  connect completes clears it. A dial's entry in
  `connecting` is inserted under the same guard as the check before it,
  and every way the dial ends removes it, so no address is left reading
  `Connecting` once its dial is over (`tests/dial_backoff.rs`).
- A send only queues. Path messages have their own queue, which the
  writer drains first, so a data queue that is full does not refuse them
  (`tests/lane.rs`). A writer or reader removes only its own channel, by
  id, from BLE's own pool; BLE uses neither `../pool.rs` nor the table of
  connections in fips-core behind it, which hold the connection lifecycle
  rules TCP, Tor and Nym share.
- On this line the lifecycle suite in `../tests/conformance/` exempts BLE
  from every rule, with the reasons in its `kinds.rs`: a close still
  aborts the channel's writer, the node does not close a channel that
  never carried a handshake, and the receive bound is the L2CAP MTU both
  ends negotiate.
- New unit tests go in `tests/`, not in a source file's inline block.
