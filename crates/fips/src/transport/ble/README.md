# crates/fips/src/transport/ble

The Bluetooth Low Energy transport. Peers find each other by advertising
and scanning for the FIPS service UUID, and each link is an L2CAP
connection-oriented channel. After the channel opens, the two sides
exchange public keys so the node can start its handshake. Addresses take
the form `adapter/AA:BB:CC:DD:EE:FF` (`hci0/...` on BlueZ, `ble0/...` on
the radio-bridge backends).

The module is `transport::ble`, declared in `../mod.rs` only under
`cfg(ble_available)`, which `build.rs` sets on glibc Linux (where BlueZ
is reachable through `bluer`), Android and macOS. The node builds one
`DefaultBleTransport` per `transports.ble` entry in `create_transports`
(`crates/fips/src/node/mod.rs`), gives it its public key, and drives it through
`TransportHandle::Ble`. `BleConfig` is in `crates/fips/src/config/transport.rs`. BLE
is the only transport that acts on `TransportHandle::mark_verified` and
`clear_verified`, and the only one with `tracks_peers()` true, because its
pool is keyed by a claim the remote makes before any handshake; the node
tells it which claims its handshakes proved.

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
  - Pubkey exchange: each side sends `[0x00][x-only public key:32]` on a
    new channel and reads the other's, each under a 5 s timeout, so a
    peer that neither drains nor answers cannot hold the task. A channel
    whose send MTU is known and below `MTU_FLOOR` (256, in `fips_core::transport::mtu`) is
    refused before anything is written, and counts as a failed exchange.
  - Admission (`arbitrate`, `admit_inbound`, `settle_dialled`): what to do
    with a newly identified link given the other links claiming the same
    node, described under the rules below.
  - `accept_loop`: accepts channels and runs each exchange and admission
    in its own task in a `JoinSet`, at most 8 at once
    (`INBOUND_HANDSHAKE_INFLIGHT`), aborting the oldest to make room. A
    peer that never answers delays nobody. A failed accept is logged and
    tried again through `crate::utils::accept::failed`, so the loop outlives
    a descriptor shortage.
  - `scan_probe_loop`: probes each advertiser at once unless it is
    pooled or in cooldown, promotes a successful probe's channel straight
    into the pool, and reports the peer to the neighbor buffer for the
    node to connect. Addresses not yet connected wait in a retry book of
    at most 32 (`MAX_PENDING_PROBES`), backed off exponentially to 2^5
    times the cooldown, and the retry tick rotates through them. The book
    exists because BlueZ reports an address once per discovery session.
  - `close_unproven`: closes channels on which no handshake has completed
    and that have gone the handshake timeout since admission or since the
    node last held them. The node's timeout tick calls it; the transport
    sets no timer of its own.
  - `send_loop` and `receive_loop`: the per-connection writer and the
    framed reader.
  - It declares `accept_tests` (Unix only), `close_tests`, `lane_tests`,
    `admission_tests`, `retry_tests`, `dial_backoff_tests`, `mtu_tests`,
    `tie_tests`, `psm_tests` and `advertise_tests` from `tests/`, and still
    carries an inline `mod tests` block.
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
- `pool.rs`: `ConnectionPool`, which enforces `max_connections` (default
  7) and decides eviction; `BleConnection`, with a data queue
  (`SEND_QUEUE_DEPTH`, 16, shallower than the IP transports' because a BLE
  link carries a fraction of their throughput) and a path-message queue
  (`PATH_QUEUE_DEPTH`, 8). It carries an inline `mod tests` block.
- `psm.rs`: the wire specification for advertising the L2CAP listener
  PSM, which Android and macOS assign rather than let an application
  choose: a Service Data AD structure keyed on the 16-bit UUID `0x9C90`,
  two bytes little-endian, in the primary advertisement. The 31-byte
  advert budget is asserted at compile time. Also the GATT PSM
  characteristic that macOS serves and reads, and `encode_psm` and the
  decoders. State-free; learning belongs to the probe loop.
- `recall.rs`: `Recall`, the probe loop's bounded memory of what it
  learned per link address (the advertised PSM, the node an exchange
  resolved it to). Addresses still in use are never evicted; losing any
  other costs one extra probe. Its tests are in `tests/`.
- `stream_read.rs`: `BleStreamRead`, an `AsyncRead` over a `BleStream`,
  so the receive path can recover frame boundaries with
  `crate::transport::framing::read_fmp_packet` on a backend that returns
  fragments or coalesced packets. On BlueZ's `SOCK_SEQPACKET` it passes
  reads through unchanged.
- `neighbor.rs`: `NeighborBuffer`, discovered peers drained by
  `discover()`, deduplicated by address, with the public key once an
  exchange has confirmed it.
- `addr.rs`: `BleAddr` parsing and formatting, and conversion from
  `bluer` addresses on BlueZ builds. A link's address is always the
  formatted one, with the radio's own adapter name and upper-case hex; the
  node puts a configured address in that form before it dials.
- `stats.rs`: `BleStats`, the send and receive counters plus one counter
  per connect outcome (timeouts, errors, failed exchanges, evictions,
  duplicate declines and replacements, aborted handshakes), and the
  snapshot `show_transports` reports. Each connect outcome also logs a
  `debug!` whose `outcome` field matches the counter's name.
- `tests/`: unit tests kept out of the source files. Its README names
  each file.

## Rules for this level

- A link counts as a node's only once the node's active peer for that
  node uses it (`mark_verified`). Anyone in radio range can claim any key,
  so an unverified claim blocks no other link and names nothing: a
  completed exchange is announced at the address of the node's verified
  link to that peer, if it has one, and an unverified claimant's address
  is never reported as the peer's.
- The pool evicts only unverified links that have had `connect_timeout_ms`
  (at least 10 s) to verify, preferring a node's duplicate links, oldest
  first, and only when full. A verified link is never evicted; a newcomer
  that finds nothing evictable is refused. A newcomer at an address that
  already holds a link never replaces it.
- A simultaneous dial is settled the same way at both ends: inside the
  tie window, with the links in opposite directions, both keep the link
  the smaller node dialled. Arrival order differs between the two ends;
  the node ordering does not. The window is `TIE_WINDOW`, 10 s, and no
  setting changes it: ends with different windows could each close the
  link the other keeps.
- The pubkey exchange's `0x00` prefix reads to the framer as an FMP
  frame with an arbitrary length, so the framer must not run on a channel
  until the exchange has been consumed. One reader is threaded through
  both phases to keep that order.
- A PSM is learned from a peer only inside the LE dynamic range, `0x0080`
  to `0x00FF` (`psm::LEARNED_PSMS`): the decoders and the scan loop ignore
  any other number, which leaves one learned earlier in place. The
  configured PSM is not checked.
- A learned PSM is forgotten only when a dial at that PSM is refused,
  never on a timeout: on BlueZ nothing would re-learn it, since
  `DeviceAdded` fires once per discovery session.
- Writer and teardown rules are those of every stream transport: a send
  only queues, path messages go first, and a loop removes only its own
  pool entry (`../stream.rs`). The lifecycle rules shared with TCP, Tor
  and Nym are tested in `../tests/conformance/`.
- New unit tests go in `tests/`, not in a source file's inline block.
