# crates/fips/src/transport/usb

The USB transport. It carries FIPS between two nodes joined by a USB cable,
over an Android Open Accessory (AOA) bulk pipe: one side is USB host and
switches the other into accessory mode, and from then on the two share a
pair of bulk endpoints, a reliable ordered byte stream to exactly one other
node. Above the backends the transport does not know which role its end
plays; it sees a `UsbLink`, a pair of channels.

The module is `transport::usb`. The node builds one `UsbTransport` per
`transports.usb` entry in `create_transports` (`src/node/mod.rs`), every
instance taking links from the node's one `UsbLinkQueue`, and hands each
the closed-link `Notify` its rx loop waits on. `UsbConfig` is in
`src/config/transport.rs`. An embedder hands links over through
`Node::enable_app_owned_usb`, which returns a `UsbAttach`.

## How a link comes up

A link has no address either end could dial: plugging in is the discovery.
Each link opens with a 37-byte hello, `FUSB`, a version byte (1) and the
x-only key, sent by both ends and read within `HELLO_TIMEOUT` (5 s); the
node needs the responder's key before Noise IK's msg1, and nothing on a
cable advertises one. The version byte is the highest the sender speaks:
any version of 1 or above is accepted and both ends use the lower, and
every version keeps the 37-byte layout, so a later version adds what it
needs after the hello. A hello with another magic, version 0, an invalid
key, or our own key echoed back drops the link unpooled. A completed hello
pools the link at its label and publishes the peer as a `DiscoveredPeer`
with the key as hint; the node's ordinary discovery path dials it, or adds
the link as a path to a peer it already has.

The hello's key is a claim, not a proof: Noise has not run. A hello never
evicts a link to the node it names. Only a link at the same label (the same
port or accessory, whose cable has gone without the old link noticing yet)
is replaced.

FMP frames follow the hello, recovered from their length prefix by
`../framing.rs` with the shared `RECV_CEILING`. Each link's writer joins
whatever queued up while the last transfer was on the wire into one
transfer of up to `USB_TRANSFER_MAX` (16 KiB, the most the Android
accessory driver takes). The link MTU defaults to 2048 and is capped at
one transfer.

## Files

- `mod.rs`: `UsbTransport`. `start_async` takes links from the queue and
  admits each (`admit`: the hello, the pool insert, the discovery entry);
  `send_async` only queues on a pooled link (`SEND_QUEUE_DEPTH`, 256) and
  never dials. `close_connection_async` aborts the reader and lets the
  writer finish its queue through `DrainingWriters`, as TCP and BLE do. A
  link that ends on its own (not one the node closed, nor one replaced at
  its label) is recorded and the node's `Notify` poked; the node reads it
  with `take_closed_links`. Pooling a link at an address withdraws a
  pending report for it.
- `link.rs`: `UsbLink`, `UsbLinkQueue`, `UsbAttach` and `LinkRead` (the
  `AsyncRead` over a link's receive channel). `UsbLink::from_fd` drives an
  opened accessory descriptor (Unix) with a reader thread, a writer thread
  and a watcher thread; see its rules below. `gather` joins queued chunks
  into one transfer.
- `host.rs` (feature `usb-host`; Linux, macOS, Android): the host role over
  `nusb`. Watches the bus (Linux, macOS), or takes devices an Android
  embedder hands over (`UsbAttach::host_device`), switches anything that
  looks like a phone (an MTP, PTP or adb interface) into accessory mode,
  and links with the accessory it comes back as. `Switches` claims a
  switch per phone by serial number: not asked again while one runs or
  for 10 s after, at most three times per plug. A link that ends while the
  phone stays an accessory is recovered: one that carried data by a device
  reset (at most once per 30 s per phone; a second end within that is left
  until a replug), one that heard nothing by reopening it about every 11 s
  (hello timeout, `OUT_DRAIN`, `REOPEN_DELAY`), given up after
  `SILENT_OPENS` (6) in a row until a replug. With `host_serials` set, a
  device whose serial number it does not list (or that has none) is not
  touched, by the bus watcher or a handover. A link
  the node closed itself (its `NodeClose` set) is neither: the accessory
  stays unlinked until the phone is replugged. Bulk IN keeps four reads in flight; a bulk OUT
  transfer that ends on a packet boundary short of 16 KiB is followed by a
  zero-length packet.
- `stats.rs`: `UsbStats`, the transport's counters, including
  `hello_failures` and `links_replaced` (links that displaced an older one
  at the same label).
- `tests/`: unit tests for these files; its README names each.

## Rules for this level

- The accessory driver admits one opener, and its read and write block
  until a session is online. A link that ends must give its descriptor
  back promptly or the phone's next switch fails. `from_fd`'s watcher ends
  the link when the reader or writer ends or the transport drops it, and
  wakes a blocked thread with a real-time signal (`SIGRTMAX - 2`, a no-op
  handler installed without `SA_RESTART`, only over the default action).
  Without a wake signal (macOS, or the signal is taken) a blocked thread is
  left to end at the next session.
- The reader and writer of a descriptor link have a stop flag each. When
  the transport drops the link, as a deliberate close does, the reader
  stops at once and the writer may finish its queue for up to
  `WRITER_DRAIN_TIMEOUT`, so a queued Disconnect reaches the far end. A
  writer whose write makes no progress for `DRAIN_STALL` (500 ms) is
  stopped then, so a far end that stopped reading cannot hold the
  descriptor for the whole timeout.
- Never evict a pooled link on the strength of a hello's key alone.
- A link's label is its transport address: unique among links attached at
  once, and for the host side, stable across a replug at the same port
  (`host/<bus>-<ports>`).
- No packaged build enables `usb-host`, and the daemon has no way to obtain
  an accessory descriptor, so a stock `fips` with `transports.usb` forms no
  link. The transport is for embedders and custom builds.
