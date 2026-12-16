# USB transport tests

Unit tests for files in `crates/fips/src/transport/usb/`, kept out of the
source files. Each file here is declared from its source file one level up with
`#[path = "tests/<file>.rs"]`, so it stays a child module of that file and
can reach its private items.

- `transport.rs`, declared from `mod.rs`: the transport over in-memory
  `UsbLink::pair` links, the far end played by a second transport or by
  hand. The hello publishes each peer with its key, at every discovery
  while the link is pooled and not after it is closed or ends; a hello of
  a later version links, and the agreed version is the lower; a link that
  is not FIPS, a hello of version 0, an invalid key, a short hello ended
  by end of file, or our own key echoed back is dropped; a far end that
  sends no hello is dropped unpooled at `HELLO_TIMEOUT`. Only a close the
  node makes sets the link's `NodeClose`. Packets cross whole, share
  transfers in order and never exceed `USB_TRANSFER_MAX`. A replug ends the
  old link and reports it closed; a link at a label in use replaces the
  older one and reports nothing; a hello claiming a linked peer's key
  leaves that link pooled and carrying traffic; a link pooled again at an
  address withdraws its pending closed report. Also: links attached before
  start, sends to an unknown link, a transport with no key, and (Unix) a
  descriptor link freed while its read or write blocks.
- `link.rs`, declared from `link.rs`: `LinkRead` joining and splitting
  chunks, `gather` filling a transfer and carrying the overflow, the link
  queue, and (Unix) descriptor links over a socket pair: bytes both ways,
  a dropped receiver that lets the writer finish 1 MiB still queued, the
  writer held mid-write by a far end that reads only 200 ms after the
  drop, and a link no transport took that frees its descriptor when the
  far end hangs up. The drain test reaches its defect only on Linux and
  Android, where the watcher has a wake signal.
- `host.rs`, declared from `host.rs`, so built only with the `usb-host`
  feature on Linux, macOS and Android: a phone is asked once per plug, the
  switch key is the serial number else the label, and a zero-length packet
  follows only short transfers that end on a packet boundary. One test
  against a real phone (`aoa_echo_against_a_phone`) is ignored by default.

The lifecycle rules every connection-oriented transport keeps (a frame
queued before a close reaches the peer, stopping ends a draining writer,
the receive bound) are checked for USB in
`crates/fips/src/transport/tests/conformance/usb.rs`, the close rule also over
descriptor links on Linux and Android. The node's side (a cable peering two
nodes, a pulled cable removing the peer at once, a cable bringing back a
peer whose other link ended, one of two cables pulled removing only its
peer, `Gone` under one of several paths) is in `crates/fips/src/node/tests/usb.rs`.
