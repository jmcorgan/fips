# BLE transport tests

Unit tests for files in `crates/fips/src/transport/ble/`, kept out of the source files.
A file named for a source file is that file's test module, declared from it
as `#[cfg(test)] #[path = "tests/<file>.rs"] mod tests;`. A file named for a
topic holds tests of `mod.rs` on that topic, declared from `mod.rs` as
`#[cfg(test)] #[path = "tests/<topic>.rs"] mod <topic>_tests;`. Either way it
stays a child module of its source file and can reach that file's private
items.

- `recall.rs`: tests for `recall.rs`, the probe loop's bounded memory of
  link addresses: the bound on non-live addresses, eviction order, the age
  limit, and that live addresses are never dropped.
- `accept.rs`, declared from `mod.rs` as `mod accept_tests`, Unix only: the
  accept loop, given an acceptor whose first accepts fail for want of a
  descriptor, waits between attempts and takes the link waiting when the
  shortage ends. It runs on tokio's paused clock.
- `close.rs`, declared from `mod.rs` as `mod close_tests`: what a channel's
  writer may do to the pool when its write fails. It removes its own channel
  and leaves the other channel at the address pooled. The file builds pool
  entries with the real writer task behind them, over mock stream pairs whose
  far end the test holds.
- `lane.rs`, declared from `mod.rs` as `mod lane_tests`: the path-message
  lane. A channel whose data queue is full still takes a path message; the
  writer sends a waiting path message before the data queued ahead of it;
  and a channel that has stopped draining refuses path messages once their
  own queue is full, so its path still fails. The file pools one channel
  with the real writer behind it, over a mock stream pair that holds one
  frame each way, so a far end the test does not read is a stalled link.
- `retry.rs`: tests for the scan and probe loop's retry tick in `mod.rs`:
  that it ages out of the learned PSM memory an address that is neither
  pooled nor in the retry book once it has gone unseen for the age limit,
  and keeps the address of a pooled link. Declared from `mod.rs` as
  `mod retry_tests`.
- `connection.rs`, declared from `mod.rs` as `mod connection_tests`: the
  `has_connection` test hook, which the settlement audit in
  `crates/fips/src/node/tests/settle/` reads the pool through (by way of
  `TransportHandle::has_connection`). It reports a pooled channel, and
  asking starts no connect. It takes `test_addr` and `make_transport` from
  `mod.rs`'s inline `mod tests` block.
- `dial_backoff.rs`: tests for the node-dial backoff in `mod.rs`
  (`DialBackoffs`, and its use in `connect_async` and
  `connection_state_sync`): held-off dials, the first retry after a
  refusal, the doubling waits and their cap, clearing on a completed dial,
  the bounded book, timeouts, and the `Failed` state the node reads while a
  dial is held off. A send with no connection fails as `NotConnected` and
  starts a dial. It also checks that every dial takes its own entry out
  of `connecting` when it ends: one that fails at once, and one whose
  connect completes and whose link is pooled, held beside the channel the
  peer dialled to us, or refused by a full pool. Declared from `mod.rs` as
  `mod dial_backoff_tests`.
- `mtu.rs`: tests for the link MTU the transport reports (`link_mtu` in
  `mod.rs`): a pooled link's own MTU while another task holds the pool's
  lock, the configured MTU for an address with no link, and that a link
  closed, ended by its peer, removed by its own writer after a failed write,
  or evicted no longer reports its MTU. At the pool, with two channels held
  at one address, it checks that a settlement or the end of the channel
  sends use leaves the address reporting the remaining channel's MTU.
  Also the channels closed for their MTU: accepted, dialled or probed, one
  whose send MTU is below 256 closes with nothing written and is not
  pooled, and the dials that open one back off; one at 256, or whose radio
  reports 0, is kept, whatever its receive MTU.
  Its mock links carry an MTU other than the configured one, so the link's
  value and the fallback differ. Declared from `mod.rs` as `mod mtu_tests`.
- `psm.rs`: tests for which listener PSMs learned from a peer are used:
  the decoders of `../psm.rs` on numbers inside and outside the dynamic
  range, and the scan loop on adverts handed to it decoded. A number
  outside the range is not dialled and does not replace one learned
  earlier; a configured one outside it is dialled. Declared from `mod.rs`
  as `mod psm_tests`, because `psm.rs` keeps its older inline `mod tests`
  block.
- `advertise.rs`: a transport that accepts no connections does not
  advertise, and one that does advertises its listener's PSM. Declared from
  `mod.rs` as `mod advertise_tests`.
- `exit.rs`: which task's end `recv_task_finished` reports: the accept
  loop's, and not the scan's, with a listener and without one. Declared from
  `mod.rs` as `mod exit_tests`.
- `bluez.rs`: tests for the scan-start and dial-address decisions of the
  BlueZ backend in `io_linux.rs`: which cached device objects scan start
  removes, which LE address type a dial uses, and which local address it
  is bound to on hosts with one and with several adapters. Declared from
  `io_linux.rs` as `mod bluez_tests`. It is an exception to the
  one-file-per-module rule, because `io_linux.rs` keeps its older inline
  `mod tests` block.

`addr.rs`, `io.rs`, `io_linux.rs`, `io_radio.rs`, `mod.rs`, `neighbor.rs`,
`pool.rs`, `psm.rs` and `stream_read.rs` still carry inline `mod tests`
blocks. Those blocks predate the rule that unit tests live in this
directory, and are due to move here; a test written for any of these files
once its block has moved belongs here.
