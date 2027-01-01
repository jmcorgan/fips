# BLE transport tests

Unit tests for files in `crates/fips/src/transport/ble/`, kept out of the source files.
A file named for a source file is that file's test module, declared from it
as `#[cfg(test)] #[path = "tests/<file>.rs"] mod tests;`. A file named for a
topic holds tests of `mod.rs` on that topic, declared from `mod.rs` as
`#[cfg(test)] #[path = "tests/<topic>.rs"] mod <topic>_tests;`, as the TCP
transport's are. Either way it stays a child module of its source file and
can reach that file's private items.

- `recall.rs`: tests for `recall.rs`, the probe loop's bounded memory of
  link addresses: the bound on non-live addresses, eviction order, the age
  limit, and that live addresses are never dropped.
- `accept.rs`, declared from `mod.rs` as `mod accept_tests`, Unix only: the
  accept loop, given an acceptor whose first accepts fail for want of a
  descriptor, waits between attempts and takes the link waiting when the
  shortage ends. It runs on tokio's paused clock.
- `close.rs`, declared from `mod.rs` as `mod close_tests`: what a
  connection's writer may do to the pool once its entry has gone. A writer
  whose write fails removes the pool entry only if it is still its own, so a
  newer connection at the same address stays pooled, including the writer
  of a deliberately closed connection that is still finishing its queue;
  and the close itself returns without waiting for the writer. The file
  builds pool entries with the real writer task behind them, over mock
  stream pairs whose far end the test holds.
- `lane.rs`, declared from `mod.rs` as `mod lane_tests`: the path-message
  lane. A connection whose data queue is full still takes a path message;
  the writer sends a waiting path message before the data queued ahead of
  it; and a connection that has stopped draining refuses path messages once
  their own queue is full, so its path still fails. The file pools one
  connection with the real writer behind it, over a mock stream pair that
  holds one frame each way, so a far end the test does not read is a
  stalled link.
- `admission.rs`, declared from `mod.rs` as `mod admission_tests`: a link
  the pool refuses because its address already holds one never starts its
  receive loop, so the refused link's frames are not delivered as the
  incumbent's and its stream ending does not take the incumbent out of the
  pool. The file pools the incumbent with the real writer behind it, as
  `close.rs` does, and offers the second link through
  `promote_connection` with no local key, so no arbitration runs.
- `retry.rs`: tests for the scan and probe loop's retry tick in `mod.rs`:
  that it ages out of the probe memory an address that is neither pooled
  nor in the retry book once it has gone unseen for the age limit, and
  keeps the address of a pooled link. Declared from `mod.rs` as
  `mod retry_tests`.
- `dial_backoff.rs`: tests for the node-dial backoff in `mod.rs`
  (`DialBackoffs`, and its use in `connect_async` and
  `connection_state_sync`): held-off dials, the first retry after a
  refusal, the doubling waits and their cap, clearing on a completed dial,
  the bounded book, timeouts and stalled key exchanges, and the `Failed`
  state the node reads while a dial is held off. A send with no
  connection fails as `NotConnected` and starts a dial. It also checks
  that every dial takes its own entry out of `connecting` when it ends:
  one that fails at once, and one whose key exchange completes but whose link is declined,
  refused at an address another node's link holds, or refused by a full
  pool. Declared from `mod.rs` as `mod dial_backoff_tests`.
- `mtu.rs`: tests for the link MTU the transport reports (`link_mtu` in
  `mod.rs`): a pooled link's own MTU while another task holds the pool's
  lock, the configured MTU for an address with no link, and that a link
  closed, ended by its peer, removed by its own writer after a failed write,
  or evicted no longer reports its MTU. Also the channels refused for their
  MTU: accepted, dialled or probed, one whose send MTU is below 256 closes
  with nothing written and is not pooled; one at 256, or whose radio reports
  0, is kept, whatever its receive MTU.
  Its mock links carry an MTU other than the configured one, so the link's
  value and the fallback differ. Declared from `mod.rs` as `mod mtu_tests`.
- `tie.rs`: tests for the tie window (`TIE_WINDOW` in `mod.rs`), on the
  paused clock. Two whole transports dial each other, the second channel
  completing up to 5 s after the first, and both end on the smaller node's
  channel under every pairing of connect timeouts; and with a 60 s connect
  timeout a channel 11 s late does not displace the settled one. Declared
  from `mod.rs` as `mod tie_tests`.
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
