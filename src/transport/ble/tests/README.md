# BLE transport tests

Unit tests for files in `src/transport/ble/`. Each file here is declared
from a source file one level up with `#[cfg(test)] #[path = "tests/<file>.rs"]`,
so it stays a child module of that source file and can reach its private
items. A file named after its source file is that file's test module,
declared as `mod tests`. A file named after a topic is a further test module
of one source file, declared under its own name; it is used only where the
source file already has a `mod tests` block, so the names would clash.

- `recall.rs`: tests for `recall.rs`, the probe loop's bounded memory of
  link addresses: the bound on non-live addresses, eviction order, the age
  limit, and that live addresses are never dropped.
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
  state the node reads while a dial is held off. Declared from `mod.rs` as
  `mod dial_backoff_tests`.
- `mtu.rs`: tests for the link MTU the transport reports (`link_mtu` in
  `mod.rs`): a pooled link's own MTU while a send stalled on the link holds
  the pool's lock, the configured MTU for an address with no link, and that
  a link closed, ended by its peer, or evicted no longer reports its MTU.
  Its mock links carry an MTU other than the configured one, so the link's
  value and the fallback differ. Declared from `mod.rs` as `mod mtu_tests`.
- `unproven.rs`: tests for the pool's account of channels on which no
  handshake has completed, in `pool.rs`: when `unproven` names a
  never-verified link, that `hold` starts its timeout again, and that a link
  verified once, or verified now, is never named. Declared from `pool.rs`
  as `mod unproven_tests`.
- `bluez.rs`: tests for the scan-start and dial-address decisions of the
  BlueZ backend in `io_linux.rs`: which cached device objects scan start
  removes, and which LE address type a dial uses. Declared from
  `io_linux.rs` as `mod bluez_tests`. It is an exception to the
  one-file-per-module rule, because `io_linux.rs` keeps its older inline
  `mod tests` block.

`pool.rs`, `mod.rs` and `io_linux.rs` still carry inline `mod tests`
blocks. Those blocks predate the rule that unit tests live in this
directory, and are due to move here; a test written for any of these files
once its block has moved belongs here.
