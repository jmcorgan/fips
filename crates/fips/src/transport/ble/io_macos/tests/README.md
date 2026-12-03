# crates/fips/src/transport/ble/io_macos/tests

Unit tests for `crates/fips/src/transport/ble/io_macos`. Everything here
except `corebluetooth.rs` is platform-neutral and runs in an ordinary test
run on any host, because the parent module is compiled under `cfg(test)`
everywhere.

- `mod.rs`: the module's own tests, declared from `../mod.rs` with
  `#[cfg(test)] mod tests;`, so their names are
  `transport::ble::io_macos::tests::*`. Address mapping (`peer_addr`, with
  its output pinned so peers keep their addresses across releases), UUID
  handling, the dial PSM decision (`DialPlan`), advert throttling, the
  stream pumps, and the L2CAP listener's publish state (`Listener`).
- `agent.rs`: the tests for `../agent.rs`, attached from it with
  `#[cfg(test)] #[path = "tests/agent.rs"] mod tests;`, so their names are
  `transport::ble::io_macos::agent::tests::*` and they see `agent`'s
  private items. The daemon's `AgentServer` and the agent run end to end
  over `MockBleIo`, joined by a real Unix socket in a temporary directory.
- `agent_proto.rs`: the tests for `../agent_proto.rs`, attached the same
  way (`transport::ble::io_macos::agent_proto::tests::*`). Every frame
  round-trips, the async reader agrees with the blocking one, and
  truncated, unknown, oversized and cut-off frames are refused, the
  oversized ones before anything is allocated.
- `corebluetooth.rs` (macOS only): the tests for `../corebluetooth.rs`,
  attached the same way (`transport::ble::io_macos::corebluetooth::tests::*`).
  The advert-parsing tests run on any Mac. The hardware tests are
  `#[ignore]`d, need Bluetooth permission and, for some, a second Mac or a
  FIPS peer in range; each has its entry in `testing/ignored-tests.txt`,
  which names this file.

Keep each test in the file named for the source file it tests, so its
module path, and so its name, stays the same. A test of `../mod.rs` that
also needs `corebluetooth.rs` belongs in `corebluetooth.rs`, not here in
`mod.rs`, or it would stop building on other hosts.
