# Binary unit tests

Unit tests for the binaries whose source is a single file in `src/bin/`. Each
file here is a test module of the binary of the same name, declared from that
binary's source as `#[cfg(test)] #[path = "tests/<file>.rs"] mod <name>;`, so
it is a child module of the binary's crate root and can reach its private
items. This directory has no `main.rs`, so Cargo does not take it for a binary
of its own.

- `fips_gateway.rs`: tests for `fips-gateway`, declared as `mod mark_tests`
  (Linux only, like the binary), of the pool state write (`write_mark`) that
  the start, the tick and the tick task's wake on a refused name all call. On
  a restarted seven-address pool whose next name was refused for want of a
  write, a write into a temporary directory confirms the mark and the next
  name gets its address with no tick; a failed write turns marks off, so
  names are issued, as a failed tick write always did; and a pool whose mark
  is far enough ahead gets no write. The tick task's wake itself is a call to
  this function and is not driven by a test: nothing here runs the gateway
  through a restart. Nor is `read_conntrack`, which reads the live system:
  a revert of it to a whole-table read passes every test and loses only the
  memory saving of reading the pool prefix alone.
- `fipsctl.rs`: tests for the probe client's ceiling (`probe_ceiling_ms`) and
  its cleanup lines (`probe_cleanup_lines`). The client waits for the daemon's
  reported budget plus five seconds, or for an explicit `--timeout` instead. A
  saturated budget, which a daemon reports for a lookup retry ladder with a
  huge entry, and a huge `--timeout` both give a ceiling of `u64::MAX` rather
  than overflowing. The cleanup lines describe a session the probe opened and
  left to the idle timeout as its own, with no note about warmups on a session
  it does not own; a preexisting session with warmups gets that note, and a
  removed session is described as torn down. `fipsctl`'s older tests are
  still in its inline `tests` module.
- `fipsctl_npub.rs`: a second test module of `fipsctl`, declared as
  `mod npub_tests`, for an npub given in any letter case. An argument in upper
  or mixed case is read as an npub rather than looked up as a host name
  (`resolve_peer`), its mesh address is its owner's (`mesh_address`), and a
  public key file holding it gives the same address (`address_from_file`).
- `fipsctl_socket.rs`: a third test module of `fipsctl`, declared as
  `mod socket_tests` (Unix only), for the control socket client
  (`send_request`). A listener in a temporary directory answers one request.
  A reply message carrying terminal escapes comes back with each control
  character replaced by U+FFFD, as does every other string in a reply, object
  keys included. A server running as the test's own user is talked to, and an
  honest reply comes back unchanged. A refusal needs a server running under
  another uid, which needs root to set up, so nothing here checks that the
  peer check runs before the request is written.
