# `crates/fips/src/control/tests/`

Unit tests for files in `crates/fips/src/control/` that keep their tests outside the
source file. Each file here is a child module of the source file it tests,
declared from that file as `#[cfg(test)] #[path = "tests/<file>.rs"] mod
<name>;`, so it can reach the source file's private items.

- `compose.rs` tests `../compose.rs` as module `tests`: how `fipsctl` and
  `fipstop` merge the IPv6 adapter's `show_status` keys into the node's
  reply. A key the node leaves out takes the adapter's value, a key the
  node answers keeps the node's, and with neither the keys show `disabled`,
  `-` and 0; keys the adapter adds beyond its three are not shown, a
  command the adapter has no part in is left alone, and `composes` asks
  the adapter for `show_status` only when the node left one of the keys
  out. Pure functions over JSON values, no socket.
- `queries.rs` tests `../queries.rs` as module `status_tests`: what a
  client shows for `show_status` now that the IPv6 adapter answers its own
  keys. The test node's reply with the adapter's merged in, whether the
  adapter's reply is the test node's own or a fixed one, equals
  `../snapshots/show_status_composed.json`, a byte copy of the node's
  fixture from before the keys moved, plus `published_at_ms`; without the
  adapter it equals `show_status_fallback.json` (`disabled`, `-` and 0).
  The node's reply, on the loop and off it, carries none of the adapter's
  keys, and the node's socket answers `show_listening_sockets` as an
  unknown command. It also covers `published_at_ms`, when the node last
  published its state: it is the wall-clock reading of the tick that
  published, the same on the loop and off it; it advances by the wall time
  between two ticks; it stays put while no tick publishes; and before the
  first tick it is the time the node built its seed snapshot. These run
  without a socket, moving the thread's wall clock with
  `crate::time::step_wall`. Uses the snapshot helpers of the inline `tests`
  module of `../queries.rs`.
- `acl_barred.rs` tests `../queries.rs` as module `acl_barred_tests`:
  `show_acl` lists a peer barred after a redial loop, with its time left
  and trips, on the loop and off it, and the `unbar` command
  (`../commands.rs`) clears a running bar and answers `peer not barred`
  when there is none. Uses the test node of the inline `tests` module of
  `../queries.rs`.
- `bloom_find.rs` tests `../bloom_find.rs` as module `tests`: the ways to
  write an address (`parse_addr`), the error for each fault in the
  parameters, the limit of 4,096 addresses, and that the node's socket takes
  a request of that many npubs and answers it from the main loop. Runs on a
  node with no peers; the answer over real filters is tested in
  `crates/fips/src/node/tests/bloom_find.rs`.
- `request_bound.rs` tests `../mod.rs` as module `bound_tests`: `serve`
  stops reading a request at its 4 KB cap (`MAX_REQUEST_SIZE`), driven here
  as the IPv6 adapter's status socket calls it, and the node's
  `handle_connection` at its larger one (`NODE_REQUEST_SIZE`). A client that
  sends a request with no newline, one byte per read, and never closes gets
  `request too large`, without reaching the dispatcher, and the handler reads
  at most one byte over the cap. A handler that kept reading would instead take everything sent and
  answer `read timeout`. Runs on a paused clock with an in-memory stream
  and a default test node's read handle, no socket. The gateway's handler
  takes a concrete `UnixStream` and is tested in
  `crates/fips/src/gateway/tests/control.rs`.
- `request_shape.rs` tests `../protocol.rs` as module `shape_tests`: the
  shapes `Request` refuses (a top-level array, `params` that are not an
  object, a member repeated in `params` at any depth, a repeated `command`
  or `params`, a missing or non-string command) and the ones it reads as
  before (no params, null params, nested params of every JSON type, and
  unknown top-level members, still ignored), including the requests
  `fipsctl`, `fipstop` and the native client library build.
- `serve.rs` tests `../mod.rs` as module `serve_tests`: `serve`, the
  connection loop the node's and the gateway's control sockets and the IPv6
  adapter's status socket share. A
  request line reaches the dispatcher with its command and parameters and is
  answered with one line, after which the stream is closed; a request over
  4096 bytes, an empty request and a line that is not a request are each
  answered with their error without reaching the dispatcher; a client that
  sends nothing is answered `read timeout` after five seconds; and a reply
  the client cannot take makes `serve` return `false`, which each caller
  logs. Runs over in-memory streams (`tokio::io::duplex`), with no socket.

## Rules

- Older tests in `crates/fips/src/control/` stay in their source files' inline
  `mod tests` blocks; new tests go here. A file that already has an inline
  `tests` module declares its file here under a different module name, as
  `../mod.rs` and `../queries.rs` do.
- The snapshot tests of `../queries.rs` and their fixtures stay where they
  are (`../snapshots/`); `queries.rs` here adds fixtures there.
- `../snapshots/fipsctl_path_requests.json` is not a reply fixture and no
  query test writes it. It is a request fixture: the path requests
  `fipsctl` builds, each with its command line, with `<npub>` and `<addr>`
  placeholders. Two tests read it, so the client and the daemon share one
  source: the node's round trip through the control protocol
  (`crates/fips/src/node/tests/path_control.rs`) and `fipsctl`'s own test of the
  requests it builds.
