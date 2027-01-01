# crates/fips/src/node/handlers/session

The node's end-to-end (FSP) session layer, as `impl Node` methods: what a
session payload addressed to this node does, the session handshake, reports and
routing signals, admission, sending, and the IPv6 adapter's packets held while a
session opens. The module is `node::handlers::session`.

## How this level relates to the others

- **Who calls in.** `../../dataplane/forwarding.rs` hands a locally addressed
  datagram to `handle_session_payload`. `../host_link.rs` sends the adapter's
  datagrams through `send_outbound`, `../native.rs` its datagrams through
  `send_session_data`, `../lookup.rs` retries a session once a lookup is
  answered, and the tick runs `check_session_mmp_reports`.
- **Who decides.** Which sessions there are and who may open one is `Sessions`'
  (`../../session/`). A session's handshakes, keys and epochs are held by its
  rekey machine (`fips_core::proto::rekey`), which its `SessionEntry`
  (`../../session/`) owns. The outputs of a step are carried out in
  `../rekey.rs`.
  What is held for a destination, and for how long, is held and decided by
  `TunHold`.
- **What it sends through.** `send_session_datagram` routes and hands the
  datagram to the link (`send_encrypted_link_message` in `../../mod.rs`), or a
  worker seals both layers (`../../encrypt_worker.rs`).

## Files

- `mod.rs`: `handle_session_payload`, which dispatches a payload by its phase;
  `note_session`; the clocks (`now_ms`, `session_now`, `interval_ms`,
  `settle_now`, `leg_stamp`), the machines' parameters and keys; and the log
  macros the other files use.
- `receive.rs`: `handle_encrypted_session_msg`, from a frame's header through
  its decryption to the handler of its message type.
- `handshake.rs`: SessionSetup, SessionAck and SessionMsg3 as they arrive.
- `reports.rs`: the session layer's MMP reports and log lines, and the path MTU
  a peer reports.
- `signals.rs`: CoordsRequired, PathBroken and MtuExceeded, the test each must
  pass to be believed (`signal_verdict`), and the lookup a lost route starts.
- `admit.rs`: the lines for a session or a setup the table refuses. Who may
  open one is decided by `Sessions`.
- `open.rs`: `initiate_session`, an attempt beside a peer's setups, and the
  retry once a lookup has found the route.
- `send.rs`: application data, piggybacked coordinates and warmups, on a worker
  or in line; the shim port (256) the IPv6 adapter uses; session messages; and
  the datagram each goes out in.
- `hold.rs`: the adapter's outbound packets: sent, held while their destination
  is looked up or its session opens, flushed in order, or answered, as the core's
  `TunHold` (`fips_core::node::hold::tun`) decides. A flush is on the path of
  nearly every packet while a link's send queue is full, so it does not go through
  the work queue: `send_held` asks `TunHold` after each send. The payload limit a
  flush sends at is here (`dest_limit`); how a packet fits it is asked of
  `../../runtime/adapter.rs`.
- `tests/`: this directory's own tests. The tests of what these handlers do on
  a node are in `../../tests/`.

## Rules for this level

- Every line logs under `fips::node::handlers::session`, whichever file it is
  in: log filters and the checks that read a node's log name that target. The
  macros `trace!`, `debug!`, `info!` and `warn!` that `mod.rs` declares before
  its `mod` lines set it, so no other file here names `tracing`.
- A method one of the other files calls is `pub(super)`; one only its own file
  calls is private.
- What is sent for one destination keeps its order: held packets go before a
  new one, and the first that fails stops the rest.
