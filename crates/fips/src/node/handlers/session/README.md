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
  (`../../session/`), as is what a session reports and when. A session's
  handshakes, keys and epochs are held by its
  rekey machine (`fips_core::proto::rekey`), which its `SessionEntry`
  (`../../session/`) owns. What the outputs of a step ask for is carried out in
  `carry.rs`.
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
  its decryption to the handler of its message type. What `Sessions` asks for on
  a frame is carried out before what the frame holds is delivered.
- `handshake.rs`: SessionSetup, SessionAck and SessionMsg3 as they arrive, down
  to the size of their handshake message.
- `carry.rs`: the sessions told of an event (`tell_sessions`), what they ask for
  through the work queue (`SessionEffect`), carried out, and the text of its
  lines. A session that is up has what is held for it sent here (`session_up`),
  and every one that has ended comes here once (`session_gone`).
- `reports.rs`: the reports that fall due, those that arrive, and the path MTU a
  peer reports. What each changes is decided by `Sessions`.
- `signals.rs`: CoordsRequired, PathBroken and MtuExceeded as they arrive, which
  `Sessions` believes or not, and the lookup a lost route starts. A PathBroken
  also changes the coordinate cache and the path MTUs, so its steps are here.
- `admit.rs`: the lines for a session or a setup the table refuses. Who may
  open one is decided by `Sessions`.
- `open.rs`: `initiate_session`, which has `Sessions` open one if there is a next
  hop and says why there is none; an attempt beside a peer's setups; and the retry
  once a lookup has found the route.
- `send.rs`: application data, piggybacked coordinates and warmups, on a worker
  or in line; the shim port (256) the IPv6 adapter uses; session messages; and
  the datagram each goes out in. For a worker, the next hop is read first (`hop`),
  so that one with no address costs no counter; then the session's counter and
  the link's are taken, and each is recorded as unsent if the frame does not
  leave.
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
