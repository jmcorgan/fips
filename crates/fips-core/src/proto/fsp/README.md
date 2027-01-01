# crates/fips-core/src/proto/fsp

The FIPS Session Protocol: end-to-end sessions between two nodes over
any number of hops. This module holds the session wire codec, what a
routing signal does to a destination's coordinates, and in `rekey/`
the session's profile of the shared rekey machine. The fips-mesh crate's
`node::session` keeps the session table, and each session's first
handshake and keys live in a rekey machine on that profile; outside
`rekey/` this module has no cryptography.

## Files

- `mod.rs`: declares the files and re-exports their public items.
  `core` is private, and its items are reached through re-exports.
  `quorum` and the re-exports of `core` are `#[doc(hidden)]`: a driver
  steps them, but their shape may still change, so they are outside the
  crate's semver promise. `wire` and its re-exports, `SessionFlags`
  among them, are documented.
- `core.rs`: `Fsp`, the stateless anchor, and `FspAction`: what to do on
  a `CoordsRequired`, and nothing else. The path MTU
  of a destination is `node::path_mtus`'s, and the bounded queue of what
  waits for its session is `node::hold`'s. Marking a delivered IPv6 packet
  Congestion Experienced is the IPv6 adapter's, in fips-mesh's
  `ipv6tun::inbound`. The first handshake, with its resends and the
  decision between crossing handshakes, and every rekey, with its handshake
  messages, cutovers and drains, are the rekey machine's.
- `quorum.rs`: `LinkQuorum<I>`, which decides what a `PathBroken` does to
  the cached coordinates of its destination (`broken`, a `Broken`): unverified
  ones go, and verified ones are demoted once `QUORUM_LINKS` distinct links
  have reported inside a window measured on instants of the caller's
  monotonic clock (the same instant type as the coordinate cache).
- `rekey/`: the session's profile of the shared rekey machine
  (`proto::rekey`) over Noise XK. Hidden from the docs; fips-mesh's
  session table holds one machine per session, from its first handshake.
  Its README describes it.
- `wire.rs`: the session message types (`SessionSetup`, `SessionAck`,
  `SessionMsg3`), packet flags, the inner message catalog, the header
  codecs, and the checks a session endpoint makes on a message's
  envelope (`check_prefix`, `check_header`, `check_sealed`,
  `check_inner` and the strict handshake decoders). All of it is public
  wire vocabulary, including the builders and flag types nothing outside
  the core calls; its `TAG_SIZE` is defined as `crate::noise::TAG_SIZE`.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **No cryptography and no clock.** Time comes in as an argument; keys
  and ciphertext are handled by the Noise code in `crates/fips-core/src/noise`
  (`crate::noise`). The rule covers the files here. A session's first
  handshake and its key rotation are run by the shared machine one level
  up, `proto/rekey/`, which holds keys and takes a clock's instants; the
  session profile that
  binds it to Noise XK sits in `rekey/` here with the same exemption, and
  `core.rs` keeps the rule.
- **The session wire is protocol** and does not change on the deployed
  lines.
- **The shared decoders stay lenient.** A transit reads the coordinates
  of a `SessionSetup`, a `SessionAck` and an established message
  (FRC-1501) and is not required to make the endpoint's
  discards, so `decode`, `FspEncryptedHeader::parse` and
  `FspCommonPrefix::parse` accept reserved bits and trailing bytes. A
  session endpoint applies the checks beside them (FRC-1501);
  moving a check into a shared decoder would change what a transit
  writes.
- **The quorum counts links, not reporters.** A vote is keyed on the
  authenticated link peer a `PathBroken` arrived over. The reporter the
  body names is plaintext the sender chooses, so counting reporters
  would let one sender cast every vote.
