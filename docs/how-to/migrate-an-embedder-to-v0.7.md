# Migrate an Embedder to v0.7

For code that uses the `fips` library crate (published as `fips-mesh`)
rather than running the `fips` daemon, moving from v0.6. Each section
names one change that can stop such code from building, or change what it
does, and what to do about it. v0.7.0 is not released yet; the CHANGELOG's
Unreleased section has every change made for it so far, and code moving
from v0.5 reads
[migrate-an-embedder-to-v0.6.md](migrate-an-embedder-to-v0.6.md) first.

## `fips::nostr::classify_datagram` is gone

**What changed.** The library no longer exports this function, which told a
UDP transport to discard the punch packets of a NAT traversal. A
`UdpTransport` with no classifier of its own discards them already, so the
node registers none any more.

**What to do.** Remove a `set_classifier(classify_datagram)` call; nothing
takes its place. A classifier of your own decides alone, as before, so it has
to discard these packets itself. If it called `classify_datagram` for that,
have it return `DatagramClass::Discard` where `fips::is_punch_packet` is true.

**Recorded in** the CHANGELOG's Unreleased section: the Library surface
entry on `classify_datagram`.

## `RendezvousDriver` no longer tracks adopted sockets

**What changed.** The node keeps the record of the UDP sockets it takes over
from NAT traversals privately now. `fips::nostr::BootstrapPeer` and
`fips::nostr::MismatchEvidence` are gone, and so are these methods of
`fips::nostr::RendezvousDriver`:

- `is_bootstrap_transport`, `bootstrap_transport_npub` and `bootstrap_peer`;
- `insert_bootstrap_transport` and `remove_bootstrap_transport`;
- `mismatch_evidence`, `note_linked_bootstraps` and `unused_bootstraps`.

**What to do.** Nothing replaces them. A program that hands a traversed socket
to a node with `Node::adopt_established_traversal` needs no change. One that
drives a `RendezvousDriver` without a `Node` keeps its own record of the
transports it made from such sockets.

**Recorded in** the CHANGELOG's Unreleased section: the Library surface
entry on the record of the UDP sockets taken over from NAT traversals.

## `NodeState` has a new state, `Faulted`

**What changed.** A running node now notices when a transport stops listening
because the task that takes its packets or connections has ended.
`Node::state` then answers `NodeState::Degraded` while another transport is
left, and the new `NodeState::Faulted` when none is. In v0.6 it went on
answering as before. `NodeState` is not marked `#[non_exhaustive]`, so a
`match` on it without a wildcard arm no longer builds.

A `Faulted` node takes no new session, but still sends, and keeps a session
that something else still receives for, such as a TCP connection.
`is_operational` and `can_stop` are true for it.

**What to do.** Add an arm for `Faulted`. To have the node listen again, stop
it and start it.

**Recorded in** the CHANGELOG's Unreleased section: the Health entry on a
transport that stops listening.

## `Node::stats()` no longer has the session counts

**What changed.** What `Node::stats` returns has no field `session` any more.
It held the counts of the session messages a node refused and of the session
rekeys that were given up or gave way, such as `unknown_session`, `table_full`
and `rekey_unanswered`. The node's sessions keep these counts themselves now,
and the library has nothing in its place. The fields `handshake`, `mmp` and
`transport` are as they were.

**What to do.** Read them from the node's control socket, which is on unless
`node.control.enabled` is `false`. The query `show_metrics`, whose answer
`fipsctl stats metrics` prints, has them in its `session` object, under the
names the fields had and as they were at the node's last tick.

**Recorded in** the CHANGELOG's Unreleased section: the Library surface
entry on `Node::stats`.
