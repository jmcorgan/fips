# Migrate an Embedder to v0.7

For code that uses the `fips` library crate (published as `fips-mesh`)
rather than running the `fips` daemon, moving from v0.6. Each section
names one change that can stop such code from building, or change what it
does, and what to do about it. v0.7.0 is not released yet; the CHANGELOG's
Unreleased section has every change made for it so far, and code moving
from v0.5 reads
[migrate-an-embedder-to-v0.6.md](migrate-an-embedder-to-v0.6.md) first.

## Sending no longer opens a TCP, Tor or Nym connection

**What changed.** `TransportHandle::send`, and `send_async` on
`TcpTransport`, `TorTransport` and `NymTransport`, send only on a
connection that already exists. With none, they fail at once with
`TransportError::NotConnected` and open nothing. In v0.6 they dialled the
address themselves and returned once the dial had ended, which could take
the whole connect timeout. The signatures are the same, so the code still
builds.

This touches only code that drives a transport itself. A program that
runs a `Node` needs no change: the node connects before it sends.

**What to do.** Call `connect`, wait until `connection_state` answers
`Connected`, and only then send:

```rust
use fips::fips_core::transport::TransportAddr;
use fips::transport::ConnectionState;
use fips::{TransportError, TransportHandle};
use std::time::Duration;

async fn open(t: &TransportHandle, to: &TransportAddr) -> Result<(), TransportError> {
    t.connect(to).await?;
    loop {
        match t.connection_state(to) {
            ConnectionState::Connected => return Ok(()),
            ConnectionState::Connecting => tokio::time::sleep(Duration::from_millis(10)).await,
            ConnectionState::Failed(reason) => return Err(TransportError::LinkFailed(reason)),
            ConnectionState::None => return Err(TransportError::NotConnected),
        }
    }
}
```

`connect` returns at once and dials in the background. It does nothing
when a connection is already open or being opened, and on UDP and
Ethernet, which have no connections, `connection_state` answers
`Connected` straight away, so the same code serves every kind. The dial
ends by itself at the transport's connect timeout: 5 s by default on TCP,
120 s on Tor and 300 s on Nym.

A connection can also close later. A send then answers `NotConnected`
again: connect again before sending more.

**Recorded in** the CHANGELOG's Unreleased section: the Library surface
entry on sending over TCP, Tor and Nym.

## A TCP, Tor or Nym connection counts as open from the moment it opens

**What changed.** On these three, `has_connection` answers true, a send works
and `close_connection` closes, as soon as a dial has opened its connection. In
v0.6 they waited for a call to `connection_state` or a send, which
took the finished dial over. It follows that:

- a frame the far end sends is delivered from the moment the connection opens,
  which may be before `connection_state` has answered `Connected`. In v0.6 it was
  read only once the dial had been taken over;
- a connection that the far end closes before you have asked is reported as
  `ConnectionState::Failed("connection closed before it was used: ...")`,
  once. In v0.6 it was reported as `Connected`;
- `connect` starts a new dial when the last one failed or its connection has
  closed, whether or not anyone asked how it went;
- a connection that nobody asks about with `connection_state`, or sends on, is
  closed once 30 s have passed, or the connect timeout if that is longer, as it
  is on Tor and Nym, where it is 120 s and 300 s by default. A failure is
  forgotten after the same time. There is no timer: the next call to the
  transport does it. `has_connection` does not count as asking;
- a send on a connection that is being torn down answers `NotConnected`. In v0.6
  it could answer `SendFailed` with "connection writer gone", and was counted in
  `send_errors`;
- `connection_state` answers `Connecting` only while a dial runs. In v0.6 it could
  also mean that the transport was in use at that moment;
- `TcpStats`, `TorStats` and `NymStats` count a connection in
  `connections_established`, and the first two in `pool_outbound`, when it opens,
  not when it is first asked about.

**What to do.** Nothing, if your program follows a `connect` with
`connection_state`, as above. One that only watches `has_connection` has to
ask `connection_state` once, or send, within that time.

**Recorded in** the CHANGELOG's Unreleased section: the Library surface
entry on when a TCP, Tor or Nym connection counts as open.

## The methods that changed the pool counts are gone

**What changed.** `TcpStats` and `TorStats`, in `fips::transport::tcp::stats` and
`fips::transport::tor::stats`, no longer have `record_pool_inbound_added`,
`record_pool_inbound_removed`, `record_pool_outbound_added` and
`record_pool_outbound_removed`. Their public field `pool` has lost
`record_inbound_added`, `record_inbound_removed`, `record_outbound_added` and
`record_outbound_removed`. The transport sets both counts from the connections it
holds, after each change, so a count made from outside would be wrong until the
next one.

**What to do.** Remove the calls. The counts are read as before: with
`pool_inbound_count`, `pool.inbound_count` and `pool.outbound_count`, or as
`pool_inbound` and `pool_outbound` in the snapshot.

**Recorded in** the CHANGELOG's Unreleased section: the Library surface
entry on `TcpStats` and `TorStats`.

## `EthernetTransport::presence_state` is gone

**What changed.** `EthernetTransport`, in `fips::transport::ethernet`, no longer
has `presence_state`, which returned the state shared with the transport's own
binder task. Its type was in a private module, so a program could call its methods
and not name it.

**What to do.** Wrap the transport in `TransportHandle::Ethernet`, as the node
does, and call `interface_presence`. It answers with the presence, how many
seconds it has lasted, the successful binds and the failed ones since the last of
those. `EthernetTransport::presence` is as before, and the MAC address of a bound
interface is in `local_mac`.

**Recorded in** the CHANGELOG's Unreleased section: the Library surface
entry on `EthernetTransport::presence_state`.

## `fips::transport::ethernet::neighbor` is gone

**What changed.** The module held the transport's own buffer of neighbours heard
(`NeighborBuffer`), the functions that wrote and read a beacon (`build_beacon`,
`parse_beacon`) and the constants of its format. The library never handed one of
these buffers to a program.

**What to do.** Ask a transport whom it has heard with `discover`, on the
transport or on its `TransportHandle`. Each `DiscoveredPeer` has the sender's
address and the key its beacon claims. A program that writes or reads beacons
itself has to bring its own code: the frame is `0x01`, the version `0x01` and the
sender's 32-byte x-only public key.

If you filter the log by target, the line "discovery buffer full, beacons from
unseen neighbors refused" is now under `fips::transport::ethernet`.

**Recorded in** the CHANGELOG's Unreleased section: the Library surface
entry on `fips::transport::ethernet::neighbor`.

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

## `Lane` has its own path in `fips_core`

**What changed.** `Lane`, which says whether a frame is a path message or
anything else, is now defined in the core crate, as
`fips::fips_core::transport::Lane`, beside `TransportAddr` and the other
words the transports share. `fips::transport::Lane` still names the same
type.

**What to do.** Nothing has to change now. New code should use the new path.
