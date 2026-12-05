# Migrate an Embedder to v0.6

For code that uses the `fips` library crate (published as `fips-mesh`)
rather than running the `fips` daemon. Each section names one change in
v0.6.0 that can stop such code from building, or change what it does,
what to do about it, and the CHANGELOG entry that records it. Changes
that touch only the daemon, its configuration or the wire are in the
CHANGELOG and the release notes, not here.

Work through the sections in order: the first moves imports, which is
usually most of the work, and the compiler's errors after it point at
the sections that follow.

## Core types are imported from `fips_core`

**What changed.** The protocol types moved into the `fips-core` crate, and
each now has one public home there. The `fips` crate no longer re-exports
them at their old paths: not at the crate root (`fips::NodeAddr`,
`fips::TreeCoordinate`, `fips::TransportId`), and not in its modules
(`fips::identity::NodeAddr`, `fips::transport::LinkId`,
`fips::cache::CacheEntry`, `fips::noise::NoiseSession`). It re-exports
the core crate itself instead, as `fips::fips_core`.

What stays at its old path is what the `fips` crate defines: `Config`,
`ConfigError`, `IdentityConfig` and the other config types, `Node`,
`NodeError`, `NodeState`, `UpdatePeersOutcome`, `NetmonTrigger`,
`AppOwnedUdpSocket`, `ActivePeer`, `ConnectivityState`, `PeerError`, the
transport types (`Transport`, `TransportHandle`, `TransportError`,
`UdpTransport`, `packet_channel` and the rest), the Nostr rendezvous
under `fips::nostr`, and the aliases that bind a core type to the host's
random source: `fips::Identity`,
`fips::cache::CoordCache` (which also binds the host's clock),
`fips::noise::HandshakeState` and `fips::utils::index::IndexAllocator`.

**Why.** Two public paths for one type let the same type appear under
different names in an embedder's code and in the documentation, and every
move into the core crate added more of them.

**What to do.** Change each import in the table below to its replacement.
No new dependency is needed. Either write the replacement under
`fips::`, as `use fips::fips_core::identity::NodeAddr;`, or bring the
core crate into scope once per module with `use fips::fips_core;` and
then write `use fips_core::identity::NodeAddr;`. `fips-core` is not
published on its own, so do not add it from crates.io. An embedder that
builds `fips` from a checkout may depend on that checkout's `crates/fips-core/`
directly, with no features: `fips` turns on the `ring` feature it needs,
and `test-hooks` is for the project's own tests.

The aliases above keep their paths, and all but `CoordCache` keep their
types, so code that names `fips::Identity` needs no change; the section
on `HostInstant` below describes `CoordCache`'s change. Code that uses a
generic core type directly, such as `fips_core::identity::Identity<E>`,
supplies an `E: fips_core::entropy::EntropySource`, which must fill its
buffer from a cryptographically secure source;
`fips::identity::OsEntropy` is the one the `fips` crate uses.

The table lists every removed path. Where an item was reachable both at
the crate root and in its module, both rows are listed. The
authentication challenge-response (`AuthChallenge`, `AuthResponse` and
`Identity::sign_challenge`) is removed with no replacement: nothing in
FIPS used it. `Identity::sign` signs arbitrary data, and
`PeerIdentity::verify` checks such a signature. The Noise internals
`CipherState` and `NoisePattern` are crate-private in the core; a
session's ciphers are reached through `NoiseSession`. `CacheError` had
no use outside the core's tests.

Some replacements, such as `fips_core::proto::stp::TreeState` and
`fips_core::proto::bloom::BloomState`, are hidden from fips-core's
documentation. A driver of the core may need them, but their shape may
still change, so they are outside fips-core's semver promise; the
Stability section of its crate documentation says which items that
covers.

| Removed path | Replacement |
| ------------ | ----------- |
| `fips::AuthChallenge` | removed, no replacement |
| `fips::AuthResponse` | removed, no replacement |
| `fips::BloomError` | `fips_core::proto::bloom::BloomError` |
| `fips::BloomFilter` | `fips_core::proto::bloom::BloomFilter` |
| `fips::BloomState` | `fips_core::proto::bloom::BloomState` |
| `fips::COORDS_REQUIRED_SIZE` | `fips_core::proto::routing::COORDS_REQUIRED_SIZE` |
| `fips::CacheEntry` | `fips_core::cache::CacheEntry` (now generic) |
| `fips::CacheError` | removed, no replacement |
| `fips::CacheStats` | `fips_core::cache::CacheStats` |
| `fips::CoordEntry` | `fips_core::proto::stp::CoordEntry` |
| `fips::CoordError` | `fips_core::proto::stp::CoordError` |
| `fips::CoordsRequired` | `fips_core::proto::routing::CoordsRequired` |
| `fips::Error` | `fips_core::proto::Error` |
| `fips::FIPS_OVERHEAD` | `fips_core::proto::framing::FIPS_OVERHEAD` |
| `fips::FilterAnnounce` | `fips_core::proto::bloom::FilterAnnounce` |
| `fips::FipsAddress` | `fips_core::identity::Ipv6Address` (renamed) |
| `fips::HandshakeMessageType` | `fips_core::proto::fmp::HandshakeMessageType` |
| `fips::IdentityError` | `fips_core::identity::IdentityError` |
| `fips::Ipv6Address` | `fips_core::identity::Ipv6Address` |
| `fips::LinkDirection` | `fips_core::transport::LinkDirection` |
| `fips::LinkId` | `fips_core::transport::LinkId` |
| `fips::LinkMessageType` | `fips_core::proto::link::LinkMessageType` |
| `fips::LinkStats` | `fips_core::transport::LinkStats` |
| `fips::LookupRequest` | `fips_core::proto::lookup::LookupRequest` |
| `fips::LookupResponse` | `fips_core::proto::lookup::LookupResponse` |
| `fips::MIN_ACTIONABLE_PATH_MTU` | `fips_core::proto::mmp::MIN_ACTIONABLE_PATH_MTU` |
| `fips::MIN_REACTIVE_PATH_MTU` | `fips_core::proto::mmp::MIN_REACTIVE_PATH_MTU` |
| `fips::MTU_EXCEEDED_SIZE` | `fips_core::proto::routing::MTU_EXCEEDED_SIZE` |
| `fips::MtuExceeded` | `fips_core::proto::routing::MtuExceeded` |
| `fips::NegotiationPayload` | `fips_core::proto::fmp::NegotiationPayload` |
| `fips::NodeAddr` | `fips_core::identity::NodeAddr` |
| `fips::NodeProfile` | `fips_core::proto::fmp::NodeProfile` |
| `fips::ParentDeclaration` | `fips_core::proto::stp::ParentDeclaration` |
| `fips::PathBroken` | `fips_core::proto::routing::PathBroken` |
| `fips::PeerIdentity` | `fips_core::identity::PeerIdentity` |
| `fips::PromotionResult` | `fips_core::proto::fmp::PromotionResult` |
| `fips::SessionAck` | `fips_core::proto::fsp::SessionAck` |
| `fips::SessionDatagram` | `fips_core::proto::link::SessionDatagram` |
| `fips::SessionFlags` | `fips_core::proto::fsp::SessionFlags` |
| `fips::SessionMessageType` | `fips_core::proto::fsp::SessionMessageType` |
| `fips::SessionSetup` | `fips_core::proto::fsp::SessionSetup` |
| `fips::TlvEntry` | `fips_core::proto::fmp::TlvEntry` |
| `fips::TransportAddr` | `fips_core::transport::TransportAddr` |
| `fips::TransportId` | `fips_core::transport::TransportId` |
| `fips::TreeAnnounce` | `fips_core::proto::stp::TreeAnnounce` |
| `fips::TreeCoordinate` | `fips_core::proto::stp::TreeCoordinate` |
| `fips::TreeError` | `fips_core::proto::stp::TreeError` |
| `fips::TreeState` | `fips_core::proto::stp::TreeState` |
| `fips::cache::ADDRS_PER_ENTRY` | `fips_core::cache::ADDRS_PER_ENTRY` |
| `fips::cache::CacheEntry` | `fips_core::cache::CacheEntry` (now generic) |
| `fips::cache::CacheError` | removed, no replacement |
| `fips::cache::CacheStats` | `fips_core::cache::CacheStats` |
| `fips::cache::CoordSource` | `fips_core::cache::CoordSource` |
| `fips::cache::DEFAULT_COORD_CACHE_SIZE` | `fips_core::cache::DEFAULT_COORD_CACHE_SIZE` |
| `fips::cache::DEFAULT_COORD_CACHE_TTL_MS` | `fips_core::cache::DEFAULT_COORD_CACHE_TTL_MS` |
| `fips::cache::Funding` | `fips_core::cache::Funding` |
| `fips::cache::HintOutcome` | `fips_core::cache::HintOutcome` |
| `fips::cache::PROBATION_SHARE_DIVISOR` | `fips_core::cache::PROBATION_SHARE_DIVISOR` |
| `fips::cache::Placed` | `fips_core::cache::Placed` |
| `fips::cache::Segment` | `fips_core::cache::Segment` |
| `fips::cache::VERIFIED_TTL_MS` | `fips_core::cache::VERIFIED_TTL_MS` |
| `fips::cross_connection_winner` | `fips_core::proto::fmp::cross_connection_winner` |
| `fips::decode_npub` | `fips_core::identity::decode_npub` |
| `fips::decode_nsec` | `fips_core::identity::decode_nsec` |
| `fips::decode_secret` | `fips_core::identity::decode_secret` |
| `fips::encode_npub` | `fips_core::identity::encode_npub` |
| `fips::encode_nsec` | `fips_core::identity::encode_nsec` |
| `fips::identity::AuthChallenge` | removed, no replacement |
| `fips::identity::AuthResponse` | removed, no replacement |
| `fips::identity::FIPS_ADDRESS_PREFIX` | `fips_core::identity::IPV6_ADDRESS_PREFIX` (renamed) |
| `fips::identity::FipsAddress` | `fips_core::identity::Ipv6Address` (renamed) |
| `fips::identity::IPV6_ADDRESS_PREFIX` | `fips_core::identity::IPV6_ADDRESS_PREFIX` |
| `fips::identity::IdentityError` | `fips_core::identity::IdentityError` |
| `fips::identity::Ipv6Address` | `fips_core::identity::Ipv6Address` |
| `fips::identity::NodeAddr` | `fips_core::identity::NodeAddr` |
| `fips::identity::PeerIdentity` | `fips_core::identity::PeerIdentity` |
| `fips::identity::decode_npub` | `fips_core::identity::decode_npub` |
| `fips::identity::decode_nsec` | `fips_core::identity::decode_nsec` |
| `fips::identity::decode_secret` | `fips_core::identity::decode_secret` |
| `fips::identity::encode_npub` | `fips_core::identity::encode_npub` |
| `fips::identity::encode_nsec` | `fips_core::identity::encode_nsec` |
| `fips::identity::init_secp` | `fips_core::identity::init_secp` |
| `fips::noise::CipherState` | removed, no replacement |
| `fips::noise::EPOCH_ENCRYPTED_SIZE` | `fips_core::noise::EPOCH_ENCRYPTED_SIZE` |
| `fips::noise::EPOCH_SIZE` | `fips_core::noise::EPOCH_SIZE` |
| `fips::noise::Fork` | `fips_core::noise::Fork` |
| `fips::noise::HANDSHAKE_MSG1_SIZE` | `fips_core::noise::HANDSHAKE_MSG1_SIZE` |
| `fips::noise::HANDSHAKE_MSG2_SIZE` | `fips_core::noise::HANDSHAKE_MSG2_SIZE` |
| `fips::noise::HANDSHAKE_MSG3_SIZE` | `fips_core::noise::HANDSHAKE_MSG3_SIZE` |
| `fips::noise::HandshakeProgress` | `fips_core::noise::HandshakeProgress` |
| `fips::noise::HandshakeRole` | `fips_core::noise::HandshakeRole` |
| `fips::noise::MAX_MESSAGE_SIZE` | `fips_core::noise::MAX_MESSAGE_SIZE` |
| `fips::noise::NoiseError` | `fips_core::noise::NoiseError` |
| `fips::noise::NoisePattern` | removed, no replacement |
| `fips::noise::NoiseSession` | `fips_core::noise::NoiseSession` |
| `fips::noise::PUBKEY_SIZE` | `fips_core::noise::PUBKEY_SIZE` |
| `fips::noise::REPLAY_WINDOW_SIZE` | `fips_core::noise::REPLAY_WINDOW_SIZE` |
| `fips::noise::ReplayWindow` | `fips_core::noise::ReplayWindow` |
| `fips::noise::TAG_SIZE` | `fips_core::noise::TAG_SIZE` |
| `fips::peer::Match` | `fips_core::proto::path::Match` |
| `fips::peer::Medium` | `fips_core::proto::path::Medium` |
| `fips::peer::PATH_MAX_PER_PEER` | `fips_core::proto::path::PATH_MAX_PER_PEER` |
| `fips::peer::PATH_MAX_PER_TRANSPORT` | `fips_core::proto::path::PATH_MAX_PER_TRANSPORT` |
| `fips::peer::PathRefused` | `fips_core::proto::path::PathRefused` |
| `fips::peer::PathState` | `fips_core::proto::path::PathState` |
| `fips::peer::Rebind` | removed, no replacement |
| `fips::peer::Roam` | `fips_core::proto::path::Roam` |
| `fips::transport::LinkDirection` | `fips_core::transport::LinkDirection` |
| `fips::transport::LinkId` | `fips_core::transport::LinkId` |
| `fips::transport::LinkStats` | `fips_core::transport::LinkStats` |
| `fips::transport::TransportAddr` | `fips_core::transport::TransportAddr` |
| `fips::transport::TransportId` | `fips_core::transport::TransportId` |
| `fips::utils::index::IndexError` | `fips_core::utils::index::IndexError` |
| `fips::utils::index::SessionIndex` | `fips_core::utils::index::SessionIndex` |
| `fips::utils::onlink::OnLinkPrefixes` | `fips_core::utils::onlink::OnLinkPrefixes` |
| `fips::utils::onlink::read_suspect` | `fips_core::utils::onlink::read_suspect` |

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on the
old-path re-exports.

## Part of `fips_core` is gone, and part is outside its semver promise

**What changed.** `fips-core`'s public surface is narrowed to the
interface a driver of the core needs. The paths in the table above that read "removed, no
replacement" are the ones this takes from v0.5.3 or from earlier v0.6.0
development builds. Among them, `fips::AuthChallenge` and
`fips::identity::AuthChallenge`, which development builds kept as
aliases, are gone with the challenge-response itself, and
`fips_core::identity::AuthResponse`, which they gave as the replacement
for `fips::AuthResponse`, is gone too. Some methods of types v0.5.3
published at the crate root are no longer public, among them
`CacheEntry`'s constructors and mutators.

Other items are mechanism a driver may need but whose shape may still
change: the rekey, settlement, lookup, MMP, probe and path machines,
the FMP and FSP lifecycle cores, and the spanning-tree and bloom state. They are hidden
from fips-core's documentation and, with its `test-hooks` feature, are
outside its semver promise: they may change in any release. The
Stability section of fips-core's crate documentation and of
`crates/fips-core/README.md` says which items that covers. The wire
messages and their codecs stay public and documented.

**What to do.** Sign with `Identity::sign` and check with
`PeerIdentity::verify` where the challenge-response was used. For a
narrowed method, compute what it gave from the public items that remain,
or ask for it to be made public: adding an item later is a compatible
change. Treat any item that does not appear in fips-core's documentation
as subject to change.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on
narrowing `fips-core`'s public surface, and the corrected entry on the
old-path re-exports.

## `FipsAddress` and `FIPS_ADDRESS_PREFIX` are gone

**What changed.** The deprecated names `FipsAddress` (at `fips::` and
`fips::identity::`) and `fips::identity::FIPS_ADDRESS_PREFIX` are
removed. They were renamed in this release, with the old names kept as
deprecated aliases until now.

**What to do.** Use `fips_core::identity::Ipv6Address` and
`fips_core::identity::IPV6_ADDRESS_PREFIX`. The type's methods and its
`Display` output are unchanged; its `Debug` output reads
`Ipv6Address(...)`.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on the
old-path re-exports and the deprecated aliases.

## Four peer accessors are gone

**What changed.** `Node::sendable_peers`, `Node::sendable_peer_count`,
`ConnectivityState::is_terminal` and `ActivePeer::is_disconnected` are
removed. Since the peer stopped storing a connectivity state, the first
two returned the same as `Node::peers` and `Node::peer_count`, and the
last two always returned `false`.

**What to do.** Call `Node::peers()` for `sendable_peers()` and
`Node::peer_count()` for `sendable_peer_count()`. Delete checks of
`is_terminal()` and `is_disconnected()`, keeping the branch they took
when false: an active peer that goes away is removed from the node, not
marked.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on the
dead connectivity accessors.

## The config no longer holds the node's key

**What changed.** `IdentityConfig` has no `nsec` field. A config file
that still sets `node.identity.nsec` is refused when it loads:
`Config::load`, `Config::load_from_paths` and `Config::load_file` return
`ConfigError::RemovedNsec`, naming the file and the key file the node
would read. `Config::has_identity` is removed, `IdentitySource` loses its
`Config` variant, and `Config::create_identity` always generates a new
random identity.

**Why.** A key inside the config invites committing it to source
control, pasting it into chat or an issue tracker, or copying it between
hosts with the rest of the file. The key file keeps it out of the YAML
and under file permissions. A config that still names a key is refused
rather than ignored, since ignoring it would start the node as a
different identity.

**What to do.** Where code set `config.node.identity.nsec` and called
`Node::new(config)`, build the identity and hand it to the node:

```rust
// v0.5
let mut config = Config::new();
config.node.identity.nsec = Some(nsec);
let node = Node::new(config)?;

// v0.6
let identity = fips::Identity::from_secret_str(&nsec)?;
let node = Node::with_identity(identity, Config::new())?;
```

`Node::with_identity` takes the identity by value. `fips::Identity` is
`Clone`, so clone it first if the embedder still needs it, for example to
start a `NostrRendezvous` as the same node.

To keep the key where the daemon keeps it, write it alone to `fips.key`
beside the config file (mode 0600), set `node.identity.persistent: true`,
and resolve it as the daemon does:

```rust
let (config, paths) = Config::load()?;
let resolved = fips::config::resolve_identity(&config, &paths)?;
let identity = fips::Identity::from_secret_str(&resolved.nsec)?;
let node = Node::with_identity(identity, config)?;
```

Drop the `IdentitySource::Config` arm from any `match` on the source,
and replace `config.has_identity()` with a check of
`config.node.identity.persistent` or of the key file. A config file an
operator gives the embedder has the same one-line migration as the
daemon's: move the key to the key file and delete the `nsec:` line.

`ConfigError` gains four variants in this release, `RemovedNsec`,
`EphemeralKeyPresent`, `NotRootOwned` and `Writable`, described in this
section and the next two. A `match` on `ConfigError` without a wildcard
arm needs arms for them; the last section lists the other public enums
that gained variants.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on
`node.identity.nsec`.

## `Node::new` always runs as a new identity

**What changed.** `Node::new(config)` takes its identity from
`Config::create_identity`, which now generates a fresh one every time, so
a node built this way has a new npub, node address and mesh IPv6 address
on every start. `Node::with_identity(identity, config)` is now the one
constructor that does the work, and reads every setting from `config`.
Before, it built a node that was never leaf-only, whatever
`node.leaf_only` said, and ignored the lookup backoff and forward
interval settings.

**What to do.** An embedder that needs a stable identity uses
`Node::with_identity`, as in the previous section. An embedder that
already used `Node::with_identity` with `node.leaf_only: true` and
relied on getting a full node, or set the lookup settings and relied on
their defaults applying, sets the config to what it wants; `Node::leaf_only`
still builds a leaf-only node from a config.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entry on the
daemon handing its resolved identity to the node.

## An ephemeral start beside a key file is refused

**What changed.** `fips::config::resolve_identity` with
`node.identity.persistent` off used to move an existing `fips.key` aside
to `fips.key.unused`, with a warning, and generate a new identity. It now
returns `ConfigError::EphemeralKeyPresent`, naming the key path, and
moves nothing.

**What to do.** An embedder that resolves its identity this way and means
to run persistent sets `node.identity.persistent: true`. One that means
to run ephemeral either moves the key file away itself or skips
`resolve_identity` and calls `Node::new`.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entry on the
ephemeral start beside an existing key file.

## `Config::load` as root reads only root's own system config

**What changed.** On Unix, `Config::load` in a process running as root
reads only the system config paths (`/etc/fips/fips.yaml`), not the
user config directory, `~/.fips.yaml` or `./fips.yaml`, and returns
`ConfigError::NotRootOwned` for a file there that root does not own. A
file there that root owns but its group or every user can write is refused
with `ConfigError::Writable`, naming the path and its mode. Each
user-location file it passes over is named in a warning. A process that
is not root searches as before, and `Config::load_file` and
`Config::load_from_paths` read the paths they are given. On Windows,
`Config::load` no longer reads anything under `\etc\fips`; it reads
`C:\ProgramData\fips`. The public `fips::config::warn_reads` (Unix) and
`fips::config::warn_legacy_etc_config` (Windows) are removed, since the
load itself now covers what they warned about.

**What to do.** An embedder that runs as root and relied on a config in
a user location loads it by path with `Config::load_file`, or moves it to
the system path, owned by root with no group or other write bit (mode 0600
or 0640). Remove calls to the two warning functions.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entries on a
root start without `--config` and on Windows no longer reading
`\etc\fips`.

## A standalone `NostrRendezvous` answers no offer until it is given its peers

**What changed.** Under the `configured_only` and `disabled` policies a
node now answers a Nostr traversal offer only from a configured peer that
uses Nostr traversal (`via_nostr`, or a `udp` address of `nat`). A
`Node` hands its rendezvous engine that set itself, at start and whenever
its peers change. A `fips::nostr::NostrRendezvous` started on its own,
with `NostrRendezvous::start`, begins with an empty set, so it answers no
offer at all until the embedder calls `set_offer_peers`. Under `open`
every offer is answered, as before.

**What to do.** After starting the engine, give it the npubs whose
offers it should answer, and call it again when that set changes:

```rust
let engine = NostrRendezvous::start(&identity, config).await?;
let peers: HashSet<String> = [peer.npub()].into_iter().collect();
engine.set_offer_peers(peers);
```

Or set `policy: NostrRendezvousPolicy::Open` if the engine is meant to
answer anyone. An embedder that runs a `Node` needs no change for this,
but both ends of a traversal must now configure each other, or the
answering end must run `open`.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entry on
the offer gate.

## `ActivePeer` no longer stores a connectivity state

**What changed.** `ActivePeer::connectivity`, `can_send`, `is_healthy`,
`mark_stale`, `mark_reconnecting`, `mark_disconnected` and
`mark_connected` are gone, and `ConnectivityState` has only `Connected`
and `Stale`, without `can_send` and `is_healthy`.

**What to do.** Nothing in the node changed the stored state after a
peer was promoted, so every removed check was true: delete it, keeping
the branch it took. For a peer's freshness as `show_peers` reports it,
read that control query.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on
`ActivePeer` no longer storing a connectivity state.

## `ActivePeer` no longer exposes its session slots or its rekey state

**What changed.** The methods of `fips::peer::ActivePeer` that read or
change its Noise sessions, their indices, the K-bit epoch, the session
time base, the stored link-setup msg2, the peer's startup epoch and the
rekey cycle are no longer public. These are now private to the crate:
`with_session`, `has_session`, `noise_session`, `our_index`,
`their_index`, `session_elapsed_ms`, `set_handshake_msg2`,
`handshake_msg2`, `remote_epoch`, `session_established_at`,
`link_established_at`, `rekey_jitter_secs`, `current_k_bit`,
`rekey_in_progress`, `pending_our_index`, `pending_their_index`,
`previous_our_index`, `previous_session`, `pending_new_session`,
`is_draining` and `rekey_our_index`. These are gone, because the rekey
state machine now holds the state they reached: `noise_session_mut`,
`replace_session`, `session_start`, `is_rekey_dampened`,
`record_peer_rekey`, `previous_session_mut`, `pending_new_session_mut`,
`set_pending_session`, `cutover_to_new_session`, `handle_peer_kbit_flip`,
`drain_expired`, `complete_drain`, `abandon_rekey`, `set_rekey_state`,
`awaits_msg2`, `complete_rekey_msg2`, `needs_msg1_resend`, `rekey_msg1`
and `rekey_msg1_resend_count`. Four methods nothing called are also
gone: `set_their_index`, `clear_handshake_msg2`,
`set_rekey_in_progress` and `set_msg1_next_resend`.

**Why.** The node drives these through its own handshake and rekey
handlers, and calling them from outside could leave a peer's sessions
out of step with the node's index tables. Keeping them private lets the
rekey code change in later releases without breaking the library's
interface again.

**What to do.** Code that calls none of the methods above needs no
change: the identity, addressing, tree position, filter, link statistics,
MMP and heartbeat accessors are unchanged. For the session and
rekey figures a monitoring tool shows, read the node's `show_peers`
control query, which reports for each peer its session index, its
session's send and receive counters, the K-bit, and whether a rekey or a
drain is in progress. No replacement is offered for driving a rekey from
outside the node.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on
`ActivePeer`'s session-slot and rekey methods.

## `fips::upper` is now `fips::ipv6tun` and `fips::hosts`

**What changed.** The `fips::upper` module path is gone. Its TUN, DNS and
ICMPv6 items are under `fips::ipv6tun` (for example
`fips::ipv6tun::tun::TunState`), and the hosts file is `fips::hosts`.
`FIPS_OVERHEAD`, `MIN_ACTIONABLE_PATH_MTU` and `MIN_REACTIVE_PATH_MTU`
are in the path table above. `PathMtuEntry` and `PathMtuLookup` are no
longer public.

**What to do.** Change `fips::upper::` to `fips::ipv6tun::`, or to
`fips::hosts` for the hosts file.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on the
`fips::upper` module path.

## Removed config fields: `RekeyConfig::enabled` and `NodeConfig::tick_interval_secs`

**What changed.** `node.rekey.enabled` and `node.tick_interval_secs` are
gone, with their struct fields. Rekeys always run, and the maintenance
tick runs once a second. A config file that still sets either key loads,
with a warning.

**What to do.** Delete assignments to the two fields.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entries on
`node.rekey.enabled` and `node.tick_interval_secs`.

## IPv6 adapter types: `TunTx` and `TunError::Ipv6Disabled`

**What changed.** `fips::ipv6tun::tun::TunTx`, which `Node::tun_tx()`
returns, is a struct rather than an alias of
`std::sync::mpsc::Sender<Vec<u8>>`; `send` and `clone` keep their
signatures, and `dropped()` counts packets dropped on a full queue.
`TunDevice::create_writer` takes the queue's capacity as a third
argument. `TunError::Ipv6Disabled` carries its reason as a `String`.

**What to do.** Name `TunTx` where code named an `mpsc::Sender`, pass a
capacity to `create_writer`, and match `Ipv6Disabled(_)`.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entries on
`TunTx` and `TunError::Ipv6Disabled`.

## `SessionFlags` carries the flags byte as it arrived

**What changed.** `SessionFlags` (now
`fips_core::proto::fsp::SessionFlags`) no longer has the `request_ack`
and `bidirectional` fields, or `with_ack()` and `bidirectional()`.

**What to do.** Delete uses of them; nothing in the protocol reads those
bits.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entry on
`SessionFlags`.

## `OnLinkPrefixes::read_system` is the free function `read_system`

**What changed.** `OnLinkPrefixes::read_system()` is now
`fips::utils::onlink::read_system()`, and `OnLinkPrefixes` itself is
`fips_core::utils::onlink::OnLinkPrefixes`.

**What to do.** Call `fips::utils::onlink::read_system()`.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entry on
`OnLinkPrefixes::read_system`.

## `NostrRendezvous` advert and traversal methods

**What changed.** `NostrRendezvous` loses `update_local_advert`,
`learn_public_udp_addr` and `maintain_advert_cache`, since the engine
keeps its advert cache and public address itself, and gains
`set_transports` and `assemble_advert`. `cached_endpoints` and
`RendezvousDriver::cached_addresses` are `async`. `record_traversal_failure`
is `async`, takes no time and returns a `FailureReply`;
`note_version_mismatch` replaces `record_protocol_mismatch`;
`set_capacity` replaces `set_outbound_admission`; and
`record_traversal_success` is removed.

**What to do.** Follow the CHANGELOG entries for each method's new
signature; an embedder that only starts the engine and drains its events
needs no change for these.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the two entries
on the Nostr rendezvous handle's advert and traversal methods.

## `show_status` returns the node's keys only

**What changed.** `fips::control::queries::show_status` no longer
includes `tun_state`, `tun_name` and `effective_ipv6_mtu`; the IPv6
adapter's status socket reports them.

**What to do.** Read those fields from the adapter's status socket, as
`fipsctl` does.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entry on the
control socket no longer answering the TUN fields.

## `fips::HostClock` and `fips::HostInstant` are new

**What changed.** The crate root exports two new types. `fips::HostClock`
is the host's monotonic clock: a step of the system clock, from an NTP
correction or a manual change, does not move it. `fips::HostInstant` is
an instant of that clock. The library's routing state is measured on it.

**What to do.** Nothing, unless the code names a type or calls a method
that takes or returns a `HostInstant`. To get the current instant, read
the clock through the core's `Clock` trait:

```rust
use fips::fips_core::time::Clock as _;

let now: fips::HostInstant = fips::HostClock.now();
```

or convert a `std::time::Instant`, which gives the same value:

```rust
let now = fips::HostInstant::from(std::time::Instant::now());
```

`HostClock` has no `now` method of its own, so the first form needs the
trait in scope. A `HostInstant` converts back with
`std::time::Instant::from(instant)`, and the core's
`fips::fips_core::time::Instant` trait gives it
`saturating_duration_since`, `checked_add` and `checked_sub`. It is not a
time of day: to show one as a date, subtract its age from
`std::time::SystemTime::now()`.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the Library
surface entry on the host clock and the instants the library takes.

## Library times are `HostInstant` where they were Unix milliseconds

**What changed.** The coordinate cache, pending lookups and the native
API's pending flows now measure their intervals on `fips::HostClock`
instead of the wall clock. The items below take or return a
`fips::HostInstant` where they took or returned Unix milliseconds as a
`u64`. Durations stay `u64` milliseconds: the cache's TTLs
(`CoordCache::new`, `set_default_ttl_ms`, `insert_with_ttl`), and an
entry's `age`, `idle_time` and `time_to_expiry`.

| Item | v0.5 | v0.6 |
| ---- | ---- | ---- |
| `fips::CoordCache`, also `fips::cache::CoordCache`, which `Node::coord_cache` and `Node::coord_cache_mut` return | `fips_core::cache::CoordCache<OsEntropy>` | `fips_core::cache::CoordCache<OsEntropy, HostInstant>` |
| `CoordCache::insert`, `insert_funded`, `insert_stated`, `insert_verified`, `insert_verified_with_path_mtu`, `insert_with_ttl`, `get`, `get_and_touch`, `contains`, `iter`, `purge_expired`, `stats` | `now: u64` | `now: HostInstant` |
| `fips_core::cache::CacheEntry` | `CacheEntry` | `CacheEntry<I>`; the cache holds `CacheEntry<HostInstant>` |
| `CacheEntry::created_at`, `last_used`, `expires_at` | `u64` | the instant |
| `CacheEntry::verified_until` | `u64`, zero for a hint | `Option` of the instant, `None` for a hint |
| `CacheEntry::new`, `new_verified`, `is_verified`, `mark_verified`, `is_expired`, `touch`, `refresh`, `update`, `update_verified`, `age`, `idle_time`, `time_to_expiry` | `current_time_ms: u64` | `now`, the instant |
| `Node::pending_lookups_iter` | yields `PendingLookup` with `initiated_ms` and `last_sent_ms`, `u64` | yields `fips_core::proto::lookup::PendingLookup<HostInstant>` with `initiated` and `last_sent`, `HostInstant` |
| `fips::native::registry::Registry::connect`, `deliver`, `accept`, `expire` | `now: u64` | `now: HostInstant` |
| `fips::native::registry::FlowView::at` | `u64` | `HostInstant` |
| `fips::native::link::serve`, `deliver` | `now: u64` | `now: HostInstant` |
| The core crate's lookup, routing-limit and quorum state, reached through `fips::fips_core::proto`: `Lookup`, `RecentRequest`, `PendingLookup`, `LookupBackoff` and its `BackoffEntry`, `LookupForwardRateLimiter`, `Router`, `RoutingErrorRateLimiter`, `PerAddrRateLimiter`, `LinkQuorum` and the lookup free functions | private to the crate; `PendingLookup` reached only through `Node::pending_lookups_iter`, above | generic over the instant `I`, any `fips::fips_core::time::Instant` (the node uses `HostInstant`); `now: I` where they took `now_ms: u64`, and `on_response_accepted` takes no time; `RecentRequest::timestamp` and `BackoffEntry::suppress_until` hold the instant and were `timestamp_ms` and `suppress_until_ms` |

**Why.** A step of the system clock expired every cached route at once,
retried and timed out lookups early, and discarded every pending native
flow, or kept stale routes, stalled lookups and held stuck flows for as
long as the step. The monotonic clock does not step.

**What to do.** Pass a `HostInstant`, read as the previous section shows,
where the code passed a `u64` time, and compute ages as durations rather
than by subtracting stamps:

```rust
use fips::fips_core::time::{Clock as _, Instant as _};

let now = fips::HostClock.now();
let coords = node.coord_cache().get(&addr, now);
if let Some(entry) = node.coord_cache().get_entry(&addr) {
    let age = now.saturating_duration_since(entry.created_at());
    let age_ms = entry.age(now); // the same age, in milliseconds
}
```

A pending lookup's `initiated_ms` and `last_sent_ms` fields are renamed
`initiated` and `last_sent`. The control socket and `fipsctl` still
report these times as Unix milliseconds.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the Library
surface entry on the host clock and the instants the library takes. The
behaviour is in the Fixed section's Routing and discovery entry on clock
steps no longer expiring, retrying or holding routing state.

## Public enums gained variants

**What changed.** These public enums have variants they did not have in
v0.5.3. None is marked `#[non_exhaustive]`, so a `match` on one without
a wildcard arm no longer builds until it covers them.

| Enum | New variants | Meaning |
| ---- | ------------ | ------- |
| `fips::ConfigError` | `RemovedNsec`, `EphemeralKeyPresent`, `NotRootOwned`, `Writable` | The refusals described in the sections above |
| `fips::NodeError` | `IdentityHeld` | A promotion refused because the link's identity is already held as a peer |
| `fips::NodeError` | `SendUnavailable` | A send refused by a condition expected to clear on its own, kept apart from `SendFailed` |
| `fips::TransportError` | `InterfaceUnavailable` | The configured interface is missing or down |
| `fips::TransportError` | `Unreachable` | The destination network or host cannot be reached from here |
| `fips::nostr::OverlayTransportKind` | `Unknown` | A transport kind in another node's advert that this node does not know |
| `fips::native::link::DropReason` | `PeerShare` | The peer already holds its share of the node's inbound flows |
| `fips::native::registry::DropCause` | `PeerShare` | As for `DropReason` |
| `fips::ipv6tun::tun::TunError` | `ShutDown` (Windows only) | A read from a TUN session a stop has shut down |
| `fips_core::identity::IdentityError` | `NonCanonicalNpub` | An npub that is not in the NIP-19 form |
| `fips_core::proto::link::LinkMessageType` | `PathProbe`, `PathAck`, `PathClose` | The link messages that probe, answer and close one of a link's paths |

`ConnectivityState` and `IdentitySource` lost variants instead; their
sections above say what to do.

**What to do.** Add an arm for each new variant, or a wildcard arm.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entry on
public enums that gained variants.
