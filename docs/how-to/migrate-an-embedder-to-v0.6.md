# Migrate an Embedder to v0.6

For code that uses the `fips` library crate (published as `fips-mesh`)
rather than running the `fips` daemon. Each section names one change in
v0.6.0 that can stop such code from building, or change what it does,
what to do about it, and the CHANGELOG entry that records it. A node an
embedder builds runs the same code as the daemon, so the configuration
and behaviour changes in
[upgrade-a-node-to-v0.6.md](upgrade-a-node-to-v0.6.md) apply to it as
well; the section on them below says which. Changes that touch only the
wire are in the CHANGELOG and the release notes, not here. The last
section lists what is new for embedders.

Work through the sections in order: the first points the dependency at
the package's new place, the second moves imports, which is usually
most of the work, and the compiler's errors after them point at the
sections that follow.

## The `fips-mesh` package is in `crates/fips`

**What changed.** The repository is now a Cargo workspace. The
`fips-mesh` package, which holds the `fips` library and the binaries,
moved from the top of the checkout to `crates/fips/`, and the protocol
core is a second package beside it in `crates/fips-core/`. A top-level
`Cargo.toml` remains, but it names the workspace, not a package.

**What to do.** A path dependency on a local checkout names the
checkout's `crates/fips` directory:

```toml
# v0.5
fips = { package = "fips-mesh", path = "../fips" }

# v0.6
fips = { package = "fips-mesh", path = "../fips/crates/fips" }
```

A git dependency needs no change: cargo finds the `fips-mesh` package
inside the repository's workspace. Code moving from v0.5.2 or earlier
also adds `package = "fips-mesh"`, since the package was named `fips`
until v0.5.3; the key stays `fips`, so `use fips::...` is unchanged.
`cargo install --path` takes `crates/fips` too, and `cargo` commands
that select the package keep `-p fips-mesh`.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entry on
the source tree becoming a Cargo workspace.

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
then write `use fips_core::identity::NodeAddr;`.

An embedder that wants the core as a dependency of its own, to name it
in its manifest or to use it without `fips`, can add it: `fips-core` is
published on crates.io beside `fips-mesh`, at the same version, and
`fips-mesh` requires exactly that version of it. Add it at the version
of `fips-mesh` in use, such as `fips-core = "0.6"`, so that cargo
resolves both to the one copy `fips-mesh` requires. When `fips` itself
comes from git or from a local checkout, take `fips-core` from the same
place: the same `git` URL and revision, or the same checkout's
`crates/fips-core/` path. Taken from anywhere else it is a second crate
whose types are not the ones `fips` uses, so code that passes one of
them to `fips` does not build. Add it with no features: `fips` turns on
the `ring` feature it needs, and `test-hooks` and `slow-tests` are for
the project's own tests and carry no stability promise. Versions of
`fips-core` below 0.6.0 on crates.io were published from a separate code
base and are not compatible with this crate, and a `fips-core = "0.4"`
requirement never selects this one.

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
arm needs arms for them; the section on public enums below lists the
other enums that gained variants.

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

## A later config file can turn the TUN, DNS or a persistent identity off

**What changed.** `Config::load` and `Config::load_from_paths`, reading
several files in order, now layer `tun.enabled`, `dns.enabled` and
`node.identity.persistent` as they layer every `node` key: the last
file that sets one, to a value other than null, decides it, and a file
that leaves it out keeps what an earlier file set. Before, the three
were judged by value. A later file could turn `tun.enabled` and
`persistent` on but never off, and every file decided `dns.enabled`, so
a later file that did not mention it turned the DNS responder back on.
Now a later `tun.enabled: false` leaves the TUN off, an earlier
`dns.enabled: false` holds unless a later file sets it true, and a
later `node.identity.persistent: false` leaves the identity ephemeral,
so `resolve_identity` then refuses a key file beside the config, as the
previous section describes. When that `false` leaves the files
configuring nothing else (no transports, no peers and, on Linux, no
`gateway`), the load fails with `ConfigError::EmptyConfig`.
`Config::load_file` reads one file and is not affected.
`Config::merge`, called directly, cannot tell which keys a file set,
so it still judges the three by value, as before.

**What to do.** An embedder that loads more than one file checks what
each sets for these three keys. Where a later file should not change
one of them, delete the key from that file.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entry on
configurations layered across several search-path files.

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
change for this one. The next section lists the other `ActivePeer`
methods that are gone or changed. For the session and
rekey figures a monitoring tool shows, read the node's `show_peers`
control query, which reports for each peer its session index, its
session's send and receive counters, the K-bit, and whether a rekey or a
drain is in progress. No replacement is offered for driving a rekey from
outside the node.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on
`ActivePeer`'s session-slot and rekey methods.

## Other `ActivePeer` methods are gone or changed

**What changed.** These methods of `fips::peer::ActivePeer`, which code
outside the crate could reach through `Node::peers()`,
`Node::get_peer()` and `Node::get_peer_mut()`, are gone from the
library:

| Method | v0.6 |
| ------ | ---- |
| `filter_is_stale`, `needs_filter_update`, `mark_filter_update_needed`, `clear_filter_update_needed` | Removed |
| `clear_filter` | Private to the crate's own test builds |
| `increment_decrypt_failures`, `reset_decrypt_failures` | Removed; the node counts decryption failures for each path |
| `record_rekey_msg1_resend` | Removed, with the other rekey methods in the section above |
| `touch`, `set_current_addr` | Built only in the crate's own test builds |

Two more keep their names but change type:
`last_tree_announce_sent_ms()` returns `Option<u64>`, `None` for a peer
never sent a TreeAnnounce, where it returned `u64` with zero for never,
and `set_last_tree_announce_sent_ms` takes an `Option<u64>`. That time,
and the `now_ms` that `can_send_tree_announce` and
`record_tree_announce_sent` take, are milliseconds on the node's
monotonic clock where they were Unix milliseconds. No public function
reads that clock.

**What to do.** For the read side, use what remains:

- `consecutive_decrypt_failures()` still gives the failure count, now
  for the path the node sends on, and 0 for a peer that holds no path.
- `inbound_filter()`, `filter_sequence()` and `may_reach()` still read
  the peer's filter. Nothing replaces `filter_is_stale` or
  `needs_filter_update`.
- `current_addr()` and `transport_id()` still read the address and
  transport the node sends to the peer on, now its active path's, and
  `last_seen()` when an authenticated frame from it last arrived.

Delete calls to the removed setters; the node keeps that state itself,
and no replacement is offered for changing it from outside. Code that
reads `last_tree_announce_sent_ms()` handles `None` and does not
compare the value with a time of day. Leave the TreeAnnounce rate limit
to the node: with no public reader of its clock, code outside the crate
cannot give `can_send_tree_announce` or `record_tree_announce_sent` a
time that compares correctly.

**Recorded in** no CHANGELOG entry for the methods. The clock change is
in the Fixed section's Node lifecycle entry on a backward step of the
system clock no longer holding a peer's spanning-tree announces.

## `fips::upper` is now `fips::ipv6tun` and `fips::hosts`

**What changed.** The `fips::upper` module path is gone. Its TUN, DNS and
ICMPv6 items are under `fips::ipv6tun` (for example
`fips::ipv6tun::tun::TunState`), and the hosts file is `fips::hosts`.
`FIPS_OVERHEAD`, `MIN_ACTIONABLE_PATH_MTU` and `MIN_REACTIVE_PATH_MTU`
are in the path table above. `PathMtuEntry`, `PathMtuLookup` and
`run_tun_reader` are no longer public; the node starts the TUN reader
itself.

**What to do.** Change `fips::upper::` to `fips::ipv6tun::`, or to
`fips::hosts` for the hosts file.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on the
`fips::upper` module path.

## Removed config fields: `RekeyConfig::enabled` and `NodeConfig::tick_interval_secs`

**What changed.** `node.rekey.enabled` and `node.tick_interval_secs` are
gone, with their struct fields. Rekeys always run, and the maintenance
tick runs once a second. A config file that still sets either key loads,
with a warning. `RekeyConfig` now holds a private field for that
warning, so code outside the crate can no longer build one with a
struct literal, even one that ends with `..Default::default()`.

**What to do.** Delete assignments to the two fields. Where code built a
`RekeyConfig` with a struct literal, start from its default and assign
the public fields, or assign them in place on the node's config:

```rust
let mut rekey = fips::config::RekeyConfig::default();
rekey.after_secs = 60;
config.node.rekey = rekey;
// or, in place:
config.node.rekey.after_messages = 1 << 15;
```

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entries on
`node.rekey.enabled` and `node.tick_interval_secs`. That `RekeyConfig`
can no longer be built with a struct literal has no entry.

## `ConntrackConfig` is gone, and `GatewayConfig` is built by deserializing

**What changed.** `fips::config::ConntrackConfig` and `GatewayConfig`'s
`conntrack` field are removed. The `gateway.conntrack` settings never had
an effect: the gateway does not change the host's conntrack timeouts. A
config file that still has the section loads, the section is ignored and
`Config::to_yaml` does not write it back, and `GatewayConfig::warn_conntrack`,
which `fips-gateway` calls at start, logs a warning naming each key set
and returns those keys. `GatewayConfig` now holds a private field for
that warning, so code outside the crate can no longer build one with a
struct literal. It also gained the `global_prefix` field.

**What to do.** Delete uses of `ConntrackConfig` and of the `conntrack`
field. Build a `GatewayConfig` by deserializing it, as the `gateway`
section of a config file or on its own, and change its public fields
afterwards if need be. `fips` does not re-export `serde_yaml`, so this
needs `serde_yaml = "0.9"` among the embedder's own dependencies:

```rust
let mut gateway: fips::config::GatewayConfig =
    serde_yaml::from_str("pool: fd01::/112\nlan_interface: br-lan\n")?;
gateway.enabled = true;
```

To change a conntrack timeout, set the host's
`net.netfilter.nf_conntrack_*` sysctls.

**Recorded in** the CHANGELOG's v0.6.0 Removed section: the entry on the
`gateway.conntrack` settings.

## IPv6 adapter types: `TunTx` and `TunError::Ipv6Disabled`

**What changed.** `fips::ipv6tun::tun::TunTx`, which `Node::tun_tx()`
returns, is a struct rather than an alias of
`std::sync::mpsc::Sender<Vec<u8>>`; `send` and `clone` keep their
signatures, and `dropped()` counts packets dropped on a full queue.
`TunDevice::create_writer` takes the TCP MSS ceiling as a shared
`fips::ipv6tun::tun::MssCeiling` (an `Arc<AtomicU16>`) where it took a
`u16`, the path MTU map as an
`Arc<std::sync::RwLock<HashMap<Ipv6Address, u16>>>` keyed by
`fips_core::identity::Ipv6Address` where it took a `PathMtuLookup`, and
the queue's capacity as a third argument. `TunError::Ipv6Disabled`
carries its reason as a `String`.

**What to do.** Name `TunTx` where code named an `mpsc::Sender`, pass
`create_writer` the ceiling, the map and a capacity, and match
`Ipv6Disabled(_)`.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entries on
`TunTx` and `TunError::Ipv6Disabled`.

## The queue toward an app-owned TUN is bounded

**What changed.** The receiver `Node::enable_app_owned_tun` returns, which
carries packets from the mesh to the embedder's TUN, holds at most
`node.buffers.host_channel` packets: 4096 by default, and at least 1, so
a config that sets 0 is refused when the node is built. The node never
waits for the embedder. A packet that finds the queue full is dropped,
counted in `node.tun_tx()`'s `dropped()`, and the node logs
`Host not reading; dropping packets toward it` at warn, on the
`fips::ipv6tun::queue` target, at the first drop and each time the count
doubles. Before, an embedder that stopped reading let the packets pile
up in the node's memory without limit. The same bound applies to the
system TUN's writer.

**What to do.** Read the receiver from a thread that does nothing else,
so a slow write to the TUN descriptor does not fill the queue. An
embedder that expects bursts it cannot drain at once sets
`config.node.buffers.host_channel` higher before building the node. To
watch for drops, read the count:

```rust
let dropped = node.tun_tx().map_or(0, |tx| tx.dropped());
```

With the control socket on, the IPv6 adapter's status socket reports the
same count as `host_drops`.

**Recorded in** the CHANGELOG's v0.6.0 Fixed section: the TUN entry on
the bounded queue toward the host.

## An app-owned TUN forwards only packets from the node's address

**What changed.** A packet the embedder pushes into the sender
`Node::enable_app_owned_tun` returns is no longer forwarded into the mesh
when its IPv6 source is not the node's own mesh address. Such a packet
was lost anyway: the receiving node rebuilds the header with the
sender's address as the source, and the transport checksum then fails.
It is now logged at debug and, whatever its destination, answered on
the TUN's receiver with ICMPv6 Destination Unreachable, code 5 (source
address failed ingress/egress policy). One whose source is unspecified
or multicast, whose destination is multicast, or that is itself an
ICMPv6 error message or Redirect gets no answer. Every Destination
Unreachable the IPv6 adapter sends is rate limited, to a burst of 10
and then 10 a second, so a burst of such packets draws fewer answers
than it has packets.

An oversized packet to a destination outside `fd00::/8`, which only an
app-owned TUN can send, is no longer answered with ICMPv6 Packet Too Big.
It is answered as undeliverable at any size: with Destination
Unreachable for a unicast destination, and with nothing for a multicast
one.

**What to do.** Push only packets sent from the node's mesh address. The
TUN interface the embedder configures carries that address, which the
node gives as:

```rust
let addr: std::net::Ipv6Addr = node.identity().address().to_ipv6();
```

Route only `fd00::/8` into the TUN, and expect ICMPv6 errors on the
receiver.

**Recorded in** the CHANGELOG's v0.6.0 Fixed section: the TUN entries on
packets from another source address and on oversized packets outside
`fd00::/8`.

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
`set_transports`, `assemble_advert` and `cached_endpoints`, an `async`
read of a peer's endpoints from the advert cache alone.
`record_traversal_failure` is `async`, takes no time and returns a
`FailureReply`; `note_version_mismatch` replaces
`record_protocol_mismatch`; `set_capacity` replaces
`set_outbound_admission`; and `record_traversal_success` is removed.

`fips::nostr::RendezvousDriver` gains `publish_initial_advert`, which
waits until the advert is assembled; `cached_addresses`, an `async`
form of `nostr_peer_fallback_addresses` that reads the advert cache
alone; and `send_capacity`, which passes the node's room for another
peer to the engine when it changes. Its `refresh_overlay_advert` takes
`&mut self` and hands the engine the transports to advertise without
waiting for the advert. `set_started_at_ms(now_ms)` is gone:
`mark_started()` records the start and reads the time itself, and
`started_at_ms()` returns milliseconds on the node's monotonic clock
where it returned Unix milliseconds. No public function reads that
clock, so the value compares only with another `started_at_ms()`.

**What to do.** Replace `set_started_at_ms(now_ms)` with
`mark_started()`, and do not compare `started_at_ms()` with a time of
day. For the other methods, follow the CHANGELOG entries for each one's
new signature. An embedder that only starts the engine and drains its
events needs no change for these.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the two entries
on the Nostr rendezvous handle's advert and traversal methods. The
clock change behind `mark_started` is in the Fixed section's Routing and
discovery entry on the startup advert sweep; the method change has no
entry.

## `show_status` returns the node's keys only

**What changed.** `fips::control::queries::show_status` no longer
includes `tun_state`, `tun_name` and `effective_ipv6_mtu`; the IPv6
adapter's status socket reports them.

**What to do.** Read those fields from the adapter's status socket, as
`fipsctl` does.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entry on the
control socket no longer answering the TUN fields.

## Gateway functions take the TUN's name

**What changed.** On Linux, `fips::gateway::nat::NatManager::new` takes
the daemon's TUN interface name as a second argument,
`new(lan_interface, tun_interface, pool)`, where it took
`new(lan_interface, pool)` and assumed `fips0`. Its NAT and firewall
rules match that interface. `fips::gateway::dns::run_dns_resolver` and
`fips::gateway::dns::serve` take the same name as a new last parameter,
`mesh_if: String`, and drop unanswered any query that arrives on that
interface.

**What to do.** Pass the name of the node's TUN, the `tun.name` it was
configured with, to all three.

**Recorded in** the CHANGELOG's 0.5.4 Changed section: the Library
entry, whose changes v0.6.0 shares. The 0.5.4 Fixed section's Gateway
entry on `fips-gateway` using the daemon's `tun.name` records the
behaviour.

## `NatError` no longer converts from `rustables` errors

**What changed.** On Linux, `fips::gateway::nat::NatError` no longer
implements `From<rustables::error::BuilderError>` or
`From<rustables::error::QueryError>`, because the gateway now builds its
own nftables batches and no longer uses `rustables`. Its variants are
unchanged.

**What to do.** Code that turned one of those errors into a `NatError`
with `?` or `.into()` converts it itself, as the removed impls did:
`.map_err(|e| NatError::Nftables(e.to_string()))`.

**Recorded in** the CHANGELOG's 0.5.4 Changed section: the Library
entry, whose changes v0.6.0 shares.

## `BloomState::next_sequence` takes the peer and a floor

**What changed.** `next_sequence` on `BloomState`, now
`fips_core::proto::bloom::BloomState`, takes the peer's `NodeAddr` and a
floor, `next_sequence(&peer, floor)`, where it took no arguments. It
returns a sequence per peer: `floor` for a peer it has no entry for, and
one more than the last value sent to that peer after that.

**What to do.** Pass the peer the announce is for and a floor that grows
faster than any one peer's sequence can, so that a peer removed and
re-established is reseeded above every value it was sent before. The
type is outside fips-core's semver promise, as the section on that
above says.

**Recorded in** the CHANGELOG's 0.5.4 Changed section: the Library
entry, whose changes v0.6.0 shares.

## The BLE tie-breaker counters are gone

**What changed.** In `fips::transport::ble::stats`, `BleStats` loses
`record_tiebreaker_yield`, `record_tiebreaker_drop` and the
`tiebreaker_yields` and `tiebreaker_drops` counters, and
`BleStatsSnapshot` loses the same two fields. Both gain
`duplicate_link_replacements`, and `BleStats` gains
`record_duplicate_link_replacement`. The tie-breaker that stood links
down by node order no longer exists.

**What to do.** Delete reads of the two counters, or read
`duplicate_link_replacements`, which counts a different event: a link
dropped because a second link to the same peer, dialled from the other
end, won the race. Code that builds either struct with a struct literal
adds the new field, or builds `BleStats` with `BleStats::new()`.

**Recorded in** the CHANGELOG's v0.6.0 Fixed section: the Data plane and
transports entry on two BLE nodes that can each reach the other no
longer failing to link.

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

## Configuration structs gained fields

**What changed.** Several public configuration structs have fields they
did not have in v0.5.3, besides the removals described above:
`NodeConfig` (`path`, `netmon`, `log_file`, `log_max_size_mb`,
`log_max_files`), `BuffersConfig` (`host_channel`), `BloomConfig`
(`child_echo_threshold`), `CacheConfig` (`test_ttl`), `NativeApiConfig`
(`grants`), `UdpConfig` (`interface`, `role`, `kind`), `TcpConfig`
(`role`, `kind`, `max_inbound_per_source`), `EthernetConfig`
(`optional`, `role`), and `BleConfig`, `TorConfig` and `NymConfig`
(`role`).

**What to do.** Code that builds one of these other than `NodeConfig`
with a struct literal adds the new fields, or ends the literal with
`..Default::default()`. `NodeConfig` holds private fields, as it did in
v0.5.3, so code outside the crate cannot build it with a struct literal
at all; start from `NodeConfig::default()` or `Config::new()` and assign
its fields. Nor can `RekeyConfig` and `GatewayConfig` be built that way
now, as their sections above say. Code that starts from
`Config::new()` or a loaded file and assigns fields needs no change.

**Recorded in** the CHANGELOG's v0.6.0 entries on each setting, in its
Added, Fixed and Security sections. `CacheConfig::test_ttl`, the
test-only `node.cache.test_coord_ttl_secs`, has no entry.

## Transport statistics and pool types gained fields

**What changed.** These public types have fields they did not have in
v0.5.3:

| Type | New fields |
| ---- | ---------- |
| `fips::transport::ethernet::stats::EthernetStats` and `EthernetStatsSnapshot` | `kernel_drops`, `group_drops` |
| `fips::transport::tcp::stats::TcpStats` and `TcpStatsSnapshot` | `source_rejected` |
| `fips::transport::ble::pool::BleConnection` | `send_tx`, `path_tx`, `send_task`, `outbound`, `id`, `proven`, `held_from` |
| `fips::gateway::pool::PoolEvent::MappingCreated` (Linux) | `ready` |

`ready` is a `watch::Sender<bool>`: the DNS resolver answers with the
mapping's virtual address only once it reads `true`, and dropping it
unset tells the resolver the mapping's rules will not come.

**What to do.** Code that builds one of these with a struct literal adds
the new fields, and code that destructures one without `..` names them
or adds `..`. A consumer of `PoolEvent::MappingCreated` that installs
the mapping's rules sends `true` on `ready` once they are in place.

**Recorded in** the CHANGELOG's 0.5.4 Changed section, the Library
entry, for `group_drops`, `proven`, `held_from` and `ready`; and the
v0.6.0 Fixed section's Transports entry on the Ethernet transport
reporting kernel drops, for `kernel_drops`; and the v0.6.0 Security
section's entry on the TCP transport's per-source inbound limit, for
`source_rejected`. The other `BleConnection` fields have no entry.

## Settings and behaviour from the node upgrade guide

**What changed.** These changes are described for operators in
[upgrade-a-node-to-v0.6.md](upgrade-a-node-to-v0.6.md), and they apply
in the same way to a node built with `Node::new` or `Node::with_identity`:

- Building the node brings a value outside its protocol bound to the
  bound, with a warning, before the config is validated. Among them,
  `node.link_dead_timeout_secs` runs at no less than 30. The
  [configuration reference](../reference/configuration.md#values-outside-a-bound)
  lists the keys. The `Config` the embedder passed is moved into the
  node, so the embedder's own copy is not changed.
- Building the node fails with `NodeError::Config` holding a
  `ConfigError::Validation` unless
  `node.rendezvous.nostr.replay_window_secs` is longer than the signal
  lifetime, `node.rendezvous.nostr.signal_ttl_secs`, plus 120 s of
  clock-skew grace (60 s on each side), whether or not Nostr is
  enabled. The lifetime now runs at no less than 120, so a replay
  window of 240 or less is always refused, and a config that v0.5.x
  accepted only because its `signal_ttl_secs` was below 120 is refused
  now. The default, 300, passes.
- The default lookup ladder, `node.lookup.attempt_timeouts_secs`, is
  now `[3, 3, 3, 6]` in place of `[1, 2, 4, 8]`. A config that sets a
  ladder keeps it, and building the node logs a warning when an entry
  other than the last is not longer than
  `node.lookup.forward_min_interval_secs`, as the old ladder's are.
- Network change detection (`node.netmon.*`) is on by default, and
  with it on, building the node fails with `NodeError::Config` holding
  a `ConfigError::Validation` when eight rounds of
  `node.netmon.debounce_ms` reach the link-dead timeout.
- Multipath (`node.path.*`) is on by default. Set
  `config.node.path.enabled = false` to keep each link on one path. A
  link to a v0.5.x peer stays on one path, and when the node holds a
  second address for that peer it sends small path probes over the
  link, which the older peer discards.
- Under `node.rendezvous.nostr.policy` `configured_only`, the default,
  and `disabled`, a traversal offer over Nostr is answered only from a
  configured peer that uses Nostr traversal, as the `NostrRendezvous`
  section above describes for a standalone engine. Under `open` every
  offer is answered, as before.
- A peer configured with `auto_reconnect: false` is given up after
  `node.retry.max_retries` dial rounds.
- Log lines from the IPv6 adapter and the hosts file moved to new
  targets under `fips::ipv6tun` and `fips::hosts`, so a tracing filter
  that names an old `fips::upper` target, or `fips::node` for those
  lines, stops matching them.

**What to do.** Read the guide's sections on these, and set the config
the embedder builds accordingly.

**Recorded in** the CHANGELOG's v0.6.0 sections that the upgrade guide
cites for each.

## Settings and behaviour the upgrade guide does not cover

**What changed.** These changes apply to a node an embedder builds as
they do to the daemon, but the upgrade guide does not describe them:

- `Node::update_peers` no longer dials a new address for a peer whose
  link is live. The link stays as it is, and the new addresses are kept
  for the reconnect after a link loss. With multipath on, the default,
  every linked peer's configured addresses are also offered to its link
  as path candidates, so a new address of a peer that has shown it
  implements multipath is probed as a path of the link, with no
  handshake. Such a peer's link counts as live until the peer has been
  quiet for `node.link_dead_timeout_secs`; any other peer's, or every
  peer's with multipath off, until it has been quiet for
  `node.heartbeat_interval_secs`. A peer quiet for longer is still
  dialled on its new addresses, in parallel with the link it holds, so
  failover is unchanged. Before, such a dial did not move the link: it
  rekeyed it, or left the peer holding a session this node never
  adopted, which blocked this node's own rekeys until that session was
  retired. `UpdatePeersOutcome` is unchanged.
- The UDP transport's default `mtu` is now 1357, up from 1280: the
  smallest that carries a 1280-byte IPv6 packet. A node on the default
  needs an underlay path that carries 1385-byte IPv4 packets, or
  1405-byte IPv6 packets.
- Building the node fails with `NodeError::Config` holding a
  `ConfigError::Validation` when `node.native_api.max_flows` is 0.
  Before, the node started with a native API that refused every client
  connect and dropped every arrival.
- A handshake to a node this node is not configured to dial, at an
  address an mDNS advert gave, resends its first message at most 5
  times, whatever `node.rate_limit.handshake_max_resends` says. A link
  rekey attempt ends within 30 s, whatever
  `node.rate_limit.handshake_timeout_secs` says. A value above either
  limit logs a warning when the node is built; the
  [configuration reference](../reference/configuration.md#values-outside-a-bound)
  gives each key's bound.

**What to do.** Expect `update_peers` to leave a live link where it is,
and with multipath on to try a multipath peer's new address as a path
of that link. On an underlay narrower than the new UDP default, set
`transports.udp.mtu` to fit. Set `node.native_api.max_flows` to at least
1, or leave it at its default, 256.

**Recorded in** the CHANGELOG's v0.6.0 Changed section: the entries on
runtime peer updates, the UDP transport's default `mtu`,
`node.native_api.max_flows: 0`, and handshakes to a node this node is
not configured to dial.

## New for embedders

These additions need no change to existing code.

- `Node::netmon_trigger()` returns a `fips::NetmonTrigger`, whose
  `poke()` wakes the network change detector at once. Call it from the
  platform's network callback where the node cannot hear the kernel's
  route events itself, as on Android, whose app sandbox refuses the
  netlink subscription and leaves the detector on its poll timer. On
  Android, wire it to the default network's `onAvailable`, `onLost` and
  `onLinkPropertiesChanged` callbacks, not to `onCapabilitiesChanged`,
  which fires every few seconds on cellular. `poke()` is synchronous and
  callable from any thread, before or after `start()`; a poke while the
  detector is busy is held, not lost, and with detection turned off
  (`node.netmon.enabled: false`) it does nothing. A node built anew has
  a new trigger.

  ```rust
  let trigger = node.netmon_trigger(); // Clone + Send; keep it for the callback
  // later, from the platform's network callback:
  trigger.poke();
  ```

  [push-network-changes-from-an-embedder.md](push-network-changes-from-an-embedder.md)
  has the Android and iOS code and a way to check it.

- `TransportHandle::is_bound()` says whether a transport can send now.
  `is_operational()` says only that it was started, which no longer
  implies a socket for an Ethernet transport, or a UDP one bound to an
  interface, whose interface is missing. `Node::transport_mtu()` now
  takes the smallest MTU among the bound transports only, so a
  transport whose interface is missing no longer lowers it.
- `TransportError::InterfaceUnavailable { interface }` reports a
  configured interface that is missing or down, where before that was a
  `StartFailed` string, and `TransportError::is_transient()` is true for
  it, since the transport binds again when the interface returns.
- `NodeError::is_transient()` asks the same question of a `NodeError`:
  it is true for `NodeError::SendUnavailable`, a send refused by a
  condition expected to clear on its own.
- `fips::mdns::LanRendezvous` gained `start_with_families`, which
  advertises only the address families of an `AdvertFamilies` (from
  `AdvertFamilies::of_socket`, given the UDP socket's local address and
  whether it is IPv6-only), `browse_only`, which finds LAN peers without
  advertising, and `advertised_port`, which is `None` for a browse-only
  start. `LanRendezvous::start` is unchanged and advertises both
  families.
- The BLE radio bridge Android embedders drive is now
  `fips::transport::ble::io_radio`, under platform-neutral names
  (`BleRadio`, `BleRadioBridge`, `RadioIo` and the rest), and also backs
  CoreBluetooth on macOS. The `io_android` names remain as aliases, so
  Android code needs no change.
- `Node::stats().handshake` counts more of the refusals and redials:
  `silent_backoff`, `max_peers`, `rekey_pending`, `rekey_tiebreak`,
  `answered_before`, `off_link`, and the `redial_*`, `redials*` and
  `restarts_*` counters, as `fipsctl stats metrics` reports them.
- `fips::HostClock` and `fips::HostInstant`, described in their section
  above.
- `fips-core` is published on crates.io beside `fips-mesh`, at the same
  version, as the section on `fips_core` imports describes. Its
  crates.io page and the Stability section of its documentation say
  which of its items the semver promise covers.
- `fips_core::noise::ReplayWindow::accept` no longer panics on a
  counter `REPLAY_WINDOW_SIZE` or more below the highest it has seen; it
  leaves the window unchanged, as `check` already refused such a
  counter.
