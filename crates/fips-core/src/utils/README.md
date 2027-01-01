# crates/fips-core/src/utils

Small shared value types that the protocol cores name and that belong to
no one protocol. It mirrors fips-mesh's `utils` module: an item
moved here keeps its path under this crate, and fips-mesh names it
as `fips_core::utils::...`.

## Files

- `mod.rs`: declares the submodules. `bound_log`, `counts`, `hash`,
  `onlink`, `punch`, `routable` and `verdict` are `#[doc(hidden)]`: public because
  fips-mesh uses them, and outside the crate's semver promise. `index` is
  documented.
- `bound_log.rs`: `BoundLog`, the latch that holds the log of a table at its
  bound to two lines, one as it fills and one once it has had room for a
  minute, with how often it was full. It decides and never logs.
- `counts.rs`: `Counts`, the trait by which an owner, a part that only
  decides, adds to a family of counters that the host keeps. An owner that
  keeps its own plain integers does not need it.
- `hash.rs`: `HashMap`, `hashbrown`'s map with `KeyedHasher`, which
  builds SipHash-1-3 hashers under a 128-bit key drawn from the host's
  `EntropySource`. That is how `std` builds its own `HashMap`, which
  `alloc` lacks: the same table and the same keyed hash, so lookups cost
  the same, a peer that chooses the keys cannot predict the table's
  layout, and iteration order differs from process to process.
  `hashbrown`'s default hasher, `foldhash`, is not used because it is
  not keyed on targets without address-space randomization. `BTreeMap`
  needs no key, but it is several times slower per lookup and its order
  is the key order, which a peer choosing keys can steer; use it unless
  a peer chooses the keys and the map is looked up on a hot path.
- `index.rs`: `SessionIndex`, the 32-bit number a receiver chooses for a
  Noise session and its peer puts in every encrypted frame, so the
  receiver finds the session without a search. It converts to and from
  little-endian bytes and displays as eight hex digits. Beside it are
  `IndexAllocator<E>`, which draws random indices from the host's
  `EntropySource` and tracks which are in use in a `BTreeSet` (the node
  draws the values itself, and the set is touched per handshake and
  teardown, not per packet), and `IndexError`. There is one allocator
  per node, so an index is unique across the node, not per transport.
  The fips-mesh crate's `utils::index::IndexAllocator` is an alias over its
  `OsEntropy`; it names the other two by their paths here.
- `onlink.rs`: `OnLinkPrefixes`, the address prefixes of this node's
  own interfaces (address, prefix length and, when known, interface
  index), and the questions asked of them: whether an address is on one
  of this node's links, whether it is on a given interface, and whether
  two addresses share a link. IPv4-mapped IPv6 addresses are judged as
  IPv4, and a zero prefix length is discarded and counted. Beside it,
  `read_suspect`, which says whether a read produced a set that cannot
  be trusted. Reading the set from the system needs `getifaddrs`, so
  that stays in fips-mesh as `utils::onlink::read_system`.
- `punch.rs`: the two four-byte prefixes FRC-1301 reserves for punch
  packets (`PUNCH_MAGIC`, `PUNCH_ACK_MAGIC`) and `is_punch_packet`, the
  test for either. In fips-mesh the UDP transport's default filter
  discards what it matches, and the Nostr rendezvous's punch codec writes
  and reads the prefixes; both take them from here, so each value is
  written once. fips-mesh re-exports all three from `fips::nostr`, and
  the test from its crate root too.
- `routable.rs`: which addresses a direct dial or a punch packet may be
  sent to. `is_never_punchable_ip` (loopback, link-local, unspecified,
  multicast, broadcast and carrier-grade NAT), `is_private_ip`,
  `is_doc_ip` (the IPv4 documentation ranges) and `is_reserved_ip`
  (`0.0.0.0/8`, `240.0.0.0/4` and `2001:db8::/32`) each hold one set of
  ranges, and `is_unroutable_direct_advert_ip` is all four, for an address
  an overlay advert names, judging an IPv6 address that carries an IPv4
  one by where a dial to it lands. In fips-mesh the Nostr rendezvous's
  advert rule and punch planner use them, and so does the node's check of
  the address an advert's host name resolves to.
- `verdict.rs`: `Verdict`, whether a send that an owner asked for was taken or
  refused, as the code that made it says before anything else happens. A refusal
  has its `Cause`, the reason in that code's words, for a line or for whoever
  asked. Nothing is decided by it: words are added when an owner decides by
  them.
- `tests/`: the unit tests for the files here; its README describes it.

## Invariants

- **A `KeyedHasher` is keyed from its entropy source.** `new::<E>()`
  draws all 16 key bytes from `E`; a fixed or zero key would give a peer
  a table layout it can predict and grind. Its `Debug` prints no key.
- **The allocator draws from its entropy source.** Every candidate
  index `IndexAllocator<E>::allocate` tries is four bytes from `E`, read
  little-endian; it never reads a random source of its own.
- **The byte order is wire format.** `to_le_bytes` and `from_le_bytes`
  are how the index appears in every encrypted frame header; they do not
  change on the deployed lines.
- **Two tiers.** `IndexAllocator`'s `allocate`, `free`, `is_allocated`
  and `is_empty` are public and documented. `with_max_attempts`,
  `reserve` and `clear` are `pub` and `#[doc(hidden)]`, outside the
  semver promise: tuning and lifecycle calls a driver may need, whose
  shape may change.
- **The field is private.** Code builds and reads an index through `new`
  and `as_u32`.
- **An empty prefix set holds nothing.** A caller that gates candidate
  addresses with an `OnLinkPrefixes` refuses every one when the set is
  empty, including the set a failed read yields (`failed()`, told apart
  from a read that found nothing by `read_failed()`).
- **The punch prefixes are reserved on every UDP instance**, with or
  without a Nostr rendezvous. They are wire format, and changing either
  also changes what the UDP transport keeps from FMP.
- **The advert rule and the punch planner differ on purpose.** The planner
  uses `is_never_punchable_ip` and `is_private_ip` alone, and still
  punches a private IPv4 address that shares a link with one of ours; the
  documentation and reserved terms are the advert's. A range added to
  `is_never_punchable_ip` changes both.
