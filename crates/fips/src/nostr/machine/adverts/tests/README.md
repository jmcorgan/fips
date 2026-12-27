# crates/fips/src/nostr/machine/adverts/tests

Unit tests of `crates/fips/src/nostr/machine/adverts/`.

- `mod.rs` is `adverts::tests`, declared from `adverts/mod.rs` as
  `#[cfg(test)] mod tests;`. It holds the helpers the files below share:
  `ep`, a UDP endpoint, and `advert`, an advert body with our identifier and
  version.
- The tests of one file, declared from that file as
  `#[cfg(test)] #[path = "tests/<file>.rs"] mod tests;`, so each is its
  file's child module and reaches its private items:
  - `assemble.rs`, of `assemble.rs`: each transport's precedence (external
    address, specific bind, learned address), the notes for a wildcard
    transport that cannot be advertised, the `udp:nat` relays and STUN
    servers, Tor, the `advertise` gate, and which transports need a learned
    address, in snapshot order.
  - `ingest.rs`, of `ingest.rs`: an expired advert is refused before it is
    parsed (seen through a counting decode), a forged advert (its content
    changed after signing, or a signature by another key than its
    `pubkey`) is refused as `Forged` before it is decoded, the FRC-1601
    advert and the nostr 0.44 fixture advert pass the signature check
    (on `next` the adverts built here carry `next`'s identifier, and the
    published one, which carries FRC-1601's, is refused as another app's),
    an event without our `protocol` tag or over the content bound is refused before
    its signature is checked, an advert for another app and
    an oversized one are refused (the latter before decoding), a future
    `created_at` is clamped, the newest event is chosen only among the
    author's, our own advert's long lists are cut and named, and the
    validity horizon holds the rows of FRC-1601's table. The endpoint
    rule holds rows of addresses that pass and that do not, and a second test
    holds the forms an earlier draft of FRC-1601 admitted, with that draft's
    verdict and the node's; then the forms each tightening refuses, with the deployed forms
    beside them still accepted: an excluded address in IPv4-mapped form,
    and a zoned IPv6 address; IPv4-compatible and IPv4-translated
    addresses, and NAT64 addresses judged by the IPv4 address they carry;
    numeric and malformed host spellings, with
    the host names the tree dials still accepted; the reserved ranges,
    with `198.18.0.0/15` kept; and Tor endpoints other than a version 3
    onion with a port, with the public test node's onion and the
    open-discovery seed name kept.
  - `cache.rs`, of `cache.rs`: admission and replacement, pruning, the size
    cap and the protection of configured and linked authors against a flood
    of new keys, the open-discovery candidates (drawn from a seeded entropy
    source) and the cache-full warning's latch (on a test instant).
  - `publisher.rs`, of `publisher.rs`: a change of local advert is reported,
    and the publish decision strips or keeps the relay and STUN lists, refuses
    a `udp:nat` advert without relays, and publishes nothing when there is no
    local advert or advertising is off; and an advert is dated after the last
    one, within five seconds of the clock, through a burst of adverts and a
    clock set back by less or more than that.

Besides the endpoint rule and the validity horizon tested in `ingest.rs`
here, the rules in `adverts/mod.rs` are tested in `crates/fips/src/nostr/tests/mod.rs`,
with the cache's lapse grace.
