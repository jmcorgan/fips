# crates/fips/src/mdns

LAN peer discovery over mDNS and DNS-SD (RFC 6762, RFC 6763). The node
publishes a `_fips._udp.local.` service advert carrying its npub, an
optional discovery scope and the protocol version, and browses for the
same service type to learn peers on the same broadcast domain without a
relay, STUN or traversal. The module is `crate::mdns`, declared `pub` in
`../lib.rs`.

This level only publishes, browses and filters adverts. The node starts
it (`../node/lifecycle/mod.rs`, from the `node.rendezvous.lan`
configuration, `LanRendezvousConfig`, held in `../config/node.rs`),
drains its events once per tick, and decides what to dial in
`../node/peering/lan.rs`, which also holds `KnownLabels`, the refusal of
an advert whose label belongs to a known peer under another npub.

## Files

- `mod.rs`: the module itself.
  - Constants: `SERVICE_TYPE` and the TXT keys `npub`, `scope` and `v`.
    The `v` value is kept equal to the Nostr rendezvous protocol version.
  - `LanRendezvousConfig`: `enabled` (default `false`; LAN discovery is
    opt-in), `service_type` (overridable so tests run isolated services)
    and `scope`, which is separate from Nostr discovery's public `app`
    tag.
  - `LanRendezvous`: `start` registers the advert on the UDP port the
    node's UDP transport is bound to and spawns a task that pumps
    `mdns-sd` browse events into a channel; `drain_events` empties it,
    `shutdown` unregisters and stops the daemon, `is_finished` reports
    whether the pump task has exited. `start` refuses when disabled or
    when the advertised port is 0. `start` advertises addresses of both
    families; `start_with_families`, which the node calls, advertises only
    the families it is given and disables `mdns-sd`'s interfaces of the
    other.
  - `AdvertFamilies`: the address families the advertised UDP socket
    receives. `of_socket` derives them from the bound address and the
    socket's `IPV6_V6ONLY`: IPv4 alone for an IPv4 or IPv4-mapped bind,
    both for a wildcard `[::]` bind without the option, IPv6 alone
    otherwise.
  - `LanDiscoveredPeer` and `LanEvent`: one candidate address per
    resolved address record, with the interface indexes it arrived on.
  - `LanChange`, which the node reads through `drain_changes`:
    `Discovered`, as in `LanEvent`, or `Gone`, an address no longer
    advertised (`LanGoneAddr`). An address still advertised is not
    reported again until some record of its advert changes, so the node
    learns only from `Gone` that a later `Discovered` is a return and not
    a repeat. It is private to the crate, because a new variant of the
    public `LanEvent` would stop programs that match it from compiling;
    `drain_events` leaves `Gone` out.
  - `Browser` and `pump`: `Browser::take` maps one `mdns-sd` event to its
    `LanChange`s, and `pump` passes the daemon's events through it.
  - The advert checks (`check_advert`): an advert is skipped when it has
    no npub, has a `v` other than `1` (one without `v` is taken), carries
    this node's own npub in any letter case, has a scope other than ours
    when we set one, names a service host other than the one a FIPS
    responder for that npub registers (`host_is_advertisers`), or gives
    port 0. TXT key names match in any letter case. A scope-less IPv6
    link-local address is skipped because it cannot be dialed.
  - `advert_label_of`: the instance and host label, `fips-` followed by
    the npub's first 16 characters, shared with `../node/peering/lan.rs`.
- `given.rs`: `Given`, what each service gave. `mdns-sd` reports a
  service that goes by its name alone, and one address of several that
  goes by resolving the service again without it; `Given` turns either
  into the addresses gone. An address another remembered service gives
  for the same npub is not gone.
- `tests.rs`: unit tests of the address conversion, the advert checks,
  the host-name match, the advert's address families and what the browser
  gives as gone, plus tests that start real `mdns-sd` daemons under a
  random per-run service type so concurrent test processes do not hear
  each other. The test where two scoped peers find each other is
  `#[ignore]`d, because two mDNS daemons in one process depend on the
  host's multicast loopback.

The positive end-to-end path, one daemon hearing another's advert, is
covered by `testing/mdns/test.sh`, which runs two daemons in separate
containers on one Docker bridge.

## Rules for this level

- **An advert is a routing hint, never an identity.** mDNS is
  unauthenticated. The npub in a TXT record is proven only by the Noise
  XX handshake the node then runs against the observed address; nothing
  here may treat it as verified.
- **The label carries only 55 bits of the key.** Anyone can mint another
  npub with the same `fips-` label, which is why the node checks labels
  against known peers. Changing the label format changes what the node's
  check and `host_is_advertisers` compare.
- **The host-name check stays.** `mdns-sd` resolves an advert's
  addresses by host name on every interface and does not say which
  interface the SRV record arrived on; without the check a sender on one
  link could aim this node's dials at a machine on another of its links.
- **`Given` remembers at most 256 services, and 16 addresses of each.**
  Past that a service or address is still reported when found and not when
  gone. A service it holds keeps its place when others follow.
- **TXT text is untrusted input.** It need not be ASCII; log lines cut it
  at a character boundary (`short`) rather than a byte offset.
- **The advert lists only the address families the UDP socket
  receives.** A peer handed an address of another family dials it and is
  never answered, so the node passes `AdvertFamilies::of_socket` of the
  advertised socket rather than both families.
- The advert registers a loopback seed address, `127.0.0.1`, or `::1`
  when it lists IPv6 only, and enables `mdns-sd`'s automatic interface
  addresses as well, so a same-host peer resolves it; removing the seed
  breaks same-host discovery on platforms where automatic addresses skip
  loopback.
