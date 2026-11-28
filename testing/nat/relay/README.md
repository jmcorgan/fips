# testing/nat/relay

The configuration of the NAT lab's local Nostr relay, the strfry instance
through which the nodes exchange the adverts that start NAT traversal.

## Files

- `strfry.conf`: bind-mounted read-only by `../docker-compose.yml` as
  `/usr/src/app/strfry.conf` in the `relay` service. It stores events in
  `/usr/src/app/strfry-db/` (the compose file's `relay-data` volume),
  listens on `0.0.0.0:7777`, and sets each of its event-age windows
  (`rejectFutureEventsSeconds`, `rejectEventsNewerThanSeconds`,
  `rejectEphemeralEventsOlderThanSeconds`) to 60 s. No write policy plugin
  is set.

## Where the rest of the relay is defined

- The image is built from `examples/sidecar-nostr-relay/Dockerfile.app`
  with the repository root as the context, and the strfry build it starts
  from is pinned by digest in the compose file's `STRFRY_IMAGE` build
  argument. Moving that pin is a deliberate change made there.
- The relay is on both lab networks, at `.30` on the WAN and on the shared
  LAN; the generated node configs and the node entrypoint's `RELAY_HOST`
  use those addresses and port 7777, so a port changed here must change
  there too.
- The service restarts on failure up to three times and runs under
  Docker's init, so a relay abort leaves the scenario running and is then
  reported: `testing/lib/relay-verdict.sh` starts the lab through
  `relay_lab_start`, which retries a relay that faulted in its start
  window, and `assert_relay` fails a run whose relay restarted later. That
  library's header records the strfry crash this guards against, which
  reproduces with upstream's own image and configuration.
- The lan scenario and `../scripts/nostr-open-discovery-test.sh` publish
  events to the relay themselves with `testing/lib/nostr-publish.py`, which
  stamps each with the current time; a change to the age windows here is a
  change to what those events must satisfy.
