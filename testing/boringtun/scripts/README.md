# testing/boringtun/scripts

The two host-side scripts of the BoringTun throughput baseline. The image,
the compose file and the container entrypoint are one level up, in
`testing/boringtun/`, whose README gives the full sequence: build the
`boringtun-test:latest` image, generate keys, start the pair, run the
benchmark, stop the pair. No CI runner runs any of it; `ci-local.sh` lists
the directory as a benchmark that measures rather than asserts.

## Files

- `generate-keys.sh`: writes `../generated/peers.env`, the env file
  `docker-compose.yml` passes to both containers. It holds a WireGuard
  keypair each for `alice` and `bob`, their tunnel addresses (`10.99.0.1/24`
  and `10.99.0.2/24`) and the peer port (51820). The keys come from `wg` run
  inside the `boringtun-test:latest` image, so that image must be built
  first and the host needs no `wireguard-tools`. The file is written mode
  600. If it already exists the script reuses it and changes nothing, so
  new keys mean deleting it first.
- `bench.sh`: starts a one-shot `iperf3` server on alice's tunnel address,
  waits 3 s for the tunnel to settle, runs the client in bob for
  `DURATION` seconds (default 10) with `PARALLEL` streams (default 1), and
  prints the received rate in Mbit/s from iperf3's JSON. Its output line
  follows `testing/static/scripts/iperf-test.sh`, so the number can be set
  beside a FIPS run's.

## Names both scripts depend on

The container names `bt-alice` and `bt-bob`, each with
`FIPS_CI_NAME_SUFFIX` appended when it is set, are fixed in
`docker-compose.yml` and in `bench.sh` alike. The tunnel addresses are set
in two places: `generate-keys.sh` writes them into `peers.env`, while
`../entrypoint.sh` fixes the peer's allowed IPs at `10.99.0.0/24` and
`bench.sh` dials `10.99.0.1`. A change to any of these needs the same change
in the others.

`testing/check-ci-labels.py` cannot read the `docker run` that
`generate-keys.sh` keeps in a string and runs later; its header lists that
as a known gap.
