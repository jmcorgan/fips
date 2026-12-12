# `crates/fips/src/gateway/tests/fixtures/`

Recorded nftables batches and kernel listings for the golden tests in
`../nat.rs` (module `tun_tests`). They pin what the gateway sends to the
kernel when it builds its `fips_gateway` table: a change to how the batch is
encoded that alters one byte fails `encoded_batches_match_the_recorded_bytes`,
and a change to the ruleset a kernel builds from it fails
`golden_batches_install_the_recorded_ruleset`.

## Files

Each case is a fixed manager state, built in `../nat.rs` (`golden_cases`):

- `empty`: no mappings and no port forwards. The set is sent with no element
  message.
- `one-mapping`: `fd01::1` mapped to `fd02::1`.
- `several-mappings`: three mappings, plus a fourth virtual IP mapped to an
  address already mapped, which the mesh-source set holds once.
- `forwards-only`: no mappings; a TCP forward of 8080 to `[::1]:80` and a UDP
  forward of 5353 to `[fd00::53]:53`, so the LAN masquerade is present.
- `forwards-and-mappings`: two mappings and the two forwards above.
- `odd-names`: the table `fips_golden` instead of `fips_gateway`, a TUN named
  `fipsx`, a 15-byte LAN interface name (the longest the kernel allows), a
  pool given with host bits set at /64, one mapping and the TCP forward.
- `cleanup`: the batch that deletes the table.
- `many-mappings`: 2000 mappings, past the default netlink send limit.
- `full-element-message`: 2340 mappings to as many mesh addresses, the most
  that fit in one set-element message, so the next address would start a
  second one.

For each case:

- `<case>.hex` is the batch exactly as `encode_batch` returns it, after only
  the last object's acknowledgement request is kept: one netlink message per
  line, in lowercase hex, padding included, so the lines joined are the
  batch and a diff reads message by message.
- `<case>.ruleset.json`, for the first six cases, is `nft -j list ruleset`
  after the batch was sent to a kernel in an empty network namespace,
  normalised: the `metainfo` entry and every `handle` dropped, and each set's
  elements sorted.
- `many-mappings.sha256` and `full-element-message.sha256` hold each large
  batch's length in bytes and its SHA-256 digest, not its bytes.

## How they were recorded

From the encoder at maint `c16be1f8`, which built its messages with the
`rustables` crate (0.8.8). `full-element-message.sha256` was added later,
encoded by that same encoder. The listings came from nftables 1.0.9 on Linux
6.8.0.

A rebuild emits each mapping's three rules in the iteration order of a hash
map, so with two or more mappings its bytes vary from run to run. The cases
are encoded from the rebuild's ops with those rules sorted by virtual IP
(`canonical_ops`); every other op keeps its place. Recorded this way, two
runs in separate processes gave identical bytes and identical listings. The
sequence numbers run from 0 at the batch begin and the port id is 0, so
nothing in the bytes is masked.

The cleanup the gateway ran when these were recorded sent the `cleanup`
batch's messages with the acknowledgement request also set on the batch
begin; that flag is the only difference, seen in a trace of the kernel
test's sends.

To record again, after a change to the ruleset that is meant:

```sh
dir=$(mktemp -d)
FIPS_NFT_FIXTURE_DIR=$dir cargo test -p fips-mesh --lib \
    gateway::nat::tun_tests::encoded_batches_match_the_recorded_bytes
cargo test -p fips-mesh --lib --no-run   # prints the test binary's path
sudo FIPS_NFT_FIXTURE_DIR=$dir unshare -n -- <test binary> --ignored --exact \
    gateway::nat::tun_tests::golden_batches_install_the_recorded_ruleset
cp "$dir"/*.hex "$dir"/*.sha256 "$dir"/*.json crates/fips/src/gateway/tests/fixtures/
```

Both tests fail after recording, so a recording run never passes as a
comparison. The first also writes each batch decoded, as `<case>.txt`, which
is for reading and is not kept here. Copy the files as your own user so no
file owned by root lands in the tree.

## Rules

- A change that is meant to leave the ruleset alone, such as a new encoder,
  must not change any file here. Never edit a fixture to make a comparison
  pass, and never relax a comparison.
- A deliberate change to the ruleset records the fixtures again with the
  commands above, and the diff of the fixtures is reviewed as part of it.
- The kernel test needs root and `nft`, and refuses to run in the host's
  network namespace. No CI job runs it.
