# examples

Two kinds of example live here: two Rust programs that use the native
datagram API, which cargo builds as example targets of the root crate, and
four deployment examples, each a directory of Docker or Kubernetes files with
its own README. The root `README.md` lists the deployment examples.

## Files

- `native-echo.rs`: an echo server on the native datagram API, and the
  reference client for it. Given a daemon's native API socket and a port, it
  holds the port and returns each datagram to its sender, one datagram per
  flow. It imports `fips::native::client` and nothing else from the crate;
  needing anything more would mean the client module had failed to hide
  something. This is the program to read first, and the shape to copy.
- `native-surface.rs`: walks every public item of the native datagram API
  client against a real daemon and asserts on each, recording every
  assertion through one function so the final count catches a block that
  stopped running. It is an assertion harness, not a program shape to copy:
  it opens flows nobody answers and reaches past the client module for
  `libc` to check that the descriptors it hands out can be polled.
- `k8s-sidecar/`: FIPS as a sidecar container in a Kubernetes Pod, sharing
  the Pod's network namespace with the app containers. Its image builds FIPS
  from source inside Docker.
- `sidecar-nostr-relay/`: a strfry Nostr relay reachable only over the mesh,
  in an app container that shares the FIPS container's network namespace.
- `sidecar-nostr-mixnet-relay/`: the same kind of relay with FIPS peer
  traffic sent through the Nym mixnet's SOCKS5 proxy, all in one container.
- `wireguard-sidecar-macos/`: lets macOS reach the mesh through a local
  Docker container over WireGuard, with helper scripts for the host side.

## How the Rust examples are built and used

Cargo finds the two `.rs` files by itself; they have no `[[example]]` entries
in `Cargo.toml`. They run only on Linux and FreeBSD, where the native API
client is built: `main` is gated to match, so the files still compile on
macOS and Windows, where `cargo clippy --all-targets` and `cargo nextest run`
build example targets too.

`testing/scripts/build.sh`, GitHub CI's build job and local CI build them
with `--examples` in the integration build, and the shared test image carries
both. `testing/native-api/` runs them against a daemon:
`native-echo` for the echo round trip and `native-surface` for the surface
walk. `docs/how-to/use-the-native-datagram-api.md` points readers at them.

The published crate leaves out this directory (its `include` list does not
name it), so the examples build only from a checkout.

## Rules for changing it

- A new `.rs` file here becomes an example target of the root crate, built by
  every `--examples` and `--all-targets` run on every platform in CI. Gate it
  the way the two existing files are if it cannot run everywhere.
- The deployment directories are not cargo targets: cargo looks only at
  `*.rs` files here and at `*/main.rs`, so a `main.rs` added to one of them
  would make it an example target.
- `native-echo` and `native-surface` are copied into the test image by
  name (`testing/docker/Dockerfile`), so renaming either means changing the
  build scripts, the Dockerfile and `testing/native-api/` together.
- Every base image in `sidecar-nostr-relay/` and
  `sidecar-nostr-mixnet-relay/`, an `ARG` default a `FROM` takes included, is
  pinned by digest, and `testing/check-base-pins.sh` fails one that is not;
  `testing/base-images.env` says how to move a pin. Both install nak with
  `.github/scripts/install-nak.sh`, so its version and checksums are the
  release workflows' own.
