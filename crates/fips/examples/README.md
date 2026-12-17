# crates/fips/examples

Two Rust programs that use the native datagram API, which cargo builds as
example targets of fips-mesh. The deployment examples (Docker and Kubernetes
files) are in the top-level `examples/` directory.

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

## How they are built and used

Cargo finds the two `.rs` files by itself; they have no `[[example]]` entries
in `crates/fips/Cargo.toml`. The native API client is built on Linux,
FreeBSD and macOS. Each program's `main` is gated to Linux and FreeBSD, the
platforms the client was built for when the programs were written; neither
has been run on macOS, and the end-to-end suite runs them on Linux only. The
gate keeps the files compiling on macOS and Windows, where
`cargo clippy --all-targets` and `cargo nextest run` build example targets
too.

`testing/scripts/build.sh`, GitHub CI's build job and local CI build them
with `--examples` in the integration build, and the shared test image carries
both. The binaries land in the workspace's target directory, under
`target/<profile>/examples/`, whichever crate directory they come from.
`testing/native-api/` runs them against a daemon: `native-echo` for the echo
round trip and `native-surface` for the surface walk.
`docs/how-to/use-the-native-datagram-api.md` points readers at them.

The published crate leaves out this directory (its `include` list does not
name it), so the examples build only from a checkout.

## Rules for changing it

- A new `.rs` file here becomes an example target of fips-mesh, built by
  every `--examples` and `--all-targets` run on every platform in CI. Gate it
  the way the two existing files are if it cannot run everywhere.
- `native-echo` and `native-surface` are copied into the test image by
  name (`testing/docker/Dockerfile`), so renaming either means changing the
  build scripts, the Dockerfile and `testing/native-api/` together. The
  self-hosted CI runner also looks the image's non-package binaries up by these
  names among the example sources.
