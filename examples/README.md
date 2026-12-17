# examples

Four deployment examples, each a directory of Docker or Kubernetes files with
its own README. The top-level `README.md` lists them. The two Rust programs
that use the native datagram API are cargo example targets of fips-mesh, and
live with that crate in `crates/fips/examples/`.

## Files

- `k8s-sidecar/`: FIPS as a sidecar container in a Kubernetes Pod, sharing
  the Pod's network namespace with the app containers. Its image builds FIPS
  from source inside Docker.
- `sidecar-nostr-relay/`: a strfry Nostr relay reachable only over the mesh,
  in an app container that shares the FIPS container's network namespace.
- `sidecar-nostr-mixnet-relay/`: the same kind of relay with FIPS peer
  traffic sent through the Nym mixnet's SOCKS5 proxy, all in one container.
- `wireguard-sidecar-macos/`: lets macOS reach the mesh through a local
  Docker container over WireGuard, with helper scripts for the host side.

## Rules for changing it

- These directories are not cargo targets: no crate's directory holds them.
  The two Nostr relay images copy the workspace manifest, the lock file and
  `crates/` into their build stage, so a file a build needs outside
  `crates/` must be copied there too, and let through by the
  `Dockerfile.dockerignore` beside it. The k8s sidecar image copies the
  whole repository, filtered by the root `.dockerignore`.
- Every base image in `sidecar-nostr-relay/` and
  `sidecar-nostr-mixnet-relay/`, an `ARG` default a `FROM` takes included, is
  pinned by digest, and `testing/check-base-pins.sh` fails one that is not;
  `testing/base-images.env` says how to move a pin. Both install nak with
  `.github/scripts/install-nak.sh`, so its version and checksums are the
  release workflows' own.
