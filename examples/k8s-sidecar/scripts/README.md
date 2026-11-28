# examples/k8s-sidecar/scripts

- `build.sh`: builds the Kubernetes sidecar image, tagged
  `fips-k8s-sidecar:latest` unless `--tag TAG` names another. Arguments after
  `--` pass through to `docker build`, for example a `--platform` for another
  architecture. It runs `docker build` with `../Dockerfile` and the
  repository root as the build context, and needs only Docker: the
  Dockerfile's first stage compiles `fips` and `fipsctl` with
  `cargo build --release --no-default-features` inside a Rust image, and the
  second copies them into a Debian image with dnsmasq, iptables and
  `../entrypoint.sh`. It prints the `kubectl apply` line for `../pod.yaml`
  when it finishes.

It finds the repository root as two levels above `examples/k8s-sidecar/`
and stops if no `Cargo.toml` is there, so it can be run from any directory
but must stay at this path in a checkout.

Because the context is the repository root, the `.dockerignore` that applies
is the root one, which leaves out `target/`, `.git/` and `deploy/`. Nothing
in CI runs this script or builds this image.
