# .github/scripts

Shell scripts that the GitHub workflows in `../workflows/` call. A script
lives here rather than inline in a workflow when more than one job runs it or
when it has a test of its own. Scripts shared with local CI live under
`testing/` instead, and package build scripts under `packaging/`. One
exception runs outside GitHub Actions as well: the two Nostr relay examples
run `install-nak.sh` in their image builds (see its entry below).

(`.github` itself has no README, because GitHub would show a
`.github/README.md` as the repository's front page in place of the root
`README.md`.)

## Files

- `keep-pinned-toolchain.sh`: removes every Rust toolchain except the one
  `rust-toolchain.toml` pins, after making the pinned one the default.
  `Swatinem/rust-cache` hashes every installed toolchain's `rustc -vV` into
  its cache key, and the runner images ship their own stable Rust, which
  moves with each image release, so while it stays installed the key changes
  whenever GitHub rolls a new image. `ci.yml` runs it between the toolchain
  install and the cache step of every job that uses rust-cache. It reads the
  channel only from a line exactly `channel = "<version>"` and fails on any
  other spelling, and it fails if the pinned toolchain is missing or another
  one is still installed afterwards.
- `install-nak.sh`: downloads `nak`, which signs the release announcement
  events, checks it against a SHA-256 pinned per architecture (amd64, arm64),
  and only then installs it. The jobs that use it later hand nak the signing
  nsec, so an unverified binary would run with the key in reach. The hashes
  were computed from the release assets, since upstream publishes no checksum
  file: they detect an asset changing under a fixed tag or a damaged
  download, not whether the bytes are what upstream intended. Changing
  `NAK_VERSION` means deriving every hash again. Called from the `.ipk`
  (`build`) and `.apk` announcement (`announce-apk`) jobs of
  `package-openwrt.yml`, and from
  the Dockerfiles of `examples/sidecar-nostr-relay/` and
  `examples/sidecar-nostr-mixnet-relay/`, which copy it in by this path and
  run it during a Debian image build. There it relies only on bash, curl
  and coreutils (`sha256sum`, `install`, `mktemp`). No CI job builds those
  images, so renaming or moving it, or making it depend on something only a
  runner has, breaks the examples silently.
- `blossom-upload.sh <server> <file>`: uploads one package to a Blossom server
  with `nak blossom upload`, signing with the nsec in the file named by
  `NOSTR_KEY_FILE`, in up to three attempts, and writes `url=` and `hash=` to
  `GITHUB_OUTPUT` for the NIP-94 event step that follows. It uploads from a
  copy with no extension, because nak takes the Content-Type from the
  extension, which maps `.apk` to Android's package type, and
  `blossom.primal.net` refuses that with HTTP 415. A failure warns and adds a
  run-summary line but does not fail the release, which already carries the
  package. The `.ipk` (`build`) job calls it on release tags. The `.apk`
  packages are not uploaded, because that server refuses them even as
  `application/octet-stream`; see `github-asset.sh`. `BLOSSOM_RETRY_DELAY`
  scales the pause between attempts.
- `test-blossom-upload.sh`: tests `blossom-upload.sh` against a stub Blossom
  server on `127.0.0.1` that records each upload's Content-Type and refuses
  Android's type, as the real server does. It first checks that nak on the
  host really sends that type for a `.apk`, and fails saying so if not, since
  the host could not show the defect otherwise. It needs nak, jq and python3.
  The `build` (`.ipk`) job runs it on every run, not only on tags.
- `github-asset.sh <tag> <file>`: downloads one asset of a GitHub release with
  `gh release download`, in up to three attempts, and writes
  `url=https://github.com/<repo>/releases/download/<tag>/<file>` and `hash=`,
  the SHA-256 of the downloaded bytes, to `GITHUB_OUTPUT`: the output names
  `blossom-upload.sh` writes. The `announce-apk` job of `package-openwrt.yml`
  calls it on release tags, after the `release` job has uploaded the assets,
  to announce each `.apk` over NIP-94 with its GitHub release asset as the
  url. A failure warns and adds a run-summary line, and no event is
  published. `GITHUB_ASSET_RETRY_DELAY` scales the pause between attempts.
- `test-github-asset.sh`: tests `github-asset.sh` against a stub `gh` (the
  url's exact form, the hash of the served bytes, the warning and summary line
  for a missing asset), and checks `package-openwrt.yml`'s wiring: `build-apk`
  publishes nothing, `announce-apk` runs after `release`, on tags only and
  with `continue-on-error`, and its event takes url, `x` and `ox` from
  `github-asset.sh`, while the `.ipk` job keeps the Blossom path. It needs
  python3 with PyYAML. The `build` (`.ipk`) job runs it on every run.
- `ensure-ubuntu-archive.sh`: makes sure apt lists an Ubuntu archive source
  for the running release, since some runner images list only
  `packages.microsoft.com` and fail `apt-get install` with "Unable to locate
  package". It asks apt offline which indexes its sources name and does
  nothing when the release's `main` and `universe` components are there;
  otherwise it writes the release's stock archive and security sources to
  `/etc/apt/sources.list.d/fips-ubuntu-archive.sources`, checks that apt now
  sees `universe`, and prints a warning annotation. Before that check it
  disables every `packages.microsoft.com` source, whose 403 would fail the
  caller's `apt-get update`: a `sources.list.d` file listing only Microsoft's
  repository is moved to `/etc/apt/fips-disabled`, and matching lines in
  `/etc/apt/sources.list` are commented out. That part fails open: a file
  mixing Microsoft's repository with others is left in place with a warning
  annotation, as is any Microsoft index apt still lists. It does not run
  `apt-get update`. Every workflow step that apt-installs on the host runner
  runs it first, and both `package-freebsd.yml` jobs run it before
  `vmactions/freebsd-vm`, which apt-installs qemu on the runner. A new host
  apt step should do the same.
- `test-ensure-ubuntu-archive.sh`: tests `ensure-ubuntu-archive.sh` in pinned
  Ubuntu 24.04 and 26.04 containers: on stock sources in three spellings
  (nothing may change), on an image stripped to a stand-in for Microsoft's
  repository (the workflows' package list must fail to resolve before the
  helper and install after it), as a user with sudo, against the stock amd64
  and arm64 layouts, on a non-Ubuntu os-release (it must refuse), and with a
  local server answering 403 for `packages.microsoft.com` (one-line, deb822,
  legacy `sources.list` and Microsoft-only layouts, as root and through sudo:
  the update must fail before the helper and succeed after it; a file mixing
  Microsoft's repository with the archive must be left byte-identical). It reads
  the package list from the workflows. It needs docker, python3 with PyYAML
  and network access to the archive and the registry, and exits 2 when it
  cannot run. `ci.yml`'s `ci-parity` job runs it last.

## Rules for changing it

- All eight are linted with shellcheck as bash by `testing/check-shellcheck.sh`,
  which lists them by name. A new script here goes on that list.
- Each script's header states which workflow and job calls it, and names
  any caller outside the workflows. Keep that true when a call moves.
- Some of these scripts run in jobs that hold release secrets (the signing
  nsec in the OpenWrt jobs). That is why `install-nak.sh`, the one script
  here that downloads a binary, checks it against a pinned hash before
  installing it.
