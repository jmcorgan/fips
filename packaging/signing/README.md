# Release signing

From the v0.6 series on, v0.6.0's release candidates included, every
asset of a FIPS GitHub release carries a detached, ASCII-armored OpenPGP
signature beside it: `<asset>.asc`. v0.5.x and earlier releases, their
release candidates included, are published without signatures.
This directory holds the scripts that make and check those signatures,
their tests, and (once the key is published) the public key and its
fingerprint.
[docs/how-to/verify-downloads.md](../../docs/how-to/verify-downloads.md)
tells users how to check a download.

## Files

- `lib.sh`: shared helpers, sourced by the scripts. It holds the
  signature policy (`sig_check`), the temporary gpg homes and their
  cleanup, and the key options every script takes.
- `sign-release.sh`: signs every file in a directory with the signing
  subkey given in `RELEASE_SIGNING_KEY`, after refusing a wrong or unsafe
  secret, then checks each new signature against the public key files.
- `verify-release.sh`: checks a downloaded release is completely and
  validly signed; with `--list-unsigned`, lists the assets that need a
  signature.
- `check-provenance.sh`: checks every release asset is a file the tag's
  own package workflow runs built, the source tarball, or a checksums file
  over those.
- `attach-source-tarball.sh`: attaches `fips-<version>-source.tar.gz`, a
  `git archive` of the tag, and `checksums-source.txt`, its SHA-256, to the
  tag's release. `release.yml` runs it. It never replaces the tarball;
  when the tarball is attached but the checksums file is not, it checksums
  the published bytes rather than a fresh archive.
- `await-signature.sh`: waits until one release asset has a valid
  signature. The AUR publish job runs it for the source tarball.
- `request-signing.sh`: dispatches the Release Signing workflow on a tag.
  The last step of every job that uploads release assets runs it after a
  re-run or a manual run. It dispatches nothing for a tag that is not
  signed.
- `tag-signed.sh`: says whether a tag is signed: exit 0 for v0.6.0, its
  release candidates and every later tag, and 1 for v0.5.x and earlier
  tags, release candidates included, comparing the
  major and minor versions as numbers. It is the one place the first signed
  release is named; the Release Signing workflow, `request-signing.sh`, the
  AUR Publish workflow and `packaging/aur/patch-pkgbuild.sh` ask it.
- `test-release-signing.sh`: tests for all of the above and for
  `testing/check-release-key.sh`, with throwaway keys. `ci.yml` and
  `testing/ci-local.sh` run it.
- `fips-release-key.asc`: the public key, holding the primary and every
  signing subkey, past and current. Added at the key ceremony.
- `fips-release-key.fingerprint`: the primary key's fingerprint, one line
  of 40 upper-case hex digits. Every script pins to it. Added at the key
  ceremony.

Until the key file and the fingerprint file are added, signing a tag of
the v0.6 series or later fails red, and `testing/check-release-key.sh` reports the
key as not yet published.

Every script exits 0 when clean, 1 on a finding or a refusal, and 2 when
it could not run.

## Trust model

- **The primary key** is an Ed25519 OpenPGP key that can only certify. It
  is kept offline by the maintainer on two encrypted media copies, with an
  offline revocation certificate. It is used only to certify a new signing
  subkey before the current one expires.
- **The signing subkey** is an Ed25519 key that can only sign and has an
  expiry of two years. Its secret, exported alone with the
  primary as a stub (`gpg --export-secret-subkeys <subkey fingerprint>!`)
  and protected by a passphrase, is held in two secrets of the protected
  `release-signing` GitHub environment: `RELEASE_SIGNING_KEY` and
  `RELEASE_SIGNING_PASSPHRASE`. Neither is a repository secret.
- **The `release-signing` environment** requires the maintainer's approval
  and admits `v*` tags only, as the `crates-io` environment does for
  `crate.yml`. Administrator bypass is off, so no administrator can skip
  the approval (`crates-io` has it on); the maintainer sets it at the key
  ceremony. It must exist before the first signed tag: GitHub
  creates a missing environment, with no protection and no secrets, the
  first time a job names it, and the sign job then fails for want of the
  secret.
- **What a signature says:** these exact bytes were built by this
  repository's CI, and the maintainer approved the signing run. A detached
  signature covers the bytes only, not the file's name or version; the
  release's signed checksums files, whose lines carry the versioned names,
  are what tie each file to its release, and
  `docs/how-to/verify-downloads.md` tells users to check both. The key signs
  nothing else: `check-provenance.sh` refuses any asset it
  cannot trace to a CI build of the tag, so a hand-uploaded file stays
  unsigned and the release stays red until it is deleted or rebuilt.
- **What is not covered:** crates.io (it has its own mechanism), the
  `fips-git` AUR package (built from git), and the OpenWrt packages' Blossom
  copies and NIP-94 events.

### The signature policy

`sig_check` in `lib.sh` is the one place a signature is judged. It runs
`gpg --verify` in a temporary home holding the public key files only, with
`--trust-model always` and no key retrieval, and accepts a signature when:

- exactly one signature is present, and it is detached;
- the key that made it chains to the pinned primary fingerprint
  (`VALIDSIG`'s last field);
- gpg reports `GOODSIG`, or `EXPKEYSIG` for a signature made before its
  subkey expired, so older releases keep verifying after a renewal;
- gpg reports no `BADSIG`, `ERRSIG`, `EXPSIG` or `REVKEYSIG`.

The public key files are the tag's `fips-release-key.asc` and, with
`--default-branch-key`, the copy on `master`. A revocation or a renewed
subkey published after a tag was cut is then honoured when that tag is
checked; the pin on the primary fingerprint is what makes adding the
second file safe.

`REVKEYSIG` is refused whatever reason the revocation records. gpg treats
a revoked primary as invalidating every signature it ever made, including a
revocation that says the key is merely no longer used (tested with gpg
2.4.4; `test-release-signing.sh` records it). **Publishing a revocation of
the primary therefore makes every past release fail to verify.** The
policy publishes one only when compromise is suspected. If both
offline copies are lost with no sign of compromise, it does not revoke: a
new key replaces the old one, the repository and the secrets switch to the
new key, a notice is posted, and the old key is left to expire unrenewed so
old releases keep verifying.

When the key is replaced, `docs/how-to/verify-downloads.md` keeps the old
key's fingerprint under "Earlier release keys", so users can still check
releases signed with it. A tag cut before the switch can no longer be signed
again: `sign-release.sh` pins to the fingerprint file in the tag's own tree,
which names the old primary, and refuses the new key's subkey. Its existing
signatures keep verifying under that same pin.

## The Release Signing workflow

`.github/workflows/release-signing.yml` runs on every `v*` tag push, release
candidates included. For a v0.5.x or earlier tag, its `prepare` job reports that
the tag is not signed (`tag-signed.sh`) and stops there; `sign` and `verify`
are skipped, so the run needs no approval, no key and no secret, and stays
green. For any other tag, its `prepare` job
waits for the tag's package workflow runs and `release.yml` to succeed, and
for any manual (`workflow_dispatch`) run of them on the tag to finish
(`packaging/aur/await-package-runs.sh` with `AWAIT_ALSO=release.yml` and
`AWAIT_DISPATCH=1`), downloads the release, runs `check-provenance.sh` and
lists the unsigned assets. Its `sign` job runs
only when that list is not empty, in the `release-signing` environment, so
the maintainer is asked to approve only when there is something to sign.
Its `verify` job then checks the whole release with `verify-release.sh`,
expecting a `checksums-<platform>.txt` for every `package-<platform>.yml`
and the source tarball `fips-<version>-source.tar.gz` with its
`checksums-source.txt`, which `release.yml` attaches.

A valid signature is never replaced, so its bytes stay stable across
reruns. A re-run or a manual run of a package workflow on a tag replaces
assets with `--clobber`; its last step runs `request-signing.sh`, and the
dispatched run finds the replaced files' old signatures invalid and signs
them again. That step runs while its own run is still going, which is why
`prepare` waits for unfinished manual runs: otherwise it could judge
provenance before the run that built the new bytes had succeeded. A run
that fails or is cancelled after uploading leaves bytes no successful run
built, and provenance fails until that run is re-run to success.
Signatures with no asset are reported, never deleted.

When `verify` fails, start a full new pass: "Re-run all jobs" within 30 days
of the run, or `gh workflow run release-signing.yml --ref <tag> -f
tag=<tag>`. "Re-run failed jobs" re-runs `verify` alone against the same
assets and fails again. Re-signing is possible only while the tag's package
artifacts exist, which is 30 days, the same window in which a run can be
re-run. After that, the only path is a new dispatch of each package workflow
on the tag, which rebuilds the assets: their published bytes and checksums
change, and `package-openwrt.yml` publishes to Blossom and NIP-94 again.

### The rehearsal

The workflow's `rehearsal` job exercises the same download, sign, upload and
verify calls on a draft release with no tag, using a throwaway key made in
the job, then replaces one asset and checks the release goes red, and
deletes the draft. It needs no secret, so it can run before the key exists.
A push of the branch `release-signing-rehearsal` runs it (that push starts
only `ci.yml` besides, since the package, crate and AUR workflows run on
trunks and tags only); once the workflow has run at least once, a dispatch
with `rehearse` set runs it too:

```sh
gh workflow run release-signing.yml --ref <branch or tag> -f rehearse=true
```

A rehearsal takes no `tag` input, and every rehearsal shares one
concurrency group apart from the tags' groups, so it never displaces a
signing run waiting for a tag. GitHub refuses a dispatch of a workflow that
is not on the default branch and has never run, which is why the branch
trigger exists.

## Settings

The maintainer's decisions on release signing:

- the primary key expires after five years and is extended offline at each
  subkey renewal; the signing subkey expires after two years;
- every `v*` tag from the v0.6 series on is signed, v0.6.0's release
  candidates included;
- v0.5.x and earlier releases are not signed, their release candidates
  included (`tag-signed.sh` holds the boundary);
- administrator bypass of the `release-signing` environment is off;
- the AUR package builds from the `fips-<version>-source.tar.gz` release
  asset, not GitHub's generated archive, and from the v0.6 series on
  makepkg checks that asset's signature;
- the OpenWrt package copies uploaded to Blossom (the `.ipk`), the NIP-94
  events announcing the `.ipk` and `.apk`, and the `fips-git` AUR package are
  not signed; the same OpenWrt files are signed as GitHub release assets;
- if both offline copies are lost with no sign of compromise, the key is
  replaced without being revoked (see the signature policy above).

The user ID's email address (the key carries the name "FIPS Release
Signing Key") is chosen before the key ceremony.

## Renewing the signing subkey

Renew before the subkey expires; `sign-release.sh` warns in the run summary
from 90 days before. On the offline machine, with the primary:

1. Certify a new signing subkey with a two-year expiry, and extend the
   primary's own expiry if it is due.
2. Export the public key (primary and every subkey, old ones included) and
   the new subkey's secret alone, with a passphrase.

Then, on a networked machine:

1. **Commit the updated `fips-release-key.asc` first**, on `maint`, and merge
   it up to `master`. `sign-release.sh` checks every new signature against
   the public key files and fails before uploading anything if the file
   lacks the new subkey.
2. Then replace `RELEASE_SIGNING_KEY` and `RELEASE_SIGNING_PASSPHRASE` in the
   `release-signing` environment.
3. Publish the updated key to the keyserver.

The old subkey is not revoked: its signatures on earlier releases stay
valid after it expires.

## Running the tests

```sh
bash packaging/signing/test-release-signing.sh
```

It needs gpg 2.2 or later, git, jq, zip and unzip, and takes about a
minute, mostly key generation. It writes nothing outside a temporary
directory and checks that no gpg agent, socket directory or temporary home
is left behind.
