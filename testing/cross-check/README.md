# testing/cross-check

The cross-target compile check: `cargo check --workspace --all-targets` for
the non-Linux targets FIPS ships on, so a Unix-only item used without a
`cfg` gate fails on a Linux host rather than first on GitHub's macOS,
Windows or FreeBSD runners. It type-checks and runs build scripts but does
not link, so no target linker or SDK is needed. `testing/README.md`
("Cross-target compile check") covers how local CI runs it.

## Files

- `check.sh`: the check. `check.sh` checks every target in its `TARGETS`
  list in turn, `check.sh <target>...` only those named (each must be on
  the list), and `check.sh --list` prints the list and exits. Exit 0 when
  every target compiled, 1 when one failed, 2 when the check could not run
  (no `zig`, `cargo` or `rustc`, a target's standard library missing and
  not installable, or an unknown target).
- `zig-cc`: the C compiler a build script's `cc` crate is given for the
  target: `zig cc -target $ZTARGET`, with the `--target=<rust triple>` and
  `-mmacosx-version-min=` arguments `cc` adds removed, since zig does not
  take them in that form. Exits 2 when `ZTARGET` is unset.
- `zig-ar`: the archiver, `zig ar`, which writes archives in the target's
  format and needs no host binutils.

## How the three fit together

`TARGETS` pairs each Rust triple with the zig target its C code is built
for: `x86_64-apple-darwin` with `x86_64-macos`, `x86_64-pc-windows-gnu`
with `x86_64-windows-gnu`, and `x86_64-unknown-freebsd` with
`x86_64-freebsd`. For each one `check.sh` sets `CC_<triple>` and
`AR_<triple>` to the two wrappers beside it, `ZTARGET` to the zig target,
and `ZIG` to the absolute path of the `zig` it found (on `PATH`, or named by
`ZIG`), which is how the wrappers find it. A missing Rust target is
installed with `rustup target add`, for the toolchain `rust-toolchain.toml`
pins; the targets are deliberately not listed in that file, which would make
every cargo call in the repository fetch them.

All targets build in `${CARGO_TARGET_DIR:-target}/cross-check`, kept
between runs for incremental reuse and apart from the normal build.

## Callers

`testing/ci-local.sh` runs it in its build stage at every tier, or with
`--cross-check`, recording one result per target as
`cross-check-<target>`. It reads the target list from `check.sh --list`, so
the list exists only here. `testing/check-ci-parity.sh` meets the
per-target results in `ci-local.sh --tier 2 --plan` and lists
`cross-check-*` as local-only, since GitHub CI builds on real macOS,
Windows and FreeBSD runners instead; `testing/lib/ci-parity-test.sh`
copies `check.sh` into its scratch tree so that plan can list them.

## Rules for changing it

- A target added to `TARGETS` needs the zig target its C dependencies
  build for; the wrappers pass it through unchanged.
- The wrappers must stay executable and stay beside `check.sh`, which finds
  them by its own directory.
- The script was written against zig 0.16.0; another version may name
  targets or take flags differently.
- `../check-shellcheck.sh` lints all three files, so they must stay clean
  under the pinned shellcheck.
