#!/bin/bash
# ── OpenWrt shell-script lint guard ─────────────────────────────────────────
# Runs shellcheck over the shell scripts the OpenWrt packages ship, over
# .github/scripts/install-nak.sh, which the OpenWrt Package workflow runs to
# fetch its publishing tool, over that workflow's Blossom upload and release
# asset helpers and their tests (.github/scripts/blossom-upload.sh,
# test-blossom-upload.sh, github-asset.sh, test-github-asset.sh), over
# testing/build-core-baremetal.sh, which both CI runners run, over the
# Ubuntu archive helper every host apt step runs, with its test
# (ensure-ubuntu-archive.sh, test-ensure-ubuntu-archive.sh, beside it), over
# the Docker Hub mirror helper of the GitHub jobs that pull images, with its
# test (docker-hub-mirror.sh, test-docker-mirror.sh, beside it), over
# the cross-target compile check that ci-local.sh runs (testing/cross-check/),
# over the crate publication check that crate.yml runs
# (testing/check-crate.sh), over the FreeBSD package's upgrade test
# (packaging/freebsd/test-upgrade.sh), which the FreeBSD Package workflow runs
# in its VM, over the root-only test runner that ci.yml and ci-local.sh
# run (testing/root-tests.sh) and the two scripts ci-local.sh runs beside it
# in the root tests' container (testing/root-tests/*.sh), over the
# mixed-version scenarios ci-local.sh's nightly run starts and the store of
# builds they run (testing/interop/compat.sh, binaries.sh), over the
# node-context guard both runners run (testing/check-node-context.sh) and the
# per-member build check beside it (testing/check-members.sh), over
# the single-test classifier the known-defect lane sources and its fixture
# test (testing/lib/test-verdict.sh, test-verdict-test.sh), over the chaos
# agreement break lane ci-local.sh runs and its judge's test
# (testing/chaos/agreement-break.sh, testing/lib/agreement-break-test.sh),
# over the local CI guards that check the nftables ruleset, the package
# versions and the glibc floor, with the package-hint helper they share, over
# the process-tree teardown library (testing/lib/proc-tree.sh), over the
# integration stage's lane library, the build stage's step library and their
# test (testing/lib/lanes.sh, testing/lib/steps.sh,
# testing/lib/ci-lanes-test.sh), over the release signing scripts and their
# tests (packaging/signing/*.sh), which the Release Signing workflow runs,
# with the guard that checks the published release key
# (testing/check-release-key.sh) and the AUR jobs' source signature helper
# and its tests (packaging/aur/source-signature.sh), over the script that
# fetches and checks the zips for the Windows installer checks
# (testing/windows/resolve.sh), and over the
# WireGuard example's container entrypoint
# (examples/wireguard-sidecar-macos/entrypoint-sidecar.sh).
#
# This is the one copy of that lint. The OpenWrt Package workflow calls it
# after building each .ipk, and ci.yml and ci-local.sh call it too, because
# that workflow runs only on trunk pushes, tags and pull requests: without the
# other two, a finding in a script edited on a topic branch first shows up
# after the branch has reached a trunk.
#
# Those three run the shellcheck version testing/install-shellcheck.sh pins,
# naming its binary in $SHELLCHECK; different versions report the same finding
# under different codes. Run by hand, the guard uses whatever shellcheck is on
# PATH, and the exclusions below hold under 0.9.0 as well as the pinned one.
#
# What is checked, and how:
#   * Every script under packaging/openwrt-ipk/files/ and the maintainer
#     scripts under packaging/openwrt-ipk/scripts/, as POSIX sh. Both the .ipk
#     and the .apk package take their payload and maintainer scripts from these
#     two directories (build-apk.sh wraps the maintainer scripts with one
#     header line, which is not linted separately); the SDK feed Makefile ships
#     preinst as well. On a router they run under busybox ash.
#   * packaging/freebsd/test-upgrade.sh as POSIX sh with the same
#     exclusions; it runs under FreeBSD's sh, which supports `local` too.
#     So are testing/root-tests/privileged.sh and addrless-iface.sh, which
#     run under the container's dash.
#   * install-nak.sh, blossom-upload.sh, test-blossom-upload.sh,
#     github-asset.sh, test-github-asset.sh,
#     keep-pinned-toolchain.sh, build-core-baremetal.sh,
#     ensure-ubuntu-archive.sh, test-ensure-ubuntu-archive.sh,
#     docker-hub-mirror.sh, test-docker-mirror.sh, the three
#     testing/cross-check/ scripts, testing/check-crate.sh,
#     testing/root-tests.sh, testing/check-node-context.sh,
#     testing/check-members.sh, testing/interop/compat.sh and binaries.sh,
#     testing/install-shellcheck.sh, the two
#     testing/lib/test-verdict scripts, testing/mutations/run.sh, the two
#     agreement break scripts, testing/check-nft-syntax.sh,
#     testing/check-package-versions.sh,
#     testing/check-glibc-floor.sh, testing/glibc-floor/test.sh,
#     testing/lib/tool-hint.sh, testing/lib/proc-tree.sh, lanes.sh, steps.sh
#     and ci-lanes-test.sh in testing/lib/, every packaging/signing/*.sh,
#     testing/check-release-key.sh, packaging/aur/source-signature.sh,
#     packaging/aur/test-source-signature.sh,
#     testing/windows/resolve.sh and the WireGuard
#     example's entrypoint-sidecar.sh as bash, with no exclusions, following
#     what each sources (-x, --external-sources), so a sourced helper's
#     variables and functions are checked as the script uses them.
#     They are CI and example scripts, not shipped ones, and the sh
#     exclusion set below misfires on bash.
#
# The sh exclusions, with reason:
#   SC1008  the init scripts' `#!/bin/sh /etc/rc.common` shebang, an
#           interpreter line the linter does not recognise.
#   SC2317  functions nothing in the file itself calls: rc.common's
#   SC2329  start_service/stop_service/reload_service hooks, and
#           test-upgrade.sh's cleanup, which its EXIT trap runs. shellcheck
#           0.9.0 reports such a function's body as unreachable (SC2317);
#           0.11.0 reports the function itself as never invoked (SC2329)
#           and keeps SC2317 for unreachable commands. Both stay excluded,
#           so the one policy holds under either version.
#   SC2034  the init scripts' USE_PROCD, START, STOP, EXTRA_COMMANDS and
#           EXTRA_HELP, which rc.common reads rather than the script.
#   SC3043  `local`, which POSIX leaves undefined and ash supports.
#
# Every sh-family script in those two directories must be on the list below. A
# new one that is not fails the guard, so a script added to the package is not
# silently left unlinted. The same holds for every packaging/signing/*.sh,
# which must be in BASH_TARGETS: those scripts handle the release signing key.
#
# Exit 0 = clean. Exit 1 = a finding, a listed script missing, or a shipped
# script not on the list. Exit 2 = the guard could not run (shellcheck or git
# missing, or shellcheck could not process a file); never treated as a pass.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT" || { echo "check-shellcheck: cannot cd to $PROJECT_ROOT" >&2; exit 2; }

IPK=packaging/openwrt-ipk
SH_EXCLUDE=SC1008,SC2317,SC2329,SC2034,SC3043

SH_TARGETS=(
    "$IPK/files/etc/init.d/fips"
    "$IPK/files/etc/init.d/fips-gateway"
    "$IPK/files/etc/uci-defaults/90-fips-setup"
    "$IPK/files/usr/bin/fips-mesh-setup"
    "$IPK/files/usr/bin/fips-ap-setup"
    "$IPK/scripts/preinst"
    "$IPK/scripts/postinst"
    "$IPK/scripts/prerm"
    "packaging/freebsd/test-upgrade.sh"
    "testing/root-tests/privileged.sh"
    "testing/root-tests/addrless-iface.sh"
)
BASH_TARGETS=(
    ".github/scripts/install-nak.sh"
    ".github/scripts/blossom-upload.sh"
    ".github/scripts/test-blossom-upload.sh"
    ".github/scripts/github-asset.sh"
    ".github/scripts/test-github-asset.sh"
    ".github/scripts/keep-pinned-toolchain.sh"
    "testing/build-core-baremetal.sh"
    ".github/scripts/ensure-ubuntu-archive.sh"
    ".github/scripts/test-ensure-ubuntu-archive.sh"
    ".github/scripts/docker-hub-mirror.sh"
    ".github/scripts/test-docker-mirror.sh"
    "testing/cross-check/check.sh"
    "testing/check-crate.sh"
    "testing/root-tests.sh"
    "testing/check-node-context.sh"
    "testing/check-members.sh"
    "testing/interop/compat.sh"
    "testing/interop/binaries.sh"
    "testing/lib/test-verdict.sh"
    "testing/lib/test-verdict-test.sh"
    "testing/mutations/run.sh"
    "testing/mutations/pool.sh"
    "testing/mutations/pool-test.sh"
    "testing/install-shellcheck.sh"
    "testing/cross-check/zig-cc"
    "testing/cross-check/zig-ar"
    "testing/chaos/agreement-break.sh"
    "testing/lib/agreement-break-test.sh"
    "testing/check-nft-syntax.sh"
    "testing/lib/tool-hint.sh"
    "testing/lib/proc-tree.sh"
    "testing/lib/lanes.sh"
    "testing/lib/steps.sh"
    "testing/lib/ci-lanes-test.sh"
    "testing/check-package-versions.sh"
    "testing/check-glibc-floor.sh"
    "testing/glibc-floor/test.sh"
    "packaging/signing/lib.sh"
    "packaging/signing/sign-release.sh"
    "packaging/signing/verify-release.sh"
    "packaging/signing/check-provenance.sh"
    "packaging/signing/await-signature.sh"
    "packaging/signing/request-signing.sh"
    "packaging/signing/attach-source-tarball.sh"
    "packaging/signing/tag-signed.sh"
    "packaging/signing/test-release-signing.sh"
    "testing/check-release-key.sh"
    "packaging/aur/source-signature.sh"
    "packaging/aur/test-source-signature.sh"
    "testing/windows/resolve.sh"
    "examples/wireguard-sidecar-macos/entrypoint-sidecar.sh"
)

SHELLCHECK="${SHELLCHECK:-shellcheck}"
if ! command -v "$SHELLCHECK" >/dev/null 2>&1; then
    echo "check-shellcheck: $SHELLCHECK not found; cannot lint the shell scripts" >&2
    echo "check-shellcheck: install the pinned version with" \
        "'bash testing/install-shellcheck.sh <dir>' and set SHELLCHECK=<dir>/shellcheck" >&2
    exit 2
fi
if ! command -v git >/dev/null 2>&1; then
    echo "check-shellcheck: git not found; cannot list the shipped scripts" >&2
    exit 2
fi

"$SHELLCHECK" --version | sed -n 's/^version: /check-shellcheck: shellcheck /p'

findings=0
broken=0

# ── Completeness: every shipped sh-family script is on the list ─────────────
shipped=$(git ls-files -- "$IPK/files" "$IPK/scripts") || {
    echo "check-shellcheck: git ls-files failed, refusing to pass" >&2
    exit 2
}
if [[ -z "$shipped" ]]; then
    echo "check-shellcheck: git ls-files found nothing under $IPK, refusing to pass" >&2
    exit 2
fi
while IFS= read -r f; do
    # A tracked file deleted from the working tree: if listed, the lint below
    # reports it missing; if not, there is nothing to ship.
    [[ -f "$f" ]] || continue
    head -n 1 "$f" | grep -qE '^#![[:space:]]*[^[:space:]]*/(env[[:space:]]+)?(ba|a|da)?sh([[:space:]]|$)' || continue
    listed=0
    for t in "${SH_TARGETS[@]}"; do
        [[ "$t" == "$f" ]] && { listed=1; break; }
    done
    if [[ $listed -eq 0 ]]; then
        echo "FAIL: $f is a shipped shell script missing from SH_TARGETS in $0"
        findings=1
    fi
done <<< "$shipped"

# ── Completeness: every release signing script is on the list ──────────────
signing=$(git ls-files -- 'packaging/signing/*.sh') || {
    echo "check-shellcheck: git ls-files failed for packaging/signing, refusing to pass" >&2
    exit 2
}
while IFS= read -r f; do
    [[ -n "$f" && -f "$f" ]] || continue
    listed=0
    for t in "${BASH_TARGETS[@]}"; do
        [[ "$t" == "$f" ]] && { listed=1; break; }
    done
    if [[ $listed -eq 0 ]]; then
        echo "FAIL: $f is a release signing script missing from BASH_TARGETS in $0"
        findings=1
    fi
done <<< "$signing"

# ── Lint ─────────────────────────────────────────────────────────────────────
lint() {
    # lint <file> <shellcheck args...>: one file; sets findings or broken.
    local f="$1" rc=0
    shift
    if [[ ! -f "$f" ]]; then
        echo "FAIL: missing $f"
        findings=1
        return 0
    fi
    echo "==> shellcheck $* $f"
    "$SHELLCHECK" "$@" "$f" || rc=$?
    case $rc in
        0) echo "    PASS" ;;
        1) echo "    FAIL"; findings=1 ;;
        *) echo "    shellcheck exited $rc: could not check $f"; broken=1 ;;
    esac
    return 0
}

for f in "${SH_TARGETS[@]}"; do
    lint "$f" --shell=sh --exclude="$SH_EXCLUDE"
done
for f in "${BASH_TARGETS[@]}"; do
    lint "$f" --shell=bash --external-sources
done

total=$(( ${#SH_TARGETS[@]} + ${#BASH_TARGETS[@]} ))
if [[ $broken -ne 0 ]]; then
    echo "shellcheck could not check every script; refusing to pass"
    exit 2
fi
if [[ $findings -ne 0 ]]; then
    echo "shellcheck FAILED"
    exit 1
fi
echo "shellcheck PASS ($total scripts: ${#SH_TARGETS[@]} as sh, ${#BASH_TARGETS[@]} as bash)"
exit 0
