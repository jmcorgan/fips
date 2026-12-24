#!/bin/bash
# Test the fips-mesh RPM install path across the RPM-family distributions.
#
# The artifact under test is the one a release publishes: the .deb is built in
# the pinned container, its binaries are recovered, and
# packaging/rpm/build-rpm-container.sh --no-build packages those. That is the
# path only the release workflow takes -- `make rpm` and `make rpm-host` both
# reach the other branch -- so a defect on it is invisible to anything a
# developer runs by hand, which is how one shipped once already.
#
# Each scenario boots a systemd container with TUN access, installs the
# package with dnf, and checks what an operator would meet. The container runs
# a prebuilt image pinned by digest (images/README.md) that already holds every
# package the scenario needs and has every repository disabled, so no
# scenario reaches a distribution mirror:
#
#   almalinux9   install, unit state, file placement, end-to-end .fips
#                resolution, then erase
#   fedora       the same, on a systemd new enough for the dns-delegate
#                backend
#   no-resolver  a stock EL9 host, where no resolver backend applies: the
#                daemon runs and `.fips` does not resolve, which is a
#                documented outcome rather than a failure
#   upgrade      a running daemon upgraded in place: the transaction must not
#                wait on the restart, the daemon must come back, and a host
#                that never enabled the gateway must not acquire it
#
# Usage: ./test.sh [--deb PATH | --rpm PATH] [scenario ...]
#   --deb  package the binaries from this container-built .deb, instead of
#          building one (ci-local.sh passes the .deb it shares with
#          deb-install and dns-resolver)
#   --rpm  test this package as given, skipping the build
#   No scenario args = run all scenarios.
#
# Requirements: Docker able to grant SYS_ADMIN and NET_ADMIN and an
# unconfined AppArmor profile (see testing/lib/systemd-container.sh),
# /dev/net/tun on the host.

set -uo pipefail
# No check pipes into grep -q or another reader that can stop early. Under
# pipefail, the reader exiting at its match kills a writer that still has
# output to write with SIGPIPE, and the pipeline fails although the text
# matched. bash's echo and printf write a multi-line string a line or two
# at a time, so one line of output after the match is enough to lose it.
# Checks match on a here-string, or on output captured first.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=SCRIPTDIR/../lib/systemd-container.sh
source "$SCRIPT_DIR/../lib/systemd-container.sh"
# shellcheck source=SCRIPTDIR/../lib/systemd-scenario.sh
source "$SCRIPT_DIR/../lib/systemd-scenario.sh"
# shellcheck source=SCRIPTDIR/../lib/image-build.sh
source "$SCRIPT_DIR/../lib/image-build.sh"
# Resolves, pulls and checks the scenarios' prebuilt images; see
# images/README.md.
IMAGES="$SCRIPT_DIR/images/images.sh"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=../../packaging/build-floor.env
source "$REPO_ROOT/packaging/build-floor.env"

CACHE_DIR="$SCRIPT_DIR/.cache"
RPM_PATH=""
DEB_PATH=""

PASS=0
FAIL=0
SKIP=0

# Bounds. Every dnf call is bounded because an install or an upgrade that
# blocks in a scriptlet is one of the defects this suite exists to catch, and
# an unbounded one would hang the run instead of failing it. The upgrade bound
# is the tighter of the two on purpose: %postun queues the restart with
# --no-block, so the transaction should return in seconds, and a transaction
# that waits on fips-dns-setup's 30 s interface wait would exceed this.
EXEC_TIMEOUT=${EXEC_TIMEOUT:-120}
DNF_TIMEOUT=${DNF_TIMEOUT:-600}
UPGRADE_DNF_TIMEOUT=${UPGRADE_DNF_TIMEOUT:-120}
UPGRADE_TRANSACTION_CEILING=${UPGRADE_TRANSACTION_CEILING:-45}

# The test-time dnf calls (install, erase, upgrade) take nothing from a
# repository: every repository in the runtime images is disabled, and
# boot_scenario checks that none is enabled. So the install resolves the
# package's requirements against the packages the image already holds, and a
# requirement the image lacks fails it with "nothing provides", which is the
# signal to add the package to the image's recipe and refresh it.

ALL_SCENARIOS="almalinux9 fedora no-resolver upgrade"

log()  { echo "=== $*"; }
pass() { echo "  PASS: $*"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $*"; FAIL=$((FAIL + 1)); }
skip() { echo "  SKIP: $*"; SKIP=$((SKIP + 1)); }

# The bounds testing/lib/systemd-scenario.sh reads, with deb-install's values,
# so the two suites boot, start and time out the same way. EXEC_TIMEOUT is set
# above.
BOOT_TIMEOUT=30
SERVICE_TIMEOUT=20
DAEMON_TIMEOUT=15
UNIT_START_TIMEOUT=30

# Build the artifact the release publishes, or take one from --rpm.
#
# Not `make rpm`: that path builds the .deb and packages it in one call, and
# the release workflow instead recovers the binaries from a .deb it already
# has and calls build-rpm-container.sh --no-build over them. This reproduces
# the second, and asserts the script's own exit status, because a package that
# builds and then reports failure is exactly what that path shipped before.
build_rpm() {
    if [ -n "$RPM_PATH" ]; then
        [ -f "$RPM_PATH" ] || { fail "no package at $RPM_PATH"; return 1; }
        log "Using the package given on the command line: $(basename "$RPM_PATH")"
        # make_next_package repacks whatever is in bin/, and recovers the
        # binaries from this package only when bin/ is empty. Left over from an
        # earlier run, they would be that run's binaries, not this package's.
        rm -rf "${CACHE_DIR:?}/bin"
        return 0
    fi

    mkdir -p "$CACHE_DIR"
    local deb_dir="$CACHE_DIR/deb" bin_dir="$CACHE_DIR/bin" rpm_dir="$CACHE_DIR/rpm"

    # Take the given .deb aside before the cache is cleared, in case the
    # caller pointed at one inside it.
    local given=""
    if [ -n "$DEB_PATH" ]; then
        [ -f "$DEB_PATH" ] || { fail "no .deb at $DEB_PATH"; return 1; }
        given=$(mktemp "$CACHE_DIR/given.XXXXXX.deb")
        cp "$DEB_PATH" "$given"
    fi

    rm -rf "$deb_dir" "$bin_dir" "$rpm_dir"
    mkdir -p "$deb_dir" "$bin_dir" "$rpm_dir"

    local deb
    if [ -n "$given" ]; then
        log "Packaging the binaries from the given .deb: $(basename "$DEB_PATH")"
        mv "$given" "$deb_dir/$(basename "$DEB_PATH")"
        deb="$deb_dir/$(basename "$DEB_PATH")"
    else
        log "Building the .deb in the pinned container (its binaries are what the RPM packages)"
        deb=$("$REPO_ROOT/packaging/debian/build-deb-container.sh" --output-dir "$deb_dir" | tail -n 1)
        if [ -z "$deb" ] || [ ! -f "$deb" ]; then
            fail "the Debian container build did not produce a package"
            return 1
        fi
    fi

    # dpkg-deb is not necessarily on the host, so unpack in a container. Not
    # the Debian *builder* image: that one is built locally and never pushed,
    # so it exists only on the runner that built the package, and a CI leg that
    # was handed the .deb as an artifact cannot pull it. Every Debian-family
    # base image carries dpkg-deb, and FIPS_BUILD_IMAGE is one that any runner
    # can pull. Pulled first by pull_pinned, which retries the pull and bounds
    # each attempt: the implicit pull of a `docker run` does neither. With the
    # tools image and the three runtime images, it is one of the five pulls
    # that are the suite's only network use.
    if ! pull_pinned "$FIPS_BUILD_IMAGE"; then
        fail "could not pull $FIPS_BUILD_IMAGE to recover the binaries from the .deb"
        return 1
    fi
    if ! docker run --rm "${CI_LABELS[@]}" \
        -v "$deb_dir":/deb:ro -v "$bin_dir":/bin-out \
        -e "HOST_UID=$(id -u)" -e "HOST_GID=$(id -g)" \
        "$FIPS_BUILD_IMAGE" bash -euo pipefail -c '
            unpack=$(mktemp -d) # mount-tmpdir: runs inside the container, never mounted
            dpkg-deb -x /deb/*.deb "$unpack"
            for binary in fips fipsctl fipstop fips-gateway; do
                install -m 0755 "$unpack/usr/bin/$binary" "/bin-out/$binary"
            done
            chown "$HOST_UID:$HOST_GID" /bin-out/*
        ' >&2; then
        fail "could not recover the binaries from the .deb"
        return 1
    fi

    log "Packaging them with --no-build, the path the release workflow takes"
    local rc=0 out
    out=$("$REPO_ROOT/packaging/rpm/build-rpm-container.sh" \
        --no-build --bin-dir "$bin_dir" --output-dir "$rpm_dir") || rc=$?
    if [ "$rc" -ne 0 ]; then
        fail "build-rpm-container.sh --no-build exited $rc"
        return 1
    fi
    pass "build-rpm-container.sh --no-build exited 0"

    RPM_PATH=$(echo "$out" | tail -n 1)
    if [ -z "$RPM_PATH" ] || [ ! -f "$RPM_PATH" ]; then
        fail "the build did not name a package it produced ('$RPM_PATH')"
        return 1
    fi
    pass "release path produced $(basename "$RPM_PATH")"

    # --features has to reach cargo, and on this path nothing compiles, so the
    # script must refuse rather than mark a Release it cannot back up.
    if "$REPO_ROOT/packaging/rpm/build-rpm-container.sh" \
        --no-build --bin-dir "$bin_dir" --features profiling \
        --output-dir "$rpm_dir" >/dev/null 2>&1; then
        fail "--features was accepted with --no-build"
    else
        pass "--features refused with --no-build"
    fi
    return 0
}

# Record whether <path> is absent in the container, as <absent_msg> or
# <present_msg>. `test -e` exits 1 for a missing path; anything else is
# cexec's own failure (a timeout, a container gone), which is neither, and is
# recorded as one rather than read as the path having been removed.
#
# Args: <name> <path> <absent_msg> <present_msg>. Returns 0 only if absent.
check_absent() {
    local name="$1" path="$2" absent_msg="$3" present_msg="$4" rc=0
    cexec "$name" test -e "$path" || rc=$?
    case "$rc" in
        1) pass "$absent_msg"; return 0 ;;
        0) fail "$present_msg" ;;
        *) fail "could not check for $path (exit $rc)" ;;
    esac
    return 1
}

# Build a scenario's per-run image FROM its prebuilt runtime image BASE_REF,
# with the package staged under /opt -- systemd mounts a fresh /tmp during
# boot, which would wipe a package copied there. Nothing in it reaches a
# network: the base already holds every package the scenario needs. Under
# local CI the image carries the run's label, so the end-of-run reap removes
# it if the scenario never does.
build_runtime_image() {
    local image="$1" base_ref="$2"
    local rpm_basename
    rpm_basename=$(basename "$RPM_PATH")

    local run_label=""
    if [ -n "${FIPS_CI_RUN_ID:-}" ]; then
        run_label="LABEL com.corganlabs.fips-ci=1 com.corganlabs.fips-ci.run=${FIPS_CI_RUN_ID}"
    fi

    mkdir -p "$CACHE_DIR"
    cp "$RPM_PATH" "$CACHE_DIR/rpm-for-image"
    build_image "$image" "$(cat <<DOCKERFILE
FROM ${base_ref}
COPY testing/rpm-install/.cache/rpm-for-image /opt/fips-rpm/${rpm_basename}
${run_label}
CMD ["/usr/sbin/init"]
DOCKERFILE
    )"
    local rc=$?
    rm -f "$CACHE_DIR/rpm-for-image"
    return $rc
}

# The images the chosen scenarios run on, by image id, as fetch_images left
# them.
declare -A IMAGE_REF=()

# Fetch, once each and before any scenario starts, every image the scenarios
# SCENARIO... run on, into IMAGE_REF; stop at the first that fails.
#
# images.sh --fetch resolves the pin (or a candidate, on a hand run that asks
# for one), pulls it with each attempt bounded, checks that its recipe label
# is the recipe's hash, and logs "<ref> -> <image id>". Fetched here rather
# than per scenario, a stalled pull costs the run one pull_pinned bound: per
# scenario, each scenario using the stalled image would wait it out again,
# past the outer timeouts, which allow for one. The tools image is fetched for
# the upgrade, whose make_next_package unpacks a --rpm package in it; on a run
# that built its own package it is present already and costs nothing.
fetch_images() {
    local scenario id ids=()
    for scenario in "$@"; do
        case "$scenario" in
            almalinux9) ids+=(el9) ;;
            fedora) ids+=(fedora44) ;;
            no-resolver) ids+=(el9-bare) ;;
            upgrade) ids+=(el9 tools) ;;
        esac
    done
    for id in "${ids[@]}"; do
        [ -n "${IMAGE_REF[$id]:-}" ] && continue
        log "Fetching the $id image"
        if ! IMAGE_REF[$id]=$("$IMAGES" --fetch "$id"); then
            fail "could not resolve, pull or verify the $id image (above)"
            return 1
        fi
    done
    return 0
}

# Boot a scenario's container on the prebuilt image ID (el9, el9-bare or
# fedora44), fetched by fetch_images, with the package staged inside it. Once
# the container is up, no repository may be enabled in it: the image's offline
# property is what keeps every test-time dnf call off the mirrors.
boot_scenario() {
    local name="$1" image="$2" id="$3"

    local base_ref="${IMAGE_REF[$id]:-}"
    if [ -z "$base_ref" ]; then
        fail "the $id runtime image was not fetched"
        return 1
    fi
    if ! build_runtime_image "$image" "$base_ref"; then
        fail "runtime image build failed for $base_ref"
        return 1
    fi

    start_systemd_container_with_tun "$name" "$image"
    if ! wait_for_systemd "$name"; then
        fail "systemd did not boot in $name; the checks below would read an unstarted system"
        return 1
    fi

    local repos rc=0
    repos=$(cexec "$name" dnf -q repolist --enabled 2>&1) || rc=$?
    if [ "$rc" -ne 0 ] || [ -n "$repos" ]; then
        fail "the $id image must have no repository enabled; dnf repolist --enabled (exit $rc): ${repos//$'\n'/ | }"
        return 1
    fi
    pass "no repository enabled in the $id image"
    return 0
}

# End a scenario: remove its container and its image. The image tag is this
# run's own, so nothing else will remove it, and a scenario image holds a
# package nobody needs once the scenario is over.
end_scenario() {
    local name="$1" image="$2"
    cleanup_container "$name"
    docker rmi "$image" >/dev/null 2>&1 || true
    return 0
}

# Install the staged package. Bounded: an install that blocks in a scriptlet is
# one of the things this suite is here to catch.
install_package() {
    local name="$1"
    local rpm_basename
    rpm_basename=$(basename "$RPM_PATH")

    log "Installing (dnf install /opt/fips-rpm/${rpm_basename})"
    local rc=0 out start=$SECONDS
    out=$(timeout "$DNF_TIMEOUT" docker exec -w /opt/fips-rpm "$name" \
        dnf install -y --setopt=install_weak_deps=False "./${rpm_basename}" 2>&1) || rc=$?
    echo "  install took $((SECONDS - start))s"
    if [ "$rc" -ne 0 ]; then
        fail "dnf install exited $rc"
        echo "$out" | tail -20
        return 1
    fi
    pass "dnf install completed"
    return 0
}

# What the package put on disk, and in what state, before anything is started.
check_installed_state() {
    local name="$1"

    local installed
    installed=$(cexec "$name" rpm -q fips-mesh 2>/dev/null)
    if [ -n "$installed" ]; then
        pass "package installed: $installed"
    else
        fail "rpm -q fips-mesh found nothing"
        return 1
    fi

    if cexec "$name" getent group fips >/dev/null 2>&1; then
        pass "fips group created by %post"
    else
        fail "fips group missing"
    fi

    local config_mode
    config_mode=$(cexec "$name" stat -c '%a %U:%G' /etc/fips/fips.yaml 2>/dev/null)
    if [ "$config_mode" = "600 root:root" ]; then
        pass "/etc/fips/fips.yaml seeded (600 root:root)"
    else
        fail "/etc/fips/fips.yaml wrong or missing: '$config_mode' (expected '600 root:root')"
    fi

    # Seeded, not shipped: rpm must not own it, or an erase would take the
    # operator's configuration -- and their identity keys sit beside it.
    # Matched on rpm's message, not its exit status: rpm -qf also fails for a
    # missing file, and cexec for a timeout, and neither means "not owned".
    local owner rc=0
    owner=$(cexec "$name" env LC_ALL=C rpm -qf /etc/fips/fips.yaml 2>&1) || rc=$?
    if grep -q 'is not owned by any package' <<<"$owner"; then
        pass "/etc/fips/fips.yaml is seeded, not owned by the package"
    elif [ "$rc" -eq 0 ]; then
        fail "/etc/fips/fips.yaml is owned by the package ($owner)"
    else
        fail "could not tell who owns /etc/fips/fips.yaml (exit $rc): $owner"
    fi

    # hosts and fips.nft are the opposite: owned, and %config(noreplace). rpm -qc
    # lists every %config file, noreplace or not, so read the file flags: c is
    # %config, n is noreplace.
    local fileflags marked=0 f flags
    if ! fileflags=$(cexec "$name" rpm -q --qf '[%{FILEFLAGS:fflags} %{FILENAMES}\n]' fips-mesh 2>&1); then
        fail "could not read the package's file flags: $fileflags"
    else
        for f in /etc/fips/hosts /etc/fips/fips.nft; do
            flags=$(awk -v f="$f" '$2 == f { print $1 }' <<<"$fileflags")
            if [[ "$flags" == *c* && "$flags" == *n* ]]; then
                marked=$((marked + 1))
            else
                fail "$f is not %config(noreplace) (flags '$flags')"
            fi
        done
    fi
    [ "$marked" -eq 2 ] && pass "hosts and fips.nft are %config(noreplace)"

    if cexec "$name" test -d /etc/fips/fips.d; then
        local dropin_mode
        dropin_mode=$(cexec "$name" stat -c '%a %U:%G' /etc/fips/fips.d 2>/dev/null)
        if [ "$dropin_mode" = "755 root:root" ]; then
            pass "/etc/fips/fips.d/ drop-in dir present (755 root:root)"
        else
            fail "/etc/fips/fips.d/ wrong mode/owner: '$dropin_mode'"
        fi
    else
        fail "/etc/fips/fips.d/ missing"
    fi

    # Enabled and not started, which is where the RPM follows the .deb: the
    # install transaction must not bring a resolver rewrite with it.
    local unit state active
    for unit in fips.service fips-dns.service; do
        state=$(cexec "$name" systemctl is-enabled "$unit" 2>/dev/null || true)
        active=$(cexec "$name" systemctl is-active "$unit" 2>/dev/null || true)
        if [ "$state" = "enabled" ] && [ "$active" = "inactive" ]; then
            pass "$unit enabled and not started by the install"
        else
            fail "$unit is '$state'/'$active' (expected 'enabled'/'inactive')"
        fi
    done

    for unit in fips-firewall.service fips-gateway.service; do
        state=$(cexec "$name" systemctl is-enabled "$unit" 2>/dev/null || true)
        if [ "$state" = "disabled" ]; then
            pass "$unit disabled by default (opt-in)"
        else
            fail "$unit is '$state' (expected 'disabled')"
        fi
    done
    return 0
}

# Start the units the way an operator would, and report the daemon's npub.
start_and_identify() {
    local name="$1"

    start_unit "$name" fips.service || true
    start_unit_queued "$name" fips-dns.service || true

    if wait_for_service_active "$name" fips.service; then
        pass "fips.service active after explicit start"
    else
        fail "fips.service did not become active in ${SERVICE_TIMEOUT}s"
        echo "  --- fips.service status ---"
        cexec "$name" systemctl status fips.service --no-pager 2>&1 | tail -20
        return 1
    fi

    # The daemon hands /run/fips to the fips group once its control socket is
    # up, which is after the unit reports active, so poll rather than read it
    # once -- deb-install checks it only after the DNS listener has appeared,
    # for the same reason.
    local runtime_access="" _
    for _ in $(seq 1 "$DAEMON_TIMEOUT"); do
        runtime_access=$(cexec "$name" stat -c '%a %U:%G' /run/fips 2>/dev/null || true)
        [ "$runtime_access" = "750 root:fips" ] && break
        sleep 1
    done
    if [ "$runtime_access" = "750 root:fips" ]; then
        pass "/run/fips is 750 root:fips, so group members can reach the control socket"
    else
        fail "/run/fips wrong: '$runtime_access' (expected '750 root:fips')"
    fi

    NPUB=$(cexec "$name" fipsctl show status 2>/dev/null | grep -oE 'npub1[a-z0-9]+' | head -1)
    if [ -z "$NPUB" ]; then
        fail "could not read an npub from fipsctl show status"
        return 1
    fi
    echo "  daemon npub: $NPUB"
    return 0
}

# The end a user meets: a .fips name resolving through whichever backend
# fips-dns-setup picked.
check_resolution() {
    local name="$1"

    # fips-dns.service was queued, not waited on, and fips-dns-setup writes the
    # backend file only after a resolver restart, so reading it before the
    # oneshot finishes races the setup. RemainAfterExit makes is-active the
    # right test.
    if wait_for_service_active "$name" fips-dns.service; then
        pass "fips-dns.service completed"
    else
        fail "fips-dns.service did not complete in ${SERVICE_TIMEOUT}s"
        cexec "$name" journalctl -u fips-dns.service --no-pager 2>&1 | tail -20
        return
    fi

    local backend ver expected
    backend=$(cexec "$name" cat /run/fips/dns-backend 2>/dev/null || echo "(missing)")
    ver=$(container_systemd_version "$name")
    if [ -n "$ver" ] && [ "$ver" -ge 258 ]; then
        expected="dns-delegate"
    else
        expected="global-drop-in"
    fi
    if [ "$backend" = "$expected" ]; then
        pass "fips-dns.service picked $expected (systemd $ver)"
    else
        fail "expected $expected (systemd $ver), got: $backend"
        cexec "$name" journalctl -u fips-dns.service --no-pager 2>&1 | tail -20
    fi

    sleep 1
    local dig_output
    dig_output=$(cexec "$name" dig +tries=1 +time=3 @127.0.0.53 AAAA "${NPUB}.fips" 2>&1)
    if grep -qE '^[a-zA-Z0-9].*\sAAAA\s+[0-9a-f:]+' <<<"$dig_output"; then
        pass "end-to-end dig @127.0.0.53 returns AAAA"
    else
        fail "end-to-end dig @127.0.0.53 returned no AAAA"
        echo "  --- dig ---"
        echo "$dig_output" | tail -12
        echo "  --- resolved ---"
        cexec "$name" resolvectl status 2>&1 | tail -20 || true
    fi
}

# The four files fips-dns-setup may write outside the package, one per backend.
DNS_ROUTING_FILES="/etc/systemd/resolved.conf.d/fips.conf
/etc/systemd/dns-delegate.d/fips.dns-delegate
/etc/dnsmasq.d/fips.conf
/etc/NetworkManager/dnsmasq.d/fips.conf"

# Erase, which on rpm is the only cleanup there is: there is no purge, so
# whatever survives here survives for ever.
#
# Run with fips-dns.service stopped and all four routing files planted, which is
# the host the %postun erase branch exists for. Stopping fips-dns runs
# fips-dns-teardown, which removes the real backend file; with the unit already
# inactive, %preun's stop runs no teardown, so the planted files are left to
# %postun alone. Erasing with fips-dns active would let the teardown remove the
# backend file first, and the check would pass on files %postun never saw.
check_erase() {
    local name="$1" f

    cexec "$name" systemctl stop fips-dns.service >/dev/null 2>&1
    if cexec "$name" systemctl is-active --quiet fips-dns.service; then
        fail "fips-dns.service still active; the erase would not test the %postun branch"
        return 1
    fi

    local planted=0
    for f in $DNS_ROUTING_FILES; do
        cexec "$name" sh -c "mkdir -p '$(dirname "$f")' && touch '$f'" >/dev/null 2>&1
        if cexec "$name" test -f "$f"; then
            planted=$((planted + 1))
        else
            fail "could not plant $f before the erase"
        fi
    done
    [ "$planted" -eq 4 ] || return 1

    # %postun restarts systemd-resolved when it removes one of resolved's files,
    # so it must come back with a new invocation. InvocationID, as deb-install's
    # remove check uses: every start gets a new one, which a reused PID would
    # not guarantee. The stop above already restarted resolved, as the setup
    # before it did, so clear the start counter: a restart refused by the
    # start limit would read as %postun not restarting it.
    cexec "$name" systemctl reset-failed systemd-resolved >/dev/null 2>&1
    local resolved_before
    resolved_before=$(cexec "$name" systemctl show -p InvocationID --value systemd-resolved 2>/dev/null)
    if [ -z "$resolved_before" ] || ! cexec "$name" systemctl is-active --quiet systemd-resolved; then
        fail "systemd-resolved not running before the erase (InvocationID '$resolved_before')"
        return 1
    fi

    local rc=0 out
    out=$(timeout "$DNF_TIMEOUT" docker exec "$name" dnf remove -y fips-mesh 2>&1) || rc=$?
    if [ "$rc" -ne 0 ]; then
        fail "dnf remove exited $rc"
        echo "$out" | tail -15
        return 1
    fi
    pass "dnf remove completed"

    check_absent "$name" /usr/bin/fips "binaries removed" "/usr/bin/fips survived the erase"

    local unit
    for unit in fips.service fips-dns.service; do
        check_absent "$name" "/usr/lib/systemd/system/$unit" \
            "$unit removed" "$unit survived the erase"
    done

    for f in $DNS_ROUTING_FILES; do
        check_absent "$name" "$f" "%postun removed $f" "$f survived the erase"
    done

    local resolved_after
    resolved_after=$(cexec "$name" systemctl show -p InvocationID --value systemd-resolved 2>/dev/null)
    if [ -n "$resolved_after" ] && [ "$resolved_after" != "$resolved_before" ]; then
        pass "%postun restarted systemd-resolved"
    else
        fail "%postun did not restart systemd-resolved (InvocationID '$resolved_before' -> '$resolved_after')"
        echo "$out" | grep -i 'fips: warning' || true
    fi

    # The other half of having no purge: what must NOT be removed.
    if cexec "$name" test -f /etc/fips/fips.yaml; then
        pass "/etc/fips/fips.yaml kept (an erase must not take the node's identity)"
    else
        fail "/etc/fips/fips.yaml removed by the erase"
    fi
    return 0
}

# --- Scenarios ------------------------------------------------------------

# A distribution with a resolver, which is every install-suite leg on the
# Debian side too: they install systemd-resolved into the runtime image.
_run_install_scenario() {
    local label="$1" id="$2"
    local name="fips-rpm-test-${label}${FIPS_CI_NAME_SUFFIX:-}"
    local image="fips-rpm-test:${label}${FIPS_CI_NAME_SUFFIX:-}"

    log "RPM install: ${label} (image ${id})"
    boot_scenario "$name" "$image" "$id" \
        || { end_scenario "$name" "$image"; return; }

    if install_package "$name"; then
        check_installed_state "$name"
        if start_and_identify "$name"; then
            check_resolution "$name"
        fi
        check_erase "$name"
    fi
    end_scenario "$name" "$image"
}

test_almalinux9() { _run_install_scenario almalinux9 el9; }
test_fedora()     { _run_install_scenario fedora fedora44; }

# A stock EL9 host: no systemd-resolved, no dnsmasq, NetworkManager not
# configured for dnsmasq. No backend applies, and the documented outcome is a
# node that runs with .fips resolution absent -- not a failed unit. This pins
# that, because it is what an operator meets on a default install and nothing
# else in the tree asserts it.
test_no_resolver() {
    local name="fips-rpm-test-no-resolver${FIPS_CI_NAME_SUFFIX:-}"
    local image="fips-rpm-test:no-resolver${FIPS_CI_NAME_SUFFIX:-}"

    log "RPM install: no resolver backend available (image el9-bare)"
    boot_scenario "$name" "$image" el9-bare \
        || { end_scenario "$name" "$image"; return; }

    if install_package "$name"; then
        start_unit "$name" fips.service || true
        start_unit_queued "$name" fips-dns.service || true

        if wait_for_service_active "$name" fips.service; then
            pass "fips.service active without any resolver backend"
        else
            fail "fips.service did not start"
        fi

        # Type=oneshot + RemainAfterExit=yes + `exit 0` on the last branch, so
        # the unit settles active even though it configured nothing.
        if wait_for_service_active "$name" fips-dns.service; then
            pass "fips-dns.service reports active (exited) with nothing configured"
        else
            fail "fips-dns.service is '$(cexec "$name" systemctl is-active fips-dns.service 2>/dev/null)' (expected 'active')"
        fi

        local backend
        backend=$(cexec "$name" cat /run/fips/dns-backend 2>/dev/null || echo "(missing)")
        if [ "$backend" = "none" ]; then
            pass "saved backend is 'none'"
        else
            fail "saved backend is '$backend' (expected 'none')"
        fi

        # Captured before matching: under pipefail, grep -q exiting at its
        # match can kill the writer with SIGPIPE and turn the match into a miss.
        local journal
        journal=$(cexec "$name" journalctl -u fips-dns.service --no-pager 2>&1)
        if grep -q "No supported DNS resolver detected" <<<"$journal"; then
            pass "journal carries the no-resolver warning"
        else
            fail "no-resolver warning missing from the journal"
        fi

        # Nothing configured means nothing written.
        local f
        for f in $DNS_ROUTING_FILES; do
            check_absent "$name" "$f" "$f not written" \
                "$f was written with no backend detected"
        done

        # The mesh itself is unaffected, which is the point of calling this
        # documented rather than broken.
        if cexec "$name" ip link show fips0 >/dev/null 2>&1; then
            pass "fips0 is up: the node works, only .fips names do not resolve"
        else
            fail "fips0 missing"
        fi
    fi
    end_scenario "$name" "$image"
}

# The package this run built, repacked at a higher Release from the same
# binaries, so the upgrade runs this tree's scriptlets without a second
# compile. With --rpm, the binaries are taken back out of the given package.
make_next_package() {
    local bin_dir="$CACHE_DIR/bin" next_dir="$CACHE_DIR/next"
    rm -rf "$next_dir"
    mkdir -p "$next_dir" "$bin_dir"

    # rpm, rpm2cpio and cpio are in the packaging tools image; the host may
    # have none of them.
    local tools="${IMAGE_REF[tools]:-}"
    if [ -z "$tools" ]; then
        fail "the packaging tools image was not fetched, so $(basename "$RPM_PATH") cannot be read"
        return 1
    fi

    if [ ! -x "$bin_dir/fips" ]; then
        if ! docker run --rm "${CI_LABELS[@]}" \
            -v "$(dirname "$RPM_PATH")":/rpm:ro -v "$bin_dir":/bin-out \
            -e "HOST_UID=$(id -u)" -e "HOST_GID=$(id -g)" \
            "$tools" bash -euo pipefail -c "
                cd \$(mktemp -d) # mount-tmpdir: runs inside the container, never mounted
                rpm2cpio /rpm/$(basename "$RPM_PATH") | cpio -idm --quiet
                for binary in fips fipsctl fipstop fips-gateway; do
                    install -m 0755 usr/bin/\$binary /bin-out/\$binary
                done
                chown \"\$HOST_UID:\$HOST_GID\" /bin-out/*
            " >&2; then
            fail "could not recover the binaries from $(basename "$RPM_PATH") for the upgrade"
            return 1
        fi
    fi

    # The version comes from the package: a release candidate's Cargo.toml
    # version holds a "-", which rpm takes as the start of the Release.
    # Release 999 sorts above any dev Release (0.dev...), any release
    # candidate's (rc...) and any tag's 1.
    local version rc=0
    version=$(docker run --rm "${CI_LABELS[@]}" -v "$(dirname "$RPM_PATH")":/rpm:ro "$tools" \
        rpm -qp --queryformat '%{VERSION}' "/rpm/$(basename "$RPM_PATH")") || rc=$?
    if [ "$rc" -ne 0 ] || [ -z "$version" ]; then
        fail "could not read the version of $(basename "$RPM_PATH") (exit $rc)"
        return 1
    fi
    NEXT_RPM=$("$REPO_ROOT/packaging/rpm/build-rpm-container.sh" \
        --no-build --bin-dir "$bin_dir" --version "${version}-999" \
        --output-dir "$next_dir") || rc=$?
    NEXT_RPM=$(tail -n 1 <<<"$NEXT_RPM")
    if [ "$rc" -ne 0 ] || [ -z "$NEXT_RPM" ] || [ ! -f "$NEXT_RPM" ]; then
        fail "could not build the higher-Release package for the upgrade (exit $rc)"
        return 1
    fi
    return 0
}

# A running daemon upgraded in place. %postun of the *old* package is what
# restarts it, so this is also the check that the first published RPM gets it
# right: an upgrade is only as good as the scriptlet it upgrades away from.
test_upgrade() {
    local name="fips-rpm-test-upgrade${FIPS_CI_NAME_SUFFIX:-}"
    local image="fips-rpm-test:upgrade${FIPS_CI_NAME_SUFFIX:-}"

    log "RPM upgrade (image el9)"
    make_next_package || return
    boot_scenario "$name" "$image" el9 \
        || { end_scenario "$name" "$image"; return; }
    install_package "$name" || { end_scenario "$name" "$image"; return; }

    start_unit "$name" fips.service || true
    if ! wait_for_service_active "$name" fips.service; then
        fail "fips.service did not start before the upgrade"
        end_scenario "$name" "$image"
        return
    fi
    # Both PIDs must be real before they are compared: an empty or 0 one, from a
    # failed systemctl show or a daemon not running, differs from anything and
    # would read as a restart.
    local pid_before
    pid_before=$(cexec "$name" systemctl show fips.service -p MainPID --value 2>/dev/null)
    if [ -z "$pid_before" ] || [ "$pid_before" = "0" ]; then
        fail "could not read the daemon's MainPID before the upgrade ('$pid_before')"
        end_scenario "$name" "$image"
        return
    fi

    # The timing check below only bites when the restart is slow, which a
    # healthy daemon's is not: a blocking try-restart of a daemon that comes
    # straight back finishes in seconds too. What makes the transaction safe
    # is the --no-block in the scriptlet that runs on upgrade -- the installed
    # package's %postun -- so assert that directly.
    # Captured before matching, as the journal check above is.
    local scripts
    scripts=$(cexec "$name" rpm -q --scripts fips-mesh 2>/dev/null)
    if grep -q 'systemctl --no-block try-restart' <<<"$scripts"; then
        pass "installed %postun queues the restart (--no-block)"
    else
        fail "installed %postun does not queue the restart with --no-block"
    fi

    # An operator's edit, which must survive.
    cexec "$name" sh -c 'echo "# operator edit" >> /etc/fips/fips.yaml'

    local next_basename
    next_basename=$(basename "$NEXT_RPM")
    timeout "$EXEC_TIMEOUT" docker cp "$NEXT_RPM" "$name:/opt/fips-rpm/$next_basename"

    local rc=0 out start=$SECONDS secs
    out=$(timeout "$UPGRADE_DNF_TIMEOUT" docker exec -w /opt/fips-rpm "$name" \
        dnf upgrade -y --setopt=install_weak_deps=False "./$next_basename" 2>&1) || rc=$?
    secs=$((SECONDS - start))
    echo "  upgrade took ${secs}s"
    if [ "$rc" -ne 0 ]; then
        fail "dnf upgrade exited $rc"
        echo "$out" | tail -15
        end_scenario "$name" "$image"
        return
    fi
    pass "dnf upgrade completed"

    # The restart is queued with --no-block; a transaction that waits on it
    # would take at least fips-dns-setup's interface wait.
    if [ "$secs" -le "$UPGRADE_TRANSACTION_CEILING" ]; then
        pass "upgrade transaction did not wait on the restart (${secs}s)"
    else
        fail "upgrade transaction took ${secs}s (ceiling ${UPGRADE_TRANSACTION_CEILING}s)"
    fi

    # The queued restart lands after dnf returns.
    local pid_after="" _
    for _ in $(seq 1 30); do
        pid_after=$(cexec "$name" systemctl show fips.service -p MainPID --value 2>/dev/null)
        if [ -n "$pid_after" ] && [ "$pid_after" != "0" ] && [ "$pid_after" != "$pid_before" ]; then
            break
        fi
        sleep 1
    done
    if [ -n "$pid_after" ] && [ "$pid_after" != "0" ] && [ "$pid_after" != "$pid_before" ]; then
        pass "daemon restarted onto the new package (MainPID $pid_before -> $pid_after)"
    else
        fail "daemon was not restarted (MainPID $pid_before -> $pid_after)"
    fi

    local gw
    gw=$(cexec "$name" systemctl is-enabled fips-gateway.service 2>/dev/null || true)
    if [ "$gw" = "disabled" ]; then
        pass "fips-gateway not opted in by the upgrade"
    else
        fail "fips-gateway is '$gw' after the upgrade (expected 'disabled')"
    fi

    if cexec "$name" grep -q "^# operator edit" /etc/fips/fips.yaml; then
        pass "operator edit to fips.yaml survived the upgrade"
    else
        fail "operator edit to fips.yaml lost in the upgrade"
    fi

    if cexec "$name" sh -c 'ls /etc/fips/*.rpmnew /etc/fips/*.rpmsave' >/dev/null 2>&1; then
        fail "the upgrade left .rpmnew or .rpmsave files in /etc/fips"
    else
        pass "no .rpmnew or .rpmsave left in /etc/fips"
    fi
    end_scenario "$name" "$image"
}

# --- Main -----------------------------------------------------------------

SCENARIOS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --rpm) RPM_PATH="$(cd "$(dirname "${2:?missing value for --rpm}")" && pwd)/$(basename "$2")"; shift 2 ;;
        --deb) DEB_PATH="$(cd "$(dirname "${2:?missing value for --deb}")" && pwd)/$(basename "$2")"; shift 2 ;;
        -h | --help) sed -n '2,35p' "$0"; exit 0 ;;
        *) SCENARIOS+=("$1"); shift ;;
    esac
done
[ ${#SCENARIOS[@]} -eq 0 ] && read -ra SCENARIOS <<<"$ALL_SCENARIOS"

build_rpm || { echo "Results: $PASS passed, $FAIL failed, $SKIP skipped"; exit 1; }
fetch_images "${SCENARIOS[@]}" || { echo "Results: $PASS passed, $FAIL failed, $SKIP skipped"; exit 1; }

for scenario in "${SCENARIOS[@]}"; do
    case "$scenario" in
        almalinux9) test_almalinux9 ;;
        fedora) test_fedora ;;
        no-resolver) test_no_resolver ;;
        upgrade) test_upgrade ;;
        *) fail "unknown scenario: $scenario (have: $ALL_SCENARIOS)" ;;
    esac
done

echo ""
echo "Results: $PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
