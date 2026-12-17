#!/bin/bash
# The RPM install suite's prebuilt images: the one place that knows their
# recipes, their pins and how a candidate is built, chosen and checked.
#
# Four images, each a Dockerfile with ARG BASE / FROM ${BASE}:
#
#   id        recipe                                       BASE                  pin
#   el9       testing/rpm-install/images/Dockerfile.el9      ALMALINUX9            RPM_EL9_IMAGE
#   el9-bare  testing/rpm-install/images/Dockerfile.el9-bare ALMALINUX9            RPM_EL9_BARE_IMAGE
#   fedora44  testing/rpm-install/images/Dockerfile.fedora44 FEDORA44              RPM_FEDORA44_IMAGE
#   tools     packaging/rpm/Dockerfile.tools                 FIPS_RPM_BUILD_IMAGE  FIPS_RPM_TOOLS_IMAGE
#
# The three runtime pins are in testing/base-images.env and the tools pin in
# packaging/build-floor.env, which also hold the BASE pins. A pin is
#   ghcr.io/jmcorgan/fips-rpm-images:<id>-<hash>-<YYYYMMDD>-<run>@sha256:<digest>
# where <hash> is the recipe hash: the first 12 hex digits of the SHA-256 of
# the recipe's bytes followed by its BASE pin's value. The date and the refresh
# run's number make every tag unique, so a tag never moves.
#
# Usage: images.sh [--root DIR] MODE
#   --check             Static. Runs the resolver's planted cases, then
#                       compares each pin's recipe hash with the recipe's
#                       own. Exit 1 when a pin is missing, malformed or a
#                       placeholder, or when a recipe or its BASE moved
#                       without a refresh; exit 2 when the planted cases did
#                       not behave. testing/check-base-pins.sh runs it.
#   --hash ID           Print <id>-<hash>, the value of the image's
#                       org.corganlabs.fips.rpm-image label.
#   --resolve ID        Print the image to use: the pin, or a candidate named
#                       by FIPS_RPM_IMAGE_<ID> (below). Exit 1 when refused.
#   --fetch ID          --resolve, then pull_pinned (testing/lib/image-build.sh),
#                       then check the image's rpm-image label against
#                       --hash, and log "<ref> -> <image id>" on stderr. Prints
#                       the ref. What test.sh and build-rpm-container.sh call.
#   --build ID [--tag REF]
#                       Build a local candidate (default tag
#                       fips-rpm-candidate/<id>:<id>-<hash>), check each of the
#                       recipe's PACKAGES is installed and that no repository
#                       is enabled, and print its ref.
#   --describe ID       Print, as key=value lines, what the refresh workflow
#                       needs to know of an image without reading this tree:
#                       recipe_id (<id>-<hash>), local (the --build tag),
#                       dest (the registry tag without its date and run),
#                       pin_var and arches.
#   --packages REF      Print the image's /usr/share/fips-ci/packages.txt.
#   --compare A.rpm B.rpm
#                       Compare two packages' scriptlets, requires, provides,
#                       and file list with modes, owners and flags, in the
#                       resolved tools image. Exit 1 on any difference, which
#                       it prints.
#   --apply FILE        Rewrite the pin lines from FILE, which holds lines in
#                       the env files' own form (VAR="value"), then read them
#                       back and check each equals FILE's value and passes
#                       --check. Exit 1 otherwise.
#   --print-pins        Print the four pin lines as they are now.
# --root DIR reads the recipes and the two env files under DIR instead of this
# tree; check-base-pins.sh uses it for its planted fixture.
#
# Candidates. A locally built image has no repository digest, so no pin can
# name it. FIPS_RPM_IMAGE_<ID> (EL9, EL9_BARE, FEDORA44, TOOLS) names one
# instead, read after the pins, so sourcing the env files cannot overwrite
# it. It is honoured only with FIPS_RPM_CANDIDATE=1, and then prints a
# "CANDIDATE RUN: not a CI verdict" banner. It is refused, and the caller's
# setup goes red, without FIPS_RPM_CANDIDATE=1, whenever FIPS_CI_RUN_ID is set
# (local CI and the self-hosted CI runner), and on GitHub Actions in any workflow
# but .github/workflows/rpm-images.yml. No CI gate can stand on an unpinned
# image.
#
# Every docker run here carries CI_LABELS and mounts nothing but directories
# made with shared_tmpdir.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
# shellcheck source=SCRIPTDIR/../../lib/image-build.sh
source "$REPO_ROOT/testing/lib/image-build.sh"

ROOT="$REPO_ROOT"
REGISTRY_REPO="ghcr.io/jmcorgan/fips-rpm-images"
IDS=(el9 el9-bare fedora44 tools)
REFRESH_WORKFLOW=".github/workflows/rpm-images.yml"
LABEL_KEY="org.corganlabs.fips.rpm-image"
PIN_RE='^ghcr\.io/jmcorgan/fips-rpm-images:([a-z0-9-]+)-([0-9a-f]{12})-([0-9]{8})-([0-9]+)@sha256:([0-9a-f]{64})$'

say() { echo "images: $*" >&2; }

# The recipe, BASE variable, pin variable, pin file and override variable of
# an image id. Each returns 1 for an unknown id.
recipe_of() {
    case "$1" in
        el9 | el9-bare | fedora44) echo "testing/rpm-install/images/Dockerfile.$1" ;;
        tools) echo "packaging/rpm/Dockerfile.tools" ;;
        *) return 1 ;;
    esac
}
base_var() {
    case "$1" in
        el9 | el9-bare) echo ALMALINUX9 ;;
        fedora44) echo FEDORA44 ;;
        tools) echo FIPS_RPM_BUILD_IMAGE ;;
        *) return 1 ;;
    esac
}
pin_var() {
    case "$1" in
        el9) echo RPM_EL9_IMAGE ;;
        el9-bare) echo RPM_EL9_BARE_IMAGE ;;
        fedora44) echo RPM_FEDORA44_IMAGE ;;
        tools) echo FIPS_RPM_TOOLS_IMAGE ;;
        *) return 1 ;;
    esac
}
pin_file() {
    case "$1" in
        el9 | el9-bare | fedora44) echo "testing/base-images.env" ;;
        tools) echo "packaging/build-floor.env" ;;
        *) return 1 ;;
    esac
}
override_var() {
    local u="${1^^}"
    echo "FIPS_RPM_IMAGE_${u//-/_}"
    return 0
}

known_id() {
    recipe_of "$1" >/dev/null 2>&1 || {
        say "unknown image id '$1' (have: ${IDS[*]})"
        return 1
    }
}

# Source the two env files under ROOT. The override variables are not in them,
# so a caller's FIPS_RPM_IMAGE_* survives this.
load_pins() {
    local f
    for f in testing/base-images.env packaging/build-floor.env; do
        [ -f "$ROOT/$f" ] || {
            say "$ROOT/$f is missing"
            return 2
        }
        # shellcheck disable=SC1090  # one of the two env files above
        source "$ROOT/$f" || return 2
    done
}

# The recipe hash of ID, from the recipe's bytes and its BASE pin's value.
recipe_hash() {
    local id="$1" recipe base
    recipe="$ROOT/$(recipe_of "$id")" || return 2
    base=$(base_var "$id") || return 2
    [ -f "$recipe" ] || {
        say "recipe $recipe is missing"
        return 2
    }
    [ -n "${!base:-}" ] || {
        say "$base, the BASE of $id, is not set"
        return 2
    }
    { cat "$recipe"; printf '%s' "${!base}"; } | sha256sum | cut -c1-12
}

# The recipe's PACKAGES, from its ARG PACKAGES="..." line.
recipe_packages() {
    sed -n 's/^ARG PACKAGES="\([^"]*\)"$/\1/p' "$ROOT/$(recipe_of "$1")"
}

# Print what is wrong with ID's pin, if anything; return 1 if something is.
check_pin() {
    local id="$1" var val want
    var=$(pin_var "$id")
    val="${!var:-}"
    if [ -z "$val" ]; then
        echo "$var is not set in $(pin_file "$id")"
        return 1
    fi
    if ! [[ "$val" =~ $PIN_RE ]]; then
        echo "$var is not a pin ('$val'): a placeholder until the refresh workflow has built the image and its pin is applied (images.sh --apply)"
        return 1
    fi
    if [ "${BASH_REMATCH[1]}" != "$id" ]; then
        echo "$var names image '${BASH_REMATCH[1]}', not '$id'"
        return 1
    fi
    want=$(recipe_hash "$id") || return 1
    if [ "${BASH_REMATCH[2]}" != "$want" ]; then
        echo "$var was built from recipe hash ${BASH_REMATCH[2]}, but $(recipe_of "$id") with $(base_var "$id") hashes to $want now: the recipe or its base moved without a refresh (testing/rpm-install/images/README.md)"
        return 1
    fi
    return 0
}

# Print the image ID should run on, given its pin PIN and the environment;
# return 1, saying why, when that is refused.
resolve_ref() {
    local id="$1" pin="$2" ovar ov
    ovar=$(override_var "$id")
    ov="${!ovar:-}"
    if [ -n "$ov" ]; then
        if [ -n "${FIPS_CI_RUN_ID:-}" ]; then
            say "$ovar=$ov refused: FIPS_CI_RUN_ID is set, and no CI verdict may stand on an unpinned image"
            return 1
        fi
        if [ "${GITHUB_ACTIONS:-}" = true ] \
            && [[ "${GITHUB_WORKFLOW_REF:-}" != */"$REFRESH_WORKFLOW"@* ]]; then
            say "$ovar=$ov refused: this GitHub workflow (${GITHUB_WORKFLOW_REF:-unknown}) is not the refresh workflow, $REFRESH_WORKFLOW"
            return 1
        fi
        if [ "${FIPS_RPM_CANDIDATE:-}" != 1 ]; then
            say "$ovar=$ov refused: set FIPS_RPM_CANDIDATE=1 as well to run on a candidate image"
            return 1
        fi
        say "CANDIDATE RUN: not a CI verdict: $id is $ov, not its pin"
        echo "$ov"
        return 0
    fi
    if ! [[ "$pin" =~ $PIN_RE ]]; then
        say "$(pin_var "$id") is not a pin ('$pin'); see testing/rpm-install/images/README.md"
        return 1
    fi
    echo "$pin"
    return 0
}

# The resolver's rules as planted cases, so a resolver that stops honouring one
# fails --check rather than letting a CI run stand on a candidate. Prints each
# case that misbehaved; returns 1 if any did.
planted_cases() {
    local pin cand bad=0
    pin="$REGISTRY_REPO:el9-0123456789ab-20260101-1@sha256:$(printf 'a%.0s' {1..64})"
    cand="fips-rpm-candidate/el9:el9-0123456789ab"
    # name | want status | want output | environment
    local cases=(
        "pin, nothing set|0|$pin|"
        "candidate by hand|0|$cand|FIPS_RPM_IMAGE_EL9=$cand FIPS_RPM_CANDIDATE=1"
        "candidate without FIPS_RPM_CANDIDATE|1||FIPS_RPM_IMAGE_EL9=$cand"
        "candidate under local CI|1||FIPS_RPM_IMAGE_EL9=$cand FIPS_RPM_CANDIDATE=1 FIPS_CI_RUN_ID=run1"
        "candidate in ci.yml|1||FIPS_RPM_IMAGE_EL9=$cand FIPS_RPM_CANDIDATE=1 GITHUB_ACTIONS=true GITHUB_WORKFLOW_REF=o/r/.github/workflows/ci.yml@refs/heads/x"
        "candidate in GitHub with no workflow ref|1||FIPS_RPM_IMAGE_EL9=$cand FIPS_RPM_CANDIDATE=1 GITHUB_ACTIONS=true"
        "candidate in the refresh workflow|0|$cand|FIPS_RPM_IMAGE_EL9=$cand FIPS_RPM_CANDIDATE=1 GITHUB_ACTIONS=true GITHUB_WORKFLOW_REF=o/r/$REFRESH_WORKFLOW@refs/heads/ci/rpm-images"
        "FIPS_RPM_CANDIDATE with no candidate|0|$pin|FIPS_RPM_CANDIDATE=1"
        "placeholder pin|1||PIN=placeholder"
    )
    local c name want_rc want_out envs out rc kv
    for c in "${cases[@]}"; do
        IFS='|' read -r name want_rc want_out envs <<<"$c"
        rc=0
        out=$(
            unset FIPS_RPM_IMAGE_EL9 FIPS_RPM_CANDIDATE FIPS_CI_RUN_ID GITHUB_ACTIONS GITHUB_WORKFLOW_REF
            p="$pin"
            for kv in $envs; do
                if [ "${kv%%=*}" = PIN ]; then
                    p="${kv#PIN=}"
                else
                    export "${kv?}"
                fi
            done
            resolve_ref el9 "$p" 2>/dev/null
        ) || rc=$?
        if [ "$rc" != "$want_rc" ] || [ "$out" != "$want_out" ]; then
            echo "  planted case '$name': exit $rc, printed '$out'; expected exit $want_rc, '$want_out'"
            bad=1
        fi
    done
    return "$bad"
}

mode_check() {
    local bad problems=0 id why
    if ! bad=$(planted_cases); then
        echo "images: the resolver's planted cases did not behave; nothing was checked:" >&2
        echo "$bad" >&2
        return 2
    fi
    load_pins || return 2
    for id in "${IDS[@]}"; do
        if ! why=$(check_pin "$id"); then
            echo "  $(pin_file "$id"): $why"
            problems=$((problems + 1))
        fi
    done
    if [ "$problems" -gt 0 ]; then
        echo "images: $problems RPM image pin(s) do not match their recipes"
        return 1
    fi
    echo "images: every RPM image pin matches its recipe (${IDS[*]})"
    return 0
}

mode_hash() {
    known_id "$1" || return 2
    load_pins || return 2
    local h
    h=$(recipe_hash "$1") || return 2
    echo "$1-$h"
    return 0
}

mode_resolve() {
    known_id "$1" || return 2
    load_pins || return 2
    local var
    var=$(pin_var "$1")
    resolve_ref "$1" "${!var:-}"
}

mode_fetch() {
    local id="$1" ref want label image
    known_id "$id" || return 2
    ref=$(mode_resolve "$id") || return 1
    want=$(mode_hash "$id") || return 2
    if ! pull_pinned "$ref"; then
        say "could not pull $ref"
        return 1
    fi
    label=$(docker image inspect --format "{{ index .Config.Labels \"$LABEL_KEY\" }}" "$ref" 2>/dev/null)
    if [ "$label" != "$want" ]; then
        say "$ref carries $LABEL_KEY='$label', but $(recipe_of "$id") is $want: the pin names an image built from another recipe"
        return 1
    fi
    image=$(docker image inspect --format '{{.Id}}' "$ref" 2>/dev/null)
    say "$id: $ref -> $image"
    echo "$ref"
    return 0
}

mode_build() {
    local id="$1" tag="${2:-}" h base var ctx rc=0 pkgs repos label
    known_id "$id" || return 2
    load_pins || return 2
    h=$(recipe_hash "$id") || return 2
    var=$(base_var "$id")
    base="${!var}"
    [ -n "$tag" ] || tag="fips-rpm-candidate/$id:$id-$h"
    ctx=$(mktemp -d) || return 2 # mount-tmpdir: a build context the docker CLI reads, never mounted
    say "building $id from $(recipe_of "$id") on $base as $tag"
    retry_build "docker build $tag" run_quiet "docker build $tag" \
        docker build --build-arg "BASE=$base" --build-arg "RECIPE_ID=$id-$h" \
        -t "$tag" -f "$ROOT/$(recipe_of "$id")" "$ctx" >&2 || rc=$?
    rm -rf "$ctx"
    [ "$rc" -eq 0 ] || return 1
    read -ra pkgs <<<"$(recipe_packages "$id")"
    if [ "${#pkgs[@]}" -eq 0 ]; then
        say "$(recipe_of "$id") has no ARG PACKAGES line"
        return 1
    fi
    if ! run_quiet "rpm -q in $tag" docker run --rm "${CI_LABELS[@]}" --network none \
        --entrypoint rpm "$tag" -q "${pkgs[@]}"; then
        say "$tag lacks a package its recipe installs (${pkgs[*]})"
        return 1
    fi
    repos=$(docker run --rm "${CI_LABELS[@]}" --network none --entrypoint dnf "$tag" \
        -q repolist --enabled 2>&1) || {
        say "dnf repolist failed in $tag: $repos"
        return 1
    }
    if [ -n "$repos" ]; then
        say "$tag has repositories enabled: $repos"
        return 1
    fi
    label=$(docker image inspect --format "{{ index .Config.Labels \"$LABEL_KEY\" }}" "$tag" 2>/dev/null)
    if [ "$label" != "$id-$h" ]; then
        say "$tag carries $LABEL_KEY='$label', expected '$id-$h'"
        return 1
    fi
    echo "$tag"
}

mode_describe() {
    local id="$1" h
    known_id "$id" || return 2
    load_pins || return 2
    h=$(recipe_hash "$id") || return 2
    echo "id=$id"
    echo "recipe_id=$id-$h"
    echo "local=fips-rpm-candidate/$id:$id-$h"
    echo "dest=$REGISTRY_REPO:$id-$h"
    echo "pin_var=$(pin_var "$id")"
    if [ "$id" = tools ]; then
        echo "arches=amd64 arm64"
    else
        echo "arches=amd64"
    fi
}

mode_packages() {
    docker run --rm "${CI_LABELS[@]}" --network none --entrypoint cat "$1" \
        /usr/share/fips-ci/packages.txt
}

# What rpm reports about a package that a refresh of the tools image could
# change: scriptlets, requires, provides, and each file with its flags, mode
# and owner.
RPM_QUERIES=(
    "--scripts"
    "--requires"
    "--provides"
    "--qf [%{FILEFLAGS:fflags} %{FILEMODES:perms} %{FILEUSERNAME}:%{FILEGROUPNAME} %{FILENAMES}\n]"
)

mode_compare() {
    local a="$1" b="$2" tools dir q args differ=0 da db
    [ -f "$a" ] && [ -f "$b" ] || {
        say "--compare needs two package files"
        return 2
    }
    tools=$(mode_fetch tools) || return 2
    dir=$(shared_tmpdir --sweep "$REPO_ROOT/target" rpm-compare) || return 2
    if ! { cp "$a" "$dir/a.rpm" && cp "$b" "$dir/b.rpm"; }; then
        rm -rf "$dir"
        return 2
    fi
    for q in "${RPM_QUERIES[@]}"; do
        if [[ "$q" == --qf* ]]; then
            args=(--qf "${q#--qf }")
        else
            args=("$q")
        fi
        da=$(docker run --rm "${CI_LABELS[@]}" --network none -v "$dir":/p:ro --entrypoint rpm \
            "$tools" -qp "${args[@]}" /p/a.rpm 2>&1) || { say "rpm -qp $q failed on $a: $da"; differ=2; }
        db=$(docker run --rm "${CI_LABELS[@]}" --network none -v "$dir":/p:ro --entrypoint rpm \
            "$tools" -qp "${args[@]}" /p/b.rpm 2>&1) || { say "rpm -qp $q failed on $b: $db"; differ=2; }
        if [ "$da" != "$db" ]; then
            echo "--- rpm -qp ${q%% *} differs ($a vs $b):"
            diff <(echo "$da") <(echo "$db")
            [ "$differ" -eq 0 ] && differ=1
        fi
    done
    rm -rf "$dir"
    [ "$differ" -eq 0 ] && echo "images: $(basename "$a") and $(basename "$b") agree in scriptlets, requires, provides and files"
    return "$differ"
}

mode_apply() {
    local file="$1" line var val id n=0 bad=0 f tmp
    [ -f "$file" ] || {
        say "--apply: no file $file"
        return 2
    }
    local -A want=()
    while IFS= read -r line || [ -n "$line" ]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        if ! [[ "$line" =~ ^([A-Z0-9_]+)=\"([^\"]*)\"$ ]]; then
            say "--apply: not a pin line: $line"
            return 1
        fi
        var="${BASH_REMATCH[1]}"
        val="${BASH_REMATCH[2]}"
        id=""
        for f in "${IDS[@]}"; do
            [ "$(pin_var "$f")" = "$var" ] && id="$f"
        done
        if [ -z "$id" ]; then
            say "--apply: $var is not an RPM image pin"
            return 1
        fi
        f="$ROOT/$(pin_file "$id")"
        n=$(grep -c "^$var=" "$f")
        if [ "$n" -ne 1 ]; then
            say "--apply: $f has $n lines assigning $var, expected 1"
            return 1
        fi
        tmp=$(mktemp "$f.XXXXXX") || return 2
        awk -v var="$var" -v line="$var=\"$val\"" \
            'index($0, var "=") == 1 { print line; next } { print }' "$f" >"$tmp" \
            && cat "$tmp" >"$f"
        rm -f "$tmp"
        want[$var]="$val"
    done <"$file"
    [ "${#want[@]}" -gt 0 ] || {
        say "--apply: $file holds no pin lines"
        return 1
    }
    # Read back in a fresh shell, from the files alone.
    for var in "${!want[@]}"; do
        val=$(ROOT="$ROOT" VAR="$var" bash -c \
            'source "$ROOT/testing/base-images.env" && source "$ROOT/packaging/build-floor.env" && echo "${!VAR}"')
        if [ "$val" != "${want[$var]}" ]; then
            say "--apply: $var reads back as '$val', not '${want[$var]}'"
            bad=1
        fi
    done
    load_pins || return 2
    for id in "${IDS[@]}"; do
        var=$(pin_var "$id")
        [ -n "${want[$var]:-}" ] || continue
        if ! val=$(check_pin "$id"); then
            say "--apply: $val"
            bad=1
        fi
    done
    [ "$bad" -eq 0 ] && say "applied ${#want[@]} pin(s)"
    return "$bad"
}

mode_print_pins() {
    load_pins || return 2
    local id var
    for id in "${IDS[@]}"; do
        var=$(pin_var "$id")
        echo "$var=\"${!var:-}\""
    done
}

usage() {
    sed -n '2,70p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

main() {
    if [ "${1:-}" = "--root" ]; then
        ROOT="$(cd "${2:?missing value for --root}" && pwd)" || return 2
        shift 2
    fi
    local mode="${1:-}"
    shift || true
    case "$mode" in
        --check) mode_check ;;
        --hash) mode_hash "${1:?missing image id}" ;;
        --resolve) mode_resolve "${1:?missing image id}" ;;
        --fetch) mode_fetch "${1:?missing image id}" ;;
        --build)
            local id="${1:?missing image id}" tag=""
            shift
            if [ "${1:-}" = "--tag" ]; then
                tag="${2:?missing value for --tag}"
            fi
            mode_build "$id" "$tag"
            ;;
        --describe) mode_describe "${1:?missing image id}" ;;
        --packages) mode_packages "${1:?missing image ref}" ;;
        --compare) mode_compare "${1:?missing package}" "${2:?missing package}" ;;
        --apply) mode_apply "${1:?missing pins file}" ;;
        --print-pins) mode_print_pins ;;
        -h | --help) usage ;;
        *)
            usage >&2
            return 2
            ;;
    esac
}

main "$@"
