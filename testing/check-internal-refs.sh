#!/bin/bash
# ── Internal infrastructure reference guard ─────────────────────────────────
# Committed text names nothing a reader can reach only from inside the
# maintainers' own infrastructure: no private host or domain name, no
# private filesystem path, no named private CI system, and no dated
# attribution of a rule to a person ("(operator, <date>)"). The tree is
# public, so such a name publishes the infrastructure's shape and tells a
# reader nothing they can check; a comment states the rule and its reason,
# and a measurement states the kind of host it was taken on.
#
# Three passes, each over HEAD rather than the working tree, because the
# thing being gated is what is committed:
#
#   1. GENERIC_PAT, committed here: shapes that are never legitimate in this
#      tree whatever the infrastructure is called. It deliberately names no
#      private host or domain, since a committed denylist of private names
#      would publish them.
#   2. Private names, read from the file FIPS_INTERNAL_NAMES_FILE names, if
#      that variable is set: one extended regular expression per line,
#      matched case-insensitively, with blank lines and lines starting with
#      `#` ignored. A maintainer's own runs set it; GitHub CI does not, and
#      there only the generic set runs. A variable naming a file that cannot
#      be read, or one holding no pattern, is a could-not-look exit, never
#      a pass.
#   3. The wrapped pass: the dated attribution and "internal builder" shapes
#      of the generic set again, matched across a line break and the comment
#      or quote leader that opens the next line (`//`, `///`, `//!`, `#`,
#      `*`, `>`). git grep reads one line at a time, and these phrases have
#      been committed wrapped ("the operator's" ending one doc-comment line,
#      "decision, <date>" opening the next). A match that fits on one line
#      is left to pass 1, so no hit is printed twice.
#
# Excluded, with the reason:
#   - this file, whose pattern list matches itself.
# Nothing else is excluded: CHANGELOG.md and the release notes are public
# text like the rest, and held no hit when this guard was added.
#
# Known coverage gaps, recorded rather than discovered:
#   - a private-filesystem path, a tailnet domain or a names-file pattern
#     wrapped across two lines: pass 3 covers only the phrases above;
#   - a private name not in the names file, or any private name on a run
#     without the file (every GitHub run): the generic set cannot know it;
#   - an attribution with no date and no parentheses ("as the operator
#     decided", "the operator's option (c)"): too close to the node
#     operator of the documentation ("the operator's choice", "an
#     operator's request") to deny without reddening legitimate text.
#
# Exit 0 = no hit. Exit 1 = one or more hits; every hit is printed, not just
# the first. Exit 2 = the check could not look (not in a work tree, wrong
# directory, an unreadable or empty names file, or a git-level failure);
# never treated as a pass.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

ROOT=$(git rev-parse --show-toplevel 2>/dev/null) \
    || { echo "check-internal-refs: not inside a git work tree" >&2; exit 2; }
[[ -n "$ROOT" ]] \
    || { echo "check-internal-refs: empty work-tree root" >&2; exit 2; }
cd "$ROOT" || exit 2
[[ -z "$(git rev-parse --show-prefix)" ]] \
    || { echo "check-internal-refs: not at the work-tree root" >&2; exit 2; }

# Case-sensitive on purpose: `(Operator, ...)` is a Rust enum variant in the
# nftables encoder, and the node operator the documentation addresses is
# never followed by a date.
GENERIC_PAT="\\(operator[,)]|operator('s)?,? 20[0-9]{2}-[0-9]{2}|operator('s)? decisions?,? (of )?20[0-9]{2}-[0-9]{2}|\\.ts\\.net\\b|\\b[Tt]ailnet\\b|\\b[Ii]nternal builder\\b|/dpool/|/data/lab\\b|/opt/ops\\b"

EXCLUDES=(':(exclude)testing/check-internal-refs.sh')

FAILED=0

# report <label> <git grep output>: print each hit as path:line: label: text.
report() {
    local label=$1 out=$2
    [[ -n "$out" ]] || return 0
    printf '%s\n' "$out" | sed -E "s|^HEAD:([^:]*):([0-9]+):|\\1:\\2: $label: |"
    FAILED=1
    return 0
}

# The capture preserves git grep's status: a clean run exits 1, but so would
# a bad regex or an unresolvable rev exit 128, and flattening both into
# "clean" is how a guard reports green while checking nothing.
rc=0
out=$(git grep -nIE "$GENERIC_PAT" HEAD -- . "${EXCLUDES[@]}") || rc=$?
if (( rc > 1 )); then
    echo "check-internal-refs: generic grep failed (rc=$rc)" >&2
    exit 2
fi
report "names internal infrastructure or a dated attribution" "$out"

if [[ -n "${FIPS_INTERNAL_NAMES_FILE:-}" ]]; then
    [[ -r "$FIPS_INTERNAL_NAMES_FILE" && -f "$FIPS_INTERNAL_NAMES_FILE" ]] \
        || { echo "check-internal-refs: cannot read FIPS_INTERNAL_NAMES_FILE ($FIPS_INTERNAL_NAMES_FILE)" >&2; exit 2; }
    pats=$(grep -vE '^[[:space:]]*(#|$)' "$FIPS_INTERNAL_NAMES_FILE")
    [[ -n "$pats" ]] \
        || { echo "check-internal-refs: FIPS_INTERNAL_NAMES_FILE holds no pattern" >&2; exit 2; }
    rc=0
    out=$(git grep -nIiE -f <(printf '%s\n' "$pats") HEAD -- . "${EXCLUDES[@]}") || rc=$?
    if (( rc > 1 )); then
        echo "check-internal-refs: names-file grep failed (rc=$rc)" >&2
        exit 2
    fi
    report "names a private host or name" "$out"
fi

# Pass 3. Only blobs holding a first word of a pass-3 phrase are read; each is
# fed to one perl, which reports a match only if it spans a line break.
rc=0
cands=$(git grep -lIE 'operator|[Ii]nternal' HEAD -- . "${EXCLUDES[@]}") || rc=$?
if (( rc > 1 )); then
    echo "check-internal-refs: wrapped-pass candidate grep failed (rc=$rc)" >&2
    exit 2
fi
if [[ -n "$cands" ]]; then
    # Reads `git cat-file --batch` output: a "<sha> blob <size>" header, the
    # blob, a newline. The candidate list goes in the same order on fd 3
    # (not an argument, which the kernel caps at 128 KiB), so each blob is
    # named by its path. A header that is not a blob is a
    # could-not-look exit (3).
    out=$(printf '%s\n' "$cands" | git cat-file --batch | perl -e '
        open(my $fh, "<&=", 3) or exit 3;
        chomp(my @names = <$fh>);
        my $lead = qr{(?:[ \t]*\n[ \t]*(?://[/!]?|[#*>])?[ \t]*|[ \t]+)};
        my $pat = qr{
            operator(?:\x27s)?,?$lead 20\d{2}-\d{2}
          | operator(?:\x27s)?$lead decisions?,?$lead(?:of$lead)?20\d{2}-\d{2}
          | \b[Ii]nternal$lead builder\b
        }x;
        binmode STDIN;
        for my $name (@names) {
            my $hdr = <STDIN>;
            defined $hdr && $hdr =~ /^[0-9a-f]+ blob (\d+)$/ or exit 3;
            my $n = $1;
            my $body = "";
            while (length($body) < $n) {
                my $got = read(STDIN, $body, $n - length($body), length($body));
                defined $got && $got > 0 or exit 3;
            }
            my $nl = <STDIN>;
            (my $path = $name) =~ s/^HEAD://;
            while ($body =~ /$pat/g) {
                my ($s, $m) = ($-[0], $&);
                next unless $m =~ /\n/;
                my $line = 1 + (substr($body, 0, $s) =~ tr/\n//);
                (my $flat = $m) =~ s/\s+/ /g;
                print "HEAD:$path:$line:$flat\n";
            }
        }
    ' 3<<<"$cands")
    rc=$?
    if (( rc != 0 )); then
        echo "check-internal-refs: wrapped pass failed (rc=$rc)" >&2
        exit 2
    fi
    report "a dated attribution or internal builder, wrapped" "$out"
fi

if (( FAILED != 0 )); then
    echo "" >&2
    echo "check-internal-refs: committed text names private infrastructure or attributes" >&2
    echo "a rule to a person by date. State the rule and its reason, and describe a" >&2
    echo "measurement's host by its kind (CPU count, OS), not its name." >&2
    exit 1
fi

exit 0
