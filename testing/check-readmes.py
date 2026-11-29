#!/usr/bin/env python3
"""Fail when a directory in the committed tree has no README.md.

Every directory in the repository carries a README.md saying what is at that
level: what the directory is for, what each file or subdirectory holds, how
it relates to the levels above and below, and the rules someone changing it
must know. A directory added without one is invisible to the next reader
until somebody notices, and nothing else in CI notices. This check makes a
missing README a red rather than a review comment.

What is read: the tree committed at HEAD (or at the ref given with --tree),
never the working tree, so an uncommitted README neither hides a gap nor
fills one. Every directory `git ls-tree -r -d` lists, and the root, must hold
an entry named exactly `README.md` that is a regular file and not empty; a
symlink or an empty placeholder does not count. A submodule is a commit, not
a tree, and is not looked into. What a README says is not judged; review
does that.

`EXEMPT` maps each directory that must not carry a README.md to its reason.
An exempt directory that holds one is a finding, since the reason is why it
must not. An entry naming a directory that is not in the tree is a finding
too, so the list cannot outlive the directories it excuses.

Options:
    --tree <ref>   read the tree at <ref> instead of HEAD; how the check is
                   tested against other commits and planted repositories

Exit codes:
    0 - every directory not exempt has a README.md, no exempt directory
        has one, and every exemption names a directory in the tree
    1 - at least one directory lacks a README.md, an exempt directory has
        one, or an exemption is stale; every one is printed
    2 - the check could not look (not a git work tree, the ref does not
        name a tree, or git failed); never a pass
"""

from __future__ import annotations

import argparse
import subprocess
import sys

NAME = "check-readmes"
README = "README.md"

EXEMPT: dict[str, str] = {
    ".github": "GitHub shows .github/README.md as the repository's front page "
               "in place of the root README.md",
}


def git(*args: str) -> str:
    """Run a git command and return its stdout, exiting 2 if it fails."""
    try:
        proc = subprocess.run(["git", *args], capture_output=True, text=True)
    except OSError as err:
        print(f"{NAME}: could not run git: {err}", file=sys.stderr)
        sys.exit(2)
    if proc.returncode != 0:
        print(f"{NAME}: git {' '.join(args)} failed: {proc.stderr.strip()}", file=sys.stderr)
        sys.exit(2)
    return proc.stdout


def split_z(out: str) -> list[str]:
    """Split NUL-terminated git output into its names."""
    return [name for name in out.split("\0") if name]


def parse_long(out: str) -> dict[str, tuple[str, str, str]]:
    """Map each path in `git ls-tree -r -z --long` output to (mode, type, size)."""
    entries = {}
    for line in split_z(out):
        meta, _, path = line.partition("\t")
        mode, kind, _sha, size = meta.split()
        entries[path] = (mode, kind, size)
    return entries


def usable(entry: tuple[str, str, str]) -> bool:
    """Whether a README entry is a non-empty regular file blob."""
    mode, kind, size = entry
    return kind == "blob" and mode in ("100644", "100755") and size.isdigit() and int(size) > 0


def main() -> int:
    """Report every directory at the tree that has no README.md."""
    parser = argparse.ArgumentParser(description="Fail when a committed directory has no README.md.")
    parser.add_argument("--tree", default="HEAD", metavar="REF",
                        help="the ref whose tree is read (default HEAD)")
    args = parser.parse_args()

    root = git("rev-parse", "--show-toplevel").strip()
    if not root:
        print(f"{NAME}: empty work-tree root", file=sys.stderr)
        return 2
    tree = git("-C", root, "rev-parse", "--verify", "--end-of-options",
               f"{args.tree}^{{tree}}").strip()
    if not tree:
        print(f"{NAME}: {args.tree} does not name a tree", file=sys.stderr)
        return 2

    dirs = [""] + split_z(git("-C", root, "ls-tree", "-r", "-d", "-z", "--name-only", tree))
    entries = parse_long(git("-C", root, "ls-tree", "-r", "-z", "--long", tree))
    if not entries:
        print(f"{NAME}: the tree at {args.tree} holds no files", file=sys.stderr)
        return 2

    present = set(dirs)
    checked = 0
    missing = []
    unusable = []
    forbidden = []
    for d in sorted(dirs):
        entry = entries.get(f"{d}/{README}" if d else README)
        if d in EXEMPT:
            if entry is not None:
                forbidden.append(d)
            continue
        checked += 1
        if entry is None:
            missing.append(d or ".")
        elif not usable(entry):
            unusable.append(d or ".")
    stale = sorted(d for d in EXEMPT if d not in present)

    for d in missing:
        print(f"{d}: no {README}")
    for d in unusable:
        print(f"{d}: {README} is empty or not a regular file")
    for d in forbidden:
        print(f"{d}: has a {README}, but is exempt: {EXEMPT[d]}")
    for d in stale:
        print(f"{d}: exempt in {NAME}.py, but no such directory at {args.tree}")
    if missing or unusable or forbidden or stale:
        sys.stdout.flush()
        print("", file=sys.stderr)
        lacking = len(missing) + len(unusable)
        if lacking:
            print(f"{NAME}: {lacking} of {checked} directories at {args.tree} lack a usable "
                  f"{README}. Add one saying what the directory holds and the rules for "
                  "changing it.", file=sys.stderr)
        if forbidden:
            print(f"{NAME}: remove the {README} from each exempt directory.", file=sys.stderr)
        if stale:
            print(f"{NAME}: remove the stale exemption from EXEMPT.", file=sys.stderr)
        return 1
    print(f"{NAME}: all {checked} directories at {args.tree} have a {README} "
          f"({len(EXEMPT)} exempt)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
