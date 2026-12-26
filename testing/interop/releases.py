#!/usr/bin/env python3
"""Read and check releases.env, the releases the mixed-version scenarios run.

Usage:
    releases.py --check       is the list the two newest releases of this tree?
    releases.py --resolve     are the pinned commits what the list says?
    releases.py --list        print "<version> <commit>" per distinct release
    releases.py --self-test   show each check failing on planted input

`--check` reads only the working tree, so it runs on a shallow checkout. On a
tree whose version ends in -dev, NEWEST_RELEASE and PREVIOUS_RELEASE must be
the two newest dated `## [x.y.z]` headings of CHANGELOG.md. On a release or a
release candidate the changelog already names the version being released, so
the comparison does not apply, and it says so; the list must still parse.

`--resolve` needs the history: each pinned commit must exist, be an ancestor
of HEAD and carry its version in Cargo.toml, and where the version's tag is
present the tag must name that commit.

Exit: 0 the check holds, 1 it does not, 2 it could not look.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
KEYS = ("NEWEST_RELEASE", "PREVIOUS_RELEASE", "SECOND_TRANSPORT_DIALLER")


class Unreadable(Exception):
    """An input a check needs is missing or malformed."""


@dataclass(frozen=True)
class Release:
    """One pinned release."""

    version: str
    commit: str


@dataclass(frozen=True)
class Releases:
    """The parsed list."""

    newest: Release
    previous: Release
    dialler: Release

    def distinct(self) -> list[Release]:
        """Every release named, once each, newest first."""
        return list(dict.fromkeys((self.newest, self.previous, self.dialler)))


def parse(text: str) -> Releases:
    """Parse releases.env, refusing anything but the three entries."""
    found: dict[str, Release] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        match = re.fullmatch(r'([A-Z_]+)="(\d+\.\d+\.\d+) ([0-9a-f]{40})"', line)
        if not match or match[1] not in KEYS or match[1] in found:
            raise Unreadable(f"releases.env line {number}: not a known entry: {line}")
        found[match[1]] = Release(match[2], match[3])
    missing = [key for key in KEYS if key not in found]
    if missing:
        raise Unreadable(f"releases.env: no entry for {', '.join(missing)}")
    commits: dict[str, str] = {}
    for release in found.values():
        if commits.setdefault(release.version, release.commit) != release.commit:
            raise Unreadable(f"releases.env: two commits for {release.version}")
    return Releases(*(found[key] for key in KEYS))


def load(path: Path = HERE / "releases.env") -> Releases:
    """Read the list beside this file."""
    try:
        return parse(path.read_text(encoding="utf-8"))
    except OSError as err:
        raise Unreadable(f"cannot read {path}: {err}") from err


def tree_version(cargo_toml: str) -> str:
    """The package version a root Cargo.toml carries: its first version key."""
    match = re.search(r'^version = "([^"]+)"', cargo_toml, re.MULTILINE)
    if not match:
        raise Unreadable("Cargo.toml has no version")
    return match[1]


def check_list(releases: Releases, cargo_toml: str, changelog: str) -> tuple[bool, str]:
    """Compare the list with the changelog. Returns the verdict and its text."""
    version = tree_version(cargo_toml)
    if not version.endswith("-dev"):
        return True, f"does not apply: this tree is {version}, not a -dev version"
    dated = re.findall(r"^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}\s*$", changelog, re.MULTILINE)
    if len(dated) < 2:
        raise Unreadable(f"CHANGELOG.md has {len(dated)} dated release headings, 2 needed")
    listed = [releases.newest.version, releases.previous.version]
    if listed != dated[:2]:
        return False, (
            f"the list has {' and '.join(listed)}, but the two newest releases in "
            f"CHANGELOG.md are {' and '.join(dated[:2])}; update testing/interop/releases.env"
        )
    return True, f"{' and '.join(listed)} are the two newest releases in CHANGELOG.md"


def git(repo: Path, *args: str) -> str | None:
    """A git command's output, or None when it fails."""
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False)
    return done.stdout.strip() if done.returncode == 0 else None


def resolve(release: Release, repo: Path) -> str | None:
    """What is wrong with one pinned commit, or None."""
    name = f"{release.version} ({release.commit[:12]})"
    if git(repo, "cat-file", "-e", f"{release.commit}^{{commit}}") is None:
        return f"{name}: the commit is not in this checkout"
    if git(repo, "merge-base", "--is-ancestor", release.commit, "HEAD") is None:
        return f"{name}: the commit is not an ancestor of HEAD"
    cargo_toml = git(repo, "show", f"{release.commit}:Cargo.toml")
    carried = tree_version(cargo_toml) if cargo_toml else "no Cargo.toml"
    if carried != release.version:
        return f"{name}: the commit carries version {carried}"
    tagged = git(repo, "rev-parse", "--verify", "--quiet", f"refs/tags/v{release.version}^{{commit}}")
    if tagged and tagged != release.commit:
        return f"{name}: tag v{release.version} names {tagged[:12]}"
    return None


def self_test() -> int:
    """Run every check on planted input and compare the verdicts."""
    one, two, three = "1" * 40, "2" * 40, "3" * 40
    listed = (
        f'NEWEST_RELEASE="1.2.0 {one}"\nPREVIOUS_RELEASE="1.1.0 {two}"\n'
        f'SECOND_TRANSPORT_DIALLER="1.0.0 {three}"\n'
    )
    dated = "## [Unreleased]\n## [1.2.0] - 2026-01-02\n## [1.1.0] - 2026-01-01\n## [1.0.0] - 2025-01-01\n"
    dev, candidate = 'version = "1.3.0-dev"\n', 'version = "1.3.0-rc1"\n'
    wrong: list[str] = []
    ran: list[str] = []

    def expect(name: str, want: object, run: Callable[[], object]) -> None:
        ran.append(name)
        try:
            got = run()
        except Unreadable:
            got = "unreadable"
        if got != want:
            wrong.append(f"{name}: expected {want}, got {got}")

    def listing(text: str, cargo: str, log: str) -> Callable[[], object]:
        return lambda: check_list(parse(text), cargo, log)[0]

    newer = dated.replace("## [1.2.0]", "## [1.2.1] - 2026-02-01\n## [1.2.0]")
    expect("the current list", True, listing(listed, dev, dated))
    expect("a release the list lacks", False, listing(listed, dev, newer))
    expect("an undated heading is not a release", True, listing(listed, dev, newer.replace(" - 2026-02-01", "", 1)))
    expect("the list out of order", False, listing(
        listed.replace("1.2.0", "9").replace("1.1.0", "1.2.0").replace("9", "1.1.0"), dev, dated))
    expect("a release candidate", True, listing(listed, candidate, newer))
    expect("a release candidate with a broken list", "unreadable", listing("", candidate, newer))
    expect("a changelog with one release", "unreadable", listing(listed, dev, dated[:40]))
    expect("a missing entry", "unreadable", listing(listed[: listed.index("SECOND")], dev, dated))
    expect("a short commit", "unreadable", listing(listed.replace(one, "1" * 12), dev, dated))
    expect("no version", "unreadable", listing(listed, "", dated))

    with tempfile.TemporaryDirectory() as scratch:
        repo = Path(scratch)
        env = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
        for role in ("AUTHOR", "COMMITTER"):
            env |= {f"GIT_{role}_NAME": "test", f"GIT_{role}_EMAIL": "test@example.invalid"}
        os.environ |= env

        def commit(version: str) -> str:
            (repo / "Cargo.toml").write_text(f'version = "{version}"\n', encoding="utf-8")
            for args in (("add", "Cargo.toml"), ("commit", "-q", "-m", version)):
                if git(repo, *args) is None:
                    raise Unreadable(f"git {args[0]} failed in the scratch repository")
            return git(repo, "rev-parse", "HEAD") or ""

        if git(repo, "init", "-q") is None:
            raise Unreadable("git init failed in the scratch repository")
        released = commit("1.2.0")
        tip = commit("1.3.0-dev")

        def sound(version: str, commit_id: str) -> Callable[[], object]:
            return lambda: resolve(Release(version, commit_id), repo) is None

        expect("a pinned release", True, sound("1.2.0", released))
        git(repo, "tag", "v1.2.0", released)
        expect("a pinned release with its tag", True, sound("1.2.0", released))
        git(repo, "tag", "-f", "v1.2.0", tip)
        expect("a tag naming another commit", False, sound("1.2.0", released))
        expect("another version's commit", False, sound("1.2.0", tip))
        expect("a commit not in the checkout", False, sound("1.2.0", one))
        git(repo, "tag", "-d", "v1.2.0")
        git(repo, "checkout", "-q", released)
        expect("a commit that is not an ancestor", False, sound("1.3.0-dev", tip))

    for line in wrong:
        print(f"releases: self-test WRONG: {line}")
    print(f"releases: self-test {'failed' if wrong else 'passed'}, {len(ran)} cases")
    return 1 if wrong else 0


def main(argv: list[str]) -> int:
    """Run the command named by the one argument."""
    if len(argv) != 1 or argv[0] not in ("--check", "--resolve", "--list", "--self-test"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        if argv[0] == "--self-test":
            return self_test()
        releases = load()
        if argv[0] == "--list":
            print("\n".join(f"{r.version} {r.commit}" for r in releases.distinct()))
            return 0
        if argv[0] == "--check":
            held, text = check_list(
                releases,
                (REPO / "Cargo.toml").read_text(encoding="utf-8"),
                (REPO / "CHANGELOG.md").read_text(encoding="utf-8"),
            )
            print(f"releases: {'ok' if held else 'FAIL'}: {text}")
            return 0 if held else 1
        problems = [p for p in (resolve(r, REPO) for r in releases.distinct()) if p]
        for problem in problems:
            print(f"releases: FAIL: {problem}")
        return 1 if problems else 0
    except (Unreadable, OSError) as err:
        print(f"releases: could not look: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
