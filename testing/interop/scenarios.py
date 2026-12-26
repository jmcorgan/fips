#!/usr/bin/env python3
"""The mixed-version scenarios: what each runs, and between which versions.

compat.sh reads the pairs to run from here, judge.py the limits and the cell
each result is compared with. testing/interop/README.md says what each
scenario is for; this file is the one place its numbers are written.

A cell is a dialler and an answerer, each named `tip` (the version under
test), a release's version, or, for a run made by hand with --cell, a commit.

Usage:
    scenarios.py --names                         the scenarios, one per line
    scenarios.py --jobs [--runs N] [--cell DIALLER:ANSWERER]... <name>...
                                                 the pairs to run, longest
                                                 first, as "<id><TAB><json>"
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from typing import Any

import releases

TIP = "tip"
# Pairs run three times a cell and setting. A scenario whose settings do not
# name the key order alternates it from run to run.
RUNS = 3
ORDERS = ("dialler-small", "answerer-small")

Cell = tuple[str, str]


@dataclass(frozen=True)
class Scenario:
    """One scenario of two daemons on one loopback."""

    # What pair.py does; it reads every key.
    params: dict[str, Any]
    # The variants each cell runs, by the name each has in a pair's id.
    settings: dict[str, dict[str, Any]]
    # The mark the clock starts at: when the dialler starts, or a later step.
    start: str
    # Healthy within this many seconds of the start.
    up_within: float
    # No later stretch without health longer than this.
    gap_at_most: float
    # Both ends must hold the link on one transport type at the end.
    one_transport: bool = False
    # The cell that was shown to fail on the defect the scenario exists for,
    # with the version under test standing in for the defective build.
    shown_red: Cell = (TIP, TIP)
    # Cells that are not run: a cell and the reason. Each must name a release
    # that is still in releases.env, so an entry goes when its release does.
    left_out: dict[Cell, str] = field(default_factory=dict)
    # A cell of another scenario that stands in as control for one left out.
    borrowed: dict[Cell, str] = field(default_factory=dict)
    # A release that always dials here, besides the two in every scenario.
    fixed_dialler: bool = False


# What pair.py is told of every pair: how often it asks both daemons for their
# peers; what the answerer's second address is (the first one's socket, another
# UDP transport, or TCP); how late the relays pass data on, each way; how much
# later still what the second address carries out (skew), what the first
# carries back while the link is first dialled and once it is redialled (late),
# and what TCP carries (tcp late); how long the link ages before the first
# step, and how long a restarted dialler stays down.
COMMON = {
    "poll_s": 0.4,
    "second": "udp-same",
    "delay_ms": 10,
    "skew_ms": 0,
    "late_ms": 0,
    "tcp_late_ms": 0,
    "multipath": True,
    "age_s": 0,
    "down_s": 0,
}
BOTH_ORDERS = {"dsmall": {"order": ORDERS[0]}, "asmall": {"order": ORDERS[1]}}
REDIAL = COMMON | {"steps": "redial", "skew_ms": 20, "late_ms": 60, "age_s": 45, "watch_s": 60}

PAIRS: dict[str, Scenario] = {
    "compat-one-way": Scenario(
        params=COMMON | {"steps": "one-way", "skew_ms": 20, "watch_s": 20},
        settings={"same": {"second": "udp-same"}, "two": {"second": "udp-other"}},
        start="dial",
        up_within=12,
        gap_at_most=0,
    ),
    "compat-redial": Scenario(
        params=REDIAL,
        settings=BOTH_ORDERS,
        start="heal",
        up_within=15,
        gap_at_most=8,
    ),
    "compat-redial-single": Scenario(
        params=REDIAL | {"multipath": False},
        settings=BOTH_ORDERS,
        start="heal",
        up_within=15,
        gap_at_most=8,
        left_out={("0.5.4", "0.5.4"): "v0.5.4 has no multipath to turn off: this is compat-redial's pair"},
        borrowed={("0.5.4", "0.5.4"): "compat-redial"},
    ),
    "compat-second-transport": Scenario(
        params=COMMON | {"steps": "second-transport", "second": "tcp", "tcp_late_ms": 300, "watch_s": 60},
        settings=BOTH_ORDERS,
        start="dial",
        up_within=10,
        gap_at_most=8,
        one_transport=True,
        shown_red=("0.5.4", TIP),
        fixed_dialler=True,
    ),
    "compat-restart": Scenario(
        # Without the skew the two dials race to the answerer, and the defect
        # shows only when the one on the good address wins.
        params=COMMON
        | {"steps": "restart", "second": "udp-other", "delay_ms": 700, "skew_ms": 20}
        | {"age_s": 15, "down_s": 20, "watch_s": 60},
        settings={"two": {}},
        start="heal",
        up_within=12,
        gap_at_most=8,
        left_out={
            (TIP, "0.5.4"): "v0.5.4 takes 17 to 20 s to answer a restarted peer, a defect of its own",
            ("0.5.4", "0.5.4"): "the same defect, and worse: 40 s, or not within the run",
        },
    ),
}
MESHES: dict[str, tuple[str, ...]] = {
    "compat-mesh": ("a", "a", "b", "c"),
    "compat-mesh-reversed": ("c", "b", "a", "a"),
}
NAMES = (*PAIRS, *MESHES)


def cells(name: str, listed: releases.Releases) -> list[Cell]:
    """The cells a scenario runs in a normal run, controls last."""
    newest, previous = listed.newest.version, listed.previous.version
    found: list[Cell] = [(TIP, TIP)]
    for old in (newest, previous):
        found += [(TIP, old), (old, TIP)]
    fixed = listed.dialler.version
    extra = PAIRS[name].fixed_dialler and fixed not in (newest, previous)
    if extra:
        found.append((fixed, TIP))
    found += [(newest, newest), (previous, previous)]
    if extra:
        found.append((fixed, fixed))
    return [cell for cell in found if cell not in PAIRS[name].left_out]


def control(name: str, cell: Cell, listed: releases.Releases) -> tuple[str, Cell] | None:
    """The scenario and cell a result of the version under test is compared with.

    An old release with itself, the one in the pair. The version under test
    with itself is compared with the newest release: failing where that one
    passed is a regression, whatever an older one does. None when there is
    no such pair, or when `cell` is itself a control.
    """
    if TIP not in cell:
        return None
    others = [end for end in cell if end != TIP]
    old = others[0] if others else listed.newest.version
    pair = (old, old)
    scenario = PAIRS[name]
    if pair in scenario.borrowed:
        return scenario.borrowed[pair], pair
    return None if pair in scenario.left_out else (name, pair)


def length(scenario: Scenario) -> float:
    """Roughly how long one pair runs, for ordering the pool."""
    params = scenario.params
    drop = 32 if params["steps"] == "redial" else 0
    return params["age_s"] + drop + params["down_s"] + params["watch_s"]


def jobs(names: list[str], runs: int, only: list[Cell], listed: releases.Releases) -> list[tuple[str, dict[str, Any]]]:
    """Every pair to run, as (id, what pair.py is told), longest first."""
    found = []
    for name in sorted(names, key=lambda n: -length(PAIRS[n])):
        scenario = PAIRS[name]
        for run in range(1, runs + 1):
            for cell in only or cells(name, listed):
                for index, (setting, changes) in enumerate(scenario.settings.items()):
                    order = {"order": ORDERS[(run + index + 1) % 2]}
                    params = scenario.params | order | changes
                    params |= {"scenario": name, "dialler": cell[0], "answerer": cell[1], "setting": setting}
                    ident = f"{name.removeprefix('compat-')}-{setting}-{cell[0]}-{cell[1]}-r{run}"
                    found.append((ident, params | {"seed": ident}))
    return found


def table_problems(listed: releases.Releases) -> list[str]:
    """What is wrong with the tables above, given the release list."""
    problems = []
    current = {listed.newest.version, listed.previous.version}
    known = {release.version for release in listed.distinct()} | {TIP}
    for name, scenario in PAIRS.items():
        for cell, reason in scenario.left_out.items():
            if not (set(cell) - {TIP}) <= current or not reason:
                problems.append(f"{name}: leaves out {cell[0]} to {cell[1]}, which no longer names a listed release")
        for cell, source in scenario.borrowed.items():
            if cell not in scenario.left_out or cell not in cells(source, listed):
                problems.append(f"{name}: borrows {cell[0]} to {cell[1]} from {source}, which does not run it")
        if scenario.shown_red not in cells(name, listed):
            problems.append(f"{name}: does not run {' to '.join(scenario.shown_red)}, the cell it was shown to fail in")
        if not set().union(*cells(name, listed)) <= known:
            problems.append(f"{name}: runs a version that is not in releases.env")
    return problems


def main(argv: list[str]) -> int:
    """Print the names or the jobs."""
    if argv == ["--names"]:
        print("\n".join(NAMES))
        return 0
    if argv[:1] != ["--jobs"]:
        print(__doc__, file=sys.stderr)
        return 2
    runs, only, names = RUNS, [], []
    rest = argv[1:]
    try:
        while rest:
            word = rest.pop(0)
            if word == "--runs":
                runs = int(rest.pop(0))
            elif word == "--cell":
                dialler, answerer = rest.pop(0).split(":")
                only.append((dialler, answerer))
            elif word in PAIRS:
                names.append(word)
            else:
                raise ValueError(f"no such scenario of pairs: {word}")
        if runs < 1 or not names:
            raise ValueError("nothing to run")
        for ident, params in jobs(names, runs, only, releases.load()):
            print(f"{ident}\t{json.dumps(params)}")
    except (ValueError, IndexError, releases.Unreadable) as err:
        print(f"scenarios: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
