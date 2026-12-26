#!/usr/bin/env python3
"""Judge the pairs compat.sh ran.

    judge.py <scenario> <out-dir>     judge one scenario of a finished run
    judge.py --self-test              show every rule giving its verdict
    judge.py --trim <record.jsonl>    print a record cut down to what is read,
                                      which is how fixtures/ is made

<out-dir> is compat.sh's: `jobs`, the pairs that were to run; `pairs/<id>/`,
what each recorded (pair.py has the format); `binaries/<version>/manifest`,
the builds they were to run. It is the list of jobs that is walked, never the
directory, so a pair that left nothing is seen.

A run passes, fails, or is NOT OBSERVED: its record is missing, incomplete or
unreadable, it ran another build than it was to, or the relays did not deliver
the fault the scenario is about, so whatever the daemons did says nothing
about it. The fault is proven only from what the relays delivered and dropped.
What the answering node chose to do, such as how often it answered, is printed
and never judged, because a sound node may answer once where a faulty one
answers three times.

A cell (a dialler's version and an answerer's) fails if any of its runs
failed, else it is not observed if any was not, else it passes. Every cell
that did not pass makes the scenario red, and a red cell that has the version
under test in it is labelled from its control, the old release with itself.

Exit: 0 every cell passed, 1 one did not, 2 there was nothing to judge.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import releases
import scenarios
from scenarios import TIP, Cell, Scenario

HERE = Path(__file__).resolve().parent
PASS, FAIL, UNSEEN = "pass", "FAIL", "NOT OBSERVED"

# A receive count that has not moved for this long means the link is dead.
STILL = 4.0
# The share of the polls due that must be there.
POLLS_NEEDED = 0.8
# How many seconds of a run may lie between answered polls that are more than
# this many poll intervals apart. It is time that is added up and not polls,
# because a poll that nobody answers takes 5 s to give up. A sound run has
# about 1 s of it, to the first answer, and on a busy host an interval or two
# of 0.7 s.
UNREADABLE_AT_MOST = 5.0
APART = 1.5
# How late the TCP relay must have delivered the first handshake message.
TCP_LATE_BY = 0.25


class NotObserved(Exception):
    """The run says nothing about the scenario; the message says why."""


@dataclass
class Record:
    """One pair's record, by kind of entry."""

    params: dict[str, Any]
    sums: dict[str, Any]
    polls: list[dict[str, Any]]
    marks: dict[str, float]
    frames: list[dict[str, Any]]
    exits: list[dict[str, Any]]
    end: dict[str, Any]


@dataclass
class Result:
    """One run's verdict, a line about it, and the detail a red one prints."""

    state: str
    text: str
    detail: list[str] = field(default_factory=list)


def read(lines: list[str]) -> Record:
    """Sort a record's entries. Every kind the judge needs must be there."""
    try:
        entries = [json.loads(line) for line in lines]
    except ValueError as err:
        raise NotObserved(f"the record does not parse: {err}") from err
    if not entries or "begin" not in entries[0]:
        raise NotObserved("the record is empty or has no beginning")
    if "end" not in entries[-1]:
        raise NotObserved("the record has no end: the run was cut short")
    record = Record(entries[0]["begin"], entries[0].get("sums", {}), [], {}, [], [], entries[-1])
    for entry in entries[1:-1]:
        if "mark" in entry:
            record.marks[entry["mark"]] = entry["t"]
        elif "msg" in entry:
            record.frames.append(entry)
        elif "exit" in entry:
            record.exits.append(entry)
        elif "a" in entry and "b" in entry:
            record.polls.append(entry)
        else:
            raise NotObserved(f"the record has an entry of no known kind: {entry}")
    return record


def frame_times(record: Record, message: int, addr: int, way: str, fate: str, since: float) -> list[float]:
    """When frames of one kind left a relay, from `since` on."""
    return [
        frame["t"]
        for frame in record.frames
        if (frame["msg"], frame["addr"], frame["way"], frame["fate"]) == (message, addr, way, fate)
        and frame["t"] >= since
    ]


def in_order(record: Record, since: float) -> None:
    """The first address's dial must have reached the answerer first.

    The other way round, a build with the defect connects at once. A dialler
    that never dials the second address is not excused: that is its failure.
    """
    first = frame_times(record, 1, 0, "out", "delivered", since)
    second = frame_times(record, 1, 1, "out", "delivered", since)
    if first and second and second[0] <= first[0]:
        raise NotObserved("the second address's dial was delivered before the first's")


def prove_one_way(record: Record, since: float) -> str:
    """The first address carried a dial out, and no answer back."""
    in_order(record, since)
    dialled = frame_times(record, 1, 0, "out", "delivered", since)
    dropped = frame_times(record, 2, 0, "back", "dropped", since)
    returned = [t for kind in (1, 2) for t in frame_times(record, kind, 0, "back", "delivered", since)]
    if not dialled:
        raise NotObserved("no first message was delivered on the first address")
    if returned:
        raise NotObserved("an answer came back on the first address, which should be one-way")
    if not dropped:
        raise NotObserved("no answer was dropped on the first address")
    return f"{len(dropped)} answers dropped on the first address"


def prove_redial(record: Record, since: float) -> str:
    """The second dial reached the answerer before its first answer got back.

    And the link that was lost had rested on the first address: a build with
    the defect can recover at once from one that rested on the second.
    """
    if any(t < since for t in frame_times(record, 2, 1, "back", "delivered", 0.0)):
        raise NotObserved("the second address was answered before the link was lost, so the link may have rested on it")
    first = frame_times(record, 1, 0, "out", "delivered", since)
    second = frame_times(record, 1, 1, "out", "delivered", since)
    answers = frame_times(record, 2, 0, "back", "delivered", since)
    held = next((poll["b"] for poll in record.polls if poll["t"] >= since), None)
    if not first or not second:
        raise NotObserved("the dialler did not dial both addresses again")
    if not answers:
        raise NotObserved("no answer got back on the first address")
    if not first[0] < second[0] < answers[0]:
        raise NotObserved(
            f"the order was not first dial ({first[0]:.3f}), second dial ({second[0]:.3f}), "
            f"first answer ({answers[0]:.3f})"
        )
    if not isinstance(held, list):
        raise NotObserved("the answerer no longer held the old link when the dialler came back")
    count = len(answers) + len(frame_times(record, 2, 1, "back", "delivered", since))
    return (
        f"second dial {(second[0] - first[0]) * 1000:.0f} ms and first answer "
        f"{(answers[0] - first[0]) * 1000:.0f} ms after the first dial, {count} answers"
    )


def prove_second_transport(record: Record, since: float) -> str:
    """The TCP dial arrived late, on a pair already answered over UDP."""
    dials = [f for f in record.frames if (f["msg"], f["addr"], f["way"], f["fate"]) == (1, 1, "out", "delivered")]
    answers = frame_times(record, 2, 0, "back", "delivered", since)
    counts = record.end.get("tcp")
    if not counts or not counts["connections"]:
        raise NotObserved("no TCP connection was made")
    if not dials:
        raise NotObserved("no first message was delivered over TCP")
    if not answers:
        raise NotObserved("no answer got back over UDP")
    if dials[0]["t"] - dials[0]["at"] < TCP_LATE_BY:
        raise NotObserved(f"the TCP dial was only {dials[0]['t'] - dials[0]['at']:.3f} s late")
    if dials[0]["t"] <= answers[0]:
        raise NotObserved("the TCP dial was delivered before the first answer over UDP")
    return (
        f"TCP dial {(dials[0]['t'] - answers[0]) * 1000:.0f} ms after the UDP answer, "
        f"{counts['connections']} connections, {counts['out']} bytes out, {counts['back']} back"
    )


def prove_restart(record: Record, since: float) -> str:
    """The restarted dialler dialled the one-way address and heard nothing."""
    in_order(record, since)
    dialled = frame_times(record, 1, 1, "out", "delivered", since)
    returned = [t for kind in (1, 2) for t in frame_times(record, kind, 1, "back", "delivered", since)]
    if not dialled:
        raise NotObserved("no first message was delivered on the one-way address")
    if returned:
        raise NotObserved("a handshake frame came back on the one-way address")
    dropped = frame_times(record, 2, 1, "back", "dropped", since)
    return f"{len(dialled)} dials delivered on the one-way address, {len(dropped)} answers dropped"


PROOFS: dict[str, Callable[[Record, float], str]] = {
    "one-way": prove_one_way,
    "redial": prove_redial,
    "second-transport": prove_second_transport,
    "restart": prove_restart,
}


def readable(record: Record, since: float) -> list[dict[str, Any]]:
    """The polls from `since` on that both daemons answered.

    Raises when too few were taken, when the daemons went unanswered for too
    long, whatever the reason, or when an answer lacks a field.
    """
    window = [poll for poll in record.polls if poll["t"] >= since]
    beat = record.params["poll_s"]
    due = (record.end["t"] - since) / beat
    if len(window) < POLLS_NEEDED * due:
        raise NotObserved(f"{len(window)} polls where {due:.0f} were due")
    answered = [not (isinstance(poll["a"], str) or isinstance(poll["b"], str)) for poll in window]
    times = [since, *(poll["t"] for poll, fine in zip(window, answered) if fine), record.end["t"]]
    apart = [later - earlier for earlier, later in zip(times, times[1:])]
    silent = sum(stretch for stretch in apart if stretch > APART * beat)
    if silent > UNREADABLE_AT_MOST:
        raise NotObserved(f"no poll was answered by both daemons for {silent:.1f} s")
    for poll in window:
        for end in ("a", "b"):
            if isinstance(poll[end], list) and (len(poll[end]) != 3 or None in poll[end]):
                raise NotObserved(f"node {end} did not report every field: {poll[end]}")
    return [poll for poll, fine in zip(window, answered) if fine]


def health(record: Record, window: list[dict[str, Any]]) -> list[tuple[float, bool]]:
    """At each poll, whether the link carries traffic both ways.

    It does when both ends hold the peer, both have received something, and
    neither count has stood still for STILL seconds on the same link.
    """
    everything = [poll for poll in record.polls if not isinstance(poll["a"], str) and not isinstance(poll["b"], str)]
    found = []
    for poll in window:
        up = bool(poll["a"] and poll["b"] and poll["a"][0] and poll["b"][0])
        earlier = [old for old in everything if old["t"] <= poll["t"] - STILL]
        if up and earlier:
            up = not any(
                earlier[-1][end] and earlier[-1][end][1] == poll[end][1] and earlier[-1][end][0] == poll[end][0]
                for end in ("a", "b")
            )
        found.append((poll["t"], up))
    return found


def longest_gap(beats: list[tuple[float, bool]]) -> float:
    """The longest stretch without health after the first healthy poll."""
    longest, last, down = 0.0, None, False
    for when, up in beats:
        if last is not None and (down or not up):
            longest = max(longest, when - last)
        if up:
            last = when
        down = not up
    return longest


def timeline(record: Record, beats: list[tuple[float, bool]]) -> list[str]:
    """The run as lines for a red one's log: marks, handshakes, health."""
    lines = [(when, f"step: {name}") for name, when in record.marks.items()]
    lines += [
        (f["t"], f"message {f['msg']} {f['way']} on address {f['addr'] + 1}: {f['fate']}") for f in record.frames
    ]
    lines += [(entry["t"], f"node {entry['exit']} exited with {entry['code']}") for entry in record.exits]
    was = None
    for when, up in beats:
        if up != was:
            lines.append((when, "healthy" if up else "not healthy"))
        was = up
    lines.append((record.end["t"], f"end: {record.end['end']}"))
    return [f"{when:8.3f}  {text}" for when, text in sorted(lines)]


def judge_run(lines: list[str], scenario: Scenario, sums: dict[str, dict[str, str]]) -> Result:
    """Judge one record. `sums` has each version's binaries, from its manifest."""
    record = None
    beats: list[tuple[float, bool]] = []
    try:
        record = read(lines)
        for node, end in (("a", "dialler"), ("b", "answerer")):
            version = record.params[end]
            want = sums.get(version, {})
            for binary in ("fips", "fipsctl"):
                if not want.get(binary) or record.sums.get(node, {}).get(binary) != want[binary]:
                    raise NotObserved(f"node {node} did not run the {binary} built for {version}")
        if record.exits:
            raise NotObserved(f"node {record.exits[0]['exit']} exited early, with {record.exits[0]['code']}")
        if record.end["end"] != "done":
            raise NotObserved(record.end["end"])
        since = 0.0 if scenario.start == "dial" else record.marks.get(scenario.start)
        if since is None:
            raise NotObserved(f"the run never got to its step '{scenario.start}'")
        window = readable(record, since)
        proof = PROOFS[record.params["steps"]](record, since)
        beats = health(record, window)
    except NotObserved as why:
        return Result(UNSEEN, str(why), timeline(record, beats) if record else [])
    except (KeyError, TypeError, IndexError) as err:
        return Result(UNSEEN, f"the record lacks what the judge reads: {type(err).__name__} {err}")

    up_at = next((when - since for when, up in beats if up), None)
    gap = longest_gap(beats)
    ends = [window[-1][end] for end in ("a", "b")]
    faults = []
    if up_at is None:
        faults.append(f"never healthy in {record.end['t'] - since:.0f} s")
    elif up_at > scenario.up_within:
        faults.append(f"healthy only after {up_at:.1f} s, limit {scenario.up_within:.0f}")
    if up_at is not None and gap > scenario.gap_at_most:
        faults.append(f"then down for {gap:.1f} s, limit {scenario.gap_at_most:.0f}")
    if scenario.one_transport and (not all(ends) or ends[0][2] != ends[1][2]):
        faults.append("the two ends did not finish on one transport")
    if faults:
        return Result(FAIL, f"{'; '.join(faults)} ({proof})", timeline(record, beats))
    return Result(PASS, f"healthy after {up_at:.1f} s, longest gap {gap:.1f} s ({proof})")


def cell_state(states: list[str]) -> str:
    """A cell's state from its runs'."""
    if not states:
        return UNSEEN
    return next((state for state in (FAIL, UNSEEN) if state in states), PASS)


def label(state: str, role: str, control: str | None) -> str:
    """What to say of a cell. `control` is its control cell's state, if any.

    `role` is `tip` for a cell with the version under test in it, `control`
    for releases alone, and `other` for a pairing asked for by hand.
    """
    if state == PASS:
        return "ok"
    if role != "tip":
        what = "FAILED" if state == FAIL else UNSEEN
        return f"CONTROL {what}" if role == "control" else what
    if state == UNSEEN:
        return "NOT OBSERVED"
    if control == PASS:
        return "REGRESSION: only with the version under test"
    if control == FAIL:
        return "BOTH: not specific to the version under test"
    return "FAILED: nothing to compare with"


def read_sums(out: Path) -> dict[str, dict[str, str]]:
    """Each version's binary sums, from the manifests of the run's builds."""
    found = {}
    for manifest in sorted((out / "binaries").glob("*/manifest")):
        words = [line.split() for line in manifest.read_text(encoding="utf-8").splitlines()]
        found[manifest.parent.name] = {word[1]: word[2] for word in words if len(word) == 3 and word[0] == "sha256"}
    return found


def judge(name: str, out: Path, listed: releases.Releases) -> int:
    """Judge one scenario of a run, print it, and return the exit status."""
    jobs = {}
    for line in (out / "jobs").read_text(encoding="utf-8").splitlines():
        ident, _, params = line.partition("\t")
        jobs[ident] = json.loads(params)
    sums = read_sums(out)
    states: dict[tuple[str, Cell], list[str]] = {}
    shown: dict[Cell, list[str]] = {}
    red: list[str] = []
    for ident, params in jobs.items():
        cell = (params["dialler"], params["answerer"])
        source = params["scenario"]
        try:
            lines = (out / "pairs" / ident / "record.jsonl").read_text(encoding="utf-8").splitlines()
            result = judge_run(lines, scenarios.PAIRS[source], sums)
        except (OSError, UnicodeDecodeError) as err:
            result = Result(UNSEEN, f"no record: {type(err).__name__}")
        states.setdefault((source, cell), []).append(result.state)
        if source != name:
            continue
        shown.setdefault(cell, []).append(f"{result.state:12s} {ident}: {result.text}")
        if result.state != PASS:
            red.append(ident)
            shown[cell] += [f"    {line}" for line in result.detail]
    if not shown:
        print(f"{name}: no pair of it was to run")
        return 2
    good = True
    released = {release.version for release in listed.distinct()}
    for cell, lines in shown.items():
        state = cell_state(states[name, cell])
        compared = scenarios.control(name, cell, listed)
        against = cell_state(states[compared]) if compared in states else None
        good = good and state == PASS
        role = "tip" if TIP in cell else "control" if set(cell) <= released else "other"
        print(f"{name}: {cell[0]} dials {cell[1]}: {label(state, role, against)}")
        if state != PASS and compared:
            print(f"  its control, {compared[1][0]} with itself in {compared[0]}: {against or 'not run'}")
        print("\n".join(f"  {line}" for line in lines))
    (out / f"{name}.red").write_text("".join(f"{ident}\n" for ident in red), encoding="utf-8")
    return 0 if good else 1


def trim(lines: list[str]) -> list[str]:
    """A record without what no rule reads: the polls before the clock's start
    that health and the proofs do not look back to."""
    entries = [json.loads(line) for line in lines]
    start = scenarios.PAIRS[entries[0]["begin"]["scenario"]].start
    marks = {entry["mark"]: entry["t"] for entry in entries if "mark" in entry}
    since = marks.get(start, 0.0)
    before = [e for e in entries if "a" in e and "t" in e and e["t"] < since]
    kept = [id(entry) for entry in before[-3:] + [e for e in before if e["t"] >= since - STILL - 1]]
    return [
        line
        for line, entry in zip(lines, entries)
        if entry.get("t", since) >= since or "a" not in entry or id(entry) in kept
    ]


# ── Self-test ────────────────────────────────────────────────────────────

Edit = Callable[[list[dict[str, Any]]], None]


def fixture(name: str) -> list[dict[str, Any]]:
    """One recording from fixtures/."""
    text = (HERE / "fixtures" / f"{name}.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


def frames_where(entries: list[dict[str, Any]], **want: Any) -> list[dict[str, Any]]:
    """The recorded frames with the given fields, after the last mark."""
    since = max([entry["t"] for entry in entries if "mark" in entry], default=0.0)
    return [e for e in entries if "msg" in e and e["t"] >= since and all(e[key] == want[key] for key in want)]


def drop(**want: Any) -> Edit:
    """Remove the matching frames after the last step."""

    def edit(entries: list[dict[str, Any]]) -> None:
        gone = [id(entry) for entry in frames_where(entries, **want)]
        entries[:] = [entry for entry in entries if id(entry) not in gone]

    return edit


def change(changes: dict[str, Any], **want: Any) -> Edit:
    """Change fields of the matching frames after the last step."""

    def edit(entries: list[dict[str, Any]]) -> None:
        for entry in frames_where(entries, **want):
            entry |= changes

    return edit


def answered(addr: int) -> Edit:
    """Let one answer back on an address nothing should come back from."""

    def edit(entries: list[dict[str, Any]]) -> None:
        when = entries[-1]["t"]
        entries.insert(-1, {"t": when, "msg": 2, "addr": addr, "way": "back", "at": when, "fate": "delivered"})

    return edit


def first_dial_late(entries: list[dict[str, Any]]) -> None:
    """Deliver the first address's dials only after the second's."""
    second = frames_where(entries, msg=1, addr=1, way="out")[0]
    for entry in frames_where(entries, msg=1, addr=0, way="out"):
        entry["t"] = max(entry["t"], second["t"] + 0.001)


def second_dial_late(entries: list[dict[str, Any]]) -> None:
    """Deliver the second dial only after the first answer."""
    answer = frames_where(entries, msg=2, addr=0, way="back")[0]
    for entry in frames_where(entries, msg=1, addr=1, way="out"):
        entry["t"] = max(entry["t"], answer["t"] + 0.001)


def udp_answered_late(entries: list[dict[str, Any]]) -> None:
    """Deliver the answers over UDP only after the first dial over TCP."""
    dial = frames_where(entries, msg=1, addr=1, way="out")[0]
    for entry in frames_where(entries, msg=2, addr=0, way="back"):
        entry["t"] = max(entry["t"], dial["t"] + 0.001)


def second_answered(entries: list[dict[str, Any]]) -> None:
    """Deliver an answer on the second address before the first step."""
    entries.insert(1, {"t": 0.1, "msg": 2, "addr": 1, "way": "back", "at": 0.1, "fate": "delivered"})


def polls_after(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The polls after the last step."""
    since = max([entry["t"] for entry in entries if "mark" in entry], default=0.0)
    return [entry for entry in entries if "a" in entry and "t" in entry and entry["t"] >= since]


def each_poll(share: float, action: Callable[[dict[str, Any]], None]) -> Edit:
    """Do something to the last `share` of the polls after the last step."""

    def edit(entries: list[dict[str, Any]]) -> None:
        polls = polls_after(entries)
        for poll in polls[int(len(polls) * (1 - share)):]:
            action(poll)

    return edit


def lose_polls(entries: list[dict[str, Any]]) -> None:
    """Remove every third poll after the last step."""
    gone = [id(entry) for entry in polls_after(entries)[::3]]
    entries[:] = [entry for entry in entries if id(entry) not in gone]


def every_other_unanswered(entries: list[dict[str, Any]]) -> None:
    """Refuse every second poll after the last step."""
    for poll in polls_after(entries)[::2]:
        poll["b"] = "err: CalledProcessError"


def silence(seconds: float, timeouts: int) -> Edit:
    """Let no poll be answered for a time, from the middle of the polls after
    the last step on, and record only `timeouts` that waited their 5 s out."""

    def edit(entries: list[dict[str, Any]]) -> None:
        polls = polls_after(entries)
        start = polls[len(polls) // 2]["t"]
        gone = [id(poll) for poll in polls if start <= poll["t"] < start + seconds]
        entries[:] = [entry for entry in entries if id(entry) not in gone]
        error = "err: TimeoutExpired"
        waited = [{"t": start + 5.0 * (k + 1), "a": [1, 1, "udp"], "b": error} for k in range(timeouts)]
        where = next(k for k, entry in enumerate(entries) if entry.get("t", 0.0) > start)
        entries[where:where] = waited

    return edit


def other_transport(poll: dict[str, Any]) -> None:
    """Move the dialler's end to another transport type."""
    poll["a"][2] = "tcp" if poll["b"][2] == "udp" else "udp"


def freeze(entries: list[dict[str, Any]]) -> None:
    """Stop the dialler's receive count for the last 14 s."""
    polls = polls_after(entries)
    late = [poll for poll in polls if poll["t"] >= polls[-1]["t"] - 14]
    for poll in late:
        poll["a"][:2] = late[0]["a"][:2]


# What a missing or wrong input does to a run that otherwise passes.
SPOILED: dict[str, Edit] = {
    "the end record deleted": lambda e: e.__delitem__(-1),
    "the beginning deleted": lambda e: e.__delitem__(0),
    "an empty record": lambda e: e.clear(),
    "a daemon exited": lambda e: e.insert(-1, {"t": e[-1]["t"], "exit": "b", "code": 101}),
    "the run stopped early": lambda e: e[-1].update(end="the dialler never dropped the link"),
    "another build of the dialler": lambda e: e[0]["sums"]["a"].update(fips="0" * 64),
    "another build of the answerer's fipsctl": lambda e: e[0]["sums"]["b"].update(fipsctl="0" * 64),
    "no sums": lambda e: e[0].pop("sums"),
    "a field the daemon did not report": each_poll(0.1, lambda poll: poll["b"].__setitem__(0, None)),
    "a poll without a field": each_poll(0.1, lambda poll: poll["b"].pop()),
    "a third of the polls lost": lose_polls,
    "polls a third slower than they should be": lambda e: e[0]["begin"].update(poll_s=0.3),
    "a daemon that cannot be asked": each_poll(0.5, lambda poll: poll.update(b="err: TimeoutExpired")),
    "a daemon that answers every second poll": every_other_unanswered,
    "a daemon that hangs for 10 s": silence(10.2, 2),
    "a daemon that hangs for 6 s": silence(6, 1),
    "no poll for 6 s": silence(6, 0),
    "daemons that never answer": each_poll(1, lambda poll: poll.update(a="err: x", b="err: x")),
    "an entry of no known kind": lambda e: e.insert(1, {"t": 0.0}),
}
# The fault gone from the relays' record, for each scenario's steps.
UNPROVEN: dict[str, dict[str, Edit]] = {
    "one-way": {
        "the relay dropped nothing": drop(msg=2, addr=0, fate="dropped"),
        "the relay let the answer through": change({"fate": "delivered"}, msg=2, addr=0),
        "the relay let one more answer through": answered(0),
        "no dial on the one-way address": drop(msg=1, addr=0),
        "the second dial before the first": first_dial_late,
    },
    "redial": {
        "the second dial after the first answer": second_dial_late,
        "no second dial": drop(msg=1, addr=1),
        "no first answer": drop(msg=2, addr=0),
        "the link on the second address": second_answered,
        "the answerer had dropped the link": each_poll(1, lambda poll: poll.update(b=None)),
        "no heal": lambda e: e.__setitem__(slice(None), [x for x in e if x.get("mark") != "heal"]),
    },
    "second-transport": {
        "the TCP relay not running": lambda e: (
            drop(addr=1)(e),
            e[-1].update(tcp={"connections": 0, "out": 0, "back": 0}),
        )[0],
        "no handshake over TCP": drop(addr=1),
        "the TCP dial not late": lambda e: [f.update(at=f["t"] - 0.01) for f in frames_where(e, msg=1, addr=1)][0],
        "no answer over UDP": drop(msg=2, addr=0),
        "the answer over UDP after the TCP dial": udp_answered_late,
        "no byte counts": lambda e: e[-1].update(tcp=None),
    },
    "restart": {
        "no dial on the one-way address": drop(msg=1, addr=1),
        "the second dial before the first": first_dial_late,
        "an answer on the one-way address": answered(1),
        "no restart": lambda e: e.__setitem__(slice(None), [x for x in e if x.get("mark") != "heal"]),
    },
}
# (the cell's own runs, its control's, the cell's role, the label's start)
LABELS = [
    ([PASS, PASS], [FAIL], "tip", "ok"),
    ([PASS, FAIL], [PASS, PASS], "tip", "REGRESSION"),
    ([PASS, FAIL], [PASS, FAIL], "tip", "BOTH"),
    ([FAIL, UNSEEN], [PASS, UNSEEN], "tip", "FAILED: nothing to compare with"),
    ([FAIL], None, "tip", "FAILED: nothing to compare with"),
    ([PASS, UNSEEN], [PASS], "tip", "NOT OBSERVED"),
    ([PASS, UNSEEN], [FAIL], "tip", "NOT OBSERVED"),
    ([UNSEEN], [UNSEEN], "tip", "NOT OBSERVED"),
    ([], [PASS], "tip", "NOT OBSERVED"),
    ([PASS], None, "control", "ok"),
    ([FAIL, PASS], None, "control", "CONTROL FAILED"),
    ([UNSEEN, PASS], None, "control", "CONTROL NOT OBSERVED"),
    ([FAIL, PASS], None, "other", "FAILED"),
    ([UNSEEN, PASS], None, "other", "NOT OBSERVED"),
]


class SelfTest:
    """Runs the cases and counts the wrong ones."""

    def __init__(self) -> None:
        self.ran = 0
        self.wrong: list[str] = []

    def expect(self, what: str, want: object, got: object) -> None:
        """Compare one verdict."""
        self.ran += 1
        if want != got:
            self.wrong.append(f"{what}: expected {want}, got {got}")

    def recordings(self) -> None:
        """Judge the recordings, whole and with one thing wrong in each."""
        for name, scenario in scenarios.PAIRS.items():
            red, green = fixture(f"{name}-red"), fixture(f"{name}-green")

            def state(entries: list[dict[str, Any]], built_from: list[dict[str, Any]], edit: Edit | None = None) -> str:
                begin = built_from[0]
                sums = {begin["begin"][end]: begin["sums"][node] for node, end in (("a", "dialler"), ("b", "answerer"))}
                sums = copy.deepcopy(sums)
                planted = copy.deepcopy(entries)
                if edit:
                    edit(planted)
                    if planted == entries:
                        return "the edit changed nothing"
                return judge_run([json.dumps(entry) for entry in planted], scenario, sums).state

            self.expect(f"{name}, the sound recording", PASS, state(green, green))
            self.expect(f"{name}, the recording of the defect", FAIL, state(red, red))
            for what, edit in (SPOILED | UNPROVEN[green[0]["begin"]["steps"]]).items():
                self.expect(f"{name}, sound, {what}", UNSEEN, state(green, green, edit))
                self.expect(f"{name}, defect, {what}", UNSEEN, state(red, red, edit))
            self.expect(f"{name}, a poll that waited 2 s", PASS, state(green, green, silence(2, 0)))
            self.expect(f"{name}, a link that dies at the end", FAIL, state(green, green, freeze))
            if scenario.one_transport:
                split = each_poll(0.1, other_transport)
                self.expect(f"{name}, two transports at the end", FAIL, state(green, green, split))
            if scenario.start != "dial":
                extra = [frame for frame in frames_where(green, msg=2, way="back", fate="delivered")]
                self.expect(f"{name}, the sound recording has answers", True, bool(extra))

    def table(self) -> None:
        """Check the scenario table, now and as releases come and go."""
        listed = releases.load()
        self.expect("the scenario table", [], scenarios.table_problems(listed))
        newest, previous = listed.newest.version, listed.previous.version
        for name in scenarios.PAIRS:
            for cell in scenarios.cells(name, listed):
                old = next((end for end in cell if end != TIP), newest)
                source = "compat-redial" if name == "compat-redial-single" and old == previous == "0.5.4" else name
                want = (source, (old, old)) if TIP in cell else None
                if name == "compat-restart" and old == previous == "0.5.4":
                    want = None
                self.expect(f"the control of {cell} in {name}", want, scenarios.control(name, cell, listed))
        ident = "f" * 40
        later = releases.Releases(releases.Release("9.9.9", ident), listed.newest, listed.dialler)
        stale = [cell for s in scenarios.PAIRS.values() for cell in s.left_out if listed.previous.version in cell]
        found = [problem for problem in scenarios.table_problems(later) if "leaves out" in problem]
        self.expect("left-out cells outliving their release", len(stale), len(found))
        if listed.previous.version == listed.dialler.version:
            cells = scenarios.cells("compat-second-transport", later)
            old = listed.dialler.version
            self.expect("the pinned dialler once its release has gone", True, {(old, TIP), (old, old)} <= set(cells))
            self.expect("the cells then", 9, len(cells))

    def labels(self) -> None:
        """Check the label for each kind of result and control."""
        for runs, control, role, want in LABELS:
            got = label(cell_state(runs), role, None if control is None else cell_state(control))
            self.expect(f"label for {runs} against {control}", want, got if got == want else got.split(":")[0])

    def verdicts(self) -> None:
        """Judge planted runs of a whole scenario, and check text and status."""
        name = "compat-one-way"
        red, green = fixture(f"{name}-red"), fixture(f"{name}-green")
        listed = releases.load()
        newest = listed.newest.version
        cases: list[tuple[str, dict[Cell, Any], int, str]] = [
            ("all sound", {(TIP, TIP): green, (newest, newest): green}, 0, ": ok"),
            ("the version under test fails", {(TIP, TIP): red, (newest, newest): green}, 1, "REGRESSION"),
            ("both fail", {(TIP, TIP): red, (newest, newest): red}, 1, "BOTH"),
            ("the control fails", {(TIP, TIP): green, (newest, newest): red}, 1, "CONTROL FAILED"),
            ("the control left no record", {(TIP, TIP): red, (newest, newest): None}, 1, "nothing to compare with"),
            ("the version under test left no record", {(TIP, TIP): None, (newest, newest): green}, 1, "NOT OBSERVED"),
            ("no such pairs", {}, 2, "no pair of it"),
        ]
        for what, planted, want, text in cases:
            with tempfile.TemporaryDirectory() as scratch:
                status, printed = self.planted_run(Path(scratch), name, planted, listed)
            self.expect(f"{what}: exit status", want, status)
            self.expect(f"{what}: says {text}", True, text in printed)

    @staticmethod
    def planted_run(out: Path, name: str, planted: dict[Cell, Any], listed: releases.Releases) -> tuple[int, str]:
        """Lay out a run's directory from recordings, and judge it."""
        jobs = []
        for cell, entries in planted.items():
            ident = f"{cell[0]}-{cell[1]}"
            params = {"scenario": name, "dialler": cell[0], "answerer": cell[1]}
            jobs.append(f"{ident}\t{json.dumps(params)}\n")
            for version in cell:
                built = out / "binaries" / version
                built.mkdir(parents=True, exist_ok=True)
                sums = "".join(f"sha256 {binary} {version}\n" for binary in ("fips", "fipsctl"))
                (built / "manifest").write_text(sums, encoding="utf-8")
            if entries is None:
                continue
            entries = copy.deepcopy(entries)
            entries[0]["begin"] |= params
            entries[0]["sums"] = {
                node: dict.fromkeys(("fips", "fipsctl"), version) for node, version in zip(("a", "b"), cell)
            }
            (out / "pairs" / ident).mkdir(parents=True)
            text = "".join(json.dumps(entry) + "\n" for entry in entries)
            (out / "pairs" / ident / "record.jsonl").write_text(text, encoding="utf-8")
        (out / "jobs").write_text("".join(jobs), encoding="utf-8")
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            status = judge(name, out, listed)
        return status, printed.getvalue()


def self_test() -> int:
    """Run every case."""
    test = SelfTest()
    test.recordings()
    test.table()
    test.labels()
    test.verdicts()
    for line in test.wrong:
        print(f"judge: self-test WRONG: {line}")
    print(f"judge: self-test {'failed' if test.wrong else 'passed'}, {test.ran} cases")
    return 1 if test.wrong else 0


def main(argv: list[str]) -> int:
    """Run the self-test, or judge one scenario."""
    try:
        if argv == ["--self-test"]:
            return self_test()
        if len(argv) == 2 and argv[0] == "--trim":
            print("\n".join(trim(Path(argv[1]).read_text(encoding="utf-8").splitlines())))
            return 0
        if len(argv) == 2 and argv[0] in scenarios.PAIRS:
            return judge(argv[0], Path(argv[1]), releases.load())
    except (OSError, ValueError, releases.Unreadable) as err:
        print(f"judge: could not judge: {type(err).__name__}: {err}", file=sys.stderr)
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
