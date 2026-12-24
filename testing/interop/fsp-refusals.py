#!/usr/bin/env python3
"""Judge a node's `Session AEAD decryption failed` lines: rekey probe or fault.

An initiator that completes a session rekey sends an empty probe under the new
keys right behind its last handshake message, and another with each resend of
that message (FRC-1501 Section 4.3.4). The receiver cannot open a probe that
arrives before the message, whose message was lost, or whose rekey lost to a
crossing one, and logs the line. The probe carries no application data, and
the initiator seals data under the old keys until the peer answers under the
new ones, so such a line is not a fault. Any other one is: a frame that a peer
had sealed was lost.

A line on this node for `src=X counter=N` is explained only when all of these
hold:

  1. this node logged that it answered X's rekey setup at most HOLD seconds
     earlier;
  2. it has not logged since then that it completed that rekey as responder,
     that the answer expired, that it established a new session with X, or
     that it started again; and if it cut over to a rekey of its own instead
     (the two crossed), the line is within CROSS seconds of the first such
     cutover;
  3. N is a probe's counter, and the line is no earlier after the answer than
     that probe is sent (RUNG, less SLACK);
  4. it is the first refusal of that counter from X since the answer.

A refusal that cannot be read in full is unexplained. A rekey line whose time
or peer cannot be read leaves the whole log without a verdict: skipping one
that ends a rekey would excuse what follows it. `reason=` is not used:
releases before v0.6.0 do not log it, and `Replay` there means only that some
held key had already used the counter.

Usage: fsp-refusals.py <nodes.env> <node-id>   (the node's log on stdin)
       fsp-refusals.py --self-test

Prints `explained=<n> unexplained=<n>`, then each unexplained line after its
reason. Exit: 0 every line is explained, 3 one is not, 2 when nothing could be
judged (node names or a rekey line unreadable, no debug line of the session
handler on stdin, so that no refusal could be there either, a self-test case
with the wrong verdict). 1 is left to a Python traceback, so that a crash is
never taken for a verdict.
"""

from __future__ import annotations

import hashlib
import re
import sys
from datetime import datetime
from pathlib import Path

REFUSED = "Session AEAD decryption failed"

# The lines read beside the refusals, as this checkout logs them.
# check-log-levels.py requires each to be logged at a level the generated
# RUST_LOG enables: if ANSWERED went missing every probe would be a failure,
# but without any of the others the rule would excuse more than it should and
# nothing would show it.
ANSWERED = "FSP rekey: answered the peer's setup, awaiting msg3"
DONE = "FSP rekey cutover complete (responder)"
EXPIRED = "FSP rekey setup answered for the peer expired without msg3"
OWN = "FSP rekey cutover complete (initiator)"
ESTABLISHED = "Session established ("
STARTED = "FIPS running"
CURRENT_LINES = (ANSWERED, DONE, EXPIRED, OWN, ESTABLISHED, STARTED)
# The same events as v0.5.x logs them, where its words differ.
OLD_ANSWERED = "FSP rekey: processed peer's msg1, sent msg2, awaiting msg3"
OLD_DONE = "FSP rekey: completed XK as responder"
OLD_EXPIRED = "FSP rekey armed by peer expired without msg3"
OPENS = (ANSWERED, OLD_ANSWERED)
ENDS = (DONE, OLD_DONE, EXPIRED, OLD_EXPIRED, ESTABLISHED)

# Seconds from the handshake message to the probe with counter 0, 1, ...: the
# message itself and its resends. A later counter is sent only after the
# initiator has given up waiting and cut over, so it can carry data.
RUNG = (0, 1, 3, 7, 15)
SLACK = 0.05
CROSS = 1.0
HOLD = 41.0

ANSI = re.compile(r"\x1b\[[0-9;]*m")
STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6})\d*Z ")
PEER = re.compile(r" (?:src|peer)=(\S+)")
# The target and level of a refusal: a log with none of these cannot show one.
LIVE = re.compile(r"Z DEBUG fips::node::handlers::session: ")
COUNTER = re.compile(r" counter=(\d+)(?: |$)")
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


class Unreadable(Exception):
    """The input cannot support a verdict."""


def short_addr(npub: str) -> str:
    """The node address prefix a daemon logs for a peer it has no name for:
    the start of the SHA-256 of the public key in <npub>."""
    acc = bits = 0
    key = bytearray()
    for ch in npub[5:-6]:
        acc = acc << 5 | BECH32.index(ch)
        bits += 5
        if bits >= 8:
            bits -= 8
            key.append(acc >> bits & 0xFF)
    return hashlib.sha256(key[:32]).hexdigest()[:8] + "..."


def node_names(manifest: str) -> dict[str, str]:
    """Every form a log names a node by, mapped to its id, from the text of
    nodes.env: the id, the npub, the shortened npub, the shortened address."""
    ids = re.search(r'^INTEROP_NODE_IDS="([^"]+)"$', manifest, re.M)
    npubs = re.search(r'^INTEROP_NODE_NPUBS="([^"]+)"$', manifest, re.M)
    if not ids or not npubs:
        raise Unreadable("no node ids or npubs in the manifest")
    names = {}
    for token in npubs[1].split():
        node, _, npub = token.partition(":")
        if not re.fullmatch(f"npub1[{BECH32}]{{58}}", npub):
            raise Unreadable(f"bad npub for node {node!r} in the manifest")
        for form in (node, npub, f"{npub[:9]}...{npub[-4:]}", short_addr(npub)):
            if names.setdefault(form, node) != node:
                raise Unreadable(f"{form} names both {names[form]} and {node}")
    missing = set(ids[1].split()) - set(names.values())
    if missing:
        raise Unreadable(f"no npub in the manifest for {' '.join(sorted(missing))}")
    return names


def judge(text: str, names: dict[str, str]) -> tuple[int, list[tuple[str, str]]]:
    """The number of explained refusals in a node's log, and the unexplained
    ones as (reason, line)."""
    answered: dict[str, float] = {}
    crossed: dict[str, float] = {}
    seen: dict[str, set[int]] = {}
    explained, unexplained, live = 0, [], False
    for raw in text.splitlines():
        line = ANSI.sub("", raw).rstrip()
        stamp, who = STAMP.match(line), PEER.search(line)
        live = live or LIVE.search(line) is not None
        peer = names.get(who[1]) if who else None
        at = datetime.fromisoformat(f"{stamp[1]}+00:00").timestamp() if stamp else None
        if REFUSED in line:
            count = COUNTER.search(line)
            if at is None or peer is None or count is None:
                why = "no readable time, sender or counter"
            else:
                n, since = int(count[1]), answered.get(peer)
                if since is None:
                    why = "no answered rekey setup is open"
                elif at - since > HOLD:
                    why = "the answered setup is too old"
                elif peer in crossed and at - crossed[peer] > CROSS:
                    why = "after this node's own cutover"
                elif n >= len(RUNG):
                    why = "past the last probe's counter"
                elif at - since < RUNG[n] - SLACK:
                    why = "earlier than that probe is sent"
                elif n in seen[peer]:
                    why = "that counter was refused before"
                else:
                    why = None
                    explained += 1
                if since is not None:
                    seen[peer].add(n)
            if why:
                unexplained.append((why, line))
        elif STARTED in line:
            answered.clear()
        elif any(text in line for text in (*OPENS, *ENDS, OWN)):
            if at is None or peer is None:
                raise Unreadable(f"no readable time or peer in: {line}")
            if OWN in line:
                crossed.setdefault(peer, at)
                continue
            answered.pop(peer, None)
            crossed.pop(peer, None)
            if any(text in line for text in OPENS):
                answered[peer], seen[peer] = at, set()
    if not live:
        raise Unreadable("no debug line of the session handler in the log")
    return explained, unexplained


# ── Self-test ────────────────────────────────────────────────────────

SELF_NPUB = "npub1w9df30ct3afctmanagqu3pcnyfy2d32t4jwrvn96paqycra7l3dqfq9pgg"
SELF_ENV = f'INTEROP_NODE_IDS="a2"\nINTEROP_NODE_NPUBS="a2:{SELF_NPUB} "\n'


def planted(*events: tuple[float, str, str]) -> str:
    """A log with one line for each (seconds, message, fields)."""
    return "\n".join(
        f"2026-01-01T00:{int(s) // 60:02}:{s % 60:09.6f}Z DEBUG fips::node::handlers::session: {msg} {fields}"
        for s, msg, fields in events
    )


def self_test() -> list[str]:
    """The planted cases that did not get the counts they should have."""
    def refused(s, n, src="a2"):
        return (s, f"{REFUSED} (all epochs)", f"src={src} counter={n}")

    answer, done = (10, ANSWERED, "src=a2"), (10.5, DONE, "peer=a2")
    own, old = (10.2, OWN, "peer=a2"), (10, OLD_ANSWERED, "src=a2")
    early = [refused(at, n) for n, at in enumerate((10.9, 12.9, 16.9, 24.9), 1)]
    cases = [
        ("probe ahead of its message", (1, 0), [answer, refused(10.01, 0), done]),
        ("probe at a v0.5.x node", (1, 0), [old, refused(10.01, 0)]),
        ("probe named by address", (1, 0), [answer, refused(10.01, 0, "7fe56444...")]),
        ("probes of the resends", (4, 0),
         [answer, refused(11, 1), refused(13, 2), refused(17, 3), refused(25, 4)]),
        ("probe of a crossed rekey", (1, 0), [answer, own, refused(10.3, 0)]),
        ("outside a rekey", (0, 1), [refused(10, 0)]),
        ("another sender's rekey", (0, 1), [answer, refused(10.01, 0, "a3")]),
        ("after the responder's cutover", (0, 1), [answer, done, refused(10.6, 0)]),
        ("after a v0.5.x responder finished", (0, 1),
         [old, (10.5, OLD_DONE, "src=a2"), refused(10.6, 0)]),
        ("after the answer expired", (0, 1),
         [answer, (50, EXPIRED, "peer=a2"), refused(50.5, 0)]),
        ("after a v0.5.x answer expired", (0, 1),
         [old, (40.4, OLD_EXPIRED, "peer=a2"), refused(40.9, 1)]),
        ("after a new session", (0, 1),
         [answer, (12, ESTABLISHED, "src=a2"), refused(12.5, 1)]),
        ("after a restart", (0, 1), [answer, (12, STARTED, ""), refused(12.5, 1)]),
        ("answer past its hold", (0, 1), [answer, refused(52, 0)]),
        ("long after a crossed rekey", (0, 1), [answer, own, refused(12, 1)]),
        ("at a second own cutover", (0, 1),
         [answer, own, (45, OWN, "peer=a2"), refused(45.2, 1)]),
        ("rekey after a crossed one", (1, 0),
         [answer, own, (45, ANSWERED, "src=a2"), refused(45.01, 0)]),
        ("own cutover before the answer", (1, 0),
         [(5, OWN, "peer=a2"), answer, refused(10.01, 0)]),
        ("resend counters ahead of the resends", (0, 4), [answer, *early]),
        ("data right behind the probe", (1, 1),
         [answer, refused(10.01, 0), refused(10.02, 1)]),
        ("data after an assumed cutover", (0, 1), [answer, refused(42, 5)]),
        ("one counter twice", (1, 1), [answer, refused(10.01, 0), refused(10.02, 0)]),
        ("line with no counter", (0, 1), [answer, (10.01, REFUSED, "src=a2")]),
    ]
    names, wrong = node_names(SELF_ENV), []
    for what, want, events in cases:
        ok, bad = judge(planted(*events), names)
        if (ok, len(bad)) != want:
            wrong.append(f"{what}: explained {ok}, unexplained {len(bad)}, want {want}")
    for what, call in (
        ("empty log", lambda: judge("", names)),
        ("log at info",
         lambda: judge(planted(answer, done).replace("DEBUG", " INFO"), names)),
        ("cutover of an unknown peer",
         lambda: judge(planted(answer, (10.5, DONE, "peer=x9")), names)),
        ("cutover with no peer", lambda: judge(planted(answer, (10.5, DONE, "")), names)),
        ("one npub for two nodes",
         lambda: node_names(SELF_ENV.replace('S="a2:', f'S="b1:{SELF_NPUB} a2:'))),
        ("manifest without npubs", lambda: node_names('INTEROP_NODE_IDS="a2"\n')),
        ("node without an npub", lambda: node_names(SELF_ENV.replace('S="a2"', 'S="a2 b1"'))),
    ):
        try:
            call()
            wrong.append(f"{what}: judged")
        except Unreadable:
            pass
    return wrong


def main(argv: list[str]) -> int:
    """Run the self-test, or judge the log on stdin."""
    if argv == ["--self-test"]:
        wrong = self_test()
        for w in wrong:
            print(f"self-test: {w}")
        return 2 if wrong else 0
    if len(argv) != 2:
        print("usage: fsp-refusals.py <nodes.env> <node-id> | --self-test")
        return 2
    try:
        names = node_names(Path(argv[0]).read_text(encoding="utf-8"))
        if argv[1] not in names.values():
            raise Unreadable(f"node {argv[1]!r} is not in the manifest")
        text = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        explained, unexplained = judge(text, names)
    except (OSError, UnicodeDecodeError, Unreadable) as e:
        print(f"not judged: {e}")
        return 2
    print(f"explained={explained} unexplained={len(unexplained)}")
    for why, line in unexplained:
        print(f"{why}: {line}")
    return 3 if unexplained else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
