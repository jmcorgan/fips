#!/usr/bin/env python3
"""Run one pair of daemons on this container's loopback and record what happens.

compat.sh starts one container per pair, with no network but its own loopback,
so pairs share no port, address or privilege. In it run the dialler `a`, the
answerer `b`, two relays standing for the answerer's two addresses, and this
script, which starts the daemons, works the relays through the scenario's
steps and asks both daemons for their peers every `poll_s` seconds.

    pair.py <out-dir> '<json from scenarios.py>'

It judges nothing. <out-dir>/record.jsonl gets one JSON object per line, in
the order things happened, `t` in seconds since the dialler first started:

    {"begin": {...}, "sums": {"a": {...}, "b": {...}}}
        the parameters, and the sha256 of each binary started
    {"t": 1.2, "a": P, "b": P}
        a poll. P is null (no peer), "err: ..." (could not ask), or
        [packets received, session start in ms, transport type]; a field the
        daemon did not report is null in it
    {"t": 1.2, "mark": "cut" | "heal"}
        a step was taken
    {"t": 1.2, "msg": 1|2, "addr": 0|1, "way": "out"|"back", "at": 1.1,
     "fate": "delivered" | "dropped"}
        a handshake frame: which message, which of the two addresses, from
        the dialler (out) or to it (back), when it reached the relay, and
        when (`t`) and how it left
    {"t": 1.2, "exit": "a", "code": 1}
        a daemon ended before it was told to
    {"t": 80.0, "end": "done" | <why it stopped early>, "tcp": {...}}
        the last line; the TCP relay's connections and bytes each way

The relays see the frames as they are on the wire: a first handshake message
is 114 bytes and starts 0x01, its answer is 69 bytes and starts 0x02
(crates/fips-core/src/proto/fmp/wire.rs).
"""

from __future__ import annotations

import hashlib
import heapq
import itertools
import json
import os
import select
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

from derive_keys import derive_full

BINARIES = Path("/binaries")
# The dialler gives a silent link up after about 30 s. One that has not after
# this long is not going to, and the run stops without the `heal` mark.
DROP_LIMIT = 120.0
LENGTHS = {1: 114, 2: 69}
# The dialler's sockets, the answerer's, and the relays standing for the
# answerer's two addresses. A UDP relay forwards from its port plus 1000.
A_PORTS = (20000, 20001)
B_PORTS = (20002, 20003)
RELAY_PORTS = (20004, 20005)

Address = tuple[str, int]


def local(port: int) -> Address:
    """A loopback address."""
    return ("127.0.0.1", port)


class Recorder:
    """Writes the record; the relays and the main thread share it."""

    def __init__(self, path: Path) -> None:
        self.file: TextIO = path.open("w", encoding="utf-8")
        self.lock = threading.Lock()
        self.zero = time.monotonic()

    def now(self) -> float:
        """Seconds since the dialler first started."""
        return time.monotonic() - self.zero

    def write(self, **entry: Any) -> None:
        """Append one entry."""
        with self.lock:
            print(json.dumps(entry), file=self.file, flush=True)

    def frame(self, addr: int, way: str, message: int, arrived: float, fate: str) -> None:
        """Record a handshake frame leaving a relay, or being dropped there."""
        self.write(t=round(self.now(), 3), msg=message, addr=addr, way=way, at=round(arrived, 3), fate=fate)


def message_kind(frame: bytes) -> int:
    """1 or 2 for a handshake frame, 0 for anything else."""
    kind = frame[0] if frame else 0
    return kind if LENGTHS.get(kind) == len(frame) else 0


class Relay:
    """One of the answerer's addresses. `steps` changes these while it runs."""

    def __init__(self, addr: int, target: Address, record: Recorder, delay: float) -> None:
        self.addr = addr
        self.target = target
        self.record = record
        # Seconds each way, and more for what the dialler sends or is sent.
        self.delay = delay
        self.extra_out = 0.0
        self.extra_back = 0.0
        # Whether anything gets back to the dialler.
        self.returns = True


class UdpRelay(Relay):
    """An address reached over UDP; UdpLoop moves its datagrams."""

    def __init__(self, addr: int, target: Address, record: Recorder, delay: float) -> None:
        super().__init__(addr, target, record, delay)
        self.near = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.near.bind(local(RELAY_PORTS[addr]))
        self.far = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.far.bind(local(RELAY_PORTS[addr] + 1000))
        self.dialler: Address | None = None


@dataclass(order=True)
class Datagram:
    """One datagram on its way, ordered by when it is due."""

    due: float
    serial: int
    relay: UdpRelay = field(compare=False)
    outward: bool = field(compare=False)
    data: bytes = field(compare=False)
    arrived: float = field(compare=False)

    def send(self) -> None:
        """Send it on, and record it if it is a handshake frame."""
        relay = self.relay
        target = relay.target if self.outward else relay.dialler
        assert target
        try:
            (relay.far if self.outward else relay.near).sendto(self.data, target)
        except OSError:
            return
        self.note("delivered")

    def note(self, fate: str) -> None:
        """Record what became of it if it is a handshake frame."""
        if kind := message_kind(self.data):
            self.relay.record.frame(self.relay.addr, "out" if self.outward else "back", kind, self.arrived, fate)


class UdpLoop(threading.Thread):
    """Forwards the datagrams of every UDP address, late or not at all.

    One loop and one queue for both addresses, because the scenarios are about
    which of two frames arrives first. With a thread each, a busy host could
    run them in either order.
    """

    def __init__(self, relays: list[UdpRelay], record: Recorder) -> None:
        super().__init__(daemon=True)
        self.relays = relays
        self.record = record
        self.queue: list[Datagram] = []

    def run(self) -> None:
        """Move datagrams until the process ends."""
        serial = itertools.count()
        sockets = {sock: relay for relay in self.relays for sock in (relay.near, relay.far)}
        while True:
            wait = max(0.0, self.queue[0].due - self.record.now()) if self.queue else None
            select.select(list(sockets), [], [], wait)
            self.send_due()
            # Looked at once more, first address first: a wait that ends
            # between two dials can see the second and have missed the first.
            ready = select.select(list(sockets), [], [], 0)[0]
            for sock in ready:
                relay = sockets[sock]
                try:
                    data, source = sock.recvfrom(65536)
                except OSError:
                    continue
                outward = sock is relay.near
                if outward:
                    relay.dialler = source
                now = self.record.now()
                extra = relay.extra_out if outward else relay.extra_back
                datagram = Datagram(now + relay.delay + extra, next(serial), relay, outward, data, now)
                if outward or (relay.returns and relay.dialler):
                    heapq.heappush(self.queue, datagram)
                else:
                    datagram.note("dropped")

    def send_due(self) -> None:
        """Send what is due, keeping what follows as far behind it as it was.

        A loop the host held up would otherwise send two frames together that
        were to arrive one after the other.
        """
        while self.queue and self.queue[0].due <= (now := self.record.now()):
            datagram = heapq.heappop(self.queue)
            for later in self.queue:
                later.due += now - datagram.due
            datagram.send()


class FrameReader:
    """Finds the handshake frames in one direction of a TCP stream."""

    def __init__(self) -> None:
        self.pending = b""

    def feed(self, data: bytes) -> list[int]:
        """The kinds of the handshake frames this data completes."""
        self.pending += data
        kinds = []
        while len(self.pending) >= 4:
            payload = int.from_bytes(self.pending[2:4], "little")
            # A handshake frame counts all after its 4-byte prefix; an
            # encrypted one leaves out the rest of its header and its tag.
            total = 4 + payload if self.pending[0] & 0x0F else 32 + payload
            if len(self.pending) < total:
                break
            if kind := message_kind(self.pending[:total]):
                kinds.append(kind)
            self.pending = self.pending[total:]
        return kinds


class TcpRelay(Relay, threading.Thread):
    """Accepts at once and passes the data on late."""

    def __init__(self, addr: int, target: Address, record: Recorder, delay: float) -> None:
        Relay.__init__(self, addr, target, record, delay)
        threading.Thread.__init__(self, daemon=True)
        self.counts = {"connections": 0, "out": 0, "back": 0}
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(local(RELAY_PORTS[addr]))
        self.listener.listen(50)

    def run(self) -> None:
        """Accept connections until the process ends."""
        while True:
            near, _ = self.listener.accept()
            try:
                far = socket.create_connection(self.target)
            except OSError:
                near.close()
                continue
            self.counts["connections"] += 1
            for sock in (near, far):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for ends in ((near, far, "out"), (far, near, "back")):
                threading.Thread(target=self.pump, args=ends, daemon=True).start()

    def pump(self, source: socket.socket, sink: socket.socket, way: str) -> None:
        """Copy one direction, each read as late as the last."""
        reader = FrameReader()
        extra = self.extra_out if way == "out" else self.extra_back
        queue: list[tuple[float, bytes, list[int], float]] = []
        ended = False
        try:
            while queue or not ended:
                now = self.record.now()
                if queue and queue[0][0] <= now:
                    _, data, kinds, arrived = queue.pop(0)
                    if not data:
                        break
                    sink.sendall(data)
                    self.counts[way] += len(data)
                    for kind in kinds:
                        self.record.frame(self.addr, way, kind, arrived, "delivered")
                    continue
                wait = queue[0][0] - now if queue else None
                if ended:
                    time.sleep(wait or 0)
                elif select.select([source], [], [], wait)[0]:
                    data, now = source.recv(65536), self.record.now()
                    queue.append((now + self.delay + extra, data, reader.feed(data), now))
                    ended = not data
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            for sock in (source, sink):
                sock.close()


class Node:
    """One daemon: its files, its process, and what it says of its peer."""

    def __init__(self, name: str, version: str, out: Path) -> None:
        self.name = name
        self.binaries = BINARIES / version
        self.dir = out / name
        self.dir.mkdir()
        self.log = out / f"{name}.log"
        self.process: subprocess.Popen[bytes] | None = None

    def configure(self, secret: str, transports: dict[str, Any], peers: list[Any], multipath: bool) -> None:
        """Write the key and the configuration.

        Releases before 0.6.0 have no `path` settings and ignore them.
        """
        key = os.open(self.dir / "fips.key", os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(key, f"{secret}\n".encode())
        os.close(key)
        config = {
            "node": {
                "identity": {"persistent": True},
                "control": {"enabled": True, "socket_path": str(self.dir / "control.sock")},
                "rendezvous": {"lan": {"enabled": False}},
                "native_api": {"enabled": False},
                "path": {"enabled": multipath},
            },
            "tun": {"enabled": False},
            "dns": {"enabled": False},
            "transports": transports,
            "peers": peers,
        }
        # JSON is YAML.
        (self.dir / "fips.yaml").write_text(json.dumps(config, indent=1), encoding="utf-8")

    def sums(self) -> dict[str, str]:
        """The sha256 of the two binaries this node is run and asked with."""
        return {
            name: hashlib.sha256((self.binaries / name).read_bytes()).hexdigest() for name in ("fips", "fipsctl")
        }

    def start(self) -> None:
        """Start the daemon, appending to its log."""
        env = os.environ | {"RUST_LOG": "info,fips=debug,fips_core=debug", "NO_COLOR": "1"}
        with self.log.open("ab") as log:
            self.process = subprocess.Popen(
                [self.binaries / "fips", "-c", self.dir / "fips.yaml"], stdout=log, stderr=subprocess.STDOUT, env=env
            )

    def peer(self) -> list[Any] | str | None:
        """What the daemon says of its one peer, in the record's form."""
        command = [self.binaries / "fipsctl", "-s", self.dir / "control.sock", "show", "peers"]
        try:
            asked = subprocess.run(command, capture_output=True, text=True, timeout=5, check=True)
            reply = json.loads(asked.stdout)
            peers = reply.get("data", reply)["peers"]
        except (subprocess.SubprocessError, OSError, ValueError, KeyError, AttributeError) as err:
            return f"err: {type(err).__name__}"
        if not peers:
            return None
        found = peers[0]
        received = found.get("stats", {}).get("packets_recv")
        return [received, found.get("authenticated_at_ms"), found.get("transport_type")]


def keys(seed: str, order: str) -> dict[str, tuple[str, str, str]]:
    """Two identities, the smaller node address with the end `order` names.

    The smaller address wins when two handshakes of a pair cross, so which
    end has it changes what the pair does.
    """
    for attempt in itertools.count():
        pair = {name: derive_full(f"{seed}-{attempt}", name) for name in ("a", "b")}
        if (bytes.fromhex(pair["a"][2]) < bytes.fromhex(pair["b"][2])) == (order == "dialler-small"):
            return pair
    raise AssertionError("unreachable")


class Run:
    """One pair from start to end."""

    def __init__(self, out: Path, params: dict[str, Any]) -> None:
        self.params = params
        self.record = Recorder(out / "record.jsonl")
        delay = params["delay_ms"] / 1000
        second = params["second"]
        tcp = second == "tcp"
        ports = (B_PORTS[0], B_PORTS[0] if second == "udp-same" else B_PORTS[1])
        self.relays: tuple[Relay, Relay] = (
            UdpRelay(0, local(ports[0]), self.record, delay),
            (TcpRelay if tcp else UdpRelay)(1, local(ports[1]), self.record, delay),
        )
        self.relays[1].extra_out = (params["tcp_late_ms"] if tcp else params["skew_ms"]) / 1000
        self.relays[1].extra_back = params["tcp_late_ms"] / 1000

        self.nodes = {"a": Node("a", params["dialler"], out), "b": Node("b", params["answerer"], out)}
        pair = keys(params["seed"], params["order"])
        names = ("udp/one", {"udp-same": "udp/one", "udp-other": "udp/two", "tcp": "tcp"}[second])
        peer = {
            "npub": pair["b"][1],
            "alias": "b",
            "connect_policy": "auto_connect",
            "addresses": [
                {"transport": names[k], "addr": f"127.0.0.1:{RELAY_PORTS[k]}", "priority": 100 + k}
                for k in (0, 1)
            ],
        }
        self.nodes["a"].configure(pair["a"][0], self.transports(A_PORTS), [peer], params["multipath"])
        self.nodes["b"].configure(pair["b"][0], self.transports(B_PORTS), [], params["multipath"])

    def transports(self, ports: tuple[int, int]) -> dict[str, Any]:
        """A node's transports, for the scenario's kind of second address."""
        first, other = ({"bind_addr": f"127.0.0.1:{port}"} for port in ports)
        second = self.params["second"]
        if second == "tcp":
            return {"udp": {"one": first}, "tcp": other}
        return {"udp": {"one": first} | ({"two": other} if second == "udp-other" else {})}

    def mark(self, name: str) -> float:
        """Record a step, and return when it was."""
        now = self.record.now()
        self.record.write(t=round(now, 3), mark=name)
        return now

    def poll(self) -> list[Any] | str | None:
        """Ask both ends, record it, and return what the dialler said."""
        said = {name: node.peer() for name, node in self.nodes.items()}
        self.record.write(t=round(self.record.now(), 3), **said)
        return said["a"]

    def exited(self) -> bool:
        """Record a daemon that is gone."""
        for name, node in self.nodes.items():
            if node.process and node.process.poll() is not None:
                self.record.write(t=round(self.record.now(), 3), exit=name, code=node.process.returncode)
                return True
        return False

    def go(self) -> None:
        """Run the scenario's steps, polling throughout, and write the end."""
        params, first = self.params, self.relays[0]
        steps, watch = params["steps"], params["watch_s"]
        self.record.write(begin=params, sums={name: node.sums() for name, node in self.nodes.items()})
        UdpLoop([relay for relay in self.relays if isinstance(relay, UdpRelay)], self.record).start()
        if isinstance(self.relays[1], TcpRelay):
            self.relays[1].start()
        self.nodes["b"].start()
        time.sleep(1.0)
        if steps == "one-way":
            first.returns = False
        elif steps == "redial":
            # The link must rest on the first address, or the redial misses
            # the defect. An answerer that hears the dialler before the second
            # dial moves the link to the second, so the first answer is late
            # here too.
            first.extra_back = params["late_ms"] / 1000
        self.nodes["a"].start()
        self.record.zero = time.monotonic()

        ends = watch if steps in ("one-way", "second-transport") else None
        cut: float | None = None
        why, due = "done", 0.0
        while ends is None or self.record.now() < ends:
            peer, now = self.poll(), self.record.now()
            if self.exited():
                why = "a daemon exited"
                break
            if steps == "redial" and ends is None:
                if cut is None and isinstance(peer, list):
                    first.extra_back = 0.0
                if cut is None and now >= params["age_s"]:
                    for relay in self.relays:
                        relay.returns = False
                    cut = self.mark("cut")
                elif cut is not None and peer is None:
                    first.extra_back = params["late_ms"] / 1000
                    for relay in self.relays:
                        relay.returns = True
                    ends = self.mark("heal") + watch
                elif cut is not None and now > cut + DROP_LIMIT:
                    why = "the dialler never dropped the link"
                    break
            elif steps == "restart" and ends is None and now >= params["age_s"]:
                ends = self.restart() + watch
            # A fixed beat, so a run's polls can be counted against its length.
            due = max(due + params["poll_s"], self.record.now())
            time.sleep(max(0.0, due - self.record.now()))
        self.stop(why)

    def restart(self) -> float:
        """Kill the dialler, leave it down, and start it again.

        By then nothing gets back to it from the second address. Returns when
        it started.
        """
        node = self.nodes["a"]
        assert node.process
        self.mark("cut")
        node.process.send_signal(signal.SIGKILL)
        node.process.wait()
        node.process = None
        time.sleep(self.params["down_s"])
        self.relays[1].returns = False
        node.start()
        return self.mark("heal")

    def stop(self, why: str) -> None:
        """Write the end record, then stop both daemons."""
        relay = self.relays[1]
        tcp = relay.counts if isinstance(relay, TcpRelay) else None
        self.record.write(t=round(self.record.now(), 3), end=why, tcp=tcp)
        running = [node.process for node in self.nodes.values() if node.process]
        for process in running:
            process.terminate()
        for process in running:
            try:
                process.wait(15)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    Run(Path(sys.argv[1]), json.loads(sys.argv[2])).go()
