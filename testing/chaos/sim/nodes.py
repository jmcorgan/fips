"""Node churn simulation via docker stop/start.

Simulates node loss and recovery by stopping and restarting containers.
When a node restarts, its FIPS process starts fresh — all peer
connections, sessions, and routing state are lost. Peers detect the
loss via handshake/link timeouts and reconverge the spanning tree.

After restart, netem rules must be re-applied since tc state is lost
when the container stops.

A `docker stop` or `docker start` that runs past its bound is not fatal: the
timeout is logged and counted, and docker is asked what became of the
container. A timed-out stop is recorded as down whatever the answer, since the
daemon may still complete it; a timed-out start leaves the node down unless
docker reports it running, and the next tick tries again.
"""

from __future__ import annotations

import logging
import random
import subprocess
import time
from collections import deque
from dataclasses import dataclass, field

from .docker_exec import container_state, docker_exec_quiet, is_container_running
from .scenario import NodeChurnConfig
from .topology import SimTopology

log = logging.getLogger(__name__)

# Seconds a `docker stop` or `docker start` may take, and then the most spent
# asking docker for the container's state after one times out. The simulation
# loop is single-threaded, so a longer bound stalls every other manager; one
# timed-out call costs at most its bound plus SETTLE_BUDGET.
STOP_TIMEOUT = 15
START_TIMEOUT = 15
SETTLE_BUDGET = 5


@dataclass
class NodeState:
    node_id: str
    is_down: bool = False
    down_since: float | None = None
    restore_at: float | None = None


class NodeManager:
    """Manages node stop/start lifecycle."""

    def __init__(
        self,
        topology: SimTopology,
        config: NodeChurnConfig,
        rng: random.Random,
        netem_mgr=None,
        down_nodes: set[str] | None = None,
        veth_mgr=None,
        on_node_restart=None,
    ):
        self.topology = topology
        self.config = config
        self.rng = rng
        self.netem_mgr = netem_mgr
        self.veth_mgr = veth_mgr
        # `is not None`, not `or`: the runner passes its shared set while it
        # is still empty, and an empty set is falsy, so `or` replaced it with
        # a private one and no other manager ever saw a node go down.
        self.down_nodes = down_nodes if down_nodes is not None else set()
        self.on_node_restart = on_node_restart
        self.docker_timeouts = 0
        self.node_states: dict[str, NodeState] = {
            nid: NodeState(node_id=nid) for nid in topology.nodes
        }

    @property
    def down_count(self) -> int:
        return sum(1 for ns in self.node_states.values() if ns.is_down)

    def maybe_kill(self):
        """Attempt to stop a random node."""
        if self.down_count >= self.config.max_down_nodes:
            log.debug(
                "At max_down_nodes (%d), skipping churn",
                self.config.max_down_nodes,
            )
            return

        # Candidate: any node that's currently up
        up_nodes = [nid for nid, ns in self.node_states.items() if not ns.is_down]
        if not up_nodes:
            return

        self.rng.shuffle(up_nodes)

        for node_id in up_nodes:
            if self.config.protect_connectivity and self._would_disconnect(node_id):
                log.debug("Skipping %s (would disconnect graph)", node_id)
                continue

            down_duration = self.rng.uniform(
                self.config.down_duration_secs.min,
                self.config.down_duration_secs.max,
            )
            self._stop_node(node_id, down_duration)
            return

        log.debug("No safe node to kill (all would disconnect)")

    def restore_expired(self):
        """Restart nodes whose down duration has expired."""
        now = time.time()
        for nid, state in self.node_states.items():
            if state.is_down and state.restore_at and now >= state.restore_at:
                self._start_node(nid)

    def restore_all(self):
        """Restart all stopped nodes (for teardown — needed for log collection).

        A node whose start times out does not stop the others from being
        tried. The run's count of timed-out docker calls is logged here,
        since the status line that also shows it never reaches runner.log.
        """
        for nid, state in list(self.node_states.items()):
            if state.is_down:
                self._start_node(nid)
        if self.docker_timeouts:
            log.warning(
                "%d docker stop/start call(s) timed out during the run",
                self.docker_timeouts,
            )

    def _settle_timeout(self, cmd: list[str], bound: int, started: float,
                        container: str, running: bool) -> bool:
        """Count and log a docker call that ran past its bound, then settle.

        Polls `docker inspect` for at most SETTLE_BUDGET seconds and returns
        True once it reports the container in the state the call was meant
        to reach. Anything else -- the other state, or no answer -- returns
        False. The caller decides what that means for the node's record.
        """
        self.docker_timeouts += 1
        log.warning(
            "%s timed out after %ds (%.1fs elapsed); asking docker for the state of %s",
            " ".join(cmd), bound, time.monotonic() - started, container,
        )
        deadline = time.monotonic() + SETTLE_BUDGET
        state = None
        while (remaining := deadline - time.monotonic()) > 0:
            state = container_state(container, timeout=remaining)
            if state is running:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.5, remaining))
        seen = {True: "running", False: "not running", None: "in an unknown state"}[state]
        log.warning("%s is %s after %ds of asking", container, seen, SETTLE_BUDGET)
        return False

    def _stop_node(self, node_id: str, duration: float):
        """Stop a container, and record it as down unless the stop failed.

        A `docker stop` that exits non-zero -- the container already gone,
        the daemon refusing -- once left the node marked down anyway. Every
        figure the scenario reasons with is derived from that mark:
        `down_count` and so the `max_down_nodes` cap, `_would_disconnect`
        and so the `protect_connectivity` guard, and the shared
        `down_nodes` set that netem, links and traffic all skip. Returning
        before the mutation keeps the model equal to the mesh and lets the
        next churn tick retry the node.

        A stop that times out is different: the node is recorded as down
        whatever docker then reports. PID 1 has already been sent SIGTERM,
        and the daemon goes on with a stop after the CLI that asked for it
        is killed, so the container may stop at any later moment. Marked up,
        it would be invisible to the cap, the connectivity guard and the
        shared set, and nothing would start it again. Marked down, it is
        started at its restore time like any other stopped node: `docker
        start` exits 0 on a running container, and the start path then
        re-creates its veth pairs and re-applies netem.
        """
        container = self.topology.container_name(node_id)
        docker_exec_quiet(container, "kill 1", timeout=5)  # SIGTERM to PID 1
        # Use docker stop with a short grace period
        cmd = ["docker", "stop", "-t", "2", container]
        started = time.monotonic()
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=STOP_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            if not self._settle_timeout(cmd, STOP_TIMEOUT, started, container, running=False):
                log.warning(
                    "Recording %s as down: its stop may still complete", node_id,
                )
        else:
            if result.returncode != 0:
                log.warning(
                    "Failed to stop %s: %s; leaving %s marked up",
                    container, result.stderr.strip(), node_id,
                )
                return

        now = time.time()
        state = self.node_states[node_id]
        state.is_down = True
        state.down_since = now
        state.restore_at = now + duration

        # Tell other managers to skip this node
        self.down_nodes.add(node_id)

        log.info("Node STOPPED: %s (restore in %.0fs)", node_id, duration)

    def _start_node(self, node_id: str):
        """Start a stopped container and re-apply netem.

        A start that times out is settled by `_settle_timeout`; unless docker
        then reports the container running, the node stays down and the next
        `restore_expired` tick tries again.
        """
        container = self.topology.container_name(node_id)
        cmd = ["docker", "start", container]
        started = time.monotonic()
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=START_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            if not self._settle_timeout(cmd, START_TIMEOUT, started, container, running=True):
                log.warning("Leaving %s marked down; the next tick retries it", node_id)
                return
        else:
            if result.returncode != 0:
                log.warning("Failed to start %s: %s", container, result.stderr)
                return

        state = self.node_states[node_id]
        down_for = time.time() - state.down_since if state.down_since else 0
        state.is_down = False
        state.down_since = None
        state.restore_at = None

        # Clear the down-node flag before re-applying netem
        self.down_nodes.discard(node_id)

        log.info("Node STARTED: %s (was down %.0fs)", node_id, down_for)

        # Re-create veth pairs (container restart destroys netns), then
        # re-apply netem, and only then tell a node with bound interfaces to
        # start FIPS, so none of its probes crosses an unshaped link.
        if self.veth_mgr:
            time.sleep(1)
            # Churn's own record, not the shared set: netem's safety net also
            # adds to that set, on a docker hiccup or a crash churn did not
            # cause, and a pair deferred on that basis would never be rebuilt.
            stopped = {nid for nid, ns in self.node_states.items() if ns.is_down}
            try:
                self.veth_mgr.setup_node(node_id, stopped)
                if self.netem_mgr:
                    self.netem_mgr.setup_node(node_id)
            finally:
                # Whatever came of it, nothing more is coming for this start:
                # the entrypoint stops waiting, even for a pair left deferred.
                self.veth_mgr.mark_ready(node_id)
        elif self.netem_mgr:
            # Re-apply netem after a brief delay for the container to initialize
            time.sleep(1)
            self.netem_mgr.setup_node(node_id)

        # Notify callback (e.g., refresh npub for ephemeral identity nodes)
        if self.on_node_restart:
            self.on_node_restart(node_id)

    def _would_disconnect(self, node_id: str) -> bool:
        """Check if removing this node (plus currently-down nodes) disconnects the graph.

        Builds the subgraph of currently-up nodes (excluding the candidate)
        and checks connectivity via BFS.
        """
        # Active nodes: up and not the candidate
        active_nodes = set()
        for nid, state in self.node_states.items():
            if not state.is_down and nid != node_id:
                active_nodes.add(nid)

        if len(active_nodes) <= 1:
            return True  # Can't remove from a 1-node graph

        # Build adjacency for active nodes only
        adj: dict[str, list[str]] = {nid: [] for nid in active_nodes}
        for a, b in self.topology.edges:
            if a in active_nodes and b in active_nodes:
                adj[a].append(b)
                adj[b].append(a)

        # BFS
        start = next(iter(active_nodes))
        visited = set()
        queue = deque([start])
        while queue:
            node = queue.popleft()
            if node in visited:
                continue
            visited.add(node)
            for neighbor in adj[node]:
                if neighbor not in visited:
                    queue.append(neighbor)

        return len(visited) < len(active_nodes)
