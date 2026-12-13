"""Main simulation orchestration."""

from __future__ import annotations

import json
import logging
import os
import random
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from .assertions import (
    AgreementEdge,
    AssertionOutcome,
    BloomSendRateMonitor,
    Judged,
    confirm_pair,
    edge_crossings,
    evaluate_agreement,
    evaluate_baseline,
    evaluate_congestion_signals,
    evaluate_delivery,
    evaluate_discovery_limit,
    evaluate_max_dials,
    evaluate_max_errors,
    evaluate_max_kernel_drops,
    evaluate_max_replay_refusals,
    evaluate_max_parent_switches,
    evaluate_max_promotions,
    evaluate_max_stall,
    evaluate_min_parent_switches,
    evaluate_min_traffic,
    evaluate_path_floor,
    evaluate_active_timeouts,
    evaluate_path_switches,
    evaluate_paths_live,
    evaluate_lanes,
    evaluate_rescue,
    evaluate_reverse_heard,
    evaluate_switch_latency,
    switch_timeouts,
    evaluate_tree_parents,
    judge,
    pair_unsure,
    dropped_senders,
    switch_delays,
    uncarried_downs,
)
from . import paths
from .compose import generate_compose
from .config_gen import write_configs
from .capture import Capture
from .control import (
    query_peers,
    query_transports,
    snapshot_all_congestion,
    snapshot_all_mmp,
    snapshot_all_trees,
)
from .docker_exec import docker_compose, existing_containers, force_remove
from .link_swap import LinkSwapManager
from .links import LinkManager
from .logs import AnalysisResult, analyze_logs, collect_logs, write_sim_metadata
from .naming import name_suffix, run_labels
from .schedule import Schedule, StepError
from .netclaim import claim_network, remove_network
from .netem import NetemManager
from .nodes import NodeManager
from .peer_churn import PeerChurnManager
from .scenario import Scenario
from .topology import SimTopology, generate_topology
from .traffic import TrafficManager
from .veth import VethManager, mark_ready

log = logging.getLogger(__name__)

# The final snapshot waits until every node answers and this many identical
# consecutive tree reads, taken this far apart, agree, so the tree must hold
# still, with every node in it, for two intervals.
SETTLE_READS = 3
SETTLE_INTERVAL_SECS = 5
SETTLE_TIMEOUT_SECS = 90

# How far apart edge_agreement re-reads the ends of an edge that does not
# agree yet. A rekey's cutover outlasted no two reads this far apart in the
# planning runs, and one round across a mesh took up to 2 s. It is also the
# wait before the read that confirms a pair fault, so it must be at least
# PAIR_CONFIRM_SECS (sim/assertions.py).
REREAD_SECS = 3

# Printed in place of the assertion verdicts when setup aborts, followed by
# what raised. The mesh never finished forming, so an assertion would score a
# mesh that was never built: a run whose veth setup timed out printed
# `FAIL baseline` with four roots for a ring that was never wired. The line
# names what raised, not whose fault it was: a stalled host command and a node
# container that died during setup both end here.
NOT_SCORED = "NOT SCORED: run aborted in setup"
# The same for a scheduled step whose command failed: a down or a load that
# did not happen would be scored as though it had.
UNSCORED_STEP = "NOT SCORED: a scheduled step failed"


def not_scored_line(exc: BaseException, head: str = NOT_SCORED) -> str:
    """The NOT SCORED line for an abort: the exception's class and first line."""
    lines = str(exc).strip().splitlines()
    cause = type(exc).__name__ + (f": {lines[0]}" if lines else "")
    return f"{head} ({cause})"


class SimRunner:
    def __init__(self, scenario: Scenario):
        self.scenario = scenario
        # Setup draws only: the topology and the ephemeral node choice, made
        # once and in a fixed order. Everything drawn while the simulation
        # runs comes from `_stream` instead.
        self.rng = random.Random(scenario.seed)
        self._streams: dict[str, random.Random] = {}
        self.topology: SimTopology | None = None
        self.compose_file: str | None = None
        # Claimed in _setup; the compose file refers to it as external, so
        # `compose down` does not remove it and teardown must.
        self.network_name: str | None = None
        self.output_dir: str = self._resolve_output_dir(scenario)
        self._interrupted = False

        # Set when setup, warmup or the simulation loop raises. The exception
        # is logged rather than propagated, so nothing else on the return path
        # of run() carries the fact that the simulation did not complete.
        self.aborted = False
        # Set with `aborted` when the raise came from setup, to the NOT
        # SCORED line naming what raised. Teardown then collects the logs but
        # evaluates no assertions.
        self.setup_abort: str | None = None

        # Whether this run ever owned containers. Teardown runs from a
        # finally, so it runs after a failed setup too, and container names
        # are global: without this it would harvest whatever currently
        # answers to them. topology and compose_file are both set well
        # before the containers start and so cannot stand in for it.
        self._containers_started = False

        # Shared set of currently-down node IDs (updated by NodeManager,
        # read by NetemManager, LinkManager, TrafficManager)
        self._down_nodes: set[str] = set()

        # Managers (initialized during setup)
        self.veth_mgr: VethManager | None = None
        self.netem_mgr: NetemManager | None = None
        self.link_mgr: LinkManager | None = None
        self.link_swap_mgr: LinkSwapManager | None = None
        self.traffic_mgr: TrafficManager | None = None
        self.schedule: Schedule | None = None
        # A laned edge's per-node facts, its run-long captures and their
        # frames, and when the simulation loop began (the end of warmup).
        self.lanes: dict[str, dict] = {}
        self._lanecaps: list[tuple[str, str, Capture]] = []
        self.lane_frames: dict[str, dict[str, list[dict]]] = {}
        self.loop_start: float | None = None
        self.node_mgr: NodeManager | None = None
        self.peer_churn_mgr: PeerChurnManager | None = None

        # Post-run assertion monitors (sampled near end of run).
        self.bloom_rate_monitor: BloomSendRateMonitor | None = None
        self.assertion_outcomes: list[AssertionOutcome] = []
        # Set by the final snapshot. None means the snapshot never ran,
        # which the congestion assertion must treat as a failure rather
        # than as an absence of congestion.
        self.final_congestion: dict | None = None
        self.final_tree: dict | None = None
        # Set by _probe_delivery. None means the probe never ran, which the
        # delivery assertion reports as a harness failure.
        self.delivery_probe: dict | None = None
        # Set by _readedges: each edge on the round it is scored on, and
        # each node's last peer listing (None for a node that never
        # answered), kept as a record only.
        self.agreement_judged: list[Judged] | None = None
        self.final_peers: dict[str, list[dict] | None] = {}

    def _npub(self, node_id: str) -> str:
        """A node's npub: the one it reported if known, else its configured one."""
        if self.peer_churn_mgr and node_id in self.peer_churn_mgr.npub_cache:
            return self.peer_churn_mgr.npub_cache[node_id]
        return self.topology.nodes[node_id].npub

    def _startlanes(self) -> None:
        """Read each laned node's lane transport ids, start a capture on each
        lane of the frames addressed to its other lanes, and cross the far
        end's neighbour entries (VethManager.cross_lanes)."""
        outbound = self.topology.directed_outbound()
        for (a, b), _n in sorted(self.topology.edge_lanes.items()):
            for node, peer in ((a, b), (b, a)):
                container = self.topology.container_name(node)
                data = query_transports(container) or {}
                ids = {
                    t.get("name"): f"transport:{t.get('transport_id')}"
                    for t in data.get("transports", [])
                }
                lanes = self.topology.lane_links(node, peer)
                if any(lane.iface not in ids for lane in lanes):
                    raise RuntimeError(f"{node}: lane transports not all up: {sorted(ids)}")
                self.lanes[container] = {
                    "lanes": [(lane.iface, lane.local_ip) for lane in lanes],
                    "dialler": peer in outbound[node],
                    "configured": {
                        (ids[own.iface], other.peer_addr) for own in lanes for other in lanes
                    },
                    "sentinel": self.topology.sentinel(node, peer),
                }
                for lane in lanes:
                    others = [l.local_ip for l in lanes if l.iface != lane.iface]
                    filt = "udp and (" + " or ".join(f"dst host {ip}" for ip in others) + ")"
                    cap = Capture(container, lane.iface, f"lane-{lane.iface}", filt, limit=500)
                    cap.start()
                    self._lanecaps.append((container, lane.iface, cap))
            self.veth_mgr.cross_lanes(a, b)

    def _stoplanes(self) -> None:
        """Stop the run-long lane captures and keep their frames."""
        for container, iface, cap in self._lanecaps:
            self.lane_frames.setdefault(container, {})[iface] = cap.stop()
        self._lanecaps.clear()

    def _downs(self) -> list[tuple[float, str, str]]:
        """Every down the run made, in time order: its stamp and its two
        ends, named as the log sources (the containers) are."""
        cname = self.topology.container_name
        events = list(self.link_mgr.flap_events) if self.link_mgr else []
        if self.schedule:
            events += self.schedule.links.flap_events
        return [
            (t, cname(a), cname(b)) for t, kind, a, b in sorted(events) if kind == "down"
        ]

    def _downaddrs(self, downs: list[tuple[float, str, str]]) -> dict[tuple[float, str], set[str]]:
        """For each down and end, the remote addresses of the down's path at
        that end: the other end's veth IP and MAC, where the topology has
        them. Every down is of a veth edge, whose other paths it leaves
        alone."""
        node = {self.topology.container_name(n): n for n in self.topology.nodes}
        out = {}
        for down_at, a, b in downs:
            for end, other in ((a, b), (b, a)):
                if end not in node or other not in node:
                    continue
                me, peer = node[end], node[other]
                got = {self.topology.veth_ip(peer, me)}
                got.add(self.topology.nodes[peer].ethernet_macs.get(me))
                out[(down_at, end)] = {x for x in got if x}
        return out

    def _figures(self, result: AnalysisResult) -> str:
        """Write figures.json beside analysis.txt; return its text section."""
        mmp = (self.scenario.fips_overrides.get("node") or {}).get("mmp") or {}
        fig = paths.figures(
            result.path_lines,
            self.schedule.records if self.schedule else [],
            self.topology.container_name,
            switch_delays(self._downs(), result.path_switches),
            result.mmp_link_metrics,
            result.path_switches,
            result.announce_resends,
            mmp.get("log_interval_secs"),
        )
        with open(os.path.join(self.output_dir, "figures.json"), "w") as f:
            json.dump(fig, f, indent=2)
        return paths.summary(fig)

    def _evaluatepaths(
        self, result: AnalysisResult, iperf_results: list[dict],
        udp_results: list[dict],
    ) -> None:
        """Apply the two-path assertions the scenario declares."""
        a = self.scenario.assertions
        downs = self._downs()
        nodes = [self.topology.container_name(n) for n in sorted(self.topology.nodes)]
        outcomes = []
        if a.path_switches is not None:
            outcomes.append(
                evaluate_path_switches(a.path_switches, result.path_switches, len(downs))
            )
        if a.active_timeouts is not None:
            outcomes.append(evaluate_active_timeouts(
                a.active_timeouts, result.path_lines, downs, result.task_waits, nodes,
            ))
        if a.max_promotions is not None:
            outcomes.append(evaluate_max_promotions(a.max_promotions, result.peers_promoted))
        if a.switch_latency is not None:
            senders = dropped_senders(
                self.schedule.records if self.schedule else [],
                self.topology.container_name,
            )
            addrs = self._downaddrs(downs)
            uncarried = uncarried_downs(downs, result.path_lines, addrs)
            timeouts = switch_timeouts(downs, result.path_switches, result.path_lines, addrs)
            outcomes.append(evaluate_switch_latency(
                a.switch_latency, downs, result.path_switches, senders, uncarried,
                timeouts,
            ))
        if a.max_stall is not None:
            restarts = self.traffic_mgr.restarts if self.traffic_mgr else 0
            outcomes.append(
                evaluate_max_stall(a.max_stall, iperf_results, udp_results, restarts)
            )
        if a.max_dials is not None:
            outcomes.append(
                evaluate_max_dials(
                    a.max_dials, result.dials, result.peers_promoted, result.anon_dials
                )
            )
        if a.paths_live is not None:
            outcomes.append(evaluate_paths_live(
                a.paths_live, result.path_lines, nodes,
                {n: info["configured"] for n, info in self.lanes.items() if info["dialler"]},
                self.loop_start,
            ))
        if a.lanes is not None:
            outcomes.append(evaluate_lanes(
                a.lanes, result.path_lines, self.lanes, self.lane_frames,
            ))
        if a.path_floor is not None:
            outcomes.append(evaluate_path_floor(a.path_floor, result.path_lines))
        if a.discovery_limit is not None:
            outcomes.append(evaluate_discovery_limit(a.discovery_limit, result.path_lines))
        if a.rescue is not None:
            outcomes.append(evaluate_rescue(
                a.rescue,
                self.schedule.records if self.schedule else [],
                result.path_lines,
                self.topology.container_name,
                result.peer_drops,
                result.decrypt_failures,
            ))
        if a.reverse_heard is not None:
            outcomes.append(evaluate_reverse_heard(
                a.reverse_heard,
                self.schedule.records if self.schedule else [],
                result.path_lines,
                self.topology.container_name,
                self.topology.veth_ip,
            ))
        for outcome in outcomes:
            self.assertion_outcomes.append(outcome)
            if outcome.passed:
                log.info("%s", outcome.detail)
            else:
                log.error("%s", outcome.detail)

    def _evaluate_max_parent_switches(
        self, cfg, parent_switches: list[tuple[str, str]]
    ) -> AssertionOutcome:
        """Count parent switches in the configured scope and apply the ceiling.

        A per-node scope is resolved through the topology and fails
        explicitly if the node id is not in it. That is the whole reason
        this lives here rather than in assertions.py: filtering log lines
        by an unknown container name yields zero matches, and zero
        trivially satisfies a ceiling, so a typo in ``node:`` would turn
        the assertion into an unconditional pass.

        Note the limit of that guard. It covers an unresolvable node id
        and nothing else. A node that is in the topology but whose log is
        empty, or whose log level suppressed the event, still counts zero
        and still passes. Only the misspelling is caught here; the log
        level is guarded at load time, and an empty log for a live node
        is not guarded at all.
        """
        if cfg.node is None:
            return evaluate_max_parent_switches(
                cfg, len(parent_switches), "mesh-wide"
            )

        if cfg.node not in self.topology.nodes:
            known = ", ".join(sorted(self.topology.nodes))
            return AssertionOutcome(
                name="max_parent_switches",
                passed=False,
                detail=(
                    f"FAIL max_parent_switches: node '{cfg.node}' is not in "
                    f"this topology (nodes: {known}). Nothing was counted, so "
                    f"the ceiling was never actually tested."
                ),
            )

        source = self.topology.container_name(cfg.node)
        count = sum(1 for src, _ in parent_switches if src == source)
        return evaluate_max_parent_switches(cfg, count, f"node {cfg.node}")

    @staticmethod
    def _resolve_output_dir(scenario: Scenario) -> str:
        """Build a timestamped output directory path.

        Format: {base}/{scenario_name}-{YYYYMMDD-HHMMSS}/

        The base path is determined by (in priority order):
        1. FIPS_SIM_OUTPUT environment variable
        2. The scenario YAML's logging.output_dir (default: ./sim-results)
        """
        base = os.environ.get("FIPS_SIM_OUTPUT", scenario.logging.output_dir)
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        return os.path.join(base, f"{timestamp}-{scenario.name}")

    def run(self) -> AnalysisResult | None:
        """Run the full simulation lifecycle."""
        signal.signal(signal.SIGINT, self._handle_sigint)
        signal.signal(signal.SIGTERM, self._handle_sigint)

        result = None
        in_setup = True
        try:
            self._setup()
            in_setup = False
            self._warmup()
            self._simulation_loop()
        except Exception as exc:
            # Log rather than re-raise: the default excepthook writes to stderr
            # and would not reach the file handler installed in _setup(), so a
            # re-raise would lose the traceback from runner.log, which is the
            # artifact that survives into CI. The flag carries the abort out.
            log.exception("Simulation failed")
            self.aborted = True
            if in_setup:
                self.setup_abort = not_scored_line(exc)
            elif isinstance(exc, StepError):
                self.setup_abort = not_scored_line(exc, UNSCORED_STEP)
        finally:
            result = self._teardown()

        return result

    def _handle_sigint(self, signum, frame):
        if self._interrupted:
            log.warning("Force exit")
            sys.exit(1)
        log.info("Interrupt received, shutting down gracefully...")
        self._interrupted = True

    def _setup(self):
        """Generate topology, configs, compose file. Start containers."""
        s = self.scenario
        mesh_name = f"sim-{s.name}-{s.seed}"

        # Set up runner log file so all sim orchestration output is captured
        # alongside the per-node FIPS logs for post-run analysis.
        os.makedirs(self.output_dir, exist_ok=True)
        runner_log_path = os.path.join(self.output_dir, "runner.log")
        fh = logging.FileHandler(runner_log_path, mode="w")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)-5s %(name)s: %(message)s",
            datefmt="%H:%M:%S",
        ))
        logging.getLogger().addHandler(fh)
        log.info("Runner log: %s", runner_log_path)

        # 0. Claim this run's network range, before anything derives from it.
        #
        # The ordering is not obvious and it matters: node IPs are computed
        # from the subnet inside generate_topology, and traffic shaping keys
        # its filters on those addresses. Claiming after the topology exists
        # would give a network on one range and `tc` filters on another, which
        # does not fail at bring-up — it silently leaves the shaping matching
        # nothing.
        self.network_name = f"fips-sim{name_suffix()}-net"
        s.topology.subnet = claim_network(
            self.network_name,
            labels=run_labels(),
            candidates=(
                [s.topology.pinned_subnet] if s.topology.pinned_subnet else None
            ),
        )

        # 1. Generate topology
        log.info(
            "Generating %d-node %s topology (seed=%d)...",
            s.topology.num_nodes,
            s.topology.algorithm,
            s.seed,
        )
        self.topology = generate_topology(s.topology, self.rng, mesh_name)
        log.info(
            "Topology: %d nodes, %d edges",
            len(self.topology.nodes),
            len(self.topology.edges),
        )

        # Log adjacency summary
        for nid in sorted(self.topology.nodes):
            peers = sorted(self.topology.nodes[nid].peers)
            log.info("  %s: peers=%s", nid, ",".join(peers))

        # 2. Generate configs
        #
        # The directory carries the same suffix as the container names, so
        # parallel scenarios cannot overwrite each other's compose file
        # between writing it and starting containers from it.
        docker_network_dir = os.path.join(os.path.dirname(__file__), "..")
        config_dir = os.path.normpath(
            os.path.join(
                docker_network_dir,
                "generated-configs",
                f"sim{self.topology.name_suffix}",
            )
        )
        # Select ephemeral identity nodes (if peer churn enabled)
        self._ephemeral_nodes: set[str] = set()
        if s.peer_churn.enabled and s.peer_churn.ephemeral_fraction > 0:
            all_nodes = sorted(self.topology.nodes.keys())
            count = int(len(all_nodes) * s.peer_churn.ephemeral_fraction)
            self._ephemeral_nodes = set(self.rng.sample(all_nodes, count))
            log.info(
                "Ephemeral identity nodes (%d/%d): %s",
                len(self._ephemeral_nodes),
                len(all_nodes),
                ", ".join(sorted(self._ephemeral_nodes)),
            )

        write_configs(
            self.topology, config_dir, self.scenario.fips_overrides,
            ephemeral_nodes=self._ephemeral_nodes,
            transport_overrides=self.scenario.transport_overrides,
        )
        log.info("Wrote node configs to %s", config_dir)

        # 3. Generate docker-compose.yml
        self.compose_file = generate_compose(
            self.topology, self.scenario, config_dir, self.network_name,
            ephemeral=self._ephemeral_nodes,
        )
        log.info("Wrote %s", self.compose_file)

        # 4. Obtain the test image (once, rather than per-service at scale).
        #
        # Building it is right for a bare run and wrong under a harness. When
        # FIPS_TEST_IMAGE is set the image belongs to the caller, and every
        # scenario of a parallel run would otherwise rebuild it into one shared
        # name from one shared context — so assert it exists and fail loudly if
        # it does not, rather than manufacture a substitute nobody asked for.
        from .compose import FIPS_SIM_IMAGE
        if os.environ.get("FIPS_TEST_IMAGE"):
            log.info("Using caller-supplied image %s", FIPS_SIM_IMAGE)
            probe = subprocess.run(
                ["docker", "image", "inspect", FIPS_SIM_IMAGE],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if probe.returncode != 0:
                raise RuntimeError(
                    f"FIPS_TEST_IMAGE names {FIPS_SIM_IMAGE}, which is not present. "
                    "The harness that set it is expected to have built it."
                )
        else:
            log.info("Building Docker image...")
            docker_dir = os.environ.get("FIPS_BUILD_CONTEXT") or os.path.join(
                os.path.dirname(__file__), "..", "..", "docker"
            )
            subprocess.run(
                ["docker", "build", "-t", FIPS_SIM_IMAGE, docker_dir],
                check=True,
            )

        # 5. Start containers
        log.info("Starting %d containers...", len(self.topology.nodes))
        docker_compose(self.compose_file, ["up", "-d"])
        self._containers_started = True

        # 6. Set up veth pairs for Ethernet and udp-veth edges (before
        # netem)
        #
        # The entrypoint script of a node whose config binds a transport to
        # an interface does not start FIPS until it is told the harness is
        # done with it (mark_ready, below), for as long as setup takes.
        if self.topology.has_veth():
            self.veth_mgr = VethManager(self.topology)
            log.info("Setting up veth pairs...")
            self.veth_mgr.setup_all()

        # 7. Initialize managers
        if s.netem.enabled:
            bw = s.bandwidth if s.bandwidth.enabled else None
            ig = s.ingress if s.ingress.enabled else None
            self.netem_mgr = NetemManager(
                self.topology, s.netem, self._stream("netem"), bandwidth=bw, ingress=ig
            )
            self.netem_mgr.down_nodes = self._down_nodes
            log.info("Applying initial per-link netem...")
            self.netem_mgr.setup_initial()

        # Only now are those nodes told to start, so no probe of theirs
        # crosses a link before its shaping is in place: a round trip taken
        # unshaped is far below the path's real one, and the path machine
        # keeps its least round trip for a minute, long enough to hold the
        # link off a faster path past a scenario's first down.
        if self.topology.both_dial:
            self._startall()
        if self.veth_mgr:
            for node_id in sorted({n for edge in self.topology.veth_edges() for n in edge}):
                self.veth_mgr.mark_ready(node_id)

        if s.link_flaps.enabled:
            self.link_mgr = LinkManager(
                self.topology, s.link_flaps, self._stream("flaps"), netem_mgr=self.netem_mgr
            )

        if s.link_swap.enabled:
            if not self.netem_mgr:
                raise RuntimeError(
                    "link_swap requires netem.enabled (depends on per-link tc state)"
                )
            self.link_swap_mgr = LinkSwapManager(
                self.topology, s.link_swap, self.netem_mgr, self._stream("swap"),
            )

        if s.assertions.bloom_send_rate is not None:
            self.bloom_rate_monitor = BloomSendRateMonitor(
                self.topology, s.assertions.bloom_send_rate,
            )

        if s.schedule:
            # Its own link manager, so the random flap loop never runs on it.
            links = LinkManager(
                self.topology, s.link_flaps, self._stream("schedule"), netem_mgr=self.netem_mgr
            )
            self.schedule = Schedule(s.schedule, self.topology, links, self._npub)

        if s.traffic.enabled:
            self.traffic_mgr = TrafficManager(
                self.topology, s.traffic, self._stream("traffic"), down_nodes=self._down_nodes
            )

        if s.node_churn.enabled:
            self.node_mgr = NodeManager(
                self.topology, s.node_churn, self._stream("churn"),
                netem_mgr=self.netem_mgr, down_nodes=self._down_nodes,
                veth_mgr=self.veth_mgr,
                on_node_restart=self._handle_node_restart,
            )

        if s.peer_churn.enabled:
            self.peer_churn_mgr = PeerChurnManager(
                self.topology, s.peer_churn, self._stream("peer-churn"),
                down_nodes=self._down_nodes,
                ephemeral_nodes=self._ephemeral_nodes,
            )
            # Share npub cache with traffic manager so iperf3 targets
            # use runtime npubs (critical for ephemeral identity nodes).
            if self.traffic_mgr:
                self.traffic_mgr.npub_cache = self.peer_churn_mgr.npub_cache

    def _startall(self):
        """Tell every node to start its daemon, all at once.

        A scenario with an edge dialed from both ends starts every daemon on
        this word (FIPS_START_ON_READY), now that the initial netem holds
        those edges at their startup delay. The words go out together, so the
        two ends of each such edge start well inside that delay
        (sim/netem.py, CROSS_HOLD_MS); one after another, each node's docker
        call would add to the spread.
        """
        nodes = sorted(self.topology.nodes)
        log.info("Starting the daemons of %d nodes together", len(nodes))
        with ThreadPoolExecutor(max_workers=len(nodes)) as pool:
            list(pool.map(lambda nid: mark_ready(self.topology, nid), nodes))

    def _warmup(self):
        """Wait for mesh convergence."""
        n = len(self.topology.nodes)
        wait = max(10, n)  # Heuristic: ~1s per node, minimum 10s
        log.info("Waiting %ds for mesh convergence...", wait)
        self._sleep(wait)
        # The crossings the startup delay set up resolve within a few of its
        # CROSS_HOLD_MS (sim/netem.py), well inside the warmup's 10 s or more.
        if self.netem_mgr and self.topology.both_dial:
            self.netem_mgr.release_holds()
        self._take_snapshot("warmup")

        # Populate npub cache after convergence (nodes must be running)
        if self.peer_churn_mgr:
            self.peer_churn_mgr.refresh_all_npubs()

        if self.topology.edge_lanes:
            self._startlanes()

        # Initial link swap policy assignment (after warmup so the netem
        # tc state is fully set up and the daemons have already
        # discovered each other under the calm baseline).
        if self.link_swap_mgr:
            self.link_swap_mgr.setup_initial()

    def _handle_node_restart(self, node_id: str):
        """Called after a node container is restarted.

        For ephemeral identity nodes, waits briefly for the daemon to
        start, then queries its new npub and updates the peer churn
        manager's cache.
        """
        if not self.peer_churn_mgr:
            return
        if node_id not in self.peer_churn_mgr.ephemeral_nodes:
            return

        # Brief delay for daemon startup before querying control socket
        time.sleep(2)
        new_npub = self.peer_churn_mgr.refresh_npub(node_id)
        if new_npub:
            log.info("Ephemeral node %s new identity: %s...%s", node_id, new_npub[:12], new_npub[-6:])
        else:
            log.warning("Failed to refresh npub for ephemeral node %s", node_id)

    def _simulation_loop(self):
        """Main event loop driving stochastic behavior."""
        start = time.time()
        self.loop_start = start
        s = self.scenario
        duration = s.duration_secs
        log.info("Simulation running for %ds...", duration)

        # Schedule first events
        next_netem = self._schedule_next(start, s.netem.mutation.interval_secs, "netem") if self.netem_mgr else float("inf")
        next_flap = self._schedule_next(start, s.link_flaps.interval_secs, "flaps") if self.link_mgr else float("inf")
        next_traffic = self._schedule_next(start, s.traffic.interval_secs, "traffic") if self.traffic_mgr else float("inf")
        next_churn = self._schedule_next(start, s.node_churn.interval_secs, "churn") if self.node_mgr else float("inf")
        next_peer_churn = self._schedule_next(start, s.peer_churn.interval_secs, "peer-churn") if self.peer_churn_mgr else float("inf")

        # Bloom-send-rate assertion: sample at window_secs before end.
        bloom_window_start_at = float("inf")
        if self.bloom_rate_monitor is not None:
            bloom_window_start_at = (
                start + duration - s.assertions.bloom_send_rate.window_secs
            )
        bloom_window_started = False

        while not self._interrupted:
            now = time.time()
            elapsed = now - start
            if elapsed >= duration:
                break

            # Bloom-rate window-start sampling
            if (
                self.bloom_rate_monitor is not None
                and not bloom_window_started
                and now >= bloom_window_start_at
            ):
                log.info(
                    "Sampling bloom-rate window start (last %ds of run)...",
                    s.assertions.bloom_send_rate.window_secs,
                )
                self.bloom_rate_monitor.sample_window_start()
                bloom_window_started = True

            # Scheduled steps. A failed step raises StepError, which ends
            # the run NOT SCORED.
            if self.schedule:
                self.schedule.tick(elapsed)

            # Deterministic link swap (before netem mutation so a
            # mutation round can't clobber the swap mid-tick).
            if self.link_swap_mgr:
                self.link_swap_mgr.maybe_swap(now)

            # Netem mutation
            if self.netem_mgr and now >= next_netem:
                self.netem_mgr.mutate()
                next_netem = self._schedule_next(now, s.netem.mutation.interval_secs, "netem")

            # Link flaps
            if self.link_mgr:
                if now >= next_flap:
                    self.link_mgr.maybe_flap()
                    next_flap = self._schedule_next(now, s.link_flaps.interval_secs, "flaps")
                self.link_mgr.restore_expired()

            # Traffic generation
            if self.traffic_mgr:
                if now >= next_traffic:
                    self.traffic_mgr.maybe_spawn()
                    next_traffic = self._schedule_next(now, s.traffic.interval_secs, "traffic")
                self.traffic_mgr.cleanup_expired()

            # Node churn
            if self.node_mgr:
                if now >= next_churn:
                    self.node_mgr.maybe_kill()
                    next_churn = self._schedule_next(now, s.node_churn.interval_secs, "churn")
                self.node_mgr.restore_expired()

            # Peer churn (topology mutation)
            if self.peer_churn_mgr:
                if now >= next_peer_churn:
                    self.peer_churn_mgr.maybe_churn()
                    next_peer_churn = self._schedule_next(now, s.peer_churn.interval_secs, "peer-churn")

            # Status line
            down_links = self.link_mgr.down_count if self.link_mgr else 0
            down_nodes = self.node_mgr.down_count if self.node_mgr else 0
            active = self.traffic_mgr.active_count if self.traffic_mgr else 0
            peer_churns = self.peer_churn_mgr.churn_count if self.peer_churn_mgr else 0
            status_extra = f" peer_churns={peer_churns}" if self.peer_churn_mgr else ""
            if self.link_swap_mgr:
                status_extra += f" swaps={self.link_swap_mgr.swap_count}"
            if self.node_mgr and self.node_mgr.docker_timeouts:
                status_extra += f" docker_timeouts={self.node_mgr.docker_timeouts}"
            print(
                f"\r  [{elapsed:.0f}s/{duration}s] "
                f"nodes={len(self.topology.nodes)} "
                f"edges={len(self.topology.edges)} "
                f"links_down={down_links} "
                f"nodes_down={down_nodes} "
                f"traffic={active}"
                f"{status_extra}   ",
                end="",
                flush=True,
            )

            self._sleep(1)

        print()  # Clear status line

        # Bloom-rate window-end sampling.
        # Done before teardown so containers are still running.
        if self.bloom_rate_monitor is not None:
            if not bloom_window_started:
                # Loop exited before the window-start mark (e.g.,
                # interrupted). Take both samples now so we still
                # produce a finite outcome rather than an empty dict.
                log.warning(
                    "Bloom-rate window did not start during run; "
                    "sampling both endpoints at end (delta will be 0)."
                )
                self.bloom_rate_monitor.sample_window_start()
            log.info("Sampling bloom-rate window end...")
            self.bloom_rate_monitor.sample_end()

    def _evaluate_assertions(self) -> None:
        """Evaluate post-run assertions and stash outcomes on self.

        Called from teardown while containers are still running so the
        assertion outcomes (which include per-node detail) can be
        written alongside the run artifacts.
        """
        if self.bloom_rate_monitor is not None:
            outcome = self.bloom_rate_monitor.evaluate()
            self.assertion_outcomes.append(outcome)
            if outcome.passed:
                log.info("%s", outcome.detail)
            else:
                log.error("%s", outcome.detail)

    @property
    def assertions_failed(self) -> bool:
        return any(not o.passed for o in self.assertion_outcomes)

    def _run_status(self) -> str:
        """Name for how the run itself ended, before teardown is considered."""
        if self.aborted:
            return "aborted"
        if self._interrupted:
            return "interrupted"
        return "completed"

    def _write_status(self, status: str) -> None:
        """Record how the run ended, for a reader who has only this directory.

        One field per line so it can be grepped. The container names are
        included because they are the handle on everything else the run
        touched, and because a directory that names them cannot be mistaken
        for a directory assembled from some other scenario's mesh.

        Never raises. Both callers run this immediately before stopping the
        containers, so letting a full disk or a vanished output directory
        out of here would leak the mesh it was about to tear down.
        """
        try:
            os.makedirs(self.output_dir, exist_ok=True)
            path = os.path.join(self.output_dir, "status.txt")
            with open(path, "w") as f:
                f.write(f"status={status}\n")
                f.write(f"scenario={self.scenario.name}\n")
                f.write(f"seed={self.scenario.seed}\n")
                f.write(f"containers=fips-node-nNN{name_suffix()}\n")
        except Exception:
            log.exception("Could not write status file")

    def _own_containers(self) -> list[str]:
        """Name every container this run asked compose to create.

        Empty before the topology exists, which is the only window in which
        a teardown can run with nothing of its own on the host.
        """
        if not self.topology:
            return []
        return [self.topology.container_name(nid) for nid in self.topology.nodes]

    def _stop_mesh(self) -> None:
        """Take the containers down, then check that they actually went.

        `docker compose down` exits 0 while leaving containers behind when it
        races an `up -d` that failed part way through: compose enumerates the
        project before the stragglers have registered, finds nothing to
        remove, and says so successfully. Nothing downstream looks at what
        survived, so the leak is invisible at the one moment it is cheap to
        see.
        """
        log.info("Stopping containers...")
        docker_compose(self.compose_file, ["down"], check=False)
        self._check_teardown()

    def _check_teardown(self) -> None:
        """Report, then clear, any of this run's containers that outlived `down`.

        Scoped to names this run generated. A check that reasoned about the
        compose project label, or about container names in general, would
        answer for whatever a concurrent scenario happens to own, and the CI
        matrix runs plenty of those at once.
        """
        wanted = self._own_containers()
        if not wanted:
            return

        survivors = existing_containers(wanted)
        if survivors is None:
            # Detection failed, which is not the same as detecting nothing.
            log.error("Could not ask docker what survived `down`; leak undetectable")
            return
        if not survivors:
            return
        log.warning(
            "`compose down` exited 0 but left %d of this run's %d containers: %s",
            len(survivors), len(wanted), ", ".join(survivors),
        )

        # Remedy, kept apart from the detection above on purpose: deleting
        # everything from here down leaves the report intact.
        force_remove(survivors)
        leaked = existing_containers(survivors)
        if not leaked:
            return
        # Either docker could not be asked a second time, or the containers
        # are still there after a forced removal. Neither is the transient
        # race, and neither clears itself, so this is the run's verdict.
        detail = "unknown" if leaked is None else ", ".join(leaked)
        log.error("Containers survived forced removal, leaked to the host: %s", detail)
        self._write_leak(leaked if leaked is not None else wanted)
        self.aborted = True

    def _write_leak(self, names: list[str]) -> None:
        """Record the leaked names beside the run's other artifacts.

        Never raises, for the same reason `_write_status` does not: this runs
        on a teardown path that has already gone wrong. Written alongside
        status.txt rather than into it: the status is the simulation's own
        outcome, and a leak on the way out does not retract it.
        """
        try:
            os.makedirs(self.output_dir, exist_ok=True)
            path = os.path.join(self.output_dir, "leaked-containers.txt")
            with open(path, "w") as f:
                for name in names:
                    f.write(name + "\n")
        except Exception:
            log.exception("Could not write leaked-containers file")

    def _release_network(self) -> None:
        """Give this run's claimed /24 back.

        The compose file declares the network `external:`, so `compose down`
        leaves it alone and nothing else reclaims the range. Called from both
        teardown paths, including the setup-failed one, because a run that
        fell over after claiming still holds a range.
        """
        if self.network_name:
            remove_network(self.network_name)

    def _teardown(self) -> AnalysisResult | None:
        """Stop dynamic elements, collect logs, analyze, stop containers."""
        if not self._containers_started:
            # There is no mesh to harvest. Snapshots, logs, analysis and
            # assertions all address containers by a name that is global to
            # the host, so running them here would describe whoever holds
            # those names now and leave a plausible report of a run that
            # never happened. Leaving them out makes the presence of
            # analysis.txt proof that this scenario's own mesh existed.
            self._write_status("setup-failed")
            if self.compose_file:
                # `up -d` can fail part way through, so this run may own
                # containers or a network even with no mesh to speak of.
                self._stop_mesh()
            self._release_network()
            return None

        result = None
        status = self._run_status()
        try:
            if self.setup_abort is not None:
                # Returns through the finally below, which stops the mesh.
                return self._harvest_unscored()

            # Evaluate post-run assertions before doing any teardown so
            # control sockets are still reachable.
            self._evaluate_assertions()

            # Stop traffic
            if self.traffic_mgr:
                log.info("Stopping traffic sessions...")
                self.traffic_mgr.stop_all()

            # Stop the lane captures while the containers are up
            if self._lanecaps:
                log.info("Stopping lane captures...")
                self._stoplanes()

            # End scheduled steps still running
            if self.schedule:
                log.info("Ending scheduled steps...")
                self.schedule.finish()

            # Restore links
            if self.link_mgr:
                log.info("Restoring downed links...")
                self.link_mgr.restore_all()

            # Restore stopped nodes (needed for snapshots and log collection)
            if self.node_mgr:
                log.info("Restoring stopped nodes...")
                self.node_mgr.restore_all()

            # Every flapped link and stopped node is back, so the delivery
            # probe measures the restored mesh.
            if self.scenario.assertions.delivery is not None:
                try:
                    self._probe_delivery()
                except Exception:
                    # Leaves delivery_probe None, which the assertion
                    # reports as a harness failure; the rest of teardown
                    # still has to run.
                    log.exception("Delivery probe failed")

            # Collect iperf3 throughput results before containers stop
            iperf_results: list[dict] = []
            udp_results: list[dict] = []
            if self.traffic_mgr:
                iperf_results = list(self.traffic_mgr.collect_results())
                udp_results = list(self.traffic_mgr.udp_results)
            if self.schedule:
                iperf_results += self.schedule.collect()
            for name, got in (("iperf3-results.json", iperf_results),
                              ("iperf3-udp-results.json", udp_results)):
                if got:
                    iperf_path = os.path.join(self.output_dir, name)
                    with open(iperf_path, "w") as f:
                        json.dump(got, f, indent=2)
                    log.info("Saved %d iperf3 results to %s", len(got), iperf_path)

            # Take final tree snapshot while nodes are still running, once the
            # tree has stopped moving. A node restored a moment ago is its own
            # root until it re-parents, so a snapshot taken straight after the
            # restore reads a mesh still converging. It may not answer at all
            # yet either, and the settle waits for it.
            self._settle_tree()
            self._take_snapshot("final")
            if self.scenario.assertions.edge_agreement is not None:
                self._readedges()

            # Collect logs before stopping containers
            container_names = [
                self.topology.container_name(nid) for nid in sorted(self.topology.nodes)
            ]
            log.info("Collecting logs from %d containers...", len(container_names))
            logs = collect_logs(container_names, self.output_dir)

            # Analyze
            result = analyze_logs(logs)
            report = result.summary()
            if result.path_lines:
                report += self._figures(result)
            analysis_path = os.path.join(self.output_dir, "analysis.txt")
            with open(analysis_path, "w") as f:
                f.write(report)
            print(report)

            # Log-derived assertions (evaluated after analyze_logs so
            # parent_switches and similar are populated). See
            # _evaluate_max_parent_switches for why the per-node variant
            # resolves its node against the topology rather than filtering
            # optimistically.
            mps_cfg = self.scenario.assertions.min_parent_switches
            if mps_cfg is not None:
                outcome = evaluate_min_parent_switches(
                    mps_cfg, len(result.parent_switches)
                )
                self.assertion_outcomes.append(outcome)
                if outcome.passed:
                    log.info("%s", outcome.detail)
                else:
                    log.error("%s", outcome.detail)

            xps_cfg = self.scenario.assertions.max_parent_switches
            if xps_cfg is not None:
                outcome = self._evaluate_max_parent_switches(
                    xps_cfg, result.parent_switches
                )
                self.assertion_outcomes.append(outcome)
                if outcome.passed:
                    log.info("%s", outcome.detail)
                else:
                    log.error("%s", outcome.detail)

            self._evaluatepaths(result, iperf_results, udp_results)
            self._scoreagreement(logs)

            # Applied to every scenario by default, so this is the one
            # assertion that is present even when the YAML declares no
            # assertions block at all.
            err_cfg = self.scenario.assertions.max_errors
            if err_cfg is not None:
                outcome = evaluate_max_errors(err_cfg, result.errors)
                self.assertion_outcomes.append(outcome)

            # Traffic. Evaluated even when no session completed, because
            # "nothing ran" is the failure this exists to catch.
            traffic_cfg = self.scenario.assertions.min_traffic
            if traffic_cfg is not None:
                outcome = evaluate_min_traffic(traffic_cfg, iperf_results)
                self.assertion_outcomes.append(outcome)
                if outcome.passed:
                    log.info("%s", outcome.detail)
                else:
                    log.error("%s", outcome.detail)

            bl_cfg = self.scenario.assertions.baseline
            if bl_cfg is not None:
                outcome = evaluate_baseline(
                    bl_cfg, self.final_tree, len(result.sessions_established)
                )
                self.assertion_outcomes.append(outcome)
                if outcome.passed:
                    log.info("%s", outcome.detail)
                else:
                    log.error("%s", outcome.detail)

            tp_cfg = self.scenario.assertions.tree_parents
            if tp_cfg is not None:
                outcome = evaluate_tree_parents(tp_cfg, self.final_tree)
                self.assertion_outcomes.append(outcome)
                if outcome.passed:
                    log.info("%s", outcome.detail)
                else:
                    log.error("%s", outcome.detail)

            dl_cfg = self.scenario.assertions.delivery
            if dl_cfg is not None:
                outcome = evaluate_delivery(dl_cfg, self.delivery_probe)
                self.assertion_outcomes.append(outcome)
                if outcome.passed:
                    log.info("%s", outcome.detail)
                else:
                    log.error("%s", outcome.detail)

            cong_cfg = self.scenario.assertions.congestion_signals
            if cong_cfg is not None:
                outcome = evaluate_congestion_signals(
                    cong_cfg, self.final_congestion
                )
                self.assertion_outcomes.append(outcome)
                if outcome.passed:
                    log.info("%s", outcome.detail)
                else:
                    log.error("%s", outcome.detail)

            kd_cfg = self.scenario.assertions.max_kernel_drops
            if kd_cfg is not None:
                outcome = evaluate_max_kernel_drops(
                    kd_cfg, self.final_congestion
                )
                self.assertion_outcomes.append(outcome)
                if outcome.passed:
                    log.info("%s", outcome.detail)
                else:
                    log.error("%s", outcome.detail)

            rr_cfg = self.scenario.assertions.max_replay_refusals
            if rr_cfg is not None:
                outcome = evaluate_max_replay_refusals(
                    rr_cfg, self.final_congestion
                )
                self.assertion_outcomes.append(outcome)
                if outcome.passed:
                    log.info("%s", outcome.detail)
                else:
                    log.error("%s", outcome.detail)

            # Write assertion outcomes
            if self.assertion_outcomes:
                assertions_path = os.path.join(self.output_dir, "assertions.txt")
                with open(assertions_path, "w") as f:
                    for o in self.assertion_outcomes:
                        f.write(o.detail + "\n")
                print("=== Assertions ===")
                for o in self.assertion_outcomes:
                    print(o.detail)
                print()

            # Write metadata
            write_sim_metadata(
                self.output_dir,
                scenario_name=self.scenario.name,
                seed=self.scenario.seed,
                num_nodes=len(self.topology.nodes),
                num_edges=len(self.topology.edges),
                duration_secs=self.scenario.duration_secs,
                topology=self.topology,
            )

            # Clean up veth pairs
            if self.veth_mgr:
                log.info("Cleaning up veth pairs...")
                self.veth_mgr.teardown_all()
        except Exception:
            # Same reasoning as run(): logging keeps the traceback in
            # runner.log, where re-raising would send it to stderr instead
            # and past the exit ladder, which would report a harvest that
            # fell over as a bad command line.
            log.exception("Teardown failed")
            self.aborted = True
            status = "teardown-failed"
            result = None
        finally:
            # Status first: it is the one artifact that must exist whatever
            # else happens, and stopping containers can still time out.
            self._write_status(status)
            self._stop_mesh()
            self._release_network()

        return result

    def _harvest_unscored(self) -> AnalysisResult | None:
        """Teardown for a run whose setup aborted: logs, no verdict.

        The logs are still collected, since they show how far the nodes got,
        but nothing is restored, settled, snapshotted or asserted. The NOT
        SCORED line is printed whether or not the logs could be read, and
        written to assertions.txt where the verdicts would have gone.
        """
        result = None
        try:
            container_names = [
                self.topology.container_name(nid) for nid in sorted(self.topology.nodes)
            ]
            log.info("Collecting logs from %d containers...", len(container_names))
            logs = collect_logs(container_names, self.output_dir)
            result = analyze_logs(logs)
            with open(os.path.join(self.output_dir, "analysis.txt"), "w") as f:
                f.write(result.summary())
            print(result.summary())
        except Exception:
            log.exception("Could not collect logs after the aborted setup")

        line = self.setup_abort
        log.error("%s", line)
        with open(os.path.join(self.output_dir, "assertions.txt"), "w") as f:
            f.write(f"{line}\n")
        print(line)
        print()

        write_sim_metadata(
            self.output_dir,
            scenario_name=self.scenario.name,
            seed=self.scenario.seed,
            num_nodes=len(self.topology.nodes),
            num_edges=len(self.topology.edges),
            duration_secs=self.scenario.duration_secs,
            topology=self.topology,
        )
        if self.veth_mgr:
            log.info("Cleaning up veth pairs...")
            self.veth_mgr.teardown_all()
        return result

    def _settle_tree(self):
        """Wait until every node answers and consecutive tree reads agree.

        Returns once SETTLE_READS reads in a row, SETTLE_INTERVAL_SECS apart,
        have each been answered by every node in the topology and show the
        same root and parent for each, or once SETTLE_TIMEOUT_SECS has passed.
        The bound is checked after each read, so the settle can return up to
        one interval and one read past it. A fixed delay would either waste
        time on a mesh that settled at once or cut off one that had not.

        A read that any node did not answer never counts toward agreement. A
        node restored at teardown may not have opened its control socket yet,
        and a tree that holds still without it is not the tree the final
        snapshot is meant to record.

        Running out is logged, naming any node that still does not answer,
        and is not a failure in itself: the final snapshot is taken anyway
        and the assertions judge what it shows. A node that never comes back
        is therefore reported as absent by the assertions that count nodes.
        This does not catch a node that answers but stays its own root for
        longer than the reads span, which is a tree that is stable and
        wrong, and is left to the assertions.
        """
        started = time.time()
        previous = None
        agreeing = 0
        while not self._interrupted:
            trees = snapshot_all_trees(self.topology)
            missing = sorted(set(self.topology.nodes) - trees.keys())
            shape = {
                nid: (data.get("root"), data.get("parent"))
                for nid, data in trees.items()
            }
            if missing:
                agreeing = 0
            else:
                agreeing = agreeing + 1 if shape == previous else 1
            previous = shape
            waited = time.time() - started
            if agreeing >= SETTLE_READS:
                log.info("Tree settled after %.0fs", waited)
                return
            if waited >= SETTLE_TIMEOUT_SECS:
                if missing:
                    log.warning(
                        "%s still not answering after %.0fs; "
                        "taking the final snapshot anyway",
                        ", ".join(missing),
                        waited,
                    )
                else:
                    log.warning(
                        "Tree still changing after %.0fs; "
                        "taking the final snapshot anyway",
                        waited,
                    )
                return
            self._sleep(SETTLE_INTERVAL_SECS)

    def _read_peers(self, node_id: str, when: str, wait_secs: float) -> dict:
        """Read a node's peers, waiting up to wait_secs for at least one.

        A node restored at teardown may not have re-peered yet, which is
        not the failure the transport check is for, so an empty list is
        re-read until the wait runs out. A failed read is retried the same
        way and reported as None if it never succeeds.
        """
        container = self.topology.container_name(node_id)
        start = time.monotonic()
        while True:
            data = query_peers(container)
            peers = None if data is None else data.get("peers", [])
            waited = time.monotonic() - start
            if peers or waited >= wait_secs:
                return {"when": when, "peers": peers, "waited_s": waited}
            time.sleep(2)

    def _agreementedges(self) -> list[AgreementEdge]:
        """Every topology edge as edge_agreement judges it, with its dialers.

        An end dials the edge when its ``directed_outbound()`` list names the
        other end, tested in both directions: so an Ethernet edge, which
        neither end is configured to dial, has no dialer, a one-way edge
        has one, and an edge listed from both ends has two. Picking one
        dialer per edge, as the lanes and veth code do, would give an edge
        dialed from both ends a dialer that the dialer clause then holds to
        ``outbound`` when either end may rightly be ``inbound``.
        """
        topo = self.topology
        outbound = topo.directed_outbound()
        edges = []
        for a, b in sorted(topo.edges):
            edges.append(AgreementEdge(
                a, b, topo.transport_for_edge(a, b),
                npub={n: topo.nodes[n].npub for n in (a, b)},
                ip={n: topo.nodes[n].docker_ip for n in (a, b)},
                dialers=frozenset(
                    x for x, y in ((a, b), (b, a)) if y in outbound.get(x, [])
                ),
            ))
        return edges

    def _readedges(self, read=None, clock=time.time, sleep=None) -> list[Judged]:
        """Read both ends of every edge until each agrees or the bound runs out.

        Round 1 reads every node once and judges each edge on the two rows
        of that round. Then, every ``REREAD_SECS`` until
        ``within_secs`` from the first read, it re-reads both ends of each
        edge that still has faults and judges the edge on that round's two
        rows. An edge is done at the first round in which it has no fault,
        and is scored on that round's pair; an edge that never agrees is
        scored on its last round's. Each edge therefore keeps its own two
        rows: a node re-read for one edge does not replace the rows another
        edge already agreed on, so a rekey of that other edge between rounds
        cannot fail it. A round's time is the earlier of its two ends' read
        times, so log lines timed before it precede both rows.

        An edge that never agrees, whose last round has a pair fault and
        whose round before that, if any, had both ends on one pair, gets one
        more read of both ends, ``REREAD_SECS`` later, even past the bound,
        and its pair fault stands only if that read confirms it
        (``pair_unsure``, ``confirm_pair``): a row can lag its own rekey
        cutover by up to a tick, and a crossed edge under a break is scored
        on its last round, which can fall inside a rekey. A pair fault the
        round before also showed has lasted across two reads and stands
        without one. The edge is still scored on its last round within the
        bound, and its other faults stand as read there.

        ``read`` gives a node's ``peers``, or ``None`` where it does not
        answer, which the edge's clauses fail as observed nothing; ``clock``
        and ``sleep`` give and pass wall-clock time. Each node's last
        listing is written to ``peers-final.json`` as a record; it is not
        what is scored.
        """
        cfg = self.scenario.assertions.edge_agreement
        if read is None:
            read = self._listpeers
        if sleep is None:
            sleep = self._sleep
        edges = self._agreementedges()
        latest: dict[str, tuple[float, list[dict] | None]] = {}

        def readround(nodes: set[str]) -> None:
            """Read each of ``nodes`` once, keeping its rows and read time."""
            for node in sorted(nodes):
                at = clock()
                latest[node] = (at, read(node))

        start = clock()
        readround(set(self.topology.nodes))
        judged: dict[tuple[str, str], Judged] = {}
        before: dict[tuple[str, str], Judged] = {}
        pending = edges
        rounds = 1
        while True:
            still = []
            for edge in pending:
                (ta, ra), (tb, rb) = latest[edge.a], latest[edge.b]
                j = judge(edge, ra, rb, min(ta, tb))
                if edge.key in judged:
                    before[edge.key] = judged[edge.key]
                judged[edge.key] = j
                if j.faults:
                    still.append(edge)
            pending = still
            if not pending or self._interrupted:
                break
            if clock() - start + REREAD_SECS > cfg.within_secs:
                break
            sleep(REREAD_SECS)
            readround({n for e in pending for n in (e.a, e.b)})
            rounds += 1
        unsure = [e for e in pending if pair_unsure(judged[e.key], before.get(e.key))]
        if unsure and not self._interrupted:
            sleep(REREAD_SECS)
            readround({n for e in unsure for n in (e.a, e.b)})
            rounds += 1
            for edge in unsure:
                (ta, ra), (tb, rb) = latest[edge.a], latest[edge.b]
                j = confirm_pair(judged[edge.key], judge(edge, ra, rb, min(ta, tb)),
                                 before.get(edge.key))
                if len(j.faults) < len(judged[edge.key].faults):
                    log.info("edge_agreement: %s: the pair apart at its last read was "
                             "together %ds later, so it is not counted", edge.name(), REREAD_SECS)
                judged[edge.key] = j
                if not j.faults:
                    pending.remove(edge)
        log.info(
            "edge_agreement: read %d edge(s) in %d round(s) over %.0fs; %d still disagree",
            len(edges), rounds, clock() - start, len(pending),
        )
        self.final_peers = {n: rows for n, (_t, rows) in sorted(latest.items())}
        self.agreement_judged = [judged[e.key] for e in edges]
        try:
            os.makedirs(self.output_dir, exist_ok=True)
            with open(os.path.join(self.output_dir, "peers-final.json"), "w") as f:
                json.dump(self.final_peers, f, indent=2)
        except OSError:
            log.exception("Could not write peers-final.json")
        return self.agreement_judged

    def _listpeers(self, node_id: str) -> list[dict] | None:
        """A node's ``show_peers`` rows, or None where it does not answer."""
        data = query_peers(self.topology.container_name(node_id))
        return None if data is None else data.get("peers", [])

    def _scoreagreement(self, logs: dict[str, str]) -> None:
        """Score edge_agreement on the rows ``_readedges`` kept and the
        crossings the collected logs show.

        Runs after the logs are collected, since the crossing clause and the
        floor read them. A declared assertion whose read never ran fails
        as observed nothing rather than passing.
        """
        cfg = self.scenario.assertions.edge_agreement
        if cfg is None:
            return
        judged = self.agreement_judged
        if judged is None:
            outcome = AssertionOutcome(
                name="edge_agreement", passed=False,
                detail="FAIL edge_agreement: the peer listings were never read, so "
                       "nothing was observed",
            )
        else:
            outcome = evaluate_agreement(cfg, judged, edge_crossings(logs, self.topology))
        self.assertion_outcomes.append(outcome)
        if outcome.passed:
            log.info("%s", outcome.detail)
        else:
            log.error("%s", outcome.detail)

    def _ping_until(self, src: str, dst: str, size: int, cfg) -> dict:
        """Ping dst from src until cfg.min_replies replies or the deadline."""
        container = self.topology.container_name(src)
        target = f"{self.topology.nodes[dst].npub}.fips"
        cmd = ["docker", "exec", container, "ping6", "-c", "1", "-W", "2",
               "-s", str(size), target]
        start = time.monotonic()
        replies = attempts = 0
        last = ""
        while replies < cfg.min_replies and time.monotonic() - start < cfg.deadline_secs:
            attempts += 1
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                lines = (res.stdout + res.stderr).strip().splitlines()
                last = lines[-1] if lines else ""
                if res.returncode == 0:
                    replies += 1
                    continue
            except subprocess.TimeoutExpired:
                last = "docker exec ping6 timed out"
            time.sleep(1)
        return {
            "src": src, "dst": dst, "size": size, "replies": replies,
            "attempts": attempts, "elapsed_s": time.monotonic() - start,
            "last_output": last,
        }

    def _probe_delivery(self):
        """Run the delivery assertion's probes and keep the result."""
        cfg = self.scenario.assertions.delivery
        log.info("Probing delivery: %d pair(s) x %d size(s)",
                 len(cfg.pairs), len(cfg.payload_bytes))
        transport = None
        if cfg.require_transport:
            transport = {
                "node": cfg.transport_node, "want": cfg.require_transport,
                "reads": [self._read_peers(cfg.transport_node, "before",
                                           cfg.deadline_secs)],
            }
        results = [
            self._ping_until(src, dst, size, cfg)
            for src, dst in cfg.pairs
            for size in cfg.payload_bytes
        ]
        if transport is not None:
            transport["reads"].append(
                self._read_peers(cfg.transport_node, "after", 0)
            )
        self.delivery_probe = {"transport": transport, "results": results}
        with open(os.path.join(self.output_dir, "delivery-probe.json"), "w") as f:
            json.dump(self.delivery_probe, f, indent=2)

    def _take_snapshot(self, label: str):
        """Query all nodes via control socket and save tree/MMP/congestion snapshots."""
        if not self.topology:
            return
        log.info("Taking %s snapshot...", label)
        tree_snap = snapshot_all_trees(self.topology)
        mmp_snap = snapshot_all_mmp(self.topology)
        congestion_snap = snapshot_all_congestion(self.topology)

        tree_path = os.path.join(self.output_dir, f"tree-snapshot-{label}.json")
        mmp_path = os.path.join(self.output_dir, f"mmp-snapshot-{label}.json")
        congestion_path = os.path.join(self.output_dir, f"congestion-snapshot-{label}.json")
        # Retained for the congestion assertion, which needs the same
        # responses the file gets. Reading the file back would let a write
        # failure present as an assertion that saw nothing.
        if label == "final":
            self.final_congestion = congestion_snap
            self.final_tree = tree_snap
        os.makedirs(self.output_dir, exist_ok=True)
        with open(tree_path, "w") as f:
            json.dump(tree_snap, f, indent=2)
        with open(mmp_path, "w") as f:
            json.dump(mmp_snap, f, indent=2)
        with open(congestion_path, "w") as f:
            json.dump(congestion_snap, f, indent=2)
        log.info(
            "Snapshot %s: %d/%d tree, %d/%d mmp, %d/%d congestion responses",
            label,
            len(tree_snap),
            len(self.topology.nodes),
            len(mmp_snap),
            len(self.topology.nodes),
            len(congestion_snap),
            len(self.topology.nodes),
        )

    def _schedule_next(self, now: float, interval, kind: str) -> float:
        """Schedule the next event of one kind using a Range interval."""
        return now + self._stream(f"{kind}-schedule").uniform(interval.min, interval.max)

    def _stream(self, name: str) -> random.Random:
        """Return the random stream for one consumer, derived from the seed.

        One stream shared by every manager was drawn in wall-clock order, and
        a manager that returns early draws nothing, so host load changed
        which node the churn stopped next. Under heavy host load that walked
        the stops around the ring. A stream per consumer means one manager's
        draws no longer shift another's. It does not make a schedule a
        function of the seed alone: a manager's own draws can still depend on
        mesh state at the tick, such as which nodes are down.
        """
        if name not in self._streams:
            self._streams[name] = random.Random(f"{self.scenario.seed}:{name}")
        return self._streams[name]

    def _sleep(self, seconds: float):
        """Sleep in small increments so SIGINT can break out."""
        end = time.time() + seconds
        while time.time() < end and not self._interrupted:
            time.sleep(min(0.5, end - time.time()))
