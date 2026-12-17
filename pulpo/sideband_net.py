"""Hellos and resolution on the sideband: the internal network's map.

Routers and switches talk to each other on the control plane -- hello
keepalives building adjacency, resolution answered from cache before
the packet ever moves. Pulpo's internal network gets the same two
services on the sideband bus:

* **Hellos.** Each node periodically publishes a hello observation:
  who it is, its state, its load, what it can do. Lossy by design --
  a missed hello means nothing by itself, exactly like OSPF: adjacency
  degrades after missed intervals and drops only after the dead
  interval. The neighbor table is the living map schedulers route by.
* **Resolution.** Capability lookup answered from the neighbor table,
  locally, instantly, stale-tolerant -- DNS's lesson: resolve before
  the act, cache the answer, never make the governed path wait on a
  lookup. Resolution says where something *probably* lives. It grants
  nothing; the act still needs its permit at the destination.

Everything here rides the sideband (pulpo.sideband): scalar telemetry,
bounded, droppable, no authority. If hellos stop entirely, the table
empties and schedulers fall back to defaults. Governance does not
notice.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Callable, Iterable

from .sideband import Observation, SidebandBus

HELLO_TOPIC = "net.hello"


@dataclass
class Neighbor:
    """One node's last-known state, from its hellos."""

    node_id: str
    state: str = "up"  # up | degrading | down
    load: float | None = None
    capabilities: tuple[str, ...] = ()
    last_seen_ns: int = 0
    hellos_seen: int = 0


class NeighborTable:
    """Adjacency from hellos, with OSPF-shaped hold/dead intervals.

    A neighbor is "up" while hellos arrive within the hold interval,
    "degrading" after that, and "down" after the dead interval
    (default 4x hold, like OSPF). State is computed from last-seen at
    read time, so the table needs no timer thread of its own.
    """

    def __init__(
        self,
        *,
        hold_interval_ns: int = 10_000_000_000,
        dead_interval_ns: int | None = None,
    ) -> None:
        if hold_interval_ns <= 0:
            raise ValueError("hold_interval_ns must be positive")
        self.hold_interval_ns = hold_interval_ns
        self.dead_interval_ns = (
            dead_interval_ns if dead_interval_ns is not None
            else hold_interval_ns * 4
        )
        if self.dead_interval_ns <= self.hold_interval_ns:
            raise ValueError("dead_interval_ns must exceed hold_interval_ns")
        self._neighbors: dict[str, Neighbor] = {}

    def observe(self, observation: Observation) -> None:
        """Fold one hello into the table. Non-hello topics are ignored."""
        if observation.topic != HELLO_TOPIC:
            return
        fields = observation.fields
        node_id = fields.get("node")
        if not isinstance(node_id, str) or not node_id:
            return
        capabilities = fields.get("capabilities", "")
        neighbor = self._neighbors.get(node_id)
        if neighbor is None:
            neighbor = Neighbor(node_id=node_id)
            self._neighbors[node_id] = neighbor
        neighbor.load = fields.get("load")  # type: ignore[assignment]
        neighbor.capabilities = tuple(
            part for part in str(capabilities).split(",") if part
        )
        neighbor.last_seen_ns = observation.timestamp_ns
        neighbor.hellos_seen += 1

    def _status_at(self, neighbor: Neighbor, now_ns: int) -> str:
        age = now_ns - neighbor.last_seen_ns
        if age <= self.hold_interval_ns:
            return "up"
        if age <= self.dead_interval_ns:
            return "degrading"
        return "down"

    def neighbors(self, now_ns: int | None = None) -> tuple[Neighbor, ...]:
        """Snapshot with states computed at ``now_ns``, sorted by node."""
        now = time.time_ns() if now_ns is None else now_ns
        result = []
        for node_id in sorted(self._neighbors):
            neighbor = self._neighbors[node_id]
            result.append(
                Neighbor(
                    node_id=neighbor.node_id,
                    state=self._status_at(neighbor, now),
                    load=neighbor.load,
                    capabilities=neighbor.capabilities,
                    last_seen_ns=neighbor.last_seen_ns,
                    hellos_seen=neighbor.hellos_seen,
                )
            )
        return tuple(result)

    def resolve(
        self, capability: str, now_ns: int | None = None
    ) -> tuple[Neighbor, ...]:
        """Nodes advertising ``capability``, best first.

        Up before degrading, lower load first; down nodes are never
        returned. Answered from the local table only -- instant,
        stale-tolerant, grants nothing.
        """
        candidates = [
            neighbor
            for neighbor in self.neighbors(now_ns)
            if capability in neighbor.capabilities
            and neighbor.state != "down"
        ]
        candidates.sort(
            key=lambda n: (
                0 if n.state == "up" else 1,
                n.load if n.load is not None else float("inf"),
                n.node_id,
            )
        )
        return tuple(candidates)

    def prune(self, now_ns: int | None = None) -> int:
        """Forget down neighbors. Returns how many were removed."""
        now = time.time_ns() if now_ns is None else now_ns
        down = [
            node_id
            for node_id, neighbor in self._neighbors.items()
            if self._status_at(neighbor, now) == "down"
        ]
        for node_id in down:
            del self._neighbors[node_id]
        return len(down)


class HelloService:
    """Publishes this node's hellos; folds peers' hellos into a table.

    ``tick()`` sends one hello -- call it on whatever cadence the node
    already runs. No thread of its own: sideband services do not get
    to own the node's lifecycle.
    """

    def __init__(
        self,
        bus: SidebandBus,
        node_id: str,
        *,
        capabilities: Iterable[str] = (),
        load_source: Callable[[], float | None] | None = None,
        table: NeighborTable | None = None,
    ) -> None:
        if not isinstance(node_id, str) or not node_id:
            raise ValueError("node_id must be a non-empty string")
        self._bus = bus
        self.node_id = node_id
        self._capabilities = tuple(capabilities)
        self._load_source = load_source
        self.table = table if table is not None else NeighborTable()
        # Hellos are state, not events: latest-wins coalescing is safe
        # here and bounds dispatcher load under hello floods.
        configure = getattr(bus, "configure_topic", None)
        if configure is not None:
            configure(HELLO_TOPIC, coalesce_window_ms=2.0)
        bus.subscribe(HELLO_TOPIC, self.table.observe)

    def tick(self) -> bool:
        """Send one hello. Returns the bus's accept/reject, never raises."""
        load = None
        if self._load_source is not None:
            try:
                load = self._load_source()
            except Exception:
                load = None
        return self._bus.publish(
            HELLO_TOPIC,
            self.node_id,
            {
                "node": self.node_id,
                "load": load,
                "capabilities": ",".join(self._capabilities),
            },
        )

    def resolve(
        self, capability: str, now_ns: int | None = None
    ) -> tuple[Neighbor, ...]:
        return self.table.resolve(capability, now_ns)
