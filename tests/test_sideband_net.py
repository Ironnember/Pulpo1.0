"""Sideband hellos + resolution tests.

The contract, OSPF-shaped:

* Hellos build adjacency; one missed hello means nothing.
* Silence degrades, then drops, on hold/dead intervals.
* Resolution answers from the local table: up before degrading,
  lower load first, down never returned, grants nothing.
* The whole service rides the sideband: lossy, bounded, no authority.
"""
import time
import unittest

from pulpo.sideband import Observation, SidebandBus
from pulpo.sideband_net import HELLO_TOPIC, HelloService, NeighborTable
from types import MappingProxyType

SECOND = 1_000_000_000


def hello(node, at_ns, load=None, capabilities=""):
    return Observation(
        topic=HELLO_TOPIC,
        source=node,
        timestamp_ns=at_ns,
        fields=MappingProxyType(
            {"node": node, "load": load, "capabilities": capabilities}
        ),
    )


class NeighborTableTests(unittest.TestCase):
    def setUp(self):
        self.table = NeighborTable(hold_interval_ns=10 * SECOND)

    def test_adjacency_lifecycle(self):
        self.table.observe(hello("node-a", 0))
        self.assertEqual(self.table.neighbors(5 * SECOND)[0].state, "up")
        # Missed hellos: degrading after hold, down after dead (4x).
        self.assertEqual(self.table.neighbors(15 * SECOND)[0].state, "degrading")
        self.assertEqual(self.table.neighbors(41 * SECOND)[0].state, "down")
        # A fresh hello restores adjacency.
        self.table.observe(hello("node-a", 42 * SECOND))
        neighbor = self.table.neighbors(43 * SECOND)[0]
        self.assertEqual(neighbor.state, "up")
        self.assertEqual(neighbor.hellos_seen, 2)

    def test_non_hello_and_malformed_ignored(self):
        self.table.observe(
            Observation("audit.dispatch", "engine", 0, MappingProxyType({}))
        )
        self.table.observe(hello("", 0))
        self.assertEqual(self.table.neighbors(0), ())

    def test_resolve_orders_and_excludes_down(self):
        self.table.observe(hello("busy", 0, load=4.0, capabilities="verify,sign"))
        self.table.observe(hello("idle", 0, load=0.5, capabilities="verify"))
        self.table.observe(hello("gone", 0, load=0.1, capabilities="verify"))
        # At t=15s all are degrading; refresh two of them.
        self.table.observe(hello("busy", 15 * SECOND, load=4.0,
                                 capabilities="verify,sign"))
        self.table.observe(hello("idle", 15 * SECOND, load=0.5,
                                 capabilities="verify"))
        resolved = self.table.resolve("verify", 16 * SECOND)
        # Up nodes first by load; "gone" is degrading, still resolvable last.
        self.assertEqual(
            [n.node_id for n in resolved], ["idle", "busy", "gone"]
        )
        resolved = self.table.resolve("verify", 41 * SECOND)
        self.assertNotIn("gone", [n.node_id for n in resolved])
        self.assertEqual(
            [n.node_id for n in self.table.resolve("sign", 16 * SECOND)],
            ["busy"],
        )
        self.assertEqual(self.table.resolve("nonexistent", 16 * SECOND), ())

    def test_prune_forgets_down(self):
        self.table.observe(hello("node-a", 0))
        self.assertEqual(self.table.prune(41 * SECOND), 1)
        self.assertEqual(self.table.neighbors(41 * SECOND), ())


class HelloServiceTests(unittest.TestCase):
    def test_hellos_over_the_bus_build_the_map(self):
        bus = SidebandBus(capacity=64)
        try:
            alpha = HelloService(
                bus, "alpha", capabilities=("verify",),
                load_source=lambda: 0.25,
            )
            beta = HelloService(
                bus, "beta", capabilities=("verify", "sign"),
                load_source=lambda: 2.0,
            )
            self.assertTrue(alpha.tick())
            self.assertTrue(beta.tick())
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if len(alpha.table.neighbors()) == 2:
                    break
                time.sleep(0.005)
            neighbors = alpha.table.neighbors()
            self.assertEqual([n.node_id for n in neighbors], ["alpha", "beta"])
            self.assertTrue(all(n.state == "up" for n in neighbors))
            resolved = alpha.resolve("verify")
            self.assertEqual(resolved[0].node_id, "alpha")  # lower load
            self.assertEqual(
                [n.node_id for n in alpha.resolve("sign")], ["beta"]
            )
        finally:
            bus.close()

    def test_broken_load_source_does_not_break_hello(self):
        bus = SidebandBus(capacity=16)
        try:
            def explode():
                raise RuntimeError("sensor died")

            service = HelloService(bus, "alpha", load_source=explode)
            self.assertTrue(service.tick())
        finally:
            bus.close()


if __name__ == "__main__":
    unittest.main()
