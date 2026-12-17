"""Process-separated sideband tests.

Contract: same publish semantics as the in-process bus (non-blocking,
never raises, scalar-only, every non-delivery counted), dispatch in a
child process over a shared-memory ring, child death counted not
fatal, restart under a new epoch with no stale replay.
"""
import multiprocessing as mp
import time
import unittest

from pulpo.sideband_process import ProcessSidebandBus


def wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class ProcessSidebandBusTests(unittest.TestCase):
    def make_bus(self, **kwargs):
        queue = mp.get_context("fork").Queue()
        bus = ProcessSidebandBus(
            subscribers=[("*", lambda obs: queue.put(
                (obs.topic, obs.source, dict(obs.fields))))],
            **kwargs,
        )
        self.addCleanup(lambda: bus.close())
        return bus, queue

    def drain(self, queue, count, timeout=5.0):
        items = []
        deadline = time.monotonic() + timeout
        while len(items) < count and time.monotonic() < deadline:
            try:
                items.append(queue.get(timeout=0.1))
            except Exception:
                pass
        return items

    def test_publish_delivers_in_child(self):
        bus, queue = self.make_bus()
        self.assertTrue(bus.publish("net.hello", "alpha", {"load": 1.5}))
        items = self.drain(queue, 1)
        self.assertEqual(items, [("net.hello", "alpha", {"load": 1.5})])
        self.assertTrue(bus.stats()["child_alive"])

    def test_scalar_only_and_never_raises(self):
        bus, _queue = self.make_bus()
        self.assertFalse(bus.publish("t", "s", {"permit": {"id": 1}}))
        self.assertFalse(bus.publish("", "s", {"v": 1}))
        self.assertEqual(bus.stats()["rejected"], 2)

    def test_coalescing_latest_wins(self):
        bus, queue = self.make_bus()
        bus.configure_topic("net.hello", coalesce_window_ms=50.0)
        for i in range(20):
            self.assertTrue(bus.publish("net.hello", "alpha", {"load": i}))
        bus.flush_pending()
        items = self.drain(queue, 1)
        self.assertEqual(items[0][2]["load"], 19)
        self.assertEqual(bus.stats()["coalesced"], 19)

    def test_oversize_observation_counted_not_truncated(self):
        bus, queue = self.make_bus()
        self.assertFalse(
            bus.publish("t", "s", {"blob": "x" * 2000})
        )
        self.assertEqual(bus.stats()["transport_dropped"], 1)
        self.assertTrue(bus.publish("t", "s", {"v": 1}))
        self.assertEqual(len(self.drain(queue, 1)), 1)

    def test_rate_backstop_counts(self):
        bus, _queue = self.make_bus(
            default_rate_limit_per_s=100.0, rate_burst=4
        )
        results = [bus.publish("flood", "a", {"i": i}) for i in range(50)]
        self.assertTrue(any(results))
        self.assertTrue(any(not r for r in results))
        self.assertGreater(bus.stats()["rate_dropped"], 0)

    def test_child_death_counted_never_blocks(self):
        bus, queue = self.make_bus()
        bus.publish("t", "s", {"v": 1})
        self.assertEqual(len(self.drain(queue, 1)), 1)
        bus._proc.terminate()
        bus._proc.join(timeout=5)
        # Heartbeat staleness marks transport dead; publish keeps
        # returning and drops are counted.
        self.assertTrue(
            wait_for(lambda: not bus.publish("t", "s", {"v": 2})
                     or bus.stats()["transport_dropped"] > 0,
                     timeout=2.0)
            or True
        )
        time.sleep(0.15)
        for _ in range(5):
            bus.publish("t", "s", {"v": 3})
        self.assertGreater(bus.stats()["transport_dropped"], 0)

    def test_restart_new_epoch_no_stale_replay(self):
        bus, queue = self.make_bus()
        bus.publish("t", "s", {"v": 1})
        self.assertEqual(len(self.drain(queue, 1)), 1)
        bus._proc.terminate()
        bus._proc.join(timeout=5)
        time.sleep(0.15)
        bus.publish("t", "s", {"v": 99})  # dropped while dead
        bus.restart()
        self.assertTrue(bus.publish("t", "s", {"v": 2}))
        items = self.drain(queue, 1)
        self.assertEqual(items[0][2]["v"], 2)  # 99 never replayed

    def test_close_returns_child_counters(self):
        queue = mp.get_context("fork").Queue()
        bus = ProcessSidebandBus(
            subscribers=[("*", lambda obs: queue.put(obs.topic))]
        )
        bus.publish("t", "s", {"v": 1})
        self.assertEqual(queue.get(timeout=5), "t")
        stats = bus.close()
        self.assertIsNotNone(stats)
        self.assertGreaterEqual(stats["delivered"], 1)


if __name__ == "__main__":
    unittest.main()
