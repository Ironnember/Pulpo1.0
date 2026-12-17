"""Sideband bus tests: telemetry beside the main path, never on it.

The contract:

* Publish is non-blocking and never raises; malformed telemetry is
  rejected and counted, not signalled by exception.
* Fields are scalar-only, so an authority object cannot ride the bus.
* The bus is bounded and lossy by design: overflow drops oldest and
  counts drops; losing telemetry degrades scheduling, never governance.
* A failing subscriber is isolated and counted; producers and other
  subscribers are unaffected.
* The audit engine publishes dispatch observations when a bus is
  attached, and verdicts are identical with and without one.
"""
import threading
import time
import unittest

from pulpo._audit_calculation import digest_body
from pulpo.audit_parallel import AuditVerificationEngine
from pulpo.sideband import SidebandBus
from pulpo.state import _canonical


def wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class SidebandBusTests(unittest.TestCase):
    def setUp(self):
        self.bus = SidebandBus(capacity=16)

    def tearDown(self):
        self.bus.close()

    def test_publish_subscribe_delivery(self):
        received = []
        done = threading.Event()

        def callback(observation):
            received.append(observation)
            done.set()

        self.bus.subscribe("audit.dispatch", callback)
        self.assertTrue(
            self.bus.publish("audit.dispatch", "engine", {"rows": 64, "depth": 2})
        )
        self.assertTrue(done.wait(timeout=5))
        self.assertEqual(received[0].topic, "audit.dispatch")
        self.assertEqual(received[0].fields["rows"], 64)
        with self.assertRaises(TypeError):
            received[0].fields["rows"] = 1  # immutable

    def test_topic_filtering_and_wildcard(self):
        seen = {"a": 0, "all": 0}
        self.bus.subscribe("a", lambda obs: seen.__setitem__("a", seen["a"] + 1))
        self.bus.subscribe("*", lambda obs: seen.__setitem__("all", seen["all"] + 1))
        self.bus.publish("a", "s", {"v": 1})
        self.bus.publish("b", "s", {"v": 2})
        self.assertTrue(wait_for(lambda: seen["all"] == 2))
        self.assertEqual(seen["a"], 1)

    def test_scalar_only_fields(self):
        # An authority object cannot ride the bus: nested structures,
        # lists, and arbitrary objects are rejected, counted, and
        # publish still does not raise.
        self.assertFalse(self.bus.publish("t", "s", {"permit": {"id": 1}}))
        self.assertFalse(self.bus.publish("t", "s", {"items": [1, 2]}))
        self.assertFalse(self.bus.publish("t", "s", {"obj": object()}))
        self.assertFalse(self.bus.publish("", "s", {"v": 1}))
        self.assertFalse(self.bus.publish("t", "s", "not-a-mapping"))
        self.assertEqual(self.bus.stats()["rejected"], 5)
        self.assertTrue(
            self.bus.publish(
                "t", "s",
                {"i": 1, "f": 1.5, "s": "x", "b": True, "n": None},
            )
        )

    def test_bounded_ring_drops_oldest_and_counts(self):
        bus = SidebandBus(capacity=4)
        try:
            for i in range(10):
                bus.publish("t", "s", {"i": i})
            self.assertTrue(wait_for(lambda: bus.stats()["queued"] == 0))
            recent = bus.recent("t")
            self.assertLessEqual(len(recent), 4)
            self.assertEqual(recent[-1].fields["i"], 9)
        finally:
            bus.close()

    def test_failing_subscriber_is_isolated(self):
        received = []

        def bad(observation):
            raise RuntimeError("subscriber died")

        self.bus.subscribe("t", bad)
        self.bus.subscribe("t", received.append)
        self.assertTrue(self.bus.publish("t", "s", {"v": 1}))
        self.assertTrue(wait_for(lambda: len(received) == 1))
        self.assertTrue(
            wait_for(lambda: self.bus.stats()["subscriber_errors"] == 1)
        )
        # Producer path still healthy afterwards.
        self.assertTrue(self.bus.publish("t", "s", {"v": 2}))

    def test_publish_after_close_is_rejected_not_raised(self):
        bus = SidebandBus(capacity=4)
        bus.close()
        self.assertFalse(bus.publish("t", "s", {"v": 1}))


def build_rows(count, event="event"):
    rows = []
    previous = "0" * 64
    for index in range(count):
        payload_json = _canonical({"index": index}).decode()
        digest = digest_body((event, payload_json, previous, index + 1))
        rows.append((event, payload_json, previous, index + 1, digest))
        previous = digest
    return rows


class EngineSidebandTests(unittest.TestCase):
    def test_engine_publishes_dispatch_observations(self):
        bus = SidebandBus(capacity=64)
        try:
            rows = build_rows(768)
            engine = AuditVerificationEngine(
                workers=2, cache_size=0, parallel_threshold=16,
                batch_size=32, sideband=bus,
            )
            try:
                self.assertTrue(engine.verify_rows(rows))  # prime (local)
                self.assertTrue(engine.verify_rows(rows))  # pool path
            finally:
                engine.close()
            self.assertTrue(
                wait_for(lambda: len(bus.recent("audit.dispatch")) >= 12)
            )
            pool_obs = [
                obs for obs in bus.recent("audit.dispatch")
                if obs.fields["pool"]
            ]
            self.assertTrue(pool_obs)
            self.assertEqual(pool_obs[0].source, "audit_verification_engine")
        finally:
            bus.close()

    def test_verdicts_identical_with_and_without_bus(self):
        rows = build_rows(300)
        tampered = list(rows)
        event, payload_json, previous, ts, _digest = tampered[299]
        tampered[299] = (event, payload_json, previous, ts, "f" * 64)
        for sideband in (None, SidebandBus(capacity=64)):
            engine = AuditVerificationEngine(
                workers=2, cache_size=0, parallel_threshold=16,
                batch_size=32, sideband=sideband,
            )
            try:
                self.assertTrue(engine.verify_rows(rows))
                self.assertTrue(engine.verify_rows(rows))
                self.assertFalse(engine.verify_rows(tampered))
            finally:
                engine.close()
                if sideband is not None:
                    sideband.close()


if __name__ == "__main__":
    unittest.main()


class CoalescingAndRateLimitTests(unittest.TestCase):
    """Noise hardening: coalescing + rate-limit backstop (2026-12-12)."""

    def test_coalescing_latest_wins_and_counts(self):
        bus = SidebandBus(capacity=64)
        try:
            bus.configure_topic("net.hello", coalesce_window_ms=50.0)
            received = []
            bus.subscribe("net.hello", received.append)
            for i in range(20):
                self.assertTrue(bus.publish("net.hello", "alpha", {"load": i}))
            bus.flush_pending()
            self.assertTrue(wait_for(lambda: len(received) == 1))
            self.assertEqual(received[0].fields["load"], 19)
            stats = bus.stats()
            self.assertEqual(stats["coalesced"], 19)
            self.assertEqual(stats["published"], 20)
        finally:
            bus.close()

    def test_coalescing_is_per_source(self):
        bus = SidebandBus(capacity=64)
        try:
            bus.configure_topic("net.hello", coalesce_window_ms=50.0)
            received = []
            bus.subscribe("net.hello", received.append)
            bus.publish("net.hello", "alpha", {"load": 1})
            bus.publish("net.hello", "beta", {"load": 2})
            bus.publish("net.hello", "alpha", {"load": 3})
            bus.flush_pending()
            self.assertTrue(wait_for(lambda: len(received) == 2))
            by_source = {obs.source: obs.fields["load"] for obs in received}
            self.assertEqual(by_source, {"alpha": 3, "beta": 2})
        finally:
            bus.close()

    def test_unconfigured_topic_is_not_coalesced(self):
        bus = SidebandBus(capacity=64)
        try:
            received = []
            bus.subscribe("events", received.append)
            for i in range(5):
                bus.publish("events", "alpha", {"i": i})
            self.assertTrue(wait_for(lambda: len(received) == 5))
            self.assertEqual(bus.stats()["coalesced"], 0)
        finally:
            bus.close()

    def test_close_flushes_latest_value(self):
        bus = SidebandBus(capacity=64)
        bus.configure_topic("net.hello", coalesce_window_ms=60_000.0)
        received = []
        bus.subscribe("net.hello", received.append)
        bus.publish("net.hello", "alpha", {"load": 7})
        bus.close()
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0].fields["load"], 7)

    def test_rate_limit_backstop_counts_and_never_raises(self):
        bus = SidebandBus(
            capacity=1024, default_rate_limit_per_s=100.0, rate_burst=4
        )
        try:
            results = [
                bus.publish("flood", "alpha", {"i": i}) for i in range(50)
            ]
            self.assertTrue(any(results))
            self.assertTrue(any(not r for r in results))
            stats = bus.stats()
            self.assertGreater(stats["rate_dropped"], 0)
            self.assertEqual(
                stats["published"] + stats["rate_dropped"], 50
            )
        finally:
            bus.close()

    def test_rate_limit_burst_allowance(self):
        bus = SidebandBus(
            capacity=1024, default_rate_limit_per_s=20_000.0, rate_burst=128
        )
        try:
            results = [
                bus.publish("t", "alpha", {"i": i}) for i in range(100)
            ]
            self.assertTrue(all(results))
            self.assertEqual(bus.stats()["rate_dropped"], 0)
        finally:
            bus.close()

    def test_rate_limit_applies_before_coalescing(self):
        # Every offered observation charges the bucket, coalesced or not.
        # (Was after-coalescing until the Beta flood bench 2026-12-12
        # showed a spinning producer bypassing the limiter entirely.)
        bus = SidebandBus(
            capacity=1024, default_rate_limit_per_s=100.0, rate_burst=2
        )
        try:
            bus.configure_topic("net.hello", coalesce_window_ms=50.0)
            results = [
                bus.publish("net.hello", "alpha", {"load": i})
                for i in range(50)
            ]
            self.assertTrue(any(results))
            self.assertTrue(any(not r for r in results))
            self.assertGreater(bus.stats()["rate_dropped"], 0)
        finally:
            bus.close()

    def test_topic_rate_override_and_disable(self):
        bus = SidebandBus(
            capacity=1024, default_rate_limit_per_s=100.0, rate_burst=2
        )
        try:
            bus.configure_topic("free", rate_limit_per_s=0)
            results = [
                bus.publish("free", "alpha", {"i": i}) for i in range(50)
            ]
            self.assertTrue(all(results))
        finally:
            bus.close()


class CoalescedFloodRateLimitTests(unittest.TestCase):
    """Regression: backstop must count coalesced offers (Beta 2026-12-12)."""

    def test_coalesced_flood_is_rate_limited_at_the_door(self):
        bus = SidebandBus(capacity=64, default_rate_limit_per_s=100.0, rate_burst=4)
        try:
            bus.configure_topic("telemetry.flood", coalesce_window_ms=50.0)
            results = [bus.publish("telemetry.flood", "alpha", {"i": i}) for i in range(50)]
            self.assertTrue(any(results))
            self.assertTrue(any(not r for r in results))
            stats = bus.stats()
            self.assertGreater(stats["rate_dropped"], 0)
            self.assertEqual(stats["published"] + stats["rate_dropped"], 50)
        finally:
            bus.close()
