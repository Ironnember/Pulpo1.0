"""Calibration fixtures for the dispatch sensors.

Fixture A is the Dec 11, 2026 regression, calibrated to the Beta probe:
25 sequential single-batch dispatches, 0.3637 s wall, 6-worker pool,
4,096-row batches (dispatch-shape-probe.py). Worker-busy seconds were
not measured that day (busy_snapshot landed with #227), so busy per
batch uses the probe's local digest cost, 2.18 us/row x 4,096 rows
~= 0.0089 s. The fixture proves classification, not the exact idle
share. Fixtures B-E are synthetic shapes with the same per-batch cost.
"""

import unittest

from pulpo.dispatch_sensors import DispatchSample, exchange_rate, read_dispatch

BATCH_ROWS = 4096
BATCH_BUSY_S = 0.0089        # local digest cost per 4,096-row batch
WORKERS = 6
BOUND = 3 * WORKERS * BATCH_ROWS   # 73,728 at defaults


def dec11_shape_regret():
    """25 dispatches of 1 batch into 6 workers; rows remain upstream."""
    window = 0.3637 / 25
    return [
        DispatchSample(
            batches=1, workers=WORKERS, window_s=window,
            busy_worker_s=BATCH_BUSY_S, ready_batches=0,
            rows_remaining=(24 - i) * BATCH_ROWS,
            coordinator_busy_s=window / 2, depth=1,
            in_flight_rows=BATCH_ROWS, in_flight_bound=BOUND,
            rows=BATCH_ROWS)
        for i in range(25)
    ]


def grouped_dispatch():
    """One dispatch of all 25 batches, 0.0933 s wall (the probe's fix)."""
    return [DispatchSample(
        batches=25, workers=WORKERS, window_s=0.0933,
        busy_worker_s=25 * BATCH_BUSY_S, ready_batches=19,
        rows_remaining=0, depth=1,
        in_flight_rows=25 * BATCH_ROWS, in_flight_bound=BOUND,
        rows=25 * BATCH_ROWS)]


def coordinator_bound():
    """Pre-#227 alternating idle: full-width dispatch, then workers wait
    while the coordinator checks the next group."""
    samples = []
    for i in range(20):
        samples.append(DispatchSample(
            batches=WORKERS, workers=WORKERS, window_s=0.10,
            busy_worker_s=WORKERS * BATCH_BUSY_S * 2,
            ready_batches=0, rows_remaining=(19 - i) * 6 * BATCH_ROWS,
            coordinator_busy_s=0.06, depth=1,
            in_flight_rows=6 * BATCH_ROWS, in_flight_bound=BOUND,
            rows=6 * BATCH_ROWS))
    return samples


def loaded_box():
    """Condition C: load at/above CPU count, depth capped at 1."""
    return [DispatchSample(
        batches=WORKERS, workers=WORKERS, window_s=0.20,
        busy_worker_s=WORKERS * 0.12, ready_batches=0,
        rows_remaining=50 * BATCH_ROWS, coordinator_busy_s=0.02,
        collect_wait_s=0.15, depth=1, loadavg=16.0, cpu_count=16,
        in_flight_rows=6 * BATCH_ROWS, in_flight_bound=BOUND,
        rows=6 * BATCH_ROWS)]


def true_regret():
    """Ready batches queued but dispatch narrower than the pool."""
    return [DispatchSample(
        batches=2, workers=WORKERS, window_s=0.05,
        busy_worker_s=2 * BATCH_BUSY_S, ready_batches=10,
        rows_remaining=40 * BATCH_ROWS, depth=2,
        in_flight_rows=2 * BATCH_ROWS, in_flight_bound=BOUND,
        rows=2 * BATCH_ROWS) for _ in range(10)]


class DispatchSensorFixtures(unittest.TestCase):
    def test_dec11_shape_regret_flagged(self):
        r = read_dispatch(dec11_shape_regret())
        self.assertAlmostEqual(r.width_ratio, 1 / 6, places=3)
        self.assertGreater(r.share(r.shape_regret_worker_s), 0.5)
        self.assertEqual(r.regret_worker_s, 0.0)
        self.assertTrue(r.swing)
        self.assertEqual(r.swing[0][0], "shape_regret")

    def test_grouped_dispatch_no_swing(self):
        r = read_dispatch(grouped_dispatch())
        self.assertEqual(r.shape_regret_worker_s, 0.0)
        self.assertEqual(r.regret_worker_s, 0.0)
        self.assertFalse([s for s in r.swing
                          if s[0] in ("shape_regret", "regret")])

    def test_coordinator_bound_is_starvation_not_regret(self):
        r = read_dispatch(coordinator_bound())
        self.assertEqual(r.regret_worker_s, 0.0)
        self.assertEqual(r.shape_regret_worker_s, 0.0)
        self.assertGreater(
            r.share(r.starvation_coordinator_worker_s), 0.15)
        names = [s[0] for s in r.swing]
        self.assertIn("starvation_coordinator", names)

    def test_loaded_box_recommends_cap_not_workers(self):
        r = read_dispatch(loaded_box())
        self.assertTrue(r.loaded)
        # Idle on a saturated box is contention, not coordinator
        # starvation; the fixes are opposite.
        self.assertGreater(r.share(r.contention_worker_s), 0.15)
        self.assertEqual(r.starvation_coordinator_worker_s, 0.0)
        load_items = [s for s in r.swing if s[0] == "load"]
        self.assertTrue(load_items)
        self.assertIn("never add workers", load_items[0][2])

    def test_true_regret_flagged(self):
        r = read_dispatch(true_regret())
        self.assertGreater(r.share(r.regret_worker_s), 0.10)
        self.assertEqual(r.swing[0][0], "regret")

    def test_drop_rate_makes_reading_unknown(self):
        r = read_dispatch(grouped_dispatch(), published=80, dropped=20)
        self.assertTrue(r.unknown)

    def test_stale_observation_unknown(self):
        r = read_dispatch(grouped_dispatch(), stale_s=120.0)
        self.assertTrue(r.unknown)

    def test_empty_window_unknown_never_green(self):
        r = read_dispatch([])
        self.assertTrue(r.unknown)
        self.assertFalse(r.stop)

    def test_exchange_rate_stop_inside_variance(self):
        # Depth step gaining 0.4% against 0.62% measured variance: stop.
        gain, verdict = exchange_rate(291067, 292231, 0.62)
        self.assertLess(gain, 0.62)
        self.assertEqual(verdict, "stop")

    def test_exchange_rate_unmatched_load_unknown(self):
        # staging25 replay: apparent -2.6% at loadavg 1.30 vs an idle
        # baseline is confounded, not a regression reading.
        gain, verdict = exchange_rate(
            500000 / 1.7178, 500000 / 1.7641, 1.17,
            baseline_load_class="idle", candidate_load_class="loaded")
        self.assertLess(gain, 0)
        self.assertEqual(verdict, "unknown")

    def test_exchange_rate_swing_above_variance(self):
        # Buffer fix class: 500k parallel6 3.22 s -> ~1.81 s is a swing.
        gain, verdict = exchange_rate(500000 / 3.22, 500000 / 1.81, 0.62)
        self.assertGreater(gain, 50)
        self.assertEqual(verdict, "swing")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class ObservationAdapterTests(unittest.TestCase):
    def test_adapter_skips_local_and_maps_pool(self):
        from pulpo.dispatch_sensors import samples_from_observations
        obs = [
            {"pool": False, "workers": 0, "batches": 1, "rows": 8,
             "digest_s": 0.01, "utilization": None, "depth": 1,
             "load": 0.0, "coord_s": 0.001, "collect_wait_s": 0.0,
             "ready_batches": 0, "rows_remaining": 0},
            {"pool": True, "workers": 6, "batches": 1, "rows": 4096,
             "digest_s": 0.0145, "utilization": 0.10, "depth": 1,
             "load": 0.5, "coord_s": 0.007, "collect_wait_s": 0.0,
             "ready_batches": 0, "rows_remaining": 98304},
        ]
        samples = samples_from_observations(obs, cpu_count=6)
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0].batches, 1)
        self.assertEqual(samples[0].workers, 6)

    def test_unknown_rows_remaining_is_upper_bound(self):
        # Unsized stream: narrow dispatch, rows_remaining -1. Shape
        # regret still surfaces, qualified as an upper bound.
        samples = [DispatchSample(
            batches=1, workers=6, window_s=0.0145,
            busy_worker_s=BATCH_BUSY_S, ready_batches=0,
            rows_remaining=-1, depth=1,
            in_flight_rows=BATCH_ROWS, in_flight_bound=BOUND,
            rows=BATCH_ROWS) for _ in range(25)]
        r = read_dispatch(samples)
        self.assertGreater(r.share(r.shape_regret_worker_s), 0.5)
        self.assertTrue(any("upper bound" in u for u in r.unknown))


class EngineObservationIntegrationTests(unittest.TestCase):
    def test_real_engine_observations_read_clean(self):
        # Buffered pool-width groups from the real engine must not
        # read as shape regret: width ~1, no shape swing.
        from pulpo._audit_calculation import digest_body
        from pulpo.audit_parallel import AuditVerificationEngine
        from pulpo.dispatch_sensors import samples_from_observations
        from pulpo.state import _canonical

        def rows(count):
            out, previous = [], "0" * 64
            for i in range(count):
                payload = _canonical({"index": i}).decode()
                digest = digest_body(("event", payload, previous, i + 1))
                out.append(("event", payload, previous, i + 1, digest))
                previous = digest
            return out

        engine = AuditVerificationEngine(
            workers=2, cache_size=0, parallel_threshold=16, batch_size=32)
        try:
            self.assertTrue(engine.verify_rows(rows(8)))   # priming, local
            self.assertTrue(engine.verify_rows(rows(768)))  # pooled groups
            samples = samples_from_observations(
                engine.dispatch_observations(), batch_size=32, cpu_count=6)
        finally:
            # Real pool: shut it down or CI cleanup gate counts the
            # orphaned worker subprocesses as unraisable exceptions.
            if engine._executor is not None:
                engine._executor.shutdown()
        self.assertTrue(samples)
        reading = read_dispatch(samples)
        self.assertGreater(reading.width_ratio, 0.9)
        self.assertNotIn("shape_regret",
                         [name for name, _, _ in reading.swing])
