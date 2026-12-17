"""Offline dispatch-sensor prototype for the Pulpo verify pipeline.

Doctrine: sensors price decisions, the gate makes them, the chain proves
them. This module is a pure function over dispatch observations. It holds
no reference to the kernel, permits, policy, or verdicts, and it cannot
authorize, issue, widen, or spend anything. Readings are Recorded, never
Verified, until an exact check confirms them.

Idle worker-seconds are classified into kinds with different fixes:

- regret:          ready batches queued, dispatch narrower than the pool.
                   Scheduler's fault. Fix dispatch.
- shape_regret:    rows exist upstream but dispatches are narrower than
                   the pool (the Dec 11 one-of-six regression). The work
                   was there; it was not packaged. Fix the buffer.
- starvation:      nothing ready; workers wait on the coordinator or the
                   stream. Not a mistake. Fix depth/feeding, not workers.
- contention:      box load at/above CPU count (Condition C); idle is the
                   saturated box, not the coordinator. Cap depth toward
                   the barrier, never add workers into it.
- residual:        idle inside a saturated dispatch (tail/imbalance/IPC).
                   Named, not blamed.

Inputs mirror dispatch_observations() (rows, depth, utilization, loadavg,
collect wait, digest/coordinator times) plus the four fields the design
adds: batches per dispatch, ready batches, rows remaining upstream, and
active worker count. busy_worker_s is the busy_snapshot() delta over the
sample window.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Starting calibrations, not doctrine. Fixtures and the first Beta runs
# set the real thresholds.
REGRET_SWING_SHARE = 0.10        # regret+shape share of capacity
WIDTH_SWING = 0.5                # sustained width ratio below this
STARVATION_SWING_SHARE = 0.15    # coordinator starvation share
MARGIN_SWING = 0.90              # in-flight rows vs bound
DROP_UNKNOWN_RATE = 0.05         # sideband drop rate -> UNKNOWN


@dataclass(frozen=True)
class DispatchSample:
    """One dispatch/collect group, as observed. All scalars."""

    batches: int                 # batches in this dispatch
    workers: int                 # active pool workers
    window_s: float              # wall seconds the sample covers
    busy_worker_s: float         # worker-busy seconds inside the window
    ready_batches: int = 0       # packaged batches waiting at dispatch
    rows_remaining: int = 0      # rows still upstream after this dispatch
    coordinator_busy_s: float = 0.0
    collect_wait_s: float = 0.0
    depth: int = 1
    loadavg: float = 0.0
    cpu_count: int = 0
    in_flight_rows: int = 0
    in_flight_bound: int = 0     # depth * workers * batch_size
    rows: int = 0


@dataclass
class SensorReading:
    samples: int = 0
    capacity_worker_s: float = 0.0
    busy_worker_s: float = 0.0
    utilization: float = 0.0
    width_ratio: float = 0.0
    regret_worker_s: float = 0.0
    shape_regret_worker_s: float = 0.0
    starvation_coordinator_worker_s: float = 0.0
    contention_worker_s: float = 0.0
    starvation_tail_worker_s: float = 0.0
    residual_idle_worker_s: float = 0.0
    margin_peak: float = 0.0     # peak in_flight / bound
    loaded: bool = False         # loadavg >= cpu_count seen
    swing: list = field(default_factory=list)    # (name, share, action)
    stop: list = field(default_factory=list)     # (name, reason)
    unknown: list = field(default_factory=list)  # reasons reading is untrusted

    def share(self, worker_s: float) -> float:
        if self.capacity_worker_s <= 0:
            return 0.0
        return worker_s / self.capacity_worker_s


def read_dispatch(samples, *, published=None, dropped=0, stale_s=0.0,
                  stale_limit_s=30.0):
    """Aggregate dispatch samples into one sensor reading.

    published/dropped are sideband counters for the window; a high drop
    rate or a stale heartbeat makes the reading UNKNOWN, never green.
    """
    samples = list(samples)
    r = SensorReading(samples=len(samples))

    if not samples:
        r.unknown.append("no dispatch samples in window")
        return r

    width_sum = 0.0
    unknown_upstream = 0
    for s in samples:
        capacity = s.workers * s.window_s
        r.capacity_worker_s += capacity
        r.busy_worker_s += s.busy_worker_s
        if s.workers > 0:
            width_sum += s.batches / s.workers
        if s.in_flight_bound > 0:
            r.margin_peak = max(r.margin_peak,
                                s.in_flight_rows / s.in_flight_bound)
        if s.cpu_count > 0 and s.loadavg >= s.cpu_count:
            r.loaded = True

        idle = capacity - s.busy_worker_s
        if idle <= 0:
            continue
        if s.cpu_count > 0 and s.loadavg >= s.cpu_count:
            r.contention_worker_s += idle
            continue
        narrow = s.batches < s.workers
        if narrow and s.ready_batches > 0:
            r.regret_worker_s += idle
        elif narrow and s.rows_remaining != 0:
            # rows_remaining -1 is unknown stream length: work may
            # remain upstream, so shape regret is an upper bound and
            # the reading says so below.
            r.shape_regret_worker_s += idle
            if s.rows_remaining < 0:
                unknown_upstream += 1
        elif s.rows_remaining > 0 and s.coordinator_busy_s > 0:
            r.starvation_coordinator_worker_s += idle
        elif s.rows_remaining == 0 and not narrow:
            # Saturated dispatch, nothing upstream: tail/imbalance.
            r.residual_idle_worker_s += idle
        elif s.rows_remaining == 0:
            r.starvation_tail_worker_s += idle
        else:
            r.residual_idle_worker_s += idle

    r.width_ratio = width_sum / len(samples)
    if r.capacity_worker_s > 0:
        r.utilization = r.busy_worker_s / r.capacity_worker_s
    if r.busy_worker_s > r.capacity_worker_s > 0:
        r.unknown.append("busy worker-seconds exceed capacity; "
                         "accounting inconsistent")

    if published is not None and published + dropped > 0:
        drop_rate = dropped / (published + dropped)
        if drop_rate > DROP_UNKNOWN_RATE:
            r.unknown.append(
                f"sideband drop rate {drop_rate:.1%} exceeds "
                f"{DROP_UNKNOWN_RATE:.0%}; reading untrusted")
    if stale_s > stale_limit_s:
        r.unknown.append(f"observation stale {stale_s:.0f}s; "
                         "absence of signal is not health")
    if unknown_upstream:
        r.unknown.append(
            f"rows_remaining unknown on {unknown_upstream} narrow "
            "dispatch(es); shape-regret share is an upper bound")

    shape_share = r.share(r.shape_regret_worker_s)
    regret_share = r.share(r.regret_worker_s)
    starv_share = r.share(r.starvation_coordinator_worker_s)

    if shape_share >= REGRET_SWING_SHARE or (
            r.width_ratio < WIDTH_SWING and shape_share > 0):
        r.swing.append(("shape_regret", shape_share,
                        "dispatches narrower than the pool while rows "
                        "remain upstream; buffer/package wider"))
    if regret_share >= REGRET_SWING_SHARE:
        r.swing.append(("regret", regret_share,
                        "ready batches waited while workers idled; "
                        "fix dispatch, not worker count"))
    if starv_share >= STARVATION_SWING_SHARE:
        r.swing.append(("starvation_coordinator", starv_share,
                        "workers wait on the coordinator; deepen the "
                        "pipeline or feed earlier, do not add workers"))
    if r.margin_peak >= MARGIN_SWING:
        r.swing.append(("margin", r.margin_peak,
                        "in-flight rows near the bound; depth is "
                        "memory-limited, price before deepening"))
    if r.loaded:
        r.swing.append(("load", 0.0,
                        "box load at/above CPU count; cap depth toward "
                        "the barrier, never add workers into contention"))

    r.swing.sort(key=lambda item: item[1], reverse=True)

    if not r.swing and not r.unknown:
        r.stop.append(("dispatch", "regret and shape regret below swing "
                                   "threshold; no dispatch change priced "
                                   "worth making"))
    return r


def exchange_rate(baseline_per_s, candidate_per_s, variance_pct,
                  baseline_load_class=None, candidate_load_class=None):
    """Price a change: gain of candidate over baseline, vs noise.

    Returns (gain_pct, verdict). A gain inside run-to-run variance reads
    as zero: the sensor says stop, not swing. This is the depth/batch
    pricing rule (500k warm variance measured 0.62% on Dec 11).

    Load classes must match (e.g. "idle" vs "llm-active"): an exchange
    measured across unmatched load is confounded and reads unknown,
    however large the apparent gain (staging25 replay, Dec 12).
    """
    if baseline_per_s <= 0:
        return 0.0, "unknown"
    if (baseline_load_class is not None
            and candidate_load_class is not None
            and baseline_load_class != candidate_load_class):
        gain_pct = (candidate_per_s - baseline_per_s) / baseline_per_s * 100.0
        return gain_pct, "unknown"
    gain_pct = (candidate_per_s - baseline_per_s) / baseline_per_s * 100.0
    if gain_pct <= variance_pct:
        return gain_pct, "stop"
    return gain_pct, "swing"


def samples_from_observations(observations, *, batch_size=4096,
                              cpu_count=0, max_depth=3):
    """Adapt engine dispatch observations to sensor samples.

    Consumes the dicts from AuditVerificationEngine.dispatch_observations()
    (or the audit.dispatch sideband topic). Local groups (pool False or
    workers 0) carry no idle-worker signal and are skipped. Window is
    the group's dispatch-to-collect span (digest_s); worker-busy is
    recovered from utilization over that span, so busy is exactly as
    good as the engine's busy accounting -- no better. Margin compares
    this group's rows against the in-flight bound
    max_depth * workers * batch_size.
    """
    samples = []
    for obs in observations:
        workers = obs.get("workers", 0)
        if not obs.get("pool") or not workers:
            continue
        window = obs.get("digest_s") or 0.0
        utilization = obs.get("utilization")
        busy = (utilization * workers * window
                if utilization is not None else 0.0)
        samples.append(DispatchSample(
            batches=obs.get("batches", 0),
            workers=workers,
            window_s=window,
            busy_worker_s=busy,
            ready_batches=obs.get("ready_batches", 0),
            rows_remaining=obs.get("rows_remaining", -1),
            coordinator_busy_s=obs.get("coord_s", 0.0),
            collect_wait_s=obs.get("collect_wait_s", 0.0),
            depth=obs.get("depth", 1),
            loadavg=obs.get("load") or 0.0,
            cpu_count=cpu_count,
            in_flight_rows=obs.get("rows", 0),
            in_flight_bound=max_depth * workers * batch_size,
            rows=obs.get("rows", 0),
        ))
    return samples
