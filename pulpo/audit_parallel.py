"""Optional multi-core audit verification with bounded coordinator-side caching.

This module accelerates decoding and hashing only. It does not decide authority,
issue permits, mutate policy, write audit state, or replace canonical chain
verification. The coordinating process still checks current chain links and
compares every stored hash on every verification pass.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from itertools import islice
from .audit_worker_pool import DigestWorkerPool
import json
import os
import sys
from threading import RLock
import time
from typing import Iterable

AuditRow = tuple[str, str, str, int, str]
AuditBodyKey = tuple[str, str, str, int]

# Idle-aware pipeline bounds. Depth is how many dispatched groups may be
# digesting while the coordinator checks the next chunks: idle worker
# capacity is fed more data, a loaded box caps the pipeline at the old
# barrier. Memory stays bounded by depth x workers x batch_size rows in
# flight, independent of chain length.
_MAX_PIPELINE_DEPTH = 3
# Bounded dispatch-observation record (read-only projection; the
# contention signal the adaptive tuner can consume later). Never written
# to the audit chain.
_OBSERVATION_LIMIT = 64


def audit_row_has_valid_types(row: object) -> bool:
    """Validate stored values before decoding, cache lookup, or worker dispatch.

    Python considers 1, 1.0 and True equal as dictionary keys. Only the exact
    canonical types may participate in a digest cache; never coerce audit bytes.
    """
    if not isinstance(row, (tuple, list)) or len(row) != 5:
        return False
    event, encoded, previous, timestamp, digest = row
    # C-level hex check: str.strip removes leading/trailing characters
    # in the given set, so for a 64-character string the result is ""
    # if and only if every character is a lowercase hex digit — exactly
    # the old per-character loop, ~5x faster (Beta M3b: 0.76 vs 3.72
    # us/row). Equivalence is proven by the fuzz test in
    # tests/test_memory_first_byte_identity.py, not assumed.
    return (type(event) is str and type(encoded) is str and type(timestamp) is int
            and all(type(value) is str and len(value) == 64
                    and value.strip("0123456789abcdef") == ""
                    for value in (previous, digest)))


# Preserve Preview's canonical helper and its tested encoding semantics.
_CANONICAL_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"))


def _canonical(value: object) -> bytes:
    return _CANONICAL_ENCODER.encode(value).encode()


from ._audit_calculation import digest_body as _digest_body


class AuditDigestCache:
    """Bounded exact-input LRU cache for expected audit-record digests."""

    def __init__(self, max_entries: int = 4096) -> None:
        if not isinstance(max_entries, int) or isinstance(max_entries, bool) or max_entries < 0:
            raise ValueError("max_entries must be a non-negative integer")
        self.max_entries = max_entries
        self._values: OrderedDict[AuditBodyKey, str] = OrderedDict()
        self._lock = RLock()

    def get(self, key: AuditBodyKey) -> str | None:
        if self.max_entries == 0:
            return None
        with self._lock:
            value = self._values.get(key)
            if value is None:
                return None
            self._values.move_to_end(key)
            return value

    def put(self, key: AuditBodyKey, digest: str) -> None:
        if self.max_entries == 0:
            return
        with self._lock:
            self._values[key] = digest
            self._values.move_to_end(key)
            while len(self._values) > self.max_entries:
                self._values.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._values.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._values)


class AuditVerificationEngine:
    """Reusable optional accelerator for immutable audit decoding and hashing.

    The first uncached verification is intentionally local. A process pool is
    created lazily only on a later substantial uncached verification. Parallel
    work is dispatched in bounded batches to avoid per-record Windows IPC and
    pickling overhead. Cache hits reuse only the expected digest for an exact
    immutable row body; current chain links and stored hashes are still checked
    every time.
    """

    def __init__(
        self,
        *,
        workers: int = 0,
        cache_size: int = 4096,
        parallel_threshold: int = 256,
        batch_size: int = 4096,
        max_pipeline_depth: int = _MAX_PIPELINE_DEPTH,
        sideband=None,
    ) -> None:
        if not isinstance(workers, int) or isinstance(workers, bool) or workers < 0:
            raise ValueError("workers must be a non-negative integer")
        if not isinstance(parallel_threshold, int) or isinstance(parallel_threshold, bool) or parallel_threshold <= 0:
            raise ValueError("parallel_threshold must be a positive integer")
        if not isinstance(batch_size, int) or isinstance(batch_size, bool) or batch_size <= 0:
            raise ValueError("batch_size must be a positive integer")
        if not isinstance(max_pipeline_depth, int) or isinstance(max_pipeline_depth, bool) or max_pipeline_depth <= 0:
            raise ValueError("max_pipeline_depth must be a positive integer")
        self.workers = workers
        self.parallel_threshold = parallel_threshold
        self.batch_size = batch_size
        self.max_pipeline_depth = max_pipeline_depth
        # Optional sideband bus (pulpo.sideband): dispatch observations
        # are published beside the verify path for schedulers to consume.
        # Duck-typed publish(); the engine neither needs nor gets any
        # authority back from it. None keeps the pre-sideband behavior.
        self._sideband = sideband
        self.cache = AuditDigestCache(cache_size)
        self._executor: DigestWorkerPool | None = None
        self._primed = False
        self._lock = RLock()
        self._observations: deque = deque(maxlen=_OBSERVATION_LIMIT)

    def dispatch_observations(self) -> tuple[dict, ...]:
        """Recent per-group dispatch observations, oldest first.

        Read-only projection of how the idle-aware pipeline behaved:
        rows, depth, worker utilization, box load, collect wait, digest
        and coordinator times per group, plus the dispatch-sensor
        fields: batches per dispatch, ready batches queued beyond the
        pool width, rows remaining upstream after the dispatch (-1 when
        the stream length is unknown), and active worker count (0 on
        the local path). Scheduling evidence only; it never feeds a
        verdict and is never written to the audit chain.
        """
        with self._lock:
            return tuple(self._observations)

    def _executor_for_work(self) -> DigestWorkerPool:
        with self._lock:
            if self._executor is None:
                self._executor = DigestWorkerPool(self.workers)
            return self._executor

    def verify_rows(self, rows: Iterable[AuditRow]) -> bool:
        with self._lock:
            return self._verify_rows(rows)

    def _verify_rows(self, rows: Iterable[AuditRow]) -> bool:
        # Streamed, chunked verification with buffered, pipelined
        # dispatch: rows are consumed in chunks of at most
        # max(batch_size, parallel_threshold) and each chunk is
        # shape/link/cache-checked in order, but digest work is buffered
        # across chunks and dispatched one full group at a time (a batch
        # per worker), so every worker runs on every dispatch.
        # Dispatching per chunk would hand the pool a single batch at a
        # time -- executor.map over one item uses one worker -- which
        # measured 3.9x slower on Beta (staging23 re-bench) and turned
        # parallel verify into single-worker digesting plus IPC.
        # Groups are pipelined idle-aware: while dispatched groups
        # digest, the coordinator keeps checking chunks, so neither side
        # idles in a barrier collect. The monitor observes worker
        # utilization and box load at each collect -- starved workers on
        # a quiet box deepen the pipeline (idle capacity is fed more
        # data), saturated workers or a loaded box cap it back to the
        # barrier. In-flight memory is bounded by depth x group, so the
        # whole chain is never held at once. Verdicts are identical to
        # the materialized path: every row is type/shape/link-checked in
        # order, every stored hash is compared against its recomputed
        # digest, and the first failure returns False. A one-shot
        # iterable (such as the state's checked row stream) is closed
        # here, whether verification succeeds, fails, or raises.
        iterator = iter(rows)
        # The digest LRU only pays when the chain fits in it. Above the
        # cache size a re-verified chain thrashes the cache while every
        # row still pays a locked get/put (Beta M6: warm 1.01 s vs 0.98 s
        # cache-free at 100k, and the LRU measurement in
        # bench-2026-12-10-profile/lru-decision). Skip the cache for
        # oversized chains; the fingerprint short-circuit (kernel, no
        # engine) is what saves repeat verifies there (Beta: 0.95 ms
        # at 100k). Verdict-neutral: the cache only supplies expected
        # digests, and bypassing recomputes them. The decision still
        # uses the whole-chain length -- a stream's row_count, or
        # len() for a sized iterable. For an unsized iterable of
        # unknown length the cache stays off, which is likewise
        # verdict-neutral.
        total = getattr(rows, "row_count", None)
        if total is None:
            try:
                total = len(rows)  # type: ignore[arg-type]
            except TypeError:
                total = None
        use_cache = total is not None and total <= self.cache.max_entries
        previous = "0" * 64
        # Snapshot priming for the whole call: the materialized path made
        # one pool decision per call (first call local, later calls
        # pooled). Buffering must not change that -- a first call that
        # started pooling halfway through would create the worker pool
        # on the very call priming exists to keep local.
        primed = self._primed
        # Checked chunks awaiting their digest dispatch:
        # (chunk rows, expected digests, miss list). Dispatched when the
        # buffered miss batches fill the pool, and once at end of input.
        # The buffer is bounded: chunks with misses dispatch every
        # group_batches, and a no-miss run can only happen with the cache
        # on, which already bounds the chain to the cache size.
        pending: list[
            tuple[list[AuditRow], list[str | None], list[tuple[int, AuditBodyKey]]]
        ] = []
        pending_batches = 0
        group_batches = max(self.workers, 1)
        # Dispatched groups awaiting collect, oldest first. Depth is
        # monitor-controlled (see _collect_group): it starts at 2 on the
        # pool path because depth 1 is the old barrier and can never
        # observe overlap. The local path keeps the barrier (depth 1):
        # digests happen inline at dispatch, so there is no idle worker
        # capacity to feed.
        in_flight: deque = deque()
        depth = (
            min(2, self.max_pipeline_depth)
            if primed and self.workers > 1
            else 1
        )
        load = self._box_load()
        if load is not None and load >= (os.cpu_count() or 1):
            depth = 1
        coord_started = time.monotonic()
        rows_dispatched = 0
        try:
            while True:
                chunk = list(
                    islice(iterator, max(self.batch_size, self.parallel_threshold))
                )
                if not chunk:
                    break
                checked = self._check_chunk(chunk, previous, use_cache)
                if checked is None:
                    # Coordinator failure: verdict now. In-flight digests
                    # are pure functions; abandoning them changes no
                    # verdict, and pool workers re-queue as they finish.
                    return False
                expected, misses, previous = checked
                pending.append((chunk, expected, misses))
                if misses:
                    pending_batches += -(-len(misses) // self.batch_size)
                if pending_batches >= group_batches:
                    coord_s = time.monotonic() - coord_started
                    # Collect before dispatching past the depth cap, so
                    # in-flight groups never exceed the monitor's depth.
                    while len(in_flight) >= depth:
                        ok, depth = self._collect_group(in_flight, depth)
                        if not ok:
                            return False
                    rows_dispatched += sum(len(chunk) for chunk, _, _ in pending)
                    rows_remaining = (
                        total - rows_dispatched if total is not None else -1
                    )
                    in_flight.append(
                        self._dispatch_group(
                            pending, primed, use_cache, coord_s,
                            rows_remaining=rows_remaining,
                        )
                    )
                    pending = []
                    pending_batches = 0
                    coord_started = time.monotonic()
            if pending:
                coord_s = time.monotonic() - coord_started
                # Iterator exhausted: nothing remains upstream, known
                # even when the stream length was not.
                in_flight.append(
                    self._dispatch_group(
                        pending, primed, use_cache, coord_s,
                        rows_remaining=0,
                    )
                )
            while in_flight:
                ok, depth = self._collect_group(in_flight, depth)
                if not ok:
                    return False
            self._primed = True
        finally:
            close = getattr(rows, "close", None)
            if callable(close):
                close()
        return True

    def _check_chunk(
        self, chunk: list[AuditRow], previous: str, use_cache: bool
    ) -> tuple[list[str | None], list[tuple[int, AuditBodyKey]], str] | None:
        """Coordinator pass over one chunk, in order.

        Shape check (#192) before any digest is trusted, chain links
        checked in order, cache lookups only for exact body keys.
        Returns (expected digests, cache misses, previous hash after the
        chunk), or None on the first failure. Digest computation and the
        stored-hash compare happen later, in _collect_group, once a full
        dispatch group is buffered.
        """
        misses: list[tuple[int, AuditBodyKey]] = []
        expected: list[str | None] = [None] * len(chunk)

        # These checks are deliberately coordinator-side and repeat on every pass.
        for index, row in enumerate(chunk):
            if not audit_row_has_valid_types(row):
                return None
            event, payload_json, previous_hash, timestamp_ns, stored_hash = row
            # The digest covers the payload JSON as given, so a
            # hash-consistent row whose payload is not a dict (or
            # whose payload JSON does not decode at all) would pass
            # on hash math alone. Decode and check the shape before
            # any digest is trusted or dispatched to a worker.
            try:
                payload = json.loads(payload_json)
            except (TypeError, ValueError):
                return None
            if not isinstance(payload, dict):
                return None
            if previous_hash != previous:
                return None
            if not isinstance(stored_hash, str) or len(stored_hash) != 64:
                return None
            key: AuditBodyKey = (event, payload_json, previous_hash, timestamp_ns)
            cached = self.cache.get(key) if use_cache else None
            if cached is None:
                misses.append((index, key))
            else:
                expected[index] = cached
            previous = stored_hash
        return expected, misses, previous

    def _dispatch_group(
        self,
        pending: list[
            tuple[list[AuditRow], list[str | None], list[tuple[int, AuditBodyKey]]]
        ],
        primed: bool,
        use_cache: bool,
        coord_s: float,
        rows_remaining: int = -1,
    ) -> dict:
        """Dispatch one buffered group; collect compares in order later.

        All buffered misses go out in ONE dispatch, split into batches of
        batch_size, so the pool has a batch per worker and every worker
        runs. The pool decision is the materialized path's (primed at
        call start, unfrozen, workers > 1, misses >=
        parallel_threshold). Pool groups return futures and digest while
        the coordinator checks the next chunks; local groups digest
        inline, exactly as the barrier path did.
        """
        keys = [key for _, _, misses in pending for _, key in misses]
        group = {
            "pending": pending,
            "rows": sum(len(chunk) for chunk, _, _ in pending),
            "futures": None,
            "digests": None,
            "use_cache": use_cache,
            "coord_s": coord_s,
            "dispatched_at": time.monotonic(),
            "busy_before": None,
            # Dispatch-sensor fields (observation only): batches in
            # this dispatch, batches queued beyond the pool width,
            # rows remaining upstream (-1 unknown), active workers
            # (0 until a pool dispatch proves otherwise).
            "batches": 0,
            "ready_batches": 0,
            "rows_remaining": rows_remaining,
            "workers": 0,
        }
        group["batches"] = -(-len(keys) // self.batch_size)
        if not keys:
            return group
        use_pool = (
            primed
            # A frozen sys.executable is the application, not a Python
            # interpreter. Keep the same strict coordinator verification
            # locally; never relaunch the governor as a worker.
            and not getattr(sys, "frozen", False)
            and self.workers > 1
            and len(keys) >= self.parallel_threshold
        )
        if use_pool:
            pool = self._executor_for_work()
            batches = [
                keys[start : start + self.batch_size]
                for start in range(0, len(keys), self.batch_size)
            ]
            group["busy_before"] = pool.busy_snapshot()
            group["workers"] = group["busy_before"][2]
            group["ready_batches"] = max(
                0, group["batches"] - group["workers"]
            )
            group["futures"] = pool.submit_batches(batches)
        else:
            group["digests"] = [_digest_body(key) for key in keys]

        # Digest work happened (or is in flight), so a later call may use
        # the pool -- the same priming the materialized path does once
        # its digests are computed. One verdict-neutral difference from
        # the materialized path, kept from the streaming build: a verify
        # that fails after an early group was dispatched leaves the
        # engine primed, where the materialized path would have computed
        # no digests at all on a coordinator failure and stayed
        # unprimed. Priming only chooses pool vs local digests on later
        # calls; it never changes a verdict.
        self._primed = True
        return group

    def _collect_group(self, in_flight: deque, depth: int) -> tuple[bool, int]:
        """Collect the oldest dispatched group and compare, in order.

        Returns (ok, depth): ok is False on the first stored-hash
        mismatch; depth is the monitor's adjusted pipeline depth for the
        next dispatch. Pool failure raises here, exactly where the
        barrier path raised, so the kernel's serial fallback still
        fires.
        """
        group = in_flight.popleft()
        pending = group["pending"]
        wait_started = time.monotonic()
        digests = group["digests"]
        if group["futures"] is not None:
            digest_batches = [future.result() for future in group["futures"]]
            digests = [digest for batch in digest_batches for digest in batch]
        collect_wait_s = time.monotonic() - wait_started
        if digests is not None:
            digest_iter = iter(digests)
            for _, expected, misses in pending:
                for index, key in misses:
                    digest = next(digest_iter)
                    expected[index] = digest
                    if group["use_cache"]:
                        self.cache.put(key, digest)
        ok = True
        for chunk, expected, _ in pending:
            for row, digest in zip(chunk, expected):
                if digest is None or row[4] != digest:
                    ok = False
                    break
            if not ok:
                break
        depth = self._observe_and_adjust(group, depth, collect_wait_s)
        return ok, depth

    def _observe_and_adjust(
        self, group: dict, depth: int, collect_wait_s: float
    ) -> int:
        """Record one group observation; adjust depth from observed idle.

        Starved workers on a quiet box deepen the pipeline -- idle
        capacity is fed more data. Saturated workers (collect blocked
        longer than the coordinator took to produce the group) or a
        loaded box cap it back toward the barrier. At most one step per
        collect; the bounds are the damping. Local groups carry no idle
        signal and leave depth unchanged.
        """
        utilization = None
        if group["busy_before"] is not None and self._executor is not None:
            busy_before, wall_before, workers = group["busy_before"]
            busy_after, wall_after, _ = self._executor.busy_snapshot()
            span = wall_after - wall_before
            if span > 0 and workers > 0:
                utilization = (busy_after - busy_before) / (workers * span)
        load = self._box_load()
        observation = {
            "rows": group["rows"],
            "depth": depth,
            "pool": group["futures"] is not None,
            "utilization": utilization,
            "load": load,
            "collect_wait_s": collect_wait_s,
            "digest_s": time.monotonic() - group["dispatched_at"],
            "coord_s": group["coord_s"],
            "batches": group["batches"],
            "ready_batches": group["ready_batches"],
            "rows_remaining": group["rows_remaining"],
            "workers": group["workers"],
        }
        self._observations.append(observation)
        if self._sideband is not None:
            # Sideband publish is non-blocking and never raises by
            # design; telemetry loss degrades scheduling, never verdicts.
            self._sideband.publish(
                "audit.dispatch", "audit_verification_engine", observation
            )
        if group["futures"] is None:
            return depth
        if load is not None and load >= (os.cpu_count() or 1):
            # Loaded box (the active-LLM case): do not queue competing
            # work. Cap at the barrier until the box quiets.
            return 1
        starved = collect_wait_s < 0.001 or (
            utilization is not None and utilization < 0.5
        )
        saturated = collect_wait_s > group["coord_s"] and collect_wait_s > 0.001
        if starved and not saturated:
            return min(depth + 1, self.max_pipeline_depth)
        if saturated:
            return max(depth - 1, 1)
        return depth

    @staticmethod
    def _box_load() -> float | None:
        """1-minute load average, or None where the platform has none."""
        getloadavg = getattr(os, "getloadavg", None)
        if getloadavg is None:
            return None
        try:
            return getloadavg()[0]
        except OSError:
            return None

    def close(self) -> None:
        with self._lock:
            executor = self._executor
            self._executor = None
            self._primed = False
        try:
            if executor is not None:
                executor.shutdown(wait=True, cancel_futures=True)
        finally:
            self.cache.clear()

    def __enter__(self) -> "AuditVerificationEngine":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
