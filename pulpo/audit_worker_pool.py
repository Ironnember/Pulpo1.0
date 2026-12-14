"""Dedicated calculation processes, never a general task submission surface.

Fresh isolated interpreters receive JSON audit bodies only. They do not import
the caller's main module, Pulpo, site hooks, or inherited environment secrets.
This avoids fork custody duplication; it is not an OS filesystem/network sandbox.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import logging
import os
from queue import Empty, Queue
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Lock, Thread
import time


_WORKER_PATH = str(Path(__file__).with_name("_audit_calculation.py").resolve())

# Poll interval for waiting on a free worker. A busy pool (workers exist
# but all out on digests) must keep waiting, so the wait re-checks the
# roster each round instead of timing out on a single get(): see
# _draw_worker.
_WORKER_DRAW_POLL_SECONDS = 0.5

_logger = logging.getLogger(__name__)


class _DigestWorker:
    def __init__(self, cwd):
        # Windows requires OS loader configuration. No caller environment,
        # application paths, tokens, Python hooks, or credentials are forwarded.
        env = {name: os.environ[name] for name in ("SYSTEMROOT", "WINDIR") if name in os.environ} if os.name == "nt" else {}
        self.process = subprocess.Popen(
            [sys.executable, "-I", "-S", "-u", _WORKER_PATH],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", close_fds=True, cwd=cwd, env=env,
        )

    def digest(self, keys):
        result = Queue(maxsize=1)

        def exchange():
            try:
                self.process.stdin.write(json.dumps(keys) + "\n")
                self.process.stdin.flush()
                line = self.process.stdout.readline()
                if not line:
                    raise RuntimeError("audit calculation worker unavailable")
                result.put((True, json.loads(line)))
            except Exception as exc:
                result.put((False, exc))

        thread = Thread(target=exchange, daemon=True)
        thread.start()
        thread.join(30)
        if thread.is_alive():
            self.close()
            thread.join(5)
            raise RuntimeError("audit calculation worker timed out")
        ok, value = result.get()
        if not ok:
            raise RuntimeError("audit calculation worker failed") from value
        if not isinstance(value, list) or len(value) != len(keys) or any(type(digest) is not str or len(digest) != 64 for digest in value):
            raise RuntimeError("invalid audit calculation worker result")
        return value

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait(timeout=5)
        for stream in (self.process.stdin, self.process.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    # A killed child may invalidate a Windows pipe handle
                    # before Python closes its wrapper. Continue closing the
                    # remaining streams; this is cleanup, not acceptance.
                    pass


class DigestWorkerPool:
    """Bounded reusable workers with one fixed operation and JSON-only input."""
    def __init__(self, workers):
        self._directory = TemporaryDirectory(prefix="pulpo-audit-compute-")
        self._workers = []
        self._available = Queue()
        self._closed = False
        self._replace_lock = Lock()
        # Worker-busy accounting for the idle-aware dispatch monitor:
        # cumulative seconds workers spent held on digests. Observability
        # only -- it schedules digest work, never a verdict. The engine
        # diffs snapshots to learn whether workers are starved (idle
        # capacity to feed) or saturated (cap the pipeline).
        self._stats_lock = Lock()
        self._busy_seconds = 0.0
        self._executor = ThreadPoolExecutor(max_workers=workers)
        try:
            for _ in range(workers):
                worker = _DigestWorker(self._directory.name)
                self._workers.append(worker)
                self._available.put(worker)
        except Exception:
            self.shutdown()
            raise

    def _draw_worker(self):
        """Wait for a free worker; raise only when no worker exists.

        The raise condition is the pool being EMPTY (no workers left),
        not "no worker free right now". A busy pool — workers exist
        but all out on digests — must keep waiting: a timeout that
        fired while workers were merely busy would turn legitimate
        loaded operation into spurious fallback. So the wait polls
        with a short timeout and re-checks the roster each round,
        under the same lock _replace_dead uses to remove and add
        workers; it raises only when the roster is empty, i.e.
        every worker has died and no replacement could be spawned.
        A missing worker is the only unbounded wait on the verify
        path — a busy worker is already bounded by the 30 s exchange
        timeout inside digest() — and the raise is the fail-visible
        path: the kernel fallback then fires and the serial report
        returns the verdict.
        """
        while True:
            with self._replace_lock:
                if not self._workers:
                    raise RuntimeError(
                        "audit calculation pool exhausted: no workers remain"
                    )
            try:
                return self._available.get(timeout=_WORKER_DRAW_POLL_SECONDS)
            except Empty:
                continue

    def _digest(self, keys):
        worker = self._draw_worker()
        drawn_at = time.monotonic()
        try:
            result = worker.digest(keys)
        except Exception:
            # A worker that raised is failed — timed out, killed, or
            # returning garbage — and must never be re-queued: the old
            # finally re-queued it, so the dead worker was
            # re-dispatched forever and every parallel verify raised.
            # Close it and replace it with a fresh worker; the pool
            # heals, and the current call still raises so the failure
            # stays visible to the caller (the kernel falls back to
            # the serial report; see GovernanceKernel.verify_audit).
            self._replace_dead(worker)
            raise
        else:
            self._available.put(worker)
            return result
        finally:
            # The worker was held from draw to return (or failure);
            # that span is busy time whether the digest succeeded.
            with self._stats_lock:
                self._busy_seconds += time.monotonic() - drawn_at

    def _replace_dead(self, worker):
        """Remove a failed worker and spawn a replacement for it.

        If the replacement cannot be spawned, the pool shrinks by
        one rather than re-queueing a dead worker. Only ever called
        for a worker whose digest() just raised.
        """
        with self._replace_lock:
            if worker in self._workers:
                self._workers.remove(worker)
            try:
                worker.close()
            except Exception:
                pass
            if self._closed:
                return
            try:
                replacement = _DigestWorker(self._directory.name)
            except Exception:
                # The shrink used to be silent: nothing logged it, so
                # the pool could bleed to zero with no signal until
                # the next digest hung (now: raises). Log the shrink
                # with the surviving count so it is visible before
                # the pool is empty. Observability only — no verdict,
                # no retry, no behaviour change beyond the log line.
                _logger.warning(
                    "audit calculation worker replacement failed; "
                    "pool shrank to %d worker(s)",
                    len(self._workers),
                )
                return
            self._workers.append(replacement)
            self._available.put(replacement)

    def digest_batches(self, batches):
        if self._closed:
            raise RuntimeError("audit calculation pool closed")
        return self._executor.map(self._digest, batches)

    def submit_batches(self, batches):
        """Queue batches without blocking; returns one future per batch.

        The executor queues excess batches internally; each thread still
        draws a worker process via _draw_worker, so worker count -- not
        thread count -- remains the real parallelism limit, and the
        bounded-wait/roster semantics are unchanged. This is what lets
        the engine pipeline groups: dispatch the next group while the
        previous one digests, instead of idling the coordinator in a
        barrier collect. Futures raise exactly what digest_batches
        would raise, on result().
        """
        if self._closed:
            raise RuntimeError("audit calculation pool closed")
        return [self._executor.submit(self._digest, batch) for batch in batches]

    def busy_snapshot(self):
        """(busy_seconds, monotonic_now, worker_count) for idle accounting.

        busy_seconds is cumulative worker-held time; the caller diffs
        two snapshots to get utilization over an interval:
        delta_busy / (workers * delta_wall). Observability only.
        """
        with self._stats_lock:
            busy = self._busy_seconds
        with self._replace_lock:
            workers = len(self._workers)
        return busy, time.monotonic(), workers

    def shutdown(self, **_kwargs):
        self._closed = True
        self._executor.shutdown(wait=True, cancel_futures=True)
        try:
            for worker in self._workers:
                worker.close()
        finally:
            self._directory.cleanup()
