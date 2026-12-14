"""Sideband bus: telemetry beside the main path, never on it.

Hardware buses carry sideband signals -- control and status on an
auxiliary channel that never touches the data path. Pulpo's internal
network gets the same separation. Observers (pool utilization, sequencer
active set, node health, link quality) publish observations; schedulers
subscribe. The bus informs scheduling decisions. It decides nothing.

The hard rule, structural rather than promised:

* Nothing on this bus can issue, widen, or spend a permit. The bus holds
  no reference to the kernel, permits, policy, or state, and messages are
  observations -- scalar telemetry fields only, so an authority object
  cannot ride it even by accident.
* The sideband can die and the main path does not care. Publish is
  non-blocking and never raises; a full queue drops observations and
  counts the drops; a failing subscriber is isolated and counted.
  Losing telemetry degrades scheduling to its defaults. It never
  degrades governance.
* Sideband data is ephemeral. It is not evidence and is never written
  to the audit chain. Anything that must be proven belongs in the
  chain, not here.

In-process only for now: this is the local segment of the internal
network. A cross-node sideband is a separate, later decision.

Noise hardening (measured 2026-12-12, heavy-noise tail test): state-
shaped topics may opt into coalescing -- latest-wins per (topic,
source) inside a short window, superseded values counted -- and every
topic sits behind a generous per-topic rate-limit backstop applied
at the door, before coalescing, so a spinning external producer is
throttled instead of stealing the process. (Counting only enqueues
was measured on Beta 2026-12-12 to miss coalesced floods entirely.) Event-shaped topics, where every
occurrence matters, simply do not opt into coalescing.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from threading import Event, Lock, Thread
import time
from types import MappingProxyType
from typing import Callable, Mapping

_SCALAR_TYPES = (str, int, float, bool, type(None))


@dataclass(frozen=True)
class Observation:
    """One telemetry observation. Immutable; fields are scalar-only."""

    topic: str
    source: str
    timestamp_ns: int
    fields: Mapping[str, object]


class SidebandBus:
    """Bounded, lossy, non-blocking observation bus.

    Lossy is the design: when producers outrun the dispatcher, the
    oldest queued observations drop and the drop counter says so.
    Schedulers must treat sideband data as advisory and possibly stale
    -- exactly like a hardware status line.
    """

    def __init__(
        self,
        capacity: int = 1024,
        *,
        default_rate_limit_per_s: float = 20_000.0,
        rate_burst: int = 128,
    ) -> None:
        if not isinstance(capacity, int) or isinstance(capacity, bool) or capacity <= 0:
            raise ValueError("capacity must be a positive integer")
        if default_rate_limit_per_s < 0:
            raise ValueError("default_rate_limit_per_s must be non-negative")
        if not isinstance(rate_burst, int) or isinstance(rate_burst, bool) or rate_burst <= 0:
            raise ValueError("rate_burst must be a positive integer")
        self.capacity = capacity
        # Per-topic enqueue backstop (token bucket). Generous by design:
        # its job is throttling a spinning producer, not shaping normal
        # telemetry. 0 disables. Burst allowance keeps legitimate
        # bursts untouched.
        self._default_rate_limit = float(default_rate_limit_per_s)
        self._rate_burst = rate_burst
        self._topic_coalesce_ms: dict[str, float] = {}
        self._topic_rate_limit: dict[str, float] = {}
        self._buckets: dict[str, list[float]] = {}  # topic -> [tokens, last_ns]
        self._pending: dict[tuple[str, str], Observation] = {}
        self._pending_since: dict[tuple[str, str], int] = {}
        self._flusher: Thread | None = None
        self._ring: deque[Observation] = deque(maxlen=capacity)
        self._queue: deque[Observation] = deque()
        self._subscribers: list[tuple[str, Callable[[Observation], None]]] = []
        self._lock = Lock()
        self._wake = Event()
        self._closed = False
        self._published = 0
        self._dropped = 0
        self._coalesced = 0
        self._rate_dropped = 0
        self._rejected = 0
        self._subscriber_errors = 0
        self._dispatcher = Thread(
            target=self._dispatch_loop, name="pulpo-sideband", daemon=True
        )
        self._dispatcher.start()

    def configure_topic(
        self,
        topic: str,
        *,
        coalesce_window_ms: float | None = None,
        rate_limit_per_s: float | None = None,
    ) -> None:
        """Per-topic noise policy.

        ``coalesce_window_ms`` opts a state-shaped topic into
        latest-wins coalescing per (topic, source); the latest value
        is always delivered, superseded values are counted. Leave it
        unset for event-shaped topics. ``rate_limit_per_s`` overrides
        the bus-wide enqueue backstop for this topic (0 disables).
        """
        if not isinstance(topic, str) or not topic:
            raise ValueError("topic must be a non-empty string")
        if coalesce_window_ms is not None and coalesce_window_ms <= 0:
            raise ValueError("coalesce_window_ms must be positive")
        if rate_limit_per_s is not None and rate_limit_per_s < 0:
            raise ValueError("rate_limit_per_s must be non-negative")
        with self._lock:
            if coalesce_window_ms is not None:
                self._topic_coalesce_ms[topic] = float(coalesce_window_ms)
                if self._flusher is None and not self._closed:
                    self._flusher = Thread(
                        target=self._flush_loop,
                        name="pulpo-sideband-flusher",
                        daemon=True,
                    )
                    self._flusher.start()
            if rate_limit_per_s is not None:
                self._topic_rate_limit[topic] = float(rate_limit_per_s)

    # -- publishing -----------------------------------------------------

    def publish(self, topic: str, source: str, fields: Mapping[str, object]) -> bool:
        """Offer one observation. Never blocks, never raises.

        Returns True if accepted (enqueued, or held as the latest
        coalesced value), False if rejected or rate-limited at the
        door. Every non-delivery is counted, never signalled by
        exception: a producer on the main path must never be stalled
        or crashed by its own telemetry.
        """
        try:
            observation = self._validate(topic, source, fields)
        except (TypeError, ValueError):
            with self._lock:
                self._rejected += 1
            return False
        with self._lock:
            if self._closed:
                self._rejected += 1
                return False
            if topic in self._topic_coalesce_ms:
                # Rate backstop at the door, BEFORE coalescing. Counting
                # only enqueues let a spinning producer publish millions
                # of coalesced updates the limiter never saw (Beta flood
                # bench 2026-12-12: 12.2M published, rate_dropped=0,
                # verify throughput down 266%). Every offered observation
                # charges the bucket, coalesced or not.
                if not self._take_token_locked(topic):
                    self._rate_dropped += 1
                    return False
                key = (topic, source)
                if key in self._pending:
                    self._coalesced += 1  # previous value superseded
                else:
                    self._pending_since[key] = time.time_ns()
                self._pending[key] = observation
                self._published += 1
                return True
            accepted = self._enqueue_locked(observation)
        if accepted:
            self._wake.set()
        return accepted

    def _enqueue_locked(self, observation: Observation, *, count_published: bool = True, charge_token: bool = True) -> bool:
        """Rate backstop, then bounded enqueue. Caller holds the lock.

        Coalesced flushes pass charge_token=False: the observation was
        already charged at the door when offered, and the latest value
        must never be rate-dropped on flush.
        """
        if charge_token and not self._take_token_locked(observation.topic):
            self._rate_dropped += 1
            return False
        if len(self._queue) >= self.capacity:
            self._queue.popleft()
            self._dropped += 1
        self._queue.append(observation)
        if count_published:
            self._published += 1
        return True

    def _take_token_locked(self, topic: str) -> bool:
        rate = self._topic_rate_limit.get(topic, self._default_rate_limit)
        if rate <= 0:
            return True
        now = time.time_ns()
        bucket = self._buckets.get(topic)
        if bucket is None:
            bucket = [float(self._rate_burst), float(now)]
            self._buckets[topic] = bucket
        tokens = min(
            float(self._rate_burst),
            bucket[0] + (now - bucket[1]) * rate / 1e9,
        )
        bucket[1] = float(now)
        if tokens < 1.0:
            bucket[0] = tokens
            return False
        bucket[0] = tokens - 1.0
        return True

    def _flush_loop(self) -> None:
        while True:
            time.sleep(0.0005)
            now = time.time_ns()
            flushed = False
            with self._lock:
                if self._closed and not self._pending:
                    return
                expired = [
                    key
                    for key, since in self._pending_since.items()
                    if self._closed
                    or now - since
                    >= self._topic_coalesce_ms.get(key[0], 0.0) * 1e6
                ]
                for key in expired:
                    observation = self._pending.pop(key)
                    del self._pending_since[key]
                    # Rate backstop applies after coalescing: it bounds
                    # enqueues, not updates. Published was counted at
                    # publish time.
                    self._enqueue_locked(observation, count_published=False, charge_token=False)
                    flushed = True
            if flushed:
                self._wake.set()

    def flush_pending(self) -> None:
        """Force-flush coalesced pending values (shutdown, tests)."""
        with self._lock:
            for observation in list(self._pending.values()):
                self._enqueue_locked(observation, count_published=False, charge_token=False)
            self._pending.clear()
            self._pending_since.clear()
        self._wake.set()

    @staticmethod
    def _validate(topic: object, source: object, fields: object) -> Observation:
        if not isinstance(topic, str) or not topic:
            raise ValueError("topic must be a non-empty string")
        if not isinstance(source, str) or not source:
            raise ValueError("source must be a non-empty string")
        if not isinstance(fields, Mapping):
            raise TypeError("fields must be a mapping of scalar telemetry")
        clean: dict[str, object] = {}
        for key, value in fields.items():
            if not isinstance(key, str) or not key:
                raise ValueError("field names must be non-empty strings")
            if type(value) not in _SCALAR_TYPES:
                raise TypeError("sideband fields are scalar telemetry only")
            clean[key] = value
        return Observation(
            topic=topic,
            source=source,
            timestamp_ns=time.time_ns(),
            fields=MappingProxyType(clean),
        )

    # -- subscribing ----------------------------------------------------

    def subscribe(
        self, topic: str, callback: Callable[[Observation], None]
    ) -> None:
        """Receive observations for one topic, or "*" for all.

        Callbacks run on the dispatcher thread, never on a producer's
        thread. A callback that raises is isolated and counted; it
        cannot stall producers or other subscribers beyond its own
        delivery.
        """
        if not isinstance(topic, str) or not topic:
            raise ValueError("topic must be a non-empty string")
        if not callable(callback):
            raise TypeError("callback must be callable")
        with self._lock:
            self._subscribers.append((topic, callback))

    def recent(self, topic: str | None = None, limit: int | None = None) -> tuple[Observation, ...]:
        """Snapshot of retained observations, oldest first."""
        with self._lock:
            items = [
                obs for obs in self._ring if topic is None or obs.topic == topic
            ]
        if limit is not None:
            items = items[-limit:] if limit > 0 else []
        return tuple(items)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "published": self._published,
                "dropped": self._dropped,
                "coalesced": self._coalesced,
                "rate_dropped": self._rate_dropped,
                "rejected": self._rejected,
                "subscriber_errors": self._subscriber_errors,
                "queued": len(self._queue),
                "pending_coalesce": len(self._pending),
                "retained": len(self._ring),
            }

    def close(self) -> None:
        # Flush first so the latest coalesced value is never stranded.
        self.flush_pending()
        with self._lock:
            self._closed = True
        self._wake.set()
        self._dispatcher.join(timeout=5)
        if self._flusher is not None:
            self._flusher.join(timeout=5)

    # -- dispatch -------------------------------------------------------

    def _dispatch_loop(self) -> None:
        while True:
            self._wake.wait(timeout=1.0)
            self._wake.clear()
            while True:
                with self._lock:
                    if not self._queue:
                        if self._closed:
                            return
                        break
                    observation = self._queue.popleft()
                    self._ring.append(observation)
                    subscribers = list(self._subscribers)
                for topic, callback in subscribers:
                    if topic != "*" and topic != observation.topic:
                        continue
                    try:
                        callback(observation)
                    except Exception:
                        with self._lock:
                            self._subscriber_errors += 1
