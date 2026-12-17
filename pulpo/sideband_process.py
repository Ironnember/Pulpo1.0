"""Process-separated sideband: dispatcher in a child, ring transport.

The in-process bus (pulpo.sideband) isolates non-critical traffic, but
its dispatcher thread still shares the critical path's GIL. Measured
2026-12-12: under heavy noise that dispatcher tail is ~1 ms, and
moving dispatch to a child process cuts critical-path p99 roughly 3x
vs the in-process coalescing stack. This module is that shape,
opt-in: the in-process bus remains the default everywhere; use this
where a housekeeping core exists and telemetry volume justifies a
process.

Shape:

* Producer side keeps the merged bus contract and order: per-topic
  coalescing opt-in (latest-wins, superseded counted), then a
  per-topic rate-limit backstop, then transport. Publish is
  non-blocking and never raises.
* Transport is a shared-memory SPSC ring (overwrite-oldest, skipped
  counted child-side). Observations ride as JSON in fixed-size slots;
  an observation too large for a slot is counted transport-dropped,
  never truncated. (The prototype measured a fixed 32-byte schema;
  JSON slots trade some publish cost for a generic bus -- Beta must
  re-measure, see PR record.)
* Subscribers are registered at construction and inherited by the
  child via fork; callbacks run in the child, never in the producer.
  There is no cross-process recent(): retained state lives with the
  subscribers that need it (e.g. a NeighborTable in the child).
* Child death is a telemetry event, not a governance event: heartbeat
  staleness marks the transport dead, flushes count as
  transport-dropped, publish keeps returning. restart() respawns the
  child under a new ring epoch so stale slots are never replayed.
* Optional CPU pinning for the child (housekeeping core in the
  appliance layout); unavailable pinning is reported, not fatal.

The hard rule is unchanged: no kernel/permit/policy/state reference,
scalar-only fields, nothing here can issue, widen, or spend a permit,
and sideband data is ephemeral -- never evidence.
"""
from __future__ import annotations

import json
import multiprocessing as mp
import os
import secrets
import struct
import time
from multiprocessing import shared_memory
from threading import Event, Lock, Thread
from types import MappingProxyType
from typing import Callable, Iterable, Mapping

from .sideband import Observation

_SCALAR_TYPES = (str, int, float, bool, type(None))

_RING_CAP = 1024
_SLOT_SIZE = 512
# header: epoch, head, stop, heartbeat_ns, tail, delivered, skipped
_HDR = struct.Struct("<QQQQQQQ")
_HDR_SIZE = 128
_SLOT_HDR = struct.Struct("<QI")  # seq, payload length


def _child_main(shm_name, epoch, subscribers, pin_cpu, ready_conn):
    pin_state = "unpinned"
    if pin_cpu is not None:
        try:
            os.sched_setaffinity(0, {pin_cpu})
            pin_state = f"pinned:{pin_cpu}"
        except (OSError, AttributeError) as exc:
            pin_state = f"pin-unavailable:{exc!r}"
    shm = shared_memory.SharedMemory(name=shm_name)
    buf = shm.buf
    ready_conn.send(("ready", os.getpid(), pin_state))
    next_seq = 0
    delivered = 0
    skipped = 0
    subscriber_errors = 0
    while True:
        _epoch, head, stop, _hb, _tail, _del, _sk = _HDR.unpack_from(buf, 0)
        if head - next_seq > _RING_CAP:
            skipped += (head - next_seq) - _RING_CAP
            next_seq = head - _RING_CAP
        drained = 0
        while next_seq < head and drained < 512:
            off = _HDR_SIZE + (next_seq % _RING_CAP) * _SLOT_SIZE
            seq, length = _SLOT_HDR.unpack_from(buf, off)
            if seq != next_seq or length > _SLOT_SIZE - _SLOT_HDR.size:
                skipped += 1  # overwritten mid-read / lapped
                next_seq += 1
                continue
            payload = bytes(
                buf[off + _SLOT_HDR.size: off + _SLOT_HDR.size + length]
            )
            next_seq += 1
            drained += 1
            try:
                topic, source, ts_ns, fields = json.loads(payload)
                observation = Observation(
                    topic=topic, source=source, timestamp_ns=ts_ns,
                    fields=MappingProxyType(fields),
                )
            except (ValueError, TypeError):
                skipped += 1
                continue
            delivered += 1
            for sub_topic, callback in subscribers:
                if sub_topic != "*" and sub_topic != observation.topic:
                    continue
                try:
                    callback(observation)
                except Exception:
                    subscriber_errors += 1
        struct.pack_into(
            "<QQQQ", buf, 24, time.time_ns(), next_seq, delivered, skipped
        )
        if stop and next_seq >= head:
            ready_conn.send(("stats", {
                "delivered": delivered,
                "skipped": skipped,
                "subscriber_errors": subscriber_errors,
            }))
            shm.close()
            return
        if drained == 0:
            time.sleep(0.0005)


class ProcessSidebandBus:
    """Sideband bus with dispatch in a child process (opt-in).

    ``subscribers`` is an iterable of (topic, callback); callbacks run
    in the child. Same publish/configure_topic/stats/close contract
    as SidebandBus, plus restart() and child liveness in stats.
    """

    def __init__(
        self,
        subscribers: Iterable[tuple[str, Callable[[Observation], None]]] = (),
        *,
        pin_cpu: int | None = None,
        default_rate_limit_per_s: float = 20_000.0,
        rate_burst: int = 128,
    ) -> None:
        self._subscribers = list(subscribers)
        self._pin_cpu = pin_cpu
        self._default_rate_limit = float(default_rate_limit_per_s)
        self._rate_burst = rate_burst
        self._topic_coalesce_ms: dict[str, float] = {}
        self._topic_rate_limit: dict[str, float] = {}
        self._buckets: dict[str, list[float]] = {}
        self._pending: dict[tuple[str, str], Observation] = {}
        self._pending_since: dict[tuple[str, str], int] = {}
        self._lock = Lock()
        self._closed = False
        self._dead = False
        self._published = 0
        self._coalesced = 0
        self._rate_dropped = 0
        self._transport_dropped = 0
        self._rejected = 0
        self._head = 0
        self._shm = None
        self._proc = None
        self._ctrl = None
        self.child_pid: int | None = None
        self.pin_state = "unpinned"
        self._spawn()
        self._flusher_stop = Event()
        self._flusher = Thread(
            target=self._flush_loop, name="pulpo-sideband-producer",
            daemon=True,
        )
        self._flusher.start()

    # -- child lifecycle ------------------------------------------------

    def _spawn(self) -> None:
        epoch = secrets.randbits(63)
        size = _HDR_SIZE + _RING_CAP * _SLOT_SIZE
        shm = shared_memory.SharedMemory(create=True, size=size)
        _HDR.pack_into(shm.buf, 0, epoch, 0, 0, time.time_ns(), 0, 0, 0)
        ctx = mp.get_context("fork")
        parent_conn, child_conn = ctx.Pipe(duplex=True)
        proc = ctx.Process(
            target=_child_main,
            args=(shm.name, epoch, self._subscribers, self._pin_cpu,
                  child_conn),
            daemon=True,
        )
        proc.start()
        if not parent_conn.poll(10):
            proc.terminate()
            shm.close()
            shm.unlink()
            raise RuntimeError("sideband child did not become ready")
        _kind, pid, pin_state = parent_conn.recv()
        self._shm = shm
        self._proc = proc
        self._ctrl = parent_conn
        self.child_pid = pid
        self.pin_state = pin_state
        self._head = 0
        self._dead = False

    def restart(self) -> None:
        """Respawn a dead child under a new ring epoch.

        Telemetry published while dead was counted transport-dropped;
        nothing stale replays into the new child.
        """
        with self._lock:
            if self._closed:
                raise RuntimeError("bus is closed")
            self._teardown_child_locked()
            self._spawn()

    def _teardown_child_locked(self) -> dict | None:
        stats = None
        proc, shm, ctrl = self._proc, self._shm, self._ctrl
        if proc is not None and proc.is_alive() and shm is not None:
            struct.pack_into("<Q", shm.buf, 16, 1)  # stop flag
            if ctrl is not None and ctrl.poll(5):
                try:
                    _kind, stats = ctrl.recv()
                except (EOFError, OSError):
                    stats = None
        if proc is not None:
            proc.join(timeout=5)
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=5)
        if shm is not None:
            shm.close()
            try:
                shm.unlink()
            except FileNotFoundError:
                pass
        self._proc = self._shm = self._ctrl = None
        return stats

    # -- configuration --------------------------------------------------

    def configure_topic(
        self,
        topic: str,
        *,
        coalesce_window_ms: float | None = None,
        rate_limit_per_s: float | None = None,
    ) -> None:
        if not isinstance(topic, str) or not topic:
            raise ValueError("topic must be a non-empty string")
        if coalesce_window_ms is not None and coalesce_window_ms <= 0:
            raise ValueError("coalesce_window_ms must be positive")
        if rate_limit_per_s is not None and rate_limit_per_s < 0:
            raise ValueError("rate_limit_per_s must be non-negative")
        with self._lock:
            if coalesce_window_ms is not None:
                self._topic_coalesce_ms[topic] = float(coalesce_window_ms)
            if rate_limit_per_s is not None:
                self._topic_rate_limit[topic] = float(rate_limit_per_s)

    # -- publishing -----------------------------------------------------

    def publish(self, topic: str, source: str, fields: Mapping[str, object]) -> bool:
        """Offer one observation. Never blocks, never raises."""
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
                key = (topic, source)
                if key in self._pending:
                    self._coalesced += 1
                else:
                    self._pending_since[key] = time.time_ns()
                self._pending[key] = observation
                self._published += 1
                return True
            return self._send_locked([observation], count_published=True) == 1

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
            topic=topic, source=source, timestamp_ns=time.time_ns(),
            fields=MappingProxyType(clean),
        )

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

    def _send_locked(
        self, observations: list[Observation], *, count_published: bool
    ) -> int:
        """Rate backstop, then ring write. Returns accepted count."""
        accepted = 0
        for observation in observations:
            if count_published:
                self._published += 1
            if not self._take_token_locked(observation.topic):
                self._rate_dropped += 1
                continue
            if self._dead or self._shm is None:
                self._transport_dropped += 1
                continue
            payload = json.dumps(
                [observation.topic, observation.source,
                 observation.timestamp_ns, dict(observation.fields)],
                separators=(",", ":"),
            ).encode()
            if len(payload) > _SLOT_SIZE - _SLOT_HDR.size:
                self._transport_dropped += 1  # counted, never truncated
                continue
            buf = self._shm.buf
            _epoch, _head, _stop, heartbeat, _tail, _del, _sk = (
                _HDR.unpack_from(buf, 0)
            )
            if time.time_ns() - heartbeat > 100_000_000:
                self._dead = True
                self._transport_dropped += 1
                continue
            off = _HDR_SIZE + (self._head % _RING_CAP) * _SLOT_SIZE
            _SLOT_HDR.pack_into(buf, off, self._head, len(payload))
            buf[off + _SLOT_HDR.size: off + _SLOT_HDR.size + len(payload)] = payload
            self._head += 1
            struct.pack_into("<Q", buf, 8, self._head)  # publish head last
            accepted += 1
        return accepted

    def _flush_loop(self) -> None:
        while not self._flusher_stop.wait(0.0005):
            now = time.time_ns()
            with self._lock:
                expired = [
                    key
                    for key, since in self._pending_since.items()
                    if now - since
                    >= self._topic_coalesce_ms.get(key[0], 0.0) * 1e6
                ]
                if expired:
                    observations = [
                        self._pending.pop(key) for key in expired
                    ]
                    for key in expired:
                        del self._pending_since[key]
                    self._send_locked(observations, count_published=False)

    def flush_pending(self) -> None:
        with self._lock:
            observations = list(self._pending.values())
            self._pending.clear()
            self._pending_since.clear()
            if observations:
                self._send_locked(observations, count_published=False)

    # -- stats / close --------------------------------------------------

    def stats(self) -> dict[str, object]:
        with self._lock:
            child = {}
            if self._shm is not None:
                _e, _h, _s, heartbeat, tail, delivered, skipped = (
                    _HDR.unpack_from(self._shm.buf, 0)
                )
                child = {
                    "child_delivered": delivered,
                    "child_skipped": skipped,
                    "child_tail": tail,
                    "heartbeat_age_ms": (time.time_ns() - heartbeat) / 1e6,
                }
            return {
                "published": self._published,
                "coalesced": self._coalesced,
                "rate_dropped": self._rate_dropped,
                "transport_dropped": self._transport_dropped,
                "rejected": self._rejected,
                "pending_coalesce": len(self._pending),
                "dead": self._dead,
                "child_alive": bool(
                    self._proc is not None and self._proc.is_alive()
                ),
                "pin_state": self.pin_state,
                **child,
            }

    def close(self) -> dict | None:
        """Flush, stop the child, return its final counters."""
        self._flusher_stop.set()
        self._flusher.join(timeout=5)
        self.flush_pending()
        with self._lock:
            self._closed = True
            return self._teardown_child_locked()
