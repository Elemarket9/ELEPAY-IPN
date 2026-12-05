"""Per-participant rate limiting and circuit breaking (Invariant 1: blast-radius isolation).

Each participant gets its own TokenBucket and CircuitBreaker instances, so one participant
exhausting its quota or tripping its breaker cannot consume another's capacity.
These are single-process implementations; a multi-instance gateway needs the quota held
in a shared store or partitioned so each participant is served by one instance.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable, Optional


class TokenBucket:
    """Classic token bucket: `rate` tokens/second, burst up to `capacity`."""

    def __init__(self, rate: float, capacity: float, clock: Callable[[], float] = time.monotonic):
        if rate <= 0 or capacity <= 0:
            raise ValueError("rate and capacity must be positive")
        self.rate, self.capacity, self._clock = rate, capacity, clock
        self._tokens, self._last = capacity, clock()
        self._lock = threading.Lock()

    def try_acquire(self, n: float = 1.0) -> bool:
        with self._lock:
            now = self._clock()
            self._tokens = min(self.capacity, self._tokens + (now - self._last) * self.rate)
            self._last = now
            if self._tokens >= n:
                self._tokens -= n
                return True
            return False

    def retry_after(self, n: float = 1.0) -> float:
        with self._lock:
            return max(0.0, (n - self._tokens) / self.rate)


class ParticipantRateLimiter:
    """One bucket per (participant, endpoint class). Unknown participants get no bucket."""

    def __init__(self, quotas: dict[str, tuple[float, float]], clock: Callable[[], float] = time.monotonic):
        self._quotas, self._clock = quotas, clock
        self._buckets: dict[tuple[str, str], TokenBucket] = {}
        self._lock = threading.Lock()

    def set_quota(self, endpoint_class: str, rate: float, capacity: float) -> None:
        with self._lock:
            self._quotas[endpoint_class] = (rate, capacity)
            for k in [k for k in self._buckets if k[1] == endpoint_class]:
                del self._buckets[k]

    def allow(self, participant_id: str, endpoint_class: str, cost: float = 1.0) -> bool:
        key = (participant_id, endpoint_class)
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                rate, cap = self._quotas[endpoint_class]
                bucket = self._buckets[key] = TokenBucket(rate, cap, self._clock)
        return bucket.try_acquire(cost)


class CircuitOpen(Exception):
    pass


class CircuitBreaker:
    """CLOSED -> OPEN when failures in the rolling window reach `failure_threshold`
    (and at least `min_calls` calls were seen); OPEN -> HALF_OPEN after `cooldown_s`;
    HALF_OPEN lets `half_open_probes` calls through: all succeed -> CLOSED, any fails -> OPEN."""

    def __init__(self, *, failure_threshold: int = 5, window_s: float = 30.0, min_calls: int = 5,
                 cooldown_s: float = 10.0, half_open_probes: int = 1, clock: Callable[[], float] = time.monotonic):
        self.failure_threshold, self.window_s, self.min_calls = failure_threshold, window_s, min_calls
        self.cooldown_s, self.half_open_probes, self._clock = cooldown_s, half_open_probes, clock
        self._state = "CLOSED"
        self._events: deque[tuple[float, bool]] = deque()
        self._opened_at = 0.0
        self._probes_in_flight = 0
        self._probe_successes = 0
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        with self._lock:
            self._maybe_half_open()
            return self._state

    def _maybe_half_open(self) -> None:
        if self._state == "OPEN" and self._clock() - self._opened_at >= self.cooldown_s:
            self._state, self._probes_in_flight, self._probe_successes = "HALF_OPEN", 0, 0

    def _trip(self) -> None:
        self._state, self._opened_at = "OPEN", self._clock()
        self._events.clear()

    def before_call(self) -> None:
        with self._lock:
            self._maybe_half_open()
            if self._state == "OPEN":
                raise CircuitOpen("circuit open")
            if self._state == "HALF_OPEN":
                if self._probes_in_flight >= self.half_open_probes:
                    raise CircuitOpen("circuit half-open: probe already in flight")
                self._probes_in_flight += 1

    def record(self, success: bool) -> None:
        with self._lock:
            now = self._clock()
            if self._state == "HALF_OPEN":
                self._probes_in_flight -= 1
                if not success:
                    self._trip()
                    return
                self._probe_successes += 1
                if self._probe_successes >= self.half_open_probes:
                    self._state = "CLOSED"
                    self._events.clear()
                return
            self._events.append((now, success))
            while self._events and now - self._events[0][0] > self.window_s:
                self._events.popleft()
            failures = sum(1 for _, ok in self._events if not ok)
            if len(self._events) >= self.min_calls and failures >= self.failure_threshold:
                self._trip()

    def call(self, fn: Callable, *args, **kwargs):
        self.before_call()
        try:
            result = fn(*args, **kwargs)
        except Exception:
            self.record(False)
            raise
        self.record(True)
        return result
