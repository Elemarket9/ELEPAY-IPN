"""Bounded progressive tarpit (Security v2.1 §3, fix 4).

Repeated authentication or signature failures from one key (certificate, source address or
payer token) get exponentially longer, jittered delays: about 0.5 s, 2 s, 10 s, then 30 s.
The tarpit must cost the switch almost nothing, or it becomes a denial of service on
ourselves. So:
  * delays are served by an async event loop (no thread per held connection);
  * each key may have at most `max_held_per_key` connections held at once, and the whole
    tarpit at most `max_held_total`; beyond either cap the connection is DROPPED at once,
    with no response;
  * a failure count decays after `decay_s` without failures, and a successful
    authentication clears it.
Legitimate, correctly signed traffic never touches the tarpit.
"""
from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

DELAYS_S = (0.5, 2.0, 10.0, 30.0)


@dataclass(frozen=True)
class TarpitVerdict:
    action: str          # "DELAY" (respond after delay_s, then call release) | "DROP" (close now, no reply)
    delay_s: float = 0.0
    level: int = 0


class Tarpit:
    def __init__(self, *, max_held_per_key: int = 8, max_held_total: int = 512, decay_s: float = 300.0,
                 clock: Callable[[], float] = time.monotonic, rng: Optional[random.Random] = None):
        if max_held_per_key < 1 or max_held_total < max_held_per_key:
            raise ValueError("caps must be positive and the total cap >= the per-key cap")
        self.max_held_per_key, self.max_held_total, self.decay_s = max_held_per_key, max_held_total, decay_s
        self._clock, self._rng = clock, rng or random.Random()
        self._failures: dict[str, tuple[int, float]] = {}   # key -> (count, last failure time)
        self._held: dict[str, int] = {}
        self._held_total = 0
        self._lock = threading.Lock()

    def on_failure(self, key: str) -> TarpitVerdict:
        with self._lock:
            now = self._clock()
            count, last = self._failures.get(key, (0, now))
            if now - last > self.decay_s:
                count = 0
            count += 1
            self._failures[key] = (count, now)
            level = min(count, len(DELAYS_S)) - 1
            if self._held.get(key, 0) >= self.max_held_per_key or self._held_total >= self.max_held_total:
                return TarpitVerdict("DROP", 0.0, level)
            self._held[key] = self._held.get(key, 0) + 1
            self._held_total += 1
            base = DELAYS_S[level]
            return TarpitVerdict("DELAY", base * self._rng.uniform(0.75, 1.25), level)

    def release(self, key: str) -> None:
        """Call when a delayed response has been sent (or the client went away)."""
        with self._lock:
            n = self._held.get(key, 0)
            if n <= 0:
                return
            if n == 1:
                del self._held[key]
            else:
                self._held[key] = n - 1
            self._held_total -= 1

    def on_success(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    @property
    def held_total(self) -> int:
        return self._held_total

    def prune(self) -> int:
        """Forget keys idle for longer than decay_s (bounded memory under address churn)."""
        with self._lock:
            now = self._clock()
            stale = [k for k, (_, last) in self._failures.items() if now - last > self.decay_s and k not in self._held]
            for k in stale:
                del self._failures[k]
            return len(stale)
