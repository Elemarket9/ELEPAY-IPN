"""Fraud & risk hub (spec §3 stage 2, §7, Task 5).

Pre-transaction scoring inside the clearing path, budget < 120 ms (measured: microseconds).
All state is in memory and time comes from the events, so results are deterministic and
replayable. This single-process engine is the reference implementation; a production
deployment partitions state by account (e.g. a stream processor) with the same algorithms.

Account-level algorithms (feed the score):
  * MultiWindowVelocity  sliding windows (1 min, 10 min, 1 h, 24 h) of count and amount per sender
  * GeoVelocity          haversine "impossible travel" between consecutive payer locations
  * MuleGraph            fan-out to new payee accounts across participants; pass-through hubs
                         (many inbound senders, most of it forwarded quickly); fraud marks and
                         one-hop layering from marked accounts
Participant-level triggers (feed the KillSwitch, spec §7):
  1. invalid signatures from one participant > 20/min        -> QUARANTINED
  2. outbound count in 60 s > 3x its 30-day per-minute baseline -> THROTTLED
  3. mule fan-out (> 15 new payee accounts, >= 2 participants, 5 min) -> THROTTLED
Weights and thresholds are initial values to be calibrated on data and changed only
through DualControl.
"""
from __future__ import annotations

import math
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Callable, Optional


@dataclass(frozen=True)
class PaymentEvent:
    ts: float                          # epoch seconds from the switch clock
    transfer_id: str
    sender_participant: str
    sender_account: str                # opaque account token (never a raw account number)
    payee_participant: str
    payee_account: str
    amount: Decimal
    payee_account_age_days: Optional[int] = None
    lat: Optional[float] = None
    lon: Optional[float] = None
    geo_accuracy_m: Optional[float] = None


@dataclass
class RiskConfig:
    review_score: int = 400
    block_score: int = 700
    velocity_limits: dict = field(default_factory=lambda: {   # window_s -> (max_count, max_amount)
        60: (10, Decimal("20000")), 600: (40, Decimal("50000")),
        3600: (120, Decimal("150000")), 86400: (500, Decimal("500000"))})
    impossible_speed_kmh: float = 900.0
    min_geo_distance_km: float = 50.0
    fanout_window_s: int = 300
    fanout_new_account_days: int = 30
    fanout_threshold: int = 15
    passthrough_window_s: int = 3600
    passthrough_min_senders: int = 5
    passthrough_forward_ratio: Decimal = Decimal("0.8")
    layering_window_s: int = 86400
    bad_sig_per_min: int = 20
    baseline_multiplier: int = 3
    baseline_days: int = 30
    baseline_min_history_min: int = 1440      # need >= 1 day of history before the 3x rule applies
    baseline_min_count: int = 30              # ignore spikes below this absolute count per minute


@dataclass(frozen=True)
class RiskDecision:
    transfer_id: str
    score: int
    action: str                               # ALLOW | REVIEW | BLOCK
    reasons: tuple[str, ...]
    iso_reason: Optional[str]                 # "FRAD" when blocked


# ------------------------------------------------------------------ primitives
class SlidingWindow:
    """Count and sum of events in the last `span` seconds. Amortised O(1)."""

    def __init__(self, span: float):
        self.span = span
        self._q: deque[tuple[float, Decimal]] = deque()
        self.count, self.total = 0, Decimal(0)

    def _evict(self, now: float) -> None:
        while self._q and now - self._q[0][0] >= self.span:
            _, a = self._q.popleft()
            self.count -= 1
            self.total -= a

    def add(self, ts: float, amount: Decimal) -> None:
        self._evict(ts)
        self._q.append((ts, amount))
        self.count += 1
        self.total += amount

    def peek(self, now: float) -> tuple[int, Decimal]:
        self._evict(now)
        return self.count, self.total


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


class MinuteBaseline:
    """Per-minute event counts over a rolling `days` horizon; mean per minute of history."""

    def __init__(self, days: int):
        self.horizon = days * 1440
        self._minutes: deque[tuple[int, int]] = deque()   # (minute, count), completed minutes only
        self._sum = 0
        self._current: Optional[list] = None              # [minute, count]
        self._first_minute: Optional[int] = None

    def add(self, ts: float) -> None:
        m = int(ts // 60)
        if self._first_minute is None:
            self._first_minute = m
        if self._current and self._current[0] == m:
            self._current[1] += 1
            return
        if self._current:
            self._minutes.append(tuple(self._current))
            self._sum += self._current[1]
        self._current = [m, 1]
        while self._minutes and m - self._minutes[0][0] > self.horizon:
            self._sum -= self._minutes.popleft()[1]

    def mean_per_minute(self, now: float) -> tuple[float, int]:
        """(mean events per minute over history excluding the current minute, minutes of history)."""
        if self._first_minute is None:
            return 0.0, 0
        m = int(now // 60)
        span = min(self.horizon, m - self._first_minute)
        if span <= 0:
            return 0.0, 0
        return self._sum / span, span


# ------------------------------------------------------------------ the hub
class RiskHub:
    def __init__(self, config: Optional[RiskConfig] = None,
                 on_participant_trigger: Callable[[str, str, str, dict], None] = lambda *a: None):
        self.cfg = config or RiskConfig()
        self._trigger = on_participant_trigger
        self._lock = threading.Lock()
        self._velocity: dict[str, dict[int, SlidingWindow]] = {}
        self._last_geo: dict[str, tuple[float, float, float, float]] = {}
        self._fanout: dict[str, deque] = defaultdict(deque)            # sender -> (ts, payee, payee_participant)
        self._inbound: dict[str, deque] = defaultdict(deque)           # account -> (ts, sender, amount)
        self._outbound: dict[str, deque] = defaultdict(deque)          # account -> (ts, amount)
        self._marked: dict[str, str] = {}                              # account -> reason
        self._participant_out: dict[str, SlidingWindow] = {}
        self._participant_baseline: dict[str, MinuteBaseline] = {}
        self._bad_sigs: dict[str, SlidingWindow] = {}
        self._tripped: set[tuple[str, str]] = set()

    # ---------------- fraud marks (POST /v1/fraud/marks propagates to all participants)
    def mark_account(self, account: str, reason: str) -> None:
        with self._lock:
            self._marked[account] = reason

    def unmark_account(self, account: str) -> None:
        with self._lock:
            self._marked.pop(account, None)

    def is_marked(self, account: str) -> bool:
        return account in self._marked

    # ---------------- participant-level triggers
    def record_bad_signature(self, participant_id: str, ts: float) -> None:
        with self._lock:
            w = self._bad_sigs.setdefault(participant_id, SlidingWindow(60))
            w.add(ts, Decimal(0))
            if w.count > self.cfg.bad_sig_per_min:
                self._fire(participant_id, "QUARANTINED", "BAD_SIGNATURE_SPIKE", {"per_min": w.count})

    def _fire(self, pid: str, status: str, trigger: str, detail: dict) -> None:
        key = (pid, trigger)
        if key in self._tripped:
            return
        self._tripped.add(key)
        self._trigger(pid, status, trigger, detail)

    def reset_participant_triggers(self, participant_id: str) -> None:
        """Call after a DualControl reactivation so triggers can fire again."""
        with self._lock:
            self._tripped = {k for k in self._tripped if k[0] != participant_id}

    # ---------------- scoring
    def score(self, e: PaymentEvent) -> RiskDecision:
        with self._lock:
            reasons: list[str] = []
            s = 0

            # Marks and layering
            if e.payee_account in self._marked:
                s += 800; reasons.append("PAYEE_MARKED")
            if e.sender_account in self._marked:
                s += 800; reasons.append("SENDER_MARKED")
            if self._received_from_marked(e.payee_account, e.ts):
                s += 300; reasons.append("PAYEE_LAYERING_FROM_MARKED")

            # Velocity (including this payment)
            vel = 0
            for span, (max_n, max_amt) in self.cfg.velocity_limits.items():
                n, total = self._windows(e.sender_account)[span].peek(e.ts)
                if n + 1 > max_n:
                    vel += 150; reasons.append(f"VELOCITY_COUNT_{span}s")
                if total + e.amount > max_amt:
                    vel += 150; reasons.append(f"VELOCITY_AMOUNT_{span}s")
            s += min(vel, 400)

            # Geo-velocity
            if e.lat is not None and e.lon is not None:
                last = self._last_geo.get(e.sender_account)
                if last and e.ts > last[0]:
                    dist = haversine_km(last[1], last[2], e.lat, e.lon)
                    slack_km = ((last[3] or 0) + (e.geo_accuracy_m or 0)) / 1000
                    eff = max(0.0, dist - slack_km)
                    hours = (e.ts - last[0]) / 3600
                    if eff >= self.cfg.min_geo_distance_km and eff / hours > self.cfg.impossible_speed_kmh:
                        s += 350; reasons.append("GEO_IMPOSSIBLE_TRAVEL")

            # Mule fan-out (including this payment)
            fan_n, fan_parts = self._fanout_stats(e, include_current=True)
            if fan_n > self.cfg.fanout_threshold and fan_parts >= 2:
                s += 700; reasons.append("MULE_FANOUT")
                # fire here too: the blocked payment is never observe()d
                self._fire(e.sender_participant, "THROTTLED", "MULE_FANOUT",
                           {"sender_account": e.sender_account, "new_payees_5min": fan_n})
            elif fan_n > 5:
                s += 40 * (fan_n - 5); reasons.append("FANOUT_RISING")

            # Pass-through hub on the payee side
            if self._is_passthrough(e.payee_account, e.ts):
                s += 400; reasons.append("PAYEE_PASSTHROUGH_HUB")

            if (e.payee_account_age_days is not None and e.payee_account_age_days < self.cfg.fanout_new_account_days
                    and e.amount >= Decimal("5000")):
                s += 50; reasons.append("LARGE_TO_NEW_ACCOUNT")

            s = min(s, 1000)
            action = "BLOCK" if s >= self.cfg.block_score else "REVIEW" if s >= self.cfg.review_score else "ALLOW"
            return RiskDecision(e.transfer_id, s, action, tuple(reasons), "FRAD" if action == "BLOCK" else None)

    def fallback_rules(self, e: PaymentEvent, velocity_factor: Decimal = Decimal("0.5")) -> RiskDecision:
        """Deterministic subset for DEGRADED mode: fraud marks, mule fan-out, and velocity at
        tightened limits. No graph walks, no geo: bounded, cheap work only."""
        with self._lock:
            if e.payee_account in self._marked or e.sender_account in self._marked:
                return RiskDecision(e.transfer_id, 1000, "BLOCK", ("FALLBACK_MARKED",), "FRAD")
            fan_n, fan_parts = self._fanout_stats(e, include_current=True)
            if fan_n > self.cfg.fanout_threshold and fan_parts >= 2:
                return RiskDecision(e.transfer_id, 1000, "BLOCK", ("FALLBACK_MULE_FANOUT",), "FRAD")
            for span, (max_n, max_amt) in self.cfg.velocity_limits.items():
                n, total = self._windows(e.sender_account)[span].peek(e.ts)
                if n + 1 > int(max_n * velocity_factor) or total + e.amount > max_amt * velocity_factor:
                    return RiskDecision(e.transfer_id, self.cfg.review_score, "REVIEW",
                                        (f"FALLBACK_VELOCITY_{span}s",), None)
            return RiskDecision(e.transfer_id, 0, "ALLOW", ("FALLBACK_RULES",), None)

    def observe(self, e: PaymentEvent) -> None:
        """Record an ACCEPTED payment into state (call after a non-BLOCK decision) and evaluate
        participant-level triggers."""
        with self._lock:
            for w in self._windows(e.sender_account).values():
                w.add(e.ts, e.amount)
            if e.lat is not None and e.lon is not None:
                self._last_geo[e.sender_account] = (e.ts, e.lat, e.lon, e.geo_accuracy_m or 0)
            if self._is_new(e):
                self._fanout[e.sender_account].append((e.ts, e.payee_account, e.payee_participant))
            self._inbound[e.payee_account].append((e.ts, e.sender_account, e.amount))
            self._outbound[e.sender_account].append((e.ts, e.amount))

            pid = e.sender_participant
            pw = self._participant_out.setdefault(pid, SlidingWindow(60))
            pb = self._participant_baseline.setdefault(pid, MinuteBaseline(self.cfg.baseline_days))
            mean, history = pb.mean_per_minute(e.ts)
            pw.add(e.ts, e.amount)
            pb.add(e.ts)
            if (history >= self.cfg.baseline_min_history_min and pw.count >= self.cfg.baseline_min_count
                    and pw.count > self.cfg.baseline_multiplier * mean):
                self._fire(pid, "THROTTLED", "OUTBOUND_VELOCITY_3X_BASELINE",
                           {"last_60s": pw.count, "baseline_per_min": round(mean, 3)})
            fan_n, fan_parts = self._fanout_stats(e, include_current=False)
            if fan_n > self.cfg.fanout_threshold and fan_parts >= 2:
                self._fire(pid, "THROTTLED", "MULE_FANOUT",
                           {"sender_account": e.sender_account, "new_payees_5min": fan_n})

    # ---------------- helpers (caller holds the lock)
    def _windows(self, account: str) -> dict[int, SlidingWindow]:
        w = self._velocity.get(account)
        if w is None:
            w = self._velocity[account] = {span: SlidingWindow(span) for span in self.cfg.velocity_limits}
        return w

    def _is_new(self, e: PaymentEvent) -> bool:
        return e.payee_account_age_days is not None and e.payee_account_age_days < self.cfg.fanout_new_account_days

    def _fanout_stats(self, e: PaymentEvent, *, include_current: bool) -> tuple[int, int]:
        q = self._fanout[e.sender_account]
        while q and e.ts - q[0][0] >= self.cfg.fanout_window_s:
            q.popleft()
        payees = {(p, part) for _, p, part in q}
        if include_current and self._is_new(e):
            payees.add((e.payee_account, e.payee_participant))
        return len(payees), len({part for _, part in payees})

    def _prune(self, q: deque, now: float, span: float) -> None:
        while q and now - q[0][0] >= span:
            q.popleft()

    def _is_passthrough(self, account: str, now: float) -> bool:
        span = self.cfg.passthrough_window_s
        inbound, outbound = self._inbound.get(account), self._outbound.get(account)
        if not inbound or not outbound:
            return False
        self._prune(inbound, now, span); self._prune(outbound, now, span)
        senders = {s for _, s, _ in inbound}
        received = sum((a for _, _, a in inbound), Decimal(0))
        forwarded = sum((a for _, a in outbound), Decimal(0))
        return (len(senders) >= self.cfg.passthrough_min_senders and received > 0
                and forwarded >= self.cfg.passthrough_forward_ratio * received)

    def _received_from_marked(self, account: str, now: float) -> bool:
        q = self._inbound.get(account)
        if not q:
            return False
        return any(now - ts < self.cfg.layering_window_s and s in self._marked for ts, s, _ in q)
