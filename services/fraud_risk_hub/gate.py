"""Risk gate: what the clearing engine asks before reserving or dispatching (Security v2.1 §9).

Actions: ALLOW (dispatch), HOLD (HELD_FOR_REVIEW cooling-off, nothing sent), BLOCK (pacs.002
RJCT/FRAD). Modes:
  NORMAL       full scoring within the 120 ms budget. Score >= block -> BLOCK, >= review -> HOLD.
  DEGRADED     scoring overran the budget or errored: deterministic fallback rules. High-value
               and first-time-beneficiary payments are HELD regardless.
  FAIL_CLOSED  the hub is unavailable and the fallback failed too: everything is HELD.
               A hold that is never reviewed expires and is released: money is never sent
               on a guess (principle 5).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from decimal import Decimal
from typing import Callable, Optional

from .engine import PaymentEvent, RiskDecision, RiskHub


@dataclass
class GateConfig:
    budget_ms: float = 120.0
    high_value: Decimal = Decimal("10000")
    degraded_velocity_factor: Decimal = Decimal("0.5")


@dataclass(frozen=True)
class GateDecision:
    transfer_id: str
    action: str                 # ALLOW | HOLD | BLOCK
    mode: str                   # NORMAL | DEGRADED | FAIL_CLOSED
    reasons: tuple[str, ...]
    iso_reason: Optional[str]   # "FRAD" when blocked
    score: Optional[int] = None


class RiskGate:
    def __init__(self, hub: Optional[RiskHub], *, known_pair: Callable[[str, str], bool],
                 config: Optional[GateConfig] = None, clock: Callable[[], float] = time.perf_counter):
        self._hub, self._known, self._clock = hub, known_pair, clock
        self.cfg = config or GateConfig()

    @staticmethod
    def _map(d: RiskDecision, mode: str) -> GateDecision:
        action = {"BLOCK": "BLOCK", "REVIEW": "HOLD", "ALLOW": "ALLOW"}[d.action]
        return GateDecision(d.transfer_id, action, mode, d.reasons, d.iso_reason, d.score)

    def evaluate(self, e: PaymentEvent) -> GateDecision:
        if self._hub is not None:
            started = self._clock()
            try:
                d = self._hub.score(e)
                if (self._clock() - started) * 1000 <= self.cfg.budget_ms:
                    return self._map(d, "NORMAL")
                if d.action == "BLOCK":                    # late, but a block is still a block
                    return self._map(d, "DEGRADED")
            except Exception:
                pass
            return self._degraded(e)
        return self._fail_closed(e, "HUB_UNAVAILABLE")

    def _degraded(self, e: PaymentEvent) -> GateDecision:
        new_pair = not self._safe_known(e)
        if e.amount >= self.cfg.high_value or new_pair:
            why = "HIGH_VALUE" if e.amount >= self.cfg.high_value else "FIRST_TIME_BENEFICIARY"
            return GateDecision(e.transfer_id, "HOLD", "DEGRADED", (f"DEGRADED_{why}",), None)
        try:
            return self._map(self._hub.fallback_rules(e, self.cfg.degraded_velocity_factor), "DEGRADED")
        except Exception:
            return self._fail_closed(e, "FALLBACK_FAILED")

    def _fail_closed(self, e: PaymentEvent, why: str) -> GateDecision:
        return GateDecision(e.transfer_id, "HOLD", "FAIL_CLOSED", (why,), None)

    def _safe_known(self, e: PaymentEvent) -> bool:
        try:
            return bool(self._known(e.sender_account, e.payee_account))
        except Exception:
            return False                                    # unknown == treat as first-time
