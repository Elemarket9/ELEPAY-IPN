"""Low-liquidity monitoring (spec §8: alert at 75% utilisation).

utilisation = 1 - available_balance / reference_balance, where reference_balance is the
participant's agreed working-liquidity level. An alert fires when utilisation reaches
alert_ratio (0.75) and clears only below clear_ratio (0.70): the gap (hysteresis) stops a
balance hovering around 75% from flooding the participant with alerts.
Runs off the settlement hot path (polling), so it never adds locks to payments.
"""
from __future__ import annotations

import uuid
from decimal import Decimal

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .money import parse_amount


class LiquidityMonitor:
    def __init__(self, pool):
        self._pool = pool

    def configure(self, participant_id: str, reference_balance, *, currency: str = "GHS",
                  alert_ratio: str = "0.75", clear_ratio: str = "0.70") -> None:
        ref = parse_amount(reference_balance)
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("""INSERT INTO liquidity_alert_config (participant_id, currency, reference_balance, alert_ratio, clear_ratio)
                            VALUES (%s, %s, %s, %s, %s)
                            ON CONFLICT (participant_id, currency) DO UPDATE
                            SET reference_balance = EXCLUDED.reference_balance, alert_ratio = EXCLUDED.alert_ratio,
                                clear_ratio = EXCLUDED.clear_ratio""",
                         (participant_id, currency, ref, Decimal(alert_ratio), Decimal(clear_ratio)))

    def run_once(self) -> list[dict]:
        events = []
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("""SELECT c.*, p.available_balance FROM liquidity_alert_config c
                           JOIN participant_positions p USING (participant_id, currency)
                           FOR UPDATE OF c SKIP LOCKED""")
            for r in cur.fetchall():
                util = Decimal(1) - r["available_balance"] / r["reference_balance"]
                if not r["alert_active"] and util >= r["alert_ratio"]:
                    kind, active = "LOW_LIQUIDITY_ALERT", True
                elif r["alert_active"] and util < r["clear_ratio"]:
                    kind, active = "LOW_LIQUIDITY_CLEARED", False
                else:
                    continue
                cur.execute("""UPDATE liquidity_alert_config SET alert_active = %s, last_changed_at = now()
                               WHERE participant_id = %s AND currency = %s""",
                            (active, r["participant_id"], r["currency"]))
                payload = {"participant_id": r["participant_id"], "currency": r["currency"],
                           "available": str(r["available_balance"]), "reference": str(r["reference_balance"]),
                           "utilisation": str(util.quantize(Decimal("0.0001")))}
                cur.execute("INSERT INTO outbox (aggregate_id, destination, event_type, payload) VALUES (%s, %s, %s, %s)",
                            (uuid.uuid4(), r["participant_id"], kind, Jsonb(payload)))
                events.append({"event": kind, **payload})
        return events
