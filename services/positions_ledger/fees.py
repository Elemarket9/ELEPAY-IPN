"""Fees ledger: schedules (dual-controlled), accrual (done inside settlement/return
transactions by PositionsLedger), period invoicing, and outstanding balances.

Fees never touch instant-settlement positions. Invoices are paid over RTGS and matched by
RtgsReconciler (FEE_PAYMENT). Entries that arrive after a period closed (e.g. a settlement
just before midnight committed just after the close) are picked up by the next close.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Optional

from psycopg.rows import dict_row

from packages.elepay_governance import DualControl

from .money import parse_amount

FEE_SCHEDULE_CHANGE = "FEE_SCHEDULE_CHANGE"
BILLING_LOCK_KEY = 0x1E9A0003
INVOICE_NS = uuid.UUID("6f1d3c52-8a0e-4b8e-9a51-1f4a2b7c9e01")


class FeeBook:
    def __init__(self, pool):
        self._pool = pool

    def request_schedule(self, dc: DualControl, *, fee_code: str, event_type: str, tier: str,
                         effective_from: datetime, fixed_fee="0", rate_bps="0", min_fee="0",
                         max_fee: Optional[str] = None, currency: str = "GHS", requested_by: str) -> uuid.UUID:
        if effective_from.tzinfo is None:
            raise ValueError("effective_from must be timezone-aware")
        for v in (fixed_fee, rate_bps, min_fee) + ((max_fee,) if max_fee is not None else ()):
            if Decimal(v) < 0:
                raise ValueError("fee parameters must be >= 0")
        payload = {"event_type": event_type, "tier": tier, "currency": currency, "fixed_fee": str(fixed_fee),
                   "rate_bps": str(rate_bps), "min_fee": str(min_fee),
                   "max_fee": None if max_fee is None else str(max_fee), "effective_from": effective_from.isoformat()}
        return dc.request(FEE_SCHEDULE_CHANGE, fee_code, payload, requested_by)

    def execute_schedule(self, request_id: uuid.UUID, fee_code: str) -> None:
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            p = DualControl.consume(cur, request_id, FEE_SCHEDULE_CHANGE, fee_code)
            cur.execute("""INSERT INTO fee_schedule (fee_code, event_type, tier, currency, fixed_fee, rate_bps, min_fee,
                               max_fee, effective_from, dual_control_request)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                        (fee_code, p["event_type"], p["tier"], p["currency"], p["fixed_fee"], p["rate_bps"],
                         p["min_fee"], p["max_fee"], datetime.fromisoformat(p["effective_from"]), request_id))

    def close_period(self, period_start: date, period_end: date) -> list[dict]:
        """Invoice every uninvoiced fee entry with business_date <= period_end. Idempotent:
        closing the same period again creates nothing new for participants already invoiced."""
        if period_end < period_start:
            raise ValueError("period_end before period_start")
        created = []
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (BILLING_LOCK_KEY,))
            cur.execute("""SELECT e.fee_entry_id, e.participant_id, e.currency, e.fee_amount
                           FROM fee_entries e LEFT JOIN fee_invoice_lines l ON l.fee_entry_id = e.fee_entry_id
                           WHERE l.fee_entry_id IS NULL AND e.business_date <= %s
                           ORDER BY e.participant_id, e.currency, e.fee_entry_id""", (period_end,))
            groups: dict[tuple[str, str], list[dict]] = {}
            for r in cur.fetchall():
                groups.setdefault((r["participant_id"], r["currency"]), []).append(r)
            for (pid, ccy), lines in groups.items():
                invoice_id = uuid.uuid5(INVOICE_NS, f"{pid}|{ccy}|{period_start}|{period_end}")
                cur.execute("SELECT 1 FROM fee_invoices WHERE invoice_id = %s", (invoice_id,))
                if cur.fetchone():
                    continue   # already closed for this participant; late entries roll to the next period
                total = sum((l["fee_amount"] for l in lines), Decimal(0))
                digest = hashlib.sha256("\n".join(f"{l['fee_entry_id']}:{l['fee_amount']}" for l in lines).encode())
                cur.execute("""INSERT INTO fee_invoices (invoice_id, participant_id, currency, period_start, period_end,
                                   total_amount, line_count, invoice_hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                            (invoice_id, pid, ccy, period_start, period_end, total, len(lines), digest.hexdigest()))
                cur.executemany("INSERT INTO fee_invoice_lines (invoice_id, fee_entry_id) VALUES (%s, %s)",
                                [(invoice_id, l["fee_entry_id"]) for l in lines])
                cur.execute("""INSERT INTO outbox (aggregate_id, destination, event_type, payload)
                               VALUES (%s, %s, 'FEE_INVOICE_ISSUED', jsonb_build_object('invoice_id', %s::text,
                                       'total', %s::text, 'currency', %s::text))""",
                            (invoice_id, pid, str(invoice_id), str(total), ccy))
                created.append({"invoice_id": invoice_id, "participant_id": pid, "currency": ccy,
                                "total_amount": total, "line_count": len(lines)})
        return created

    def outstanding(self, invoice_id: uuid.UUID) -> Decimal:
        with self._pool.connection() as conn:
            row = conn.execute("""SELECT i.total_amount - COALESCE(SUM(s.amount), 0)
                                  FROM fee_invoices i
                                  LEFT JOIN rtgs_matches m ON m.invoice_id = i.invoice_id
                                  LEFT JOIN rtgs_statement_lines s ON s.line_id = m.line_id
                                  WHERE i.invoice_id = %s GROUP BY i.total_amount""", (invoice_id,)).fetchone()
        if row is None:
            raise LookupError(invoice_id)
        return row[0]
