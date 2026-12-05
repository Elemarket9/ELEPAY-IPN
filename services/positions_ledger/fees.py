"""Fees ledger: schedules (dual-controlled), accrual (done inside settlement/return
transactions by PositionsLedger), period invoicing, and outstanding balances.

Neutral pricing: one published default per tier (0.5% per credit transfer, billed to the
sending participant), cheaper negotiated agreements that can never exceed it, and no
switch fee on end customers: each bank decides whether to absorb or pass on its fee.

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
FEE_AGREEMENT = "FEE_AGREEMENT"
BILLING_LOCK_KEY = 0x1E9A0003
INVOICE_NS = uuid.UUID("6f1d3c52-8a0e-4b8e-9a51-1f4a2b7c9e01")


class NotNeutral(ValueError):
    """A negotiated rate would cost more than the published default in some case."""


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

    # ---------------------------------------------------------------- neutral pricing
    @staticmethod
    def _dominated_by_default(cur, participant_id: str, event_type: str, currency: str, terms: dict) -> None:
        """Raise NotNeutral unless every term is <= the participant's published default.
        Fee = clamp(fixed + bps*x, min, max) is monotone in each term, so term-by-term
        dominance proves the agreement is never dearer than the default, for every amount."""
        cur.execute("""SELECT s.* FROM fee_schedule s JOIN participants p ON p.tier = s.tier
                       WHERE p.participant_id = %s AND s.event_type = %s AND s.currency = %s
                         AND s.effective_from <= now() ORDER BY s.effective_from DESC LIMIT 1""",
                    (participant_id, event_type, currency))
        d = cur.fetchone()
        if d is None:
            raise NotNeutral("no published default for this participant's tier; publish one first")
        for k in ("fixed_fee", "rate_bps", "min_fee"):
            if Decimal(terms[k]) > d[k]:
                raise NotNeutral(f"{k} {terms[k]} is above the published default {d[k]}")
        if d["max_fee"] is not None and (terms["max_fee"] is None or Decimal(terms["max_fee"]) > d["max_fee"]):
            raise NotNeutral(f"max_fee must be <= the published cap {d['max_fee']}")

    def request_agreement(self, dc: DualControl, *, participant_id: str, contract_ref: str,
                          effective_from: datetime, effective_to: Optional[datetime] = None,
                          event_type: str = "CREDIT_TRANSFER", currency: str = "GHS", fixed_fee="0",
                          rate_bps="0", min_fee="0", max_fee: Optional[str] = None, requested_by: str) -> uuid.UUID:
        """A negotiated (cheaper) rate for one participant. Checked for neutrality now and again
        when executed, since the published default may change in between."""
        if effective_from.tzinfo is None or (effective_to is not None and effective_to.tzinfo is None):
            raise ValueError("agreement dates must be timezone-aware")
        terms = {"event_type": event_type, "currency": currency, "fixed_fee": str(fixed_fee),
                 "rate_bps": str(rate_bps), "min_fee": str(min_fee),
                 "max_fee": None if max_fee is None else str(max_fee), "contract_ref": contract_ref,
                 "effective_from": effective_from.isoformat(),
                 "effective_to": None if effective_to is None else effective_to.isoformat()}
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            self._dominated_by_default(cur, participant_id, event_type, currency, terms)
        return dc.request(FEE_AGREEMENT, participant_id, terms, requested_by)

    def execute_agreement(self, request_id: uuid.UUID, participant_id: str) -> uuid.UUID:
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            t = DualControl.consume(cur, request_id, FEE_AGREEMENT, participant_id)
            self._dominated_by_default(cur, participant_id, t["event_type"], t["currency"], t)
            aid = uuid.uuid4()
            cur.execute("""INSERT INTO fee_agreements (agreement_id, participant_id, event_type, currency, fixed_fee,
                               rate_bps, min_fee, max_fee, effective_from, effective_to, contract_ref, dual_control_request)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                        (aid, participant_id, t["event_type"], t["currency"], t["fixed_fee"], t["rate_bps"], t["min_fee"],
                         t["max_fee"], datetime.fromisoformat(t["effective_from"]),
                         datetime.fromisoformat(t["effective_to"]) if t["effective_to"] else None,
                         t["contract_ref"], request_id))
            return aid

    def declare_customer_fee_policy(self, participant_id: str, policy: str, declared_by: str, note: str = "") -> None:
        """The bank's own choice: ABSORB the scheme fee, PASS_THROUGH to customers, or PARTIAL.
        The switch never charges end customers; this is recorded for transparency only."""
        if policy not in ("ABSORB", "PASS_THROUGH", "PARTIAL"):
            raise ValueError(policy)
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("""INSERT INTO customer_fee_policy_declarations (participant_id, policy, customer_fee_note, declared_by)
                            VALUES (%s, %s, %s, %s)""", (participant_id, policy, note[:280], declared_by))

    def rate_card(self, event_type: str = "CREDIT_TRANSFER", currency: str = "GHS") -> list[dict]:
        """The published default for each tier: the same for every participant of that tier."""
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            return cur.execute("""SELECT DISTINCT ON (tier) tier, fee_code, fixed_fee, rate_bps, min_fee, max_fee, effective_from
                                  FROM fee_schedule WHERE event_type = %s AND currency = %s AND effective_from <= now()
                                  ORDER BY tier, effective_from DESC""", (event_type, currency)).fetchall()

    def transparency_report(self, period_start: date, period_end: date) -> list[dict]:
        """Per participant: volume, what the published rate would have charged, what was charged,
        the discount, and the participant's declared customer-fee policy."""
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            return cur.execute("""
                SELECT e.participant_id, e.currency, count(*) AS transactions, SUM(e.base_amount) AS volume,
                       SUM(COALESCE(e.default_fee, e.fee_amount)) AS at_published_rate, SUM(e.fee_amount) AS charged,
                       SUM(COALESCE(e.default_fee, e.fee_amount) - e.fee_amount) AS discount,
                       count(*) FILTER (WHERE e.agreement_id IS NOT NULL) AS discounted_transactions,
                       (SELECT d.policy FROM customer_fee_policy_declarations d WHERE d.participant_id = e.participant_id
                        ORDER BY d.declaration_id DESC LIMIT 1) AS customer_fee_policy
                FROM fee_entries e WHERE e.business_date BETWEEN %s AND %s
                GROUP BY e.participant_id, e.currency ORDER BY e.participant_id""",
                               (period_start, period_end)).fetchall()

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
