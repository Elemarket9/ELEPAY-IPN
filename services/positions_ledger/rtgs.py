"""RTGS reconciliation: the switch's settlement account at the Bank of Ghana.

  * import_lines()    load statement lines idempotently (same line_ref, different content -> error)
  * top-ups           a CREDIT line from a participant -> DualControl request -> execute_topup()
                      posts LIQUIDITY_TOPUP and records the match in ONE transaction
  * sweeps            request_sweep() -> DualControl -> execute_sweep() posts LIQUIDITY_SWEEP with an
                      outgoing RTGS reference; the later DEBIT line is matched by auto_match()
  * fee payments      CREDIT lines whose reference is an invoice id, matched by auto_match()
  * breaks()          anything unmatched past its tolerance, for the daily reconciliation report

Matching is exact (reference, amount, currency, counterparty, direction). Near-misses are
never auto-matched; they surface as breaks for an operator.
"""
from __future__ import annotations

import uuid
from datetime import timedelta
from decimal import Decimal

from psycopg.rows import dict_row

from packages.elepay_governance import DualControl

from .errors import IdempotencyConflict, LedgerError, Outcome
from .ledger import PositionsLedger
from .money import parse_amount

TOPUP = "LIQUIDITY_TOPUP"
SWEEP = "LIQUIDITY_SWEEP"
_LINE_FIELDS = ("statement_ref", "line_ref", "value_date", "direction", "amount", "currency", "counterparty", "reference")


class RtgsReconciler:
    def __init__(self, pool, ledger: PositionsLedger, dc: DualControl):
        self._pool, self._ledger, self._dc = pool, ledger, dc

    def import_lines(self, lines: list[dict]) -> dict:
        inserted = duplicates = 0
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            for raw in lines:
                line = {k: raw[k] for k in _LINE_FIELDS}
                line["amount"] = parse_amount(line["amount"])
                if line["direction"] not in ("CREDIT", "DEBIT"):
                    raise ValueError(f"bad direction on {line['line_ref']}")
                cur.execute("SELECT * FROM rtgs_statement_lines WHERE line_ref = %s", (line["line_ref"],))
                prior = cur.fetchone()
                if prior:
                    if any(str(prior[k]) != str(line[k]) for k in _LINE_FIELDS if k != "line_ref"):
                        raise IdempotencyConflict(f"statement line {line['line_ref']} re-imported with different content")
                    duplicates += 1
                    continue
                cur.execute("""INSERT INTO rtgs_statement_lines (line_id, statement_ref, line_ref, value_date, direction,
                                   amount, currency, counterparty, reference)
                               VALUES (%(line_id)s, %(statement_ref)s, %(line_ref)s, %(value_date)s, %(direction)s,
                                       %(amount)s, %(currency)s, %(counterparty)s, %(reference)s)""",
                            {**line, "line_id": uuid.uuid4()})
                inserted += 1
        return {"inserted": inserted, "duplicates": duplicates}

    # ------------------------------------------------------------------ top-ups
    def request_topup(self, line_ref: str, requested_by: str) -> uuid.UUID:
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            line = cur.execute("""SELECT s.*, m.line_id AS matched FROM rtgs_statement_lines s
                                  LEFT JOIN rtgs_matches m ON m.line_id = s.line_id WHERE s.line_ref = %s""",
                               (line_ref,)).fetchone()
            if line is None:
                raise LookupError(line_ref)
            if line["direction"] != "CREDIT" or line["matched"]:
                raise LedgerError(f"{line_ref} is not an unmatched credit")
            pos = cur.execute("SELECT 1 FROM participant_positions WHERE participant_id = %s AND currency = %s",
                              (line["counterparty"], line["currency"])).fetchone()
            if pos is None:
                raise LedgerError(f"{line_ref}: counterparty {line['counterparty']} has no {line['currency']} position")
        return self._dc.request(TOPUP, line["counterparty"],
                                {"line_id": str(line["line_id"]), "amount": str(line["amount"]),
                                 "currency": line["currency"]}, requested_by)

    def execute_topup(self, request_id: uuid.UUID, participant_id: str, operator: str) -> Outcome:
        def work(cur):
            p = DualControl.consume(cur, request_id, TOPUP, participant_id)
            line = cur.execute("SELECT * FROM rtgs_statement_lines WHERE line_id = %s", (p["line_id"],)).fetchone()
            if line["amount"] != Decimal(p["amount"]) or line["counterparty"] != participant_id:
                raise LedgerError("statement line no longer matches the approved request")
            out, seq = self._ledger.liquidity_in_tx(cur, participant_id, line["amount"], line["line_id"],
                                                    line["line_ref"], line["currency"], topup=True)
            cur.execute("INSERT INTO rtgs_matches (line_id, match_type, posting_seq, matched_by) VALUES (%s, %s, %s, %s)",
                        (line["line_id"], TOPUP, seq, operator))
            return out
        return self._ledger._tx(work)

    # ------------------------------------------------------------------ sweeps
    def request_sweep(self, participant_id: str, amount, requested_by: str, currency: str = "GHS") -> uuid.UUID:
        return self._dc.request(SWEEP, participant_id, {"amount": str(parse_amount(amount)), "currency": currency},
                                requested_by)

    def execute_sweep(self, request_id: uuid.UUID, participant_id: str) -> tuple[Outcome, str]:
        """Posts the sweep and returns the RTGS reference the outgoing payment must carry."""
        rtgs_ref = f"IPN-SWEEP-{request_id.hex[:20].upper()}"

        def work(cur):
            p = DualControl.consume(cur, request_id, SWEEP, participant_id)
            out, _ = self._ledger.liquidity_in_tx(cur, participant_id, Decimal(p["amount"]), request_id, rtgs_ref,
                                                  p["currency"], topup=False)
            if out.state == "REJECTED":
                raise LedgerError(f"sweep rejected: {out.reason_code}")   # roll back so the approval stays unused
            return out
        return self._ledger._tx(work), rtgs_ref

    # ------------------------------------------------------------------ matching
    def auto_match(self, matched_by: str = "auto-matcher") -> dict:
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("""INSERT INTO rtgs_matches (line_id, match_type, posting_seq, matched_by)
                           SELECT s.line_id, 'LIQUIDITY_SWEEP', p.posting_seq, %s
                           FROM rtgs_statement_lines s
                           JOIN ledger_postings p ON p.posting_type = 'LIQUIDITY_SWEEP' AND p.end_to_end_id = s.reference
                                AND p.amount = s.amount AND p.currency = s.currency AND p.debit_participant = s.counterparty
                           WHERE s.direction = 'DEBIT'
                             AND NOT EXISTS (SELECT 1 FROM rtgs_matches m WHERE m.line_id = s.line_id)
                             AND NOT EXISTS (SELECT 1 FROM rtgs_matches m WHERE m.posting_seq = p.posting_seq)""",
                        (matched_by,))
            sweeps = cur.rowcount
            cur.execute("""
                WITH cand AS (
                    SELECT s.line_id, s.amount, i.invoice_id, s.imported_at,
                           i.total_amount - COALESCE((SELECT SUM(s2.amount) FROM rtgs_matches m2
                                                      JOIN rtgs_statement_lines s2 ON s2.line_id = m2.line_id
                                                      WHERE m2.invoice_id = i.invoice_id), 0) AS outstanding
                    FROM rtgs_statement_lines s
                    JOIN fee_invoices i ON i.invoice_id::text = s.reference AND i.participant_id = s.counterparty
                         AND i.currency = s.currency
                    WHERE s.direction = 'CREDIT'
                      AND NOT EXISTS (SELECT 1 FROM rtgs_matches m WHERE m.line_id = s.line_id))
                INSERT INTO rtgs_matches (line_id, match_type, invoice_id, matched_by)
                SELECT line_id, 'FEE_PAYMENT', invoice_id, %s FROM cand WHERE amount <= outstanding""", (matched_by,))
            fees = cur.rowcount
        return {"sweeps": sweeps, "fee_payments": fees}

    def breaks(self, tolerance: timedelta = timedelta(hours=4)) -> list[dict]:
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            lines = cur.execute("""SELECT 'UNMATCHED_STATEMENT_LINE' AS kind, s.line_ref AS ref, s.direction, s.amount,
                                          s.counterparty, s.imported_at AS since
                                   FROM rtgs_statement_lines s LEFT JOIN rtgs_matches m ON m.line_id = s.line_id
                                   WHERE m.line_id IS NULL AND s.imported_at < now() - %s""", (tolerance,)).fetchall()
            posts = cur.execute("""SELECT 'UNMATCHED_LIQUIDITY_POSTING' AS kind, p.end_to_end_id AS ref, p.posting_type AS direction,
                                          p.amount, CASE WHEN p.posting_type = 'LIQUIDITY_TOPUP' THEN p.credit_participant
                                                         ELSE p.debit_participant END AS counterparty, p.created_at AS since
                                   FROM ledger_postings p LEFT JOIN rtgs_matches m ON m.posting_seq = p.posting_seq
                                   WHERE p.posting_type IN ('LIQUIDITY_TOPUP', 'LIQUIDITY_SWEEP') AND m.line_id IS NULL
                                     AND p.created_at < now() - %s""", (tolerance,)).fetchall()
        return lines + posts
