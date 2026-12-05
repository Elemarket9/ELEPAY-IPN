"""ELEPAY IPN positions ledger (spec Task 2).

The clearing engine is the only caller (Invariant: sole writer of positions). Every public
method runs in exactly one database transaction and is safe to retry: replays return the
original durable outcome, and a conflicting replay raises instead of mutating anything.

Lock order, used everywhere to rule out deadlock cycles:
    transfer row  ->  daily-usage row  ->  position rows (sorted by participant_id)
The hash chain is NOT extended inside settlement transactions; see ChainSealer.
"""
from __future__ import annotations

import json
import random
import re
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal
from typing import Callable, Iterable, Optional, Sequence, TypeVar

from psycopg import errors as pgerr
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from . import errors as E
from .errors import Outcome
from .money import parse_amount

T = TypeVar("T")

OPEN_STATES = ("RESERVED", "FORWARDED_TO_RECEIVER", "PENDING_INQUIRY")
TERMINAL_STATES = ("SETTLED_FINAL", "REJECTED_BY_RECEIVER", "REJECTED", "RELEASED")
CAN_SEND = ("ACTIVE", "THROTTLED")                  # QUARANTINED/SUSPENDED: no new outbound (spec §7)
CAN_RECEIVE = ("ACTIVE", "THROTTLED", "QUARANTINED")  # quarantine stops outbound only
SETTLING_TIERS = ("DIRECT", "SPONSORED")

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_E2E = re.compile(r"^[\x21-\x7e]{1,64}$")  # printable ASCII; column is VARCHAR(64), ISO EndToEndId is Max35Text

RELEASE_RULES = {
    # evidence                       -> (allowed from states, resulting state)
    "RECEIVER_REJECTION":            (("FORWARDED_TO_RECEIVER", "PENDING_INQUIRY"), "REJECTED_BY_RECEIVER"),
    "NOT_DISPATCHED":                (("RESERVED",), "RELEASED"),
    "DUAL_CONTROL_RECONCILIATION":   (("PENDING_INQUIRY",), "RELEASED"),
}


def make_pool(conninfo: str, *, min_size: int = 2, max_size: int = 20,
              lock_timeout_ms: int = 2000, statement_timeout_ms: int = 5000) -> ConnectionPool:
    options = (f"-c search_path=ipn -c lock_timeout={lock_timeout_ms} "
               f"-c statement_timeout={statement_timeout_ms} -c TimeZone=UTC")
    return ConnectionPool(conninfo, min_size=min_size, max_size=max_size, open=True,
                          kwargs={"autocommit": True, "options": options})


@dataclass(frozen=True)
class ReserveRequest:
    transfer_id: uuid.UUID
    end_to_end_id: str
    instructing_participant: str
    receiving_participant: str
    amount: Decimal | str
    payload_hash: str           # SHA-256 hex of the canonicalised pacs.008 business payload
    currency: str = "GHS"


class PositionsLedger:
    def __init__(self, pool: ConnectionPool, *, system_participant: str = "IPN-SETTLEMENT",
                 response_deadline: timedelta = timedelta(milliseconds=3000), max_retries: int = 8):
        self._pool = pool
        self._system = system_participant
        self._deadline = response_deadline
        self._max_retries = max_retries

    # ------------------------------------------------------------------ plumbing
    def _tx(self, work: Callable, *, retry_unique: bool = False) -> T:
        retryable: tuple = (pgerr.DeadlockDetected, pgerr.SerializationFailure)
        if retry_unique:
            retryable += (pgerr.UniqueViolation,)
        for attempt in range(self._max_retries):
            try:
                with self._pool.connection() as conn:
                    with conn.transaction():
                        with conn.cursor(row_factory=dict_row) as cur:
                            return work(cur)
            except retryable:
                if attempt == self._max_retries - 1:
                    raise
                time.sleep(min(0.2, 0.002 * (2 ** attempt)) * random.random())
        raise AssertionError("unreachable")

    @staticmethod
    def _lock_transfer(cur, transfer_id: uuid.UUID) -> dict:
        cur.execute("SELECT * FROM transfers WHERE transfer_id = %s FOR UPDATE", (transfer_id,))
        row = cur.fetchone()
        if row is None:
            raise E.TransferNotFound(str(transfer_id))
        return row

    @staticmethod
    def _lock_position(cur, participant_id: str, currency: str) -> Optional[dict]:
        cur.execute("SELECT * FROM participant_positions WHERE participant_id = %s AND currency = %s FOR UPDATE",
                    (participant_id, currency))
        return cur.fetchone()

    @staticmethod
    def _outbox(cur, aggregate_id, destination: str, event_type: str, payload: dict) -> None:
        cur.execute("INSERT INTO outbox (aggregate_id, destination, event_type, payload) VALUES (%s, %s, %s, %s)",
                    (aggregate_id, destination, event_type, json.dumps(payload, default=str)))

    # ------------------------------------------------------------------ reserve
    def reserve_position(self, req: ReserveRequest) -> Outcome:
        amount = parse_amount(req.amount)
        if not _HEX64.match(req.payload_hash):
            raise ValueError("payload_hash must be lowercase SHA-256 hex")
        if not _E2E.match(req.end_to_end_id):
            raise ValueError("end_to_end_id must be 1-64 printable ASCII characters")
        if not re.fullmatch(r"[A-Z]{3}", req.currency):
            raise ValueError("currency must be ISO 4217 alpha-3")

        def work(cur) -> Outcome:
            # 1. Durable idempotency: same reference + same payload -> original outcome.
            cur.execute("""SELECT transfer_id, instructing_participant, end_to_end_id, payload_hash, state, reason_code
                           FROM transfers
                           WHERE (instructing_participant = %s AND end_to_end_id = %s) OR transfer_id = %s""",
                        (req.instructing_participant, req.end_to_end_id, req.transfer_id))
            found = cur.fetchall()
            if found:
                if (len(found) == 1 and found[0]["transfer_id"] == req.transfer_id
                        and found[0]["instructing_participant"] == req.instructing_participant
                        and found[0]["end_to_end_id"] == req.end_to_end_id
                        and found[0]["payload_hash"] == req.payload_hash):
                    return Outcome(req.transfer_id, found[0]["state"], found[0]["reason_code"], duplicate=True)
                raise E.IdempotencyConflict(f"reference reused with different content: {req.end_to_end_id}")

            # 2. Routing: resolve parties and their settling accounts.
            ids = [req.instructing_participant, req.receiving_participant]
            cur.execute("SELECT * FROM participants WHERE participant_id = ANY(%s)", (ids,))
            parts = {r["participant_id"]: r for r in cur.fetchall()}
            instr, recv = parts.get(ids[0]), parts.get(ids[1])
            if instr is None or recv is None or self._system in ids:
                return Outcome(req.transfer_id, "REJECTED", E.RC01_UNKNOWN_AGENT, persisted=False)
            sponsors = [p["sponsor_id"] for p in (instr, recv) if p["sponsor_id"] and p["sponsor_id"] not in parts]
            if sponsors:
                cur.execute("SELECT * FROM participants WHERE participant_id = ANY(%s)", (sponsors,))
                parts.update({r["participant_id"]: r for r in cur.fetchall()})
            debit_id = instr["sponsor_id"] or instr["participant_id"]
            credit_id = recv["sponsor_id"] or recv["participant_id"]
            if debit_id == credit_id:
                # Same settlement account on both sides (incl. on-us). Not in Phase 1 scope; see SPEC_REVIEW Q3.
                return Outcome(req.transfer_id, "REJECTED", E.AG03_NOT_SUPPORTED, persisted=False)
            debit_acct, credit_acct = parts[debit_id], parts[credit_id]

            def reject(code: str) -> Outcome:
                cur.execute("""INSERT INTO transfers (transfer_id, end_to_end_id, instructing_participant, debit_participant,
                                   receiving_participant, credit_participant, amount, currency, payload_hash,
                                   business_date, state, reason_code, finalised_at)
                               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,(now() AT TIME ZONE 'Africa/Accra')::date,'REJECTED',%s, now())""",
                            (req.transfer_id, req.end_to_end_id, instr["participant_id"], debit_id,
                             recv["participant_id"], credit_id, amount, req.currency, req.payload_hash, code))
                return Outcome(req.transfer_id, "REJECTED", code)

            # 3. Business rules, in a fixed, documented order.
            if instr["tier"] not in SETTLING_TIERS or recv["tier"] not in SETTLING_TIERS:
                return reject(E.AG01_FORBIDDEN)
            if instr["status"] not in CAN_SEND or debit_acct["status"] not in CAN_SEND:
                return reject(E.AG01_FORBIDDEN)
            if recv["status"] not in CAN_RECEIVE or credit_acct["status"] not in CAN_RECEIVE:
                return reject(E.AG01_FORBIDDEN)
            if amount > instr["per_tx_limit"]:
                return reject(E.AM02_PER_TX_LIMIT)
            cur.execute("SELECT count(*) AS n FROM participant_positions WHERE currency = %s AND participant_id = ANY(%s)",
                        (req.currency, [debit_id, credit_id]))
            if cur.fetchone()["n"] != 2:
                return reject(E.AM03_CURRENCY)

            # 4. Daily limit (locks usage row before the position row: global lock order).
            cur.execute("""INSERT INTO participant_daily_usage (participant_id, business_date, currency)
                           VALUES (%s, (now() AT TIME ZONE 'Africa/Accra')::date, %s)
                           ON CONFLICT DO NOTHING""", (instr["participant_id"], req.currency))
            cur.execute("""SELECT used_amount, business_date FROM participant_daily_usage
                           WHERE participant_id = %s AND currency = %s
                             AND business_date = (now() AT TIME ZONE 'Africa/Accra')::date
                           FOR UPDATE""", (instr["participant_id"], req.currency))
            usage = cur.fetchone()
            if usage["used_amount"] + amount > instr["daily_limit"]:
                return reject(E.AM14_DAILY_LIMIT)

            # 5. Prefunding: atomic check-and-reserve under the row lock. No intraday credit.
            pos = self._lock_position(cur, debit_id, req.currency)
            if pos["available_balance"] < amount:
                return reject(E.AM04_INSUFFICIENT)
            cur.execute("""UPDATE participant_positions
                           SET available_balance = available_balance - %s,
                               reserved_balance  = reserved_balance  + %s, updated_at = now()
                           WHERE participant_id = %s AND currency = %s""", (amount, amount, debit_id, req.currency))
            cur.execute("""UPDATE participant_daily_usage SET used_amount = used_amount + %s
                           WHERE participant_id = %s AND business_date = %s AND currency = %s""",
                        (amount, instr["participant_id"], usage["business_date"], req.currency))
            cur.execute("""INSERT INTO transfers (transfer_id, end_to_end_id, instructing_participant, debit_participant,
                               receiving_participant, credit_participant, amount, currency, payload_hash,
                               business_date, state)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'RESERVED')""",
                        (req.transfer_id, req.end_to_end_id, instr["participant_id"], debit_id,
                         recv["participant_id"], credit_id, amount, req.currency, req.payload_hash,
                         usage["business_date"]))
            return Outcome(req.transfer_id, "RESERVED")

        # A concurrent identical request loses the unique race and is retried into the replay path.
        return self._tx(work, retry_unique=True)

    # ------------------------------------------------------------------ dispatch / deadline
    def mark_forwarded(self, transfer_id: uuid.UUID) -> Outcome:
        """Call BEFORE handing pacs.008 to the receiver's egress queue: once a message may
        have left, the reservation can only be released on authoritative evidence."""
        def work(cur):
            t = self._lock_transfer(cur, transfer_id)
            if t["state"] != "RESERVED":
                if t["forwarded_at"] is not None:
                    return Outcome(transfer_id, t["state"], t["reason_code"], duplicate=True)
                raise E.IllegalTransition(f"{transfer_id}: cannot forward from {t['state']}")
            cur.execute("""UPDATE transfers SET state = 'FORWARDED_TO_RECEIVER', forwarded_at = now(),
                               response_deadline_at = now() + %s
                           WHERE transfer_id = %s""", (self._deadline, transfer_id))
            return Outcome(transfer_id, "FORWARDED_TO_RECEIVER")
        return self._tx(work)

    def mark_pending_inquiry(self, transfer_id: uuid.UUID) -> Outcome:
        """Deadline expiry: move to PENDING_INQUIRY and KEEP the hold (spec §3 stage 5)."""
        def work(cur):
            t = self._lock_transfer(cur, transfer_id)
            if t["state"] != "FORWARDED_TO_RECEIVER":
                if t["state"] in ("RESERVED",):
                    raise E.IllegalTransition(f"{transfer_id}: not forwarded yet")
                return Outcome(transfer_id, t["state"], t["reason_code"], duplicate=True)
            cur.execute("""UPDATE transfers SET state = 'PENDING_INQUIRY'
                           WHERE transfer_id = %s AND response_deadline_at <= now()
                           RETURNING state""", (transfer_id,))
            if cur.fetchone() is None:
                raise E.IllegalTransition(f"{transfer_id}: response deadline not reached")
            return Outcome(transfer_id, "PENDING_INQUIRY")
        return self._tx(work)

    # ------------------------------------------------------------------ settle
    def commit_settlement(self, transfer_id: uuid.UUID) -> Outcome:
        """Definitive receiver acceptance. One transaction: consume reservation, credit
        receiver, append balanced posting, record finality, enqueue confirmations."""
        def work(cur):
            t = self._lock_transfer(cur, transfer_id)
            if t["state"] == "SETTLED_FINAL":
                return Outcome(transfer_id, "SETTLED_FINAL", duplicate=True)
            if t["state"] in TERMINAL_STATES:
                raise E.TerminalConflict(transfer_id, t["state"], "SETTLED_FINAL")
            if t["state"] not in ("FORWARDED_TO_RECEIVER", "PENDING_INQUIRY"):
                raise E.IllegalTransition(f"{transfer_id}: cannot settle from {t['state']}")
            amt, ccy = t["amount"], t["currency"]
            for pid in sorted((t["debit_participant"], t["credit_participant"])):
                if self._lock_position(cur, pid, ccy) is None:
                    raise E.LedgerError(f"position missing for {pid}/{ccy}")
            cur.execute("""UPDATE participant_positions
                           SET prefund_balance = prefund_balance - %s, reserved_balance = reserved_balance - %s,
                               updated_at = now()
                           WHERE participant_id = %s AND currency = %s""", (amt, amt, t["debit_participant"], ccy))
            cur.execute("""UPDATE participant_positions
                           SET prefund_balance = prefund_balance + %s, available_balance = available_balance + %s,
                               updated_at = now()
                           WHERE participant_id = %s AND currency = %s""", (amt, amt, t["credit_participant"], ccy))
            cur.execute("""INSERT INTO ledger_postings (transfer_id, end_to_end_id, debit_participant, credit_participant,
                               amount, currency, posting_type)
                           VALUES (%s, %s, %s, %s, %s, %s, 'CREDIT_TRANSFER')""",
                        (transfer_id, t["end_to_end_id"], t["debit_participant"], t["credit_participant"], amt, ccy))
            cur.execute("UPDATE transfers SET state = 'SETTLED_FINAL', finalised_at = now() WHERE transfer_id = %s",
                        (transfer_id,))
            payload = {"transfer_id": str(transfer_id), "end_to_end_id": t["end_to_end_id"],
                       "amount": str(amt), "currency": ccy, "status": "SETTLED_FINAL"}
            for dest in {t["instructing_participant"], t["receiving_participant"]}:
                self._outbox(cur, transfer_id, dest, "SETTLEMENT_CONFIRMED", payload)
            return Outcome(transfer_id, "SETTLED_FINAL")
        return self._tx(work)

    # ------------------------------------------------------------------ release
    def release_reservation(self, transfer_id: uuid.UUID, evidence: str, *,
                            reason_code: Optional[str] = None, approvals: Sequence[str] = ()) -> Outcome:
        """Release a hold. Never on silence: evidence must be a definitive receiver rejection,
        proof the message was never dispatched, or a dual-controlled reconciliation decision."""
        if evidence not in RELEASE_RULES:
            raise ValueError(f"unknown release evidence {evidence!r}")
        approvers = sorted({a.strip() for a in approvals if a and a.strip()})
        if evidence == "DUAL_CONTROL_RECONCILIATION" and len(approvers) < 2:
            raise E.DualControlRequired("two distinct approvers are required")
        allowed_from, target = RELEASE_RULES[evidence]

        def work(cur):
            t = self._lock_transfer(cur, transfer_id)
            if t["state"] == target and t["release_evidence"] == evidence:
                return Outcome(transfer_id, target, t["reason_code"], duplicate=True)
            if t["state"] in TERMINAL_STATES:
                raise E.TerminalConflict(transfer_id, t["state"], target)
            if t["state"] not in allowed_from:
                raise E.IllegalTransition(f"{transfer_id}: {evidence} not valid from {t['state']}")
            amt, ccy = t["amount"], t["currency"]
            cur.execute("""SELECT 1 FROM participant_daily_usage
                           WHERE participant_id = %s AND business_date = %s AND currency = %s FOR UPDATE""",
                        (t["instructing_participant"], t["business_date"], ccy))
            self._lock_position(cur, t["debit_participant"], ccy)
            cur.execute("""UPDATE participant_positions
                           SET available_balance = available_balance + %s, reserved_balance = reserved_balance - %s,
                               updated_at = now()
                           WHERE participant_id = %s AND currency = %s""", (amt, amt, t["debit_participant"], ccy))
            cur.execute("""UPDATE participant_daily_usage SET used_amount = used_amount - %s
                           WHERE participant_id = %s AND business_date = %s AND currency = %s""",
                        (amt, t["instructing_participant"], t["business_date"], ccy))
            cur.execute("""UPDATE transfers SET state = %s, reason_code = %s, release_evidence = %s,
                               release_approvals = %s, finalised_at = now()
                           WHERE transfer_id = %s""",
                        (target, reason_code, evidence, approvers or None, transfer_id))
            self._outbox(cur, transfer_id, t["instructing_participant"], "TRANSFER_REJECTED",
                         {"transfer_id": str(transfer_id), "end_to_end_id": t["end_to_end_id"],
                          "status": target, "reason_code": reason_code})
            return Outcome(transfer_id, target, reason_code)
        return self._tx(work)

    # ------------------------------------------------------------------ liquidity
    def apply_liquidity_topup(self, participant_id: str, amount, *, reference_id: uuid.UUID,
                              external_ref: str, currency: str = "GHS") -> Outcome:
        """Credit prefunding after the RTGS transfer into the settlement account is CONFIRMED.
        Production callers must sit behind DualControl and RTGS confirmation (not in this module)."""
        return self._liquidity(participant_id, parse_amount(amount), reference_id, external_ref, currency, topup=True)

    def apply_liquidity_sweep(self, participant_id: str, amount, *, reference_id: uuid.UUID,
                              external_ref: str, currency: str = "GHS") -> Outcome:
        return self._liquidity(participant_id, parse_amount(amount), reference_id, external_ref, currency, topup=False)

    def _liquidity(self, pid, amount, ref, ext, ccy, *, topup: bool) -> Outcome:
        ptype = "LIQUIDITY_TOPUP" if topup else "LIQUIDITY_SWEEP"
        debit, credit = (self._system, pid) if topup else (pid, self._system)

        def work(cur):
            cur.execute("SELECT * FROM ledger_postings WHERE transfer_id = %s AND posting_type = %s", (ref, ptype))
            prior = cur.fetchone()
            if prior:
                if (prior["debit_participant"], prior["credit_participant"], prior["amount"], prior["currency"]) != (debit, credit, amount, ccy):
                    raise E.IdempotencyConflict(f"liquidity reference {ref} reused with different content")
                return Outcome(ref, "SETTLED_FINAL", duplicate=True)
            pos = self._lock_position(cur, pid, ccy)
            if pos is None:
                raise E.LedgerError(f"no {ccy} position for {pid}")
            if not topup and pos["available_balance"] < amount:
                return Outcome(ref, "REJECTED", E.AM04_INSUFFICIENT, persisted=False)
            sign = 1 if topup else -1
            cur.execute("""UPDATE participant_positions
                           SET prefund_balance = prefund_balance + %s, available_balance = available_balance + %s,
                               updated_at = now()
                           WHERE participant_id = %s AND currency = %s""", (sign * amount, sign * amount, pid, ccy))
            cur.execute("""INSERT INTO ledger_postings (transfer_id, end_to_end_id, debit_participant, credit_participant,
                               amount, currency, posting_type) VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                        (ref, ext, debit, credit, amount, ccy, ptype))
            return Outcome(ref, "SETTLED_FINAL")
        return self._tx(work, retry_unique=True)

    # ------------------------------------------------------------------ reads
    def get_transfer(self, transfer_id: uuid.UUID) -> Optional[dict]:
        """Authoritative current state (backs pacs.028 status inquiry)."""
        return self._tx(lambda cur: cur.execute("SELECT * FROM transfers WHERE transfer_id = %s",
                                                (transfer_id,)).fetchone())

    def aging_holds(self, older_than: timedelta) -> list[dict]:
        """PENDING_INQUIRY holds past their deadline by more than `older_than`, for escalation."""
        return self._tx(lambda cur: cur.execute(
            """SELECT transfer_id, instructing_participant, receiving_participant, amount, currency,
                      response_deadline_at FROM transfers
               WHERE state = 'PENDING_INQUIRY' AND response_deadline_at < now() - %s
               ORDER BY response_deadline_at""", (older_than,)).fetchall())
