"""ELEPAY IPN positions ledger (spec Task 2, extended).

The clearing engine is the only caller (Invariant: sole writer of positions). Every public
method runs in exactly one database transaction and is safe to retry: replays return the
original durable outcome, and a conflicting replay raises instead of mutating anything.

Lock order, used everywhere to rule out deadlock cycles:
    transfer row -> daily-usage row -> position rows (sorted) -> sub-account rows (sorted)
The hash chain is NOT extended inside settlement transactions; see ChainSealer.

Sponsor sub-accounts: a SPONSORED participant spends from its own carve-out of the
sponsor's position. A sponsor (any participant with sub-accounts under it) may only spend
its free liquidity: available - SUM(sub-account available).
"""
from __future__ import annotations

import json
import random
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Callable, Optional, Sequence, TypeVar

from psycopg import errors as pgerr
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from packages.elepay_governance import DualControl

from . import errors as E
from .errors import Outcome
from .money import SCALE, parse_amount

T = TypeVar("T")

OPEN_STATES = ("RESERVED", "HELD_FOR_REVIEW", "FORWARDED_TO_RECEIVER", "PENDING_INQUIRY")
TERMINAL_STATES = ("SETTLED_FINAL", "REJECTED_BY_RECEIVER", "REJECTED", "RELEASED")
CAN_SEND = ("ACTIVE", "THROTTLED")                    # QUARANTINED/SUSPENDED: no new outbound (spec §7)
CAN_RECEIVE = ("ACTIVE", "THROTTLED", "QUARANTINED")  # quarantine stops outbound only
CAN_RETURN = ("ACTIVE", "THROTTLED", "QUARANTINED")   # returns are remediation; allowed while quarantined
SETTLING_TIERS = ("DIRECT", "SPONSORED", "BRIDGE")
SUB_ACCOUNT_CHANGE = "SUB_ACCOUNT_ALLOCATION"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_E2E = re.compile(r"^[\x21-\x7e]{1,64}$")  # printable ASCII; column is VARCHAR(64), ISO EndToEndId is Max35Text
_ACCRA_DATE = "(now() AT TIME ZONE 'Africa/Accra')::date"

RELEASE_RULES = {
    # evidence                       -> (allowed from states, resulting state)
    "RECEIVER_REJECTION":            (("FORWARDED_TO_RECEIVER", "PENDING_INQUIRY"), "REJECTED_BY_RECEIVER"),
    "NOT_DISPATCHED":                (("RESERVED",), "RELEASED"),
    "DUAL_CONTROL_RECONCILIATION":   (("PENDING_INQUIRY",), "RELEASED"),
    "FRAUD_REVIEW_REJECTED":         (("HELD_FOR_REVIEW",), "RELEASED"),
    "FRAUD_HOLD_EXPIRED":            (("HELD_FOR_REVIEW",), "RELEASED"),
}
DEFAULT_MAX_HOLD = timedelta(minutes=30)   # used when a bank has set no policy; an expired hold is released
SCHEME_MAX_HOLD = timedelta(hours=72)      # outer limit no hold may pass (rulebook to confirm; DB enforces)


def make_pool(conninfo: str, *, min_size: int = 2, max_size: int = 20,
              lock_timeout_ms: int = 2000, statement_timeout_ms: int = 5000) -> ConnectionPool:
    options = (f"-c search_path=ipn -c lock_timeout={lock_timeout_ms} "
               f"-c statement_timeout={statement_timeout_ms} -c TimeZone=UTC")
    return ConnectionPool(conninfo, min_size=min_size, max_size=max_size, open=True,
                          kwargs={"autocommit": True, "options": options})


def compute_fee(base: Decimal, schedule: dict) -> Decimal:
    """fee = fixed + base * bps / 10,000, clamped to [min, max], banker's rounding to 4 dp."""
    fee = schedule["fixed_fee"] + base * schedule["rate_bps"] / Decimal(10000)
    fee = max(fee, schedule["min_fee"])
    if schedule["max_fee"] is not None:
        fee = min(fee, schedule["max_fee"])
    return fee.quantize(SCALE, rounding=ROUND_HALF_EVEN)


@dataclass(frozen=True)
class ReserveRequest:
    transfer_id: uuid.UUID
    end_to_end_id: str
    instructing_participant: str
    receiving_participant: str
    amount: Decimal | str
    payload_hash: str           # SHA-256 hex of the canonicalised pacs.008 business payload
    currency: str = "GHS"


@dataclass(frozen=True)
class ReturnRequest:
    return_id: uuid.UUID
    original_transfer_id: uuid.UUID
    return_end_to_end_id: str
    instructing_participant: str     # must be the original receiving participant
    amount: Decimal | str
    reason_code: str
    payload_hash: str


def _validate_ref(e2e: str, payload_hash: str) -> None:
    if not _HEX64.match(payload_hash):
        raise ValueError("payload_hash must be lowercase SHA-256 hex")
    if not _E2E.match(e2e):
        raise ValueError("end-to-end reference must be 1-64 printable ASCII characters")


class PositionsLedger:
    def __init__(self, pool: ConnectionPool, *, system_participant: str = "IPN-SETTLEMENT",
                 response_deadline: timedelta = timedelta(milliseconds=3000), max_retries: int = 8):
        self._pool = pool
        self._system = system_participant
        self._deadline = response_deadline
        self._max_retries = max_retries

    # ------------------------------------------------------------------ plumbing
    def _tx(self, work: Callable, *, retry_unique: bool = False) -> T:
        # A lock timeout rolls the whole transaction back, so it is as safe to retry as a deadlock.
        retryable: tuple = (pgerr.DeadlockDetected, pgerr.SerializationFailure, pgerr.LockNotAvailable)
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
    def _lock_sub(cur, sponsored_id: str, currency: str) -> Optional[dict]:
        cur.execute("SELECT * FROM sponsor_sub_accounts WHERE sponsored_id = %s AND currency = %s FOR UPDATE",
                    (sponsored_id, currency))
        return cur.fetchone()

    @staticmethod
    def _sub_available_total(cur, sponsor_id: str, currency: str) -> Decimal:
        cur.execute("SELECT COALESCE(SUM(available_balance), 0) AS s FROM sponsor_sub_accounts "
                    "WHERE sponsor_id = %s AND currency = %s", (sponsor_id, currency))
        return cur.fetchone()["s"]

    def _spendable(self, cur, account_id: str, spender_id: str, currency: str, pos: dict) -> Decimal:
        """Liquidity the spender may use. Caller holds the account's position lock (and the
        spender's sub-account lock when spender != account)."""
        if spender_id != account_id:
            sub = self._lock_sub(cur, spender_id, currency)
            return min(sub["available_balance"], pos["available_balance"]) if sub else Decimal(0)
        return pos["available_balance"] - self._sub_available_total(cur, account_id, currency)

    @staticmethod
    def _sub_move(cur, sponsored_id: str, currency: str, *, d_available: Decimal = Decimal(0),
                  d_reserved: Decimal = Decimal(0), movement: Optional[str] = None,
                  amount: Optional[Decimal] = None, reference_id: Optional[uuid.UUID] = None) -> None:
        cur.execute("""UPDATE sponsor_sub_accounts SET available_balance = available_balance + %s,
                           reserved_balance = reserved_balance + %s, updated_at = now()
                       WHERE sponsored_id = %s AND currency = %s""", (d_available, d_reserved, sponsored_id, currency))
        if cur.rowcount != 1:
            raise E.LedgerError(f"sub-account missing for {sponsored_id}/{currency}")
        if movement:
            cur.execute("""INSERT INTO sub_account_movements (sponsored_id, currency, movement_type, amount, reference_id)
                           VALUES (%s, %s, %s, %s, %s)""", (sponsored_id, currency, movement, amount, reference_id))

    @staticmethod
    def _outbox(cur, aggregate_id, destination: str, event_type: str, payload: dict) -> None:
        cur.execute("INSERT INTO outbox (aggregate_id, destination, event_type, payload) VALUES (%s, %s, %s, %s)",
                    (aggregate_id, destination, event_type, json.dumps(payload, default=str)))

    @staticmethod
    def _accrue_fee(cur, participant_id: str, event_type: str, reference_id: uuid.UUID,
                    base: Decimal, currency: str) -> Optional[Decimal]:
        """Neutral pricing: everyone starts from the same published default for their tier; a
        negotiated agreement can only lower it. The participant pays min(agreement, default),
        so lowering the published rate automatically benefits holders of older agreements."""
        cur.execute("""SELECT s.* FROM fee_schedule s JOIN participants p ON p.tier = s.tier
                       WHERE p.participant_id = %s AND s.event_type = %s AND s.currency = %s
                         AND s.effective_from <= now()
                       ORDER BY s.effective_from DESC LIMIT 1""", (participant_id, event_type, currency))
        sched = cur.fetchone()
        if sched is None:
            return None
        default_fee = compute_fee(base, sched)
        fee, agreement_id = default_fee, None
        cur.execute("""SELECT * FROM fee_agreements
                       WHERE participant_id = %s AND event_type = %s AND currency = %s
                         AND effective_from <= now() AND (effective_to IS NULL OR effective_to > now())
                       ORDER BY effective_from DESC LIMIT 1""", (participant_id, event_type, currency))
        agreement = cur.fetchone()
        if agreement is not None:
            negotiated = compute_fee(base, agreement)
            if negotiated < default_fee:
                fee, agreement_id = negotiated, agreement["agreement_id"]
        cur.execute(f"""INSERT INTO fee_entries (participant_id, event_type, reference_id, fee_code, schedule_effective_from,
                            base_amount, fee_amount, currency, business_date, default_fee, agreement_id)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, {_ACCRA_DATE}, %s, %s)
                        ON CONFLICT ON CONSTRAINT fee_once_per_event DO NOTHING""",
                    (participant_id, event_type, reference_id, sched["fee_code"], sched["effective_from"],
                     base, fee, currency, default_fee, agreement_id))
        return fee

    # ------------------------------------------------------------------ shared money movements
    def _reserve_funds(self, cur, instr: dict, debit_id: str, amount: Decimal, ccy: str):
        """Daily-limit check and check-and-reserve of prefunding, under row locks. Returns
        (reject_code or None, business_date). Used by transfers and Ghana Card claims."""
        cur.execute(f"""INSERT INTO participant_daily_usage (participant_id, business_date, currency)
                        VALUES (%s, {_ACCRA_DATE}, %s) ON CONFLICT DO NOTHING""", (instr["participant_id"], ccy))
        cur.execute(f"""SELECT used_amount, business_date FROM participant_daily_usage
                        WHERE participant_id = %s AND currency = %s AND business_date = {_ACCRA_DATE}
                        FOR UPDATE""", (instr["participant_id"], ccy))
        usage = cur.fetchone()
        if usage["used_amount"] + amount > instr["daily_limit"]:
            return E.AM14_DAILY_LIMIT, usage["business_date"]
        pos = self._lock_position(cur, debit_id, ccy)
        if pos is None or self._spendable(cur, debit_id, instr["participant_id"], ccy, pos) < amount:
            return E.AM04_INSUFFICIENT, usage["business_date"]
        cur.execute("""UPDATE participant_positions
                       SET available_balance = available_balance - %s,
                           reserved_balance  = reserved_balance  + %s, updated_at = now()
                       WHERE participant_id = %s AND currency = %s""", (amount, amount, debit_id, ccy))
        if instr["participant_id"] != debit_id:
            self._sub_move(cur, instr["participant_id"], ccy, d_available=-amount, d_reserved=amount)
        cur.execute("""UPDATE participant_daily_usage SET used_amount = used_amount + %s
                       WHERE participant_id = %s AND business_date = %s AND currency = %s""",
                    (amount, instr["participant_id"], usage["business_date"], ccy))
        return None, usage["business_date"]

    def _release_funds(self, cur, instructing: str, debit_id: str, amount: Decimal, ccy: str, business_date) -> None:
        """Return reserved funds to available and give back daily usage."""
        cur.execute("""SELECT 1 FROM participant_daily_usage
                       WHERE participant_id = %s AND business_date = %s AND currency = %s FOR UPDATE""",
                    (instructing, business_date, ccy))
        self._lock_position(cur, debit_id, ccy)
        cur.execute("""UPDATE participant_positions
                       SET available_balance = available_balance + %s, reserved_balance = reserved_balance - %s,
                           updated_at = now()
                       WHERE participant_id = %s AND currency = %s""", (amount, amount, debit_id, ccy))
        if instructing != debit_id:
            self._lock_sub(cur, instructing, ccy)
            self._sub_move(cur, instructing, ccy, d_available=amount, d_reserved=-amount)
        cur.execute("""UPDATE participant_daily_usage SET used_amount = used_amount - %s
                       WHERE participant_id = %s AND business_date = %s AND currency = %s""",
                    (amount, instructing, business_date, ccy))

    def _settle_locked(self, cur, t: dict) -> Outcome:
        """Consume the reservation, credit the receiver, post, accrue the fee, record finality.
        Caller holds the transfer row lock and has validated the state."""
        transfer_id, amt, ccy = t["transfer_id"], t["amount"], t["currency"]
        for pid in sorted((t["debit_participant"], t["credit_participant"])):
            if self._lock_position(cur, pid, ccy) is None:
                raise E.LedgerError(f"position missing for {pid}/{ccy}")
        subs = sorted({p for p, acct in ((t["instructing_participant"], t["debit_participant"]),
                                         (t["receiving_participant"], t["credit_participant"])) if p != acct})
        for sp in subs:
            self._lock_sub(cur, sp, ccy)
        cur.execute("""UPDATE participant_positions
                       SET prefund_balance = prefund_balance - %s, reserved_balance = reserved_balance - %s,
                           updated_at = now()
                       WHERE participant_id = %s AND currency = %s""", (amt, amt, t["debit_participant"], ccy))
        cur.execute("""UPDATE participant_positions
                       SET prefund_balance = prefund_balance + %s, available_balance = available_balance + %s,
                           updated_at = now()
                       WHERE participant_id = %s AND currency = %s""", (amt, amt, t["credit_participant"], ccy))
        if t["instructing_participant"] != t["debit_participant"]:
            self._sub_move(cur, t["instructing_participant"], ccy, d_reserved=-amt,
                           movement="TRANSFER_OUT", amount=amt, reference_id=transfer_id)
        if t["receiving_participant"] != t["credit_participant"]:
            self._sub_move(cur, t["receiving_participant"], ccy, d_available=amt,
                           movement="TRANSFER_IN", amount=amt, reference_id=transfer_id)
        cur.execute("""INSERT INTO ledger_postings (transfer_id, end_to_end_id, debit_participant, credit_participant,
                           amount, currency, posting_type)
                       VALUES (%s, %s, %s, %s, %s, %s, 'CREDIT_TRANSFER')""",
                    (transfer_id, t["end_to_end_id"], t["debit_participant"], t["credit_participant"], amt, ccy))
        cur.execute("UPDATE transfers SET state = 'SETTLED_FINAL', finalised_at = now() WHERE transfer_id = %s",
                    (transfer_id,))
        self._accrue_fee(cur, t["instructing_participant"], "CREDIT_TRANSFER", transfer_id, amt, ccy)
        payload = {"transfer_id": str(transfer_id), "end_to_end_id": t["end_to_end_id"],
                   "amount": str(amt), "currency": ccy, "status": "SETTLED_FINAL"}
        for dest in {t["instructing_participant"], t["receiving_participant"]}:
            self._outbox(cur, transfer_id, dest, "SETTLEMENT_CONFIRMED", payload)
        return Outcome(transfer_id, "SETTLED_FINAL")

    # ------------------------------------------------------------------ reserve
    def reserve_position(self, req: ReserveRequest, *, on_reserved: Optional[Callable] = None) -> Outcome:
        """`on_reserved(cur)` runs in the same transaction right after a successful reservation
        (used to record the Ghana Card route a Direct-to-ID transfer took)."""
        amount = parse_amount(req.amount)
        _validate_ref(req.end_to_end_id, req.payload_hash)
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
                f = found[0]
                if (len(found) == 1 and f["transfer_id"] == req.transfer_id
                        and f["instructing_participant"] == req.instructing_participant
                        and f["end_to_end_id"] == req.end_to_end_id and f["payload_hash"] == req.payload_hash):
                    return Outcome(req.transfer_id, f["state"], f["reason_code"], duplicate=True)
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
                cur.execute(f"""INSERT INTO transfers (transfer_id, end_to_end_id, instructing_participant, debit_participant,
                                    receiving_participant, credit_participant, amount, currency, payload_hash,
                                    business_date, state, reason_code, finalised_at)
                                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,{_ACCRA_DATE},'REJECTED',%s, now())""",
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
            if recv["tier"] == "SPONSORED":
                cur.execute("SELECT 1 FROM sponsor_sub_accounts WHERE sponsored_id = %s AND currency = %s",
                            (recv["participant_id"], req.currency))
                if cur.fetchone() is None:
                    return reject(E.AM03_CURRENCY)

            # 4-5. Daily limit and prefunding (usage row before position row: global lock order).
            code, business_date = self._reserve_funds(cur, instr, debit_id, amount, req.currency)
            if code:
                return reject(code)
            cur.execute("""INSERT INTO transfers (transfer_id, end_to_end_id, instructing_participant, debit_participant,
                               receiving_participant, credit_participant, amount, currency, payload_hash,
                               business_date, state)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'RESERVED')""",
                        (req.transfer_id, req.end_to_end_id, instr["participant_id"], debit_id,
                         recv["participant_id"], credit_id, amount, req.currency, req.payload_hash,
                         business_date))
            if on_reserved is not None:
                on_reserved(cur)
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
                if t["state"] == "RESERVED":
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
        receiver, append balanced posting, accrue fee, record finality, enqueue confirmations."""
        def work(cur):
            t = self._lock_transfer(cur, transfer_id)
            if t["state"] == "SETTLED_FINAL":
                return Outcome(transfer_id, "SETTLED_FINAL", duplicate=True)
            if t["state"] in TERMINAL_STATES:
                raise E.TerminalConflict(transfer_id, t["state"], "SETTLED_FINAL")
            if t["state"] not in ("FORWARDED_TO_RECEIVER", "PENDING_INQUIRY"):
                raise E.IllegalTransition(f"{transfer_id}: cannot settle from {t['state']}")
            return self._settle_locked(cur, t)
        return self._tx(work)

    # ------------------------------------------------------------------ release
    def release_reservation(self, transfer_id: uuid.UUID, evidence: str, *,
                            reason_code: Optional[str] = None, approvals: Sequence[str] = ()) -> Outcome:
        """Release a hold. Never on silence: evidence must be a definitive receiver rejection,
        proof the message was never dispatched, or a dual-controlled reconciliation decision."""
        if evidence not in RELEASE_RULES or evidence.startswith("FRAUD_"):
            raise ValueError(f"unknown release evidence {evidence!r} (fraud holds use review_hold / expire_holds)")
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
            return self._release_locked(cur, t, target, evidence, reason_code, approvers)
        return self._tx(work)

    def _release_locked(self, cur, t: dict, target: str, evidence: str, reason_code: Optional[str],
                        approvers: Sequence[str], reviewer: Optional[str] = None) -> Outcome:
        """Return a hold to the sender. Caller holds the transfer row lock."""
        transfer_id = t["transfer_id"]
        self._release_funds(cur, t["instructing_participant"], t["debit_participant"], t["amount"], t["currency"],
                            t["business_date"])
        cur.execute("""UPDATE transfers SET state = %s, reason_code = %s, release_evidence = %s,
                           release_approvals = %s, reviewed_by = COALESCE(%s, reviewed_by), finalised_at = now()
                       WHERE transfer_id = %s""",
                    (target, reason_code, evidence, list(approvers) or None, reviewer, transfer_id))
        self._outbox(cur, transfer_id, t["instructing_participant"], "TRANSFER_REJECTED",
                     {"transfer_id": str(transfer_id), "end_to_end_id": t["end_to_end_id"],
                      "status": target, "reason_code": reason_code})
        return Outcome(transfer_id, target, reason_code)

    # ------------------------------------------------------------------ fraud cooling-off holds
    # The SENDING participant has the final say on holds on its own outbound payments: its
    # default hold time, extending or shortening, placing, approving and rejecting. The switch
    # places score-driven holds and its fraud desk may decide too, but a bank's decision
    # overrides the switch default. Outer limit: SCHEME_MAX_HOLD from when the hold started.

    def _authority(self, t: dict, participant_id: Optional[str]) -> str:
        """'SWITCH' for the IPN fraud desk, else the participant, which must be the sender
        (or its settling sponsor). Any other bank has no authority over this payment."""
        if participant_id is None:
            return "SWITCH"
        if participant_id not in (t["instructing_participant"], t["debit_participant"]):
            raise E.HoldAuthorityError(f"{participant_id} has no authority over {t['transfer_id']}")
        return participant_id

    @staticmethod
    def _hold_action(cur, t: dict, authority: str, actor: str, action: str, old_exp, new_exp, reason) -> None:
        cur.execute("""INSERT INTO hold_actions (transfer_id, authority, actor, action, old_expires_at, new_expires_at, reason)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                    (t["transfer_id"], authority, actor, action, old_exp, new_exp, (reason or "")[:128] or None))

    @staticmethod
    def _policy(cur, participant_id: str) -> tuple[timedelta, timedelta]:
        cur.execute("""SELECT default_hold_s, max_hold_s FROM hold_policies WHERE participant_id = %s
                       ORDER BY policy_id DESC LIMIT 1""", (participant_id,))
        row = cur.fetchone()
        if row is None:
            return DEFAULT_MAX_HOLD, SCHEME_MAX_HOLD
        return timedelta(seconds=row["default_hold_s"]), timedelta(seconds=row["max_hold_s"])

    def set_hold_policy(self, participant_id: str, *, default_hold: timedelta, max_hold: timedelta, set_by: str) -> None:
        """The bank's own hold policy for its outbound payments (within 1 minute .. 72 hours)."""
        lo = timedelta(minutes=1)
        if not (lo <= default_hold <= max_hold <= SCHEME_MAX_HOLD) or not set_by.strip():
            raise ValueError(f"need 1 min <= default <= max <= {SCHEME_MAX_HOLD}, and a named setter")
        self._tx(lambda cur: cur.execute(
            """INSERT INTO hold_policies (participant_id, default_hold_s, max_hold_s, set_by) VALUES (%s, %s, %s, %s)""",
            (participant_id, int(default_hold.total_seconds()), int(max_hold.total_seconds()), set_by.strip())))

    def hold_for_review(self, transfer_id: uuid.UUID, reason: str, *, max_hold: Optional[timedelta] = None,
                        participant_id: Optional[str] = None, actor: str = "fraud-hub") -> Outcome:
        """Hold BEFORE dispatch: funds stay reserved, nothing is sent. Placed by the switch
        (score-driven) or by the sending bank itself. Duration defaults to the sending bank's
        own policy; distinct from PENDING_INQUIRY (sent, no answer)."""
        if not reason:
            raise ValueError("a hold needs a reason")
        def work(cur):
            t = self._lock_transfer(cur, transfer_id)
            authority = self._authority(t, participant_id)
            if t["state"] == "HELD_FOR_REVIEW":
                return Outcome(transfer_id, "HELD_FOR_REVIEW", duplicate=True)
            if t["state"] != "RESERVED":
                raise E.IllegalTransition(f"{transfer_id}: only a reserved, undispatched transfer can be held")
            default, cap = self._policy(cur, t["instructing_participant"])
            duration = min(max_hold or default, cap, SCHEME_MAX_HOLD)
            if duration <= timedelta(0):
                raise ValueError("hold duration must be positive")
            cur.execute("""UPDATE transfers SET state = 'HELD_FOR_REVIEW', hold_reason = %s, hold_started_at = now(),
                               hold_expires_at = now() + %s, hold_placed_by = %s
                           WHERE transfer_id = %s RETURNING hold_expires_at""",
                        (reason[:128], duration, authority, transfer_id))
            exp = cur.fetchone()["hold_expires_at"]
            self._hold_action(cur, t, authority, actor, "PLACE", None, exp, reason)
            self._outbox(cur, transfer_id, t["instructing_participant"], "TRANSFER_HELD_FOR_REVIEW",
                         {"transfer_id": str(transfer_id), "end_to_end_id": t["end_to_end_id"], "reason": reason[:128],
                          "placed_by": authority, "expires_at": exp.isoformat(),
                          "you_may": ["APPROVE", "REJECT", "EXTEND", "SHORTEN"]})
            return Outcome(transfer_id, "HELD_FOR_REVIEW")
        return self._tx(work)

    def adjust_hold(self, transfer_id: uuid.UUID, *, participant_id: str, actor: str, expires_in: timedelta,
                    reason: str) -> datetime:
        """The sending bank overturns the hold time: a new expiry `expires_in` from now, longer
        or shorter, up to its own max and never past SCHEME_MAX_HOLD from the hold's start."""
        if expires_in <= timedelta(0) or not actor.strip():
            raise ValueError("expires_in must be positive (use review_hold to end a hold now), with a named actor")
        def work(cur):
            t = self._lock_transfer(cur, transfer_id)
            authority = self._authority(t, participant_id)
            if t["state"] != "HELD_FOR_REVIEW":
                raise E.IllegalTransition(f"{transfer_id}: not held (state {t['state']})")
            _, cap = self._policy(cur, t["instructing_participant"])
            ceiling = t["hold_started_at"] + min(cap, SCHEME_MAX_HOLD)
            cur.execute("SELECT now() + %s AS want", (expires_in,))
            want = cur.fetchone()["want"]
            if want > ceiling:
                raise E.HoldLimitExceeded(f"new expiry {want.isoformat()} is past the limit {ceiling.isoformat()}")
            cur.execute("UPDATE transfers SET hold_expires_at = %s WHERE transfer_id = %s", (want, transfer_id))
            action = "EXTEND" if want > t["hold_expires_at"] else "SHORTEN"
            self._hold_action(cur, t, authority, actor.strip(), action, t["hold_expires_at"], want, reason)
            return want
        return self._tx(work)

    def review_hold(self, transfer_id: uuid.UUID, decision: str, reviewer: str, reason_code: str = "FRAD", *,
                    participant_id: Optional[str] = None) -> Outcome:
        """APPROVE returns the transfer to RESERVED (the caller then forwards it); REJECT releases
        the funds to the sender. `participant_id` = the sending bank deciding with its own
        authority; None = the IPN fraud desk. Nothing was dispatched, so release is always safe."""
        if decision not in ("APPROVE", "REJECT") or not reviewer.strip():
            raise ValueError("decision must be APPROVE or REJECT, with a named reviewer")
        def work(cur):
            t = self._lock_transfer(cur, transfer_id)
            authority = self._authority(t, participant_id)
            who = f"{authority}:{reviewer.strip()}"[:64]
            if t["state"] != "HELD_FOR_REVIEW":
                if decision == "REJECT" and t["release_evidence"] == "FRAUD_REVIEW_REJECTED":
                    return Outcome(transfer_id, t["state"], t["reason_code"], duplicate=True)
                if decision == "APPROVE" and t["reviewed_by"] and t["state"] != "RELEASED":
                    return Outcome(transfer_id, t["state"], duplicate=True)
                raise E.IllegalTransition(f"{transfer_id}: not held for review (state {t['state']})")
            cur.execute("SELECT now() >= %s AS expired", (t["hold_expires_at"],))
            if cur.fetchone()["expired"]:
                self._hold_action(cur, t, authority, reviewer.strip(), "EXPIRE", t["hold_expires_at"], None, "late decision")
                return self._release_locked(cur, t, "RELEASED", "FRAUD_HOLD_EXPIRED", reason_code, (), who)
            self._hold_action(cur, t, authority, reviewer.strip(), decision, t["hold_expires_at"], None, reason_code)
            if decision == "APPROVE":
                cur.execute("UPDATE transfers SET state = 'RESERVED', reviewed_by = %s WHERE transfer_id = %s",
                            (who, transfer_id))
                return Outcome(transfer_id, "RESERVED")
            return self._release_locked(cur, t, "RELEASED", "FRAUD_REVIEW_REJECTED", reason_code, (), who)
        return self._tx(work)

    def expire_holds(self, limit: int = 500) -> int:
        """Release every hold past its expiry. Fail closed: an unreviewed payment is never sent."""
        def work(cur):
            cur.execute("""SELECT transfer_id FROM transfers WHERE state = 'HELD_FOR_REVIEW' AND hold_expires_at <= now()
                           ORDER BY hold_expires_at LIMIT %s FOR UPDATE SKIP LOCKED""", (limit,))
            ids = [r["transfer_id"] for r in cur.fetchall()]
            for tid in ids:
                t = self._lock_transfer(cur, tid)
                self._hold_action(cur, t, "SWITCH", "expiry-job", "EXPIRE", t["hold_expires_at"], None, "hold expired")
                self._release_locked(cur, t, "RELEASED", "FRAUD_HOLD_EXPIRED", "FRAD", ())
            return len(ids)
        return self._tx(work)

    # ------------------------------------------------------------------ returns (pacs.004)
    def execute_return(self, req: ReturnRequest) -> Outcome:
        """Return all or part of a settled transfer: debit the original receiver, credit the
        original sender, settle immediately. Cumulative returns never exceed the original."""
        amount = parse_amount(req.amount)
        _validate_ref(req.return_end_to_end_id, req.payload_hash)
        if not re.fullmatch(r"[A-Z0-9]{4}", req.reason_code):
            raise ValueError("reason_code must be a 4-character ISO code")

        def work(cur):
            cur.execute("""SELECT * FROM transfer_returns
                           WHERE return_id = %s OR (instructing_participant = %s AND return_end_to_end_id = %s)""",
                        (req.return_id, req.instructing_participant, req.return_end_to_end_id))
            prior = cur.fetchall()
            if prior:
                p = prior[0]
                if (len(prior) == 1 and p["return_id"] == req.return_id and p["payload_hash"] == req.payload_hash
                        and p["original_transfer_id"] == req.original_transfer_id):
                    return Outcome(req.return_id, "SETTLED_FINAL", duplicate=True)
                raise E.IdempotencyConflict(f"return reference reused: {req.return_end_to_end_id}")

            t = self._lock_transfer(cur, req.original_transfer_id)
            if t["state"] != "SETTLED_FINAL":
                return Outcome(req.return_id, "REJECTED", E.AG01_FORBIDDEN, persisted=False)
            if req.instructing_participant != t["receiving_participant"]:
                return Outcome(req.return_id, "REJECTED", E.AG01_FORBIDDEN, persisted=False)
            cur.execute("SELECT status FROM participants WHERE participant_id = %s", (req.instructing_participant,))
            if cur.fetchone()["status"] not in CAN_RETURN:
                return Outcome(req.return_id, "REJECTED", E.AG01_FORBIDDEN, persisted=False)
            cur.execute("SELECT COALESCE(SUM(amount), 0) AS s FROM transfer_returns WHERE original_transfer_id = %s",
                        (t["transfer_id"],))
            if cur.fetchone()["s"] + amount > t["amount"]:
                return Outcome(req.return_id, "REJECTED", E.AM09_WRONG_AMOUNT, persisted=False)

            ccy = t["currency"]
            debit_id, credit_id = t["credit_participant"], t["debit_participant"]
            returner, beneficiary = t["receiving_participant"], t["instructing_participant"]
            locked = {pid: self._lock_position(cur, pid, ccy) for pid in sorted((debit_id, credit_id))}
            if self._spendable(cur, debit_id, returner, ccy, locked[debit_id]) < amount:
                return Outcome(req.return_id, "REJECTED", E.AM04_INSUFFICIENT, persisted=False)
            if beneficiary != credit_id:
                self._lock_sub(cur, beneficiary, ccy)
            cur.execute("""UPDATE participant_positions SET prefund_balance = prefund_balance - %s,
                               available_balance = available_balance - %s, updated_at = now()
                           WHERE participant_id = %s AND currency = %s""", (amount, amount, debit_id, ccy))
            cur.execute("""UPDATE participant_positions SET prefund_balance = prefund_balance + %s,
                               available_balance = available_balance + %s, updated_at = now()
                           WHERE participant_id = %s AND currency = %s""", (amount, amount, credit_id, ccy))
            if returner != debit_id:
                self._sub_move(cur, returner, ccy, d_available=-amount, movement="RETURN_OUT",
                               amount=amount, reference_id=req.return_id)
            if beneficiary != credit_id:
                self._sub_move(cur, beneficiary, ccy, d_available=amount, movement="RETURN_IN",
                               amount=amount, reference_id=req.return_id)
            cur.execute("""INSERT INTO transfer_returns (return_id, original_transfer_id, return_end_to_end_id,
                               instructing_participant, debit_participant, credit_participant, amount, currency,
                               reason_code, payload_hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                        (req.return_id, t["transfer_id"], req.return_end_to_end_id, returner, debit_id, credit_id,
                         amount, ccy, req.reason_code, req.payload_hash))
            cur.execute("""INSERT INTO ledger_postings (transfer_id, end_to_end_id, debit_participant, credit_participant,
                               amount, currency, posting_type) VALUES (%s, %s, %s, %s, %s, %s, 'RETURN')""",
                        (req.return_id, req.return_end_to_end_id, debit_id, credit_id, amount, ccy))
            self._accrue_fee(cur, returner, "RETURN", req.return_id, amount, ccy)
            self._outbox(cur, req.return_id, beneficiary, "RETURN_RECEIVED",
                         {"return_id": str(req.return_id), "original_transfer_id": str(t["transfer_id"]),
                          "amount": str(amount), "currency": ccy, "reason_code": req.reason_code})
            return Outcome(req.return_id, "SETTLED_FINAL")
        return self._tx(work, retry_unique=True)

    # ------------------------------------------------------------------ sponsor sub-accounts
    def open_sub_account(self, sponsored_id: str, currency: str = "GHS") -> None:
        def work(cur):
            cur.execute("SELECT tier, sponsor_id FROM participants WHERE participant_id = %s", (sponsored_id,))
            p = cur.fetchone()
            if p is None or p["tier"] != "SPONSORED":
                raise E.LedgerError(f"{sponsored_id} is not a sponsored participant")
            cur.execute("""INSERT INTO sponsor_sub_accounts (sponsored_id, sponsor_id, currency) VALUES (%s, %s, %s)
                           ON CONFLICT DO NOTHING""", (sponsored_id, p["sponsor_id"], currency))
        self._tx(work)

    def request_sub_account_change(self, dc: DualControl, sponsored_id: str, direction: str, amount,
                                   requested_by: str, currency: str = "GHS") -> uuid.UUID:
        if direction not in ("ALLOCATE", "DEALLOCATE"):
            raise ValueError(direction)
        amt = parse_amount(amount)
        return dc.request(SUB_ACCOUNT_CHANGE, sponsored_id,
                          {"direction": direction, "amount": str(amt), "currency": currency}, requested_by)

    def execute_sub_account_change(self, request_id: uuid.UUID, sponsored_id: str) -> Outcome:
        """Move liquidity between a sponsor's free balance and a sponsored participant's carve-out.
        Positions do not change (it is a partition of the sponsor's position), so no posting."""
        def work(cur):
            payload = DualControl.consume(cur, request_id, SUB_ACCOUNT_CHANGE, sponsored_id)
            amt, ccy, direction = Decimal(payload["amount"]), payload["currency"], payload["direction"]
            cur.execute("SELECT sponsor_id FROM sponsor_sub_accounts WHERE sponsored_id = %s AND currency = %s",
                        (sponsored_id, ccy))
            row = cur.fetchone()
            if row is None:
                raise E.LedgerError(f"no {ccy} sub-account for {sponsored_id}")
            pos = self._lock_position(cur, row["sponsor_id"], ccy)
            sub = self._lock_sub(cur, sponsored_id, ccy)
            if direction == "ALLOCATE":
                free = pos["available_balance"] - self._sub_available_total(cur, row["sponsor_id"], ccy)
                if free < amt:
                    return Outcome(request_id, "REJECTED", E.AM04_INSUFFICIENT, persisted=False)
                self._sub_move(cur, sponsored_id, ccy, d_available=amt, movement="ALLOCATE",
                               amount=amt, reference_id=request_id)
            else:
                if sub["available_balance"] < amt:
                    return Outcome(request_id, "REJECTED", E.AM04_INSUFFICIENT, persisted=False)
                self._sub_move(cur, sponsored_id, ccy, d_available=-amt, movement="DEALLOCATE",
                               amount=amt, reference_id=request_id)
            return Outcome(request_id, "SETTLED_FINAL")
        return self._tx(work)

    # ------------------------------------------------------------------ Ghana Card claims (money side)
    PAYOUT_INSTITUTIONS = ("BANK", "EMI")   # claims pay out only into a bank account or MoMo wallet

    def claim_reserve_in_tx(self, cur, *, instructing: str, amount: Decimal, ccy: str):
        """Reserve claim funds in the sender's prefunded position at the switch.
        Returns (reject_code or None, debit_participant, business_date)."""
        cur.execute("SELECT * FROM participants WHERE participant_id = %s", (instructing,))
        instr = cur.fetchone()
        if instr is None:
            return E.RC01_UNKNOWN_AGENT, None, None
        if instr["tier"] not in ("DIRECT", "SPONSORED") or instr["status"] not in CAN_SEND:
            return E.AG01_FORBIDDEN, None, None
        debit_id = instr["sponsor_id"] or instr["participant_id"]
        if debit_id != instr["participant_id"]:
            cur.execute("SELECT status FROM participants WHERE participant_id = %s", (debit_id,))
            if cur.fetchone()["status"] not in CAN_SEND:
                return E.AG01_FORBIDDEN, None, None
        if amount > instr["per_tx_limit"]:
            return E.AM02_PER_TX_LIMIT, None, None
        code, bdate = self._reserve_funds(cur, instr, debit_id, amount, ccy)
        return code, debit_id, bdate

    def claim_release_in_tx(self, cur, claim: dict, status: str) -> None:
        """EXPIRED or CANCELLED: return the reserved funds to the sender."""
        self._release_funds(cur, claim["instructing_participant"], claim["debit_participant"], claim["amount"],
                            claim["currency"], claim["business_date"])
        cur.execute("UPDATE id_claims SET status = %s, finalised_at = now() WHERE claim_id = %s",
                    (status, claim["claim_id"]))
        self._outbox(cur, claim["claim_id"], claim["instructing_participant"], f"ID_CLAIM_{status}",
                     {"claim_id": str(claim["claim_id"]), "amount": str(claim["amount"]), "currency": claim["currency"]})

    def claim_settle_in_tx(self, cur, claim: dict, *, receiving: dict) -> Outcome:
        """Pay a claim into the redeeming bank or EMI. Through the switch it becomes an ordinary
        settled transfer (the receiver is the requester, so acceptance is implied). If the payer
        and payee settle through the same account, it is an on-us credit: the reservation is
        released and the bank credits its customer internally."""
        ccy, amt = claim["currency"], claim["amount"]
        credit_id = receiving["sponsor_id"] or receiving["participant_id"]
        if credit_id == claim["debit_participant"]:
            cur.execute("SELECT * FROM participant_positions WHERE participant_id = %s AND currency = %s FOR UPDATE",
                        (credit_id, ccy))
            cur.execute("""UPDATE participant_positions SET available_balance = available_balance + %s,
                               reserved_balance = reserved_balance - %s, updated_at = now()
                           WHERE participant_id = %s AND currency = %s""", (amt, amt, credit_id, ccy))
            if claim["instructing_participant"] != claim["debit_participant"]:
                self._lock_sub(cur, claim["instructing_participant"], ccy)
                self._sub_move(cur, claim["instructing_participant"], ccy, d_reserved=-amt,
                               movement="TRANSFER_OUT", amount=amt, reference_id=claim["claim_id"])
            if receiving["participant_id"] != credit_id:
                self._lock_sub(cur, receiving["participant_id"], ccy)
                self._sub_move(cur, receiving["participant_id"], ccy, d_available=amt,
                               movement="TRANSFER_IN", amount=amt, reference_id=claim["claim_id"])
            cur.execute("""UPDATE id_claims SET status = 'CLAIMED', on_us = TRUE, redeemed_by_participant = %s,
                               finalised_at = now() WHERE claim_id = %s""", (receiving["participant_id"], claim["claim_id"]))
            self._outbox(cur, claim["claim_id"], receiving["participant_id"], "ID_CLAIM_ON_US_CREDIT",
                         {"claim_id": str(claim["claim_id"]), "amount": str(amt), "currency": ccy})
            return Outcome(claim["claim_id"], "CLAIMED_ON_US")
        if receiving["participant_id"] != credit_id:
            cur.execute("SELECT 1 FROM sponsor_sub_accounts WHERE sponsored_id = %s AND currency = %s",
                        (receiving["participant_id"], ccy))
            if cur.fetchone() is None:
                return Outcome(claim["claim_id"], "REJECTED", E.AM03_CURRENCY, persisted=False)
        transfer_id = uuid.uuid5(uuid.NAMESPACE_URL, f"elepay-ipn:claim:{claim['claim_id']}")
        cur.execute("""INSERT INTO transfers (transfer_id, end_to_end_id, instructing_participant, debit_participant,
                           receiving_participant, credit_participant, amount, currency, payload_hash, business_date,
                           state, claim_id)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'RESERVED', %s)""",
                    (transfer_id, "CLM-" + claim["claim_id"].hex[:28], claim["instructing_participant"],
                     claim["debit_participant"], receiving["participant_id"], credit_id, amt, ccy, claim["payload_hash"],
                     claim["business_date"], claim["claim_id"]))
        cur.execute("""UPDATE transfers SET state = 'FORWARDED_TO_RECEIVER', forwarded_at = now(),
                           response_deadline_at = now() WHERE transfer_id = %s""", (transfer_id,))
        out = self._settle_locked(cur, self._lock_transfer(cur, transfer_id))
        cur.execute("""UPDATE id_claims SET status = 'CLAIMED', redeemed_by_participant = %s, redeemed_transfer_id = %s,
                           finalised_at = now() WHERE claim_id = %s""",
                    (receiving["participant_id"], transfer_id, claim["claim_id"]))
        return Outcome(claim["claim_id"], "CLAIMED", duplicate=False) if out.state == "SETTLED_FINAL" else out

    # ------------------------------------------------------------------ liquidity
    def apply_liquidity_topup(self, participant_id: str, amount, *, reference_id: uuid.UUID,
                              external_ref: str, currency: str = "GHS") -> Outcome:
        """Credit prefunding. Production top-ups go through RtgsReconciler (statement line +
        DualControl), which calls liquidity_in_tx inside its own transaction."""
        amt = parse_amount(amount)
        return self._tx(lambda cur: self.liquidity_in_tx(cur, participant_id, amt, reference_id, external_ref,
                                                         currency, topup=True)[0], retry_unique=True)

    def apply_liquidity_sweep(self, participant_id: str, amount, *, reference_id: uuid.UUID,
                              external_ref: str, currency: str = "GHS") -> Outcome:
        amt = parse_amount(amount)
        return self._tx(lambda cur: self.liquidity_in_tx(cur, participant_id, amt, reference_id, external_ref,
                                                         currency, topup=False)[0], retry_unique=True)

    def liquidity_in_tx(self, cur, pid: str, amount: Decimal, ref: uuid.UUID, ext: str, ccy: str, *,
                        topup: bool) -> tuple[Outcome, Optional[int]]:
        """Returns (outcome, posting_seq). A sweep may only take the participant's FREE liquidity."""
        ptype = "LIQUIDITY_TOPUP" if topup else "LIQUIDITY_SWEEP"
        debit, credit = (self._system, pid) if topup else (pid, self._system)
        cur.execute("SELECT * FROM ledger_postings WHERE transfer_id = %s AND posting_type = %s", (ref, ptype))
        prior = cur.fetchone()
        if prior:
            if (prior["debit_participant"], prior["credit_participant"], prior["amount"], prior["currency"]) != \
                    (debit, credit, amount, ccy):
                raise E.IdempotencyConflict(f"liquidity reference {ref} reused with different content")
            return Outcome(ref, "SETTLED_FINAL", duplicate=True), prior["posting_seq"]
        pos = self._lock_position(cur, pid, ccy)
        if pos is None:
            raise E.LedgerError(f"no {ccy} position for {pid}")
        if not topup and self._spendable(cur, pid, pid, ccy, pos) < amount:
            return Outcome(ref, "REJECTED", E.AM04_INSUFFICIENT, persisted=False), None
        sign = 1 if topup else -1
        cur.execute("""UPDATE participant_positions
                       SET prefund_balance = prefund_balance + %s, available_balance = available_balance + %s,
                           updated_at = now()
                       WHERE participant_id = %s AND currency = %s""", (sign * amount, sign * amount, pid, ccy))
        cur.execute("""INSERT INTO ledger_postings (transfer_id, end_to_end_id, debit_participant, credit_participant,
                           amount, currency, posting_type) VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING posting_seq""",
                    (ref, ext, debit, credit, amount, ccy, ptype))
        return Outcome(ref, "SETTLED_FINAL"), cur.fetchone()["posting_seq"]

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

    def bridge_exposure(self, bridge_id: str, currency: str = "GHS") -> dict:
        """GhIPSS bridge suspense: what the bridge holds for non-members and what is in flight."""
        def work(cur):
            cur.execute("SELECT prefund_balance, available_balance, reserved_balance FROM participant_positions "
                        "WHERE participant_id = %s AND currency = %s", (bridge_id, currency))
            pos = cur.fetchone()
            cur.execute("""SELECT
                             COALESCE(SUM(amount) FILTER (WHERE credit_participant = %(b)s), 0) AS inbound_to_bridge,
                             COALESCE(SUM(amount) FILTER (WHERE debit_participant = %(b)s), 0) AS outbound_from_bridge,
                             count(*) AS open_count, min(created_at) AS oldest_open
                           FROM transfers WHERE state = ANY(%(open)s) AND currency = %(c)s
                             AND (credit_participant = %(b)s OR debit_participant = %(b)s)""",
                        {"b": bridge_id, "c": currency, "open": list(OPEN_STATES)})
            return {**(pos or {}), **cur.fetchone()}
        return self._tx(work)
