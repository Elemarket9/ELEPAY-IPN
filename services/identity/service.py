"""Ghana Card identity layer: claims, Direct-to-ID routing, verify-match, identity marks.

Rules this module enforces (Ghana Card design review, 2026-12-05):
  * Claims are paid ONLY into the claimant's own bank account or MoMo wallet: the redeeming
    participant must be a BANK or EMI, and its signed attestation must confirm that the
    biometrically verified person holds the target account.
  * Claim funds are reserved in the sender's prefunded position at the switch.
  * Reroute to a fallback account happens only BEFORE dispatch (primary known unavailable)
    or AFTER a definitive receiver rejection, never after a timeout, where the primary may
    already have credited the customer.
  * verify-match answers only MATCH / NO_MATCH / NO_ROUTE, never a name, and only for a payer
    the requesting participant has just verified biometrically.
  * Redeem locks after 5 failed attempts for 30 minutes; claim codes are 80-bit and stored hashed.
"""
from __future__ import annotations

import hmac
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Callable, Optional

from psycopg.types.json import Jsonb

from packages.elepay_governance import DualControl
from services.alias_directory.normalize import mask_name
from services.participant_gateway.resilience import ParticipantRateLimiter
from services.positions_ledger import PositionsLedger
from services.positions_ledger import errors as E
from services.positions_ledger.errors import Outcome
from services.positions_ledger.ledger import CAN_RECEIVE, ReserveRequest
from services.positions_ledger.money import parse_amount

from .attestation import AttestationError, AttestationVerifier
from .keys import IdentityHasher, new_mtcn, normalize_ghana_card, normalize_mtcn

DEFAULT_CLAIM_TTL = timedelta(days=7)
MAX_CLAIM_TTL = timedelta(days=30)
MAX_FAILED_ATTEMPTS = 5
LOCKOUT = timedelta(minutes=30)
MARK_CLEAR = "ID_FRAUD_MARK_CLEAR"
_PII = re.compile(r"GHA-?\d{9}|\+?233\d{9}|\b0[235]\d{8}\b", re.IGNORECASE)


class RerouteNotAllowed(E.LedgerError):
    pass


@dataclass(frozen=True)
class ClaimCreated:
    claim_id: uuid.UUID
    mtcn: Optional[str]          # shown exactly once; None on an idempotent replay
    expires_at: datetime
    duplicate: bool = False


@dataclass(frozen=True)
class RouteResult:
    kind: str                    # "TRANSFER" | "CLAIM" | "REJECTED"
    transfer_id: Optional[uuid.UUID] = None
    participant_id: Optional[str] = None
    account_token: Optional[str] = None
    route_priority: Optional[int] = None
    claim: Optional[ClaimCreated] = None
    reason_code: Optional[str] = None


class IdentityService:
    def __init__(self, pool, ledger: PositionsLedger, hasher: IdentityHasher, attestations: AttestationVerifier, *,
                 limiter: Optional[ParticipantRateLimiter] = None, verify_match_daily_per_payer: int = 50):
        self._pool, self._ledger, self._h, self._att = pool, ledger, hasher, attestations
        self._limiter = limiter or ParticipantRateLimiter({"id_redeem": (20.0, 100.0), "id_verify": (20.0, 100.0)})
        self._vm_daily = verify_match_daily_per_payer
        self._vm_counts: dict[tuple[str, str], int] = {}

    # ---------------------------------------------------------------- helpers
    def _identity(self, pin: str) -> tuple[str, str]:
        norm = normalize_ghana_card(pin)
        return norm, self._h.card_hash(norm)

    @staticmethod
    def _participant(cur, pid: str) -> Optional[dict]:
        cur.execute("SELECT * FROM participants WHERE participant_id = %s", (pid,))
        return cur.fetchone()

    @staticmethod
    def _marked(cur, card_hash: str) -> bool:
        cur.execute("SELECT active_fraud_mark FROM id_risk_profile WHERE ghana_card_hash = %s", (card_hash,))
        row = cur.fetchone()
        return bool(row and row["active_fraud_mark"])

    @staticmethod
    def _activity(cur, card_hash, role, pid, token, amount, kind) -> None:
        cur.execute("""INSERT INTO id_activity (ghana_card_hash, role, participant_id, account_token, amount, kind)
                       VALUES (%s, %s, %s, %s, %s, %s)""", (card_hash, role, pid, token, amount, kind))

    def _payout_participant_ok(self, p: Optional[dict]) -> bool:
        return (p is not None and p["institution_type"] in PositionsLedger.PAYOUT_INSTITUTIONS
                and p["tier"] in ("DIRECT", "SPONSORED") and p["status"] in CAN_RECEIVE)

    # ---------------------------------------------------------------- routes
    def bind_route(self, *, participant_id: str, pin: str, account_token: str, full_name: str, priority: int,
                   attestation: dict) -> None:
        """The holder binds one of their own bank or MoMo accounts as primary (1) or fallback (2)."""
        if priority not in (1, 2):
            raise ValueError("priority is 1 (primary) or 2 (fallback)")
        norm, card = self._identity(pin)
        def work(cur):
            if not self._payout_participant_ok(self._participant(cur, participant_id)):
                raise AttestationError("PAYOUT_NOT_ALLOWED", "only an active bank or EMI can bind a payout account")
            a = self._att.verify_and_consume(cur, attestation, participant_id=participant_id, purpose="ROUTE_BIND",
                                             normalized_pin=norm, card_hash=card, account_token=account_token)
            cur.execute("""INSERT INTO id_routes (ghana_card_hash, key_version, priority, participant_id, account_token,
                               masked_name, nia_verification_ref, verified_at)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                           ON CONFLICT (ghana_card_hash, priority) DO UPDATE SET participant_id = EXCLUDED.participant_id,
                               account_token = EXCLUDED.account_token, masked_name = EXCLUDED.masked_name,
                               nia_verification_ref = EXCLUDED.nia_verification_ref, verified_at = EXCLUDED.verified_at,
                               updated_at = now()""",
                        (card, self._h.current, priority, participant_id, account_token, mask_name(full_name),
                         str(a["nia_ref"])[:128], a["verified_at"]))
        self._ledger._tx(work)

    # ---------------------------------------------------------------- claims
    def create_claim(self, *, sender_participant: str, receiver_pin: str, amount, claim_id: uuid.UUID,
                     payload_hash: str, expires_in: timedelta = DEFAULT_CLAIM_TTL, currency: str = "GHS",
                     metadata: Optional[dict] = None) -> ClaimCreated | Outcome:
        amt = parse_amount(amount)
        if not timedelta(minutes=10) <= expires_in <= MAX_CLAIM_TTL:
            raise ValueError(f"claim lifetime must be between 10 minutes and {MAX_CLAIM_TTL.days} days")
        meta = metadata or {}
        if _PII.search(str(meta)):
            raise ValueError("claim metadata must not contain Ghana Card numbers or phone numbers")
        _, card = self._identity(receiver_pin)

        def work(cur):
            cur.execute("SELECT * FROM id_claims WHERE claim_id = %s", (claim_id,))
            prior = cur.fetchone()
            if prior:
                if (prior["payload_hash"], prior["ghana_card_hash"], prior["amount"]) != (payload_hash, card, amt):
                    raise E.IdempotencyConflict(f"claim {claim_id} reused with different content")
                return ClaimCreated(claim_id, None, prior["expires_at"], duplicate=True)
            if self._marked(cur, card):
                return Outcome(claim_id, "REJECTED", "FRAD", persisted=False)
            code, debit_id, bdate = self._ledger.claim_reserve_in_tx(cur, instructing=sender_participant,
                                                                     amount=amt, ccy=currency)
            if code:
                return Outcome(claim_id, "REJECTED", code, persisted=False)
            mtcn = new_mtcn()
            cur.execute("""INSERT INTO id_claims (claim_id, mtcn_hash, ghana_card_hash, key_version, instructing_participant,
                               debit_participant, amount, currency, payload_hash, business_date, status, expires_at, metadata)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'RESERVED', now() + %s, %s)
                           RETURNING expires_at""",
                        (claim_id, self._h.mtcn_hash(mtcn), card, self._h.current, sender_participant, debit_id, amt,
                         currency, payload_hash, bdate, expires_in, Jsonb(meta)))
            exp = cur.fetchone()["expires_at"]
            self._activity(cur, card, "PAYEE", sender_participant, None, amt, "CLAIM_CREATED")
            return ClaimCreated(claim_id, mtcn, exp)
        return self._ledger._tx(work, retry_unique=True)

    def list_claims(self, *, participant_id: str, pin: str, attestation: dict) -> list[dict]:
        """After a live biometric check, the claimant's bank or MoMo app sees every open claim
        for their card. No claim code needed: the biometric is the key."""
        norm, card = self._identity(pin)
        def work(cur):
            if not self._payout_participant_ok(self._participant(cur, participant_id)):
                raise AttestationError("PAYOUT_NOT_ALLOWED", "only an active bank or EMI can list claims")
            self._att.verify_and_consume(cur, attestation, participant_id=participant_id, purpose="LIST_CLAIMS",
                                         normalized_pin=norm, card_hash=card)
            hashes = [h for _, h in self._h.card_hashes(norm)]
            cur.execute("""SELECT claim_id, amount, currency, instructing_participant AS sender, expires_at FROM id_claims
                           WHERE ghana_card_hash = ANY(%s) AND status = 'RESERVED' AND expires_at > now()
                           ORDER BY created_at""", (hashes,))
            return cur.fetchall()
        return self._ledger._tx(work)

    def redeem(self, *, participant_id: str, pin: str, target_account_token: str, attestation: dict,
               claim_id: Optional[uuid.UUID] = None, mtcn: Optional[str] = None) -> Outcome:
        """Pay a claim into the claimant's own account at the redeeming bank or EMI."""
        if (claim_id is None) == (mtcn is None):
            raise ValueError("give exactly one of claim_id or mtcn")
        if not self._limiter.allow(participant_id, "id_redeem"):
            return Outcome(claim_id or uuid.UUID(int=0), "REJECTED", "RATE_LIMITED", persisted=False)
        norm, _ = self._identity(pin)

        def work(cur):
            if claim_id is not None:
                cur.execute("SELECT * FROM id_claims WHERE claim_id = %s FOR UPDATE", (claim_id,))
            else:
                cur.execute("SELECT * FROM id_claims WHERE mtcn_hash = %s FOR UPDATE",
                            (self._h.mtcn_hash(normalize_mtcn(mtcn)),))
            c = cur.fetchone()
            if c is None:
                return Outcome(claim_id or uuid.UUID(int=0), "REJECTED", "NOT_FOUND", persisted=False)
            cid = c["claim_id"]
            if c["status"] == "CLAIMED" and c["redeemed_by_participant"] == participant_id:
                return Outcome(cid, "CLAIMED_ON_US" if c["on_us"] else "CLAIMED", duplicate=True)
            if c["status"] != "RESERVED":
                return Outcome(cid, "REJECTED", f"CLAIM_{c['status']}", persisted=False)
            cur.execute("SELECT now() >= %s::timestamptz AS expired, "
                        "(%s::timestamptz IS NOT NULL AND now() < %s::timestamptz) AS locked",
                        (c["expires_at"], c["locked_until"], c["locked_until"]))
            flags = cur.fetchone()
            if flags["expired"]:
                self._ledger.claim_release_in_tx(cur, c, "EXPIRED")
                return Outcome(cid, "REJECTED", "CLAIM_EXPIRED", persisted=False)
            if flags["locked"]:
                return Outcome(cid, "REJECTED", "LOCKED", persisted=False)

            def fail(code: str) -> Outcome:
                n = c["failed_attempts"] + 1
                cur.execute("""UPDATE id_claims SET failed_attempts = %s,
                                   locked_until = CASE WHEN %s >= %s THEN now() + %s ELSE locked_until END
                               WHERE claim_id = %s""", (n, n, MAX_FAILED_ATTEMPTS, LOCKOUT, cid))
                return Outcome(cid, "REJECTED", code, persisted=False)

            card = self._h.card_hash(norm, c["key_version"])
            if not hmac.compare_digest(card, c["ghana_card_hash"]):
                return fail("IDENTITY_MISMATCH")
            recv = self._participant(cur, participant_id)
            if not self._payout_participant_ok(recv):
                return Outcome(cid, "REJECTED", "PAYOUT_NOT_ALLOWED", persisted=False)
            try:
                self._att.verify_and_consume(cur, attestation, participant_id=participant_id, purpose="CLAIM_REDEEM",
                                             normalized_pin=norm, card_hash=card, bound_ref=str(cid),
                                             account_token=target_account_token)
            except AttestationError as exc:
                return fail("ATTESTATION_" + exc.code)
            if self._marked(cur, card):
                self._ledger._outbox(cur, cid, c["instructing_participant"], "ID_CLAIM_BLOCKED_FRAUD_MARK",
                                     {"claim_id": str(cid)})
                return Outcome(cid, "REJECTED", "FRAD", persisted=False)
            out = self._ledger.claim_settle_in_tx(cur, c, receiving=recv)
            if out.state.startswith("CLAIMED"):
                self._activity(cur, card, "PAYEE", participant_id, target_account_token, c["amount"], "CLAIM_REDEEMED")
            return out
        return self._ledger._tx(work)

    def cancel_claim(self, *, sender_participant: str, claim_id: uuid.UUID) -> Outcome:
        def work(cur):
            cur.execute("SELECT * FROM id_claims WHERE claim_id = %s FOR UPDATE", (claim_id,))
            c = cur.fetchone()
            if c is None or c["instructing_participant"] != sender_participant:
                return Outcome(claim_id, "REJECTED", "NOT_FOUND", persisted=False)
            if c["status"] == "CANCELLED":
                return Outcome(claim_id, "CANCELLED", duplicate=True)
            if c["status"] != "RESERVED":
                return Outcome(claim_id, "REJECTED", f"CLAIM_{c['status']}", persisted=False)
            self._ledger.claim_release_in_tx(cur, c, "CANCELLED")
            return Outcome(claim_id, "CANCELLED")
        return self._ledger._tx(work)

    def expire_claims(self, limit: int = 500) -> int:
        def work(cur):
            cur.execute("""SELECT * FROM id_claims WHERE status = 'RESERVED' AND expires_at <= now()
                           ORDER BY expires_at LIMIT %s FOR UPDATE SKIP LOCKED""", (limit,))
            rows = cur.fetchall()
            for c in rows:
                self._ledger.claim_release_in_tx(cur, c, "EXPIRED")
            return len(rows)
        return self._ledger._tx(work)

    def disburse(self, *, sender_participant: str, items: list[dict], expires_in: timedelta = MAX_CLAIM_TTL) -> list:
        """G2P / BoG disbursement: one claim per Ghana Card PIN; no citizen account numbers needed.
        Each item: {"claim_id", "pin", "amount", "payload_hash"}. Results are per item."""
        results = []
        for i in items:
            try:
                results.append(self.create_claim(sender_participant=sender_participant, receiver_pin=i["pin"],
                                                 amount=i["amount"], claim_id=i["claim_id"],
                                                 payload_hash=i["payload_hash"], expires_in=expires_in,
                                                 metadata={"programme": i.get("programme", "G2P")}))
            except (ValueError, E.LedgerError) as exc:
                results.append({"claim_id": i.get("claim_id"), "error": str(exc)})
        return results

    # ---------------------------------------------------------------- Direct-to-ID
    def route_payment(self, *, sender_participant: str, receiver_pin: str, amount, transfer_id: uuid.UUID,
                      end_to_end_id: str, payload_hash: str, currency: str = "GHS",
                      unavailable: Callable[[str], bool] = lambda pid: False,
                      claim_expires_in: timedelta = DEFAULT_CLAIM_TTL) -> RouteResult:
        """Pay the holder's primary account; if the primary is known unavailable BEFORE dispatch
        (inactive, quarantined, or its circuit breaker open), use the fallback; if neither is
        available, fall back to a claim the holder can pull into any bank or MoMo account."""
        amt = parse_amount(amount)
        _, card = self._identity(receiver_pin)
        with self._pool.connection() as conn, conn.cursor() as c0:
            c0.execute("""SELECT r.priority, r.participant_id, r.account_token, p.status, p.tier, p.institution_type
                          FROM id_routes r JOIN participants p USING (participant_id)
                          WHERE r.ghana_card_hash = %s ORDER BY r.priority""", (card,))
            routes = c0.fetchall()
            c0.execute("SELECT active_fraud_mark FROM id_risk_profile WHERE ghana_card_hash = %s", (card,))
            mark = c0.fetchone()
        if mark and mark[0]:
            return RouteResult("REJECTED", reason_code="FRAD")
        return self._try_routes(routes, 1, card, sender_participant, amt, transfer_id, end_to_end_id, payload_hash,
                                currency, unavailable, claim_expires_in, receiver_pin, parent=None)

    def _try_routes(self, routes, min_priority, card, sender, amt, transfer_id, e2e, payload_hash, ccy, unavailable,
                    claim_ttl, pin, parent) -> RouteResult:
        for prio, pid, token, status, tier, itype in routes:
            if prio < min_priority:
                continue
            if status not in CAN_RECEIVE or itype not in PositionsLedger.PAYOUT_INSTITUTIONS or unavailable(pid):
                continue
            def record(cur, prio=prio):
                cur.execute("""INSERT INTO id_payments (transfer_id, ghana_card_hash, route_priority, parent_transfer_id)
                               VALUES (%s, %s, %s, %s)""", (transfer_id, card, prio, parent))
                self._activity(cur, card, "PAYEE", pid, token, amt, "DIRECT_TO_ID")
            out = self._ledger.reserve_position(ReserveRequest(transfer_id, e2e, sender, pid, amt, payload_hash, ccy),
                                                on_reserved=record)
            if out.state == "RESERVED":
                return RouteResult("TRANSFER", transfer_id, pid, token, prio)
            return RouteResult("REJECTED", transfer_id, reason_code=out.reason_code)
        claim = self.create_claim(sender_participant=sender, receiver_pin=pin, amount=amt,
                                  claim_id=uuid.uuid5(uuid.NAMESPACE_URL, f"elepay-ipn:route-claim:{transfer_id}"),
                                  payload_hash=payload_hash, expires_in=claim_ttl, currency=ccy)
        if isinstance(claim, Outcome):
            return RouteResult("REJECTED", reason_code=claim.reason_code)
        return RouteResult("CLAIM", claim=claim)

    def reroute_after_rejection(self, *, transfer_id: uuid.UUID, receiver_pin: str, new_transfer_id: uuid.UUID,
                                new_end_to_end_id: str, unavailable: Callable[[str], bool] = lambda pid: False,
                                claim_expires_in: timedelta = DEFAULT_CLAIM_TTL) -> RouteResult:
        """Only after a DEFINITIVE rejection by the primary (e.g. wallet cap reached). A timed-out
        transfer (FORWARDED / PENDING_INQUIRY) may already have been credited, so it is never
        rerouted: it stays on the inquiry path until the receiver answers."""
        _, card = self._identity(receiver_pin)
        with self._pool.connection() as conn, conn.cursor() as c0:
            c0.execute("""SELECT t.state, t.instructing_participant, t.amount, t.currency, t.payload_hash,
                                 p.ghana_card_hash, p.route_priority
                          FROM transfers t JOIN id_payments p USING (transfer_id) WHERE t.transfer_id = %s""",
                       (transfer_id,))
            row = c0.fetchone()
            if row is None:
                raise RerouteNotAllowed("not a Direct-to-ID transfer")
            state, sender, amt, ccy, payload_hash, card_db, prio = row
            if not hmac.compare_digest(card_db, card):
                raise RerouteNotAllowed("Ghana Card does not match the original payment")
            if state != "REJECTED_BY_RECEIVER":
                raise RerouteNotAllowed(f"transfer is {state}: reroute only after a definitive receiver rejection")
            c0.execute("SELECT 1 FROM id_payments WHERE parent_transfer_id = %s", (transfer_id,))
            if c0.fetchone():
                raise RerouteNotAllowed("this payment was already rerouted once")
            c0.execute("""SELECT r.priority, r.participant_id, r.account_token, p.status, p.tier, p.institution_type
                          FROM id_routes r JOIN participants p USING (participant_id)
                          WHERE r.ghana_card_hash = %s ORDER BY r.priority""", (card,))
            routes = c0.fetchall()
        return self._try_routes(routes, prio + 1, card, sender, amt, new_transfer_id, new_end_to_end_id, payload_hash,
                                ccy, unavailable, claim_expires_in, receiver_pin, parent=transfer_id)

    # ---------------------------------------------------------------- verify-match (confirmation of payee)
    def verify_match(self, *, participant_id: str, payer_pin: str, payer_attestation: dict, payee_pin: str,
                     expected_name: str) -> str:
        """Answer MATCH / NO_MATCH / NO_ROUTE. Never returns a name. Only for a payer the
        requesting participant has just verified biometrically; capped per payer per day."""
        if not self._limiter.allow(participant_id, "id_verify"):
            raise E.LedgerError("rate limited")
        payer_norm, payer_card = self._identity(payer_pin)
        _, payee_card = self._identity(payee_pin)
        key = (payer_card, datetime.now(timezone.utc).date().isoformat())
        if self._vm_counts.get(key, 0) >= self._vm_daily:
            raise E.LedgerError("daily verify-match limit for this payer reached")
        def work(cur):
            self._att.verify_and_consume(cur, payer_attestation, participant_id=participant_id,
                                         purpose="VERIFY_MATCH", normalized_pin=payer_norm, card_hash=payer_card)
            cur.execute("SELECT masked_name FROM id_routes WHERE ghana_card_hash = %s AND priority = 1", (payee_card,))
            row = cur.fetchone()
            if row is None:
                return "NO_ROUTE"
            return "MATCH" if hmac.compare_digest(row["masked_name"], mask_name(expected_name)) else "NO_MATCH"
        result = self._ledger._tx(work)
        self._vm_counts[key] = self._vm_counts.get(key, 0) + 1
        return result

    # ---------------------------------------------------------------- identity fraud marks (blacklist)
    def mark_identity(self, *, marked_by: str, pin: str, reason_code: str, case_ref: str,
                      ttl: timedelta = timedelta(days=180)) -> uuid.UUID:
        if not case_ref or ttl > timedelta(days=365):
            raise ValueError("an identity mark needs a case reference and expires within a year")
        _, card = self._identity(pin)
        mid = uuid.uuid4()
        def work(cur):
            cur.execute("""INSERT INTO id_fraud_marks (mark_id, ghana_card_hash, reason_code, marked_by, case_ref, expires_at)
                           VALUES (%s, %s, %s, %s, %s, now() + %s)""", (mid, card, reason_code, marked_by, case_ref, ttl))
        self._ledger._tx(work)
        return mid

    def request_mark_clearance(self, dc: DualControl, mark_id: uuid.UUID, requested_by: str, reason: str) -> uuid.UUID:
        """Appeal path: a wrongly marked person is cleared by two people, with the reason recorded."""
        return dc.request(MARK_CLEAR, str(mark_id), {"reason": reason}, requested_by)

    def execute_mark_clearance(self, request_id: uuid.UUID, mark_id: uuid.UUID) -> None:
        def work(cur):
            p = DualControl.consume(cur, request_id, MARK_CLEAR, str(mark_id))
            cur.execute("INSERT INTO id_fraud_mark_clearances (mark_id, dual_control_request, reason) VALUES (%s, %s, %s)",
                        (mark_id, request_id, p["reason"][:280]))
        self._ledger._tx(work)

    def risk_profile(self, pin: str) -> Optional[dict]:
        _, card = self._identity(pin)
        with self._pool.connection() as conn, conn.cursor() as c0:
            c0.execute("""SELECT active_fraud_mark, rolling_24h_count, rolling_24h_amount, distinct_wallets_30d
                          FROM id_risk_profile WHERE ghana_card_hash = %s""", (card,))
            row = c0.fetchone()
        if row is None:
            return None
        return dict(zip(("active_fraud_mark", "rolling_24h_count", "rolling_24h_amount", "distinct_wallets_30d"), row))
