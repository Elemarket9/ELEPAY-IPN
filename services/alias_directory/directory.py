"""Alias directory (spec Task 4, Pix DICT model).

register()  account-holding participant registers a KYC + OTP-verified alias for an account.
lookup()    payer's participant resolves alias -> {account token, participant, masked name,
            risk flag}. Rate-limited per participant (token bucket) and per payer per day
            (misses count too), so the directory cannot be harvested.
Claims      the alias is held at another participant:
              PORTABILITY - same owner moving PSP. Donor must confirm within the resolution
                            period; if not, the claim is CANCELLED (owner keeps the old link).
              OWNERSHIP   - different owner (e.g. recycled phone number). The current holder
                            may keep it by re-validating within the period; if they do not,
                            the claim COMPLETES to the claimer.
            One open claim per alias (enforced by a partial unique index).
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from psycopg import errors as pgerr
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from services.participant_gateway.resilience import ParticipantRateLimiter

from .normalize import keyed_hash, mask_name, normalize

MAX_ALIASES = {"PERSONAL": 5, "MERCHANT": 20}
OTP_MAX_AGE = timedelta(minutes=15)


class AliasError(Exception):
    pass


class AliasTaken(AliasError):
    """Alias is held elsewhere; open a claim instead."""


class RateLimited(AliasError):
    pass


@dataclass(frozen=True)
class LookupResult:
    token: str
    participant_id: str
    masked_name: str
    risk_flag: bool


class AliasDirectory:
    def __init__(self, pool, *, hmac_keys: dict[int, bytes], current_key: int,
                 limiter: Optional[ParticipantRateLimiter] = None, per_requester_daily: int = 100,
                 resolution_period: timedelta = timedelta(days=7)):
        if current_key not in hmac_keys or any(len(k) < 32 for k in hmac_keys.values()):
            raise ValueError("HMAC keys must be >= 32 bytes and include the current version")
        self._pool = pool
        self._keys, self._current = hmac_keys, current_key
        self._limiter = limiter or ParticipantRateLimiter({"alias_lookup": (50.0, 200.0)})
        self._daily = per_requester_daily
        self._period = resolution_period

    # ---------------------------------------------------------------- hashing
    def _alias_hash(self, alias_type: str, normalized: str, version: Optional[int] = None) -> str:
        return keyed_hash(self._keys[version or self._current], f"alias:{alias_type}", normalized)

    def _owner_hash(self, owner_ref: str, version: Optional[int] = None) -> str:
        """Owner hashes for an alias always use that alias row's key_version, so they still
        compare equal after the directory's current key is rotated."""
        return keyed_hash(self._keys[version or self._current], "owner", owner_ref.strip().upper())

    def _find(self, cur, alias_type: str, normalized: str, *, lock: bool = False) -> Optional[dict]:
        """Try the current key first, then older versions (aliases registered before rotation)."""
        for v in [self._current] + sorted((k for k in self._keys if k != self._current), reverse=True):
            cur.execute("SELECT * FROM alias_entries WHERE alias_hash = %s" + (" FOR UPDATE" if lock else ""),
                        (self._alias_hash(alias_type, normalized, v),))
            row = cur.fetchone()
            if row:
                return row
        return None

    @staticmethod
    def _event(cur, alias_hash: str, event_type: str, participant_id: str, detail: Optional[dict] = None) -> None:
        cur.execute("INSERT INTO alias_events (alias_hash, event_type, participant_id, detail) VALUES (%s, %s, %s, %s)",
                    (alias_hash, event_type, participant_id, Jsonb(detail or {})))

    @staticmethod
    def _notify(cur, destination: str, event_type: str, payload: dict) -> None:
        cur.execute("INSERT INTO outbox (aggregate_id, destination, event_type, payload) VALUES (%s, %s, %s, %s)",
                    (uuid.uuid4(), destination, event_type, Jsonb(payload)))

    @staticmethod
    def _check_otp(alias_type: str, otp_verified_at: Optional[datetime], now: datetime) -> None:
        if alias_type in ("PHONE", "EMAIL"):
            if otp_verified_at is None or otp_verified_at.tzinfo is None:
                raise AliasError("phone and email aliases need a timezone-aware OTP verification time")
            if not (timedelta(0) <= now - otp_verified_at <= OTP_MAX_AGE):
                raise AliasError("OTP verification is missing, in the future, or older than 15 minutes")

    # ---------------------------------------------------------------- register
    def register(self, *, participant_id: str, alias_type: str, alias: str, account_token: str, full_name: str,
                 owner_ref: str, account_type: str = "PERSONAL", kyb_verified: bool = False,
                 otp_verified_at: Optional[datetime] = None) -> str:
        norm = normalize(alias_type, alias)
        now = datetime.now(timezone.utc)
        self._check_otp(alias_type, otp_verified_at, now)
        if alias_type == "HANDLE" and not (account_type == "MERCHANT" and kyb_verified):
            raise AliasError("merchant handles require a KYB-verified merchant account")
        masked, owner = mask_name(full_name), self._owner_hash(owner_ref)
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT status FROM participants WHERE participant_id = %s", (participant_id,))
            p = cur.fetchone()
            if p is None or p["status"] == "SUSPENDED":
                raise AliasError("participant cannot register aliases")
            existing = self._find(cur, alias_type, norm, lock=True)
            if existing:
                if (existing["participant_id"] != participant_id
                        or existing["owner_ref_hash"] != self._owner_hash(owner_ref, existing["key_version"])):
                    raise AliasTaken("alias is registered elsewhere; open a portability or ownership claim")
                cur.execute("""UPDATE alias_entries SET account_token = %s, masked_name = %s, account_type = %s,
                                   kyb_verified = %s, otp_verified_at = %s, updated_at = now() WHERE alias_hash = %s""",
                            (account_token, masked, account_type, kyb_verified, otp_verified_at, existing["alias_hash"]))
                self._event(cur, existing["alias_hash"], "REPOINTED", participant_id)
                return existing["alias_hash"]
            cur.execute("SELECT count(*) AS n FROM alias_entries WHERE participant_id = %s AND account_token = %s",
                        (participant_id, account_token))
            if cur.fetchone()["n"] >= MAX_ALIASES[account_type]:
                raise AliasError(f"{account_type.lower()} accounts may hold at most {MAX_ALIASES[account_type]} aliases")
            h = self._alias_hash(alias_type, norm)
            try:
                cur.execute("""INSERT INTO alias_entries (alias_hash, key_version, alias_type, participant_id, account_token,
                                   account_type, kyb_verified, masked_name, owner_ref_hash, otp_verified_at)
                               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                            (h, self._current, alias_type, participant_id, account_token, account_type, kyb_verified,
                             masked, owner, otp_verified_at))
            except pgerr.UniqueViolation:
                raise AliasTaken("alias was registered concurrently") from None
            self._event(cur, h, "REGISTERED", participant_id, {"type": alias_type})
            return h

    def deregister(self, *, participant_id: str, alias_type: str, alias: str) -> None:
        norm = normalize(alias_type, alias)
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            row = self._find(cur, alias_type, norm, lock=True)
            if row is None or row["participant_id"] != participant_id:
                raise AliasError("alias not held by this participant")
            cur.execute("SELECT 1 FROM alias_claims WHERE alias_hash = %s AND status = 'OPEN'", (row["alias_hash"],))
            if cur.fetchone():
                raise AliasError("alias has an open claim")
            cur.execute("DELETE FROM alias_claims WHERE alias_hash = %s", (row["alias_hash"],))
            cur.execute("DELETE FROM alias_entries WHERE alias_hash = %s", (row["alias_hash"],))
            self._event(cur, row["alias_hash"], "DEREGISTERED", participant_id)

    # ---------------------------------------------------------------- lookup
    def lookup(self, *, participant_id: str, requester_ref: str, alias_type: str, alias: str) -> Optional[LookupResult]:
        if not self._limiter.allow(participant_id, "alias_lookup"):
            raise RateLimited("participant lookup quota exceeded")
        norm = normalize(alias_type, alias)
        req_hash = keyed_hash(self._keys[self._current], "requester", f"{participant_id}|{requester_ref}")
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("""INSERT INTO alias_lookup_counters (participant_id, requester_ref_hash, day, lookups)
                           VALUES (%s, %s, (now() AT TIME ZONE 'Africa/Accra')::date, 1)
                           ON CONFLICT (participant_id, requester_ref_hash, day)
                           DO UPDATE SET lookups = alias_lookup_counters.lookups + 1
                           RETURNING lookups""", (participant_id, req_hash))
            if cur.fetchone()["lookups"] > self._daily:
                raise RateLimited("daily lookup limit for this payer reached")
            row = self._find(cur, alias_type, norm)
            if row is None:
                cur.execute("""UPDATE alias_lookup_counters SET misses = misses + 1 WHERE participant_id = %s
                               AND requester_ref_hash = %s AND day = (now() AT TIME ZONE 'Africa/Accra')::date""",
                            (participant_id, req_hash))
                return None
            cur.execute("""SELECT EXISTS (SELECT 1 FROM fraud_marks WHERE participant_id = %s AND account_token = %s
                                          AND expires_at > now()) AS flagged""",
                        (row["participant_id"], row["account_token"]))
            return LookupResult(row["account_token"], row["participant_id"], row["masked_name"], cur.fetchone()["flagged"])

    # ---------------------------------------------------------------- fraud marks
    def mark_fraud(self, *, marked_by: str, participant_id: str, account_token: str, reason_code: str,
                   case_ref: Optional[str] = None, ttl: timedelta = timedelta(days=90)) -> uuid.UUID:
        mid = uuid.uuid4()
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("""INSERT INTO fraud_marks (mark_id, participant_id, account_token, reason_code, marked_by, case_ref,
                               expires_at) VALUES (%s, %s, %s, %s, %s, %s, now() + %s)""",
                        (mid, participant_id, account_token, reason_code, marked_by, case_ref, ttl))
            cur.execute("SELECT participant_id FROM participants WHERE tier IN ('DIRECT', 'SPONSORED', 'BRIDGE')")
            for r in cur.fetchall():      # early marks propagate immediately to all participants (spec §6)
                self._notify(cur, r["participant_id"], "FRAUD_MARK",
                             {"mark_id": str(mid), "participant_id": participant_id, "account_token": account_token,
                              "reason_code": reason_code})
        return mid

    # ---------------------------------------------------------------- claims
    def open_claim(self, *, claimer_participant: str, alias_type: str, alias: str, account_token: str,
                   full_name: str, owner_ref: str, account_type: str = "PERSONAL", kyb_verified: bool = False,
                   otp_verified_at: Optional[datetime] = None) -> dict:
        norm = normalize(alias_type, alias)
        self._check_otp(alias_type, otp_verified_at, datetime.now(timezone.utc))
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            row = self._find(cur, alias_type, norm, lock=True)
            if row is None:
                raise AliasError("alias is not registered; register it directly")
            owner = self._owner_hash(owner_ref, row["key_version"])
            if row["participant_id"] == claimer_participant:
                raise AliasError("alias is already held by this participant")
            claim_type = "PORTABILITY" if row["owner_ref_hash"] == owner else "OWNERSHIP"
            cid = uuid.uuid4()
            try:
                cur.execute("""INSERT INTO alias_claims (claim_id, alias_hash, claim_type, claimer_participant,
                                   donor_participant, new_account_token, new_account_type, new_kyb_verified,
                                   new_masked_name, new_owner_ref_hash, resolution_deadline)
                               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now() + %s)""",
                            (cid, row["alias_hash"], claim_type, claimer_participant, row["participant_id"],
                             account_token, account_type, kyb_verified, mask_name(full_name), owner, self._period))
            except pgerr.UniqueViolation:
                raise AliasError("alias already has an open claim") from None
            self._event(cur, row["alias_hash"], "CLAIM_OPENED", claimer_participant,
                        {"claim_id": str(cid), "type": claim_type})
            self._notify(cur, row["participant_id"], "ALIAS_CLAIM_OPENED",
                         {"claim_id": str(cid), "alias_hash": row["alias_hash"], "claim_type": claim_type})
            return {"claim_id": cid, "claim_type": claim_type, "donor_participant": row["participant_id"]}

    def _lock_claim(self, cur, claim_id: uuid.UUID) -> dict:
        cur.execute("SELECT * FROM alias_claims WHERE claim_id = %s FOR UPDATE", (claim_id,))
        c = cur.fetchone()
        if c is None:
            raise AliasError("claim not found")
        if c["status"] != "OPEN":
            raise AliasError(f"claim is {c['status']}")
        return c

    def _complete(self, cur, c: dict, resolution: str) -> None:
        cur.execute("SELECT * FROM alias_entries WHERE alias_hash = %s FOR UPDATE", (c["alias_hash"],))
        cur.execute("""UPDATE alias_entries SET participant_id = %s, account_token = %s, account_type = %s,
                           kyb_verified = %s, masked_name = %s, owner_ref_hash = %s, updated_at = now()
                       WHERE alias_hash = %s""",
                    (c["claimer_participant"], c["new_account_token"], c["new_account_type"], c["new_kyb_verified"],
                     c["new_masked_name"], c["new_owner_ref_hash"], c["alias_hash"]))
        self._close(cur, c, "COMPLETED", resolution)

    def _close(self, cur, c: dict, status: str, resolution: str) -> None:
        cur.execute("UPDATE alias_claims SET status = %s, resolution = %s, resolved_at = now() WHERE claim_id = %s",
                    (status, resolution, c["claim_id"]))
        self._event(cur, c["alias_hash"], f"CLAIM_{status}", c["claimer_participant"],
                    {"claim_id": str(c["claim_id"]), "resolution": resolution})
        for dest in {c["claimer_participant"], c["donor_participant"]}:
            self._notify(cur, dest, f"ALIAS_CLAIM_{status}", {"claim_id": str(c["claim_id"]), "resolution": resolution})

    def donor_confirm(self, claim_id: uuid.UUID, donor_participant: str) -> None:
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            c = self._lock_claim(cur, claim_id)
            if c["donor_participant"] != donor_participant:
                raise AliasError("only the donor can confirm")
            self._complete(cur, c, "DONOR_CONFIRMED")

    def donor_keep(self, claim_id: uuid.UUID, donor_participant: str, *, otp_verified_at: Optional[datetime]) -> None:
        """Holder keeps the alias. For ownership claims they must prove possession (fresh OTP)."""
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            c = self._lock_claim(cur, claim_id)
            if c["donor_participant"] != donor_participant:
                raise AliasError("only the donor can respond")
            if c["claim_type"] == "OWNERSHIP":
                cur.execute("SELECT alias_type FROM alias_entries WHERE alias_hash = %s", (c["alias_hash"],))
                self._check_otp(cur.fetchone()["alias_type"], otp_verified_at, datetime.now(timezone.utc))
            self._close(cur, c, "CANCELLED", "HOLDER_KEPT_ALIAS")

    def claimer_cancel(self, claim_id: uuid.UUID, claimer_participant: str) -> None:
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            c = self._lock_claim(cur, claim_id)
            if c["claimer_participant"] != claimer_participant:
                raise AliasError("only the claimer can cancel")
            self._close(cur, c, "CANCELLED", "CLAIMER_CANCELLED")

    def process_deadlines(self) -> dict:
        done = {"completed": 0, "cancelled": 0}
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("""SELECT * FROM alias_claims WHERE status = 'OPEN' AND resolution_deadline <= now()
                           ORDER BY resolution_deadline FOR UPDATE SKIP LOCKED""")
            for c in cur.fetchall():
                if c["claim_type"] == "OWNERSHIP":
                    self._complete(cur, c, "HOLDER_DID_NOT_RESPOND"); done["completed"] += 1
                else:
                    self._close(cur, c, "CANCELLED", "DONOR_DID_NOT_CONFIRM"); done["cancelled"] += 1
        return done
