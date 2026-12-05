"""Persistent, optional IPN development services. No live identity or payment adapters.

Callers must derive Principal from the authenticated participant envelope, not
unsigned HTTP headers, and must only record signature failures for a validated
participant certificate. SQL sessions must support transactional contexts and
return normal tuple-based rows (psycopg 3 default).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import json
import re
import secrets
from typing import Callable, ContextManager
from uuid import UUID, uuid4


_IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,95}", re.ASCII)
_PHONE = re.compile(r"\+[1-9][0-9]{7,14}", re.ASCII)
_EMAIL = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", re.ASCII)
_HANDLE = re.compile(r"[a-z0-9][a-z0-9_.-]{2,39}", re.ASCII)
_MASK = re.compile(r"[^\W\d_][\w'-]{0,24} [^\W\d_]\.", re.UNICODE)
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
_MONEY = re.compile(r"[0-9]{1,16}(?:\.[0-9]{1,4})?", re.ASCII)


class AncillaryError(ValueError):
    """Use code/category for transport mapping; never echo input in an error."""

    def __init__(self, code: str, category: str = "invalid") -> None:
        self.code = code
        self.category = category
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class Principal:
    participant: str
    account: str

    def __post_init__(self) -> None:
        if any(not isinstance(x, str) or not _IDENT.fullmatch(x) for x in (self.participant, self.account)):
            raise AncillaryError("INVALID_PRINCIPAL")


@dataclass(frozen=True, slots=True)
class AliasMatch:
    token: str
    participant: str
    masked_name: str
    assurance: str = "DEVELOPMENT_ATTESTED"


@dataclass(frozen=True, slots=True)
class PaymentRequest:
    reference: UUID
    merchant: Principal
    payer: Principal
    amount: Decimal
    currency: str
    state: str
    expires_at: datetime


def canonical_alias(kind: str, value: str) -> str:
    if not isinstance(kind, str) or not isinstance(value, str) or not value.isascii() or len(value) > 254:
        raise AncillaryError("INVALID_ALIAS")
    if kind == "phone" and _PHONE.fullmatch(value):
        return value
    if kind == "email" and _EMAIL.fullmatch(value.lower()):
        local, _domain = value.split("@")
        if not (local.startswith(".") or local.endswith(".") or ".." in local):
            # Do not assume all providers treat the local part as case-insensitive.
            return local + "@" + _domain.lower()
    if kind == "handle" and _HANDLE.fullmatch(value.lower()):
        return value.lower()
    raise AncillaryError("INVALID_ALIAS")


def checked_amount(value: Decimal | str) -> Decimal:
    if not isinstance(value, (Decimal, str)) or (isinstance(value, str) and not _MONEY.fullmatch(value)):
        raise AncillaryError("INVALID_AMOUNT")
    try:
        amount = Decimal(value)
        if not amount.is_finite() or not Decimal(0) < amount < Decimal("10000000000000000"):
            raise AncillaryError("INVALID_AMOUNT")
        quantized = amount.quantize(Decimal("0.0001"))
        if quantized != amount:
            raise AncillaryError("INVALID_AMOUNT")
        return quantized
    except InvalidOperation as exc:
        raise AncillaryError("INVALID_AMOUNT") from exc


def _mac(key: bytes, label: bytes, value: bytes) -> bytes:
    return hmac.digest(key, label + b"\0" + value, hashlib.sha256)


def _b64_decode(value: str) -> bytes:
    data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii") != value:
        raise ValueError("noncanonical")
    return data


def _strict_json(blob: bytes) -> dict:
    def unique(pairs: list[tuple[str, object]]) -> dict:
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate")
            result[key] = value
        return result

    obj = json.loads(blob, object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ValueError("not an object")
    return obj


class Ancillary:
    """Uses its own tables and never creates a payment or mutates positions.

    Attestation wire format: BASE64URL(canonical-or-ordinary UTF8 JSON) followed
    by a dot and BASE64URL(HMAC-SHA256(attestation_key,
    b"ipn.alias.attestation.v1\\0" + ASCII(first_segment))). No padding.
    Claim keys: participant, account, kind, alias_digest (lowercase hex),
    masked_name, nonce (UUID), exp (Unix seconds). Expiry must be within 5
    minutes. The independently operated development verifier must verify ownership
    and derive the masked name *before* issuing its attestation. The switch
    never substitutes certificate ownership for alias ownership.
    """

    _REQUEST_FIELDS = """reference,merchant_participant,merchant_account,
        payer_participant,payer_account,amount,currency,state,expires_at"""

    def __init__(
        self,
        connect: Callable[[], ContextManager],
        alias_key: bytes,
        attestation_key: bytes,
        *,
        lookup_limit: int = 30,
        route_ttl: int = 60,
        request_ttl: int = 900,
        port_ttl: int = 300,
        signature_limit: int | None = 20,
    ) -> None:
        if (
            not isinstance(alias_key, bytes) or not isinstance(attestation_key, bytes)
            or len(alias_key) < 32 or len(attestation_key) < 32
            or hmac.compare_digest(alias_key, attestation_key)
        ):
            raise ValueError("Separate directory and verifier keys of at least 32 bytes are required")
        for value, minimum, maximum in (
            (lookup_limit, 1, 100_000), (route_ttl, 1, 300),
            (request_ttl, 1, 86_400), (port_ttl, 1, 900),
        ):
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError("Invalid ancillary service limit")
        if signature_limit is not None and (
            type(signature_limit) is not int or not 1 <= signature_limit <= 100_000
        ):
            raise ValueError("Invalid signature failure limit")
        self.connect = connect
        self._alias_key = alias_key
        self._attestation_key = attestation_key
        self.lookup_limit = lookup_limit
        self.route_ttl = route_ttl
        self.request_ttl = request_ttl
        self.port_ttl = port_ttl
        self.signature_limit = signature_limit

    def alias_digest(self, kind: str, value: str) -> bytes:
        normal = canonical_alias(kind, value)
        return _mac(self._alias_key, b"ipn.alias.lookup.v1", (kind + "\0" + normal).encode("ascii"))

    def _token_digest(self, tag: bytes, token: str) -> bytes:
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise AncillaryError("TOKEN_NOT_FOUND", "not_found")
        return _mac(self._alias_key, b"ipn.alias." + tag + b".v1", token.encode("ascii"))

    def _verify_attestation(
        self, actor: Principal, kind: str, digest: bytes, attestation: str, now: datetime,
    ) -> tuple[str, UUID, datetime]:
        try:
            if not isinstance(attestation, str) or len(attestation) > 2048:
                raise ValueError("size")
            p, sig = attestation.split(".")
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,2000}", p, re.ASCII) or not _TOKEN.fullmatch(sig):
                raise ValueError("encoding")
            expect = _mac(self._attestation_key, b"ipn.alias.attestation.v1", p.encode("ascii"))
            if not hmac.compare_digest(expect, _b64_decode(sig)):
                raise ValueError("signature")
            claim = _strict_json(_b64_decode(p))
            if set(claim) != {"participant", "account", "kind", "alias_digest", "masked_name", "nonce", "exp"}:
                raise ValueError("shape")
            exp = claim["exp"]
            if (
                claim["participant"] != actor.participant or claim["account"] != actor.account
                or claim["kind"] != kind or claim["alias_digest"] != digest.hex()
                or type(exp) is not int or not now.timestamp() < exp <= now.timestamp() + 300
            ):
                raise ValueError("scope")
            masked = claim["masked_name"]
            if (
                not isinstance(masked, str) or not _MASK.fullmatch(masked)
                or not all(c.isalpha() or c in " '-." for c in masked)
            ):
                raise ValueError("mask")
            nonce = UUID(claim["nonce"])
            return masked, nonce, datetime.fromtimestamp(exp, tz=timezone.utc)
        except (AttributeError, ValueError, TypeError, OverflowError, RecursionError) as exc:
            raise AncillaryError("INVALID_ALIAS_ATTESTATION", "denied") from exc

    @staticmethod
    def _use_attestation(c, proof: tuple[str, UUID, datetime]) -> str:
        masked, nonce, expires = proof
        row = c.execute(
            """INSERT INTO ipn_attestation_nonce(nonce, expires_at) VALUES (%s,%s)
               ON CONFLICT DO NOTHING RETURNING nonce""",
            (nonce, expires),
        ).fetchone()
        if row is None:
            raise AncillaryError("ALIAS_ATTESTATION_ALREADY_USED", "conflict")
        return masked

    @staticmethod
    def _now(c) -> datetime:
        return c.execute("SELECT clock_timestamp()").fetchone()[0]

    @staticmethod
    def _active(c, *principals: Principal) -> None:
        ids = sorted({a.participant for a in principals})
        if not 1 <= len(ids) <= 2:
            raise ValueError("Internal participant lock expects one or two institutions")
        rows = c.execute(
            "SELECT id,status FROM lock_ipn_participants(%s,%s)", (ids[0], ids[-1]),
        ).fetchall()
        if len(rows) != len(ids) or any(row[1] != "ACTIVE" for row in rows):
            raise AncillaryError("PARTICIPANT_UNAVAILABLE", "denied")

    def register_alias(self, actor: Principal, kind: str, value: str, attestation: str) -> None:
        digest = self.alias_digest(kind, value)
        with self.connect() as c:
            self._active(c, actor)
            masked = self._use_attestation(c, self._verify_attestation(actor, kind, digest, attestation, self._now(c)))
            row = c.execute(
                """INSERT INTO ipn_alias(digest,kind,owner_participant,owner_account,masked_name)
                   VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING digest""",
                (digest, kind, actor.participant, actor.account, masked),
            ).fetchone()
            if row is None:
                raise AncillaryError("ALIAS_UNAVAILABLE", "conflict")

    def resolve_alias(self, actor: Principal, kind: str, value: str) -> AliasMatch | None:
        digest = self.alias_digest(kind, value)
        with self.connect() as c:
            self._active(c, actor)
            now = self._now(c)
            used = c.execute(
                """INSERT INTO ipn_alias_lookup(requester_participant,time_bucket,requests)
                   VALUES (%s,%s,1)
                   ON CONFLICT (requester_participant,time_bucket)
                   DO UPDATE SET requests=LEAST(ipn_alias_lookup.requests+1,%s)
                   RETURNING requests""",
                (actor.participant, int(now.timestamp()) // 60, self.lookup_limit + 1),
            ).fetchone()[0]
            if used <= self.lookup_limit:
                row = c.execute(
                    """SELECT a.owner_participant,a.masked_name,a.revision
                       FROM ipn_alias a JOIN participants p ON a.owner_participant=p.id
                       WHERE a.digest=%s AND p.status='ACTIVE'""",
                    (digest,),
                ).fetchone()
                if row is None:
                    return None
                token = secrets.token_urlsafe(32)
                c.execute(
                    """INSERT INTO ipn_alias_route(token_digest,alias_digest,alias_revision,
                       requester_participant,requester_account,expires_at) VALUES (%s,%s,%s,%s,%s,%s)""",
                    (self._token_digest(b"route", token), digest, row[2], actor.participant, actor.account,
                     now + timedelta(seconds=self.route_ttl)),
                )
                return AliasMatch(token, row[0], row[1])
        raise AncillaryError("LOOKUP_RATE_LIMIT", "rate_limited")

    def route_target(self, actor: Principal, token: str) -> Principal:
        """Internal only. Resolve within a clearing reservation transaction if consuming a route."""
        with self.connect() as c:
            return self.route_target_in(c, actor, token)

    def route_target_in(self, c, actor: Principal, token: str) -> Principal:
        """Internal transaction-sharing entry point; no endpoint exposes raw accounts."""
        tok = self._token_digest(b"route", token)
        row = c.execute(
            """SELECT a.owner_participant,a.owner_account,t.expires_at
               FROM ipn_alias_route t JOIN ipn_alias a ON a.digest=t.alias_digest
               JOIN participants p ON p.id=a.owner_participant
               JOIN participants requester ON requester.id=t.requester_participant
               WHERE t.token_digest=%s AND t.requester_participant=%s AND t.requester_account=%s
                 AND t.alias_revision=a.revision AND t.expires_at>clock_timestamp()
                 AND p.status='ACTIVE' AND requester.status='ACTIVE'
               FOR SHARE OF a""",
            (tok, actor.participant, actor.account),
        ).fetchone()
        if row is None:
            raise AncillaryError("TOKEN_NOT_FOUND", "not_found")
        target = Principal(*row[:2])
        self._active(c, actor, target)
        if row[2] <= self._now(c):
            raise AncillaryError("TOKEN_NOT_FOUND", "not_found")
        return target

    def begin_port(self, actor: Principal, kind: str, value: str, new_owner: Principal) -> str:
        digest = self.alias_digest(kind, value)
        if actor == new_owner:
            raise AncillaryError("PORT_REQUIRES_DIFFERENT_OWNER")
        with self.connect() as c:
            self._active(c, actor, new_owner)
            row = c.execute(
                """SELECT revision FROM ipn_alias WHERE digest=%s AND owner_participant=%s
                   AND owner_account=%s FOR SHARE""",
                (digest, actor.participant, actor.account),
            ).fetchone()
            if row is None:
                raise AncillaryError("ALIAS_NOT_FOUND", "not_found")
            token = secrets.token_urlsafe(32)
            c.execute(
                """INSERT INTO ipn_alias_port(token_digest,alias_digest,alias_revision,source_participant,
                   source_account,destination_participant,destination_account,expires_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (self._token_digest(b"port", token), digest, row[0], actor.participant, actor.account,
                 new_owner.participant, new_owner.account, self._now(c) + timedelta(seconds=self.port_ttl)),
            )
            return token

    def claim_port(self, actor: Principal, kind: str, value: str, token: str, attestation: str) -> None:
        digest = self.alias_digest(kind, value)
        tok = self._token_digest(b"port", token)
        with self.connect() as c:
            now = self._now(c)
            # This locks only the intended transfer claim. The alias revision is the compare-and-swap.
            row = c.execute(
                """SELECT alias_revision,source_participant,source_account,expires_at FROM ipn_alias_port
                   WHERE token_digest=%s AND alias_digest=%s AND destination_participant=%s
                   AND destination_account=%s AND used_at IS NULL AND expires_at>%s FOR UPDATE""",
                (tok, digest, actor.participant, actor.account, now),
            ).fetchone()
            if row is None:
                raise AncillaryError("TOKEN_NOT_FOUND", "not_found")
            self._active(c, actor, Principal(row[1], row[2]))
            now = self._now(c)
            if row[3] <= now:
                raise AncillaryError("TOKEN_NOT_FOUND", "not_found")
            masked = self._use_attestation(c, self._verify_attestation(actor, kind, digest, attestation, now))
            changed = c.execute(
                """UPDATE ipn_alias SET owner_participant=%s,owner_account=%s,masked_name=%s,
                   revision=revision+1,changed_at=%s
                   WHERE digest=%s AND revision=%s AND owner_participant=%s AND owner_account=%s
                   RETURNING revision""",
                (actor.participant, actor.account, masked, now, digest, row[0], row[1], row[2]),
            ).fetchone()
            if changed is None:
                raise AncillaryError("TOKEN_NOT_FOUND", "not_found")
            c.execute("UPDATE ipn_alias_port SET used_at=%s WHERE token_digest=%s", (now, tok))

    @staticmethod
    def _request(row) -> PaymentRequest:
        return PaymentRequest(row[0], Principal(row[1], row[2]), Principal(row[3], row[4]), *row[5:])

    @staticmethod
    def _checked_reference(reference: str | UUID) -> UUID:
        try:
            return reference if isinstance(reference, UUID) else UUID(reference)
        except (AttributeError, TypeError, ValueError) as exc:
            raise AncillaryError("INVALID_REFERENCE") from exc

    @staticmethod
    def _verify_merchant(c, actor: Principal) -> None:
        row = c.execute(
            "SELECT lock_ipn_verified_merchant(%s,%s)", (actor.participant, actor.account),
        ).fetchone()
        if row is None or not row[0]:
            raise AncillaryError("MERCHANT_NOT_VERIFIED", "denied")

    def create_request(
        self, actor: Principal, payer: Principal, amount: Decimal | str, idempotency_key: str,
    ) -> PaymentRequest:
        exact = checked_amount(amount)
        if actor == payer or not isinstance(idempotency_key, str) or not _IDENT.fullmatch(idempotency_key):
            raise AncillaryError("INVALID_PAYMENT_REQUEST")
        with self.connect() as c:
            self._active(c, actor, payer)
            self._verify_merchant(c, actor)
            expires = self._now(c) + timedelta(seconds=self.request_ttl)
            row = c.execute(
                f"""INSERT INTO ipn_payment_request(reference,merchant_participant,merchant_account,
                   payer_participant,payer_account,idempotency_key,amount,currency,state,expires_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,'GHS','PENDING',%s)
                   ON CONFLICT (merchant_participant,merchant_account,idempotency_key) DO NOTHING
                   RETURNING {self._REQUEST_FIELDS}""",
                (uuid4(), actor.participant, actor.account, payer.participant, payer.account, idempotency_key, exact, expires),
            ).fetchone()
            if row is not None:
                return self._request(row)
            row = c.execute(
                f"""SELECT {self._REQUEST_FIELDS} FROM ipn_payment_request WHERE merchant_participant=%s
                   AND merchant_account=%s AND idempotency_key=%s FOR UPDATE""",
                (actor.participant, actor.account, idempotency_key),
            ).fetchone()
            result = self._request(row)
            if result.payer != payer or result.amount != exact:
                raise AncillaryError("IDEMPOTENCY_CONFLICT", "conflict")
            return self._expire(c, result)

    def _expire(self, c, req: PaymentRequest) -> PaymentRequest:
        # Called only with a row lock (or after INSERT). One timestamp decides the outcome.
        if req.state != "PENDING":
            return req
        row = c.execute(
            f"""UPDATE ipn_payment_request SET state='EXPIRED',decided_at=clock_timestamp()
                WHERE reference=%s AND expires_at<=clock_timestamp() RETURNING {self._REQUEST_FIELDS}""",
            (req.reference,),
        ).fetchone()
        return self._request(row) if row is not None else req

    def get_request(self, actor: Principal, reference: str | UUID) -> PaymentRequest:
        ref = self._checked_reference(reference)
        with self.connect() as c:
            row = c.execute(
                f"""SELECT {self._REQUEST_FIELDS} FROM ipn_payment_request WHERE reference=%s AND (
                   (merchant_participant=%s AND merchant_account=%s) OR (payer_participant=%s AND payer_account=%s))
                   FOR UPDATE""",
                (ref, actor.participant, actor.account, actor.participant, actor.account),
            ).fetchone()
            if row is None:
                raise AncillaryError("PAYMENT_REQUEST_NOT_FOUND", "not_found")
            return self._expire(c, self._request(row))

    def decide_request(self, actor: Principal, reference: str | UUID, accept: bool) -> PaymentRequest:
        ref = self._checked_reference(reference)
        if type(accept) is not bool:
            raise AncillaryError("INVALID_DECISION")
        desired = "ACCEPTED" if accept else "DECLINED"
        expired = False
        with self.connect() as c:
            self._active(c, actor)
            row = c.execute(
                f"""SELECT {self._REQUEST_FIELDS} FROM ipn_payment_request WHERE reference=%s
                   AND payer_participant=%s AND payer_account=%s FOR UPDATE""",
                (ref, actor.participant, actor.account),
            ).fetchone()
            if row is None:
                raise AncillaryError("PAYMENT_REQUEST_NOT_FOUND", "not_found")
            req = self._request(row)
            if req.state == desired:
                return req
            if req.state in ("ACCEPTED", "DECLINED"):
                raise AncillaryError("PAYMENT_REQUEST_ALREADY_DECIDED", "conflict")
            if req.state == "EXPIRED":
                expired = True
            else:
                # Single DB timestamp for both boundary and decision, even if the
                # clock crosses the deadline while the request is being processed.
                stamp = self._now(c)
                expired = stamp >= req.expires_at
                if accept and not expired:
                    self._active(c, req.merchant)
                    self._verify_merchant(c, req.merchant)
                    stamp = self._now(c)
                    expired = stamp >= req.expires_at
                updated = c.execute(
                    f"""UPDATE ipn_payment_request SET state=%s,decided_at=%s
                       WHERE reference=%s RETURNING {self._REQUEST_FIELDS}""",
                    ("EXPIRED" if expired else desired, stamp, ref),
                ).fetchone()
                if not expired:
                    return self._request(updated)
        if expired:
            raise AncillaryError("PAYMENT_REQUEST_EXPIRED", "conflict")
        raise AssertionError("unreachable")

    def record_bad_signature(self, verified_certificate_participant: str) -> bool:
        """Internal gateway hook, not a client route. Risk window is UTC-aligned."""
        if self.signature_limit is None:
            return False
        actor = Principal(verified_certificate_participant, "certificate")
        with self.connect() as c:
            return c.execute(
                "SELECT ipn_record_bad_signature(%s,%s)", (actor.participant, self.signature_limit),
            ).fetchone()[0]

    def prune_ephemera(self, limit: int = 1000) -> dict[str, int]:
        """Internal maintenance; deletes only transient items past their cutoff."""
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise ValueError("Invalid cleanup limit")
        removed: dict[str, int] = {}
        with self.connect() as c:
            threshold = int(self._now(c).timestamp()) // 60 - 2
            for table, predicate, params in (
                ("ipn_alias_route", "expires_at < clock_timestamp()", ()),
                ("ipn_alias_port", "expires_at < clock_timestamp()", ()),
                ("ipn_attestation_nonce", "expires_at < clock_timestamp()", ()),
                ("ipn_alias_lookup", "time_bucket < %s", (threshold,)),
                ("ipn_risk_window", "minute_bucket < %s", (threshold,)),
            ):
                # Both identifiers/predicates come solely from the fixed list above.
                removed[table] = c.execute(
                    f"DELETE FROM {table} WHERE ctid IN (SELECT ctid FROM {table} WHERE {predicate} LIMIT %s)",
                    (*params, limit),
                ).rowcount
        return removed
