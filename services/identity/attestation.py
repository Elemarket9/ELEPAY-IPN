"""Participant biometric attestations (L.I. 2523 boundary).

The participant (bank or EMI) performs the live biometric check against the NIA IVSP and
sends the switch a statement signed with its hybrid ML-DSA-65 + ECDSA key:

    envelope = {"payload": BASE64URL(json), "signature": <detached hybrid JWS over the payload bytes>}
    payload  = {"typ": "elepay-ipn+id-attestation", "jti", "participant_id", "purpose",
                "subject": SHA-256(jti "|" normalised PIN), "nia_ref", "method",
                "verified_at", "iat", "bound_ref"?, "account_token"?, "account_holder_verified"?}

The switch never calls NIA on the payment path. It checks the signature, the purpose, the
binding to this card (subject), to this claim (bound_ref) and to this account (account
token + account_holder_verified), and freshness (biometric within 5 minutes), and that the
jti has never been used. Accepted attestations are stored for a later spot audit against
NIA and as the forensic record.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from psycopg import errors as pgerr

from packages.elepay_crypto import HybridJwsVerifier
from packages.elepay_crypto.hybrid_jws import b64u_decode

from .keys import subject_digest

TYP = "elepay-ipn+id-attestation"
FRESHNESS = timedelta(minutes=5)
CLOCK_SKEW = timedelta(seconds=30)
METHODS = ("FINGERPRINT", "FACE_LIVENESS", "MATCH_ON_CARD", "IRIS")
MAX_ENVELOPE = 8192


class AttestationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _ts(v) -> datetime:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        raise AttestationError("BAD_TIMESTAMP", "bad timestamp") from None
    if t.tzinfo is None:
        raise AttestationError("BAD_TIMESTAMP", "timestamps must carry a timezone")
    return t.astimezone(timezone.utc)


class AttestationVerifier:
    def __init__(self, verifier: HybridJwsVerifier):
        self._v = verifier

    def verify_and_consume(self, cur, envelope: dict, *, participant_id: str, purpose: str, normalized_pin: str,
                           card_hash: str, bound_ref: Optional[str] = None, account_token: Optional[str] = None,
                           now: Optional[datetime] = None) -> dict:
        """Raises AttestationError unless every check passes. On success the attestation is
        recorded (and so can never be used again) inside the caller's transaction."""
        now = now or datetime.now(timezone.utc)
        if not isinstance(envelope, dict) or len(json.dumps(envelope)) > MAX_ENVELOPE:
            raise AttestationError("MALFORMED", "malformed attestation envelope")
        try:
            raw = b64u_decode(envelope["payload"])
            p = json.loads(raw)
            sig = envelope["signature"]
        except (KeyError, ValueError, TypeError):
            raise AttestationError("MALFORMED", "malformed attestation envelope") from None
        if not isinstance(p, dict) or p.get("typ") != TYP:
            raise AttestationError("MALFORMED", "not an IPN identity attestation")
        if p.get("participant_id") != participant_id:
            raise AttestationError("WRONG_ISSUER", "attestation was issued by a different participant")
        if not self._v.verify(participant_id, raw, sig, now=now):
            raise AttestationError("BAD_SIGNATURE", "attestation signature invalid")
        if p.get("purpose") != purpose:
            raise AttestationError("WRONG_PURPOSE", f"attestation is for {p.get('purpose')}, not {purpose}")
        jti = p.get("jti")
        if not isinstance(jti, str) or not 16 <= len(jti) <= 64:
            raise AttestationError("NO_JTI", "attestation id (jti) missing")
        if p.get("subject") != subject_digest(jti, normalized_pin):
            raise AttestationError("WRONG_CARD", "attestation is for a different Ghana Card")
        if p.get("method") not in METHODS or not p.get("nia_ref"):
            raise AttestationError("NO_NIA_REF", "attestation lacks an NIA biometric reference and method")
        verified_at, iat = _ts(p.get("verified_at")), _ts(p.get("iat"))
        if not (now - FRESHNESS <= verified_at <= now + CLOCK_SKEW) or abs(now - iat) > FRESHNESS:
            raise AttestationError("NOT_FRESH", "biometric verification is not fresh (older than 5 minutes)")
        if bound_ref is not None and p.get("bound_ref") != bound_ref:
            raise AttestationError("WRONG_BINDING", "attestation is bound to a different claim or transfer")
        if account_token is not None and (p.get("account_token") != account_token
                                          or p.get("account_holder_verified") is not True):
            raise AttestationError("ACCOUNT_NOT_PROVEN", "attestation does not confirm the claimant holds the target account")
        try:
            cur.execute("SAVEPOINT attestation_insert")
            cur.execute("""INSERT INTO id_attestations (jti, participant_id, purpose, ghana_card_hash, nia_ref, method,
                               verified_at, bound_ref, signature_sha256) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                        (jti, participant_id, purpose, card_hash, str(p["nia_ref"])[:128], p["method"], verified_at,
                         bound_ref, hashlib.sha256(sig.encode()).hexdigest()))
            cur.execute("RELEASE SAVEPOINT attestation_insert")
        except pgerr.UniqueViolation:
            cur.execute("ROLLBACK TO SAVEPOINT attestation_insert")
            raise AttestationError("REPLAY", "attestation already used (replay)") from None
        return p
