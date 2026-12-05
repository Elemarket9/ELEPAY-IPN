"""Post-quantum hybrid detached JWS: ML-DSA-65 (FIPS 204) AND ECDSA P-256.

A signature is valid only if BOTH component signatures verify, so it stays secure while
either algorithm remains unbroken. There is no algorithm negotiation: the header must name
exactly ALG, which rules out downgrade to a single component.

Wire format (detached, unencoded payload per RFC 7797):
    BASE64URL(protected_header) ".." BASE64URL(mldsa_sig || ecdsa_raw_sig)
    protected_header = {"alg": ALG, "kid": <kid>, "b64": false, "crit": ["b64"], "typ": TYP}
    signing_input    = ASCII(BASE64URL(protected_header)) "." payload
    M'               = PREFIX || SHA-512(signing_input)   (each component signs M')
ML-DSA-65 uses context CONTEXT; ECDSA uses SHA-256 and a fixed 64-byte r||s encoding.

ALG is a private identifier. IETF composite-signature identifiers are still drafts; pin the
final ones in the participant rulebook and bump PREFIX when they change (SPEC_REVIEW R10).
Private keys belong in an HSM: SoftwareHybridSigner exists for tests and development only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ALG = "ELEPAY-MLDSA65-ES256-v1"
TYP = "elepay-ipn+jws"
PREFIX = b"ELEPAY-IPN-COMPOSITE-SIG-v1\x00"
CONTEXT = b"elepay-ipn"
MLDSA65_SIG_LEN = 3309
MLDSA65_PUB_LEN = 1952
EC_SIG_LEN = 64
MAX_HEADER_LEN = 512


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                                        for c in text):
        raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _composite_message(header_b64: str, payload: bytes) -> bytes:
    return PREFIX + hashlib.sha512(header_b64.encode("ascii") + b"." + payload).digest()


def _header(kid: str) -> str:
    h = {"alg": ALG, "kid": kid, "b64": False, "crit": ["b64"], "typ": TYP}
    return b64u(json.dumps(h, separators=(",", ":"), sort_keys=True).encode())


class Signer(Protocol):
    kid: str

    def sign(self, payload: bytes) -> str: ...


class SoftwareHybridSigner:
    """DEVELOPMENT/TEST ONLY. Production signing keys live in the HSM."""

    def __init__(self, kid: str, pq_key: Optional[mldsa.MLDSA65PrivateKey] = None,
                 ec_key: Optional[ec.EllipticCurvePrivateKey] = None):
        self.kid = kid
        self._pq = pq_key or mldsa.MLDSA65PrivateKey.generate()
        self._ec = ec_key or ec.generate_private_key(ec.SECP256R1())

    def sign(self, payload: bytes) -> str:
        header = _header(self.kid)
        m = _composite_message(header, payload)
        pq_sig = self._pq.sign(m, CONTEXT)
        r, s = decode_dss_signature(self._ec.sign(m, ec.ECDSA(hashes.SHA256())))
        return header + ".." + b64u(pq_sig + r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    def public_jwk(self, *, participant_id: str, not_before: datetime, not_after: datetime) -> dict:
        nums = self._ec.public_key().public_numbers()
        return {"kid": self.kid, "kty": "COMPOSITE", "alg": ALG, "participant_id": participant_id,
                "pq": b64u(self._pq.public_key().public_bytes_raw()),
                "ec": {"crv": "P-256", "x": b64u(nums.x.to_bytes(32, "big")), "y": b64u(nums.y.to_bytes(32, "big"))},
                "nbf": int(not_before.timestamp()), "exp": int(not_after.timestamp())}


@dataclass
class _Key:
    kid: str
    participant_id: str
    pq: mldsa.MLDSA65PublicKey
    ec: ec.EllipticCurvePublicKey
    nbf: datetime
    exp: datetime
    revoked_at: Optional[datetime] = None


@dataclass
class KeyRegistry:
    """Per-participant public keys (JWKS). Rotation = register the new kid before the old one
    expires (overlap); revocation takes effect immediately. Production: backed by the HSM
    certificate registry and the participants.jwks_uri feed, with change control."""
    _keys: dict = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def register(self, jwk: dict) -> None:
        if jwk.get("kty") != "COMPOSITE" or jwk.get("alg") != ALG:
            raise ValueError("unsupported key type or algorithm")
        pq_raw = b64u_decode(jwk["pq"])
        if len(pq_raw) != MLDSA65_PUB_LEN:
            raise ValueError("bad ML-DSA-65 public key length")
        if jwk["ec"].get("crv") != "P-256":
            raise ValueError("EC component must be P-256")
        x = int.from_bytes(b64u_decode(jwk["ec"]["x"]), "big")
        y = int.from_bytes(b64u_decode(jwk["ec"]["y"]), "big")
        ec_pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()   # validates the point
        key = _Key(jwk["kid"], jwk["participant_id"], mldsa.MLDSA65PublicKey.from_public_bytes(pq_raw), ec_pub,
                   datetime.fromtimestamp(jwk["nbf"], timezone.utc), datetime.fromtimestamp(jwk["exp"], timezone.utc))
        if key.exp <= key.nbf:
            raise ValueError("key validity window is empty")
        with self._lock:
            existing = self._keys.get(key.kid)
            if existing and existing.participant_id != key.participant_id:
                raise ValueError("kid already bound to another participant")
            self._keys[key.kid] = key

    def revoke(self, kid: str, at: Optional[datetime] = None) -> None:
        with self._lock:
            self._keys[kid].revoked_at = at or datetime.now(timezone.utc)

    def usable(self, kid: str, participant_id: str, now: datetime) -> Optional[_Key]:
        k = self._keys.get(kid)
        if k is None or k.participant_id != participant_id:
            return None
        if k.revoked_at is not None and now >= k.revoked_at:
            return None
        if not (k.nbf <= now < k.exp):
            return None
        return k

    def active_kids(self, participant_id: str, now: Optional[datetime] = None) -> list[str]:
        now = now or datetime.now(timezone.utc)
        return [k for k in list(self._keys) if self.usable(k, participant_id, now)]


class HybridJwsVerifier:
    """Implements services.participant_gateway.SignatureVerifier."""

    def __init__(self, registry: KeyRegistry):
        self._reg = registry

    def verify(self, participant_id: str, signing_input: bytes, signature: str,
               now: Optional[datetime] = None) -> bool:
        try:
            header_b64, empty, sig_b64 = signature.split(".")
            if empty != "" or len(header_b64) > MAX_HEADER_LEN:
                return False
            header = json.loads(b64u_decode(header_b64))
            if (not isinstance(header, dict) or header.get("alg") != ALG or header.get("b64") is not False
                    or header.get("crit") != ["b64"] or header.get("typ") != TYP or not isinstance(header.get("kid"), str)):
                return False
            key = self._reg.usable(header["kid"], participant_id, now or datetime.now(timezone.utc))
            if key is None:
                return False
            sig = b64u_decode(sig_b64)
            if len(sig) != MLDSA65_SIG_LEN + EC_SIG_LEN:
                return False
            m = _composite_message(header_b64, signing_input)
            pq_sig, ec_raw = sig[:MLDSA65_SIG_LEN], sig[MLDSA65_SIG_LEN:]
            key.pq.verify(pq_sig, m, CONTEXT)
            r, s = int.from_bytes(ec_raw[:32], "big"), int.from_bytes(ec_raw[32:], "big")
            key.ec.verify(encode_dss_signature(r, s), m, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError, KeyError, TypeError, json.JSONDecodeError, UnicodeDecodeError):
            return False
