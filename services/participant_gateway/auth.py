"""Per-request authentication and tenant binding (Invariants 1 & 2, spec §6).

Runs after mTLS 1.3 termination. The TLS layer must already have verified the client
certificate chain against the IPN participant CA and passed the peer identity here.

This module deliberately does NOT implement the post-quantum hybrid signature itself.
It takes a SignatureVerifier, which in production must be ELEPAY's elepay-crypto
verifier bound to the per-participant HSM certificate / JWKS registry. No production
verifier ships in this repository, so this cannot be deployed as-is (SPEC_REVIEW R10).

Signing input (v1) binds more than spec v2.1's "body + timestamp" so a valid signature
cannot be replayed to another endpoint, under another idempotency key, or as another
participant:
    "ELEPAY-IPN-REQ-v1\n" METHOD "\n" PATH "\n" PARTICIPANT "\n" TIMESTAMP "\n"
    IDEMPOTENCY_KEY "\n" hex(SHA-256(body))
"""
from __future__ import annotations

import hashlib
import hmac
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Mapping, Optional, Protocol

MAX_SKEW_S = 30


def replay_ttl_s(max_skew_s: int = MAX_SKEW_S) -> int:
    """Acceptance window is 2 x skew (now - 30 s .. now + 30 s); keep entries twice that long."""
    return 4 * max_skew_s


class AuthError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(f"{status} {code}")
        self.status, self.code = status, code


@dataclass(frozen=True)
class PeerIdentity:
    participant_id: str       # from the verified certificate SAN/CN
    cert_fingerprint: str     # SHA-256 of the presented leaf certificate


@dataclass(frozen=True)
class ParticipantRecord:
    participant_id: str
    status: str
    cert_fingerprint: str


@dataclass(frozen=True)
class AuthContext:
    participant_id: str
    status: str
    idempotency_key: uuid.UUID
    timestamp: datetime


class SignatureVerifier(Protocol):
    def verify(self, participant_id: str, signing_input: bytes, signature: str) -> bool: ...


class ReplayCache(Protocol):
    def add_if_absent(self, key: str, ttl_s: int) -> bool: ...


class InMemoryReplayCache:
    """Single-process cache for tests. Production needs a store shared by every gateway
    instance serving the participant (e.g. per-participant Redis with SET NX EX)."""

    def __init__(self):
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def add_if_absent(self, key: str, ttl_s: int) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._seen) > 100_000:
                self._seen = {k: v for k, v in self._seen.items() if v > now}
            exp = self._seen.get(key)
            if exp is not None and exp > now:
                return False
            self._seen[key] = now + ttl_s
            return True


def signing_input(method: str, path: str, participant_id: str, timestamp: str, idem_key: str, body: bytes) -> bytes:
    return "\n".join(["ELEPAY-IPN-REQ-v1", method.upper(), path, participant_id, timestamp, idem_key,
                      hashlib.sha256(body).hexdigest()]).encode("utf-8")


def _parse_ts(value: str) -> datetime:
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise AuthError(400, "BAD_TIMESTAMP") from None
    if ts.tzinfo is None:
        raise AuthError(400, "BAD_TIMESTAMP")
    return ts.astimezone(timezone.utc)


def authenticate(*, method: str, path: str, headers: Mapping[str, str], body: bytes,
                 peer: Optional[PeerIdentity], registry: Callable[[str], Optional[ParticipantRecord]],
                 verifier: SignatureVerifier, replay: ReplayCache,
                 on_bad_signature: Callable[[str], None] = lambda pid: None,
                 now: Optional[datetime] = None, max_skew_s: int = MAX_SKEW_S) -> AuthContext:
    h = {k.lower(): v for k, v in headers.items()}
    if peer is None:
        raise AuthError(401, "NO_CLIENT_CERT")

    claimed = h.get("x-participant-id", "")
    if not hmac.compare_digest(claimed.encode(), peer.participant_id.encode()):
        raise AuthError(403, "PARTICIPANT_MISMATCH")
    rec = registry(peer.participant_id)
    if rec is None or not hmac.compare_digest(rec.cert_fingerprint.encode(), peer.cert_fingerprint.encode()):
        raise AuthError(403, "CERT_NOT_REGISTERED")
    if rec.status == "SUSPENDED":
        raise AuthError(403, "PARTICIPANT_SUSPENDED")

    raw_key = h.get("x-idempotency-key", "")
    try:
        idem = uuid.UUID(raw_key)
    except ValueError:
        raise AuthError(400, "BAD_IDEMPOTENCY_KEY") from None
    if str(idem) != raw_key.lower():
        raise AuthError(400, "BAD_IDEMPOTENCY_KEY")

    raw_ts = h.get("x-timestamp", "")
    ts = _parse_ts(raw_ts)
    now = now or datetime.now(timezone.utc)
    if abs((now - ts).total_seconds()) > max_skew_s:
        raise AuthError(401, "STALE_TIMESTAMP")

    sig = h.get("x-signature-pq", "")
    if not sig:
        raise AuthError(401, "MISSING_SIGNATURE")
    msg = signing_input(method, path, peer.participant_id, raw_ts, raw_key, body)
    if not verifier.verify(peer.participant_id, msg, sig):
        on_bad_signature(peer.participant_id)          # feeds KillSwitch trigger 1 (> 20/min)
        raise AuthError(401, "BAD_SIGNATURE")

    # Only authenticated requests reach the replay cache, so it cannot be flooded by forgeries.
    # TTL = 2x the whole acceptance window (2 x 2 x skew = 120 s): margin for clock drift between
    # gateway nodes and cache eviction. The cache must be shared by every gateway instance that
    # can serve this participant, or the participant's ingress pinned to one site (v2.1 §5).
    replay_key = peer.participant_id + ":" + hashlib.sha256(sig.encode()).hexdigest()
    if not replay.add_if_absent(replay_key, ttl_s=replay_ttl_s(max_skew_s)):
        raise AuthError(401, "REPLAY")
    return AuthContext(peer.participant_id, rec.status, idem, ts)
