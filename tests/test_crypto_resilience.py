import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from packages.elepay_crypto import HybridJwsVerifier, KeyRegistry, SoftwareHybridSigner
from packages.elepay_crypto.hybrid_jws import b64u, b64u_decode
from services.participant_gateway import AuthError, InMemoryReplayCache, ParticipantRecord, PeerIdentity, authenticate
from services.participant_gateway import signing_input
from services.participant_gateway.resilience import CircuitBreaker, CircuitOpen, ParticipantRateLimiter, TokenBucket

NOW = datetime.now(timezone.utc)
A = SoftwareHybridSigner("bank-a-2026-12")
B = SoftwareHybridSigner("bank-b-2026-12")


@pytest.fixture
def reg():
    r = KeyRegistry()
    r.register(A.public_jwk(participant_id="GH-BANK-001", not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=90)))
    r.register(B.public_jwk(participant_id="GH-BANK-002", not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=90)))
    return r


def test_roundtrip(reg):
    v = HybridJwsVerifier(reg)
    assert v.verify("GH-BANK-001", b"payload", A.sign(b"payload"))


def test_tamper_payload_or_signature_fails(reg):
    v = HybridJwsVerifier(reg)
    sig = A.sign(b"payload")
    assert not v.verify("GH-BANK-001", b"payloaD", sig)
    h, _, s = sig.split(".")
    raw = bytearray(b64u_decode(s))
    for pos in (10, len(raw) - 5):          # flip a byte in the ML-DSA part, then in the ECDSA part
        bad = bytearray(raw); bad[pos] ^= 1
        assert not v.verify("GH-BANK-001", b"payload", f"{h}..{b64u(bytes(bad))}")


def test_each_component_is_required(reg):
    """Stripping or zeroing either component (downgrade attempt) must fail."""
    v = HybridJwsVerifier(reg)
    h, _, s = A.sign(b"p").split(".")
    raw = b64u_decode(s)
    assert not v.verify("GH-BANK-001", b"p", f"{h}..{b64u(raw[:3309])}")              # ML-DSA only
    assert not v.verify("GH-BANK-001", b"p", f"{h}..{b64u(raw[3309:])}")              # ECDSA only
    assert not v.verify("GH-BANK-001", b"p", f"{h}..{b64u(bytes(3309) + raw[3309:])}")


def test_header_cannot_be_swapped(reg):
    v = HybridJwsVerifier(reg)
    sig = A.sign(b"p")
    other_header = B.sign(b"p").split(".")[0]
    assert not v.verify("GH-BANK-001", b"p", other_header + sig[sig.index("."):])
    alg_none = b64u(b'{"alg":"none","b64":false,"crit":["b64"],"kid":"bank-a-2026-12","typ":"elepay-ipn+jws"}')
    assert not v.verify("GH-BANK-001", b"p", alg_none + sig[sig.index("."):])


def test_key_bound_to_participant(reg):
    assert not HybridJwsVerifier(reg).verify("GH-BANK-002", b"p", A.sign(b"p"))


def test_rotation_and_revocation(reg):
    v = HybridJwsVerifier(reg)
    new = SoftwareHybridSigner("bank-a-2027-03")
    reg.register(new.public_jwk(participant_id="GH-BANK-001", not_before=NOW - timedelta(seconds=1),
                                not_after=NOW + timedelta(days=180)))
    assert v.verify("GH-BANK-001", b"p", A.sign(b"p")) and v.verify("GH-BANK-001", b"p", new.sign(b"p"))
    reg.revoke("bank-a-2026-12")
    assert not v.verify("GH-BANK-001", b"p", A.sign(b"p"))
    assert v.verify("GH-BANK-001", b"p", new.sign(b"p"))
    assert reg.active_kids("GH-BANK-001") == ["bank-a-2027-03"]


def test_expired_and_not_yet_valid_keys(reg):
    future = SoftwareHybridSigner("future")
    reg.register(future.public_jwk(participant_id="GH-BANK-001", not_before=NOW + timedelta(hours=1),
                                   not_after=NOW + timedelta(days=1)))
    v = HybridJwsVerifier(reg)
    assert not v.verify("GH-BANK-001", b"p", future.sign(b"p"))
    assert not v.verify("GH-BANK-001", b"p", A.sign(b"p"), now=NOW + timedelta(days=91))


def test_registry_rejects_kid_rebinding_and_bad_keys(reg):
    with pytest.raises(ValueError):
        reg.register(B.public_jwk(participant_id="GH-BANK-001", not_before=NOW, not_after=NOW + timedelta(days=1))
                     | {"kid": "bank-b-2026-12"})
    jwk = A.public_jwk(participant_id="X", not_before=NOW, not_after=NOW + timedelta(days=1)) | {"kid": "k2"}
    jwk["ec"] = dict(jwk["ec"], y=b64u((5).to_bytes(32, "big")))          # point not on curve
    with pytest.raises(ValueError):
        reg.register(jwk)


def test_gateway_end_to_end_with_real_pq_signature(reg):
    body, key = b"<Document/>", str(uuid.uuid4())
    ts = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    sig = A.sign(signing_input("POST", "/v1/iso20022/pacs008", "GH-BANK-001", ts, key, body))
    headers = {"X-Participant-ID": "GH-BANK-001", "X-Idempotency-Key": key, "X-Timestamp": ts, "X-Signature-PQ": sig}
    kwargs = dict(method="POST", path="/v1/iso20022/pacs008", headers=headers, body=body,
                  peer=PeerIdentity("GH-BANK-001", "fp-a"),
                  registry={"GH-BANK-001": ParticipantRecord("GH-BANK-001", "ACTIVE", "fp-a")}.get,
                  verifier=HybridJwsVerifier(reg), replay=InMemoryReplayCache(), now=NOW)
    assert authenticate(**kwargs).participant_id == "GH-BANK-001"
    with pytest.raises(AuthError, match="BAD_SIGNATURE"):
        authenticate(**{**kwargs, "body": b"<Document>tampered</Document>"})


def test_verify_latency_fits_ingress_budget(reg):
    v, sig = HybridJwsVerifier(reg), A.sign(b"x" * 4096)
    t0 = time.perf_counter()
    for _ in range(50):
        assert v.verify("GH-BANK-001", b"x" * 4096, sig)
    per_ms = (time.perf_counter() - t0) * 1000 / 50
    assert per_ms < 10, f"hybrid verify took {per_ms:.2f} ms"


# ------------------------------------------------------------------ resilience
class Clock:
    def __init__(self): self.t = 0.0
    def __call__(self): return self.t


def test_token_bucket_burst_and_refill():
    c = Clock(); b = TokenBucket(rate=10, capacity=5, clock=c)
    assert sum(b.try_acquire() for _ in range(10)) == 5
    c.t += 0.25
    assert sum(b.try_acquire() for _ in range(10)) == 2


def test_rate_limits_are_per_participant():
    c = Clock(); rl = ParticipantRateLimiter({"pacs008": (1, 3)}, clock=c)
    assert [rl.allow("A", "pacs008") for _ in range(5)] == [True, True, True, False, False]
    assert all(rl.allow("B", "pacs008") for _ in range(3))        # B unaffected by A's flood


def test_circuit_breaker_lifecycle():
    c = Clock(); cb = CircuitBreaker(failure_threshold=3, min_calls=3, window_s=10, cooldown_s=5, clock=c)
    for _ in range(3):
        cb.record(False)
    assert cb.state == "OPEN"
    with pytest.raises(CircuitOpen):
        cb.before_call()
    c.t += 5
    assert cb.state == "HALF_OPEN"
    cb.before_call()
    with pytest.raises(CircuitOpen):
        cb.before_call()                  # only one probe in flight
    cb.record(False)
    assert cb.state == "OPEN"
    c.t += 5; cb.before_call(); cb.record(True)
    assert cb.state == "CLOSED"


def test_circuit_breaker_window_forgets_old_failures():
    c = Clock(); cb = CircuitBreaker(failure_threshold=3, min_calls=3, window_s=10, clock=c)
    cb.record(False); cb.record(False); c.t += 11; cb.record(False); cb.record(True)
    assert cb.state == "CLOSED"
