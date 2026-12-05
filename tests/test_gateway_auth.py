import hashlib
import hmac
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from services.participant_gateway import (AuthError, InMemoryReplayCache, ParticipantRecord, PeerIdentity,
                                          authenticate, signing_input)

NOW = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
REG = {"GH-BANK-001": ParticipantRecord("GH-BANK-001", "ACTIVE", "fp-a"),
       "GH-BANK-002": ParticipantRecord("GH-BANK-002", "SUSPENDED", "fp-b")}
KEYS = {"GH-BANK-001": b"k-a", "GH-BANK-002": b"k-b"}


class TestOnlyHmacVerifier:
    """TEST DOUBLE. Stands in for the elepay-crypto PQ-hybrid verifier, which is not in this repo."""
    def verify(self, pid, msg, sig):
        return hmac.compare_digest(hmac.new(KEYS[pid], msg, hashlib.sha256).hexdigest(), sig)


def signed(pid="GH-BANK-001", body=b"<x/>", ts=NOW, path="/v1/iso20022/pacs008", key=None, sign_as=None):
    key = key or str(uuid.uuid4())
    t = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
    sig = hmac.new(KEYS[sign_as or pid], signing_input("POST", path, pid, t, key, body), hashlib.sha256).hexdigest()
    return {"X-Participant-ID": pid, "X-Idempotency-Key": key, "X-Timestamp": t, "X-Signature-PQ": sig}


def call(headers, body=b"<x/>", peer=PeerIdentity("GH-BANK-001", "fp-a"), path="/v1/iso20022/pacs008",
         replay=None, bad=None):
    return authenticate(method="POST", path=path, headers=headers, body=body, peer=peer, registry=REG.get,
                        verifier=TestOnlyHmacVerifier(), replay=replay or InMemoryReplayCache(),
                        on_bad_signature=(bad.append if bad is not None else (lambda p: None)), now=NOW)


def test_valid_request():
    assert call(signed()).participant_id == "GH-BANK-001"


@pytest.mark.parametrize("mutate,status,code", [
    (lambda h: h.update({"X-Participant-ID": "GH-BANK-002"}), 403, "PARTICIPANT_MISMATCH"),
    (lambda h: h.update({"X-Idempotency-Key": "not-a-uuid"}), 400, "BAD_IDEMPOTENCY_KEY"),
    (lambda h: h.update({"X-Timestamp": "2026-12-05T12:00:00"}), 400, "BAD_TIMESTAMP"),
    (lambda h: h.pop("X-Signature-PQ"), 401, "MISSING_SIGNATURE"),
])
def test_header_rules(mutate, status, code):
    h = signed(); mutate(h)
    with pytest.raises(AuthError) as ei:
        call(h)
    assert (ei.value.status, ei.value.code) == (status, code)


def test_skew_window():
    call(signed(ts=NOW - timedelta(seconds=30)))
    with pytest.raises(AuthError, match="STALE_TIMESTAMP"):
        call(signed(ts=NOW - timedelta(seconds=31)))
    with pytest.raises(AuthError, match="STALE_TIMESTAMP"):
        call(signed(ts=NOW + timedelta(seconds=31)))


def test_tampered_body_and_cross_endpoint_replay_fail_and_feed_killswitch():
    bad = []
    with pytest.raises(AuthError, match="BAD_SIGNATURE"):
        call(signed(body=b"<x/>"), body=b"<y/>", bad=bad)
    with pytest.raises(AuthError, match="BAD_SIGNATURE"):
        call(signed(path="/v1/iso20022/pacs002"), path="/v1/iso20022/pacs004", bad=bad)
    assert bad == ["GH-BANK-001", "GH-BANK-001"]


def test_signature_by_other_participant_rejected():
    with pytest.raises(AuthError, match="BAD_SIGNATURE"):
        call(signed(sign_as="GH-BANK-002"))


def test_replay_within_window_rejected():
    cache, h = InMemoryReplayCache(), signed()
    call(h, replay=cache)
    with pytest.raises(AuthError, match="REPLAY"):
        call(h, replay=cache)


def test_unregistered_cert_or_suspended_participant():
    with pytest.raises(AuthError, match="CERT_NOT_REGISTERED"):
        call(signed(), peer=PeerIdentity("GH-BANK-001", "fp-rogue"))
    with pytest.raises(AuthError, match="PARTICIPANT_SUSPENDED"):
        call(signed("GH-BANK-002"), peer=PeerIdentity("GH-BANK-002", "fp-b"))
    with pytest.raises(AuthError, match="NO_CLIENT_CERT"):
        call(signed(), peer=None)
