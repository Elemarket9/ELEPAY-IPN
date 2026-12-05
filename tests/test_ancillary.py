import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import hmac
import json
import os
from uuid import uuid4

import pytest

from ipn.ancillary import Ancillary, AncillaryError, Principal, canonical_alias, checked_amount


KEY = b"a" * 32
VERIFIER = b"v" * 32
A = Principal("BANK-A", "merchant1")
B = Principal("BANK-B", "customer1")
C = Principal("BANK-C", "customer2")


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def attest(svc, principal, kind, value, *, now=None, masked="Kofi B.", expires=240, nonce=None):
    now = now or datetime.now(timezone.utc)
    claim = {
        "participant": principal.participant,
        "account": principal.account,
        "kind": kind,
        "alias_digest": svc.alias_digest(kind, value).hex(),
        "masked_name": masked,
        "nonce": str(nonce or uuid4()),
        "exp": int((now + timedelta(seconds=expires)).timestamp()),
    }
    body = _b64(json.dumps(claim, separators=(",", ":")).encode("utf-8"))
    sig = hmac.digest(VERIFIER, b"ipn.alias.attestation.v1\0" + body.encode("ascii"), hashlib.sha256)
    return f"{body}.{_b64(sig)}"


def test_normalize_alias_without_guessing_email_case():
    assert canonical_alias("phone", "+233201234567") == "+233201234567"
    assert canonical_alias("email", "Person@ELePAY.Example") == "Person@elepay.example"
    assert canonical_alias("handle", "AKWAABA-01") == "akwaaba-01"
    for kind, value in (("phone", "0201234567"), ("phone", "+233 20 1234567"),
                        ("email", "first..last@example.com"), ("handle", "@foo"), ("other", "foo")):
        with pytest.raises(AncillaryError, match="INVALID_ALIAS"):
            canonical_alias(kind, value)


def test_rtp_decimal_is_exact_and_bounded():
    assert str(checked_amount("36.1234")) == "36.1234"
    assert str(checked_amount("36")) == "36.0000"
    assert str(checked_amount(Decimal("0.00010"))) == "0.0001"
    for value in ("0", "-1", ".1", "1e8", "1.23456", "10000000000000000", Decimal("NaN"), 0.75):
        with pytest.raises(AncillaryError, match="INVALID_AMOUNT"):
            checked_amount(value)


def test_attestation_is_bound_to_owner_alias_and_deadline():
    svc = Ancillary(lambda: None, KEY, VERIFIER)
    now = datetime.now(timezone.utc)
    digest = svc.alias_digest("handle", "telco")
    valid = attest(svc, A, "handle", "TELCO", now=now)
    assert svc._verify_attestation(A, "handle", digest, valid, now)[0] == "Kofi B."
    with pytest.raises(AncillaryError, match="INVALID_ALIAS_ATTESTATION"):
        svc._verify_attestation(B, "handle", digest, valid, now)
    with pytest.raises(AncillaryError, match="INVALID_ALIAS_ATTESTATION"):
        svc._verify_attestation(A, "handle", svc.alias_digest("handle", "abc"), valid, now)
    with pytest.raises(AncillaryError, match="INVALID_ALIAS_ATTESTATION"):
        svc._verify_attestation(A, "handle", digest, valid, now + timedelta(seconds=300))
    with pytest.raises(AncillaryError, match="INVALID_ALIAS_ATTESTATION"):
        svc._verify_attestation(A, "handle", digest, attest(svc, A, "handle", "telco", masked="Full Legal Name"), now)
    with pytest.raises(AncillaryError, match="INVALID_ALIAS_ATTESTATION"):
        svc._verify_attestation(A, "handle", digest, valid + ".", now)
    assert digest != Ancillary(lambda: None, b"z" * 32, VERIFIER).alias_digest("handle", "telco")


@pytest.fixture
def service():
    dsn, adm = os.getenv("IPN_TEST_DSN"), os.getenv("IPN_DB_DSN")
    if not dsn or not adm:
        pytest.skip("Run tests/run-postgres.sh for least-privilege integration tests")
    import psycopg
    return Ancillary(lambda: psycopg.connect(dsn), KEY, VERIFIER, signature_limit=2), lambda: psycopg.connect(adm)


def unique_alias():
    return "ipn-" + uuid4().hex


def test_alias_routing_and_verified_port_are_tenant_bound(service):
    svc, owner = service
    value = unique_alias()
    svc.register_alias(A, "handle", value, attest(svc, A, "handle", value))
    assert svc.resolve_alias(B, "handle", unique_alias()) is None
    match = svc.resolve_alias(B, "handle", value)
    assert match is not None and match.masked_name == "Kofi B." and match.participant == A.participant
    assert svc.route_target(B, match.token) == A
    with pytest.raises(AncillaryError, match="TOKEN_NOT_FOUND"):
        svc.route_target(Principal(B.participant, "another-account"), match.token)
    with pytest.raises(AncillaryError, match="ALIAS_NOT_FOUND"):
        svc.begin_port(C, "handle", value, B)
    port = svc.begin_port(A, "handle", value, B)
    with pytest.raises(AncillaryError, match="TOKEN_NOT_FOUND"):
        svc.claim_port(C, "handle", value, port, attest(svc, C, "handle", value))
    svc.claim_port(B, "handle", value, port, attest(svc, B, "handle", value, masked="Ama A."))
    with pytest.raises(AncillaryError, match="TOKEN_NOT_FOUND"):
        svc.claim_port(B, "handle", value, port, attest(svc, B, "handle", value))
    with pytest.raises(AncillaryError, match="TOKEN_NOT_FOUND"):
        svc.route_target(B, match.token)
    updated = svc.resolve_alias(C, "handle", value)
    assert updated is not None and updated.masked_name == "Ama A."
    assert svc.route_target(C, updated.token) == B
    with owner() as c:
        assert c.execute("SELECT digest FROM ipn_alias WHERE digest=%s",
                         (svc.alias_digest("handle", value),)).fetchone() == (svc.alias_digest("handle", value),)
        cols = c.execute("SELECT column_name FROM information_schema.columns WHERE table_name='ipn_alias'").fetchall()
        assert ("clear_alias",) not in cols and ("alias",) not in cols


def test_alias_lookup_quota_shared_across_accounts_but_not_participants(service):
    svc, owner = service
    rate = Ancillary(svc.connect, KEY, VERIFIER, lookup_limit=2)
    with owner() as c:
        c.execute("DELETE FROM ipn_alias_lookup WHERE requester_participant IN ('BANK-A', 'BANK-C')")
    first = Principal("BANK-A", "lookup-1")
    second = Principal("BANK-A", "lookup-2")
    assert rate.resolve_alias(first, "handle", unique_alias()) is None
    assert rate.resolve_alias(second, "handle", unique_alias()) is None
    with pytest.raises(AncillaryError, match="LOOKUP_RATE_LIMIT"):
        rate.resolve_alias(second, "handle", unique_alias())
    assert rate.resolve_alias(C, "handle", unique_alias()) is None


def test_address_challenge_nonce_is_one_time(service):
    svc, _ = service
    nonce = uuid4()
    first, second = unique_alias(), unique_alias()
    svc.register_alias(A, "handle", first, attest(svc, A, "handle", first, nonce=nonce))
    with pytest.raises(AncillaryError, match="ALIAS_ATTESTATION_ALREADY_USED"):
        svc.register_alias(A, "handle", second, attest(svc, A, "handle", second, nonce=nonce))


def test_kyb_request_to_pay_is_idempotent_and_decisions_are_payer_only(service):
    svc, owner = service
    actor = Principal("BANK-A", "merchant-" + uuid4().hex)
    idem = uuid4().hex
    with pytest.raises(AncillaryError, match="MERCHANT_NOT_VERIFIED"):
        svc.create_request(actor, B, "6.25", idem)
    with owner() as c:
        c.execute(
            "INSERT INTO ipn_verified_merchant(participant,account,approved_at) VALUES (%s,%s,clock_timestamp())",
            (actor.participant, actor.account),
        )
    with ThreadPoolExecutor(4) as pool:
        items = list(pool.map(lambda _: svc.create_request(actor, B, "6.250", idem), range(4)))
    req = items[0]
    assert all(r.reference == req.reference for r in items)
    assert req.amount == Decimal("6.2500") and req.currency == "GHS" and req.state == "PENDING"
    with pytest.raises(AncillaryError, match="IDEMPOTENCY_CONFLICT"):
        svc.create_request(actor, B, "6.26", idem)
    with pytest.raises(AncillaryError, match="PAYMENT_REQUEST_NOT_FOUND"):
        svc.get_request(C, req.reference)
    with pytest.raises(AncillaryError, match="PAYMENT_REQUEST_NOT_FOUND"):
        svc.decide_request(actor, req.reference, True)
    assert svc.decide_request(B, req.reference, True).state == "ACCEPTED"
    assert svc.decide_request(B, req.reference, True).state == "ACCEPTED"
    with pytest.raises(AncillaryError, match="PAYMENT_REQUEST_ALREADY_DECIDED"):
        svc.decide_request(B, req.reference, False)
    expired = svc.create_request(actor, B, "1", uuid4().hex)
    with owner() as c:
        c.execute("UPDATE ipn_payment_request SET expires_at=clock_timestamp() WHERE reference=%s", (expired.reference,))
    with pytest.raises(AncillaryError, match="PAYMENT_REQUEST_EXPIRED"):
        svc.decide_request(B, expired.reference, True)
    assert svc.get_request(actor, expired.reference).state == "EXPIRED"


def test_merchant_registry_is_not_self_writable(service):
    import psycopg
    svc, _ = service
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with svc.connect() as c:
            c.execute(
                "INSERT INTO ipn_verified_merchant(participant,account,approved_at) VALUES ('BANK-A',%s,clock_timestamp())",
                ("should-not-enrol-" + uuid4().hex,),
            )


def test_bad_signature_quarantines_only_the_known_certificate_participant(service):
    svc, owner = service
    with owner() as c:
        c.execute("DELETE FROM ipn_risk_window WHERE participant='BANK-C'")
    try:
        assert not svc.record_bad_signature("NOT-REGISTERED")
        assert not svc.record_bad_signature(C.participant)
        assert not svc.record_bad_signature(C.participant)
        assert svc.record_bad_signature(C.participant)
        assert not svc.record_bad_signature(C.participant)
        with owner() as c:
            states = c.execute("SELECT id,status FROM participants ORDER BY id").fetchall()
            assert states == [("BANK-A", "ACTIVE"), ("BANK-B", "ACTIVE"), ("BANK-C", "QUARANTINED")]
        with pytest.raises(AncillaryError, match="PARTICIPANT_UNAVAILABLE"):
            svc.resolve_alias(C, "handle", unique_alias())
        assert svc.resolve_alias(A, "handle", unique_alias()) is None
    finally:
        # Fixture cleanup only; no runtime reactivation capability is granted.
        with owner() as c:
            c.execute("UPDATE participants SET status='ACTIVE' WHERE id='BANK-C' AND status='QUARANTINED'")
