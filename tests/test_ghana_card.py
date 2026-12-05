"""Ghana Card identity layer (L.I. 2523): claims, Direct-to-ID, verify-match, identity marks."""
import base64
import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal as D

import psycopg
import pytest

from packages.elepay_crypto import HybridJwsVerifier, KeyRegistry, SoftwareHybridSigner
from packages.elepay_crypto.hybrid_jws import b64u
from services.identity import (AttestationVerifier, IdentityHasher, IdentityService, InvalidGhanaCard,
                               RerouteNotAllowed, normalize_ghana_card, subject_digest)
from services.positions_ledger import reconcile
from tests.helpers import allocate, fund, position, req

PIN_AMA = "GHA-123456789-0"
PIN_KOFI = "GHA-987654321-5"
PARTS = ["GH-BANK-001", "GH-BANK-002", "GH-BANK-003", "GH-EMI-002", "GH-IMTO-007", "GH-PISP-009"]
SIGNERS = {p: SoftwareHybridSigner(f"{p}-k1") for p in PARTS}
NOW = lambda: datetime.now(timezone.utc)


@pytest.fixture
def ids(pool, ledger):
    reg = KeyRegistry()
    for p, s in SIGNERS.items():
        reg.register(s.public_jwk(participant_id=p, not_before=NOW() - timedelta(days=1), not_after=NOW() + timedelta(days=30)))
    svc = IdentityService(pool, ledger, IdentityHasher({1: os.urandom(32)}, 1), AttestationVerifier(HybridJwsVerifier(reg)))
    for b in ("GH-BANK-001", "GH-BANK-002", "GH-BANK-003"):
        fund(ledger, b, "100000")
    return svc


def attest(participant, purpose, pin, *, bound_ref=None, account_token=None, holder=True, age=timedelta(seconds=10),
           jti=None, signer=None, method="FACE_LIVENESS"):
    jti = jti or uuid.uuid4().hex
    t = NOW() - age
    payload = {"typ": "elepay-ipn+id-attestation", "jti": jti, "participant_id": participant, "purpose": purpose,
               "subject": subject_digest(jti, normalize_ghana_card(pin)), "nia_ref": f"NIA-{jti[:12]}", "method": method,
               "verified_at": t.isoformat(), "iat": t.isoformat(), "bound_ref": bound_ref, "account_token": account_token,
               "account_holder_verified": holder}
    raw = json.dumps(payload, separators=(",", ":")).encode()
    return {"payload": b64u(raw), "signature": (signer or SIGNERS[participant]).sign(raw)}


def claim(ids, sender="GH-BANK-003", pin=PIN_AMA, amount="500", **kw):
    cid = uuid.uuid4()
    return ids.create_claim(sender_participant=sender, receiver_pin=pin, amount=amount, claim_id=cid,
                            payload_hash=hashlib.sha256(cid.bytes).hexdigest(), **kw)


def redeem(ids, c, participant="GH-BANK-002", pin=PIN_AMA, token="acc-ama-1", **akw):
    return ids.redeem(participant_id=participant, pin=pin, target_account_token=token, claim_id=c.claim_id,
                      attestation=attest(participant, "CLAIM_REDEEM", pin, bound_ref=str(c.claim_id),
                                         account_token=token, **akw))


# ---------------------------------------------------------------- identity key
@pytest.mark.parametrize("raw", ["GHA-123456789-0", "gha123456789-0", " GHA 123456789 0 ", "GHA1234567890"])
def test_pin_normalises(raw):
    assert normalize_ghana_card(raw) == "GHA-123456789-0"


@pytest.mark.parametrize("raw", ["GHA-12345678-0", "GHB-123456789-0", "123456789", "GHA-123456789-00"])
def test_bad_pins_rejected(raw):
    with pytest.raises(InvalidGhanaCard):
        normalize_ghana_card(raw)


def test_no_raw_pin_is_stored(ids, sql):
    c = claim(ids)
    dump = json.dumps([list(map(str, r)) for r in sql.execute("SELECT * FROM id_claims").fetchall()])
    assert "123456789" not in dump and c.mtcn.replace("-", "") not in dump


# ---------------------------------------------------------------- claim-by-ID
def test_claim_reserved_at_switch_listed_and_redeemed(ids, ledger, sql, pool):
    c = claim(ids)
    assert len(c.mtcn) == 19 and position(sql, "GH-BANK-003") == (D("100000"), D("99500"), D("500"))
    assert reconcile(pool) == []
    listed = ids.list_claims(participant_id="GH-BANK-002", pin=PIN_AMA,
                             attestation=attest("GH-BANK-002", "LIST_CLAIMS", PIN_AMA))
    assert [r["claim_id"] for r in listed] == [c.claim_id]
    out = redeem(ids, c)
    assert out.state == "CLAIMED"
    assert position(sql, "GH-BANK-003")[0] == D("99500") and position(sql, "GH-BANK-002")[0] == D("100500")
    assert redeem(ids, c, jti=None).duplicate
    assert reconcile(pool) == []


def test_redeem_by_claim_code(ids, sql):
    c = claim(ids)
    out = ids.redeem(participant_id="GH-BANK-001", pin=PIN_AMA, target_account_token="a1", mtcn=c.mtcn.lower(),
                     attestation=attest("GH-BANK-001", "CLAIM_REDEEM", PIN_AMA, bound_ref=str(c.claim_id), account_token="a1"))
    assert out.state == "CLAIMED"


def test_claim_code_shown_once(ids):
    cid = uuid.uuid4(); ph = hashlib.sha256(cid.bytes).hexdigest()
    first = ids.create_claim(sender_participant="GH-BANK-003", receiver_pin=PIN_AMA, amount="10", claim_id=cid, payload_hash=ph)
    again = ids.create_claim(sender_participant="GH-BANK-003", receiver_pin=PIN_AMA, amount="10", claim_id=cid, payload_hash=ph)
    assert first.mtcn and again.duplicate and again.mtcn is None


def test_payout_only_into_bank_or_momo(ids, ledger, dc):
    c = claim(ids)
    assert redeem(ids, c, participant="GH-IMTO-007").reason_code == "PAYOUT_NOT_ALLOWED"     # IMTO: no cash-out
    assert redeem(ids, c, participant="GH-PISP-009").reason_code == "PAYOUT_NOT_ALLOWED"     # overlay
    out = redeem(ids, c, holder=False)                                                       # account not proven hers
    assert out.reason_code == "ATTESTATION_ACCOUNT_NOT_PROVEN"
    allocate(ledger, dc, "GH-EMI-002", "10")
    assert redeem(ids, c, participant="GH-EMI-002", token="momo-024").state == "CLAIMED"     # MoMo wallet: allowed


def test_imto_sends_through_its_sponsor(ids, ledger, dc, sql, pool):
    rid = ledger.request_sub_account_change(dc, "GH-IMTO-007", "ALLOCATE", "5000", requested_by="bank3.ops")
    dc.approve(rid, "bank3.risk"); ledger.execute_sub_account_change(rid, "GH-IMTO-007")
    c = claim(ids, sender="GH-IMTO-007", amount="750", metadata={"imto_ref": "WU-778812"})
    assert redeem(ids, c, participant="GH-BANK-001", token="a").state == "CLAIMED"
    assert position(sql, "GH-BANK-003")[0] == D("99250")
    assert reconcile(pool) == []


def test_wrong_identity_locks_after_five_attempts(ids):
    c = claim(ids)
    for _ in range(5):
        assert redeem(ids, c, pin=PIN_KOFI).reason_code == "IDENTITY_MISMATCH"
    assert redeem(ids, c).reason_code == "LOCKED"


@pytest.mark.parametrize("bad, code", [
    ({"age": timedelta(minutes=6)}, "NOT_FRESH"),
    ({"signer": SoftwareHybridSigner("forged")}, "BAD_SIGNATURE"),
    ({"method": "PHOTOCOPY"}, "NO_NIA_REF"),
])
def test_attestation_rules(ids, bad, code):
    c = claim(ids)
    out = redeem(ids, c, **bad)
    assert out.state == "REJECTED" and code in out.reason_code


def test_attestation_is_single_use_and_bound(ids):
    c1, c2 = claim(ids), claim(ids)
    a = attest("GH-BANK-002", "CLAIM_REDEEM", PIN_AMA, bound_ref=str(c1.claim_id), account_token="t")
    assert ids.redeem(participant_id="GH-BANK-002", pin=PIN_AMA, target_account_token="t", claim_id=c2.claim_id,
                      attestation=a).reason_code == "ATTESTATION_WRONG_BINDING"
    assert ids.redeem(participant_id="GH-BANK-002", pin=PIN_AMA, target_account_token="t", claim_id=c1.claim_id,
                      attestation=a).state == "CLAIMED"
    c3 = claim(ids)
    a3 = attest("GH-BANK-002", "CLAIM_REDEEM", PIN_AMA, bound_ref=str(c3.claim_id), account_token="t", jti=json.loads(
        base64.urlsafe_b64decode(a["payload"] + "==="))["jti"])
    assert "REPLAY" in ids.redeem(participant_id="GH-BANK-002", pin=PIN_AMA, target_account_token="t",
                                  claim_id=c3.claim_id, attestation=a3).reason_code


def test_on_us_claim_releases_and_bank_credits_internally(ids, ledger, dc, sql, pool):
    c = claim(ids, sender="GH-BANK-001")
    assert redeem(ids, c, participant="GH-BANK-001").state == "CLAIMED_ON_US"
    assert position(sql, "GH-BANK-001") == (D("100000"), D("100000"), D("0"))
    allocate(ledger, dc, "GH-EMI-002", "10")
    c2 = claim(ids, sender="GH-BANK-001", amount="40")                 # payee's MoMo is at the sponsor's EMI
    assert redeem(ids, c2, participant="GH-EMI-002", token="momo").state == "CLAIMED_ON_US"
    assert sql.execute("SELECT available_balance FROM sponsor_sub_accounts WHERE sponsored_id='GH-EMI-002'").fetchone()[0] == D("50")
    assert reconcile(pool) == []


def test_cancel_and_expiry_release_funds(ids, sql, pool):
    c = claim(ids)
    assert ids.cancel_claim(sender_participant="GH-BANK-002", claim_id=c.claim_id).reason_code == "NOT_FOUND"
    assert ids.cancel_claim(sender_participant="GH-BANK-003", claim_id=c.claim_id).state == "CANCELLED"
    sql.execute("ALTER TABLE id_claims DISABLE TRIGGER id_claims_guard")
    c2 = claim(ids); sql.execute("UPDATE id_claims SET expires_at = now() - interval '1 second' WHERE claim_id=%s", (c2.claim_id,))
    sql.execute("ALTER TABLE id_claims ENABLE TRIGGER id_claims_guard")
    assert ids.expire_claims() == 1
    assert position(sql, "GH-BANK-003") == (D("100000"), D("100000"), D("0"))
    assert redeem(ids, c2).reason_code == "CLAIM_EXPIRED"
    assert reconcile(pool) == []


def test_claim_state_machine_in_database(ids, sql):
    c = claim(ids)
    redeem(ids, c)
    with pytest.raises(psycopg.errors.CheckViolation):
        sql.execute("UPDATE id_claims SET status='RESERVED' WHERE claim_id=%s", (c.claim_id,))
    with pytest.raises(psycopg.errors.CheckViolation):
        sql.execute("UPDATE id_claims SET amount = amount + 1 WHERE claim_id=%s", (c.claim_id,))


def test_metadata_must_not_carry_pii(ids):
    with pytest.raises(ValueError):
        claim(ids, metadata={"note": "for GHA-111222333-4"})
    with pytest.raises(ValueError):
        claim(ids, metadata={"phone": "0244123456"})


def test_g2p_disbursement(ids, sql):
    items = [{"claim_id": uuid.uuid4(), "pin": p, "amount": "300", "payload_hash": "a" * 64}
             for p in (PIN_AMA, PIN_KOFI, "not-a-card")]
    res = ids.disburse(sender_participant="GH-BANK-003", items=items)
    assert [getattr(r, "mtcn", None) is not None for r in res[:2]] == [True, True] and "error" in res[2]
    assert position(sql, "GH-BANK-003")[2] == D("600")


# ---------------------------------------------------------------- Direct-to-ID
def bind(ids, participant, pin, token, priority, name="Ama Mensah"):
    ids.bind_route(participant_id=participant, pin=pin, account_token=token, full_name=name, priority=priority,
                   attestation=attest(participant, "ROUTE_BIND", pin, account_token=token))


def route(ids, **kw):
    tid = uuid.uuid4()
    return ids.route_payment(sender_participant="GH-BANK-003", receiver_pin=PIN_AMA, amount="200", transfer_id=tid,
                             end_to_end_id=f"D2I-{tid.hex[:20]}", payload_hash=hashlib.sha256(tid.bytes).hexdigest(), **kw)


def test_direct_to_id_primary_fallback_then_claim(ids, ledger, dc, pool):
    allocate(ledger, dc, "GH-EMI-002", "10")
    bind(ids, "GH-BANK-002", PIN_AMA, "ama-bank", 1)
    bind(ids, "GH-EMI-002", PIN_AMA, "ama-momo", 2)
    r = route(ids)
    assert (r.kind, r.participant_id, r.account_token) == ("TRANSFER", "GH-BANK-002", "ama-bank")
    r = route(ids, unavailable=lambda p: p == "GH-BANK-002")
    assert (r.kind, r.participant_id, r.route_priority) == ("TRANSFER", "GH-EMI-002", 2)
    r = route(ids, unavailable=lambda p: True)
    assert r.kind == "CLAIM" and r.claim.mtcn
    assert reconcile(pool) == []


def test_reroute_only_after_definitive_rejection(ids, ledger, dc, pool):
    allocate(ledger, dc, "GH-EMI-002", "10")
    bind(ids, "GH-BANK-002", PIN_AMA, "ama-bank", 1); bind(ids, "GH-EMI-002", PIN_AMA, "ama-momo", 2)
    r = route(ids); ledger.mark_forwarded(r.transfer_id)
    kw = dict(receiver_pin=PIN_AMA, new_transfer_id=uuid.uuid4(), new_end_to_end_id="RR-1")
    with pytest.raises(RerouteNotAllowed, match="definitive"):
        ids.reroute_after_rejection(transfer_id=r.transfer_id, **kw)          # sent, no answer: may be credited
    ledger.release_reservation(r.transfer_id, "RECEIVER_REJECTION", reason_code="AM14")   # wallet cap
    rr = ids.reroute_after_rejection(transfer_id=r.transfer_id, **kw)
    assert (rr.kind, rr.participant_id) == ("TRANSFER", "GH-EMI-002")
    with pytest.raises(RerouteNotAllowed, match="already"):
        ids.reroute_after_rejection(transfer_id=r.transfer_id, receiver_pin=PIN_AMA, new_transfer_id=uuid.uuid4(),
                                    new_end_to_end_id="RR-2")
    assert reconcile(pool) == []


def test_routes_bind_only_bank_or_momo(ids):
    with pytest.raises(Exception):
        bind(ids, "GH-IMTO-007", PIN_AMA, "x", 1)


# ---------------------------------------------------------------- verify-match
def test_verify_match_returns_no_names(ids):
    bind(ids, "GH-BANK-002", PIN_AMA, "ama-bank", 1, name="Ama Serwaa Mensah")
    def vm(name, payee=PIN_AMA):
        return ids.verify_match(participant_id="GH-BANK-001", payer_pin=PIN_KOFI,
                                payer_attestation=attest("GH-BANK-001", "VERIFY_MATCH", PIN_KOFI),
                                payee_pin=payee, expected_name=name)
    assert vm("Ama Mensah") == "MATCH"
    assert vm("Akosua Mensah") == "NO_MATCH"
    assert vm("Ama Mensah", payee="GHA-555555555-5") == "NO_ROUTE"
    with pytest.raises(Exception):
        ids.verify_match(participant_id="GH-BANK-001", payer_pin=PIN_KOFI, payee_pin=PIN_AMA, expected_name="x",
                         payer_attestation=attest("GH-BANK-001", "LIST_CLAIMS", PIN_KOFI))   # wrong purpose


# ---------------------------------------------------------------- identity marks and risk
def test_identity_mark_blocks_everywhere_and_appeal_clears(ids, dc):
    bind(ids, "GH-BANK-002", PIN_AMA, "ama-bank", 1)
    c = claim(ids)
    mid = ids.mark_identity(marked_by="GH-BANK-001", pin=PIN_AMA, reason_code="MULE", case_ref="CASE-2026-118")
    assert claim(ids).reason_code == "FRAD"
    assert route(ids).reason_code == "FRAD"
    assert redeem(ids, c).reason_code == "FRAD"
    rid = ids.request_mark_clearance(dc, mid, "fraud.maker", "victim of identity theft, verified at branch")
    dc.approve(rid, "risk.checker"); ids.execute_mark_clearance(rid, mid)
    assert redeem(ids, c).state == "CLAIMED"


def test_one_person_across_many_wallets_is_one_entity(ids, ledger, dc):
    allocate(ledger, dc, "GH-EMI-002", "10")
    for p, tok in (("GH-BANK-001", "a"), ("GH-BANK-002", "b"), ("GH-EMI-002", "m1")):
        redeem(ids, claim(ids, amount="100"), participant=p, token=tok)
    prof = ids.risk_profile(PIN_AMA)
    assert prof["distinct_wallets_30d"] == 3 and prof["rolling_24h_amount"] == D("600")   # 3 created + 3 redeemed


def test_concurrent_claims_reconcile_and_never_pay_twice(ids, pool, sql):
    from concurrent.futures import ThreadPoolExecutor
    pins = [f"GHA-{100000000 + i:09d}-{i % 10}" for i in range(60)]
    claims = list(ThreadPoolExecutor(16).map(lambda p: (p, claim(ids, pin=p, amount="25")), pins))

    tasks = [(pin, c, bank) for pin, c in claims for bank in ("GH-BANK-001", "GH-BANK-002")]
    with ThreadPoolExecutor(32) as ex:                         # both banks hit each claim at the same time
        outs = list(ex.map(lambda t: (t[1].claim_id, redeem(ids, t[1], participant=t[2], pin=t[0],
                                                             token=f"{t[2]}-acct")), tasks))
    by_claim = {}
    for cid, o in outs:
        by_claim.setdefault(cid, []).append(o.state)
    for states in by_claim.values():
        assert sorted(states) == ["CLAIMED", "REJECTED"]        # exactly one payout per claim
    assert sql.execute("SELECT count(*) FROM transfers WHERE claim_id IS NOT NULL").fetchone()[0] == 60
    assert reconcile(pool) == []
