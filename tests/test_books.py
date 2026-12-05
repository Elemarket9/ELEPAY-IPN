"""Supporting books: governance, sponsor sub-accounts, returns, bridge, fees, RTGS, liquidity, checkpoints."""
import hashlib
import uuid
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal as D

import psycopg
import pytest

from packages.elepay_crypto import HybridJwsVerifier, KeyRegistry, SoftwareHybridSigner
from packages.elepay_governance import ApprovalNotUsable, FourEyesViolation, KillSwitch
from services.positions_ledger import PositionsLedger, reconcile
from services.positions_ledger.checkpoints import (Checkpointer, inclusion_proof, merkle_root, verify_checkpoints,
                                                   verify_inclusion, _leaf)
from services.positions_ledger.fees import FeeBook
from services.positions_ledger.ledger import ReturnRequest, compute_fee
from services.positions_ledger.liquidity import LiquidityMonitor
from services.positions_ledger.rtgs import RtgsReconciler
from tests.helpers import allocate, fund, position, req


def settle(ledger, r):
    assert ledger.reserve_position(r).state == "RESERVED", ledger.reserve_position(r)
    ledger.mark_forwarded(r.transfer_id)
    return ledger.commit_settlement(r.transfer_id)


def ret(original, instructing, amount, reason="FRAD", rid=None):
    rid = rid or uuid.uuid4()
    return ReturnRequest(return_id=rid, original_transfer_id=original, return_end_to_end_id=f"RTN-{rid.hex[:20]}",
                         instructing_participant=instructing, amount=amount, reason_code=reason,
                         payload_hash=hashlib.sha256(rid.bytes + str(amount).encode()).hexdigest())


def sub(sql, pid):
    return tuple(sql.execute("SELECT available_balance, reserved_balance FROM sponsor_sub_accounts "
                             "WHERE sponsored_id=%s", (pid,)).fetchone())


# ---------------------------------------------------------------- dual control & KillSwitch
def test_four_eyes_enforced(dc, sql):
    rid = dc.request("TEST", "X", {"a": "1"}, "maker")
    with pytest.raises(FourEyesViolation):
        dc.approve(rid, "maker")
    with pytest.raises(psycopg.errors.CheckViolation):     # database enforces it too
        sql.execute("UPDATE dual_control_requests SET status='APPROVED', decided_by='maker' WHERE request_id=%s", (rid,))
    with pytest.raises(TypeError):
        dc.request("TEST", "X", {"amount": 1.5}, "maker")
    dc.approve(rid, "checker")
    with pytest.raises(ApprovalNotUsable):
        dc.approve(rid, "checker2")


def test_approval_used_once_for_exact_action(dc, pool):
    rid = dc.request("TEST", "X", {"a": "1"}, "maker"); dc.approve(rid, "checker")
    from packages.elepay_governance import DualControl
    with pool.connection() as c, c.transaction(), c.cursor() as cur:
        with pytest.raises(ApprovalNotUsable):
            DualControl.consume(cur, rid, "OTHER", "X")
    with pool.connection() as c, c.transaction(), c.cursor() as cur:
        assert DualControl.consume(cur, rid, "TEST", "X") == {"a": "1"}
    with pool.connection() as c, c.transaction(), c.cursor() as cur:
        with pytest.raises(ApprovalNotUsable):
            DualControl.consume(cur, rid, "TEST", "X")


def test_killswitch_isolates_one_participant(ledger, pool, dc, sql):
    fund(ledger, "GH-BANK-001", "100"); fund(ledger, "GH-BANK-002", "100")
    inflight = req("GH-BANK-002", "GH-BANK-003", amount="10")
    ledger.reserve_position(inflight); ledger.mark_forwarded(inflight.transfer_id)
    ks = KillSwitch(pool, dc)
    assert ks.trip("GH-BANK-002", "QUARANTINED", "BAD_SIGNATURE_SPIKE", {"per_min": 31})
    assert not ks.trip("GH-BANK-002", "THROTTLED", "VELOCITY")                       # never de-escalates
    assert ledger.reserve_position(req("GH-BANK-002", "GH-BANK-001")).reason_code == "AG01"
    assert ledger.commit_settlement(inflight.transfer_id).state == "SETTLED_FINAL"   # in-flight finishes
    assert ledger.reserve_position(req("GH-BANK-001", "GH-BANK-002")).state == "RESERVED"  # others unaffected
    rid = ks.request_downgrade("GH-BANK-002", "ACTIVE", "ops.ama", "false positive")
    with pytest.raises(ApprovalNotUsable):
        ks.execute_downgrade(rid, "GH-BANK-002", "ops.ama")
    dc.approve(rid, "risk.kwame")
    assert ks.execute_downgrade(rid, "GH-BANK-002", "ops.ama") == "ACTIVE"
    trail = [r[0] for r in sql.execute("SELECT to_status FROM participant_status_events "
                                       "WHERE participant_id='GH-BANK-002' ORDER BY event_id")]
    assert trail == ["QUARANTINED", "ACTIVE"]


# ---------------------------------------------------------------- sponsor sub-accounts
def test_sponsor_and_sponsored_cannot_spend_each_others_liquidity(ledger, dc, sql, pool):
    fund(ledger, "GH-BANK-001", "1000")
    allocate(ledger, dc, "GH-EMI-002", "300")
    assert sub(sql, "GH-EMI-002") == (D("300"), D("0"))
    # sponsor's own spend limited to free 700
    assert ledger.reserve_position(req("GH-BANK-001", "GH-BANK-002", amount="700.0001")).reason_code == "AM04"
    assert ledger.reserve_position(req("GH-BANK-001", "GH-BANK-002", amount="700")).state == "RESERVED"
    # EMI limited to its 300 even though... sponsor now has 300 available in total
    assert ledger.reserve_position(req("GH-EMI-002", "GH-BANK-002", amount="300.0001")).reason_code == "AM04"
    r = req("GH-EMI-002", "GH-BANK-002", amount="120")
    settle(ledger, r)
    assert sub(sql, "GH-EMI-002") == (D("180"), D("0"))
    # incoming payment to the EMI lands in its carve-out
    fund(ledger, "GH-BANK-003", "50")
    settle(ledger, req("GH-BANK-003", "GH-EMI-002", amount="50"))
    assert sub(sql, "GH-EMI-002") == (D("230"), D("0"))
    assert allocate(ledger, dc, "GH-EMI-002", "230.0001", "DEALLOCATE").reason_code == "AM04"
    assert allocate(ledger, dc, "GH-EMI-002", "30", "DEALLOCATE").state == "SETTLED_FINAL"
    assert reconcile(pool) == []


def test_sponsored_release_restores_carve_out(ledger, dc, sql, pool):
    fund(ledger, "GH-BANK-001", "100"); allocate(ledger, dc, "GH-EMI-002", "100")
    r = req("GH-EMI-002", "GH-BANK-002", amount="60")
    ledger.reserve_position(r)
    assert sub(sql, "GH-EMI-002") == (D("40"), D("60"))
    ledger.mark_forwarded(r.transfer_id)
    ledger.release_reservation(r.transfer_id, "RECEIVER_REJECTION", reason_code="AC04")
    assert sub(sql, "GH-EMI-002") == (D("100"), D("0"))
    assert reconcile(pool) == []


def test_sponsor_sweep_cannot_take_carve_out(ledger, dc):
    fund(ledger, "GH-BANK-001", "100"); allocate(ledger, dc, "GH-EMI-002", "80")
    out = ledger.apply_liquidity_sweep("GH-BANK-001", "20.0001", reference_id=uuid.uuid4(), external_ref="S")
    assert out.reason_code == "AM04"


# ---------------------------------------------------------------- returns
def test_partial_and_full_returns_never_exceed_original(ledger, pool, sql):
    fund(ledger, "GH-BANK-001", "500")
    r = req(amount="100"); settle(ledger, r)
    assert ledger.execute_return(ret(r.transfer_id, "GH-BANK-002", "30")).state == "SETTLED_FINAL"
    assert ledger.execute_return(ret(r.transfer_id, "GH-BANK-002", "70.0001")).reason_code == "AM09"
    assert ledger.execute_return(ret(r.transfer_id, "GH-BANK-002", "70")).state == "SETTLED_FINAL"
    assert ledger.execute_return(ret(r.transfer_id, "GH-BANK-002", "0.0001")).reason_code == "AM09"
    assert position(sql, "GH-BANK-001")[0] == D("500") and position(sql, "GH-BANK-002")[0] == D("0")
    assert reconcile(pool) == []


def test_return_rules(ledger, sql, pool):
    fund(ledger, "GH-BANK-001", "100")
    r = req(amount="50"); settle(ledger, r)
    assert ledger.execute_return(ret(r.transfer_id, "GH-BANK-003", "10")).reason_code == "AG01"   # not the receiver
    rr = ret(r.transfer_id, "GH-BANK-002", "10")
    ledger.execute_return(rr)
    assert ledger.execute_return(rr).duplicate
    sql.execute("UPDATE participant_positions SET available_balance=0, reserved_balance=prefund_balance "
                "WHERE participant_id='GH-BANK-002'")     # simulate receiver with no free liquidity
    assert ledger.execute_return(ret(r.transfer_id, "GH-BANK-002", "5")).reason_code == "AM04"
    unsettled = req(amount="1"); ledger.reserve_position(unsettled)
    assert ledger.execute_return(ret(unsettled.transfer_id, "GH-BANK-002", "1")).reason_code == "AG01"


def test_return_to_and_from_sponsored(ledger, dc, sql, pool):
    fund(ledger, "GH-BANK-001", "200"); fund(ledger, "GH-BANK-002", "200")
    allocate(ledger, dc, "GH-EMI-002", "100")
    r = req("GH-BANK-002", "GH-EMI-002", amount="40"); settle(ledger, r)
    assert sub(sql, "GH-EMI-002") == (D("140"), D("0"))
    ledger.execute_return(ret(r.transfer_id, "GH-EMI-002", "15"))
    assert sub(sql, "GH-EMI-002") == (D("125"), D("0"))
    assert reconcile(pool) == []


# ---------------------------------------------------------------- bridge (GhIPSS suspense)
def test_bridge_suspense_flow(ledger, pool, sql):
    fund(ledger, "GH-BANK-001", "1000")
    out = req("GH-BANK-001", "GH-GHIPSS-BR", amount="250")       # member -> non-member via bridge
    ledger.reserve_position(out); ledger.mark_forwarded(out.transfer_id)
    exp = ledger.bridge_exposure("GH-GHIPSS-BR")
    assert exp["inbound_to_bridge"] == D("250") and exp["open_count"] == 1
    ledger.commit_settlement(out.transfer_id)
    assert position(sql, "GH-GHIPSS-BR")[0] == D("250")
    # GhIPSS settles at BoG: sweep bridge suspense out of the IPN settlement account
    ledger.apply_liquidity_sweep("GH-GHIPSS-BR", "250", reference_id=uuid.uuid4(), external_ref="GHIPSS-NET-1")
    assert position(sql, "GH-GHIPSS-BR")[0] == D("0")
    assert reconcile(pool) == []


# ---------------------------------------------------------------- fees
def test_fee_formula():
    s = {"fixed_fee": D("0.10"), "rate_bps": D("25"), "min_fee": D("0.50"), "max_fee": D("20")}
    assert compute_fee(D("100"), s) == D("0.5000")          # 0.10 + 0.25 = 0.35 -> min 0.50
    assert compute_fee(D("1000"), s) == D("2.6000")
    assert compute_fee(D("100000"), s) == D("20.0000")      # capped
    assert compute_fee(D("333.33"), {"fixed_fee": D(0), "rate_bps": D("1.5"), "min_fee": D(0), "max_fee": None}) \
        == D("0.0500")                                       # 0.0499995 -> half-even


def test_fees_accrue_invoice_and_get_paid(ledger, pool, dc, sql):
    fees = FeeBook(pool)
    rid = fees.request_schedule(dc, fee_code="CT-DIRECT", event_type="CREDIT_TRANSFER", tier="DIRECT",
                                effective_from=datetime.now(timezone.utc) - timedelta(seconds=1),
                                fixed_fee="0.10", rate_bps="10", requested_by="fin.maker")
    with pytest.raises(ApprovalNotUsable):
        fees.execute_schedule(rid, "CT-DIRECT")
    dc.approve(rid, "fin.checker"); fees.execute_schedule(rid, "CT-DIRECT")
    fund(ledger, "GH-BANK-001", "10000")
    for amt in ("100", "200", "300"):
        settle(ledger, req(amount=amt))
    # 0.10 + 0.1% each: 0.20 + 0.30 + 0.40
    assert sql.execute("SELECT SUM(fee_amount) FROM fee_entries").fetchone()[0] == D("0.9000")
    assert position(sql, "GH-BANK-001")[0] == D("9400")        # fees did not touch the position
    today = sql.execute("SELECT (now() AT TIME ZONE 'Africa/Accra')::date").fetchone()[0]
    inv = fees.close_period(today.replace(day=1), today)
    assert len(inv) == 1 and inv[0]["total_amount"] == D("0.9000") and inv[0]["line_count"] == 3
    assert fees.close_period(today.replace(day=1), today) == []     # idempotent
    rtgs = RtgsReconciler(pool, ledger, dc)
    rtgs.import_lines([dict(statement_ref="ST1", line_ref="L-FEE-1", value_date=today, direction="CREDIT",
                            amount="0.9000", currency="GHS", counterparty="GH-BANK-001",
                            reference=str(inv[0]["invoice_id"]))])
    assert rtgs.auto_match()["fee_payments"] == 1
    assert fees.outstanding(inv[0]["invoice_id"]) == D("0")
    assert reconcile(pool) == []


# ---------------------------------------------------------------- RTGS reconciliation
def test_topup_from_statement_requires_dual_control_and_matches(ledger, pool, dc, sql):
    rtgs = RtgsReconciler(pool, ledger, dc)
    line = dict(statement_ref="ST1", line_ref="BOG-0001", value_date=date.today(), direction="CREDIT",
                amount="5000.0000", currency="GHS", counterparty="GH-BANK-003", reference="PREFUND")
    assert rtgs.import_lines([line]) == {"inserted": 1, "duplicates": 0}
    assert rtgs.import_lines([line]) == {"inserted": 0, "duplicates": 1}
    with pytest.raises(Exception):
        rtgs.import_lines([{**line, "amount": "5000.0001"}])
    rid = rtgs.request_topup("BOG-0001", "treasury.maker")
    dc.approve(rid, "treasury.checker")
    assert rtgs.execute_topup(rid, "GH-BANK-003", "treasury.checker").state == "SETTLED_FINAL"
    assert position(sql, "GH-BANK-003")[0] == D("5000")
    with pytest.raises(Exception):
        rtgs.request_topup("BOG-0001", "treasury.maker")          # already matched
    assert rtgs.breaks(tolerance=timedelta(0)) == []
    assert reconcile(pool) == []


def test_sweep_matched_when_statement_arrives(ledger, pool, dc, sql):
    fund(ledger, "GH-BANK-002", "1000")
    rtgs = RtgsReconciler(pool, ledger, dc)
    rid = rtgs.request_sweep("GH-BANK-002", "400", "treasury.maker"); dc.approve(rid, "treasury.checker")
    _, ref = rtgs.execute_sweep(rid, "GH-BANK-002")
    assert position(sql, "GH-BANK-002")[0] == D("600")
    kinds = {b["kind"] for b in rtgs.breaks(tolerance=timedelta(0))}
    assert "UNMATCHED_LIQUIDITY_POSTING" in kinds
    rtgs.import_lines([dict(statement_ref="ST2", line_ref="BOG-0002", value_date=date.today(), direction="DEBIT",
                            amount="400", currency="GHS", counterparty="GH-BANK-002", reference=ref),
                       dict(statement_ref="ST2", line_ref="BOG-0003", value_date=date.today(), direction="DEBIT",
                            amount="399.99", currency="GHS", counterparty="GH-BANK-002", reference="NEAR-MISS")])
    assert rtgs.auto_match()["sweeps"] == 1
    remaining = rtgs.breaks(tolerance=timedelta(0))
    assert [b["ref"] for b in remaining if b["kind"] == "UNMATCHED_STATEMENT_LINE"] == ["BOG-0003"]  # near-miss surfaced
    # the fixture top-up bypassed the statement flow, so it is (correctly) flagged as a break
    assert [b["direction"] for b in remaining if b["kind"] == "UNMATCHED_LIQUIDITY_POSTING"] == ["LIQUIDITY_TOPUP"]
    assert reconcile(pool) == []


# ---------------------------------------------------------------- liquidity monitor
def test_liquidity_alert_hysteresis(ledger, pool, sql):
    fund(ledger, "GH-BANK-001", "1000")
    mon = LiquidityMonitor(pool); mon.configure("GH-BANK-001", "1000")
    assert mon.run_once() == []
    ledger.reserve_position(req(amount="750"))                       # utilisation 75%
    assert [e["event"] for e in mon.run_once()] == ["LOW_LIQUIDITY_ALERT"]
    assert mon.run_once() == []                                      # no repeat
    fund(ledger, "GH-BANK-001", "30")                                # 72%: still inside the band
    assert mon.run_once() == []
    fund(ledger, "GH-BANK-001", "30")                                # 69%: clears
    assert [e["event"] for e in mon.run_once()] == ["LOW_LIQUIDITY_CLEARED"]
    assert sql.execute("SELECT count(*) FROM outbox WHERE event_type LIKE 'LOW_LIQUIDITY%'").fetchone()[0] == 2


# ---------------------------------------------------------------- Merkle checkpoints
def test_merkle_proofs_all_sizes():
    for n in range(1, 40):
        leaves = [_leaf(hashlib.sha256(str(i).encode()).hexdigest()) for i in range(n)]
        root = merkle_root(leaves)
        for i in range(n):
            assert verify_inclusion(i, n, leaves[i], inclusion_proof(i, leaves), root)
        if n > 1:
            assert not verify_inclusion(0, n, leaves[1], inclusion_proof(0, leaves), root)


@pytest.fixture
def switch_keys():
    signer = SoftwareHybridSigner("ipn-checkpoint-2026")
    reg = KeyRegistry()
    now = datetime.now(timezone.utc)
    reg.register(signer.public_jwk(participant_id="ELEPAY-IPN", not_before=now - timedelta(minutes=1),
                                   not_after=now + timedelta(days=365)))
    return signer, HybridJwsVerifier(reg)


def test_checkpoints_sign_prove_and_detect_truncation(ledger, sealer, pool, sql, switch_keys):
    signer, verifier = switch_keys
    cpr = Checkpointer(pool, signer)
    fund(ledger, "GH-BANK-001", "1000")
    for _ in range(6):
        settle(ledger, req(amount="1"))
    sealer.seal_all()
    cp1 = cpr.create()
    assert cp1["first_chain_seq"] == 1 and cp1["last_chain_seq"] == 7
    assert cpr.create() is None
    settle(ledger, req(amount="2")); sealer.seal_all()
    cp2 = cpr.create()
    assert cp2["prev_checkpoint_hash"] == cp1["checkpoint_hash"] and cp2["first_chain_seq"] == 8
    anchored = [cpr.export(1), cpr.export(2)]
    assert verify_checkpoints(pool, verifier, anchored=anchored) == []

    seq = sql.execute("SELECT posting_seq FROM ledger_chain WHERE chain_seq = 4").fetchone()[0]
    proof = cpr.prove(seq)
    assert Checkpointer.check_proof(proof)
    assert not Checkpointer.check_proof({**proof, "entry_hash": "0" * 64})

    # A superuser truncates the newest history (which the chain alone cannot detect).
    for t in ("ledger_chain", "ledger_checkpoints"):
        sql.execute(f"ALTER TABLE {t} DISABLE TRIGGER USER")
    sql.execute("DELETE FROM ledger_checkpoints WHERE checkpoint_seq = 2")
    sql.execute("DELETE FROM ledger_chain WHERE chain_seq = 8")
    for t in ("ledger_chain", "ledger_checkpoints"):
        sql.execute(f"ALTER TABLE {t} ENABLE TRIGGER USER")
    failures = verify_checkpoints(pool, verifier, anchored=anchored)
    assert any("anchored checkpoint 2" in f for f in failures)


def test_checkpoint_signature_forgery_detected(ledger, sealer, pool, sql, switch_keys):
    signer, verifier = switch_keys
    fund(ledger, "GH-BANK-001", "10"); sealer.seal_all()
    Checkpointer(pool, SoftwareHybridSigner("ipn-checkpoint-2026")).create()   # same kid, wrong key
    assert any("signature invalid" in f for f in verify_checkpoints(pool, verifier))
