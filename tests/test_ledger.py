import dataclasses
import uuid
from datetime import timedelta
from decimal import Decimal as D

import psycopg
import pytest

from services.positions_ledger import (DualControlRequired, IdempotencyConflict, IllegalTransition, InvalidAmount,
                                       PositionsLedger, TerminalConflict, reconcile)
from tests.helpers import allocate, fund, position, req


def settle_flow(ledger, r):
    assert ledger.reserve_position(r).state == "RESERVED"
    ledger.mark_forwarded(r.transfer_id)
    return ledger.commit_settlement(r.transfer_id)


def test_happy_path_settles_and_balances(ledger, sql, pool):
    fund(ledger, "GH-BANK-001", "500.0000")
    r = req(amount="123.4567")
    assert settle_flow(ledger, r).state == "SETTLED_FINAL"
    assert position(sql, "GH-BANK-001") == (D("376.5433"), D("376.5433"), D("0"))
    assert position(sql, "GH-BANK-002") == (D("123.4567"), D("123.4567"), D("0"))
    posting = sql.execute("SELECT amount, posting_type FROM ledger_postings WHERE transfer_id=%s",
                          (r.transfer_id,)).fetchone()
    assert posting == (D("123.4567"), "CREDIT_TRANSFER")
    dests = {row[0] for row in sql.execute("SELECT destination FROM outbox WHERE aggregate_id=%s", (r.transfer_id,))}
    assert dests == {"GH-BANK-001", "GH-BANK-002"}
    assert reconcile(pool) == []


def test_no_intraday_credit_exact_boundary(ledger, sql):
    fund(ledger, "GH-BANK-001", "100.0000")
    assert ledger.reserve_position(req(amount="100.0000")).state == "RESERVED"
    out = ledger.reserve_position(req(amount="0.0001"))
    assert (out.state, out.reason_code) == ("REJECTED", "AM04")
    assert position(sql, "GH-BANK-001") == (D("100"), D("0"), D("100"))


@pytest.mark.parametrize("bad", [0.1, "0.00001", "-1", "0", "NaN", "Infinity", True])
def test_amount_validation(ledger, bad):
    with pytest.raises(InvalidAmount):
        ledger.reserve_position(dataclasses.replace(req(), amount=bad))


def test_duplicate_returns_original_without_double_reserve(ledger, sql):
    fund(ledger, "GH-BANK-001", "50")
    r = req(amount="20")
    first, again = ledger.reserve_position(r), ledger.reserve_position(r)
    assert first.state == again.state == "RESERVED" and again.duplicate
    assert position(sql, "GH-BANK-001")[2] == D("20")


def test_same_reference_different_payload_is_conflict(ledger, sql):
    fund(ledger, "GH-BANK-001", "50")
    r = req(amount="20")
    ledger.reserve_position(r)
    with pytest.raises(IdempotencyConflict):
        ledger.reserve_position(dataclasses.replace(r, amount="21", payload_hash="f" * 64))
    with pytest.raises(IdempotencyConflict):   # same transfer_id, new e2e
        ledger.reserve_position(dataclasses.replace(r, end_to_end_id="OTHER-REF"))
    assert position(sql, "GH-BANK-001")[2] == D("20")


def test_e2e_scoped_per_instructing_participant(ledger):
    fund(ledger, "GH-BANK-001", "50"); fund(ledger, "GH-BANK-002", "50")
    a = ledger.reserve_position(req("GH-BANK-001", "GH-BANK-002", e2e="SHARED-REF"))
    b = ledger.reserve_position(req("GH-BANK-002", "GH-BANK-003", e2e="SHARED-REF"))
    assert a.state == b.state == "RESERVED"


def test_limits_and_usage_giveback(ledger, sql):
    fund(ledger, "GH-BANK-001", "100000")
    sql.execute("UPDATE participants SET per_tx_limit=100, daily_limit=150 WHERE participant_id='GH-BANK-001'")
    assert ledger.reserve_position(req(amount="100.0001")).reason_code == "AM02"
    r1 = req(amount="100")
    ledger.reserve_position(r1)
    assert ledger.reserve_position(req(amount="50.0001")).reason_code == "AM14"
    ledger.mark_forwarded(r1.transfer_id)
    ledger.release_reservation(r1.transfer_id, "RECEIVER_REJECTION", reason_code="AC04")
    assert ledger.reserve_position(req(amount="100")).state == "RESERVED"


def test_participant_status_rules(ledger, sql):
    fund(ledger, "GH-BANK-001", "100"); fund(ledger, "GH-BANK-002", "100")
    sql.execute("UPDATE participants SET status='QUARANTINED' WHERE participant_id='GH-BANK-002'")
    assert ledger.reserve_position(req("GH-BANK-002", "GH-BANK-001")).reason_code == "AG01"   # no outbound
    assert ledger.reserve_position(req("GH-BANK-001", "GH-BANK-002")).state == "RESERVED"    # inbound OK
    sql.execute("UPDATE participants SET status='SUSPENDED' WHERE participant_id='GH-BANK-003'")
    assert ledger.reserve_position(req("GH-BANK-001", "GH-BANK-003")).reason_code == "AG01"


def test_sponsored_participant_settles_through_sponsor(ledger, sql, dc):
    fund(ledger, "GH-BANK-001", "1000")
    allocate(ledger, dc, "GH-EMI-002", "100")
    r = req("GH-EMI-002", "GH-BANK-002", amount="40")
    assert settle_flow(ledger, r).state == "SETTLED_FINAL"
    assert position(sql, "GH-BANK-001")[0] == D("960")
    assert ledger.reserve_position(req("GH-EMI-002", "GH-BANK-001")).reason_code == "AG03"  # same settlement acct
    assert ledger.reserve_position(req("GH-EMI-002", "GH-BANK-002", amount="5000.0001")).reason_code == "AM02"


def test_overlay_and_unknown(ledger):
    assert ledger.reserve_position(req("GH-PISP-009", "GH-BANK-002")).reason_code == "AG01"
    out = ledger.reserve_position(req("GH-BANK-001", "NOPE-999"))
    assert (out.reason_code, out.persisted) == ("RC01", False)
    assert ledger.reserve_position(req("GH-BANK-001", "IPN-SETTLEMENT")).reason_code == "RC01"


def test_single_terminal_outcome(ledger):
    fund(ledger, "GH-BANK-001", "100")
    r = req()
    settle_flow(ledger, r)
    assert ledger.commit_settlement(r.transfer_id).duplicate
    with pytest.raises(TerminalConflict):
        ledger.release_reservation(r.transfer_id, "RECEIVER_REJECTION")
    r2 = req()
    ledger.reserve_position(r2); ledger.mark_forwarded(r2.transfer_id)
    ledger.release_reservation(r2.transfer_id, "RECEIVER_REJECTION", reason_code="AC03")
    assert ledger.release_reservation(r2.transfer_id, "RECEIVER_REJECTION").duplicate
    with pytest.raises(TerminalConflict):
        ledger.commit_settlement(r2.transfer_id)


def test_cannot_settle_before_forwarding_or_release_forwarded_as_undispatched(ledger):
    fund(ledger, "GH-BANK-001", "100")
    r = req()
    ledger.reserve_position(r)
    with pytest.raises(IllegalTransition):
        ledger.commit_settlement(r.transfer_id)
    ledger.mark_forwarded(r.transfer_id)
    with pytest.raises(IllegalTransition):
        ledger.release_reservation(r.transfer_id, "NOT_DISPATCHED")


def test_deadline_keeps_hold_and_release_needs_dual_control(pool, sql):
    fund(PositionsLedger(pool), "GH-BANK-001", "100")
    slow = PositionsLedger(pool, response_deadline=timedelta(hours=1))
    r = req(amount="30")
    slow.reserve_position(r); slow.mark_forwarded(r.transfer_id)
    with pytest.raises(IllegalTransition):
        slow.mark_pending_inquiry(r.transfer_id)

    fast = PositionsLedger(pool, response_deadline=timedelta(0))
    r2 = req(amount="30")
    fast.reserve_position(r2); fast.mark_forwarded(r2.transfer_id)
    assert fast.mark_pending_inquiry(r2.transfer_id).state == "PENDING_INQUIRY"
    assert position(sql, "GH-BANK-001")[2] == D("60")             # hold retained on silence
    with pytest.raises(DualControlRequired):
        fast.release_reservation(r2.transfer_id, "DUAL_CONTROL_RECONCILIATION", approvals=["ops.ama"])
    with pytest.raises(DualControlRequired):
        fast.release_reservation(r2.transfer_id, "DUAL_CONTROL_RECONCILIATION", approvals=["ops.ama", "ops.ama "])
    out = fast.release_reservation(r2.transfer_id, "DUAL_CONTROL_RECONCILIATION",
                                   approvals=["ops.ama", "risk.kwame"], reason_code="NOCR")
    assert out.state == "RELEASED"
    assert position(sql, "GH-BANK-001") == (D("100"), D("70"), D("30"))


def test_late_acceptance_after_inquiry_settles(pool, sql):
    lg = PositionsLedger(pool, response_deadline=timedelta(0))
    fund(lg, "GH-BANK-001", "100")
    r = req(amount="25")
    lg.reserve_position(r); lg.mark_forwarded(r.transfer_id); lg.mark_pending_inquiry(r.transfer_id)
    assert lg.commit_settlement(r.transfer_id).state == "SETTLED_FINAL"
    assert lg.get_transfer(r.transfer_id)["state"] == "SETTLED_FINAL"
    assert lg.mark_pending_inquiry(r.transfer_id).duplicate          # stale timer is harmless


def test_liquidity_idempotency_and_sweep(ledger, sql):
    ref = uuid.uuid4()
    ledger.apply_liquidity_topup("GH-BANK-003", "1000", reference_id=ref, external_ref="RTGS-1")
    assert ledger.apply_liquidity_topup("GH-BANK-003", "1000", reference_id=ref, external_ref="RTGS-1").duplicate
    with pytest.raises(IdempotencyConflict):
        ledger.apply_liquidity_topup("GH-BANK-003", "999", reference_id=ref, external_ref="RTGS-1")
    assert ledger.apply_liquidity_sweep("GH-BANK-003", "1000.0001", reference_id=uuid.uuid4(),
                                        external_ref="SW-1").reason_code == "AM04"
    ledger.apply_liquidity_sweep("GH-BANK-003", "400", reference_id=uuid.uuid4(), external_ref="SW-2")
    assert position(sql, "GH-BANK-003")[0] == D("600")


# ---------------------------------------------------------------- database-level guarantees
@pytest.mark.parametrize("stmt", [
    "UPDATE ledger_postings SET amount = amount + 1",
    "DELETE FROM ledger_postings",
    "TRUNCATE ledger_postings CASCADE",
    "UPDATE ledger_chain SET sealed_at = now()",
    "DELETE FROM transfers",
])
def test_append_only_even_for_superuser(ledger, sealer, sql, stmt):
    fund(ledger, "GH-BANK-001", "10")
    r = req(amount="1"); settle_flow(ledger, r); sealer.seal_all()
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        sql.execute(stmt)


def test_db_rejects_illegal_transition_and_drift(ledger, sql):
    fund(ledger, "GH-BANK-001", "10")
    r = req(amount="1"); settle_flow(ledger, r)
    with pytest.raises(psycopg.errors.CheckViolation):
        sql.execute("UPDATE transfers SET state='RESERVED' WHERE transfer_id=%s", (r.transfer_id,))
    with pytest.raises(psycopg.errors.CheckViolation):
        sql.execute("UPDATE transfers SET amount=2, state='SETTLED_FINAL' WHERE transfer_id=%s", (r.transfer_id,))
    with pytest.raises(psycopg.errors.CheckViolation):
        sql.execute("UPDATE participant_positions SET available_balance = available_balance + 1 "
                    "WHERE participant_id='GH-BANK-001'")
    with pytest.raises(psycopg.errors.UniqueViolation):   # second settlement posting for one transfer
        sql.execute("INSERT INTO ledger_postings (transfer_id, end_to_end_id, debit_participant, credit_participant, "
                    "amount, posting_type) VALUES (%s,'x','GH-BANK-001','GH-BANK-002',1,'CREDIT_TRANSFER')",
                    (r.transfer_id,))


def test_reconcile_detects_tampering(ledger, pool, sql):
    fund(ledger, "GH-BANK-001", "10")
    settle_flow(ledger, req(amount="1"))
    sql.execute("UPDATE participant_positions SET prefund_balance = prefund_balance + 5, "
                "available_balance = available_balance + 5 WHERE participant_id='GH-BANK-002'")
    issues = reconcile(pool)
    assert any("GH-BANK-002" in i for i in issues)
