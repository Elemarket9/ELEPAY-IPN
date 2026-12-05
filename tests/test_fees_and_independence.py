"""Neutral fee model (0.5% default, cheaper negotiated agreements, bank-decided customer pricing)
and proof that member payments never depend on GhIPSS."""
import hashlib
import os
import pathlib
import random
import uuid
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal as D

import pytest

from packages.elepay_governance import ApprovalNotUsable
from services.alias_directory import AliasDirectory
from services.positions_ledger import reconcile
from services.positions_ledger.fees import FeeBook, NotNeutral
from services.positions_ledger.ledger import compute_fee
from tests.helpers import allocate, fund, position, req

SEED = pathlib.Path(__file__).resolve().parents[1] / "db/seed/scheme_fees_default.sql"
NOW = lambda: datetime.now(timezone.utc)


@pytest.fixture
def seeded(sql):
    sql.execute(SEED.read_text().replace("now())", "now() - interval '1 second')"))
    sql.execute("SET search_path = ipn")


def settle(ledger, r):
    assert ledger.reserve_position(r).state == "RESERVED"
    ledger.mark_forwarded(r.transfer_id)
    return ledger.commit_settlement(r.transfer_id)


def fee_of(sql, transfer_id):
    return sql.execute("SELECT participant_id, fee_amount, default_fee, agreement_id IS NOT NULL FROM fee_entries "
                       "WHERE reference_id=%s", (transfer_id,)).fetchone()


def agree(fees, dc, pid, **terms):
    rid = fees.request_agreement(dc, participant_id=pid, contract_ref=f"CTR-{pid}",
                                 effective_from=NOW() - timedelta(seconds=1), requested_by="commercial.maker", **terms)
    dc.approve(rid, "finance.checker")
    return fees.execute_agreement(rid, pid)


def test_default_is_half_a_percent_billed_to_the_sending_bank(ledger, sql, seeded, pool):
    fund(ledger, "GH-BANK-001", "10000")
    r = req("GH-BANK-001", "GH-BANK-002", amount="1000")
    settle(ledger, r)
    assert fee_of(sql, r.transfer_id) == ("GH-BANK-001", D("5.0000"), D("5.0000"), False)
    assert position(sql, "GH-BANK-001")[0] == D("9000")      # fee is invoiced, never taken from prefunding
    assert position(sql, "GH-BANK-002")[0] == D("1000")      # receiver pays nothing
    assert [(r["tier"], r["rate_bps"]) for r in FeeBook(pool).rate_card()] == [("DIRECT", D("50")), ("SPONSORED", D("50"))]


def test_rejected_and_returned_transfers_are_not_charged(ledger, sql, seeded):
    fund(ledger, "GH-BANK-001", "100")
    r = req(amount="50"); ledger.reserve_position(r); ledger.mark_forwarded(r.transfer_id)
    ledger.release_reservation(r.transfer_id, "RECEIVER_REJECTION", reason_code="AC04")
    assert fee_of(sql, r.transfer_id) is None


def test_negotiated_rate_is_cheaper_for_that_bank_only(ledger, pool, dc, sql, seeded):
    fees = FeeBook(pool)
    agree(fees, dc, "GH-BANK-001", rate_bps="30")
    fund(ledger, "GH-BANK-001", "10000"); fund(ledger, "GH-BANK-002", "10000")
    a, b = req("GH-BANK-001", "GH-BANK-003", amount="1000"), req("GH-BANK-002", "GH-BANK-003", amount="1000")
    settle(ledger, a); settle(ledger, b)
    assert fee_of(sql, a.transfer_id) == ("GH-BANK-001", D("3.0000"), D("5.0000"), True)
    assert fee_of(sql, b.transfer_id) == ("GH-BANK-002", D("5.0000"), D("5.0000"), False)


def test_agreements_can_never_cost_more_than_published(pool, dc, seeded):
    fees = FeeBook(pool)
    for bad in ({"rate_bps": "50.0001"}, {"rate_bps": "10", "fixed_fee": "0.01"}, {"rate_bps": "10", "min_fee": "1"}):
        with pytest.raises(NotNeutral):
            fees.request_agreement(dc, participant_id="GH-BANK-001", contract_ref="X", effective_from=NOW(),
                                   requested_by="m", **bad)


def test_published_cut_reaches_everyone_even_with_older_deals(ledger, pool, dc, sql, seeded):
    fees = FeeBook(pool)
    agree(fees, dc, "GH-BANK-001", rate_bps="40")
    rid = fees.request_schedule(dc, fee_code="SCHEME-CT-DIRECT", event_type="CREDIT_TRANSFER", tier="DIRECT",
                                effective_from=NOW() - timedelta(milliseconds=1), rate_bps="25", requested_by="m")
    dc.approve(rid, "c"); fees.execute_schedule(rid, "SCHEME-CT-DIRECT")
    fund(ledger, "GH-BANK-001", "10000")
    r = req("GH-BANK-001", "GH-BANK-002", amount="1000"); settle(ledger, r)
    assert fee_of(sql, r.transfer_id)[1] == D("2.5000")        # the new public 0.25% beats the private 0.40%


def test_agreement_needs_dual_control_and_expires(ledger, pool, dc, sql, seeded):
    fees = FeeBook(pool)
    rid = fees.request_agreement(dc, participant_id="GH-BANK-001", contract_ref="CTR-1", rate_bps="20",
                                 effective_from=NOW() - timedelta(seconds=1), requested_by="commercial.maker")
    with pytest.raises(ApprovalNotUsable):
        fees.execute_agreement(rid, "GH-BANK-001")
    expired = fees.request_agreement(dc, participant_id="GH-BANK-002", contract_ref="CTR-2", rate_bps="10",
                                     effective_from=NOW() - timedelta(days=30), effective_to=NOW() - timedelta(days=1),
                                     requested_by="commercial.maker")
    dc.approve(expired, "finance.checker"); fees.execute_agreement(expired, "GH-BANK-002")
    fund(ledger, "GH-BANK-002", "1000")
    r = req("GH-BANK-002", "GH-BANK-003", amount="100"); settle(ledger, r)
    assert fee_of(sql, r.transfer_id)[1:3] == (D("0.5000"), D("0.5000"))   # back on the published rate


def test_dominance_property_random():
    rnd = random.Random(3)
    for _ in range(2000):
        d = {"fixed_fee": D(rnd.randint(0, 500)) / 100, "rate_bps": D(rnd.randint(0, 100)),
             "min_fee": D(rnd.randint(0, 500)) / 100, "max_fee": None if rnd.random() < .3 else D(rnd.randint(500, 9000)) / 100}
        a = {k: (v * D(rnd.random()).quantize(D("0.01")) if v is not None else None) for k, v in d.items()}
        if d["max_fee"] is not None:
            a["max_fee"] = min(a["max_fee"] or d["max_fee"], d["max_fee"])
        a["max_fee"] = max(a["max_fee"], a["min_fee"]) if a["max_fee"] is not None else None
        if a["max_fee"] is not None and d["max_fee"] is not None and a["max_fee"] > d["max_fee"]:
            continue
        x = D(rnd.randint(1, 10**8)) / 100
        assert compute_fee(x, a) <= compute_fee(x, d)


def test_banks_declare_customer_pricing_and_report_shows_it(ledger, pool, dc, sql, seeded):
    fees = FeeBook(pool)
    fees.declare_customer_fee_policy("GH-BANK-001", "ABSORB", "pricing.head", "Free instant transfers for retail")
    fees.declare_customer_fee_policy("GH-BANK-002", "PASS_THROUGH", "pricing.head", "0.5%, shown before confirmation")
    agree(fees, dc, "GH-BANK-001", rate_bps="35")
    fund(ledger, "GH-BANK-001", "5000"); fund(ledger, "GH-BANK-002", "5000")
    settle(ledger, req("GH-BANK-001", "GH-BANK-003", amount="2000"))
    settle(ledger, req("GH-BANK-002", "GH-BANK-003", amount="2000"))
    today = sql.execute("SELECT (now() AT TIME ZONE 'Africa/Accra')::date").fetchone()[0]
    rep = {r["participant_id"]: r for r in fees.transparency_report(today, today)}
    assert (rep["GH-BANK-001"]["charged"], rep["GH-BANK-001"]["discount"], rep["GH-BANK-001"]["customer_fee_policy"]) \
        == (D("7.0000"), D("3.0000"), "ABSORB")
    assert (rep["GH-BANK-002"]["charged"], rep["GH-BANK-002"]["customer_fee_policy"]) == (D("10.0000"), "PASS_THROUGH")
    assert reconcile(pool) == []


# ------------------------------------------------------------------ self-sufficiency (no GhIPSS dependency)
def test_member_switch_runs_with_ghipss_bridge_down(ledger, pool, dc, sql, seeded):
    """Invariant 6: member-to-member routing, alias resolution and settlement never touch GhIPSS.
    With the bridge SUSPENDED, everything between members works; only non-member traffic stops."""
    sql.execute("UPDATE participants SET status='SUSPENDED' WHERE tier='BRIDGE'")
    fund(ledger, "GH-BANK-001", "1000")
    ad = AliasDirectory(pool, hmac_keys={1: os.urandom(32)}, current_key=1)
    ad.register(participant_id="GH-BANK-002", alias_type="PHONE", alias="0244123456", account_token="acc-2",
                full_name="Ama Mensah", owner_ref="GHA-1", otp_verified_at=NOW() - timedelta(seconds=5))
    hit = ad.lookup(participant_id="GH-BANK-001", requester_ref="payer-1", alias_type="PHONE", alias="0244123456")
    assert hit.participant_id == "GH-BANK-002"
    assert settle(ledger, req("GH-BANK-001", hit.participant_id, amount="250")).state == "SETTLED_FINAL"
    assert ledger.reserve_position(req("GH-BANK-001", "GH-GHIPSS-BR", amount="10")).reason_code == "AG01"
    assert reconcile(pool) == []


def test_member_path_has_no_ghipss_imports():
    root = pathlib.Path(__file__).resolve().parents[1]
    member_path = ["services/positions_ledger/ledger.py", "services/alias_directory", "services/fraud_risk_hub",
                   "services/participant_gateway", "packages"]
    for p in member_path:
        for f in ([root / p] if p.endswith(".py") else (root / p).rglob("*.py")):
            src = f.read_text().lower()
            assert "import ghipss" not in src and "from services.ghipss" not in src and "ghipss_bridge" not in src, f
