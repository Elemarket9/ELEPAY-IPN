"""Sending banks have the final say on fraud holds on their own outbound payments."""
from datetime import timedelta
from decimal import Decimal as D

import psycopg
import pytest

from services.positions_ledger import HoldAuthorityError, HoldLimitExceeded, reconcile
from tests.helpers import allocate, fund, position, req


def held(ledger, sender="GH-BANK-001", amount="100", **kw):
    fund(ledger, "GH-BANK-001", "10000")
    r = req(sender, "GH-BANK-002", amount=amount)
    assert ledger.reserve_position(r).state == "RESERVED"
    ledger.hold_for_review(r.transfer_id, "score 560", **kw)
    return r


def expiry(sql, r):
    return sql.execute("SELECT hold_expires_at - hold_started_at FROM transfers WHERE transfer_id=%s",
                       (r.transfer_id,)).fetchone()[0]


def test_bank_policy_sets_the_default_hold_time(ledger, sql):
    assert expiry(sql, held(ledger)) == timedelta(minutes=30)                   # no policy yet: scheme default
    ledger.set_hold_policy("GH-BANK-001", default_hold=timedelta(hours=2), max_hold=timedelta(hours=24),
                           set_by="bank1.fraud.head")
    assert expiry(sql, held(ledger)) == timedelta(hours=2)
    assert expiry(sql, held(ledger, max_hold=timedelta(hours=48))) == timedelta(hours=24)   # capped by bank max


def test_bank_can_extend_or_shorten_within_its_limits(ledger, sql):
    ledger.set_hold_policy("GH-BANK-001", default_hold=timedelta(minutes=30), max_hold=timedelta(hours=24),
                           set_by="bank1.fraud.head")
    r = held(ledger)
    ledger.adjust_hold(r.transfer_id, participant_id="GH-BANK-001", actor="desk.efua",
                       expires_in=timedelta(hours=20), reason="customer unreachable, investigating")
    with pytest.raises(HoldLimitExceeded):
        ledger.adjust_hold(r.transfer_id, participant_id="GH-BANK-001", actor="desk.efua",
                           expires_in=timedelta(hours=25), reason="too long")
    ledger.adjust_hold(r.transfer_id, participant_id="GH-BANK-001", actor="desk.efua",
                       expires_in=timedelta(minutes=5), reason="customer confirmed by phone")
    actions = [a for (a,) in sql.execute("SELECT action FROM hold_actions WHERE transfer_id=%s ORDER BY action_id",
                                         (r.transfer_id,))]
    assert actions == ["PLACE", "EXTEND", "SHORTEN"]


def test_bank_decision_overrides_the_switch(ledger, sql, pool):
    r = held(ledger)                                                             # placed by the switch
    assert ledger.review_hold(r.transfer_id, "APPROVE", "desk.kojo", participant_id="GH-BANK-001").state == "RESERVED"
    t = ledger.get_transfer(r.transfer_id)
    assert (t["hold_placed_by"], t["reviewed_by"]) == ("SWITCH", "GH-BANK-001:desk.kojo")
    ledger.mark_forwarded(r.transfer_id)
    assert ledger.commit_settlement(r.transfer_id).state == "SETTLED_FINAL"
    assert reconcile(pool) == []


def test_bank_can_place_and_reject_its_own_hold(ledger, sql, pool):
    fund(ledger, "GH-BANK-001", "500")
    r = req(amount="200"); ledger.reserve_position(r)
    ledger.hold_for_review(r.transfer_id, "own fraud engine: SIM swap", participant_id="GH-BANK-001", actor="bank1-fds")
    assert ledger.get_transfer(r.transfer_id)["hold_placed_by"] == "GH-BANK-001"
    out = ledger.review_hold(r.transfer_id, "REJECT", "desk.ama", participant_id="GH-BANK-001")
    assert out.state == "RELEASED" and position(sql, "GH-BANK-001")[1] == D("500")
    assert reconcile(pool) == []


def test_no_other_bank_has_authority(ledger):
    r = held(ledger)
    for pid in ("GH-BANK-002", "GH-BANK-003"):                                   # the receiver, a bystander
        with pytest.raises(HoldAuthorityError):
            ledger.review_hold(r.transfer_id, "APPROVE", "x", participant_id=pid)
        with pytest.raises(HoldAuthorityError):
            ledger.adjust_hold(r.transfer_id, participant_id=pid, actor="x", expires_in=timedelta(hours=1), reason="x")


def test_sponsor_acts_for_its_sponsored_participant(ledger, dc):
    fund(ledger, "GH-BANK-001", "1000"); allocate(ledger, dc, "GH-EMI-002", "500")
    r = req("GH-EMI-002", "GH-BANK-002", amount="50"); ledger.reserve_position(r)
    ledger.hold_for_review(r.transfer_id, "velocity")
    assert ledger.review_hold(r.transfer_id, "REJECT", "sponsor.desk", participant_id="GH-BANK-001").state == "RELEASED"


def test_scheme_limit_of_72_hours_holds_everywhere(ledger, sql):
    with pytest.raises(ValueError):
        ledger.set_hold_policy("GH-BANK-001", default_hold=timedelta(hours=1), max_hold=timedelta(hours=73), set_by="x")
    ledger.set_hold_policy("GH-BANK-001", default_hold=timedelta(hours=1), max_hold=timedelta(hours=72), set_by="x")
    r = held(ledger)
    with pytest.raises(HoldLimitExceeded):
        ledger.adjust_hold(r.transfer_id, participant_id="GH-BANK-001", actor="x",
                           expires_in=timedelta(hours=72, minutes=1), reason="x")
    with pytest.raises(psycopg.errors.CheckViolation):                           # the database refuses too
        sql.execute("UPDATE transfers SET hold_expires_at = hold_started_at + interval '73 hours' "
                    "WHERE transfer_id=%s", (r.transfer_id,))
