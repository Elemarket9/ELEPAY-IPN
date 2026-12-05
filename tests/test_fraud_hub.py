import random
import time
from decimal import Decimal as D

import pytest

from packages.elepay_governance import KillSwitch
from services.fraud_risk_hub import PaymentEvent, RiskConfig, RiskHub, SlidingWindow, haversine_km

T0 = 1_780_000_000.0


def ev(i=0, ts=T0, sender="acct-S", spart="GH-BANK-001", payee=None, ppart="GH-BANK-002", amount="100", age=None,
       lat=None, lon=None, acc=None):
    return PaymentEvent(ts=ts, transfer_id=f"t{i}", sender_participant=spart, sender_account=sender,
                        payee_participant=ppart, payee_account=payee or f"acct-P{i}", amount=D(amount),
                        payee_account_age_days=age, lat=lat, lon=lon, geo_accuracy_m=acc)


def run(hub, e):
    d = hub.score(e)
    if d.action != "BLOCK":
        hub.observe(e)
    return d


def test_sliding_window_evicts():
    w = SlidingWindow(60)
    w.add(0, D(5)); w.add(30, D(5))
    assert w.peek(59) == (2, D(10)) and w.peek(60) == (1, D(5)) and w.peek(90) == (0, D(0))


def test_haversine_accra_kumasi():
    assert 195 < haversine_km(5.6037, -0.1870, 6.6885, -1.6244) < 205


def test_clean_payment_allowed():
    d = RiskHub().score(ev())
    assert (d.action, d.score, d.reasons) == ("ALLOW", 0, ())


def test_marked_payee_blocked_and_layering_hop_flagged():
    hub = RiskHub()
    hub.mark_account("acct-MULE", "victim report 123")
    d = hub.score(ev(payee="acct-MULE"))
    assert d.action == "BLOCK" and d.iso_reason == "FRAD" and "PAYEE_MARKED" in d.reasons
    # funds that already left a marked account: the next hop is elevated
    hub.unmark_account("acct-MULE")
    run(hub, ev(1, sender="acct-X", payee="acct-HOP"))
    hub.mark_account("acct-X", "confirmed fraud")
    assert "PAYEE_LAYERING_FROM_MARKED" in hub.score(ev(2, ts=T0 + 60, payee="acct-HOP")).reasons


def test_velocity_windows():
    hub = RiskHub()
    for i in range(10):
        assert run(hub, ev(i, ts=T0 + i)).action == "ALLOW"
    d = hub.score(ev(11, ts=T0 + 11))
    assert "VELOCITY_COUNT_60s" in d.reasons
    assert "VELOCITY_COUNT_60s" not in hub.score(ev(12, ts=T0 + 75)).reasons      # window slid


def test_velocity_amount():
    hub = RiskHub()
    run(hub, ev(0, amount="19000"))
    assert "VELOCITY_AMOUNT_60s" in hub.score(ev(1, ts=T0 + 5, amount="1000.0001")).reasons


def test_impossible_travel_with_accuracy_slack():
    hub = RiskHub()
    run(hub, ev(0, lat=5.6037, lon=-0.1870, acc=100))                     # Accra
    d = hub.score(ev(1, ts=T0 + 600, lat=6.6885, lon=-1.6244, acc=100))   # Kumasi 10 min later
    assert "GEO_IMPOSSIBLE_TRAVEL" in d.reasons
    assert "GEO_IMPOSSIBLE_TRAVEL" not in hub.score(ev(2, ts=T0 + 4 * 3600, lat=6.6885, lon=-1.6244)).reasons
    # coarse cell-tower fixes (50 km radius each) do not flag
    assert "GEO_IMPOSSIBLE_TRAVEL" not in hub.score(ev(3, ts=T0 + 600, lat=6.0, lon=-0.6, acc=50_000)).reasons


def test_mule_fanout_blocks_and_trips_participant():
    trips = []
    hub = RiskHub(on_participant_trigger=lambda *a: trips.append(a))
    actions = [run(hub, ev(i, ts=T0 + i * 10, age=2, ppart=["GH-BANK-002", "GH-BANK-003"][i % 2])).action
               for i in range(20)]
    assert "REVIEW" in actions and actions[-1] == "BLOCK"
    assert trips and trips[0][:3] == ("GH-BANK-001", "THROTTLED", "MULE_FANOUT")


def test_fanout_to_old_accounts_or_single_participant_is_not_mule():
    hub = RiskHub()
    for i in range(20):
        assert "MULE_FANOUT" not in run(hub, ev(i, ts=T0 + i * 10, age=400)).reasons    # payroll-like
    hub2 = RiskHub()
    for i in range(20):
        assert "MULE_FANOUT" not in run(hub2, ev(i, ts=T0 + i * 10, age=1, ppart="GH-BANK-002")).reasons


def test_passthrough_hub_detected():
    hub = RiskHub()
    for i in range(6):
        run(hub, ev(i, ts=T0 + i, sender=f"victim{i}", payee="acct-HUB", amount="500"))
    run(hub, ev(10, ts=T0 + 100, sender="acct-HUB", payee="acct-OUT", amount="2500"))
    assert "PAYEE_PASSTHROUGH_HUB" in hub.score(ev(11, ts=T0 + 120, sender="victim9", payee="acct-HUB")).reasons


def test_bad_signature_spike_quarantines_once():
    trips = []
    hub = RiskHub(on_participant_trigger=lambda *a: trips.append(a))
    for i in range(20):
        hub.record_bad_signature("GH-BANK-009", T0 + i)
    assert trips == []
    hub.record_bad_signature("GH-BANK-009", T0 + 21)
    hub.record_bad_signature("GH-BANK-009", T0 + 22)
    assert [t[:3] for t in trips] == [("GH-BANK-009", "QUARANTINED", "BAD_SIGNATURE_SPIKE")]


def test_outbound_3x_baseline():
    trips = []
    cfg = RiskConfig(velocity_limits={60: (10**6, D(10**12))})
    hub = RiskHub(cfg, on_participant_trigger=lambda *a: trips.append(a))
    rnd = random.Random(1)
    t, i = T0, 0
    for minute in range(2 * 1440):                     # two days at ~10 tx/min
        for _ in range(10):
            hub.observe(ev(i, ts=T0 + minute * 60 + rnd.random() * 59, sender=f"s{i % 500}", payee=f"p{i}"))
            i += 1
    assert trips == []
    burst_start = T0 + 2 * 1440 * 60
    for k in range(40):                                # 40 in one minute: 4x baseline
        hub.observe(ev(i + k, ts=burst_start + k, sender=f"s{k}", payee=f"q{k}"))
    assert [t[2] for t in trips] == ["OUTBOUND_VELOCITY_3X_BASELINE"]


def test_scoring_latency_under_budget():
    hub = RiskHub()
    rnd = random.Random(7)
    lat = []
    for i in range(20000):
        e = ev(i, ts=T0 + i * 0.05, sender=f"s{rnd.randint(0, 2000)}", payee=f"p{rnd.randint(0, 5000)}",
               age=rnd.randint(0, 900), lat=5.6 + rnd.random(), lon=-0.2 + rnd.random())
        t0 = time.perf_counter(); run(hub, e); lat.append((time.perf_counter() - t0) * 1000)
    lat.sort()
    p99 = lat[int(len(lat) * 0.99)]
    assert p99 < 120, f"p99 {p99:.3f} ms"


def test_trigger_drives_real_killswitch(pool, dc, sql):
    ks = KillSwitch(pool, dc)
    hub = RiskHub(on_participant_trigger=lambda pid, st, trig, det: ks.trip(pid, st, trig, det))
    for i in range(22):
        hub.record_bad_signature("GH-BANK-003", T0 + i)
    assert sql.execute("SELECT status FROM participants WHERE participant_id='GH-BANK-003'").fetchone()[0] == "QUARANTINED"
    assert sql.execute("SELECT status FROM participants WHERE participant_id='GH-BANK-002'").fetchone()[0] == "ACTIVE"
