"""Security Architecture v2.1: fraud holds, fail-safe gate, replay window, bounded tarpit,
canaries, decoy tripwires, runtime-role guard, dual-slot keys and Tier 2 deadlines."""
import os
import random
import time
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal as D

import psycopg
import pytest

from packages.elepay_crypto import HybridJwsVerifier, KeyRegistry, SoftwareHybridSigner
from packages.elepay_crypto.governance import KeyGovernance
from packages.elepay_governance import ApprovalNotUsable, KillSwitch
from services.alias_directory import AliasDirectory, AliasError
from services.fraud_risk_hub import GateConfig, PaymentEvent, RiskGate, RiskHub
from services.participant_gateway import InMemoryReplayCache, ParticipantRecord, PeerIdentity, authenticate
from services.participant_gateway import signing_input
from services.participant_gateway.auth import replay_ttl_s
from services.participant_gateway.tarpit import Tarpit
from services.positions_ledger import IllegalTransition, PositionsLedger, reconcile
from services.positions_ledger.runtime_guard import UnsafeRuntimeRole, assert_safe_runtime_role, runtime_role_issues
from tests.conftest import BASE
from tests.helpers import fund, position, req

NOW = lambda: datetime.now(timezone.utc)


# ---------------------------------------------------------------- fraud cooling-off holds
def test_hold_then_approve_then_settle(ledger, sql, pool):
    fund(ledger, "GH-BANK-001", "500")
    r = req(amount="100"); ledger.reserve_position(r)
    assert ledger.hold_for_review(r.transfer_id, "score 520: velocity").state == "HELD_FOR_REVIEW"
    assert position(sql, "GH-BANK-001") == (D("500"), D("400"), D("100"))      # still reserved
    with pytest.raises(IllegalTransition):
        ledger.mark_forwarded(r.transfer_id)                                   # nothing leaves while held
    assert ledger.review_hold(r.transfer_id, "APPROVE", "fraud.ama").state == "RESERVED"
    ledger.mark_forwarded(r.transfer_id)
    assert ledger.commit_settlement(r.transfer_id).state == "SETTLED_FINAL"
    assert sql.execute("SELECT count(*) FROM outbox WHERE event_type='TRANSFER_HELD_FOR_REVIEW'").fetchone()[0] == 1
    assert reconcile(pool) == []


def test_hold_rejected_returns_funds_and_daily_usage(ledger, sql, pool):
    fund(ledger, "GH-BANK-001", "500")
    r = req(amount="100"); ledger.reserve_position(r); ledger.hold_for_review(r.transfer_id, "mule pattern")
    out = ledger.review_hold(r.transfer_id, "REJECT", "fraud.kofi")
    assert (out.state, out.reason_code) == ("RELEASED", "FRAD")
    assert position(sql, "GH-BANK-001") == (D("500"), D("500"), D("0"))
    assert ledger.review_hold(r.transfer_id, "REJECT", "fraud.kofi").duplicate
    assert reconcile(pool) == []


def test_unreviewed_hold_expires_and_is_never_sent(ledger, sql, pool):
    fund(ledger, "GH-BANK-001", "500")
    r = req(amount="100"); ledger.reserve_position(r)
    ledger.hold_for_review(r.transfer_id, "fail-closed", max_hold=timedelta(milliseconds=10))
    time.sleep(0.05)
    assert ledger.expire_holds() == 1
    t = ledger.get_transfer(r.transfer_id)
    assert (t["state"], t["release_evidence"], t["forwarded_at"]) == ("RELEASED", "FRAUD_HOLD_EXPIRED", None)
    assert position(sql, "GH-BANK-001")[1] == D("500")
    assert reconcile(pool) == []


def test_late_approval_after_expiry_releases(ledger):
    fund(ledger, "GH-BANK-001", "500")
    r = req(amount="10"); ledger.reserve_position(r)
    ledger.hold_for_review(r.transfer_id, "x", max_hold=timedelta(milliseconds=10)); time.sleep(0.05)
    assert ledger.review_hold(r.transfer_id, "APPROVE", "fraud.ama").state == "RELEASED"


def test_hold_rules_enforced_in_database(ledger, sql):
    fund(ledger, "GH-BANK-001", "500")
    r = req(amount="10"); ledger.reserve_position(r); ledger.hold_for_review(r.transfer_id, "x")
    with pytest.raises(psycopg.errors.CheckViolation):
        sql.execute("UPDATE transfers SET state='FORWARDED_TO_RECEIVER' WHERE transfer_id=%s", (r.transfer_id,))
    with pytest.raises(psycopg.errors.CheckViolation):
        sql.execute("UPDATE transfers SET state='RESERVED' WHERE transfer_id=%s", (r.transfer_id,))   # no reviewer
    with pytest.raises(psycopg.errors.CheckViolation):
        sql.execute("UPDATE transfers SET state='RELEASED', release_evidence='NOT_DISPATCHED' WHERE transfer_id=%s",
                    (r.transfer_id,))
    with pytest.raises(ValueError):
        ledger.release_reservation(r.transfer_id, "FRAUD_REVIEW_REJECTED")
    f = req(amount="10"); ledger.reserve_position(f); ledger.mark_forwarded(f.transfer_id)
    with pytest.raises(IllegalTransition):
        ledger.hold_for_review(f.transfer_id, "too late: already sent")


# ---------------------------------------------------------------- fail-safe risk gate
T0 = 1_780_000_000.0


def ev(i=0, amount="100", sender="s", payee="p", age=None):
    return PaymentEvent(ts=T0 + i, transfer_id=f"t{i}", sender_participant="GH-BANK-001", sender_account=sender,
                        payee_participant="GH-BANK-002", payee_account=payee, amount=D(amount), payee_account_age_days=age)


class SlowClock:
    def __init__(self, step): self.t, self.step = 0.0, step
    def __call__(self):
        self.t += self.step
        return self.t


class BrokenHub(RiskHub):
    def score(self, e): raise RuntimeError("model down")


def test_gate_normal_maps_review_band_to_hold():
    hub = RiskHub()
    gate = RiskGate(hub, known_pair=lambda a, b: True)
    assert gate.evaluate(ev()).action == "ALLOW"
    for i in range(12):
        hub.observe(ev(i, payee=f"p{i}", age=1))                 # fan-out rising, below block
    d = gate.evaluate(ev(13, payee="pz", age=1))
    assert (d.action, d.mode) == ("HOLD", "NORMAL") and 400 <= d.score < 700


def test_gate_degraded_when_slow_holds_new_or_high_value():
    gate = RiskGate(RiskHub(), known_pair=lambda a, b: b == "known", clock=SlowClock(0.2))   # 200 ms per tick
    assert (gate.evaluate(ev(payee="new")).action, gate.evaluate(ev(payee="new")).mode) == ("HOLD", "DEGRADED")
    assert gate.evaluate(ev(amount="10000", payee="known")).action == "HOLD"
    d = gate.evaluate(ev(payee="known"))
    assert (d.action, d.mode, d.reasons) == ("ALLOW", "DEGRADED", ("FALLBACK_RULES",))


def test_gate_degraded_still_blocks_marks():
    hub = BrokenHub(); hub.mark_account("mule", "report")
    d = RiskGate(hub, known_pair=lambda a, b: True).evaluate(ev(payee="mule"))
    assert (d.action, d.mode, d.iso_reason) == ("BLOCK", "DEGRADED", "FRAD")


def test_gate_fail_closed():
    assert RiskGate(None, known_pair=lambda a, b: True).evaluate(ev()).mode == "FAIL_CLOSED"
    class Dead(BrokenHub):
        def fallback_rules(self, e, f): raise RuntimeError("gone")
    d = RiskGate(Dead(), known_pair=lambda a, b: True).evaluate(ev())
    assert (d.action, d.mode) == ("HOLD", "FAIL_CLOSED")
    d = RiskGate(RiskHub(), known_pair=lambda a, b: 1 / 0, clock=SlowClock(0.2)).evaluate(ev())
    assert d.action == "HOLD"                                     # unknown pair lookup = first-time


# ---------------------------------------------------------------- replay window and tarpit
def test_replay_cache_keeps_signatures_120_seconds():
    class Rec(InMemoryReplayCache):
        def add_if_absent(self, key, ttl_s):
            self.ttl = ttl_s
            return super().add_if_absent(key, ttl_s)
    signer, reg = SoftwareHybridSigner("k"), KeyRegistry()
    reg.register(signer.public_jwk(participant_id="GH-BANK-001", not_before=NOW() - timedelta(days=1),
                                   not_after=NOW() + timedelta(days=1)))
    key, ts, rec = str(uuid.uuid4()), NOW().strftime("%Y-%m-%dT%H:%M:%SZ"), Rec()
    sig = signer.sign(signing_input("POST", "/x", "GH-BANK-001", ts, key, b""))
    authenticate(method="POST", path="/x", body=b"", peer=PeerIdentity("GH-BANK-001", "fp"),
                 headers={"X-Participant-ID": "GH-BANK-001", "X-Idempotency-Key": key, "X-Timestamp": ts,
                          "X-Signature-PQ": sig},
                 registry={"GH-BANK-001": ParticipantRecord("GH-BANK-001", "ACTIVE", "fp")}.get,
                 verifier=HybridJwsVerifier(reg), replay=rec)
    assert rec.ttl == replay_ttl_s() == 120


class Clock:
    def __init__(self): self.t = 0.0
    def __call__(self): return self.t


def test_tarpit_escalates_with_jitter_and_resets_on_success():
    c = Clock(); tp = Tarpit(clock=c, rng=random.Random(1))
    delays = []
    for _ in range(5):
        v = tp.on_failure("cert-A"); delays.append(v.delay_s); tp.release("cert-A")
    for base, got in zip((0.5, 2, 10, 30, 30), delays):
        assert 0.75 * base <= got <= 1.25 * base
    tp.on_success("cert-A")
    assert tp.on_failure("cert-A").level == 0


def test_tarpit_is_bounded_so_it_cannot_dos_the_switch():
    c = Clock(); tp = Tarpit(max_held_per_key=3, max_held_total=5, clock=c)
    assert [tp.on_failure("ip-1").action for _ in range(4)] == ["DELAY", "DELAY", "DELAY", "DROP"]
    assert [tp.on_failure("ip-2").action for _ in range(3)] == ["DELAY", "DELAY", "DROP"]   # global cap 5
    assert tp.held_total == 5
    tp.release("ip-1")
    assert tp.on_failure("ip-3").action == "DELAY"


def test_tarpit_failure_count_decays():
    c = Clock(); tp = Tarpit(clock=c, decay_s=300)
    for _ in range(3):
        tp.on_failure("k"); tp.release("k")
    c.t += 301
    assert tp.on_failure("k").level == 0
    tp.release("k"); c.t += 301
    assert tp.prune() == 1


# ---------------------------------------------------------------- canaries
@pytest.fixture
def canary_dir(pool):
    hits, escalations = [], []
    ad = AliasDirectory(pool, hmac_keys={1: os.urandom(32)}, current_key=1, canary_phone_ranges=("+23329990",),
                        canary_email_domains=("canary.elepay-ipn.gh",), canary_participant_threshold=3,
                        on_canary_hit=hits.append, on_canary_participant=lambda p, d: escalations.append((p, d)))
    ad.add_canary(alias_type="PHONE", alias="+233299901234", decoy_participant="GH-BANK-977",
                  decoy_full_name="Yaw Darko")
    return ad, hits, escalations


def test_canary_lookup_looks_real_and_flags_only_the_payer(canary_dir):
    ad, hits, escalations = canary_dir
    r = ad.lookup(participant_id="GH-BANK-001", requester_ref="payer-1", alias_type="PHONE", alias="0299901234")
    assert (r.participant_id, r.masked_name) == ("GH-BANK-977", "YAW D.")      # indistinguishable answer
    for _ in range(5):                                                         # one payer, many hits
        ad.lookup(participant_id="GH-BANK-001", requester_ref="payer-1", alias_type="PHONE", alias="0299901234")
    assert len(hits) == 6 and all(h["action"] == "FLAG_PAYER_SESSION" for h in hits)
    assert escalations == []                                                   # bank NOT quarantined


def test_canary_participant_escalation_needs_distinct_payers(canary_dir):
    ad, _, escalations = canary_dir
    for p in ("a", "b", "c", "d"):
        ad.lookup(participant_id="GH-BANK-002", requester_ref=p, alias_type="PHONE", alias="0299901234")
    assert [e[0] for e in escalations] == ["GH-BANK-002"]                      # once, at the threshold


def test_canary_guards(canary_dir, ledger, sql):
    ad, _, _ = canary_dir
    with pytest.raises(AliasError, match="unallocated range"):
        ad.add_canary(alias_type="PHONE", alias="0244123456", decoy_participant="GH-BANK-978", decoy_full_name="A B")
    with pytest.raises(AliasError, match="real participant"):
        ad.add_canary(alias_type="PHONE", alias="+233299905555", decoy_participant="GH-BANK-001", decoy_full_name="A B")
    with pytest.raises(AliasError, match="unavailable"):
        ad.register(participant_id="GH-BANK-001", alias_type="PHONE", alias="0299901234", account_token="x",
                    full_name="Real Person", owner_ref="R", otp_verified_at=NOW() - timedelta(seconds=5))
    token = sql.execute("SELECT decoy_token FROM alias_canaries").fetchone()[0]
    assert ad.check_transfer_token(participant_id="GH-BANK-001", requester_ref="p", account_token=token)
    assert not ad.check_transfer_token(participant_id="GH-BANK-001", requester_ref="p", account_token="tok-real")
    fund(ledger, "GH-BANK-001", "10")
    assert ledger.reserve_position(req("GH-BANK-001", "GH-BANK-977")).reason_code == "RC01"


# ---------------------------------------------------------------- decoy tripwire and runtime guard
@pytest.fixture
def intruder(db, sql):
    name = f"ipn_intruder_{uuid.uuid4().hex[:8]}"
    sql.execute(f"CREATE ROLE {name} LOGIN PASSWORD 'intruder-pw' IN ROLE ipn_readonly")
    dbname = db.split("dbname=")[1]
    base = " ".join(p for p in BASE.split() if not p.startswith(("user=", "password=")))
    yield f"{base} user={name} password=intruder-pw dbname={dbname}", name
    sql.execute(f"DROP OWNED BY {name}"); sql.execute(f"DROP ROLE {name}")


def test_decoy_read_trips_the_wire_but_returns_rows(db, intruder):
    dsn, name = intruder
    with psycopg.connect(db, autocommit=True) as listener:
        listener.execute("LISTEN ipn_tripwire")
        with psycopg.connect(dsn, autocommit=True) as attacker:
            rows = attacker.execute("SELECT key_label FROM ipn_decoy.settlement_keys_archive").fetchall()
        assert len(rows) == 2                                    # the intruder learns nothing
        notes = list(listener.notifies(timeout=2, stop_after=1))
    assert notes and '"settlement_keys_archive"' in notes[0].payload and name in notes[0].payload


def test_decoys_are_outside_the_books(pool):
    assert reconcile(pool) == []


def test_runtime_guard(pool, intruder):
    with pytest.raises(UnsafeRuntimeRole, match="superuser"):
        assert_safe_runtime_role(pool)                            # tests connect as postgres
    with psycopg.connect(intruder[0]) as c:
        assert runtime_role_issues(c) == []                       # a restricted role passes


# ---------------------------------------------------------------- dual-slot keys and Tier 2
def _jwk(signer, pid="GH-BANK-001", **kw):
    return signer.public_jwk(participant_id=pid, not_before=NOW() - timedelta(minutes=1),
                             not_after=NOW() + timedelta(days=200), **kw)


def test_standby_must_be_on_a_different_hsm_and_is_inert_until_promoted():
    reg, active, standby = KeyRegistry(), SoftwareHybridSigner("a-1"), SoftwareHybridSigner("a-2")
    reg.register(_jwk(active, hsm_id="hsm-dc1-A"))
    with pytest.raises(ValueError, match="different HSM"):
        reg.register(_jwk(standby, slot="STANDBY", hsm_id="hsm-dc1-A"))
    reg.register(_jwk(standby, slot="STANDBY", hsm_id="hsm-dc2-B"))
    with pytest.raises(ValueError, match="already has a STANDBY"):
        reg.register(_jwk(SoftwareHybridSigner("a-3"), slot="STANDBY", hsm_id="hsm-dc2-C"))
    v = HybridJwsVerifier(reg)
    assert not v.verify("GH-BANK-001", b"p", standby.sign(b"p"))      # a stolen standby key is useless


def test_emergency_rollover_is_dual_controlled_and_quarantines(pool, dc, sql):
    reg, active, standby = KeyRegistry(), SoftwareHybridSigner("b-1"), SoftwareHybridSigner("b-2")
    reg.register(_jwk(active, "GH-BANK-002", hsm_id="h1")); reg.register(_jwk(standby, "GH-BANK-002", slot="STANDBY", hsm_id="h2"))
    gov = KeyGovernance(pool, reg, dc, KillSwitch(pool, dc))
    rid = gov.request_promotion("GH-BANK-002", "security.esi", "key exfiltration suspected")
    with pytest.raises(ApprovalNotUsable):
        gov.execute_promotion(rid, "GH-BANK-002", "security.esi")
    dc.approve(rid, "ops.yaw")
    t0 = time.perf_counter()
    assert gov.execute_promotion(rid, "GH-BANK-002", "ops.yaw") == "b-2"
    assert time.perf_counter() - t0 < 300                                  # well inside the 5-minute SLA
    v = HybridJwsVerifier(reg)
    assert v.verify("GH-BANK-002", b"p", standby.sign(b"p")) and not v.verify("GH-BANK-002", b"p", active.sign(b"p"))
    events = [r[0] for r in sql.execute("SELECT event_type FROM key_events ORDER BY event_id")]
    assert events == ["REVOKED", "STANDBY_PROMOTED"]
    assert sql.execute("SELECT status FROM participants WHERE participant_id='GH-BANK-002'").fetchone()[0] == "QUARANTINED"


def test_tier2_keys_are_time_boxed():
    reg, k = KeyRegistry(), SoftwareHybridSigner("t2")
    with pytest.raises(ValueError, match="Tier 2"):
        reg.register(_jwk(k, tier=2))                                       # no deadline
    with pytest.raises(ValueError, match="Tier 2"):
        reg.register(_jwk(k, tier=2, tier2_deadline=NOW() + timedelta(days=400)))
    reg.register(_jwk(k, tier=2, tier2_deadline=NOW() + timedelta(days=180)))
    v = HybridJwsVerifier(reg)
    assert v.verify("GH-BANK-001", b"p", k.sign(b"p"))
    assert not v.verify("GH-BANK-001", b"p", k.sign(b"p"), now=NOW() + timedelta(days=181))
