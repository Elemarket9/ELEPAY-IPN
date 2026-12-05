"""Concurrency and reconciliation under load (spec Task 7, ledger subset).

IPN_LOAD_TRANSFERS (default 20000) and IPN_LOAD_THREADS (default 32) control the mixed
workload. Set IPN_LOAD_TRANSFERS=100000 for the spec's 100k acceptance run; the test
prints the concurrency, duration and throughput so they can be recorded (spec §9/§10).
"""
import os
import random
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from decimal import Decimal as D

from services.positions_ledger import PositionsLedger, TerminalConflict, reconcile, verify_hash_chain
from services.positions_ledger.ledger import ReturnRequest
from tests.helpers import allocate, fund, position, req

BANKS = ["GH-BANK-001", "GH-BANK-002", "GH-BANK-003"]


def test_hot_debtor_never_goes_negative(ledger, sql):
    fund(ledger, "GH-BANK-001", "1000.0000")
    with ThreadPoolExecutor(50) as ex:
        outs = list(ex.map(lambda _: ledger.reserve_position(req(amount="30.0000")), range(50)))
    ok = [o for o in outs if o.state == "RESERVED"]
    assert len(ok) == 33 and all(o.reason_code == "AM04" for o in outs if o.state != "RESERVED")
    assert position(sql, "GH-BANK-001") == (D("1000"), D("10"), D("990"))


def test_duplicate_storm_reserves_once(ledger, sql):
    fund(ledger, "GH-BANK-001", "100")
    r = req(amount="7")
    with ThreadPoolExecutor(20) as ex:
        outs = list(ex.map(lambda _: ledger.reserve_position(r), range(20)))
    assert sum(not o.duplicate for o in outs) == 1 and all(o.state == "RESERVED" for o in outs)
    assert position(sql, "GH-BANK-001")[2] == D("7")


def test_racing_accept_and_reject_yield_one_outcome(pool, sql):
    lg = PositionsLedger(pool, response_deadline=timedelta(0))
    fund(lg, "GH-BANK-001", "10000")
    for _ in range(30):
        r = req(amount="1")
        lg.reserve_position(r); lg.mark_forwarded(r.transfer_id)
        results = []

        def accept():
            try: results.append(lg.commit_settlement(r.transfer_id).state)
            except TerminalConflict: results.append("conflict")

        def reject():
            try: results.append(lg.release_reservation(r.transfer_id, "RECEIVER_REJECTION").state)
            except TerminalConflict: results.append("conflict")

        def timeout():
            lg.mark_pending_inquiry(r.transfer_id)

        ts = [threading.Thread(target=f) for f in (accept, reject, timeout)]
        [t.start() for t in ts]; [t.join() for t in ts]
        assert sorted(results) in (["SETTLED_FINAL", "conflict"], ["REJECTED_BY_RECEIVER", "conflict"])
    assert reconcile(pool) == []


def test_mixed_workload_reconciles_and_chain_verifies(pool, sealer, sql, dc):
    n = int(os.environ.get("IPN_LOAD_TRANSFERS", "20000"))
    threads = int(os.environ.get("IPN_LOAD_THREADS", "32"))
    lg = PositionsLedger(pool, response_deadline=timedelta(0))
    for b in BANKS:
        fund(lg, b, "5000000")
    sql.execute("UPDATE participants SET daily_limit = 1e15, per_tx_limit = 1e6 WHERE tier IN ('DIRECT','SPONSORED')")
    allocate(lg, dc, "GH-EMI-002", "1000000")
    for tier in ("DIRECT", "SPONSORED"):
        sql.execute("INSERT INTO fee_schedule (fee_code, event_type, tier, fixed_fee, rate_bps, effective_from) "
                    "VALUES (%s, 'CREDIT_TRANSFER', %s, 0.05, 7.5, now() - interval '1 minute')", (f"CT-{tier}", tier))
    total_before = sum(position(sql, b)[0] for b in BANKS)

    stop = threading.Event()

    def seal_loop():
        while not stop.is_set():
            if sealer.seal_pending() == 0:
                time.sleep(0.05)

    def one(i):
        rnd = random.Random(i)
        s, r = rnd.sample(BANKS + ["GH-EMI-002"], 2)
        rq = req(s, r, amount=f"{rnd.randint(1, 500000) / 100:.4f}")
        out = lg.reserve_position(rq)
        if rnd.random() < 0.02:
            lg.reserve_position(rq)                       # duplicate submission
        if out.state != "RESERVED":
            return out.reason_code or out.state
        roll = rnd.random()
        if roll < 0.02:
            lg.release_reservation(rq.transfer_id, "NOT_DISPATCHED"); return "not_dispatched"
        if roll < 0.05:                                   # fraud cooling-off hold before dispatch
            lg.hold_for_review(rq.transfer_id, "score in review band")
            if roll < 0.035:
                lg.review_hold(rq.transfer_id, "REJECT", "fraud.desk"); return "held_rejected"
            lg.review_hold(rq.transfer_id, "APPROVE", "fraud.desk")
            if roll < 0.04:
                return "held_approved_still_reserved"
        lg.mark_forwarded(rq.transfer_id)
        if roll < 0.77:
            lg.commit_settlement(rq.transfer_id); return "settled"
        if roll < 0.80:
            lg.commit_settlement(rq.transfer_id)
            rid = uuid.UUID(int=rnd.getrandbits(128))
            amt = (D(rq.amount) / 2).quantize(D("0.0001"))
            o = lg.execute_return(ReturnRequest(rid, rq.transfer_id, f"RTN-{rid.hex[:20]}", r, amt, "FRAD",
                                                rid.hex + rid.hex[:32]))
            return "settled_returned" if o.state == "SETTLED_FINAL" else "settled_return_" + str(o.reason_code)
        if roll < 0.90:
            lg.release_reservation(rq.transfer_id, "RECEIVER_REJECTION", reason_code="AC04"); return "rejected"
        lg.mark_pending_inquiry(rq.transfer_id)
        if roll < 0.96:
            lg.commit_settlement(rq.transfer_id); return "late_settled"
        if roll < 0.99:
            lg.release_reservation(rq.transfer_id, "DUAL_CONTROL_RECONCILIATION",
                                   approvals=["ops.a", "risk.b"]); return "dual_released"
        return "still_pending"

    sealer_thread = threading.Thread(target=seal_loop); sealer_thread.start()
    t0 = time.perf_counter()
    with ThreadPoolExecutor(threads) as ex:
        outcomes = list(ex.map(one, range(n)))
    elapsed = time.perf_counter() - t0
    stop.set(); sealer_thread.join()
    sealer.seal_all()

    counts = {k: outcomes.count(k) for k in set(outcomes)}
    print(f"\n[load] transfers={n} threads={threads} elapsed={elapsed:.1f}s "
          f"rate={n / elapsed:.0f} transfers/s outcomes={counts}")

    assert reconcile(pool) == []
    rep = verify_hash_chain(pool)
    assert rep.ok and rep.unsealed == 0, rep.failures
    assert sum(position(sql, b)[0] for b in BANKS) == total_before     # money conserved
    settled = sql.execute("SELECT count(*) FROM transfers WHERE state='SETTLED_FINAL'").fetchone()[0]
    settled_kinds = [k for k in counts if k.startswith("settled")] + ["late_settled"]
    assert settled == sum(counts.get(k, 0) for k in settled_kinds)
    fees = sql.execute("SELECT count(*) FROM fee_entries WHERE event_type='CREDIT_TRANSFER'").fetchone()[0]
    assert fees == settled                                            # exactly one fee per settlement
