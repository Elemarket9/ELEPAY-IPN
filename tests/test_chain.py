import threading
import uuid
from datetime import datetime, timezone
from decimal import Decimal as D

import psycopg

from services.positions_ledger import verify_hash_chain
from services.positions_ledger.hashing import GENESIS_HASH, entry_hash
from tests.helpers import fund, req


def _settle(ledger, n, amount="1.0000"):
    for _ in range(n):
        r = req(amount=amount)
        ledger.reserve_position(r); ledger.mark_forwarded(r.transfer_id); ledger.commit_settlement(r.transfer_id)


def test_seal_and_verify(ledger, sealer, pool, sql):
    fund(ledger, "GH-BANK-001", "1000")
    _settle(ledger, 25)
    assert sealer.seal_all() == 26
    rep = verify_hash_chain(pool)
    assert rep.ok and rep.sealed == 26 and rep.unsealed == 0 and rep.head_seq == 26
    assert sql.execute("SELECT prev_hash FROM ledger_chain WHERE chain_seq = 1").fetchone()[0] == GENESIS_HASH
    assert sealer.seal_all() == 0


def test_unsealed_postings_are_reported(ledger, pool):
    fund(ledger, "GH-BANK-001", "10")
    rep = verify_hash_chain(pool, max_unsealed_age_s=0)
    assert rep.unsealed == 1 and not rep.ok


def _tamper(sql, stmt, *params):
    sql.execute("ALTER TABLE ledger_postings DISABLE TRIGGER USER")
    sql.execute("ALTER TABLE ledger_chain DISABLE TRIGGER USER")
    sql.execute(stmt, params)
    sql.execute("ALTER TABLE ledger_postings ENABLE TRIGGER USER")
    sql.execute("ALTER TABLE ledger_chain ENABLE TRIGGER USER")


def test_detects_edited_amount(ledger, sealer, pool, sql):
    fund(ledger, "GH-BANK-001", "100"); _settle(ledger, 5); sealer.seal_all()
    _tamper(sql, "UPDATE ledger_postings SET amount = amount + 0.0001 WHERE posting_seq = 3")
    rep = verify_hash_chain(pool)
    assert not rep.ok and any("content altered" in f for f in rep.failures)


def test_detects_edit_of_field_spec_v21_left_unhashed(ledger, sealer, pool, sql):
    fund(ledger, "GH-BANK-001", "100"); _settle(ledger, 2); sealer.seal_all()
    _tamper(sql, "UPDATE ledger_postings SET posting_type = 'RETURN' WHERE posting_seq = 2")
    assert not verify_hash_chain(pool).ok


def test_detects_deleted_middle_entry(ledger, sealer, pool, sql):
    fund(ledger, "GH-BANK-001", "100"); _settle(ledger, 5); sealer.seal_all()
    _tamper(sql, "DELETE FROM ledger_chain WHERE chain_seq = 3")
    rep = verify_hash_chain(pool)
    assert any("gap" in f for f in rep.failures)


def test_out_of_order_commit_is_still_sealed(ledger, sealer, pool, db):
    """A posting with a LOWER posting_seq that commits AFTER a higher one was sealed must
    still be sealed (the fork case for BIGSERIAL-in-transaction chaining)."""
    fund(ledger, "GH-BANK-001", "100")
    slow = psycopg.connect(db, options="-c search_path=ipn")      # holds an open transaction
    slow.execute("INSERT INTO ledger_postings (transfer_id, end_to_end_id, debit_participant, credit_participant, "
                 "amount, posting_type) VALUES (%s, 'slow', 'IPN-SETTLEMENT', 'GH-BANK-003', 5, 'LIQUIDITY_TOPUP')",
                 (uuid.uuid4(),))
    _settle(ledger, 3)                 # higher posting_seqs commit first
    sealer.seal_all()
    slow.execute("UPDATE participant_positions SET prefund_balance = prefund_balance + 5, "
                 "available_balance = available_balance + 5 WHERE participant_id = 'GH-BANK-003'")
    slow.commit(); slow.close()
    assert sealer.seal_all() == 1
    rep = verify_hash_chain(pool)
    assert rep.ok and rep.unsealed == 0


def test_concurrent_sealers_never_fork(ledger, sealer, pool):
    fund(ledger, "GH-BANK-001", "1000"); _settle(ledger, 40)
    threads = [threading.Thread(target=sealer.seal_all) for _ in range(6)]
    [t.start() for t in threads]; [t.join() for t in threads]
    rep = verify_hash_chain(pool)
    assert rep.ok and rep.sealed == 41


def test_length_prefix_prevents_field_ambiguity():
    base = dict(chain_seq=1, posting_seq=1, transfer_id=uuid.UUID(int=1), debit_participant="A",
                credit_participant="B", amount=D("1"), currency="GHS", posting_type="CREDIT_TRANSFER",
                created_at=datetime(2026, 1, 1, tzinfo=timezone.utc), prev_hash=GENESIS_HASH)
    assert entry_hash(**base, end_to_end_id="X|A") != entry_hash(**{**base, "debit_participant": "X|A"}, end_to_end_id="X")
    assert entry_hash(**base, end_to_end_id="R") == entry_hash(**base, end_to_end_id="R")
