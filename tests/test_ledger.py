from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import os
from uuid import uuid4

import psycopg
import pytest

from ipn.ledger import ClearingError, Ledger, money


def test_exact_money():
    assert money('12.1234') == Decimal('12.1234')
    for v in ('0', '1e9', '1.12345', '-1', '10000000000000000', ' 1', 1.2):
        with pytest.raises(ClearingError):
            money(v)


@pytest.fixture(scope='module')
def l():
    dsn = os.getenv('IPN_TEST_DSN')
    if not dsn:
        pytest.skip('Use dedicated bootstrapped IPN_TEST_DSN to run PostgreSQL integration checks')
    return Ledger(dsn)


def tid():
    return str(uuid4())


def test_funds_are_reserved_and_posted_once_and_tenant_isolated(l):
    i = tid()
    assert l.create('BANK-A','BANK-B',i,'100.1234')['state'] == 'AWAITING'
    assert l.create('BANK-A','BANK-B',i,'100.1234')['state'] == 'AWAITING'
    for op in (lambda: l.create('BANK-A','BANK-B',i,'100.1235'),
               lambda: l.status('BANK-C',i),
               lambda: l.decide('BANK-A',i,'ACCP')):
        with pytest.raises(ClearingError):
            op()
    assert l.decide('BANK-B',i,'ACCP')['state'] == 'SETTLED_FINAL'
    assert l.decide('BANK-B',i,'ACCP')['state'] == 'SETTLED_FINAL'
    with pytest.raises(ClearingError, match='decision_conflict'):
        l.decide('BANK-B',i,'RJCT')
    assert l.audit()
    with l.connect() as db:
        assert db.execute('SELECT count(*) AS n FROM journal WHERE transfer=%s',(i,)).fetchone()['n'] == 1


def test_ambiguity_preserves_reserve_and_late_definitive_rejection_releases(l):
    i = tid()
    l.create('BANK-A','BANK-B',i,'10')
    with Ledger(os.environ["IPN_DB_DSN"]).connect() as db:
        db.execute("UPDATE transfers SET deadline=clock_timestamp()-interval '1 second' WHERE id=%s",(i,))
    assert l.status('BANK-A',i)['state'] == 'PENDING_INQUIRY'
    assert l.expire() >= 1
    with l.connect() as db:
        assert db.execute("SELECT reserved FROM positions WHERE participant='BANK-A'").fetchone()['reserved'] == 10
    assert l.decide('BANK-B',i,'RJCT')['state'] == 'REJECTED'
    assert l.audit()


def test_late_definitive_acceptance_settles_held_funds(l):
    i = tid()
    l.create('BANK-A','BANK-B',i,'1')
    with Ledger(os.environ["IPN_DB_DSN"]).connect() as db:
        db.execute("UPDATE transfers SET deadline=clock_timestamp()-interval '1 second' WHERE id=%s",(i,))
    l.expire()
    assert l.status('BANK-B',i)['state'] == 'PENDING_INQUIRY'
    assert l.decide('BANK-B',i,'ACCP')['state'] == 'SETTLED_FINAL'
    assert l.audit()


def test_concurrent_duplicate_is_one_reserve(l):
    i = tid()
    with ThreadPoolExecutor(8) as pool:
        states = list(pool.map(lambda _:l.create('BANK-A','BANK-B',i,'4')['state'],range(8)))
    assert states == ['AWAITING']*8
    with l.connect() as db:
        assert db.execute("SELECT reserved FROM positions WHERE participant='BANK-A'").fetchone()['reserved'] == 4
    l.decide('BANK-B',i,'RJCT')
    assert l.audit()


def test_concurrent_prefund_cannot_overdraw(l):
    def create(i):
        try:
            l.create('BANK-C','BANK-A',i,'600')
            return i
        except ClearingError as e:
            assert e.code == 'insufficient_prefund'
            return None
    with ThreadPoolExecutor(4) as pool:
        wins = [i for i in pool.map(create, [tid() for _ in range(4)]) if i]
    assert len(wins) == 1
    l.decide('BANK-A',wins[0],'RJCT')
    assert l.audit()


def test_concurrent_reject_accept_has_single_outcome(l):
    i = tid()
    l.create('BANK-A','BANK-B',i,'6')
    def decide(s):
        try:
            return l.decide('BANK-B',i,s)['state']
        except ClearingError as e:
            assert e.code == 'decision_conflict'
            return None
    with ThreadPoolExecutor(2) as pool:
        wins = [s for s in pool.map(decide, ['ACCP','RJCT']) if s is not None]
    assert len(wins) == 1
    assert l.status('BANK-A',i)['state'] == wins[0]
    assert l.audit()


def test_runtime_cannot_rewrite_journal_or_limits(l):
    for query in ("DELETE FROM journal","UPDATE participants SET per_transfer=999999"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with l.connect() as db:
                db.execute(query)


def test_request_to_pay_reference_matches_accepted_intent_once(l):
    from ipn.ancillary import Ancillary, Principal
    from psycopg.rows import tuple_row
    def connect():
        db = l.connect()
        db.row_factory = tuple_row
        return db
    ancillary = Ancillary(connect, bytes(range(32)), bytes(range(32,64)))
    merchant, payer = Principal('BANK-A','BANK-A'), Principal('BANK-B','BANK-B')
    req = ancillary.create_request(merchant,payer,'7.4321',uuid4().hex)
    i = tid()
    with pytest.raises(ClearingError, match='payment_request_invalid'):
        l.create('BANK-B','BANK-A',i,'7.4321',req.reference)
    ancillary.decide_request(payer,req.reference,True)
    with pytest.raises(ClearingError, match='payment_request_invalid'):
        l.create('BANK-B','BANK-A',i,'7.4322',req.reference)
    assert l.create('BANK-B','BANK-A',i,'7.4321',req.reference)['request_reference'] == str(req.reference)
    assert l.create('BANK-B','BANK-A',i,'7.4321',req.reference)['state'] == 'AWAITING'
    with pytest.raises(ClearingError, match='payment_request_already_used'):
        l.create('BANK-B','BANK-A',tid(),'7.4321',req.reference)
    assert l.decide('BANK-A',i,'ACCP')['state'] == 'SETTLED_FINAL'
    assert l.audit()


def test_participant_stream_is_ordered_isolated_and_resumable(l):
    def page(p,start=0):
        return l.events(p, after=start, limit=100)
    last = {p: max((e['sequence'] for e in page(p)), default=0) for p in ('BANK-A','BANK-B','BANK-C')}
    i = tid()
    l.create('BANK-A','BANK-B',i,'3.0001')
    l.create('BANK-A','BANK-B',i,'3.0001')
    l.decide('BANK-B',i,'ACCP')
    l.decide('BANK-B',i,'ACCP')
    for p in ('BANK-A','BANK-B'):
        first = l.events(p,last[p],1)
        assert [e['kind'] for e in first] == ['TRANSFER_RESERVED']
        assert [e['kind'] for e in page(p,first[0]['sequence'])] == ['TRANSFER_SETTLED']
        assert [e['sequence'] for e in page(p,last[p])] == [last[p]+1,last[p]+2]
        assert all(e['transfer_id']==i and e['amount']=='3.0001' for e in page(p,last[p]))
    assert page('BANK-C',last['BANK-C']) == []


def test_outbox_insert_failure_rolls_back_finality_and_journal(l):
    i = tid()
    l.create('BANK-A','BANK-B',i,'1.21')
    admin = Ledger(os.environ['IPN_DB_DSN'])
    with admin.connect() as db:
        db.execute("""CREATE FUNCTION fail_test_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
                     BEGIN IF NEW.kind='TRANSFER_SETTLED' THEN RAISE EXCEPTION 'simulated event-store failure';
                     END IF; RETURN NEW; END; $$""")
        db.execute("""CREATE TRIGGER fail_test_outbox BEFORE INSERT ON participant_event
                     FOR EACH ROW EXECUTE FUNCTION fail_test_outbox()""")
    try:
        with pytest.raises(psycopg.errors.RaiseException, match='simulated event-store failure'):
            l.decide('BANK-B',i,'ACCP')
        assert l.status('BANK-A',i)['state'] == 'AWAITING'
        with l.connect() as db:
            assert db.execute('SELECT count(*) AS n FROM journal WHERE transfer=%s',(i,)).fetchone()['n'] == 0
            assert db.execute("SELECT reserved FROM positions WHERE participant='BANK-A'").fetchone()['reserved'] == Decimal('1.2100')
        assert l.audit()
    finally:
        with admin.connect() as db:
            db.execute('DROP TRIGGER fail_test_outbox ON participant_event')
            db.execute('DROP FUNCTION fail_test_outbox()')
    assert l.decide('BANK-B',i,'ACCP')['state'] == 'SETTLED_FINAL'
    assert l.audit()


def test_rejected_reservation_has_no_activity_and_event_log_is_immutable(l):
    i = tid()
    with pytest.raises(ClearingError, match='transfer_limit'):
        l.create('BANK-C','BANK-B',i,'10001')
    # Below the limit, but above opening prefund. This executes the trigger before rolling back.
    with pytest.raises(ClearingError, match='insufficient_prefund'):
        l.create('BANK-C','BANK-B',i,'1000.0001')
    with l.connect() as db:
        assert db.execute('SELECT count(*) AS n FROM participant_event WHERE transfer=%s',(i,)).fetchone()['n'] == 0
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with l.connect() as db:
            db.execute('DELETE FROM participant_event')
