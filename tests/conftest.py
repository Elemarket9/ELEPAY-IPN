"""Test fixtures: every test gets a fresh database cloned from a migrated template.

Requires a real PostgreSQL 16+ (no mocks). Point IPN_TEST_PG at a server where the
connecting user may CREATE DATABASE, e.g. "host=/tmp/pg port=5433 user=postgres".
"""
from __future__ import annotations

import os
import pathlib
import sys
import uuid

import psycopg
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from services.positions_ledger import ChainSealer, PositionsLedger, make_pool  # noqa: E402

BASE = os.environ.get("IPN_TEST_PG", "host=localhost port=5432 user=postgres")
TEMPLATE = "ipn_test_template"


def _admin():
    return psycopg.connect(BASE + " dbname=postgres", autocommit=True)


@pytest.fixture(scope="session")
def template_db():
    with _admin() as c:
        c.execute(f"DROP DATABASE IF EXISTS {TEMPLATE}")
        c.execute(f"CREATE DATABASE {TEMPLATE}")
    with psycopg.connect(BASE + f" dbname={TEMPLATE}", autocommit=True) as c:
        c.execute((ROOT / "db/roles.sql").read_text())
        for m in sorted((ROOT / "db/migrations").glob("*.sql")):
            c.execute(m.read_text())
    yield TEMPLATE
    with _admin() as c:
        c.execute(f"DROP DATABASE IF EXISTS {TEMPLATE} WITH (FORCE)")


SEED = """
SET search_path = ipn;
INSERT INTO participants (participant_id, tier, sponsor_id, status, per_tx_limit, daily_limit, cert_fingerprint, jwks_uri, institution_type) VALUES
 ('IPN-SETTLEMENT','SYSTEM',   NULL,         'ACTIVE', 0,        0,          'fp-sys', 'internal:',      'SYSTEM'),
 ('GH-BANK-001',   'DIRECT',   NULL,         'ACTIVE', 1000000,  100000000,  'fp-a',   'https://a/jwks', 'BANK'),
 ('GH-BANK-002',   'DIRECT',   NULL,         'ACTIVE', 1000000,  100000000,  'fp-b',   'https://b/jwks', 'BANK'),
 ('GH-BANK-003',   'DIRECT',   NULL,         'ACTIVE', 1000000,  100000000,  'fp-c',   'https://c/jwks', 'BANK'),
 ('GH-EMI-002',    'SPONSORED','GH-BANK-001','ACTIVE', 5000,     20000,      'fp-e',   'https://e/jwks', 'EMI'),
 ('GH-PISP-009',   'OVERLAY',  NULL,         'ACTIVE', 5000,     20000,      'fp-o',   'https://o/jwks', 'PSP'),
 ('GH-GHIPSS-BR',  'BRIDGE',   NULL,         'ACTIVE', 1000000,  100000000,  'fp-g',   'internal:',      'BRIDGE'),
 ('GH-IMTO-007',   'SPONSORED','GH-BANK-003','ACTIVE', 50000,    1000000,    'fp-i',   'https://i/jwks', 'IMTO');
INSERT INTO participant_positions (participant_id, prefund_balance, available_balance, reserved_balance) VALUES
 ('GH-BANK-001', 0, 0, 0), ('GH-BANK-002', 0, 0, 0), ('GH-BANK-003', 0, 0, 0), ('GH-GHIPSS-BR', 0, 0, 0);
INSERT INTO sponsor_sub_accounts (sponsored_id, sponsor_id) VALUES ('GH-EMI-002', 'GH-BANK-001'), ('GH-IMTO-007', 'GH-BANK-003');
"""


@pytest.fixture
def db(template_db):
    name = f"ipn_t_{uuid.uuid4().hex[:12]}"
    with _admin() as c:
        c.execute(f"CREATE DATABASE {name} TEMPLATE {template_db}")
    with psycopg.connect(BASE + f" dbname={name}", autocommit=True) as c:
        c.execute(SEED)
    yield BASE + f" dbname={name}"
    with _admin() as c:
        c.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


@pytest.fixture
def pool(db):
    p = make_pool(db, max_size=48)
    yield p
    p.close()


@pytest.fixture
def ledger(pool):
    return PositionsLedger(pool)


@pytest.fixture
def sealer(pool):
    return ChainSealer(pool)


@pytest.fixture
def dc(pool):
    from packages.elepay_governance import DualControl
    return DualControl(pool)


@pytest.fixture
def sql(db):
    """Superuser connection for DB-level assertions and tamper simulation."""
    with psycopg.connect(db, autocommit=True, options="-c search_path=ipn") as c:
        yield c
