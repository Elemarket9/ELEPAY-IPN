# ELEPAY Instant Payment Network

Standalone, bank-facing switch for Ghana. ELEPAY-Core is an API client, not the switch. The IPN owns its settlement ledger, participant controls, release pipeline, and database.

Phase 1 targets a production-grade switch core. Live connections and money movement remain disabled until verification and onboarding gates are met.

The build specification is `docs/build-spec-v2.1.md`.


## Current state

This is a working start on the ELEPAY Instant Payment Network switch core, built from spec v2.1. **It is not Phase 1 done** (see "Not built" below), and nothing here permits processing live money (spec §10).

Read `docs/SPEC_REVIEW.md` first. It lists 14 problems found in the spec (R1–R14) and 9 open questions (Q1–Q9), and says how this code handles each one.

## What's here

| Path | Spec | What it does |
|---|---|---|
| `db/roles.sql`, `db/migrations/0001_core_schema.sql` | §5, Task 1 | Isolated `ipn` schema. Positions with the `prefund = available + reserved` invariant. `transfers` with a database trigger that enforces the state machine. Append-only postings and hash chain that even the table owner can't change. Daily usage, outbox, request idempotency. Least-privilege roles. |
| `services/positions_ledger/` | Task 2 | `reserve_position`, `mark_forwarded`, `mark_pending_inquiry`, `commit_settlement`, `release_reservation`, liquidity top-up and sweep, `ChainSealer`, `verify_hash_chain`, `reconcile`. Exact decimals (floats are refused), row-level locks in a fixed order, idempotent replays, one terminal outcome per transfer. |
| `packages/elepay_iso20022/` | Invariant 5, Task 1 | Hardened XML validator: size cap, UTF-8 only, no DTD/entity declarations, no XInclude or processing instructions, root namespace pin, strict XSD. |
| `services/participant_gateway/auth.py` | §6, Task 1 | Checks that `X-Participant-ID` matches the mTLS certificate, pins the certificate fingerprint to the registry, checks the idempotency key format, enforces the ±30 s skew window, checks the signature through a pluggable verifier, blocks replays, and feeds a bad-signature hook to the KillSwitch. |
| `tests/` | Task 7 (ledger subset) | 67 tests against a real PostgreSQL, no mocks of the database. |

## How to run

```bash
pip install -e ".[test]"
export IPN_TEST_PG="host=localhost port=5432 user=postgres"   # a role that can CREATE DATABASE
python -m pytest -q
IPN_LOAD_TRANSFERS=100000 IPN_LOAD_THREADS=48 python -m pytest -s tests/test_concurrency.py   # 100k gate
```

Each test gets a fresh database cloned from a migrated template.

## Measured results (development sandbox, not production-equivalent)

Single-node PostgreSQL 16.15, one Python process, no replication.

- **Whole suite:** 67 passed.
- **XML attacks:** all 15 payloads (XXE, billion laughs, parameter entities, UTF-16-hidden DOCTYPE, XInclude, oversize, deep nesting, schema violations) rejected in under 30 ms each.
- **20,000 mixed transfers, 32 threads:** about 326 transfers/s, with each transfer taking 3–5 ledger transactions. Zero reconciliation discrepancies, hash chain verified, total money unchanged.
- **100,000 mixed transfers, 48 threads:** see `docs/LOAD_RESULTS.md`.

These numbers come from a test harness with the Python GIL in the way. They are **not** evidence for the spec's 2,500 TPS / 300 ms targets, which must be measured on production-equivalent dual-DC infrastructure (spec §10). See SPEC_REVIEW R2 and R14 for the throughput design points.

## Not built (release blockers under spec §10)

- Production signature verifier. `auth.py` needs ELEPAY's `elepay-crypto` post-quantum hybrid verifier and the HSM certificate registry. The tests use an HMAC test double. The algorithm also needs pinning first (R10).
- mTLS termination, per-participant gateways, queues, rate limits and circuit breakers (Invariant 1). There is no HTTP service yet. These are library modules.
- The official ISO 20022 XSDs. Put the pinned versions in `docs/iso20022-schemas/`. Tests use a small schema labelled TEST ONLY.
- Task 3 wiring: pacs.008 → pacs.002 message handling, the deadline timer, pacs.028 endpoints, and the outbox publisher. The ledger already provides the state transitions and `get_transfer` for them.
- Tasks 4–6 (alias directory, fraud hub and quarantine, Request to Pay), `infra/`, dual-DC replication and fenced failover, and chain-head external anchoring (R4).
- Reuse of the existing ELEPAY modules from §8. They weren't available here.
