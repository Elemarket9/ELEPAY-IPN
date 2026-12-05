# ELEPAY Instant Payment Network

Standalone, bank-facing switch for Ghana. ELEPAY-Core is an API client, not the switch. The IPN owns its settlement ledger, participant controls, release pipeline, and database.

Phase 1 targets a production-grade switch core. Live connections and money movement remain disabled until verification and onboarding gates are met.

The build specification is `docs/build-spec-v2.1.md`.


## Current state

This is a working start on the switch core, built from spec v2.1. **It is not Phase 1 done** (see "Not built" below), and nothing here permits processing live money (spec §10).

Start with these docs:
- `docs/ISO20022_PROFILE.md`: the ISO 20022 participant profile v1 (messages, envelope, security, rules, wire contract).
- `docs/GHANA_CARD.md`: the Ghana Card identity layer (claims, Direct-to-ID, verify-match, identity marks) under L.I. 2523.
- `docs/SECURITY_V2.1.md`: the adopted security decisions and the code that implements them.
- `docs/LEDGERS.md`: the one settlement ledger, its four supporting books, and every algorithm, with where each lives.
- `docs/SPEC_REVIEW.md`: the problems found in the spec and the open decisions.

## What's here

| Path | Spec | What it does |
|---|---|---|
| `db/migrations/0001_core_schema.sql` | §5, Task 1 | Settlement ledger. Positions with the `prefund = available + reserved` invariant. `transfers` with a database trigger that enforces the state machine. Append-only postings and hash chain that even the table owner can't change. Least-privilege roles. |
| `db/migrations/0002_ledgers_governance.sql` | §7, §8 | Dual control, KillSwitch audit trail, sponsor sub-accounts, returns, BRIDGE tier, fees ledger, RTGS reconciliation, liquidity alerts, Merkle checkpoints. |
| `db/migrations/0003_alias_directory.sql` | Task 4 | HMAC-keyed alias index, DICT claims, anti-harvesting counters, shared fraud marks. |
| `db/migrations/0007_ghana_card_identity.sql`, `services/identity/` | L.I. 2523 | Ghana Card claims reserved at the switch and paid only into the claimant's bank or MoMo account; safe Direct-to-ID failover; signed biometric attestations; identity-level risk and marks. |
| `db/migrations/0006_bank_hold_authority.sql` | Security v2.1 | Sending banks control holds on their own payments: policy, extend, shorten, approve, reject (72 h outer limit). |
| `db/migrations/0005_security_v2_1.sql` | Security v2.1 | Fraud-hold state, canary aliases, decoy tripwires, key-event audit. |
| `db/migrations/0004_fee_neutrality.sql`, `db/seed/scheme_fees_default.sql` | Fees | Neutral pricing: a published 0.5% default, cheaper negotiated agreements only, and customer pricing left to each bank. |
| `services/positions_ledger/` | Task 2 | Reserve, settle and release; returns; sub-accounts; liquidity; fee accrual; chain sealer; reconciliation across all books (`ledger.py`, `chain.py`). Also `fees.py`, `rtgs.py`, `liquidity.py`, `checkpoints.py`. |
| `services/fraud_risk_hub/` | Task 5 | Velocity, 3× baseline, geo-velocity, mule graph, fraud marks, scoring (p99 well under 120 ms), KillSwitch triggers. |
| `services/alias_directory/` | Task 4 | Phone, email and handle normalisation; masked names; lookup with anti-harvesting limits; portability and ownership claims. |
| `services/participant_gateway/` | §6, Task 1 | Tenant binding, certificate pinning, skew window, replay cache (`auth.py`). Per-participant token buckets and circuit breakers (`resilience.py`). |
| `packages/elepay_crypto/` | Invariant 2 | ML-DSA-65 + ECDSA P-256 hybrid detached JWS, key registry with rotation and revocation. |
| `packages/elepay_governance/` | §7 | Dual control (four-eyes) and KillSwitch. |
| `packages/elepay_iso20022/`, `services/clearing_engine/iso_flow.py` | Invariant 5, Task 3 | ISO 20022 profile v1: hash-pinned ISO 20022 XSDs, hardened intake, header-to-identity binding, readers and builders for pacs.008/002/004/028, camt.056/053, status wire contract, duplicate and replay log, clearing flow. |
| `tests/` | Task 7 | 244 tests against a real PostgreSQL 16, no mocks of the database. |

## How to run

```bash
pip install -e ".[test]"
export IPN_TEST_PG="host=localhost port=5432 user=postgres"   # a role that can CREATE DATABASE
python -m pytest -q
IPN_LOAD_TRANSFERS=100000 IPN_LOAD_THREADS=48 python -m pytest -s tests/test_concurrency.py   # 100k gate
```

Each test gets a fresh database cloned from a migrated template.

## Measured results (development sandbox, not production-equivalent)

- **Whole suite:** 244 passed.
- **Mixed concurrent workload:** reserve, settle, receiver rejection, inquiry timeout, dual-control release, partial returns, sponsored participants and fee accrual all run at once. Results: 0 reconciliation discrepancies across all five books, hash chain verified, money conserved, exactly one fee per settlement. Figures are in `docs/LOAD_RESULTS.md`.
- **Hybrid post-quantum signature verification:** under 10 ms each, which fits the 30 ms ingress budget.
- **Fraud scoring:** p99 under 120 ms over 20,000 events.
- **XML attacks:** all 15 payloads rejected in under 30 ms each.

These numbers are not evidence for the spec's 2,500 TPS / 300 ms targets, which must be measured on production-equivalent dual-DC infrastructure (spec §10). See SPEC_REVIEW R2 and R14.

## Not built (release blockers under spec §10)

- **HSM key custody.** Signing uses `SoftwareHybridSigner` (development only). Production keys must live in the HSM, and the algorithm identifiers need pinning in the rulebook (R10).
- **Network services.** There is no HTTP/mTLS service yet. Everything here is library modules with tests, so the per-participant gateway processes, queues and network policies are still to build (Invariant 1).
- **Schema provenance.** The ISO 20022 XSDs are pinned by hash but come from an open-source mirror; confirm them against iso20022.org.
- **HTTP wiring.** The ISO 20022 clearing flow is built; the HTTP endpoints, the deadline timer and the outbox publisher still need wiring.
- **Task 6.** Request to Pay (pain.013/014).
- **Phase 3, optional.** The non-member GhIPSS adapter. The switch is self-sufficient without it, and the bridge's ledger side is built.
- **Shared state for multiple instances.** The fraud hub, replay cache and rate limits each run in a single process.
- **Infrastructure.** `infra/`, dual-DC replication and fenced failover.
- **ELEPAY module reuse.** The existing modules from §8 weren't available, so nothing was reused.
