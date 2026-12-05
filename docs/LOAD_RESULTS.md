# Ledger load and reconciliation results

Recorded as spec §9 Task 7 asks (concurrency, duration, environment). **Development sandbox only.** These results don't count toward the production acceptance gate in spec §10.

## 100,000-transfer concurrent workload

| Item | Value |
|---|---|
| Date | 2026-12-05 |
| Test | `tests/test_concurrency.py::test_mixed_workload_reconciles_and_chain_verifies` |
| Environment | Single-node PostgreSQL 16.15 (Ubuntu 24.04), local Unix socket, no replication; one Python 3.13 process |
| Concurrency | 48 worker threads, plus 1 sealer running at the same time |
| Transfers submitted | 100,000 (about 2% also submitted a second time as duplicates) |
| Duration | 412.5 s, about 242 transfers/s, each taking 3–5 ledger transactions |
| Outcomes | 65,242 settled; 4,969 settled late after inquiry; 8,255 rejected by the receiver; 2,491 released under dual control; 1,689 never dispatched; 781 still pending; 16,573 rejected with AG03 (same settlement account, by design of the test mix) |
| Reconciliation | **0 discrepancies** (positions vs postings, reserved vs open holds, daily usage, settled ↔ postings, settlement-account mirror) |
| Hash chain | **Verified**, 0 postings left unsealed |
| Money conserved | Yes: total prefunding identical before and after |

Throughput here is limited by the Python GIL and by row-lock contention on just three hot settlement accounts (SPEC_REVIEW R14). It says nothing about the 2,500 TPS target.

## Run 2: all supporting books active (2026-12-05)

The same harness and environment as Run 1. This run adds sponsored sub-account traffic, partial returns (pacs.004) on about 3% of settlements, and fee accrual on every settlement.

| Item | Value |
|---|---|
| Concurrency | 48 worker threads, plus 1 sealer running at the same time |
| Transfers submitted | 100,000 |
| Duration | 399.1 s, about 251 transfers/s |
| Outcomes | 62,668 settled; 2,537 settled and then partly returned; 4,963 settled late after inquiry; 8,253 rejected by the receiver; 2,486 released under dual control; 1,687 never dispatched; 781 still pending; 52 rejected AM04 (insufficient funds, as designed); 16,573 rejected AG03 (same settlement account, as designed) |
| Reconciliation | **0 discrepancies** across all five books: positions, holds, daily usage, settled ↔ postings, sub-accounts (movements, holds, carve-out ≤ sponsor), returns ↔ RETURN postings and caps, invoices, RTGS matches, settlement-account mirror |
| Hash chain | **Verified**, 0 postings left unsealed |
| Fees | Exactly one fee entry per settled transfer |
| Money conserved | Yes |
