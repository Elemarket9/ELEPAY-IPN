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
