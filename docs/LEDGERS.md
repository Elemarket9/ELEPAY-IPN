# Ledgers and algorithms

The IPN has **one settlement ledger** (the only book that moves settlement money) and four supporting books. Each supporting book either feeds the settlement ledger or reconciles against it. None of them keeps its own copy of participant balances.

`reconcile()` recomputes every check below from first principles in one consistent database snapshot. Tests run it after every scenario and after 100,000 concurrent transfers.

## Books

| # | Book | Tables | Written by | Reconciles to the settlement ledger by |
|---|---|---|---|---|
| 1 | **Settlement ledger** | `participant_positions`, `transfers`, `ledger_postings`, `ledger_chain` | `PositionsLedger` (sole writer) | It *is* the reference. Balances = Σ postings, holds = Σ open transfers, and `prefund = available + reserved` is enforced in the database |
| 2 | **Sponsor sub-accounts** | `sponsor_sub_accounts`, `sub_account_movements` | `PositionsLedger` (same transactions as book 1) | Balance = Σ movements, held = Σ open transfers. Total carve-outs ≤ sponsor position. Sponsor free liquidity = available − Σ carve-outs |
| 3 | **Fees** | `fee_schedule`, `fee_agreements`, `fee_entries`, `fee_invoices`, `fee_invoice_lines`, `customer_fee_policy_declarations` | Accrued inside settlement transactions. Invoiced by `FeeBook` | Exactly one fee entry per settled transfer. Never above the published default (database check). Invoice total = Σ its lines. Fees never touch positions. Paid over RTGS (book 4) |
| 4 | **RTGS reconciliation** | `rtgs_statement_lines`, `rtgs_matches` | `RtgsReconciler` | Every top-up or sweep posting matches exactly one BoG statement line (same reference, amount, direction and counterparty). Anything else is a break |
| 5 | **Non-member bridge suspense (optional)** | a `BRIDGE` participant's position in book 1 | `PositionsLedger` | `bridge_exposure()`: money in flight to and from non-members only. Settled by sweeps that book 4 matches. **The switch is self-sufficient:** member routing, alias lookup, fraud scoring and settlement never call GhIPSS. With the bridge suspended or absent, everything between members keeps running (test: `test_member_switch_runs_with_ghipss_bridge_down`) |

Also: `transfer_returns` (pacs.004) posts `RETURN` entries in book 1, and cumulative returns can never exceed the original transfer. `ledger_checkpoints` signs the chain (see Integrity).

## Algorithms

| Area | Algorithm | Where |
|---|---|---|
| **Settlement** | Check-and-reserve under a row lock (no intraday credit) | `ledger.reserve_position` |
| | Idempotency on (instructing participant, EndToEndId) plus a payload hash; a conflicting replay raises AM05 | `ledger.py` |
| | State machine with a 3 s deadline, PENDING_INQUIRY, and release only on evidence | `ledger.py` + DB trigger |
| | Global lock order: transfer → usage → positions (sorted) → sub-accounts (sorted) | `ledger.py` |
| | Sponsor carve-out liquidity rule | `ledger._spendable` |
| | Partial returns capped at the original amount | `ledger.execute_return` |
| | Fee = fixed + base·bps/10⁴, clamped to [min, max], banker's rounding to 4 dp | `ledger.compute_fee` |
| | Neutral pricing: one published default per tier (0.5%). A negotiated agreement must be ≤ the default on every term, which proves it's never dearer for any amount, and the bank pays min(agreement, default) | `fees.py`, `_accrue_fee` |
| | Liquidity alert at 75% utilisation, cleared below 70% so it doesn't flap | `liquidity.py` |
| **Integrity** | Length-prefixed SHA-256 hash chain, appended by one serialised sealer | `hashing.py`, `chain.py` |
| | Full reconciliation across all five books | `chain.reconcile` |
| | RFC 6962 Merkle checkpoints, hash-chained and hybrid-signed, with inclusion proofs and truncation detection against external anchors | `checkpoints.py` |
| | Exact-match RTGS matching. Near-misses are reported as breaks, never matched automatically | `rtgs.py` |
| **Security** | ML-DSA-65 **and** ECDSA P-256 composite detached JWS, with no algorithm negotiation, key rotation and revocation | `packages/elepay_crypto` |
| | Replay cache, tenant binding, ±30 s skew window | `participant_gateway/auth.py` |
| | Per-participant token bucket | `participant_gateway/resilience.py` |
| | Circuit breaker (closed / open / half-open, rolling window) | `participant_gateway/resilience.py` |
| **Governance** | Four-eyes dual control (maker ≠ checker, enforced in the database). Each approval is used once, for its exact payload, inside the same transaction as its effect | `packages/elepay_governance` |
| | KillSwitch: escalates one participant only. Lowering a status needs dual control | `killswitch.py` |
| **Fraud** | Sliding-window velocity of count and amount (1 min, 10 min, 1 h, 24 h) | `fraud_risk_hub` |
| | 3× the 30-day per-minute baseline → THROTTLED | `MinuteBaseline` |
| | Haversine impossible-travel check, allowing for GPS accuracy | `fraud_risk_hub` |
| | Mule fan-out (> 15 new payee accounts at ≥ 2 participants within 5 min) → block payment and THROTTLE the participant | `fraud_risk_hub` |
| | Pass-through hub detection, fraud marks, one-hop layering from marked accounts | `fraud_risk_hub` |
| | Bad-signature spike (> 20/min) → QUARANTINED | `fraud_risk_hub` |
| **Alias directory** | Phone (Ghana) / email / handle normalisation, with look-alike characters blocked | `alias_directory/normalize.py` |
| | HMAC-SHA256 alias index with versioned keys (no raw aliases stored) and masked names (`KOFI B.`) | `alias_directory` |
| | Anti-harvesting: per-participant token bucket, plus a per-payer daily cap that counts misses | `alias_directory` |
| | Pix DICT-style claims: an unconfirmed portability claim is cancelled; an unanswered ownership claim completes | `alias_directory` |
| **Failover** | Use Patroni/etcd or a managed equivalent. Don't build your own consensus | (infrastructure, not in repo) |

## Fee model (decided 2026-12-05)

- **Published default:** 0.5% of each settled credit transfer, billed to the **sending participant** and invoiced per period. It's the same for every participant of a tier (`db/seed/scheme_fees_default.sql`).
- **Negotiated rates:** each bank can negotiate cheaper terms, approved by two people. An agreement can only lower the fee. If the published rate later drops below an agreement, the bank pays the lower published rate automatically.
- **Customer pricing is each bank's decision.** The switch never charges end customers. Banks declare whether they ABSORB the fee, PASS_THROUGH, or PARTIAL; `transparency_report()` publishes volume, the published-rate fee, the fee charged, the discount and the declared policy.
- **Not charged:** rejected, released and returned transfers. Returns are free so fraud recovery is never discouraged.
- **No cap is set yet.** At 0.5%, a GHS 1,000,000 transfer costs the sending bank GHS 5,000. Add `max_fee` through DualControl if you want a cap.
