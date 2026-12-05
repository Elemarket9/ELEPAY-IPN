# Review of ELEPAY IPN Build Spec v2.1

Scope: §§1–10 of *ELEPAY IPN — Engineering Handover & Build Specification v2.1*, read against what Tasks 1–2 need.
Each finding says what the spec says, why it is a problem, and how this build handles it (**Resolved**), or what still needs a decision (**Open**).

Severity: **High** means it would cause wrong money movement, undetected tampering, or a missed release target. **Medium** means a correctness or security gap. **Low** means an inconsistency or something left unclear.

---

## Ledger and hash chain

### R1: The hash leaves fields uncovered, and the first posting has no defined prev_hash (High)
§5 defines `entry_hash = SHA-256(posting_seq || transfer_id || debit || credit || amount || prev_hash)`. That leaves out `currency`, `posting_type`, `end_to_end_id` and `created_at`. Someone could, for example, relabel a `CREDIT_TRANSFER` as a `RETURN` and the chain would still verify. Plain `||` concatenation is also ambiguous, because `"AB"||"C"` hashes the same as `"A"||"BC"`. The spec also never says what the first posting's `prev_hash` is.
**Resolved:** The hash now covers every posting column, plus the chain position and the previous hash. Each field is length-prefixed and the input starts with a domain tag `ELEPAY-IPN-LEDGER-v1`. The first entry's `prev_hash` is 64 zeros. Tests: `test_detects_edit_of_field_spec_v21_left_unhashed` and `test_length_prefix_prevents_field_ambiguity`.

### R2: Extending the chain inside each settlement caps throughput far below target (High)
If every settlement transaction extends one global chain, every settlement must hold one global lock through its synchronous dual-DC commit. Throughput is then capped at about 1 ÷ commit latency, which is a few hundred TPS with synchronous replication. Task 7 requires 2,500+ TPS.
**Resolved:** Settlements commit postings without taking any chain lock. One sealer process, serialised by a PostgreSQL advisory lock, appends committed postings to `ledger_chain`. Settlement finality does not wait for sealing. `verify_hash_chain` reports the unsealed count and the age of the oldest unsealed posting, and fails if that age exceeds a threshold (default 60 s), so sealing lag can be alarmed.
**Open:** Agree the maximum acceptable sealing lag with Risk and Compliance.

### R3: Allocating `BIGSERIAL` before commit can fork the chain (High)
Sequence values are handed out before commit, so transaction 7 can commit after transaction 8. If the hash is computed in the writing transaction, two writers can both read the same "previous" entry and fork the chain.
**Resolved:** The sealer adds entries in the order it observes committed rows, and keeps its own gap-free `chain_seq`. Tests: `test_out_of_order_commit_is_still_sealed` and `test_concurrent_sealers_never_fork`.

### R4: `REVOKE UPDATE, DELETE ... FROM PUBLIC` doesn't make the ledger immutable (High)
The REVOKE doesn't bind the table owner or a superuser, and it says nothing about `TRUNCATE`.
**Resolved:** Row and statement triggers reject UPDATE, DELETE and TRUNCATE on `ledger_postings` and `ledger_chain`, and DELETE and TRUNCATE on `transfers`, including for the owner. Separate roles (`ipn_owner`, `ipn_clearing`, `ipn_sealer`, `ipn_readonly`) give least privilege. Tests: `test_append_only_even_for_superuser`.
**Residual risk:** A superuser can still disable the triggers. The hash chain detects edits, deletions and reordering in the middle of the chain. It cannot detect someone cutting off the newest entries. **Open:** periodically anchor the chain head (`chain_seq`, `entry_hash`) outside the cluster, for example in WORM storage or a regulator feed, and alert if the head ever moves backwards.

### R5: Position balances can drift apart (High)
§5 keeps `prefund_balance`, `available_balance` and `reserved_balance` with no relationship enforced between them.
**Resolved:** `CHECK (prefund_balance = available_balance + reserved_balance)`, alongside the existing `>= 0` checks. This enforces Invariant 4 in the database and not only in code.

### R6: Tasks 2–3 need tables the schema doesn't define (High)
§5 has no table for transfer state (the §4 state machine), idempotency, the outbox (§4 "durable outbox"), or daily-limit usage (`daily_limit` exists but nothing tracks usage against it).
**Resolved:** Added `transfers` (with a database trigger that enforces the allowed state transitions and keeps identity fields immutable), `participant_daily_usage`, `outbox` and `request_idempotency`. Also added `UNIQUE (transfer_id, posting_type)` on postings, so the database itself makes double settlement impossible.

### R7: `participant_positions` allows only one currency per participant (Low)
The primary key is `participant_id`, but the table has a `currency` column.
**Resolved:** The primary key is now `(participant_id, currency)`. Only GHS is used today.

### R14: Each participant's position row can only be updated by one transaction at a time (High, for throughput)
Prefunded positions mean every reservation for one sender locks that sender's position row (and its daily-usage row). Every settlement also locks the receiver's row. Row locks are held until commit, which includes the synchronous dual-DC replication round-trip. So the maximum throughput *for a single participant* is about 1 ÷ (lock hold time + commit latency), whatever the total cluster capacity. A large bank receiving a payday burst will hit this ceiling before the switch as a whole does. The load test here saw lock waits pile up on these rows with only three banks.
**Partly resolved:** The hot tables now use a low fillfactor and vacuum by absolute row count, so row-version bloat doesn't slow down lock acquisition over time.
**Open (needs an architecture decision before the Task 7 load gate):** split a large participant's position into N sub-positions (reserve from any bucket that has enough funds, reconcile the sum), and/or batch commits for settlement credits. Measure the ceiling per participant, not only the cluster total.

## State machine and idempotency

### R8: Two competing idempotency keys (Medium)
§6 says `X-Idempotency-Key` is "globally unique per request". §4 deduplicates on `end_to_end_id`. The spec doesn't say which one decides whether a transfer is a duplicate.
**Resolved:**
- `(instructing_participant, end_to_end_id)` plus a payload hash is the business deduplication key. A repeat with the same payload returns the original durable outcome. A repeat with a different payload raises `IdempotencyConflict` (AM05).
- `X-Idempotency-Key` is transport-level request deduplication only, stored in `request_idempotency`.
- `EndToEndId` is set by the instructing party, so uniqueness is scoped per participant rather than globally. That also stops one participant probing another's references. **This departs from "globally unique" in §4; confirm.**

### R9: Two terminal states are missing (Medium)
§4 has no state for a reservation released through reconciliation, or for a rejection before reservation (for example AM04).
**Resolved:** Added `RELEASED` (with mandatory evidence: `NOT_DISPATCHED`, or `DUAL_CONTROL_RECONCILIATION` with two distinct approvers, enforced in the database too) and `REJECTED`. `mark_forwarded` must be called *before* the message leaves the switch. From that point the hold can only be released on authoritative evidence.

## Gateway security

### R10: The post-quantum hybrid JWS algorithm isn't specified (High)
JOSE identifiers for post-quantum and hybrid signatures (ML-DSA, composite) are still drafts in late 2026. Saying "PQ hybrid JWS" without pinned algorithms and versions can't be tested for interoperability.
**Open:** Pin the exact composite scheme (for example ML-DSA-65 with ECDSA P-256), the `alg` identifiers, the key encoding and the draft version in the participant rulebook. `auth.py` takes a `SignatureVerifier` interface. **No production verifier is included**, because the real one is ELEPAY's `elepay-crypto` package, which isn't in this repository. Tests use a clearly labelled HMAC test double.

### R11: The timestamp window alone allows replays (Medium)
A 30-second skew window lets the same signed request be replayed within those 30 seconds.
**Resolved:** A replay cache keyed on the signature hash, with a TTL of twice the skew window, checked only after the signature verifies. **Open:** In production, use a cache shared by every gateway instance serving the participant (the in-memory one is for tests).

### R12: The signature covers too little (Medium)
§6 signs only "body + timestamp". A signed pacs.002 body could then be replayed to `/pacs004`, or under another idempotency key.
**Resolved:** The v1 signing input binds method, path, participant, timestamp, idempotency key and SHA-256(body). See `auth.py`.

### R13: XML hardening gaps beyond §1.5 (Medium)
Blocking DTDs, XXE and XInclude isn't enough on its own. A UTF-16 payload can hide `<!DOCTYPE` from byte scanners. Processing instructions and deep nesting also need limits.
**Resolved:** The validator accepts UTF-8 only, rejects any `<!DOCTYPE` / `<!ENTITY` / `<!ELEMENT` declaration, rejects processing instructions, rejects XInclude elements, pins the root namespace, and relies on lxml's depth cap (`huge_tree=False`). The size cap is applied before parsing. All 15 attack payloads are rejected in under 30 ms.

## Inconsistencies and open policy questions

| # | Issue | Status |
|---|---|---|
| Q1 | Fraud budget: the repo tree says `sub-150ms`, §3 and §8 say `<120ms`. | **Open.** This build assumes 120 ms. |
| Q2 | The ISO reason codes are a proposal (AM02/03/04/05/14, AG01/03, RC01). | **Open.** Confirm against the scheme rulebook. |
| Q3 | Payments where both sides share one settlement account (two sponsored PSPs under the same sponsor, or a PSP paying its sponsor) aren't covered. | **Open.** Rejected for now with AG03, not stored. Needs a rulebook decision (settle with no position movement, or route outside the switch). |
| Q4 | OVERLAY participants: §5 lists the tier, but nothing says whether they can send or receive. | **Open.** Rejected for now as both sender and receiver (AG01). |
| Q5 | `crisis_cap_active` has no defined meaning. | **Open.** Not used. Define it before Task 5. |
| Q6 | Daily-limit day boundary and which participant it applies to. | **Resolved for now:** business day in Africa/Accra, applied to the instructing participant, given back on release or rejection. Confirm. |
| Q7 | Status rules: what QUARANTINED / THROTTLED allow. | **Resolved per §7:** QUARANTINED and SUSPENDED block new outbound transfers. QUARANTINED can still receive. Transfers already in flight still settle. THROTTLED is rate-limited at the gateway, not in the ledger. |
| Q8 | §3 says "Synchronous dual-DC commit" in the reserve budget (<80 ms), but the inter-DC RTT threshold is 150 ms. | **Open.** At 150 ms RTT, one synchronous commit already exceeds the 80 ms budget. Either the budget assumes RTT well below 80 ms (state that) or the stage budget needs revising. |
| Q9 | Topping up liquidity: the spec has no flow for crediting prefunding. | **Partly resolved:** `apply_liquidity_topup`/`sweep` post against a SYSTEM mirror of the BoG settlement account, idempotent on the RTGS reference. **Open:** wire them to RTGS confirmation and DualControl. |
