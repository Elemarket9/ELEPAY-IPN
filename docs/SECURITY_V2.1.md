# Security Architecture v2.1: what was decided and where it is built

v2.1 is v2.0 (the adversary-hostile edition) with six fixes and the executive decisions below. The full architecture is in the shared document *ELEPAY IPN — Security Architecture*; this file records what is in the code.

## The six fixes to v2.0

| # | v2.0 said | Problem | v2.1 decision | Built in |
|---|---|---|---|---|
| 1 | A canary hit quarantines the originating participant | An attacker could feed canaries through a victim bank's app to get the bank cut off. Real numbers could collide with canaries | Canaries come only from configured unallocated ranges (NCA) or IPN-owned email domains. A hit flags the payer or session. Escalation to bank level only when ≥ 3 distinct payers at one bank hit canaries within 10 min. Lookups return a believable decoy; payments to decoy tokens fail | `alias_directory/directory.py`, `alias_canaries`, `canary_hits` |
| 2 | Ghost rows in restricted tables, caught by an audit trigger | PostgreSQL triggers don't fire on reads, and fake rows in money tables break reconciliation and audits | A separate `ipn_decoy` schema with forced row-level security. Every read calls a tripwire that logs `IPN_TRIPWIRE` and sends `NOTIFY ipn_tripwire`, while still returning rows. Superusers bypass row-level security, so pgaudit object auditing (below) is the authoritative detector | `0005_security_v2_1.sql` |
| 3 | Fraud cooling-off holds use PENDING_INQUIRY | PENDING_INQUIRY means "sent, no answer"; a fraud hold happens before anything is sent | New `HELD_FOR_REVIEW` state with reason and expiry (default: the sending bank's own policy, else 30 min; max 72 h). APPROVE → back to RESERVED, then dispatch. REJECT or expiry → funds released. An unreviewed payment is never sent | `ledger.hold_for_review / review_hold / expire_holds`, DB trigger |
| 4 | Tarpit every failure for up to 30 s | Holding connections open costs our own sockets: self-inflicted denial of service | Async delays of about 0.5, 2, 10 and 30 s (±25% jitter), at most 8 held per key and 512 in total. Above either cap the connection is dropped silently. Counts decay after 5 min | `participant_gateway/tarpit.py` |
| 5 | Strip python from images | The services are written in Python | Images have no shell, no package manager and no network tools; the Python interpreter stays | Container build (infra) |
| 6 | Tier 2 PQ co-signing enclave; standby key slot | The enclave signs whatever reaches it, and a standby key in the same HSM falls with the active one | Tier 2 keys need a deadline at most 366 days ahead and stop verifying after it. The policy states plainly that Tier 2 has no independent second key. A STANDBY key must name a different HSM, verifies nothing until promoted, and promotion is dual-controlled (Security → Operations), optionally quarantining the bank | `elepay_crypto/hybrid_jws.py`, `elepay_crypto/governance.py`, `key_events` |

Also built from v2.0:
- **Replay cache TTL is 120 s**, twice the 60 s acceptance window (`auth.replay_ttl_s`). The cache must be shared by every gateway instance for a participant, or the participant pinned to one site.
- **Fail-safe risk gate** (`fraud_risk_hub/gate.py`), with three modes:
    - NORMAL: score ≥ 700 → block; 400–699 → hold.
    - DEGRADED (scoring slow or failing): deterministic rules, and high-value (≥ GHS 10,000) or first-time-beneficiary payments are held.
    - FAIL_CLOSED: everything is held.
- **No runtime superuser.** `runtime_guard.assert_safe_runtime_role` refuses superuser, BYPASSRLS, CREATEROLE, CREATEDB and table-owner roles.

## Bank authority over fraud holds (decided 2026-12-05)

The **sending bank has the final say** on holds on its own outbound payments, so every bank has strong authority over illegal transactions:

| The sending bank can | How |
| --- | --- |
| Set its own default hold time and its own maximum (1 min to 72 h) | `set_hold_policy` |
| Extend or shorten a live hold | `adjust_hold` |
| Place a hold itself (for example from its own fraud engine) | `hold_for_review(participant_id=...)` |
| Approve (the payment goes out) or reject (the funds return) any hold, including one the switch placed | `review_hold(participant_id=...)` |

- **Authority:** only the sending participant, or its settling sponsor, may act. The receiving bank and bystanders are refused (`HoldAuthorityError`). The receiving bank keeps its own authority to reject an inbound payment (pacs.002 RJCT).
- **Outer limit:** no hold may run past **72 hours** from when it started, enforced in code and in the database (rulebook to confirm). An expired hold is released, never sent.
- **Audit:** every action (place, extend, shorten, approve, reject, expire) is recorded in the append-only `hold_actions` table, with the authority and the named person.

## pgaudit configuration for the decoy schema (production)

```
shared_preload_libraries = 'pgaudit'
pgaudit.role = 'ipn_auditor'          # object-audit role, NOLOGIN
-- GRANT SELECT ON ALL TABLES IN SCHEMA ipn_decoy TO ipn_auditor;
-- SIEM rule: any AUDIT line on ipn_decoy.* or any IPN_TRIPWIRE line → P0 alert, also sent to FICSOC
```

## Executive decisions (recommended, adopted)

| Decision | Choice |
|---|---|
| Hosting | Dedicated racks in two Tier III Ghana data centres, plus a third Ghana site for the witness and immutable backups |
| HSMs | FIPS 140-3 Level 3, with ML-DSA in validated firmware or a contractual upgrade date. Vendors must demonstrate it before purchase |
| Participant connectivity | A private circuit plus an IPsec backup on a different carrier, with mTLS 1.3 always on top |
| SOC | Hybrid: a CSA-licensed provider runs 24/7 tier-1 monitoring and the FICSOC feed; an in-house team owns ledger and fraud detections and leads incident response |
| Root CA custodians | 3 of 5, from different teams; no custodian also holds production access |
| Retention, fraud calibration | Legal confirms retention (proposed 7-year archive); weights calibrated on pilot data |

## Still open
- The NCA must confirm the canary number ranges.
- The rulebook must confirm the 72-hour outer limit on holds and how the payer is notified.
- The real Tier 2 deadline date for each bank.
