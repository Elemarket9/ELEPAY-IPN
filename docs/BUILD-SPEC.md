# ELEPAY Instant Payment Network (IPN) — Engineering Handover & Build Specification

**Version:** 2.1 (Phase 1 Production-Grade Switch Core)  
**Target Environment:** Standalone, Isolated Instant Payment Switch for Ghana  
**Document Status:** Build and release requirements, not evidence of production approval or deployment.  
**Compliance Baseline:** [Payment Systems and Services Act, 2019 (Act 987)](https://www.bog.gov.gh/wp-content/uploads/2019/08/Payment-Systems-and-Services-Act-2019-Act-987-.pdf), Notice No. 43, BoG Cyber Directive, Cybersecurity Act 1038 (CII), Data Protection Act 843, CPMI-IOSCO PFMI. Confirm applicable requirements before live operation.  

---

## 1. Mission & Architectural Mandate

ELEPAY IPN is designed as an independent instant payment switch for Ghana, supporting 24/7/365 real-time clearing and irrevocable prefunded settlement for banks, electronic money issuers (EMIs), and payment service providers (PSPs). Ingress may operate active-active across sites. The settlement ledger maintains one authoritative, fenced writer with synchronous replication; active-active ingress does not imply multi-writer settlement.

### Financial messaging policy

IPN accepts only the approved native ISO 20022 scheme profiles for financial messages. Versioned administrative and account-resolution APIs are supporting operations. Participants own any conversion from internal legacy systems; no legacy parser or translator is shipped in IPN.

### Non-Negotiable Engineering Invariants (Read First)
Any human or AI engineer contributing to this repository **MUST** enforce these six invariants. Pull requests violating any of them must be rejected automatically:

1. **Strict Blast-Radius Isolation:** Every participant connects through an isolated gateway with dedicated ingress queues, worker pools, rate quotas, and circuit breakers. Deny all cross-participant data and credential access. Measure impact on other participants against the acceptance target in §9 under a defined load and fault profile.
2. **Zero Shared Credentials:** No shared API keys or master tokens. Every participant authenticates via dedicated, short-lived HSM-backed mTLS X.509 certificates + per-message post-quantum hybrid signatures (JWKS).
3. **Standalone Switch Isolation:** This switch **MUST** deploy as a completely separate runtime and database cluster from ELEPAY's commercial merchant products. IPN lives in the separate private `Elemarket9/ELEPAY-IPN` repository with independent CI, release images, runtime identities, credentials and network boundaries. ELEPAY-Core is a client of the versioned IPN API. Share only versioned libraries or supported APIs, never databases or runtime memory.
4. **No Intraday Credit / Exact Decimal Math:** All monetary amounts use exact fixed-point decimal arithmetic (`NUMERIC(20, 4)` in SQL; `BigDecimal` / `Decimal` in code—never `float`/`double`). The clearing engine must atomically reject any transfer that would take a participant's available position below `0.0000`.
5. **Hardened XML/ISO 20022 Parsing:** All ISO 20022 XML parsers **MUST** disable DTDs, external entities (XXE), and XInclude, enforce strict XSD schema validation, and cap payload size (default: `64 KB` per message).
6. **Zero Runtime Dependency on GhIPSS for Members:** Member-to-member routing, alias resolution, and Confirmation of Payee must never call GhIPSS. The GhIPSS bridge is an asynchronous, circuit-broken egress adapter used *only* for non-members.

---

## 2. Repository & Service Structure

```text
elepay-ipn/
├── docs/
│   ├── architecture-v2.md          # Executive & regulatory architecture
│   ├── iso20022-schemas/           # Hardened XSD files (pacs.008, pacs.002, pacs.004, pacs.028, camt.056/052/053, pain.013/014)
│   └── runbooks/                   # DC failover, participant quarantine, crisis liquidity drills
├── services/
│   ├── participant-gateway/        # Per-participant mTLS termination, JWKS signature verify, XSD validation, rate limits
│   ├── clearing-engine/            # Sole writer to position reservations/finality; response deadline and durable inquiry
│   ├── positions-ledger/           # Append-only, hash-chained double-entry ledger & settlement cycle engine
│   ├── alias-directory/            # Privacy-preserving phone/email/handle resolution & portability (DICT model)
│   ├── fraud-risk-hub/             # Sub-150ms scoring (MuleGraph, Velocity, GeoVelocity) + KillSwitch triggers
│   ├── request-to-pay/             # pain.013 / pain.014 lifecycle (Phase 1-2: KYB-verified merchants only)
│   ├── case-manager/               # Shared dispute, Pix MED-style precautionary holds & BoG monthly reporting
│   └── ghipss-bridge/              # Isolated, circuit-broken non-member egress & fallback name enquiry
├── packages/
│   ├── elepay-iso20022/            # Reused & extended Iso20022MessageFactory + XXE-safe validator
│   ├── elepay-crypto/              # Reused post-quantum hybrid JWKS signing & HSM certificate registry
│   ├── elepay-idempotency/         # Reused idempotency key middleware & deduplication store
│   └── elepay-governance/          # Reused DualControl (four-eyes) & KillSwitchService
├── infra/
│   ├── terraform/                  # Dual-DC Ghana VPC (zero public IPs on core), HSM/KMS, WAF/DDoS edge
│   └── k8s/                        # Rootless, read-only container manifests, per-participant NetworkPolicies
└── tests/
    ├── chaos/                      # Single-participant compromise, inter-DC partition, GhIPSS bridge failure
    ├── load/                       # 500 TPS steady-state & 2,500+ TPS crisis burst k6/Locust suites
    └── security/                   # XXE, tenant-isolation, replay-attack, signature-tampering tests
```

---

## 3. Performance & Latency Budgets

Release targets are `<5s` end-to-end at p95, a `3,000 ms` payee-response deadline, and `RPO = 0` for acknowledged settlement commits. Measure the stage budgets under representative load. The response deadline does not determine whether a transfer settled:

| Stage | Component | Hard Budget | Failure Behavior |
| :--- | :--- | :--- | :--- |
| **1. Ingress & Auth** | `participant-gateway` | `< 30 ms` | Reject `401/403/400` immediately; increment bad-signature anomaly counter |
| **2. Pre-Tx Risk Score** | `fraud-risk-hub` | `< 120 ms` | If score > block threshold -> reject `pacs.002` (`RJCT` / `FRAD`); if anomaly -> trigger `KillSwitchService` |
| **3. Limit & Reserve** | `clearing-engine` + `positions-ledger` | `< 80 ms` | Synchronous dual-DC commit (`RPO 0`). If insufficient prefund -> reject (`AM04`) |
| **4. Dispatch** | `clearing-engine` -> `participant-gateway` | `< 70 ms` | Forward `pacs.008` to receiving participant's isolated egress queue |
| **Total Internal Switch** | **All Core Services** | **`< 300 ms`** | **Monitored via distributed tracing (OpenTelemetry)** |
| **5. Payee Response** | Receiving Participant | `<= 3,000 ms` | At the deadline, mark `PENDING_INQUIRY` and retain the reservation. Settle or release only on authoritative evidence. |

### Degraded Inter-DC Quorum Policy
* Primary (Ghana DC-1) and Standby (Ghana DC-2) run synchronous replication for the `positions-ledger`.
* Treat inter-DC RTT above `150 ms` or a partition as degraded. Do not acknowledge new settlement commits without the required quorum and synchronous durability. Promote only after fencing the previous writer and verifying that the candidate has every acknowledged commit. The third-zone witness supplies quorum, not transaction durability. Prove the `RTO < 5 minutes` target within a defined failure envelope where safe promotion is possible.

---

## 4. Clearing Engine State Machine (`pacs.008`)

The `clearing-engine` is the **only** service allowed to mutate participant positions. Every transfer carries a globally unique `end_to_end_id` (`UUIDv7` or ISO 20022 `EndToEndId`).

```text
[RECEIVED]
  ├─ Same reference and payload → return original durable state
  ├─ Same reference with different payload → reject as an idempotency conflict
  └─ [VALIDATED] → risk and prefunding checks → [RESERVED]
       └─ [FORWARDED_TO_RECEIVER] → start the 3,000 ms response deadline
            ├─ Definitive receiver acceptance → [SETTLED_FINAL]
            ├─ Definitive receiver rejection  → [REJECTED_BY_RECEIVER]
            └─ No definitive response → [PENDING_INQUIRY]; keep the hold
```

* **Settlement:** In one transaction, consume the reservation, credit the receiving position, append the balanced journal posting, record the final state, and enqueue confirmation in a durable outbox. The receiving institution may credit the customer only after the switch commits and confirms settlement. Provisional acceptance is not final.
* **Inquiry and release:** `pacs.028` returns the authoritative current state. Authenticate and correlate late replies to the original transfer. Serialize late replies, inquiry and retries so there is only one terminal outcome. Release only on a definitive rejection or rulebook-defined evidence that credit cannot occur. Alert and escalate aging holds through audited reconciliation with dual control; never release on silence.
* **Wire contract:** Pin the participant scheme and XSD versions. Document mappings between internal states and ISO 20022 acknowledgments, pending states, final confirmation and rejection; validate them with participants.

---

## 5. Hash-Chained Double-Entry Ledger Schema

Deploy in PostgreSQL 16+ (synchronous replication enabled, `SERIALIZABLE` or `SELECT ... FOR UPDATE` row-level pessimistic locking on `participant_positions`).

```sql
-- 1. Participant Registry & Isolation State
CREATE TABLE participants (
    participant_id      VARCHAR(32) PRIMARY KEY, -- e.g., 'GH-BANK-001', 'GH-EMI-002'
    tier                VARCHAR(16) NOT NULL CHECK (tier IN ('DIRECT', 'SPONSORED', 'OVERLAY')),
    sponsor_id          VARCHAR(32) REFERENCES participants(participant_id),
    status              VARCHAR(16) NOT NULL CHECK (status IN ('ACTIVE', 'THROTTLED', 'QUARANTINED', 'SUSPENDED')),
    per_tx_limit        NUMERIC(20, 4) NOT NULL,
    daily_limit         NUMERIC(20, 4) NOT NULL,
    cert_fingerprint    VARCHAR(128) NOT NULL UNIQUE,
    jwks_uri            TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Real-Time Prefunded Positions (Direct Participants Only)
CREATE TABLE participant_positions (
    participant_id      VARCHAR(32) PRIMARY KEY REFERENCES participants(participant_id),
    currency            CHAR(3) NOT NULL DEFAULT 'GHS',
    prefund_balance     NUMERIC(20, 4) NOT NULL CHECK (prefund_balance >= 0),
    available_balance   NUMERIC(20, 4) NOT NULL CHECK (available_balance >= 0),
    reserved_balance    NUMERIC(20, 4) NOT NULL CHECK (reserved_balance >= 0),
    crisis_cap_active   BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Immutable, Cryptographically Hash-Chained Ledger Postings
CREATE TABLE ledger_postings (
    posting_seq         BIGSERIAL PRIMARY KEY,
    transfer_id         UUID NOT NULL,
    end_to_end_id       VARCHAR(64) NOT NULL,
    debit_participant   VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    credit_participant  VARCHAR(32) NOT NULL REFERENCES participants(participant_id),
    amount              NUMERIC(20, 4) NOT NULL CHECK (amount > 0),
    currency            CHAR(3) NOT NULL DEFAULT 'GHS',
    posting_type        VARCHAR(24) NOT NULL CHECK (posting_type IN ('CREDIT_TRANSFER', 'RETURN', 'LIQUIDITY_TOPUP', 'LIQUIDITY_SWEEP')),
    prev_hash           CHAR(64) NOT NULL, -- SHA-256 of previous posting_seq
    entry_hash          CHAR(64) NOT NULL UNIQUE, -- SHA-256(posting_seq || transfer_id || debit || credit || amount || prev_hash)
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enforce append-only immutability at DB level
REVOKE UPDATE, DELETE ON ledger_postings FROM PUBLIC;
```

---

## 6. Gateway API & ISO 20022 Contract

All participant endpoints are served over **mTLS 1.3** on dedicated per-participant hostnames or isolated ingress paths.

### Required Security Headers (Every Request)
* `X-Participant-ID`: Must strictly match the `CN`/`SAN` of the verified mTLS client certificate.
* `X-Idempotency-Key`: Globally unique UUID per request.
* `X-Signature-PQ`: Detached post-quantum hybrid JWS signature over the raw request body + timestamp.
* `X-Timestamp`: ISO-8601 UTC timestamp (reject if skew `> 30 seconds` to prevent replay attacks).

### Core Endpoints
| Method & Path | Payload | Purpose |
| :--- | :--- | :--- |
| `POST /v1/iso20022/pacs008` | ISO 20022 XML / JSON | Initiate instant credit transfer |
| `POST /v1/iso20022/pacs002` | ISO 20022 XML / JSON | Receiving participant acceptance/rejection |
| `POST /v1/iso20022/pacs028` | ISO 20022 XML / JSON | Query final status of an ambiguous transfer |
| `POST /v1/iso20022/camt056` | ISO 20022 XML / JSON | Request payment return / fraud recall |
| `POST /v1/iso20022/pacs004` | ISO 20022 XML / JSON | Execute payment return |
| `POST /v1/iso20022/pain013` | ISO 20022 XML / JSON | Request to Pay (Phase 1-2: KYB-verified merchants only) |
| `POST /v1/iso20022/pain014` | ISO 20022 XML / JSON | Payer approval/decline of Request to Pay |
| `POST /v1/alias/lookup` | JSON | Resolve phone/email/handle -> `{token, participant_id, masked_name, risk_flag}` |
| `POST /v1/alias/register` | JSON | Account-holding participant registers KYC + OTP-verified alias |
| `POST /v1/fraud/marks` | JSON | Submit early suspected-fraud mark (propagates immediately to all participants) |

---

## 7. Automated Quarantine (`KillSwitchService` + Fraud Hub)

To stop AI-driven or credential-stuffing attacks from draining liquidity across banks:
* `fraud-risk-hub` streams real-time telemetry from `MultiWindowVelocityEngine`, `MuleGraphService`, and `GeoVelocityService`.
* **Automatic Trigger Thresholds (Configurable via `DualControl`):**
  1. Spike in invalid mTLS/JWKS signatures from a single participant (`> 20/min`).
  2. Outbound velocity exceeds `3x` the participant's 30-day rolling baseline within a 60-second window.
  3. Sudden mule fan-out (1 sender -> `> 15` distinct newly-created payee accounts across multiple participants in 5 minutes).
* **Automated Response:** `KillSwitchService` transitions that **single** participant to `THROTTLED` or `QUARANTINED`, immediately dropping new outbound ingress at its cellular gateway while allowing in-flight settlements to finish cleanly and keeping all other participants at 100% capacity. Re-activation requires four-eyes `DualControl` approval.

---

## 8. Existing ELEPAY Code Reuse Map

Engineers should import and adapt these existing ELEPAY modules rather than rebuilding from scratch:

| Switch Need | Existing ELEPAY Module | Phase 1 Adaptation |
| :--- | :--- | :--- |
| Double-Entry Ledger | `Ledger` (idempotent, balance locks) | Add `prev_hash`/`entry_hash` chain; deploy to isolated switch DB |
| ISO 20022 Factory | `Iso20022MessageFactory`, `Pain001Reader` | Add `pacs.008/002/004/028`, `camt.056/052/053`, `pain.013/014` + XXE-disabled XSD |
| Cryptographic Signing | Post-quantum hybrid JWKS, `CallbackAuthenticity` | Bind to per-participant HSM certificate registry |
| Deduplication | `Idempotency` middleware | Enforce on all `pacs.008`, `pacs.004`, `pain.013` endpoints |
| Fraud Scoring | `MuleGraphService`, `MultiWindowVelocityEngine`, `GeoVelocityService` | Wrap as `<120ms` gRPC/HTTP internal service fed by all participants |
| Quarantine | `KillSwitchService` | Add per-participant gateway freeze & automated anomaly triggers |
| Governance | `DualControl` | Wire to limit updates, crisis cap expansion, and quarantine lift |
| Notifications | `Outbox`, signed webhooks | Deliver `camt.052/053`, low-balance alerts (75% utilization), and incident broadcasts |
| Non-Member Bridge | `GhipssInstantPayRail`, Name Enquiry | Wrap in isolated `ghipss-bridge` with independent circuit breaker (Phase 3) |

---

## 9. Phase 1 Build Order (For AI Engineering Agents)

Execute tasks in this exact sequence to maintain testability and security invariants from commit one:

1. **Task 1 — Core Infra & Security Scaffolding:** Provision isolated DB schema (`participants`, `participant_positions`, `ledger_postings`), XXE-disabled ISO 20022 XSD validator, and mTLS + PQ-JWKS auth middleware with strict `X-Participant-ID` tenant binding.
2. **Task 2 — Hash-Chained Positions Ledger:** Implement atomic `reserve_position`, `commit_settlement`, `release_reservation`, and `verify_hash_chain` with exact decimal math and row-level locking.
3. **Task 3 — Clearing Engine State Machine:** Implement the `pacs.008` -> `pacs.002` flow, 3,000 ms response deadline, hold-preserving inquiry, authenticated late-response reconciliation, idempotency, and `pacs.028` status inquiry.
4. **Task 4 — Alias Directory:** Implement E.164 phone, email, and merchant handle registration, masked-name lookup (`KOFI B.`), rate-limiting (anti-harvesting), and Pix DICT-style portability claims.
5. **Task 5 — Fraud Hub & Automated Quarantine:** Wire `MuleGraphService` and `MultiWindowVelocityEngine` into the clearing path (`<120ms`) and connect anomaly triggers to per-participant `KillSwitchService`.
6. **Task 6 — Merchant Request to Pay:** Implement `pain.013` / `pain.014` strictly gated to KYB-verified merchant accounts with reference pass-through to `pacs.008`.
7. **Task 7 — Verification & Chaos Suite:** Run automated tests proving:
   * Tenant isolation (Participant A cannot query or debit Participant B).
   * XXE/DTD XML injection payloads are rejected at `<30ms`.
   * Flooding or quarantining Participant A adds `<5ms` latency to Participant B.
   * `2,500+ TPS` burst load test passes within `<300ms` internal switch budget.
   * Hash chain and ledger reconciliation show zero discrepancies after a 100,000-transfer concurrent workload. Record the concurrency level, duration, and test environment.
   * Exercise lost acknowledgments, delayed or duplicate responses, conflicting terminal decisions, and restart or failover between reservation and final settlement. Verify no duplicate settlement, premature release, or loss of acknowledged commits.

---

## 10. Phase 1 Definition of Done

- Deliver deployable services, versioned migrations, a dedicated build and CI pipeline, and independently deployable infrastructure. Build and verify the same release artifacts intended for production. Do not substitute mock authentication, reduced message schemas, or simulated failover for required production components.
- Verify the agreed ISO 20022 participant profile end to end, including status inquiry and duplicate handling. Verify HSM-backed certificate and signing key lifecycle, per-message hybrid signature enforcement, and participant credential rotation and revocation.
- Run acceptance tests against production-equivalent infrastructure using synthetic data and prefunding. Record the exact release commit, test topology, measured latency and throughput, failover timings, reconciliation results, and any unmet targets.
- Complete operational readiness checks: alerts, capacity limits, backup restoration, fenced failover, incident response, and documented recovery procedures. Treat unmet Phase 1 requirements as release blockers, not features that passed by simulation.
- Live-money activation is a separate decision. Keep it disabled until the required approvals, participant onboarding and certification, and operational release checks are complete. Engineering completion is not authorization to process live money.
