# ELEPAY Instant Payment Network (IPN) — Target Architecture & Requirements

**Version:** 2.1 — target architecture. Most of this document is **not built**; see the build status below.  
**Target Environment:** Standalone, Isolated Instant Payment Switch for Ghana  
**Document Status:** Build and release requirements, not evidence of production approval or deployment.  
**Compliance Baseline:** [Payment Systems and Services Act, 2019 (Act 987)](https://www.bog.gov.gh/wp-content/uploads/2019/08/Payment-Systems-and-Services-Act-2019-Act-987-.pdf), Notice No. 43, BoG Cyber Directive, Cybersecurity Act 1038 (CII), Data Protection Act 843, CPMI-IOSCO PFMI. Confirm applicable requirements before live operation.  


> **Read this first.** This document describes the switch ELEPAY intends to build. It is a set of requirements, not a description of the code. The repository today is a **development-only prefunded clearing core**: one Java 25 deployable (a modular monolith, see [Architecture](ARCHITECTURE.md)) on one PostgreSQL database. Live mode is refused, and every network listener binds to loopback.

## Build status (December 2026)

| Spec area | Status | What actually exists |
| :--- | :--- | :--- |
| §1 Money invariants: exact GHS, prefunding, no release on timeout, idempotency | **Built** | `NUMERIC(20,4)` / `BigDecimal`; holds retained until a definitive decision; payload-bound idempotency. Tested. |
| §1 Single fenced writer with synchronous replication | **Partial (Patroni + etcd templates + CI drill)** | Parameterized production Patroni + 3-node etcd + HAProxy + pgBackRest templates (`deploy/patroni/`, strict sync mode, `failsafe_mode: false`, required kernel watchdog fencing), multi-host JDBC failover (`IPN_DB_HOST_RECHECK_SECONDS`), immediate HikariCP failover eviction, exponential `DatabaseWakeups` backoff, and fast O(1) shard-head recovery checkpoints (`recovery-checkpoint-production --fast`). CI runs a failover drill on every build (`scripts/check-failover-drill.sh`). Real multi-DC infrastructure acceptance still required before live operation. |
| §2 Service layout (`services/`, `packages/`, `infra/`, `tests/chaos`, `tests/load`) | **Replaced / not started** | One modular-monolith deployable. Kubernetes app manifests in `deploy/k8s/` and Patroni/etcd DB HA templates in `deploy/patroni/`; no Terraform or chaos suites. |
| §3 Latency budgets, 500/2,500 TPS, RPO 0, RTO < 5 min | **Measured on a laptop-class box only** | Clearing core (reserve + settle, signatures pre-admitted): **157 settled payments/s** (195/s warm), p50 45 ms, p95 93 ms, p99 128 ms, on a 2-core host (`scripts/run-load-test.sh`). Striped positions (V047), sharded journal (V048), batched dispatch, preverified clearing reserve and public-key caching (V103) remain enabled. V109 orders events at commit per participant so a transaction elsewhere in PostgreSQL does not withhold committed gateway or risk events; commits that share a participant serialize on its cursor. Still not a production capacity measurement: dedicated multi-host infrastructure with mTLS and synchronous replication is required to verify the 2,500 TPS burst target. |
| §4 `pacs.008` clearing state machine | **Built (development)** | Reserve, receiver accept/reject, pending inquiry, late finality. |
| §5 Hash-chained double-entry ledger | **Built** | Append-only journal, hash chain, independent reconciliation. |
| §6 Participant gateway | **Partial** | Per-participant HTTPS gateway: client certificates, rate limit, circuit breaker, signed responses. The client certificate's fingerprint is checked against the participant registry right after the TLS handshake, before the request is parsed (V049). Development role binds loopback; the `gateway-production` role binds a real interface (`IPN_GATEWAY_BIND`) and starts only with `IPN_ENV=production`, a pkcs11 response signer, no software key files and verified database TLS. The production role has not yet run against real banks or hardware tokens; every other role is development-only and refuses production mode. Internal hybrid ML-DSA-65 + ECDSA header encoding, not JWS. Paths differ from the table in §6 (`/v1/messages`, …). |
| §6 Alias directory (`/v1/alias/*`) | **Not started** | Participant directory lookup and list (`ipn.directory`, `ipn.directory.list`). No phone-number or alias resolution. |
| Account name enquiry / confirmation of payee (not in the original spec) | **Built (development)** | Receiving institution answers with the registered account name only; no account status or other detail (Act 843 minimisation); signed, independently verified, rate-limited. A credit is refused unless that exact account was confirmed at that institution within a configurable window (V040, V041). Pushed to waiting gateway calls over private notification channels: 0.23–0.25 s request to name on the live check. Guessing (high NOT_FOUND share) suspends the sender's enquiries and is logged to the security stream (V042). Not yet: harvesting from a list of valid account numbers is limited only by the per-minute rate. |
| §6 Fraud marks (`/v1/fraud/marks`) | **Built (development, V106)** | Privacy-preserving salted-token fraud marks (`V031` `customer_token_secret`, no raw account PII stored or shared), multi-bank corroboration (`NONE`/`ADVISORY`/`CORROBORATED`), anti-false-accusation safeguards (target-bank dispute, reporter retraction & automatic high-retraction downgrade), anti-harvesting rate limits, and signed gateway routes (`/v1/fraud/marks*`). Local customer alerts and mandatory sender-review gate remain in V031–V033. |
| §7 Automated quarantine / fraud hub | **Partial** | Trusted security monitor with scoped automatic pause; bounded graph risk rules; dual-control recovery. No 30-day velocity baseline, no measured 120 ms scoring. |
| Request to Pay (`pain.013` / `pain.014`) | **Partial** | Clearing-side linkage of RTP to credits; no merchant KYB. |
| Case manager / disputes | **Built (development, V007/V008/V105)** | Non-financial `camt.056` / `camt.029` recall lifecycle (expanded ISO `RJCR` codes), linked `FOCR` `pacs.004` returns without mutating finalized ledger entries, configurable SLA deadlines (`dispute_sla_seconds` / `dispute_fraud_sla_seconds`) with automated overdue escalation, party-scoped hash-bound evidence exchange, and signed gateway routes (`/v1/disputes/*`). |
| GhIPSS bridge | **Not started** | — |
| HSM | **Partial** | PKCS#11 adapter for response signing only; not validated on hardware. Participant and authority keys are software keys. |
| Striped positions (V047, not in the original spec) | **Built (development)** | Each participant's balance is held in 1–64 stripes set by the owner (`ipn_set_position_stripes`); reserves take any free stripe and rebalance in ascending order only when short; daily quota is striped the same way. Tested with 64 threads on one hot participant: no deadlocks, exact conservation, per-stripe reconciliation; the witness stays silent under 50-thread load. |
| National-scale wake-ups (V062–V063, not in the original spec) | **Built (development)** | Payments and name enquiries wake the authority and clearing workers after commit (no serialized notify commits); the authority works from a backlog queue with leased claims, so several authority processes can run. Production drill (local, 2 cores, 4 clients): 3.52 TPS on V061, 13.93 TPS now. Not yet measured: multi-host, sustained hours, real network standby. |
| Operability (not in the original spec) | **Built (development)** | One JSON audit line per gateway request and clearing message (no personal data); `GET /health` per role (database, privilege isolation, journal head); operator overdue sweep per sending bank; all transaction timeouts from settings. Adversarial JUnit 5 tests cover minting, redirection, crashes between reserve and decide, and a stolen gateway login. |
| Sharded journal (V048, not in the original spec) | **Built (development)** | 1–64 hash-chained journal shards (`journal_shards`), each with its own head; settlements on different shards never wait for each other. Shard 0 keeps the original hash domain, so all earlier entries, settlement proofs and finality evidence still verify; proofs and finality evidence for other shards carry the shard (V2). Reconciliation and the witness verify every shard; the witness checks proof signatures in parallel (`IPN_WITNESS_VERIFY_THREADS`). |
| Funds authority (not in the original spec) | **Built** | No single compromised component (clearing runtime, a bank gateway) can move funds without the debited bank's signature; independent authorizer (V034–V036). |
| Cryptographic payment binding (not in the original spec) | **Built (testnet scope)** | Settlement proofs binding the sender's signed instruction (naming the receiver) to the receiver's signed acceptance (timestamp `>=` instruction), with role-bound scheme-authority key attestations, scheme-authority-signed key revocation lists (`KeyRevocationList`), configurable max proof age (`IPN_PROOF_MAX_AGE_SECONDS`), explicit signing domain, signed deduplication keys (`Verdict.dedupKey()`) for credits and `pacs.004` returns, and witness-signed ledger-head inclusion verification (`WitnessHeadAttestation` + `SettlementVerifier.verifyAnchored`); bank-side verifier (`ipn-proof`, separated from `ipn-portal`). The IPN administrator cannot make a redirected or uncommitted payment verify (V039). Not yet covered: HSM custody for scheme authority and witness keys, and automatic witness head distribution protocol. |
| Ghana Card branch payments (V031, V045) | **Built (development)** | Identity provider's signed biometric match, bound to the exact payment and verified by the independent authority against the scheme authority; holder-change hold on known accounts; thresholds in settings. Not yet: a real NIA/IVSP adapter, provider onboarding, joint-account holder registration. |
| Signed funding and outside witness (not in the original spec) | **Built (development)** | Opening balances change only through settlement-agent-signed funding instructions; an independent witness recomputes every balance from signed evidence, alarms and pauses within one poll (live: 554 ms), and keeps a tamper-evident log outside the database (V044). Returns verify since V046. Not yet: receiver-side inclusion checks, HSM for the agent and witness. |
| Participant default and exit (V065, not in the original spec) | **Built (development)** | Maker-checker default declaration bound to an emergency suspension; no new payments or funding afterwards; in-flight payments wind down through signed decisions; balance returned by signed `DEFUND`; exit only at zero in flight and zero balance, then permanent suspension. Tested as a full drill. Not yet: rulebook default rules and participant notification. |
| Low-liquidity & predictive alerts (V066, V104) | **Built (development)** | Each bank's clearing worker checks reactive floors (`LOW`/`RECOVERED`) and predictive rolling burn-rate/runway forecasts (`NORMAL`/`ADVISORY`/`WARNING`/`CRITICAL` with recommended top-up advisories) every `IPN_LIQUIDITY_ALERT_CHECK_MS`. Transitions push wake-ups to waiting `ipn.liquidity.alerts` long-poll calls (`<cursor>|<waitSeconds>`) over private gateway channels and enqueue into the transactional `liquidity_alert_outbox` (leased delivery with ack/nack backoff). Live forecast read via signed `ipn.liquidity.forecast`. |
| Dispatch queue (V067, not in the original spec) | **Built (development)** | Clearing workers claim payments, customer reviews and name enquiries from a backlog queue instead of each bank's whole history; same locks, leases and crash recovery as V060/V061. Tested: claim under 250 ms with 100,000 processed requests behind it, and the queue matches the old history definition for every bank. |
| Claim-only Ghana Card payouts, partner access (V071–V089, not in the original spec) | **Partial (development)** | Banks and EMIs look up a verified person's claims (optionally by claim reference), request redemption into an owned account, read attempt status (Authorized → Processing → Paid) and submit customer-credit receipts over the participant gateway; a separate claim gateway authority verifies the embedded evidence. An institution onboarded to NIA verification may sign the identity check for its own customers under a separate credential. No live NIA, bank, MoMo or FX adapter; the sponsor still submits the interbank payment itself. |
| Scheme fees and disclosure statistics (V068) | **Built (development), tariff off** | Each settled payment accrues a fee to the sending bank from governed settings (fixed GHS, basis points, cap; all 0 by default) as an append-only billing record; balances are never debited. Operators read a daily fee statement per bank and daily network statistics (submitted, settled, rejected, in flight, settled value, median and p95 settlement time). Not yet: the rulebook tariff, invoicing and collection, and service availability figures. |
| Settlement account reconciliation (V069) | **Built (development), placeholder format** | The settlement agent signs a statement of the scheme settlement account's balance at a moment (`SettlementAgentTool statement`); the owner records it and the outside witness checks that it equals every verified signed FUND minus DEFUND up to that moment, alarming on a shortfall or a statement not signed under the scheme authority. Not yet: an adapter that fetches statements from Bank of Ghana's RTGS, whose interface is not yet specified. |
| Indirect participants (V069, V107) | **Built (serial sponsor model)** | Direct sponsors settle and sign all interbank transfers (`GrpHdr/InstgAgt`, `GrpHdr/InstdAgt`, BAH `Fr`/`To`, `SttlmMtd=CLRG`) while indirect customer-account-servicing institutions are carried in `CdtTrfTxInf/DbtrAgt`/`CdtrAgt` without independent settlement balances or financial signing authority. Enforces versioned sponsorship registry (`indirect_sponsorship_history`), atomic per-indirect and aggregate sponsor exposure limits (`ipn_settings` + `sponsor_exposure_policies`), immutable routing attribution (`transfer_sponsored_routing`), scoped suspension of individual indirects via sponsor gateway APIs (`/v1/sponsor/indirects*`), and explicit refusal of same-sponsor interbank settlement. Formal scheme rulebook activation remains a governance step. |
| Personal data retention (not in the original spec) | **Built (development)** | Name enquiry data erased after a configurable period by a scheduled operator job; audit trail kept (V043). Payment record retention not yet set. |
| Supply chain (not in the original spec) | **Partial** | CodeQL on every pull request, Dependabot configuration, CycloneDX SBOM per build, `SECURITY.md` disclosure policy. Repository settings (alerts, secret scanning, branch protection) are the owner's to switch on. |
| Shared portal identity controls | **Partial (unverified increment)** | Existing individual mTLS plus password and role checks now require explicit staff expiry, reject duplicate identities/certificate entries, retain throttling on policy reload, and bind post-bootstrap API requests to the current policy generation. Invalid policy fails closed and restoration rotates old scope generations. Shared bounded HTTP transport enforces deadlines through response completion; strict isolated deployment-mode validation and dedicated browser fixture regression coverage added. External IdP, hardware staff credential custody and live acceptance remain prerequisites. |
| Institutional onboarding browser verification | **Partial (unverified increment)** | Dedicated registrar portal validates a public dual-signed credential request against a separately provisioned original challenge; optional durable corporate case intake and lookup record declared identifiers only. Separate maker/checker review records bind the intake digest and asserted external eligibility evidence; positive reviews and handoff re-verify case-bound proof on an independently mounted read-only filesystem. Read-only tracking verifies scheme attestation against the reviewed original proof and a separately signed existing registry lifecycle observation. Concurrent review snapshot reads preserve maker/checker publication order. No scheme approval, signing, registry or activation authority in the portal. Full build and deployed acceptance pending. |
| Ghana Card institutional redemption status portal | **Partial (unverified increment)** | Reuses existing signed sponsor/receiver attempt-status API with explicit staff permission and strict frontend correlation; no duplicate claim lifecycle, discovery, payout or ledger implementation. Separate platform monitoring workspace reuses existing mTLS payout, batch and FX status APIs and adds tenant-scoped webhook delivery read only. Separate monitoring-only platform principal and listener reuse status APIs with no intake grant or identity key. No duplicate lifecycle or submission route; deployment and verification pending. |
| Institutional developer integration centre | **Partial (unverified increment)** | Exclusive developer portal, SDK-derived native operation catalogue, fixed signed directory diagnostic via a dedicated isolated hardware connector, local trust metadata. Optional independent signed integration-test evidence dashboard verifies original JUnit artifacts and exact participant/build/test network; no payment submission, live certificate status or certification grant. Actual institution-specific test runner and formal approval are external prerequisites. |
| Signed operational telemetry dashboard | **Partial (unverified increment)** | Private role health/metrics collector and signed operator-only observations of pools, process histograms and per-operation receipt windows; health identity/status consistency checked and known health retained during metrics failures. Adds clearing pass occupancy and local authority executor queue-wait bounds; no fabricated settlement TPS, durable authorization queue waiting time or network-wide availability. Dedicated aggregate-only durable snapshot reader adds capped backlog/age, committed journal posting rate and sampled database lock waits. Full first-worker-start delay and actual deployed measurements pending. |
| Act 987, BoG directives, PFMI compliance | **Not assessed** | No regulatory engagement or certification. |
| §10 Phase 1 definition of done | **Not met** | — |

Update this table in the same pull request that changes what is built.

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

## 2. Repository & Service Structure (target — not built)

The tree below is the original target. The code is organised as a modular monolith instead; see [Architecture](ARCHITECTURE.md).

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

## 3. Performance & Latency Budgets (targets — not measured)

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

### Regression verification coverage

The Java workflow and local PostgreSQL verification script execute ordinary JUnit `*Test` classes across `com.elepay.ipn` separately from the adversarial suite. The original authority backlog regression (100,000 historical verified requests, under 250 ms) remains unchanged. The durable telemetry regression uses the existing owner test data source, a disposable password-authenticated reader, and exact SQLSTATE assertions. The real-gateway browser harness allowlists non-secret environment settings and keeps the existing browser tests, sandbox, bounded startup diagnostics and failure behavior. It binds debugging to loopback, waits for page readiness and terminates the disposable browser on cleanup. No production runtime code, database grants, financial controls or existing performance thresholds change. Fresh CI must pass before merge.
