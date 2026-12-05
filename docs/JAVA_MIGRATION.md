# Java 25 migration and feature-parity register

## Decision
Java 25 is the sole canonical application runtime for ELEPAY-IPN. PostgreSQL and SQL migrations remain supported. ELEPAY-Core is a separate API client. Do not introduce Python runtime services, Python test runners or a second settlement ledger on the active branch.

The Java foundation from commit `d615ad5c2bfb77813d332f2e2de5fb3483527d06` (PR #2) is the active baseline. The later Python implementation at `9aa07e10703265d66bd5f909ac805de03cd83be2` is preserved on the [reference branch](https://github.com/Elemarket9/ELEPAY-IPN/tree/archive/python-reference-2026-12-05); its source, tests, migrations, security and identity design are not deleted from Git history. The archived code is a specification and test oracle, not an active or deployable component. Python PRs [#8](https://github.com/Elemarket9/ELEPAY-IPN/pull/8) and [#9](https://github.com/Elemarket9/ELEPAY-IPN/pull/9) are additional reference designs, not Java feature implementations.

## Feature parity — outstanding work
The Java baseline implements prefund, reserve, settle, reject, late inquiry, participant events, restricted database access and an independent reconciliation audit. It does not yet implement all the reference features. The legacy test and throughput figures are not Java results.

| Workstream | Java status / required verification |
| --- | --- |
| Settlement | Baseline only; port daily limits, sponsor carve-outs, returns, fee accrual, liquidity and RTGS reconciliation, full state-machine and payload-hash idempotency checks. |
| Ledger integrity | Synchronous journal exists; port asynchronous sealer, full field coverage and externally anchored signed Merkle checkpoints; prove crash safety and reconciliation. |
| Governance | Port maker-checker, participant kill switch, fraud holds and bank-specific hold authority; bind every approval to its exact action. |
| Participant gateway | Port tenant/certificate binding, replay controls, throttling, circuit breakers and secure mTLS network ingress. |
| Cryptography | Port hybrid ML-DSA-65 and ECDSA P-256 signature verification, strict key lifecycle and HSM custody; verify interoperability against approved test vectors. |
| Fraud | Port velocity, mule graph, risk marks, fail-safe controls and distributed state; rules first, validated ML separately. |
| Directory and identity | Port alias and Ghana Card claim-only flows, attestations, ownership controls and privacy tests; do not reintroduce Direct-to-ID routing from the older reference. |
| ISO 20022 | Port PR #9 profile, parser, message/state mapping, replay and clearing workflow; confirm XSD provenance and bank profile; test duplicate and malformed messages. |
| ISO 8583 | Design and test participant-specific adapters separately; do not claim interoperability without certification. |
| Infrastructure | Durable delivery workers, multi-site failover, external audit anchors and realistic capacity and fault-injection tests. |

## Release gates
Keep live mode disabled. No existing Python database may be pointed at the Java application: the schemas are incompatible. If any non-disposable data exists, a separate reviewed migration and reconciliation is required. Do not reuse the archived test counts as Java acceptance evidence. Port tests with each feature and require a green Java CI run and feature-parity review before any release. Do not mark Phase 1 complete.

Reference: [v2.1 engineering specification](reference/build-spec-v2.1.md) (historical design, not proof of Java implementation).
