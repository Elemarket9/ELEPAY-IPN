# ELEPAY IPN — Phase 1 implementation roadmap

Java 25, Maven and PostgreSQL 18. Independent bank-facing switch, with ELEPAY-Core as an authenticated API client. One authoritative settlement ledger. Phase 1 is not complete.

## Implemented
Exact GHS prefunding, reserve, settle, reject, late inquiry, participant event streams, restricted database access and independent reconciliation. See [verification](VERIFICATION.md).

## Remaining engineering work
- Settlement: sponsor liquidity carve-outs, return delivery and operational policy, fee accrual, liquidity alerts and RTGS reconciliation.
- Ledger integrity: asynchronous sealing, full posting-field coverage and externally anchored signed Merkle checkpoints; fault and concurrency testing.
- Governance: exact-action maker-checker approvals, global and participant monetary freeze, native transaction identity registry implemented; remaining fraud holds, human MFA, bank authority and external audit.
- Participant gateway: promote development mTLS ingress to approved HTTP/JWS profile, operation-specific status policies, durable inbox dispatch/recovery, distributed quotas, absolute deadlines and independent resource pools; measure isolation.
- Cryptography: integrate internal hybrid verifier with approved JWS profile, remaining dual-control provisioning, physical HSM validation, outbound authentication and independent test vectors.
- Fraud: velocity, graph and risk-mark rules, fail-safe controls and distributed state; independently validated ML.
- Alias directory and Ghana Card: provider-signed branch biometric matches and holder-change holds are built (V045); remaining: real NIA/IVSP adapter, provider onboarding, joint-account holder registration and privacy review. No Direct-to-ID routing.
- ISO 20022: development credit/status/inquiry/return and camt.056 case intake implemented; camt.029 resolution and linked return evidence implemented; camt.052/053 sequence-window account reports implemented; remaining case delivery, reopen and partial case resolution, calendar close and durable statement delivery, external BAH transport/signing, Request to Pay delivery and customer consent integration, bank-approved wire profiles; adversarial interoperability tests.
- Infrastructure: durable delivery workers, multi-site failover, external audit anchors, realistic throughput and fault-injection tests.

## Release gates
Keep live mode disabled. Use disposable test databases until a reviewed data migration is defined if required. Each feature requires Java tests, integration verification and successful CI. Phase 1 acceptance requires completion of the [engineering specification](BUILD-SPEC.md) and documented release gates.

## Native-first sequencing

ISO 20022 is the only financial messaging path: HTTPS mTLS admission, signed read operations, restart-safe dispatch, participant routability and receiver-scoped pull delivery. See [native participant API](NATIVE_PARTICIPANT_API.md). No legacy translator is shipped. Remaining: approved JWS/transport profile, durable case/RTP delivery, production resource isolation, settlement integration and certification.

V017 extends native development interoperability with routed Confirmation of Payee, participant-specific database admission quotas, local circuit breaking, optional atomic velocity controls, own-position liquidity monitoring and dual-signed application responses. Remaining: certified signing profile/HSM, privacy lifecycle, alias ownership and portability, bank certification and actual settlement/RTGS adapter, supervised fraud model validation, distributed resource fencing, fault/load and multi-site proof.

Legacy messaging is retired, not a Phase 1 deliverable. Use the archived branch for historical research only. Native ISO 20022 identifiers, financial invariants and maker-checker pause/resume remain mandatory.
