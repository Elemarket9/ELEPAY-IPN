# Institutional portals and participant integration — first increment

This increment is deliberately non-operational: it does not add a production HTTP dashboard, login, staff authorization, ledger writes, administrative controls, or any network-facing UI. It preserves existing IPN roles, migrations, financial authorization and signing domains.

## Offline dashboards
Open portals/index.html locally (or serve the directory on a disposable loopback static server). No external scripts, network calls, persistence, or credentials. Synthetic demonstration uses GH₵5 billion network liquidity. The participant, operator, oversight and developer views are distinct presentation views, NOT authenticated roles. Never deploy the offline viewer with production data or expose it as a multi-tenant portal.

Import accepts a local JSON object with schema "ipn-portal-preview-v1", asOf (ISO instant), participant (ID), liquidity {available, reserved as exact four-decimal strings, openTransfers}, network {liquidity,online,total}, events [{sequence,transferId,kind,amount}], alerts [{transferId,reason,amount,reviewState}], participants [{id,name,status}], reconciliation [{check,status,detail}]. Imported data is always marked unverified. No raw payment envelopes or personal identity data should be included.

## Bank-side Java client
ParticipantClient lives in ipn-proof, already isolated from ledger and gateway. A bank supplies its own TLS SSLContext (with client credential and trusted server CA), current response-key resolver, explicit SigningDomain, and dual-signature provider. No private keys are loaded by this class. Operation enum binds allowed path and signed operation. Persist the exact Prepared record (including signatures, request UUID, timestamp, exact body) durably before sending; retry identical envelope only while fresh, otherwise query original request status. Do not create a new business payment on unknown result. No automatic payment retry. Transport failures, unsigned responses and invalid signatures are ambiguous.

VerifiedResponse authenticates the gateway response only, not settlement. Use existing SettlementVerifier and independently trusted scheme/authority evidence before bank credit or finality decisions, with durable deduplication. The caller owns ISO envelope creation, customer authentication, its HSM provider, recipient delivery/decision processing, key rotation and durable storage. The API reference is NATIVE_PARTICIPANT_API.md. The trust resolver must obtain current participant-bound key metadata through authorized out-of-band provisioning and revocation procedures.

## Release gates / next PRs
1. Institutional identity integration with bank-controlled IdP, phishing-resistant MFA, short-lived sessions, CSRF and server-side role/participant binding. Deny cross-institution access in service and database layers; no client-chosen participant identities. Separate operator and participant deployments.
2. Dedicated least-privilege reporting role and bounded read models for operator/oversight. Use existing signed participant gateway for participant data. No ledger dependency in web service.
3. Bank-controlled signing workflow and separate fraud-review signer; bind review to transaction digest and existing sender-only authorization. Operator maker/checker and emergency actions must invoke existing governance functions with distinct authenticated identities. No portal-held institutional signing keys.
4. Automated native mTLS contract and crash/retry certification, external institution integration, physical HSM evidence, live security/penetration testing. SDKs beyond Java and authenticated developer onboarding remain outstanding.
5. Run Java 25 CI and review before merge. ParticipantClientAdversarialTest checks response tampering, request correlation, domain binding, expiry and revocation; end-to-end client TLS integration and browser security tests remain outstanding.

No production-readiness or certification claim is made. The UI currently imports snapshots rather than reading real IPN data; no real institution is onboarded.
