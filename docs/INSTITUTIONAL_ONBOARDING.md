# Institutional onboarding: production public credential package

This workflow uses the existing hybrid verification, public credential registry and scheme key attestation format. It does not give a portal or applicant database-owner credentials. No participant is activated or funded by generating a package.

## 1. Registrar: verify eligibility and open a ticket

Independently verify the institution's legal identity, authorization, scheme membership, approved participant ID, risk limits and nominated bank contacts. Retain the review in the approved case system. Exchange the challenge through an authenticated institutional channel. On an isolated registrar host using IPN_ENV=production and IPN_NETWORK_ID:

```
java -jar ipn-app.jar onboarding-production challenge PARTICIPANT KEY_ID APPROVED_TICKET EXPIRES OUTPUT
```

EXPIRES is an ISO instant in the future, at most seven days away. Preserve the exact challenge in the independent case record; do not accept an applicant-supplied replacement.

## 2. Institution: demonstrate possession

Generate the two nonexportable signing keys in the institution's own HSM. Obtain an independently approved TLS client certificate and share its SHA-256 DER fingerprint. Export only the public SPKI files. The bank runs:

```
java -jar ipn-app.jar onboarding-production request CHALLENGE PQ_SPKI EC_SPKI CERT_SHA256 VALID_FROM VALID_UNTIL SIGNER_CONFIG OUTPUT
```

The private config has signer.provider, signer.keystore.type, signer.pin.file, signer.pq.alias and signer.ec.alias. The registered hardware provider must pass the existing self-test. Requested signing-key validity is at most 90 days. Request signing uses a separate operation and challenge; it is not a payment and cannot be admitted as a payment. No private keys travel to IPN.

## 3. Registrar and independent scheme custodian

Verify the request against the original challenge:

```
java -jar ipn-app.jar onboarding-production verify CHALLENGE REQUEST
```

Verify independently the TLS certificate chain, possession and institution binding; the fingerprint alone is an applicant declaration, not certificate validation. Check requested public keys, purpose, validity, registration eligibility, and distinct credentials. Obtain independent reviewer approval of the exact request SHA-256 and retain it in the privileged access broker/case system. The scheme authority custodian uses separate hardware keys and independently pinned authority SPKIs:

```
java -jar ipn-app.jar onboarding-production attest CHALLENGE REQUEST APPROVED_DIGEST AUTHORITY_CONFIG AUTHORITY_PQ_SPKI AUTHORITY_EC_SPKI OUTPUT
```

Authority config uses the same provider fields plus authority.key.id. The resulting attestation is in the existing KeyAttestation format. It binds the exact public signing keys, participant, key ID and validity, not the TLS certificate. The code checks digest equality, not human approval identity; approval authentication and one-use ticket consumption must be enforced by the independently controlled broker. Keep the artifacts and approvals immutable externally; local CREATE_NEW and fsync prevent accidental output overwrites but are not an institutional case database.

## 4. Controlled provisioning (existing registry)

After the scheme approves the case, its separately controlled provisioning team uses the existing owner boundary and approved change procedure to register the participant, zero opening position, participant certificate fingerprint/validity, signing public keys, scheme attestation, isolated gateway principal and distinct gateway response keys. Review the current migrations and deployment-role audit before applying any change. Never import applicant private keys. Funding requires the existing signed settlement-agent instructions, not an onboarding command. Do not use a live owner login in this tool or a browser.

Certification, certificate chain/possession verification, compliance decision, privileged broker integration, role provisioning and live activation remain separate operational gates. No external institution is enrolled by this release. Browser intake/case management is not implemented here.

## Registrar browser verification (proof only)

Deploy a separate production PortalService portal using the staff TLS and password settings in PORTAL_DEPLOYMENT.md, with the exclusive staff permission `onboarding.verify` and `onboarding.challenge.directory` instead of connector or publication settings. Use a dedicated OS identity, private network, rate limits, and a registrar-managed read-only mount containing only challenges within the staff's authorized case scope. The mount must not be writable by the portal or applicants. Store the exact original CLI challenge as <canonical UUID>.challenge, owner-only, no symlinks. The portal has no registry, database, signing keys or approval authority. Select the original challenge UUID and the public signed request file (maximum 32 KiB). The server reuses OnboardingRequest.verify with the configured network domain and current time, returns only verified metadata, and never stores the upload. A successful proof is not case approval, TLS certificate validation, attestation, challenge consumption, provisioning or activation. Record the digest in the independent case system; challenge and request lifecycle remains there. No live deployment or acceptance testing established. The full browser intake and case lifecycle remain outstanding.

## Durable institutional intake (optional registrar workspace)

Set `onboarding.cases.directory` on the dedicated registrar portal. Pre-create a distinct 0700 directory owned by the portal OS identity on a durable local filesystem supporting atomic hard links and directory fsync. This directory is writable only by that identity; use a separate read-only challenge mount. All authenticated registrar staff in one deployment have access to that deployment's cases; isolate separate authorized case scopes into separate instances and directories. Only submit corporate registration references (not personal IDs), proposed participant ID and institution category. No contact details, documents or secrets. The case UUID can become the independent case system's ticket reference if approved there. Identifiers and categories are applicant declarations, not compliance verification. The portal writes a private immutable-by-API case record, syncs it before returning, and supports lookup by original UUID. Exact retries preserve the original timestamp; conflicting same-ID submissions are refused. A lost response must be reconciled by lookup, not by creating a second case. Different UUIDs can represent duplicate applications: deduplication across case references and independent eligibility review remain operational requirements. Files are not a tamper-evident case ledger; archive and reconcile records in the independent case system, monitor disk capacity, apply approved retention and backups, and clean abandoned .pending files offline after verifying there are no in-flight writers. No production deployment or live acceptance is claimed. No approval, attestation, provisioning or activation route is introduced.

## Independent compliance review records

Optionally configure `onboarding.review.directory` with a separate 0700 durable local directory, in addition to the registrar's challenge and case directories. Provision distinct named staff certificates and passwords under exclusive permissions `onboarding.verify` (intake/proof), `onboarding.maker` (recommendation), and `onboarding.checker` (concurrence or return). Use the same independently governed staff identity policy for all three roles; enforce actual person separation and prohibit identity reassignment externally. Reviewers can look up intake, not submit it or upload proof. A recommendation binds the canonical case digest, asserted independently verified proof digest and external eligibility evidence reference. The checker must reference the exact recorded recommendation digest and differ in username and certificate fingerprint. Each stage is create-once with exact retry and durable publication. A concurrence is only a recorded human review; it is not an independently authenticated evidence package, scheme approval or grant to the attestation CLI. The portal does not verify external compliance documents. Positive recommendations and concurrences now re-verify the case-bound original proof as described below. Keep authoritative evidence and approval in the separately governed case broker, and reconcile there before any attestation. No browser can authorize provisioning, funding or activation. A returned/declined case is terminal in this increment; amendment and controlled resubmission, role lifecycle, audit archival, and real deployment testing remain outstanding. The filesystem records are not tamper-proof against the host owner.

## Case-bound credential proof and controlled attestation handoff

The compliance portal requires `onboarding.artifacts.directory` on a **separate filesystem mounted read-only** (the service refuses a writable filesystem). The independent case broker publishes exact original artifacts as <case UUID>.challenge and <case UUID>.request, owner-readable private regular files, no symlinks. Challenge ticket must equal the canonical case UUID and participant must equal the recorded proposed participant. The server re-verifies both signatures, domain, expiry and key validity at every positive recommendation, positive concurrence and handoff lookup. A browser-supplied digest alone cannot establish a positive review. Negative recommendations may cite external evidence without a valid proof. The browser can inspect original proof and compare it with the two positive records; it cannot issue an attestation. Existing positive records lacking actual matching proof cannot pass the handoff check.

On the independent custodian host, run `java -jar ipn-app.jar onboarding-production review-handoff CASES_DIR REVIEWS_DIR ARTIFACTS_DIR CASE_UUID` using externally governed snapshots of the records (case and review directories must meet the private-directory requirement) and independently mounted read-only original artifacts. The command verifies the exact case digest, review chain, independent reviewer identifiers and the current original proof. It prints the matching request digest but does not sign, consume a ticket or issue an approval grant. The existing `attest` command still requires separate authorized custodian approval, independent TLS certificate validation and hardware signing; do not treat the portal records or this read-only command as a substitute for the privileged broker. No new signing or registry authority. Filesystem integrity, secure snapshots, human identity separation and independent broker authorization are deployment obligations. Live HSM and end-to-end acceptance remain unverified.

## Read-only provisioning and credential tracking

Configure `onboarding.tracking.directory` on a separate read-only filesystem, plus `onboarding.scheme.trust.file`, `onboarding.lifecycle.trust.file`, and `onboarding.lifecycle.max.age.seconds`. Each trust file uses key.id, pq.spki, ec.spki, valid.from, valid.until and explicit revoked=false, as in the portal deployment contract. Independently provision distinct scheme and disclosure pins; do not reuse scheme signing keys for observations. Place the original custodian's canonical <case UUID>.attestation file on the mount. The portal checks the original case proof at the recorded checker time (historical correlation only), the two scheme signatures, exact participant/key IDs, both key hashes and original validity interval. Current interval is shown separately, not proof of key revocation status or TLS enrollment. Expired challenges do not prevent historical correlation. Unavailable or expired trust fails closed.

On the separately controlled governance host run `java -jar ipn-app.jar participant-lifecycle-publication-production CASE_UUID PARTICIPANT NAMED_DB_LOGIN GOVERNANCE_ROLE PRIVATE_SIGNER_CONFIG`. Existing governed database role and identity checks, read-only transaction, and participant_lifecycle_status() are reused. Configure the independent hardware disclosure signer as for EvidencePublication (publication.key.id, publication.output, signer.provider, signer.keystore.type, signer.pin.file, signer.pq.alias, signer.ec.alias). Output must be <case UUID>.lifecycle. The signed observation carries the exact case reference, participant, raw reported registry state and observation time, no balances. No record or duplicate record means no publication; it does not establish rejection or inactivity. Independently transfer the observation to the read-only portal mount. The portal checks both signatures, domain, freshness, trust and exact case/participant binding. Registry state is not evidence that this particular key, certificate, gateway or payment route is operational. No new database grant, registry write, activation, or funding path. Scheduling and independent publication custody remain deployment tasks; no live hardware or integration verification has been performed.
