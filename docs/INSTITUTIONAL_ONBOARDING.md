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
