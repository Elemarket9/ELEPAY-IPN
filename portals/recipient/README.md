# Institution-hosted recipient claim journey

These static files are a customer UI for an authorized bank or EMI to host inside its authenticated application, not a standalone public IPN portal. No production institution backend for the following customer-session contract exists in this increment. Do not publish the assets on the staff portal or use a synthetic provider for live service. Use actual institution authentication and independent identity/ownership evidence. No permanent ELEPAY registration or auto-routing.

## Host contract

Serve the files at a protected same-origin path (for example /recipient/), with TLS, institution-controlled authentication, restrictive CSP, Cache-Control: no-store on private pages and API responses, Referrer-Policy: no-referrer, and no third-party analytics or recording. Session cookie must be Secure, HttpOnly, appropriately SameSite and rotated at identity/privilege changes; the response scope is an anti-confusion session identifier, never a bearer credential. Restrict all API access to the authenticated customer. On logout/revocation/expiry deny all reads and writes. Return 401/403 for invalid sessions. Do not redirect JSON endpoints to login pages.

- GET /recipient/session: return the current bounded, authenticated session snapshot from the institution's durable request journal and verified IPN result/status inquiries.
- GET /recipient/verify-identity and /recipient/verify-destination: institution-owned interactive verification journeys. Actually verify the Ghana Card identity and actual ownership; never treat a click or raw card number as proof. Return to the UI after verification.
- POST /recipient/discover: exact JSON {requestId}, for the pre-issued original discovery request.
- POST /recipient/select: exact JSON {claimId}, selecting an eligible claim from the customer's verified discovery result; discard previous destination authorization when switching claims.
- POST /recipient/redeem: exact JSON {requestId,attemptId,claimId}, for the prepared original attempt only. Never use browser values to establish ownership, construct a different destination, or decide amount.
- All POSTs require exact same-origin Origin, JSON content type, X-IPN-Recipient-Intent matching the operation, X-IPN-Recipient-Scope matching the active authenticated session, CSRF protection and rate limits. Validate identity, participant/claim/destination scope and state again on the server. Reject unexpected keys. Return the same session snapshot contract, correlated to the original operation.

## Session JSON schema

Exact root fields: schema ("ipn-recipient-session-v1"), scope (canonical UUID), asOf (ISO instant), identity (REQUIRED or VERIFIED), discovery, selection, redemption. If REQUIRED, all three nested objects must be null. The server must never include raw identity data, protected digests, account tokens or signed evidence.

After VERIFIED, discovery has requestId (UUID), state (READY, QUEUED, COMPLETE, UNKNOWN, REJECTED), claims (0–100 items; empty unless COMPLETE), more (boolean; false unless COMPLETE). Each item has claimId (UUID), amount (positive fixed four-decimal GHS string), currency ("GHS"), purpose (existing native enum), expiresAt (ISO instant). Only publish verified customer-specific claims. A discovery result is historical, not a promise of current availability. A new page requires fresh independent signed evidence.

Selection is null or {claimId,ownership,destination}. Ownership is REQUIRED or VERIFIED. Destination is null until VERIFIED, otherwise {institution,maskedAccount} (institution identifier and four to twelve asterisks followed by two to four digits). The server binds the actual opaque account token and proof to the selected claim and session, never from browser inputs.

Redemption is null or {requestId,attemptId,claimId,state,paidAt}. It requires verified ownership and the matching selected claim. State is READY, QUEUED, AUTHORIZED, PROCESSING, PAID, NOT_CREDITED, RETURNED, EXPIRED, UNKNOWN or AUTHORIZATION_EXPIRED. paidAt is null except for verified PAID. Map native signed results/status accurately. Use PAID only when the receiving institution's customer-credit attestation is recorded and the attempt status confirms it; do not substitute authorization or interbank settlement.

## Real integration

Use the existing ClaimPartnerBodies, ParticipantClient, native claim result and attempt status interfaces. The institution must prepare and durably persist the original protected submission and request ID before returning READY. Atomically reserve the original request before network submission. After any uncertain response, including a browser reload or a lost network response, retain the original reference and report QUEUED/UNKNOWN until reconciled; never reset to READY or silently generate a new attempt. The browser's in-memory lock is not an idempotency boundary. Bank/MNO-owned credit posting, provider keys, identity checks, local/interbank processing and operational acceptance remain institution work. The frontend does not itself authorize or execute financial operations.

Run node --test portals/recipient/model.test.mjs. These contract tests are not evidence of a real identity verification, payout or institution deployment. Before enabling the UI, implement the host contract, test real authentication, cross-customer access, provider verification, session expiry, replay, concurrent redemption, uncertain network outcomes, reconciliation and browser behavior against the actual Java backend.
