# Institutional portals and participant integration

The frontend in portals/ is read-only, runtime data-driven and contains no synthetic financial values. See [frontend deployment contract](../portals/README.md). No new backend, core change, migration or financial authorization path is introduced. The native API is not browser-ready: it requires bank-held dual signing keys and mutual TLS. A deployed authenticated institution-side browser interface must connect to the existing IPN contract. Until such an interface is available the UI displays a disconnected state, not fabricated information.

## Bank-side Java client
ParticipantClient lives in ipn-proof, already isolated from ledger and gateway. A bank supplies its own TLS SSLContext (with client credential and trusted server CA), current response-key resolver, explicit SigningDomain, and dual-signature provider. No private keys are loaded by this class. Operation enum binds allowed path and signed operation. Persist the exact Prepared record (including signatures, request UUID, timestamp, exact body) durably before sending; retry identical envelope only while fresh, otherwise query original request status. Do not create a new business payment on unknown result. No automatic payment retry. Transport failures, unsigned responses and invalid signatures are ambiguous.

VerifiedResponse authenticates the gateway response only, not settlement. Use existing SettlementVerifier and independently trusted scheme/authority evidence before bank credit or finality decisions, with durable deduplication. The caller owns ISO envelope creation, customer authentication, its HSM provider, recipient delivery/decision processing, key rotation and durable storage. The API reference is NATIVE_PARTICIPANT_API.md. The trust resolver must obtain current participant-bound key metadata through authorized out-of-band provisioning and revocation procedures.

## Outstanding connection and acceptance gates
- Existing authorized serving interfaces must provide authenticated staff identity, MFA, server-side role and participant authorization, and scoped reporting responses; the browser does not authenticate or authorize itself.
- Existing governance and sending-bank approval workflows must be connected with separate authenticated identities and existing signing requirements before any write actions are offered.
- Actual native mTLS contract, browser session isolation, end-to-end data retrieval and external institutional certification must be verified.
- No production readiness claim, no external participant onboarded and no real funds moved by this work.
