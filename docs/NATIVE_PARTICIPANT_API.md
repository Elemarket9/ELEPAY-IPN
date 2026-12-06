# Native participant interoperability (development v1)
One common wire contract, independent of ISO 8583 translation. Participants implement this contract, not their internal bank protocol. Native payment messages use existing version-pinned ISO 20022 BAH/document framing. The adapter and translation code are untouched.

## Transport
Loopback-only HTTPS with TLS 1.3, mandatory client certificate and exact participant URI SAN/EKU, registry-bound certificate and both existing ML-DSA-65 and ECDSA signatures. One process per participant, bounded executor. All operations POST with a signed, exact body. The operation is bound to the path. Headers: X-IPN-Operation, X-IPN-Key, X-IPN-Request (canonical UUID), X-IPN-Time (ISO instant), X-IPN-PQ and X-IPN-EC (base64). Sign using HybridVerifier.signingInput; this is the existing private development encoding, not JWS. Never reuse a transport UUID. For ambiguous admission poll the original request UUID using a new signed request; if absent retry the same business message with a new transport UUID. No account or message content in operational logs.

| POST path | Signed operation | Body | Result |
|---|---|---|---|
| /v1/messages | pacs.008 / pacs.002 / pacs.028 / pacs.004 | exact IsoEnvelope bytes | 202 admission, not settlement |
| /v1/requests/status | ipn.status | original request UUID (ASCII) | 202 queued, 200 immutable receipt, 404 absent |
| /v1/events | ipn.events | last event sequence (ASCII decimal, start 0) | ordered own events, nextCursor |
| /v1/delivery | ipn.delivery | transfer UUID (ASCII) | 200 original accepted envelope (base64) for receiver only, 404 absent/final/frozen |
| /v1/participants/resolve | ipn.directory | participant ID (ASCII) | routability boolean, no customer account lookup |

403 denies invalid auth/replay; 400 invalid input; 503 transient database failure. All replies JSON, no-store. Receipt history is not current state. To confirm a payment submit an authorized native pacs.028 inquiry with the original references. For delivery, use participant events as a durable cursor, pull by transfer ID, deduplicate persistently at the receiving institution by transfer ID, and submit an authoritative pacs.002 decision. Never credit twice on repeated delivery. A timeout is not a rejection. A freeze stops new delivery snapshots but cannot recall already delivered bytes; resolve in-flight transactions operationally.

## Dispatch
The existing immutable ingress inbox is the durable source. V016 leases eligible requests independently per participant. A crash or failure leaves a 15-second lease; another worker can retry. The existing processor atomically commits financial effects and immutable receipt, so duplicate processing cannot post twice. Completed requests are excluded. Unknown operations are never claimed. No translation is invoked. A participant that is no longer ACTIVE is not claimed; existing monetary governance controls still apply. No claim of distributed fairness, scale or exactly-once network delivery.

## Running on an isolated development database
Apply migrations, provision existing participant credentials, and use restricted IPN_DB credentials. Set IPN_ENV=development. Provide IPN_TLS_KEYSTORE and IPN_TLS_TRUSTSTORE (PKCS12 paths), IPN_TLS_KEY_PASSWORD and IPN_TLS_TRUST_PASSWORD via protected environment. Run com.elepay.ipn.NativeParticipantService PARTICIPANT PORT with the existing Java 25 runtime, JDBC dependency and schema resources on the classpath. Each participant uses its own port/process; use the existing operator sweep-overdue for timeout state maintenance. Never bind this directly to external networks.

## Limits
No production mode, bank approval, JWS, outbound application signatures or HSM proof. No account-name resolution, external settlement, delivered case/RTP flow, persistent client acknowledgement, external monitoring, dedicated per-bank database pool or measured isolation. JDK development HTTP listener has bounded workers but no proven absolute slow-client deadline or distributed quota. A caller must not treat the payload as an instruction after the payment is already final or rely on transport admission as confirmation. Independent financial, security and fault-injection review is required. Tests are integrated into existing disposable PostgreSQL and TLS verification programs; CI results must be checked before merge.
