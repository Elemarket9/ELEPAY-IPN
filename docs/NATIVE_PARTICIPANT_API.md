# Native participant interoperability (development v1)
One common native ISO 20022 financial messaging contract. Participants implement this contract, not their internal bank protocol. Native payment messages use existing version-pinned ISO 20022 BAH/document framing. Legacy financial message formats and translation are not supported.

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
The existing immutable ingress inbox is the durable source. V016 leases eligible requests independently per participant. A crash or failure leaves a 15-second lease; another worker can retry. The existing processor atomically commits financial effects and immutable receipt, so duplicate processing cannot post twice. Completed requests are excluded. Unknown operations are never claimed. Only the native message processor is invoked. A participant that is no longer ACTIVE is not claimed; existing monetary governance controls still apply. No claim of distributed fairness, scale or exactly-once network delivery.

## Running on an isolated development database
Apply migrations, provision existing participant credentials, and use restricted IPN_DB credentials. Set IPN_ENV=development. Provide IPN_TLS_KEYSTORE and IPN_TLS_TRUSTSTORE (PKCS12 paths), IPN_TLS_KEY_PASSWORD and IPN_TLS_TRUST_PASSWORD via protected environment. Run com.elepay.ipn.NativeParticipantService PARTICIPANT PORT with the existing Java 25 runtime, JDBC dependency and schema resources on the classpath. Each participant uses its own port/process; use the existing operator sweep-overdue for timeout state maintenance. Never bind this directly to external networks.

## Limits
No production mode, bank approval, certified JWS or HSM proof. V017 adds development signed replies and routed account-name confirmation; external settlement, delivered case/RTP flow, persistent client acknowledgement, external monitoring, dedicated per-bank database pool and measured isolation remain open. JDK development HTTP listener has bounded workers but no proven absolute slow-client deadline or distributed quota. A caller must not treat the payload as an instruction after the payment is already final or rely on transport admission as confirmation. Independent financial, security and fault-injection review is required. Tests are integrated into existing disposable PostgreSQL and TLS verification programs; CI results must be checked before merge.

## Payee confirmation, liquidity and response authentication (V017)

The destination participant resolves its own accounts. IPN does not maintain a copy of bank account records. Use new transport UUIDs for each signed operation. The requester must persist the original request UUID. Account confirmation is informational, not proof of payment or permission to debit.

| POST path | Signed operation | Body (ASCII) |
|---|---|---|
| /v1/cop/request | ipn.cop.request | destination participant ID, pipe, account identifier |
| /v1/cop/pending | ipn.cop.pending | 0 |
| /v1/cop/answer | ipn.cop.answer | lookup UUID, pipe, FOUND, pipe, base64 UTF-8 name; or UUID, pipe, NOT_FOUND, pipe, hyphen |
| /v1/cop/status | ipn.cop.status | original request UUID |
| /v1/liquidity | ipn.liquidity | 0 |

The lookup and its replay claim are atomic. Only the destination participant sees the pending request, and only the requester can read the answer; the answer expires five minutes after creation. A conflicting answer is rejected, not overwritten. Pending polling returns at most twenty oldest unanswered requests. Account data is retained in the private development database and immutable inbox; production encryption, retention, minimisation, anti-enumeration rules and customer consent are release blockers.

Every authenticated API result is signed with distinct outbound ML-DSA-65 and ECDSA keys. Response headers X-IPN-Response-Key, X-IPN-Response-Time, X-IPN-Response-PQ and X-IPN-Response-EC carry the proof. Verify both signatures against pre-provisioned trusted switch public keys using NativeResponseSigner.input, binding participant, request ID, operation, HTTP status, key ID, timestamp, exact body and development domain. Clients must validate freshness and correlate the outstanding request; unsigned errors are transport failures, never authoritative financial outcomes. The development service requires IPN_RESPONSE_PQ_PKCS8 and IPN_RESPONSE_EC_PKCS8 (protected DER private key files), and IPN_RESPONSE_KEY_ID. Use unique development keys, never participant signing keys; no physical HSM or certified JWS is claimed.

Owner-provisioned native_request_limits overrides 200 accepted requests per second and 20 confirmation-of-payee requests per minute. Local per-listener request caps and circuit breaker complement atomic database quotas across processes. Counters use fixed windows, not a sliding window; quota limits are development defaults. Owner-provisioned native_velocity_policy optionally limits gross admitted transfers per minute, including returns, with atomic rollback on rejection. This is deterministic risk control, not a trained model. Owner-provisioned native_liquidity_threshold exposes own available/reserved GHS, pending count and oldest pending time. It is not an external settlement or funding instruction.

No live settlement, account registry, bank contract, production-grade distributed isolation or model validation is implied.

## Separate gateway and clearing processes (V021)
Provision unique gateway login roles with membership only in ipn_gateway and a gateway_principals row for the matching participant. Configure CONNECTION LIMIT (e.g. 6 for four listener workers plus overhead), statement and idle-in-transaction timeouts at provisioning, unique passwords, and network policy. Gateway reads IPN_GATEWAY_DB_URL/USER/PASSWORD and never receives IPN_DB credentials. Launch NativeParticipantService PARTICIPANT PORT for the listener, and NativeClearingService PARTICIPANT separately inside the trusted clearing zone using IPN_DB credentials. Restrict response signing keys to that participant; do not reuse switch response keys between gateway processes. This supersedes the combined listener/dispatcher startup described above. Gateway roles have no direct table privileges. Only the database owner can provision bindings. No live use.

## Response key deployment (V023)
Owner provisions a gateway_response_keys public record with participant, bound login, key ID, ML-DSA-65 and ECDSA P-256 X.509 public encodings, valid_from/valid_until. Use distinct outbound pairs per login. For scheduled rotation provision a fresh ID and overlap window, distribute trusted public keys out of band, restart the gateway with new IPN_RESPONSE_KEY_ID, then retire the old key; no automatic key generation or distribution. Set IPN_RESPONSE_BACKEND=pkcs11, IPN_PKCS11_CONFIG, IPN_PKCS11_PIN, IPN_RESPONSE_PQ_ALIAS and IPN_RESPONSE_EC_ALIAS for explicit token mode. Missing token, unsupported algorithm or mismatched key stops startup, no downgrade. Development-only file mode requires IPN_RESPONSE_BACKEND=development-file and private regular POSIX files with owner-only read/write, using the existing PKCS8 variables. Use protected deployment secrets; the PIN environment variable remains a development configuration, not a production secrets manager. Client use NativeResponseSigner.verifyBound against trusted current participant-specific key metadata. Treat unsigned transport errors as ambiguous. This supersedes earlier single shared response-key examples.

## Independently verified payee mutations (V024)
Payee request and answer now return 202 QUEUED until the separate trusted worker re-verifies immutable ingress signatures. Poll /v1/cop/status with the original request UUID: QUEUED, DENIED or ACCEPTED for answer, and existing PENDING/FOUND/NOT_FOUND/EXPIRED for resolved lookup. A valid submission can later be denied; admission never guarantees lookup or answer. A forged gateway SQL claim cannot create a lookup or change a payee name. Rate limits remain at admission. Read-only scoped queries still trust the gateway's own identity.

## Independent settlement proof (V025)
POST /v1/finality, signed operation ipn.finality, body canonical transfer UUID. Returns 200 with keyId, evidenceBase64, pqBase64 and ecBase64, or 404 when absent/unpublished/nonsettled/revoked/foreign. Treat 404 as no proof yet, never rejection. Verify CoreFinality.verify using independently trusted core public keys, expected original transfer and payload digest; persist deduplication. The normal gateway response signature does not prove financial finality. Provision the ipn_finality group login (connection limit 1–8) and core_finality_keys record; launch CoreFinalityService separately using IPN_FINALITY_DB_URL/USER/PASSWORD, IPN_FINALITY_KEY_ID, IPN_FINALITY_BACKEND and separate development files or PKCS11 token configuration. PKCS11 PIN is read from IPN_FINALITY_PKCS11_PIN_FILE; gateway uses IPN_PKCS11_PIN_FILE, IPN_TLS_KEY_PASSWORD_FILE and IPN_TLS_TRUST_PASSWORD_FILE. Files must be owner-only, regular UTF-8 without trailing newline. The proof covers internal prefunded clearing only, not external settlement.
