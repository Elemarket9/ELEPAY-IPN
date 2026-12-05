# ELEPAY IPN — Phase 1 settlement foundation

The [Phase 1 build specification](docs/BUILD-SPEC.md) defines the target production-grade switch. This repository starts with standalone clearing and settlement. It is not the completed Phase 1 release. The current implementation runs in an isolated development/test environment and deliberately refuses live mode. Its release, runtime, network, trust material and PostgreSQL cluster are separate from ELEPAY-Core.

## Included

- A PostgreSQL prefunded GHS clearing core with exact `NUMERIC(20,4)`, non-negative positions, atomic reserve/finalize/reject, UUID idempotency, receiver-only decisions and scoped status/inbox.
- A balanced debit/credit journal, serialized hash-chain append, database privilege boundaries and independent reconciliation of posted and reserved positions. A single journal record has both equal legs; restricted runtime privileges do not permit updates or deletes to journal entries. A hash chain is not an external trusted timestamp or protection against a fully privileged database owner.
- A three-second response deadline. A missing reply transitions to `PENDING_INQUIRY` and **retains** the hold. Only a definitive authenticated receiver decision settles or releases it. Receivers must not credit a customer based on their own `ACCP`; credit only after authoritative `SETTLED_FINAL` and use inquiry after a lost reply. There is no auto-release or manual force-release API.
- A durable participant event feed. The transfer state and its ordered events commit together; the settlement journal and final confirmation cannot diverge on an event-store failure. Participants resume from their last processed event sequence.
- Direct TLS 1.3 with client certificates, registry-fingerprint and URI-SAN matching, per-participant Ed25519 signatures, persistent nonce deduplication and rate/concurrency limits. Strict 64 KiB development XML intake. JSON replies expose development state rather than certified ISO 20022 response messages.
- Development alias lookup and portability with attestation, masked name, scoped expiring route tokens, and a lookup quota. Operator-provisioned verified merchant Request to Pay, bound once to an exact payer/merchant/amount on transfer creation. Extra routes and signature-triggered participant quarantine require independent keys. No end-user identity proofing is performed by this implementation; alias tokens are not wired into the transfer API.
- A rootless container recipe and independent GitHub Actions workflow, plus PostgreSQL and signed HTTPS integration tests.

## Start a disposable development instance

Requirements: Python 3.12+, local PostgreSQL 16+ client and server tools, no production credentials. Real verification here used PostgreSQL **18.7**.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install '.[test]'
bash tests/run-postgres.sh
```

That test script creates and tears down its own loopback-only cluster and isolated database. Local trust authentication is **only** for the disposable tests. For an interactive development run, create an empty `elepay_ipn_demo` database on your dedicated development cluster and a separate unprivileged `ipn_app` login. Set `IPN_DB_DSN` to the database's owner DSN for initialization, then switch to the runtime DSN before serving:

```sh
export IPN_MODE=development
# Set IPN_DB_DSN securely to the isolated database's owner DSN.
elepay-ipn init-db --demo --runtime-role ipn_app
# Change IPN_DB_DSN to the restricted ipn_app DSN, not the owner.
python -m ipn.demo_credentials local-keys
export IPN_CREDENTIALS=local-keys/credentials.json
export IPN_TLS_CERT=local-keys/server.pem IPN_TLS_KEY=local-keys/server.key IPN_TLS_CA=local-keys/ca.pem
elepay-ipn serve
```

`--demo` seeds three synthetic institutions and their opening positions. Bootstrap is intentionally one-shot and refuses a populated database. Inject two different random keys of at least 32 bytes (base64 `IPN_ALIAS_KEY_B64` / `IPN_ATTESTATION_KEY_B64`) only when using ancillary routes. The external development verifier must independently verify entitlement to an alias before signing an attestation; there is no issuer endpoint. See [architecture and rollout gates](docs/ARCHITECTURE.md), [Core comparison](docs/CORE-COMPARISON.md) and [development wire contract](docs/WIRE.md).

`elepay-ipn audit` checks the journal and positions. Run it with the restricted runtime DSN against the isolated database. No Docker execution, partner certification, multi-zone recovery, or load/SLA proof is claimed.
