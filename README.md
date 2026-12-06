# ELEPAY IPN — Java 25 Phase 1 clearing foundation

Java 25 is the sole canonical application runtime. ISO 20022 is the sole supported financial messaging standard. This is the first Java increment of the [Phase 1 production-grade switch specification](docs/BUILD-SPEC.md). See the [Phase 1 implementation roadmap](docs/ROADMAP.md). Phase 1 is not complete. ELEPAY-Core remains an independent merchant system and will be a client of the future, versioned IPN API. IPN does not have access to Core's database, secrets, or wallet.

## What ships in this increment

- Exact GHS prefunding, reservation, settlement and rejection in PostgreSQL. Balances use `NUMERIC(20,4)` and Java `BigDecimal`. Replayed business references cannot reserve twice or change the intended transfer.
- Payload-bound idempotency, database-enforced daily admission quotas and independent usage reconciliation.
- Internal ML-DSA-65 + ECDSA P-256 hybrid verification and hardened XML/XSD parsing. See [security boundaries](docs/SECURITY.md); no bank authentication endpoint yet.
- Participant public-credential registry, irreversible revocation and atomic database replay claims (internal gate).
- ISO 20022 development credit/status/inquiry/return profile and non-financial cancellation/recall case intake with ten offline hash-pinned schemas verified against the supplied ISO archive packages and atomic processing receipts. See [ISO profile](docs/ISO20022_PROFILE.md).
- Tenant-scoped inquiry and definitive receiver decisions. A three-second deadline never releases reserved funds. The recovery job can mark the transfer pending inquiry; only a definitive decision changes the positions.
- An append-only, hash-chained ledger and ordered participant event streams. Transfer state, journal posting and confirmation commit together. A failed event write rolls the transaction back.
- An independent consistency audit, least-privilege application access, and a dedicated Java 25/PostgreSQL workflow.
- Funds authority (V034): the clearing runtime has no direct money writes. Money moves only through database functions, and only as an instruction the debited bank signed allows: its own gateway records a debit mandate, the clearing runtime re-verifies the signature, and the database refuses any debit without a matching mandate. See [security](docs/SECURITY.md#v034-funds-authority).

The deliverable is an internal Java/JDBC clearing engine and operator CLI, **not a bank-facing API**. The participant gateway, directory and Request to Pay are outstanding implementation work. A development-only loopback TLS 1.3 admission listener and atomic signed-message inbox are included; no live mode or settlement API. Next: implement the approved bank wire profile and durable inbox dispatch before wiring the clearing engine to it. HSM integration, participant isolation, multi-site failover, capacity proof and bank onboarding remain required before live use.

## Verify on a disposable test database

Requires Java 25, Maven and PostgreSQL server/client tools. Run:

```sh
mvn -B clean package dependency:copy-dependencies
PGJDBC_JAR="$PWD/target/dependency/postgresql-42.7.11.jar" bash scripts/run-postgres.sh
```

The script starts a temporary loopback-only PostgreSQL cluster with synthetic prefunds, runs settlement and failure-path tests as the restricted app role, independently reconciles the resulting journal and event streams, and destroys the test cluster. Do not use its test authentication, fixtures, or database configuration outside this test. The JDBC driver and JDK versions used for the baseline are in [Verification](docs/VERIFICATION.md).


Development camt.052/053 reporting: participant-scoped booked/available balances and bounded event-cursor statements, independently reconciled and XSD-validated. No external bank transport.

## Native interoperability increment

A development-only shared HTTPS participant gateway, native ISO 20022 inbox dispatcher and receiver pull delivery are available using native ISO 20022 only. See [native API](docs/NATIVE_PARTICIPANT_API.md). This is not a live or certified bank API. The retired legacy stack is not shipped.

V017 adds signed outbound development replies, routed confirmation of payee (destination participant resolves its own account), per-participant request quotas, configurable velocity controls and read-only liquidity indicators. See [native API contract](docs/NATIVE_PARTICIPANT_API.md). Live mode remains disabled.

## Development schema reset

The legacy protocol source, tests and schema are archived at branch `archive/iso8583-pre-removal` (879248a028787d5899a2fa11d00c58f143ac446b). The active migration baseline intentionally omits V011–V013 and replaces V014–V015 for new disposable databases. Do not apply it in place to a database initialized under the retired baseline. No deployed database was changed. Existing non-disposable data requires a reviewed migration/export and reconciliation before use; never reset it implicitly.
