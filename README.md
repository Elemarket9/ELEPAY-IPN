# ELEPAY IPN — national payment network engineering (Java 25)

**What this is:** a national payment network under active production engineering, with a database-enforced prefunded clearing core and explicit production-gated gateway, clearing, authority and finality roles. One Java 25 modular-monolith deployable, on PostgreSQL. **What this is not yet:** an operational or certified national network. Production HSM, bank interoperability, multi-site operation, measured capacity and regulatory acceptance require evidence. See the [ten-phase production programme](docs/PRODUCTION_PROGRAMME.md).

The long-term target is the switch described in [Target architecture & requirements](docs/BUILD-SPEC.md). That document opens with a **build status table** showing what exists and what does not; most of it is not built. The code layout and module rules are in [Architecture](docs/ARCHITECTURE.md). ISO 20022 is the sole supported financial messaging standard. ELEPAY-Core remains an independent merchant system and will be a client of a future, versioned IPN API; IPN has no access to Core's database, secrets or wallet.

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

The deliverable includes both development and explicitly production-gated participant HTTPS gateways and an operator CLI. The current wire profile is not bank-certified. Before any live use: an approved bank wire profile, HSM key custody, multi-site failover, a measured capacity proof, external security testing, bank onboarding and regulatory approval.

## Verify on a disposable test database

Requires Java 25, Maven and PostgreSQL server/client tools. Run:

```sh
mvn -B clean package
bash scripts/run-postgres.sh
```

To watch the real processes clear payments end to end over mTLS HTTPS, run `bash scripts/run-live-system.sh` after the build ([what it does](docs/VERIFICATION.md#live-system-check-december-2026)).

The build produces one deployable, `ipn-app/target/ipn-app.jar`; run it without arguments to list its process roles. Module layout and boundary rules: [Architecture](docs/ARCHITECTURE.md). Every tunable value and how to change it: [Configuration](docs/CONFIGURATION.md).

The script starts a temporary loopback-only PostgreSQL cluster with synthetic prefunds, runs settlement and failure-path tests as the restricted app role, independently reconciles the resulting journal and event streams, and destroys the test cluster. Do not use its test authentication, fixtures, or database configuration outside this test. The JDBC driver and JDK versions used for the baseline are in [Verification](docs/VERIFICATION.md).


Development camt.052/053 reporting: participant-scoped booked/available balances and bounded event-cursor statements, independently reconciled and XSD-validated. No external bank transport.

## Native interoperability increment

A development-only shared HTTPS participant gateway, native ISO 20022 inbox dispatcher and receiver pull delivery are available using native ISO 20022 only. See [native API](docs/NATIVE_PARTICIPANT_API.md). This is not a live or certified bank API. The retired legacy stack is not shipped.

V017 adds signed outbound development replies, routed confirmation of payee (destination participant resolves its own account), per-participant request quotas, configurable velocity controls and read-only liquidity indicators. See [native API contract](docs/NATIVE_PARTICIPANT_API.md). Live mode remains disabled.

## Development schema reset

The legacy protocol source, tests and schema are archived at branch `archive/iso8583-pre-removal` (879248a028787d5899a2fa11d00c58f143ac446b). The active migration baseline intentionally omits V011–V013 and replaces V014–V015 for new disposable databases. Do not apply it in place to a database initialized under the retired baseline. No deployed database was changed. Existing non-disposable data requires a reviewed migration/export and reconciliation before use; never reset it implicitly.
