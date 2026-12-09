# Architecture: modular monolith

ELEPAY IPN is **one deployable** (`ipn-app/target/ipn-app.jar`) built from a set of Maven modules. Each module has its own Java package, and the allowed dependencies between modules are declared in its build file, so the compiler enforces them. `ArchitectureChecks` keeps those build files in line with the table below.

One artifact is not one trust boundary. Each process role still runs as a separate process with its own database login: one gateway per participant, the clearing runtime, the independent authority, and so on. The modular monolith shares a codebase and a release; the database privileges from V034–V036 still separate what each process may do.

## Modules

| Module | Package | Responsibility | May depend on |
| --- | --- | --- | --- |
| `ipn-kernel` | `com.elepay.ipn.kernel` | Money, typed errors, hybrid signature verification, hardened XML, verified inbox, participant protocol rules, canonical transfer instruction, response signing, database settings | — |
| `ipn-iso20022` | `com.elepay.ipn.iso` | ISO 20022 message model: profile, envelope, account reports, customer security context; offline hash-pinned XSDs | kernel |
| `ipn-ledger` | `com.elepay.ipn.ledger` | Prefunded ledger: reserve, decide, expire, reconcile; clearing-side re-verification of the participant's signature; runtime isolation check | kernel |
| `ipn-clearing` | `com.elepay.ipn.clearing` | Clearing workflows and dispatch: ISO processing, status reports, recall cases, Request to Pay, customer review and CoP dispatch; the clearing process | kernel, iso20022, ledger |
| `ipn-proof` | `com.elepay.ipn.proof` | Payment binding: scheme-authority key attestations, revocation lists, witness-signed head attestations, settlement proofs, bank-side verifier, and participant client | kernel, iso20022 |
| `ipn-portal` | `com.elepay.ipn.portal` | Institutional portals, onboarding workflows, developer integration centre, and platform payout/status clients; isolated from the bank-side verifier and ledger | kernel, iso20022, proof |
| `ipn-claims` | `com.elepay.ipn.claims` | Claim-only intake, protected beneficiary identifiers, independent redemption evidence verification; no ledger access | kernel, proof |
| `ipn-witness` | `com.elepay.ipn.witness` | Outside witness: recomputes every balance from settlement-agent-signed funding and bank-signed settlements, alarms and pauses on anything unexplained; run by a party other than the IPN operator; must never reach the ledger | kernel, iso20022, proof |
| `ipn-gateway` | `com.elepay.ipn.gateway` | Per-participant HTTPS gateway: client certificates, signature admission, debit mandates, settlement proofs, rate limit, circuit breaker | kernel, iso20022, proof |
| `ipn-authority` | `com.elepay.ipn.authority` | Independent financial authority: verifies signed instructions and identity providers' signed Ghana Card results, and records authorization evidence | kernel, iso20022, proof |
| `ipn-finality` | `com.elepay.ipn.finality` | Independent core finality evidence | kernel |
| `ipn-monitoring` | `com.elepay.ipn.monitoring` | Security monitor, external audit feed, financial risk worker | kernel |
| `ipn-operations` | `com.elepay.ipn.operations` | Operator CLI (audit, overdue sweep), governance, recovery checkpoint | kernel, ledger |
| `ipn-schema` | — | PostgreSQL migrations | — |
| `ipn-app` | `com.elepay.ipn.app` | The deployable: one jar, one launcher (`Ipn`), every process role | all of the above |
| `ipn-verification` | `com.elepay.ipn.verification` | Integration, security and architecture checks (test sources only) | all of the above |

```mermaid
graph TD
  app[ipn-app] --> clearing & gateway & authority & finality & monitoring & operations
  clearing[ipn-clearing] --> ledger & iso
  operations[ipn-operations] --> ledger
  gateway[ipn-gateway] --> iso
  authority[ipn-authority] --> iso
  authority --> proof[ipn-proof]
  witness[ipn-witness] --> proof
  proof --> iso
  ledger[ipn-ledger] --> kernel
  iso[ipn-iso20022] --> kernel
  finality[ipn-finality] --> kernel
  monitoring[ipn-monitoring] --> kernel
  gateway --> kernel
  authority --> kernel
```

## Rules

1. **The gateway, the authority, finality, monitoring and the bank-side proof verifier cannot reach the ledger**, not even transitively. A compromise of any of them must not be able to call money code. This mirrors the database rule that only the clearing runtime may call the money functions.
2. **Only `ipn-clearing` and `ipn-operations` depend on `ipn-ledger`.** New money paths go through `JdbcClearingStore` and the V034+ database functions.
3. **The kernel depends on nothing in the project.** Keep it small: a type belongs there only when two or more modules that may not depend on each other both need it.
4. **No cycles.** Maven refuses them.
5. **No hard-coded operational values.** Tunables go in `Settings` or `ipn_settings`; wire limits in `ProtocolLimits`. See [Configuration](CONFIGURATION.md).
6. **Changing a boundary is a reviewed change.** Edit the module's build file, the table in `ArchitectureChecks`, and this document in the same pull request.

## Database ownership

The schema is shared: one PostgreSQL database. Ownership is enforced by database roles and `SECURITY DEFINER` functions, not by separate databases.

| Owner | Writes (through its own role and functions) |
| --- | --- |
| ledger (`ipn_app` via `ipn_reserve` / `ipn_decide` / `ipn_mark_overdue`) | transfers, positions, journal, chain head, participant event streams |
| gateway (each participant's gateway login) | replay claims, signed inbox, debit mandates |
| authority (`ipn_authority`) | financial authorizations |
| clearing (`ipn_app`) | ISO processing results, references, dispatch leases, review and CoP workflow state |
| finality, monitoring, risk | their own evidence, telemetry and risk tables |
| operator roles (`ipn_maker`, `ipn_checker`, `ipn_emergency`) | governance controls |

## Running

```sh
mvn -B clean package
java -jar ipn-app/target/ipn-app.jar                      # lists roles
IPN_ENV=development IPN_DB_URL=... IPN_DB_USER=ipn_app java -jar ipn-app/target/ipn-app.jar operator audit
```

Long-running roles use a bounded HikariCP pool (`Database.pooled`), sized at or below each login's connection limit; one-shot commands use a plain connection. Load test: `scripts/run-load-test.sh` (see [Verification](VERIFICATION.md)).

Roles: `gateway`, `clearing`, `authority`, `finality`, `security-monitor`, `audit-export`, `risk`, `operator`, `recovery-checkpoint`, and `scheme-authority` (for the scheme key custodian, not IPN operators). Every role is development-only and refuses to start otherwise.

## Adding a module

Create `ipn-<name>/pom.xml` with the parent and only the dependencies the table allows. Add the module to the parent `pom.xml`, to `ArchitectureChecks.ALLOWED`, and to the tables above. Wire a role into `Ipn` if it runs as its own process.

Claim-only restoration is described in [CLAIMABLE_GLOBAL_PAYOUTS.md](CLAIMABLE_GLOBAL_PAYOUTS.md). Intake has no ledger dependency and cannot mark funds available.

V073 adds clearing-only claim holds to the existing ledger and independent witness verification through the claims module (which itself cannot reach the ledger). No claim redemption or automatic routing is enabled.
