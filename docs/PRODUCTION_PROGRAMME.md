# National production engineering programme

The target is a maintainable, independently auditable national payment network, not a demonstration. The existing development environment is for verification; it is never a production fallback. The modular monolith, exact GHS arithmetic, SQL-only funds movement, independent debit authority and participant-scoped gateway credentials are invariants.

A phase is not accepted merely because code exists. Record the commit, test evidence, reviewer, exceptions and infrastructure dependencies. Test thresholds and resource budgets belong in validated Settings or governed database policy, not scattered constants. Fixed protocol and safety invariants cannot be disabled by operational settings.

| Phase | Engineering scope | Acceptance evidence |
|---|---|---|
| 01 | Production configuration, secrets, startup, CI | Actual production startup rejection tests, JDBC policy tests, adversarial suite mandatory in CI, documented configuration and role privileges |
| 02 | Ledger and funds authority | Concurrent reserve/decide/replay, process death and ambiguous commit, no unauthorized balance changes, independent reconciliation |
| 03 | Institution isolation | Overprivilege and cross-participant tests, scoped freeze, per-bank workload budgets and measured unaffected-bank service |
| 04 | Cryptographic infrastructure | Versioned environment/scheme-bound signatures and key lifecycle, independent vectors, physical token and certificate rotation/outage evidence |
| 05 | Bank interoperability | Approved ISO 20022 wire/profile, participant onboarding, compatible contract and delivery/retry test suites |
| 06 | Fraud controls | Sender-authorized review, new-payee and velocity risk, identity evidence validation, privacy and false-positive tests |
| 07 | Performance | Reproducible concurrent workloads, saturation/latency evidence, contention analysis and no drift under overload |
| 08 | Human operations | Operator roles and maker-checker, incident/alert exercises, secure audit retention, handover and reviewed runbooks |
| 09 | Resilience and DR | External primary fencing, backup and restore, failover under load, measured acknowledged-data RPO and RTO |
| 10 | Production acceptance | Independent security assessment, participant integration acceptance, operational signoff and required regulatory authorization |

Phase 01 is active. No later phase is certified by this document. A live rollout requires real infrastructure and authorized institutional participation; CI and synthetic credentials alone are insufficient. Production operator actions still require review before their development-only guards are changed.
