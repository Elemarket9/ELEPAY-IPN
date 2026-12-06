# Working on ELEPAY IPN

## No hard-coded operational values
Humans must be able to maintain and tune this system without editing code. Do not write literals for anything an operator might need to change:

- **Process settings** (timeouts, pool sizes, worker counts, rate limits, poll intervals, batch sizes): add a key to `com.elepay.ipn.kernel.Settings` with a default, bounds and a description, then regenerate the table in `docs/CONFIGURATION.md` from `Settings.markdown()`.
- **Values used inside database functions**: add a row to `ipn_settings` in a new migration (with bounds and a description), and read it with `ipn_setting('key')`.
- **Wire-contract limits banks build against**: name them once in `com.elepay.ipn.kernel.ProtocolLimits`. Do not make them configurable.

`ConfigurationChecks` runs in CI and fails on new hard-coded timeouts, pool sizes or sleeps, or on documentation drift.

## Other rules
- Module boundaries are in `docs/ARCHITECTURE.md` and enforced by the build and `ArchitectureChecks`. The gateway, authority, finality and monitoring modules must never depend on the ledger.
- Money moves only through the V034+ database functions. Never grant the runtime role direct writes to money tables.
- Payment binding (V039): the bank-side verifier (`ipn-proof`) must trust only the pinned scheme authority and the banks' own signatures. Never add an IPN-held key, IPN database lookup or operator override to its trust path; `PaymentBindingChecks` attacks it as the database owner.
- Liquidity (V044): a participant's opening balance changes only through a settlement-agent-signed `FundingInstruction` applied with `ipn_apply_funding`. Never add another way to create balance; the witness (`ipn-witness`) must keep trusting only the pinned scheme authority and must never depend on the ledger.
- Personal data (V043): anything that stores personal data needs a retention setting and a path in the erase job.
- Keep the build status table at the top of `docs/BUILD-SPEC.md` true in the same pull request that changes what is built.
- Run `mvn -B clean package && bash scripts/run-postgres.sh` before opening a pull request.
