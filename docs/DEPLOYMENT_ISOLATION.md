# Security phase 6: deployment isolation checklist (development only)

The software exposes explicit production entry points subject to environment and database checks. This is an acceptance checklist, not proof of a production deployment. Do not expose development loopback listeners directly to external institutions.

## Trust zones

| Zone | Allowed connections | Forbidden |
|---|---|---|
| Participant gateway (one OS identity/container per member) | own listener, scoped database login, own token or secret mount | clearing/attester credentials, other gateway files and tokens, administration |
| Clearing worker | internal database with restricted ipn_app login | public ingress and all private signing keys |
| Finality attester | database via dedicated ipn_finality login, its own HSM | public listener, direct ledger writes, other keys |
| Database | private listener, approved service identities only | public internet and participant SQL access |
| Operator | separately authenticated maker/checker/emergency functions | application credentials and shared operator sessions |

## Deployment acceptance gates

- Default-deny network policies; explicitly allow only required source/destination and ports. Prove negative connectivity tests from every gateway to other gateways, token services and operator endpoints.
- Unique OS identities, no shared writable volume, no container socket, no privileged containers. Read-only code and configuration, separate owner-only mounted credentials, disable core dumps and interactive access.
- Require authenticated encrypted database transport (verify-full TLS with trusted CA) whenever traffic crosses a host boundary. Bind database logins to permitted service network identities and limit connections.
- Use a trusted secrets manager to deliver mounted credential files; keep private keys nonexportable where supported. Test renewal, revocation and outage behavior. The application does not implement a secrets manager.
- Reserve CPU, memory, disk I/O, connection and transaction budgets per trust zone. Measure unrelated-bank throughput during malicious workload and partial outages; login caps alone do not isolate all shared database resources.
- Restrict the finality signer to committed records; client institutions independently pin the core key trust channel. Do not treat gateway-generated status as finality.
- Ship security logs to a separate authenticated collector with immutable retention and alerting. Redact payment payloads, account identifiers, credentials and keys.
- Incident drill: pause the affected institution, disable its gateway, revoke inbound and outbound credentials, isolate process/network, verify reservations and journal, provision fresh keys, approve recovery with independent operators.
- Independently exercise hardware token support for ML-DSA-65 and ECDSA, recovery, failover, performance, secret distribution and revocation. No certification or deployment proof exists until evidence is recorded.

These controls require environment-specific implementation and validation. Do not copy CI passwords or test authentication into a deployment.

## Security monitor zone (V026)
Run SecurityMonitorService separately with IPN_SECURITY_DB_URL/USER/PASSWORD; grant its dedicated login only ipn_security_monitor membership and connection limit 1–8. No public listener, private keys or ledger table privileges. Owner may opt in per member via security_policy. Poll security_incident_feed(participant,cursor) in an authorized collector and retain the cursor and anchor hash outside the database. Default alert-only. External durable log storage, alert delivery, network-level signals and measured response times must be tested in the deployed environment.

V027: provision an independent ipn_security_auditor login (connection limit 1–8), not the monitor identity. Launch SecurityAuditExport PARTICIPANT AFTER_SEQUENCE PREVIOUS_HASH using IPN_SECURITY_AUDIT_DB_URL/USER/PASSWORD. Initially use cursor 0 and 64 zero hex digits. A successful invocation yields up to 100 verified JSONL records. Persist externally and only then advance to the last sequence/hash. Poll incident feed separately. Do not treat stdout or a local file as WORM storage. Test collector outage, duplicate delivery, checkpoint mismatch, restore and tamper detection before production.

Phase 8: deploy FinancialRiskService with dedicated IPN_RISK_DB_URL/USER/PASSWORD and a login belonging only to ipn_risk_worker (connection limit 1–8). Separate analysts use ipn_risk_reader and risk_feed(participant,after_sequence). Restrict data export and retention. Risk worker is asynchronous and shadow-only; backlog, query cost and false positives must be measured. No shared keys or monetary control permissions.

V029: FinancialRiskService also samples liquidity and network cryptographic correlation. Analysts may use risk_liquidity_feed and risk_network_feed with their separate reader role. Store and review the observations under approved retention and access policy; no automatic freezes based on correlation or financial scores.

Phase 9: use the offline RecoveryCheckpoint tool with IPN_RECOVERY_DB_URL/USER/PASSWORD and a tightly controlled ipn_recovery_reader login. This reader can access sensitive public table contents, so provision only in a protected recovery environment. Quiesce all application writers, including gateways, risk and monitor workers, before capturing and dumping. Keep the digest and archive checksum independently protected. The test restores a logical dump into a distinct database in the same disposable cluster; it does not exercise physical replication or independent failure domains. External primary fencing, synchronous replication, WAL archive retention, backup encryption and immutable off-site retention still require deployment. See DISASTER_RECOVERY.md.

## Independent financial authority (V035)
Run IndependentAuthority on a separately administered host/VM, not merely a different container on the clearing or participant gateway host. Dedicated IPN_AUTHORITY_DB_URL/USER/PASSWORD; unique login with only ipn_authority, connection limit 1–8. No participant private keys, no financial procedure privileges, no direct table privileges, no administration. Runtime ipn_app cannot publish independent authorizations; gateway cannot publish them either. The independent verifier pulls admitted evidence directly from the DB and re-verifies both bank signatures before recording immutable typed authorization. Its authorization is not settlement. Gateway, authority, money worker, database, finality signer and operator zones must use distinct machine identities, secrets, network policies and administrators where feasible. The canonical internal test operations are disabled in the authority service entry point; CI enables them only in test fixtures. Do not allow bank private keys on IPN hosts.

## Privileged access acceptance gates (not deployed)
- Separate object-owner NOLOGIN role from all runtime and human identities; no permanent remote superuser login. Use a separate privileged-access broker with individual hardware-backed MFA, two distinct approvers, scoped change digest, expiry, one-time credentials and externally retained audit. A privileged PostgreSQL superuser can defeat any in-database control; enforce this outside PostgreSQL. No shared operator passwords.
- The deployment operator must demonstrate broker denial for missing/duplicate approvers, expired authorization, unapproved change, revoked credentials and attempts to connect directly. Record actual host separation and firewall/HBA tests; require TLS client identity and verify-full server verification, unique credentials and deny direct access outside allowed networks. The repository cannot attest these infrastructure facts without a deployment.

Run `psql -X -v ON_ERROR_STOP=1 -f scripts/check-deployment-roles.sql` against the isolated candidate database before any deployment acceptance. The read-only audit rejects LOGIN/privileged public object and SECURITY DEFINER owners, runtime inheritance of ownership, and authority/money procedure overlap. It deliberately fails against the disposable CI database. This does not prove external MFA, host identity or two-person approval; obtain separate broker and network evidence.

## Production phase 03 — exclusive identities and gateway resource budget

V053 requires gateway, financial authority, finality and witness identities to belong to only their designated service-role group among all IPN trust groups. The database rechecks membership on privileged calls, including calls on existing sessions. Clearing rejects conflicting groups at startup and health re-check. The production gateway shares the same isolated lifecycle as development: request deadlines are applied before HTTP initialization; health becomes available after the signer and listener start; pool, notification listener, gateway and health resources are closed on normal exit. Set gateway workers within the validated Settings range and reserve one additional connection for the notification listener. This does not establish cross-host fault isolation or throughput under attack; measure those in the deployed environment.
