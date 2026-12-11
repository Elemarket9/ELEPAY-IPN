# Phase 9 — disaster recovery acceptance plan

Production recovery tooling is explicit; infrastructure acceptance is outstanding. Never promote a restored copy while the old primary can accept writes.

## Planned backup
1. Quiesce ingress and workers; emergency operator calls recovery_begin to fence money movement. Drain and stop non-financial writers as well.
2. From the restricted offline recovery reader, run RecoveryCheckpoint; a successful invocation prints only the logical digest after ledger reconciliation.
3. With a separate backup operator take a PostgreSQL custom-format dump and independently hash it. Protect database role/ACL definitions, application artifacts, schema migrations, HSM configuration, independent external anchors and sequence/identity configuration. No plaintext private-key backups in the database archive.
4. Retain the archive encrypted in off-site immutable storage with separate access authority and tested key recovery. Persist the logical digest and archive checksum outside the failed trust zone.
5. Restore to an isolated instance with no participant connectivity. Validate archive checksum before restore, schema and role configuration, then run RecoveryCheckpoint with the expected digest. A mismatch is a hard stop.
6. Compare external acknowledged settlement evidence, queued inboxes, outstanding reservations and payment identifiers; reconcile before making the instance eligible for controlled promotion.

## Unplanned primary loss
Fence the old primary at infrastructure level before enabling a replacement. Use independent quorum and a single writer endpoint; a local advisory lock or epoch is not distributed consensus. Determine WAL replay position, replication lag and any gap in acknowledged external transactions. Never infer zero data loss from a consistent snapshot. Recover missing evidence from trusted independent sources or keep affected transactions unresolved.

On the isolated candidate, activate recovery_begin and perform independent review of externally verified recovery evidence. Record maker and checker approval with current epoch and anchor; the global freeze remains. After external primary fencing and independent operational acceptance, use a fresh normal global resume proposal and approval.

## Acceptance tests still required in real infrastructure
- Synchronous replication durability policy, failover under load, loss of primary, old-primary fencing and network partitions.
- Encrypted WAL/PITR and ransomware-resistant off-site storage, immutable retention, restored secrets and role/configuration verification.
- Restore of a real backup in an independent failure domain, recovery throughput, acknowledged-payment completeness, measured RPO and RTO.
- Independent recovery exercise with banks, settlement operator and external reconciliation.

CI proves logical restore equality and detects modified data only in a disposable cluster. It cannot establish multi-region availability or a production RPO/RTO guarantee.

## Production operator commands (V059)
All commands require the provisioned IPN_NETWORK_ID and production TLS/private credentials. Use an isolated candidate that has already been externally fenced and promoted to primary; never route normal clients to it during recovery. Production JDBC always selects primary servers and rejects standby preference. This does not distinguish two writable primaries: external quorum and fencing remain mandatory.

- Emergency: `governance-production recovery-begin INCIDENT-TICKET` (returns epoch, drains production admissions and fences money).
- Named recovery operator: `governance-production recovery-status` (epoch, recovery latch, global pause revision and journal root).
- Offline recovery reader: `recovery-checkpoint-production [--fast] [expected-digest]` using IPN_RECOVERY_DB credentials. Requires both the global pause and recovery latch. Default mode hashes every table row for planned offline backup verification; `--fast` computes an O(1) shard-head checkpoint over all 64 `journal_heads`, `chain_head`, `recovery_state.epoch`, `funding_instructions`, and `positions` conservation for rapid post-failover verification. Stop all non-financial writers and background workers before capture; new admissions are rejected during recovery, including status requests. Existing reservations are retained. Preserve the digest externally and verify it on an isolated restore before any governance changes to that snapshot.
- Maker: `governance-production recovery-propose EPOCH EXTERNAL-DIGEST`; checker independently verifies the external evidence and runs `governance-production recovery-approve EPOCH EXTERNAL-DIGEST`. The digest is a human-reviewed evidence reference, not automatic proof of external completeness.
- Verify status again: recovery latch clears but global pause remains. A fresh ordinary maker/checker resume is required. Keep ingress disconnected until the candidate is accepted. If any command outcome is ambiguous, inspect durable state before retrying; never reset an epoch blindly.

Parameterized production **Patroni + 3-node etcd + HAProxy + pgBackRest** templates (with `synchronous_mode_strict: true`, `failsafe_mode: false`, and kernel `watchdog: mode: required` STONITH fencing) live in `deploy/patroni/` for pairing with Kubernetes-orchestrated Java workloads (`deploy/k8s/`). Multi-host JDBC (`targetServerType=primary`, `IPN_DB_HOST_RECHECK_SECONDS`), immediate HikariCP eviction on failover SQLSTATEs (`25006`, `57P01`–`57P03`, `08*`), and exponential `DatabaseWakeups` reconnect backoff (`IPN_NOTIFY_RECONNECT_MAX_MS`) are built into `ipn-kernel`. Live multi-site RPO/RTO acceptance on real separately administered infrastructure remains required before production cutover.

## CI failover drill
`scripts/check-failover-drill.sh` runs on every CI build. It starts its own primary and synchronous standby, writes continuously, kills the primary and fences it by removing its container. It then promotes the standby and checks that every write the primary acknowledged is on the new primary. It prints the recovery time (`rto_ms`) and fails if any acknowledged write is lost or recovery exceeds `IPN_CI_FAILOVER_MAX_RTO_SECONDS` (default 300, the specification's 5-minute target). This proves the database mechanism (synchronous replication gives RPO 0 for acknowledged commits; promotion is fast) on one CI host only. It does not replace the real-infrastructure acceptance tests above: a separate failure domain, network partitions, an external quorum and fencing controller, and the switch's own recovery-begin, checkpoint and maker-checker resume on the promoted copy.
