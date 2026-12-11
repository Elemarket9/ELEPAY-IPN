# Production PostgreSQL HA (Patroni + etcd) for Kubernetes-Orchestrated ELEPAY IPN

ELEPAY IPN runs its Java process roles (`clearing`, `authority`, `gateway`, `finality`, `portal`, `platform-claims`, `sponsor-funding`, `witness`) as stateless Kubernetes Deployments (`deploy/k8s/`) backed by a **dedicated, externally fenced PostgreSQL HA cluster** managed by **Patroni + 3-node etcd**.

## Topology & Fencing Invariants

- **PostgreSQL + Patroni (2 data nodes + optional async DR replica):**
  - `pg-dc1` (Ghana DC-1) and `pg-dc2` (Ghana DC-2) run PostgreSQL 16+ under Patroni with `synchronous_mode: true`, `synchronous_mode_strict: true`, and `synchronous_node_count: 1`.
  - **RPO = 0:** Every acknowledged settlement commit is durably flushed to at least one synchronous standby before acknowledgement. If the synchronous standby disconnects, writes fail closed rather than silently degrading to asynchronous commits.
  - **Zero split-brain (`failsafe_mode: false` + `watchdog.mode: required`):** Patroni requires an active Linux kernel watchdog (`/dev/watchdog`). If the primary loses etcd quorum or hangs, the kernel hard-resets the host *before* the etcd leader TTL expires and *before* the standby can be promoted.
- **etcd Quorum (3 independent failure domains):**
  - `etcd-1` (DC-1), `etcd-2` (DC-2), and `etcd-3` (independent 3rd witness zone) enforce Raft consensus over strict mTLS. Neither DC-1 nor DC-2 alone can form a quorum during an inter-DC partition.
- **Encrypted PITR (`pgBackRest`):**
  - Continuous `archive_mode=on` WAL shipping to AES-256-encrypted immutable off-site storage (`pgbackrest.conf.template`).

## Connecting Kubernetes Java Workloads

Two supported production JDBC connection modes (both enforce `sslmode=verify-full` and `targetServerType=primary`):

1. **Direct multi-host JDBC (recommended for lowest hop latency):**
   ```text
   jdbc:postgresql://pg-dc1.ipn.internal:5432,pg-dc2.ipn.internal:5432/elepay_ipn?sslmode=verify-full&sslrootcert=/run/ipn/certs/db-ca.pem&targetServerType=primary&hostRecheckSeconds=2
   ```
   `Database.java` sets `hostRecheckSeconds` from `IPN_DB_HOST_RECHECK_SECONDS` (default `2`s), immediately evicts pooled connections on demotion/disconnect SQLSTATEs (`25006`, `57P01`–`57P03`, `08*`), and reconnects `DatabaseWakeups` with bounded exponential backoff (`IPN_NOTIFY_RECONNECT_MS` -> `IPN_NOTIFY_RECONNECT_MAX_MS`).
2. **Primary-only HAProxy VIP (`haproxy.cfg.template`):**
   - Polls Patroni `GET /primary` over mTLS and uses `on-marked-down shutdown-sessions` to immediately sever TCP connections to any demoted primary.

## Post-Failover Operator Verification

1. Confirm Patroni leader & sync standby health (`patronictl -c /etc/patroni/patroni.yml list`).
2. Run `governance-production recovery-begin <INCIDENT-TICKET>` to fence admissions while auditing.
3. Run fast shard-head verification (`recovery-checkpoint-production --fast`) or full offline checkpoint (`recovery-checkpoint-production`) from the restricted `ipn_recovery_reader` role and compare against the off-operator witness `WitnessHeadAttestation`.
4. Complete maker/checker `recovery-propose` + `recovery-approve`, followed by fresh maker/checker `propose-resume` + `approve`.
