# Java foundation verification

Verified with OpenJDK 25.0.3, PostgreSQL 18.7 and PostgreSQL JDBC 42.7.15 against a fresh loopback-only cluster, using the restricted app role. Compilation used `javac --release 25 -Xlint:all -Werror`.

Fifteen named checks passed: exact GHS arithmetic; transfer idempotency and tenant scope; one terminal outcome; holds retained across deadline; late definitive acceptance; concurrent duplicate and prefunding guards; concurrent terminal decisions; reciprocal transfers; resumable participant event order and visibility; atomic rollback when final-event insertion fails; database rejection of settlement without a matching journal; no orphan events on insufficient funds; protected-table privileges; and consistent reconciliation. A separate operator CLI audit passed. Production mode was rejected.

No claims are made for external HTTPS/ISO certification, HSM, availability or latency SLAs, live participants, or regulated deployment.


## Clearing load test (December 2026)

`scripts/run-load-test.sh <banks> <rounds> <per-round> <workers> <preparers>` runs `ClearingLoadTest` on a disposable local PostgreSQL. Each round signs, admits and independently authorizes payments and receiver acceptances up front (untimed), then times only the clearing work: reserve, then settle, per payment.

Run: 8 banks, 3 rounds of 300 payments, 8 workers, on a 2-core, 7 GB host with PostgreSQL 16.15 and OpenJDK 25.0.5 on the same machine.

| Configuration | Throughput | p50 | p95 | p99 |
| --- | --- | --- | --- | --- |
| New connection per operation (before) | 43 payments/s | 182 ms | 300 ms | 383 ms |
| HikariCP pool (after) | 157 payments/s (195/s warm) | 45 ms | 93 ms | 128 ms |

Both runs: zero failures, exact conservation, clean reconciliation. These figures show the relative effect of pooling. They are not capacity evidence: the database and the JVM share two cores, and gateways, TLS and replication are not in the path.
