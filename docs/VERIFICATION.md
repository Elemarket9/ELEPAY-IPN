# Java foundation verification

Verified with OpenJDK 25.0.3, PostgreSQL 18.7 and PostgreSQL JDBC 42.7.11 against a fresh loopback-only cluster, using the restricted app role. Compilation used `javac --release 25 -Xlint:all -Werror`.

Fifteen named checks passed: exact GHS arithmetic; transfer idempotency and tenant scope; one terminal outcome; holds retained across deadline; late definitive acceptance; concurrent duplicate and prefunding guards; concurrent terminal decisions; reciprocal transfers; resumable participant event order and visibility; atomic rollback when final-event insertion fails; database rejection of settlement without a matching journal; no orphan events on insufficient funds; protected-table privileges; and consistent reconciliation. A separate operator CLI audit passed. Production mode was rejected.

No claims are made for external HTTPS/ISO certification, HSM, availability or latency SLAs, live participants, or regulated deployment.


V016 funds authority, verified with OpenJDK 25.0.5 and PostgreSQL 16.15 using the same script: all suites passed, plus `FundsAuthorityChecks`, which runs as an attacker holding the runtime credential and then the gateway credential and shows that neither can move funds without the participant's signature.
