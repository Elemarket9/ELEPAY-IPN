# Configuration

Operational values are configuration, not code. They fall into three groups, each with one home:

1. **Process settings** (Java): timeouts, pool sizes, worker counts, rate limits, poll intervals. Defined once in `com.elepay.ipn.kernel.Settings`, each with a default, hard bounds and a description. Override one with its environment variable. Every process validates all of them at startup and refuses to start if a value is not a whole number or is out of bounds, naming the variable.
2. **Database operating parameters**: values used inside database functions, stored in the `ipn_settings` table (V038). Change one without a migration; every change is recorded in `ipn_settings_history`.
3. **Protocol limits**: fixed parts of the participant wire contract in `com.elepay.ipn.kernel.ProtocolLimits`. These are deliberately not configurable, because banks build against them.

**Runtime mode.** `IPN_ENV` must be exactly `development` or `production`; anything else (including unset) refuses to start. Every role declares its mode through `Settings.requireMode(RuntimeMode...)`, the only code that reads `IPN_ENV`. `clearing-production`, `gateway-production`, `authority-production` and `finality-production` run only in production. Their development counterparts (`clearing`, `gateway`, `authority`, `finality`) and other roles retain their existing development guards. Production refuses to start if the environment contains a development-only component: a software key file (`IPN_*_PKCS8`), a response signer other than `pkcs11`, or a database URL without `sslmode=verify-full` (loopback included). The production gateway binds `IPN_GATEWAY_BIND` (a literal non-loopback, non-wildcard address and port, e.g. `10.20.0.7:8443`).

`ConfigurationChecks` (in CI) fails if this page drifts from the code, if bad values are accepted, or if a hard-coded timeout, pool size or sleep appears in main sources. When you add a tunable value, add it to `Settings` (or `ipn_settings`), then regenerate the table below from `Settings.markdown()`.

## 1. Process settings

Example: `IPN_GATEWAY_WORKERS=8 IPN_GATEWAY_REQUESTS_PER_SECOND=500 java -jar ipn-app/target/ipn-app.jar gateway BANK-A 8443`

| Environment variable | Default | Allowed | Meaning |
| --- | --- | --- | --- |
| `IPN_DB_CONNECT_TIMEOUT_SECONDS` | 5 | 1–60 | Seconds to wait when opening a database connection. |
| `IPN_DB_SOCKET_TIMEOUT_SECONDS` | 10 | 1–300 | Seconds a database read may block before the connection is dropped. |
| `IPN_DB_LOCK_TIMEOUT_MS` | 3000 | 100–60000 | Milliseconds a transaction waits for a row or advisory lock before failing (SET LOCAL lock_timeout). |
| `IPN_DB_STATEMENT_TIMEOUT_MS` | 5000 | 100–60000 | Milliseconds a single statement may run (SET LOCAL statement_timeout). |
| `IPN_MONITOR_LOCK_TIMEOUT_MS` | 2000 | 100–60000 | Lock timeout for the security monitor and risk worker, kept shorter so telemetry never queues behind payments. |
| `IPN_FINALITY_IDLE_IN_TRANSACTION_MS` | 10000 | 1000–600000 | Milliseconds a finality evidence transaction may sit idle before PostgreSQL ends its session, so a stalled signer never holds locks. |
| `IPN_RECOVERY_STATEMENT_TIMEOUT_MS` | 120000 | 1000–3600000 | Statement timeout for the recovery checkpoint, which reads whole tables. |
| `IPN_DB_POOL_CONNECTION_TIMEOUT_MS` | 5000 | 250–60000 | Milliseconds a worker waits for a free pooled database connection before failing. |
| `IPN_DB_POOL_VALIDATION_TIMEOUT_MS` | 2000 | 250–30000 | Milliseconds the pool allows for checking a connection is alive. Must be below DB_POOL_CONNECTION_TIMEOUT_MS. |
| `IPN_DB_POOL_IDLE_TIMEOUT_MS` | 120000 | 10000–3600000 | Milliseconds an unused pooled connection is kept before it is closed. Must be below DB_POOL_MAX_LIFETIME_MS. |
| `IPN_DB_POOL_MAX_LIFETIME_MS` | 600000 | 30000–7200000 | Milliseconds after which a pooled connection is replaced, so credential rotation and failover take effect. |
| `IPN_DB_POOL_KEEPALIVE_MS` | 60000 | 0–1800000 | Milliseconds between HikariCP keepalive probes on idle connections (0 disables; when non-zero must be >= 30000 and below DB_POOL_MAX_LIFETIME_MS). |
| `IPN_DB_POOL_MIN_IDLE` | 2 | 0–64 | Idle connections each pool keeps ready (capped at the pool size). |
| `IPN_POOL_CLEARING` | 16 | 1–64 | Connection pool size of the clearing runtime. |
| `IPN_POOL_AUTHORITY` | 4 | 1–8 | Connection pool size of the independent authority. Must not exceed its login connection limit (1 to 8). |
| `IPN_POOL_FINALITY` | 2 | 1–8 | Connection pool size of the finality service. Must not exceed its login connection limit. |
| `IPN_POOL_SECURITY_MONITOR` | 2 | 1–8 | Connection pool size of the security monitor. Must not exceed its login connection limit. |
| `IPN_POOL_RISK` | 2 | 1–8 | Connection pool size of the financial risk worker. Must not exceed its login connection limit. |
| `IPN_POOL_WITNESS` | 2 | 1–8 | Connection pool size of the off-operator witness. Must not exceed its login connection limit. |
| `IPN_POOL_CLAIM_WEBHOOK` | 2 | 1–8 | Connection pool size of the claim webhook delivery worker. Must not exceed its login connection limit. |
| `IPN_GATEWAY_WORKERS` | 4 | 1–31 | Worker threads per participant gateway; also its connection pool size. Reserve one additional login connection for notifications. |
| `IPN_GATEWAY_QUEUE` | 32 | 1–256 | Requests a participant gateway queues while all workers are busy; beyond this it refuses. |
| `IPN_GATEWAY_REQUESTS_PER_SECOND` | 200 | 1–10000 | Requests per second a participant gateway accepts before answering 429. |
| `IPN_GATEWAY_REQUEST_DEADLINE_SECONDS` | 10 | 1–120 | Seconds a bank may take to send one whole request (headers and body). Slower connections are closed, so slow senders cannot hold the gateway. |
| `IPN_GATEWAY_RESPONSE_DEADLINE_SECONDS` | 30 | 2–300 | Seconds from a request's arrival to its response being sent. Must exceed GATEWAY_WAIT_MAX_SECONDS so long polls are not cut off. |
| `IPN_GATEWAY_IDLE_SECONDS` | 30 | 1–600 | Seconds an idle keep-alive connection to a participant gateway stays open. |
| `IPN_GATEWAY_MAX_HEADERS` | 64 | 16–200 | Most request headers a participant gateway accepts in one request. |
| `IPN_GATEWAY_WAIT_MAX_SECONDS` | 20 | 0–25 | Longest a gateway holds a /v1/cop/pending or /v1/cop/status call open waiting for news (the caller asks for up to this). 0 turns waiting off. |
| `IPN_GATEWAY_WAITERS` | 2 | 0–31 | Calls one participant gateway may hold open waiting at once. Must be below GATEWAY_WORKERS so waiting never starves other requests; beyond it, calls answer at once. |
| `IPN_NOTIFY_RECHECK_MS` | 1000 | 50–5000 | Milliseconds a waiting call or idle worker re-checks the database if no notification arrives. Must stay below DB_SOCKET_TIMEOUT_SECONDS. |
| `IPN_NOTIFY_RECONNECT_MS` | 2000 | 100–60000 | Milliseconds before a notification listener reconnects after losing its database connection. |
| `IPN_CIRCUIT_FAILURES` | 3 | 1–100 | Consecutive database failures that open a gateway's or ingress listener's circuit breaker. |
| `IPN_CIRCUIT_OPEN_MS` | 5000 | 100–600000 | Milliseconds an open circuit breaker refuses work before trying again. |
| `IPN_INGRESS_READ_TIMEOUT_MS` | 3000 | 100–60000 | Milliseconds the development ingress listener waits for each read. |
| `IPN_INGRESS_CONNECTION_DEADLINE_MS` | 5000 | 500–60000 | Milliseconds the development ingress listener allows for a whole connection. |
| `IPN_AUTHORITY_POLL_MS` | 250 | 10–60000 | Longest the independent authority waits between passes when idle; admitted financial messages wake it at once (V062). |
| `IPN_AUTHORITY_VERIFY_THREADS` | 3 | 1–7 | Threads the independent authority uses to verify admitted messages in parallel. Must be below IPN_POOL_AUTHORITY (one connection fetches work). |
| `IPN_CLEARING_PRODUCTION_WORKERS` | 4 | 1–61 | Parallel production payment dispatch workers per institution; reserve pool connections for control, deadline and health work. |
| `IPN_CLEARING_METRICS_WINDOW_SECONDS` | 300 | 10–3600 | Recent durable receipt telemetry window, in seconds. |
| `IPN_CLEARING_POLL_MS` | 2000 | 10–60000 | Fallback only: longest a clearing worker waits when no wake-up arrives. Payments, reviews, status inquiries and name enquiries wake it at once (V042, V062, V063), so a short poll mostly costs idle queries: about 2,000/s with 100 banks at 250 ms. |
| `IPN_CLEARING_SWEEP_MS` | 250 | 50–60000 | How often each clearing worker moves payments past their receiver deadline to PENDING_INQUIRY. Independent of the fallback poll. |
| `IPN_LIQUIDITY_ALERT_CHECK_MS` | 1000 | 100–60000 | How often each clearing worker checks its own bank's available balance against its low-liquidity floor and records a LOW or RECOVERED alert for the bank (V066). The floor itself is the database setting liquidity_alert_utilisation_percent. |
| `IPN_CLEARING_PAYMENT_BATCH` | 32 | 1–1000 | Payment messages a clearing worker processes per pass. |
| `IPN_CLEARING_REVIEW_BATCH` | 16 | 1–1000 | Customer review messages a clearing worker processes per pass. |
| `IPN_CLEARING_COP_BATCH` | 16 | 1–1000 | Confirmation-of-payee messages a clearing worker processes per pass. |
| `IPN_FINALITY_POLL_MS` | 250 | 10–60000 | Milliseconds between finality evidence passes. |
| `IPN_FINALITY_BATCH` | 16 | 1–1000 | Finality evidence items signed per pass. |
| `IPN_SECURITY_MONITOR_POLL_MS` | 1000 | 100–60000 | Milliseconds between security monitor evaluations. |
| `IPN_RISK_BATCH` | 16 | 1–1000 | Risk evaluations per institution in a single pass. |
| `IPN_RISK_LOG_SCORE` | 70 | 0–100 | Minimum shadow risk score to log for operator review; does not authorize financial action. |
| `IPN_RISK_POLL_MS` | 1000 | 100–60000 | Milliseconds between financial risk worker passes. |
| `IPN_WITNESS_POLL_MS` | 1000 | 100–60000 | Milliseconds between witness passes. Each pass re-reads funding, verifies new ledger entries and compares every balance. |
| `IPN_WITNESS_JOURNAL_BATCH` | 500 | 1–10000 | Ledger entries the witness reads per query while catching up. |
| `IPN_WITNESS_VERIFY_THREADS` | 4 | 1–64 | Threads the witness uses to check settlement proof signatures in parallel. Results are applied in ledger order. |
| `IPN_HEALTH_PORT` | 0 | 0–65535 | Port for the role's GET /health endpoint (loopback, or IPN_HEALTH_BIND). 0 disables it. |
| `IPN_HEALTH_QUEUE` | 16 | 1–256 | Maximum queued health and metrics requests per process; overload is refused. |
| `IPN_HEALTH_CACHE_MS` | 1000 | 0–60000 | Milliseconds a health result is reused, so frequent probes cannot load the database. |
| `IPN_OVERDUE_SWEEP_BATCH` | 100 | 1–1000 | Transfers moved to pending inquiry per sending bank per pass of the operator overdue sweep. |
| `IPN_OVERDUE_SWEEP_PASSES` | 10 | 1–1000 | Passes over the sending banks in one run of the operator overdue sweep. Each pass gives every bank with overdue work one batch, so one bank's backlog cannot starve the others. |
| `IPN_PROOF_MAX_AGE_SECONDS` | 86400 | 60–31536000 | Maximum age in seconds of a signed settlement proof accepted by the bank-side verifier against its own clock. |
| `IPN_CURRENCY_MINOR_UNITS` | 2 | 0–4 | Decimal minor units of the domestic settlement currency for ISO 8583 and ISO 20022 formatting. |
| `IPN_RECONCILIATION_FETCH_SIZE` | 1000 | 100–50000 | JDBC fetch size for streaming ledger reconciliation queries. |
| `IPN_WITNESS_CLAIM_EVIDENCE_MAX_AGE_SECONDS` | 900 | 60–86400 | Maximum age in seconds of claim evidence accepted by the witness. |
| `IPN_WITNESS_CRL_RELOAD_SECONDS` | 300 | 10–86400 | Seconds between periodic key revocation list reloads in the witness. |
| `IPN_TELEMETRY_MAX_SOURCES` | 64 | 1–1024 | Maximum telemetry scrape targets configured for network telemetry collection. |
| `IPN_TELEMETRY_TIMEOUT_MS` | 3000 | 100–60000 | Milliseconds to wait when scraping one telemetry endpoint. |
| `IPN_TELEMETRY_MAX_SCRAPE_BYTES` | 262144 | 4096–16777216 | Maximum response bytes read from a single telemetry scrape. |
| `IPN_TELEMETRY_MAX_HEALTH_BYTES` | 16384 | 1024–1048576 | Maximum response bytes read from a single /health endpoint probe. |
| `IPN_DURABLE_TELEMETRY_MAX_ROWS` | 1000 | 10–100000 | Maximum durable telemetry rows queried or published per pass. |
| `IPN_DURABLE_TELEMETRY_INTERVAL_MS` | 60000 | 1000–3600000 | Milliseconds between durable telemetry publication passes. |
| `IPN_CLAIM_PLATFORM_MAX_BATCH_ITEMS` | 100 | 1–1000 | Maximum items accepted in one platform claim batch. |
| `IPN_PLATFORM_WORKERS` | 4 | 1–32 | Worker threads and connection pool size for the platform claim service. |
| `IPN_SPONSOR_WORKERS` | 4 | 1–32 | Worker threads and connection pool size for the sponsor funding service. |
| `IPN_CLAIM_GATEWAY_BATCH` | 32 | 1–1000 | Claim gateway submissions processed per pass. |
| `IPN_CLAIM_GATEWAY_POLL_MS` | 500 | 50–60000 | Milliseconds between claim gateway worker passes. |
| `IPN_CLAIM_FX_BATCH` | 32 | 1–1000 | Platform FX claim items processed per pass. |
| `IPN_CLAIM_FX_POLL_MS` | 500 | 50–60000 | Milliseconds between platform FX worker passes. |
| `IPN_CLAIM_FX_TIMEOUT_SECONDS` | 15 | 1–120 | Seconds to wait for an FX partner HTTP call. |
| `IPN_WEBHOOK_LEASE_SECONDS` | 30 | 5–600 | Seconds a claim webhook worker holds a delivery lease. |
| `IPN_WEBHOOK_TIMEOUT_SECONDS` | 10 | 1–120 | Seconds to wait for a claim webhook HTTP delivery. |
| `IPN_WEBHOOK_RETRY_BASE_SECONDS` | 5 | 1–3600 | Initial backoff in seconds before retrying a failed webhook delivery. |
| `IPN_WEBHOOK_RETRY_MAX_SECONDS` | 3600 | 10–86400 | Maximum backoff cap in seconds for failed webhook deliveries. |
| `IPN_HTTP_SHUTDOWN_DRAIN_SECONDS` | 5 | 1–120 | Seconds an HTTP service waits for in-flight requests to finish on shutdown. |
| `IPN_ISO_MAX_SKEW_SECONDS` | 300 | 30–3600 | Maximum timestamp skew in seconds accepted on ISO 20022 and ISO 8583 messages. |
| `IPN_RTP_MAX_EXPIRY_HOURS` | 168 | 1–8760 | Maximum Request-to-Pay (pain.013) expiry horizon in hours. |
| `IPN_REVIEW_CONFIRMATION_MAX_AGE_SECONDS` | 300 | 10–3600 | Maximum age in seconds of a customer review confirmation. |
| `IPN_EVENT_PAGE_LIMIT` | 100 | 1–1000 | Maximum rows returned per event feed page query. |
| `IPN_AUDIT_PAGE_LIMIT` | 100 | 1–1000 | Maximum rows returned per security audit or incident feed page query. |
| `IPN_REPORT_MAX_ENTRIES` | 1000 | 10–100000 | Maximum entries included in account or portal reports. |
| `IPN_PORTAL_AUTH_CACHE_TTL_SECONDS` | 60 | 0–3600 | Seconds a verified portal credential is cached in memory (0 disables caching). |
| `IPN_PORTAL_AUTH_CACHE_MAX_ENTRIES` | 1024 | 16–65536 | Maximum verified staff credential entries cached in memory by PortalService. |
| `IPN_PORTAL_MAX_REPLY_BYTES` | 2097152 | 4096–16777216 | Maximum HTTP reply size in bytes read by PortalService. |
| `IPN_PORTAL_REQUEST_TIMEOUT_SECONDS` | 15 | 1–120 | Seconds the portal waits on backend or connector requests. |
| `IPN_ONBOARDING_CHALLENGE_TTL_DAYS` | 7 | 1–90 | Validity period in days of an onboarding key-possession challenge. |
| `IPN_ONBOARDING_KEY_MAX_VALIDITY_DAYS` | 365 | 1–3650 | Maximum validity window in days for newly onboarded participant keys. |
| `IPN_STATISTICS_MAX_PERIOD_DAYS` | 366 | 1–3660 | Maximum date range in days accepted for published statistics queries. |
| `IPN_CLIENT_MAX_REPLY_BYTES` | 1048576 | 4096–16777216 | Maximum HTTP reply size in bytes read by ParticipantClient. |
| `IPN_CLIENT_MAX_TIMEOUT_SECONDS` | 30 | 1–300 | Maximum HTTP request timeout in seconds for ParticipantClient. |
| `IPN_EVIDENCE_MAX_PAYLOAD_BYTES` | 262144 | 4096–16777216 | Maximum payload size in bytes for signed evidence publications. |
| `IPN_VERIFIED_INBOX_KEY_CACHE_SIZE` | 4096 | 0–65536 | Maximum decoded public keys cached in memory by VerifiedInbox (0 disables caching). |
| `IPN_DB_HOST_RECHECK_SECONDS` | 2 | 1–60 | Seconds pgJDBC caches a PostgreSQL host's primary/standby status before re-checking during multi-host failover. |
| `IPN_NOTIFY_RECONNECT_MAX_MS` | 30000 | 1000–300000 | Maximum exponential backoff in milliseconds before a notification listener reconnects after repeated database failures. |
| `IPN_SETTLEMENT_CURRENCY` | `GHS` | ISO 4217 alpha-3 (`^[A-Z]{3}$`) | Domestic settlement currency code. |
| `IPN_CURRENCY_NUMERIC_CODE` | `936` | ISO 4217 numeric-3 (`^[0-9]{3}$`) | Domestic settlement currency numeric code for ISO 8583 DE 49. |
| `IPN_SETTLEMENT_TIMEZONE` | `Africa/Accra` | Valid IANA ZoneId | IANA timezone used for settlement business-day and ISO timestamp formatting. |
| `IPN_ISO_BIZ_SVC` | `elepay.ipn.dev.v1` | ISO 20022 Max35Text (no `.dev.` in production) | ISO 20022 Business Application Header BizSvc identifier; must be explicitly set and non-dev in production. |
| `IPN_IDENTITY_ID_PATTERN` | `GHA-?([0-9]{9})-?([0-9])` | Valid regex, 1–256 chars | Regular expression used to parse and validate national identity numbers. |
| `IPN_IDENTITY_SCHEME_LABEL` | `National ID` | Printable ASCII, 1–64 chars | Human-readable display label for the national identity scheme. |
| `IPN_IDENTITY_DOCUMENT_TYPES` | `GHANA_CARD,NON_CITIZEN_CARD,REFUGEE_ID_CARD` | Comma-separated uppercase tokens | Comma-separated list of accepted identity document type codes. |
| `IPN_IDENTITY_VERIFICATION_METHODS` | `NIA_IVSP_BIOMETRIC,IN_PERSON_NIA_BIOMETRIC,IN_PERSON_NATIONAL_ID_BIOMETRIC` | Comma-separated uppercase tokens | Comma-separated list of accepted identity verification method codes. |
| `IPN_PARTICIPANT_CERT_URN_PREFIX` | `urn:elepay:participant:` | URN prefix ending with `:` | URI SAN prefix required on participant mutual-TLS client certificates. |

Pool sizes must not exceed the connection limit of the role's database login. `GatewayIsolation` refuses to start a gateway whose login allows fewer connections than `IPN_GATEWAY_WORKERS`.

Database connection details stay in the existing per-role variables (`IPN_DB_URL`, `IPN_DB_USER`, `IPN_DB_PASSWORD`, `IPN_GATEWAY_DB_*`, `IPN_AUTHORITY_DB_*`, …). Secrets are read from files by `SecretFiles`, never from this table.

## 2. Database operating parameters (`ipn_settings`)

| Key | Default | Allowed | Meaning |
| --- | --- | --- | --- |
| `payee_response_deadline_seconds` | 3 | 1–60 | Time the receiving bank has to answer before a transfer moves to PENDING_INQUIRY. Funds stay reserved either way. |
| `debit_mandate_window_seconds` | 120 | 10–900 | How long a bank's signed debit instruction stays usable after admission. Older instructions fail as `instruction_expired`. |
| `dispatch_lease_seconds` | 15 | 1–300 | How long a worker holds a queued message before another worker may retry it (clearing, customer review, CoP). |
| `dispatch_claim_max_batch` | 64 | 1–256 | Maximum pending payment messages claimed in a single batched native dispatch call (V103). |
| `event_projection_batch_size` | 256 | 1–4096 | Maximum staged participant transfer events projected into `participant_event` per bounded projection pass (V109). |
| `authority_batch_size` | 64 | 1–1000 | How many unverified messages the independent authority takes per poll. |
| `authority_claim_lease_seconds` | 15 | 1–600 | How long an independent authority process holds the messages it took from the queue (V063). A crashed process's messages are taken again after this; a failed verification releases them at once. |
| `name_enquiry_ttl_seconds` | 300 | 30–3600 | How long a name enquiry stays answerable by the receiving institution (V040). |
| `name_enquiry_per_minute_default` | 20 | 1–1000 | Name enquiries one institution may send per minute without its own row in `native_request_limits`. |
| `request_per_second_default` | 200 | 1–10000 | Signed requests one institution may send per second without its own row in `native_request_limits`. |
| `name_confirmation_window_seconds` | 600 | 60–86400 | How long a confirmed account name may back a payment to that account. |
| `name_enquiry_harvest_window_seconds` | 3600 | 300–86400 | Look-back window for spotting name harvesting (V042). |
| `name_enquiry_harvest_not_found` | 15 | 3–100000 | NOT_FOUND answers in the window at which a sending institution is suspected of guessing account numbers. |
| `name_enquiry_harvest_ratio_percent` | 40 | 1–100 | Share of NOT_FOUND among its answers in the window that must also be reached. |
| `name_enquiry_block_seconds` | 900 | 60–86400 | How long a suspected harvester may not send name enquiries. Lift early: `UPDATE name_enquiry_suspensions SET lifted_at=now(), lifted_by=session_user WHERE participant='X' AND lifted_at IS NULL`. |
| `name_enquiry_retention_seconds` | 2592000 | 172800–315360000 | How long a looked-up account name and number are kept (30 days by default) before `operator erase-personal-data` removes them (V043). |
| `personal_data_erase_batch` | 500 | 1–100000 | Name enquiries erased per call of the erase job. |
| `witness_auto_pause` | 1 | 0–1 | 1: a participant whose balance the witness cannot explain from signed evidence is paused at once (V044). |
| `branch_identity_attestation_required` | 1 | 0–1 | 1: a BRANCH payment needs an attested identity provider's signed Ghana Card match for that exact payment (V045). |
| `branch_verification_max_age_seconds` | 300 | 60–1800 | Oldest a branch identity verification may be when the payment is processed. |
| `branch_verification_clock_skew_seconds` | 30 | 0–300 | How far in the future a verification time may be. |
| `branch_identity_retention_seconds` | 157680000 | 2592000–315360000 | How long the card holder pseudonym on a branch payment is kept for holder checks (5 years; set with compliance). |
| `customer_large_amount_default` | 5000 GHS | 1–100000000 | Large-payment alert threshold when the sending bank has no own policy row. |
| `customer_new_payee_amount_default` | 1000 GHS | 1–100000000 | New-payee alert threshold when the sending bank has no own policy. |
| `customer_new_payee_hours_default` | 24 | 1–720 | Hours a payee counts as new when the sending bank has no own policy. |
| `customer_flood_count_default` | 5 | 2–1000 | Incoming payments to one account in the window that raise a flood alert (receiving bank default). |
| `customer_flood_window_seconds_default` | 60 | 10–600 | Flood detection window (receiving bank default). |
| `customer_flood_amount_default` | 10000 GHS | 1–100000000 | Incoming total in the window that raises a flood alert (receiving bank default). |
| `journal_shards` | 16 | 1–64 | Hash-chained journal shards new settlements are spread over by transfer ID; each has its own head (V048). Lowering it only stops new entries on the higher shards. |
| `dispatch_max_attempts` | 20 | 1–1000 | Times the clearing worker takes a message before giving it a final `processing_failed` result (V046). |
| `name_confirmation_required` | 1 | 0–1 | 1: a credit is refused (`payee_name_not_confirmed`) unless the sending bank confirmed that account's name with the receiving institution first. 0 is for development fixtures only. |
| `liquidity_burn_window_seconds` | 900 | 60–86400 | Rolling window in seconds over which net outflow burn rate is measured for predictive liquidity forecasting (V104). |
| `liquidity_advisory_runway_seconds` | 3600 | 300–86400 | Projected runway in seconds below which an ADVISORY predictive liquidity alert is raised (V104). |
| `liquidity_warning_runway_seconds` | 1800 | 120–43200 | Projected runway in seconds below which a WARNING predictive liquidity alert is raised (V104). |
| `liquidity_critical_runway_seconds` | 600 | 60–14400 | Projected runway in seconds below which a CRITICAL predictive liquidity alert is raised (V104). |
| `liquidity_advisory_utilisation_percent` | 65 | 1–98 | Utilisation percentage of funded opening balance that triggers an ADVISORY liquidity alert (V104). |
| `liquidity_critical_utilisation_percent` | 90 | 2–99 | Utilisation percentage of funded opening balance that triggers a CRITICAL liquidity alert (V104). |
| `liquidity_alert_cooldown_seconds` | 60 | 0–3600 | Minimum cooldown in seconds before de-escalating a predictive liquidity alert severity; escalations fire immediately (V104). |
| `liquidity_webhook_lease_seconds` | 30 | 5–600 | Default lease duration in seconds for real-time liquidity alert webhook delivery workers (V104). |
| `liquidity_webhook_max_retry_seconds` | 86400 | 60–604800 | Maximum backoff retry delay in seconds accepted by `liquidity_outbox_nack` (V108). |
| `dispute_sla_seconds` | 86400 | 60–2592000 | Default SLA response deadline in seconds for non-fraud interbank recall/dispute cases (V105). |
| `dispute_fraud_sla_seconds` | 14400 | 60–604800 | Accelerated SLA response deadline in seconds for fraud (FRAD) recall/dispute cases (V105). |
| `dispute_evidence_retention_seconds` | 157680000 | 2592000–315360000 | Retention period in seconds for dispute evidence reference notes before erasure (V105, Act 843). |
| `dispute_overdue_sweep_batch` | 100 | 1–1000 | Maximum overdue interbank recall/dispute cases escalated per sweep pass (V105). |
| `dispute_max_evidence_items` | 50 | 1–1000 | Maximum hash-bound evidence items permitted per interbank dispute case (V105). |
| `fraud_mark_ttl_seconds` | 7776000 | 3600–31536000 | Validity TTL in seconds for an active interbank fraud mark before automatic expiry (V106). |
| `fraud_mark_corroboration_threshold` | 2 | 2–10 | Distinct reporting institutions required to promote an account indicator from ADVISORY to CORROBORATED (V106). |
| `fraud_mark_submit_per_hour_limit` | 100 | 1–10000 | Maximum interbank fraud marks one institution may submit per hour (V106). |
| `fraud_mark_query_per_minute_limit` | 60 | 1–10000 | Maximum interbank fraud-mark lookups one institution may perform per minute (V106 anti-harvesting). |
| `fraud_mark_retraction_guard_percent` | 25 | 5–100 | Retraction percentage above which a reporting institution is downgraded to ADVISORY-only until reviewed (V106 false-accusation safeguard). |
| `fraud_mark_retraction_min_sample` | 4 | 1–1000 | Minimum total fraud marks filed by a reporting institution before the retraction/dispute guard ratio downgrades it (V108). |
| `indirect_default_per_transfer_ghs` | 10000 GHS | 1–100000000 | Default per-transfer limit for newly registered indirect institutions (V107). |
| `indirect_default_daily_limit_ghs` | 1000000 GHS | 1–1000000000 | Default daily limit for newly registered indirect institutions (V107). |
| `sponsor_default_aggregate_exposure_ghs` | 5000000 GHS | 1–1000000000 | Default aggregate daily indirect-participant exposure cap per direct sponsor when no custom policy is set (V107). |
| `liquidity_alert_utilisation_percent` | 75 | 1–99 | Warn a bank when this share of its funded opening balance is in use (reserved or paid out). With 75, a bank funded with 1,000 GHS is warned below 250 GHS available. The owner-set absolute minimum in native_liquidity_threshold applies too; the higher floor wins. |
| `scheme_fee_fixed_ghs` | 0 | 0–100 | Fixed scheme fee accrued to the sending bank for each settled payment. 0 until the rulebook sets the tariff. A billing record only; balances are not debited. |
| `scheme_fee_basis_points` | 0 | 0–100 | Scheme fee rate on each settled payment's amount, in hundredths of a percent, added to the fixed fee. 0 until the rulebook sets the tariff. |
| `scheme_fee_cap_ghs` | 0 | 0–10000 | Upper limit on the fee for one payment; 0 means no cap. |
| `claim_signature_freshness_seconds` | 30 | 5–300 | Maximum freshness window in seconds for signed claim attestations and funding requests (V099). |
| `event_page_limit` | 100 | 1–1000 | Maximum rows returned per gateway/risk event feed page (V099). |
| `audit_page_limit` | 100 | 1–1000 | Maximum rows returned per security audit or incident feed page (V099). |
| `witness_settlement_statement_window` | 31 | 1–366 | Maximum settlement statements returned by `witness_settlement_statements()` (V099). |
| `claim_platform_max_batch_items` | 100 | 1–1000 | Maximum items accepted in one platform claim batch (V099). |

Text/network profile parameters (`ipn_text_settings`, V099, audited in `ipn_text_settings_history`):

| Key | Default | Pattern | Meaning |
| --- | --- | --- | --- |
| `settlement_currency` | `GHS` | `^[A-Z]{3}$` | Domestic ISO 4217 settlement currency used by finality evidence, journal hashing, risk evaluation, and FX route guards. |
| `review_verification_methods` | `REGISTERED_CONTACT_CALLBACK,IN_PERSON_NIA_BIOMETRIC,TRUSTED_DEVICE_CONFIRMATION,IN_PERSON_NATIONAL_ID_BIOMETRIC` | Comma-separated uppercase tokens | Accepted verification methods for customer review approval (`apply_customer_review`). |
| `settlement_timezone` | `Africa/Accra` | `^[A-Za-z0-9_/+.-]{1,64}$` | IANA settlement business-day time zone used for daily indirect-participant and sponsor exposure caps (V107). |

To change one, as the database owner:

```sql
UPDATE ipn_settings SET value = 5 WHERE key = 'payee_response_deadline_seconds';
SELECT * FROM ipn_settings_history ORDER BY sequence DESC LIMIT 5;   -- who changed what, when
```

The database refuses values outside the bounds, and refuses changes to a setting's bounds or unit (those change only by migration). Settings cannot be deleted. Per-bank limits (`participants.daily_limit`, `participants.per_transfer`) and risk and customer-alert thresholds were already data in their own tables, and stay there.

**Still fixed in SQL** (security freshness windows and retention). These remain literals in their migrations for now, because each sits inside a large security function that would have to be copied whole to change. Move them to `ipn_settings` when those functions are next revised: gateway claim freshness (10 s, V019/V021/V022), customer review freshness (5 min, V032/V033), governance approval window (15 min, V014/V030), evidence retention (90 days, V023/V025), risk observation windows (V028/V029). CoP expiry and rate defaults moved to `ipn_settings` in V040.

## 3. Protocol limits (fixed)

| Limit | Value | Why fixed |
| --- | --- | --- |
| `MAX_MESSAGE_BYTES` | 65,536 | Largest signed body and ISO 20022 document; banks size their clients to it |
| `MAX_COMMAND_BYTES` | 1,024 | Largest non-ISO participant command body |
| `MAX_SIGNATURE_SKEW` | 30 s | Clock difference accepted on signed messages and responses; a security parameter |
| `ML_DSA_65_SIGNATURE_BYTES` | 3,309 | FIPS 204 signature size |
| ECDSA signature bounds | 8–72 bytes | DER-encoded P-256 |
| `MAX_SETTLEMENT_PROOF_BYTES` | 1,048,576 | Largest settlement proof a bank-side verifier accepts |
| `MAX_ATTESTATION_CHARS` | 16,384 | Largest scheme-authority key attestation (also a database check) |

Changing one is a protocol change: a new profile version, notice to banks and recertification.

Production finality additionally requires `IPN_FINALITY_BACKEND=pkcs11`, registered token keys and a successful key-possession check. Production role entry points do not establish hardware certification, real deployment readiness or production evidence-domain separation. The configured health port also exposes `GET /metrics` (process-local request counts and latency buckets, not ledger totals); bind on a private interface only.

Production health and metrics may bind only loopback, RFC1918 IPv4 or RFC4193 unique-local IPv6 literals (never wildcard or public addresses). Every configured `IPN_*_PASSWORD_FILE` and `IPN_*_PIN_FILE` must refer to a regular, owner-readable file with POSIX permissions `0400` or `0600`, not a symlink. Software private-key environment variables (`IPN_*_PKCS8`, even empty) and development-file backends are rejected; remove them from production environments. Network ACLs still must restrict access to the health port.

### Production JDBC configuration

Use `<PREFIX>_URL`, `<PREFIX>_USER` and, for password authentication, `<PREFIX>_PASSWORD_FILE` (0400/0600 regular file). Plain `<PREFIX>_PASSWORD` is development-only. Production URL query parameters are restricted to `sslmode=verify-full`, `sslrootcert`, `sslcert`, `sslkey`, `targetServerType` and `ApplicationName`. Duplicate properties, custom SSL factories, custom hostname verifiers, URL credentials, session options and service-file indirection are refused. Configure the trusted CA explicitly for deployment. JDBC necessarily retains a password string in its data source for reconnection; do not grant heap-dump access to untrusted operators.

### Production cryptographic network identity (V054)
Before onboarding any participant or key, migrate a **fresh** database and, as its restricted schema owner during an approved provisioning ceremony, insert the agreed network identifier into `ipn_network_identity(network_id)`. Configure `IPN_NETWORK_ID` to exactly that value in every production process and external signing/verification tool. No production default is supplied. The database identity is immutable and cannot be installed on a database containing participants, funds, transfers or finality keys. Do not copy development keys or data into production. Production signing inputs carry this identifier; historical development inputs remain unchanged. Production PKCS#11 configuration files must be private regular files. Physical token attestation, supported ML-DSA mechanisms, certificate/key rotation exercises and separately provisioned scheme trust anchors remain deployment requirements.

### Fraud review and branch identity (V056)
Production independent authority requires the pinned scheme trust anchor (`IPN_AUTHORITY_ANCHOR_KEY_ID`, `IPN_AUTHORITY_ANCHOR_PQ`, `IPN_AUTHORITY_ANCHOR_EC`) before opening its database pool. Customer observations now reference the exact independent debit authorization. Historical observations remain unchanged. Concurrent branch instructions from the same payer serialize identity checks; a conflicting pending holder creates a mandatory sending-bank review, even before the first transfer settles. The database setting `customer_review_max_age_seconds` governs review admission and confirmation freshness (default 300, validated range 10–900 seconds). It does not waive sender-only approval or the signed payment digest. Configure thresholds with participating institutions; no live NIA integration or identity-provider certification is claimed.

Phase 07: clearing and independent authority immediately drain successful work rather than sleeping after every nonempty batch; failures/idle polls retain the configured backoff. Health requests use a bounded queue. Authority batch size remains governed by `authority_batch_size`; its scheduling interleaves institutions by queue rank. A benchmark is not production acceptance: the disposable clearing-only harness must settle every requested payment, conserve funds and reconcile, and does not measure bank gateways or HSM throughput.

Production governance uses `IPN_GOVERNANCE_DB_URL`, `IPN_GOVERNANCE_DB_USER` and a private `IPN_GOVERNANCE_DB_PASSWORD_FILE`; the role is assigned by the database, not a CLI flag. `governance_approval_seconds` (60–900 seconds; default 900) is a governed setting for new proposals. See GOVERNANCE.md for operator commands.

Production JDBC selects `targetServerType=primary` when omitted and refuses any other value, including standby preference. This is a local primary check, not split-brain protection. Recovery checkpoint and governance commands are documented in DISASTER_RECOVERY.md. The recovery database name is deployment configuration, not an authorization check; network identity and exclusive reader credentials are required.

### Production dispatch and metrics (V060)
Set IPN_CLEARING_PRODUCTION_WORKERS (default 4, range 1–61) and IPN_POOL_CLEARING large enough to cover these workers plus three pooled control/deadline/health slots. The notification listener uses one additional physical connection. Multiple processes sharing a database login require an operator-reviewed aggregate connection budget. A production clearing process must configure IPN_HEALTH_PORT. IPN_CLEARING_METRICS_WINDOW_SECONDS (default 300, 10–3600) controls durable receipt-window gauges (completed, failed and admission-to-result latency buckets by operation). These are rolling gauges, not cumulative counters, and do not measure settlement latency. Scrape via the private health endpoint and retain externally. Production dispatch retries unexpected infrastructure failures instead of synthesizing a final error at the attempt threshold; investigate recurring failures. Every pooled connection verifies the network ID on creation. The production worker CI drill uses a disposable TLS database and synthetic bank signatures, not live bank/HSM/replica infrastructure.

### Worker restart integrity (V061)
Clearing, independent authority and finality validate all 64 journal shard tails at startup and readiness. Authority skips committed immutable evidence and serializes re-verification by request. Finality serializes candidate/publication per signing key and derives outstanding work from committed journal rows. The CI production-network drill includes actual clearing and authority processes, and a finality database-role publication rollback/retry test with synthetic signatures; this does not exercise a PKCS#11 signer process. The sustained workload reports end-to-end client-observed settlement latency (including intentional overdue waits), sampled lock-waiting backends and sampled clearing pool utilization; these are not exact lock-wait durations or full gateway/HSM capacity. Development rejects explicit production network identity and token backend configuration; TLS alone is not a production identifier because remote development databases must also use authenticated TLS.

Production financial writes through the direct ledger Java API require explicit runtime mode, production preflight and matching database identity, including bound transactions. Runtime isolation checks the protected authority, funding, ingress, recovery and participant state relations for direct write privileges. Gateway certificate registry prechecks validate database network identity. TLS alone is not a production marker: development must be able to test verified TLS without being trusted by a provisioned production database.

Production CI capacity evidence separates deliberately overdue payments from normal payments and reports both p99 cohorts plus admission-to-hold and decision-to-settlement latency. PostgreSQL lock samples report observed wait age from pg_locks.waitstart, not cumulative lock time; unsampled waits are not measured. The manual Java verification workflow accepts a 30–300 second workload and 2–6 synthetic clients. No benchmark result is a production capacity guarantee.

`claim_redemption_max_age_seconds` (default 300, range 10–900 seconds): maximum age of both independently signed identity and ownership proofs; capped by claim and key expiry. Used only for claim redemption authorization.

`claim_institution_identity_verification` (default 1, range 0–1): 1 accepts a claim identity check signed by a bank or EMI under its own NIA identity-verification credential (`claim_ivsp_keys.operated_by`), for lookups and redemptions into that same institution only; 0 accepts only independent identity providers. Takes effect on the next lookup or redemption.

`claim_gateway_lease_seconds` (default 30, range 5–600 seconds): how long a claim gateway authority process holds partner submissions it took from the queue. A submission that hit a temporary failure (database, recovery fence, pause, worker role) is retried after this; it is never released early, so a failing submission cannot hold up the queue.

`claim_submission_retention_seconds` (default 2592000 = 30 days, range 1 day–10 years): signed claim lookup and redemption bodies carry the protected Ghana Card identity tag; `erase-personal-data` clears them after this once their outcome is recorded. Outcomes and the request trail stay.

`claim-gateway-production` PRIVATE_CONFIG: `anchor.key.id`, `anchor.pq.file`, `anchor.ec.file`, `page.size` (1–100), `poll.millis` (100–60000). Uses only `IPN_AUTHORITY_DB` credentials.

`claim_fx_markup_bps`: default 50 basis points, range 0–10000; deducted from gross GHS. `claim_fx_quote_lifetime_seconds`: default 120 seconds, range 10–900, capped by signed partner expiry and key validity. Approved FX routes and source currency scale are provisioned independently; no default provider or currency rates.
