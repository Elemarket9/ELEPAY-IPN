package com.elepay.ipn.kernel;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.ZoneId;
import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Every operational setting of the Java processes, in one place. Each has a default, hard bounds and a
 * description, and can be overridden with an environment variable (the name shown in {@link #env()}).
 * Invalid values fail at startup, not at first use. docs/CONFIGURATION.md is generated from this table by
 * {@link #markdown()} and a check keeps the two identical.
 *
 * Add new tunable values here instead of writing literals in the code. Database operating parameters live
 * in the ipn_settings table (V038); fixed wire-contract limits live in {@link ProtocolLimits}.
 */
public final class Settings {
    private Settings() {}

    private static final Pattern ISO_4217_ALPHA = Pattern.compile("^[A-Z]{3}$");
    private static final Pattern ISO_4217_NUMERIC = Pattern.compile("^[0-9]{3}$");
    private static final Pattern ISO_BIZ_SVC_PATTERN = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,34}$");
    private static final Pattern PRINTABLE_ASCII_64 = Pattern.compile("^[ -~]{1,64}$");
    private static final Pattern UPPER_TOKEN = Pattern.compile("^[A-Z][A-Z0-9_]{1,63}$");
    private static final Pattern URN_PREFIX_PATTERN = Pattern.compile("^urn:[a-z0-9][a-z0-9-]{0,31}:[a-z0-9][a-z0-9:_-]{0,63}:$");

    public enum Key {
        DB_CONNECT_TIMEOUT_SECONDS(5, 1, 60, "Seconds to wait when opening a database connection."),
        DB_SOCKET_TIMEOUT_SECONDS(10, 1, 300, "Seconds a database read may block before the connection is dropped."),
        DB_LOCK_TIMEOUT_MS(3000, 100, 60000, "Milliseconds a transaction waits for a row or advisory lock before failing (SET LOCAL lock_timeout)."),
        DB_STATEMENT_TIMEOUT_MS(5000, 100, 60000, "Milliseconds a single statement may run (SET LOCAL statement_timeout)."),
        MONITOR_LOCK_TIMEOUT_MS(2000, 100, 60000, "Lock timeout for the security monitor and risk worker, kept shorter so telemetry never queues behind payments."),
        FINALITY_IDLE_IN_TRANSACTION_MS(10000, 1000, 600000, "Milliseconds a finality evidence transaction may sit idle before PostgreSQL ends its session, so a stalled signer never holds locks."),
        RECOVERY_STATEMENT_TIMEOUT_MS(120000, 1000, 3600000, "Statement timeout for the recovery checkpoint, which reads whole tables."),
        DB_POOL_CONNECTION_TIMEOUT_MS(5000, 250, 60000, "Milliseconds a worker waits for a free pooled database connection before failing."),
        DB_POOL_VALIDATION_TIMEOUT_MS(2000, 250, 30000, "Milliseconds the pool allows for checking a connection is alive. Must be below DB_POOL_CONNECTION_TIMEOUT_MS."),
        DB_POOL_IDLE_TIMEOUT_MS(120000, 10000, 3600000, "Milliseconds an unused pooled connection is kept before it is closed. Must be below DB_POOL_MAX_LIFETIME_MS."),
        DB_POOL_MAX_LIFETIME_MS(600000, 30000, 7200000, "Milliseconds after which a pooled connection is replaced, so credential rotation and failover take effect."),
        DB_POOL_KEEPALIVE_MS(60000, 0, 1800000, "Milliseconds between HikariCP keepalive probes on idle connections (0 disables; when non-zero must be >= 30000 and below DB_POOL_MAX_LIFETIME_MS)."),
        DB_POOL_MIN_IDLE(2, 0, 64, "Idle connections each pool keeps ready (capped at the pool size)."),
        POOL_CLEARING(16, 1, 64, "Connection pool size of the clearing runtime."),
        POOL_AUTHORITY(4, 1, 8, "Connection pool size of the independent authority. Must not exceed its login connection limit (1 to 8)."),
        POOL_FINALITY(2, 1, 8, "Connection pool size of the finality service. Must not exceed its login connection limit."),
        POOL_SECURITY_MONITOR(2, 1, 8, "Connection pool size of the security monitor. Must not exceed its login connection limit."),
        POOL_RISK(2, 1, 8, "Connection pool size of the financial risk worker. Must not exceed its login connection limit."),
        POOL_WITNESS(2, 1, 8, "Connection pool size of the off-operator witness. Must not exceed its login connection limit."),
        POOL_CLAIM_WEBHOOK(2, 1, 8, "Connection pool size of the claim webhook delivery worker. Must not exceed its login connection limit."),
        GATEWAY_WORKERS(4, 1, 31, "Worker threads per participant gateway; also its connection pool size. Reserve one additional login connection for notifications."),
        GATEWAY_QUEUE(32, 1, 256, "Requests a participant gateway queues while all workers are busy; beyond this it refuses."),
        GATEWAY_REQUESTS_PER_SECOND(200, 1, 10000, "Requests per second a participant gateway accepts before answering 429."),
        GATEWAY_REQUEST_DEADLINE_SECONDS(10, 1, 120, "Seconds a bank may take to send one whole request (headers and body). Slower connections are closed, so slow senders cannot hold the gateway."),
        GATEWAY_RESPONSE_DEADLINE_SECONDS(30, 2, 300, "Seconds from a request's arrival to its response being sent. Must exceed GATEWAY_WAIT_MAX_SECONDS so long polls are not cut off."),
        GATEWAY_IDLE_SECONDS(30, 1, 600, "Seconds an idle keep-alive connection to a participant gateway stays open."),
        GATEWAY_MAX_HEADERS(64, 16, 200, "Most request headers a participant gateway accepts in one request."),
        GATEWAY_WAIT_MAX_SECONDS(20, 0, 25, "Longest a gateway holds a /v1/cop/pending or /v1/cop/status call open waiting for news (the caller asks for up to this). 0 turns waiting off."),
        GATEWAY_WAITERS(2, 0, 31, "Calls one participant gateway may hold open waiting at once. Must be below GATEWAY_WORKERS so waiting never starves other requests; beyond it, calls answer at once."),
        NOTIFY_RECHECK_MS(1000, 50, 5000, "Milliseconds a waiting call or idle worker re-checks the database if no notification arrives. Must stay below DB_SOCKET_TIMEOUT_SECONDS."),
        NOTIFY_RECONNECT_MS(2000, 100, 60000, "Milliseconds before a notification listener reconnects after losing its database connection."),
        CIRCUIT_FAILURES(3, 1, 100, "Consecutive database failures that open a gateway's or ingress listener's circuit breaker."),
        CIRCUIT_OPEN_MS(5000, 100, 600000, "Milliseconds an open circuit breaker refuses work before trying again."),
        INGRESS_READ_TIMEOUT_MS(3000, 100, 60000, "Milliseconds the development ingress listener waits for each read."),
        INGRESS_CONNECTION_DEADLINE_MS(5000, 500, 60000, "Milliseconds the development ingress listener allows for a whole connection."),
        AUTHORITY_POLL_MS(250, 10, 60000, "Longest the independent authority waits between passes when idle; admitted financial messages wake it at once (V062)."),
        AUTHORITY_VERIFY_THREADS(3, 1, 7, "Threads the independent authority uses to verify admitted messages in parallel. Must be below IPN_POOL_AUTHORITY (one connection fetches work)."),
        CLEARING_PRODUCTION_WORKERS(4, 1, 61, "Parallel production payment dispatch workers per institution; reserve pool connections for control, deadline and health work."),
        CLEARING_METRICS_WINDOW_SECONDS(300, 10, 3600, "Recent durable receipt telemetry window, in seconds."),
        CLEARING_POLL_MS(2000, 10, 60000, "Fallback only: longest a clearing worker waits when no wake-up arrives. Payments, reviews, status inquiries and name enquiries wake it at once (V042, V062, V063), so a short poll mostly costs idle queries: about 2,000/s with 100 banks at 250 ms."),
        CLEARING_SWEEP_MS(250, 50, 60000, "How often each clearing worker moves payments past their receiver deadline to PENDING_INQUIRY. Independent of the fallback poll."),
        LIQUIDITY_ALERT_CHECK_MS(1000, 100, 60000, "How often each clearing worker checks its own bank's available balance against its low-liquidity floor and records a LOW or RECOVERED alert for the bank (V066). The floor itself is the database setting liquidity_alert_utilisation_percent."),
        CLEARING_PAYMENT_BATCH(32, 1, 1000, "Payment messages a clearing worker processes per pass."),
        CLEARING_REVIEW_BATCH(16, 1, 1000, "Customer review messages a clearing worker processes per pass."),
        CLEARING_COP_BATCH(16, 1, 1000, "Confirmation-of-payee messages a clearing worker processes per pass."),
        FINALITY_POLL_MS(250, 10, 60000, "Milliseconds between finality evidence passes."),
        FINALITY_BATCH(16, 1, 1000, "Finality evidence items signed per pass."),
        SECURITY_MONITOR_POLL_MS(1000, 100, 60000, "Milliseconds between security monitor evaluations."),
        RISK_BATCH(16, 1, 1000, "Risk evaluations per institution in a single pass."),
        RISK_LOG_SCORE(70, 0, 100, "Minimum shadow risk score to log for operator review; does not authorize financial action."),
        RISK_POLL_MS(1000, 100, 60000, "Milliseconds between financial risk worker passes."),
        WITNESS_POLL_MS(1000, 100, 60000, "Milliseconds between witness passes. Each pass re-reads funding, verifies new ledger entries and compares every balance."),
        WITNESS_JOURNAL_BATCH(500, 1, 10000, "Ledger entries the witness reads per query while catching up."),
        WITNESS_VERIFY_THREADS(4, 1, 64, "Threads the witness uses to check settlement proof signatures in parallel. Results are applied in ledger order."),
        HEALTH_PORT(0, 0, 65535, "Port for the role's GET /health endpoint (loopback, or IPN_HEALTH_BIND). 0 disables it."),
        HEALTH_QUEUE(16, 1, 256, "Maximum queued health and metrics requests per process; overload is refused."),
        HEALTH_CACHE_MS(1000, 0, 60000, "Milliseconds a health result is reused, so frequent probes cannot load the database."),
        OVERDUE_SWEEP_BATCH(100, 1, 1000, "Transfers moved to pending inquiry per sending bank per pass of the operator overdue sweep."),
        OVERDUE_SWEEP_PASSES(10, 1, 1000, "Passes over the sending banks in one run of the operator overdue sweep. Each pass gives every bank with overdue work one batch, so one bank's backlog cannot starve the others."),
        PROOF_MAX_AGE_SECONDS(86400, 60, 31536000, "Maximum age in seconds of a signed settlement proof accepted by the bank-side verifier against its own clock."),
        CURRENCY_MINOR_UNITS(2, 0, 4, "Decimal minor units of the domestic settlement currency for ISO 8583 and ISO 20022 formatting."),
        RECONCILIATION_FETCH_SIZE(1000, 100, 50000, "JDBC fetch size for streaming ledger reconciliation queries."),
        WITNESS_CLAIM_EVIDENCE_MAX_AGE_SECONDS(900, 60, 86400, "Maximum age in seconds of claim evidence accepted by the witness."),
        WITNESS_CRL_RELOAD_SECONDS(300, 10, 86400, "Seconds between periodic key revocation list reloads in the witness."),
        TELEMETRY_MAX_SOURCES(64, 1, 1024, "Maximum telemetry scrape targets configured for network telemetry collection."),
        TELEMETRY_TIMEOUT_MS(3000, 100, 60000, "Milliseconds to wait when scraping one telemetry endpoint."),
        TELEMETRY_MAX_SCRAPE_BYTES(262144, 4096, 16777216, "Maximum response bytes read from a single telemetry scrape."),
        TELEMETRY_MAX_HEALTH_BYTES(16384, 1024, 1048576, "Maximum response bytes read from a single /health endpoint probe."),
        DURABLE_TELEMETRY_MAX_ROWS(1000, 10, 100000, "Maximum durable telemetry rows queried or published per pass."),
        DURABLE_TELEMETRY_INTERVAL_MS(60000, 1000, 3600000, "Milliseconds between durable telemetry publication passes."),
        CLAIM_PLATFORM_MAX_BATCH_ITEMS(100, 1, 1000, "Maximum items accepted in one platform claim batch."),
        PLATFORM_WORKERS(4, 1, 32, "Worker threads and connection pool size for the platform claim service."),
        SPONSOR_WORKERS(4, 1, 32, "Worker threads and connection pool size for the sponsor funding service."),
        CLAIM_GATEWAY_BATCH(32, 1, 1000, "Claim gateway submissions processed per pass."),
        CLAIM_GATEWAY_POLL_MS(500, 50, 60000, "Milliseconds between claim gateway worker passes."),
        CLAIM_FX_BATCH(32, 1, 1000, "Platform FX claim items processed per pass."),
        CLAIM_FX_POLL_MS(500, 50, 60000, "Milliseconds between platform FX worker passes."),
        CLAIM_FX_TIMEOUT_SECONDS(15, 1, 120, "Seconds to wait for an FX partner HTTP call."),
        WEBHOOK_LEASE_SECONDS(30, 5, 600, "Seconds a claim webhook worker holds a delivery lease."),
        WEBHOOK_TIMEOUT_SECONDS(10, 1, 120, "Seconds to wait for a claim webhook HTTP delivery."),
        WEBHOOK_RETRY_BASE_SECONDS(5, 1, 3600, "Initial backoff in seconds before retrying a failed webhook delivery."),
        WEBHOOK_RETRY_MAX_SECONDS(3600, 10, 86400, "Maximum backoff cap in seconds for failed webhook deliveries."),
        HTTP_SHUTDOWN_DRAIN_SECONDS(5, 1, 120, "Seconds an HTTP service waits for in-flight requests to finish on shutdown."),
        ISO_MAX_SKEW_SECONDS(300, 30, 3600, "Maximum timestamp skew in seconds accepted on ISO 20022 and ISO 8583 messages."),
        RTP_MAX_EXPIRY_HOURS(168, 1, 8760, "Maximum Request-to-Pay (pain.013) expiry horizon in hours."),
        REVIEW_CONFIRMATION_MAX_AGE_SECONDS(300, 10, 3600, "Maximum age in seconds of a customer review confirmation."),
        EVENT_PAGE_LIMIT(100, 1, 1000, "Maximum rows returned per event feed page query."),
        AUDIT_PAGE_LIMIT(100, 1, 1000, "Maximum rows returned per security audit or incident feed page query."),
        REPORT_MAX_ENTRIES(1000, 10, 100000, "Maximum entries included in account or portal reports."),
        PORTAL_AUTH_CACHE_TTL_SECONDS(60, 0, 3600, "Seconds a verified portal credential is cached in memory (0 disables caching)."),
        PORTAL_AUTH_CACHE_MAX_ENTRIES(1024, 16, 65536, "Maximum verified staff credential entries cached in memory by PortalService."),
        PORTAL_MAX_REPLY_BYTES(2097152, 4096, 16777216, "Maximum HTTP reply size in bytes read by PortalService."),
        PORTAL_REQUEST_TIMEOUT_SECONDS(15, 1, 120, "Seconds the portal waits on backend or connector requests."),
        ONBOARDING_CHALLENGE_TTL_DAYS(7, 1, 90, "Validity period in days of an onboarding key-possession challenge."),
        ONBOARDING_KEY_MAX_VALIDITY_DAYS(365, 1, 3650, "Maximum validity window in days for newly onboarded participant keys."),
        STATISTICS_MAX_PERIOD_DAYS(366, 1, 3660, "Maximum date range in days accepted for published statistics queries."),
        CLIENT_MAX_REPLY_BYTES(1048576, 4096, 16777216, "Maximum HTTP reply size in bytes read by ParticipantClient."),
        CLIENT_MAX_TIMEOUT_SECONDS(30, 1, 300, "Maximum HTTP request timeout in seconds for ParticipantClient."),
        EVIDENCE_MAX_PAYLOAD_BYTES(262144, 4096, 16777216, "Maximum payload size in bytes for signed evidence publications."),
        VERIFIED_INBOX_KEY_CACHE_SIZE(4096, 0, 65536, "Maximum decoded public keys cached in memory by VerifiedInbox (0 disables caching)."),
        DB_HOST_RECHECK_SECONDS(2, 1, 60, "Seconds pgJDBC caches a PostgreSQL host's primary/standby status before re-checking during multi-host failover."),
        NOTIFY_RECONNECT_MAX_MS(30000, 1000, 300000, "Maximum exponential backoff in milliseconds before a notification listener reconnects after repeated database failures.");

        private final long defaultValue, min, max;
        private final String description;
        Key(long defaultValue, long min, long max, String description) {
            this.defaultValue = defaultValue; this.min = min; this.max = max; this.description = description;
        }
        public String env() { return "IPN_" + name(); }
        public long defaultValue() { return defaultValue; }
        public long min() { return min; }
        public long max() { return max; }
        public String description() { return description; }
    }

    public enum TextKey {
        SETTLEMENT_CURRENCY("GHS", "ISO 4217 alpha-3 (`^[A-Z]{3}$`)",
            v -> ISO_4217_ALPHA.matcher(v).matches(),
            "Domestic settlement currency code."),
        CURRENCY_NUMERIC_CODE("936", "ISO 4217 numeric-3 (`^[0-9]{3}$`)",
            v -> ISO_4217_NUMERIC.matcher(v).matches(),
            "Domestic settlement currency numeric code for ISO 8583 DE 49."),
        SETTLEMENT_TIMEZONE("Africa/Accra", "Valid IANA ZoneId",
            Settings::isValidZoneId,
            "IANA timezone used for settlement business-day and ISO timestamp formatting."),
        ISO_BIZ_SVC("elepay.ipn.dev.v1", "ISO 20022 Max35Text (no `.dev.` in production)",
            v -> ISO_BIZ_SVC_PATTERN.matcher(v).matches(),
            "ISO 20022 Business Application Header BizSvc identifier; must be explicitly set and non-dev in production."),
        IDENTITY_ID_PATTERN("GHA-?([0-9]{9})-?([0-9])", "Valid regex, 1–256 chars",
            Settings::isValidRegex,
            "Regular expression used to parse and validate national identity numbers."),
        IDENTITY_SCHEME_LABEL("National ID", "Printable ASCII, 1–64 chars",
            v -> !v.isBlank() && PRINTABLE_ASCII_64.matcher(v).matches(),
            "Human-readable display label for the national identity scheme."),
        IDENTITY_DOCUMENT_TYPES("GHANA_CARD,NON_CITIZEN_CARD,REFUGEE_ID_CARD", "Comma-separated uppercase tokens",
            Settings::isValidTokenList,
            "Comma-separated list of accepted identity document type codes."),
        IDENTITY_VERIFICATION_METHODS("NIA_IVSP_BIOMETRIC,IN_PERSON_NIA_BIOMETRIC,IN_PERSON_NATIONAL_ID_BIOMETRIC", "Comma-separated uppercase tokens",
            Settings::isValidTokenList,
            "Comma-separated list of accepted identity verification method codes."),
        PARTICIPANT_CERT_URN_PREFIX("urn:elepay:participant:", "URN prefix ending with `:`",
            v -> URN_PREFIX_PATTERN.matcher(v).matches(),
            "URI SAN prefix required on participant mutual-TLS client certificates.");

        private final String defaultValue;
        private final String allowed;
        private final Predicate<String> validator;
        private final String description;
        TextKey(String defaultValue, String allowed, Predicate<String> validator, String description) {
            this.defaultValue = defaultValue;
            this.allowed = allowed;
            this.validator = validator;
            this.description = description;
        }
        public String env() { return "IPN_" + name(); }
        public String defaultValue() { return defaultValue; }
        public String allowed() { return allowed; }
        public boolean isValid(String value) { return value != null && validator.test(value); }
        public String description() { return description; }
    }

    private static volatile Map<Key,Long> values;
    private static volatile Map<TextKey,String> textValues;

    /** Value of a setting: its environment override if set, else its default. */
    public static long get(Key key) { return loaded().get(key); }
    public static int getInt(Key key) { return Math.toIntExact(get(key)); }
    /** Value of a text/profile setting: its environment override if set, else its default. */
    public static String get(TextKey key) { return loadedText().get(key); }
    /** JDBC query timeout in whole seconds, rounded up from DB_STATEMENT_TIMEOUT_MS. */
    public static int queryTimeoutSeconds() { return Math.max(1, (getInt(Key.DB_STATEMENT_TIMEOUT_MS) + 999) / 1000); }

    public static String settlementCurrency() { return get(TextKey.SETTLEMENT_CURRENCY); }
    public static String currencyNumericCode() { return get(TextKey.CURRENCY_NUMERIC_CODE); }
    public static int currencyMinorUnits() { return getInt(Key.CURRENCY_MINOR_UNITS); }
    public static ZoneId settlementZone() { return ZoneId.of(get(TextKey.SETTLEMENT_TIMEZONE)); }
    public static String isoBizSvc() {
        return isoBizSvc(System::getenv, RuntimeMode.isProduction() ? RuntimeMode.PRODUCTION : RuntimeMode.DEVELOPMENT);
    }
    public static String isoBizSvc(Function<String,String> environment, RuntimeMode mode) {
        String raw = environment.apply(TextKey.ISO_BIZ_SVC.env());
        if (mode == RuntimeMode.PRODUCTION) {
            if (raw == null || raw.isBlank())
                throw new IllegalStateException("IPN_ISO_BIZ_SVC must be explicitly configured in production");
            String value = raw.trim();
            if (!TextKey.ISO_BIZ_SVC.isValid(value))
                throw new IllegalStateException("IPN_ISO_BIZ_SVC='" + value + "' is not a valid ISO 20022 BizSvc");
            if (value.toLowerCase(Locale.ROOT).contains(".dev."))
                throw new IllegalStateException("IPN_ISO_BIZ_SVC must not contain .dev. in production");
            return value;
        }
        if (raw == null || raw.isBlank()) return TextKey.ISO_BIZ_SVC.defaultValue();
        String value = raw.trim();
        if (!TextKey.ISO_BIZ_SVC.isValid(value))
            throw new IllegalStateException("IPN_ISO_BIZ_SVC='" + value + "' is not a valid ISO 20022 BizSvc");
        return value;
    }
    public static Pattern identityIdPattern() { return Pattern.compile(get(TextKey.IDENTITY_ID_PATTERN)); }
    public static String identitySchemeLabel() { return get(TextKey.IDENTITY_SCHEME_LABEL); }
    public static Set<String> identityDocumentTypes() { return parseTokenList(get(TextKey.IDENTITY_DOCUMENT_TYPES)); }
    public static Set<String> identityVerificationMethods() { return parseTokenList(get(TextKey.IDENTITY_VERIFICATION_METHODS)); }
    public static String participantCertUrnPrefix() { return get(TextKey.PARTICIPANT_CERT_URN_PREFIX); }

    /** Validates every setting now. Call at process start so a bad value stops the process immediately. */
    public static void validate() { loaded(); loadedText(); }

    /** Applies the standard transaction timeouts to the current transaction. */
    public static void applyTransactionTimeouts(Connection c) throws SQLException {
        applyTransactionTimeouts(c, Key.DB_LOCK_TIMEOUT_MS, Key.DB_STATEMENT_TIMEOUT_MS);
    }
    /** Lock and statement timeouts for the current transaction, from settings, in one round trip. */
    public static void applyTransactionTimeouts(Connection c, Key lock, Key statement) throws SQLException {
        try (var p = c.prepareStatement("SELECT set_config('lock_timeout',?,true),set_config('statement_timeout',?,true)"
                +(RuntimeMode.isProduction()?",set_config('synchronous_commit',CASE WHEN current_setting('synchronous_commit')='remote_apply' THEN 'remote_apply' ELSE 'on' END,true)":""))) {
            p.setString(1, get(lock) + "ms"); p.setString(2, get(statement) + "ms"); p.execute();
        }
    }
    /** Statement timeout only (read-only work that takes no row locks). */
    public static void applyStatementTimeout(Connection c, Key statement) throws SQLException {
        try (var p = c.prepareStatement("SELECT set_config('statement_timeout',?,true)")) {
            p.setString(1, get(statement) + "ms"); p.execute();
        }
    }
    /** Ends the session if this transaction sits idle longer than the setting (a stalled holder of locks). */
    public static void applyIdleInTransactionTimeout(Connection c, Key idle) throws SQLException {
        try (var p = c.prepareStatement("SELECT set_config('idle_in_transaction_session_timeout',?,true)")) {
            p.setString(1, get(idle) + "ms"); p.execute();
        }
    }

    /** Parses and validates settings from the given environment. Public for tests. */
    public static Map<Key,Long> load(Function<String,String> environment) {
        var result = new EnumMap<Key,Long>(Key.class);
        var errors = new StringBuilder();
        for (var key : Key.values()) {
            String raw = environment.apply(key.env());
            long value = key.defaultValue;
            if (raw != null && !raw.isBlank()) {
                try { value = Long.parseLong(raw.trim()); }
                catch (NumberFormatException e) { errors.append("\n  ").append(key.env()).append("='").append(raw).append("' is not a whole number"); continue; }
            }
            if (value < key.min || value > key.max)
                errors.append("\n  ").append(key.env()).append('=').append(value).append(" is outside ").append(key.min).append("..").append(key.max);
            result.put(key, value);
        }
        Long connectTimeout = result.get(Key.DB_POOL_CONNECTION_TIMEOUT_MS);
        Long validationTimeout = result.get(Key.DB_POOL_VALIDATION_TIMEOUT_MS);
        if (connectTimeout != null && validationTimeout != null && validationTimeout >= connectTimeout) {
            errors.append("\n  ").append(Key.DB_POOL_VALIDATION_TIMEOUT_MS.env())
                  .append(" must be below ").append(Key.DB_POOL_CONNECTION_TIMEOUT_MS.env());
        }
        Long idleTimeout = result.get(Key.DB_POOL_IDLE_TIMEOUT_MS);
        Long maxLifetime = result.get(Key.DB_POOL_MAX_LIFETIME_MS);
        if (idleTimeout != null && maxLifetime != null && idleTimeout >= maxLifetime) {
            errors.append("\n  ").append(Key.DB_POOL_IDLE_TIMEOUT_MS.env())
                  .append(" must be below ").append(Key.DB_POOL_MAX_LIFETIME_MS.env());
        }
        Long keepalive = result.get(Key.DB_POOL_KEEPALIVE_MS);
        if (keepalive != null && maxLifetime != null && keepalive != 0 && (keepalive < 30_000L || keepalive >= maxLifetime)) {
            errors.append("\n  ").append(Key.DB_POOL_KEEPALIVE_MS.env())
                  .append(" must be 0 or >= 30000 and below ").append(Key.DB_POOL_MAX_LIFETIME_MS.env());
        }
        collectTextSettings(environment, errors);
        if (!errors.isEmpty()) throw new IllegalStateException("Invalid IPN settings:" + errors);
        return result;
    }

    /** Parses and validates text/profile settings from the given environment. Public for tests. */
    public static Map<TextKey,String> loadText(Function<String,String> environment) {
        var errors = new StringBuilder();
        var result = collectTextSettings(environment, errors);
        if (!errors.isEmpty()) throw new IllegalStateException("Invalid IPN settings:" + errors);
        return result;
    }

    private static Map<TextKey,String> collectTextSettings(Function<String,String> environment, StringBuilder errors) {
        var result = new EnumMap<TextKey,String>(TextKey.class);
        for (var key : TextKey.values()) {
            String raw = environment.apply(key.env());
            String value = (raw == null || raw.isBlank()) ? key.defaultValue : raw.trim();
            if (!key.isValid(value)) {
                errors.append("\n  ").append(key.env()).append("='").append(value).append("' is invalid (expected ").append(key.allowed).append(')');
                continue;
            }
            if (key == TextKey.ISO_BIZ_SVC && raw != null && !raw.isBlank()
                    && RuntimeMode.isProduction() && value.toLowerCase(Locale.ROOT).contains(".dev.")) {
                errors.append("\n  ").append(key.env()).append("='").append(value).append("' must not contain .dev. in production");
                continue;
            }
            result.put(key, value);
        }
        return result;
    }

    private static Map<Key,Long> loaded() {
        var v = values;
        if (v == null) synchronized (Settings.class) { if ((v = values) == null) values = v = load(System::getenv); }
        return v;
    }

    private static Map<TextKey,String> loadedText() {
        var v = textValues;
        if (v == null) synchronized (Settings.class) { if ((v = textValues) == null) textValues = v = loadText(System::getenv); }
        return v;
    }

    private static boolean isValidZoneId(String value) {
        try { ZoneId.of(value); return true; }
        catch (RuntimeException e) { return false; }
    }

    private static boolean isValidRegex(String value) {
        if (value.isBlank() || value.length() > 256) return false;
        try { Pattern.compile(value); return true; }
        catch (PatternSyntaxException e) { return false; }
    }

    private static boolean isValidTokenList(String value) {
        if (value.isBlank()) return false;
        String[] parts = value.split(",", -1);
        for (String part : parts) {
            if (!UPPER_TOKEN.matcher(part.trim()).matches()) return false;
        }
        return parts.length > 0;
    }

    private static Set<String> parseTokenList(String value) {
        var out = new LinkedHashSet<String>();
        for (String part : value.split(",", -1)) out.add(part.trim());
        return Collections.unmodifiableSet(out);
    }

    /** The configuration reference table in docs/CONFIGURATION.md. */
    public static String markdown() {
        var b = new StringBuilder("| Environment variable | Default | Allowed | Meaning |\n| --- | --- | --- | --- |\n");
        for (var k : Key.values())
            b.append("| `").append(k.env()).append("` | ").append(k.defaultValue).append(" | ").append(k.min).append("–").append(k.max)
             .append(" | ").append(k.description).append(" |\n");
        for (var k : TextKey.values())
            b.append("| `").append(k.env()).append("` | `").append(k.defaultValue).append("` | ").append(k.allowed)
             .append(" | ").append(k.description).append(" |\n");
        return b.toString();
    }

    /** Shared internal worker guard; development entry points remain explicitly restricted. */
    public static RuntimeMode requireOperationalMode() {
        RuntimeMode mode = requireMode(RuntimeMode.DEVELOPMENT, RuntimeMode.PRODUCTION);
        if (mode == RuntimeMode.PRODUCTION) RuntimeMode.requireProductionReady(System.getenv());
        return mode;
    }

    /** Refuses to continue unless IPN_ENV names one of {@code allowed} (see {@link RuntimeMode}). */
    public static RuntimeMode requireMode(RuntimeMode... allowed) { return RuntimeMode.require(allowed); }
}
