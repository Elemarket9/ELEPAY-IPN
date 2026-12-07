package com.elepay.ipn.kernel;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.postgresql.ds.PGSimpleDataSource;

/** Connection settings from the environment: PREFIX_URL, PREFIX_USER and optional PREFIX_PASSWORD. */
public final class Database {
    private Database() {}

    /** Bounded connection pool for a long-running role. Opening a fresh PostgreSQL connection per operation
     * (backend fork, authentication, TLS where used) dominated clearing latency in the load test.
     * maxSize must not exceed the role's login connection limit. The pool resets auto-commit, read-only and
     * isolation level on return; the code sets no other session state (only SET LOCAL). */
    public static HikariDataSource pooled(String prefix, String name, int maxSize) {
        if (maxSize < 1 || maxSize > 64) throw new IllegalArgumentException("pool size must be 1–64");
        var config = new HikariConfig();
        config.setDataSource(dataSource(prefix));
        config.setPoolName("ipn-" + name);
        config.setMaximumPoolSize(maxSize);
        long connect = Settings.get(Settings.Key.DB_POOL_CONNECTION_TIMEOUT_MS), validate = Settings.get(Settings.Key.DB_POOL_VALIDATION_TIMEOUT_MS);
        long idle = Settings.get(Settings.Key.DB_POOL_IDLE_TIMEOUT_MS), lifetime = Settings.get(Settings.Key.DB_POOL_MAX_LIFETIME_MS);
        if (validate >= connect) throw new IllegalStateException("IPN_DB_POOL_VALIDATION_TIMEOUT_MS must be below IPN_DB_POOL_CONNECTION_TIMEOUT_MS");
        if (idle >= lifetime) throw new IllegalStateException("IPN_DB_POOL_IDLE_TIMEOUT_MS must be below IPN_DB_POOL_MAX_LIFETIME_MS");
        config.setMinimumIdle(Math.min(Settings.getInt(Settings.Key.DB_POOL_MIN_IDLE), maxSize));
        config.setConnectionTimeout(connect);
        config.setValidationTimeout(validate);
        config.setIdleTimeout(idle);
        config.setMaxLifetime(lifetime);
        config.setRegisterMbeans(false);
        return new HikariDataSource(config);
    }

    public static PGSimpleDataSource dataSource(String prefix) {
        var db = new PGSimpleDataSource();
        db.setURL(required(prefix+"_URL"));
        db.setUser(required(prefix+"_USER"));
        var password = System.getenv(prefix+"_PASSWORD");
        if (password != null) db.setPassword(password);
        requireTlsOffLoopback(prefix, db);
        db.setConnectTimeout(Settings.getInt(Settings.Key.DB_CONNECT_TIMEOUT_SECONDS));
        db.setSocketTimeout(Settings.getInt(Settings.Key.DB_SOCKET_TIMEOUT_SECONDS));
        return db;
    }

    /** Database traffic that leaves the host must be encrypted and the server authenticated: any non-loopback
     * host requires sslmode=verify-full in PREFIX_URL. Loopback (127.0.0.0/8, ::1, localhost) is exempt. */
    public static void requireTlsOffLoopback(String prefix, PGSimpleDataSource db) {
        for (String host : db.getServerNames()) {
            String h = host.startsWith("[") ? host.substring(1, host.length() - 1) : host;
            boolean loopback = h.equals("localhost") || h.equals("::1") || h.matches("127(\\.\\d{1,3}){3}");
            if ((!loopback || RuntimeMode.isProduction()) && !"verify-full".equals(db.getSslMode()))
                throw new IllegalStateException(prefix + "_URL points at " + host + ": add sslmode=verify-full (and sslrootcert) for database traffic off this host");
        }
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalStateException("Missing "+name);
        return value;
    }
}
