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
        config.setMinimumIdle(Math.min(2, maxSize));
        config.setConnectionTimeout(5_000);
        config.setValidationTimeout(2_000);
        config.setIdleTimeout(120_000);
        config.setMaxLifetime(600_000);
        config.setRegisterMbeans(false);
        return new HikariDataSource(config);
    }

    public static PGSimpleDataSource dataSource(String prefix) {
        var db = new PGSimpleDataSource();
        db.setURL(required(prefix+"_URL"));
        db.setUser(required(prefix+"_USER"));
        var password = System.getenv(prefix+"_PASSWORD");
        if (password != null) db.setPassword(password);
        db.setConnectTimeout(Settings.getInt(Settings.Key.DB_CONNECT_TIMEOUT_SECONDS));
        db.setSocketTimeout(Settings.getInt(Settings.Key.DB_SOCKET_TIMEOUT_SECONDS));
        return db;
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalStateException("Missing "+name);
        return value;
    }
}
