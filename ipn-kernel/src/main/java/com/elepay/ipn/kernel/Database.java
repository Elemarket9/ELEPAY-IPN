package com.elepay.ipn.kernel;

import org.postgresql.ds.PGSimpleDataSource;

/** Connection settings from the environment: PREFIX_URL, PREFIX_USER and optional PREFIX_PASSWORD. */
public final class Database {
    private Database() {}

    public static PGSimpleDataSource dataSource(String prefix) {
        var db = new PGSimpleDataSource();
        db.setURL(required(prefix+"_URL"));
        db.setUser(required(prefix+"_USER"));
        var password = System.getenv(prefix+"_PASSWORD");
        if (password != null) db.setPassword(password);
        db.setConnectTimeout(5);
        db.setSocketTimeout(10);
        return db;
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalStateException("Missing "+name);
        return value;
    }
}
