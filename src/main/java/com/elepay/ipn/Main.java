package com.elepay.ipn;

import java.sql.SQLException;
import org.postgresql.ds.PGSimpleDataSource;

/** Operator CLI only. No bank-facing listener or live payment route is present. */
public final class Main {
    private Main() {}

    public static void main(String[] args) throws SQLException {
        if (args.length != 1 || !(args[0].equals("audit") || args[0].equals("sweep-overdue"))) {
            System.err.println("Usage: audit | sweep-overdue");
            System.exit(2);
        }
        if (!"development".equals(System.getenv("IPN_ENV"))) {
            System.err.println("This increment requires IPN_ENV=development; live use is disabled.");
            System.exit(2);
        }
        var db = dataSource("IPN_DB");
        checkIsolation(db);
        var ledger = new JdbcClearingStore(db);
        if (args[0].equals("audit")) {
            boolean clean = ledger.reconcile();
            System.out.println(clean ? "PASS: journal, positions and event streams reconcile" : "FAIL: reconciliation");
            if (!clean) System.exit(1);
        } else {
            System.out.println("Moved to pending inquiry: "+ledger.markOverdue(100));
        }
    }

    static PGSimpleDataSource dataSource(String prefix) {
        var db = new PGSimpleDataSource();
        db.setURL(required(prefix+"_URL"));
        db.setUser(required(prefix+"_USER"));
        var password = System.getenv(prefix+"_PASSWORD");
        if (password != null) db.setPassword(password);
        db.setConnectTimeout(5);
        db.setSocketTimeout(10);
        return db;
    }

    private static void checkIsolation(PGSimpleDataSource db) throws SQLException {
        try (var c=db.getConnection(); var statement=c.createStatement();
             var r=statement.executeQuery("""
                SELECT current_database() ~ '^elepay_ipn_[a-z0-9_]+$'
                  AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolbypassrls
                  AND NOT has_table_privilege(current_user,'public.journal','UPDATE')
                  AND NOT has_table_privilege(current_user,'public.journal','DELETE')
                  AND NOT has_table_privilege(current_user,'public.participant_event','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.positions','UPDATE')
                  AND NOT has_any_column_privilege(current_user,'public.transfers','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.transfers','UPDATE')
                  AND NOT has_any_column_privilege(current_user,'public.journal','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.chain_head','UPDATE')
                  AND NOT has_any_column_privilege(current_user,'public.ingress_inbox','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.authenticated_requests','INSERT')
                  AND NOT has_any_column_privilege(current_user,'public.debit_mandates','INSERT')
                  AND NOT pg_has_role(current_user,'ipn_gateway','MEMBER')
                FROM pg_roles WHERE rolname=current_user
                """)) {
            if (!r.next() || !r.getBoolean(1)) throw new IllegalStateException("Use the isolated IPN DB and restricted app role.");
        }
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalStateException("Missing "+name);
        return value;
    }
}
