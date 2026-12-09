package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import java.math.BigDecimal;
import java.sql.SQLException;
import javax.sql.DataSource;
import org.postgresql.ds.PGSimpleDataSource;

/** Shared setup for the adversarial JUnit tests: the owner (fixtures only), the restricted runtime, helpers. */
abstract class AdversarialFixture {
    final PGSimpleDataSource owner = Database.dataSource("IPN_OWNER");
    final PGSimpleDataSource bulkOwner = bulkOwner();
    final PGSimpleDataSource runtime = Database.dataSource("IPN_DB");
    final JdbcClearingStore store = new JdbcClearingStore(runtime);
    final TestMandates mandates = new TestMandates(owner);

    private static PGSimpleDataSource bulkOwner() {
        var ds = Database.dataSource("IPN_OWNER");
        ds.setSocketTimeout(Math.toIntExact(com.elepay.ipn.kernel.Settings.get(com.elepay.ipn.kernel.Settings.Key.RECOVERY_STATEMENT_TIMEOUT_MS) / 1000));
        return ds;
    }

    /** Creates a participant with funds, idempotently (owner-only fixture, as banks are onboarded). */
    void participant(String id, String funds) throws SQLException {
        exec(owner, "INSERT INTO participants(id,daily_limit,per_transfer) VALUES ('" + id + "',100000000,1000000) ON CONFLICT DO NOTHING");
        if (scalar(owner, "SELECT count(*) FROM position_accounts WHERE participant='" + id + "'").signum() == 0)
            exec(owner, "INSERT INTO positions(participant,opening,available) VALUES ('" + id + "'," + funds + "," + funds + ")");
    }
    static void exec(DataSource db, String sql) throws SQLException {
        try (var c = db.getConnection(); var s = c.createStatement()) { s.execute(sql); }
    }
    static BigDecimal scalar(DataSource db, String sql) throws SQLException {
        try (var c = db.getConnection(); var s = c.createStatement(); var r = s.executeQuery(sql)) {
            r.next(); var v = r.getBigDecimal(1); return v == null ? BigDecimal.ZERO : v;
        }
    }
    /** Runs {@code sql} as {@code db} and requires it to fail with {@code state}. */
    static void refused(DataSource db, String state, String sql) {
        try { exec(db, sql); fail("allowed: " + sql); }
        catch (SQLException e) { assertEquals(state, e.getSQLState(), sql + " -> " + e.getMessage()); }
    }
    BigDecimal total(String participant) throws SQLException {
        return scalar(owner, "SELECT sum(available+reserved) FROM position_stripes WHERE participant='" + participant + "'");
    }
    BigDecimal reserved(String participant) throws SQLException {
        return scalar(owner, "SELECT sum(reserved) FROM position_stripes WHERE participant='" + participant + "'");
    }
}
