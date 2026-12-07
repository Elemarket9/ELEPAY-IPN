package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import com.elepay.ipn.operations.Governance;
import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** PFMI Principles 15 and 23 (V068): settled payments accrue the tariff in force; operators get statements and statistics. */
@DisplayName("scheme fees and disclosure statistics")
class SchemeFeeAdversarialTest extends AdversarialFixture {
    private static final String A = "FEE-A", B = "FEE-B";

    @Test @DisplayName("fees accrue only on settlement, follow the governed tariff and never move balances")
    void feesAccrue() throws Exception {
        participant(A, "100000"); participant(B, "100000");
        exec(owner, """
            DO $$ BEGIN
             IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='test_fee_checker') THEN CREATE ROLE test_fee_checker LOGIN NOSUPERUSER IN ROLE ipn_checker; END IF;
            END $$""");
        UUID free = settle(A, B, "100.00");
        assertEquals(0L, count("SELECT count(*) FROM scheme_fee_accruals WHERE transfer='" + free + "'"), "no tariff, no fee");
        try {
            exec(owner, "UPDATE ipn_settings SET value=0.50 WHERE key='scheme_fee_fixed_ghs'");
            exec(owner, "UPDATE ipn_settings SET value=10 WHERE key='scheme_fee_basis_points'");   // 0.10%
            exec(owner, "UPDATE ipn_settings SET value=20 WHERE key='scheme_fee_cap_ghs'");
            BigDecimal before = total(A).add(total(B));
            UUID small = settle(A, B, "1000.00");      // 0.50 + 1.00
            UUID large = settle(A, B, "50000.00");     // 0.50 + 50.00, capped at 20
            UUID rejected = UUID.randomUUID();
            mandates.reserve(store, A, B, rejected, "300.00");
            mandates.decide(store, B, rejected, Decision.REJECT);
            assertEquals(0, new BigDecimal("1.5000").compareTo(fee(small)));
            assertEquals(0, new BigDecimal("20.0000").compareTo(fee(large)));
            assertEquals(0L, count("SELECT count(*) FROM scheme_fee_accruals WHERE transfer='" + rejected + "'"), "a rejected payment is not charged");
            assertEquals(0, before.compareTo(total(A).add(total(B))), "fees are billed, not taken from balances");

            refused(runtime, "42501", "SELECT * FROM scheme_fee_accruals");
            refused(runtime, "42501", "INSERT INTO scheme_fee_accruals(transfer,participant,amount,fixed_ghs,basis_points,cap_ghs) VALUES('" + free + "','" + A + "',1,0,0,0)");
            refused(owner, "P0001", "UPDATE scheme_fee_accruals SET amount=0.01 WHERE transfer='" + small + "'");
            refused(runtime, "42501", "SELECT * FROM scheme_fee_statement(current_date,current_date)");

            LocalDate today = LocalDate.now(ZoneId.of("Africa/Accra"));
            try (var checker = session("test_fee_checker")) {
                var statement = Governance.feeStatement(checker, today, today).stream().filter(r -> A.equals(r.get("participant"))).toList();
                assertEquals(1, statement.size());
                assertEquals(2L, ((Number) statement.get(0).get("payments")).longValue());
                assertEquals(0, new BigDecimal("21.5000").compareTo((BigDecimal) statement.get(0).get("fees")));
                var stats = Governance.dailyStatistics(checker, today, today);
                assertEquals(1, stats.size());
                assertTrue(((Number) stats.get(0).get("settled")).longValue() >= 3, "settled payments counted");
                assertTrue(((Number) stats.get(0).get("rejected")).longValue() >= 1, "rejections counted");
                expect22023(checker);
            }
        } finally {
            exec(owner, "UPDATE ipn_settings SET value=0 WHERE key IN ('scheme_fee_fixed_ghs','scheme_fee_basis_points','scheme_fee_cap_ghs')");
        }
        assertTrue(store.reconcile(), "ledger reconciles with fees accrued");
    }

    private UUID settle(String from, String to, String amount) throws Exception {
        UUID id = UUID.randomUUID();
        mandates.reserve(store, from, to, id, amount);
        mandates.decide(store, to, id, Decision.ACCEPT);
        return id;
    }
    private BigDecimal fee(UUID transfer) throws SQLException {
        return scalar(owner, "SELECT amount FROM scheme_fee_accruals WHERE transfer='" + transfer + "'");
    }
    private long count(String sql) throws SQLException { return scalar(owner, sql).longValue(); }
    private static void expect22023(Connection checker) {
        try { Governance.dailyStatistics(checker, LocalDate.of(2026, 1, 2), LocalDate.of(2026, 1, 1)); throw new AssertionError("reversed period accepted"); }
        catch (SQLException e) { assertEquals("22023", e.getSQLState()); }
    }
    private Connection session(String role) throws SQLException {
        var c = owner.getConnection();
        try (var s = c.createStatement()) { s.execute("SET SESSION AUTHORIZATION " + role); }
        catch (SQLException e) { c.close(); throw e; }
        return c;
    }
}
