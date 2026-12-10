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

    @Test @DisplayName("governed fee tariff changes require maker proposal, dynamic bounds, and independent checker approval")
    void governedFeeTariffDualControl() throws Exception {
        String govA = "FEE-GOV-A", govB = "FEE-GOV-B";
        participant(govA, "100000"); participant(govB, "100000");
        exec(owner, """
            DO $$ BEGIN
             IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='test_fee_maker') THEN CREATE ROLE test_fee_maker LOGIN NOSUPERUSER IN ROLE ipn_maker; END IF;
             IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='test_fee_checker') THEN CREATE ROLE test_fee_checker LOGIN NOSUPERUSER IN ROLE ipn_checker; END IF;
            END $$""");
        refused(runtime, "42501", "SELECT * FROM scheme_fee_schedule()");
        try {
            try (var maker = session("test_fee_maker"); var checker = session("test_fee_checker")) {
                var schedule = Governance.feeSchedule(maker);
                assertEquals(3, schedule.size());
                assertEquals("scheme_fee_basis_points", schedule.get(0).get("key"));
                assertEquals("scheme_fee_cap_ghs", schedule.get(1).get("key"));
                assertEquals("scheme_fee_fixed_ghs", schedule.get(2).get("key"));

                // Non-fee setting key must be refused even by maker.
                expectSqlState("22023", () -> Governance.proposeFee(maker, UUID.randomUUID(), "governance_approval_seconds", new BigDecimal("60"), "TARIFF-BAD-KEY"));
                // Out-of-bounds value (above ipn_settings.max_value) must be refused.
                expectSqlState("22023", () -> Governance.proposeFee(maker, UUID.randomUUID(), "scheme_fee_fixed_ghs", new BigDecimal("999"), "TARIFF-OOB"));
                // Negative value must be refused.
                expectSqlState("22023", () -> Governance.proposeFee(maker, UUID.randomUUID(), "scheme_fee_fixed_ghs", new BigDecimal("-1"), "TARIFF-NEG"));
                // Checker cannot propose.
                expectSqlState("42501", () -> Governance.proposeFee(checker, UUID.randomUUID(), "scheme_fee_fixed_ghs", new BigDecimal("0.75"), "TARIFF-WRONG-ROLE"));

                UUID pid = UUID.randomUUID();
                var proposal = Governance.proposeFee(maker, pid, "scheme_fee_fixed_ghs", new BigDecimal("0.75"), "TARIFF-2026-01");
                assertEquals(64, proposal.digest().length());

                // Maker cannot self-approve.
                expectSqlState("42501", () -> Governance.approve(maker, pid, proposal.digest()));

                // Checker reviews exact proposal fields and rejects mismatched digest.
                var reviewed = Governance.review(checker, pid);
                assertEquals("SET_FEE", reviewed.action());
                assertEquals("scheme_fee_fixed_ghs", reviewed.target());
                assertEquals("0.75", reviewed.keyId());
                assertEquals(proposal.digest(), reviewed.digest());
                expectSqlState("P1403", () -> Governance.approve(checker, pid, "0".repeat(64)));

                // Independent checker approves with exact reviewed digest.
                Governance.approve(checker, pid, reviewed.digest());

                // Replay of consumed proposal is refused.
                expectSqlState("P1403", () -> Governance.approve(checker, pid, reviewed.digest()));

                // Fee schedule reflects the new governed tariff.
                var updated = Governance.feeSchedule(checker).stream()
                    .filter(r -> "scheme_fee_fixed_ghs".equals(r.get("key"))).findFirst().orElseThrow();
                assertEquals(0, new BigDecimal("0.75").compareTo((BigDecimal) updated.get("value")));
            }
            // Subsequent settled payment accrues the governed 0.7500 GHS tariff.
            UUID paid = settle(govA, govB, "200.00");
            assertEquals(0, new BigDecimal("0.7500").compareTo(fee(paid)));
        } finally {
            exec(owner, "UPDATE ipn_settings SET value=0 WHERE key IN ('scheme_fee_fixed_ghs','scheme_fee_basis_points','scheme_fee_cap_ghs')");
        }
    }

    @FunctionalInterface private interface SqlCall { void run() throws SQLException; }
    private static void expectSqlState(String expected, SqlCall call) {
        try { call.run(); throw new AssertionError("expected SQLState " + expected); }
        catch (SQLException e) { assertEquals(expected, e.getSQLState()); }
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
