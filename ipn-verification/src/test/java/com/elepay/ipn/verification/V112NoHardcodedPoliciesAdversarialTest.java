package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;

import javax.sql.DataSource;
import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("V112 governed operational policies (zero live hardcoded timezones, thresholds, or caps)")
final class V112NoHardcodedPoliciesAdversarialTest {
    private static PGSimpleDataSource owner;
    private static DataSource runtime;
    private static JdbcClearingStore store;
    private static TestMandates mandates;

    @BeforeAll
    static void connect() {
        owner = Database.dataSource("IPN_OWNER");
        runtime = Database.dataSource("IPN_DB");
        store = new JdbcClearingStore(runtime);
        mandates = new TestMandates(owner);
    }

    @Test
    @DisplayName("no live public SQL function hardcodes Africa/Accra timezone or GHS currency")
    void noLiveSqlFunctionHardcodesTimezoneOrCurrency() throws Exception {
        List<String> offenders = new ArrayList<>();
        try (Connection c = owner.getConnection();
             var ps = c.prepareStatement("""
                 SELECT p.proname, p.prosrc
                 FROM pg_proc p
                 JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'public'
                   AND (p.prosrc LIKE '%Africa/Accra%' OR p.prosrc ~ '''GHS''')
                 ORDER BY p.proname
                 """);
             var rs = ps.executeQuery()) {
            while (rs.next()) offenders.add(rs.getString(1));
        }
        assertTrue(offenders.isEmpty(), "Live public SQL functions must not hardcode Africa/Accra or GHS: " + offenders);
    }

    @Test
    @DisplayName("risk_evaluate fallback policy dynamically obeys ipn_settings without code changes")
    void riskEvaluateObeysGovernedDefaults() throws Exception {
        String a = "V112-A", b = "V112-B";
        exec(owner, "INSERT INTO participants(id) VALUES('" + a + "'),('" + b + "') ON CONFLICT DO NOTHING");
        exec(owner, "INSERT INTO positions(participant,opening,available) VALUES('" + a + "',50000,50000),('" + b + "',50000,50000) ON CONFLICT DO NOTHING");
        exec(owner, "DELETE FROM risk_policy_v1 WHERE participant='" + a + "'");
        exec(owner, "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='test_v112_risk') THEN "
            + "CREATE ROLE test_v112_risk LOGIN IN ROLE ipn_risk_worker CONNECTION LIMIT 4 PASSWORD 'disposable-v112'; END IF; END $$");
        var riskWorker = new PGSimpleDataSource();
        riskWorker.setURL(System.getenv("IPN_OWNER_URL"));
        riskWorker.setUser("test_v112_risk");
        riskWorker.setPassword("disposable-v112");

        BigDecimal prevLarge = scalar(owner, "SELECT value FROM ipn_settings WHERE key='risk_default_large_amount'");
        try {
            // Lower default large_amount to 25: a 30.00 payment must now trigger LARGE_AMOUNT (+25) with no risk_policy_v1 row.
            exec(owner, "UPDATE ipn_settings SET value=25 WHERE key='risk_default_large_amount'");
            UUID tx = UUID.randomUUID();
            mandates.reserve(store, a, b, tx, "30.00");
            int score = scalar(riskWorker, "SELECT risk_evaluate('" + a + "')").intValue();
            assertTrue(score >= 25, "risk_evaluate must honor updated risk_default_large_amount (got score=" + score + ")");
        } finally {
            exec(owner, "UPDATE ipn_settings SET value=" + prevLarge + " WHERE key='risk_default_large_amount'");
        }
    }

    @Test
    @DisplayName("table column DEFAULTs for participants and policies dynamically obey ipn_settings")
    void tableDefaultsObeyGovernedSettings() throws Exception {
        BigDecimal prevPerTx = scalar(owner, "SELECT value FROM ipn_settings WHERE key='participant_default_per_transfer'");
        try {
            exec(owner, "UPDATE ipn_settings SET value=7777 WHERE key='participant_default_per_transfer'");
            String p = "V112-DEF";
            exec(owner, "INSERT INTO participants(id) VALUES('" + p + "') ON CONFLICT DO NOTHING");
            BigDecimal actual = scalar(owner, "SELECT per_transfer FROM participants WHERE id='" + p + "'");
            assertEquals(0, new BigDecimal("7777").compareTo(actual),
                "participants.per_transfer DEFAULT must read participant_default_per_transfer");
        } finally {
            exec(owner, "UPDATE ipn_settings SET value=" + prevPerTx + " WHERE key='participant_default_per_transfer'");
        }
    }

    private static void exec(DataSource ds, String sql) throws SQLException {
        try (var c = ds.getConnection(); var s = c.createStatement()) { s.execute(sql); }
    }

    private static BigDecimal scalar(DataSource ds, String sql) throws SQLException {
        try (var c = ds.getConnection(); var s = c.createStatement(); var r = s.executeQuery(sql)) {
            assertTrue(r.next());
            return r.getBigDecimal(1);
        }
    }
}
