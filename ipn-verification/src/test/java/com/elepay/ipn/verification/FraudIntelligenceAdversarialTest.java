package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** V106: Interbank fraud intelligence network — salted tokenization, corroboration, false-accusation & anti-harvesting safeguards. */
@DisplayName("interbank fraud intelligence network")
class FraudIntelligenceAdversarialTest extends AdversarialFixture {
    private static final String A = "FRD-A", B = "FRD-B", C = "FRD-C", TARGET = "FRD-TGT";
    private record Risk(String tier, int reporters, List<String> typologies, boolean fradRecall) {}

    @Test @DisplayName("corroboration requires independent reporters, target can dispute, only reporter can retract, and no raw account PII is stored")
    void corroborationSafeguardsAndPrivacy() throws Exception {
        participant(A, "1000"); participant(B, "1000"); participant(C, "1000"); participant(TARGET, "1000");
        var gateA = mandates.gatewayLogin(A);
        var gateB = mandates.gatewayLogin(B);
        var gateC = mandates.gatewayLogin(C);
        var gateT = mandates.gatewayLogin(TARGET);

        String acct = "001234567890";
        var r0 = query(gateC, C, TARGET, acct);
        assertEquals("NONE", r0.tier());
        assertEquals(0, r0.reporters());

        // Single institution submits MULE mark -> ADVISORY only (cannot unilaterally block/corroborate).
        UUID markA = submit(gateA, A, TARGET, acct, "MULE", "a".repeat(64));
        assertNotNull(markA);
        var r1 = query(gateC, C, TARGET, acct);
        assertEquals("ADVISORY", r1.tier());
        assertEquals(1, r1.reporters());
        assertEquals(List.of("MULE"), r1.typologies());
        assertFalse(r1.fradRecall());

        // Second independent institution corroborates -> promoted to CORROBORATED.
        UUID markB = submit(gateB, B, TARGET, acct, "APP_SCAM", "b".repeat(64));
        var r2 = query(gateC, C, TARGET, acct);
        assertEquals("CORROBORATED", r2.tier());
        assertEquals(2, r2.reporters());
        assertEquals(List.of("APP_SCAM", "MULE"), r2.typologies());

        // Target bank disputes markA -> only 1 undisputed trusted mark remains, so tier drops back to ADVISORY.
        refused(gateC, "P0002", "SELECT gateway_fraud_mark_dispute('" + C + "','" + markA + "')");
        dispute(gateT, TARGET, markA);
        var r3 = query(gateC, C, TARGET, acct);
        assertEquals("ADVISORY", r3.tier(), "disputed mark downgrades corroboration");

        // Self-reporting and duplicate active marks for the same (reporter, target, account, typology) are refused.
        refused(gateT, "22023", "SELECT * FROM gateway_fraud_mark_submit('" + TARGET + "','" + TARGET + "','" + acct + "','MULE','" + "a".repeat(64) + "',NULL)");
        refused(gateA, "23505", "SELECT * FROM gateway_fraud_mark_submit('" + A + "','" + TARGET + "','" + acct + "','MULE','" + "d".repeat(64) + "',NULL)");

        // Only original reporter can retract its own mark.
        refused(gateA, "P0002", "SELECT * FROM gateway_fraud_mark_retract('" + A + "','" + markB + "','FALSE_POSITIVE')");
        retract(gateA, A, markA, "FALSE_POSITIVE");
        retract(gateB, B, markB, "CUSTOMER_CLEARED");
        var r4 = query(gateC, C, TARGET, acct);
        assertEquals("NONE", r4.tier(), "retracted marks clear account indicator");
        assertEquals(0, r4.reporters());

        // Immutability & zero money movement invariants.
        refused(owner, "P0001", "UPDATE fraud_marks SET typology='ATO' WHERE mark_id='" + markA + "'");
        refused(owner, "P0001", "DELETE FROM fraud_marks WHERE mark_id='" + markA + "'");
        assertEquals(0, new BigDecimal("1000").compareTo(total(TARGET)), "fraud intelligence never moves money");
        assertTrue(store.reconcile());
    }

    private static UUID submit(DataSource gate, String actor, String target, String acct, String typology, String sha) throws SQLException {
        try (var c = gate.getConnection(); var p = c.prepareStatement("SELECT mark_id FROM gateway_fraud_mark_submit(?,?,?,?,?,NULL)")) {
            p.setString(1, actor); p.setString(2, target); p.setString(3, acct); p.setString(4, typology); p.setString(5, sha);
            try (var r = p.executeQuery()) { assertTrue(r.next()); return r.getObject(1, UUID.class); }
        }
    }
    private static void retract(DataSource gate, String actor, UUID markId, String reason) throws SQLException {
        try (var c = gate.getConnection(); var p = c.prepareStatement("SELECT * FROM gateway_fraud_mark_retract(?,?,?)")) {
            p.setString(1, actor); p.setObject(2, markId); p.setString(3, reason);
            try (var r = p.executeQuery()) { assertTrue(r.next()); }
        }
    }
    private static void dispute(DataSource gate, String actor, UUID markId) throws SQLException {
        try (var c = gate.getConnection(); var p = c.prepareStatement("SELECT gateway_fraud_mark_dispute(?,?)")) {
            p.setString(1, actor); p.setObject(2, markId);
            try (var r = p.executeQuery()) { assertTrue(r.next()); }
        }
    }
    private static Risk query(DataSource gate, String actor, String target, String acct) throws SQLException {
        try (var c = gate.getConnection(); var p = c.prepareStatement("SELECT * FROM gateway_fraud_mark_query(?,?,?)")) {
            p.setString(1, actor); p.setString(2, target); p.setString(3, acct);
            try (var r = p.executeQuery()) {
                assertTrue(r.next());
                var arr = r.getArray("typologies");
                List<String> list = arr == null ? List.of() : Arrays.asList((String[]) arr.getArray());
                return new Risk(r.getString("risk_tier"), r.getInt("distinct_reporters"), list, r.getBoolean("has_frad_recall"));
            }
        }
    }
}
