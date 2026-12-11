package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import java.math.BigDecimal;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** V105: Interbank dispute & recall SLA deadlines, hash-bound evidence exchange, escalation, and strict party scoping. */
@DisplayName("interbank dispute & recall lifecycle")
class DisputeManagementAdversarialTest extends AdversarialFixture {
    private static final String A = "DISP-A", B = "DISP-B", C = "DISP-C";

    @Test @DisplayName("FRAD gets accelerated SLA, parties exchange hash-bound evidence, third parties are denied, and SLA breach escalates without moving money")
    void disputeLifecycleAndPartyIsolation() throws Exception {
        participant(A, "1000"); participant(B, "1000"); participant(C, "1000");
        var gateA = mandates.gatewayLogin(A);
        var gateB = mandates.gatewayLogin(B);
        var gateC = mandates.gatewayLogin(C);

        // Settle a payment A -> B and open a FRAD recall case via iso_transfer_reference + iso_recall_cases.
        UUID uetr = UUID.randomUUID();
        mandates.reserve(store, A, B, uetr, "250.00");
        mandates.decide(store, B, uetr, Decision.ACCEPT);
        exec(owner, "INSERT INTO iso_transfer_reference(uetr,sender,original_message_id,end_to_end_id,transaction_id) VALUES('"
            + uetr + "','" + A + "','MSG-DISP-1','E2E-DISP-1','TX-DISP-1')");
        exec(runtime, "SELECT claim_transaction_identity('" + A + "','" + uetr + "','ISO20022_UETR','*','" + uetr + "')");
        exec(runtime, "SELECT claim_transaction_identity('" + A + "','" + uetr + "','ISO20022_MSGID','" + A + "','MSG-DISP-1')");
        exec(runtime, "SELECT claim_transaction_identity('" + A + "','" + uetr + "','ISO20022_TXID','" + A + "','TX-DISP-1')");
        exec(owner, "INSERT INTO iso_recall_cases(original_uetr,requester,recipient,assignment_id,cancellation_id,reason,kind,original_state,body_hash) VALUES('"
            + uetr + "','" + A + "','" + B + "','ASGN-1','CXL-1','FRAD','RECALL','SETTLED_FINAL','" + "a".repeat(64) + "')");
        assertTrue(store.reconcile(), "ledger reconciles with recall case");

        // Both requester (A) and recipient (B) can read the dispute with an automatic 4-hour FRAD SLA; third party (C) sees nothing.
        try (var c = gateA.getConnection(); var p = c.prepareStatement("SELECT * FROM gateway_dispute_get(?,?)")) {
            p.setString(1, A); p.setObject(2, uetr);
            try (var r = p.executeQuery()) {
                assertTrue(r.next());
                assertEquals("FRAD", r.getString("reason"));
                assertEquals("OPEN", r.getString("case_outcome"));
                var opened = r.getObject("opened_at", OffsetDateTime.class).toInstant();
                var deadline = r.getObject("response_deadline_at", OffsetDateTime.class).toInstant();
                assertEquals(14400, java.time.Duration.between(opened, deadline).getSeconds(), "FRAD uses dispute_fraud_sla_seconds");
                assertNull(r.getString("escalation_reason"));
            }
        }
        try (var c = gateC.getConnection(); var p = c.prepareStatement("SELECT * FROM gateway_dispute_get(?,?)")) {
            p.setString(1, C); p.setObject(2, uetr);
            try (var r = p.executeQuery()) { assertTrue(!r.next(), "third party cannot see dispute"); }
        }

        // Requester A and recipient B submit hash-bound evidence; third party C is refused.
        long seq1 = submitEvidence(gateA, A, uetr, "POLICE_REPORT", "b".repeat(64), "Police case #123");
        long seq2 = submitEvidence(gateB, B, uetr, "BENEFICIARY_STATEMENT", "c".repeat(64), "Account review");
        assertEquals(1L, seq1);
        assertEquals(2L, seq2);
        refused(gateC, "P0002", "SELECT gateway_dispute_evidence_submit('" + C + "','" + uetr + "','FRAUD_ANALYSIS','" + "d".repeat(64) + "',NULL)");
        refused(gateC, "P0002", "SELECT * FROM gateway_dispute_evidence_list('" + C + "','" + uetr + "')");

        // Immutability: neither deadline nor evidence content may be mutated.
        refused(owner, "P0001", "UPDATE dispute_case_deadlines SET response_deadline_at = clock_timestamp() - interval '1 minute' WHERE original_uetr='" + uetr + "'");
        refused(owner, "P0001", "UPDATE dispute_evidence SET content_sha256 = '" + "f".repeat(64) + "' WHERE original_uetr='" + uetr + "'");

        // Open a second overdue recall case (opened 5h ago > 4h FRAD SLA) to verify automated SLA escalation sweeper.
        UUID overdueUetr = UUID.randomUUID();
        mandates.reserve(store, A, B, overdueUetr, "10.00");
        mandates.decide(store, B, overdueUetr, Decision.ACCEPT);
        exec(owner, "INSERT INTO iso_transfer_reference(uetr,sender,original_message_id,end_to_end_id,transaction_id) VALUES('"
            + overdueUetr + "','" + A + "','MSG-DISP-2','E2E-DISP-2','TX-DISP-2')");
        exec(runtime, "SELECT claim_transaction_identity('" + A + "','" + overdueUetr + "','ISO20022_UETR','*','" + overdueUetr + "')");
        exec(runtime, "SELECT claim_transaction_identity('" + A + "','" + overdueUetr + "','ISO20022_MSGID','" + A + "','MSG-DISP-2')");
        exec(runtime, "SELECT claim_transaction_identity('" + A + "','" + overdueUetr + "','ISO20022_TXID','" + A + "','TX-DISP-2')");
        exec(owner, "INSERT INTO iso_recall_cases(original_uetr,requester,recipient,assignment_id,cancellation_id,reason,kind,original_state,body_hash,opened_at) VALUES('"
            + overdueUetr + "','" + A + "','" + B + "','ASGN-2','CXL-2','FRAD','RECALL','SETTLED_FINAL','" + "a".repeat(64) + "',clock_timestamp() - interval '5 hours')");
        try (var c = runtime.getConnection(); var p = c.prepareStatement("SELECT dispute_escalate_overdue(NULL)")) {
            try (var r = p.executeQuery()) { r.next(); assertEquals(1, r.getInt(1)); }
        }
        try (var c = gateB.getConnection(); var p = c.prepareStatement("SELECT escalated_at,escalation_reason FROM gateway_dispute_get(?,?)")) {
            p.setString(1, B); p.setObject(2, overdueUetr);
            try (var r = p.executeQuery()) {
                assertTrue(r.next());
                assertNotNull(r.getObject("escalated_at", OffsetDateTime.class));
                assertEquals("SLA_BREACHED", r.getString("escalation_reason"));
            }
        }

        // Expanded ISO RJCR reason codes (e.g. CUST) are accepted without mutating settled balances; post-resolution escalation & evidence are refused.
        exec(owner, "INSERT INTO iso_recall_resolutions(original_uetr,responder,message_id,outcome,reason,body_hash) VALUES('"
            + uetr + "','" + B + "','RES-CUST-1','RJCR','CUST','" + "e".repeat(64) + "')");
        refused(gateA, "23514", "SELECT * FROM gateway_dispute_escalate('" + A + "','" + uetr + "','FRAUD_ESCALATION')");
        refused(gateA, "23514", "SELECT gateway_dispute_evidence_submit('" + A + "','" + uetr + "','FRAUD_ANALYSIS','" + "f".repeat(64) + "',NULL)");
        refused(owner, "P0001", "DELETE FROM dispute_evidence WHERE original_uetr='" + uetr + "'");
        assertEquals(0, new BigDecimal("740").compareTo(total(A)), "disputes never rewrite settled balances");
        assertEquals(0, new BigDecimal("1260").compareTo(total(B)), "disputes never rewrite settled balances");
    }

    private static long submitEvidence(DataSource gate, String actor, UUID uetr, String type, String sha, String note) throws SQLException {
        try (var c = gate.getConnection(); var p = c.prepareStatement("SELECT gateway_dispute_evidence_submit(?,?,?,?,?)")) {
            p.setString(1, actor); p.setObject(2, uetr); p.setString(3, type); p.setString(4, sha); p.setString(5, note);
            try (var r = p.executeQuery()) { r.next(); return r.getLong(1); }
        }
    }
}
