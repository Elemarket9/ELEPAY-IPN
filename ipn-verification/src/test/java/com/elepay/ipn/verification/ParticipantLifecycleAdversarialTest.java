package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import com.elepay.ipn.ledger.JdbcClearingStore.State;
import com.elepay.ipn.operations.Governance;
import com.elepay.ipn.proof.FundingInstruction;
import com.elepay.ipn.proof.KeyAttestation;
import java.math.BigDecimal;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * PFMI Principle 13 default drill (V065): a bank fails with payments in flight both ways. Operators suspend it,
 * declare the default under maker-checker, wind down what was in flight through the normal signed decisions,
 * return its balance through a signed DEFUND and remove it. Nobody else loses money and nothing reopens it.
 */
@DisplayName("participant default and exit")
class ParticipantLifecycleAdversarialTest extends AdversarialFixture {
    private static final String A = "LIFE-A", B = "LIFE-B", C = "LIFE-C";

    @Test @DisplayName("default drill: suspend, declare, wind down, return balance, exit")
    void defaultDrill() throws Exception {
        participant(A, "1000"); participant(B, "1000"); participant(C, "1000");
        exec(owner, """
            DO $$ BEGIN
             IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='test_life_maker') THEN CREATE ROLE test_life_maker LOGIN NOSUPERUSER IN ROLE ipn_maker; END IF;
             IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='test_life_checker') THEN CREATE ROLE test_life_checker LOGIN NOSUPERUSER IN ROLE ipn_checker; END IF;
             IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='test_life_emergency') THEN CREATE ROLE test_life_emergency LOGIN NOSUPERUSER IN ROLE ipn_emergency; END IF;
            END $$""");
        BigDecimal start = total(A).add(total(B)).add(total(C));
        try (var maker = session("test_life_maker"); var checker = session("test_life_checker"); var emergency = session("test_life_emergency")) {
            UUID out = UUID.randomUUID(), in = UUID.randomUUID();
            mandates.reserve(store, A, B, out, "100.00");
            mandates.reserve(store, B, A, in, "40.00");

            // The default is bound to an emergency suspension; without one it cannot be proposed.
            expect("P1403", () -> Governance.declareDefault(maker, UUID.randomUUID(), A, "insolvency notice"));
            expect("42501", () -> Governance.declareDefault(emergency, UUID.randomUUID(), A, "not a maker"));
            Governance.pause(emergency, A, "insolvency notice");
            var stale = Governance.declareDefault(maker, UUID.randomUUID(), A, "insolvency notice");
            Governance.pause(emergency, A, "second notice");
            expect("P1403", () -> approve(checker, stale));
            var declared = Governance.declareDefault(maker, UUID.randomUUID(), A, "insolvency notice");
            expect("42501", () -> Governance.approve(maker, declared.id(), declared.digest()));
            approve(checker, declared);
            expect("P1403", () -> Governance.declareDefault(maker, UUID.randomUUID(), A, "again"));
            assertEquals("DEFAULTED", Governance.lifecycle(checker).stream().filter(l -> l.participant().equals(A)).findFirst().orElseThrow().state());

            // Wind-down: reopening the scope lets in-flight payments finish but admits nothing new.
            approve(checker, Governance.resume(maker, UUID.randomUUID(), A, "wind down in-flight payments"));
            assertEquals("participant_unavailable", assertThrows(ClearingException.class, () -> mandates.reserve(store, A, C, UUID.randomUUID(), "1.00")).code());
            assertEquals("participant_unavailable", assertThrows(ClearingException.class, () -> mandates.reserve(store, C, A, UUID.randomUUID(), "1.00")).code());
            UUID unrelated = UUID.randomUUID();
            mandates.reserve(store, C, B, unrelated, "5.00");
            mandates.decide(store, B, unrelated, Decision.ACCEPT);

            var early = Governance.exit(maker, UUID.randomUUID(), A, "remove participant");
            expect("P1406", () -> approve(checker, early));
            assertEquals(State.SETTLED_FINAL, mandates.decide(store, B, out, Decision.ACCEPT).state());
            assertEquals(State.SETTLED_FINAL, mandates.decide(store, A, in, Decision.ACCEPT).state());
            var unfunded = Governance.exit(maker, UUID.randomUUID(), A, "remove participant");
            expect("P1406", () -> approve(checker, unfunded));

            // No new liquidity; the balance leaves only through a settlement-agent-signed DEFUND.
            BigDecimal remaining = total(A);
            assertEquals(new BigDecimal("940.0000"), remaining);
            assertEquals("P3404", assertThrows(SQLException.class, () -> fund(A, "FUND", "10.00")).getSQLState());
            fund(A, "DEFUND", remaining.toPlainString());
            var exit = Governance.exit(maker, UUID.randomUUID(), A, "remove participant");
            approve(checker, exit);

            // Gone for good: not resumable, not reactivated, not rewritten, invisible to the runtime.
            expect("P1403", () -> Governance.resume(maker, UUID.randomUUID(), A, "reopen"));
            refused(owner, "23514", "UPDATE participants SET status='ACTIVE' WHERE id='" + A + "'");
            refused(owner, "23514", "UPDATE participant_lifecycle SET state='DEFAULTED' WHERE participant='" + A + "'");
            refused(owner, "P0001", "DELETE FROM participant_lifecycle WHERE participant='" + A + "'");
            refused(runtime, "42501", "SELECT * FROM participant_lifecycle");
            refused(runtime, "42501", "SELECT * FROM participant_lifecycle_status()");
            var row = Governance.lifecycle(checker).stream().filter(l -> l.participant().equals(A)).findFirst().orElseThrow();
            assertEquals("EXITED", row.state());
            assertEquals(0L, row.inFlight());
            assertEquals(0, row.balance().signum());
        }
        assertEquals(0, start.subtract(total(A).add(total(B)).add(total(C))).compareTo(new BigDecimal("940")),
            "every unit is accounted for: the only money that left is the signed DEFUND");
        assertEquals(0, reserved(B).signum() + reserved(C).signum(), "no reservation left behind");
        assertTrue(store.reconcile(), "ledger reconciles after the drill");
    }

    private void approve(Connection checker, Governance.Proposal p) throws SQLException {
        Governance.approve(checker, p.id(), Governance.review(checker, p.id()).digest());
    }
    private void fund(String who, String direction, String amount) throws Exception {
        KeyPair pq = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1")); KeyPair ec = g.generateKeyPair();
        String attestation = KeyAttestation.issue(FundingInstruction.AGENT, "agent-life", pq.getPublic(), ec.getPublic(),
            Instant.now().minus(Duration.ofHours(1)), Instant.now().plus(Duration.ofDays(1)), "scheme-life", pq.getPrivate(), ec.getPrivate()).encode();
        var f = FundingInstruction.issue(UUID.randomUUID(), who, direction, new BigDecimal(amount), "agent-life",
            pq.getPublic(), ec.getPublic(), attestation, pq.getPrivate(), ec.getPrivate());
        try (var c = owner.getConnection(); var p = c.prepareStatement("SELECT ipn_apply_funding(?)")) { p.setString(1, f.encode()); p.execute(); }
    }
    private Connection session(String role) throws SQLException {
        var c = owner.getConnection();
        try (var s = c.createStatement()) { s.execute("SET SESSION AUTHORIZATION " + role); s.execute("SET lock_timeout='5s'"); }
        catch (SQLException e) { c.close(); throw e; }
        return c;
    }
    private interface Action { void run() throws Exception; }
    private static void expect(String state, Action a) {
        var e = assertThrows(SQLException.class, a::run);
        assertEquals(state, e.getSQLState(), e.getMessage());
    }
}
