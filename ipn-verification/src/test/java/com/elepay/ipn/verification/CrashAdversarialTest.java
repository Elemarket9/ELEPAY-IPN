package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import com.elepay.ipn.ledger.JdbcClearingStore.State;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** A clearing process dies at the worst moments. Funds are neither spent twice nor lost. */
@DisplayName("process killed between reserve and decide")
class CrashAdversarialTest extends AdversarialFixture {
    @BeforeEach void banks() throws Exception { participant("ADV-C1", "800"); participant("ADV-C2", "800"); }

    private Process child(String... args) throws Exception {
        String classpath = System.getenv("IPN_TEST_CLASSPATH");
        assertTrue(classpath != null && !classpath.isBlank(), "IPN_TEST_CLASSPATH must name the test classpath");
        var command = new ArrayList<>(List.of(java.nio.file.Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-cp", classpath, CrashingReserver.class.getName()));
        command.addAll(List.of(args));
        return new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
    }

    @Test @DisplayName("hold survives the crash, a retry does not hold twice, the decision settles once")
    void killedAfterReserve() throws Exception {
        UUID id = UUID.randomUUID();
        BigDecimal c1 = total("ADV-C1"), c2 = total("ADV-C2"), held = reserved("ADV-C1");
        assertTrue(mandates.authorize("ADV-C1", "ADV-C2", id, "33.00"), "signed instruction admitted");
        var p = child("reserve", "ADV-C1", "ADV-C2", id.toString(), "33.00");
        assertTrue(p.waitFor(60, TimeUnit.SECONDS), "child finished");
        assertEquals(137, p.exitValue(), "child died right after reserving");
        assertEquals(State.AWAITING, store.inquiry("ADV-C1", id).state(), "reservation committed before the crash");
        assertEquals(held.add(new BigDecimal("33.00")), reserved("ADV-C1"), "exactly one hold");
        // The restarted worker retries the same instruction: the same transfer comes back, no second hold.
        assertEquals(State.AWAITING, store.reserve("ADV-C1", "ADV-C2", id, "33.00").state());
        assertEquals(held.add(new BigDecimal("33.00")), reserved("ADV-C1"), "retry did not hold again");
        assertEquals(BigDecimal.ONE, scalar(owner, "SELECT count(*) FROM transfers WHERE id='" + id + "'"));
        assertEquals(State.SETTLED_FINAL, mandates.decide(store, "ADV-C2", id, Decision.ACCEPT).state());
        assertEquals(State.SETTLED_FINAL, store.decide("ADV-C2", id, Decision.ACCEPT).state(), "repeated decision is idempotent");
        assertEquals(BigDecimal.ONE, scalar(owner, "SELECT count(*) FROM journal WHERE transfer='" + id + "'"), "posted once");
        assertEquals(held, reserved("ADV-C1"), "hold released by settlement");
        assertEquals(c1.subtract(new BigDecimal("33.00")), total("ADV-C1"));
        assertEquals(c2.add(new BigDecimal("33.00")), total("ADV-C2"));
        assertTrue(store.reconcile());
    }

    @Test @DisplayName("killed in the middle of the decision: nothing half-applied, the hold is kept")
    void killedDuringDecide() throws Exception {
        UUID id = UUID.randomUUID();
        BigDecimal c1 = total("ADV-C1"), c2 = total("ADV-C2");
        assertEquals(State.AWAITING, mandates.reserve(store, "ADV-C1", "ADV-C2", id, "21.00").state());
        BigDecimal held = reserved("ADV-C1");
        assertTrue(mandates.authorizeDecision("ADV-C2", id, Decision.ACCEPT), "signed acceptance admitted");
        // Hold both banks' balance rows so the child's decision blocks inside its transaction.
        try (var c = owner.getConnection()) {
            c.setAutoCommit(false);
            try (var s = c.createStatement()) { s.execute("SELECT 1 FROM position_stripes WHERE participant IN ('ADV-C1','ADV-C2') ORDER BY participant,stripe FOR UPDATE"); }
            var p = child("decide", "ADV-C2", id.toString());
            int pid = 0;
            for (int i = 0; i < 300 && pid == 0; i++) {
                pid = scalar(owner, "SELECT coalesce(max(pid),0) FROM pg_stat_activity WHERE application_name='adv-crash-" + id + "' AND wait_event_type='Lock'").intValue();
                if (pid == 0) Thread.sleep(50);
            }
            assertTrue(pid != 0, "decision is blocked mid-transaction");
            p.destroyForcibly().waitFor(30, TimeUnit.SECONDS);       // the clearing process dies...
            exec(owner, "SELECT pg_terminate_backend(" + pid + ")");     // ...and its database session with it
            c.rollback();
        }
        assertEquals(State.AWAITING, store.inquiry("ADV-C1", id).state(), "decision rolled back entirely");
        assertEquals(BigDecimal.ZERO, scalar(owner, "SELECT count(*) FROM journal WHERE transfer='" + id + "'"), "no ledger entry");
        assertEquals(held, reserved("ADV-C1"), "hold kept");
        assertEquals(c2, total("ADV-C2"), "receiver not credited");
        assertEquals(State.SETTLED_FINAL, store.decide("ADV-C2", id, Decision.ACCEPT).state(), "the restarted worker completes it");
        assertEquals(BigDecimal.ONE, scalar(owner, "SELECT count(*) FROM journal WHERE transfer='" + id + "'"), "posted once");
        assertEquals(c1.subtract(new BigDecimal("21.00")), total("ADV-C1"));
        assertEquals(c2.add(new BigDecimal("21.00")), total("ADV-C2"));
        assertTrue(store.reconcile());
    }
}
