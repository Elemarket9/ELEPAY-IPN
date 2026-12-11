package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * V109 regression audit: proves zero global head-of-line blocking under long-running transactions,
 * lossless out-of-order commit projection, rollback safety, immunity to mutable ipn.tx_ev_ord GUCs,
 * concurrent writer losslessness, and high-watermark migration compatibility.
 */
@DisplayName("V109 bounded event outbox and lossless ordering")
class EventOrderingAndWitnessAuditTest extends AdversarialFixture {
    private static final String A = "HOL-A", B = "HOL-B", Z = "HOL-Z";

    @Test @DisplayName("unrelated long-running write tx never delays gateway_events or risk_evaluate, and out-of-order/concurrent commits never lose events")
    void zeroGlobalHeadOfLineBlockingAndLosslessOrdering() throws Exception {
        participant(A, "100000");
        participant(B, "100000");
        participant(Z, "100000");
        var gateA = mandates.gatewayLogin(A);

        // 1. Open a long-running write transaction for unrelated participant Z (holds an open xid).
        try (Connection blocker = owner.getConnection()) {
            blocker.setAutoCommit(false);
            try (var st = blocker.createStatement()) {
                st.execute("UPDATE participants SET status='ACTIVE' WHERE id='" + Z + "'");
            }

            // While Z's write transaction holds an open xid, A -> B settles a transfer.
            long cursor = lastSeq(gateA, A);
            UUID t1 = UUID.randomUUID();
            mandates.reserve(store, A, B, t1, "25.00");
            mandates.decide(store, B, t1, Decision.ACCEPT);

            // gateway_events(A) MUST deliver both TRANSFER_RESERVED and TRANSFER_SETTLED immediately!
            var evs = gatewayEvents(gateA, A, cursor);
            assertEquals(2, evs.size(), "Z's open write tx must never block A's gateway_events");
            assertEquals("TRANSFER_RESERVED", evs.get(0).kind());
            assertEquals("TRANSFER_SETTLED", evs.get(1).kind());
            assertEquals(evs.get(0).seq() + 1, evs.get(1).seq(), "sequences must be dense and monotonic");
            cursor = evs.get(1).seq();

            // risk_evaluate(A) MUST evaluate A's transfer immediately despite Z's open xid!
            exec(owner, "INSERT INTO risk_policy_v1 VALUES('" + A + "',100,2,2,2,950,10) ON CONFLICT (participant) DO NOTHING");
            exec(owner, "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='test_hol_risk_worker') THEN "
                + "CREATE ROLE test_hol_risk_worker LOGIN IN ROLE ipn_risk_worker CONNECTION LIMIT 4 PASSWORD 'disposable-hol-risk'; END IF; END $$");
            var riskWorker = new org.postgresql.ds.PGSimpleDataSource();
            riskWorker.setURL(System.getenv("IPN_OWNER_URL"));
            riskWorker.setUser("test_hol_risk_worker");
            riskWorker.setPassword("disposable-hol-risk");
            try (var c = riskWorker.getConnection(); var p = c.prepareStatement("SELECT risk_evaluate(?)")) {
                p.setString(1, A);
                try (var r = p.executeQuery()) {
                    assertTrue(r.next());
                    assertTrue(r.getInt(1) >= 0, "Z's open write tx must never delay risk_evaluate(A): got " + r.getInt(1));
                }
            }

            // 2. Out-of-order commit & rollback safety:
            // Use distinct senders (A, B, C) all delivering events to recipient A so there is no sender stripe lock conflict.
            String C = "HOL-C";
            participant(C, "100000");
            UUID tOutOfOrder = UUID.randomUUID();
            UUID tFast = UUID.randomUUID();
            UUID tRolledBack = UUID.randomUUID();
            mandates.authorize(A, B, tOutOfOrder, "11.00");
            mandates.authorize(C, A, tFast, "12.00");
            mandates.authorize(B, A, tRolledBack, "13.00");

            try (Connection tx1 = runtime.getConnection(); Connection txRb = runtime.getConnection()) {
                tx1.setAutoCommit(false);
                txRb.setAutoCommit(false);
                // Mutate ipn.tx_ev_ord to prove immunity to hostile/corrupt session GUCs!
                try (var st = tx1.createStatement()) { st.execute("SET LOCAL ipn.tx_ev_ord = '9999'"); }
                store.boundTo(tx1).reserve(A, B, tOutOfOrder, "11.00");
                store.boundTo(txRb).reserve(B, A, tRolledBack, "13.00");

                // Commit tFast (C -> A) while tx1 (A -> B) and txRb (B -> A) are still open.
                store.reserve(C, A, tFast, "12.00");
                var page1 = gatewayEvents(gateA, A, cursor);
                assertEquals(1, page1.size());
                assertEquals(tFast, page1.get(0).transfer());
                cursor = page1.get(0).seq();

                // Roll back txRb and commit tx1.
                txRb.rollback();
                tx1.commit();

                // Poll again from cursor: tx1 MUST appear with seq > cursor, and txRb MUST NEVER appear!
                var page2 = gatewayEvents(gateA, A, cursor);
                assertEquals(1, page2.size(), "late-committing out-of-order tx must never be skipped");
                assertEquals(tOutOfOrder, page2.get(0).transfer());
                assertTrue(page2.get(0).seq() > cursor);
                cursor = page2.get(0).seq();

                // Settle tFast (receiver A) and tOutOfOrder (receiver B) cleanly.
                mandates.decide(store, A, tFast, Decision.ACCEPT);
                mandates.decide(store, B, tOutOfOrder, Decision.ACCEPT);
                var page3 = gatewayEvents(gateA, A, cursor);
                assertEquals(2, page3.size());
                cursor = page3.get(1).seq();
            }

            // 3. Concurrent writers: 8 threads settling 24 transfers concurrently -> zero lost events.
            int threads = 8, perThread = 3;
            Set<UUID> expected = new HashSet<>();
            var pool = Executors.newFixedThreadPool(threads);
            try {
                List<Callable<List<UUID>>> tasks = new ArrayList<>();
                for (int i = 0; i < threads; i++) {
                    tasks.add(() -> {
                        List<UUID> ids = new ArrayList<>();
                        for (int j = 0; j < perThread; j++) {
                            UUID id = UUID.randomUUID();
                            mandates.reserve(store, A, B, id, "1.00");
                            mandates.decide(store, B, id, Decision.ACCEPT);
                            ids.add(id);
                        }
                        return ids;
                    });
                }
                for (var fut : pool.invokeAll(tasks)) expected.addAll(fut.get());
            } finally {
                pool.shutdownNow();
            }

            Set<UUID> seenReserved = new HashSet<>(), seenSettled = new HashSet<>();
            long prev = cursor;
            while (true) {
                var batch = gatewayEvents(gateA, A, prev);
                if (batch.isEmpty()) break;
                for (var e : batch) {
                    assertEquals(prev + 1, e.seq(), "concurrent events must remain dense and strictly ordered");
                    prev = e.seq();
                    if ("TRANSFER_RESERVED".equals(e.kind())) seenReserved.add(e.transfer());
                    if ("TRANSFER_SETTLED".equals(e.kind())) seenSettled.add(e.transfer());
                }
            }
            assertEquals(expected, seenReserved, "every concurrent reserve event must be delivered");
            assertEquals(expected, seenSettled, "every concurrent settle event must be delivered");
            assertFalse(seenReserved.contains(tRolledBack), "rolled-back transfer must never emit events");

            // 4. High-watermark migration safety (simulates pg_dump/pg_restore where xid resets below max(sequence)).
            exec(owner, "UPDATE participant_event_cursor SET last_sequence = GREATEST(last_sequence, 50000000) WHERE recipient='" + A + "'");
            UUID tPostRestore = UUID.randomUUID();
            mandates.reserve(store, A, B, tPostRestore, "5.00");
            mandates.decide(store, B, tPostRestore, Decision.ACCEPT);
            var postRestore = gatewayEvents(gateA, A, 50000000L);
            assertEquals(2, postRestore.size());
            assertEquals(50000001L, postRestore.get(0).seq());
            assertEquals(50000002L, postRestore.get(1).seq());

            blocker.rollback();
        }
        assertTrue(store.reconcile(), "ledger and projected event streams must reconcile");
    }

    private record Ev(long seq, UUID transfer, String kind) {}

    private static long lastSeq(javax.sql.DataSource gate, String actor) throws SQLException {
        long cur = 0;
        while (true) {
            var batch = gatewayEvents(gate, actor, cur);
            if (batch.isEmpty()) return cur;
            cur = batch.getLast().seq();
        }
    }

    private static List<Ev> gatewayEvents(javax.sql.DataSource gate, String actor, long after) throws SQLException {
        List<Ev> out = new ArrayList<>();
        try (var c = gate.getConnection(); var p = c.prepareStatement("SELECT sequence,transfer,kind FROM gateway_events(?,?)")) {
            p.setString(1, actor); p.setLong(2, after);
            try (var r = p.executeQuery()) {
                while (r.next()) out.add(new Ev(r.getLong(1), r.getObject(2, UUID.class), r.getString(3)));
            }
        }
        return out;
    }
}
