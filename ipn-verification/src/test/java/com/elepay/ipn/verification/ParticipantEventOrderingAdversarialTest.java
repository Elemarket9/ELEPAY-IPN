package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Uses signed reservations and the real participant stream with separate PostgreSQL sessions. */
class ParticipantEventOrderingAdversarialTest extends AdversarialFixture {
    private static final String A = "EVENT-A", B = "EVENT-B", R = "EVENT-R";
    private static final String RISK_PASSWORD = "disposable-event-risk-worker";
    private record Event(long sequence, UUID transfer) {}

    @BeforeEach void banks() throws Exception {
        for (String bank : List.of(A, B, R)) participant(bank, "1000");
    }

    @Test void unrelatedOpenTransactionDoesNotHideCommittedPayment() throws Exception {
        var login = mandates.gatewayLogin(R);
        try (var unrelated = runtime.getConnection(); var reader = login.getConnection()) {
            long cursor = latest(reader);
            unrelated.setAutoCommit(false);
            xid(unrelated);
            UUID transfer = UUID.randomUUID();
            assertTrue(mandates.authorize(A, R, transfer, "1.00"));
            store.reserve(A, R, transfer, "1.00");
            var visible = events(reader, cursor);
            assertEquals(List.of(transfer), ids(visible), "committed event must be readable before the unrelated transaction ends");
            assertEquals(List.of(transfer), store.events(R, cursor, 1).stream().map(com.elepay.ipn.ledger.JdbcClearingStore.Event::transferId).toList(),
                "the ledger reader must also see the committed event");
            assertTrue(events(reader, visible.getLast().sequence()).isEmpty());
            unrelated.rollback();
        }
        assertTrue(store.reconcile());
    }

    @Test void riskWorkerSeesCommittedReservationBeforeUnrelatedTransactionEnds() throws Exception {
        String sender = "EVENT-RISK";
        participant(sender, "1000");
        // The actual installation grants risk_evaluate to the restricted worker role.
        exec(owner, "CREATE ROLE test_event_risk_worker LOGIN IN ROLE ipn_risk_worker CONNECTION LIMIT 2 PASSWORD '"
            + RISK_PASSWORD + "'");
        var worker = new org.postgresql.ds.PGSimpleDataSource();
        worker.setURL(owner.getURL());
        worker.setUser("test_event_risk_worker");
        worker.setPassword(RISK_PASSWORD);
        try (var unrelated = runtime.getConnection()) {
            unrelated.setAutoCommit(false);
            xid(unrelated);
            UUID transfer = UUID.randomUUID();
            assertTrue(mandates.authorize(sender, R, transfer, "1.00"));
            store.reserve(sender, R, transfer, "1.00");
            assertTrue(scalar(worker, "SELECT risk_evaluate('EVENT-RISK')").intValueExact() >= 0);
            assertEquals(-1, scalar(worker, "SELECT risk_evaluate('EVENT-RISK')").intValueExact());
            assertEquals(1, scalar(owner, "SELECT count(*) FROM risk_assessments_v1 WHERE transfer='" + transfer + "'").intValueExact());
            unrelated.rollback();
        }
        assertTrue(store.reconcile());
    }

    @Test void olderTransactionCommittingLaterCannotFallBehindCursor() throws Exception {
        verifyOverlappingReservations(false);
    }

    @Test void olderTransactionRollingBackCannotCreateGhostEvent() throws Exception {
        verifyOverlappingReservations(true);
    }

    private void verifyOverlappingReservations(boolean rollback) throws Exception {
        var login = mandates.gatewayLogin(R);
        try (var early = runtime.getConnection(); var late = runtime.getConnection(); var reader = login.getConnection()) {
            long cursor = latest(reader);
            UUID first = UUID.randomUUID(), second = UUID.randomUUID();
            assertTrue(mandates.authorize(A, R, first, "1.00"));
            assertTrue(mandates.authorize(B, R, second, "1.00"));
            early.setAutoCommit(false);
            late.setAutoCommit(false);
            long earlyXid = xid(early);
            store.boundTo(early).reserve(A, R, first, "1.00");
            assertTrue(xid(late) > earlyXid);
            store.boundTo(late).reserve(B, R, second, "1.00");
            late.commit();
            var page = events(reader, cursor);
            assertEquals(List.of(second), ids(page), "committed payment must arrive even while an older reservation is uncommitted");
            long afterSecond = page.getLast().sequence();
            if (rollback) early.rollback(); else early.commit();
            var next = events(reader, afterSecond);
            assertEquals(rollback ? List.of() : List.of(first), ids(next));
            if (!rollback) {
                assertTrue(next.getFirst().sequence() > afterSecond);
                assertTrue(events(reader, next.getLast().sequence()).isEmpty());
            }
        }
        assertTrue(store.reconcile());
    }

    private static long xid(Connection c) throws SQLException {
        try (var s = c.createStatement(); var r = s.executeQuery("SELECT pg_current_xact_id()::text::bigint")) {
            assertTrue(r.next());
            return r.getLong(1);
        }
    }

    private static long latest(Connection reader) throws SQLException {
        long cursor = 0;
        for (List<Event> page = events(reader, cursor); !page.isEmpty(); page = events(reader, cursor))
            cursor = page.getLast().sequence();
        return cursor;
    }

    private static List<UUID> ids(List<Event> page) {
        return page.stream().map(Event::transfer).toList();
    }

    private static List<Event> events(Connection c, long after) throws SQLException {
        try (var p = c.prepareStatement("SELECT sequence,transfer FROM gateway_events(?,?)")) {
            p.setString(1, R);
            p.setLong(2, after);
            var result = new ArrayList<Event>();
            try (var rows = p.executeQuery()) {
                while (rows.next()) result.add(new Event(rows.getLong(1), rows.getObject(2, UUID.class)));
            }
            return result;
        }
    }
}
