package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.clearing.NativeDispatch;
import com.elepay.ipn.gateway.DebitMandates;
import com.elepay.ipn.iso.IsoProfile;
import java.sql.SQLException;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * V067: clearing workers read only their backlog. Before V067 each claim walked every request a bank had ever sent,
 * so a year of history made every payment slower to pick up.
 */
@DisplayName("dispatch queue: backlog-only claims")
class DispatchQueueAdversarialTest extends AdversarialFixture {
    private static final int HISTORY = 100_000;
    private static final String BANK = "ADV-DQ1", IDLE = "ADV-DQ2";

    @Test @DisplayName("the queue holds exactly what the old history definition calls dispatchable")
    void queueMatchesTheHistoryDefinition() throws Exception {
        participant(BANK, "500"); participant(IDLE, "500");
        UUID waiting = admit(BANK);
        assertEquals(1L, scalar(owner, "SELECT count(*) FROM dispatch_queue WHERE request_id='" + waiting + "' AND lane='PAYMENT'").longValue(), "queued on admission");
        assertEquals(0L, scalar(owner, """
            WITH old AS (
             SELECT a.participant,a.request_id,'PAYMENT' AS lane FROM authenticated_requests a JOIN ingress_inbox i USING(participant,request_id)
              WHERE a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004')
                AND (a.operation='pacs.028' OR EXISTS(SELECT 1 FROM financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id))
                AND NOT EXISTS(SELECT 1 FROM iso_processing_results r WHERE r.participant=a.participant AND r.request_id=a.request_id)
             UNION ALL
             SELECT a.participant,a.request_id,'REVIEW' FROM authenticated_requests a JOIN ingress_inbox i USING(participant,request_id)
              WHERE a.operation='ipn.customer.review'
                AND EXISTS(SELECT 1 FROM financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id)
                AND NOT EXISTS(SELECT 1 FROM customer_review_receipts r WHERE r.participant=a.participant AND r.request_id=a.request_id)
             UNION ALL
             SELECT a.participant,a.request_id,'COP' FROM authenticated_requests a JOIN ingress_inbox i USING(participant,request_id)
              WHERE a.operation IN ('ipn.cop.request','ipn.cop.answer')
                AND NOT EXISTS(SELECT 1 FROM verified_cop_receipts r WHERE r.participant=a.participant AND r.request_id=a.request_id))
            SELECT count(*) FROM ((SELECT * FROM old EXCEPT SELECT participant,request_id,lane FROM dispatch_queue)
                            UNION ALL (SELECT participant,request_id,lane FROM dispatch_queue EXCEPT SELECT * FROM old)) d""").longValue(),
            "queue and history definition agree for every bank and lane");
        process(BANK);
        assertEquals(0L, scalar(owner, "SELECT count(*) FROM dispatch_queue WHERE request_id='" + waiting + "'").longValue(), "a receipt takes it out");
        refused(runtime, "42501", "SELECT * FROM dispatch_queue");
        refused(runtime, "42501", "DELETE FROM dispatch_queue");
    }

    @Test @DisplayName("a large processed history does not slow the claim")
    void historyDoesNotMatter() throws Exception {
        participant(BANK, "500"); participant(IDLE, "500");
        UUID seed = admit(BANK);
        process(BANK);
        copyProcessedHistory(BANK, seed, HISTORY);
        UUID waiting = admit(BANK);
        try (var c = runtime.getConnection(); var p = c.prepareStatement("SELECT claim_native_dispatch(?)")) {
            p.setString(1, IDLE);
            try (var r = p.executeQuery()) { r.next(); assertNull(r.getObject(1), "nothing for the idle bank"); }
            p.setString(1, BANK);
            long started = System.nanoTime();
            UUID got;
            try (var r = p.executeQuery()) { r.next(); got = r.getObject(1, UUID.class); }
            long ms = (System.nanoTime() - started) / 1_000_000;
            assertEquals(waiting, got, "the new request is claimed");
            assertTrue(ms < 250, "claim took " + ms + " ms with " + HISTORY + " processed requests behind it");
        } finally {
            exec(owner, "UPDATE native_dispatch_leases SET next_attempt=clock_timestamp() WHERE request_id='" + waiting + "'");
            process(BANK);
            removeHistory();
        }
    }

    /** A signed status inquiry with a payload the profile rejects: queued at admission, never moves money. */
    private UUID admit(String actor) throws Exception {
        var key = mandates.signer(actor); UUID id = UUID.randomUUID();
        var signed = TestMandates.sign(key, "pacs.028", id, Instant.now(), ("queue-" + id).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertTrue(mandates.gateway(actor, DebitMandates.none()).authenticateTrustedFingerprint(actor, key.cert(), signed.message(), signed.pq(), signed.ec()));
        return id;
    }
    private void process(String actor) throws Exception {
        var dispatch = new NativeDispatch(runtime, new IsoProfile());
        for (int i = 0; i < 10 && dispatch.runOnce(actor); i++) { /* drain this bank's queue */ }
    }

    /** Copies one processed request {@code n} times as history (owner fixture; triggers bypassed, identifiers quoted). */
    private void copyProcessedHistory(String participant, UUID seed, int n) throws SQLException {
        try (var c = bulkOwner.getConnection(); var s = c.createStatement()) {
            c.setAutoCommit(false);
            s.execute("SET LOCAL session_replication_role=replica");
            s.execute("DROP TABLE IF EXISTS adv_dispatch_history");
            s.execute("CREATE TABLE adv_dispatch_history(id uuid PRIMARY KEY, participant text NOT NULL, seed uuid NOT NULL)");
            try (var p = c.prepareStatement("INSERT INTO adv_dispatch_history SELECT gen_random_uuid(),?,? FROM generate_series(1,?)")) {
                p.setString(1, participant); p.setObject(2, seed); p.setInt(3, n); p.executeUpdate();
            }
            s.execute("""
                DO $$
                DECLARE t text; cols text; sel text;
                BEGIN
                  FOREACH t IN ARRAY ARRAY['authenticated_requests','ingress_inbox','iso_processing_results'] LOOP
                    SELECT string_agg(format('%I',column_name),',' ORDER BY ordinal_position),
                           string_agg(CASE WHEN column_name='request_id' THEN 'h.id' ELSE format('t.%I',column_name) END,',' ORDER BY ordinal_position)
                      INTO cols,sel FROM information_schema.columns
                     WHERE table_schema='public' AND table_name=t AND is_generated='NEVER';
                    EXECUTE format('INSERT INTO %I(%s) SELECT %s FROM %I t JOIN adv_dispatch_history h ON t.participant=h.participant AND t.request_id=h.seed',t,cols,sel,t);
                  END LOOP;
                END $$""");
            c.commit();
        }
        exec(bulkOwner, "ANALYZE authenticated_requests"); exec(bulkOwner, "ANALYZE dispatch_queue");
    }
    private void removeHistory() throws SQLException {
        try (var c = bulkOwner.getConnection(); var s = c.createStatement()) {
            c.setAutoCommit(false);
            s.execute("SET LOCAL session_replication_role=replica");
            for (String table : new String[]{"iso_processing_results", "ingress_inbox", "authenticated_requests"})
                s.execute("DELETE FROM " + table + " WHERE request_id IN (SELECT id FROM adv_dispatch_history)");
            s.execute("DROP TABLE adv_dispatch_history");
            c.commit();
        }
    }
}
