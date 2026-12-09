package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.gateway.DebitMandates;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;

/**
 * V063: the authority reads only its backlog, and several authority processes never take the same message.
 * Before V063 authority_pending() walked every request a bank had ever sent (14-17 s per call over 2 million).
 */
@DisplayName("authority queue: backlog-only reads and exclusive claims")
class AuthorityQueueAdversarialTest extends AdversarialFixture {
    private static final int HISTORY = 100_000;
    private PGSimpleDataSource authority;

    @BeforeEach void setUp() throws Exception {
        participant("ADV-AQ1", "500"); participant("ADV-AQ2", "500");
        authority = new PGSimpleDataSource(); authority.setURL(owner.getURL());
        authority.setUser("test_independent_authority"); authority.setPassword("disposable-authority-password");
    }

    @Test @DisplayName("a large verified history does not slow the authority's work query")
    void historyDoesNotMatter() throws Exception {
        UUID seed = admit("ADV-AQ1");
        mandates.verify("ADV-AQ1", seed);                         // one real, verified request to copy
        copyVerifiedHistory("ADV-AQ1", seed, HISTORY);
        var waiting = new ArrayList<UUID>();
        for (int i = 0; i < 3; i++) waiting.add(admit("ADV-AQ2"));
        try {
            claim(authority);                                     // warm the plan
            release(waiting);
            long started = System.nanoTime();
            var got = claim(authority);
            long ms = (System.nanoTime() - started) / 1_000_000;
            assertTrue(got.containsAll(waiting), "the new messages are found");
            assertTrue(ms < 250, "work query took " + ms + " ms with " + HISTORY + " verified requests behind it");
            assertEquals(0L, scalar(owner, "SELECT count(*) FROM authority_queue q JOIN financial_authorizations f USING(participant,request_id)").longValue(),
                "verified requests never stay queued");
        } finally {
            for (UUID id : waiting) mandates.verify("ADV-AQ2", id);
            removeHistory();
        }
    }

    @Test @DisplayName("two authority processes never claim the same message; release and lease expiry hand it back")
    void exclusiveClaims() throws Exception {
        var ids = new ArrayList<UUID>();
        for (int i = 0; i < 6; i++) ids.add(admit(i % 2 == 0 ? "ADV-AQ1" : "ADV-AQ2"));
        int lease = scalar(owner, "SELECT value FROM ipn_settings WHERE key='authority_claim_lease_seconds'").intValueExact();
        try {
            release(ids);
            var first = new HashSet<UUID>(); var second = new HashSet<UUID>();
            var a = Thread.ofPlatform().start(() -> first.addAll(quietly(() -> claim(authority))));
            var b = Thread.ofPlatform().start(() -> second.addAll(quietly(() -> claim(authority))));
            a.join(); b.join();
            first.retainAll(ids); second.retainAll(ids);
            var overlap = new HashSet<>(first); overlap.retainAll(second);
            assertTrue(overlap.isEmpty(), "claimed twice: " + overlap);
            var union = new HashSet<>(first); union.addAll(second);
            assertEquals(Set.copyOf(ids), union, "every message claimed exactly once");
            Set<UUID> again = new HashSet<>(claim(authority)); again.retainAll(ids);
            assertTrue(again.isEmpty(), "a live claim is not handed out again");
            try (var c = authority.getConnection(); var p = c.prepareStatement("SELECT authority_release(?,?)")) {
                p.setString(1, participantOf(ids.get(0))); p.setObject(2, ids.get(0)); p.execute();
            }
            again = new HashSet<>(claim(authority)); again.retainAll(ids);
            assertEquals(Set.of(ids.get(0)), again, "a released message is claimed again at once");
            exec(owner, "UPDATE ipn_settings SET value=1 WHERE key='authority_claim_lease_seconds'");
            exec(owner, "UPDATE authority_queue SET claimed_until=clock_timestamp()-interval '1 second' WHERE request_id='" + ids.get(1) + "'");
            again = new HashSet<>(claim(authority)); again.retainAll(ids);
            assertTrue(again.contains(ids.get(1)), "an expired lease (crashed process) is claimed again");
            refused(runtime, "42501", "SELECT * FROM authority_pending()");
            refused(runtime, "42501", "SELECT authority_release('ADV-AQ1','" + ids.get(0) + "')");
            refused(runtime, "42501", "UPDATE authority_queue SET claimed_until=NULL");
        } finally {
            exec(owner, "UPDATE ipn_settings SET value=" + lease + " WHERE key='authority_claim_lease_seconds'");
            for (UUID id : ids) mandates.verify(participantOf(id), id);
        }
    }

    private String participantOf(UUID id) throws SQLException {
        try (var c = owner.getConnection(); var p = c.prepareStatement("SELECT participant FROM authenticated_requests WHERE request_id=?")) {
            p.setObject(1, id); try (var r = p.executeQuery()) { r.next(); return r.getString(1); }
        }
    }
    private static List<UUID> claim(PGSimpleDataSource db) throws SQLException {
        var out = new ArrayList<UUID>();
        try (var c = db.getConnection(); var p = c.prepareStatement("SELECT request_id FROM authority_pending()"); var r = p.executeQuery()) {
            while (r.next()) out.add(r.getObject(1, UUID.class));
        }
        return out;
    }
    /** Clears claims other test steps or a running authority may hold on these messages. */
    private void release(List<UUID> ids) throws SQLException {
        for (UUID id : ids) exec(owner, "UPDATE authority_queue SET claimed_until=NULL WHERE request_id='" + id + "'");
    }
    private interface SqlSupplier<T> { T get() throws SQLException; }
    private static <T> T quietly(SqlSupplier<T> s) { try { return s.get(); } catch (SQLException e) { throw new IllegalStateException(e); } }

    private UUID admit(String actor) throws Exception {
        var key = mandates.signer(actor); UUID id = UUID.randomUUID();
        // Authenticated but deliberately invalid status payload; no funds can move.
        var signed = TestMandates.sign(key, "pacs.002", id, Instant.now(), ("queue-" + id).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertTrue(mandates.gateway(actor, DebitMandates.none()).authenticateTrustedFingerprint(actor, key.cert(), signed.message(), signed.pq(), signed.ec()));
        return id;
    }

    /** Removes the copied history so later suites (backup checkpoint, witness) see the usual database size. */
    private void removeHistory() throws SQLException {
        try (var c = bulkOwner.getConnection(); var s = c.createStatement()) {
            c.setAutoCommit(false);
            s.execute("SET LOCAL session_replication_role=replica");     // append-only triggers bypassed for the fixture only
            for (String table : new String[]{"financial_authorizations", "ingress_inbox", "authenticated_requests"})
                s.execute("DELETE FROM " + table + " WHERE request_id IN (SELECT id FROM adv_history)");
            s.execute("DROP TABLE adv_history");
            c.commit();
        }
    }

    /**
     * Copies one verified request {@code n} times as history (owner fixture; triggers and keys bypassed). The copy
     * runs as one fixed PL/pgSQL block that quotes every identifier; values arrive through a bound statement.
     */
    private void copyVerifiedHistory(String participant, UUID seed, int n) throws SQLException {
        try (var c = bulkOwner.getConnection(); var s = c.createStatement()) {
            c.setAutoCommit(false);
            s.execute("SET LOCAL session_replication_role=replica");
            s.execute("DROP TABLE IF EXISTS adv_history");
            s.execute("CREATE TABLE adv_history(id uuid PRIMARY KEY, participant text NOT NULL, seed uuid NOT NULL)");
            try (var p = c.prepareStatement("INSERT INTO adv_history SELECT gen_random_uuid(),?,? FROM generate_series(1,?)")) {
                p.setString(1, participant); p.setObject(2, seed); p.setInt(3, n); p.executeUpdate();
            }
            s.execute("""
                DO $$
                DECLARE t text; cols text; sel text;
                BEGIN
                  FOREACH t IN ARRAY ARRAY['authenticated_requests','ingress_inbox','financial_authorizations'] LOOP
                    SELECT string_agg(format('%I',column_name),',' ORDER BY ordinal_position),
                           string_agg(CASE WHEN column_name='request_id' THEN 'h.id' ELSE format('t.%I',column_name) END,',' ORDER BY ordinal_position)
                      INTO cols,sel FROM information_schema.columns
                     WHERE table_schema='public' AND table_name=t AND is_generated='NEVER';
                    EXECUTE format('INSERT INTO %I(%s) SELECT %s FROM %I t JOIN adv_history h ON t.participant=h.participant AND t.request_id=h.seed',t,cols,sel,t);
                  END LOOP;
                END $$""");
            c.commit();
        }
        exec(bulkOwner, "ANALYZE authenticated_requests"); exec(bulkOwner, "ANALYZE authority_queue");
    }
}
