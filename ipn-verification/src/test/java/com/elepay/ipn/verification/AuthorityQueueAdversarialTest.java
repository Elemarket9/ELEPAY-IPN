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
 * Verifies that authority queue claims are exclusive across authority processes.
 */
@DisplayName("authority queue: exclusive claims")
class AuthorityQueueAdversarialTest extends AdversarialFixture {
    private PGSimpleDataSource authority;

    @BeforeEach void setUp() throws Exception {
        participant("ADV-AQ1", "500"); participant("ADV-AQ2", "500");
        authority = new PGSimpleDataSource(); authority.setURL(owner.getURL());
        authority.setUser("test_independent_authority"); authority.setPassword("disposable-authority-password");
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
}
