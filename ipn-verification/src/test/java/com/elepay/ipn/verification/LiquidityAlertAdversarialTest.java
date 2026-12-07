package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** PFMI Principle 7 (V066): a bank is told when its liquidity runs low and when it recovers, and nobody else is. */
@DisplayName("low-liquidity alerts")
class LiquidityAlertAdversarialTest extends AdversarialFixture {
    private static final String A = "LIQ-A", B = "LIQ-B";
    private record Alert(long sequence, String kind, BigDecimal available, BigDecimal floor) {}

    @Test @DisplayName("LOW below the floor, RECOVERED above it, once each, visible only to the bank itself")
    void alertsFollowTheBalance() throws Exception {
        participant(A, "1000"); participant(B, "1000");
        assertNull(check(A), "a fully funded bank raises nothing");

        UUID big = UUID.randomUUID();
        mandates.reserve(store, A, B, big, "800.00");      // 80% in use; the default floor is 25% of 1,000
        assertEquals("LOW", check(A));
        assertNull(check(A), "the same state is not raised twice");

        var gateA = mandates.gatewayLogin(A);
        var alerts = alerts(gateA, A, 0);
        assertEquals(1, alerts.size());
        assertEquals("LOW", alerts.get(0).kind());
        assertEquals(0, new BigDecimal("200").compareTo(alerts.get(0).available()));
        assertEquals(0, new BigDecimal("250").compareTo(alerts.get(0).floor()));
        refused(mandates.gatewayLogin(B), "42501", "SELECT * FROM gateway_liquidity_alerts('" + A + "',0)");

        mandates.decide(store, B, big, Decision.REJECT);
        assertEquals("RECOVERED", check(A));
        assertEquals(List.of("RECOVERED"), alerts(gateA, A, alerts.get(0).sequence()).stream().map(Alert::kind).toList());

        // The owner-set absolute minimum wins when it is higher.
        exec(owner, "INSERT INTO native_liquidity_threshold VALUES('" + A + "',1500)");
        try { assertEquals("LOW", check(A)); }
        finally { exec(owner, "DELETE FROM native_liquidity_threshold WHERE participant='" + A + "'"); }
        assertEquals("RECOVERED", check(A));
        assertEquals(4, alerts(gateA, A, 0).size());

        refused(runtime, "42501", "INSERT INTO liquidity_alerts(participant,sequence,kind,available,floor) VALUES('" + A + "',99,'LOW',0,0)");
        refused(runtime, "42501", "UPDATE liquidity_alert_state SET low=false");
        refused(owner, "P0001", "DELETE FROM liquidity_alerts WHERE participant='" + A + "'");
        refused(mandates.gatewayLogin(A), "42501", "SELECT liquidity_alert_check('" + B + "')");
        assertEquals(0, new BigDecimal("1000").compareTo(total(A)), "alerts never move money");
    }

    private String check(String participant) throws SQLException {
        try (var c = runtime.getConnection(); var p = c.prepareStatement("SELECT liquidity_alert_check(?)")) {
            p.setString(1, participant);
            try (var r = p.executeQuery()) { r.next(); return r.getString(1); }
        }
    }
    private static List<Alert> alerts(DataSource gateway, String actor, long after) throws SQLException {
        try (var c = gateway.getConnection(); var p = c.prepareStatement("SELECT * FROM gateway_liquidity_alerts(?,?)")) {
            p.setString(1, actor); p.setLong(2, after);
            try (var r = p.executeQuery()) {
                var out = new ArrayList<Alert>();
                while (r.next()) out.add(new Alert(r.getLong("sequence"), r.getString("kind"), r.getBigDecimal("available"), r.getBigDecimal("floor")));
                return out;
            }
        }
    }
}
