package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** PFMI Principle 7 (V104): predictive burn-rate/runway forecasting, tiered severity, and transactional alert outbox. */
@DisplayName("predictive liquidity & push-alert outbox")
class PredictiveLiquidityAdversarialTest extends AdversarialFixture {
    private static final String A = "PLIQ-A", B = "PLIQ-B";
    private record Forecast(String severity, BigDecimal available, BigDecimal reserved, BigDecimal opening,
                            BigDecimal burnPerMin, Long runwaySec, BigDecimal recommendedTopup) {}
    private record Leased(UUID alertId, String severity, UUID leaseToken, long attempts) {}

    @Test @DisplayName("burn-rate runway escalates NORMAL -> WARNING/CRITICAL, enqueues outbox with lease/nack/ack, and isolates banks")
    void predictiveForecastAndOutboxLifecycle() throws Exception {
        participant(A, "1000"); participant(B, "1000");
        var gateA = mandates.gatewayLogin(A);
        var gateB = mandates.gatewayLogin(B);

        // Fully funded with zero outflow: NORMAL, null runway, zero top-up, no alert transition.
        var f0 = forecast(gateA, A);
        assertEquals("NORMAL", f0.severity());
        assertNull(f0.runwaySec());
        assertEquals(0, BigDecimal.ZERO.compareTo(f0.recommendedTopup()));
        assertNull(evaluate(A), "no transition from initial NORMAL");

        // Cross-bank forecast read is refused.
        refused(gateB, "42501", "SELECT * FROM gateway_liquidity_forecast('" + A + "')");

        // Reserve 500 GHS in the 900s burn window -> 500 GHS available, net_out = 500 -> runway = 900s (<= 1800s WARNING).
        UUID p1 = UUID.randomUUID();
        mandates.reserve(store, A, B, p1, "500.00");
        var f1 = forecast(gateA, A);
        assertEquals("WARNING", f1.severity());
        assertNotNull(f1.runwaySec());
        assertTrue(f1.runwaySec() <= 900 && f1.runwaySec() >= 890, "expected ~900s runway, got " + f1.runwaySec());
        assertTrue(f1.burnPerMin().compareTo(BigDecimal.ZERO) > 0);
        assertTrue(f1.recommendedTopup().compareTo(BigDecimal.ZERO) > 0);

        assertEquals("WARNING", evaluate(A));
        assertNull(evaluate(A), "same severity does not duplicate alert");

        // Reserve another 300 GHS -> 200 GHS available (< 250 floor, runway = 225s <= 600s) -> immediate CRITICAL escalation.
        UUID p2 = UUID.randomUUID();
        mandates.reserve(store, A, B, p2, "300.00");
        assertEquals("CRITICAL", evaluate(A), "escalations bypass cooldown immediately");

        // Transactional outbox contains WARNING then CRITICAL; test lease -> nack -> re-lease -> ack.
        var first = lease(A, 30);
        assertNotNull(first);
        assertEquals("WARNING", first.severity());
        assertEquals(1, first.attempts());
        assertTrue(nack(A, first.alertId(), first.leaseToken(), 0), "nack schedules immediate retry");

        var retried = lease(A, 30);
        assertNotNull(retried);
        assertEquals(first.alertId(), retried.alertId());
        assertEquals(2, retried.attempts());
        assertFalse(ack(B, retried.alertId(), retried.leaseToken()), "other bank cannot ack");
        assertTrue(ack(A, retried.alertId(), retried.leaseToken()));

        var second = lease(A, 30);
        assertNotNull(second);
        assertEquals("CRITICAL", second.severity());
        assertTrue(ack(A, second.alertId(), second.leaseToken()));
        assertNull(lease(A, 30), "outbox drained after both alerts acked");

        // Reject both reservations -> cooldown blocks immediate de-escalation while cooldown > 0, then allows NORMAL when 0.
        mandates.decide(store, B, p1, Decision.REJECT);
        mandates.decide(store, B, p2, Decision.REJECT);
        assertNull(evaluate(A), "cooldown prevents flapping de-escalation immediately");
        exec(owner, "UPDATE ipn_settings SET value=0 WHERE key='liquidity_alert_cooldown_seconds'");
        try {
            assertEquals("NORMAL", evaluate(A));
        } finally {
            exec(owner, "UPDATE ipn_settings SET value=60 WHERE key='liquidity_alert_cooldown_seconds'");
        }

        // Immutability & privilege isolation: runtime cannot forge forecasts or outbox rows; alerts never move money.
        refused(runtime, "42501", "INSERT INTO liquidity_forecasts(participant,sequence,severity,available,reserved,opening,net_outflow_per_minute,recommended_topup,burn_window_seconds) VALUES('" + A + "',99,'CRITICAL',0,0,1000,0,0,900)");
        refused(owner, "P0001", "DELETE FROM liquidity_alert_outbox WHERE participant='" + A + "'");
        assertEquals(0, new BigDecimal("1000").compareTo(total(A)), "predictive alerts never move money");
    }

    private String evaluate(String participant) throws SQLException {
        try (var c = runtime.getConnection(); var p = c.prepareStatement("SELECT liquidity_forecast_evaluate(?)")) {
            p.setString(1, participant);
            try (var r = p.executeQuery()) { r.next(); return r.getString(1); }
        }
    }
    private Forecast forecast(DataSource gateway, String actor) throws SQLException {
        try (var c = gateway.getConnection(); var p = c.prepareStatement("SELECT * FROM gateway_liquidity_forecast(?)")) {
            p.setString(1, actor);
            try (var r = p.executeQuery()) {
                assertTrue(r.next());
                long rw = r.getLong("projected_runway_seconds");
                boolean rwNull = r.wasNull();
                return new Forecast(r.getString("severity"), r.getBigDecimal("available"), r.getBigDecimal("reserved"),
                    r.getBigDecimal("opening"), r.getBigDecimal("net_outflow_per_minute"), rwNull ? null : rw,
                    r.getBigDecimal("recommended_topup"));
            }
        }
    }
    private Leased lease(String actor, int seconds) throws SQLException {
        try (var c = runtime.getConnection(); var p = c.prepareStatement("SELECT * FROM liquidity_outbox_lease(?,?)")) {
            p.setString(1, actor); p.setInt(2, seconds);
            try (var r = p.executeQuery()) {
                return r.next() ? new Leased(r.getObject("alert_id", UUID.class), r.getString("severity"),
                    r.getObject("lease_token", UUID.class), r.getLong("attempts")) : null;
            }
        }
    }
    private boolean ack(String actor, UUID id, UUID token) throws SQLException {
        try (var c = runtime.getConnection(); var p = c.prepareStatement("SELECT liquidity_outbox_ack(?,?,?)")) {
            p.setString(1, actor); p.setObject(2, id); p.setObject(3, token);
            try (var r = p.executeQuery()) { r.next(); return r.getBoolean(1); }
        }
    }
    private boolean nack(String actor, UUID id, UUID token, int retrySec) throws SQLException {
        try (var c = runtime.getConnection(); var p = c.prepareStatement("SELECT liquidity_outbox_nack(?,?,?,?)")) {
            p.setString(1, actor); p.setObject(2, id); p.setObject(3, token); p.setInt(4, retrySec);
            try (var r = p.executeQuery()) { r.next(); return r.getBoolean(1); }
        }
    }
}
