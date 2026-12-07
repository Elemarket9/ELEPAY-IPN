package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigDecimal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;

/** An attacker holds bank ADV-G1's gateway database login and goes after bank ADV-G2. */
@DisplayName("compromised gateway login cannot reach another participant")
class GatewayLoginAdversarialTest extends AdversarialFixture {
    private static final String LOGIN = "test_adv_gateway", PASSWORD = "disposable-adversarial-gateway-password";
    private PGSimpleDataSource stolen;

    @BeforeEach void login() throws Exception {
        participant("ADV-G1", "500"); participant("ADV-G2", "500");
        exec(owner, "DO $$ BEGIN CREATE ROLE " + LOGIN + " LOGIN IN ROLE ipn_gateway NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD '" + PASSWORD + "'; EXCEPTION WHEN duplicate_object THEN NULL; END $$");
        exec(owner, "UPDATE gateway_principals SET disabled_at=clock_timestamp() WHERE participant='ADV-G1' AND disabled_at IS NULL AND login<>'" + LOGIN + "'");
        exec(owner, "INSERT INTO gateway_principals VALUES ('" + LOGIN + "','ADV-G1') ON CONFLICT DO NOTHING");
        stolen = new PGSimpleDataSource(); stolen.setURL(owner.getURL()); stolen.setUser(LOGIN); stolen.setPassword(PASSWORD);
        stolen.setConnectTimeout(5); stolen.setSocketTimeout(10);
    }

    @Test @DisplayName("no table access at all, own participant or other")
    void noTables() throws Exception {
        for (String table : new String[]{"position_stripes", "positions", "position_accounts", "transfers", "journal", "journal_heads", "participant_event"})
            refused(stolen, "42501", "SELECT * FROM " + table + " LIMIT 1");
        refused(stolen, "42501", "UPDATE position_stripes SET available=available+1 WHERE participant='ADV-G2'");
        refused(stolen, "42501", "UPDATE transfers SET receiver='ADV-G1' WHERE sender='ADV-G2'");
        refused(stolen, "42501", "UPDATE positions SET available=available+1 WHERE participant='ADV-G2'");
    }

    @Test @DisplayName("gateway functions refuse any participant but its own")
    void otherParticipant() throws Exception {
        refused(stolen, "42501", "SELECT * FROM gateway_liquidity('ADV-G2')");
        refused(stolen, "42501", "SELECT * FROM gateway_status('ADV-G2',gen_random_uuid())");
        refused(stolen, "42501", "SELECT gateway_certificate_active('ADV-G2',repeat('a',64))");
        refused(stolen, "42501", "SELECT gateway_notify_channel('ADV-G2')");
    }

    @Test @DisplayName("money functions and role switching are out of reach")
    void noMoneyPath() throws Exception {
        BigDecimal before = total("ADV-G2");
        refused(stolen, "42501", "SELECT * FROM ipn_reserve('ADV-G2','ADV-G1',gen_random_uuid(),100,repeat('a',64),gen_random_uuid())");
        refused(stolen, "42501", "SELECT * FROM ipn_decide('ADV-G1',gen_random_uuid(),true)");
        refused(stolen, "42501", "SELECT ipn_apply_funding('x')");
        refused(stolen, "42501", "SELECT ipn_mark_overdue('ADV-G2',10)");
        refused(stolen, "42501", "SET ROLE ipn_app");
        assertEquals(before, total("ADV-G2"), "the other bank's balance is untouched");
    }
}
