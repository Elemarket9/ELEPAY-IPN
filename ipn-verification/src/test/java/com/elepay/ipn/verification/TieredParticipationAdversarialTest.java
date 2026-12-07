package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.SQLException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** PFMI Principle 19 (V069): indirect participants are registered against a direct sponsor and reported. */
@DisplayName("indirect participant register")
class TieredParticipationAdversarialTest extends AdversarialFixture {
    @Test @DisplayName("sponsors are direct participants, the register is owner-only, operators see the counts")
    void register() throws Exception {
        participant("TIER-S", "100");
        exec(owner, """
            DO $$ BEGIN
             IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='test_tier_checker') THEN CREATE ROLE test_tier_checker LOGIN NOSUPERUSER IN ROLE ipn_checker; END IF;
            END $$""");
        exec(owner, "INSERT INTO indirect_participants(indirect_id,sponsor,since) VALUES ('TIER-EMI-1','TIER-S',current_date),('TIER-EMI-2','TIER-S',current_date)");
        exec(owner, "INSERT INTO indirect_participants(indirect_id,sponsor,since,until) VALUES ('TIER-EMI-3','TIER-S',current_date-10,current_date-1)");
        refused(owner, "23514", "INSERT INTO indirect_participants(indirect_id,sponsor,since) VALUES ('TIER-S','TIER-S',current_date)");
        refused(owner, "23503", "INSERT INTO indirect_participants(indirect_id,sponsor,since) VALUES ('TIER-EMI-4','NO-SUCH-BANK',current_date)");
        refused(runtime, "42501", "SELECT * FROM indirect_participants");
        refused(runtime, "42501", "SELECT * FROM tiered_participation_report()");
        try (var c = owner.getConnection(); var s = c.createStatement()) {
            s.execute("SET SESSION AUTHORIZATION test_tier_checker");
            try (var r = s.executeQuery("SELECT active_indirect,ended_indirect FROM tiered_participation_report() WHERE sponsor='TIER-S'")) {
                r.next(); assertEquals(2L, r.getLong(1)); assertEquals(1L, r.getLong(2));
            }
        } catch (SQLException e) { throw new AssertionError(e); }
    }
}
