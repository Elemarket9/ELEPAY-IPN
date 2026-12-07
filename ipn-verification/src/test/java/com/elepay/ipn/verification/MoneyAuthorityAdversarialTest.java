package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import com.elepay.ipn.ledger.JdbcClearingStore.State;
import java.math.BigDecimal;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The restricted runtime role (ipn_app) tries to create money or send it somewhere it was not signed to go. */
@DisplayName("runtime role cannot mint or redirect money")
class MoneyAuthorityAdversarialTest extends AdversarialFixture {
    @BeforeEach void banks() throws Exception { participant("ADV-M1", "1000"); participant("ADV-M2", "1000"); participant("ADV-M3", "1000"); }

    @Test @DisplayName("direct writes to balances, the journal and funding are denied")
    void cannotMint() throws Exception {
        BigDecimal before = total("ADV-M1");
        refused(runtime, "42501", "UPDATE position_stripes SET available=available+1000 WHERE participant='ADV-M1'");
        refused(runtime, "42501", "UPDATE positions SET available=available+1000 WHERE participant='ADV-M1'");
        refused(runtime, "42501", "UPDATE position_accounts SET opening=opening+1000 WHERE participant='ADV-M1'");
        refused(runtime, "42501", "INSERT INTO position_stripes(participant,stripe,available,reserved) VALUES ('ADV-M1',63,1000,0)");
        refused(runtime, "42501", "INSERT INTO journal(seq,shard,shard_seq,transfer,debit,credit,amount,prev_hash,entry_hash) VALUES (999999,0,999999,gen_random_uuid(),'ADV-M2','ADV-M1',1000,'\\x00','\\x00')");
        refused(runtime, "42501", "UPDATE journal_heads SET seq=seq+1");
        refused(runtime, "42501", "SELECT ipn_set_position_stripes('ADV-M1',4)");
        refused(runtime, "42501", "SET ROLE ipn_owner");
        // Funding needs a settlement-agent signature: an unsigned instruction is refused whatever its text.
        assertThrows(java.sql.SQLException.class, () -> exec(runtime, "SELECT ipn_apply_funding('FUND|ADV-M1|1000.00|forged')"));
        assertEquals(before, total("ADV-M1"), "balance unchanged after every attempt");
    }

    @Test @DisplayName("a reservation without the sender's signed instruction is refused")
    void cannotReserveUnsigned() throws Exception {
        UUID id = UUID.randomUUID();
        assertEquals("debit_not_authorized",assertThrows(com.elepay.ipn.kernel.ClearingException.class, () -> store.reserve("ADV-M1", "ADV-M3", id, "25.00")).code());
        assertThrows(java.sql.SQLException.class, () -> exec(runtime, "SELECT * FROM ipn_reserve(\'ADV-M1\',\'ADV-M3\',\'"+id+"\',25,repeat(\'a\',64),gen_random_uuid())"));
        assertEquals(BigDecimal.ZERO, scalar(owner, "SELECT count(*) FROM transfers WHERE id='" + id + "'"), "nothing reserved");
    }

    @Test @DisplayName("a reserved payment cannot be redirected or accepted by another bank")
    void cannotRedirect() throws Exception {
        UUID id = UUID.randomUUID();
        BigDecimal m2 = total("ADV-M2"), m3 = total("ADV-M3");
        assertEquals(State.AWAITING, mandates.reserve(store, "ADV-M1", "ADV-M2", id, "40.00").state());
        refused(runtime, "42501", "UPDATE transfers SET receiver='ADV-M3' WHERE id='" + id + "'");
        refused(runtime, "42501", "UPDATE transfers SET amount=amount*10 WHERE id='" + id + "'");
        // ADV-M3 signs an acceptance for a payment addressed to ADV-M2: refused, nothing moves.
        assertThrows(Exception.class, () -> mandates.decide(store, "ADV-M3", id, Decision.ACCEPT));
        assertEquals(State.SETTLED_FINAL, mandates.decide(store, "ADV-M2", id, Decision.ACCEPT).state());
        assertEquals(m2.add(new BigDecimal("40.00")), total("ADV-M2"), "credited to the signed receiver");
        assertEquals(m3, total("ADV-M3"), "the other bank got nothing");
        assertEquals(BigDecimal.ONE, scalar(owner, "SELECT count(*) FROM journal WHERE transfer='" + id + "' AND credit='ADV-M2'"));
        assertTrue(store.reconcile(), "ledger reconciles");
    }
}
