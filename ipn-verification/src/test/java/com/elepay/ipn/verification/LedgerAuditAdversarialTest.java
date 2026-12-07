package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.*;
import com.elepay.ipn.clearing.IsoClearingProcessor;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.AuditLog;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.ledger.RuntimeIsolation;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class LedgerAuditAdversarialTest extends AdversarialFixture {
    @BeforeEach void banks()throws Exception {participant("ADV-L1","500");participant("ADV-L2","500");}

    @Test void committedAndRolledBackOperationsAreDistinguishable()throws Exception {
        UUID committed=UUID.randomUUID(), staged=UUID.randomUUID(), denied=UUID.randomUUID(), invalid=UUID.randomUUID();
        var bytes=new ByteArrayOutputStream();
        try(var capture=new PrintStream(bytes,true,StandardCharsets.UTF_8)){
            AuditLog.to(capture);
            try{
                assertThrows(ClearingException.class,()->store.reserve("ADV-L1","ADV-L2",denied,"10.00"));
                assertEquals(JdbcClearingStore.State.AWAITING,mandates.reserve(store,"ADV-L1","ADV-L2",committed,"10.00").state());
                assertEquals(JdbcClearingStore.State.SETTLED_FINAL,mandates.decide(store,"ADV-L2",committed,JdbcClearingStore.Decision.ACCEPT).state());
                assertTrue(mandates.authorize("ADV-L1","ADV-L2",staged,"11.00"));
                try(var c=runtime.getConnection()){
                    c.setAutoCommit(false);
                    assertEquals(JdbcClearingStore.State.AWAITING,store.boundTo(c).reserve("ADV-L1","ADV-L2",staged,"11.00").state());
                    c.rollback();
                }
                assertThrows(ClearingException.class,()->store.inquiry("ADV-L1",staged));
                assertThrows(ClearingException.class,()->new IsoClearingProcessor(runtime,new IsoProfile()).process(null,invalid));
            }finally{AuditLog.to(System.out);}
        }
        String logs=bytes.toString(StandardCharsets.UTF_8);
        assertTrue(logs.lines().anyMatch(l->l.contains("ledger.failure")&&l.contains(denied.toString())&&l.contains("debit_not_authorized")));
        assertTrue(logs.lines().anyMatch(l->l.contains("ledger.result")&&l.contains(committed.toString())&&l.contains("SETTLED_FINAL")));
        assertTrue(logs.lines().anyMatch(l->l.contains("ledger.staged")&&l.contains(staged.toString())&&l.contains("STAGED_AWAITING")));
        assertFalse(logs.lines().anyMatch(l->l.contains("ledger.result")&&l.contains(staged.toString())));
        assertTrue(logs.lines().anyMatch(l->l.contains("clearing.attempt")&&l.contains(invalid.toString())&&l.contains("invalid_actor")));
        assertTrue(store.reconcile());
    }

    @Test void privilegeRecheckRejectsNewColumnGrant()throws Exception {
        RuntimeIsolation.check(runtime);
        exec(owner,"GRANT UPDATE(available) ON position_stripes TO ipn_app");
        try{assertThrows(IllegalStateException.class,()->RuntimeIsolation.check(runtime));}
        finally{exec(owner,"REVOKE UPDATE(available) ON position_stripes FROM ipn_app");}
        RuntimeIsolation.check(runtime);
    }
}
