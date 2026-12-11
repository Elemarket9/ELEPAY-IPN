package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.*;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import com.elepay.ipn.ledger.JdbcClearingStore.State;
import java.math.BigDecimal;
import java.util.UUID;
import java.util.concurrent.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Races verified instructions, not synthetic ledger writes. All calls use the restricted runtime. */
class FinancialRaceAdversarialTest extends AdversarialFixture {
    @BeforeEach void banks()throws Exception{participant("ADV-R1","500");participant("ADV-R2","500");}

    @Test void concurrentReservationAndCompetingDecisions()throws Exception{
        UUID id=UUID.randomUUID();
        BigDecimal amount=new BigDecimal("17.2500"), before=reserved("ADV-R1");
        BigDecimal sender=total("ADV-R1"), receiver=total("ADV-R2");
        assertTrue(mandates.authorize("ADV-R1","ADV-R2",id,amount.toPlainString()));
        try(var pool=Executors.newFixedThreadPool(2)){
            var start=new CountDownLatch(1);
            Callable<State> reserve=()->{start.await();return store.reserve("ADV-R1","ADV-R2",id,amount.toPlainString()).state();};
            var a=pool.submit(reserve);var b=pool.submit(reserve);start.countDown();
            assertEquals(State.AWAITING,a.get(30,TimeUnit.SECONDS));
            assertEquals(State.AWAITING,b.get(30,TimeUnit.SECONDS));
            assertEquals(0,before.add(amount).compareTo(reserved("ADV-R1")));
            assertEquals(BigDecimal.ONE,scalar(owner,"SELECT count(*) FROM transfers WHERE id='"+id+"'"));
            // Both opposite instructions are independently signed. Only one may become terminal.
            assertTrue(mandates.authorizeDecision("ADV-R2",id,Decision.ACCEPT));
            assertTrue(mandates.authorizeDecision("ADV-R2",id,Decision.REJECT));
            var go=new CountDownLatch(1);
            var accept=pool.submit(()->decide(go,id,Decision.ACCEPT));
            var reject=pool.submit(()->decide(go,id,Decision.REJECT));go.countDown();
            State first=accept.get(30,TimeUnit.SECONDS),second=reject.get(30,TimeUnit.SECONDS);
            assertTrue((first==null) != (second==null),"exactly one conflicting decision wins");
            State actual=store.inquiry("ADV-R1",id).state();
            assertEquals(first!=null?first:second,actual);
            assertEquals(0,before.compareTo(reserved("ADV-R1")));
            boolean settled=actual==State.SETTLED_FINAL;
            assertEquals(0,(settled?sender.subtract(amount):sender).compareTo(total("ADV-R1")));
            assertEquals(0,(settled?receiver.add(amount):receiver).compareTo(total("ADV-R2")));
            assertEquals(settled?BigDecimal.ONE:BigDecimal.ZERO,scalar(owner,"SELECT count(*) FROM journal WHERE transfer='"+id+"'"));
            assertTrue(store.reconcile());
            assertEquals(new BigDecimal("2"),scalar(owner,"SELECT count(*) FROM participant_event WHERE transfer='"+id+"' AND kind IN ('TRANSFER_SETTLED','TRANSFER_REJECTED')"));
        }
    }

    private State decide(CountDownLatch go,UUID id,Decision decision)throws Exception{
        go.await();
        try{return store.decide("ADV-R2",id,decision).state();}
        catch(ClearingException conflict){assertEquals("decision_conflict",conflict.code());return null;}
    }

    @Test void competingDirectSqlReservationsCannotSilentlyShareIdentity()throws Exception{
        UUID id=UUID.randomUUID();
        BigDecimal amount=new BigDecimal("4.0000"), held1=reserved("ADV-R1"), held2=reserved("ADV-R2");
        assertTrue(mandates.authorize("ADV-R1","ADV-R2",id,amount.toPlainString()));
        assertTrue(mandates.authorize("ADV-R2","ADV-R1",id,amount.toPlainString()));
        UUID source1=debitSource("ADV-R1","ADV-R2",id,amount),source2=debitSource("ADV-R2","ADV-R1",id,amount);
        try(var pool=Executors.newFixedThreadPool(2)){
            var go=new CountDownLatch(1);
            var a=pool.submit(()->directReserve(go,"ADV-R1","ADV-R2",id,amount,source1));
            var b=pool.submit(()->directReserve(go,"ADV-R2","ADV-R1",id,amount,source2));
            go.countDown();
            boolean first=a.get(30,TimeUnit.SECONDS),second=b.get(30,TimeUnit.SECONDS);
            assertNotEquals(first,second,"one signed instruction owns the identity; the other gets an explicit conflict");
            assertEquals(0,held1.add(first?amount:BigDecimal.ZERO).compareTo(reserved("ADV-R1")));
            assertEquals(0,held2.add(second?amount:BigDecimal.ZERO).compareTo(reserved("ADV-R2")));
            assertEquals(BigDecimal.ONE,scalar(owner,"SELECT count(*) FROM transfers WHERE id='"+id+"'"));
            assertTrue(store.reconcile());
            mandates.decide(store,first?"ADV-R2":"ADV-R1",id,Decision.REJECT);
        }
    }

    private UUID debitSource(String sender,String receiver,UUID id,BigDecimal amount)throws Exception{
        try(var c=runtime.getConnection();var p=c.prepareStatement("SELECT financial_pick_debit(?,?,?,?)")){
            p.setString(1,sender);p.setString(2,receiver);p.setObject(3,id);p.setBigDecimal(4,amount);
            try(var r=p.executeQuery()){assertTrue(r.next());UUID source=r.getObject(1,UUID.class);assertNotNull(source);return source;}
        }
    }

    private boolean directReserve(CountDownLatch go,String sender,String receiver,UUID id,BigDecimal amount,UUID source)throws Exception{
        go.await();
        try(var c=runtime.getConnection();var p=c.prepareStatement("SELECT id FROM ipn_reserve(?,?,?,?,?,?)")){
            p.setString(1,sender);p.setString(2,receiver);p.setObject(3,id);p.setBigDecimal(4,amount);
            p.setString(5,"a".repeat(64));p.setObject(6,source);
            try(var r=p.executeQuery()){assertTrue(r.next(),"winner must return the new transfer");assertEquals(id,r.getObject(1,UUID.class));return true;}
        }catch(java.sql.SQLException conflict){assertEquals("P3402",conflict.getSQLState());return false;}
    }

    @Test void sqlBoundaryRejectsNullDecisionAndFractionalPesewaScale()throws Exception{
        UUID id=UUID.randomUUID();
        refused(runtime,"22023","SELECT * FROM ipn_decide('ADV-R2','"+id+"',NULL)");
        refused(runtime,"22023","SELECT * FROM ipn_reserve('ADV-R1','ADV-R2','"+id+"',1.00001,repeat('a',64),gen_random_uuid())");
        assertEquals(BigDecimal.ZERO,scalar(owner,"SELECT count(*) FROM transfers WHERE id='"+id+"'"));
    }

    @Test void reconciliationDetectsEventTampering()throws Exception{
        UUID id=UUID.randomUUID();
        mandates.reserve(store,"ADV-R1","ADV-R2",id,"5.00");
        exec(runtime,"SELECT project_all_participant_events(NULL)");
        try(var c=owner.getConnection()){
            c.setTransactionIsolation(java.sql.Connection.TRANSACTION_REPEATABLE_READ);c.setAutoCommit(false);
            try{
                try(var s=c.createStatement()){s.execute("ALTER TABLE participant_event DISABLE TRIGGER event_no_mutation");}
                try(var p=c.prepareStatement("UPDATE participant_event SET amount=amount+1 WHERE transfer=?")){p.setObject(1,id);assertEquals(2,p.executeUpdate());}
                assertFalse(store.boundTo(c).reconcile());
            }finally{c.rollback();}
        }
        assertTrue(store.reconcile());
        mandates.decide(store,"ADV-R2",id,Decision.REJECT);
    }
}
