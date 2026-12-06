package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.TransferInstruction;
import com.elepay.ipn.ledger.JdbcClearingStore;

import java.math.BigDecimal;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.UUID;
import javax.sql.DataSource;
import org.postgresql.ds.PGSimpleDataSource;

/**
 * Attacker's view of the switch (V034). Each check assumes one component is fully compromised (its code and
 * its database credential) and shows it cannot move a participant's funds without that participant's signature.
 */
public final class FundsAuthorityChecks {
    private static final String A="FUND-A",B="FUND-B",C="FUND-C";
    private final PGSimpleDataSource owner=Database.dataSource("IPN_OWNER");
    private final PGSimpleDataSource runtime=Database.dataSource("IPN_DB");
    private final JdbcClearingStore ledger=new JdbcClearingStore(runtime);
    private final TestMandates signer=new TestMandates(owner);

    public static void main(String[] args)throws Exception{new FundsAuthorityChecks().run();}

    private void run()throws Exception{
        // Fresh participants: earlier suites deliberately leave some banks paused or quarantined.
        try(var c=owner.getConnection();var st=c.createStatement()){
            st.execute("INSERT INTO participants(id) VALUES ('FUND-A'),('FUND-B'),('FUND-C')");
            st.execute("INSERT INTO positions(participant,opening,available) SELECT id,1000,1000 FROM participants WHERE id LIKE 'FUND-%'");
        }
        signedTransferWorks();
        compromisedRuntimeCannotWriteMoney();
        compromisedRuntimeCannotRedirectOrInflate();
        compromisedGatewayCannotMoveMoney();
        expiredInstructionIsDistinct();
        operatingParametersAreData();
        unsignedTerminalDecisionDenied();
        check(ledger.reconcile(),"reconciliation after attacks");
        System.out.println("PASS: funds authority: runtime and gateway compromise each refused, signed transfers settle");
    }

    /** V038: database operating parameters are bounded data with a change history, and take effect at once. */
    private void operatingParametersAreData()throws Exception{
        expectSql("23514",()->execute(owner,"UPDATE ipn_settings SET value=5 WHERE key='debit_mandate_window_seconds'"));
        expectSql("23514",()->execute(owner,"UPDATE ipn_settings SET max_value=100000 WHERE key='debit_mandate_window_seconds'"));
        expectSql("23514",()->execute(owner,"DELETE FROM ipn_settings WHERE key='authority_batch_size'"));
        expectSql("42501",()->execute(runtime,"UPDATE ipn_settings SET value=900 WHERE key='debit_mandate_window_seconds'"));
        long before=decimal("SELECT count(*) FROM ipn_settings_history").longValue();
        UUID id=UUID.randomUUID();
        check(signer.authorize(A,B,id,"1.50"),"signed A->B 1.50");
        UUID source=mandateFor(A,id);
        try(var c=owner.getConnection();var st=c.createStatement()){
            st.execute("ALTER TABLE debit_mandates DISABLE TRIGGER debit_mandates_immutable");
            try(var p=c.prepareStatement("UPDATE debit_mandates SET created_at=created_at-interval '30 seconds' WHERE participant=? AND request_id=?")){
                p.setString(1,A);p.setObject(2,source);p.executeUpdate();
            }finally{st.execute("ALTER TABLE debit_mandates ENABLE TRIGGER debit_mandates_immutable");}
        }
        execute(owner,"UPDATE ipn_settings SET value=10 WHERE key='debit_mandate_window_seconds'");
        try{expectCode("instruction_expired",()->ledger.reserve(A,B,id,"1.50"));}
        finally{execute(owner,"UPDATE ipn_settings SET value=120 WHERE key='debit_mandate_window_seconds'");}
        ledger.reserve(A,B,id,"1.50");   // the same 30-second-old instruction is valid again under 120 s
        check(decimal("SELECT count(*) FROM ipn_settings_history").longValue()==before+2,"both changes recorded");
        System.out.println("PASS: operating parameters are bounded, owner-only, audited and take effect without a migration");
    }

    /** V036: a stale signed instruction is still refused, but as instruction_expired, not as unauthorized. */
    private void expiredInstructionIsDistinct()throws Exception{
        BigDecimal a0=available(A);
        UUID id=UUID.randomUUID();
        check(signer.authorize(A,B,id,"2.00"),"signed A->B 2.00");
        UUID source=mandateFor(A,id);
        // Simulate a three-minute authority/dispatch backlog. Disposable test database, owner only.
        try(var c=owner.getConnection();var st=c.createStatement()){
            st.execute("ALTER TABLE debit_mandates DISABLE TRIGGER debit_mandates_immutable");
            try(var p=c.prepareStatement("UPDATE debit_mandates SET created_at=created_at-interval '3 minutes' WHERE participant=? AND request_id=?")){
                p.setString(1,A);p.setObject(2,source);check(p.executeUpdate()==1,"mandate backdated");
            }finally{st.execute("ALTER TABLE debit_mandates ENABLE TRIGGER debit_mandates_immutable");}
        }
        expectCode("instruction_expired",()->ledger.reserve(A,B,id,"2.00"));
        check(available(A).equals(a0),"expired instruction moves nothing");
        // A fresh signed instruction for the same payment then succeeds.
        check(signer.authorize(A,B,id,"2.00"),"resubmitted");
        ledger.reserve(A,B,id,"2.00");
        System.out.println("PASS: expired signed instruction refused as instruction_expired; resubmission succeeds");
    }

    private void signedTransferWorks()throws Exception{
        BigDecimal a0=available(A),b0=available(B);
        UUID id=UUID.randomUUID();
        check(signer.authorize(A,B,id,"7.25"),"gateway admits signed instruction");
        ledger.reserve(A,B,id,"7.25");
        check(signer.decide(ledger,B,id,JdbcClearingStore.Decision.ACCEPT).state()==JdbcClearingStore.State.SETTLED_FINAL,"settled");
        check(available(A).equals(a0.subtract(new BigDecimal("7.2500"))),"sender debited exactly");
        check(available(B).equals(b0.add(new BigDecimal("7.2500"))),"receiver credited exactly");
        expectCode("debit_not_authorized",()->ledger.reserve(A,B,UUID.randomUUID(),"1.00"));
        System.out.println("PASS: signed transfer settles; unsigned transfer refused");
    }

    /** Runtime credential stolen: every direct write to money, and mandate creation, is a privilege error. */
    private void compromisedRuntimeCannotWriteMoney()throws Exception{
        BigDecimal total=totalFunds();
        for(String sql:new String[]{
                "UPDATE positions SET available=available+1000000 WHERE participant='FUND-A'",
                "UPDATE positions SET available=0,reserved=reserved+available WHERE participant='FUND-B'",
                "INSERT INTO transfers(id,sender,receiver,amount,payload_hash) VALUES (gen_random_uuid(),'FUND-A','FUND-C',1,repeat('a',64))",
                "UPDATE transfers SET state='SETTLED_FINAL',decided_at=now() WHERE state='AWAITING'",
                "INSERT INTO journal(seq,transfer,debit,credit,amount,prev_hash,entry_hash) SELECT 999999,id,sender,receiver,amount,decode(repeat('00',32),'hex'),decode(repeat('11',32),'hex') FROM transfers LIMIT 1",
                "UPDATE journal_heads SET seq=seq+1",
                "INSERT INTO debit_mandates(participant,request_id,receiver,transfer_id,amount) VALUES ('FUND-A',gen_random_uuid(),'FUND-C',NULL,1)",
                "SELECT gateway_mandate('FUND-A',gen_random_uuid(),'FUND-C',NULL,1)"}){
            expectSql("42501",()->execute(runtime,sql));
        }
        check(totalFunds().equals(total),"no funds created or destroyed");
        System.out.println("PASS: compromised runtime: no direct write to positions, transfers, journal, chain or mandates");
    }

    /** Runtime calling the money function directly, around the Java checks. */
    private void compromisedRuntimeCannotRedirectOrInflate()throws Exception{
        BigDecimal c0=available(C);
        UUID id=UUID.randomUUID();
        check(signer.authorize(A,B,id,"3.00"),"signed A->B 3.00");
        UUID source=mandateFor(A,id);
        String hash="b".repeat(64);
        expectSql("P3402",()->reserveFn(A,C,id,"3.00",hash,source));               // redirect to another bank
        expectSql("P3402",()->reserveFn(A,B,id,"300.00",hash,source));             // inflate
        expectSql("P3402",()->reserveFn(A,B,UUID.randomUUID(),"3.00",hash,source)); // reuse for another transfer
        expectSql("P3501",()->reserveFn(B,A,id,"3.00",hash,source));               // someone else's mandate
        expectSql("P3501",()->reserveFn(A,B,UUID.randomUUID(),"1.00",hash,UUID.randomUUID())); // invented
        expectSql("P3501",()->reserveFn(A,B,UUID.randomUUID(),"1.00",hash,null));
        // The genuine instruction still executes exactly once, and only to its own receiver.
        reserveFn(A,B,id,"3.00",hash,source);
        check(signer.decide(ledger,B,id,JdbcClearingStore.Decision.ACCEPT).state()==JdbcClearingStore.State.SETTLED_FINAL,"settles");
        expectSql("P3402",()->reserveFn(A,B,UUID.randomUUID(),"3.00",hash,source)); // consumed, bound to its transfer
        check(available(C).equals(c0),"third party untouched");
        System.out.println("PASS: compromised runtime: cannot redirect, inflate, reuse, borrow or invent a debit");
    }

    /** BANK-A's gateway login stolen: it can admit claims and record mandates for BANK-A, but has no money
     * access, cannot act for another bank, and the clearing runtime re-verifies BANK-A's signature. */
    private void compromisedGatewayCannotMoveMoney()throws Exception{
        var a=signer.signer(A);
        DataSource gateway=signer.gatewayLogin(A);
        expectSql("42501",()->execute(gateway,"UPDATE positions SET available=available+1 WHERE participant='FUND-A'"));
        expectSql("42501",()->execute(gateway,"INSERT INTO debit_mandates(participant,request_id,receiver,amount) VALUES ('FUND-A',gen_random_uuid(),'FUND-C',1)"));
        expectSql("42501",()->execute(gateway,"SELECT * FROM ipn_reserve('FUND-A','FUND-C',gen_random_uuid(),1,repeat('a',64),gen_random_uuid())"));
        expectSql("42501",()->execute(gateway,"SELECT * FROM ipn_decide('FUND-B',gen_random_uuid(),true)"));
        expectSql("42501",()->execute(gateway,"SELECT gateway_mandate('FUND-B',gen_random_uuid(),'FUND-C',NULL,1)"));

        // Forged admission: a canonical A->C instruction BANK-A never signed (junk signatures), plus a mandate.
        UUID forgedTransfer=UUID.randomUUID(),forgedRequest=UUID.randomUUID();
        byte[] body=TransferInstruction.body(A,C,forgedTransfer,new BigDecimal("50"));
        Instant at=Instant.now();
        try(var c=gateway.getConnection()){
            c.setAutoCommit(false);
            check(claim(c,a,forgedRequest,at,new byte[32],body,new byte[3309],new byte[64]),"forged claim stored");
            mandate(c,A,forgedRequest,C,forgedTransfer,"50");
            c.commit();
        }
        expectCode("debit_not_authorized",()->ledger.reserve(A,C,forgedTransfer,"50"));
        signer.verify(A,forgedRequest);
        expectSql("P3501",()->reserveFn(A,C,forgedTransfer,"50","a".repeat(64),forgedRequest));
        expectSql("42501",()->execute(runtime,"SELECT authority_record(\u0027FUND-A\u0027,gen_random_uuid(),\u0027DEBIT\u0027,\u0027{}\u0027::jsonb)"));
        expectSql("42501",()->execute(gateway,"SELECT authority_record(\u0027FUND-A\u0027,gen_random_uuid(),\u0027DEBIT\u0027,\u0027{}\u0027::jsonb)"));

        // Inflated mandate over a genuinely signed 1.00 instruction.
        UUID realTransfer=UUID.randomUUID(),realRequest=UUID.randomUUID();
        var genuine=TestMandates.sign(a,TransferInstruction.OPERATION,realRequest,Instant.now(),
            TransferInstruction.body(A,C,realTransfer,new BigDecimal("1")));
        try(var c=gateway.getConnection()){
            c.setAutoCommit(false);
            byte[] digest=MessageDigest.getInstance("SHA-256").digest(HybridVerifier.signingInput(genuine.message()));
            check(claim(c,a,realRequest,genuine.message().timestamp(),digest,genuine.message().body(),genuine.pq(),genuine.ec()),"genuine claim stored");
            mandate(c,A,realRequest,C,realTransfer,"900");
            c.commit();
        }
        expectCode("debit_not_authorized",()->ledger.reserve(A,C,realTransfer,"900"));
        System.out.println("PASS: compromised gateway: no money access, no other bank; forged or inflated mandates refused by clearing re-verification");
    }

    private void unsignedTerminalDecisionDenied()throws Exception{
        UUID id=UUID.randomUUID();check(signer.authorize(A,B,id,"4.00"),"signed debit");
        ledger.reserve(A,B,id,"4.00");
        expectSql("P3502",()->execute(runtime,"SELECT * FROM ipn_decide('FUND-B','"+id+"',true)"));
        expectSql("P3502",()->execute(runtime,"SELECT * FROM ipn_decide('FUND-B','"+id+"',false)"));
        check(ledger.inquiry(A,id).state()==JdbcClearingStore.State.AWAITING,"both unsigned decisions denied");
        signer.decide(ledger,B,id,JdbcClearingStore.Decision.REJECT);
        check(ledger.inquiry(A,id).state()==JdbcClearingStore.State.REJECTED,"signed rejection releases only sender");
        System.out.println("PASS: compromised runtime and gateway cannot bypass independent debit or terminal authorization");
    }
    private static boolean claim(Connection c,TestMandates.Signer s,UUID req,Instant signed,byte[] digest,byte[] body,byte[] pq,byte[] ec)
            throws SQLException{
        OffsetDateTime checked;
        try(var p=c.prepareStatement("SELECT clock_timestamp()");var r=p.executeQuery()){r.next();checked=r.getObject(1,OffsetDateTime.class);}
        try(var p=c.prepareStatement("SELECT gateway_claim(?,?,?,?,'ipn.transfer',?,?,?,?,?,?)")){
            p.setString(1,s.participant());p.setObject(2,req);p.setString(3,s.keyId());p.setString(4,s.cert());
            p.setBytes(5,digest);p.setString(6,signed.toString());p.setObject(7,checked);p.setBytes(8,body);
            p.setBytes(9,pq);p.setBytes(10,ec);
            try(var r=p.executeQuery()){return r.next()&&r.getBoolean(1);}
        }
    }
    private static void mandate(Connection c,String actor,UUID req,String payee,UUID transfer,String amount)throws SQLException{
        try(var p=c.prepareStatement("SELECT gateway_mandate(?,?,?,?,?)")){
            p.setString(1,actor);p.setObject(2,req);p.setString(3,payee);p.setObject(4,transfer);
            p.setBigDecimal(5,new BigDecimal(amount));p.execute();
        }
    }
    private void reserveFn(String s,String r,UUID id,String amount,String hash,UUID source)throws SQLException{
        try(var c=runtime.getConnection();var p=c.prepareStatement("SELECT * FROM ipn_reserve(?,?,?,?,?,?)")){
            p.setString(1,s);p.setString(2,r);p.setObject(3,id);p.setBigDecimal(4,new BigDecimal(amount));
            p.setString(5,hash);p.setObject(6,source);p.executeQuery().close();
        }
    }
    private UUID mandateFor(String sender,UUID transfer)throws SQLException{
        try(var c=runtime.getConnection();var p=c.prepareStatement(
                "SELECT request_id FROM debit_mandates WHERE participant=? AND transfer_id=?")){
            p.setString(1,sender);p.setObject(2,transfer);
            try(var r=p.executeQuery()){check(r.next(),"mandate recorded");return r.getObject(1,UUID.class);}
        }
    }
    private BigDecimal available(String participant)throws SQLException{
        return decimal("SELECT available FROM positions WHERE participant='"+participant+"'");
    }
    private BigDecimal totalFunds()throws SQLException{
        return decimal("SELECT sum(available+reserved) FROM positions");
    }
    private BigDecimal decimal(String sql)throws SQLException{
        try(var c=owner.getConnection();var s=c.createStatement();var r=s.executeQuery(sql)){r.next();return r.getBigDecimal(1);}
    }
    private static void execute(DataSource ds,String sql)throws SQLException{
        try(var c=ds.getConnection();var s=c.createStatement()){s.execute(sql);}
    }
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
    private static void expectSql(String state,Work work)throws Exception{
        try{work.run();}
        catch(SQLException e){check(state.equals(e.getSQLState()),"expected "+state+" got "+e.getSQLState()+": "+e.getMessage());return;}
        throw new AssertionError("expected SQLSTATE "+state);
    }
    private static void expectCode(String code,Work work)throws Exception{
        try{work.run();}
        catch(ClearingException e){check(code.equals(e.code()),"expected "+code+" got "+e.code());return;}
        throw new AssertionError("expected "+code);
    }
    @FunctionalInterface private interface Work{void run()throws Exception;}
}
