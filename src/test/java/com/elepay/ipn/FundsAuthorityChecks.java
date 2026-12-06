package com.elepay.ipn;

import java.math.BigDecimal;
import java.sql.SQLException;
import java.time.Instant;
import java.util.UUID;
import javax.sql.DataSource;
import org.postgresql.ds.PGSimpleDataSource;

/**
 * Attacker's view of the switch. Each check assumes one component is fully compromised (its code and its
 * database credential) and shows it cannot move a participant's funds without that participant's signature.
 */
public final class FundsAuthorityChecks {
    private static final String A="BANK-A",B="BANK-B",C="BANK-C";
    private final PGSimpleDataSource owner=Main.dataSource("IPN_OWNER");
    private final PGSimpleDataSource runtime=Main.dataSource("IPN_DB");
    private final PGSimpleDataSource gateway=Main.dataSource("IPN_GATEWAY");
    private final JdbcClearingStore ledger=new JdbcClearingStore(runtime);
    private final TestMandates signer=new TestMandates(owner,gateway);

    public static void main(String[] args)throws Exception{new FundsAuthorityChecks().run();}

    private void run()throws Exception{
        signedTransferWorks();
        compromisedRuntimeCannotWriteMoney();
        compromisedRuntimeCannotRedirectOrInflate();
        compromisedGatewayCannotMoveMoney();
        check(ledger.reconcile(),"reconciliation after attacks");
        System.out.println("PASS: funds authority: runtime and gateway compromise each refused, signed transfers settle");
    }

    private void signedTransferWorks()throws Exception{
        BigDecimal a0=available(A),b0=available(B);
        UUID id=UUID.randomUUID();
        check(signer.authorize(A,B,id,"7.25"),"gateway admits signed instruction");
        ledger.reserve(A,B,id,"7.25");
        check(ledger.decide(B,id,JdbcClearingStore.Decision.ACCEPT).state()==JdbcClearingStore.State.SETTLED_FINAL,"settled");
        check(available(A).equals(a0.subtract(new BigDecimal("7.2500"))),"sender debited exactly");
        check(available(B).equals(b0.add(new BigDecimal("7.2500"))),"receiver credited exactly");
        expectCode("debit_not_authorized",()->ledger.reserve(A,B,UUID.randomUUID(),"1.00"));
        System.out.println("PASS: signed transfer settles; unsigned transfer refused");
    }

    /** Runtime credential stolen: every direct write to money is a privilege error. */
    private void compromisedRuntimeCannotWriteMoney()throws Exception{
        BigDecimal total=totalFunds();
        for(String sql:new String[]{
                "UPDATE positions SET available=available+1000000 WHERE participant='BANK-A'",
                "UPDATE positions SET available=0,reserved=reserved+available WHERE participant='BANK-B'",
                "INSERT INTO transfers(id,sender,receiver,amount,payload_hash) VALUES (gen_random_uuid(),'BANK-A','BANK-C',1,repeat('a',64))",
                "UPDATE transfers SET state='SETTLED_FINAL',decided_at=now() WHERE state='AWAITING'",
                "INSERT INTO journal(seq,transfer,debit,credit,amount,prev_hash,entry_hash) SELECT 999999,id,sender,receiver,amount,decode(repeat('00',32),'hex'),decode(repeat('11',32),'hex') FROM transfers LIMIT 1",
                "UPDATE chain_head SET seq=seq+1",
                "INSERT INTO authenticated_requests(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at) SELECT participant,gen_random_uuid(),key_id,repeat('a',64),'ipn.transfer',decode(repeat('00',32),'hex'),now() FROM participant_signing_keys LIMIT 1",
                "INSERT INTO debit_mandates(participant,request_id,receiver,transfer_id,amount) VALUES ('BANK-A',gen_random_uuid(),'BANK-C',NULL,1)"}){
            expectSql("42501",()->execute(runtime,sql));
        }
        check(totalFunds().equals(total),"no funds created or destroyed");
        System.out.println("PASS: compromised runtime: no direct write to positions, transfers, journal, chain, claims or mandates");
    }

    /** Runtime calling the money functions directly, around the Java checks. */
    private void compromisedRuntimeCannotRedirectOrInflate()throws Exception{
        BigDecimal c0=available(C);
        UUID id=UUID.randomUUID();
        check(signer.authorize(A,B,id,"3.00"),"signed A->B 3.00");
        UUID source=mandateFor(A,id);
        String hash="b".repeat(64);
        expectSql("P1601",()->reserveFn(A,C,id,"3.00",hash,source));               // redirect to another bank
        expectSql("P1601",()->reserveFn(A,B,id,"300.00",hash,source));             // inflate
        expectSql("P1601",()->reserveFn(A,B,UUID.randomUUID(),"3.00",hash,source)); // reuse for another transfer
        expectSql("P1601",()->reserveFn(B,A,id,"3.00",hash,source));               // someone else's mandate
        expectSql("P1601",()->reserveFn(A,B,UUID.randomUUID(),"1.00",hash,UUID.randomUUID())); // invented
        expectSql("P1601",()->reserveFn(A,B,UUID.randomUUID(),"1.00",hash,null));
        // The genuine instruction still executes exactly once, and only to its own receiver.
        reserveFn(A,B,id,"3.00",hash,source);
        check(ledger.decide(B,id,JdbcClearingStore.Decision.ACCEPT).state()==JdbcClearingStore.State.SETTLED_FINAL,"settles");
        expectSql("P1601",()->reserveFn(A,B,UUID.randomUUID(),"3.00",hash,source)); // consumed, bound to its transfer
        check(available(C).equals(c0),"third party untouched");
        System.out.println("PASS: compromised runtime: cannot redirect, inflate, reuse, borrow or invent a debit");
    }

    /** Gateway credential stolen: it can write admissions and mandates, but cannot move money, and the
     * clearing runtime re-verifies the participant's signature before acting on anything it wrote. */
    private void compromisedGatewayCannotMoveMoney()throws Exception{
        expectSql("42501",()->execute(gateway,"UPDATE positions SET available=available+1 WHERE participant='BANK-A'"));
        expectSql("42501",()->execute(gateway,"SELECT * FROM ipn_reserve('BANK-A','BANK-C',gen_random_uuid(),1,repeat('a',64),gen_random_uuid())"));
        expectSql("42501",()->execute(gateway,"SELECT * FROM ipn_decide('BANK-B',gen_random_uuid(),true)"));

        // Forged admission: a canonical A->C instruction A never signed, plus a matching mandate.
        var a=signer.signer(A);
        UUID forgedTransfer=UUID.randomUUID(),forgedRequest=UUID.randomUUID();
        byte[] body=DebitMandates.transferBody(A,C,forgedTransfer,new BigDecimal("50"));
        try(var c=gateway.getConnection()){
            c.setAutoCommit(false);
            try(var p=c.prepareStatement("""
                INSERT INTO authenticated_requests(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at)
                VALUES (?,?,?,?,'ipn.transfer',decode(repeat('00',32),'hex'),now())""")){
                p.setString(1,A);p.setObject(2,forgedRequest);p.setString(3,a.keyId());p.setString(4,a.cert());p.executeUpdate();
            }
            try(var p=c.prepareStatement("INSERT INTO ingress_inbox(participant,request_id,body,pq_signature,ec_signature) VALUES (?,?,?,?,?)")){
                p.setString(1,A);p.setObject(2,forgedRequest);p.setBytes(3,body);p.setBytes(4,new byte[3309]);p.setBytes(5,new byte[64]);p.executeUpdate();
            }
            try(var p=c.prepareStatement("INSERT INTO debit_mandates(participant,request_id,receiver,transfer_id,amount) VALUES (?,?,?,?,50)")){
                p.setString(1,A);p.setObject(2,forgedRequest);p.setString(3,C);p.setObject(4,forgedTransfer);p.executeUpdate();
            }
            c.commit();
        }
        expectCode("debit_not_authorized",()->ledger.reserve(A,C,forgedTransfer,"50"));

        // Inflated mandate over a genuinely signed 1.00 instruction.
        UUID realTransfer=UUID.randomUUID(),realRequest=UUID.randomUUID();
        var genuine=TestMandates.sign(a,DebitMandates.TRANSFER_OPERATION,realRequest,Instant.now(),
            DebitMandates.transferBody(A,C,realTransfer,new BigDecimal("1")));
        try(var c=gateway.getConnection()){
            c.setAutoCommit(false);
            try(var p=c.prepareStatement("""
                INSERT INTO authenticated_requests(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at)
                VALUES (?,?,?,?,'ipn.transfer',decode(repeat('00',32),'hex'),?)""")){
                p.setString(1,A);p.setObject(2,realRequest);p.setString(3,a.keyId());p.setString(4,a.cert());
                p.setObject(5,java.time.OffsetDateTime.ofInstant(genuine.message().timestamp(),java.time.ZoneOffset.UTC));p.executeUpdate();
            }
            try(var p=c.prepareStatement("INSERT INTO ingress_inbox(participant,request_id,body,pq_signature,ec_signature) VALUES (?,?,?,?,?)")){
                p.setString(1,A);p.setObject(2,realRequest);p.setBytes(3,genuine.message().body());
                p.setBytes(4,genuine.pq());p.setBytes(5,genuine.ec());p.executeUpdate();
            }
            try(var p=c.prepareStatement("INSERT INTO debit_mandates(participant,request_id,receiver,transfer_id,amount) VALUES (?,?,?,?,900)")){
                p.setString(1,A);p.setObject(2,realRequest);p.setString(3,C);p.setObject(4,realTransfer);p.executeUpdate();
            }
            c.commit();
        }
        expectCode("debit_not_authorized",()->ledger.reserve(A,C,realTransfer,"900"));
        System.out.println("PASS: compromised gateway: no money access; forged or inflated mandates refused by clearing re-verification");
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
