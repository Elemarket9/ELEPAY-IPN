package com.elepay.ipn.verification;

import com.elepay.ipn.finality.CoreFinality;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.ledger.JdbcClearingStore;

import java.math.BigDecimal;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Instant;
import java.util.UUID;
import java.util.List;
import org.postgresql.ds.PGSimpleDataSource;

/** Real role, committed journal, independent signatures and cross-bank retrieval checks. */
public final class FinalityChecks {
    private final PGSimpleDataSource owner=Database.dataSource("IPN_OWNER");
    private final TestMandates mandates=new TestMandates(owner);
    private final PGSimpleDataSource core=Database.dataSource("IPN_DB");
    private record Keys(KeyPair pq,KeyPair ec){}
    private record Attestation(byte[] body,byte[] pq,byte[] ec){}
    public static void main(String[] args)throws Exception{new FinalityChecks().run();}
    private void run()throws Exception{
        var keys=keys();var foreign=keys();
        execute("CREATE ROLE test_finality LOGIN IN ROLE ipn_finality CONNECTION LIMIT 2 PASSWORD 'disposable-finality-password'");
        register("core-test",keys);
        var signerDb=login("test_finality","disposable-finality-password");
        var a=login("test_gateway_a","disposable-gateway-test-password");
        var b=login("test_gateway_b","disposable-gateway-test-password");
        var ledger=new JdbcClearingStore(core);
        UUID settled=UUID.randomUUID(),pending=UUID.randomUUID(),rejected=UUID.randomUUID();
        String digest="a".repeat(64);
        mandates.reserve(ledger,"BANK-A","BANK-B",settled,"2.25",digest);
        mandates.decide(ledger,"BANK-B",settled,JdbcClearingStore.Decision.ACCEPT);
        mandates.reserve(ledger,"BANK-A","BANK-B",pending,"1.00");
        mandates.reserve(ledger,"BANK-A","BANK-B",rejected,"1.00");
        mandates.decide(ledger,"BANK-B",rejected,JdbcClearingStore.Decision.REJECT);
        var signer=new CoreFinality(signerDb,"core-test",ResponseSigningBackend.software(keys.pq().getPrivate(),keys.ec().getPrivate()));
        signer.checkReady();
        try{new CoreFinality(signerDb,"core-test",ResponseSigningBackend.software(foreign.pq().getPrivate(),foreign.ec().getPrivate())).checkReady();throw new AssertionError("wrong startup key");}
        catch(java.security.GeneralSecurityException expected){/* fail closed */}
        for(int i=0;i<1000&&signer.runOnce();i++){/* drain committed journal */}
        check(!signer.runOnce(),"all proofs published once");
        var proof=read(a,"BANK-A",settled);
        check(proof!=null,"sender proof");
        var receiver=read(b,"BANK-B",settled);
        check(receiver!=null&&java.util.Arrays.equals(proof.body(),receiver.body()),"receiver proof");
        check(read(a,"BANK-A",pending)==null&&read(a,"BANK-A",rejected)==null,"nonsettled no proof");
        check(verify(proof,keys,settled,digest,"2.25",false),"trusted finality");
        check(!verify(proof,foreign,settled,digest,"2.25",false),"untrusted keys denied");
        check(!verify(proof,keys,pending,digest,"2.25",false),"wrong transfer denied");
        check(!verify(proof,keys,settled,digest,"2.26",false),"wrong amount denied");
        check(!verify(proof,keys,settled,"b".repeat(64),"2.25",false),"wrong digest denied");
        check(!verify(proof,keys,settled,digest,"2.25",true),"revoked key rejected");
        byte[] tamper=proof.body().clone();tamper[tamper.length-2]^=1;
        check(!verify(new Attestation(tamper,proof.pq(),proof.ec()),keys,settled,digest,"2.25",false),"tamper rejected");
        for(var db:List.of(a,b,core)){
            try(var c=db.getConnection();var s=c.createStatement()){
                for(String sql:List.of("SELECT * FROM finality_candidate('core-test')",
                    "SELECT * FROM finality_bound_key('core-test')","SELECT * FROM core_finality_keys",
                    "INSERT INTO core_finality_proofs(transfer,key_id,evidence,pq_signature,ec_signature) VALUES('"+settled+"','core-test',decode('00','hex'),decode('00','hex'),decode('00','hex'))")){
                    expectDenied(()->s.execute(sql));
                }
            }
        }
        try(var c=a.getConnection();var s=c.createStatement()){
            expectDenied(()->s.execute("SELECT * FROM gateway_finality('BANK-B','"+settled+"')"));
        }
        try(var c=signerDb.getConnection();var s=c.createStatement()){
            expectDenied(()->s.execute("SELECT * FROM journal"));
            expectDenied(()->s.execute("UPDATE positions SET available=0"));
            expectDenied(()->s.execute("SELECT * FROM ingress_inbox"));
            expectDenied(()->s.execute("SELECT * FROM gateway_finality('BANK-A','"+settled+"')"));
            try(var p=c.prepareStatement("SELECT finality_publish('core-test',?,?,?,?)")){
                p.setObject(1,pending);p.setBytes(2,proof.body());p.setBytes(3,proof.pq());p.setBytes(4,proof.ec());
                try{p.execute();throw new AssertionError("pending proof accepted");}
                catch(SQLException denied){check("23514".equals(denied.getSQLState()),denied.toString());}
            }
        }
        try{register("duplicate",keys);throw new AssertionError("key reuse");}
        catch(SQLException denied){check("23505".equals(denied.getSQLState()),denied.toString());}
        execute("UPDATE core_finality_keys SET revoked_at=clock_timestamp() WHERE key_id='core-test'");
        check(read(a,"BANK-A",settled)==null,"revoked proof no longer delivered");
        try{signer.runOnce();throw new AssertionError("revoked signer active");}
        catch(java.security.GeneralSecurityException expected){/* closed */}
        mandates.decide(ledger,"BANK-B",pending,JdbcClearingStore.Decision.REJECT);
        check(ledger.reconcile(),"finality does not change ledger");
        System.out.println("PASS: independent core finality, role denial, committed evidence, tamper/amount/context rejection and key revocation");
    }
    private static boolean verify(Attestation p,Keys keys,UUID id,String digest,String amount,boolean revoked){
        Instant now=Instant.now();
        return CoreFinality.verify(p.body(),p.pq(),p.ec(),keys.pq().getPublic(),keys.ec().getPublic(),
            "core-test",now.minusSeconds(3600),now.plusSeconds(3600),revoked,now,id,"BANK-A","BANK-B",new BigDecimal(amount),digest);
    }
    private Attestation read(PGSimpleDataSource db,String actor,UUID id)throws SQLException{
        try(var c=db.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_finality(?,?)")){
            p.setString(1,actor);p.setObject(2,id);
            try(var r=p.executeQuery()){return r.next()?new Attestation(r.getBytes("evidence"),r.getBytes("pq_signature"),r.getBytes("ec_signature")):null;}
        }
    }
    private void register(String id,Keys keys)throws SQLException{
        try(var c=owner.getConnection();var p=c.prepareStatement("""
            INSERT INTO core_finality_keys(key_id,login,ml_dsa,ecdsa,valid_from,valid_until)
            VALUES(?,'test_finality',?,?,now()-interval '1 hour',now()+interval '1 hour')
            """)){
            p.setString(1,id);p.setBytes(2,keys.pq().getPublic().getEncoded());p.setBytes(3,keys.ec().getPublic().getEncoded());p.executeUpdate();
        }
    }
    private PGSimpleDataSource login(String user,String password){
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(user);db.setPassword(password);
        db.setConnectTimeout(5);db.setSocketTimeout(10);return db;
    }
    private void execute(String sql)throws SQLException{try(var c=owner.getConnection();var s=c.createStatement()){s.execute(sql);}}
    private static Keys keys()throws Exception{
        var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));
        return new Keys(KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec.generateKeyPair());
    }
    private static void check(boolean condition,String msg){if(!condition)throw new AssertionError(msg);}
    @FunctionalInterface private interface Action{void run()throws SQLException;}
    private static void expectDenied(Action action)throws SQLException{
        try{action.run();throw new AssertionError("unexpected privilege");}
        catch(SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
    }
}
