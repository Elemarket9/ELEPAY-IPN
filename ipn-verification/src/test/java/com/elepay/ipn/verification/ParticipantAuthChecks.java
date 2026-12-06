package com.elepay.ipn.verification;

import com.elepay.ipn.gateway.ParticipantAuthenticator;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.HybridVerifier;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;
import org.postgresql.ds.PGSimpleDataSource;

/** Real JDK signatures and PostgreSQL, synthetic certificate fingerprints only. */
public final class ParticipantAuthChecks {
    private final PGSimpleDataSource admin=Database.dataSource("IPN_OWNER");
    private final PGSimpleDataSource runtime=Database.dataSource("IPN_DB");
    private final ParticipantAuthenticator gate=new ParticipantAuthenticator(runtime);
    private static final String CERT_A="a".repeat(64), CERT_B="b".repeat(64), CERT_NEW="c".repeat(64);
    private record Pair(KeyPair pq,KeyPair ec) {}
    private record Signed(HybridVerifier.Message message,byte[] pq,byte[] ec) {}
    public static void main(String[] args) throws Exception { new ParticipantAuthChecks().run(); }

    private void run() throws Exception {
        Pair a=pair(), b=pair(), next=pair();
        cert("BANK-A",CERT_A); cert("BANK-B",CERT_B);
        key("BANK-A","v1",a); key("BANK-B","v1",b);
        Signed first=signed("BANK-A","v1",UUID.randomUUID(),a,Instant.now());
        check(!authenticate("BANK-B",CERT_B,first),"foreign tenant");
        check(!authenticate("BANK-A",CERT_B,first),"foreign certificate");
        check(!gate.authenticateTrustedFingerprint("BANK-A",CERT_A,first.message(),new byte[3309],first.ec()),"bad signature");
        check(authenticate("BANK-A",CERT_A,first),"invalid attempts must not consume claim");
        check(!authenticate("BANK-A",CERT_A,first),"duplicate rejected");
        check(!new ParticipantAuthenticator(runtime).authenticateTrustedFingerprint("BANK-A",CERT_A,first.message(),first.pq(),first.ec()),"durable across instance");
        System.out.println("PASS: registry identity, certificate binding and durable replay rejection");

        Signed race=signed("BANK-A","v1",UUID.randomUUID(),a,Instant.now());
        try(var pool=Executors.newFixedThreadPool(8)) {
            var tasks=IntStream.range(0,8).mapToObj(i->(Callable<Boolean>)()->authenticate("BANK-A",CERT_A,race)).toList();
            int winners=0;
            for(var f:pool.invokeAll(tasks)) if(f.get()) winners++;
            check(winners==1,"one concurrent claim");
        }
        check(count(race.message().requestId())==1,"one stored claim");
        System.out.println("PASS: concurrent authentication has exactly one winner");

        key("BANK-A","v2",next); cert("BANK-A",CERT_NEW);
        check(!authenticate("BANK-A",CERT_NEW,signed("BANK-A","v2",first.message().requestId(),next,Instant.now())),"rotation cannot reset nonce");
        check(authenticate("BANK-A",CERT_NEW,signed("BANK-A","v2",UUID.randomUUID(),next,Instant.now())),"new key and certificate");
        execute(admin,"UPDATE participant_signing_keys SET revoked_at=now() WHERE participant='BANK-A' AND key_id='v1'");
        check(!authenticate("BANK-A",CERT_NEW,signed("BANK-A","v1",UUID.randomUUID(),a,Instant.now())),"old key revoked");
        execute(admin,"UPDATE participant_certificates SET revoked_at=now() WHERE fingerprint='"+CERT_A+"'");
        check(!authenticate("BANK-A",CERT_A,signed("BANK-A","v2",UUID.randomUUID(),next,Instant.now())),"old certificate revoked");
        check(!authenticate("BANK-A",CERT_NEW,signed("BANK-A","v2",UUID.randomUUID(),next,Instant.now().minusSeconds(31))),"stale");
        expectSql("23514",()->execute(admin,"UPDATE participant_signing_keys SET revoked_at=NULL WHERE participant='BANK-A' AND key_id='v1'"));
        expectSql("23505",()->key("BANK-C","shared",next));
        System.out.println("PASS: rotation, irreversible revocation, freshness and shared-key denial");

        execute(admin,"UPDATE participants SET status='QUARANTINED' WHERE id='BANK-A'");
        try {
            check(!authenticate("BANK-A",CERT_NEW,signed("BANK-A","v2",UUID.randomUUID(),next,Instant.now())),"quarantine");
            check(authenticate("BANK-B",CERT_B,signed("BANK-B","v1",UUID.randomUUID(),b,Instant.now())),"other tenant unaffected");
        } finally { execute(admin,"UPDATE participants SET status='ACTIVE' WHERE id='BANK-A'"); }
        expectSql("42501",()->execute(runtime,"UPDATE participant_signing_keys SET revoked_at=now()"));
        expectSql("42501",()->execute(runtime,"DELETE FROM authenticated_requests"));
        expectSql("42501",()->execute(runtime,"SELECT * FROM participant_certificates"));
        System.out.println("PASS: participant isolation and registry/claim least privilege");
    }

    private boolean authenticate(String actor,String cert,Signed s) throws SQLException {
        return gate.authenticateTrustedFingerprint(actor,cert,s.message(),s.pq(),s.ec());
    }

    private void cert(String actor,String fingerprint) throws SQLException {
        try(var c=admin.getConnection();var p=c.prepareStatement("""
            INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until)
            VALUES (?,?,now()-interval '1 hour',now()+interval '1 hour')
            """)) { p.setString(1,fingerprint);p.setString(2,actor);p.executeUpdate(); }
    }

    private void key(String actor,String id,Pair pair) throws SQLException {
        try(var c=admin.getConnection();var p=c.prepareStatement("""
            INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until)
            VALUES (?,?,?,?,now()-interval '1 hour',now()+interval '1 hour')
            """)) {
            p.setString(1,actor);p.setString(2,id);p.setBytes(3,pair.pq().getPublic().getEncoded());
            p.setBytes(4,pair.ec().getPublic().getEncoded());p.executeUpdate();
        }
    }

    private long count(UUID id) throws SQLException {
        try(var c=admin.getConnection();var p=c.prepareStatement("SELECT count(*) FROM authenticated_requests WHERE request_id=?")) {
            p.setObject(1,id);try(var r=p.executeQuery()){r.next();return r.getLong(1);}
        }
    }

    private static Pair pair() throws Exception {
        var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));
        return new Pair(KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec.generateKeyPair());
    }

    private static Signed signed(String actor,String key,UUID id,Pair pair,Instant timestamp) throws Exception {
        var m=new HybridVerifier.Message(actor,key,"pacs.008",id,timestamp,"synthetic payment".getBytes(StandardCharsets.UTF_8));
        return new Signed(m,sign("ML-DSA-65",pair.pq(),m),sign("SHA256withECDSA",pair.ec(),m));
    }

    private static byte[] sign(String alg,KeyPair pair,HybridVerifier.Message msg) throws Exception {
        var s=Signature.getInstance(alg);s.initSign(pair.getPrivate());s.update(HybridVerifier.signingInput(msg));return s.sign();
    }
    private static void execute(PGSimpleDataSource ds,String sql) throws SQLException {
        try(var c=ds.getConnection();var s=c.createStatement()){s.execute(sql);}
    }
    private static void check(boolean ok,String message) { if(!ok) throw new AssertionError(message); }
    private static void expectSql(String state,Check work) throws Exception {
        try { work.run();throw new AssertionError("Expected "+state); }
        catch(SQLException e){check(state.equals(e.getSQLState()),e.toString());}
    }
    @FunctionalInterface private interface Check {void run() throws Exception;}
}
