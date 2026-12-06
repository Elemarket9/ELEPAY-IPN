package com.elepay.ipn;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.sql.SQLException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;
import javax.sql.DataSource;

/** Isolated attester, no network-facing signing API and no financial mutation authority. */
public final class CoreFinality {
    private static final String DOMAIN="ELEPAY-IPN-CORE-LEDGER-FINALITY-DEVELOPMENT-V1";
    private final DataSource source;
    private final String keyId;
    private final ResponseSigningBackend backend;
    CoreFinality(DataSource source,String keyId,ResponseSigningBackend backend){
        if(keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}"))throw new IllegalArgumentException("key ID");
        this.source=Objects.requireNonNull(source);this.keyId=keyId;this.backend=Objects.requireNonNull(backend);
    }
    public record Evidence(String keyId,UUID transfer,String sender,String receiver,BigDecimal amount,long sequence,
                           String previousHash,String journalHash,String paymentDigest,Instant decidedAt){}
    public static Evidence parse(byte[] body){
        if(body==null||body.length>2048)throw new IllegalArgumentException("evidence");
        for(byte b:body)if(b!=10&&(b<32||b>126))throw new IllegalArgumentException("evidence encoding");
        String[] f=new String(body,StandardCharsets.US_ASCII).split("\\n",-1);
        if(f.length!=13||!DOMAIN.equals(f[0])||!f[1].matches("[A-Za-z0-9_-]{1,64}")
            ||!"GHS".equals(f[6])||!"SETTLED_FINAL".equals(f[7])||!f[8].matches("[1-9][0-9]{0,18}")
            ||!f[9].matches("[0-9a-f]{64}")||!f[10].matches("[0-9a-f]{64}")||!f[11].matches("[0-9a-f]{64}")
            ||!f[5].matches("[0-9]{1,16}\\.[0-9]{4}"))throw new IllegalArgumentException("evidence fields");
        UUID id=UUID.fromString(f[2]);if(!id.toString().equals(f[2]))throw new IllegalArgumentException("transfer");
        NativeParticipantApi.validateActor(f[3]);NativeParticipantApi.validateActor(f[4]);
        BigDecimal amount=Money.parse(f[5]);long sequence=Long.parseLong(f[8]);
        if(f[3].equals(f[4]))throw new IllegalArgumentException("same participant");
        var hex=HexFormat.of();
        if(!MessageDigest.isEqual(hex.parseHex(f[10]),JournalDigest.hash(hex.parseHex(f[9]),sequence,id,f[3],f[4],amount)))
            throw new IllegalArgumentException("journal digest mismatch");
        return new Evidence(f[1],id,f[3],f[4],amount,sequence,f[9],f[10],f[11],Instant.parse(f[12]));
    }
    /** Client must use independently provisioned core keys, not gateway response keys. */
    public static boolean verify(byte[] body,byte[] pqSignature,byte[] ecSignature,PublicKey pq,PublicKey ec,
            String trustedKeyId,Instant validFrom,Instant validUntil,boolean revoked,Instant now,
            UUID expectedTransfer,String expectedSender,String expectedReceiver,BigDecimal expectedAmount,String expectedPaymentDigest){
        try{
            Evidence e=parse(body);
            return !revoked&&!now.isBefore(validFrom)&&now.isBefore(validUntil)
                &&!e.decidedAt().isAfter(now)&&e.keyId().equals(trustedKeyId)
                &&e.transfer().equals(expectedTransfer)&&e.sender().equals(expectedSender)&&e.receiver().equals(expectedReceiver)
                &&e.amount().compareTo(expectedAmount)==0&&e.paymentDigest().equals(expectedPaymentDigest)
                &&NativeResponseSigner.verify(pq,ec,body,new NativeResponseSigner.Proof(e.keyId(),e.decidedAt(),pqSignature,ecSignature));
        }catch(GeneralSecurityException|RuntimeException failure){return false;}
    }
    /** Prove possession and restricted SQL access even when the journal is empty. */
    void checkReady()throws SQLException,GeneralSecurityException{
        try(var c=source.getConnection();var p=c.prepareStatement("""
            SELECT k.ml_dsa,k.ecdsa FROM finality_bound_key(?) k
            WHERE current_database() ~ '^elepay_ipn_[a-z0-9_]+ SQLException,GeneralSecurityException{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        try(var c=source.getConnection()){
            c.setAutoCommit(false);
            try{
                try(var s=c.createStatement()){
                    s.execute("SET LOCAL lock_timeout='3s'");s.execute("SET LOCAL statement_timeout='5s'");
                    s.execute("SET LOCAL idle_in_transaction_session_timeout='10s'");
                }
                PublicKey pq,ec;
                try(var p=c.prepareStatement("SELECT * FROM finality_bound_key(?)")){
                    p.setString(1,keyId);try(var r=p.executeQuery()){
                        if(!r.next())throw new GeneralSecurityException("finality key unavailable");
                        pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes("ml_dsa")));
                        ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes("ecdsa")));
                    }
                }
                UUID id;byte[] body;
                try(var p=c.prepareStatement("SELECT * FROM finality_candidate(?)")){
                    p.setString(1,keyId);try(var r=p.executeQuery()){
                        if(!r.next()){c.commit();return false;}
                        id=r.getObject("transfer",UUID.class);body=r.getBytes("evidence");
                    }
                }
                Evidence e=parse(body);
                if(!id.equals(e.transfer())||!keyId.equals(e.keyId()))throw new GeneralSecurityException("evidence context");
                byte[] ps=backend.signPq(body),es=backend.signEc(body);
                if(!NativeResponseSigner.verify(pq,ec,body,new NativeResponseSigner.Proof(keyId,e.decidedAt(),ps,es)))
                    throw new GeneralSecurityException("finality proof mismatch");
                try(var p=c.prepareStatement("SELECT finality_publish(?,?,?,?,?)")){
                    p.setString(1,keyId);p.setObject(2,id);p.setBytes(3,body);p.setBytes(4,ps);p.setBytes(5,es);p.executeQuery().close();
                }
                c.commit();return true;
            }catch(SQLException|GeneralSecurityException|RuntimeException|Error failure){
                try{c.rollback();}catch(SQLException rollback){failure.addSuppressed(rollback);}throw failure;
            }
        }
    }
}

              AND NOT has_schema_privilege(session_user,'public','CREATE')
              AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
                WHERE n.nspname='public' AND t.relkind IN ('r','p','v','m','f')
                AND (has_table_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
                  OR has_any_column_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
            """)){
            p.setQueryTimeout(5);p.setString(1,keyId);
            try(var r=p.executeQuery()){
                if(!r.next())throw new GeneralSecurityException("restricted finality identity required");
                byte[] challenge=("ELEPAY-IPN-CORE-FINALITY-KEY-CHECK-V1:"+UUID.randomUUID()).getBytes(StandardCharsets.US_ASCII);
                var pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes("ml_dsa")));
                var ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes("ecdsa")));
                if(!NativeResponseSigner.verify(pq,ec,challenge,new NativeResponseSigner.Proof(keyId,Instant.now(),
                        backend.signPq(challenge),backend.signEc(challenge))))
                    throw new GeneralSecurityException("finality key proof mismatch");
            }
        }
    }
    boolean runOnce()throws SQLException,GeneralSecurityException{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        try(var c=source.getConnection()){
            c.setAutoCommit(false);
            try{
                try(var s=c.createStatement()){
                    s.execute("SET LOCAL lock_timeout='3s'");s.execute("SET LOCAL statement_timeout='5s'");
                    s.execute("SET LOCAL idle_in_transaction_session_timeout='10s'");
                }
                PublicKey pq,ec;
                try(var p=c.prepareStatement("SELECT * FROM finality_bound_key(?)")){
                    p.setString(1,keyId);try(var r=p.executeQuery()){
                        if(!r.next())throw new GeneralSecurityException("finality key unavailable");
                        pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes("ml_dsa")));
                        ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes("ecdsa")));
                    }
                }
                UUID id;byte[] body;
                try(var p=c.prepareStatement("SELECT * FROM finality_candidate(?)")){
                    p.setString(1,keyId);try(var r=p.executeQuery()){
                        if(!r.next()){c.commit();return false;}
                        id=r.getObject("transfer",UUID.class);body=r.getBytes("evidence");
                    }
                }
                Evidence e=parse(body);
                if(!id.equals(e.transfer())||!keyId.equals(e.keyId()))throw new GeneralSecurityException("evidence context");
                byte[] ps=backend.signPq(body),es=backend.signEc(body);
                if(!NativeResponseSigner.verify(pq,ec,body,new NativeResponseSigner.Proof(keyId,e.decidedAt(),ps,es)))
                    throw new GeneralSecurityException("finality proof mismatch");
                try(var p=c.prepareStatement("SELECT finality_publish(?,?,?,?,?)")){
                    p.setString(1,keyId);p.setObject(2,id);p.setBytes(3,body);p.setBytes(4,ps);p.setBytes(5,es);p.executeQuery().close();
                }
                c.commit();return true;
            }catch(SQLException|GeneralSecurityException|RuntimeException|Error failure){
                try{c.rollback();}catch(SQLException rollback){failure.addSuppressed(rollback);}throw failure;
            }
        }
    }
}
