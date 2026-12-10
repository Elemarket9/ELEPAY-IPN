package com.elepay.ipn.finality;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.kernel.JournalDigest;
import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.NativeResponseSigner;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ResponseSigningBackend;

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
    /** V1: journal shard 0 (all evidence before V048, unchanged). V2: a journal_shard field follows SETTLED_FINAL. */
    private final SigningDomain domain;
    private final DataSource source;
    private final String keyId;
    private final ResponseSigningBackend backend;
    public CoreFinality(DataSource source,String keyId,ResponseSigningBackend backend){
        if(keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}"))throw new IllegalArgumentException("key ID");
        this.source=Objects.requireNonNull(source);this.keyId=keyId;this.backend=Objects.requireNonNull(backend);this.domain=SigningDomain.current();
    }
    public record Evidence(String keyId,UUID transfer,String sender,String receiver,BigDecimal amount,int shard,long sequence,
                           String previousHash,String journalHash,String paymentDigest,Instant decidedAt){}
    public static Evidence parse(byte[] body){return parse(body,SigningDomain.current());}
    public static Evidence parse(byte[] body,SigningDomain domain){
        String DOMAIN=domain.finality(1),DOMAIN_V2=domain.finality(2);
        if(body==null||body.length>2048)throw new IllegalArgumentException("evidence");
        for(byte b:body)if(b!=10&&(b<32||b>126))throw new IllegalArgumentException("evidence encoding");
        String[] raw=new String(body,StandardCharsets.US_ASCII).split("\\n",-1);
        int shard=0;String[] f=raw;
        if(raw.length==14&&DOMAIN_V2.equals(raw[0])){
            if(!raw[8].matches("[1-9][0-9]?"))throw new IllegalArgumentException("journal shard");
            shard=Integer.parseInt(raw[8]);
            if(shard>com.elepay.ipn.kernel.ProtocolLimits.MAX_JOURNAL_SHARD)throw new IllegalArgumentException("journal shard");
            f=new String[13];System.arraycopy(raw,0,f,0,8);System.arraycopy(raw,9,f,8,5);f[0]=DOMAIN;
        }
        if(f.length!=13||!DOMAIN.equals(f[0])||!f[1].matches("[A-Za-z0-9_-]{1,64}")
            ||!Settings.settlementCurrency().equals(f[6])||!"SETTLED_FINAL".equals(f[7])||!f[8].matches("[1-9][0-9]{0,18}")
            ||!f[9].matches("[0-9a-f]{64}")||!f[10].matches("[0-9a-f]{64}")||!f[11].matches("[0-9a-f]{64}")
            ||!f[5].matches("[0-9]{1,16}\\.[0-9]{4}"))throw new IllegalArgumentException("evidence fields");
        UUID id=UUID.fromString(f[2]);if(!id.toString().equals(f[2]))throw new IllegalArgumentException("transfer");
        ParticipantProtocol.validateActor(f[3]);ParticipantProtocol.validateActor(f[4]);
        BigDecimal amount=Money.parse(f[5]);long sequence=Long.parseLong(f[8]);
        if(f[3].equals(f[4]))throw new IllegalArgumentException("same participant");
        var hex=HexFormat.of();
        if(!MessageDigest.isEqual(hex.parseHex(f[10]),JournalDigest.hash(shard,hex.parseHex(f[9]),sequence,id,f[3],f[4],amount)))
            throw new IllegalArgumentException("journal digest mismatch");
        return new Evidence(f[1],id,f[3],f[4],amount,shard,sequence,f[9],f[10],f[11],Instant.parse(f[12]));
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
    public void checkReady()throws SQLException,GeneralSecurityException{
        if(Settings.requireOperationalMode()==com.elepay.ipn.kernel.RuntimeMode.PRODUCTION&&!backend.tokenBacked())throw new IllegalStateException("production finality requires token signing");
        com.elepay.ipn.kernel.WorkerRecovery.check(source);
        try(var c=source.getConnection();var p=c.prepareStatement("""
            SELECT k.ml_dsa,k.ecdsa FROM finality_bound_key(?) k
            WHERE NOT has_schema_privilege(session_user,'public','CREATE')
              AND NOT has_function_privilege(session_user,'public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
              AND NOT has_function_privilege(session_user,'public.ipn_decide(text,uuid,boolean)','EXECUTE')
              AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
                WHERE n.nspname='public' AND t.relkind IN ('r','p','v','m','f')
                AND (has_table_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
                  OR has_any_column_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
            """)){
            domain.requireDatabase(c);
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,keyId);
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
    public boolean runOnce()throws SQLException,GeneralSecurityException{
        if(Settings.requireOperationalMode()==com.elepay.ipn.kernel.RuntimeMode.PRODUCTION&&!backend.tokenBacked())
            throw new IllegalStateException("production finality requires token signing");
        long started=System.nanoTime();UUID auditId=null;String auditActor=null;
        try(var c=source.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);
                domain.requireDatabase(c);
                Settings.applyIdleInTransactionTimeout(c,Settings.Key.FINALITY_IDLE_IN_TRANSACTION_MS);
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
                Evidence e=parse(body,domain);auditId=id;auditActor=e.sender();
                if(!id.equals(e.transfer())||!keyId.equals(e.keyId()))throw new GeneralSecurityException("evidence context");
                byte[] ps=backend.signPq(body),es=backend.signEc(body);
                if(!NativeResponseSigner.verify(pq,ec,body,new NativeResponseSigner.Proof(keyId,e.decidedAt(),ps,es)))
                    throw new GeneralSecurityException("finality proof mismatch");
                try(var p=c.prepareStatement("SELECT finality_publish(?,?,?,?,?)")){
                    p.setString(1,keyId);p.setObject(2,id);p.setBytes(3,body);p.setBytes(4,ps);p.setBytes(5,es);
                    try(var r=p.executeQuery()){if(!r.next())throw new SQLException("missing finality publication result");}
                }
                c.commit();com.elepay.ipn.kernel.AuditLog.event("finality.publish",auditActor,null,auditId,"COMMITTED",started,null);return true;
            }catch(SQLException|GeneralSecurityException|RuntimeException|Error failure){
                try{c.rollback();}catch(SQLException rollback){failure.addSuppressed(rollback);}throw failure;
            }
        }catch(SQLException|GeneralSecurityException|RuntimeException|Error failure){
            com.elepay.ipn.kernel.AuditLog.event("finality.attempt",auditActor,null,auditId,com.elepay.ipn.kernel.AuditLog.failureCode(failure),started,null);throw failure;
        }
    }
}
