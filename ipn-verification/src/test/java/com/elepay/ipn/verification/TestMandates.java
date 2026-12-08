package com.elepay.ipn.verification;

import com.elepay.ipn.authority.IndependentAuthority;
import com.elepay.ipn.gateway.DebitMandates;
import com.elepay.ipn.gateway.ParticipantAuthenticator;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.TransferInstruction;
import com.elepay.ipn.ledger.JdbcClearingStore;

import java.math.BigDecimal;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.postgresql.ds.PGSimpleDataSource;

/**
 * Test-only participant and gateway fixture for V034. Each participant gets a disposable certificate
 * fingerprint and hybrid key pair (provisioned by the owner) and its own gateway login. Signed
 * instructions are admitted through that login exactly as the real gateway does: gateway_claim, then
 * gateway_mandate for the debit the signed body instructs.
 */
final class TestMandates {
    static final String GATEWAY_PASSWORD="disposable-gateway-test-password";
    record Signer(String participant,String keyId,String cert,KeyPair pq,KeyPair ec){}
    record Signed(HybridVerifier.Message message,byte[] pq,byte[] ec){}
    private final PGSimpleDataSource admin;
    private final ConcurrentHashMap<String,Signer> signers=new ConcurrentHashMap<>();
    private static final SecureRandom RANDOM=new SecureRandom();

    TestMandates(PGSimpleDataSource admin){this.admin=admin;}

    /** Signs and admits a canonical instruction to debit sender. False when the gateway refuses it. */
    synchronized boolean authorize(String sender,String receiver,UUID id,String amount)throws Exception{
        BigDecimal exact;
        try{exact=Money.parse(amount);}catch(ClearingException e){return false;}
        if(sender.equals(receiver))return false;
        var s=signer(sender);
        var signed=sign(s,TransferInstruction.OPERATION,UUID.randomUUID(),Instant.now(),
            TransferInstruction.body(sender,receiver,id,exact));
        var terms=TransferInstruction.parse(signed.message().body());
        return admitCanonical(s,signed,terms.receiver(),terms.id(),terms.amount());
    }

    private IndependentAuthority authority;
    private com.elepay.ipn.proof.TrustAnchor identityAnchor;
    /** Scheme authority keys the test authority uses to check identity providers' Ghana Card results. */
    synchronized void identityAnchor(com.elepay.ipn.proof.TrustAnchor anchor){identityAnchor=anchor;authority=null;}
    private synchronized IndependentAuthority authority()throws Exception{
        if(authority==null){
            try(var c=admin.getConnection();var s=c.createStatement()){
                s.execute("""
                    DO $$ BEGIN
                    CREATE ROLE test_independent_authority LOGIN IN ROLE ipn_authority CONNECTION LIMIT 8 PASSWORD 'disposable-authority-password';
                    EXCEPTION WHEN duplicate_object THEN NULL; END $$;
                    """);
            }
            var db=new PGSimpleDataSource();db.setURL(admin.getURL());db.setUser("test_independent_authority");
            db.setPassword("disposable-authority-password");db.setConnectTimeout(5);db.setSocketTimeout(10);
            authority=new IndependentAuthority(db,new IsoProfile(),!com.elepay.ipn.kernel.RuntimeMode.isProduction(),identityAnchor);authority.checkReady();
        }
        return authority;
    }
    /** Initialize the shared disposable database role before starting parallel benchmark fixtures. */
    void prepareAuthority()throws Exception{authority();}

    void verify(String actor,UUID request)throws SQLException{
        try{authority().verify(actor,request);}
        catch(SQLException e){throw e;}
        catch(Exception e){throw new SQLException("test authority unavailable",e);}
    }
    /** Internal canonical test decision, never available through the network profile. */
    JdbcClearingStore.Transfer decide(JdbcClearingStore ledger,String receiver,UUID id,JdbcClearingStore.Decision decision)throws SQLException{
        try{authorizeDecision(receiver,id,decision);}
        catch(Exception e){System.err.println("Fixture decision authorization failed: "+e);}
        return ledger.decide(receiver,id,decision);
    }

    /** Signs, admits and independently verifies the receiver's decision for a transfer, without executing it. */
    boolean authorizeDecision(String receiver,UUID id,JdbcClearingStore.Decision decision)throws Exception{
        var signer=signer(receiver);
        var m=sign(signer,"ipn.decision",UUID.randomUUID(),Instant.now(),
            (id+"|"+decision.name()).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        try(var c=gatewayLogin(receiver).getConnection()){
            c.setAutoCommit(false);
            try(var p=c.prepareStatement("SELECT gateway_claim(?,?,?,?,?,?,?,?,?,?,?)")){
                p.setString(1,receiver);p.setObject(2,m.message().requestId());p.setString(3,signer.keyId());p.setString(4,signer.cert());
                p.setString(5,m.message().operation());p.setBytes(6,MessageDigest.getInstance("SHA-256").digest(HybridVerifier.signingInput(m.message())));
                p.setString(7,m.message().timestamp().toString());p.setObject(8,java.time.OffsetDateTime.now(java.time.ZoneOffset.UTC));
                p.setBytes(9,m.message().body());p.setBytes(10,m.pq());p.setBytes(11,m.ec());
                try(var r=p.executeQuery()){r.next();if(!r.getBoolean(1)){c.rollback();return false;}}
            }
            c.commit();
        }
        verify(receiver,m.message().requestId());
        return true;
    }

    /** The participant's gateway, for the network operations (ISO 20022 mandates via the real authenticator). */
    ParticipantAuthenticator gateway(String participant,DebitMandates.Extractor extractor)throws SQLException{
        return new ParticipantAuthenticator(gatewayLogin(participant),extractor);
    }
    ParticipantAuthenticator gateway(javax.sql.DataSource login,DebitMandates.Extractor extractor){
        return new ParticipantAuthenticator(login,extractor);
    }

    /** Canonical instructions are not on the network allow-list, so the fixture performs the gateway's two
     * steps itself, through the participant's gateway login: claim, then mandate. */
    boolean admitCanonical(Signer s,Signed signed,String receiver,UUID transfer,BigDecimal amount)throws Exception{
        var m=signed.message();
        try(var c=gatewayLogin(s.participant()).getConnection()){
            c.setAutoCommit(false);
            try{
                java.time.OffsetDateTime checked;
                try(var p=c.prepareStatement("SELECT checked_at FROM gateway_credentials(?,?,?)")){
                    p.setString(1,s.participant());p.setString(2,s.keyId());p.setString(3,s.cert());
                    try(var r=p.executeQuery()){if(!r.next()){c.rollback();return false;}checked=r.getObject(1,java.time.OffsetDateTime.class);}
                }
                try(var p=c.prepareStatement("SELECT gateway_claim(?,?,?,?,?,?,?,?,?,?,?)")){
                    p.setString(1,s.participant());p.setObject(2,m.requestId());p.setString(3,s.keyId());p.setString(4,s.cert());
                    p.setString(5,m.operation());p.setBytes(6,MessageDigest.getInstance("SHA-256").digest(HybridVerifier.signingInput(m)));
                    p.setString(7,m.timestamp().toString());p.setObject(8,checked);p.setBytes(9,m.body());
                    p.setBytes(10,signed.pq());p.setBytes(11,signed.ec());
                    try(var r=p.executeQuery()){if(!r.next()||!r.getBoolean(1)){c.rollback();return false;}}
                }
                try(var p=c.prepareStatement("SELECT gateway_mandate(?,?,?,?,?)")){
                    p.setString(1,s.participant());p.setObject(2,m.requestId());p.setString(3,receiver);
                    p.setObject(4,transfer);p.setBigDecimal(5,amount);p.execute();
                }
                c.commit();verify(s.participant(),m.requestId());return true;
            }catch(SQLException|RuntimeException e){c.rollback();throw e;}
        }
    }

    /** The participant's active gateway login; creates a disposable one when none is active. */
    synchronized PGSimpleDataSource gatewayLogin(String participant)throws SQLException{
        String login;
        try(var c=admin.getConnection();var p=c.prepareStatement(
                "SELECT login FROM gateway_principals WHERE participant=? AND disabled_at IS NULL")){
            p.setString(1,participant);
            try(var r=p.executeQuery()){login=r.next()?r.getString(1):null;}
        }
        if(login==null){
            login="tm_gw_"+participant.toLowerCase().replaceAll("[^a-z0-9]","_")+"_"+Integer.toHexString(RANDOM.nextInt(0x10000));
            try(var c=admin.getConnection();var st=c.createStatement()){
                st.execute("CREATE ROLE "+login+" LOGIN IN ROLE ipn_gateway NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 6 PASSWORD '"+GATEWAY_PASSWORD+"'");
                try(var p=c.prepareStatement("INSERT INTO gateway_principals(login,participant) VALUES(?::name,?)")){
                    p.setString(1,login);p.setString(2,participant);p.executeUpdate();
                }
            }
        }
        var db=new PGSimpleDataSource();db.setURL(admin.getURL());db.setUser(login);
        db.setPassword(GATEWAY_PASSWORD);db.setConnectTimeout(5);db.setSocketTimeout(10);
        return db;
    }

    /** Authorizes, then reserves through the ordinary clearing API. */
    JdbcClearingStore.Transfer reserve(JdbcClearingStore ledger,String sender,String receiver,UUID id,String amount)
            throws SQLException{
        try{authorize(sender,receiver,id,amount);}catch(Exception failure){System.err.println("Fixture authorization failed: "+failure);}
        return ledger.reserve(sender,receiver,id,amount);
    }
    JdbcClearingStore.Transfer reserve(JdbcClearingStore ledger,String sender,String receiver,UUID id,String amount,String hash)
            throws SQLException{
        try{authorize(sender,receiver,id,amount);}catch(Exception failure){System.err.println("Fixture authorization failed: "+failure);}
        return ledger.reserve(sender,receiver,id,amount,hash);
    }

    Signer signer(String participant)throws Exception{
        var existing=signers.get(participant);
        if(existing!=null)return existing;
        synchronized(this){
            existing=signers.get(participant);
            if(existing!=null)return existing;
            var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));
            byte[] fp=new byte[32];RANDOM.nextBytes(fp);
            var s=new Signer(participant,"tm-"+UUID.randomUUID().toString().substring(0,8),
                HexFormat.of().formatHex(fp),KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec.generateKeyPair());
            try(var c=admin.getConnection()){
                try(var p=c.prepareStatement("""
                    INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until)
                    VALUES (?,?,now()-interval '1 hour',now()+interval '1 day')""")){
                    p.setString(1,s.cert());p.setString(2,participant);p.executeUpdate();
                }
                try(var p=c.prepareStatement("""
                    INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until)
                    VALUES (?,?,?,?,now()-interval '1 hour',now()+interval '1 day')""")){
                    p.setString(1,participant);p.setString(2,s.keyId());
                    p.setBytes(3,s.pq().getPublic().getEncoded());p.setBytes(4,s.ec().getPublic().getEncoded());
                    p.executeUpdate();
                }
            }
            signers.put(participant,s);
            return s;
        }
    }

    static Signed sign(Signer s,String operation,UUID request,Instant at,byte[] body)throws Exception{
        var m=new HybridVerifier.Message(s.participant(),s.keyId(),operation,request,at,body);
        return new Signed(m,sign("ML-DSA-65",s.pq(),m),sign("SHA256withECDSA",s.ec(),m));
    }

    private static byte[] sign(String alg,KeyPair pair,HybridVerifier.Message m)throws Exception{
        var sig=Signature.getInstance(alg);sig.initSign(pair.getPrivate());sig.update(HybridVerifier.signingInput(m));
        return sig.sign();
    }
}
