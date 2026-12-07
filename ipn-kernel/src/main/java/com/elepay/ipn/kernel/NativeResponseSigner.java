package com.elepay.ipn.kernel;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.AlgorithmParameters;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.Duration;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;
import javax.sql.DataSource;

/** Participant-bound response signing with current registry authorization and proof verification. */
public final class NativeResponseSigner {
    private final String actor,keyId;
    private final DataSource source;
    private final ResponseSigningBackend backend;
    private final SigningDomain domain;
    public record Proof(String keyId,Instant time,byte[] pq,byte[] ec){
        public Proof{pq=pq.clone();ec=ec.clone();}
        @Override public byte[] pq(){return pq.clone();}
        @Override public byte[] ec(){return ec.clone();}
    }
    public NativeResponseSigner(DataSource source,String actor,String keyId,ResponseSigningBackend backend)
            throws GeneralSecurityException,SQLException{
        ParticipantProtocol.validateActor(actor);
        if(keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}"))throw new IllegalArgumentException("keyId");
        this.actor=actor;this.keyId=keyId;this.source=Objects.requireNonNull(source);this.backend=Objects.requireNonNull(backend);
        this.domain=SigningDomain.current();
        if(domain.isProduction()&&!backend.tokenBacked())throw new GeneralSecurityException("production response signing requires a token backend");
        // Fail startup on missing/expired/revoked registry key or mismatched backend.
        signChecked(UUID.randomUUID(),"ipn.key.check",200,new byte[]{1});
    }
    public Proof sign(HybridVerifier.Message request,int status,byte[] body)throws GeneralSecurityException,SQLException{
        if(!actor.equals(request.participant()))throw new GeneralSecurityException("response participant mismatch");
        return signChecked(request.requestId(),request.operation(),status,body.clone());
    }
    private Proof signChecked(UUID id,String operation,int status,byte[] body)throws GeneralSecurityException,SQLException{
        try(var c=source.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);
                domain.requireDatabase(c);
                Settings.applyIdleInTransactionTimeout(c,Settings.Key.FINALITY_IDLE_IN_TRANSACTION_MS);
                try(var p=c.prepareStatement("SELECT * FROM gateway_response_key(?,?)")){
                    p.setString(1,actor);p.setString(2,keyId);
                    try(var r=p.executeQuery()){
                        if(!r.next())throw new GeneralSecurityException("response key unavailable");
                        Instant now=r.getObject("checked_at",OffsetDateTime.class).toInstant();
                        var pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes("ml_dsa")));
                        var ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes("ecdsa")));
                        byte[] input=input(actor,id,operation,status,keyId,now,body,domain);
                        var proof=new Proof(keyId,now,backend.signPq(input),backend.signEc(input));
                        if(!verify(pq,ec,input,proof))throw new GeneralSecurityException("response key proof mismatch");
                        // Do not emit proof if signing crossed expiry or freshness deadline.
                        try(var expiry=c.prepareStatement("SELECT clock_timestamp()<? AND clock_timestamp()<?")){
                            expiry.setObject(1,r.getObject("valid_until",OffsetDateTime.class));
                            expiry.setObject(2,OffsetDateTime.ofInstant(now.plus(ProtocolLimits.MAX_SIGNATURE_SKEW),java.time.ZoneOffset.UTC));
                            try(var check=expiry.executeQuery()){check.next();if(!check.getBoolean(1))throw new GeneralSecurityException("response expired");}
                        }
                        c.commit();return proof;
                    }
                }
            }catch(SQLException|GeneralSecurityException|RuntimeException|Error e){
                try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;
            }
        }
    }
    public static byte[] input(String actor,UUID id,String operation,int status,String keyId,Instant time,byte[] body){
        return input(actor,id,operation,status,keyId,time,body,SigningDomain.current());
    }
    public static byte[] input(String actor,UUID id,String operation,int status,String keyId,Instant time,byte[] body,SigningDomain domain){
        var out=new ByteArrayOutputStream();
        for(String field:new String[]{domain.response(),actor,id.toString(),operation,
            Integer.toString(status),keyId,time.toString()})append(out,field.getBytes(StandardCharsets.UTF_8));
        append(out,body);return out.toByteArray();
    }
    /** Client-side check against a trusted participant-specific key record and outstanding request. */
    public static boolean verifyBound(String actor,String keyId,PublicKey pq,PublicKey ec,Instant from,Instant until,
            boolean revoked,Instant now,HybridVerifier.Message request,int status,byte[] body,Proof proof)throws GeneralSecurityException{
        return verifyBound(actor,keyId,pq,ec,from,until,revoked,now,request,status,body,proof,SigningDomain.current());
    }
    public static boolean verifyBound(String actor,String keyId,PublicKey pq,PublicKey ec,Instant from,Instant until,
            boolean revoked,Instant now,HybridVerifier.Message request,int status,byte[] body,Proof proof,SigningDomain domain)throws GeneralSecurityException{
        return !revoked&&actor.equals(request.participant())&&keyId.equals(proof.keyId())
            &&!now.isBefore(from)&&now.isBefore(until)&&!proof.time().isBefore(from)&&proof.time().isBefore(until)
            &&Duration.between(now,proof.time()).abs().compareTo(ProtocolLimits.MAX_SIGNATURE_SKEW)<=0
            &&verify(pq,ec,input(actor,request.requestId(),request.operation(),status,keyId,proof.time(),body,domain),proof);
    }
    public static boolean verify(PublicKey pq,PublicKey ec,byte[] input,Proof proof)throws GeneralSecurityException{
        if(proof.pq().length!=ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES||proof.ec().length<ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES||proof.ec().length>ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES||!p256(ec))return false;
        return verify("ML-DSA-65",pq,input,proof.pq())&&verify("SHA256withECDSA",ec,input,proof.ec());
    }
    private static boolean p256(PublicKey key)throws GeneralSecurityException{
        if(!(key instanceof ECPublicKey ec))return false;
        var params=AlgorithmParameters.getInstance("EC");params.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec a=params.getParameterSpec(ECParameterSpec.class),b=ec.getParams();
        return b!=null&&a.getCurve().equals(b.getCurve())&&a.getGenerator().equals(b.getGenerator())
            &&a.getOrder().equals(b.getOrder())&&a.getCofactor()==b.getCofactor();
    }
    private static void append(ByteArrayOutputStream out,byte[] value){
        out.writeBytes(ByteBuffer.allocate(4).putInt(value.length).array());out.writeBytes(value);
    }
    private static boolean verify(String algorithm,PublicKey key,byte[] input,byte[] proof)throws GeneralSecurityException{
        var s=Signature.getInstance(algorithm);s.initVerify(key);s.update(input);return s.verify(proof);
    }
}
