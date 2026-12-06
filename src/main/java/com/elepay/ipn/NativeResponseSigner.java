package com.elepay.ipn;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Development outbound signature profile, distinct from ingress; not a JWS or HSM claim. */
public final class NativeResponseSigner {
    private final String keyId;
    private final PrivateKey pq,ec;
    public record Proof(String keyId,Instant time,byte[] pq,byte[] ec){
        public Proof{pq=pq.clone();ec=ec.clone();}
        @Override public byte[] pq(){return pq.clone();}
        @Override public byte[] ec(){return ec.clone();}
    }
    public NativeResponseSigner(String keyId,PrivateKey pq,PrivateKey ec){
        if(keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}"))throw new IllegalArgumentException("keyId");
        this.keyId=keyId;this.pq=Objects.requireNonNull(pq);this.ec=Objects.requireNonNull(ec);
    }
    public Proof sign(HybridVerifier.Message request,int status,byte[] body)throws GeneralSecurityException{
        Instant now=Instant.now();
        byte[] input=input(request.participant(),request.requestId(),request.operation(),status,keyId,now,body);
        return new Proof(keyId,now,sign("ML-DSA-65",pq,input),sign("SHA256withECDSA",ec,input));
    }
    public static byte[] input(String actor,UUID id,String operation,int status,String keyId,Instant time,byte[] body){
        var out=new ByteArrayOutputStream();
        for(String field:new String[]{"ELEPAY-IPN-RESPONSE-DEVELOPMENT-V1",actor,id.toString(),operation,
            Integer.toString(status),keyId,time.toString()})append(out,field.getBytes(StandardCharsets.UTF_8));
        append(out,body);return out.toByteArray();
    }
    public static boolean verify(PublicKey pq,PublicKey ec,byte[] input,Proof proof)throws GeneralSecurityException{
        return verify("ML-DSA-65",pq,input,proof.pq())&&verify("SHA256withECDSA",ec,input,proof.ec());
    }
    private static void append(ByteArrayOutputStream out,byte[] value){
        out.writeBytes(ByteBuffer.allocate(4).putInt(value.length).array());out.writeBytes(value);
    }
    private static byte[] sign(String algorithm,PrivateKey key,byte[] input)throws GeneralSecurityException{
        var s=Signature.getInstance(algorithm);s.initSign(key);s.update(input);return s.sign();
    }
    private static boolean verify(String algorithm,PublicKey key,byte[] input,byte[] proof)throws GeneralSecurityException{
        var s=Signature.getInstance(algorithm);s.initVerify(key);s.update(input);return s.verify(proof);
    }
}
