package com.elepay.ipn;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Provider;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLTransientException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

/** Private development MAC envelope, not ISO DE64/128. */
public final class ParticipantMac {
    private static final byte[] MAGIC="IPNMAC01".getBytes(StandardCharsets.US_ASCII);
    public static final int TAG_BYTES=32, MAX_BODY=4096;
    private final Backend backend;
    @FunctionalInterface public interface Backend {
        boolean verify(String handle,byte[] input,byte[] tag)throws GeneralSecurityException;
    }
    /** Requires an already logged-in token, explicitly provisioned nonextractable HMAC keys.
     * No key import, PIN storage or software fallback. */
    public static final class Pkcs11 implements Backend {
        private final Provider provider;
        private final KeyStore token;
        public Pkcs11(Provider provider,KeyStore token){
            this.provider=Objects.requireNonNull(provider);this.token=Objects.requireNonNull(token);
            if(!provider.getName().startsWith("SunPKCS11-")||!token.getType().equalsIgnoreCase("PKCS11")||
                    token.getProvider()!=provider)throw new IllegalArgumentException("explicit PKCS11 provider required");
        }
        @Override public synchronized boolean verify(String handle,byte[] input,byte[] tag)throws GeneralSecurityException{
            var key=token.getKey(handle,null);
            if(!(key instanceof SecretKey secret)||secret.getFormat()!=null)
                throw new GeneralSecurityException("opaque token key required");
            Mac mac=Mac.getInstance("HmacSHA256",provider);
            mac.init(secret);
            byte[] expected=mac.doFinal(input);
            try{return expected.length==TAG_BYTES&&MessageDigest.isEqual(expected,tag);}
            finally{Arrays.fill(expected,(byte)0);}
        }
    }
    public ParticipantMac(Backend backend){this.backend=Objects.requireNonNull(backend);}
    public record Frame(String keyId,byte[] body,byte[] tag){
        public Frame{
            if(keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}")||body==null||body.length==0||
                    body.length>MAX_BODY||tag==null||tag.length!=TAG_BYTES)throw invalid();
            body=body.clone();tag=tag.clone();
        }
        @Override public byte[] body(){return body.clone();}
        @Override public byte[] tag(){return tag.clone();}
    }
    public static byte[] pack(Frame f){
        byte[] id=f.keyId().getBytes(StandardCharsets.US_ASCII),body=f.body();
        return ByteBuffer.allocate(8+1+4+id.length+body.length+TAG_BYTES)
                .put(MAGIC).put((byte)id.length).putInt(body.length).put(id).put(body).put(f.tag()).array();
    }
    public static Frame unpack(byte[] raw){
        if(raw==null||raw.length<47||raw.length>8+1+4+64+MAX_BODY+TAG_BYTES)throw invalid();
        var b=ByteBuffer.wrap(raw.clone());
        for(byte expected:MAGIC)if(b.get()!=expected)throw invalid();
        int idLength=Byte.toUnsignedInt(b.get()),length=b.getInt();
        if(idLength<1||idLength>64||length<1||length>MAX_BODY||b.remaining()!=idLength+length+TAG_BYTES)throw invalid();
        byte[] id=new byte[idLength],body=new byte[length],tag=new byte[TAG_BYTES];
        b.get(id).get(body).get(tag);return new Frame(new String(id,StandardCharsets.US_ASCII),body,tag);
    }
    /** The outer mandatory hybrid signature binds the full timestamp and complete envelope. */
    public static byte[] input(String actor,String operation,UUID requestId,String keyId,byte[] body){
        Objects.requireNonNull(requestId);
        if(actor==null||!actor.matches("[A-Z0-9][A-Z0-9-]{0,31}")||operation==null||
                !operation.matches("[a-z0-9.]{1,64}")||keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}")||
                body==null||body.length==0||body.length>MAX_BODY)throw invalid();
        var out=new ByteArrayOutputStream();
        for(String text:new String[]{"ELEPAY-IPN-MAC-V1","INBOUND",actor,operation,requestId.toString(),keyId})
            field(out,text.getBytes(StandardCharsets.US_ASCII));
        field(out,body);return out.toByteArray();
    }
    byte[] verify(Connection c,String actor,String operation,UUID requestId,Instant signedAt,byte[] raw)throws SQLException{
        Frame f=unpack(raw);
        try(var p=c.prepareStatement("SELECT handle FROM locked_iso8583_mac_key(?,?,?)")){
            p.setString(1,actor);p.setString(2,f.keyId());p.setObject(3,OffsetDateTime.ofInstant(signedAt,ZoneOffset.UTC));
            try(var r=p.executeQuery()){
                if(!r.next())throw new ClearingException("iso8583_mac_key_unavailable");
                String handle=r.getString(1);
                if(r.next())throw new SQLException("ambiguous MAC key");
                boolean valid;
                try{valid=backend.verify(handle,input(actor,operation,requestId,f.keyId(),f.body()),f.tag());}
                catch(GeneralSecurityException|java.security.ProviderException e){
                    throw new SQLTransientException("MAC backend unavailable","08006",e);
                }
                if(!valid)throw new ClearingException("iso8583_mac_invalid");
                return f.body();
            }
        }
    }
    private static void field(ByteArrayOutputStream out,byte[] bytes){
        out.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());out.writeBytes(bytes);
    }
    private static ClearingException invalid(){return new ClearingException("iso8583_mac_frame_invalid");}
}
