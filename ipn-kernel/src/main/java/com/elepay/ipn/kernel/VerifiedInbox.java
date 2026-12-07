package com.elepay.ipn.kernel;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.spec.X509EncodedKeySpec;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

/** Independently verify the immutable signed inbox before any financial processing. */
public final class VerifiedInbox {
    private VerifiedInbox(){}
    public record Entry(HybridVerifier.Message message,boolean valid,String securitySignal){}
    public static Entry read(Connection c,String actor,UUID id)throws SQLException{
        SigningDomain.current().requireDatabase(c);
        try(var p=c.prepareStatement("SELECT * FROM native_locked_dispatch(?,?)")){
            p.setString(1,actor);p.setObject(2,id);
            try(var r=p.executeQuery()){
                if(!r.next())throw new ClearingException("request_not_found");
                if(!"ACTIVE".equals(r.getString("participant_status")))
                    throw new SQLException("participant unavailable","P1901");
                if(r.getBoolean("revoked"))return new Entry(null,false,"CREDENTIAL_INVALID");
                try{
                    Instant signed=Instant.parse(r.getString("signed_exact"));
                    Instant verified=r.getObject("verified_at",OffsetDateTime.class).toInstant();
                    Instant certFrom=r.getObject("cert_from",OffsetDateTime.class).toInstant();
                    Instant certUntil=r.getObject("cert_until",OffsetDateTime.class).toInstant();
                    if(verified.isBefore(certFrom)||!verified.isBefore(certUntil))return new Entry(null,false,"CREDENTIAL_INVALID");
                    var message=new HybridVerifier.Message(actor,r.getString("key_id"),r.getString("operation"),id,signed,r.getBytes("body"));
                    var keys=new HybridVerifier.Keys(actor,message.keyId(),
                        KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes("ml_dsa"))),
                        KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes("ecdsa"))),
                        r.getObject("valid_from",OffsetDateTime.class).toInstant(),
                        r.getObject("valid_until",OffsetDateTime.class).toInstant(),false);
                    var verifier=new HybridVerifier(Clock.fixed(verified,ZoneOffset.UTC));
                    boolean digest=MessageDigest.isEqual(r.getBytes("digest"),MessageDigest.getInstance("SHA-256").digest(HybridVerifier.signingInput(message)));
                    boolean signatures=verifier.verify(actor,keys,message,r.getBytes("pq_signature"),r.getBytes("ec_signature"));
                    return new Entry(message,digest&&signatures,!digest?"DIGEST_MISMATCH":!signatures?"SIGNATURE_INVALID":null);
                }catch(GeneralSecurityException|IllegalArgumentException|java.time.DateTimeException e){
                    return new Entry(null,false,"CREDENTIAL_INVALID");
                }
            }
        }
    }
}
