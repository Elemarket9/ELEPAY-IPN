package com.elepay.ipn.kernel;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Independently verify the immutable signed inbox before any financial processing. */
public final class VerifiedInbox {
    private static final ConcurrentHashMap<KeyCacheKey, PublicKey> KEY_CACHE = new ConcurrentHashMap<>();

    private record KeyCacheKey(String algorithm, byte[] encoded) {
        @Override public boolean equals(Object o) {
            return o instanceof KeyCacheKey other && algorithm.equals(other.algorithm) && Arrays.equals(encoded, other.encoded);
        }
        @Override public int hashCode() {
            return 31 * algorithm.hashCode() + Arrays.hashCode(encoded);
        }
    }

    /** Unforgeable in-JVM token created only by VerifiedInbox.read() upon full hybrid verification. */
    public static final class Proof {
        private final String actor;
        private final UUID requestId;
        private Proof(String actor, UUID requestId) {
            this.actor = actor;
            this.requestId = requestId;
        }
        boolean matches(String actor, UUID requestId) {
            return this.actor.equals(actor) && this.requestId.equals(requestId);
        }
    }

    private VerifiedInbox(){}
    public record Entry(HybridVerifier.Message message,boolean valid,String securitySignal,Proof proof){
        public Entry(HybridVerifier.Message message,boolean valid,String securitySignal){
            this(message,valid,securitySignal,null);
        }
        public boolean isVerifiedFor(String actor,UUID requestId){
            return valid && message != null && proof != null && proof.matches(actor, requestId);
        }
    }

    private static PublicKey decodePublicKey(String algorithm, byte[] encoded) throws GeneralSecurityException {
        int maxCache = Settings.getInt(Settings.Key.VERIFIED_INBOX_KEY_CACHE_SIZE);
        if (maxCache <= 0) {
            return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(encoded));
        }
        var cacheKey = new KeyCacheKey(algorithm, encoded);
        PublicKey cached = KEY_CACHE.get(cacheKey);
        if (cached != null) return cached;
        PublicKey decoded = KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(encoded));
        if (KEY_CACHE.size() >= maxCache) KEY_CACHE.clear();
        KEY_CACHE.putIfAbsent(new KeyCacheKey(algorithm, encoded.clone()), decoded);
        return decoded;
    }

    public static Entry read(Connection c,String actor,UUID id)throws SQLException{
        SigningDomain.current().requireDatabase(c);
        try(var p=c.prepareStatement("SELECT * FROM native_locked_dispatch(?,?)")){
            p.setString(1,actor);p.setObject(2,id);
            try(var r=p.executeQuery()){
                if(!r.next())throw new ClearingException("request_not_found");
                if(!"ACTIVE".equals(r.getString("participant_status")))
                    throw new SQLException("participant unavailable","P1901");
                if(r.getBoolean("revoked"))return new Entry(null,false,"CREDENTIAL_INVALID",null);
                try{
                    Instant signed=Instant.parse(r.getString("signed_exact"));
                    Instant verified=r.getObject("verified_at",OffsetDateTime.class).toInstant();
                    Instant certFrom=r.getObject("cert_from",OffsetDateTime.class).toInstant();
                    Instant certUntil=r.getObject("cert_until",OffsetDateTime.class).toInstant();
                    if(verified.isBefore(certFrom)||!verified.isBefore(certUntil))return new Entry(null,false,"CREDENTIAL_INVALID",null);
                    var message=new HybridVerifier.Message(actor,r.getString("key_id"),r.getString("operation"),id,signed,r.getBytes("body"));
                    var keys=new HybridVerifier.Keys(actor,message.keyId(),
                        decodePublicKey("ML-DSA-65",r.getBytes("ml_dsa")),
                        decodePublicKey("EC",r.getBytes("ecdsa")),
                        r.getObject("valid_from",OffsetDateTime.class).toInstant(),
                        r.getObject("valid_until",OffsetDateTime.class).toInstant(),false);
                    var verifier=new HybridVerifier(Clock.fixed(verified,ZoneOffset.UTC));
                    boolean digest=MessageDigest.isEqual(r.getBytes("digest"),MessageDigest.getInstance("SHA-256").digest(HybridVerifier.signingInput(message)));
                    boolean signatures=verifier.verify(actor,keys,message,r.getBytes("pq_signature"),r.getBytes("ec_signature"));
                    boolean ok=digest&&signatures;
                    return new Entry(message,ok,!digest?"DIGEST_MISMATCH":!signatures?"SIGNATURE_INVALID":null,ok?new Proof(actor,id):null);
                }catch(GeneralSecurityException|IllegalArgumentException|java.time.DateTimeException e){
                    return new Entry(null,false,"CREDENTIAL_INVALID",null);
                }
            }
        }
    }
}
