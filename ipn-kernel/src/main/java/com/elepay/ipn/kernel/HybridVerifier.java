package com.elepay.ipn.kernel;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/** Internal verification primitive. Not a JWS decoder or an authentication gateway. */
public final class HybridVerifier {
    private static final Pattern ACTOR = ParticipantProtocol.ID;
    private static final Pattern KEY_ID = Pattern.compile("[A-Za-z0-9_-]{1,64}");
    private static final Pattern OPERATION = Pattern.compile("[a-z0-9.]{1,64}");
    private static final int MAX_BODY = ProtocolLimits.MAX_MESSAGE_BYTES;
    private static final Duration MAX_SKEW = ProtocolLimits.MAX_SIGNATURE_SKEW;
    private static final ECParameterSpec P256 = initP256();
    private final Clock clock;
    private final SigningDomain domain;

    private static ECParameterSpec initP256() {
        try {
            var params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            return params.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    /** The caller must resolve this pair from a trusted, current participant registry. */
    public record Keys(String participant,String keyId,PublicKey mlDsa,PublicKey ecdsa,
                       Instant validFrom,Instant validUntil,boolean revoked) {
        public Keys {
            Objects.requireNonNull(participant);
            Objects.requireNonNull(keyId);
            Objects.requireNonNull(mlDsa);
            Objects.requireNonNull(ecdsa);
            Objects.requireNonNull(validFrom);
            Objects.requireNonNull(validUntil);
            if (!validFrom.isBefore(validUntil)) throw new IllegalArgumentException("key validity");
        }
    }

    public record Message(String participant,String keyId,String operation,UUID requestId,Instant timestamp,byte[] body) {
        public Message {
            Objects.requireNonNull(requestId);
            Objects.requireNonNull(timestamp);
            if (participant==null || !ACTOR.matcher(participant).matches() ||
                    keyId==null || !KEY_ID.matcher(keyId).matches() ||
                    operation==null || !OPERATION.matcher(operation).matches() ||
                    body==null || body.length==0 || body.length>MAX_BODY)
                throw new IllegalArgumentException("invalid signed message");
            body=body.clone();
        }
        @Override public byte[] body() { return body.clone(); }
    }

    public HybridVerifier(Clock clock) throws GeneralSecurityException {
        this(clock,SigningDomain.current());
    }
    public HybridVerifier(Clock clock,SigningDomain domain) throws GeneralSecurityException {
        this.clock=Objects.requireNonNull(clock);this.domain=Objects.requireNonNull(domain);
    }

    /** Both signatures are mandatory. Reject errors; never negotiate a weaker algorithm.
     * Freshness is not replay prevention: the gateway must atomically consume request IDs. */
    public boolean verify(String authenticatedParticipant,Keys keys,Message message,byte[] pq,byte[] classical) {
        if (authenticatedParticipant==null || keys==null || message==null || pq==null || pq.length!=ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES ||
                classical==null || classical.length<ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES || classical.length>ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES) return false;
        Instant now=clock.instant();
        if (keys.revoked() || !authenticatedParticipant.equals(message.participant()) ||
                !keys.participant().equals(message.participant()) || !keys.keyId().equals(message.keyId()) ||
                now.isBefore(keys.validFrom()) || !now.isBefore(keys.validUntil()) ||
                message.timestamp().isBefore(keys.validFrom()) || !message.timestamp().isBefore(keys.validUntil()) ||
                Duration.between(now,message.timestamp()).abs().compareTo(MAX_SKEW)>0 ||
                !isP256(keys.ecdsa())) return false;
        byte[] input=signingInput(message,domain);
        try {
            return check("ML-DSA-65",keys.mlDsa(),input,pq.clone())
                && check("SHA256withECDSA",keys.ecdsa(),input,classical.clone());
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private boolean isP256(PublicKey key) {
        if (!(key instanceof ECPublicKey ec)) return false;
        ECParameterSpec p=ec.getParams();
        return p!=null && p.getCurve().equals(P256.getCurve()) && p.getGenerator().equals(P256.getGenerator())
            && p.getOrder().equals(P256.getOrder()) && p.getCofactor()==P256.getCofactor();
    }

    private static boolean check(String algorithm,PublicKey key,byte[] input,byte[] signed)
            throws GeneralSecurityException {
        Signature s=Signature.getInstance(algorithm);
        s.initVerify(key);
        s.update(input);
        return s.verify(signed);
    }

    /** Versioned, length-prefixed internal signing input; no implicit text normalization. */
    public static byte[] signingInput(Message m) {
        return signingInput(m,SigningDomain.current());
    }
    public static byte[] signingInput(Message m,SigningDomain domain) {
        var out=new ByteArrayOutputStream();
        field(out,domain.ingress().getBytes(StandardCharsets.UTF_8));
        field(out,m.participant().getBytes(StandardCharsets.UTF_8));
        field(out,m.keyId().getBytes(StandardCharsets.UTF_8));
        field(out,m.operation().getBytes(StandardCharsets.UTF_8));
        field(out,m.requestId().toString().getBytes(StandardCharsets.UTF_8));
        field(out,m.timestamp().toString().getBytes(StandardCharsets.UTF_8));
        field(out,m.body());
        return out.toByteArray();
    }

    private static void field(ByteArrayOutputStream out,byte[] bytes) {
        out.writeBytes(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
        out.writeBytes(bytes);
    }
}
