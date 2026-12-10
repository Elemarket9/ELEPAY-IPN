package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;

/** Sponsor's signed authorization to reserve the exact claim; it is not evidence that money has been reserved. */
public final class ClaimFundingAuthorization {
    private ClaimFundingAuthorization(){}
    public record Request(UUID claim,UUID request,String sponsor,String keyId,String certificateFingerprint,
                          Instant issued,String intentDigest,byte[] pq,byte[] ec){
        public Request{
            Objects.requireNonNull(claim);Objects.requireNonNull(request);Objects.requireNonNull(issued);
            ParticipantProtocol.validateActor(sponsor);
            if(keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}")||!hash(certificateFingerprint)||!hash(intentDigest)||
                issued.getNano()%1000!=0||pq==null||pq.length!=ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES||
                ec==null||ec.length<ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES||ec.length>ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES)
                throw new IllegalArgumentException("invalid funding authorization");
            pq=pq.clone();ec=ec.clone();
        }
        @Override public byte[] pq(){return pq.clone();}
        @Override public byte[] ec(){return ec.clone();}
    }
    public static HybridVerifier.Message message(UUID claim,UUID request,String sponsor,String keyId,String certificateFingerprint,
            Instant issued,String intentDigest,SigningDomain domain){
        String body=String.join("\n",domain.statement("CLAIM-FUNDING-AUTHORIZATION"),claim.toString(),request.toString(),sponsor,
            keyId,certificateFingerprint,issued.toString(),intentDigest);
        return new HybridVerifier.Message(sponsor,keyId,"ipn.claim.fund",request,issued,body.getBytes(StandardCharsets.US_ASCII));
    }
    public static boolean verify(ClaimIntent intent,Request r,HybridVerifier.Keys keys,KeyAttestation attestation,
            TrustAnchor anchor,SigningDomain domain,Instant now)throws GeneralSecurityException{
        if(!intent.id().equals(r.claim())||!intent.sponsor().equals(r.sponsor())||!intent.digest(domain).equals(r.intentDigest())||
            !keys.participant().equals(r.sponsor())||!keys.keyId().equals(r.keyId())||!now.isBefore(intent.expiresAt())||
            r.issued().isAfter(now)||!attestation.signedBy(anchor,domain)||
            !attestation.covers(r.sponsor(),r.keyId(),keys.mlDsa(),keys.ecdsa(),r.issued())||
            !attestation.covers(r.sponsor(),r.keyId(),keys.mlDsa(),keys.ecdsa(),now))return false;
        return new HybridVerifier(Clock.fixed(now,ZoneOffset.UTC),domain).verify(r.sponsor(),keys,
            message(r.claim(),r.request(),r.sponsor(),r.keyId(),r.certificateFingerprint(),r.issued(),r.intentDigest(),domain),r.pq(),r.ec());
    }
    private static boolean hash(String s){return s!=null&&s.matches("[0-9a-f]{64}");}
}
