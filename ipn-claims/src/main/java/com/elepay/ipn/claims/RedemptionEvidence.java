package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.SigningDomain;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;

/** Two independent fresh approvals for exactly one claim and destination. No money movement or identity enrollment. */
public final class RedemptionEvidence {
    private RedemptionEvidence(){}
    public enum Role { IDENTITY_PROVIDER, ACCOUNT_OWNER_INSTITUTION }
    public record Attempt(UUID id,UUID claim,String claimDigest,ClaimIdentity.Tag subject,String receiver,String accountDigest){
        public Attempt{
            Objects.requireNonNull(id);Objects.requireNonNull(claim);Objects.requireNonNull(subject);
            ParticipantProtocol.validateActor(receiver);
            if(!hash(claimDigest)||!hash(accountDigest))throw new IllegalArgumentException("redemption binding");
        }
        public static Attempt forClaim(UUID id,ClaimIntent claim,String receiver,String accountDigest,SigningDomain domain)throws GeneralSecurityException{
            return new Attempt(id,claim.id(),claim.digest(domain),claim.subject(),receiver,accountDigest);
        }
    }
    /** Registry must be provisioned independently. A proof never supplies its own trusted public keys. */
    public record Authority(Role role,HybridVerifier.Keys keys){
        public Authority{Objects.requireNonNull(role);Objects.requireNonNull(keys);}
    }
    public record Signed(UUID reference,Instant issued,byte[] pq,byte[] ec){
        public Signed{
            Objects.requireNonNull(reference);Objects.requireNonNull(issued);
            if(pq==null||pq.length!=com.elepay.ipn.kernel.ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES||ec==null||ec.length<com.elepay.ipn.kernel.ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES||ec.length>com.elepay.ipn.kernel.ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES)
                throw new IllegalArgumentException("invalid hybrid evidence signature size");
            pq=pq.clone();ec=ec.clone();
        }
        @Override public byte[] pq(){return pq.clone();}
        @Override public byte[] ec(){return ec.clone();}
    }
    public static HybridVerifier.Message message(Attempt a,Authority authority,UUID reference,Instant issued,SigningDomain domain){
        var k=authority.keys();
        String body=String.join("\n",domain.statement("CLAIM-REDEMPTION-"+authority.role().name()),
            a.id().toString(),a.claim().toString(),a.claimDigest(),Integer.toString(a.subject().version()),
            a.subject().digest(),a.receiver(),a.accountDigest(),reference.toString(),issued.toString(),
            authority.role()==Role.IDENTITY_PROVIDER?"LIVE_BIOMETRIC_MATCH":"VERIFIED_ACCOUNT_HOLDER_MATCH");
        return new HybridVerifier.Message(k.participant(),k.keyId(),"ipn.claim.evidence",reference,issued,body.getBytes(StandardCharsets.US_ASCII));
    }
    public static boolean verify(ClaimIntent claim,Attempt attempt,Authority identity,Signed identityProof,
                                 Authority institution,Signed ownershipProof,SigningDomain domain,Instant now,Duration maximumAge)throws GeneralSecurityException{
        if(maximumAge.isZero()||maximumAge.isNegative()||!now.isBefore(claim.expiresAt())||
            !attempt.claim().equals(claim.id())||!attempt.claimDigest().equals(claim.digest(domain))||!attempt.subject().equals(claim.subject())||
            identity.role()!=Role.IDENTITY_PROVIDER||institution.role()!=Role.ACCOUNT_OWNER_INSTITUTION||
            !identity.keys().participant().startsWith("IVSP-")||!institution.keys().participant().equals(attempt.receiver())||
            identity.keys().participant().equals(institution.keys().participant())||identityProof.reference().equals(ownershipProof.reference())||
            MessageDigest.isEqual(identity.keys().mlDsa().getEncoded(),institution.keys().mlDsa().getEncoded())||
            MessageDigest.isEqual(identity.keys().ecdsa().getEncoded(),institution.keys().ecdsa().getEncoded()))return false;
        return valid(attempt,identity,identityProof,domain,now,maximumAge)&&valid(attempt,institution,ownershipProof,domain,now,maximumAge);
    }
    private static boolean valid(Attempt a,Authority authority,Signed proof,SigningDomain domain,Instant now,Duration age)throws GeneralSecurityException{
        var k=authority.keys();
        if(proof.issued().isAfter(now)||Duration.between(proof.issued(),now).compareTo(age)>0||
            now.isBefore(k.validFrom())||!now.isBefore(k.validUntil()))return false;
        // Verify signatures at their signed instant; freshness and current key validity are checked above.
        return new HybridVerifier(Clock.fixed(proof.issued(),ZoneOffset.UTC),domain).verify(k.participant(),k,
            message(a,authority,proof.reference(),proof.issued(),domain),proof.pq(),proof.ec());
    }
    private static boolean hash(String value){return value!=null&&value.matches("[0-9a-f]{64}");}
}
