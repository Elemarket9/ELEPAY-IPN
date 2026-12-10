package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;

/** One page, one independently verified identity and one institution. Not an authorization to redeem.
 * {@code onlyClaim} narrows the lookup to the claim reference the recipient was given; it is still answered only
 * for the verified person, so knowing a reference reveals nothing. Null means every redeemable claim. */
public record ClaimDiscoveryProof(UUID request,String institution,String institutionKey,String provider,String providerKey,
        ClaimIdentity.Tag subject,UUID afterClaim,UUID onlyClaim,Instant biometricAt,Instant issued,UUID identityReference,UUID bankReference){
    public enum Role{IDENTITY_PROVIDER,REQUESTING_INSTITUTION}
    public ClaimDiscoveryProof{
        Objects.requireNonNull(request);Objects.requireNonNull(subject);Objects.requireNonNull(biometricAt);Objects.requireNonNull(issued);
        Objects.requireNonNull(identityReference);Objects.requireNonNull(bankReference);
        ParticipantProtocol.validateActor(institution);ParticipantProtocol.validateActor(provider);
        if(!provider.startsWith("IVSP-")||provider.equals(institution)||!key(institutionKey)||!key(providerKey)||
            identityReference.equals(bankReference)||(onlyClaim!=null&&afterClaim!=null)||biometricAt.isAfter(issued)||biometricAt.getNano()%1000!=0||issued.getNano()%1000!=0)
            throw new IllegalArgumentException("discovery proof fields");
    }
    public HybridVerifier.Message message(Role role,SigningDomain domain){
        String actor=role==Role.IDENTITY_PROVIDER?provider:institution;
        String kid=role==Role.IDENTITY_PROVIDER?providerKey:institutionKey;
        UUID reference=role==Role.IDENTITY_PROVIDER?identityReference:bankReference;
        byte[] body=String.join("\n",domain.statement("CLAIM-DISCOVERY-"+role.name()),request.toString(),institution,institutionKey,provider,providerKey,
            Integer.toString(subject.version()),subject.digest(),afterClaim==null?"START":afterClaim.toString(),
            onlyClaim==null?"ANY":onlyClaim.toString(),biometricAt.toString(),issued.toString(),
            identityReference.toString(),bankReference.toString(),role==Role.IDENTITY_PROVIDER?"LIVE_BIOMETRIC_MATCH":"CONSENTED_CUSTOMER_LOOKUP").getBytes(StandardCharsets.US_ASCII);
        return new HybridVerifier.Message(actor,kid,"ipn.claim.discover",reference,issued,body);
    }
    public boolean verify(String authenticatedInstitution,HybridVerifier.Keys iv,KeyAttestation ivAtt,HybridVerifier.Keys bank,KeyAttestation bankAtt,
            TrustAnchor anchor,SigningDomain domain,Instant now,Duration maxAge,byte[] ipq,byte[] iec,byte[] bpq,byte[] bec)throws GeneralSecurityException{
        if(!institution.equals(authenticatedInstitution)||!provider.equals(iv.participant())||!institution.equals(bank.participant())||
            !providerKey.equals(iv.keyId())||!institutionKey.equals(bank.keyId())||issued.isAfter(now)||maxAge.isNegative()||maxAge.isZero()||
            Duration.between(biometricAt,now).compareTo(maxAge)>0||
            MessageDigest.isEqual(iv.mlDsa().getEncoded(),bank.mlDsa().getEncoded())||MessageDigest.isEqual(iv.ecdsa().getEncoded(),bank.ecdsa().getEncoded())||
            !attested(iv,ivAtt,anchor,domain,now)||!attested(bank,bankAtt,anchor,domain,now))return false;
        var verifier=new HybridVerifier(Clock.fixed(now,ZoneOffset.UTC),domain);
        return verifier.verify(provider,iv,message(Role.IDENTITY_PROVIDER,domain),ipq,iec)&&
            verifier.verify(institution,bank,message(Role.REQUESTING_INSTITUTION,domain),bpq,bec);
    }
    private boolean attested(HybridVerifier.Keys keys,KeyAttestation att,TrustAnchor anchor,SigningDomain domain,Instant now)throws GeneralSecurityException{
        return att.signedBy(anchor,domain)&&att.covers(keys.participant(),keys.keyId(),keys.mlDsa(),keys.ecdsa(),issued)&&
            att.covers(keys.participant(),keys.keyId(),keys.mlDsa(),keys.ecdsa(),now);
    }
    private static boolean key(String k){return k!=null&&k.matches("[A-Za-z0-9_-]{1,64}");}
}
