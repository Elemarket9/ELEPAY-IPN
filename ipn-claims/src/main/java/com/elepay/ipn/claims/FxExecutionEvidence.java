package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.math.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;

/** Exact cross-party FX execution and allocation evidence. Both parties attest the same economic terms. */
public record FxExecutionEvidence(ClaimFxQuote.Request request,String partner,UUID partnerReference,BigDecimal rate,
        ClaimFxQuote.Price price,String intentDigest,String partnerKey,String sponsorKey,UUID executionReference,UUID allocationReference,
        UUID partnerProof,UUID sponsorProof,Instant executedAt,Instant allocatedAt,Instant signedAt){
    public enum Role{PARTNER,SPONSOR}
    public FxExecutionEvidence{
        Objects.requireNonNull(request);Objects.requireNonNull(partnerReference);Objects.requireNonNull(price);
        Objects.requireNonNull(executionReference);Objects.requireNonNull(allocationReference);Objects.requireNonNull(partnerProof);Objects.requireNonNull(sponsorProof);
        Objects.requireNonNull(executedAt);Objects.requireNonNull(allocatedAt);Objects.requireNonNull(signedAt);
        ParticipantProtocol.validateActor(partner);
        if(!partner.startsWith("FXP-")||partner.equals(request.sponsor())||!key(partnerKey)||!key(sponsorKey)||
            intentDigest==null||!intentDigest.matches("[0-9a-f]{64}")||partnerProof.equals(sponsorProof)||
            executedAt.isAfter(allocatedAt)||allocatedAt.isAfter(signedAt)||executedAt.getNano()%1000!=0||
            allocatedAt.getNano()%1000!=0||signedAt.getNano()%1000!=0)throw new IllegalArgumentException("FX execution terms");
        rate=Objects.requireNonNull(rate).setScale(8,RoundingMode.UNNECESSARY);
        if(!ClaimFxQuote.Price.calculate(request.sourceAmount(),rate,price.markupBps()).equals(price))
            throw new IllegalArgumentException("FX execution price mismatch");
    }
    public HybridVerifier.Message message(Role role,SigningDomain domain){
        String actor=role==Role.PARTNER?partner:request.sponsor(),kid=role==Role.PARTNER?partnerKey:sponsorKey;
        byte[] body=String.join("\n",domain.statement("CLAIM-FX-EXECUTION-"+role.name()),new String(request.statement(domain),StandardCharsets.US_ASCII),
            partner,partnerReference.toString(),rate.toPlainString(),price.gross().toPlainString(),Integer.toString(price.markupBps()),
            price.markup().toPlainString(),price.net().toPlainString(),intentDigest,partnerKey,sponsorKey,executionReference.toString(),
            allocationReference.toString(),partnerProof.toString(),sponsorProof.toString(),executedAt.toString(),allocatedAt.toString(),signedAt.toString(),
            role==Role.PARTNER?"FX_EXECUTED":"GHS_PROCEEDS_RECEIVED_AND_ALLOCATED").getBytes(StandardCharsets.US_ASCII);
        return new HybridVerifier.Message(actor,kid,"ipn.claim.fx.execution",role==Role.PARTNER?partnerProof:sponsorProof,signedAt,body);
    }
    public boolean verify(HybridVerifier.Keys pk,KeyAttestation pa,HybridVerifier.Keys sk,KeyAttestation sa,TrustAnchor anchor,
            SigningDomain domain,Instant now,byte[] ppq,byte[] pec,byte[] spq,byte[] sec)throws GeneralSecurityException{
        if(!partner.equals(pk.participant())||!partnerKey.equals(pk.keyId())||!request.sponsor().equals(sk.participant())||
            !sponsorKey.equals(sk.keyId())||signedAt.isAfter(now)||MessageDigest.isEqual(pk.mlDsa().getEncoded(),sk.mlDsa().getEncoded())||
            MessageDigest.isEqual(pk.ecdsa().getEncoded(),sk.ecdsa().getEncoded())||!attested(pk,pa,anchor,domain,now)||!attested(sk,sa,anchor,domain,now))return false;
        var verifier=new HybridVerifier(Clock.fixed(now,ZoneOffset.UTC),domain);
        return verifier.verify(partner,pk,message(Role.PARTNER,domain),ppq,pec)&&
            verifier.verify(request.sponsor(),sk,message(Role.SPONSOR,domain),spq,sec);
    }
    private boolean attested(HybridVerifier.Keys k,KeyAttestation a,TrustAnchor anchor,SigningDomain domain,Instant now)throws GeneralSecurityException{
        return a.signedBy(anchor,domain)&&a.covers(k.participant(),k.keyId(),k.mlDsa(),k.ecdsa(),signedAt)&&a.covers(k.participant(),k.keyId(),k.mlDsa(),k.ecdsa(),now);
    }
    private static boolean key(String k){return k!=null&&k.matches("[A-Za-z0-9_-]{1,64}");}
}
