package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;

/** Exact notification bytes, bound to tenant, immutable event and a fresh signature timestamp. */
public record ClaimWebhook(UUID event,String platform,String sponsor,UUID claim,UUID reference,BigDecimal amount,Kind kind,Instant occurred){
    public enum Kind{CLAIM_CREATED,FX_BOUND,FX_EXECUTION_ATTESTED,FUNDING_AUTHORIZED,RESERVED,EXPIRED,REDEMPTION_AUTHORIZED,
        INTERBANK_PENDING,PENDING_INQUIRY,INTERBANK_SETTLED,REJECTED,BENEFICIARY_CREDIT_ATTESTED,LOCAL_PENDING,LOCAL_CREDIT_ATTESTED,LOCAL_COMPLETED,LOCAL_NONCREDIT_ATTESTED}
    public ClaimWebhook{
        Objects.requireNonNull(event);Objects.requireNonNull(claim);Objects.requireNonNull(reference);Objects.requireNonNull(kind);Objects.requireNonNull(occurred);
        ParticipantProtocol.validateActor(platform);ParticipantProtocol.validateActor(sponsor);amount=Money.parse(amount.toPlainString());
        if(occurred.getNano()%1000!=0)throw new IllegalArgumentException("event time");
    }
    public byte[] body(){
        return ("{\"eventId\":\""+event+"\",\"platform\":\""+platform+"\",\"sponsor\":\""+sponsor+"\",\"claimId\":\""+claim+
            "\",\"reference\":\""+reference+"\",\"amount\":\""+amount.toPlainString()+"\",\"currency\":\""+Settings.settlementCurrency()+"\",\"kind\":\""+kind.name()+
            "\",\"occurredAt\":\""+occurred+"\"}").getBytes(StandardCharsets.US_ASCII);
    }
    public byte[] signingInput(String key,Instant signed,SigningDomain domain){
        return NativeResponseSigner.input(platform,event,"ipn.claim.webhook",200,key,signed,body(),domain);
    }
    public boolean verify(String expectedPlatform,String expectedSponsor,String expectedKey,PublicKey pq,PublicKey ec,
            Instant from,Instant until,Instant now,NativeResponseSigner.Proof proof,SigningDomain domain)throws GeneralSecurityException{
        return platform.equals(expectedPlatform)&&sponsor.equals(expectedSponsor)&&expectedKey.equals(proof.keyId())
            &&!now.isBefore(from)&&now.isBefore(until)&&!proof.time().isBefore(from)&&proof.time().isBefore(until)
            &&!proof.time().isBefore(occurred)&&Duration.between(now,proof.time()).abs().compareTo(ProtocolLimits.MAX_SIGNATURE_SKEW)<=0
            &&NativeResponseSigner.verify(pq,ec,signingInput(proof.keyId(),proof.time(),domain),proof);
    }
}
