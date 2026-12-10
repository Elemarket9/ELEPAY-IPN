package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.*;
import java.util.*;

/** Same-bank posting evidence. This domain intentionally contains no interbank finality or journal assertion. */
public record LocalClaimCredit(UUID claim,UUID attempt,String receiver,String keyId,UUID reference,UUID postingReference,
        String intentDigest,String accountDigest,BigDecimal amount,Instant creditedAt,Instant signedAt){
    public LocalClaimCredit{
        Objects.requireNonNull(claim);Objects.requireNonNull(attempt);Objects.requireNonNull(reference);Objects.requireNonNull(postingReference);
        Objects.requireNonNull(creditedAt);Objects.requireNonNull(signedAt);ParticipantProtocol.validateActor(receiver);
        amount=Money.parse(Objects.requireNonNull(amount).toPlainString());
        if(keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}")||!hash(intentDigest)||!hash(accountDigest)||
            creditedAt.getNano()%1000!=0||signedAt.getNano()%1000!=0||creditedAt.isAfter(signedAt))
            throw new IllegalArgumentException("local credit receipt fields");
    }
    public HybridVerifier.Message message(SigningDomain domain){
        byte[] body=String.join("\n",domain.statement("CLAIM-LOCAL-CREDIT"),claim.toString(),attempt.toString(),receiver,keyId,
            reference.toString(),postingReference.toString(),intentDigest,accountDigest,amount.toPlainString(),Settings.settlementCurrency(),
            creditedAt.toString(),signedAt.toString(),"LOCAL_CUSTOMER_LEDGER_CREDIT_COMMITTED").getBytes(StandardCharsets.US_ASCII);
        return new HybridVerifier.Message(receiver,keyId,"ipn.claim.local.credit",reference,signedAt,body);
    }
    public boolean verify(String expectedIntent,String expectedAccount,BigDecimal expectedAmount,Instant dispatch,
            HybridVerifier.Keys keys,KeyAttestation attestation,TrustAnchor anchor,SigningDomain domain,Instant now,byte[] pq,byte[] ec)throws GeneralSecurityException{
        if(!intentDigest.equals(expectedIntent)||!accountDigest.equals(expectedAccount)||amount.compareTo(expectedAmount)!=0||
            creditedAt.isBefore(dispatch)||signedAt.isAfter(now)||!receiver.equals(keys.participant())||!keyId.equals(keys.keyId())||
            !attestation.signedBy(anchor,domain)||!attestation.covers(receiver,keyId,keys.mlDsa(),keys.ecdsa(),signedAt)||
            !attestation.covers(receiver,keyId,keys.mlDsa(),keys.ecdsa(),now))return false;
        return new HybridVerifier(Clock.fixed(now,ZoneOffset.UTC),domain).verify(receiver,keys,message(domain),pq,ec);
    }
    private static boolean hash(String s){return s!=null&&s.matches("[0-9a-f]{64}");}
}
