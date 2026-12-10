package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.*;
import java.util.*;

/** Receiving institution attests a committed customer-ledger credit, not merely receipt of interbank funds. */
public record ClaimCreditReceipt(UUID claim,UUID attempt,String receiver,String keyId,UUID reference,UUID postingReference,
        String intentDigest,String accountDigest,BigDecimal amount,String paymentDigest,String journalHash,Instant creditedAt,Instant signedAt){
    public ClaimCreditReceipt{
        Objects.requireNonNull(claim);Objects.requireNonNull(attempt);Objects.requireNonNull(reference);Objects.requireNonNull(postingReference);
        Objects.requireNonNull(creditedAt);Objects.requireNonNull(signedAt);ParticipantProtocol.validateActor(receiver);
        amount=Money.parse(Objects.requireNonNull(amount).toPlainString());
        if(keyId==null||!keyId.matches("[A-Za-z0-9_-]{1,64}")||!hash(intentDigest)||!hash(accountDigest)||!hash(paymentDigest)||!hash(journalHash)||
            creditedAt.getNano()%1000!=0||signedAt.getNano()%1000!=0||creditedAt.isAfter(signedAt))
            throw new IllegalArgumentException("credit receipt fields");
    }
    public HybridVerifier.Message message(SigningDomain domain){
        byte[] body=String.join("\n",domain.statement("CLAIM-CUSTOMER-CREDIT"),claim.toString(),attempt.toString(),receiver,keyId,reference.toString(),
            postingReference.toString(),intentDigest,accountDigest,amount.toPlainString(),Settings.settlementCurrency(),paymentDigest,journalHash,
            creditedAt.toString(),signedAt.toString(),"CUSTOMER_LEDGER_CREDIT_COMMITTED").getBytes(StandardCharsets.US_ASCII);
        return new HybridVerifier.Message(receiver,keyId,"ipn.claim.credit",reference,signedAt,body);
    }
    public record Context(String intentDigest,String accountDigest,BigDecimal amount,String paymentDigest,String journalHash,Instant settledAt){}
    public boolean verify(Context expected,HybridVerifier.Keys keys,KeyAttestation attestation,TrustAnchor anchor,SigningDomain domain,
            Instant now,byte[] pq,byte[] ec)throws GeneralSecurityException{
        if(!intentDigest.equals(expected.intentDigest())||!accountDigest.equals(expected.accountDigest())||
            amount.compareTo(expected.amount())!=0||!paymentDigest.equals(expected.paymentDigest())||!journalHash.equals(expected.journalHash())||
            creditedAt.isBefore(expected.settledAt())||signedAt.isAfter(now)||!receiver.equals(keys.participant())||!keyId.equals(keys.keyId())||
            !attestation.signedBy(anchor,domain)||!attestation.covers(receiver,keyId,keys.mlDsa(),keys.ecdsa(),signedAt)||
            !attestation.covers(receiver,keyId,keys.mlDsa(),keys.ecdsa(),now))return false;
        return new HybridVerifier(Clock.fixed(now,ZoneOffset.UTC),domain).verify(receiver,keys,message(domain),pq,ec);
    }
    private static boolean hash(String value){return value!=null&&value.matches("[0-9a-f]{64}");}
}
