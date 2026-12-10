package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.*;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;

/** Both institution controls attest an irreversible attempt tombstone, not a transient failure. */
public record LocalNoncreditEvidence(UUID claim,UUID attempt,String receiver,String controlKey,String reconcileKey,
    UUID closure,UUID controlReference,UUID reconcileReference,String intentDigest,String accountDigest,BigDecimal amount,
    Instant closedAt,Instant signedAt){
    public enum Role{POSTING_CONTROL,INDEPENDENT_RECONCILIATION}
    public LocalNoncreditEvidence{
        Objects.requireNonNull(claim);Objects.requireNonNull(attempt);Objects.requireNonNull(closure);
        Objects.requireNonNull(controlReference);Objects.requireNonNull(reconcileReference);
        Objects.requireNonNull(closedAt);Objects.requireNonNull(signedAt);ParticipantProtocol.validateActor(receiver);
        amount=Money.parse(Objects.requireNonNull(amount).toPlainString());
        if(!key(controlKey)||!key(reconcileKey)||controlKey.equals(reconcileKey)||controlReference.equals(reconcileReference)||
            !hash(intentDigest)||!hash(accountDigest)||closedAt.isAfter(signedAt)||closedAt.getNano()%1000!=0||signedAt.getNano()%1000!=0)
            throw new IllegalArgumentException("noncredit evidence");
    }
    public HybridVerifier.Message message(Role role,SigningDomain domain){
        boolean control=role==Role.POSTING_CONTROL;
        byte[] body=String.join("\n",domain.statement("CLAIM-LOCAL-NONCREDIT-"+role.name()),claim.toString(),attempt.toString(),
            receiver,controlKey,reconcileKey,closure.toString(),controlReference.toString(),reconcileReference.toString(),
            intentDigest,accountDigest,amount.toPlainString(),Settings.settlementCurrency(),closedAt.toString(),signedAt.toString(),
            control?"ATTEMPT_PERMANENTLY_CLOSED_WITHOUT_CREDIT":"INDEPENDENT_LEDGER_RECONCILIATION_NO_CREDIT").getBytes(StandardCharsets.US_ASCII);
        return new HybridVerifier.Message(receiver,control?controlKey:reconcileKey,"ipn.claim.local.noncredit",
            control?controlReference:reconcileReference,signedAt,body);
    }
    public boolean verify(String intent,String account,BigDecimal expected,Instant dispatch,HybridVerifier.Keys control,KeyAttestation ca,
        HybridVerifier.Keys reconcile,KeyAttestation ra,TrustAnchor anchor,SigningDomain domain,Instant now,
        byte[] cpq,byte[] cec,byte[] rpq,byte[] rec)throws GeneralSecurityException{
        if(!intentDigest.equals(intent)||!accountDigest.equals(account)||amount.compareTo(expected)!=0||closedAt.isBefore(dispatch)||
            signedAt.isAfter(now)||!receiver.equals(control.participant())||!receiver.equals(reconcile.participant())||
            !controlKey.equals(control.keyId())||!reconcileKey.equals(reconcile.keyId())||
            MessageDigest.isEqual(control.mlDsa().getEncoded(),reconcile.mlDsa().getEncoded())||
            MessageDigest.isEqual(control.ecdsa().getEncoded(),reconcile.ecdsa().getEncoded())||
            !attested(control,ca,anchor,domain,now)||!attested(reconcile,ra,anchor,domain,now))return false;
        var verifier=new HybridVerifier(Clock.fixed(now,ZoneOffset.UTC),domain);
        return verifier.verify(receiver,control,message(Role.POSTING_CONTROL,domain),cpq,cec)&&
            verifier.verify(receiver,reconcile,message(Role.INDEPENDENT_RECONCILIATION,domain),rpq,rec);
    }
    private boolean attested(HybridVerifier.Keys k,KeyAttestation a,TrustAnchor anchor,SigningDomain domain,Instant now)throws GeneralSecurityException{
        return a.signedBy(anchor,domain)&&a.covers(receiver,k.keyId(),k.mlDsa(),k.ecdsa(),signedAt)&&a.covers(receiver,k.keyId(),k.mlDsa(),k.ecdsa(),now);
    }
    private static boolean key(String k){return k!=null&&k.matches("[A-Za-z0-9_-]{1,64}");}
    private static boolean hash(String h){return h!=null&&h.matches("[0-9a-f]{64}");}
}
