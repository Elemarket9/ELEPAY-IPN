package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.proof.ParticipantClient.Operation;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

/** Partner-side encoding of independently signed claim evidence. Does not issue evidence or move money. */
public final class ClaimPartnerBodies {
    private ClaimPartnerBodies(){}

    public static byte[] lookup(ClaimDiscoveryProof proof,RedemptionEvidence.Signed identity,RedemptionEvidence.Signed institution){
        bound(identity,proof.identityReference(),proof.issued());
        bound(institution,proof.bankReference(),proof.issued());
        return encode(Operation.CLAIM_LOOKUP,proof.request().toString(),proof.institutionKey(),proof.provider(),proof.providerKey(),
            Integer.toString(proof.subject().version()),proof.subject().digest(),
            proof.afterClaim()==null?"START":proof.afterClaim().toString(),proof.onlyClaim()==null?"ANY":proof.onlyClaim().toString(),
            proof.biometricAt().toString(),proof.issued().toString(),proof.identityReference().toString(),
            proof.bankReference().toString(),base64(identity.pq()),base64(identity.ec()),base64(institution.pq()),base64(institution.ec()));
    }

    public static byte[] redeem(RedemptionEvidence.Attempt attempt,String provider,String providerKey,String receiverKey,
                                RedemptionEvidence.Signed identity,RedemptionEvidence.Signed ownership){
        ParticipantProtocol.validateActor(provider);
        if(!provider.startsWith("IVSP-")||!key(providerKey)||!key(receiverKey)||identity.reference().equals(ownership.reference()))
            throw new IllegalArgumentException("invalid redemption evidence metadata");
        return encode(Operation.CLAIM_REDEEM,attempt.id().toString(),attempt.claim().toString(),attempt.claimDigest(),
            Integer.toString(attempt.subject().version()),attempt.subject().digest(),attempt.accountDigest(),provider,providerKey,
            receiverKey,identity.reference().toString(),identity.issued().toString(),base64(identity.pq()),base64(identity.ec()),
            ownership.reference().toString(),ownership.issued().toString(),base64(ownership.pq()),base64(ownership.ec()));
    }

    public static byte[] credit(ClaimCreditReceipt receipt,RedemptionEvidence.Signed evidence){
        bound(evidence,receipt.reference(),receipt.signedAt());
        return encode(Operation.CLAIM_CREDIT,"INTERBANK",receipt.claim().toString(),receipt.attempt().toString(),
            receipt.keyId(),receipt.reference().toString(),receipt.postingReference().toString(),receipt.intentDigest(),
            receipt.accountDigest(),receipt.amount().toPlainString(),receipt.paymentDigest(),receipt.journalHash(),
            receipt.creditedAt().toString(),receipt.signedAt().toString(),base64(evidence.pq()),base64(evidence.ec()));
    }

    public static byte[] credit(LocalClaimCredit receipt,RedemptionEvidence.Signed evidence){
        bound(evidence,receipt.reference(),receipt.signedAt());
        return encode(Operation.CLAIM_CREDIT,"LOCAL",receipt.claim().toString(),receipt.attempt().toString(),
            receipt.keyId(),receipt.reference().toString(),receipt.postingReference().toString(),receipt.intentDigest(),
            receipt.accountDigest(),receipt.amount().toPlainString(),receipt.creditedAt().toString(),receipt.signedAt().toString(),
            base64(evidence.pq()),base64(evidence.ec()));
    }

    public static byte[] noncredit(LocalNoncreditEvidence evidence,RedemptionEvidence.Signed control,RedemptionEvidence.Signed reconcile){
        bound(control,evidence.controlReference(),evidence.signedAt());
        bound(reconcile,evidence.reconcileReference(),evidence.signedAt());
        return encode(Operation.CLAIM_CREDIT,"LOCAL_NONCREDIT",evidence.claim().toString(),evidence.attempt().toString(),
            evidence.controlKey(),evidence.reconcileKey(),evidence.closure().toString(),evidence.controlReference().toString(),
            evidence.reconcileReference().toString(),evidence.intentDigest(),evidence.accountDigest(),
            evidence.amount().toPlainString(),evidence.closedAt().toString(),evidence.signedAt().toString(),
            base64(control.pq()),base64(control.ec()),base64(reconcile.pq()),base64(reconcile.ec()));
    }

    private static void bound(RedemptionEvidence.Signed evidence,UUID reference,Instant signedAt){
        if(!reference.equals(evidence.reference())||!signedAt.equals(evidence.issued()))
            throw new IllegalArgumentException("evidence does not match its signed metadata");
    }
    private static boolean key(String value){return value!=null&&value.matches("[A-Za-z0-9_-]{1,64}");}
    private static String base64(byte[] value){return Base64.getEncoder().encodeToString(value);}
    private static byte[] encode(Operation operation,String... fields){
        for(String field:fields)if(field.indexOf('|')>=0||!StandardCharsets.US_ASCII.newEncoder().canEncode(field))
            throw new IllegalArgumentException("invalid claim field");
        byte[] body=String.join("|",fields).getBytes(StandardCharsets.US_ASCII);
        ParticipantProtocol.validateBody(operation.code(),body);
        return body;
    }
}
