package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.proof.ParticipantClient;
import com.elepay.ipn.proof.ParticipantClient.Operation;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

/** Institution-side SDK only. Partners retain customer authentication, proof acquisition and credit posting.
 * No customer endpoint, signing-key storage, ledger access or automatic payment retry. */
public final class ClaimPartnerClient {
    public enum Admission { QUEUED, UNKNOWN }
    public enum Route { LOCAL, INTERBANK }
    public enum State { AUTHORIZED, AUTHORIZATION_EXPIRED, PROCESSING, RETURNED, PAID, NOT_CREDITED, EXPIRED }
    public record AttemptReference(UUID claim,UUID attempt,String receiver,BigDecimal amount){
        public AttemptReference{
            Objects.requireNonNull(claim);Objects.requireNonNull(attempt);
            ParticipantProtocol.validateActor(receiver);
            amount=Money.parse(Objects.requireNonNull(amount).toPlainString());
        }
    }
    public record AttemptStatus(AttemptReference reference,Route route,State state,Instant usableUntil,Instant paidAt){
        public boolean beneficiaryCreditConfirmed(){return state==State.PAID&&paidAt!=null;}
    }
    public record SubmissionKey(String participant,Operation operation,UUID evidenceOrAttempt){}
    /** Partner implements this as an atomic durable insert-if-absent with unique constraints on BOTH
     * (participant, transport UUID) and SubmissionKey, storing the exact prepared envelope in protected storage
     * BEFORE returning true. It must survive restart. A freshly prepared transport UUID for the same evidence
     * or attempt cannot bypass this guard. Reconciliation is required before any independent recovery workflow.
     * No in-memory or no-op implementation is suitable for production. */
    @FunctionalInterface public interface SubmissionJournal {
        boolean reserveOnce(SubmissionKey key,ParticipantClient.Prepared prepared)throws IOException;
    }
    private final ParticipantClient transport;
    private final SubmissionJournal journal;
    public ClaimPartnerClient(ParticipantClient transport,SubmissionJournal journal){
        this.transport=Objects.requireNonNull(transport);this.journal=Objects.requireNonNull(journal);
    }
    public ParticipantClient.Prepared prepareLookup(ClaimDiscoveryProof proof,RedemptionEvidence.Signed identity,
            RedemptionEvidence.Signed institution)throws GeneralSecurityException{
        var prepared=prepare(Operation.CLAIM_LOOKUP,ClaimPartnerBodies.lookup(proof,identity,institution));
        if(!prepared.message().participant().equals(proof.institution()))throw new IllegalArgumentException("discovery institution mismatch");
        return prepared;
    }
    public ParticipantClient.Prepared prepareRedemption(RedemptionEvidence.Attempt attempt,String provider,String providerKey,
            String receiverKey,RedemptionEvidence.Signed identity,RedemptionEvidence.Signed ownership)throws GeneralSecurityException{
        var prepared=prepare(Operation.CLAIM_REDEEM,ClaimPartnerBodies.redeem(attempt,provider,providerKey,receiverKey,identity,ownership));
        if(!prepared.message().participant().equals(attempt.receiver()))throw new IllegalArgumentException("redemption institution mismatch");
        return prepared;
    }
    public ParticipantClient.Prepared prepareCredit(ClaimCreditReceipt receipt,RedemptionEvidence.Signed evidence)throws GeneralSecurityException{
        var prepared=prepare(Operation.CLAIM_CREDIT,ClaimPartnerBodies.credit(receipt,evidence));
        if(!prepared.message().participant().equals(receipt.receiver()))throw new IllegalArgumentException("credit institution mismatch");
        return prepared;
    }
    public ParticipantClient.Prepared prepareLocalCredit(LocalClaimCredit receipt,RedemptionEvidence.Signed evidence)throws GeneralSecurityException{
        var prepared=prepare(Operation.CLAIM_CREDIT,ClaimPartnerBodies.credit(receipt,evidence));
        if(!prepared.message().participant().equals(receipt.receiver()))throw new IllegalArgumentException("credit institution mismatch");
        return prepared;
    }
    public ParticipantClient.Prepared prepareLocalNoncredit(LocalNoncreditEvidence evidence,RedemptionEvidence.Signed control,
            RedemptionEvidence.Signed reconcile)throws GeneralSecurityException{
        var prepared=prepare(Operation.CLAIM_CREDIT,ClaimPartnerBodies.noncredit(evidence,control,reconcile));
        if(!prepared.message().participant().equals(evidence.receiver()))throw new IllegalArgumentException("noncredit institution mismatch");
        return prepared;
    }
    private ParticipantClient.Prepared prepare(Operation op,byte[] body)throws GeneralSecurityException{
        try{return transport.prepare(op,body);}finally{Arrays.fill(body,(byte)0);}
    }
    /** Caller must retain the prepared request UUID and business/attempt references. No retry after reservation. */
    public Admission submitOnce(ParticipantClient.Prepared prepared)throws IOException,GeneralSecurityException,InterruptedException{
        Objects.requireNonNull(prepared);
        if(!ParticipantProtocol.CLAIM_SUBMISSIONS.contains(prepared.operation().code()))
            throw new IllegalArgumentException("claim submission only");
        if(!journal.reserveOnce(submissionKey(prepared),prepared))return Admission.UNKNOWN;
        // Failures after reservation are ambiguous. Preserve interruption, never resubmit.
        try{return admission(transport.send(prepared),prepared.message().requestId());}
        catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw interrupted;}
        catch(IOException|GeneralSecurityException uncertain){return Admission.UNKNOWN;}
    }
    static SubmissionKey submissionKey(ParticipantClient.Prepared prepared){
        Operation op=prepared.operation();
        if(!ParticipantProtocol.CLAIM_SUBMISSIONS.contains(op.code()))throw new IllegalArgumentException("claim submission only");
        byte[] body=prepared.message().body();
        try{
            ParticipantProtocol.validateBody(op.code(),body);
            String[] f=new String(body,StandardCharsets.US_ASCII).split("\\|",-1);
            String ref=f[op==Operation.CLAIM_CREDIT?2:0];
            UUID id=UUID.fromString(ref);
            if(!id.toString().equals(ref))throw new IllegalArgumentException("canonical evidence or attempt required");
            return new SubmissionKey(prepared.message().participant(),op,id);
        }finally{Arrays.fill(body,(byte)0);}
    }
    public static Admission admission(ParticipantClient.VerifiedResponse reply,UUID request){
        String expected="{\"processing\":\"QUEUED\",\"requestId\":\""+Objects.requireNonNull(request)+"\"}";
        return reply.status()==202&&Arrays.equals(reply.body(),expected.getBytes(StandardCharsets.US_ASCII))?Admission.QUEUED:Admission.UNKNOWN;
    }
    /** Signed request-result bytes for the ORIGINAL transport UUID. The partner must interpret the native
     * result according to its operation and original evidence references, never as payment finality. */
    public ParticipantClient.VerifiedResponse result(UUID request)throws IOException,GeneralSecurityException,InterruptedException{
        return read(Operation.CLAIM_RESULT,request);
    }
    public Optional<AttemptStatus> status(AttemptReference expected)throws IOException,GeneralSecurityException,InterruptedException{
        return parseVerifiedStatus(read(Operation.CLAIM_STATUS,expected.attempt()),expected);
    }
    private ParticipantClient.VerifiedResponse read(Operation op,UUID id)throws IOException,GeneralSecurityException,InterruptedException{
        return transport.send(transport.prepare(op,Objects.requireNonNull(id).toString().getBytes(StandardCharsets.US_ASCII)));
    }
    private static final String UUID_FIELD="[0-9a-f-]{36}", INSTANT="[0-9TZ:.-]{1,40}";
    private static final Pattern STATUS=Pattern.compile(
        "\\{\"claimId\":\"("+UUID_FIELD+")\",\"attemptId\":\"("+UUID_FIELD+")\",\"receiver\":\"([A-Za-z0-9][A-Za-z0-9_-]{0,31})\","+
        "\"amount\":\"([0-9]{1,16}\\.[0-9]{4})\",\"currency\":\""+Pattern.quote(Settings.settlementCurrency())+"\",\"route\":\"(LOCAL|INTERBANK)\",\"state\":\"([A-Z_]{1,40})\","+
        "\"usableUntil\":(null|\""+INSTANT+"\"),\"paidAt\":(null|\""+INSTANT+"\")\\}");
    /** Only use with a response authenticated by ParticipantClient.send; this parser is not a signature verifier. */
    public static Optional<AttemptStatus> parseVerifiedStatus(ParticipantClient.VerifiedResponse reply,AttemptReference expected)throws IOException{
        byte[] body=reply.body();
        if(reply.status()==404&&Arrays.equals(body,"{\"error\":\"not_found\"}".getBytes(StandardCharsets.US_ASCII)))return Optional.empty();
        if(reply.status()!=200||body.length>Settings.getInt(Settings.Key.CLIENT_MAX_REPLY_BYTES))throw new IOException("claim status unavailable");
        var m=STATUS.matcher(new String(body,StandardCharsets.US_ASCII));
        if(!m.matches())throw new IOException("invalid claim status contract");
        try{
            if(!expected.claim().toString().equals(m.group(1))||!expected.attempt().toString().equals(m.group(2))||
                !expected.receiver().equals(m.group(3))||Money.parse(m.group(4)).compareTo(expected.amount())!=0)
                throw new IOException("claim status correlation mismatch");
            Route route=Route.valueOf(m.group(5));State state=State.valueOf(m.group(6));
            Instant until=instant(m.group(7)),paid=instant(m.group(8));
            if(until==null||(state==State.PAID)!=(paid!=null)||(state==State.NOT_CREDITED&&route!=Route.LOCAL)||
                (state==State.RETURNED&&route!=Route.INTERBANK))throw new IOException("invalid claim lifecycle state");
            return Optional.of(new AttemptStatus(expected,route,state,until,paid));
        }catch(RuntimeException invalid){throw new IOException("invalid claim status evidence");}
    }
    private static Instant instant(String value){return "null".equals(value)?null:Instant.parse(value.substring(1,value.length()-1));}
}
