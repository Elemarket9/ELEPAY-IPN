package com.elepay.ipn.verification;

import com.elepay.ipn.claims.ClaimPartnerClient;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.proof.ParticipantClient;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class ClaimPartnerSdkAdversarialTest {
    @Test void aNewTransportUuidCannotChangeOriginalAttemptJournalKey()throws Exception{
        var transport=new ParticipantClient(URI.create("https://127.0.0.1:1"),"BANK-A","test-key",SigningDomain.development(),
            Clock.systemUTC(),SSLContext.getDefault(),new ParticipantClient.Signer(){
                public byte[] pq(byte[] bytes){throw new AssertionError("unexpected signing");}
                public byte[] ec(byte[] bytes){throw new AssertionError("unexpected signing");}
            },id->{throw new AssertionError("unexpected transport");},Duration.ofSeconds(1));
        List<ClaimPartnerClient.SubmissionKey> keys=new ArrayList<>();
        // Test-only rejecting journal: this exercises the guard without sending a financial request.
        var sdk=new ClaimPartnerClient(transport,(key,prepared)->{keys.add(key);return false;});
        UUID attempt=UUID.randomUUID();
        String body=attempt+"|" + String.join("|",Collections.nCopies(16,"x"));
        var op=ParticipantClient.Operation.CLAIM_REDEEM;
        for(int i=0;i<2;i++){
            var m=new HybridVerifier.Message("BANK-A","test-key",op.code(),UUID.randomUUID(),Instant.now(),body.getBytes(StandardCharsets.US_ASCII));
            assertEquals(ClaimPartnerClient.Admission.UNKNOWN,sdk.submitOnce(new ParticipantClient.Prepared(op,m,new byte[0],new byte[0])));
        }
        assertEquals(2,keys.size());assertEquals(keys.get(0),keys.get(1));assertEquals(attempt,keys.getFirst().evidenceOrAttempt());
    }

    @Test void onlyAnExactQueuedReceiptEstablishesAdmission(){
        UUID request=UUID.randomUUID();
        String exact="{\"processing\":\"QUEUED\",\"requestId\":\""+request+"\"}";
        assertEquals(ClaimPartnerClient.Admission.QUEUED,ClaimPartnerClient.admission(reply(202,exact),request));
        assertEquals(ClaimPartnerClient.Admission.UNKNOWN,ClaimPartnerClient.admission(reply(200,exact),request));
        assertEquals(ClaimPartnerClient.Admission.UNKNOWN,ClaimPartnerClient.admission(reply(202,exact),UUID.randomUUID()));
        assertEquals(ClaimPartnerClient.Admission.UNKNOWN,ClaimPartnerClient.admission(reply(202,"{\"status\":\"PAID\"}"),request));
    }

    @Test void localNoncreditBodyEncodesValidatesAndPinsAttemptKey()throws Exception{
        UUID claim=UUID.randomUUID(),attempt=UUID.randomUUID(),closure=UUID.randomUUID(),
            ctrlRef=UUID.randomUUID(),recRef=UUID.randomUUID();
        Instant now=Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MICROS);
        var ev=new com.elepay.ipn.claims.LocalNoncreditEvidence(claim,attempt,"BANK-A","ctrl-k1","rec-k1",
            closure,ctrlRef,recRef,"a".repeat(64),"b".repeat(64),new java.math.BigDecimal("12.5000"),now,now);
        var ctrl=new com.elepay.ipn.claims.RedemptionEvidence.Signed(ctrlRef,now,
            new byte[com.elepay.ipn.kernel.ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES],new byte[64]);
        var rec=new com.elepay.ipn.claims.RedemptionEvidence.Signed(recRef,now,
            new byte[com.elepay.ipn.kernel.ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES],new byte[64]);
        byte[] body=com.elepay.ipn.claims.ClaimPartnerBodies.noncredit(ev,ctrl,rec);
        assertTrue(new String(body,StandardCharsets.US_ASCII).startsWith("LOCAL_NONCREDIT|"));
        com.elepay.ipn.kernel.ParticipantProtocol.validateBody("ipn.claim.credit.submit",body);
        var transport=new ParticipantClient(URI.create("https://127.0.0.1:1"),"BANK-A","test-key",SigningDomain.development(),
            Clock.systemUTC(),SSLContext.getDefault(),new ParticipantClient.Signer(){
                public byte[] pq(byte[] bytes){return new byte[]{1};}
                public byte[] ec(byte[] bytes){return new byte[]{2};}
            },id->{throw new AssertionError("unexpected transport");},Duration.ofSeconds(1));
        List<ClaimPartnerClient.SubmissionKey> keys=new ArrayList<>();
        var sdk=new ClaimPartnerClient(transport,(key,prepared)->{keys.add(key);return false;});
        var prepared=sdk.prepareLocalNoncredit(ev,ctrl,rec);
        assertEquals(ClaimPartnerClient.Admission.UNKNOWN,sdk.submitOnce(prepared));
        assertEquals(1,keys.size());
        assertEquals(attempt,keys.getFirst().evidenceOrAttempt());
    }

    @Test void sponsorFxExecutionRoundTripsAndPinsAuthenticatedSponsor(){
        Instant now=Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MICROS);
        var req=new com.elepay.ipn.claims.ClaimFxQuote.Request(UUID.randomUUID(),UUID.randomUUID(),"PLAT-A",UUID.randomUUID(),
            "SPONSOR-A","USD",new java.math.BigDecimal("100.0000"));
        var rate=new java.math.BigDecimal("15.50000000");
        var price=com.elepay.ipn.claims.ClaimFxQuote.Price.calculate(req.sourceAmount(),rate,50);
        var ev=new com.elepay.ipn.claims.FxExecutionEvidence(req,"FXP-ONE",UUID.randomUUID(),rate,price,"c".repeat(64),
            "fx-k1","sp-k1",UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID(),UUID.randomUUID(),now,now,now);
        byte[] wire=com.elepay.ipn.claims.SponsorFundingService.encodeFxExecution(ev,new byte[]{1,2},new byte[]{3,4},new byte[]{5,6},new byte[]{7,8});
        var parsed=com.elepay.ipn.claims.SponsorFundingService.parseFxExecution(wire,"SPONSOR-A");
        assertEquals(ev,parsed.evidence());
        assertArrayEquals(new byte[]{1,2},parsed.partnerPq());
        assertArrayEquals(new byte[]{7,8},parsed.sponsorEc());
        // Sponsor comes from the authenticated mTLS peer, never the wire payload.
        var repinned=com.elepay.ipn.claims.SponsorFundingService.parseFxExecution(wire,"SPONSOR-B");
        assertEquals("SPONSOR-B",repinned.evidence().request().sponsor());
        assertThrows(IllegalArgumentException.class,()->com.elepay.ipn.claims.SponsorFundingService.parseFxExecution("bad".getBytes(StandardCharsets.US_ASCII),"SPONSOR-A"));
    }

    private static ParticipantClient.VerifiedResponse reply(int code,String json){
        return new ParticipantClient.VerifiedResponse(code,json.getBytes(StandardCharsets.US_ASCII));
    }
}
