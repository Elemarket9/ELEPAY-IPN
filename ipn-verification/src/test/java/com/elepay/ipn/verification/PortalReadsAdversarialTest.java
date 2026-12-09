package com.elepay.ipn.verification;

import com.elepay.ipn.portal.PortalReads;
import com.elepay.ipn.proof.ParticipantClient;
import org.junit.jupiter.api.Test;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

final class PortalReadsAdversarialTest {
    private static final Clock CLOCK=Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"),ZoneOffset.UTC);
    @Test void exactNativeReadMappingAndOriginalBody()throws Exception{
        String scope=UUID.randomUUID().toString();
        byte[] original="{\"events\":[],\"nextCursor\":9007199254740993}".getBytes(StandardCharsets.UTF_8);
        var reads=new PortalReads((op,body)->{
            assertEquals(ParticipantClient.Operation.EVENTS,op);
            assertEquals("9007199254740993",new String(body,StandardCharsets.US_ASCII));
            return new ParticipantClient.VerifiedResponse(200,original);
        },CLOCK);
        String result=reads.section(PortalReads.Read.EVENTS,scope,"9007199254740993");
        assertTrue(result.contains("\"scope\":\""+scope+"\""));
        assertTrue(result.contains("\"section\":\"events\""));
        assertTrue(result.contains("\"cursor\":\"9007199254740993\""));
        assertTrue(result.contains(Base64.getEncoder().encodeToString(original)));
    }
    @Test void nativeInquiryStatusAndAbsenceAreNotSettlement()throws Exception{
        String scope=UUID.randomUUID().toString(),reference=UUID.randomUUID().toString();
        var reads=new PortalReads((op,body)->{
            assertEquals(reference,new String(body,StandardCharsets.US_ASCII));
            if(op==ParticipantClient.Operation.STATUS)
                return new ParticipantClient.VerifiedResponse(202,"{\"processing\":\"QUEUED\"}".getBytes(StandardCharsets.UTF_8));
            if(op==ParticipantClient.Operation.REVIEW_STATUS)
                return new ParticipantClient.VerifiedResponse(404,"{\"error\":\"not_found\"}".getBytes(StandardCharsets.UTF_8));
            assertEquals(ParticipantClient.Operation.FINALITY,op);
            return new ParticipantClient.VerifiedResponse(200,"{\"evidenceBase64\":\"secret-proof-bytes\"}".getBytes(StandardCharsets.UTF_8));
        },CLOCK);
        String pending=reads.inquiry(PortalReads.Inquiry.REQUEST,scope,reference);
        assertTrue(pending.contains("\"nativeStatus\":202"));
        assertTrue(pending.contains("\"reference\":\""+reference+"\""));
        assertTrue(reads.inquiry(PortalReads.Inquiry.REVIEW,scope,reference).contains("\"outcome\":\"absent\""));
        String evidence=reads.inquiry(PortalReads.Inquiry.FINALITY,scope,reference);
        assertTrue(evidence.contains("Independent verification not performed"));
        assertFalse(evidence.contains("secret-proof-bytes"));
        assertThrows(IllegalArgumentException.class,()->reads.inquiry(PortalReads.Inquiry.REQUEST,scope,"not-a-uuid"));
    }
    @Test void unrecognizedAbsenceAndFinalityPendingFailClosed()throws Exception{
        String scope=UUID.randomUUID().toString(),reference=UUID.randomUUID().toString();
        var bad=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(404,"{}".getBytes(StandardCharsets.UTF_8)),CLOCK);
        assertThrows(IOException.class,()->bad.inquiry(PortalReads.Inquiry.REQUEST,scope,reference));
        var pending=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(202,new byte[]{1}),CLOCK);
        assertThrows(IOException.class,()->pending.inquiry(PortalReads.Inquiry.FINALITY,scope,reference));
    }
    @Test void claimStatusUsesOnlyExistingScopedRead()throws Exception{
        String scope=UUID.randomUUID().toString(),attempt=UUID.randomUUID().toString();
        var calls=new AtomicInteger();
        byte[] original=("{\"attemptId\":\""+attempt+"\",\"state\":\"AUTHORIZED\"}").getBytes(StandardCharsets.UTF_8);
        var reads=new PortalReads((op,body)->{
            calls.incrementAndGet();assertEquals(ParticipantClient.Operation.CLAIM_STATUS,op);
            assertEquals("/v1/claims/status",op.path());assertEquals("ipn.claim.status",op.code());
            assertEquals(attempt,new String(body,StandardCharsets.US_ASCII));
            return new ParticipantClient.VerifiedResponse(200,original);
        },CLOCK);
        String result=reads.inquiry(PortalReads.Inquiry.CLAIM_STATUS,scope,attempt);
        assertTrue(result.contains("\"kind\":\"claimStatus\""));
        assertTrue(result.contains(Base64.getEncoder().encodeToString(original)));
        assertThrows(IllegalArgumentException.class,()->reads.inquiry(PortalReads.Inquiry.CLAIM_STATUS,scope,"GHA-123456789-0"));
        assertEquals(1,calls.get());
        var pending=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(202,new byte[]{1}),CLOCK);
        assertThrows(IOException.class,()->pending.inquiry(PortalReads.Inquiry.CLAIM_STATUS,scope,attempt));
        var absent=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(404,"{\"error\":\"not_found\"}".getBytes(StandardCharsets.UTF_8)),CLOCK);
        assertTrue(absent.inquiry(PortalReads.Inquiry.CLAIM_STATUS,scope,attempt).contains("\"outcome\":\"absent\""));
    }
    @Test void rejectsBadInputsBeforeTransportAndNonSuccessAfterTransport()throws Exception{
        var calls=new AtomicInteger();
        var reads=new PortalReads((op,body)->{calls.incrementAndGet();return new ParticipantClient.VerifiedResponse(503,new byte[]{1});},CLOCK);
        String scope=UUID.randomUUID().toString();
        assertThrows(IllegalArgumentException.class,()->reads.section(PortalReads.Read.EVENTS,scope,"-1"));
        assertThrows(IllegalArgumentException.class,()->reads.section(PortalReads.Read.EVENTS,scope,"9223372036854775808"));
        assertThrows(IllegalArgumentException.class,()->reads.section(PortalReads.Read.LIQUIDITY,scope,"1"));
        assertThrows(IllegalArgumentException.class,()->reads.section(PortalReads.Read.DIRECTORY,"foreign\"scope","0"));
        assertEquals(0,calls.get());
        assertThrows(IOException.class,()->reads.section(PortalReads.Read.LIQUIDITY,scope,"0"));
        assertEquals(1,calls.get());
    }
    @Test void claimResultUsesOriginalScopedRequestAndVerifiedRead()throws Exception{
        String scope=UUID.randomUUID().toString(),request=UUID.randomUUID().toString();
        byte[] original=("{\"processing\":\"QUEUED\",\"requestId\":\""+request+"\"}").getBytes(StandardCharsets.US_ASCII);
        var calls=new AtomicInteger();
        var reads=new PortalReads((op,body)->{
            calls.incrementAndGet();assertEquals(ParticipantClient.Operation.CLAIM_RESULT,op);
            assertEquals("/v1/claims/result",op.path());assertEquals("ipn.claim.result",op.code());
            assertEquals(request,new String(body,StandardCharsets.US_ASCII));
            return new ParticipantClient.VerifiedResponse(202,original);
        },CLOCK);
        String result=reads.inquiry(PortalReads.Inquiry.CLAIM_RESULT,scope,request);
        assertTrue(result.contains("\"processing\":\"QUEUED\""));
        assertFalse(result.contains("nativeBodyBase64"));
        assertThrows(IllegalArgumentException.class,()->reads.inquiry(PortalReads.Inquiry.CLAIM_RESULT,scope,"GHA-000000000-0"));
        assertEquals(1,calls.get());
        var absent=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(404,"{\"error\":\"not_found\"}".getBytes(StandardCharsets.UTF_8)),CLOCK);
        assertTrue(absent.inquiry(PortalReads.Inquiry.CLAIM_RESULT,scope,request).contains("\"outcome\":\"absent\""));
    }
    @Test void localDispatchSummaryRedactsProofsAndRequiresOriginalAttempt()throws Exception{
        String scope=UUID.randomUUID().toString(),attempt=UUID.randomUUID().toString(),claim=UUID.randomUUID().toString(),proof=UUID.randomUUID().toString();
        String digest="a".repeat(64);
        String nativeBody="{\"claimId\":\""+claim+"\",\"attemptId\":\""+attempt+"\",\"receiver\":\"BANK-A\",\"amount\":\"100.0000\",\"currency\":\"GHS\",\"intentDigest\":\""+digest+"\",\"accountDigest\":\""+digest+"\",\"identityReference\":\""+proof+"\",\"ownershipReference\":\""+proof+"\",\"dispatchedAt\":\"2026-12-08T10:00:00Z\",\"postUntil\":null,\"action\":\"INQUIRY_ONLY\",\"state\":\"LOCAL_PENDING\"}";
        var reads=new PortalReads((op,body)->{
            assertEquals(ParticipantClient.Operation.CLAIM_LOCAL_DISPATCH,op);
            return new ParticipantClient.VerifiedResponse(200,nativeBody.getBytes(StandardCharsets.US_ASCII));
        },CLOCK);
        String result=reads.inquiry(PortalReads.Inquiry.CLAIM_LOCAL_DISPATCH,scope,attempt);
        assertTrue(result.contains("\"state\":\"LOCAL_PENDING\""));
        assertTrue(result.contains("\"postUntil\":null"));
        assertFalse(result.contains(digest));assertFalse(result.contains(proof));
        assertFalse(result.contains("nativeBodyBase64"));
        assertThrows(IOException.class,()->reads.inquiry(PortalReads.Inquiry.CLAIM_LOCAL_DISPATCH,scope,claim));
        var bad=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(200,nativeBody.replace("INQUIRY_ONLY","POST_ONCE_IF_VERIFIED").getBytes(StandardCharsets.US_ASCII)),CLOCK);
        assertThrows(IOException.class,()->bad.inquiry(PortalReads.Inquiry.CLAIM_LOCAL_DISPATCH,scope,attempt));
        String noncreditDispatch=nativeBody.replace("LOCAL_PENDING","LOCAL_NONCREDIT_ATTESTED");
        var ncReads=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(200,noncreditDispatch.getBytes(StandardCharsets.US_ASCII)),CLOCK);
        String ncResult=ncReads.inquiry(PortalReads.Inquiry.CLAIM_LOCAL_DISPATCH,scope,attempt);
        assertTrue(ncResult.contains("\"state\":\"LOCAL_NONCREDIT_ATTESTED\""));
        assertFalse(ncResult.contains(digest));assertFalse(ncResult.contains(proof));
        var badNc=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(200,
            noncreditDispatch.replace("\"postUntil\":null,\"action\":\"INQUIRY_ONLY\"","\"postUntil\":\"2026-12-08T10:05:00Z\",\"action\":\"POST_ONCE_IF_VERIFIED\"").getBytes(StandardCharsets.US_ASCII)),CLOCK);
        assertThrows(IOException.class,()->badNc.inquiry(PortalReads.Inquiry.CLAIM_LOCAL_DISPATCH,scope,attempt));
    }
    @Test void claimResultAcceptsLocalNoncreditClosureReceiptAndRejectsMismatchedFields()throws Exception{
        String scope=UUID.randomUUID().toString(),request=UUID.randomUUID().toString(),claim=UUID.randomUUID().toString(),
            attempt=UUID.randomUUID().toString(),closure=UUID.randomUUID().toString();
        String ok="{\"processing\":\"COMPLETE\",\"requestId\":\""+request+"\",\"operation\":\"ipn.claim.credit.submit\",\"outcome\":\"COMPLETED\",\"error\":null,\"result\":{\"claimId\":\""+claim+"\",\"attemptId\":\""+attempt+"\",\"closure\":\""+closure+"\",\"state\":\"LOCAL_NONCREDIT_ATTESTED\"}}";
        var reads=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(200,ok.getBytes(StandardCharsets.US_ASCII)),CLOCK);
        String summary=reads.inquiry(PortalReads.Inquiry.CLAIM_RESULT,scope,request);
        assertTrue(summary.contains("\"closure\":\""+closure+"\""));
        assertTrue(summary.contains("\"state\":\"LOCAL_NONCREDIT_ATTESTED\""));
        String wrongKey=ok.replace("\"closure\"","\"evidence\"");
        var badKey=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(200,wrongKey.getBytes(StandardCharsets.US_ASCII)),CLOCK);
        assertThrows(IOException.class,()->badKey.inquiry(PortalReads.Inquiry.CLAIM_RESULT,scope,request));
        String wrongState=ok.replace("LOCAL_NONCREDIT_ATTESTED","LOCAL_CREDIT_ATTESTED");
        var badState=new PortalReads((op,body)->new ParticipantClient.VerifiedResponse(200,wrongState.getBytes(StandardCharsets.US_ASCII)),CLOCK);
        assertThrows(IOException.class,()->badState.inquiry(PortalReads.Inquiry.CLAIM_RESULT,scope,request));
    }
}
