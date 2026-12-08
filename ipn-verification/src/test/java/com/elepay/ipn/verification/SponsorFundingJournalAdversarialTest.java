package com.elepay.ipn.verification;

import com.elepay.ipn.claims.*;
import com.elepay.ipn.kernel.ProtocolLimits;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

final class SponsorFundingJournalAdversarialTest {
    @TempDir Path root;
    private static final String SPONSOR="BANK-A";
    private SponsorFundingJournal journal()throws IOException{
        Files.setPosixFilePermissions(root,PosixFilePermissions.fromString("rwx------"));
        return new SponsorFundingJournal(root,SPONSOR);
    }
    private static ClaimFundingAuthorization.Request request(UUID claim,UUID request){
        // Shape-valid test evidence only. The independent authority, not the journal, verifies signatures.
        return new ClaimFundingAuthorization.Request(claim,request,SPONSOR,"key-1","a".repeat(64),
            Instant.parse("2026-12-08T10:00:00Z"),"b".repeat(64),
            new byte[ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES],new byte[ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES]);
    }
    @Test void originalInstructionSurvivesRestartAndNewUuidCannotBypassClaimFence()throws Exception{
        var first=journal();UUID claim=UUID.randomUUID(),id=UUID.randomUUID();var r=request(claim,id);
        assertTrue(first.reserveOnce(r));
        var restarted=journal();assertFalse(restarted.reserveOnce(r));
        assertFalse(restarted.reserveOnce(request(claim,UUID.randomUUID())));
        assertFalse(restarted.reserveOnce(request(UUID.randomUUID(),id)));
        var original=restarted.original(claim).orElseThrow();
        assertEquals(id,original.request());assertEquals(r.certificateFingerprint(),original.certificateFingerprint());
        assertArrayEquals(SponsorFundingService.encode(r),SponsorFundingService.encode(original));
    }
    @Test void concurrentDistinctRequestsForOneClaimHaveExactlyOneWinner()throws Exception{
        UUID claim=UUID.randomUUID();var first=journal();var second=journal();
        try(var pool=Executors.newFixedThreadPool(2)){
            var start=new CountDownLatch(1);
            var a=pool.submit(()->{start.await();return first.reserveOnce(request(claim,UUID.randomUUID()));});
            var b=pool.submit(()->{start.await();return second.reserveOnce(request(claim,UUID.randomUUID()));});
            start.countDown();
            assertNotEquals(a.get(10,TimeUnit.SECONDS),b.get(10,TimeUnit.SECONDS));
        }
        assertTrue(journal().original(claim).isPresent());
    }
    @Test void incompleteOrLinkedMarkerNeverPermitsResubmission()throws Exception{
        var j=journal();UUID claim=UUID.randomUUID();
        Path guard=root.resolve(SPONSOR+"-claim-"+claim+".guard");
        Files.createFile(guard,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        assertFalse(j.reserveOnce(request(claim,UUID.randomUUID())));
        assertThrows(IOException.class,()->j.original(claim));
        UUID linked=UUID.randomUUID();
        Files.createSymbolicLink(root.resolve(SPONSOR+"-claim-"+linked+".guard"),guard);
        assertFalse(j.reserveOnce(request(linked,UUID.randomUUID())));
        assertThrows(IOException.class,()->j.original(linked));
    }
    @Test void rejectsExposedDirectoryAndUncorrelatedSuccess()throws Exception{
        Files.setPosixFilePermissions(root,PosixFilePermissions.fromString("rwxr-xr-x"));
        assertThrows(IOException.class,()->new SponsorFundingJournal(root,SPONSOR));
        var r=request(UUID.randomUUID(),UUID.randomUUID());
        String response="{\"claimId\":\""+r.claim()+"\",\"requestId\":\""+r.request()+"\",\"state\":\"AUTHORIZED_NOT_RESERVED\"}";
        assertEquals(SponsorFundingClient.Outcome.AUTHORIZED_NOT_RESERVED,SponsorFundingClient.classify(200,response.getBytes(StandardCharsets.US_ASCII),r));
        assertEquals(SponsorFundingClient.Outcome.UNKNOWN,SponsorFundingClient.classify(503,response.getBytes(StandardCharsets.US_ASCII),r));
        assertEquals(SponsorFundingClient.Outcome.UNKNOWN,SponsorFundingClient.classify(200,response.replace(r.request().toString(),UUID.randomUUID().toString()).getBytes(StandardCharsets.US_ASCII),r));
        assertEquals(SponsorFundingClient.Outcome.UNKNOWN,SponsorFundingClient.classify(200,response.replace("AUTHORIZED_NOT_RESERVED","RESERVED").getBytes(StandardCharsets.US_ASCII),r));
    }
}
