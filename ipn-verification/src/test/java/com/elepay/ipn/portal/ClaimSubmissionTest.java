package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.time.Clock;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

final class ClaimSubmissionTest {
    @TempDir Path root;
    @Test void acceptsOnlyClaimOperations(){
        assertEquals(ParticipantClient.Operation.CLAIM_LOOKUP,ClaimSubmission.operation("lookup"));
        assertEquals(ParticipantClient.Operation.CLAIM_REDEEM,ClaimSubmission.operation("redeem"));
        assertEquals(ParticipantClient.Operation.CLAIM_CREDIT,ClaimSubmission.operation("credit"));
        assertThrows(IllegalArgumentException.class,()->ClaimSubmission.operation("pacs.008"));
    }
    @Test void failsClosedOnWritableEvidenceAndNeverResubmitsConsumedRequest()throws Exception{
        Path grants=Files.createDirectory(root.resolve("grants")),journal=Files.createDirectory(root.resolve("journal"));
        var service=new ClaimSubmission((op,id,body)->{throw new AssertionError("must not send");},"BANK-A",grants,journal,Clock.systemUTC());
        String id=UUID.randomUUID().toString(),scope=UUID.randomUUID().toString(),fingerprint="a".repeat(64);
        assertThrows(java.io.IOException.class,()->service.submit(scope,"staff",fingerprint,"lookup",id));
        Files.createFile(journal.resolve(id+".attempt"));
        assertTrue(service.submit(scope,"staff",fingerprint,"lookup",id).contains("\"state\":\"UNKNOWN\""));
        assertThrows(IllegalArgumentException.class,()->service.submit(scope,"staff",fingerprint,"lookup","../bad"));
        assertThrows(IllegalArgumentException.class,()->service.submit(scope,"staff",fingerprint,"pacs.008",id));
    }
}
