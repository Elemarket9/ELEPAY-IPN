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
    private static ParticipantClient.VerifiedResponse reply(int code,String json){
        return new ParticipantClient.VerifiedResponse(code,json.getBytes(StandardCharsets.US_ASCII));
    }
}
