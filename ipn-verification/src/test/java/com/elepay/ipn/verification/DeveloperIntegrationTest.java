package com.elepay.ipn.verification;

import com.elepay.ipn.proof.*;
import com.elepay.ipn.portal.*;
import org.junit.jupiter.api.Test;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

final class DeveloperIntegrationTest {
    private static final Clock CLOCK=Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"),ZoneOffset.UTC);
    @Test void catalogueMatchesActualSdkEnum(){
        String scope=UUID.randomUUID().toString();
        String catalogue=DeveloperIntegration.catalogue(scope,CLOCK.instant());
        for(var op:ParticipantClient.Operation.values()){
            assertTrue(catalogue.contains("\"path\":\""+op.path()+"\",\"operation\":\""+op.code()+"\""));
        }
        assertEquals(ParticipantClient.Operation.values().length,catalogue.split("\"method\":\"POST\"",-1).length-1);
    }
    @Test void diagnosticOnlyInvokesDirectoryAndDoesNotReturnPayload()throws Exception{
        String scope=UUID.randomUUID().toString(),ref=UUID.randomUUID().toString();
        AtomicInteger calls=new AtomicInteger();
        PortalReads.VerifiedReadTransport transport=(op,body)->{
            calls.incrementAndGet();assertEquals(ParticipantClient.Operation.DIRECTORY,op);
            assertEquals("0",new String(body,StandardCharsets.US_ASCII));
            return new ParticipantClient.VerifiedResponse(200,"private-directory-body".getBytes(StandardCharsets.US_ASCII));
        };
        String result=DeveloperIntegration.connection(scope,ref,"BANK-A","key-1",transport,CLOCK);
        assertTrue(result.contains("VERIFIED_DIRECTORY_RESPONSE"));assertTrue(result.contains(ref));assertFalse(result.contains("private-directory-body"));
        assertEquals(1,calls.get());
        assertThrows(IllegalArgumentException.class,()->DeveloperIntegration.connection("invalid",ref,"BANK-A","key-1",transport,CLOCK));
        assertEquals(1,calls.get());
        assertThrows(IOException.class,()->DeveloperIntegration.connection(scope,ref,"BANK-A","key-1",(op,body)->new ParticipantClient.VerifiedResponse(202,new byte[]{1}),CLOCK));
        assertThrows(IOException.class,()->DeveloperIntegration.connection(scope,ref,"BANK-A","key-1",(op,body)->new ParticipantClient.VerifiedResponse(200,new byte[0]),CLOCK));
    }
    @Test void localPinMetadataDoesNotAssertActivation(){
        String scope=UUID.randomUUID().toString(),ref=UUID.randomUUID().toString();
        var pin=new ParticipantClient.ResponseKey("response",null,null,CLOCK.instant().minusSeconds(1),CLOCK.instant().plusSeconds(1),true);
        String result=DeveloperIntegration.credentials(scope,ref,"BANK-A","key-1",pin,CLOCK.instant());
        assertTrue(result.contains("REVOKED_IN_LOCAL_PIN"));assertFalse(result.contains("ACTIVE"));
    }
}
