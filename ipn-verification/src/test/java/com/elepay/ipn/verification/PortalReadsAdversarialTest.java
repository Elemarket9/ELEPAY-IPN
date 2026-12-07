package com.elepay.ipn.verification;

import com.elepay.ipn.proof.PortalReads;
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
}
