package com.elepay.ipn.verification;

import com.elepay.ipn.portal.PlatformPortalReads;
import org.junit.jupiter.api.Test;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

final class PlatformPortalReadsTest {
    @Test void onlyFixedReadRoutesAndCanonicalReferences()throws Exception{
        var calls=new AtomicInteger();String scope=UUID.randomUUID().toString(),ref=UUID.randomUUID().toString();
        var reads=new PlatformPortalReads((kind,id)->{
            calls.incrementAndGet();assertEquals(ref,id);
            assertTrue(kind.path().endsWith("/status"));
            return new PlatformPortalReads.Reply(404,"{\"error\":\"not_found\"}".getBytes(StandardCharsets.US_ASCII));
        },Clock.systemUTC());
        for(var kind:PlatformPortalReads.Kind.values())assertTrue(reads.lookup(kind,scope,ref).contains("\"outcome\":\"absent\""));
        assertEquals(4,calls.get());
        assertThrows(IllegalArgumentException.class,()->PlatformPortalReads.Kind.parse("/v1/payouts"));
        assertThrows(IllegalArgumentException.class,()->reads.lookup(PlatformPortalReads.Kind.PAYOUT,scope,"invalid"));
        assertEquals(4,calls.get());
        var bad=new PlatformPortalReads((kind,id)->new PlatformPortalReads.Reply(202,new byte[]{1}),Clock.systemUTC());
        assertThrows(IOException.class,()->bad.lookup(PlatformPortalReads.Kind.PAYOUT,scope,ref));
    }
}
