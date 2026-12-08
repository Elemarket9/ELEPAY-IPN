package com.elepay.ipn.monitoring;

import java.io.IOException;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class NetworkTelemetryPublicationTest {
    private static final Instant NOW=Instant.parse("2026-01-01T00:00:00Z");
    private static String health(String role,String result){
        return "{\"role\":\""+role+"\",\"checks\":{\"database\":\""+result+"\"},\"status\":\""+result+"\"}";
    }
    @Test void metricsFailureDoesNotHideKnownHealthFailure()throws Exception{
        String observation=NetworkTelemetryPublication.observe("a","clearing",NOW,path->{
            if(path.equals("/health"))return new NetworkTelemetryPublication.Reply(503,health("clearing","DOWN"));
            throw new IOException("metrics timeout");
        });
        assertTrue(observation.contains("\"health\":\"DOWN\""));
        assertTrue(observation.contains("\"pool\":null"));
        assertTrue(observation.contains("\"processHistogram\":null"));
        String up=NetworkTelemetryPublication.observe("a","clearing",NOW,path->path.equals("/health")?
            new NetworkTelemetryPublication.Reply(200,health("clearing","UP")):
            new NetworkTelemetryPublication.Reply(200,"ipn_pool_active 1\n"));
        assertTrue(up.contains("\"health\":\"UP\""));assertTrue(up.contains("\"pool\":null"));
    }
    @Test void mismatchedRoleAndContradictoryHealthAreNotAccepted()throws Exception{
        var calls=new AtomicInteger();
        String observation=NetworkTelemetryPublication.observe("a","clearing",NOW,path->{
            calls.incrementAndGet();return new NetworkTelemetryPublication.Reply(200,health("gateway","UP"));
        });
        assertTrue(observation.contains("\"health\":\"UNAVAILABLE\""));
        assertEquals(1,calls.get());
        assertThrows(IOException.class,()->NetworkTelemetry.healthStatus("clearing",200,health("clearing","DOWN")));
        assertThrows(IOException.class,()->NetworkTelemetry.healthStatus("clearing",503,health("clearing","UP")));
        assertThrows(IOException.class,()->NetworkTelemetry.healthStatus("clearing",200,health("clearing","UP").replace("\"database\":\"UP\"","\"database\":\"UP\",\"database\":\"UP\"")));
        assertEquals(200,NetworkTelemetry.healthStatus("clearing",200,health("clearing","UP")));
        assertEquals(503,NetworkTelemetry.healthStatus("clearing",503,health("clearing","DOWN")));
    }
}
