package com.elepay.ipn.verification;

import com.elepay.ipn.monitoring.NetworkTelemetry;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import static org.junit.jupiter.api.Assertions.*;

final class NetworkTelemetryTest {
    @Test void strictExistingMetricParsing()throws Exception{
        Instant now=Instant.parse("2026-01-01T00:00:00Z");
        String metrics="ipn_pool_active 2\nipn_pool_idle 1\nipn_pool_pending 0\nipn_pool_capacity 4\nipn_receipt_window_seconds 10\n";
        for(String name:new String[]{"completed","failed","le_10ms","le_100ms","le_1s","le_3s","le_10s","latency_seconds_sum"})
            metrics+="ipn_receipt_window_"+name+"{operation=\"pacs.008\"} "+(name.equals("failed")?"0":"2")+"\n";
        String result=NetworkTelemetry.sample("clearing-a","clearing",now,200,metrics);
        assertTrue(result.contains("\"health\":\"UP\""));assertTrue(result.contains("\"completed\":\"2\""));
        assertTrue(result.contains("\"processHistogram\":null"));
        String original=metrics;
        assertThrows(Exception.class,()->NetworkTelemetry.sample("clearing-a","clearing",now,200,original+"ipn_pool_active 1\n"));
        assertThrows(Exception.class,()->NetworkTelemetry.sample("clearing-a","clearing",now,200,original.replace("ipn_pool_capacity 4","ipn_pool_capacity 0")));
        assertThrows(Exception.class,()->NetworkTelemetry.sample("clearing-a","clearing",now,200,original.replace("le_10ms{operation=\"pacs.008\"} 2","le_10ms{operation=\"pacs.008\"} 3")));
        assertTrue(NetworkTelemetry.sample("gateway-a","gateway",now,503,"").contains("\"health\":\"DOWN\""));
    }
}
