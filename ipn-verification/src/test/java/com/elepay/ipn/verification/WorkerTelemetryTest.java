package com.elepay.ipn.verification;
import com.elepay.ipn.kernel.WorkerTelemetry;
import com.elepay.ipn.monitoring.NetworkTelemetry;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicLong;
import static org.junit.jupiter.api.Assertions.*;
final class WorkerTelemetryTest {
    @Test void deterministicLaneOccupancyAndHistogram()throws Exception{
        var clock=new AtomicLong();
        var lanes=new WorkerTelemetry.Lanes(2,clock::get);
        lanes.begin(0);clock.set(100_000_000);lanes.end(0);
        clock.set(200_000_000);lanes.begin(1);clock.set(300_000_000);
        String result=NetworkTelemetry.sample("worker","clearing",Instant.EPOCH,200,lanes.export());
        assertTrue(result.contains("\"configured\":\"2\",\"active\":\"1\",\"busyMs\":\"200\",\"capacityMs\":\"600\""));
        lanes.end(1);
        assertTrue(lanes.export().contains("ipn_clearing_lanes_active 0"));
        var wait=new WorkerTelemetry.ExecutorWait();wait.record(0);wait.record(5_000_000);wait.record(11_000_000_000L);
        String observation=NetworkTelemetry.sample("authority","authority",Instant.EPOCH,200,wait.export());
        assertTrue(observation.contains("\"authorityExecutorWait\":["));
        assertTrue(observation.contains("\"le\":\"+Inf\",\"count\":\"3\""));
        assertTrue(NetworkTelemetry.sample("gateway","gateway",Instant.EPOCH,200,wait.export()).contains("\"authorityExecutorWait\":null"));
    }
}
