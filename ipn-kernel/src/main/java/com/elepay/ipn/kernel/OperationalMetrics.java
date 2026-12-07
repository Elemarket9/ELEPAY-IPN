package com.elepay.ipn.kernel;

import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicLongArray;

/** Bounded per-process telemetry; no participant, request or other unbounded labels. */
public final class OperationalMetrics {
    private OperationalMetrics(){}
    private static final long[] BOUNDS_MS={1,5,10,25,50,100,250,500,1000,3000,10000};
    private static final AtomicLongArray BUCKETS=new AtomicLongArray(BOUNDS_MS.length);
    private static final AtomicLong TOTAL=new AtomicLong(),NANOS=new AtomicLong(),FAILED=new AtomicLong(),
        RESERVATIONS=new AtomicLong(),DECISIONS=new AtomicLong(),GATEWAY=new AtomicLong();
    static void record(String event,String outcome,String operation,long nanos){
        TOTAL.incrementAndGet();NANOS.addAndGet(nanos);
        for(int i=0;i<BOUNDS_MS.length;i++)if(nanos<=BOUNDS_MS[i]*1_000_000L)BUCKETS.incrementAndGet(i);
        if("gateway.request".equals(event)){
            GATEWAY.incrementAndGet();
            if(outcome==null||!outcome.matches("2[0-9]{2}"))FAILED.incrementAndGet();
        }else if(event.startsWith("clearing.")){
            if(!java.util.Set.of("PDNG","ACSC","RJCT","COMPLETE","ACCEPTED","ALREADY_COMPLETE").contains(outcome==null?"":outcome))FAILED.incrementAndGet();
            if("pacs.008".equals(operation)||"pacs.004".equals(operation))RESERVATIONS.incrementAndGet();
            if("pacs.002".equals(operation))DECISIONS.incrementAndGet();
        }
    }
    public static String prometheus(){
        var b=new StringBuilder();
        b.append("# TYPE ipn_gateway_requests_total counter\nipn_gateway_requests_total ").append(GATEWAY.get()).append('\n');
        b.append("# TYPE ipn_reservation_requests_total counter\nipn_reservation_requests_total ").append(RESERVATIONS.get()).append('\n');
        b.append("# TYPE ipn_decision_requests_total counter\nipn_decision_requests_total ").append(DECISIONS.get()).append('\n');
        b.append("# TYPE ipn_failed_requests_total counter\nipn_failed_requests_total ").append(FAILED.get()).append('\n');
        b.append("# TYPE ipn_request_latency_seconds histogram\n");
        long count=TOTAL.get();
        for(int i=0;i<BOUNDS_MS.length;i++)b.append("ipn_request_latency_seconds_bucket{le=\"").append(BOUNDS_MS[i]/1000.0).append("\"} ").append(Math.min(count,BUCKETS.get(i))).append('\n');
        return b.append("ipn_request_latency_seconds_bucket{le=\"+Inf\"} ").append(count)
            .append("\nipn_request_latency_seconds_count ").append(count)
            .append("\nipn_request_latency_seconds_sum ").append(NANOS.get()/1_000_000_000.0).append('\n').toString();
    }
}
