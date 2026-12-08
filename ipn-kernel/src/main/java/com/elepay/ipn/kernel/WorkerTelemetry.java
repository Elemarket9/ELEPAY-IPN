package com.elepay.ipn.kernel;

import java.util.concurrent.atomic.AtomicLongArray;
import java.util.function.LongSupplier;

/** Process-local worker observations; no database calls, money effects or request identifiers. */
public final class WorkerTelemetry {
    private WorkerTelemetry(){}
    private static final long[] BOUNDS_MS={1,5,10,25,50,100,250,500,1000,3000,10000};
    public static final class Lanes {
        private final LongSupplier clock;
        private final long born;
        private final Lane[] lanes;
        private static final class Lane {
            long began,accumulated;
            boolean active;
            synchronized void begin(LongSupplier clock){
                if(active)throw new IllegalStateException("lane already active");
                began=clock.getAsLong();active=true;
            }
            synchronized void end(LongSupplier clock){
                if(!active)throw new IllegalStateException("lane not active");
                accumulated+=Math.max(0,clock.getAsLong()-began);active=false;
            }
            synchronized Snapshot snapshot(LongSupplier clock,long born){
                long now=clock.getAsLong();
                return new Snapshot(active?1:0,accumulated+(active?Math.max(0,now-began):0),Math.max(0,now-born));
            }
        }
        private record Snapshot(int active,long busy,long capacity){}
        public Lanes(int count){this(count,System::nanoTime);}
        public Lanes(int count,LongSupplier clock){
            if(count<1||count>62)throw new IllegalArgumentException("lane count");
            this.clock=java.util.Objects.requireNonNull(clock);born=clock.getAsLong();
            lanes=new Lane[count];java.util.Arrays.setAll(lanes,i->new Lane());
        }
        public void begin(int index){lanes[index].begin(clock);}
        public void end(int index){lanes[index].end(clock);}
        public String export(){
            long busy=0,capacity=0;int active=0;
            for(var lane:lanes){var s=lane.snapshot(clock,born);busy+=s.busy/1_000_000;capacity+=s.capacity/1_000_000;active+=s.active;}
            return "ipn_clearing_lanes_configured "+lanes.length+"\nipn_clearing_lanes_active "+active+
                "\nipn_clearing_lane_busy_ms_total "+busy+"\nipn_clearing_lane_capacity_ms_total "+capacity+"\n";
        }
    }
    public static final class ExecutorWait {
        // One increment per task in a disjoint bucket; scrape derives monotonic cumulative counts.
        private final AtomicLongArray bins=new AtomicLongArray(BOUNDS_MS.length+1);
        public void record(long nanos){
            if(nanos<0)return;
            int i=0;while(i<BOUNDS_MS.length&&nanos>BOUNDS_MS[i]*1_000_000L)i++;
            bins.incrementAndGet(i);
        }
        public String export(){
            var out=new StringBuilder();long total=0;
            for(int i=0;i<bins.length();i++){
                total+=bins.get(i);
                out.append("ipn_authority_executor_wait_seconds_bucket{le=\"").append(i==BOUNDS_MS.length?"+Inf":Double.toString(BOUNDS_MS[i]/1000.0)).append("\"} ").append(total).append('\n');
            }
            return out.append("ipn_authority_executor_wait_seconds_count ").append(total).append('\n').toString();
        }
    }
}
