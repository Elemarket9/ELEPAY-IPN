package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.RuntimeMode;
import javax.sql.DataSource;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.ledger.RuntimeIsolation;
import com.elepay.ipn.ledger.JdbcClearingStore;
import java.sql.SQLException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.CountDownLatch;
import com.elepay.ipn.kernel.DatabaseWakeups;

/** Trusted internal worker, separate process and credentials from all gateway listeners. */
public final class NativeClearingService {
    private NativeClearingService(){}
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.DEVELOPMENT);
        if(args.length!=1)throw new IllegalArgumentException("Usage: NativeClearingService PARTICIPANT");
        String actor=args[0];ParticipantProtocol.validateActor(actor);
        try(var db=Database.pooled("IPN_DB","clearing",Settings.getInt(Settings.Key.POOL_CLEARING))){
            RuntimeIsolation.check(db);
            runWorker(actor,db,0);
        }
    }

    /** Development-only entry point for the disposable multi-bank stress harness. */
    public static void runDevelopmentWorker(String actor,DataSource db,int workers)throws Exception{
        Settings.requireMode(RuntimeMode.DEVELOPMENT);
        ParticipantProtocol.validateActor(actor);
        if(workers<0||workers>Settings.Key.CLEARING_PRODUCTION_WORKERS.max())throw new IllegalArgumentException("invalid development worker count");
        RuntimeIsolation.check(db);
        runWorker(actor,db,workers);
    }

    /** Internal loop. Production caller enforces production preflight, mode and pool budgets. */
    static void runWorker(String actor,DataSource db,int workers)throws Exception{
        var alive=new java.util.concurrent.atomic.AtomicInteger();
        var laneTelemetry=new com.elepay.ipn.kernel.WorkerTelemetry.Lanes(workers+1);
        var health=com.elepay.ipn.kernel.HealthServer.startIfConfigured("clearing",java.util.Map.of(
            "workers",()->{if(alive.get()!=workers+1)throw new IllegalStateException("clearing worker unavailable");},
            "database",com.elepay.ipn.kernel.HealthServer.database(db),
            "privileges",()->RuntimeIsolation.check(db),
            "journal",()->{try(var c=db.getConnection();var p=c.prepareStatement("SELECT seq FROM chain_head WHERE singleton")){
                p.setQueryTimeout(Settings.queryTimeoutSeconds());try(var r=p.executeQuery()){if(!r.next())throw new IllegalStateException("journal head");}}}),()->Database.poolMetrics(db)+laneTelemetry.export()+ClearingReceiptMetrics.export(db,actor));
        var dispatch=new NativeDispatch(db,new IsoProfile());
        var cop=new VerifiedCopDispatch(db);
        var ledger=new JdbcClearingStore(db);
        var reviews=new CustomerReviewDispatch(db);
        var stop=new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
        java.util.function.BooleanSupplier pass=()->{
            boolean progressed=false,failed=false;
            try{for(int i=0;i<Settings.get(Settings.Key.CLEARING_COP_BATCH)&&cop.runOnce(actor);i++){progressed=true;}}
            catch(Exception failure){failed=true;System.err.println("Payee dispatch deferred for "+actor+": "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));}
            try{for(int i=0;i<Settings.get(Settings.Key.CLEARING_REVIEW_BATCH)&&reviews.runOnce(actor);i++){progressed=true;}}
            catch(Exception failure){failed=true;System.err.println("Customer review deferred for "+actor+": "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));}
            try{if(workers==0&&dispatch.runBatch(actor,Settings.getInt(Settings.Key.CLEARING_PAYMENT_BATCH))>0){progressed=true;}}
            catch(Exception failure){failed=true;System.err.println("Native dispatch deferred for "+actor+": "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));}
            return progressed&&!failed;
        };
        // Name enquiry traffic for this participant wakes the worker at once (V042); otherwise it passes every CLEARING_POLL_MS.
        try(health;var deadlines=Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().name("ipn-deadline-"+actor).factory());
            var wakeups=new DatabaseWakeups("clearing-"+actor,Database.dataSource("IPN_DB"),c->{
                try(var p=c.prepareStatement("SELECT clearing_notify_channel(?)")){p.setString(1,actor);
                    try(var r=p.executeQuery()){r.next();return r.getString(1);}}
            })){
            // This pass is separate from queue dispatch, so a busy message queue does not postpone
            // deadlines. The database clock decides eligibility and row locks serialize late replies.
            deadlines.scheduleWithFixedDelay(()->{
                long started=System.nanoTime();
                try{
                    if(ledger.markOverdue(actor,Settings.getInt(Settings.Key.OVERDUE_SWEEP_BATCH))>0)
                        com.elepay.ipn.kernel.AuditLog.event("clearing.sweep",actor,null,null,"PENDING_INQUIRY",started,null);
                    try(var c=db.getConnection();var p=c.prepareStatement("SELECT project_participant_events(?,NULL)")){
                        p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.executeQuery().close();
                    }
                    try(var c=db.getConnection();var p=c.prepareStatement("SELECT dispute_escalate_overdue(NULL)")){
                        p.setQueryTimeout(Settings.queryTimeoutSeconds());
                        try(var r=p.executeQuery()){if(r.next()&&r.getInt(1)>0)
                            com.elepay.ipn.kernel.AuditLog.event("clearing.dispute.sla",actor,null,null,"ESCALATED",started,null);}
                    }
                }
                catch(SQLException|RuntimeException failure){com.elepay.ipn.kernel.AuditLog.event("clearing.sweep",actor,null,null,com.elepay.ipn.kernel.AuditLog.failureCode(failure),started,null);}
            },0,Settings.get(Settings.Key.CLEARING_SWEEP_MS),TimeUnit.MILLISECONDS);
            // V066 + V104: reactive low-liquidity and predictive runway alerts; wakes waiting gateway calls on transition.
            deadlines.scheduleWithFixedDelay(()->{
                long started=System.nanoTime();
                try(var c=db.getConnection()){
                    boolean woke=false;
                    try(var p=c.prepareStatement("SELECT liquidity_alert_check(?)")){
                        p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);
                        try(var r=p.executeQuery()){if(r.next()&&r.getString(1)!=null){
                            woke=true;
                            com.elepay.ipn.kernel.AuditLog.event("clearing.liquidity",actor,null,null,r.getString(1),started,null);
                        }}
                    }
                    try(var p=c.prepareStatement("SELECT liquidity_forecast_evaluate(?)")){
                        p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);
                        try(var r=p.executeQuery()){if(r.next()&&r.getString(1)!=null){
                            com.elepay.ipn.kernel.AuditLog.event("clearing.liquidity.forecast",actor,null,null,r.getString(1),started,null);
                        }}
                    }
                    if(woke)Database.wakeAfterCommit(c,"SELECT liquidity_wake(?)",actor);
                }catch(SQLException|RuntimeException failure){com.elepay.ipn.kernel.AuditLog.event("clearing.liquidity",actor,null,null,com.elepay.ipn.kernel.AuditLog.failureCode(failure),started,null);}
            },0,Settings.get(Settings.Key.LIQUIDITY_ALERT_CHECK_MS),TimeUnit.MILLISECONDS);
            var running=new java.util.concurrent.atomic.AtomicBoolean(true);
            var loops=new java.util.ArrayList<Thread>();
            loops.add(startLane("control",actor,pass,running,alive,wakeups,stop,laneTelemetry,0));
            int laneBatch=Math.max(1,Settings.getInt(Settings.Key.CLEARING_PAYMENT_BATCH)/Math.max(1,workers));
            for(int i=0;i<workers;i++){
                var paymentDispatch=new NativeDispatch(db,new IsoProfile());
                loops.add(startLane("payment-"+i,actor,()->{
                    try{return paymentDispatch.runBatch(actor,laneBatch)>0;}
                    catch(Exception failure){System.err.println("Payment dispatch deferred: "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));return false;}
                },running,alive,wakeups,stop,laneTelemetry,i+1));
            }
            try{stop.await();}finally{
                deadlines.shutdownNow();running.set(false);
                loops.forEach(Thread::interrupt);
                for(var loop:loops)loop.join();
            }
        }
    }
    private static Thread startLane(String lane,String actor,java.util.function.BooleanSupplier pass,
            java.util.concurrent.atomic.AtomicBoolean running,java.util.concurrent.atomic.AtomicInteger alive,
            DatabaseWakeups wakeups,CountDownLatch stop,com.elepay.ipn.kernel.WorkerTelemetry.Lanes telemetry,int index){
        return Thread.ofPlatform().name("ipn-clearing-"+actor+"-"+lane).start(()->{
            alive.incrementAndGet();
            try{
                while(running.get()){
                    long seen=wakeups.generation();
                    boolean progressed;
                    telemetry.begin(index);
                    try{progressed=pass.getAsBoolean();}finally{telemetry.end(index);}
                    if(progressed)continue;
                    wakeups.awaitAfter(seen,Settings.get(Settings.Key.CLEARING_POLL_MS));
                }
            }catch(InterruptedException interrupted){Thread.currentThread().interrupt();}
            finally{alive.decrementAndGet();stop.countDown();}
        });
    }
}
