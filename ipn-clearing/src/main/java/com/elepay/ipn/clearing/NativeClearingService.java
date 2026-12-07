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
            runWorker(actor,db);
        }
    }

    /** Shared worker loop; callers must validate the runtime mode and database isolation first. */
    static void runWorker(String actor,DataSource db)throws Exception{
        var health=com.elepay.ipn.kernel.HealthServer.startIfConfigured("clearing",java.util.Map.of(
            "database",com.elepay.ipn.kernel.HealthServer.database(db),
            "privileges",()->RuntimeIsolation.check(db),
            "journal",()->{try(var c=db.getConnection();var p=c.prepareStatement("SELECT seq FROM chain_head WHERE singleton")){
                p.setQueryTimeout(Settings.queryTimeoutSeconds());try(var r=p.executeQuery()){if(!r.next())throw new IllegalStateException("journal head");}}}));
        var dispatch=new NativeDispatch(db,new IsoProfile());
        var cop=new VerifiedCopDispatch(db);
        var ledger=new JdbcClearingStore(db);
        var reviews=new CustomerReviewDispatch(db);
        var stop=new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
        java.util.function.BooleanSupplier pass=()->{
            boolean progressed=false,failed=false;
            try{for(int i=0;i<Settings.get(Settings.Key.CLEARING_COP_BATCH)&&cop.runOnce(actor);i++){progressed=true;}}
            catch(Exception failure){failed=true;System.err.println("Payee dispatch deferred for "+actor+": "+failure.getClass().getSimpleName());}
            try{for(int i=0;i<Settings.get(Settings.Key.CLEARING_REVIEW_BATCH)&&reviews.runOnce(actor);i++){progressed=true;}}
            catch(Exception failure){failed=true;System.err.println("Customer review deferred for "+actor+": "+failure.getClass().getSimpleName());}
            try{for(int i=0;i<Settings.get(Settings.Key.CLEARING_PAYMENT_BATCH)&&dispatch.runOnce(actor);i++){progressed=true;}}
            catch(Exception failure){failed=true;System.err.println("Native dispatch deferred for "+actor+": "+failure.getClass().getSimpleName());}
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
                try{ledger.markOverdue(actor,Settings.getInt(Settings.Key.OVERDUE_SWEEP_BATCH));}
                catch(SQLException failure){System.err.println("Deadline sweep deferred for "+actor+": "+failure.getSQLState());}
            },0,Settings.get(Settings.Key.CLEARING_POLL_MS),TimeUnit.MILLISECONDS);
            var running=new java.util.concurrent.atomic.AtomicBoolean(true);
            var loop=Thread.ofPlatform().name("ipn-clearing-"+actor).start(()->{
                while(running.get()){
                    long seen=wakeups.generation();
                    if(pass.getAsBoolean())continue; // drain backlog without an artificial poll delay
                    try{wakeups.awaitAfter(seen,Settings.get(Settings.Key.CLEARING_POLL_MS));}
                    catch(InterruptedException e){return;}
                }
            });
            try{stop.await();}finally{deadlines.shutdownNow();running.set(false);loop.interrupt();loop.join();}
        }
    }
}
