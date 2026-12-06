package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.ledger.RuntimeIsolation;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** Trusted internal worker, separate process and credentials from all gateway listeners. */
public final class NativeClearingService {
    private NativeClearingService(){}
    public static void main(String[] args)throws Exception{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        if(args.length!=1)throw new IllegalArgumentException("Usage: NativeClearingService PARTICIPANT");
        String actor=args[0];ParticipantProtocol.validateActor(actor);
        var db=Database.pooled("IPN_DB","clearing",Settings.getInt(Settings.Key.POOL_CLEARING));RuntimeIsolation.check(db);
        var dispatch=new NativeDispatch(db,new IsoProfile());
        var cop=new VerifiedCopDispatch(db);
        var reviews=new CustomerReviewDispatch(db);
        var stop=new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
        try(var worker=Executors.newSingleThreadScheduledExecutor()){
            worker.scheduleWithFixedDelay(()->{
                try{for(int i=0;i<16&&cop.runOnce(actor);i++){/* bounded lookup batch */}}
                catch(Exception failure){System.err.println("Payee dispatch deferred for "+actor+": "+failure.getClass().getSimpleName());}
                try{for(int i=0;i<16&&reviews.runOnce(actor);i++){/* bounded review batch */}}
                catch(Exception failure){System.err.println("Customer review deferred for "+actor+": "+failure.getClass().getSimpleName());}
                try{for(int i=0;i<32&&dispatch.runOnce(actor);i++){/* bounded payment batch */}}
                catch(Exception failure){System.err.println("Native dispatch deferred for "+actor+": "+failure.getClass().getSimpleName());}
            },0,250,TimeUnit.MILLISECONDS);
            try{stop.await();}finally{worker.shutdownNow();}
        }
    }
}
