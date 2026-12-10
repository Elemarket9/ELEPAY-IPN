package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.ledger.RuntimeIsolation;

/** Production dispatch uses bounded concurrent durable claims with independent deadline and control lanes. */
public final class ProductionClearingService {
    private ProductionClearingService(){}

    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);
        RuntimeMode.requireProductionReady(System.getenv());
        Settings.validate();
        if(args.length!=1)throw new IllegalArgumentException("Usage: clearing-production PARTICIPANT");
        String actor=args[0];ParticipantProtocol.validateActor(actor);
        int workers=Settings.getInt(Settings.Key.CLEARING_PRODUCTION_WORKERS);
        int pool=Settings.getInt(Settings.Key.POOL_CLEARING);
        if(workers+3>pool)throw new IllegalStateException("IPN_POOL_CLEARING must cover production workers plus control, deadline and health connections");
        if(Settings.getInt(Settings.Key.HEALTH_PORT)==0)throw new IllegalStateException("IPN_HEALTH_PORT required for production clearing");
        try(var db=Database.pooled("IPN_DB","clearing",pool)){
            RuntimeIsolation.check(db);
            NativeClearingService.runWorker(actor,db,workers);
        }
    }
}
