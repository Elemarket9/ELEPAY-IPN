package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.ledger.RuntimeIsolation;

/** Production entry point; the same worker and isolation checks as development, with production preflight. */
public final class ProductionClearingService {
    private ProductionClearingService(){}

    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);
        RuntimeMode.requireProductionReady(System.getenv());
        if(args.length!=1)throw new IllegalArgumentException("Usage: clearing-production PARTICIPANT");
        String actor=args[0];ParticipantProtocol.validateActor(actor);
        try(var db=Database.pooled("IPN_DB","clearing",Settings.getInt(Settings.Key.POOL_CLEARING))){
            RuntimeIsolation.check(db);
            NativeClearingService.runWorker(actor,db);
        }
    }
}
