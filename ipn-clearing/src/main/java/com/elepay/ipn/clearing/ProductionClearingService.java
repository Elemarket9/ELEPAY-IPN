package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.Settings;

/** Explicit production entry point; reuses the isolated clearing worker without a development bypass. */
public final class ProductionClearingService {
    private ProductionClearingService(){}
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);
        RuntimeMode.requireProductionReady(System.getenv());
        NativeClearingService.run(args);
    }
}
