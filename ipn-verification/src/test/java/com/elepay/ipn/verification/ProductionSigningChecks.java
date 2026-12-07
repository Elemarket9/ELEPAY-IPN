package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.kernel.RuntimeMode;
import java.nio.file.Path;

/** Runs in a separate production JVM: software-key factories themselves must fail closed. */
public final class ProductionSigningChecks {
    private ProductionSigningChecks(){}
    public static void main(String[] args)throws Exception{
        if(!RuntimeMode.isProduction())throw new AssertionError("requires production JVM");
        try{
            ResponseSigningBackend.software(null,null);
            throw new AssertionError("software backend accepted");
        }catch(IllegalStateException expected){
            if(!expected.getMessage().contains("forbidden in production"))throw expected;
        }
        try{
            ResponseSigningBackend.developmentFile(Path.of("/nonexistent/ipn-test-key"),"EC");
            throw new AssertionError("development key file accepted");
        }catch(IllegalStateException expected){
            if(!expected.getMessage().contains("forbidden in production"))throw expected;
        }
        System.out.println("PASS: production software signing factories refused before key access");
    }
}
