package com.elepay.ipn.finality;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.kernel.SecretFiles;

import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;

/** Dedicated signer process. Never run with gateway or clearing credentials. */
public final class CoreFinalityService {
    private CoreFinalityService(){}
    public static void main(String[] args)throws Exception{
        Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        run(args);
    }
    public static void productionMain(String[] args)throws Exception{
        Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.PRODUCTION);
        com.elepay.ipn.kernel.RuntimeMode.requireProductionReady(System.getenv());
        run(args);
    }
    private static void run(String[] args)throws Exception{
        var mode=Settings.requireOperationalMode();
        if(mode==com.elepay.ipn.kernel.RuntimeMode.PRODUCTION&&!com.elepay.ipn.kernel.RuntimeMode.tokenBackend(required("IPN_FINALITY_BACKEND")))
            throw new IllegalStateException("production finality requires a token backend (pkcs11 or provider)");
        if(args.length!=0)throw new IllegalArgumentException("no arguments");
        try(var db=Database.pooled("IPN_FINALITY_DB","finality",Settings.getInt(Settings.Key.POOL_FINALITY))){
        String kid=required("IPN_FINALITY_KEY_ID");
        var backend=switch(required("IPN_FINALITY_BACKEND")){
            case "development-file" -> ResponseSigningBackend.software(
                ResponseSigningBackend.developmentFile(Path.of(required("IPN_FINALITY_PQ_PKCS8")),"ML-DSA-65"),
                ResponseSigningBackend.developmentFile(Path.of(required("IPN_FINALITY_EC_PKCS8")),"EC"));
            case "pkcs11" -> ResponseSigningBackend.token(Path.of(required("IPN_FINALITY_PKCS11_CONFIG")),
                SecretFiles.readChars(Path.of(required("IPN_FINALITY_PKCS11_PIN_FILE"))),required("IPN_FINALITY_PQ_ALIAS"),required("IPN_FINALITY_EC_ALIAS"));
            case "provider" -> ResponseSigningBackend.provider(required("IPN_FINALITY_PROVIDER"),required("IPN_FINALITY_KEYSTORE_TYPE"),
                SecretFiles.readChars(Path.of(required("IPN_FINALITY_PIN_FILE"))),required("IPN_FINALITY_PQ_ALIAS"),required("IPN_FINALITY_EC_ALIAS"));
            default -> throw new IllegalArgumentException("unsupported finality backend");
        };
        var signer=new CoreFinality(db,kid,backend);
        signer.checkReady();
        try(var health=com.elepay.ipn.kernel.HealthServer.startIfConfigured("finality",java.util.Map.of(
            "database",com.elepay.ipn.kernel.HealthServer.database(db),"privileges-and-key",signer::checkReady),()->Database.poolMetrics(db))){
        if(health!=null)System.out.println("Finality health endpoint active on port "+health.port());
        var stop=new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
        try(var worker=Executors.newSingleThreadExecutor()){
            worker.submit(()->{
                try{
                    while(!Thread.currentThread().isInterrupted()){
                        boolean progressed=false;
                        try{for(int i=0;i<Settings.get(Settings.Key.FINALITY_BATCH)&&signer.runOnce();i++)progressed=true;}
                        catch(Exception failure){progressed=false;System.err.println("Finality attestation deferred: "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));}
                        if(!progressed)Thread.sleep(Settings.get(Settings.Key.FINALITY_POLL_MS));
                    }
                }catch(InterruptedException interrupted){Thread.currentThread().interrupt();}
                finally{stop.countDown();}
            });
            try{stop.await();}finally{worker.shutdownNow();}
        }
        }
        }
    }
    private static String required(String name){
        String value=System.getenv(name);
        if(value==null||value.isBlank())throw new IllegalStateException("Missing "+name);
        return value;
    }
}
