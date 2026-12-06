package com.elepay.ipn;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** One isolated development participant listener and dispatcher per process. */
public final class NativeParticipantService {
    private NativeParticipantService(){}
    public static void main(String[] args)throws Exception{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        if(args.length!=2)throw new IllegalArgumentException("Usage: NativeParticipantService PARTICIPANT PORT");
        String actor=args[0];NativeParticipantApi.validateActor(actor);
        int port=Integer.parseInt(args[1]);if(port<1024||port>65535)throw new IllegalArgumentException("port");
        var db=Main.dataSource("IPN_DB");Main.checkIsolation(db);
        var profile=new IsoProfile();
        var dispatch=new NativeDispatch(db,profile);
        var stop=new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
        try(var gate=new NativeParticipantGateway(context(),actor,new ParticipantAuthenticator(db),
                new NativeParticipantApi(db),signer(),port,4,32);
            var worker=Executors.newSingleThreadScheduledExecutor()){
            worker.scheduleWithFixedDelay(()->{
                try{
                    for(int i=0;i<32&&dispatch.runOnce(actor);i++){/* bounded batch */}
                }catch(Exception failure){
                    // No payload, account number, credentials or stack trace in operator logs.
                    System.err.println("Native dispatch deferred for "+actor+": "+failure.getClass().getSimpleName());
                }
            },0,250,TimeUnit.MILLISECONDS);
            System.out.println("Native development participant "+actor+" listening on loopback port "+gate.port());
            try{stop.await();}finally{worker.shutdownNow();}
        }
    }
    private static NativeResponseSigner signer()throws Exception{
        var pq=java.security.KeyFactory.getInstance("ML-DSA-65").generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(
            Files.readAllBytes(Path.of(required("IPN_RESPONSE_PQ_PKCS8")))));
        var ec=java.security.KeyFactory.getInstance("EC").generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(
            Files.readAllBytes(Path.of(required("IPN_RESPONSE_EC_PKCS8")))));
        return new NativeResponseSigner(required("IPN_RESPONSE_KEY_ID"),pq,ec);
    }
    private static SSLContext context()throws Exception{
        char[] password=required("IPN_TLS_KEY_PASSWORD").toCharArray();
        char[] trustPassword=required("IPN_TLS_TRUST_PASSWORD").toCharArray();
        try{
            var keys=load(required("IPN_TLS_KEYSTORE"),password);
            var trust=load(required("IPN_TLS_TRUSTSTORE"),trustPassword);
            var km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            km.init(keys,password);
            var tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(trust);
            var context=SSLContext.getInstance("TLSv1.3");context.init(km.getKeyManagers(),tm.getTrustManagers(),null);return context;
        }finally{Arrays.fill(password,'\0');Arrays.fill(trustPassword,'\0');}
    }
    private static KeyStore load(String file,char[] password)throws Exception{
        var store=KeyStore.getInstance("PKCS12");
        try(var in=Files.newInputStream(Path.of(file))){store.load(in,password);}return store;
    }
    private static String required(String name){
        String value=System.getenv(name);
        if(value==null||value.isBlank())throw new IllegalStateException("Missing "+name);
        return value;
    }
}
