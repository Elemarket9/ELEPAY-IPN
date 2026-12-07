package com.elepay.ipn.gateway;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.NativeResponseSigner;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.kernel.SecretFiles;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** One isolated development participant listener. No clearing credentials or worker in this process. */
public final class NativeParticipantService {
    private NativeParticipantService(){}
    public static void main(String[] args)throws Exception{
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        if(args.length!=2)throw new IllegalArgumentException("Usage: NativeParticipantService PARTICIPANT PORT");
        String actor=args[0];ParticipantProtocol.validateActor(actor);
        int port=Integer.parseInt(args[1]);if(port<1024||port>65535)throw new IllegalArgumentException("port");
        var db=Database.pooled("IPN_GATEWAY_DB","gateway-"+actor,Settings.getInt(Settings.Key.GATEWAY_WORKERS));GatewayIsolation.check(db,actor,Settings.getInt(Settings.Key.GATEWAY_WORKERS)+1);
        health(db,actor,Settings.getInt(Settings.Key.GATEWAY_WORKERS)+1);
        int workers=Settings.getInt(Settings.Key.GATEWAY_WORKERS),waiting=Settings.getInt(Settings.Key.GATEWAY_WAITERS);
        if(waiting>=workers)throw new IllegalStateException("IPN_GATEWAY_WAITERS must be below IPN_GATEWAY_WORKERS");
        // One extra dedicated connection listens for this participant's pushes; size the login limit for it.
        var wakeups=new com.elepay.ipn.kernel.DatabaseWakeups("gateway-"+actor,Database.dataSource("IPN_GATEWAY_DB"),c->{
            try(var p=c.prepareStatement("SELECT gateway_notify_channel(?)")){p.setString(1,actor);
                try(var r=p.executeQuery()){r.next();return r.getString(1);}}
        });
        var stop=new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
        try(var gate=new NativeParticipantGateway(context(),actor,new ParticipantAuthenticator(db),
                new NativeParticipantApi(db,wakeups,waiting),signer(db,actor),port,Settings.getInt(Settings.Key.GATEWAY_WORKERS),Settings.getInt(Settings.Key.GATEWAY_QUEUE))){
            System.out.println("Native isolated gateway "+actor+" listening on loopback port "+gate.port());
            stop.await();
        }
    }
    /** GET /health (when IPN_HEALTH_PORT is set): database reachable, gateway login still isolated to this participant. */
    static void health(javax.sql.DataSource db,String actor,int connections)throws java.io.IOException{
        com.elepay.ipn.kernel.HealthServer.startIfConfigured("gateway",java.util.Map.of(
            "database",com.elepay.ipn.kernel.HealthServer.database(db),
            "privileges",()->GatewayIsolation.check(db,actor,connections)));
    }
    static NativeResponseSigner signer(javax.sql.DataSource db,String actor)throws Exception{
        ResponseSigningBackend backend=switch(required("IPN_RESPONSE_BACKEND")){
            case "development-file" -> ResponseSigningBackend.software(
                ResponseSigningBackend.developmentFile(Path.of(required("IPN_RESPONSE_PQ_PKCS8")),"ML-DSA-65"),
                ResponseSigningBackend.developmentFile(Path.of(required("IPN_RESPONSE_EC_PKCS8")),"EC"));
            case "pkcs11" -> ResponseSigningBackend.token(Path.of(required("IPN_PKCS11_CONFIG")),
                SecretFiles.readChars(Path.of(required("IPN_PKCS11_PIN_FILE"))),required("IPN_RESPONSE_PQ_ALIAS"),required("IPN_RESPONSE_EC_ALIAS"));
            default -> throw new IllegalArgumentException("unsupported response signing backend");
        };
        return new NativeResponseSigner(db,actor,required("IPN_RESPONSE_KEY_ID"),backend);
    }
    static SSLContext context()throws Exception{
        char[] password=SecretFiles.readChars(Path.of(required("IPN_TLS_KEY_PASSWORD_FILE")));
        char[] trustPassword=SecretFiles.readChars(Path.of(required("IPN_TLS_TRUST_PASSWORD_FILE")));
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
    static String required(String name){
        String value=System.getenv(name);
        if(value==null||value.isBlank())throw new IllegalStateException("Missing "+name);
        return value;
    }
}
