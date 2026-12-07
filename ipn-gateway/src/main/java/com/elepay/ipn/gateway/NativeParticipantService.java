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
        runGateway(actor,new java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(),port));
    }

    /** Both entry points use the same bounded resources and initialization order. */
    static void runGateway(String actor,java.net.InetSocketAddress bind)throws Exception{
        int workers=Settings.getInt(Settings.Key.GATEWAY_WORKERS),waiting=Settings.getInt(Settings.Key.GATEWAY_WAITERS);
        if(waiting>=workers)throw new IllegalStateException("IPN_GATEWAY_WAITERS must be below IPN_GATEWAY_WORKERS");
        // The JDK HTTP implementation reads its properties when the first HTTP server is created.
        // In particular the health server must not initialize it ahead of these settings.
        NativeParticipantGateway.applyDeadlines();
        try(var db=Database.pooled("IPN_GATEWAY_DB","gateway-"+actor,workers)){
            GatewayIsolation.check(db,actor,workers+1);
            var stop=new CountDownLatch(1);
            Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
            try(var wakeups=new com.elepay.ipn.kernel.DatabaseWakeups("gateway-"+actor,Database.dataSource("IPN_GATEWAY_DB"),c->{
                    try(var p=c.prepareStatement("SELECT gateway_notify_channel(?)")){p.setString(1,actor);
                        try(var r=p.executeQuery()){if(!r.next())throw new java.sql.SQLException("notification channel unavailable");return r.getString(1);}}
                });
                var gate=new NativeParticipantGateway(context(),actor,new ParticipantAuthenticator(db),
                    new NativeParticipantApi(db,wakeups,waiting),signer(db,actor),bind,workers,Settings.getInt(Settings.Key.GATEWAY_QUEUE));
                var health=health(db,actor,workers+1)){
                System.out.println("Gateway "+actor+" listening on "+bind.getHostString()+":"+gate.port()+" (mutual TLS 1.3)");
                if(health!=null)System.out.println("Gateway health endpoint active on port "+health.port());
                stop.await();
            }
        }
    }

    /** Starts health only after the gateway and its signing key are ready. */
    static com.elepay.ipn.kernel.HealthServer health(javax.sql.DataSource db,String actor,int connections)throws java.io.IOException{
        return com.elepay.ipn.kernel.HealthServer.startIfConfigured("gateway",java.util.Map.of(
            "database",com.elepay.ipn.kernel.HealthServer.database(db),
            "privileges",()->GatewayIsolation.check(db,actor,connections)),()->Database.poolMetrics(db));
    }
    static NativeResponseSigner signer(javax.sql.DataSource db,String actor)throws Exception{
        ResponseSigningBackend backend=switch(required("IPN_RESPONSE_BACKEND")){
            case "development-file" -> ResponseSigningBackend.software(
                ResponseSigningBackend.developmentFile(Path.of(required("IPN_RESPONSE_PQ_PKCS8")),"ML-DSA-65"),
                ResponseSigningBackend.developmentFile(Path.of(required("IPN_RESPONSE_EC_PKCS8")),"EC"));
            case "pkcs11" -> ResponseSigningBackend.token(Path.of(required("IPN_PKCS11_CONFIG")),
                SecretFiles.readChars(Path.of(required("IPN_PKCS11_PIN_FILE"))),required("IPN_RESPONSE_PQ_ALIAS"),required("IPN_RESPONSE_EC_ALIAS"));
            case "provider" -> ResponseSigningBackend.provider(required("IPN_RESPONSE_PROVIDER"),required("IPN_RESPONSE_KEYSTORE_TYPE"),
                SecretFiles.readChars(Path.of(required("IPN_RESPONSE_PIN_FILE"))),required("IPN_RESPONSE_PQ_ALIAS"),required("IPN_RESPONSE_EC_ALIAS"));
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
        if(com.elepay.ipn.kernel.RuntimeMode.isProduction())SecretFiles.requirePrivate(Path.of(file));
        var store=KeyStore.getInstance("PKCS12");
        try(var in=Files.newInputStream(Path.of(file))){store.load(in,password);}return store;
    }
    static String required(String name){
        String value=System.getenv(name);
        if(value==null||value.isBlank())throw new IllegalStateException("Missing "+name);
        return value;
    }
}
